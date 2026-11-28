import fs from "node:fs";
import path from "node:path";
import {
  type EvidenceBundle,
  type ForensicsClaim,
  type PatchProposal,
  PatchProposalSchema,
} from "../core/contracts.js";
import { type DepVacDatabase } from "../core/db.js";
import { assertPathWithinJail } from "../policy/policy-gate.js";
import {
  type ResolveSafeVersionOptions,
  resolveVerifiedSafeVersion,
} from "../scanners/safe-version-resolver.js";

export interface BuildPatchProposalsInput {
  runId: string;
  workspaceRoot: string;
  bundle: EvidenceBundle;
  claims: ForensicsClaim[];
  db?: DepVacDatabase;
  fetchImpl?: typeof fetch;
  signal?: AbortSignal;
}

interface PackageLockEntry {
  dependencies?: Record<string, string>;
  peerDependencies?: Record<string, string>;
}

interface PackageLockDoc {
  packages?: Record<string, PackageLockEntry>;
}

const SEMVER_TRIPLET_RE = /^(\d+)\.(\d+)\.(\d+)$/;

function parseTriplet(ver: string): [number, number, number] | null {
  const m = SEMVER_TRIPLET_RE.exec(ver.trim());
  if (!m) return null;
  return [Number(m[1]), Number(m[2]), Number(m[3])];
}

function compareTriplets(
  a: [number, number, number],
  b: [number, number, number],
): number {
  return a[0] - b[0] || a[1] - b[1] || a[2] - b[2];
}

function satisfiesSingleComparator(
  version: [number, number, number],
  comparator: string,
): boolean {
  const c = comparator.trim();
  if (c === "" || c === "*" || c.toLowerCase() === "x") {
    return true;
  }

  if (c.startsWith("^")) {
    const base = parseTriplet(c.slice(1));
    if (!base) return true;
    if (compareTriplets(version, base) < 0) return false;
    if (base[0] > 0) return version[0] === base[0];
    if (base[1] > 0) return version[0] === 0 && version[1] === base[1];
    return version[0] === 0 && version[1] === 0 && version[2] === base[2];
  }

  if (c.startsWith("~")) {
    const base = parseTriplet(c.slice(1));
    if (!base) return true;
    return (
      compareTriplets(version, base) >= 0 &&
      version[0] === base[0] &&
      version[1] === base[1]
    );
  }

  if (c.startsWith(">=")) {
    const base = parseTriplet(c.slice(2));
    return base ? compareTriplets(version, base) >= 0 : true;
  }
  if (c.startsWith("<=")) {
    const base = parseTriplet(c.slice(2));
    return base ? compareTriplets(version, base) <= 0 : true;
  }
  if (c.startsWith(">")) {
    const base = parseTriplet(c.slice(1));
    return base ? compareTriplets(version, base) > 0 : true;
  }
  if (c.startsWith("<")) {
    const base = parseTriplet(c.slice(1));
    return base ? compareTriplets(version, base) < 0 : true;
  }

  const exact = parseTriplet(c.startsWith("=") ? c.slice(1) : c);
  return exact ? compareTriplets(version, exact) === 0 : true;
}

function satisfiesSemverRange(versionStr: string, rangeStr: string): boolean {
  const ver = parseTriplet(versionStr);
  if (!ver) return false;

  const branches = rangeStr
    .split("||")
    .map((b) => b.trim())
    .filter(Boolean);
  if (branches.length === 0) return true;

  return branches.some((branch) => {
    const comparators = branch.split(/\s+/).filter(Boolean);
    return comparators.every((comp) => satisfiesSingleComparator(ver, comp));
  });
}

function readPackageLockSafe(workspaceRoot: string): PackageLockDoc | null {
  const lockPath = path.join(workspaceRoot, "package-lock.json");
  if (!fs.existsSync(lockPath)) {
    return null;
  }
  const safePath = assertPathWithinJail(lockPath, [workspaceRoot]);
  const raw = fs.readFileSync(safePath, "utf8");
  if (raw.trim().length === 0) {
    return null;
  }
  return JSON.parse(raw) as PackageLockDoc;
}

function hasTransitiveConflict(
  lockDoc: PackageLockDoc | null,
  pkgName: string,
  toVersion: string,
): boolean {
  if (!lockDoc?.packages) {
    return false;
  }
  for (const [pkgPath, entry] of Object.entries(lockDoc.packages)) {
    if (pkgPath === "" || !entry) {
      continue;
    }
    const depRange = entry.dependencies?.[pkgName];
    if (typeof depRange === "string" && !satisfiesSemverRange(toVersion, depRange)) {
      return true;
    }
    const peerRange = entry.peerDependencies?.[pkgName];
    if (
      typeof peerRange === "string" &&
      !satisfiesSemverRange(toVersion, peerRange)
    ) {
      return true;
    }
  }
  return false;
}

function extractPackageAndVersion(
  finding: EvidenceBundle["findings"][number],
): { pkgName: string; fromVersion: string } | null {
  const evPkg = finding.evidence.package;
  const evVer = finding.evidence.version;
  if (typeof evPkg === "string" && typeof evVer === "string") {
    return { pkgName: evPkg, fromVersion: evVer };
  }
  if (finding.id.startsWith("npm:")) {
    const rest = finding.id.slice(4);
    const atIdx = rest.lastIndexOf("@");
    if (atIdx > 0) {
      return {
        pkgName: rest.slice(0, atIdx),
        fromVersion: rest.slice(atIdx + 1),
      };
    }
  }
  return null;
}

/**
 * Generates validated `PatchProposal[]` decoupled from detection:
 * - Confirmed npm threats resolve a verified same-major replacement via
 *   `resolveVerifiedSafeVersion()` or fail closed to `LOCK_NPMRC_ONLY`
 *   (`NO_VERIFIED_SAFE_VERSION` / `PATCH_REQUIRES_LOCKFILE_REGEN`).
 * - Confirmed 2-signal `AI_RULES_POISONING_CONFIRMED` (`quarantine_eligible: true`)
 *   emit `QUARANTINE_AI_FILE`; 1-signal `SUSPICIOUS_REVIEW_REQUIRED` files are
 *   never auto-quarantined.
 */
export async function buildPatchProposals(
  input: BuildPatchProposalsInput,
): Promise<PatchProposal[]> {
  input.signal?.throwIfAborted();

  const proposals: PatchProposal[] = [];
  const processedNpm = new Set<string>();
  const processedQuarantine = new Set<string>();
  const lockDoc = readPackageLockSafe(input.workspaceRoot);

  let proposalSeq = 0;
  const nextId = () => {
    proposalSeq += 1;
    return `${input.runId}-prop-${proposalSeq}`;
  };

  for (const finding of input.bundle.findings) {
    input.signal?.throwIfAborted();

    if (
      finding.ecosystem === "npm" &&
      (finding.code === "OSV_VULN" ||
        finding.code === "TARBALL_SUSPICIOUS_BEHAVIOR") &&
      (finding.deterministic_block ||
        finding.severity === "HIGH" ||
        finding.severity === "CRITICAL")
    ) {
      const parsed = extractPackageAndVersion(finding);
      if (!parsed) {
        continue;
      }
      const key = `${parsed.pkgName}@${parsed.fromVersion}`;
      if (processedNpm.has(key)) {
        continue;
      }
      processedNpm.add(key);

      const resolveOpts: ResolveSafeVersionOptions = {};
      if (input.db) resolveOpts.db = input.db;
      if (input.fetchImpl) resolveOpts.fetchImpl = input.fetchImpl;
      if (input.signal) resolveOpts.signal = input.signal;

      const resolution = await resolveVerifiedSafeVersion(
        parsed.pkgName,
        parsed.fromVersion,
        resolveOpts,
      );

      if (!resolution.found) {
        proposals.push(
          PatchProposalSchema.parse({
            proposal_id: nextId(),
            run_id: input.runId,
            action: "LOCK_NPMRC_ONLY",
            target_path: ".npmrc",
            from_version: parsed.fromVersion,
            fallback_code: "NO_VERIFIED_SAFE_VERSION",
            rationale: `${parsed.pkgName}@${parsed.fromVersion}: ${resolution.reason}`,
          }),
        );
        continue;
      }

      if (hasTransitiveConflict(lockDoc, parsed.pkgName, resolution.version)) {
        proposals.push(
          PatchProposalSchema.parse({
            proposal_id: nextId(),
            run_id: input.runId,
            action: "LOCK_NPMRC_ONLY",
            target_path: ".npmrc",
            from_version: parsed.fromVersion,
            to_version: resolution.version,
            fallback_code: "PATCH_REQUIRES_LOCKFILE_REGEN",
            rationale: `Updating ${parsed.pkgName} to ${resolution.version} conflicts with transitive dependency constraints in package-lock.json`,
          }),
        );
        continue;
      }

      proposals.push(
        PatchProposalSchema.parse({
          proposal_id: nextId(),
          run_id: input.runId,
          action: "PIN_VERIFIED_VERSION",
          target_path: "package-lock.json",
          from_version: parsed.fromVersion,
          to_version: resolution.version,
          integrity_sri: resolution.integritySri,
          tarball_url: resolution.tarballUrl,
          rationale: `Verified clean same-major pin for ${parsed.pkgName}: ${parsed.fromVersion} -> ${resolution.version}`,
        }),
      );
      continue;
    }

    if (
      finding.code === "AI_RULES_POISONING_CONFIRMED" &&
      finding.evidence.quarantine_eligible === true
    ) {
      const filePath =
        typeof finding.evidence.file_path === "string"
          ? finding.evidence.file_path
          : finding.id.startsWith("ai-rules:")
            ? finding.id.slice("ai-rules:".length)
            : "";

      if (!filePath || processedQuarantine.has(filePath)) {
        continue;
      }
      processedQuarantine.add(filePath);

      assertPathWithinJail(filePath, [input.workspaceRoot]);

      proposals.push(
        PatchProposalSchema.parse({
          proposal_id: nextId(),
          run_id: input.runId,
          action: "QUARANTINE_AI_FILE",
          target_path: filePath,
          rationale: `Two-signal confirmed AI instruction-file poisoning in ${filePath}`,
        }),
      );
    }
  }

  return proposals;
}

