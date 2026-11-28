import { z } from "zod";
import { DEPVAC_LIMITS } from "../core/contracts.js";
import { type DepVacDatabase } from "../core/db.js";
import { assertAllowedEgressUrl } from "../policy/policy-gate.js";
import { type ParsedDependency } from "./lockfile-parser.js";
import { queryOsvBatch } from "./osv-client.js";

const LIFECYCLE_SCRIPT_KEYS = [
  "preinstall",
  "install",
  "postinstall",
  "prepare",
] as const;

const STABLE_SEMVER_RE = /^(\d+)\.(\d+)\.(\d+)$/;

const PackumentVersionEntrySchema = z.object({
  scripts: z.record(z.string(), z.unknown()).optional(),
  dist: z
    .object({
      tarball: z.string().optional(),
      integrity: z.string().optional(),
    })
    .optional(),
});

const PackumentSchema = z.object({
  name: z.string().min(1).optional(),
  versions: z.record(z.string(), PackumentVersionEntrySchema),
});

type PackumentDoc = z.infer<typeof PackumentSchema>;

export interface ResolveSafeVersionOptions {
  db?: DepVacDatabase;
  fetchImpl?: typeof fetch;
  signal?: AbortSignal;
  timeoutMs?: number;
}

export type SafeVersionResolution =
  | {
      found: true;
      version: string;
      integritySri: string;
      tarballUrl: string;
    }
  | {
      found: false;
      fallbackCode: "NO_VERIFIED_SAFE_VERSION";
      reason: string;
    };

interface SemverTuple {
  raw: string;
  major: number;
  minor: number;
  patch: number;
}

function parseStableSemver(version: string): SemverTuple | null {
  const match = STABLE_SEMVER_RE.exec(version.trim());
  if (!match) {
    return null;
  }
  return {
    raw: version.trim(),
    major: Number(match[1]),
    minor: Number(match[2]),
    patch: Number(match[3]),
  };
}

function extractLifecycleScripts(
  scripts: Record<string, unknown> | undefined,
): Record<string, string> {
  const out: Record<string, string> = {};
  if (!scripts) {
    return out;
  }
  for (const key of LIFECYCLE_SCRIPT_KEYS) {
    const val = scripts[key];
    if (typeof val === "string" && val.trim().length > 0) {
      out[key] = val.trim();
    }
  }
  return out;
}

function introducesNewLifecycleScript(
  currentScripts: Record<string, string>,
  candidateScripts: Record<string, string>,
): boolean {
  for (const [key, cmd] of Object.entries(candidateScripts)) {
    if (currentScripts[key] !== cmd) {
      return true;
    }
  }
  return false;
}

function buildRequestSignal(
  timeoutMs: number,
  outerSignal?: AbortSignal,
): AbortSignal {
  const timeoutSignal = AbortSignal.timeout(timeoutMs);
  return outerSignal
    ? AbortSignal.any([timeoutSignal, outerSignal])
    : timeoutSignal;
}

/**
 * Resolves the newest clean same-major npm release for `pkgName` by checking
 * the top 10 stable same-major candidates against live `api.osv.dev`,
 * lifecycle-script injection, and exact `dist.integrity` SRI hashes.
 * Never blindly downgrades to `v-1`.
 */
export async function resolveVerifiedSafeVersion(
  pkgName: string,
  currentVersion: string,
  options: ResolveSafeVersionOptions = {},
): Promise<SafeVersionResolution> {
  options.signal?.throwIfAborted();

  const currentSemver = parseStableSemver(currentVersion);
  if (!currentSemver) {
    return {
      found: false,
      fallbackCode: "NO_VERIFIED_SAFE_VERSION",
      reason: `Current version "${currentVersion}" is not a stable major.minor.patch semver`,
    };
  }

  const fetchImpl = options.fetchImpl ?? fetch;
  const timeoutMs = options.timeoutMs ?? DEPVAC_LIMITS.HTTP_TIMEOUT_MS;
  const packumentUrl = `https://registry.npmjs.org/${encodeURIComponent(pkgName)}`;
  assertAllowedEgressUrl(packumentUrl);

  const cacheKey = `npm:packument:${pkgName}`;
  let packument = options.db?.getCache<PackumentDoc>(cacheKey);

  if (!packument) {
    let response: Response;
    try {
      response = await fetchImpl(packumentUrl, {
        method: "GET",
        signal: buildRequestSignal(timeoutMs, options.signal),
      });
    } catch (err) {
      if (options.signal?.aborted) {
        throw err;
      }
      return {
        found: false,
        fallbackCode: "NO_VERIFIED_SAFE_VERSION",
        reason: `Packument fetch failed for ${pkgName}: ${err instanceof Error ? err.message : String(err)}`,
      };
    }

    if (!response.ok) {
      return {
        found: false,
        fallbackCode: "NO_VERIFIED_SAFE_VERSION",
        reason: `npm registry returned HTTP ${response.status} for ${pkgName}`,
      };
    }

    try {
      const json: unknown = await response.json();
      packument = PackumentSchema.parse(json);
      options.db?.setCache(cacheKey, "npm", packument);
    } catch (err) {
      return {
        found: false,
        fallbackCode: "NO_VERIFIED_SAFE_VERSION",
        reason: `Invalid packument JSON for ${pkgName}: ${err instanceof Error ? err.message : String(err)}`,
      };
    }
  }

  const sameMajorCandidates: SemverTuple[] = [];
  for (const ver of Object.keys(packument.versions)) {
    if (ver === currentSemver.raw) {
      continue;
    }
    const parsed = parseStableSemver(ver);
    if (parsed && parsed.major === currentSemver.major) {
      sameMajorCandidates.push(parsed);
    }
  }

  sameMajorCandidates.sort(
    (a, b) => b.minor - a.minor || b.patch - a.patch,
  );
  const topCandidates = sameMajorCandidates.slice(
    0,
    DEPVAC_LIMITS.SAFE_VERSION_CANDIDATE_LIMIT,
  );

  if (topCandidates.length === 0) {
    return {
      found: false,
      fallbackCode: "NO_VERIFIED_SAFE_VERSION",
      reason: `No alternative same-major releases exist for ${pkgName}@${currentVersion}`,
    };
  }

  const candidateDeps: ParsedDependency[] = topCandidates.map((c) => ({
    ecosystem: "npm",
    name: pkgName,
    version: c.raw,
    sourceFile: "safe-version-resolver",
  }));

  const osvOpts: Parameters<typeof queryOsvBatch>[1] = {
    fetchImpl,
    timeoutMs,
  };
  if (options.db) osvOpts.db = options.db;
  if (options.signal) osvOpts.signal = options.signal;

  const osvRes = await queryOsvBatch(candidateDeps, osvOpts);
  if (osvRes.upstreamErrors.length > 0) {
    return {
      found: false,
      fallbackCode: "NO_VERIFIED_SAFE_VERSION",
      reason: `Cannot verify candidate safety due to OSV upstream error: ${osvRes.upstreamErrors[0]}`,
    };
  }

  const vulnerableVersions = new Set<string>();
  for (const finding of osvRes.findings) {
    const ver = finding.evidence.version;
    if (typeof ver === "string") {
      vulnerableVersions.add(ver);
    }
  }

  const currentEntry = packument.versions[currentSemver.raw];
  const currentScripts = extractLifecycleScripts(currentEntry?.scripts);

  for (const candidate of topCandidates) {
    if (vulnerableVersions.has(candidate.raw)) {
      continue;
    }
    const entry = packument.versions[candidate.raw];
    if (!entry) {
      continue;
    }
    const candidateScripts = extractLifecycleScripts(entry.scripts);
    if (introducesNewLifecycleScript(currentScripts, candidateScripts)) {
      continue;
    }

    const tarball = entry.dist?.tarball;
    const integrity = entry.dist?.integrity;
    if (
      typeof tarball !== "string" ||
      !tarball.startsWith("https://") ||
      typeof integrity !== "string" ||
      (!integrity.startsWith("sha512-") && !integrity.startsWith("sha256-"))
    ) {
      continue;
    }

    return {
      found: true,
      version: candidate.raw,
      integritySri: integrity,
      tarballUrl: tarball,
    };
  }

  return {
    found: false,
    fallbackCode: "NO_VERIFIED_SAFE_VERSION",
    reason: `All ${topCandidates.length} same-major candidates for ${pkgName}@${currentVersion} failed OSV, lifecycle-script, or SRI checks`,
  };
}

