import { execFile } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import { promisify } from "node:util";
import { type PatchProposal } from "../core/contracts.js";
import { assertPathWithinJail } from "../policy/policy-gate.js";

const execFileAsync = promisify(execFile);

function sanitizeRunId(runId: string): string {
  const cleaned = runId.replace(/[^A-Za-z0-9._-]/g, "_");
  return cleaned.length > 0 ? cleaned : "run";
}

function extractNpmPackageNameFromTarballUrl(
  tarballUrl: string | undefined,
): string | null {
  if (!tarballUrl) return null;
  try {
    const parsed = new URL(tarballUrl);
    const parts = parsed.pathname.split("/-/");
    if (parts.length < 2 || !parts[0]) return null;
    const rawName = decodeURIComponent(parts[0].replace(/^\/+/, ""));
    return rawName.length > 0 ? rawName : null;
  } catch {
    return null;
  }
}

function updatePackageLockInPlace(
  lockPath: string,
  proposal: PatchProposal,
): void {
  const raw = fs.readFileSync(lockPath, "utf8");
  const doc = JSON.parse(raw) as {
    packages?: Record<string, Record<string, unknown>>;
    dependencies?: Record<string, Record<string, unknown>>;
  };

  const targetPkgName = extractNpmPackageNameFromTarballUrl(
    proposal.tarball_url,
  );

  if (doc.packages && typeof doc.packages === "object") {
    for (const [pkgPath, entry] of Object.entries(doc.packages)) {
      if (pkgPath === "" || !entry || typeof entry !== "object") {
        continue;
      }
      const suffixMatches = targetPkgName
        ? pkgPath === `node_modules/${targetPkgName}` ||
          pkgPath.endsWith(`/node_modules/${targetPkgName}`) ||
          entry.name === targetPkgName
        : true;
      const versionMatches =
        !proposal.from_version || entry.version === proposal.from_version;

      if (suffixMatches && versionMatches) {
        if (proposal.to_version) entry.version = proposal.to_version;
        if (proposal.tarball_url) entry.resolved = proposal.tarball_url;
        if (proposal.integrity_sri) entry.integrity = proposal.integrity_sri;
      }
    }
  }

  if (
    targetPkgName &&
    doc.dependencies &&
    typeof doc.dependencies === "object" &&
    doc.dependencies[targetPkgName] &&
    typeof doc.dependencies[targetPkgName] === "object"
  ) {
    const v1Entry = doc.dependencies[targetPkgName];
    if (!proposal.from_version || v1Entry.version === proposal.from_version) {
      if (proposal.to_version) v1Entry.version = proposal.to_version;
      if (proposal.tarball_url) v1Entry.resolved = proposal.tarball_url;
      if (proposal.integrity_sri) v1Entry.integrity = proposal.integrity_sri;
    }
  }

  fs.writeFileSync(lockPath, `${JSON.stringify(doc, null, 2)}\n`, "utf8");
}

function updatePackageJsonIfPresent(
  worktreeRoot: string,
  proposal: PatchProposal,
): boolean {
  const pkgName = extractNpmPackageNameFromTarballUrl(proposal.tarball_url);
  if (!pkgName || !proposal.to_version) {
    return false;
  }
  const pkgJsonPath = path.join(worktreeRoot, "package.json");
  if (!fs.existsSync(pkgJsonPath)) {
    return false;
  }
  const safePkgJson = assertPathWithinJail(pkgJsonPath, [worktreeRoot]);
  const doc = JSON.parse(fs.readFileSync(safePkgJson, "utf8")) as Record<
    string,
    unknown
  >;
  let changed = false;

  for (const section of [
    "dependencies",
    "devDependencies",
    "optionalDependencies",
    "peerDependencies",
  ]) {
    const deps = doc[section];
    if (
      deps &&
      typeof deps === "object" &&
      !Array.isArray(deps) &&
      typeof (deps as Record<string, unknown>)[pkgName] === "string"
    ) {
      (deps as Record<string, string>)[pkgName] = proposal.to_version;
      changed = true;
    }
  }

  if (changed) {
    fs.writeFileSync(safePkgJson, `${JSON.stringify(doc, null, 2)}\n`, "utf8");
  }
  return changed;
}

function buildVaccineRegressionTest(proposals: PatchProposal[]): string {
  const pinChecks = proposals
    .filter((p) => p.action === "PIN_VERIFIED_VERSION")
    .map((p) => ({
      pkgName: extractNpmPackageNameFromTarballUrl(p.tarball_url),
      fromVersion: p.from_version ?? null,
      toVersion: p.to_version ?? null,
      integritySri: p.integrity_sri ?? null,
    }));

  const quarantineChecks = proposals
    .filter((p) => p.action === "QUARANTINE_AI_FILE")
    .map((p) => ({
      originalPath: p.target_path,
      quarantinePath: `.depvac-quarantine/${path.basename(p.target_path)}`,
    }));

  return `import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { describe, it } from "node:test";

const root = process.cwd();
const pinChecks = ${JSON.stringify(pinChecks, null, 2)};
const quarantineChecks = ${JSON.stringify(quarantineChecks, null, 2)};

describe("DepVac Isolated Vaccine Regression Checks", () => {
  it("enforces ignore-scripts=true in .npmrc", () => {
    const npmrcPath = path.join(root, ".npmrc");
    assert.equal(fs.existsSync(npmrcPath), true, ".npmrc must exist");
    const content = fs.readFileSync(npmrcPath, "utf8");
    assert.match(content, /^ignore-scripts\\s*=\\s*true\\b/m);
  });

  it("pins verified safe package versions and SRI integrity in package-lock.json", () => {
    if (pinChecks.length === 0) return;
    const lockPath = path.join(root, "package-lock.json");
    assert.equal(fs.existsSync(lockPath), true, "package-lock.json must exist");
    const lockDoc = JSON.parse(fs.readFileSync(lockPath, "utf8"));
    const packages = lockDoc.packages ?? {};

    for (const check of pinChecks) {
      const matchedEntries = Object.entries(packages)
        .filter(([pkgPath, meta]) => {
          if (pkgPath === "" || !meta || typeof meta !== "object") return false;
          if (!check.pkgName) return true;
          return (
            pkgPath === \`node_modules/\${check.pkgName}\` ||
            pkgPath.endsWith(\`/node_modules/\${check.pkgName}\`) ||
            meta.name === check.pkgName
          );
        })
        .map(([, meta]) => meta);

      assert.ok(matchedEntries.length > 0, \`Missing package entry for \${check.pkgName}\`);
      for (const meta of matchedEntries) {
        if (check.fromVersion) {
          assert.notEqual(meta.version, check.fromVersion);
        }
        if (check.toVersion) {
          assert.equal(meta.version, check.toVersion);
        }
        if (check.integritySri) {
          assert.equal(meta.integrity, check.integritySri);
        }
      }
    }
  });

  it("quarantines confirmed poisoned AI rules files", () => {
    for (const check of quarantineChecks) {
      assert.equal(
        fs.existsSync(path.join(root, check.originalPath)),
        false,
        \`Original poisoned file still present: \${check.originalPath}\`,
      );
      assert.equal(
        fs.existsSync(path.join(root, check.quarantinePath)),
        true,
        \`Quarantined copy missing: \${check.quarantinePath}\`,
      );
    }
  });
});
`;
}

/**
 * Creates an isolated `git worktree` at `.depvac-worktrees/<runId>` on branch
 * `depvac/vaccine-<runId>`, leaving the developer's active branch, staged
 * index, and dirty uncommitted files completely untouched.
 */
export async function createIsolatedWorktree(
  workspaceRoot: string,
  runId: string,
): Promise<{ worktreePath: string; branchName: string }> {
  const resolvedRoot = path.resolve(workspaceRoot);
  const safeRunId = sanitizeRunId(runId);
  const branchName = `depvac/vaccine-${safeRunId}`;
  const worktreeBase = path.join(resolvedRoot, ".depvac-worktrees");
  const worktreePath = path.join(worktreeBase, safeRunId);

  fs.mkdirSync(worktreeBase, { recursive: true });

  await execFileAsync(
    "git",
    ["worktree", "add", "-b", branchName, worktreePath, "HEAD"],
    { cwd: resolvedRoot, shell: false },
  );

  return { worktreePath, branchName };
}

/**
 * Applies policy-approved remediation proposals strictly inside `worktreePath`,
 * writes `.npmrc` (`ignore-scripts=true`), generates `tests/depvac-vaccine.test.mjs`,
 * and writes `DEPVAC_REPORT.md`.
 */
export async function applyApprovedProposals(
  worktreePath: string,
  proposals: PatchProposal[],
  reportMarkdown: string,
): Promise<{ modifiedFiles: string[] }> {
  const resolvedWorktree = fs.realpathSync(path.resolve(worktreePath));
  const modified = new Set<string>();

  for (const proposal of proposals) {
    const safeTarget = assertPathWithinJail(proposal.target_path, [
      resolvedWorktree,
    ]);

    if (proposal.action === "PIN_VERIFIED_VERSION") {
      if (fs.existsSync(safeTarget)) {
        updatePackageLockInPlace(safeTarget, proposal);
        modified.add(path.relative(resolvedWorktree, safeTarget));
      }
      if (updatePackageJsonIfPresent(resolvedWorktree, proposal)) {
        modified.add("package.json");
      }
    } else if (proposal.action === "QUARANTINE_AI_FILE") {
      if (fs.existsSync(safeTarget)) {
        const quarantineDir = path.join(resolvedWorktree, ".depvac-quarantine");
        fs.mkdirSync(quarantineDir, { recursive: true });
        const destPath = assertPathWithinJail(
          path.join(quarantineDir, path.basename(safeTarget)),
          [resolvedWorktree],
        );
        fs.renameSync(safeTarget, destPath);
        modified.add(path.relative(resolvedWorktree, safeTarget));
        modified.add(path.relative(resolvedWorktree, destPath));
      }
    }
  }

  // Always enforce ignore-scripts=true in .npmrc inside the isolated worktree
  const npmrcPath = assertPathWithinJail(".npmrc", [resolvedWorktree]);
  const existingNpmrc = fs.existsSync(npmrcPath)
    ? fs.readFileSync(npmrcPath, "utf8")
    : "";
  if (!/^ignore-scripts\s*=\s*true\b/m.test(existingNpmrc)) {
    const prefix =
      existingNpmrc.length > 0 && !existingNpmrc.endsWith("\n") ? "\n" : "";
    fs.writeFileSync(
      npmrcPath,
      `${existingNpmrc}${prefix}ignore-scripts=true\n`,
      "utf8",
    );
  }
  modified.add(".npmrc");

  // Write deterministic regression test inside worktree
  const vaccineTestDir = assertPathWithinJail("tests", [resolvedWorktree]);
  fs.mkdirSync(vaccineTestDir, { recursive: true });
  const vaccineTestPath = assertPathWithinJail("tests/depvac-vaccine.test.mjs", [
    resolvedWorktree,
  ]);
  fs.writeFileSync(
    vaccineTestPath,
    buildVaccineRegressionTest(proposals),
    "utf8",
  );
  modified.add("tests/depvac-vaccine.test.mjs");

  // Write evidence-backed DEPVAC_REPORT.md
  const reportPath = assertPathWithinJail("DEPVAC_REPORT.md", [
    resolvedWorktree,
  ]);
  fs.writeFileSync(reportPath, reportMarkdown, "utf8");
  modified.add("DEPVAC_REPORT.md");

  return { modifiedFiles: Array.from(modified) };
}

/**
 * Removes an isolated `git worktree` (with Windows file-handle retry/backoff)
 * and deletes the temporary `depvac/vaccine-<runId>` branch.
 */
export async function cleanupWorktree(
  workspaceRoot: string,
  worktreePath: string,
  branchName?: string,
): Promise<void> {
  const resolvedRoot = path.resolve(workspaceRoot);
  const resolvedWorktree = path.resolve(worktreePath);

  for (let attempt = 1; attempt <= 3; attempt += 1) {
    try {
      await execFileAsync(
        "git",
        ["worktree", "remove", "--force", resolvedWorktree],
        { cwd: resolvedRoot, shell: false },
      );
      break;
    } catch {
      if (attempt < 3) {
        await new Promise((resolve) => setTimeout(resolve, 200));
      }
    }
  }

  if (fs.existsSync(resolvedWorktree)) {
    fs.rmSync(resolvedWorktree, { recursive: true, force: true });
    try {
      await execFileAsync("git", ["worktree", "prune"], {
        cwd: resolvedRoot,
        shell: false,
      });
    } catch {
      // Best-effort prune
    }
  }

  if (branchName) {
    try {
      await execFileAsync("git", ["branch", "-D", branchName], {
        cwd: resolvedRoot,
        shell: false,
      });
    } catch {
      // Ignore if branch was already deleted or never created
    }
  }
}

