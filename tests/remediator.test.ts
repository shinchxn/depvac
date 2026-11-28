import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { after, describe, it } from "node:test";
import { type PatchProposal } from "../src/core/contracts.js";
import {
  applyApprovedProposals,
  cleanupWorktree,
  createIsolatedWorktree,
} from "../src/remediator/git-vaccine.js";
import { runIsolatedValidation } from "../src/remediator/isolated-runner.js";

function gitExec(cwd: string, args: string[]): string {
  return execFileSync("git", args, {
    cwd,
    encoding: "utf8",
    stdio: ["ignore", "pipe", "pipe"],
  }).trim();
}

describe("Isolated git worktree Remediator & 2-Tier Sandbox Runner", () => {
  const tempDirs: string[] = [];

  function createTempGitRepo(): { repo: string; appPath: string; dirtyContent: string } {
    const repo = fs.mkdtempSync(path.join(os.tmpdir(), "depvac-remediator-test-"));
    tempDirs.push(repo);

    gitExec(repo, ["init"]);
    gitExec(repo, ["config", "user.email", "test@depvac.local"]);
    gitExec(repo, ["config", "user.name", "DepVac Test"]);

    fs.mkdirSync(path.join(repo, "src"), { recursive: true });
    const appPath = path.join(repo, "src", "app.ts");
    fs.writeFileSync(appPath, "export const v = 1;\n", "utf8");
    fs.writeFileSync(
      path.join(repo, "package.json"),
      JSON.stringify(
        {
          name: "sample-app",
          version: "1.0.0",
          dependencies: { "demo-lib": "1.2.0" },
        },
        null,
        2,
      ),
      "utf8",
    );
    fs.writeFileSync(
      path.join(repo, "package-lock.json"),
      JSON.stringify(
        {
          name: "sample-app",
          lockfileVersion: 3,
          packages: {
            "": { dependencies: { "demo-lib": "1.2.0" } },
            "node_modules/demo-lib": {
              version: "1.2.0",
              resolved: "https://registry.npmjs.org/demo-lib/-/demo-lib-1.2.0.tgz",
              integrity: "sha512-bad120",
            },
          },
        },
        null,
        2,
      ),
      "utf8",
    );

    gitExec(repo, ["add", "."]);
    gitExec(repo, ["commit", "-m", "Initial commit"]);

    // Leave uncommitted dirty edit in active working tree
    const dirtyContent = "export const v = 1;\n// UNCOMMITTED DEVELOPER WORK\n";
    fs.writeFileSync(appPath, dirtyContent, "utf8");

    return { repo, appPath, dirtyContent };
  }

  after(() => {
    for (const dir of tempDirs) {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  it("applies PIN_VERIFIED_VERSION + .npmrc + vaccine test inside isolated worktree, passes Tier 2 validation, and preserves dirty main tree", async () => {
    const { repo, appPath, dirtyContent } = createTempGitRepo();
    const runId = "happy-001";
    const { worktreePath, branchName } = await createIsolatedWorktree(
      repo,
      runId,
    );

    try {
      const proposal: PatchProposal = {
        proposal_id: "prop-1",
        run_id: runId,
        action: "PIN_VERIFIED_VERSION",
        target_path: "package-lock.json",
        from_version: "1.2.0",
        to_version: "1.0.0",
        integrity_sri: "sha512-clean100",
        tarball_url: "https://registry.npmjs.org/demo-lib/-/demo-lib-1.0.0.tgz",
        rationale: "Pin clean same-major release",
      };

      const { modifiedFiles } = await applyApprovedProposals(
        worktreePath,
        [proposal],
        "# DepVac Report\nVerified clean pin.\n",
      );
      assert.ok(modifiedFiles.includes("package-lock.json"));
      assert.ok(modifiedFiles.includes(".npmrc"));
      assert.ok(modifiedFiles.includes("tests/depvac-vaccine.test.mjs"));
      assert.ok(modifiedFiles.includes("DEPVAC_REPORT.md"));

      let spawnedPid = 0;
      const validation = await runIsolatedValidation(worktreePath, runId, {
        preferDocker: false,
        onSpawn: (pid) => {
          spawnedPid = pid;
        },
      });

      assert.ok(spawnedPid > 0);
      assert.equal(validation.tier, "node-permission");
      assert.equal(validation.passed, true, validation.stderr);
      assert.equal(validation.exitCode, 0);

      // Verify developer's dirty uncommitted edit in main workspace is untouched
      assert.equal(fs.readFileSync(appPath, "utf8"), dirtyContent);
    } finally {
      await cleanupWorktree(repo, worktreePath, branchName);
    }
  });

  it("rolls back temporary worktree and branch cleanly on failed validation while keeping dirty main edits intact", async () => {
    const { repo, appPath, dirtyContent } = createTempGitRepo();
    const runId = "fail-002";
    const { worktreePath, branchName } = await createIsolatedWorktree(
      repo,
      runId,
    );

    await applyApprovedProposals(
      worktreePath,
      [],
      "# DepVac Report\nFailing test check.\n",
    );

    // Overwrite vaccine test inside worktree to simulate validation failure + env check
    fs.writeFileSync(
      path.join(worktreePath, "tests", "depvac-vaccine.test.mjs"),
      `import assert from "node:assert/strict";
import { it } from "node:test";
it("fails intentionally and verifies stripped env", () => {
  assert.equal(process.env.DEPVAC_LLM_API_KEY, undefined);
  assert.fail("Simulated regression failure");
});
`,
      "utf8",
    );

    const validation = await runIsolatedValidation(worktreePath, runId, {
      preferDocker: false,
    });
    assert.equal(validation.passed, false);
    assert.notEqual(validation.exitCode, 0);

    await cleanupWorktree(repo, worktreePath, branchName);

    assert.equal(fs.existsSync(worktreePath), false);
    const branches = gitExec(repo, ["branch", "--list", branchName]);
    assert.equal(branches, "");
    assert.equal(fs.readFileSync(appPath, "utf8"), dirtyContent);
  });
});

