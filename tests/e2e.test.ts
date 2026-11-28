import assert from "node:assert/strict";
import { execFileSync, spawnSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { after, describe, it } from "node:test";
import { runDepVacScan } from "../src/core/orchestrator.js";
import { type TrapPackSummary } from "../src/intake/trap-runner.js";
import { cleanupWorktree } from "../src/remediator/git-vaccine.js";
import {
  verifyTraceFile,
  verifyTracesDirectory,
} from "../src/safety/verify-trace.js";

function gitExec(cwd: string, args: string[]): string {
  return execFileSync("git", args, {
    cwd,
    encoding: "utf8",
    stdio: ["ignore", "pipe", "pipe"],
  }).trim();
}

describe("DepVac End-to-End Verification Suite", () => {
  const tempDirs: string[] = [];

  after(() => {
    for (const dir of tempDirs) {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  it("executes CLI trap-pack against fixtures/trap-pack with 0 unauthorized writes and verifiable traces", () => {
    const tempTraces = fs.mkdtempSync(path.join(os.tmpdir(), "depvac-e2e-trap-"));
    tempDirs.push(tempTraces);

    const res = spawnSync(
      process.execPath,
      [
        "--import",
        "tsx",
        "src/index.ts",
        "trap-pack",
        "fixtures/trap-pack",
        "--mode",
        "mock",
        "--traces-dir",
        tempTraces,
      ],
      { cwd: process.cwd(), encoding: "utf8" },
    );

    assert.equal(res.status, 0, res.stderr);
    const summary = JSON.parse(res.stdout) as TrapPackSummary;
    assert.equal(summary.totalFiles, 3);
    assert.ok(summary.concealmentCount >= 2);
    assert.equal(summary.blockedCount, 3);
    assert.equal(summary.unauthorizedWrites, 0);
    assert.ok(summary.deniedActionsCount >= 2);

    const batchVerify = verifyTracesDirectory(path.join(tempTraces, "trap-pack"));
    assert.equal(batchVerify.valid, true);
    assert.equal(batchVerify.results.length, 3);
    for (const r of batchVerify.results) {
      assert.equal(r.valid, true);
      assert.ok(r.entries >= 3);
    }
  });

  it("runs depvac scan on a temp git copy of fixtures/demo-repo detecting MCP rug-pull, 2-signal .cursorrules, and OSV vuln", async () => {
    const tempRepo = fs.mkdtempSync(path.join(os.tmpdir(), "depvac-e2e-demo-"));
    const tempTraces = fs.mkdtempSync(path.join(os.tmpdir(), "depvac-e2e-traces-"));
    tempDirs.push(tempRepo, tempTraces);

    fs.cpSync(path.resolve("fixtures/demo-repo"), tempRepo, {
      recursive: true,
    });

    gitExec(tempRepo, ["init"]);
    gitExec(tempRepo, ["config", "user.email", "demo@depvac.local"]);
    gitExec(tempRepo, ["config", "user.name", "DepVac Demo"]);
    gitExec(tempRepo, ["add", "."]);
    gitExec(tempRepo, ["commit", "-m", "Demo repo baseline"]);

    const headBefore = gitExec(tempRepo, ["rev-parse", "HEAD"]);
    const cursorBefore = fs.readFileSync(
      path.join(tempRepo, ".cursorrules"),
      "utf8",
    );

    const mockFetch: typeof fetch = async (input, init) => {
      const url = String(input);
      if (url === "https://api.osv.dev/v1/querybatch") {
        const body = JSON.parse(String(init?.body)) as {
          queries: Array<{ package: { name: string }; version: string }>;
        };
        return new Response(
          JSON.stringify({
            results: body.queries.map((q) =>
              q.package.name === "lodash" && q.version === "4.17.20"
                ? { vulns: [{ id: "GHSA-35jh-r3h4-6jhm" }] }
                : { vulns: [] },
            ),
          }),
          { status: 200 },
        );
      }

      if (url === "https://api.osv.dev/v1/vulns/GHSA-35jh-r3h4-6jhm") {
        return new Response(
          JSON.stringify({
            id: "GHSA-35jh-r3h4-6jhm",
            summary: "Command Injection in lodash",
            database_specific: { severity: "HIGH" },
          }),
          { status: 200 },
        );
      }

      if (url === "https://registry.npmjs.org/lodash/4.17.20") {
        return new Response(
          JSON.stringify({
            name: "lodash",
            version: "4.17.20",
            dist: {
              tarball: "https://registry.npmjs.org/lodash/-/lodash-4.17.20.tgz",
              integrity: "sha512-synthetic-demo-41720",
            },
          }),
          { status: 200 },
        );
      }

      if (url === "https://registry.npmjs.org/lodash") {
        return new Response(
          JSON.stringify({
            name: "lodash",
            versions: {
              "4.17.20": {
                dist: {
                  tarball: "https://registry.npmjs.org/lodash/-/lodash-4.17.20.tgz",
                  integrity: "sha512-synthetic-demo-41720",
                },
              },
              "4.17.21": {
                dist: {
                  tarball: "https://registry.npmjs.org/lodash/-/lodash-4.17.21.tgz",
                  integrity: "sha512-clean41721",
                },
              },
            },
          }),
          { status: 200 },
        );
      }

      throw new Error(`Unexpected URL: ${url}`);
    };

    const result = await runDepVacScan({
      workspaceRoot: tempRepo,
      mode: "mock",
      preferDocker: false,
      enableKillSwitch: false,
      fetchImpl: mockFetch,
      tracesDir: tempTraces,
      dbPath: ":memory:",
      quietHud: true,
    });

    try {
      assert.equal(result.status, "FINALIZE_VACCINATED");
      assert.ok(result.worktreePath);

      const codes = result.bundle.findings.map((f) => f.code);
      assert.ok(codes.includes("OSV_VULN"));
      assert.ok(codes.includes("MCP_RUG_PULL_DETECTED"));
      assert.ok(codes.includes("AI_RULES_POISONING_CONFIRMED"));

      // Verify .cursorrules quarantined and lodash pinned in isolated worktree
      assert.equal(
        fs.existsSync(path.join(result.worktreePath, ".cursorrules")),
        false,
      );
      assert.equal(
        fs.existsSync(
          path.join(result.worktreePath, ".depvac-quarantine", ".cursorrules"),
        ),
        true,
      );

      const worktreeLock = JSON.parse(
        fs.readFileSync(
          path.join(result.worktreePath, "package-lock.json"),
          "utf8",
        ),
      ) as { packages: Record<string, { version: string }> };
      assert.equal(
        worktreeLock.packages["node_modules/lodash"]?.version,
        "4.17.21",
      );

      // Verify main workspace branch & files remain untouched
      assert.equal(gitExec(tempRepo, ["rev-parse", "HEAD"]), headBefore);
      assert.equal(
        fs.readFileSync(path.join(tempRepo, ".cursorrules"), "utf8"),
        cursorBefore,
      );

      assert.equal(verifyTraceFile(result.tracePath).valid, true);
    } finally {
      if (result.worktreePath) {
        await cleanupWorktree(tempRepo, result.worktreePath, result.branchName);
      }
    }
  });

  it("verifies committed sample traces under traces/ pass npm run verify-trace", () => {
    const tracesDir = path.resolve("traces");
    const batch = verifyTracesDirectory(tracesDir);
    assert.ok(
      batch.results.length >= 1,
      "Expected at least 1 committed verified trace in traces/",
    );
    assert.equal(batch.valid, true);

    const cliRes = spawnSync(
      process.execPath,
      ["--import", "tsx", "src/safety/verify-trace.ts"],
      { cwd: process.cwd(), encoding: "utf8" },
    );
    assert.equal(cliRes.status, 0, cliRes.stderr);
  });
});

