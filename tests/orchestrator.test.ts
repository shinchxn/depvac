import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { after, describe, it } from "node:test";
import { runDepVacScan } from "../src/core/orchestrator.js";
import { cleanupWorktree } from "../src/remediator/git-vaccine.js";
import { verifyTraceFile } from "../src/safety/verify-trace.js";

function gitExec(cwd: string, args: string[]): string {
  return execFileSync("git", args, {
    cwd,
    encoding: "utf8",
    stdio: ["ignore", "pipe", "pipe"],
  }).trim();
}

describe("3-Stage FSM Orchestrator", () => {
  const tempDirs: string[] = [];

  function makeTempRepo(): { repo: string; appPath: string; dirtyContent: string } {
    const repo = fs.mkdtempSync(path.join(os.tmpdir(), "depvac-orch-test-"));
    tempDirs.push(repo);

    gitExec(repo, ["init"]);
    gitExec(repo, ["config", "user.email", "test@depvac.local"]);
    gitExec(repo, ["config", "user.name", "DepVac Test"]);

    fs.mkdirSync(path.join(repo, "src"), { recursive: true });
    const appPath = path.join(repo, "src", "app.ts");
    fs.writeFileSync(appPath, "export const ok = true;\n", "utf8");
    fs.writeFileSync(
      path.join(repo, "package.json"),
      JSON.stringify({
        name: "orch-demo",
        version: "1.0.0",
        dependencies: { lodash: "4.17.20" },
      }),
      "utf8",
    );
    fs.writeFileSync(
      path.join(repo, "package-lock.json"),
      JSON.stringify({
        name: "orch-demo",
        lockfileVersion: 3,
        packages: {
          "": { dependencies: { lodash: "4.17.20" } },
          "node_modules/lodash": {
            version: "4.17.20",
            resolved: "https://registry.npmjs.org/lodash/-/lodash-4.17.20.tgz",
            integrity: "sha512-bad41720",
          },
        },
      }),
      "utf8",
    );

    gitExec(repo, ["add", "."]);
    gitExec(repo, ["commit", "-m", "Initial commit"]);

    const dirtyContent = "export const ok = true;\n// DIRTY EDIT\n";
    fs.writeFileSync(appPath, dirtyContent, "utf8");

    return { repo, appPath, dirtyContent };
  }

  after(() => {
    for (const dir of tempDirs) {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  it("runs full 3-stage pipeline to FINALIZE_VACCINATED, preserves dirty main tree, and writes verifiable trace", async () => {
    const { repo, appPath, dirtyContent } = makeTempRepo();
    const tracesDir = fs.mkdtempSync(path.join(os.tmpdir(), "depvac-orch-traces-"));
    tempDirs.push(tracesDir);

    const mockFetch: typeof fetch = async (input, init) => {
      const url = String(input);
      if (url === "https://api.osv.dev/v1/querybatch") {
        const body = JSON.parse(String(init?.body)) as {
          queries: Array<{ version: string }>;
        };
        return new Response(
          JSON.stringify({
            results: body.queries.map((q) =>
              q.version === "4.17.20"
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
              integrity: "sha512-bad41720",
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
                  integrity: "sha512-bad41720",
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

      if (url === "https://api.openai.com/v1/chat/completions") {
        return new Response(
          JSON.stringify({
            choices: [
              {
                message: {
                  content: JSON.stringify({
                    claims: [
                      {
                        target_id: "npm:lodash@4.17.20",
                        semantic_threat_class: "SUPPLY_CHAIN_EXFIL",
                        blast_radius_scope: "RUNTIME_ENV",
                        recommended_action: "PIN_VERIFIED_SAFE",
                        evidence_quotes: ["Command Injection in lodash"],
                        rationale: "Known OSV advisory with safe patch 4.17.21.",
                      },
                    ],
                  }),
                },
              },
            ],
            usage: { prompt_tokens: 200, completion_tokens: 80, total_tokens: 280 },
          }),
          { status: 200 },
        );
      }

      throw new Error(`Unexpected URL: ${url}`);
    };

    const result = await runDepVacScan({
      workspaceRoot: repo,
      mode: "live",
      llmBaseUrl: "https://api.openai.com/v1",
      llmApiKey: "sk-depvac-test-canary-0001",
      llmModel: "gpt-4o-mini",
      preferDocker: false,
      enableKillSwitch: false,
      fetchImpl: mockFetch,
      tracesDir,
      dbPath: ":memory:",
      quietHud: true,
    });

    try {
      assert.equal(result.status, "FINALIZE_VACCINATED");
      assert.equal(result.validationTier, "node-permission");
      assert.equal(fs.readFileSync(appPath, "utf8"), dirtyContent);
      assert.deepEqual(verifyTraceFile(result.tracePath), {
        valid: true,
        entries: verifyTraceFile(result.tracePath).entries,
      });
      assert.equal(verifyTraceFile(result.tracePath).valid, true);
    } finally {
      if (result.worktreePath) {
        await cleanupWorktree(repo, result.worktreePath, result.branchName);
      }
    }
  });

  it("terminates fail-closed as SCAN_INCOMPLETE_UPSTREAM_ERROR on OSV 503 outage", async () => {
    const { repo } = makeTempRepo();
    const tracesDir = fs.mkdtempSync(path.join(os.tmpdir(), "depvac-orch-503-"));
    tempDirs.push(tracesDir);

    const result = await runDepVacScan({
      workspaceRoot: repo,
      mode: "live",
      llmBaseUrl: "https://api.openai.com/v1",
      llmApiKey: "sk-depvac-test-canary-0001",
      llmModel: "gpt-4o-mini",
      preferDocker: false,
      enableKillSwitch: false,
      fetchImpl: async () => new Response("Unavailable", { status: 503 }),
      tracesDir,
      dbPath: ":memory:",
      quietHud: true,
    });

    assert.equal(result.status, "SCAN_INCOMPLETE_UPSTREAM_ERROR");
    assert.ok(result.bundle.upstream_errors.length > 0);
    assert.equal(verifyTraceFile(result.tracePath).valid, true);
  });
});

