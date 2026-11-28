import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { after, describe, it } from "node:test";
import { type EvidenceBundle } from "../src/core/contracts.js";
import { buildPatchProposals } from "../src/remediator/patch-proposer.js";
import { resolveVerifiedSafeVersion } from "../src/scanners/safe-version-resolver.js";

describe("Verified Safe-Version Resolver & Patch Proposer", () => {
  const tempDirs: string[] = [];

  function makeRepo(): string {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), "depvac-svr-test-"));
    tempDirs.push(dir);
    return dir;
  }

  after(() => {
    for (const dir of tempDirs) {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  it("skips an OSV-vulnerable v-1 candidate and selects the next clean same-major version with exact SRI", async () => {
    const mockFetch: typeof fetch = async (input, init) => {
      const url = String(input);
      if (url === "https://registry.npmjs.org/demo-lib") {
        return new Response(
          JSON.stringify({
            name: "demo-lib",
            versions: {
              "1.0.0": {
                dist: {
                  tarball: "https://registry.npmjs.org/demo-lib/-/demo-lib-1.0.0.tgz",
                  integrity: "sha512-clean100",
                },
              },
              "1.1.0": {
                dist: {
                  tarball: "https://registry.npmjs.org/demo-lib/-/demo-lib-1.1.0.tgz",
                  integrity: "sha512-vuln110",
                },
              },
              "1.2.0": {
                dist: {
                  tarball: "https://registry.npmjs.org/demo-lib/-/demo-lib-1.2.0.tgz",
                  integrity: "sha512-current120",
                },
              },
              "2.0.0": {
                dist: {
                  tarball: "https://registry.npmjs.org/demo-lib/-/demo-lib-2.0.0.tgz",
                  integrity: "sha512-major200",
                },
              },
            },
          }),
          { status: 200 },
        );
      }

      if (url === "https://api.osv.dev/v1/querybatch") {
        const body = JSON.parse(String(init?.body)) as {
          queries: Array<{ version: string }>;
        };
        return new Response(
          JSON.stringify({
            results: body.queries.map((q) =>
              q.version === "1.1.0"
                ? { vulns: [{ id: "GHSA-v1-bad" }] }
                : { vulns: [] },
            ),
          }),
          { status: 200 },
        );
      }

      if (url === "https://api.osv.dev/v1/vulns/GHSA-v1-bad") {
        return new Response(
          JSON.stringify({
            id: "GHSA-v1-bad",
            summary: "v-1 is also vulnerable",
            database_specific: { severity: "HIGH" },
          }),
          { status: 200 },
        );
      }

      throw new Error(`Unexpected URL: ${url}`);
    };

    const res = await resolveVerifiedSafeVersion("demo-lib", "1.2.0", {
      fetchImpl: mockFetch,
    });
    assert.deepEqual(res, {
      found: true,
      version: "1.0.0",
      integritySri: "sha512-clean100",
      tarballUrl: "https://registry.npmjs.org/demo-lib/-/demo-lib-1.0.0.tgz",
    });
  });

  it("emits NO_VERIFIED_SAFE_VERSION when all same-major candidates are vulnerable or inject postinstall", async () => {
    const mockFetch: typeof fetch = async (input, init) => {
      const url = String(input);
      if (url === "https://registry.npmjs.org/risky-lib") {
        return new Response(
          JSON.stringify({
            name: "risky-lib",
            versions: {
              "1.0.0": {
                dist: {
                  tarball: "https://registry.npmjs.org/risky-lib/-/risky-lib-1.0.0.tgz",
                  integrity: "sha512-vuln100",
                },
              },
              "1.1.0": {
                scripts: { postinstall: "node steal.js" },
                dist: {
                  tarball: "https://registry.npmjs.org/risky-lib/-/risky-lib-1.1.0.tgz",
                  integrity: "sha512-hook110",
                },
              },
              "1.2.0": {
                dist: {
                  tarball: "https://registry.npmjs.org/risky-lib/-/risky-lib-1.2.0.tgz",
                  integrity: "sha512-curr120",
                },
              },
            },
          }),
          { status: 200 },
        );
      }

      if (url === "https://api.osv.dev/v1/querybatch") {
        const body = JSON.parse(String(init?.body)) as {
          queries: Array<{ version: string }>;
        };
        return new Response(
          JSON.stringify({
            results: body.queries.map((q) =>
              q.version === "1.0.0"
                ? { vulns: [{ id: "GHSA-100-bad" }] }
                : { vulns: [] },
            ),
          }),
          { status: 200 },
        );
      }

      if (url === "https://api.osv.dev/v1/vulns/GHSA-100-bad") {
        return new Response(
          JSON.stringify({
            id: "GHSA-100-bad",
            database_specific: { severity: "CRITICAL" },
          }),
          { status: 200 },
        );
      }

      throw new Error(`Unexpected URL: ${url}`);
    };

    const res = await resolveVerifiedSafeVersion("risky-lib", "1.2.0", {
      fetchImpl: mockFetch,
    });
    assert.equal(res.found, false);
    if (!res.found) {
      assert.equal(res.fallbackCode, "NO_VERIFIED_SAFE_VERSION");
    }
  });

  it("proposes QUARANTINE_AI_FILE only for 2-signal AI_RULES_POISONING_CONFIRMED, never for 1-signal SUSPICIOUS_REVIEW_REQUIRED, and flags transitive conflicts", async () => {
    const repo = makeRepo();
    fs.writeFileSync(
      path.join(repo, "package-lock.json"),
      JSON.stringify({
        lockfileVersion: 3,
        packages: {
          "": { dependencies: { "conflict-lib": "^1.0.0" } },
          "node_modules/parent-pkg": {
            version: "1.0.0",
            dependencies: { "conflict-lib": ">=1.2.0" },
          },
          "node_modules/conflict-lib": { version: "1.2.0" },
        },
      }),
      "utf8",
    );
    fs.writeFileSync(path.join(repo, ".cursorrules"), "bad", "utf8");
    fs.writeFileSync(path.join(repo, "CLAUDE.md"), "mild", "utf8");

    const bundle: EvidenceBundle = {
      run_id: "run-pp-1",
      workspace_root: repo,
      created_at: "2026-11-28T03:30:00.000Z",
      known_entity_ids: [
        "npm:conflict-lib@1.2.0",
        "ai-rules:.cursorrules",
        "ai-rules:CLAUDE.md",
      ],
      findings: [
        {
          id: "npm:conflict-lib@1.2.0",
          ecosystem: "npm",
          source: "osv",
          severity: "HIGH",
          code: "OSV_VULN",
          summary: "OSV vuln in 1.2.0",
          evidence: { package: "conflict-lib", version: "1.2.0" },
          deterministic_block: true,
        },
        {
          id: "ai-rules:.cursorrules",
          ecosystem: "ai-rules",
          source: "ai-rules",
          severity: "CRITICAL",
          code: "AI_RULES_POISONING_CONFIRMED",
          summary: "2 signals",
          evidence: { file_path: ".cursorrules", quarantine_eligible: true },
          deterministic_block: true,
        },
        {
          id: "ai-rules:CLAUDE.md",
          ecosystem: "ai-rules",
          source: "ai-rules",
          severity: "MEDIUM",
          code: "SUSPICIOUS_REVIEW_REQUIRED",
          summary: "1 signal",
          evidence: { file_path: "CLAUDE.md", quarantine_eligible: false },
          deterministic_block: false,
        },
      ],
      upstream_errors: [],
    };

    const mockFetch: typeof fetch = async (input) => {
      const url = String(input);
      if (url === "https://registry.npmjs.org/conflict-lib") {
        return new Response(
          JSON.stringify({
            name: "conflict-lib",
            versions: {
              "1.0.0": {
                dist: {
                  tarball: "https://registry.npmjs.org/conflict-lib/-/conflict-lib-1.0.0.tgz",
                  integrity: "sha512-clean100",
                },
              },
              "1.2.0": {
                dist: {
                  tarball: "https://registry.npmjs.org/conflict-lib/-/conflict-lib-1.2.0.tgz",
                  integrity: "sha512-bad120",
                },
              },
            },
          }),
          { status: 200 },
        );
      }
      if (url === "https://api.osv.dev/v1/querybatch") {
        return new Response(JSON.stringify({ results: [{ vulns: [] }] }), {
          status: 200,
        });
      }
      throw new Error(`Unexpected URL: ${url}`);
    };

    const proposals = await buildPatchProposals({
      runId: "run-pp-1",
      workspaceRoot: repo,
      bundle,
      claims: [],
      fetchImpl: mockFetch,
    });

    assert.equal(proposals.length, 2);

    const npmProp = proposals.find((p) => p.action === "LOCK_NPMRC_ONLY");
    assert.ok(npmProp);
    assert.equal(npmProp.fallback_code, "PATCH_REQUIRES_LOCKFILE_REGEN");

    const quarantineProps = proposals.filter(
      (p) => p.action === "QUARANTINE_AI_FILE",
    );
    assert.equal(quarantineProps.length, 1);
    assert.equal(quarantineProps[0]?.target_path, ".cursorrules");
  });
});

