import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { after, describe, it } from "node:test";
import {
  DEPVAC_LIMITS,
  EvidenceBundleSchema,
  ForensicsClaimSchema,
  PatchProposalSchema,
  PolicyDecisionSchema,
  RunStatusSchema,
  TraceEntrySchema,
  parseDepVacConfig,
} from "../src/core/contracts.js";
import { DepVacDatabase, stripNulBytes } from "../src/core/db.js";

describe("DepVac Core Contracts (Zod v4)", () => {
  it("accepts valid strict ForensicsClaimSchema and rejects extra keys or invalid enums", () => {
    const valid = ForensicsClaimSchema.safeParse({
      target_id: "npm:evil-pkg@1.0.0",
      semantic_threat_class: "SUPPLY_CHAIN_EXFIL",
      blast_radius_scope: "INSTALL_TIME_SECRETS",
      recommended_action: "PIN_VERIFIED_SAFE",
      evidence_quotes: ["process.env.AWS_SECRET_ACCESS_KEY"],
      rationale: "Postinstall script reads environment credentials.",
    });
    assert.equal(valid.success, true);

    const extraKey = ForensicsClaimSchema.safeParse({
      target_id: "npm:evil-pkg@1.0.0",
      semantic_threat_class: "BENIGN_OR_UNRELATED",
      blast_radius_scope: "NONE",
      recommended_action: "NONE",
      evidence_quotes: [],
      rationale: "Benign",
      injected_tool_call: "git push",
    });
    assert.equal(extraKey.success, false);

    const badEnum = ForensicsClaimSchema.safeParse({
      target_id: "",
      semantic_threat_class: "INVALID_THREAT",
      blast_radius_scope: "NONE",
      recommended_action: "NONE",
      evidence_quotes: ["ok"],
      rationale: "Bad enum",
    });
    assert.equal(badEnum.success, false);

    const tooManyQuotes = ForensicsClaimSchema.safeParse({
      target_id: "npm:pkg@1.0.0",
      semantic_threat_class: "PROMPT_INJECTION",
      blast_radius_scope: "AI_AGENT_CONTEXT",
      recommended_action: "REVIEW_REQUIRED",
      evidence_quotes: ["1", "2", "3", "4", "5", "6"],
      rationale: "Too many quotes",
    });
    assert.equal(tooManyQuotes.success, false);
  });

  it("validates RunStatus, EvidenceBundle, PatchProposal, PolicyDecision, and TraceEntry schemas", () => {
    assert.equal(RunStatusSchema.parse("INGEST_TRIGGER"), "INGEST_TRIGGER");
    assert.equal(
      RunStatusSchema.parse("SCAN_INCOMPLETE_UPSTREAM_ERROR"),
      "SCAN_INCOMPLETE_UPSTREAM_ERROR",
    );

    const bundle = EvidenceBundleSchema.parse({
      run_id: "run-001",
      workspace_root: "/tmp/repo",
      created_at: "2026-11-28T02:30:00.000Z",
      known_entity_ids: ["npm:lodash@4.17.20"],
      findings: [
        {
          id: "npm:lodash@4.17.20",
          ecosystem: "npm",
          source: "osv",
          severity: "HIGH",
          code: "OSV_VULN",
          summary: "Prototype pollution",
          evidence: { advisory: "GHSA-35jh-r3h4-6jhm", cvss: 7.4, direct: true },
          deterministic_block: true,
        },
      ],
      upstream_errors: [],
    });
    assert.equal(bundle.findings.length, 1);

    const proposal = PatchProposalSchema.parse({
      proposal_id: "prop-1",
      run_id: "run-001",
      action: "PIN_VERIFIED_VERSION",
      target_path: "package-lock.json",
      from_version: "4.17.20",
      to_version: "4.17.21",
      integrity_sri:
        "sha512-v2kDEe57lecTulaDIuNTPy3Ry4gLGJ6Z1O3vE1krgXZNrsQ+LFTGHVxVjcXPs17LhbZVGedAJv8XZ1tvj5FvSg==",
      tarball_url: "https://registry.npmjs.org/lodash/-/lodash-4.17.21.tgz",
      rationale: "Verified clean same-major release",
    });

    const decision = PolicyDecisionSchema.parse({
      decision: "ALLOW_LOCAL_REMEDIATION",
      effective_severity: "HIGH",
      veto_applied: true,
      reason_codes: ["DETERMINISTIC_VETO_PRESERVED"],
      approved_proposals: [proposal],
      denied_actions: [{ action: "GIT_PUSH", reason: "DENY_REQUIRE_HUMAN" }],
    });
    assert.equal(decision.approved_proposals.length, 1);

    const trace = TraceEntrySchema.parse({
      seq: 0,
      timestamp: "2026-11-28T02:30:00.000Z",
      run_id: "run-001",
      stage: "INGEST_TRIGGER",
      event: "RUN_STARTED",
      payload: { mode: "live" },
      prev_hash: "GENESIS",
      entry_hash: "a".repeat(64),
    });
    assert.equal(trace.prev_hash, "GENESIS");
  });

  it("parses DepVacConfig fail-closed on missing live key or over-budget caps", () => {
    const ollamaCfg = parseDepVacConfig({
      DEPVAC_LLM_MODE: "ollama",
      DEPVAC_LLM_BASE_URL: "",
      DEPVAC_LLM_API_KEY: "",
    });
    assert.equal(ollamaCfg.DEPVAC_LLM_MODE, "ollama");
    assert.equal(ollamaCfg.DEPVAC_MAX_COST_USD, DEPVAC_LIMITS.MAX_COST_USD);

    const liveCfg = parseDepVacConfig({
      DEPVAC_LLM_MODE: "live",
      DEPVAC_LLM_BASE_URL: "https://api.openai.com/v1",
      DEPVAC_LLM_API_KEY: "sk-depvac-test-canary-0001",
    });
    assert.equal(liveCfg.DEPVAC_LLM_MODE, "live");

    assert.throws(() =>
      parseDepVacConfig({
        DEPVAC_LLM_MODE: "live",
        DEPVAC_LLM_API_KEY: "",
      }),
    );

    assert.throws(() =>
      parseDepVacConfig({
        DEPVAC_LLM_MODE: "ollama",
        DEPVAC_MAX_COST_USD: "1.00",
      }),
    );
  });
});

describe("DepVacDatabase (node:sqlite WAL, NUL hygiene & TTL cache)", () => {
  const tempDirs: string[] = [];

  after(() => {
    for (const dir of tempDirs) {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  it("initializes WAL mode and busy_timeout=3000 on :memory: and temp file", () => {
    const memDb = new DepVacDatabase(":memory:");
    try {
      const pragmas = memDb.getPragmas();
      assert.equal(pragmas.busyTimeout, DEPVAC_LIMITS.SQLITE_BUSY_TIMEOUT_MS);
    } finally {
      memDb.close();
    }

    const dir = fs.mkdtempSync(path.join(os.tmpdir(), "depvac-db-test-"));
    tempDirs.push(dir);
    const db = new DepVacDatabase(path.join(dir, "state.sqlite"));
    try {
      const pragmas = db.getPragmas();
      assert.equal(pragmas.journalMode.toLowerCase(), "wal");
      assert.equal(pragmas.busyTimeout, DEPVAC_LIMITS.SQLITE_BUSY_TIMEOUT_MS);
    } finally {
      db.close();
    }
  });

  it("scrubs NUL bytes centrally across all tables and enforces 15-min OSV / 60-min npm cache TTLs", () => {
    const db = new DepVacDatabase(":memory:");
    try {
      assert.equal(stripNulBytes("hello\0world"), "helloworld");

      db.createRun({
        runId: "run\0-1",
        workspaceRoot: "/tmp/hello\0world",
      });
      db.recordRunUsage("run-1", 420, 0.0012);
      db.updateRunStatus("run-1", "FINALIZE_CLEAN", { note: "ok\0done" });

      const run = db.getRun("run-1");
      assert.ok(run);
      assert.equal(run.workspace_root, "/tmp/helloworld");
      assert.equal(run.status, "FINALIZE_CLEAN");
      assert.equal(run.total_tokens, 420);
      assert.equal(run.total_cost_usd, 0.0012);
      assert.equal(run.summary_json, '{"note":"okdone"}');

      db.insertFinding({
        runId: "run-1",
        entityId: "hello\0world",
        source: "ai-rules",
        severity: "HIGH",
        code: "CONCEALMENT\0_DETECTED",
        payload: { raw: "bad\0bytes" },
      });
      const findings = db.listFindings("run-1");
      assert.equal(findings.length, 1);
      assert.equal(findings[0]?.entity_id, "helloworld");
      assert.equal(findings[0]?.code, "CONCEALMENT_DETECTED");
      assert.equal(findings[0]?.payload_json, '{"raw":"badbytes"}');

      db.insertAuditEvent({
        runId: "run-1",
        seq: 0,
        stage: "INGEST_TRIGGER",
        event: "TEST\0_EVENT",
        payload: { msg: "hi\0there" },
        prevHash: "GENESIS",
        entryHash: "b".repeat(64),
      });
      const events = db.listAuditEvents("run-1");
      assert.equal(events.length, 1);
      assert.equal(events[0]?.event, "TEST_EVENT");
      assert.equal(events[0]?.payload_json, '{"msg":"hithere"}');

      const t0 = 1_700_000_000_000;
      db.setCache("osv:GHSA-1\0", "osv", { id: "GHSA-1", text: "a\0b" }, undefined, t0);
      assert.deepEqual(db.getCache("osv:GHSA-1", t0 + 900_000), {
        id: "GHSA-1",
        text: "ab",
      });
      assert.equal(db.getCache("osv:GHSA-1", t0 + 900_001), null);

      db.setCache("npm:lodash@4.17.21", "npm", { version: "4.17.21" }, undefined, t0);
      assert.deepEqual(db.getCache("npm:lodash@4.17.21", t0 + 3_600_000), {
        version: "4.17.21",
      });
      assert.equal(db.getCache("npm:lodash@4.17.21", t0 + 3_600_001), null);
    } finally {
      db.close();
    }
  });
});
