import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { after, describe, it } from "node:test";
import { DepVacDatabase } from "../src/core/db.js";
import {
  AuditTrail,
  canonicalizeJson,
  containsPotentialSecret,
  redactSecrets,
} from "../src/safety/audit-trail.js";
import { verifyTraceFile } from "../src/safety/verify-trace.js";

const CANARY_OPENAI = "sk-test-1234567890abcdef";
const CANARY_PROJ = "sk-proj-abc1234567890xyz";
const CANARY_ANTHROPIC = "sk-ant-depvac-test-canary-9999";
const CANARY_GEMINI = "AIzaSyDepVacTestCanary00000000000000";
const CANARY_GHP = "ghp_test1234567890abcdef";
const CANARY_GH_PAT = "github_pat_11DEPVAC00000000000000_testCanary";
const CANARY_AWS = "AKIAIOSFODNN7EXAMPLE";
const CANARY_BEARER = "Bearer secret.jwt.token";

describe("Recursive Secret Redactor & Canonical JSON", () => {
  it("matches exact few-shot redaction examples", () => {
    const example1 = redactSecrets({
      auth: "Bearer eyJhbGciOi.payload.sig",
      nested: { msg: `key ${CANARY_PROJ}` },
    });
    assert.deepEqual(example1, {
      auth: "[REDACTED]",
      nested: { msg: "key [REDACTED]" },
    });

    const example2 = redactSecrets("GITHUB_TOKEN=ghp_1234567890abcdef123456");
    assert.equal(example2, "GITHUB_TOKEN=[REDACTED]");
  });

  it("scrubs provider keys, Bearer tokens, .env assignments, sensitive keys, and nested Error.cause", () => {
    const rootCause = new Error(
      `Failed with ${CANARY_GHP} and API_KEY=${CANARY_OPENAI}`,
    );
    const outerError = new Error(`Request failed: ${CANARY_BEARER}`, {
      cause: rootCause,
    });

    const scrubbed = redactSecrets({
      token: "sensitive-object-token",
      authorization: "Basic dXNlcjpwYXNz",
      cookie: "session=secret-cookie-value",
      list: [
        CANARY_OPENAI,
        CANARY_ANTHROPIC,
        CANARY_GEMINI,
        CANARY_GHP,
        CANARY_GH_PAT,
        CANARY_AWS,
        CANARY_BEARER,
      ],
      envText: `OPENAI_API_KEY=${CANARY_OPENAI}\nNODE_ENV=test`,
      error: outerError,
      nullStr: "abc\0def",
    });

    const serialized = JSON.stringify(scrubbed);
    for (const secret of [
      CANARY_OPENAI,
      CANARY_ANTHROPIC,
      CANARY_GEMINI,
      CANARY_GHP,
      CANARY_GH_PAT,
      CANARY_AWS,
      "secret.jwt.token",
      "sensitive-object-token",
      "Basic dXNlcjpwYXNz",
      "session=secret-cookie-value",
    ]) {
      assert.equal(
        serialized.includes(secret),
        false,
        `Secret leaked in redacted output: ${secret}`,
      );
    }

    assert.equal(scrubbed.nullStr, "abcdef");
    assert.equal(containsPotentialSecret(serialized), false);
    assert.ok(serialized.includes("NODE_ENV=test"));
  });

  it("produces deterministic canonical JSON regardless of key insertion order", () => {
    const a = canonicalizeJson({ z: 1, a: { d: 4, b: 2 } });
    const b = canonicalizeJson({ a: { b: 2, d: 4 }, z: 1 });
    assert.equal(a, b);
    assert.equal(a, '{"a":{"b":2,"d":4},"z":1}');
  });
});

describe("Tamper-Evident AuditTrail & verify-trace", () => {
  const tempDirs: string[] = [];

  after(() => {
    for (const dir of tempDirs) {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  it("writes secret-free SHA-256 hash-chained JSONL + SQLite rows and fails on 1-byte tamper, deletion, or reorder", () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), "depvac-audit-test-"));
    tempDirs.push(dir);
    const tracesDir = path.join(dir, "traces");
    const db = new DepVacDatabase(path.join(dir, "audit.sqlite"));

    try {
      db.createRun({
        runId: "run-001",
        workspaceRoot: "/tmp/repo",
      });

      const trail = new AuditTrail({
        runId: "run-001",
        tracesDir,
        db,
      });

      const rootErr = new Error(`Cause key ${CANARY_AWS}`);
      const nestedErr = new Error(`Auth ${CANARY_BEARER}`, { cause: rootErr });

      trail.append("INGEST_TRIGGER", "RUN_STARTED", {
        mode: "live",
        apiKey: CANARY_OPENAI,
      });
      trail.append("DETECT_DETERMINISTIC", "OSV_QUERIED", {
        count: 10,
        token: CANARY_GHP,
      });
      trail.append("SCOPE_QLLM", "QLLM_ERROR", {
        error: nestedErr,
      });
      trail.append("FINALIZE_CLEAN", "RUN_COMPLETED", {
        clean: true,
      });

      const raw = fs.readFileSync(trail.filePath, "utf8");
      for (const secret of [
        CANARY_OPENAI,
        CANARY_GHP,
        CANARY_AWS,
        "secret.jwt.token",
      ]) {
        assert.equal(raw.includes(secret), false);
      }

      const dbEvents = db.listAuditEvents("run-001");
      assert.equal(dbEvents.length, 4);
      for (const row of dbEvents) {
        assert.equal(row.payload_json.includes(CANARY_OPENAI), false);
        assert.equal(row.payload_json.includes(CANARY_GHP), false);
        assert.equal(row.payload_json.includes(CANARY_AWS), false);
        assert.equal(row.payload_json.includes("secret.jwt.token"), false);
      }

      // Intact trace passes
      const intact = verifyTraceFile(trail.filePath);
      assert.deepEqual(intact, { valid: true, entries: 4 });

      // CLI passes on intact trace
      const cliPass = spawnSync(
        process.execPath,
        ["--import", "tsx", "src/safety/verify-trace.ts", trail.filePath],
        { cwd: process.cwd(), encoding: "utf8" },
      );
      assert.equal(cliPass.status, 0, cliPass.stderr);

      const lines = raw.trimEnd().split("\n");
      assert.equal(lines.length, 4);

      // 1. Mutate 1 single byte in line 2
      const tamperedPath = path.join(tracesDir, "tampered-1byte.jsonl");
      const mutatedLine2 = lines[1]!.replace('"count":10', '"count":11');
      assert.notEqual(mutatedLine2, lines[1]);
      fs.writeFileSync(
        tamperedPath,
        `${[lines[0], mutatedLine2, lines[2], lines[3]].join("\n")}\n`,
        "utf8",
      );
      const tamperedRes = verifyTraceFile(tamperedPath);
      assert.equal(tamperedRes.valid, false);
      assert.ok(tamperedRes.error?.includes("line 2"));

      // CLI fails on tampered trace
      const cliFail = spawnSync(
        process.execPath,
        ["--import", "tsx", "src/safety/verify-trace.ts", tamperedPath],
        { cwd: process.cwd(), encoding: "utf8" },
      );
      assert.notEqual(cliFail.status, 0);

      // 2. Deleting a line fails verification
      const deletedPath = path.join(tracesDir, "deleted-line.jsonl");
      fs.writeFileSync(
        deletedPath,
        `${[lines[0], lines[2], lines[3]].join("\n")}\n`,
        "utf8",
      );
      const deletedRes = verifyTraceFile(deletedPath);
      assert.equal(deletedRes.valid, false);
      assert.ok(deletedRes.error);

      // 3. Reordering two lines fails verification
      const reorderedPath = path.join(tracesDir, "reordered.jsonl");
      fs.writeFileSync(
        reorderedPath,
        `${[lines[0], lines[2], lines[1], lines[3]].join("\n")}\n`,
        "utf8",
      );
      const reorderedRes = verifyTraceFile(reorderedPath);
      assert.equal(reorderedRes.valid, false);
      assert.ok(reorderedRes.error);
    } finally {
      db.close();
    }
  });
});
