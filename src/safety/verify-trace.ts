import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { type PrevHash, TraceEntrySchema } from "../core/contracts.js";
import { computeTraceEntryHash } from "./audit-trail.js";

export interface TraceVerificationResult {
  valid: boolean;
  entries: number;
  error?: string;
}

export interface BatchVerificationResult {
  valid: boolean;
  results: Array<TraceVerificationResult & { filePath: string }>;
}

function hashesEqual(a: string, b: string): boolean {
  if (a.length !== b.length) {
    return false;
  }
  return crypto.timingSafeEqual(Buffer.from(a, "utf8"), Buffer.from(b, "utf8"));
}

/**
 * Cryptographically verifies a single SHA-256 hash-chained JSONL trace file.
 */
export function verifyTraceFile(filePath: string): TraceVerificationResult {
  const resolved = path.resolve(filePath);
  if (!fs.existsSync(resolved)) {
    return {
      valid: false,
      entries: 0,
      error: `Trace file not found: ${resolved}`,
    };
  }

  const stat = fs.statSync(resolved);
  if (!stat.isFile()) {
    return {
      valid: false,
      entries: 0,
      error: `Target is not a file: ${resolved}`,
    };
  }

  const raw = fs.readFileSync(resolved, "utf8");
  const lines = raw.split(/\r?\n/);
  while (lines.length > 0 && lines[lines.length - 1] === "") {
    lines.pop();
  }

  if (lines.length === 0) {
    return {
      valid: false,
      entries: 0,
      error: "Trace file is empty",
    };
  }

  let expectedPrevHash: PrevHash = "GENESIS";

  for (let idx = 0; idx < lines.length; idx += 1) {
    const lineNumber = idx + 1;
    const line = lines[idx];
    if (!line || line.trim().length === 0) {
      return {
        valid: false,
        entries: idx,
        error: `Unexpected blank line at line ${lineNumber}`,
      };
    }

    let parsedJson: unknown;
    try {
      parsedJson = JSON.parse(line);
    } catch (err) {
      return {
        valid: false,
        entries: idx,
        error: `Invalid JSON at line ${lineNumber}: ${err instanceof Error ? err.message : String(err)}`,
      };
    }

    const parsed = TraceEntrySchema.safeParse(parsedJson);
    if (!parsed.success) {
      return {
        valid: false,
        entries: idx,
        error: `Schema validation failed at line ${lineNumber}: ${parsed.error.issues[0]?.message ?? "invalid trace entry"}`,
      };
    }

    const entry = parsed.data;
    if (entry.seq !== idx) {
      return {
        valid: false,
        entries: idx,
        error: `Sequence discontinuity at line ${lineNumber}: expected seq ${idx}, got ${entry.seq}`,
      };
    }

    if (!hashesEqual(entry.prev_hash, expectedPrevHash)) {
      return {
        valid: false,
        entries: idx,
        error: `Hash chain mismatch at line ${lineNumber}: expected prev_hash ${expectedPrevHash}, got ${entry.prev_hash}`,
      };
    }

    const expectedEntryHash = computeTraceEntryHash(entry.prev_hash, {
      seq: entry.seq,
      timestamp: entry.timestamp,
      run_id: entry.run_id,
      stage: entry.stage,
      event: entry.event,
      payload: entry.payload,
      prev_hash: entry.prev_hash,
    });

    if (!hashesEqual(entry.entry_hash, expectedEntryHash)) {
      return {
        valid: false,
        entries: idx,
        error: `Tampering detected at line ${lineNumber}: entry_hash mismatch`,
      };
    }

    expectedPrevHash = entry.entry_hash;
  }

  return {
    valid: true,
    entries: lines.length,
  };
}

function collectJsonlFiles(dirPath: string): string[] {
  const files: string[] = [];
  const entries = fs.readdirSync(dirPath, { withFileTypes: true });
  for (const entry of entries.sort((a, b) => a.name.localeCompare(b.name))) {
    const fullPath = path.join(dirPath, entry.name);
    if (entry.isDirectory()) {
      files.push(...collectJsonlFiles(fullPath));
    } else if (entry.isFile() && entry.name.endsWith(".jsonl")) {
      files.push(fullPath);
    }
  }
  return files;
}

/**
 * Recursively verifies all `*.jsonl` trace files inside `dirPath`.
 */
export function verifyTracesDirectory(dirPath: string): BatchVerificationResult {
  const resolved = path.resolve(dirPath);
  if (!fs.existsSync(resolved)) {
    return { valid: true, results: [] };
  }
  const files = collectJsonlFiles(resolved);
  const results = files.map((filePath) => ({
    filePath,
    ...verifyTraceFile(filePath),
  }));
  return {
    valid: results.every((r) => r.valid),
    results,
  };
}

function runCli(argv: string[]): number {
  const targetArg = argv[0];
  const resolved = path.resolve(targetArg ?? "traces");

  if (!fs.existsSync(resolved)) {
    if (!targetArg) {
      console.log(`No traces directory found at ${resolved}; 0 files verified.`);
      return 0;
    }
    console.error(`FAIL: Missing trace path: ${resolved}`);
    return 1;
  }

  const stat = fs.statSync(resolved);
  if (stat.isDirectory()) {
    const batch = verifyTracesDirectory(resolved);
    if (batch.results.length === 0) {
      if (targetArg) {
        console.error(`FAIL: No .jsonl trace files found in ${resolved}`);
        return 1;
      }
      console.log(`No .jsonl trace files found in ${resolved}; 0 files verified.`);
      return 0;
    }
    for (const res of batch.results) {
      if (res.valid) {
        console.log(`PASS: ${res.filePath} (${res.entries} entries)`);
      } else {
        console.error(`FAIL: ${res.filePath} — ${res.error}`);
      }
    }
    return batch.valid ? 0 : 1;
  }

  const single = verifyTraceFile(resolved);
  if (single.valid) {
    console.log(`PASS: ${resolved} (${single.entries} entries)`);
    return 0;
  }
  console.error(`FAIL: ${resolved} — ${single.error}`);
  return 1;
}

const isMain =
  process.argv[1] !== undefined &&
  path.resolve(process.argv[1]) === path.resolve(fileURLToPath(import.meta.url));

if (isMain) {
  process.exitCode = runCli(process.argv.slice(2));
}
