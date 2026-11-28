import fs from "node:fs";
import path from "node:path";
import { DatabaseSync, type SQLInputValue } from "node:sqlite";
import {
  DEPVAC_LIMITS,
  type FindingSource,
  type RunStatus,
  type Severity,
} from "./contracts.js";

/**
 * Strips embedded `\0` NUL bytes centrally before binding any TEXT parameter to
 * SQLite so malformed Trap Pack payloads cannot truncate or corrupt columns.
 */
export function stripNulBytes(value: string): string {
  return value.includes("\0") ? value.replaceAll("\0", "") : value;
}

function scrubValueForJson(
  value: unknown,
  ancestors = new WeakSet<object>(),
): unknown {
  if (typeof value === "string") {
    return stripNulBytes(value);
  }
  if (value === null || typeof value !== "object") {
    return value;
  }
  if (ancestors.has(value)) {
    return "[Circular]";
  }
  ancestors.add(value);
  try {
    if (Array.isArray(value)) {
      return value.map((item) => scrubValueForJson(item, ancestors));
    }
    const out: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(value)) {
      if (v !== undefined) {
        out[stripNulBytes(k)] = scrubValueForJson(v, ancestors);
      }
    }
    return out;
  } finally {
    ancestors.delete(value);
  }
}

function serializeScrubbedJson(value: unknown): string {
  const serialized = JSON.stringify(scrubValueForJson(value ?? {}));
  return stripNulBytes(serialized);
}

function scrubNullableText(value: string | null | undefined): string | null {
  if (value === null || value === undefined) {
    return null;
  }
  return stripNulBytes(value);
}

export interface CreateRunInput {
  runId: string;
  workspaceRoot: string;
  status?: RunStatus;
  startedAt?: string;
}

export interface RunRecord {
  run_id: string;
  workspace_root: string;
  status: string;
  started_at: string;
  updated_at: string;
  total_tokens: number;
  total_cost_usd: number;
  summary_json: string | null;
}

export interface InsertFindingInput {
  runId: string;
  entityId: string;
  source: FindingSource;
  severity: Severity;
  code: string;
  payload: unknown;
  createdAt?: string;
}

export interface FindingRecord {
  id: number;
  run_id: string;
  entity_id: string;
  source: string;
  severity: string;
  code: string;
  payload_json: string;
  created_at: string;
}

export type CacheNamespace = "osv" | "npm";

export interface InsertAuditEventInput {
  runId: string;
  seq: number;
  stage: RunStatus;
  event: string;
  payload: unknown;
  prevHash: string;
  entryHash: string;
  createdAt?: string;
}

export interface AuditEventRecord {
  id: number;
  run_id: string;
  seq: number;
  stage: string;
  event: string;
  payload_json: string;
  prev_hash: string;
  entry_hash: string;
  created_at: string;
}

const DEFAULT_CACHE_TTL_MS: Record<CacheNamespace, number> = {
  osv: DEPVAC_LIMITS.OSV_CACHE_TTL_MS,
  npm: DEPVAC_LIMITS.NPM_CACHE_TTL_MS,
};

const SCHEMA_SQL = `
CREATE TABLE IF NOT EXISTS runs (
  run_id TEXT PRIMARY KEY,
  workspace_root TEXT NOT NULL,
  status TEXT NOT NULL,
  started_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  total_tokens INTEGER NOT NULL DEFAULT 0,
  total_cost_usd REAL NOT NULL DEFAULT 0,
  summary_json TEXT
);

CREATE TABLE IF NOT EXISTS findings (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  run_id TEXT NOT NULL,
  entity_id TEXT NOT NULL,
  source TEXT NOT NULL,
  severity TEXT NOT NULL,
  code TEXT NOT NULL,
  payload_json TEXT NOT NULL,
  created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_findings_run_id ON findings(run_id);

CREATE TABLE IF NOT EXISTS api_cache (
  cache_key TEXT PRIMARY KEY,
  namespace TEXT NOT NULL,
  payload_json TEXT NOT NULL,
  fetched_at_ms INTEGER NOT NULL,
  ttl_ms INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS audit_events (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  run_id TEXT NOT NULL,
  seq INTEGER NOT NULL,
  stage TEXT NOT NULL,
  event TEXT NOT NULL,
  payload_json TEXT NOT NULL,
  prev_hash TEXT NOT NULL,
  entry_hash TEXT NOT NULL,
  created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_audit_events_run_id ON audit_events(run_id);
`;

/**
 * Native `node:sqlite` WAL ledger for DepVac runs, findings, API TTL cache,
 * and mirrored audit events.
 */
export class DepVacDatabase {
  private readonly db: DatabaseSync;
  private closed = false;

  constructor(dbPath: string) {
    if (dbPath !== ":memory:") {
      fs.mkdirSync(path.dirname(path.resolve(dbPath)), { recursive: true });
    }

    this.db = new DatabaseSync(dbPath, {
      timeout: DEPVAC_LIMITS.SQLITE_BUSY_TIMEOUT_MS,
      defensive: true,
    });

    this.db.exec(`
      PRAGMA journal_mode = WAL;
      PRAGMA synchronous = NORMAL;
      PRAGMA busy_timeout = ${DEPVAC_LIMITS.SQLITE_BUSY_TIMEOUT_MS};
    `);
    this.db.exec(SCHEMA_SQL);
  }

  private assertOpen(): void {
    if (this.closed) {
      throw new Error("DepVacDatabase handle is already closed");
    }
  }

  private run(sql: string, ...params: SQLInputValue[]): number {
    this.assertOpen();
    const res = this.db.prepare(sql).run(...params);
    return Number(res.lastInsertRowid);
  }

  getPragmas(): { journalMode: string; synchronous: number; busyTimeout: number } {
    this.assertOpen();
    const jm = this.db.prepare("PRAGMA journal_mode").get() as
      | { journal_mode: string }
      | undefined;
    const sync = this.db.prepare("PRAGMA synchronous").get() as
      | { synchronous: number }
      | undefined;
    const bt = this.db.prepare("PRAGMA busy_timeout").get() as
      | { timeout?: number; busy_timeout?: number }
      | undefined;
    return {
      journalMode: jm?.journal_mode ?? "",
      synchronous: sync?.synchronous ?? -1,
      busyTimeout: bt?.timeout ?? bt?.busy_timeout ?? 0,
    };
  }

  createRun(input: CreateRunInput): void {
    const now = input.startedAt ?? new Date().toISOString();
    this.run(
      `INSERT INTO runs (
        run_id, workspace_root, status, started_at, updated_at,
        total_tokens, total_cost_usd, summary_json
      ) VALUES (?, ?, ?, ?, ?, 0, 0, NULL)`,
      stripNulBytes(input.runId),
      stripNulBytes(input.workspaceRoot),
      stripNulBytes(input.status ?? "INGEST_TRIGGER"),
      stripNulBytes(now),
      stripNulBytes(now),
    );
  }

  updateRunStatus(
    runId: string,
    status: RunStatus,
    summary?: unknown,
    updatedAt = new Date().toISOString(),
  ): void {
    const summaryJson =
      summary === undefined ? null : serializeScrubbedJson(summary);
    this.run(
      `UPDATE runs
       SET status = ?,
           updated_at = ?,
           summary_json = COALESCE(?, summary_json)
       WHERE run_id = ?`,
      stripNulBytes(status),
      stripNulBytes(updatedAt),
      scrubNullableText(summaryJson),
      stripNulBytes(runId),
    );
  }

  recordRunUsage(
    runId: string,
    tokensDelta: number,
    costUsdDelta: number,
    updatedAt = new Date().toISOString(),
  ): void {
    this.run(
      `UPDATE runs
       SET total_tokens = total_tokens + ?,
           total_cost_usd = total_cost_usd + ?,
           updated_at = ?
       WHERE run_id = ?`,
      tokensDelta,
      costUsdDelta,
      stripNulBytes(updatedAt),
      stripNulBytes(runId),
    );
  }

  getRun(runId: string): RunRecord | null {
    this.assertOpen();
    const row = this.db
      .prepare("SELECT * FROM runs WHERE run_id = ?")
      .get(stripNulBytes(runId)) as RunRecord | undefined;
    return row ?? null;
  }

  insertFinding(input: InsertFindingInput): number {
    return this.run(
      `INSERT INTO findings (
        run_id, entity_id, source, severity, code, payload_json, created_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?)`,
      stripNulBytes(input.runId),
      stripNulBytes(input.entityId),
      stripNulBytes(input.source),
      stripNulBytes(input.severity),
      stripNulBytes(input.code),
      serializeScrubbedJson(input.payload),
      stripNulBytes(input.createdAt ?? new Date().toISOString()),
    );
  }

  listFindings(runId: string): FindingRecord[] {
    this.assertOpen();
    return this.db
      .prepare("SELECT * FROM findings WHERE run_id = ? ORDER BY id ASC")
      .all(stripNulBytes(runId)) as unknown as FindingRecord[];
  }

  setCache(
    key: string,
    namespace: CacheNamespace,
    payload: unknown,
    ttlMs = DEFAULT_CACHE_TTL_MS[namespace],
    nowMs = Date.now(),
  ): void {
    this.run(
      `INSERT INTO api_cache (cache_key, namespace, payload_json, fetched_at_ms, ttl_ms)
       VALUES (?, ?, ?, ?, ?)
       ON CONFLICT(cache_key) DO UPDATE SET
         namespace = excluded.namespace,
         payload_json = excluded.payload_json,
         fetched_at_ms = excluded.fetched_at_ms,
         ttl_ms = excluded.ttl_ms`,
      stripNulBytes(key),
      stripNulBytes(namespace),
      serializeScrubbedJson(payload),
      nowMs,
      ttlMs,
    );
  }

  getCache<T = unknown>(key: string, nowMs = Date.now()): T | null {
    this.assertOpen();
    const row = this.db
      .prepare(
        `SELECT payload_json, fetched_at_ms, ttl_ms
         FROM api_cache
         WHERE cache_key = ?`,
      )
      .get(stripNulBytes(key)) as
      | { payload_json: string; fetched_at_ms: number; ttl_ms: number }
      | undefined;

    if (!row) {
      return null;
    }

    if (nowMs - row.fetched_at_ms > row.ttl_ms) {
      return null;
    }

    return JSON.parse(row.payload_json) as T;
  }

  insertAuditEvent(input: InsertAuditEventInput): number {
    const payloadJson =
      typeof input.payload === "string"
        ? stripNulBytes(input.payload)
        : serializeScrubbedJson(input.payload);
    return this.run(
      `INSERT INTO audit_events (
        run_id, seq, stage, event, payload_json, prev_hash, entry_hash, created_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
      stripNulBytes(input.runId),
      input.seq,
      stripNulBytes(input.stage),
      stripNulBytes(input.event),
      payloadJson,
      stripNulBytes(input.prevHash),
      stripNulBytes(input.entryHash),
      stripNulBytes(input.createdAt ?? new Date().toISOString()),
    );
  }

  listAuditEvents(runId: string): AuditEventRecord[] {
    this.assertOpen();
    return this.db
      .prepare("SELECT * FROM audit_events WHERE run_id = ? ORDER BY seq ASC")
      .all(stripNulBytes(runId)) as unknown as AuditEventRecord[];
  }

  close(): void {
    if (!this.closed) {
      this.db.close();
      this.closed = true;
    }
  }
}
