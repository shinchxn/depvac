import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import {
  type PrevHash,
  type RunStatus,
  type TraceEntry,
  TraceEntrySchema,
} from "../core/contracts.js";
import { type DepVacDatabase, stripNulBytes } from "../core/db.js";

const REDACTED = "[REDACTED]";

type StringReplacer = (match: string, ...groups: string[]) => string;

const SECRET_STRING_PATTERNS: readonly {
  pattern: RegExp;
  replacement: string | StringReplacer;
}[] = [
  // .env-style assignments for sensitive keys (idempotent on [REDACTED])
  {
    pattern:
      /(\b[A-Z0-9_]*(?:API_KEY|SECRET|TOKEN|PASSWORD|PRIVATE_KEY)[A-Z0-9_]*[ \t]*=[ \t]*)("(?:[^"\\]|\\.)*"|'(?:[^'\\]|\\.)*'|(?:(?!\\[rn])[^\s\r\n;"'])+)/g,
    replacement: (full, prefix: string, val: string) =>
      val === REDACTED ? full : `${prefix}${REDACTED}`,
  },
  // Bearer tokens (replaced as a whole token phrase)
  {
    pattern: /\bBearer[ \t]+[A-Za-z0-9._\-+/=]{8,}/gi,
    replacement: REDACTED,
  },
  // URL embedded user:pass@host credentials
  {
    pattern: /(\bhttps?:\/\/)([^:\s/@]+):([^@\s/]+)@/gi,
    replacement: (full, scheme: string, user: string, pass: string) =>
      user === REDACTED && pass === REDACTED
        ? full
        : `${scheme}${REDACTED}:${REDACTED}@`,
  },
  // OpenAI / Anthropic / OpenRouter / Gemini / GitHub / AWS / Slack keys
  {
    pattern: /\bsk-(?:ant-)?[A-Za-z0-9_\-]{12,}\b/g,
    replacement: REDACTED,
  },
  {
    pattern: /\bAIza[0-9A-Za-z_\-]{20,}\b/g,
    replacement: REDACTED,
  },
  {
    pattern: /\bgh[pousr]_[A-Za-z0-9]{16,}\b/g,
    replacement: REDACTED,
  },
  {
    pattern: /\bgithub_pat_[A-Za-z0-9_]{20,}\b/g,
    replacement: REDACTED,
  },
  {
    pattern: /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/g,
    replacement: REDACTED,
  },
  {
    pattern: /\bxox[bpoa]-[A-Za-z0-9-]{10,}\b/g,
    replacement: REDACTED,
  },
];

const SENSITIVE_KEY_PATTERN =
  /^(authorization|api[_-]?key|token|secret|password|cookie)$/i;

/**
 * Redacts known credential patterns and `.env` assignments from a string while
 * preserving SHA-256 hex digests and `sha256-`/`sha512-` SRI integrity hashes.
 */
export function redactString(input: string): string {
  let out = stripNulBytes(input);
  for (const { pattern, replacement } of SECRET_STRING_PATTERNS) {
    if (typeof replacement === "string") {
      out = out.replace(pattern, replacement);
    } else {
      out = out.replace(pattern, replacement);
    }
  }
  return out;
}

/**
 * Returns `true` if `input` matches any unredacted credential pattern.
 */
export function containsPotentialSecret(input: string): boolean {
  return redactString(input) !== stripNulBytes(input);
}

function redactError(
  err: Error,
  ancestors: WeakSet<object>,
): Record<string, unknown> {
  const out: Record<string, unknown> = {
    name: redactString(err.name),
    message: redactString(err.message),
  };

  if (typeof err.stack === "string") {
    out.stack = redactString(err.stack);
  }

  const errWithCause = err as Error & { cause?: unknown };
  if (errWithCause.cause !== undefined) {
    out.cause = redactValue(errWithCause.cause, ancestors);
  }

  for (const key of Object.keys(err)) {
    if (
      key === "name" ||
      key === "message" ||
      key === "stack" ||
      key === "cause"
    ) {
      continue;
    }
    const rawVal = (err as unknown as Record<string, unknown>)[key];
    out[stripNulBytes(key)] = redactProperty(key, rawVal, ancestors);
  }

  return out;
}

function redactProperty(
  key: string,
  value: unknown,
  ancestors: WeakSet<object>,
): unknown {
  if (
    SENSITIVE_KEY_PATTERN.test(key) &&
    typeof value === "string" &&
    value.length > 0 &&
    value !== REDACTED
  ) {
    return REDACTED;
  }
  return redactValue(value, ancestors);
}

function redactValue(value: unknown, ancestors: WeakSet<object>): unknown {
  if (typeof value === "string") {
    return redactString(value);
  }
  if (value === null || typeof value !== "object") {
    return value;
  }
  if (ancestors.has(value)) {
    return "[Circular]";
  }

  ancestors.add(value);
  try {
    if (value instanceof Error) {
      return redactError(value, ancestors);
    }
    if (Array.isArray(value)) {
      return value.map((item) => redactValue(item, ancestors));
    }
    if (value instanceof Date) {
      return value.toISOString();
    }
    if (value instanceof Map) {
      const obj: Record<string, unknown> = {};
      for (const [k, v] of value.entries()) {
        const keyStr = redactString(String(k));
        obj[keyStr] = redactProperty(keyStr, v, ancestors);
      }
      return obj;
    }
    if (value instanceof Set) {
      return Array.from(value.values(), (item) => redactValue(item, ancestors));
    }

    const out: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(value)) {
      if (v === undefined) {
        continue;
      }
      const cleanKey = stripNulBytes(k);
      out[cleanKey] = redactProperty(cleanKey, v, ancestors);
    }
    return out;
  } finally {
    ancestors.delete(value);
  }
}

/**
 * Recursively walks strings, arrays, plain objects, and `Error` objects
 * (including `message`, `stack`, and `cause`) to redact secrets before any
 * trace, SQLite, or SSE write.
 */
export function redactSecrets<T>(input: T): T {
  return redactValue(input, new WeakSet<object>()) as T;
}

function canonicalizeValue(value: unknown): unknown {
  if (value === null || typeof value !== "object") {
    return value;
  }
  if (Array.isArray(value)) {
    return value.map((item) =>
      item === undefined ? null : canonicalizeValue(item),
    );
  }
  const sorted: Record<string, unknown> = {};
  for (const key of Object.keys(value).sort()) {
    const val = (value as Record<string, unknown>)[key];
    if (val !== undefined) {
      sorted[key] = canonicalizeValue(val);
    }
  }
  return sorted;
}

/**
 * Recursively sorts all object keys lexicographically for deterministic
 * SHA-256 hash computation and verification across runs and platforms.
 */
export function canonicalizeJson(value: unknown): string {
  return JSON.stringify(canonicalizeValue(value));
}

export type UnsignedTraceEntry = Omit<TraceEntry, "entry_hash">;

/**
 * Computes `sha256(prev_hash + canonicalizeJson(unsignedEntry))`.
 */
export function computeTraceEntryHash(
  prevHash: PrevHash,
  unsignedEntry: UnsignedTraceEntry,
): string {
  return crypto
    .createHash("sha256")
    .update(prevHash + canonicalizeJson(unsignedEntry), "utf8")
    .digest("hex");
}

export interface AuditTrailOptions {
  runId: string;
  tracesDir?: string;
  filePath?: string;
  db?: DepVacDatabase;
  onEvent?: (entry: TraceEntry) => void;
}

function sanitizeFilenameSegment(segment: string): string {
  const cleaned = stripNulBytes(segment).replace(/[^A-Za-z0-9._-]/g, "_");
  return cleaned.length > 0 ? cleaned : "run";
}

function resolveSafeTracePath(tracesDir: string, runId: string): string {
  const resolvedDir = path.resolve(tracesDir);
  const safeTimestamp = new Date().toISOString().replaceAll(":", "-");
  const safeRunId = sanitizeFilenameSegment(runId);
  const candidate = path.resolve(
    resolvedDir,
    `${safeTimestamp}-${safeRunId}.jsonl`,
  );
  const rel = path.relative(resolvedDir, candidate);
  if (rel.startsWith("..") || path.isAbsolute(rel)) {
    throw new Error(`Trace path escapes tracesDir: ${candidate}`);
  }
  return candidate;
}

/**
 * Append-only, secret-redacted, SHA-256 hash-chained JSONL audit trail.
 */
export class AuditTrail {
  public readonly runId: string;
  public readonly filePath: string;
  private readonly db: DepVacDatabase | undefined;
  private readonly onEvent: ((entry: TraceEntry) => void) | undefined;
  private seq = 0;
  private prevHash: PrevHash = "GENESIS";

  constructor(options: AuditTrailOptions) {
    this.runId = stripNulBytes(options.runId);
    this.db = options.db;
    this.onEvent = options.onEvent;

    const tracesDir = options.tracesDir ?? path.resolve("traces");
    this.filePath = options.filePath
      ? path.resolve(options.filePath)
      : resolveSafeTracePath(tracesDir, this.runId);

    fs.mkdirSync(path.dirname(this.filePath), { recursive: true });
    this.resumeExistingChain();
  }

  private resumeExistingChain(): void {
    if (!fs.existsSync(this.filePath)) {
      return;
    }
    const content = fs.readFileSync(this.filePath, "utf8");
    const lines = content.split(/\r?\n/).filter((line) => line.length > 0);
    if (lines.length === 0) {
      return;
    }
    const lastLine = lines[lines.length - 1];
    if (!lastLine) {
      return;
    }
    const parsed = TraceEntrySchema.parse(JSON.parse(lastLine));
    this.seq = parsed.seq + 1;
    this.prevHash = parsed.entry_hash;
  }

  append(
    stage: RunStatus,
    event: string,
    rawPayload: Record<string, unknown> = {},
    timestamp = new Date().toISOString(),
  ): TraceEntry {
    const scrubbedPayload = redactSecrets(rawPayload);
    const prevHash = this.prevHash;
    const unsignedEntry: UnsignedTraceEntry = {
      seq: this.seq,
      timestamp: stripNulBytes(timestamp),
      run_id: this.runId,
      stage,
      event: stripNulBytes(event),
      payload: scrubbedPayload,
      prev_hash: prevHash,
    };

    const entryHash = computeTraceEntryHash(prevHash, unsignedEntry);
    const entry: TraceEntry = {
      ...unsignedEntry,
      entry_hash: entryHash,
    };

    fs.appendFileSync(
      this.filePath,
      `${canonicalizeJson(entry)}\n`,
      "utf8",
    );

    this.seq += 1;
    this.prevHash = entryHash;

    if (this.db) {
      this.db.insertAuditEvent({
        runId: entry.run_id,
        seq: entry.seq,
        stage: entry.stage,
        event: entry.event,
        payload: entry.payload,
        prevHash: entry.prev_hash,
        entryHash: entry.entry_hash,
        createdAt: entry.timestamp,
      });
    }

    if (this.onEvent) {
      this.onEvent(entry);
    }

    return entry;
  }

  getLastHash(): PrevHash {
    return this.prevHash;
  }

  getNextSeq(): number {
    return this.seq;
  }
}
