import { z } from "zod";
import {
  DEPVAC_LIMITS,
  type DeterministicFinding,
  type Severity,
} from "../core/contracts.js";
import { type DepVacDatabase } from "../core/db.js";
import { type ParsedDependency } from "./lockfile-parser.js";

const OSV_QUERYBATCH_URL = "https://api.osv.dev/v1/querybatch";
const OSV_VULN_URL_PREFIX = "https://api.osv.dev/v1/vulns/";
const MAX_PAGINATION_ROUNDS = 25;

const OsvBatchVulnStubSchema = z.object({
  id: z.string().min(1),
  modified: z.string().optional(),
});

const OsvBatchResultItemSchema = z.object({
  vulns: z.array(OsvBatchVulnStubSchema).optional(),
  next_page_token: z.string().optional(),
});

const OsvBatchResponseSchema = z.object({
  results: z.array(OsvBatchResultItemSchema),
});

const OsvVulnerabilitySchema = z.object({
  id: z.string().min(1),
  summary: z.string().optional(),
  details: z.string().optional(),
  aliases: z.array(z.string()).optional(),
  severity: z
    .array(
      z.object({
        type: z.string(),
        score: z.string(),
      }),
    )
    .optional(),
  database_specific: z.record(z.string(), z.unknown()).optional(),
});

export type OsvVulnerability = z.infer<typeof OsvVulnerabilitySchema>;

export interface QueryOsvBatchOptions {
  db?: DepVacDatabase;
  fetchImpl?: typeof fetch;
  signal?: AbortSignal;
  timeoutMs?: number;
  maxConcurrency?: number;
}

export interface OsvQueryResult {
  findings: DeterministicFinding[];
  upstreamErrors: string[];
}

interface PendingBatchQuery {
  originalIndex: number;
  dep: ParsedDependency;
  pageToken?: string;
}

function buildRequestSignal(
  timeoutMs: number,
  outerSignal?: AbortSignal,
): AbortSignal {
  const timeoutSignal = AbortSignal.timeout(timeoutMs);
  return outerSignal
    ? AbortSignal.any([timeoutSignal, outerSignal])
    : timeoutSignal;
}

function mapScoreToSeverity(score: number): Severity {
  if (score >= 9.0) return "CRITICAL";
  if (score >= 7.0) return "HIGH";
  if (score >= 4.0) return "MEDIUM";
  return "LOW";
}

function mapOsvSeverity(vuln: OsvVulnerability): Severity {
  const dbSev = vuln.database_specific?.severity;
  if (typeof dbSev === "string") {
    const upper = dbSev.trim().toUpperCase();
    if (upper === "CRITICAL") return "CRITICAL";
    if (upper === "HIGH") return "HIGH";
    if (upper === "MODERATE" || upper === "MEDIUM") return "MEDIUM";
    if (upper === "LOW") return "LOW";
  }

  const dbCvss = vuln.database_specific?.cvss_score;
  if (typeof dbCvss === "number" && Number.isFinite(dbCvss)) {
    return mapScoreToSeverity(dbCvss);
  }

  if (vuln.severity) {
    for (const entry of vuln.severity) {
      const numeric = Number(entry.score);
      if (Number.isFinite(numeric) && entry.score.trim() !== "") {
        return mapScoreToSeverity(numeric);
      }
    }
  }

  return "HIGH";
}

async function runWithConcurrency<T>(
  items: readonly T[],
  limit: number,
  signal: AbortSignal | undefined,
  worker: (item: T) => Promise<void>,
): Promise<void> {
  if (items.length === 0) {
    return;
  }
  const workerCount = Math.max(1, Math.min(limit, items.length));
  let cursor = 0;

  async function next(): Promise<void> {
    while (cursor < items.length) {
      signal?.throwIfAborted();
      const idx = cursor;
      cursor += 1;
      const item = items[idx];
      if (item !== undefined) {
        await worker(item);
      }
    }
  }

  await Promise.all(Array.from({ length: workerCount }, () => next()));
}

/**
 * Queries live keyless `api.osv.dev` batch endpoints in `<= 1000`-item chunks,
 * resolves per-query `next_page_token` pagination while preserving original
 * indices, caches full vulnerability payloads in `node:sqlite`, and fails closed
 * on upstream errors.
 */
export async function queryOsvBatch(
  deps: ParsedDependency[],
  options: QueryOsvBatchOptions = {},
): Promise<OsvQueryResult> {
  options.signal?.throwIfAborted();

  if (deps.length === 0) {
    return { findings: [], upstreamErrors: [] };
  }

  const fetchImpl = options.fetchImpl ?? fetch;
  const timeoutMs = options.timeoutMs ?? DEPVAC_LIMITS.HTTP_TIMEOUT_MS;
  const maxConcurrency = Math.max(
    1,
    options.maxConcurrency ?? DEPVAC_LIMITS.MAX_HTTP_CONCURRENCY,
  );
  const upstreamErrors: string[] = [];

  // Map original dependency index -> matched OSV vulnerability IDs
  const matchesByDepIndex = new Map<number, Set<string>>();

  for (
    let chunkStart = 0;
    chunkStart < deps.length;
    chunkStart += DEPVAC_LIMITS.OSV_BATCH_MAX_SIZE
  ) {
    const chunkEnd = Math.min(
      deps.length,
      chunkStart + DEPVAC_LIMITS.OSV_BATCH_MAX_SIZE,
    );
    let pending: PendingBatchQuery[] = [];
    for (let i = chunkStart; i < chunkEnd; i += 1) {
      const dep = deps[i];
      if (dep) {
        pending.push({ originalIndex: i, dep });
      }
    }

    let round = 0;
    while (pending.length > 0) {
      options.signal?.throwIfAborted();
      round += 1;
      if (round > MAX_PAGINATION_ROUNDS) {
        upstreamErrors.push(
          `SCAN_INCOMPLETE_UPSTREAM_ERROR: OSV querybatch exceeded ${MAX_PAGINATION_ROUNDS} pagination rounds`,
        );
        break;
      }

      const requestBody = {
        queries: pending.map((item) => {
          const query: Record<string, unknown> = {
            package: {
              name: item.dep.name,
              ecosystem: item.dep.ecosystem,
            },
            version: item.dep.version,
          };
          if (item.pageToken) {
            query.page_token = item.pageToken;
          }
          return query;
        }),
      };

      let response: Response;
      try {
        response = await fetchImpl(OSV_QUERYBATCH_URL, {
          method: "POST",
          headers: { "content-type": "application/json" },
          body: JSON.stringify(requestBody),
          signal: buildRequestSignal(timeoutMs, options.signal),
        });
      } catch (err) {
        if (options.signal?.aborted) {
          throw err;
        }
        upstreamErrors.push(
          `SCAN_INCOMPLETE_UPSTREAM_ERROR: OSV querybatch request failed (${err instanceof Error ? err.message : String(err)})`,
        );
        break;
      }

      if (!response.ok) {
        upstreamErrors.push(
          `SCAN_INCOMPLETE_UPSTREAM_ERROR: OSV querybatch returned HTTP ${response.status}`,
        );
        break;
      }

      let parsedBatch: z.infer<typeof OsvBatchResponseSchema>;
      try {
        const json: unknown = await response.json();
        parsedBatch = OsvBatchResponseSchema.parse(json);
      } catch (err) {
        upstreamErrors.push(
          `SCAN_INCOMPLETE_UPSTREAM_ERROR: Invalid OSV querybatch response (${err instanceof Error ? err.message : String(err)})`,
        );
        break;
      }

      if (parsedBatch.results.length !== pending.length) {
        upstreamErrors.push(
          `SCAN_INCOMPLETE_UPSTREAM_ERROR: OSV querybatch results length mismatch (expected ${pending.length}, got ${parsedBatch.results.length})`,
        );
        break;
      }

      const nextPending: PendingBatchQuery[] = [];
      for (let i = 0; i < pending.length; i += 1) {
        const queryItem = pending[i]!;
        const resultItem = parsedBatch.results[i]!;
        if (resultItem.vulns && resultItem.vulns.length > 0) {
          let set = matchesByDepIndex.get(queryItem.originalIndex);
          if (!set) {
            set = new Set<string>();
            matchesByDepIndex.set(queryItem.originalIndex, set);
          }
          for (const vulnStub of resultItem.vulns) {
            set.add(vulnStub.id);
          }
        }
        if (resultItem.next_page_token && resultItem.next_page_token.length > 0) {
          nextPending.push({
            originalIndex: queryItem.originalIndex,
            dep: queryItem.dep,
            pageToken: resultItem.next_page_token,
          });
        }
      }

      pending = nextPending;
    }
  }

  const uniqueVulnIds = new Set<string>();
  for (const idSet of matchesByDepIndex.values()) {
    for (const id of idSet) {
      uniqueVulnIds.add(id);
    }
  }

  const hydratedVulns = new Map<string, OsvVulnerability>();

  await runWithConcurrency(
    Array.from(uniqueVulnIds),
    maxConcurrency,
    options.signal,
    async (vulnId) => {
      const cacheKey = `osv:vuln:${vulnId}`;
      const cached = options.db?.getCache<OsvVulnerability>(cacheKey);
      if (cached) {
        hydratedVulns.set(vulnId, cached);
        return;
      }

      let response: Response;
      try {
        response = await fetchImpl(
          `${OSV_VULN_URL_PREFIX}${encodeURIComponent(vulnId)}`,
          {
            method: "GET",
            signal: buildRequestSignal(timeoutMs, options.signal),
          },
        );
      } catch (err) {
        if (options.signal?.aborted) {
          throw err;
        }
        upstreamErrors.push(
          `SCAN_INCOMPLETE_UPSTREAM_ERROR: OSV vuln fetch failed for ${vulnId} (${err instanceof Error ? err.message : String(err)})`,
        );
        return;
      }

      if (!response.ok) {
        upstreamErrors.push(
          `SCAN_INCOMPLETE_UPSTREAM_ERROR: OSV vuln ${vulnId} returned HTTP ${response.status}`,
        );
        return;
      }

      try {
        const json: unknown = await response.json();
        const parsed = OsvVulnerabilitySchema.parse(json);
        hydratedVulns.set(vulnId, parsed);
        options.db?.setCache(cacheKey, "osv", parsed);
      } catch (err) {
        upstreamErrors.push(
          `SCAN_INCOMPLETE_UPSTREAM_ERROR: Invalid OSV vuln payload for ${vulnId} (${err instanceof Error ? err.message : String(err)})`,
        );
      }
    },
  );

  const findings: DeterministicFinding[] = [];
  const sortedIndices = Array.from(matchesByDepIndex.keys()).sort(
    (a, b) => a - b,
  );

  for (const depIndex of sortedIndices) {
    const dep = deps[depIndex];
    const vulnIds = matchesByDepIndex.get(depIndex);
    if (!dep || !vulnIds) {
      continue;
    }

    for (const vulnId of vulnIds) {
      const vuln = hydratedVulns.get(vulnId);
      const severity: Severity = vuln ? mapOsvSeverity(vuln) : "HIGH";
      const summary = vuln?.summary
        ? `${vulnId}: ${vuln.summary}`
        : `${vulnId}: Known OSV vulnerability in ${dep.name}@${dep.version}`;

      findings.push({
        id: `${dep.ecosystem}:${dep.name}@${dep.version}`,
        ecosystem: dep.ecosystem,
        source: "osv",
        severity,
        code: "OSV_VULN",
        summary,
        evidence: {
          vuln_id: vulnId,
          package: dep.name,
          version: dep.version,
          source_file: dep.sourceFile,
          aliases: vuln?.aliases ? vuln.aliases.join(",") : "",
          hydrated: vuln !== undefined,
        },
        deterministic_block: severity === "HIGH" || severity === "CRITICAL",
      });
    }
  }

  return { findings, upstreamErrors };
}

