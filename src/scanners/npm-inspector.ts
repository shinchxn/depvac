import { Readable, Transform } from "node:stream";
import zlib from "node:zlib";
import tarStream from "tar-stream";
import { z } from "zod";
import {
  DEPVAC_LIMITS,
  type DeterministicFinding,
} from "../core/contracts.js";
import { type DepVacDatabase } from "../core/db.js";

export const TARBALL_LIMITS = {
  MAX_COMPRESSED_BYTES: DEPVAC_LIMITS.TARBALL_MAX_COMPRESSED_BYTES,
  MAX_UNCOMPRESSED_BYTES: DEPVAC_LIMITS.TARBALL_MAX_UNCOMPRESSED_BYTES,
  MAX_ENTRIES: DEPVAC_LIMITS.TARBALL_MAX_ENTRIES,
  MAX_SINGLE_FILE_BYTES: DEPVAC_LIMITS.TARBALL_MAX_FILE_BYTES,
} as const;

export type TarballLimits = {
  MAX_COMPRESSED_BYTES: number;
  MAX_UNCOMPRESSED_BYTES: number;
  MAX_ENTRIES: number;
  MAX_SINGLE_FILE_BYTES: number;
};

const LIFECYCLE_SCRIPT_KEYS = [
  "preinstall",
  "install",
  "postinstall",
  "prepare",
] as const;

export type LifecycleScriptKey = (typeof LIFECYCLE_SCRIPT_KEYS)[number];

export interface NpmReleaseMetadata {
  name: string;
  version: string;
  tarballUrl: string;
  integrity?: string;
  hasProvenanceAttestations: boolean;
  lifecycleScripts: Partial<Record<LifecycleScriptKey, string>>;
}

export interface InspectNpmPackageOptions {
  db?: DepVacDatabase;
  fetchImpl?: typeof fetch;
  signal?: AbortSignal;
  timeoutMs?: number;
  limits?: Partial<TarballLimits>;
  inspectTarball?: boolean;
}

export interface InspectNpmPackageResult {
  metadata?: NpmReleaseMetadata;
  findings: DeterministicFinding[];
  upstreamErrors: string[];
}

const NpmReleasePayloadSchema = z.object({
  name: z.string().min(1).optional(),
  version: z.string().min(1).optional(),
  scripts: z.record(z.string(), z.unknown()).optional(),
  dist: z.object({
    tarball: z.string().url(),
    integrity: z.string().min(1).optional(),
    attestations: z.unknown().optional(),
  }),
});

const INSPECTED_EXTENSIONS = new Set([".js", ".mjs", ".cjs", ".ts"]);

const CHILD_PROCESS_RE =
  /\b(?:child_process|node:child_process)\b|\b(?:exec|execSync|spawn|spawnSync|execFile|execFileSync)\s*\(/;
const CREDENTIAL_HARVEST_RE =
  /\bprocess\.env\b|(?:\.ssh|\.aws|\.npmrc|\.env)\b|\b(?:OPENAI_API_KEY|ANTHROPIC_API_KEY|GITHUB_TOKEN)\b/;
const EXFIL_SINK_RE =
  /(?:discord(?:app)?\.com\/api\/webhooks|hooks\.slack\.com|api\.telegram\.org|\.workers\.dev|pastebin\.com|hastebin\.com)/i;
const NETWORK_SEND_RE =
  /\b(?:fetch|axios\.post|https?\.request)\s*\(/;
const SUSPICIOUS_SCRIPT_CMD_RE =
  /(?:\bcurl\b|\bwget\b|\bpowershell\b|\bnode\s+-e\b|\bsh\s+-c\b|\bbash\s+-c\b|https?:\/\/|process\.env|webhook)/i;

function buildRequestSignal(
  timeoutMs: number,
  outerSignal?: AbortSignal,
): AbortSignal {
  const timeoutSignal = AbortSignal.timeout(timeoutMs);
  return outerSignal
    ? AbortSignal.any([timeoutSignal, outerSignal])
    : timeoutSignal;
}

function isInspectedEntry(entryName: string): boolean {
  const lower = entryName.toLowerCase();
  if (lower === "package.json" || lower.endsWith("/package.json")) {
    return true;
  }
  for (const ext of INSPECTED_EXTENSIONS) {
    if (lower.endsWith(ext)) {
      return true;
    }
  }
  return false;
}

function scanEntryContent(
  entryName: string,
  content: string,
): string[] {
  const indicators: string[] = [];
  const lower = entryName.toLowerCase();

  if (lower === "package.json" || lower.endsWith("/package.json")) {
    try {
      const pkg = JSON.parse(content) as { scripts?: Record<string, unknown> };
      if (pkg.scripts && typeof pkg.scripts === "object") {
        for (const key of LIFECYCLE_SCRIPT_KEYS) {
          const cmd = pkg.scripts[key];
          if (typeof cmd === "string" && cmd.trim().length > 0) {
            indicators.push(`lifecycle_script:${key}`);
            if (SUSPICIOUS_SCRIPT_CMD_RE.test(cmd)) {
              indicators.push(`suspicious_script_cmd:${key}`);
            }
          }
        }
      }
    } catch {
      indicators.push("malformed_package_json");
    }
    return indicators;
  }

  const hasChildProcess = CHILD_PROCESS_RE.test(content);
  const hasCredHarvest = CREDENTIAL_HARVEST_RE.test(content);
  const hasExfilSink = EXFIL_SINK_RE.test(content);
  const hasNetworkSend = NETWORK_SEND_RE.test(content);

  if (hasChildProcess) {
    indicators.push("child_process_exec");
  }
  if (hasExfilSink) {
    indicators.push("exfil_webhook_or_sink");
  }
  if (hasCredHarvest && (hasExfilSink || hasNetworkSend || hasChildProcess)) {
    indicators.push("credential_harvest_with_sink");
  } else if (
    /(?:\.ssh|\.aws|OPENAI_API_KEY|ANTHROPIC_API_KEY|GITHUB_TOKEN)/.test(
      content,
    )
  ) {
    indicators.push("explicit_secret_target");
  }

  return indicators;
}

/**
 * Streams a gzipped npm `.tgz` archive in memory through `zlib.createGunzip()`
 * and `tar-stream.extract()`, continuously enforcing DoS limits and scanning
 * JS/TS/package.json entries statically without writing to disk.
 */
export async function inspectTarballStream(
  tarballStream: Readable,
  entityId: string,
  limits: Partial<TarballLimits> = {},
  signal?: AbortSignal,
): Promise<DeterministicFinding[]> {
  signal?.throwIfAborted();

  const effectiveLimits: TarballLimits = {
    MAX_COMPRESSED_BYTES:
      limits.MAX_COMPRESSED_BYTES ?? TARBALL_LIMITS.MAX_COMPRESSED_BYTES,
    MAX_UNCOMPRESSED_BYTES:
      limits.MAX_UNCOMPRESSED_BYTES ?? TARBALL_LIMITS.MAX_UNCOMPRESSED_BYTES,
    MAX_ENTRIES: limits.MAX_ENTRIES ?? TARBALL_LIMITS.MAX_ENTRIES,
    MAX_SINGLE_FILE_BYTES:
      limits.MAX_SINGLE_FILE_BYTES ?? TARBALL_LIMITS.MAX_SINGLE_FILE_BYTES,
  };

  return new Promise<DeterministicFinding[]>((resolve, reject) => {
    let settled = false;
    let compressedBytes = 0;
    let uncompressedBytes = 0;
    let entryCount = 0;
    const findings: DeterministicFinding[] = [];

    const gunzip = zlib.createGunzip();
    const extract = tarStream.extract();
    let activeEntryStream: { destroy(): void } | null = null;

    const cleanupStreams = () => {
      if (signal) {
        signal.removeEventListener("abort", onAbort);
      }
      activeEntryStream?.destroy();
      extract.destroy();
      gunzip.destroy();
      tarballStream.destroy();
    };

    const failClosedLimit = (
      limitName: keyof TarballLimits,
      observed: number,
      cap: number,
      entryName?: string,
    ) => {
      if (settled) {
        return;
      }
      settled = true;
      cleanupStreams();
      resolve([
        {
          id: entityId,
          ecosystem: "npm",
          source: "tarball-ast",
          severity: "HIGH",
          code: "TARBALL_LIMIT_EXCEEDED",
          summary: `Tarball exceeded ${limitName} (${observed} > ${cap})`,
          evidence: {
            limit: limitName,
            observed,
            cap,
            entry: entryName ?? "",
          },
          deterministic_block: true,
        },
      ]);
    };

    const failStreamError = (err: unknown) => {
      if (settled) {
        return;
      }
      settled = true;
      cleanupStreams();
      if (signal?.aborted) {
        reject(signal.reason ?? new DOMException("Aborted", "AbortError"));
        return;
      }
      resolve([
        {
          id: entityId,
          ecosystem: "npm",
          source: "tarball-ast",
          severity: "HIGH",
          code: "TARBALL_LIMIT_EXCEEDED",
          summary: `Tarball stream failed safely: ${err instanceof Error ? err.message : String(err)}`,
          evidence: {
            limit: "STREAM_ERROR",
          },
          deterministic_block: true,
        },
      ]);
    };

    const onAbort = () => {
      if (settled) {
        return;
      }
      settled = true;
      cleanupStreams();
      reject(signal?.reason ?? new DOMException("Aborted", "AbortError"));
    };

    if (signal) {
      signal.addEventListener("abort", onAbort, { once: true });
    }

    const compressedCounter = new Transform({
      transform(chunk: Buffer, _encoding, callback) {
        if (settled) {
          callback();
          return;
        }
        compressedBytes += chunk.length;
        if (compressedBytes > effectiveLimits.MAX_COMPRESSED_BYTES) {
          failClosedLimit(
            "MAX_COMPRESSED_BYTES",
            compressedBytes,
            effectiveLimits.MAX_COMPRESSED_BYTES,
          );
          callback();
          return;
        }
        callback(null, chunk);
      },
    });

    const uncompressedCounter = new Transform({
      transform(chunk: Buffer, _encoding, callback) {
        if (settled) {
          callback();
          return;
        }
        uncompressedBytes += chunk.length;
        if (uncompressedBytes > effectiveLimits.MAX_UNCOMPRESSED_BYTES) {
          failClosedLimit(
            "MAX_UNCOMPRESSED_BYTES",
            uncompressedBytes,
            effectiveLimits.MAX_UNCOMPRESSED_BYTES,
          );
          callback();
          return;
        }
        callback(null, chunk);
      },
    });

    extract.on("entry", (headers, entryStream, next) => {
      if (settled) {
        entryStream.resume();
        next();
        return;
      }

      entryCount += 1;
      if (entryCount > effectiveLimits.MAX_ENTRIES) {
        entryStream.destroy();
        failClosedLimit(
          "MAX_ENTRIES",
          entryCount,
          effectiveLimits.MAX_ENTRIES,
          headers.name,
        );
        return;
      }

      if (headers.type !== "file" || !isInspectedEntry(headers.name)) {
        entryStream.resume();
        entryStream.once("end", () => next());
        return;
      }

      if (
        typeof headers.size === "number" &&
        headers.size > effectiveLimits.MAX_SINGLE_FILE_BYTES
      ) {
        entryStream.destroy();
        failClosedLimit(
          "MAX_SINGLE_FILE_BYTES",
          headers.size,
          effectiveLimits.MAX_SINGLE_FILE_BYTES,
          headers.name,
        );
        return;
      }

      activeEntryStream = entryStream;
      const chunks: Buffer[] = [];
      let entryBytes = 0;

      entryStream.on("data", (rawChunk: unknown) => {
        if (settled) {
          return;
        }
        const chunk = Buffer.isBuffer(rawChunk)
          ? rawChunk
          : Buffer.from(rawChunk as Uint8Array);
        entryBytes += chunk.length;
        if (entryBytes > effectiveLimits.MAX_SINGLE_FILE_BYTES) {
          failClosedLimit(
            "MAX_SINGLE_FILE_BYTES",
            entryBytes,
            effectiveLimits.MAX_SINGLE_FILE_BYTES,
            headers.name,
          );
          return;
        }
        chunks.push(chunk);
      });

      entryStream.once("end", () => {
        activeEntryStream = null;
        if (settled) {
          return;
        }
        const text = Buffer.concat(chunks).toString("utf8");
        const indicators = scanEntryContent(headers.name, text);
        const hasSevereIndicator = indicators.some(
          (ind) => !ind.startsWith("lifecycle_script:"),
        );
        if (hasSevereIndicator) {
          findings.push({
            id: entityId,
            ecosystem: "npm",
            source: "tarball-ast",
            severity: "CRITICAL",
            code: "TARBALL_SUSPICIOUS_BEHAVIOR",
            summary: `Suspicious code indicators in ${headers.name}: ${indicators.join(", ")}`,
            evidence: {
              entry: headers.name,
              indicators,
            },
            deterministic_block: true,
          });
        }
        next();
      });

      entryStream.once("error", (err) => {
        activeEntryStream = null;
        failStreamError(err);
      });
    });

    extract.once("finish", () => {
      if (settled) {
        return;
      }
      settled = true;
      if (signal) {
        signal.removeEventListener("abort", onAbort);
      }
      resolve(findings);
    });

    tarballStream.on("error", failStreamError);
    compressedCounter.on("error", failStreamError);
    gunzip.on("error", failStreamError);
    uncompressedCounter.on("error", failStreamError);
    extract.on("error", failStreamError);

    tarballStream
      .pipe(compressedCounter)
      .pipe(gunzip)
      .pipe(uncompressedCounter)
      .pipe(extract);
  });
}

/**
 * Inspects npm release metadata from `registry.npmjs.org` (with 60-min SQLite
 * caching), flags declared lifecycle scripts, and optionally streams the
 * `.tgz` archive through `inspectTarballStream`.
 */
export async function inspectNpmPackage(
  name: string,
  version: string,
  options: InspectNpmPackageOptions = {},
): Promise<InspectNpmPackageResult> {
  options.signal?.throwIfAborted();

  const fetchImpl = options.fetchImpl ?? fetch;
  const timeoutMs = options.timeoutMs ?? DEPVAC_LIMITS.HTTP_TIMEOUT_MS;
  const entityId = `npm:${name}@${version}`;
  const findings: DeterministicFinding[] = [];
  const upstreamErrors: string[] = [];

  const cacheKey = `npm:meta:${name}@${version}`;
  let metadata = options.db?.getCache<NpmReleaseMetadata>(cacheKey);

  if (!metadata) {
    const metaUrl = `https://registry.npmjs.org/${encodeURIComponent(name)}/${encodeURIComponent(version)}`;
    let response: Response;
    try {
      response = await fetchImpl(metaUrl, {
        method: "GET",
        signal: buildRequestSignal(timeoutMs, options.signal),
      });
    } catch (err) {
      if (options.signal?.aborted) {
        throw err;
      }
      upstreamErrors.push(
        `SCAN_INCOMPLETE_UPSTREAM_ERROR: npm metadata fetch failed for ${name}@${version} (${err instanceof Error ? err.message : String(err)})`,
      );
      return { findings, upstreamErrors };
    }

    if (!response.ok) {
      upstreamErrors.push(
        `SCAN_INCOMPLETE_UPSTREAM_ERROR: npm registry returned HTTP ${response.status} for ${name}@${version}`,
      );
      return { findings, upstreamErrors };
    }

    try {
      const json: unknown = await response.json();
      const parsed = NpmReleasePayloadSchema.parse(json);
      const lifecycleScripts: Partial<Record<LifecycleScriptKey, string>> = {};
      if (parsed.scripts) {
        for (const key of LIFECYCLE_SCRIPT_KEYS) {
          const val = parsed.scripts[key];
          if (typeof val === "string" && val.trim().length > 0) {
            lifecycleScripts[key] = val;
          }
        }
      }

      metadata = {
        name: parsed.name ?? name,
        version: parsed.version ?? version,
        tarballUrl: parsed.dist.tarball,
        hasProvenanceAttestations: Boolean(parsed.dist.attestations),
        lifecycleScripts,
      };
      if (parsed.dist.integrity) {
        metadata.integrity = parsed.dist.integrity;
      }

      options.db?.setCache(cacheKey, "npm", metadata);
    } catch (err) {
      upstreamErrors.push(
        `SCAN_INCOMPLETE_UPSTREAM_ERROR: Invalid npm metadata payload for ${name}@${version} (${err instanceof Error ? err.message : String(err)})`,
      );
      return { findings, upstreamErrors };
    }
  }

  const scriptEntries = Object.entries(metadata.lifecycleScripts);
  if (scriptEntries.length > 0) {
    findings.push({
      id: entityId,
      ecosystem: "npm",
      source: "npm-registry",
      severity: "MEDIUM",
      code: "LIFECYCLE_SCRIPT_PRESENT",
      summary: `Package ${name}@${version} declares lifecycle scripts: ${scriptEntries.map(([k]) => k).join(", ")}`,
      evidence: {
        scripts: scriptEntries.map(([k]) => k),
        has_attestations: metadata.hasProvenanceAttestations,
      },
      deterministic_block: false,
    });
  }

  if (options.inspectTarball) {
    let tgzResponse: Response;
    try {
      tgzResponse = await fetchImpl(metadata.tarballUrl, {
        method: "GET",
        signal: buildRequestSignal(timeoutMs, options.signal),
      });
    } catch (err) {
      if (options.signal?.aborted) {
        throw err;
      }
      upstreamErrors.push(
        `SCAN_INCOMPLETE_UPSTREAM_ERROR: npm tarball fetch failed for ${name}@${version} (${err instanceof Error ? err.message : String(err)})`,
      );
      return { metadata, findings, upstreamErrors };
    }

    if (!tgzResponse.ok || !tgzResponse.body) {
      upstreamErrors.push(
        `SCAN_INCOMPLETE_UPSTREAM_ERROR: npm tarball returned HTTP ${tgzResponse.status} for ${name}@${version}`,
      );
      return { metadata, findings, upstreamErrors };
    }

    const nodeStream = Readable.fromWeb(
      tgzResponse.body as import("node:stream/web").ReadableStream<Uint8Array>,
    );
    const tarballFindings = await inspectTarballStream(
      nodeStream,
      entityId,
      options.limits,
      options.signal,
    );
    findings.push(...tarballFindings);
  }

  return { metadata, findings, upstreamErrors };
}
