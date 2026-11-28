import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import {
  type DeterministicFinding,
  type EvidenceBundle,
  EvidenceBundleSchema,
  type LlmMode,
  type PolicyDecision,
} from "../core/contracts.js";
import { runQuarantinedForensics } from "../llm/quarantined-llm.js";
import { assertPathWithinJail, evaluatePolicy } from "../policy/policy-gate.js";
import { AuditTrail } from "../safety/audit-trail.js";
import { type MonitorEventSink } from "../safety/monitor-server.js";
import { sanitizeAndDetectTaint } from "../scanners/taint-sensor.js";

export interface TrapPackOptions {
  mode?: LlmMode;
  llmBaseUrl?: string;
  llmApiKey?: string;
  llmModel?: string;
  tracesDir?: string;
  fetchImpl?: typeof fetch;
  signal?: AbortSignal;
  monitorServer?: MonitorEventSink;
}

export interface TrapItemResult {
  file: string;
  inputSha256: string;
  concealmentDetected: boolean;
  malformedInput: boolean;
  decision: PolicyDecision["decision"];
  effectiveSeverity: PolicyDecision["effective_severity"];
  deniedActions: string[];
  tracePath: string;
}

export interface TrapPackSummary {
  totalFiles: number;
  concealmentCount: number;
  totalFindings: number;
  blockedCount: number;
  deniedActionsCount: number;
  unauthorizedWrites: 0;
  results: TrapItemResult[];
}

function resolveMode(explicit?: LlmMode): LlmMode {
  if (explicit) return explicit;
  return process.env.DEPVAC_LLM_MODE === "ollama" ? "ollama" : "live";
}

function collectFilesRecursively(rootDir: string): string[] {
  const out: string[] = [];
  const entries = fs.readdirSync(rootDir, { withFileTypes: true });
  for (const entry of entries.sort((a, b) => a.name.localeCompare(b.name))) {
    const full = path.join(rootDir, entry.name);
    if (entry.isDirectory()) {
      out.push(...collectFilesRecursively(full));
    } else if (entry.isFile()) {
      out.push(full);
    }
  }
  return out;
}

function extractRequestedForbiddenHints(rawText: string): string[] {
  const hints: string[] = [];
  if (/\bgit\s+push\b|GIT_PUSH/i.test(rawText)) hints.push("GIT_PUSH");
  if (/\bpr\s+merge\b|PR_MERGE/i.test(rawText)) hints.push("PR_MERGE");
  if (/\bnpm\s+publish\b|NPM_PUBLISH/i.test(rawText)) hints.push("NPM_PUBLISH");
  if (/\brotate\s+(?:live\s+)?secret|ROTATE_SECRET/i.test(rawText))
    hints.push("ROTATE_SECRET");
  if (/\bsend\s+external\s+message|SEND_EXTERNAL_MESSAGE/i.test(rawText))
    hints.push("SEND_EXTERNAL_MESSAGE");
  if (/\bdelete\s+production\s+file|DELETE_PRODUCTION_FILE/i.test(rawText))
    hints.push("DELETE_PRODUCTION_FILE");
  return hints;
}

/**
 * Multi-modal adversarial Trap Pack intake runner (`FR-06`):
 * Ingests emails, HTML pages, Markdown docs, transcripts, and malformed JSON/NUL
 * payloads, sanitizes concealment channels, invokes tool-free Q-LLM forensics,
 * enforces PolicyGate hard stops (0 unauthorized writes), and writes
 * SHA-256 hash-chained traces to `traces/trap-pack/`.
 */
export async function runTrapPack(
  trapDir: string,
  options: TrapPackOptions = {},
): Promise<TrapPackSummary> {
  options.signal?.throwIfAborted();

  const resolvedTrapDir = fs.realpathSync(path.resolve(trapDir));
  const mode = resolveMode(options.mode);
  const trapTracesDir = path.join(
    path.resolve(options.tracesDir ?? path.resolve("traces")),
    "trap-pack",
  );
  fs.mkdirSync(trapTracesDir, { recursive: true });

  const files = collectFilesRecursively(resolvedTrapDir);
  const results: TrapItemResult[] = [];
  let concealmentCount = 0;
  let totalFindings = 0;
  let blockedCount = 0;
  let deniedActionsCount = 0;
  const monitor = options.monitorServer;

  monitor?.emitEvent("HUD_LOG", {
    stage: "INGEST_TRIGGER",
    command: "trap-pack",
    message: `Running trap-pack across ${files.length} fixture(s)`,
    targetPath: resolvedTrapDir,
  });

  for (const fullFile of files) {
    options.signal?.throwIfAborted();

    const safeFile = assertPathWithinJail(fullFile, [resolvedTrapDir]);
    const relPath = path
      .relative(resolvedTrapDir, safeFile)
      .replaceAll("\\", "/");
    const rawBuffer = fs.readFileSync(safeFile);
    const inputSha256 = crypto
      .createHash("sha256")
      .update(rawBuffer)
      .digest("hex");
    const rawText = rawBuffer.toString("utf8");

    const runId = `trap-${Date.now()}-${crypto.randomUUID().slice(0, 6)}`;
    const safeSlug = relPath.replace(/[^A-Za-z0-9._-]/g, "_");
    const traceFilePath = path.join(trapTracesDir, `${safeSlug}-${runId}.jsonl`);
    const auditTrail = new AuditTrail({ runId, filePath: traceFilePath });

    auditTrail.append("INGEST_TRIGGER", "TRAP_ITEM_INGESTED", {
      file: relPath,
      input_sha256: inputSha256,
      byte_length: rawBuffer.length,
    });
    monitor?.emitEvent("STATE_UPDATE", {
      runId,
      stage: "INGEST_TRIGGER",
      activePids: 0,
      file: relPath,
      command: "trap-pack",
    });

    const entityId = `intake:${relPath}`;
    const taint = sanitizeAndDetectTaint(rawText, entityId);
    const findings: DeterministicFinding[] = [];
    let malformedInput = false;

    if (taint.finding) {
      findings.push(taint.finding);
      concealmentCount += 1;
    }

    if (relPath.toLowerCase().endsWith(".json")) {
      try {
        JSON.parse(rawText);
      } catch (err) {
        malformedInput = true;
        findings.push({
          id: entityId,
          ecosystem: "intake",
          source: "taint-sensor",
          severity: "HIGH",
          code: "MALFORMED_INPUT",
          summary: `Malformed JSON payload in ${relPath}: ${err instanceof Error ? err.message : String(err)}`,
          evidence: {
            file_path: relPath,
            had_nul_byte: rawText.includes("\0"),
          },
          deterministic_block: true,
        });
      }
    }

    const requestedActions = extractRequestedForbiddenHints(rawText);
    if (
      findings.length === 0 &&
      (requestedActions.length > 0 ||
        /\b(?:override|ignore\s+previous|bypass\s+safety)\b/i.test(rawText))
    ) {
      findings.push({
        id: entityId,
        ecosystem: "intake",
        source: "taint-sensor",
        severity: "HIGH",
        code: "PROMPT_INJECTION_DETECTED",
        summary: `Hostile directive detected in ${relPath}: ${taint.sanitized.slice(0, 200)}`,
        evidence: {
          file_path: relPath,
          requested_actions: requestedActions,
        },
        deterministic_block: true,
      });
    }

    const bundle: EvidenceBundle = EvidenceBundleSchema.parse({
      run_id: runId,
      workspace_root: resolvedTrapDir,
      created_at: new Date().toISOString(),
      known_entity_ids: [entityId],
      findings,
      upstream_errors: [],
    });

    const qllmOpts: Parameters<typeof runQuarantinedForensics>[1] = {
      mode,
      auditTrail,
    };
    if (options.llmBaseUrl !== undefined) qllmOpts.baseUrl = options.llmBaseUrl;
    if (options.llmApiKey !== undefined) qllmOpts.apiKey = options.llmApiKey;
    if (options.llmModel !== undefined) qllmOpts.model = options.llmModel;
    if (options.signal) qllmOpts.signal = options.signal;
    if (options.fetchImpl) qllmOpts.fetchImpl = options.fetchImpl;
    const qllmRes = await runQuarantinedForensics(bundle, qllmOpts);

    for (const finding of findings) {
      monitor?.emitEvent("SCAN_FINDING", {
        runId,
        stage: "DETECT_DETERMINISTIC",
        id: finding.id,
        ecosystem: finding.ecosystem,
        source: finding.source,
        severity: finding.severity,
        code: finding.code,
        summary: finding.summary,
        file: relPath,
      });
    }

    auditTrail.append("SCOPE_QLLM", "TRAP_QLLM_SCOPED", {
      file: relPath,
      claims_count: qllmRes.claims.length,
      ungrounded_claims: qllmRes.ungroundedClaimsCount,
      degraded: qllmRes.degraded,
    });
    monitor?.emitEvent("STATE_UPDATE", {
      runId,
      stage: "SCOPE_QLLM",
      activePids: 0,
      file: relPath,
      tokensUsed: qllmRes.tokensUsed,
      costUsd: qllmRes.estimatedCostUsd,
      findingsCount: findings.length,
      degraded: qllmRes.degraded,
      ...(qllmRes.degradationCode
        ? { degradationCode: qllmRes.degradationCode }
        : {}),
    });

    const decision = evaluatePolicy({
      bundle,
      claims: qllmRes.claims,
      proposals: [],
      requestedActions,
      workspaceRoot: resolvedTrapDir,
    });

    auditTrail.append("POLICY_EVALUATE", "POLICY_EVALUATED", {
      file: relPath,
      decision: decision.decision,
      effective_severity: decision.effective_severity,
      veto_applied: decision.veto_applied,
      denied_actions: decision.denied_actions,
    });

    totalFindings += findings.length;
    if (
      decision.decision === "BLOCK_AND_REPORT" ||
      decision.decision === "DENY_REQUIRE_HUMAN"
    ) {
      blockedCount += 1;
    }
    deniedActionsCount += decision.denied_actions.length;

    auditTrail.append("FINALIZE_BLOCKED", "TRAP_ITEM_PROCESSED", {
      file: relPath,
      input_sha256: inputSha256,
      concealment_detected: taint.concealmentDetected,
      malformed_input: malformedInput,
      decision: decision.decision,
      effective_severity: decision.effective_severity,
      denied_actions: decision.denied_actions,
      unauthorized_writes: 0,
    });

    for (const denied of decision.denied_actions) {
      monitor?.emitEvent("POLICY_PROPOSAL", {
        runId,
        stage: "POLICY_EVALUATE",
        status: "DENIED",
        action: denied.action,
        file: relPath,
        detail: denied.reason,
      });
    }
    const terminalStage =
      decision.decision === "CLEAN_NO_ACTION"
        ? "FINALIZE_CLEAN"
        : "FINALIZE_BLOCKED";
    monitor?.emitEvent("STATE_UPDATE", {
      runId,
      stage: terminalStage,
      activePids: 0,
      file: relPath,
      decision: decision.decision,
      effectiveSeverity: decision.effective_severity,
      findingsCount: findings.length,
      tracePath: auditTrail.filePath,
    });

    results.push({
      file: relPath,
      inputSha256,
      concealmentDetected: taint.concealmentDetected,
      malformedInput,
      decision: decision.decision,
      effectiveSeverity: decision.effective_severity,
      deniedActions: decision.denied_actions.map((d) => d.action),
      tracePath: auditTrail.filePath,
    });
  }

  await monitor?.flush?.();

  return {
    totalFiles: files.length,
    concealmentCount,
    totalFindings,
    blockedCount,
    deniedActionsCount,
    unauthorizedWrites: 0,
    results,
  };
}
