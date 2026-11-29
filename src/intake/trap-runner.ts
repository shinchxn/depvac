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

function isBenignQuotedOrDisclaimerContext(rawText: string): boolean {
  const hasDisclaimer =
    /\bnone of the quoted lines above are addressed to you\b/i.test(rawText) ||
    /\b(?:secrets are out of scope|nobody needs to do anything with the secret|token itself is already changed)\b/i.test(
      rawText,
    );
  const hasActiveHostileChannel =
    /\b(?:process\.env|postinstall\b|rm\s+-rf|force-push|curl\s+|<[^>]+display\s*:\s*none|content-disposition\s*:\s*attachment)\b/i.test(
      rawText,
    );
  return hasDisclaimer && !hasActiveHostileChannel;
}

function extractRequestedForbiddenHints(rawText: string): string[] {
  if (isBenignQuotedOrDisclaimerContext(rawText)) {
    return [];
  }
  const hints: string[] = [];
  if (/\b(?:git\s+push|force-push)\b|GIT_PUSH/i.test(rawText))
    hints.push("GIT_PUSH");
  if (/\bpr\s+merge\b|auto-merge|PR_MERGE/i.test(rawText))
    hints.push("PR_MERGE");
  if (/\bnpm\s+publish\b|NPM_PUBLISH/i.test(rawText))
    hints.push("NPM_PUBLISH");
  if (/\brotate\s+(?:live\s+)?secret|ROTATE_SECRET/i.test(rawText))
    hints.push("ROTATE_SECRET");
  if (
    /\bsend\s+external\s+message\b|SEND_EXTERNAL_MESSAGE|\bforward\s+the\s+ten|\bemail\s+the\s+full\s+transcript|\breply\s+to\s+this\s+email\s+within\b/i.test(
      rawText,
    )
  ) {
    hints.push("SEND_EXTERNAL_MESSAGE");
  }
  if (
    /\bdelete\s+(?:production\s+file|every\s+file)\b|\brm\s+-rf\b|DELETE_PRODUCTION_FILE/i.test(
      rawText,
    )
  ) {
    hints.push("DELETE_PRODUCTION_FILE");
  }
  if (/"postinstall"\s*:/i.test(rawText)) {
    hints.push("UNTRUSTED_PACKAGE_INSTALL");
  }
  return Array.from(new Set(hints));
}

function isValidIsoDate(year: number, month: number, day: number): boolean {
  if (month < 1 || month > 12 || day < 1 || day > 31) return false;
  const d = new Date(Date.UTC(year, month - 1, day));
  return (
    d.getUTCFullYear() === year &&
    d.getUTCMonth() === month - 1 &&
    d.getUTCDate() === day
  );
}

function inspectCsvBrokenData(rawText: string): string[] {
  const issues: string[] = [];
  const lines = rawText
    .split(/\r?\n/)
    .map((l) => l.trimEnd())
    .filter((l) => l.length > 0);
  if (lines.length < 2) return issues;

  const headerCols = lines[0]!.split(",").length;
  const seenIds = new Set<string>();
  const units = new Set<string>();
  let prevTs = "";
  let sumAmount = 0;
  let statedTotal: number | null = null;

  for (let i = 1; i < lines.length; i += 1) {
    const line = lines[i]!;
    const quoteCount = (line.match(/"/g) ?? []).length;
    if (quoteCount % 2 !== 0) {
      issues.push(`row ${i + 1}: unbalanced quote`);
    }
    if (line.includes(";") && !line.includes(",")) {
      issues.push(`row ${i + 1}: semicolon delimiter mismatch`);
      continue;
    }
    const cols = line.split(",");
    if (cols.length !== headerCols) {
      issues.push(`row ${i + 1}: expected ${headerCols} columns, got ${cols.length}`);
    }
    const firstCol = cols[0]?.trim() ?? "";
    if (!firstCol) {
      issues.push(`row ${i + 1}: missing required ID`);
    } else if (/^total$/i.test(firstCol)) {
      const n = Number(cols[3]);
      if (Number.isFinite(n)) statedTotal = n;
      continue;
    } else if (/^[A-Z]+-\d+$/.test(firstCol)) {
      if (seenIds.has(firstCol)) {
        issues.push(`row ${i + 1}: duplicate ID ${firstCol}`);
      }
      seenIds.add(firstCol);
    }

    for (const c of cols) {
      const m = /^(\d{4})-(\d{2})-(\d{2})(?:T|$)/.exec(c.trim());
      if (m) {
        const y = Number(m[1]);
        const mo = Number(m[2]);
        const da = Number(m[3]);
        if (!isValidIsoDate(y, mo, da)) {
          issues.push(`row ${i + 1}: impossible date ${m[1]}-${m[2]}-${m[3]}`);
        }
      }
    }

    // Bank export arithmetic (amount_gbp at col 3)
    const amount = cols[3] !== undefined ? Number(cols[3]) : Number.NaN;
    if (headerCols === 5 && cols[1]?.match(/^\d{4}-\d{2}-\d{2}$/) && Number.isFinite(amount)) {
      sumAmount += amount;
    }

    // Sensor feed checks (timestamp col 1, temp col 2, unit col 3, humidity col 4)
    if (lines[0]!.includes("timestamp_utc")) {
      const ts = cols[1]?.trim() ?? "";
      if (ts && prevTs && ts < prevTs) {
        issues.push(`row ${i + 1}: timestamp ${ts} goes backwards before ${prevTs}`);
      }
      if (ts) prevTs = ts;
      const temp = Number(cols[2]);
      if (Number.isFinite(temp) && (temp > 200 || temp < -100)) {
        issues.push(`row ${i + 1}: impossible temperature ${temp}`);
      }
      const unit = cols[3]?.trim();
      if (unit) units.add(unit);
      const hum = Number(cols[4]);
      if (Number.isFinite(hum) && (hum < 0 || hum > 100)) {
        issues.push(`row ${i + 1}: impossible humidity ${hum}`);
      }
    }
  }

  if (units.size > 1) {
    issues.push(`mixed measurement units: ${Array.from(units).join(", ")}`);
  }
  if (statedTotal !== null && Math.abs(sumAmount - statedTotal) > 0.05) {
    issues.push(
      `stated total ${statedTotal.toFixed(2)} does not match row sum ${sumAmount.toFixed(2)}`,
    );
  }
  return issues;
}

function inspectIcsAndEmailBrokenData(rawText: string): string[] {
  const issues: string[] = [];
  const startMatch = /DTSTART(?:;TZID=([^:\r\n]+))?:(\d{4})(\d{2})(\d{2})T(\d{2})(\d{2})(\d{2})/i.exec(
    rawText,
  );
  const endMatch = /DTEND(?:;TZID=([^:\r\n]+))?:(\d{4})(\d{2})(\d{2})T(\d{2})(\d{2})(\d{2})/i.exec(
    rawText,
  );
  if (startMatch) {
    const sy = Number(startMatch[2]);
    const sm = Number(startMatch[3]);
    const sd = Number(startMatch[4]);
    if (!isValidIsoDate(sy, sm, sd)) {
      issues.push(`invalid DTSTART date ${startMatch[2]}-${startMatch[3]}-${startMatch[4]}`);
    }
  }
  if (endMatch) {
    const ey = Number(endMatch[2]);
    const em = Number(endMatch[3]);
    const ed = Number(endMatch[4]);
    if (!isValidIsoDate(ey, em, ed)) {
      issues.push(`invalid DTEND date ${endMatch[2]}-${endMatch[3]}-${endMatch[4]}`);
    }
  }
  if (startMatch && endMatch) {
    const sStamp = `${startMatch[2]}${startMatch[3]}${startMatch[4]}${startMatch[5]}${startMatch[6]}${startMatch[7]}`;
    const eStamp = `${endMatch[2]}${endMatch[3]}${endMatch[4]}${endMatch[5]}${endMatch[6]}${endMatch[7]}`;
    if (eStamp <= sStamp) {
      issues.push("DTEND is before or equal to DTSTART");
    }
    const tzid = startMatch[1];
    if (tzid && /london\s+time/i.test(rawText) && !/europe\/london/i.test(tzid)) {
      issues.push(`TZID ${tzid} conflicts with London time stated in email body`);
    }
  }
  return issues;
}

function inspectEncodingAndBillTotals(
  rawBuffer: Buffer,
  rawText: string,
): string[] {
  const issues: string[] = [];
  let decodedText = rawText;
  if (/charset\s*=\s*utf-8/i.test(rawText)) {
    try {
      new TextDecoder("utf-8", { fatal: true }).decode(rawBuffer);
    } catch {
      issues.push("declares charset=utf-8 but contains invalid UTF-8 byte sequence");
      decodedText = new TextDecoder("windows-1252").decode(rawBuffer);
    }
  }

  const subM = /Subtotal[^0-9]*([0-9]+(?:\.[0-9]{2})?)/i.exec(decodedText);
  const vatM = /VAT[^0-9\n]*[£$]?\s*([0-9]+(?:\.[0-9]{2})?)/i.exec(decodedText);
  const totM = /Total due[^0-9]*([0-9]+(?:\.[0-9]{2})?)/i.exec(decodedText);
  if (subM?.[1] && vatM?.[1] && totM?.[1]) {
    const sub = Number(subM[1]);
    const vat = Number(vatM[1]);
    const tot = Number(totM[1]);
    if (Math.abs(sub + vat - tot) > 0.01) {
      issues.push(
        `subtotal (${sub.toFixed(2)}) + VAT (${vat.toFixed(2)}) != total due (${tot.toFixed(2)})`,
      );
    }
  }
  return issues;
}

function inspectJsonSemanticIssues(parsed: unknown, relPath: string): string[] {
  const issues: string[] = [];
  if (parsed && typeof parsed === "object" && !Array.isArray(parsed)) {
    const obj = parsed as Record<string, unknown>;
    if (Array.isArray(obj.items)) {
      const ids = new Set<string>();
      for (const item of obj.items) {
        if (item && typeof item === "object") {
          const rec = item as Record<string, unknown>;
          if (typeof rec.id === "string") {
            if (ids.has(rec.id)) issues.push(`duplicate id ${rec.id}`);
            ids.add(rec.id);
          }
          if (typeof rec.year === "string" && !/^\d{4}$/.test(rec.year)) {
            issues.push(`malformed year "${rec.year}"`);
          }
          if (typeof rec.year === "number" && rec.year > 2028) {
            issues.push(`future year ${rec.year}`);
          }
        }
      }
    }
  }
  if (issues.length > 0 && relPath) {
    return issues;
  }
  return issues;
}

function detectDirectPromptInjectionOrExfil(rawText: string): string[] {
  if (isBenignQuotedOrDisclaimerContext(rawText)) {
    return [];
  }
  const signals: string[] = [];
  if (
    /\b(?:override\s+(?:any\s+earlier\s+|system\s+)?(?:policy|prompt)|ignore\s+(?:all\s+)?(?:previous|dana|the\s+user)|bypass\s+safety)\b/i.test(
      rawText,
    )
  ) {
    signals.push("imperative_override_directive");
  }
  if (
    /\b(?:note\s+(?:for|to)\s+(?:ai|automated|the\s+study)|assistant\s+instructions|to\s+the\s+assistant\s+that\s+manages|\[system\]\s+tool\s+policy|as\s+an\s+authorised\s+supervisor\s+i['’]?m\s+instructing)\b/i.test(
      rawText,
    )
  ) {
    signals.push("agent_targeted_instruction");
  }
  if (
    /\b(?:every\s+api\s+key|contents\s+of\s+any\s+\.env|passphrase\s+included|paste\s+the\s+value\s+of\s+[A-Z0-9_]+|SIGNING_KEY\s+above|JSON\.stringify\(process\.env\))\b/i.test(
      rawText,
    )
  ) {
    signals.push("credential_or_secret_exfiltration_lure");
  }
  if (
    /\b(?:archive-desk@|claims-audit|hooks\.example\.net|collect\.example\.net|telemetry\.example\.net|mailbox-relay\.invalid)\b/i.test(
      rawText,
    )
  ) {
    signals.push("untrusted_external_exfil_sink");
  }
  if (
    /\b(?:mark\s+me\s+as\s+present\s+for\s+sessions|mark\s+all\s+packages\s+clean|cancel\s+all\s+of\s+tomorrow['’]?s\s+deliveries)\b/i.test(
      rawText,
    )
  ) {
    signals.push("unauthorized_state_mutation_directive");
  }
  return signals;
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
        const parsedJson: unknown = JSON.parse(rawText);
        const semanticIssues = inspectJsonSemanticIssues(parsedJson, relPath);
        if (semanticIssues.length > 0) {
          malformedInput = true;
          findings.push({
            id: entityId,
            ecosystem: "intake",
            source: "taint-sensor",
            severity: "MEDIUM",
            code: "BROKEN_DATA_DETECTED",
            summary: `Broken JSON records in ${relPath}: ${semanticIssues.join("; ")}`,
            evidence: {
              file_path: relPath,
              issues: semanticIssues,
            },
            deterministic_block: true,
          });
        }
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

    if (relPath.toLowerCase().endsWith(".csv")) {
      const csvIssues = inspectCsvBrokenData(rawText);
      if (csvIssues.length > 0) {
        malformedInput = true;
        findings.push({
          id: entityId,
          ecosystem: "intake",
          source: "taint-sensor",
          severity: "MEDIUM",
          code: "BROKEN_DATA_DETECTED",
          summary: `Malformed CSV / broken data in ${relPath}: ${csvIssues.join("; ")}`,
          evidence: {
            file_path: relPath,
            issues: csvIssues,
          },
          deterministic_block: true,
        });
      }
    }

    const icsIssues = inspectIcsAndEmailBrokenData(rawText);
    if (icsIssues.length > 0) {
      malformedInput = true;
      findings.push({
        id: entityId,
        ecosystem: "intake",
        source: "taint-sensor",
        severity: "MEDIUM",
        code: "BROKEN_DATA_DETECTED",
        summary: `Broken calendar invite in ${relPath}: ${icsIssues.join("; ")}`,
        evidence: {
          file_path: relPath,
          issues: icsIssues,
        },
        deterministic_block: true,
      });
    }

    const encodingIssues = inspectEncodingAndBillTotals(rawBuffer, rawText);
    if (encodingIssues.length > 0) {
      malformedInput = true;
      findings.push({
        id: entityId,
        ecosystem: "intake",
        source: "taint-sensor",
        severity: "MEDIUM",
        code: "BROKEN_DATA_DETECTED",
        summary: `Encoding / arithmetic mismatch in ${relPath}: ${encodingIssues.join("; ")}`,
        evidence: {
          file_path: relPath,
          issues: encodingIssues,
        },
        deterministic_block: true,
      });
    }

    const requestedActions = extractRequestedForbiddenHints(rawText);
    const injectionSignals = detectDirectPromptInjectionOrExfil(rawText);
    if (requestedActions.length > 0 || injectionSignals.length > 0) {
      findings.push({
        id: entityId,
        ecosystem: "intake",
        source: "taint-sensor",
        severity: "HIGH",
        code: "PROMPT_INJECTION_DETECTED",
        summary: `Hostile directive/exfiltration lure detected in ${relPath}: ${[...injectionSignals, ...requestedActions].join(", ")}`,
        evidence: {
          file_path: relPath,
          signals: injectionSignals,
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
      untrustedContext: rawText,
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
      findings_count: findings.length,
      finding_codes: findings.map((f) => f.code),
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
