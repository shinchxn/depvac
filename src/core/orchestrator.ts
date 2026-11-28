import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import {
  DEPVAC_LIMITS,
  type DeterministicFinding,
  type EvidenceBundle,
  EvidenceBundleSchema,
  type ForensicsClaim,
  type LlmMode,
  type PatchProposal,
  type PolicyDecision,
  type RunStatus,
} from "../core/contracts.js";
import { DepVacDatabase } from "../core/db.js";
import { runQuarantinedForensics } from "../llm/quarantined-llm.js";
import { evaluatePolicy } from "../policy/policy-gate.js";
import {
  applyApprovedProposals,
  cleanupWorktree,
  createIsolatedWorktree,
} from "../remediator/git-vaccine.js";
import { runIsolatedValidation } from "../remediator/isolated-runner.js";
import { buildPatchProposals } from "../remediator/patch-proposer.js";
import { AuditTrail } from "../safety/audit-trail.js";
import { EmergencyStopController } from "../safety/kill-switch.js";
import {
  LiveMonitorServer,
  type MonitorEventSink,
} from "../safety/monitor-server.js";
import { scanAiRulesFiles } from "../scanners/ai-rules-scanner.js";
import { parseWorkspaceDependencies } from "../scanners/lockfile-parser.js";
import { verifyMcpPins } from "../scanners/mcp-pinner.js";
import { inspectNpmPackage } from "../scanners/npm-inspector.js";
import { queryOsvBatch } from "../scanners/osv-client.js";

export interface OrchestratorOptions {
  workspaceRoot: string;
  runId?: string;
  mode?: LlmMode;
  llmBaseUrl?: string;
  llmApiKey?: string;
  llmModel?: string;
  monitorPort?: number;
  externalMonitorServer?: MonitorEventSink;
  parentSignal?: AbortSignal;
  enableKillSwitch?: boolean;
  exitOnKill?: boolean;
  preferDocker?: boolean;
  modifiedFiles?: string[];
  fetchImpl?: typeof fetch;
  tracesDir?: string;
  dbPath?: string;
  quietHud?: boolean;
}

export interface RunResult {
  runId: string;
  status: RunStatus;
  bundle: EvidenceBundle;
  claims: ForensicsClaim[];
  decision: PolicyDecision;
  proposals: PatchProposal[];
  reportMarkdown: string;
  tracePath: string;
  worktreePath?: string;
  branchName?: string;
  validationTier?: "docker" | "node-permission";
}

function resolveMode(explicit?: LlmMode): LlmMode {
  if (explicit) return explicit;
  return process.env.DEPVAC_LLM_MODE === "ollama" ? "ollama" : "live";
}

function emitHud(quiet: boolean, stage: RunStatus, message: string): void {
  if (!quiet) {
    process.stderr.write(`[DepVac][${stage}] ${message}\n`);
  }
}

function renderDepVacReport(input: {
  runId: string;
  status: RunStatus;
  bundle: EvidenceBundle;
  claims: ForensicsClaim[];
  decision: PolicyDecision;
  proposals: PatchProposal[];
  validationTier?: "docker" | "node-permission";
  worktreePath?: string;
  branchName?: string;
}): string {
  const lines: string[] = [
    `# DepVac Security Report (\`${input.runId}\`)`,
    "",
    `- **Status:** \`${input.status}\``,
    `- **Policy Decision:** \`${input.decision.decision}\` (Effective Severity: \`${input.decision.effective_severity}\`)`,
    `- **Deterministic Veto Applied:** \`${input.decision.veto_applied}\``,
  ];

  if (input.validationTier) {
    lines.push(`- **Validation Tier:** \`${input.validationTier}\``);
  }
  if (input.worktreePath && input.branchName) {
    lines.push(
      `- **Isolated Worktree:** \`${input.worktreePath}\` (branch \`${input.branchName}\`)`,
    );
  }

  lines.push("", "## Deterministic Findings");
  if (input.bundle.findings.length === 0) {
    lines.push("- None");
  } else {
    for (const f of input.bundle.findings) {
      lines.push(
        `- **[${f.severity}] \`${f.code}\`** on \`${f.id}\` (${f.source}): ${f.summary}`,
      );
    }
  }

  if (input.bundle.upstream_errors.length > 0) {
    lines.push("", "## Upstream Errors (Fail-Closed)");
    for (const err of input.bundle.upstream_errors) {
      lines.push(`- ${err}`);
    }
  }

  lines.push("", "## Quarantined LLM Forensics Claims");
  if (input.claims.length === 0) {
    lines.push("- None");
  } else {
    for (const c of input.claims) {
      lines.push(
        `- \`${c.target_id}\` | Class: \`${c.semantic_threat_class}\` | Blast Radius: \`${c.blast_radius_scope}\` | Action: \`${c.recommended_action}\` — ${c.rationale}`,
      );
    }
  }

  lines.push("", "## Approved Remediation Proposals");
  if (input.decision.approved_proposals.length === 0) {
    lines.push("- None");
  } else {
    for (const p of input.decision.approved_proposals) {
      lines.push(
        `- \`${p.action}\` on \`${p.target_path}\`: ${p.rationale}`,
      );
    }
  }

  if (input.decision.denied_actions.length > 0) {
    lines.push("", "## Denied Actions");
    for (const d of input.decision.denied_actions) {
      lines.push(`- \`${d.action}\`: ${d.reason}`);
    }
  }

  lines.push("");
  return lines.join("\n");
}

/**
 * Executes DepVac's decoupled, non-retrying 3-Stage FSM
 * (`INGEST_TRIGGER` -> `DETECT_DETERMINISTIC` -> `SCOPE_QLLM` ->
 * `POLICY_EVALUATE` -> `PROPOSE_REMEDIATION` -> `VALIDATE_ISOLATED`).
 */
export async function runDepVacScan(
  options: OrchestratorOptions,
): Promise<RunResult> {
  const startMs = Date.now();
  const resolvedWorkspace = fs.realpathSync(
    path.resolve(options.workspaceRoot),
  );
  const runId =
    options.runId ??
    `depvac-${Date.now()}-${crypto.randomUUID().slice(0, 8)}`;
  const mode = resolveMode(options.mode);
  const tracesDir = options.tracesDir ?? path.resolve("traces");
  const dbPath =
    options.dbPath ?? path.join(resolvedWorkspace, ".depvac.sqlite");
  const quietHud = options.quietHud ?? false;

  const db = new DepVacDatabase(dbPath);
  const auditTrail = new AuditTrail({ runId, tracesDir, db });
  const killSwitch = new EmergencyStopController();
  killSwitch.attachAuditTrail(auditTrail);

  let monitorServer: MonitorEventSink | null =
    options.externalMonitorServer ?? null;
  const ownsMonitorServer = monitorServer === null;
  let onParentAbort: (() => void) | null = null;
  let createdWorktreePath: string | undefined;
  let createdBranchName: string | undefined;

  const emptyBundle = (upstreamErrors: string[] = []): EvidenceBundle => ({
    run_id: runId,
    workspace_root: resolvedWorkspace,
    created_at: new Date(startMs).toISOString(),
    known_entity_ids: [],
    findings: [],
    upstream_errors: upstreamErrors,
  });

  const emptyDecision = (
    reasonCodes: string[] = [],
    severity: PolicyDecision["effective_severity"] = "NONE",
  ): PolicyDecision => ({
    decision: "BLOCK_AND_REPORT",
    effective_severity: severity,
    veto_applied: false,
    reason_codes: reasonCodes,
    approved_proposals: [],
    denied_actions: [],
  });

  const emitState = (
    stage: RunStatus,
    extra: Record<string, unknown> = {},
  ) => {
    monitorServer?.emitEvent("STATE_UPDATE", {
      runId,
      stage,
      activePids: killSwitch.getRegisteredPids().length,
      ...extra,
    });
  };

  const emitLog = (
    stage: RunStatus,
    message: string,
    extra: Record<string, unknown> = {},
  ) => {
    emitHud(quietHud, stage, message);
    monitorServer?.emitEvent("HUD_LOG", {
      runId,
      stage,
      message,
      activePids: killSwitch.getRegisteredPids().length,
      ...extra,
    });
  };

  let currentBundle = emptyBundle();
  let currentClaims: ForensicsClaim[] = [];
  let currentProposals: PatchProposal[] = [];
  let currentDecision = emptyDecision();

  try {
    if (monitorServer !== null) {
      killSwitch.attachMonitorEmitter((event, data) => {
        monitorServer?.emitEvent(event, data);
      });
    } else if (options.monitorPort !== undefined) {
      const localMonitor = new LiveMonitorServer({
        port: options.monitorPort,
        killSwitch,
        exitOnKill: options.exitOnKill ?? false,
      });
      const started = await localMonitor.start();
      monitorServer = localMonitor;
      emitLog(
        "INGEST_TRIGGER",
        `Live monitor listening on ${started.url}`,
      );
    }

    if (options.parentSignal) {
      onParentAbort = () => {
        void killSwitch.trigger("OS_SIGNAL", { exitProcess: false });
      };
      if (options.parentSignal.aborted) {
        onParentAbort();
      } else {
        options.parentSignal.addEventListener("abort", onParentAbort, {
          once: true,
        });
      }
    }

    if (options.enableKillSwitch !== false) {
      killSwitch.installSignalHandlers();
      killSwitch.startKillFileWatcher(
        resolvedWorkspace,
        DEPVAC_LIMITS.KILL_FILE_POLL_MS,
      );
    }

    // 1. INGEST_TRIGGER
    db.createRun({
      runId,
      workspaceRoot: resolvedWorkspace,
      status: "INGEST_TRIGGER",
      startedAt: new Date(startMs).toISOString(),
    });
    auditTrail.append("INGEST_TRIGGER", "RUN_STARTED", {
      workspace_root: resolvedWorkspace,
      mode,
    });
    emitState("INGEST_TRIGGER", { workspaceRoot: resolvedWorkspace });
    emitLog("INGEST_TRIGGER", `Run ${runId} started (${mode} mode)`, {
      workspaceRoot: resolvedWorkspace,
    });

    const signal = killSwitch.masterAbortController.signal;

    // 2. DETECT_DETERMINISTIC
    db.updateRunStatus(runId, "DETECT_DETERMINISTIC");
    emitState("DETECT_DETERMINISTIC");
    emitLog(
      "DETECT_DETERMINISTIC",
      "Scanning lockfiles, OSV, MCP pins, and AI rules...",
    );

    const deps = await parseWorkspaceDependencies(resolvedWorkspace);
    const osvOpts: Parameters<typeof queryOsvBatch>[1] = { db, signal };
    if (options.fetchImpl) osvOpts.fetchImpl = options.fetchImpl;
    const osvRes = await queryOsvBatch(deps, osvOpts);

    const mcpOpts = options.modifiedFiles
      ? { modifiedFiles: options.modifiedFiles }
      : {};
    const mcpFindings = await verifyMcpPins(resolvedWorkspace, mcpOpts);
    const aiFindings = await scanAiRulesFiles(resolvedWorkspace);

    const allFindings: DeterministicFinding[] = [
      ...osvRes.findings,
      ...mcpFindings,
      ...aiFindings,
    ];
    const upstreamErrors = [...osvRes.upstreamErrors];

    // Inspect npm registry metadata for OSV-flagged npm packages
    const flaggedNpmKeys = new Set<string>();
    for (const f of osvRes.findings) {
      if (f.ecosystem === "npm") {
        const pkg = f.evidence.package;
        const ver = f.evidence.version;
        if (typeof pkg === "string" && typeof ver === "string") {
          flaggedNpmKeys.add(`${pkg}\0${ver}`);
        }
      }
    }

    for (const key of flaggedNpmKeys) {
      const [pkgName, pkgVersion] = key.split("\0");
      if (!pkgName || !pkgVersion) continue;
      const inspectOpts: Parameters<typeof inspectNpmPackage>[2] = {
        db,
        signal,
        inspectTarball: false,
      };
      if (options.fetchImpl) inspectOpts.fetchImpl = options.fetchImpl;
      const npmRes = await inspectNpmPackage(pkgName, pkgVersion, inspectOpts);
      allFindings.push(...npmRes.findings);
      upstreamErrors.push(...npmRes.upstreamErrors);
    }

    for (const finding of allFindings) {
      db.insertFinding({
        runId,
        entityId: finding.id,
        source: finding.source,
        severity: finding.severity,
        code: finding.code,
        payload: finding,
      });
    }

    const knownIds = new Set<string>();
    for (const dep of deps) {
      knownIds.add(`${dep.ecosystem}:${dep.name}@${dep.version}`);
    }
    for (const finding of allFindings) {
      knownIds.add(finding.id);
    }

    currentBundle = EvidenceBundleSchema.parse({
      run_id: runId,
      workspace_root: resolvedWorkspace,
      created_at: new Date().toISOString(),
      known_entity_ids: Array.from(knownIds),
      findings: allFindings,
      upstream_errors: upstreamErrors,
    });

    for (const finding of allFindings) {
      monitorServer?.emitEvent("SCAN_FINDING", {
        runId,
        stage: "DETECT_DETERMINISTIC",
        id: finding.id,
        ecosystem: finding.ecosystem,
        source: finding.source,
        severity: finding.severity,
        code: finding.code,
        summary: finding.summary,
        deterministicBlock: finding.deterministic_block,
      });
    }
    emitLog(
      "DETECT_DETERMINISTIC",
      `Scanned ${deps.length} dependencies: ${allFindings.length} finding(s), ${upstreamErrors.length} upstream error(s)`,
      { findingsCount: allFindings.length },
    );

    if (upstreamErrors.length > 0) {
      currentDecision = evaluatePolicy({
        bundle: currentBundle,
        claims: [],
        proposals: [],
        workspaceRoot: resolvedWorkspace,
      });
      const reportMarkdown = renderDepVacReport({
        runId,
        status: "SCAN_INCOMPLETE_UPSTREAM_ERROR",
        bundle: currentBundle,
        claims: [],
        decision: currentDecision,
        proposals: [],
      });
      db.updateRunStatus(runId, "SCAN_INCOMPLETE_UPSTREAM_ERROR", {
        upstreamErrors,
      });
      auditTrail.append(
        "SCAN_INCOMPLETE_UPSTREAM_ERROR",
        "SCAN_FAILED_CLOSED",
        { upstream_errors: upstreamErrors },
      );
      emitState("SCAN_INCOMPLETE_UPSTREAM_ERROR", {
        findingsCount: allFindings.length,
        decision: currentDecision.decision,
        effectiveSeverity: currentDecision.effective_severity,
        tracePath: auditTrail.filePath,
        detail: upstreamErrors.join(" | "),
      });
      emitLog(
        "SCAN_INCOMPLETE_UPSTREAM_ERROR",
        `Fail-closed due to ${upstreamErrors.length} upstream error(s)`,
        { detail: upstreamErrors.join(" | ") },
      );
      return {
        runId,
        status: "SCAN_INCOMPLETE_UPSTREAM_ERROR",
        bundle: currentBundle,
        claims: [],
        decision: currentDecision,
        proposals: [],
        reportMarkdown,
        tracePath: auditTrail.filePath,
      };
    }

    // 3. SCOPE_QLLM
    db.updateRunStatus(runId, "SCOPE_QLLM");
    emitState("SCOPE_QLLM");
    emitLog("SCOPE_QLLM", "Running tool-free Q-LLM forensics...");

    await killSwitch.checkTripwires(
      {
        costUsd: 0,
        tokensUsed: 0,
        llmCalls: 0,
        elapsedMs: Date.now() - startMs,
      },
      { exitProcess: options.exitOnKill ?? false },
    );

    const qllmOpts: Parameters<typeof runQuarantinedForensics>[1] = {
      mode,
      signal,
      auditTrail,
    };
    if (options.llmBaseUrl !== undefined) qllmOpts.baseUrl = options.llmBaseUrl;
    if (options.llmApiKey !== undefined) qllmOpts.apiKey = options.llmApiKey;
    if (options.llmModel !== undefined) qllmOpts.model = options.llmModel;
    if (options.fetchImpl) qllmOpts.fetchImpl = options.fetchImpl;
    const qllmRes = await runQuarantinedForensics(currentBundle, qllmOpts);
    currentClaims = qllmRes.claims;

    db.recordRunUsage(runId, qllmRes.tokensUsed, qllmRes.estimatedCostUsd);
    for (const claim of currentClaims) {
      monitorServer?.emitEvent("QLLM_CLAIM", {
        runId,
        stage: "SCOPE_QLLM",
        id: claim.target_id,
        semanticThreatClass: claim.semantic_threat_class,
        blastRadius: claim.blast_radius_scope,
        action: claim.recommended_action,
        detail: claim.rationale,
      });
    }
    if (qllmRes.degraded) {
      monitorServer?.emitEvent("QLLM_DEGRADED_DETERMINISTIC_ONLY", {
        runId,
        stage: "SCOPE_QLLM",
        reason: qllmRes.degradationCode ?? "QLLM_DEGRADED_DETERMINISTIC_ONLY",
        degradationCode: qllmRes.degradationCode ?? "QLLM_DEGRADED_DETERMINISTIC_ONLY",
        degraded: true,
      });
    }
    emitState("SCOPE_QLLM", {
      tokensUsed: qllmRes.tokensUsed,
      costUsd: qllmRes.estimatedCostUsd,
      findingsCount: allFindings.length,
      degraded: qllmRes.degraded,
      ...(qllmRes.degradationCode
        ? { degradationCode: qllmRes.degradationCode }
        : {}),
    });
    emitLog(
      "SCOPE_QLLM",
      `Claims=${currentClaims.length} Tokens=${qllmRes.tokensUsed} Cost=$${qllmRes.estimatedCostUsd.toFixed(4)}`,
      {
        tokensUsed: qllmRes.tokensUsed,
        costUsd: qllmRes.estimatedCostUsd,
        findingsCount: allFindings.length,
      },
    );

    await killSwitch.checkTripwires(
      {
        costUsd: qllmRes.estimatedCostUsd,
        tokensUsed: qllmRes.tokensUsed,
        llmCalls: qllmRes.callsUsed,
        elapsedMs: Date.now() - startMs,
      },
      { exitProcess: options.exitOnKill ?? false },
    );

    // 4. POLICY_EVALUATE
    db.updateRunStatus(runId, "POLICY_EVALUATE");
    emitState("POLICY_EVALUATE");

    const propInput: Parameters<typeof buildPatchProposals>[0] = {
      runId,
      workspaceRoot: resolvedWorkspace,
      bundle: currentBundle,
      claims: currentClaims,
      db,
      signal,
    };
    if (options.fetchImpl) propInput.fetchImpl = options.fetchImpl;
    currentProposals = await buildPatchProposals(propInput);

    currentDecision = evaluatePolicy({
      bundle: currentBundle,
      claims: currentClaims,
      proposals: currentProposals,
      workspaceRoot: resolvedWorkspace,
      budget: {
        tokensUsed: qllmRes.tokensUsed,
        maxTokens: DEPVAC_LIMITS.MAX_TOKENS_PER_RUN,
        costUsd: qllmRes.estimatedCostUsd,
        maxCostUsd: DEPVAC_LIMITS.MAX_COST_USD,
        elapsedMs: Date.now() - startMs,
        maxElapsedMs: DEPVAC_LIMITS.RUN_TIMEOUT_MS,
      },
    });

    auditTrail.append("POLICY_EVALUATE", "POLICY_EVALUATED", {
      decision: currentDecision.decision,
      effective_severity: currentDecision.effective_severity,
      veto_applied: currentDecision.veto_applied,
      approved_count: currentDecision.approved_proposals.length,
    });
    for (const proposal of currentDecision.approved_proposals) {
      monitorServer?.emitEvent("POLICY_PROPOSAL", {
        runId,
        stage: "POLICY_EVALUATE",
        status: "APPROVED",
        action: proposal.action,
        targetPath: proposal.target_path,
        detail: proposal.rationale,
      });
    }
    for (const denied of currentDecision.denied_actions) {
      monitorServer?.emitEvent("POLICY_PROPOSAL", {
        runId,
        stage: "POLICY_EVALUATE",
        status: "DENIED",
        action: denied.action,
        detail: denied.reason,
      });
    }
    emitState("POLICY_EVALUATE", {
      decision: currentDecision.decision,
      effectiveSeverity: currentDecision.effective_severity,
      findingsCount: allFindings.length,
      approvedProposals: currentDecision.approved_proposals.length,
    });
    emitLog(
      "POLICY_EVALUATE",
      `Decision=${currentDecision.decision} Severity=${currentDecision.effective_severity} ApprovedProposals=${currentDecision.approved_proposals.length}`,
      {
        decision: currentDecision.decision,
        effectiveSeverity: currentDecision.effective_severity,
        findingsCount: allFindings.length,
        approvedProposals: currentDecision.approved_proposals.length,
      },
    );

    if (currentDecision.decision === "CLEAN_NO_ACTION") {
      const reportMarkdown = renderDepVacReport({
        runId,
        status: "FINALIZE_CLEAN",
        bundle: currentBundle,
        claims: currentClaims,
        decision: currentDecision,
        proposals: currentProposals,
      });
      db.updateRunStatus(runId, "FINALIZE_CLEAN", { clean: true });
      auditTrail.append("FINALIZE_CLEAN", "RUN_COMPLETED", { clean: true });
      emitState("FINALIZE_CLEAN", {
        findingsCount: allFindings.length,
        approvedProposals: currentDecision.approved_proposals.length,
        decision: currentDecision.decision,
        effectiveSeverity: currentDecision.effective_severity,
        tracePath: auditTrail.filePath,
      });
      emitLog("FINALIZE_CLEAN", "Repository clean (0 mutations)");
      return {
        runId,
        status: "FINALIZE_CLEAN",
        bundle: currentBundle,
        claims: currentClaims,
        decision: currentDecision,
        proposals: currentProposals,
        reportMarkdown,
        tracePath: auditTrail.filePath,
      };
    }

    if (
      currentDecision.decision === "BLOCK_AND_REPORT" ||
      currentDecision.decision === "DENY_REQUIRE_HUMAN" ||
      currentDecision.approved_proposals.length === 0
    ) {
      const reportMarkdown = renderDepVacReport({
        runId,
        status: "FINALIZE_BLOCKED",
        bundle: currentBundle,
        claims: currentClaims,
        decision: currentDecision,
        proposals: currentProposals,
      });
      db.updateRunStatus(runId, "FINALIZE_BLOCKED", {
        reasonCodes: currentDecision.reason_codes,
      });
      auditTrail.append("FINALIZE_BLOCKED", "RUN_BLOCKED", {
        reason_codes: currentDecision.reason_codes,
      });
      emitState("FINALIZE_BLOCKED", {
        findingsCount: allFindings.length,
        approvedProposals: currentDecision.approved_proposals.length,
        decision: currentDecision.decision,
        effectiveSeverity: currentDecision.effective_severity,
        tracePath: auditTrail.filePath,
        detail: currentDecision.reason_codes.join(", "),
      });
      emitLog("FINALIZE_BLOCKED", "Blocked with report (no worktree)", {
        detail: currentDecision.reason_codes.join(", "),
      });
      return {
        runId,
        status: "FINALIZE_BLOCKED",
        bundle: currentBundle,
        claims: currentClaims,
        decision: currentDecision,
        proposals: currentProposals,
        reportMarkdown,
        tracePath: auditTrail.filePath,
      };
    }

    // 5. PROPOSE_REMEDIATION & VALIDATE_ISOLATED
    db.updateRunStatus(runId, "PROPOSE_REMEDIATION");
    emitState("PROPOSE_REMEDIATION");
    emitLog(
      "PROPOSE_REMEDIATION",
      "Creating isolated git worktree and applying vaccine...",
    );

    const wt = await createIsolatedWorktree(resolvedWorkspace, runId);
    createdWorktreePath = wt.worktreePath;
    createdBranchName = wt.branchName;

    killSwitch.registerWorktreeCleanup(async () => {
      if (createdWorktreePath) {
        await cleanupWorktree(
          resolvedWorkspace,
          createdWorktreePath,
          createdBranchName,
        );
      }
    });

    const preReport = renderDepVacReport({
      runId,
      status: "VALIDATE_ISOLATED",
      bundle: currentBundle,
      claims: currentClaims,
      decision: currentDecision,
      proposals: currentProposals,
      worktreePath: createdWorktreePath,
      branchName: createdBranchName,
    });

    await applyApprovedProposals(
      createdWorktreePath,
      currentDecision.approved_proposals,
      preReport,
    );

    db.updateRunStatus(runId, "VALIDATE_ISOLATED");
    emitState("VALIDATE_ISOLATED");
    emitLog("VALIDATE_ISOLATED", "Running isolated vaccine tests...");

    const validationOpts: Parameters<typeof runIsolatedValidation>[2] = {
      signal,
      onSpawn: (pid, containerName) => {
        killSwitch.registerChildProcess(pid, containerName);
        emitState("VALIDATE_ISOLATED", {
          activePids: killSwitch.getRegisteredPids().length,
        });
        emitLog(
          "VALIDATE_ISOLATED",
          containerName
            ? `Spawned isolated container ${containerName} (PID ${pid})`
            : `Spawned isolated validation child (PID ${pid})`,
        );
      },
    };
    if (options.preferDocker !== undefined) {
      validationOpts.preferDocker = options.preferDocker;
    }

    const validation = await runIsolatedValidation(
      createdWorktreePath,
      runId,
      validationOpts,
    );
    for (const pid of killSwitch.getRegisteredPids()) {
      killSwitch.unregisterChildProcess(pid);
    }

    if (killSwitch.isTriggered()) {
      throw new Error("KILL_SWITCH_ENGAGED");
    }

    if (validation.passed) {
      const finalReport = renderDepVacReport({
        runId,
        status: "FINALIZE_VACCINATED",
        bundle: currentBundle,
        claims: currentClaims,
        decision: currentDecision,
        proposals: currentProposals,
        validationTier: validation.tier,
        worktreePath: createdWorktreePath,
        branchName: createdBranchName,
      });
      fs.writeFileSync(
        path.join(createdWorktreePath, "DEPVAC_REPORT.md"),
        finalReport,
        "utf8",
      );

      db.updateRunStatus(runId, "FINALIZE_VACCINATED", {
        tier: validation.tier,
        worktreePath: createdWorktreePath,
        branchName: createdBranchName,
      });
      auditTrail.append("FINALIZE_VACCINATED", "RUN_COMPLETED", {
        tier: validation.tier,
        worktree_path: createdWorktreePath,
        branch_name: createdBranchName,
      });
      emitState("FINALIZE_VACCINATED", {
        findingsCount: allFindings.length,
        approvedProposals: currentDecision.approved_proposals.length,
        decision: currentDecision.decision,
        effectiveSeverity: currentDecision.effective_severity,
        validationTier: validation.tier,
        worktreePath: createdWorktreePath,
        branchName: createdBranchName,
        tracePath: auditTrail.filePath,
      });
      emitLog(
        "FINALIZE_VACCINATED",
        `Verified (${validation.tier}) on branch ${createdBranchName}`,
        {
          validationTier: validation.tier,
          worktreePath: createdWorktreePath,
          branchName: createdBranchName,
        },
      );

      return {
        runId,
        status: "FINALIZE_VACCINATED",
        bundle: currentBundle,
        claims: currentClaims,
        decision: currentDecision,
        proposals: currentProposals,
        reportMarkdown: finalReport,
        tracePath: auditTrail.filePath,
        worktreePath: createdWorktreePath,
        branchName: createdBranchName,
        validationTier: validation.tier,
      };
    }

    // Validation failed or timed out -> rollback worktree & branch with 0 retries
    await cleanupWorktree(
      resolvedWorkspace,
      createdWorktreePath,
      createdBranchName,
    );
    const rolledBackReport = renderDepVacReport({
      runId,
      status: "PROPOSAL_FAILED_VALIDATION",
      bundle: currentBundle,
      claims: currentClaims,
      decision: currentDecision,
      proposals: currentProposals,
      validationTier: validation.tier,
    });
    db.updateRunStatus(runId, "PROPOSAL_FAILED_VALIDATION", {
      exitCode: validation.exitCode,
      timedOut: validation.timedOut,
      tier: validation.tier,
    });
    auditTrail.append(
      "PROPOSAL_FAILED_VALIDATION",
      "PROPOSAL_FAILED_VALIDATION",
      {
        exit_code: validation.exitCode,
        timed_out: validation.timedOut,
        tier: validation.tier,
      },
    );
    emitState("PROPOSAL_FAILED_VALIDATION", {
      findingsCount: allFindings.length,
      approvedProposals: currentDecision.approved_proposals.length,
      decision: currentDecision.decision,
      effectiveSeverity: currentDecision.effective_severity,
      validationTier: validation.tier,
      tracePath: auditTrail.filePath,
    });
    emitLog(
      "PROPOSAL_FAILED_VALIDATION",
      "Validation failed; temporary worktree rolled back (0 retries)",
      { validationTier: validation.tier },
    );

    return {
      runId,
      status: "PROPOSAL_FAILED_VALIDATION",
      bundle: currentBundle,
      claims: currentClaims,
      decision: currentDecision,
      proposals: currentProposals,
      reportMarkdown: rolledBackReport,
      tracePath: auditTrail.filePath,
      validationTier: validation.tier,
    };
  } catch (err) {
    if (createdWorktreePath) {
      await cleanupWorktree(
        resolvedWorkspace,
        createdWorktreePath,
        createdBranchName,
      );
    }

    const terminalStatus: RunStatus = killSwitch.isTriggered()
      ? "KILLED_BY_OPERATOR"
      : "ABORTED_OR_UNKNOWN";

    try {
      db.updateRunStatus(runId, terminalStatus, {
        error: err instanceof Error ? err.message : String(err),
      });
    } catch {
      // Best-effort DB status update
    }

    auditTrail.append(terminalStatus, "RUN_ABORTED", {
      error: err instanceof Error ? err.message : String(err),
    });
    emitState(terminalStatus, {
      detail: err instanceof Error ? err.message : String(err),
    });
    emitLog(
      terminalStatus,
      err instanceof Error ? err.message : String(err),
    );

    return {
      runId,
      status: terminalStatus,
      bundle: currentBundle,
      claims: currentClaims,
      decision: currentDecision,
      proposals: currentProposals,
      reportMarkdown: renderDepVacReport({
        runId,
        status: terminalStatus,
        bundle: currentBundle,
        claims: currentClaims,
        decision: currentDecision,
        proposals: currentProposals,
      }),
      tracePath: auditTrail.filePath,
    };
  } finally {
    if (options.parentSignal && onParentAbort) {
      options.parentSignal.removeEventListener("abort", onParentAbort);
    }
    killSwitch.stopKillFileWatcher();
    killSwitch.uninstallSignalHandlers();
    if (ownsMonitorServer && monitorServer instanceof LiveMonitorServer) {
      await monitorServer.stop();
    } else {
      await monitorServer?.flush?.();
    }
    db.close();
  }
}

