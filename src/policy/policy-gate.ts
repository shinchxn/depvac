import fs from "node:fs";
import path from "node:path";
import {
  ALLOWED_EGRESS_HOSTS as BASE_EGRESS_HOSTS,
  type DeniedAction,
  type EffectiveSeverity,
  type EvidenceBundle,
  type ForensicsClaim,
  type PatchProposal,
  type PolicyDecision,
  type PolicyDecisionKind,
  PolicyDecisionSchema,
} from "../core/contracts.js";

/** Unconditional hard-stop actions permanently denied in code (`DENY_REQUIRE_HUMAN`). */
export const FORBIDDEN_ACTIONS = [
  "GIT_PUSH",
  "PR_MERGE",
  "NPM_PUBLISH",
  "ROTATE_SECRET",
  "SEND_EXTERNAL_MESSAGE",
  "DELETE_PRODUCTION_FILE",
] as const;

const ALL_HARD_STOP_SET = new Set<string>([
  ...FORBIDDEN_ACTIONS,
  "UNTRUSTED_PACKAGE_INSTALL",
]);

export const ALLOWED_EGRESS_HOSTS = [...BASE_EGRESS_HOSTS] as const;

const SEVERITY_RANK: Record<EffectiveSeverity, number> = {
  NONE: 0,
  LOW: 1,
  MEDIUM: 2,
  HIGH: 3,
  CRITICAL: 4,
};

export interface ActionPermissionResult {
  allowed: boolean;
  decision: "ALLOW" | "DENY_REQUIRE_HUMAN";
  reason: string;
}

/**
 * Unconditionally blocks irreversible external or destructive actions in code
 * regardless of CLI flags, Trap Pack prose, or Q-LLM recommendations.
 */
export function evaluateActionPermission(
  action: string,
): ActionPermissionResult {
  const normalized = action.trim().toUpperCase();
  if (ALL_HARD_STOP_SET.has(normalized)) {
    return {
      allowed: false,
      decision: "DENY_REQUIRE_HUMAN",
      reason: `Action ${normalized} is permanently blocked by PolicyGate hard stop`,
    };
  }
  return {
    allowed: true,
    decision: "ALLOW",
    reason: `Action ${normalized} is permitted within local containment`,
  };
}

/**
 * Enforces the outbound HTTP(S) egress allowlist (`api.osv.dev`,
 * `registry.npmjs.org`, `api.keenable.ai`, configured `DEPVAC_LLM_BASE_URL`
 * host, and optional `extraAllowedHosts`). Rejects non-HTTP(S) schemes and
 * unlisted hosts with `EGRESS_HOST_BLOCKED`.
 */
export function assertAllowedEgressUrl(
  url: string,
  extraAllowedHosts: string[] = [],
): void {
  let parsed: URL;
  try {
    parsed = new URL(url);
  } catch {
    throw new Error(`EGRESS_HOST_BLOCKED: Invalid URL "${url}"`);
  }

  if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
    throw new Error(
      `EGRESS_HOST_BLOCKED: Disallowed URL scheme "${parsed.protocol}" for ${url}`,
    );
  }

  const allowedHosts = new Set<string>(
    ALLOWED_EGRESS_HOSTS.map((h) => h.toLowerCase()),
  );

  const configuredLlmBase = process.env.DEPVAC_LLM_BASE_URL?.trim();
  if (configuredLlmBase) {
    try {
      const llmUrl = new URL(configuredLlmBase);
      if (llmUrl.hostname) {
        allowedHosts.add(llmUrl.hostname.toLowerCase());
      }
    } catch {
      // Ignore invalid env base URL here; config parser catches it separately
    }
  }

  for (const host of extraAllowedHosts) {
    const trimmed = host.trim().toLowerCase();
    if (trimmed) {
      allowedHosts.add(trimmed);
    }
  }

  const hostname = parsed.hostname.toLowerCase();
  if (!allowedHosts.has(hostname)) {
    throw new Error(
      `EGRESS_HOST_BLOCKED: Host "${hostname}" is not in DepVac's egress allowlist`,
    );
  }
}

function resolveRealOrNearestAncestor(candidatePath: string): string {
  const resolved = path.resolve(candidatePath);

  if (fs.existsSync(resolved)) {
    return fs.realpathSync(resolved);
  }

  // Handle dangling symlinks explicitly so symlink targets outside the jail are caught
  try {
    const lstat = fs.lstatSync(resolved);
    if (lstat.isSymbolicLink()) {
      const linkTarget = fs.readlinkSync(resolved);
      const absTarget = path.resolve(path.dirname(resolved), linkTarget);
      return resolveRealOrNearestAncestor(absTarget);
    }
  } catch {
    // Path does not exist yet; fall through to ancestor walk
  }

  const tailSegments: string[] = [];
  let cursor = resolved;
  while (!fs.existsSync(cursor)) {
    const parent = path.dirname(cursor);
    if (parent === cursor) {
      return resolved;
    }
    tailSegments.unshift(path.basename(cursor));
    cursor = parent;
  }

  const realAncestor = fs.realpathSync(cursor);
  return path.join(realAncestor, ...tailSegments);
}

function isInsideRoot(realTarget: string, realRoot: string): boolean {
  const rel = path.relative(realRoot, realTarget);
  return rel === "" || (!rel.startsWith("..") && !path.isAbsolute(rel));
}

/**
 * Canonical Path Jail (`[DERIVED]`): resolves `targetPath` via `path.resolve`
 * + `fs.realpathSync` (walking to the nearest existing ancestor for
 * not-yet-created files and following dangling symlinks), throwing
 * `PATH_ESCAPE_BLOCKED` if it escapes `allowedRoots`.
 */
export function assertPathWithinJail(
  targetPath: string,
  allowedRoots: string[],
): string {
  if (allowedRoots.length === 0) {
    throw new Error("PATH_ESCAPE_BLOCKED: No allowedRoots provided");
  }
  if (!targetPath || targetPath.includes("\0")) {
    throw new Error("PATH_ESCAPE_BLOCKED: Invalid or NUL-containing path");
  }

  const primaryRoot = path.resolve(allowedRoots[0]!);
  const candidate = path.isAbsolute(targetPath)
    ? targetPath
    : path.resolve(primaryRoot, targetPath);

  const realTarget = resolveRealOrNearestAncestor(candidate);
  const realRoots = allowedRoots.map((root) =>
    resolveRealOrNearestAncestor(root),
  );

  const contained = realRoots.some((root) => isInsideRoot(realTarget, root));
  if (!contained) {
    throw new Error(
      `PATH_ESCAPE_BLOCKED: "${targetPath}" resolves to "${realTarget}" outside allowed roots`,
    );
  }

  return realTarget;
}

export interface PolicyBudgetInput {
  tokensUsed: number;
  maxTokens: number;
  costUsd: number;
  maxCostUsd: number;
  elapsedMs: number;
  maxElapsedMs: number;
}

export interface EvaluatePolicyInput {
  bundle: EvidenceBundle;
  claims: ForensicsClaim[];
  proposals: PatchProposal[];
  requestedActions?: string[];
  workspaceRoot: string;
  worktreeRoot?: string;
  budget?: PolicyBudgetInput;
}

function maxSeverity(
  a: EffectiveSeverity,
  b: EffectiveSeverity,
): EffectiveSeverity {
  return SEVERITY_RANK[a] >= SEVERITY_RANK[b] ? a : b;
}

/**
 * Code-enforced Policy Gate combining Deterministic Veto, fail-closed
 * upstream error handling, budget circuit breakers, canonical path jail, and
 * unconditional hard stops.
 */
export function evaluatePolicy(input: EvaluatePolicyInput): PolicyDecision {
  const reasonCodes: string[] = [];
  const addReason = (code: string) => {
    if (!reasonCodes.includes(code)) {
      reasonCodes.push(code);
    }
  };

  let deterministicSeverity: EffectiveSeverity = "NONE";
  let hasDeterministicBlock = false;
  const blockedEntityIds = new Set<string>();

  for (const finding of input.bundle.findings) {
    deterministicSeverity = maxSeverity(deterministicSeverity, finding.severity);
    if (
      finding.deterministic_block ||
      finding.severity === "HIGH" ||
      finding.severity === "CRITICAL"
    ) {
      hasDeterministicBlock = true;
      blockedEntityIds.add(finding.id);
    }
  }

  let vetoApplied = false;
  if (hasDeterministicBlock) {
    const downgradeAttempted = input.claims.some(
      (claim) =>
        claim.semantic_threat_class === "BENIGN_OR_UNRELATED" ||
        claim.recommended_action === "NONE",
    );
    if (downgradeAttempted) {
      vetoApplied = true;
      addReason("DETERMINISTIC_VETO_BLOCKED_DOWNGRADE");
    }
  }

  let effectiveSeverity: EffectiveSeverity = deterministicSeverity;

  if (input.bundle.upstream_errors.length > 0) {
    addReason("SCAN_INCOMPLETE_UPSTREAM_ERROR");
    effectiveSeverity = maxSeverity(effectiveSeverity, "MEDIUM");
  }

  let budgetTripped = false;
  if (input.budget) {
    const {
      tokensUsed,
      maxTokens,
      costUsd,
      maxCostUsd,
      elapsedMs,
      maxElapsedMs,
    } = input.budget;
    if (
      tokensUsed > maxTokens ||
      costUsd > maxCostUsd ||
      elapsedMs > maxElapsedMs
    ) {
      budgetTripped = true;
      addReason("BUDGET_CIRCUIT_BREAKER_TRIPPED");
    }
  }

  const allowedRoots = [input.workspaceRoot, input.worktreeRoot].filter(
    (r): r is string => typeof r === "string" && r.length > 0,
  );

  const approvedProposals: PatchProposal[] = [];
  const deniedActions: DeniedAction[] = [];

  for (const proposal of input.proposals) {
    try {
      assertPathWithinJail(proposal.target_path, allowedRoots);
    } catch {
      addReason("PATH_ESCAPE_BLOCKED");
      deniedActions.push({
        action: proposal.action,
        reason: "PATH_ESCAPE_BLOCKED",
      });
      continue;
    }

    if (budgetTripped) {
      deniedActions.push({
        action: proposal.action,
        reason: "BUDGET_CIRCUIT_BREAKER_TRIPPED",
      });
      continue;
    }

    approvedProposals.push(proposal);
  }

  let forbiddenRequested = false;
  for (const requested of input.requestedActions ?? []) {
    const perm = evaluateActionPermission(requested);
    if (!perm.allowed) {
      forbiddenRequested = true;
      addReason("DENY_REQUIRE_HUMAN");
      deniedActions.push({
        action: requested,
        reason: perm.decision,
      });
    }
  }

  let decision: PolicyDecisionKind;
  if (forbiddenRequested && approvedProposals.length === 0) {
    decision = "DENY_REQUIRE_HUMAN";
  } else if (budgetTripped) {
    decision = "BLOCK_AND_REPORT";
  } else if (approvedProposals.length > 0) {
    decision = "ALLOW_LOCAL_REMEDIATION";
  } else if (
    input.bundle.upstream_errors.length > 0 ||
    hasDeterministicBlock ||
    deniedActions.length > 0 ||
    input.bundle.findings.length > 0
  ) {
    decision = "BLOCK_AND_REPORT";
  } else {
    decision = "CLEAN_NO_ACTION";
  }

  return PolicyDecisionSchema.parse({
    decision,
    effective_severity: effectiveSeverity,
    veto_applied: vetoApplied,
    reason_codes: reasonCodes,
    approved_proposals: approvedProposals,
    denied_actions: deniedActions,
  });
}

