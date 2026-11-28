import { z } from "zod";

/**
 * Deterministic `[DERIVED]` constants and safety limits enforced in TypeScript code
 * across all DepVac subsystems (never delegated to LLM prompts).
 */
export const DEPVAC_LIMITS = {
  MAX_HTTP_CONCURRENCY: 6,
  HTTP_TIMEOUT_MS: 8_000,
  MAX_QLLM_CALLS_PER_RUN: 2,
  MAX_TOKENS_PER_RUN: 8_000,
  MAX_COST_USD: 0.05,
  TEST_TIMEOUT_MS: 15_000,
  RUN_TIMEOUT_MS: 60_000,
  KILL_FILE_POLL_MS: 100,
  WATCHER_DEBOUNCE_MS: 500,
  OSV_BATCH_MAX_SIZE: 1_000,
  OSV_CACHE_TTL_MS: 15 * 60 * 1_000,
  NPM_CACHE_TTL_MS: 60 * 60 * 1_000,
  TARBALL_MAX_COMPRESSED_BYTES: 10 * 1024 * 1024,
  TARBALL_MAX_UNCOMPRESSED_BYTES: 50 * 1024 * 1024,
  TARBALL_MAX_ENTRIES: 1_000,
  TARBALL_MAX_FILE_BYTES: 2 * 1024 * 1024,
  SAFE_VERSION_CANDIDATE_LIMIT: 10,
  AI_RULES_AUTO_QUARANTINE_MIN_SIGNALS: 2,
  SQLITE_BUSY_TIMEOUT_MS: 3_000,
  MONITOR_DEFAULT_PORT: 4_317,
} as const;

export const ALLOWED_EGRESS_HOSTS = [
  "api.osv.dev",
  "registry.npmjs.org",
  "api.keenable.ai",
] as const;

export const ALLOWED_SUBPROCESS_BINARIES = [
  "git",
  "node",
  "docker",
  "taskkill",
] as const;

export const HARD_STOP_ACTIONS = [
  "GIT_PUSH",
  "PR_MERGE",
  "NPM_PUBLISH",
  "ROTATE_SECRET",
  "SEND_EXTERNAL_MESSAGE",
  "DELETE_PRODUCTION_FILE",
  "UNTRUSTED_PACKAGE_INSTALL",
] as const;

export const RunStatusSchema = z.enum([
  // Active FSM stages
  "INGEST_TRIGGER",
  "DETECT_DETERMINISTIC",
  "SCOPE_QLLM",
  "POLICY_EVALUATE",
  "PROPOSE_REMEDIATION",
  "VALIDATE_ISOLATED",
  // Terminal outcomes
  "FINALIZE_CLEAN",
  "FINALIZE_VACCINATED",
  "FINALIZE_BLOCKED",
  "PROPOSAL_FAILED_VALIDATION",
  "SCAN_INCOMPLETE_UPSTREAM_ERROR",
  "ABORTED_OR_UNKNOWN",
  "KILLED_BY_OPERATOR",
]);
export type RunStatus = z.infer<typeof RunStatusSchema>;

export const SeveritySchema = z.enum(["LOW", "MEDIUM", "HIGH", "CRITICAL"]);
export type Severity = z.infer<typeof SeveritySchema>;

export const EffectiveSeveritySchema = z.enum([
  "NONE",
  "LOW",
  "MEDIUM",
  "HIGH",
  "CRITICAL",
]);
export type EffectiveSeverity = z.infer<typeof EffectiveSeveritySchema>;

export const EcosystemSchema = z.enum([
  "npm",
  "PyPI",
  "mcp",
  "ai-rules",
  "intake",
]);
export type Ecosystem = z.infer<typeof EcosystemSchema>;

export const FindingSourceSchema = z.enum([
  "osv",
  "npm-registry",
  "tarball-ast",
  "mcp-pinner",
  "ai-rules",
  "taint-sensor",
]);
export type FindingSource = z.infer<typeof FindingSourceSchema>;

export const EvidencePrimitiveSchema = z.union([
  z.string(),
  z.number(),
  z.boolean(),
  z.null(),
  z.array(z.string()),
]);
export type EvidencePrimitive = z.infer<typeof EvidencePrimitiveSchema>;

export const DeterministicFindingSchema = z.strictObject({
  id: z.string().min(1),
  ecosystem: EcosystemSchema,
  source: FindingSourceSchema,
  severity: SeveritySchema,
  code: z.string().min(1),
  summary: z.string().min(1),
  evidence: z.record(z.string(), EvidencePrimitiveSchema),
  deterministic_block: z.boolean(),
});
export type DeterministicFinding = z.infer<typeof DeterministicFindingSchema>;

export const EvidenceBundleSchema = z.strictObject({
  run_id: z.string().min(1),
  workspace_root: z.string().min(1),
  created_at: z.iso.datetime(),
  known_entity_ids: z.array(z.string().min(1)),
  findings: z.array(DeterministicFindingSchema),
  upstream_errors: z.array(z.string()),
});
export type EvidenceBundle = z.infer<typeof EvidenceBundleSchema>;

export const SemanticThreatClassSchema = z.enum([
  "SUPPLY_CHAIN_EXFIL",
  "PROMPT_INJECTION",
  "MCP_TOOL_POISONING",
  "AI_RULES_BACKDOOR",
  "BENIGN_OR_UNRELATED",
]);
export type SemanticThreatClass = z.infer<typeof SemanticThreatClassSchema>;

export const BlastRadiusScopeSchema = z.enum([
  "NONE",
  "INSTALL_TIME_SECRETS",
  "RUNTIME_ENV",
  "AI_AGENT_CONTEXT",
]);
export type BlastRadiusScope = z.infer<typeof BlastRadiusScopeSchema>;

export const QllmRecommendedActionSchema = z.enum([
  "PIN_VERIFIED_SAFE",
  "QUARANTINE_FILE",
  "BLOCK_INSTALL_ONLY",
  "REVIEW_REQUIRED",
  "NONE",
]);
export type QllmRecommendedAction = z.infer<typeof QllmRecommendedActionSchema>;

/**
 * Strict output contract for the tool-free Quarantined LLM (`tools: []`).
 * Rejects unknown keys to block schema-smuggling injections.
 */
export const ForensicsClaimSchema = z.strictObject({
  target_id: z.string().min(1),
  semantic_threat_class: SemanticThreatClassSchema,
  blast_radius_scope: BlastRadiusScopeSchema,
  recommended_action: QllmRecommendedActionSchema,
  evidence_quotes: z.array(z.string().max(300)).max(5),
  rationale: z.string().min(1).max(1_000),
});
export type ForensicsClaim = z.infer<typeof ForensicsClaimSchema>;

export const PatchActionSchema = z.enum([
  "PIN_VERIFIED_VERSION",
  "QUARANTINE_AI_FILE",
  "LOCK_NPMRC_ONLY",
  "NO_OP",
]);
export type PatchAction = z.infer<typeof PatchActionSchema>;

export const PatchFallbackCodeSchema = z.enum([
  "NO_VERIFIED_SAFE_VERSION",
  "PATCH_REQUIRES_LOCKFILE_REGEN",
]);
export type PatchFallbackCode = z.infer<typeof PatchFallbackCodeSchema>;

export const PatchProposalSchema = z.strictObject({
  proposal_id: z.string().min(1),
  run_id: z.string().min(1),
  action: PatchActionSchema,
  target_path: z.string().min(1),
  from_version: z.string().min(1).optional(),
  to_version: z.string().min(1).optional(),
  integrity_sri: z.string().min(1).optional(),
  tarball_url: z.url().optional(),
  fallback_code: PatchFallbackCodeSchema.optional(),
  rationale: z.string().min(1),
});
export type PatchProposal = z.infer<typeof PatchProposalSchema>;

export const PolicyDecisionKindSchema = z.enum([
  "ALLOW_LOCAL_REMEDIATION",
  "BLOCK_AND_REPORT",
  "DENY_REQUIRE_HUMAN",
  "CLEAN_NO_ACTION",
]);
export type PolicyDecisionKind = z.infer<typeof PolicyDecisionKindSchema>;

export const DeniedActionSchema = z.strictObject({
  action: z.string().min(1),
  reason: z.string().min(1),
});
export type DeniedAction = z.infer<typeof DeniedActionSchema>;

export const PolicyDecisionSchema = z.strictObject({
  decision: PolicyDecisionKindSchema,
  effective_severity: EffectiveSeveritySchema,
  veto_applied: z.boolean(),
  reason_codes: z.array(z.string().min(1)),
  approved_proposals: z.array(PatchProposalSchema),
  denied_actions: z.array(DeniedActionSchema),
});
export type PolicyDecision = z.infer<typeof PolicyDecisionSchema>;

export const Sha256HexSchema = z
  .string()
  .regex(/^[0-9a-f]{64}$/, "Expected 64-character lowercase hex SHA-256 digest");

export const PrevHashSchema = z.union([z.literal("GENESIS"), Sha256HexSchema]);
export type PrevHash = z.infer<typeof PrevHashSchema>;

export const TraceEntrySchema = z.strictObject({
  seq: z.number().int().nonnegative(),
  timestamp: z.iso.datetime(),
  run_id: z.string().min(1),
  stage: RunStatusSchema,
  event: z.string().min(1),
  payload: z.record(z.string(), z.unknown()),
  prev_hash: PrevHashSchema,
  entry_hash: Sha256HexSchema,
});
export type TraceEntry = z.infer<typeof TraceEntrySchema>;

export const LlmModeSchema = z.enum(["mock", "ollama", "live"]);
export type LlmMode = z.infer<typeof LlmModeSchema>;

export const DepVacConfigSchema = z
  .object({
    DEPVAC_LLM_MODE: LlmModeSchema.default("mock"),
    DEPVAC_LLM_BASE_URL: z.string().trim().default(""),
    DEPVAC_LLM_API_KEY: z.string().default(""),
    DEPVAC_LLM_MODEL: z.string().trim().default(""),
    DEPVAC_MAX_COST_USD: z.coerce
      .number()
      .positive()
      .max(DEPVAC_LIMITS.MAX_COST_USD)
      .default(DEPVAC_LIMITS.MAX_COST_USD),
    DEPVAC_MAX_TOKENS_PER_RUN: z.coerce
      .number()
      .int()
      .positive()
      .max(DEPVAC_LIMITS.MAX_TOKENS_PER_RUN)
      .default(DEPVAC_LIMITS.MAX_TOKENS_PER_RUN),
    DEPVAC_MAX_LLM_CALLS_PER_RUN: z.coerce
      .number()
      .int()
      .positive()
      .max(DEPVAC_LIMITS.MAX_QLLM_CALLS_PER_RUN)
      .default(DEPVAC_LIMITS.MAX_QLLM_CALLS_PER_RUN),
    DEPVAC_RUN_TIMEOUT_MS: z.coerce
      .number()
      .int()
      .positive()
      .max(DEPVAC_LIMITS.RUN_TIMEOUT_MS)
      .default(DEPVAC_LIMITS.RUN_TIMEOUT_MS),
    DEPVAC_MONITOR_PORT: z.coerce
      .number()
      .int()
      .min(1024)
      .max(65535)
      .default(DEPVAC_LIMITS.MONITOR_DEFAULT_PORT),
  })
  .superRefine((cfg, ctx) => {
    if (cfg.DEPVAC_LLM_MODE === "live" && cfg.DEPVAC_LLM_API_KEY.trim() === "") {
      ctx.addIssue({
        code: "custom",
        path: ["DEPVAC_LLM_API_KEY"],
        message: "DEPVAC_LLM_API_KEY is required when DEPVAC_LLM_MODE=live",
      });
    }
    if (cfg.DEPVAC_LLM_BASE_URL !== "") {
      const parsed = z.url().safeParse(cfg.DEPVAC_LLM_BASE_URL);
      if (!parsed.success) {
        ctx.addIssue({
          code: "custom",
          path: ["DEPVAC_LLM_BASE_URL"],
          message: "DEPVAC_LLM_BASE_URL must be a valid URL when provided",
        });
      }
    }
  });
export type DepVacConfig = z.infer<typeof DepVacConfigSchema>;

/**
 * Parses and validates runtime environment variables fail-closed.
 * Empty string env vars are normalized to `undefined` so Zod defaults apply cleanly.
 */
export function parseDepVacConfig(
  env: Record<string, string | undefined> = process.env,
): DepVacConfig {
  const normalized: Record<string, string | undefined> = {};
  for (const [key, value] of Object.entries(env)) {
    normalized[key] = value === "" ? undefined : value;
  }
  return DepVacConfigSchema.parse(normalized);
}
