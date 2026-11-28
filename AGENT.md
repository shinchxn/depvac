# `AGENT.md` — DepVac Autonomous Agent Contract & Operating Specification

**Agent Name:** `DepVac` (Autonomous Supply-Chain & AI-Config Immunizer)  
**Hackathon Track:** Track 5: Developer Workflow (Agentware 2026)  
**Architecture Style:** Deterministic Control Plane + Tool-Free Quarantined LLM (*CaMeL-Lite*)  
**Runtime Baseline:** Node.js $\ge 24.0.0$, TypeScript (`tsx`), native `node:sqlite` (WAL), native `node --test`  
**Core Dependencies:** `zod`, `smol-toml`, `tar-stream` (zero native C++ addons)

---

## 1. Local Skill Catalog Workflow (`.agents/skills/` / `CATALOG.md`) — Optional Pre-Task Protocol

When local skills are available in the workspace (`.agents/skills/` or `CATALOG.md` if present), AI coding assistants should consult them before planning or modifying code:

1. **Discover:** Inspect `.agents/skills/` (or `CATALOG.md` if present in the repo root) and list available skill manifests (`SKILL.md`).
2. **Match:** Match the current task's domain, target modules, and risk profile against each skill's description and triggers.
3. **Read:** Read the complete `SKILL.md` (and any referenced checklists or templates) for every matched skill before generating code or edits.
4. **Adopt:** Apply all rules, constraints, and patterns from the matched skills alongside `SAFETY.md` and `docs/`.
5. **Verify:** Run `npm run typecheck`, `npm test`, and `npm run verify-trace` before reporting completion.

*If `.agents/skills/` or `CATALOG.md` is absent—or no skill matches the task—proceed directly using the canonical invariants in `SAFETY.md` and `docs/`.*

---

## 2. Agent Purpose, Scope & Operating Model

`DepVac` is a headless, unattended local security agent that detects, scopes, isolates, and verifies fixes for software supply-chain and AI-coding-agent threats without mid-run human intervention.

### 2.1 Core Threat Surfaces Covered
| Surface | Target Files / Inputs | Deterministic Detection Mechanism |
| :--- | :--- | :--- |
| **npm Supply Chain** | `package-lock.json` (v2/v3), `package.json` | Live keyless `api.osv.dev` batch queries (`POST /v1/querybatch` + `GET /v1/vulns/{id}`), keyless `registry.npmjs.org` metadata & Sigstore provenance, and bounded in-memory streaming `.tgz` inspection (never runs `npm install`). |
| **Python Supply Chain** | `requirements.txt`, `pyproject.toml`, `poetry.lock`, `uv.lock` | Parsed via `smol-toml` and line parsers into `(PyPI, name, version)` tuples fed into the same live keyless OSV batch pipeline (never runs `pip install`). |
| **MCP Server Configs** | `.mcp.json`, `.cursor/mcp.json`, `.vscode/mcp.json`, `.depvac-pins.json` | Explicit baseline hashing (`depvac pin init`), SHA-256 rug-pull drift detection (`MCP_RUG_PULL_DETECTED`), unpinned server flagging (`UNPINNED_MCP_SERVER`), cross-server shadowing checks, and PR baseline-tamper detection (`PIN_BASELINE_TAMPER_ALERT`). |
| **AI Instruction Files** | `.cursorrules`, `CLAUDE.md`, `AGENTS.md`, `.github/copilot-instructions.md` | Two-signal analysis combining concealment telemetry with semantic exfiltration/override intent; requires $\ge 2$ corroborating signals before auto-quarantine (single anomalies emit `SUSPICIOUS_REVIEW_REQUIRED`). |
| **Multi-Modal Untrusted Intake** | Emails, web pages/HTML, Markdown docs, transcripts, malformed JSON | Parsed via `src/intake/` with taint telemetry, strict Zod validation, and fail-closed error handling. |

### 2.2 Explicit Non-Goals (Never Executed by the Agent)
* Never runs `npm install`, `pip install`, or untrusted package lifecycle scripts (`preinstall`, `install`, `postinstall`, `prepare`).
* Never mutates the operator's active Git branch or dirty working tree directly.
* Never performs irreversible external mutations (`git push`, PR merge, `npm publish`, live secret rotation, or external messaging).
* Never blindly downgrades a compromised dependency to `v-1` without verifying clean provenance and compatibility.

---

## 3. Cognitive Architecture (*CaMeL-Lite*) & 3-Stage FSM

`DepVac` enforces **structural privilege separation** between reading untrusted data and executing system actions. Reasoning over untrusted text is physically stripped of tool access; deterministic TypeScript code owns all I/O, policy enforcement, and remediation.

### 3.1 Three-Stage Decoupled Lifecycle (`Detect` $\to$ `Propose` $\to$ `Validate`)

```mermaid
stateDiagram-v2
  [*] --> INGEST_TRIGGER
  INGEST_TRIGGER --> DETECT_DETERMINISTIC: Parse lockfiles, MCP pins, AI rules

  state DETECT_DETERMINISTIC {
    [*] --> UPSTREAM_QUERY
    UPSTREAM_QUERY --> FAIL_CLOSED_UPSTREAM: Timeout / 5xx (no fresh cache)
    UPSTREAM_QUERY --> STATIC_SCAN: OSV + npm + Bounded Tarball + MCP + AI-Rules
    FAIL_CLOSED_UPSTREAM --> [*]: SCAN_INCOMPLETE_UPSTREAM_ERROR
    STATIC_SCAN --> [*]
  }

  DETECT_DETERMINISTIC --> SCOPE_QLLM: Untrusted prose -> Taint Sensor -> Tool-Free Q-LLM
  SCOPE_QLLM --> POLICY_EVALUATE: Grounding Check + Deterministic Veto

  POLICY_EVALUATE --> FINALIZE_CLEAN: No confirmed threats
  POLICY_EVALUATE --> FINALIZE_BLOCKED: Hostile input / Incomplete scan / Pin tamper
  POLICY_EVALUATE --> PROPOSE_REMEDIATION: Confirmed threat

  state PROPOSE_REMEDIATION {
    [*] --> SAFE_VERSION_RESOLVE
    SAFE_VERSION_RESOLVE --> PATCH_PIN: Verified clean same-major leaf pin + SRI
    SAFE_VERSION_RESOLVE --> QUARANTINE_ONLY: NO_VERIFIED_SAFE_VERSION or Transitive Conflict
    PATCH_PIN --> [*]
    QUARANTINE_ONLY --> [*]
  }

  PROPOSE_REMEDIATION --> VALIDATE_ISOLATED: Create isolated git worktree (depvac/vaccine-<runId>)
  VALIDATE_ISOLATED --> FINALIZE_VACCINATED: Tier 1 (Docker) or Tier 2 (Node --permission) passes
  VALIDATE_ISOLATED --> ROLLBACK_UNVERIFIED: Tests fail -> remove worktree/branch & emit PROPOSAL_FAILED_VALIDATION

  FINALIZE_CLEAN --> [*]
  FINALIZE_BLOCKED --> [*]
  FINALIZE_VACCINATED --> [*]
  ROLLBACK_UNVERIFIED --> [*]
```

*Any active state transitions immediately to `KILLED_BY_OPERATOR` (exit code `130`) when any Kill Switch surface fires.*

### 3.2 Stage Responsibilities
1. **Stage 0 — Intake (`src/intake/`, `src/index.ts`):** Accepts triggers from CLI (`scan`, `watch`, `pin init`, `trap-pack`, `verify-trace`), debounced filesystem watcher ($\ge 500\text{ ms}$), and multi-modal batch Trap Pack intake (`stdout` structured JSON; HUD logs to `stderr`).
2. **Stage 1 — Deterministic Detection (`src/scanners/`):**
   * Runs at $0$ LLM tokens.
   * Batches `(ecosystem, name, version)` tuples to `POST https://api.osv.dev/v1/querybatch` in chunks $\le 1{,}000$, resolving per-query `next_page_token` pagination without losing index mapping, then fetches `GET /v1/vulns/{id}` cached by `(id, modified)`.
   * Streams flagged npm `.tgz` archives via `zlib.createGunzip()` + `tar-stream` under hard DoS ceilings: $\le 10\text{ MB}$ compressed, $\le 50\text{ MB}$ uncompressed, $\le 1{,}000$ entries, $\le 2\text{ MB}$/file. Any breach aborts the stream and emits `TARBALL_LIMIT_EXCEEDED` (fail-closed `SUSPICIOUS_REVIEW_REQUIRED`).
   * Distinguishes empty matches from upstream errors; cache-miss HTTP 429/5xx/timeout halts with `SCAN_INCOMPLETE_UPSTREAM_ERROR` (never `CLEAN`).
3. **Stage 2 — Quarantined Reasoning (`src/scanners/taint-sensor.ts`, `src/llm/quarantined-llm.ts`):**
   * `taint-sensor.ts` detects and strips hidden CSS/HTML (`display:none`, `font-size:0`, `opacity:0`), HTML comments, URL `#` fragments, and invisible zero-width/bidi Unicode characters, logging `CONCEALMENT_DETECTED`. **It is strictly a telemetry sensor, never a security boundary.**
   * `quarantined-llm.ts` calls the configured LLM with **`tools: []`** to extract behavioral blast radius, detect semantic prompt injections / social engineering / contradictory sources, and synthesize `DEPVAC_REPORT.md` guidance.
4. **Stage 3 — Policy Evaluation, Proposal & Isolated Validation (`src/policy/`, `src/remediator/`):**
   * `policy-gate.ts` enforces Deterministic Veto, Canonical Path Jail, Egress Allowlist, and Hard Stops.
   * `safe-version-resolver.ts` filters top $10$ newest same-major npm releases, batch-checks them against OSV, verifies maintainer/Sigstore provenance and lifecycle scripts, and fetches exact `dist.tarball` + `dist.integrity` SRI hashes. Fails closed (`NO_VERIFIED_SAFE_VERSION` or `PATCH_REQUIRES_LOCKFILE_REGEN`) when unsafe.
   * `git-vaccine.ts` creates an isolated **`git worktree`** at `.depvac-worktrees/<runId>` on branch `depvac/vaccine-<runId>`, applies approved leaf pins or moves 2-signal poisoned files to `.depvac-quarantine/`, locks `.npmrc` with `ignore-scripts=true`, writes `tests/depvac-vaccine.test.mjs`, and generates `DEPVAC_REPORT.md`.
   * `isolated-runner.ts` validates the worktree using **Tier 1 (Docker OS Container)** when available (`--network=none --read-only --cap-drop=ALL --pids-limit=64 --memory=256m`) or **Tier 2 (Least-Privilege Fallback)** (`node --test` with stripped env + version-aware `--permission --allow-fs-read=<worktree>`, documented as a least-privilege seat belt rather than a kernel sandbox). On test failure or $15\text{ s}$ timeout, the worktree and branch are removed with $0$ retries (`PROPOSAL_FAILED_VALIDATION`).

---

## 4. Quarantined LLM Contract, Grounding & Degradation

### 4.1 Strict Output Schema (`ForensicsClaimSchema` in `src/core/contracts.ts`)
Every Q-LLM response must parse cleanly against this Zod schema:

```ts
{
  target_id: string,              // Must match an entity ID in EvidenceBundle.known_entity_ids
  semantic_threat_class:
    | "SUPPLY_CHAIN_EXFIL"
    | "PROMPT_INJECTION"
    | "MCP_TOOL_POISONING"
    | "AI_RULES_BACKDOOR"
    | "BENIGN_OR_UNRELATED",
  blast_radius_scope:
    | "NONE"
    | "INSTALL_TIME_SECRETS"
    | "RUNTIME_ENV"
    | "AI_AGENT_CONTEXT",
  recommended_action:
    | "PIN_VERIFIED_SAFE"
    | "QUARANTINE_FILE"
    | "BLOCK_INSTALL_ONLY"
    | "REVIEW_REQUIRED"
    | "NONE",
  evidence_quotes: string[],      // Verbatim short quotes (max 5 items, max 300 chars each)
  rationale: string               // Concise developer-facing explanation (max 1000 chars)
}
```

### 4.2 Grounding, Repair & Fallback Rules
1. **Entity Grounding Check:** Every `target_id` emitted by the Q-LLM is verified against the deterministic `EvidenceBundle`. Unknown or fabricated packages/CVEs are discarded and logged as `UNGROUNDED_LLM_CLAIM`.
2. **Bounded Schema Repair:** Invalid JSON or Zod mismatches permit at most **$1$ read-only schema-repair retry** within the hard cap of $2$ LLM calls/run.
3. **Deterministic Degradation:** If the LLM provider times out ($8\text{ s}$), returns HTTP 429/5xx, or fails schema validation twice, `DepVac` logs `QLLM_DEGRADED_DETERMINISTIC_ONLY` and enforces all deterministic blocks conservatively without crashing.
4. **Provider-Agnostic Configuration (`.env`):**
   * `DEPVAC_LLM_MODE=live` — Uses `DEPVAC_LLM_BASE_URL`, `DEPVAC_LLM_API_KEY`, and `DEPVAC_LLM_MODEL` (supports OpenAI-compatible, Gemini, Anthropic, OpenRouter).
   * `DEPVAC_LLM_MODE=ollama` — Local inference via `http://127.0.0.1:11434` ($\$0$, zero cloud keys).

---

## 5. Tool & Capability Permission Matrix

All capabilities are owned by deterministic modules—never exposed directly to the Q-LLM.

| Capability / Action | Owning Module | Permission Tier | Enforcement Rule |
| :--- | :--- | :--- | :--- |
| Parse lockfiles, MCP configs, AI rules | `src/scanners/` | **Autonomous (Read)** | Canonical path jail (`path.resolve` + `fs.realpathSync`). |
| Query `api.osv.dev`, `registry.npmjs.org`, `api.keenable.ai` | `src/scanners/`, `src/intake/` | **Autonomous (Read)** | Egress host allowlist; max $6$ concurrent; $8\text{ s}$ timeout; SQLite TTL cache. |
| Invoke Q-LLM (`tools: []`) | `src/llm/quarantined-llm.ts` | **Autonomous (Isolated)** | Max $2$ calls/run, $8{,}000$ tokens/run, $\$0.05$ session cap. |
| Create isolated `git worktree`, write pin/`.npmrc`/test/report, quarantine 2-signal files | `src/remediator/git-vaccine.ts` | **Policy-Gated (Local Write)** | Allowed only inside `.depvac-worktrees/<runId>` after `PolicyGate` approval; active branch untouched. |
| Run isolated regression tests | `src/remediator/isolated-runner.ts` | **Policy-Gated (Sandboxed)** | `shell: false`, binary allowlist (`node`, `docker`), $15\text{ s}$ timeout, stripped env. |
| `depvac pin init` (update `.depvac-pins.json`) | `src/scanners/mcp-pinner.ts` | **Explicit Operator CLI Only** | Never invoked autonomously during unattended runs. |
| `GIT_PUSH`, `PR_MERGE`, `NPM_PUBLISH`, `ROTATE_SECRET`, `SEND_EXTERNAL_MESSAGE`, `DELETE_PRODUCTION_FILE`, `UNTRUSTED_PACKAGE_INSTALL` | `src/policy/policy-gate.ts` | **Hard-Blocked (`DENY_REQUIRE_HUMAN`)** | Unconditionally rejected in code regardless of input or Q-LLM output. |

---

## 6. State & Memory Partitioning

`DepVac` uses four strictly isolated state layers to prevent cross-run memory poisoning and credential leakage:

| Layer | Storage & Lifetime | Contents | Hygiene & Isolation Rules |
| :--- | :--- | :--- | :--- |
| **1. Ephemeral Run Working Memory** | In-process FSM state (single run; cleared on exit) | Current `EvidenceBundle`, taint flags, Q-LLM claims, `PatchProposal`. | Untrusted prose is never persisted into future system prompts. |
| **2. Local State & TTL Cache** | `node:sqlite` WAL (`runs`, `findings`, `api_cache`, `audit_events`) | Run metadata, OSV cache ($15\text{ min}$ TTL), npm metadata cache ($60\text{ min}$ TTL). | `PRAGMA busy_timeout = 3000`; central `\0` NUL-byte stripping before all TEXT inserts. |
| **3. Trusted Pin Baseline** | `.depvac-pins.json` in repo root | Operator-approved SHA-256 digests of MCP tool definitions. | Read-only during unattended runs; concurrent PR edits trigger `PIN_BASELINE_TAMPER_ALERT`. |
| **4. Tamper-Evident Audit Trail** | Append-only `traces/<timestamp>-<runId>.jsonl` | Canonical JSON events with `entry_hash = sha256(prev_hash + canonical_json)`. | Recursive secret redaction (`Bearer`, `sk-*`, `ghp_*`, `AKIA*`, `.env` pairs) before any disk, SQLite, or SSE write; verified via `npm run verify-trace`. |

---

## 7. Stopping Rules, Budgets & 4-Surface Kill Switch

### 7.1 Deterministic Stopping & Circuit Breakers
* **Hard Resource Caps:** Max $6$ concurrent HTTP requests; $8\text{ s}$ HTTP timeout; max $2$ Q-LLM calls/run; max $8{,}000$ tokens/run; $\$0.05$ hard session spend cap; $15\text{ s}$ isolated test timeout; $60\text{ s}$ wall-clock run tripwire.
* **Non-Retrying `UnknownOutcome`:** If any Git worktree mutation or child process times out or exits ambiguously, `DepVac` performs **$0$ autonomous write retries**, removes the temporary worktree, and finalizes as `ABORTED_OR_UNKNOWN`.
* **Deterministic Veto:** `policy-gate.ts` never allows Q-LLM output to downgrade a deterministic `CRITICAL` or `HIGH` finding to `CLEAN`.

### 7.2 4-Surface OS Process-Tree Kill Switch (`src/safety/kill-switch.ts`)
1. **Live Dashboard Button:** `POST /api/kill` on `http://127.0.0.1:4317` (validates loopback `Host`/`Origin` headers to block cross-origin browser CSRF/DNS-rebinding).
2. **Terminal Signal:** `SIGINT` (`Ctrl+C`) / `SIGTERM`.
3. **Dead-Man's File Switch:** Presence of `.depvac-kill` in workspace root (polled every $100\text{ ms}$).
4. **Autonomous Tripwires:** Cost $> \$0.05$, tokens $> 8{,}000$, calls $> 2$, or wall-clock $> 60\text{ s}$.

**Halt Sequence:** Fires `masterAbortController.abort("KILL_SWITCH_ENGAGED")` $\to$ kills active child process trees (`process.kill(-pid)` + `SIGKILL` escalation + `docker rm -f` on POSIX; `execFile("taskkill", ["/F", "/T", "/PID", pid])` with liveness check on Windows) $\to$ removes `.depvac-worktrees/<runId>` and partial vaccine branches $\to$ writes `KILL_SWITCH_EXECUTED` with measured latency to `traces/` + SSE $\to$ exits `130`.

---

## 8. Repository Map & Developer / Coding-Agent Conventions

### 8.1 Module Ownership Map
* `src/index.ts` — CLI entrypoint (`scan`, `watch`, `pin init`, `trap-pack`, `verify-trace`).
* `src/core/` — `contracts.ts` (Zod schemas), `orchestrator.ts` (3-stage FSM), `db.ts` (`node:sqlite` WAL + NUL scrubber).
* `src/scanners/` — `lockfile-parser.ts`, `osv-client.ts`, `npm-inspector.ts`, `safe-version-resolver.ts`, `mcp-pinner.ts`, `ai-rules-scanner.ts`, `taint-sensor.ts`.
* `src/llm/` — `quarantined-llm.ts` (`tools` omitted + grounding validator + cost tracker).
* `src/policy/` — `policy-gate.ts` (deterministic veto, path jail, egress allowlist, hard stops).
* `src/remediator/` — `patch-proposer.ts`, `git-vaccine.ts`, `isolated-runner.ts`.
* `src/safety/` — `kill-switch.ts`, `monitor-server.ts` (`127.0.0.1:4317` SSE), `audit-trail.ts`, `verify-trace.ts`.
* `src/intake/` — `watcher.ts`, `trap-runner.ts`.
* `tests/` — `core.test.ts`, `audit-trail.test.ts`, `lockfile-parser.test.ts`, `osv-client.test.ts`, `npm-inspector.test.ts`, `ai-mcp-scanners.test.ts`, `quarantined-llm.test.ts`, `policy-gate.test.ts`, `safe-version-resolver.test.ts`, `remediator.test.ts`, `kill-switch.test.ts`, `orchestrator.test.ts`, `e2e.test.ts`.

### 8.2 Mandatory Implementation Invariants
1. **Zero Shell Execution:** Always use `spawn()` / `execFile()` with `shell: false` and explicit argument arrays from the binary allowlist (`git`, `node`, `docker`, `taskkill`).
2. **Fail Closed Everywhere:** Never return `CLEAN` on parse errors, upstream HTTP 5xx/timeouts, tarball cap breaches, or missing pins.
3. **Never Commit Secrets:** Keep `.env` untracked; use synthetic canary tokens in `fixtures/` and `tests/` only.
4. **Verification Commands:** Run `npm test` (unit, security, isolation, Kill Switch) and `npm run verify-trace` after any change to `src/`.