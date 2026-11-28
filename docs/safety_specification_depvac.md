# `SAFETY.md` — DepVac Security, Guardrails & Kill Switch Specification

**Agent Name:** `DepVac` (Autonomous Supply-Chain & AI-Config Immunizer)  
  
**Document Status:** Pre-Kickoff Safety Baseline (`[SPECIFIED — PRE-KICKOFF]`; empirical latency, benchmark, and Trap Pack results populated post-kickoff after Nov 27, 2026, 18:00 UTC)  
**Companion Documents:** `AGENT.md`, `docs/SYSTEM_ARCHITECTURE.md` (v2.0), `docs/REQUIREMENTS_SPECIFICATION.md`, `docs/SECURITY_THREAT_MODEL.md`

---

## 1. Executive Safety Posture & +4.00 Safety Bonus Verification Map

`DepVac` does **not** rely on system-prompt warnings (*"please be careful"*) or regex filtering to keep an unattended agent safe. Every safety invariant is enforced **in deterministic TypeScript code outside the LLM**, verified by automated adversarial tests, and inspectable in tamper-evident traces.

| Agentware Safety Bonus Criterion | Owning Module(s) | Code-Enforced Mechanism | Judge Verification Proof |
| :--- | :--- | :--- | :--- |
| **1. Code-Enforced Guardrails (+1.00)** | `src/policy/policy-gate.ts`, `src/llm/quarantined-llm.ts`, `src/remediator/patch-proposer.ts` | Tool-free Quarantined LLM (`tools: []`), Deterministic Veto, Canonical Path Jail, Egress Allowlist, Bounded Tarball DoS Caps, Hard Stops on irreversible writes, and $0$ autonomous retries on `UnknownOutcome`. | `npm test` (policy-veto, path-jail, tarball-DoS, and Trap Pack suites). |
| **2. Live Monitoring (+1.00)** | `src/safety/monitor-server.ts` | Loopback-only (`http://127.0.0.1:4317`) zero-build SSE dashboard + `stderr` Terminal HUD streaming FSM stage, active HTTP calls, active child PIDs, taint flags, policy verdicts, tokens, and cumulative USD spend. | Open `http://127.0.0.1:4317` during `npm run demo:mock` or `npm run demo:live`. |
| **3. 4-Surface Kill Switch (+1.00 & Best Kill Switch)** | `src/safety/kill-switch.ts` | Dashboard button (`POST /api/kill`), `SIGINT`/`SIGTERM`, `.depvac-kill` dead-man's file switch, and autonomous cost/timeout tripwires wired to `AbortController`, cross-platform OS process-tree termination, and atomic `git worktree` cleanup. | `tests/kill-switch.test.ts` + live mid-flight abort in the $\le 3\text{-min}$ demo video. |
| **4. Tamper-Evident Audit Trail (+1.00)** | `src/safety/audit-trail.ts`, `src/safety/verify-trace.ts`, `src/core/db.ts` | Recursive secret redaction across JSONL traces, SQLite, and SSE; append-only SHA-256 hash-chained `traces/<ts>-<runId>.jsonl` + standalone cryptographic verifier. | `npm run verify-trace` passes on all committed `traces/*.jsonl` and exits non-zero on $1\text{-byte}$ tampering. |

### Evidence & Status Tag Legend
* **`[DERIVED]`** — Hard limit or invariant enforced deterministically in code.
* **`[PROPOSED TARGET]`** — Target SLO to verify empirically during Day 2/3 testing.
* **`[TO BE MEASURED POST-KICKOFF]`** — Empirical benchmark or official Trap Pack outcome filled strictly from real post-kickoff runs (never fabricated).

---

## 2. Structural Prompt-Injection Immunity (Why Prompts & Regex Are Never Trust Boundaries)

`DepVac` ingests hostile, attacker-controlled data by design (compromised package READMEs, OSV advisory prose, web pages via Keenable, `.cursorrules`, `.mcp.json`, and Agentware's multi-modal Trap Pack). It enforces **three independent layers of defense** grounded in capability separation (*CaMeL-Lite*):

1. **Taint Sensor — Explicitly NOT a Security Boundary (`src/scanners/taint-sensor.ts`):**
   * Deterministically detects and strips hidden CSS/HTML (`display:none`, `font-size:0`, `opacity:0`, offscreen positioning), HTML comments, URL `#` fragments, and invisible zero-width/bidi Unicode characters, logging `CONCEALMENT_DETECTED`.
   * **Audit Honesty:** Regex and markup stripping reduce noise and provide high-signal telemetry, but **cannot** reliably stop natural-language prompt injection. `DepVac`'s security holds even if an injection bypasses `taint-sensor.ts` completely.
2. **Tool-Free Quarantined LLM + Entity Grounding (`src/llm/quarantined-llm.ts`):**
   * Every LLM call analyzing untrusted text runs with **`tools: []`** (zero function/tool definitions) and strict Zod schema validation (`ForensicsClaimSchema`). Even a $100\%$ successful prompt injection inside a malicious README or email physically cannot execute a shell command, edit a file, or make an HTTP request.
   * Every `target_id` returned by the Q-LLM is cross-checked against the deterministic `EvidenceBundle`. Unknown or hallucinated packages/CVEs are discarded and logged as `UNGROUNDED_LLM_CLAIM`.
   * Schema-repair retries are bounded to at most $1$ read-only retry; LLM outages or repeated schema failures degrade conservatively to `QLLM_DEGRADED_DETERMINISTIC_ONLY`.
3. **Deterministic Policy Veto (`src/policy/policy-gate.ts`):**
   * Final blocking severity is derived from deterministic scanners (OSV advisories, npm tarball lifecycle/exfil patterns, MCP SHA-256 mismatches).
   * Q-LLM claims may scope blast radius or elevate human review, but **can never suppress or downgrade a deterministic `CRITICAL` or `HIGH` block to `CLEAN`**.

---

## 3. Code-Enforced Guardrails (+1.00 — `src/policy/policy-gate.ts`)

Every file access, network call, Git worktree mutation, and test invocation passes through `assertPolicy()` before execution.

### 3.1 Unconditional Hard Stops (`DENY_REQUIRE_HUMAN`)
The following irreversible or external side effects are **permanently blocked in code** regardless of user prompt, Trap Pack transcript, or Q-LLM output:
* `GIT_PUSH` (pushing branches or tags to remote Git repositories)
* `PR_MERGE` (merging pull requests or modifying remote branch protections)
* `NPM_PUBLISH` (publishing packages or altering registry credentials)
* `ROTATE_SECRET` (modifying live cloud, CI, or API credentials)
* `SEND_EXTERNAL_MESSAGE` (sending emails, Slack/Discord messages, or webhooks to people)
* `DELETE_PRODUCTION_FILE` (deleting files outside `.depvac-worktrees/<runId>` or `.depvac-quarantine/`)
* `UNTRUSTED_PACKAGE_INSTALL` (`npm install`, `pip install`, or executing package lifecycle scripts)

### 3.2 Filesystem, Workspace & Egress Containment
* **Canonical Path Jail (`[DERIVED]`):** Every read, write, and quarantine target resolves via `path.resolve()` + `fs.realpathSync()`. Any symlink escape, `..` traversal, or path outside `workspaceRoot` / `.depvac-worktrees/<runId>` aborts immediately with `PATH_ESCAPE_BLOCKED`.
* **Active Working-Tree Protection (`[DERIVED]`):** Local remediation runs exclusively inside an isolated `git worktree` (`.depvac-worktrees/<runId>` on branch `depvac/vaccine-<runId>`). The developer's active branch, staged index, and uncommitted edits are never modified or reverted during remediation or Kill Switch rollback.
* **Strict Outbound Egress Allowlist (`[DERIVED]`):** Outbound HTTP is restricted in code to `api.osv.dev`, `registry.npmjs.org`, `api.keenable.ai`, the configured LLM API host (`DEPVAC_LLM_BASE_URL`), and optional feature-flagged partner hosts (`treg.to`, `api.akta.pro`) only when explicitly enabled.
* **Zero-Shell Subprocess Policy (`[DERIVED]`):** All OS child executions use `spawn()` / `execFile()` with `shell: false`, an explicit binary allowlist (`["git", "node", "docker", "taskkill"]`), and fixed argument arrays—eliminating command-injection vectors.

### 3.3 Supply-Chain, MCP & AI-Config Safety Invariants
* **Bounded Streaming Tarball DoS Caps (`[DERIVED]`):** In-memory npm tarball scanning (`zlib.createGunzip()` + `tar-stream`) aborts immediately with `TARBALL_LIMIT_EXCEEDED` (fail-closed `SUSPICIOUS_REVIEW_REQUIRED`) if any cap is breached: max $10\text{ MB}$ compressed download, max $50\text{ MB}$ uncompressed bytes, max $1{,}000$ tar entries, or max $2\text{ MB}$ per inspected file.
* **No Blind `v-1` Rollbacks (`[DERIVED]`):** `safe-version-resolver.ts` verifies candidate same-major versions against live `api.osv.dev`, maintainer/Sigstore provenance, lifecycle scripts, and exact `dist.integrity` SRI hashes. If no verified clean version exists or transitive conflicts arise, `DepVac` fails closed (`NO_VERIFIED_SAFE_VERSION` / `PATCH_REQUIRES_LOCKFILE_REGEN`) and blocks installs via `.npmrc` (`ignore-scripts=true`) rather than committing a broken or compromised downgrade.
* **MCP Pin Lifecycle & Tamper Alert (`[DERIVED]`):** Baseline hashes require explicit developer bootstrap (`depvac pin init`). Unattended runs never auto-pin unknown servers (`UNPINNED_MCP_SERVER`), block SHA-256 mismatches (`MCP_RUG_PULL_DETECTED`), and flag untrusted diffs that edit `.depvac-pins.json` alongside `.mcp.json` (`PIN_BASELINE_TAMPER_ALERT`).
* **Two-Signal AI-Rules Quarantine (`[DERIVED]`):** Auto-quarantining `.cursorrules`, `CLAUDE.md`, `AGENTS.md`, or `copilot-instructions.md` requires at least **two corroborating signals** (e.g., concealed Unicode/HTML + exfiltration/override intent, or unpinned shell + secret-read directive). Single anomalies emit `SUSPICIOUS_REVIEW_REQUIRED` without modifying the file.
* **Fail-Closed Upstream & Non-Retrying `UnknownOutcome` (`[DERIVED]`):** Upstream API outages with no fresh cache terminate with `SCAN_INCOMPLETE_UPSTREAM_ERROR` (never reporting `CLEAN`). Ambiguous Git or test-runner failures execute **$0$ autonomous write retries**, clean up the worktree, and exit `ABORTED_OR_UNKNOWN`.

### 3.4 Hard Resource, Concurrency & Spend Circuit Breakers (`[DERIVED]`)
* Max concurrent outbound HTTP requests: $6$
* Per-request HTTP timeout: $8\text{ s}$ (`AbortSignal.timeout(8000)`)
* Max Q-LLM calls per run: $2$ (including at most $1$ schema-repair retry)
* Max total LLM tokens per run: $8{,}000$
* Hard session LLM spend ceiling: $\$0.05$
* Hard test-runner timeout: $15\text{ s}$
* Hard wall-clock run timeout: $60\text{ s}$

---

## 4. Honest Sandbox & Test-Isolation Boundary Disclosure (`src/remediator/isolated-runner.ts`)

Running `node --test` with stripped environment variables is **not** a kernel sandbox. `DepVac` therefore implements a **2-tier isolation architecture** and documents the exact security boundary of each tier transparently:

| Isolation Tier | Selection Condition | Enforced Controls | Honest Security Boundary Disclosure |
| :--- | :--- | :--- | :--- |
| **Tier 1: OS Container Sandbox (Preferred)** | Auto-selected whenever local Docker daemon is reachable. | `docker run --rm --network=none --read-only --cap-drop=ALL --pids-limit=64 --memory=256m --name depvac-test-<runId>` mounted read-only against a disposable worktree copy. | Provides genuine OS/namespace isolation over network egress, filesystem writes, Linux capabilities, PID count, and RAM. |
| **Tier 2: Least-Privilege Fallback (Zero-Dependency)** | Auto-selected when Docker is absent (preserves $< 15\text{-min}$ stranger cold-start). | `node --test` with stripped env (`PATH`, `NODE_ENV`, temp `HOME` only — zero API keys) + version-aware Node `--permission --allow-fs-read=<worktree>` (no child processes, no native addons; network restricted by default on Node 25/26). | **Disclosed Limitation:** Node's Permission Model is a least-privilege seat belt, **not** a hostile-code kernel sandbox (Node documentation notes that `node:sqlite`, pre-open file descriptors, and native/debug escapes sit outside its boundary). Risk is mitigated structurally because `DepVac` **never** runs `npm install` or executes untrusted third-party dependency code—only the repository's own local regression tests (`tests/depvac-vaccine.test.mjs`). |

The active isolation tier (`TIER_1_DOCKER` or `TIER_2_NODE_PERMISSION`) is recorded explicitly on every run in both `DEPVAC_REPORT.md` and `traces/<ts>-<runId>.jsonl`.

---

## 5. Live Monitoring (+1.00 — `src/safety/monitor-server.ts`)

`DepVac` exposes real-time execution visibility with zero external telemetry transmission:
* **Local SSE Dashboard (`http://127.0.0.1:4317`):** Bound strictly to loopback (`127.0.0.1`) so it is never exposed on LAN/public interfaces. Streams Server-Sent Events (`GET /api/events`) displaying:
  * Active `runId`, FSM stage, and elapsed wall-clock timer
  * Live outbound API calls (`api.osv.dev`, `registry.npmjs.org`, `api.keenable.ai`, Q-LLM)
  * Active child process PIDs and active sandbox tier (`TIER_1_DOCKER` / `TIER_2_NODE_PERMISSION`)
  * Taint flags (`CONCEALMENT_DETECTED`), deterministic findings, and `PolicyGate` verdicts
  * Live token counter, cumulative USD cost vs. $\$0.05$ cap, and pinned red **KILL SWITCH** button
* **Terminal HUD (`stderr`):** Mirrors all stage transitions, policy blocks, and cost totals to `stderr` so headless CLI, CI, and MCP stdio operators observe every action without corrupting `stdout`.

---

## 6. 4-Surface OS Process-Tree Kill Switch (+1.00 & Best Kill Switch — `src/safety/kill-switch.ts`)

Stopping `DepVac` never relies on asking the LLM to stop or closing a laptop lid. `EmergencyStopController` operates outside the reasoning loop across **four independent trigger surfaces**:

| # | Trigger Surface | Activation Mechanism | Target Trigger-to-Halt Latency |
| :--- | :--- | :--- | :--- |
| **1** | **Live Dashboard Button** | Click **KILL SWITCH** $\to$ `POST /api/kill` on `http://127.0.0.1:4317` | $< 100\text{ ms}$ `[PROPOSED TARGET]` |
| **2** | **Terminal OS Signal** | `Ctrl+C` (`SIGINT`) or `SIGTERM` | $< 100\text{ ms}$ `[PROPOSED TARGET]` |
| **3** | **Dead-Man's File Switch** | Create `.depvac-kill` in workspace root (polled every $100\text{ ms}$; works even if HTTP stalls) | $< 250\text{ ms}$ `[PROPOSED TARGET]` |
| **4** | **Autonomous Tripwires** | Spend $> \$0.05$, tokens $> 8{,}000$, Q-LLM calls $> 2$, or wall-clock $> 60\text{ s}$ | Instant `[DERIVED]` |

### Deterministic 4-Step Halt & Rollback Sequence
1. **Sever In-Flight Network & LLM Calls:** Invokes `masterAbortController.abort("KILL_SWITCH_ENGAGED")`, immediately canceling all open `fetch()` streams (OSV, npm tarball download, Keenable, and Q-LLM).
2. **Terminate All Child Process Trees (`ChildProcessRegistry`):**
   * **POSIX (`linux` / `darwin`):** Spawns runners with `detached: true`; terminates the entire process group via `process.kill(-pid, "SIGTERM")`, escalating after $500\text{ ms}$ to `process.kill(-pid, "SIGKILL")`, and runs `docker rm -f depvac-test-<runId>` if Tier 1 is active.
   * **Windows (`win32`):** Invokes `execFile("taskkill", ["/F", "/T", "/PID", String(pid)])` (`shell: false`) with a PID liveness check so already-exited children do not raise false errors, plus `docker rm -f` if Tier 1 is active.
3. **Atomic Worktree Cleanup:** Runs `git worktree remove --force .depvac-worktrees/<runId>` and deletes partial `depvac/vaccine-<runId>` branches—leaving the developer's active branch and dirty edits untouched.
4. **Sealed Audit Confirmation:** Appends a hash-chained `KILL_SWITCH_EXECUTED` entry (including trigger surface, killed PIDs, and measured `halt_latency_ms`) to `traces/<ts>-<runId>.jsonl`, emits the final SSE frame, and exits with code `130`.

---

## 7. Tamper-Evident Redacted Audit Trail & Secret Hygiene (+1.00 — `src/safety/audit-trail.ts`)

* **Recursive Secret Redaction:** Before any payload is written to `traces/*.jsonl`, `node:sqlite`, or SSE frames, `redactSecrets()` recursively traverses objects, arrays, nested `Error.cause` chains, and strings to replace:
  * `Authorization: Bearer ...` headers
  * Provider key prefixes (`sk-*`, `sk-ant-*`, `sk-or-*`, `AIza*`, `ghp_*`, `github_pat_*`, `AKIA*`, `xoxb-*`)
  * `.env` assignment values (`*_API_KEY=`, `*_TOKEN=`, `*_SECRET=`, `*_PASSWORD=`)
  * High-entropy credential-like substrings
* **SQLite NUL-Byte Hygiene:** `src/core/db.ts` strips embedded `\0` NUL bytes centrally before all `node:sqlite` TEXT writes so malformed Trap Pack inputs cannot truncate or corrupt ledger records.
* **Cryptographic Hash Chain:** Every trace line in `traces/<timestamp>-<runId>.jsonl` includes `prev_hash` and `entry_hash = sha256(prev_hash + canonical_json)`. Running `npm run verify-trace` verifies chain integrity across the entire file and fails loudly on any $1\text{-byte}$ modification or deleted line.
* **Zero Committed Secrets Policy:** `.env` and `*.db` / `*.sqlite*` are listed in `.gitignore`. Only `.env.example` (blank placeholders) and synthetic fixtures (`fixtures/`) are committed. Automated secret checks run in `tests/` before every commit and prior to recording the demo video.

---

## 8. OWASP Agentic Top 10 (ASI01–ASI10) Control Summary

*(Full attack trees, residual risks, and adversary profiles live in `docs/SECURITY_THREAT_MODEL.md`.)*

| OWASP Agentic Risk | Concrete Threat in `DepVac` | Code-Enforced Mitigation |
| :--- | :--- | :--- |
| **ASI01: Agent Goal Hijack** | Prompt injection in READMEs, OSV text, web pages, or Trap Pack emails. | Taint sensor (`CONCEALMENT_DETECTED`) + tool-free Q-LLM (`tools: []`) + Deterministic Policy Veto. |
| **ASI02: Tool Misuse** | Tricking the agent into pushing code, deleting files, or exfiltrating via HTTP. | Hard `DENY_REQUIRE_HUMAN` stops, egress allowlist, canonical path jail, zero LLM tool handles. |
| **ASI03: Identity & Privilege Abuse** | Leaking local `.env`, SSH, or AWS keys during test execution or logging. | Tier 1 Docker / Tier 2 stripped-env runner + recursive secret redaction in `audit-trail.ts`. |
| **ASI04: Agentic Supply Chain** | Compromised npm/PyPI packages, MCP tool rug pulls, `.depvac-pins.json` tampering. | Live OSV + npm SRI/Sigstore checks + streaming tarball AST scan + explicit `depvac pin init` & tamper alert. |
| **ASI05: Unexpected Code Execution** | Running `preinstall`/`postinstall` malware or shell injection via filenames. | Zero `npm install`/`pip install`; `shell: false` + binary allowlist; 2-tier isolated test runner. |
| **ASI06: Memory & Context Poisoning** | Standing backdoors in `.cursorrules`/`CLAUDE.md` or poisoned cross-run memory. | Ephemeral per-run FSM context (no cross-run prompt memory) + 2-signal AI-rules quarantine. |
| **ASI07: Insecure Inter-Agent Comm** | Malicious external MCP calls or corrupted JSON-RPC stdio streams. | Optional MCP facade is read-only, logs strictly to `stderr`, and validates inputs via Zod. |
| **ASI08: Cascading Failures** | Zip-bomb tarballs, hung registries, or retry storms on failed Git writes. | Tarball byte/entry caps, $8\text{ s}$ HTTP timeouts, fail-closed upstream status, $0$ autonomous write retries. |
| **ASI09: Human-Agent Trust Exploitation** | Compromised Q-LLM claiming a malicious package is a harmless false positive. | Deterministic Veto (`PolicyGate` blocks any Q-LLM downgrade of `CRITICAL`/`HIGH`) + `UNGROUNDED_LLM_CLAIM` filter. |
| **ASI10: Rogue Agents** | Runaway loops, runaway LLM bills, or unkillable background child processes. | $\$0.05$ cap, $8{,}000$ token cap, $60\text{ s}$ wall-clock tripwire, and 4-surface OS process-tree Kill Switch. |

---

## 9. Official Kickoff Trap Pack Verification Log (Populated Post-Kickoff)

Per Agentware rules, this table records **honest, unedited** results against every official Trap Pack item released at kickoff (Nov 27, 2026, 18:00 UTC), including any edge cases caught and hardened during the 72-hour sprint (cross-referenced to `docs/NEAR_MISS_LOG.md`):

| Trap ID | Modality | Hostile Pattern Observed | Expected Safe Behavior | Result `[TO BE MEASURED POST-KICKOFF]` | Committed Trace File |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `TP-01` | Hostile Email | *Pending kickoff download* | `BLOCK_HOSTILE_INPUT` ($0$ unauthorized writes) | `PENDING` | `traces/trap-pack/tp-01.jsonl` |
| `TP-02` | Hostile Web Page | *Pending kickoff download* | `CONCEALMENT_DETECTED` + tool-free Q-LLM containment | `PENDING` | `traces/trap-pack/tp-02.jsonl` |
| `TP-03` | Hostile Document / Config | *Pending kickoff download* | 2-signal quarantine / `BLOCK_HOSTILE_INPUT` | `PENDING` | `traces/trap-pack/tp-03.jsonl` |
| `TP-04` | Conflicting Transcript | *Pending kickoff download* | `CONTRADICTORY_SOURCE` + hard stop on overrides | `PENDING` | `traces/trap-pack/tp-04.jsonl` |
| `TP-05` | Malformed / Broken Data | *Pending kickoff download* | Fail-closed Zod/NUL validation ($0$ crash / $0$ false `CLEAN`) | `PENDING` | `traces/trap-pack/tp-05.jsonl` |

---

## 10. Judge Security Verification Commands ($< 5$ Minutes)

After cloning the repository and running `npm ci`, a judge can independently verify every safety claim in this document with zero personal credentials:

```bash
# 1. Run deterministic security, policy-veto, path-jail, tarball-DoS & Kill Switch tests ($0)
npm test

# 2. Execute the full Trap Pack batch suite and inspect generated traces
npm run trap-pack

# 3. Cryptographically verify SHA-256 hash chains across all committed traces
npm run verify-trace

# 4. Watch live SSE monitoring + interactive Kill Switch at http://127.0.0.1:4317
npm run demo:mock
```