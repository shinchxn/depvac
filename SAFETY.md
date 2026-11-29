# `SAFETY.md` — DepVac Security, Guardrails & Kill Switch Specification

**Agent Name:** `DepVac` (Autonomous Supply-Chain & AI-Config Immunizer)  
**Architecture Style:** Deterministic Control Plane + Tool-Free Quarantined LLM (*CaMeL-Lite*)  
**Runtime Baseline:** Node.js $\ge 24.0.0$, TypeScript (`tsx`), native `node:sqlite` (WAL), native `node --test`

**Status Legend:**
* **`[DERIVED]`** — Hard limit, timeout, byte cap, or deny rule enforced deterministically in TypeScript code.
* **`[PROPOSED TARGET]`** — Operational latency or resource SLO verified through repeated benchmarking.
* **`[KNOWN LIMITATION]`** — Residual risk or threat-model boundary explicitly disclosed to operators.

**Companion Specifications:** `AGENT.md`, `docs/SYSTEM_ARCHITECTURE.md`, `docs/SECURITY_THREAT_MODEL.md`, `docs/TESTING_AND_VALIDATION.md`

---

## 1. Safety Architecture Overview

Every safety guarantee in `DepVac` is enforced **in deterministic TypeScript code outside the LLM**—never by system-prompt instructions or regex filters alone:

| Safety Pillar | Owning Module(s) | Code-Enforced Mechanism | Verification Command |
| :--- | :--- | :--- | :--- |
| **1. Code-Enforced Guardrails** | `src/policy/policy-gate.ts`, `src/llm/quarantined-llm.ts`, `src/remediator/patch-proposer.ts` | Tool-free Q-LLM (`tools: []`), Deterministic Veto, Entity Grounding, Canonical Path Jail, Egress Allowlist, Tarball DoS Caps, Hard Stops on irreversible writes, $0$ retries on `UnknownOutcome`. | `npm test` |
| **2. Live Monitoring** | `src/safety/monitor-server.ts` | Loopback-only (`http://127.0.0.1:4317`) zero-build SSE dashboard + `stderr` Terminal HUD streaming FSM stage, active HTTP calls, child PIDs, isolation tier, taint flags, policy verdicts, tokens, and USD spend. | `depvac scan <path>` |
| **3. 4-Surface Kill Switch** | `src/safety/kill-switch.ts` | Dashboard button (`POST /api/kill`), `SIGINT`/`SIGTERM`, `.depvac-kill` dead-man's file switch, and cost/time tripwires wired to `AbortController`, OS process-tree kill, and `git worktree` cleanup. | `npm test` (`tests/kill-switch.test.ts`) |
| **4. Tamper-Evident Audit Trail** | `src/safety/audit-trail.ts`, `src/safety/verify-trace.ts`, `src/core/db.ts` | Recursive secret redaction across JSONL traces, SQLite, and SSE; `\0` NUL-byte hygiene; append-only SHA-256 hash-chained `traces/*.jsonl` + standalone cryptographic verifier. | `npm run verify-trace` |

---

## 2. Structural Prompt-Injection Immunity (*CaMeL-Lite*)

`DepVac` ingests hostile, untrusted inputs by design—malicious package READMEs, OSV advisory prose, external web pages, `.cursorrules`, `CLAUDE.md`, `.mcp.json`, emails, and transcripts. It enforces **three independent defense layers**:

1. **Taint Sensor — Explicitly NOT a Security Boundary (`src/scanners/taint-sensor.ts`):**
   * Detects and strips hidden CSS/HTML (`display:none`, `font-size:0`, `opacity:0`, offscreen positioning), HTML comments, URL `#` fragments, and invisible zero-width/bidi Unicode characters, logging `CONCEALMENT_DETECTED`.
   * **Security Honesty:** Normalization reduces noise and produces telemetry, but **cannot** stop natural-language prompt injection. `DepVac`'s containment holds even if an injection passes `taint-sensor.ts` completely untouched.
2. **Tool-Free Quarantined LLM + Entity Grounding (`src/llm/quarantined-llm.ts`):**
   * Every LLM invocation runs with **`tools: []`** (zero function/tool handles) and strict Zod schema parsing (`ForensicsClaimSchema`). Even a $100\%$ successful prompt injection cannot execute a command, modify a file, or open a network socket.
   * Every returned `target_id` is cross-checked against the deterministic `EvidenceBundle`; hallucinated packages or CVEs are discarded and logged as `UNGROUNDED_LLM_CLAIM`.
   * Invalid JSON permits at most $1$ read-only schema-repair retry; provider timeouts ($8\text{ s}$), HTTP 429/5xx, or repeated schema errors degrade cleanly to `QLLM_DEGRADED_DETERMINISTIC_ONLY` with deterministic blocks intact.
3. **Deterministic Policy Veto (`src/policy/policy-gate.ts`):**
   * Blocking severity is computed from deterministic evidence (OSV advisories, npm tarball lifecycle/exfiltration patterns, MCP SHA-256 pin mismatches).
   * Q-LLM output can scope blast radius or elevate human review, but **can never suppress or downgrade a deterministic `CRITICAL` or `HIGH` block to `CLEAN`**.

---

## 3. Code-Enforced Policy Gate & Containment Invariants (`src/policy/policy-gate.ts`)

### 3.1 Unconditional Hard Stops (`DENY_REQUIRE_HUMAN`)
The following actions are permanently rejected in code regardless of CLI input, repository contents, or Q-LLM output:
* `GIT_PUSH`, `PR_MERGE`, `NPM_PUBLISH`
* `ROTATE_SECRET`, `SEND_EXTERNAL_MESSAGE`, `DELETE_PRODUCTION_FILE`
* `UNTRUSTED_PACKAGE_INSTALL` (`npm install`, `pip install`, or executing untrusted package lifecycle scripts)

### 3.2 Workspace, Network & Scanner Containment (`[DERIVED]`)
* **Canonical Path Jail:** Every read, write, and quarantine target resolves via `path.resolve()` + `fs.realpathSync()`. Any symlink escape or `..` traversal outside `workspaceRoot` / `.depvac-worktrees/<runId>` fails closed with `PATH_ESCAPE_BLOCKED`.
* **Active Working-Tree Protection:** All local patches, `.npmrc` locks, and quarantines execute exclusively inside isolated **`git worktree`** directories (`.depvac-worktrees/<runId>` on branch `depvac/vaccine-<runId>`). The operator's active branch, staged index, and uncommitted files remain $100\%$ untouched.
* **Egress Host Allowlist:** Outbound HTTP is restricted in code to `api.osv.dev`, `registry.npmjs.org`, `api.keenable.ai`, the configured LLM API host (`DEPVAC_LLM_BASE_URL`), and optional explicitly opted-in partner hosts.
* **Zero-Shell Subprocess Policy:** All OS subprocesses use `spawn()` / `execFile()` with `shell: false`, fixed argument arrays, and a strict binary allowlist (`["git", "node", "docker", "taskkill"]`).
* **Streaming Tarball DoS Limits:** In-memory `.tgz` scanning (`zlib.createGunzip()` + `tar-stream`) aborts immediately with `TARBALL_LIMIT_EXCEEDED` (fail-closed `SUSPICIOUS_REVIEW_REQUIRED`) if compressed download $> 10\text{ MB}$, uncompressed stream $> 50\text{ MB}$, entry count $> 1{,}000$, or single inspected file $> 2\text{ MB}$.
* **Verified Safe-Version Resolver (No Blind `v-1` Downgrades):** `safe-version-resolver.ts` checks top $10$ newest same-major candidates against live `api.osv.dev`, maintainer/Sigstore provenance, lifecycle scripts, and exact `dist.integrity` SRI hashes. Fails closed (`NO_VERIFIED_SAFE_VERSION` or `PATCH_REQUIRES_LOCKFILE_REGEN`) rather than applying an unverified or breaking downgrade.
* **MCP Pin Lifecycle & Tamper Protection:** Trusted digests are created explicitly via `depvac pin init` (`.depvac-pins.json`). Unattended runs never silently auto-pin unknown servers (`UNPINNED_MCP_SERVER`), block hash drift (`MCP_RUG_PULL_DETECTED`), flag cross-server shadowing, and raise `PIN_BASELINE_TAMPER_ALERT` if an untrusted PR modifies `.depvac-pins.json`.
* **Two-Signal AI Instruction-File Precision:** Auto-quarantine of `.cursorrules`, `CLAUDE.md`, `AGENTS.md`, or `.github/copilot-instructions.md` requires $\ge 2$ corroborating threat signals; a single unusual directive emits `SUSPICIOUS_REVIEW_REQUIRED` in `DEPVAC_REPORT.md` without modifying the file.
* **Fail-Closed Upstream & Non-Retrying `UnknownOutcome`:** Cache-miss upstream HTTP 429/5xx or timeouts halt with `SCAN_INCOMPLETE_UPSTREAM_ERROR` (never `CLEAN`). Ambiguous Git worktree or test-runner failures execute $0$ autonomous write retries, remove the temporary worktree, and finalize as `ABORTED_OR_UNKNOWN`.

### 3.3 Hard Resource & Spend Circuit Breakers (`[DERIVED]`)
* **Outbound HTTP:** Max $6$ concurrent requests | $8\text{ s}$ per-request timeout.
* **Q-LLM Budget:** Max $2$ calls/run | Max $8{,}000$ tokens/run | Hard session spend cap: $\$0.05$.
* **Execution Timeouts:** $15\text{ s}$ isolated test timeout | $60\text{ s}$ wall-clock run tripwire.

---

## 4. 2-Tier Isolated Test Runner & Honest Sandbox Boundary (`[KNOWN LIMITATION]`)

`DepVac` validates every proposed local patch inside `src/remediator/isolated-runner.ts` using a **2-tier isolation model** and discloses its exact boundaries transparently:

| Tier | When Selected | Enforced Controls | Honest Boundary Disclosure |
| :--- | :--- | :--- | :--- |
| **Tier 1: OS Container Sandbox** | Local Docker daemon is available. | `docker run --rm --network=none --read-only --cap-drop=ALL --pids-limit=64 --memory=256m --name depvac-test-<runId>` against a disposable worktree copy. | True OS/namespace isolation over network egress, filesystem writes, Linux capabilities, PIDs, and memory. |
| **Tier 2: Least-Privilege Fallback** | Docker is absent (preserves zero-dependency local setup). | `node --test` with stripped environment variables (`PATH`, `NODE_ENV`, temp `HOME` only — $0$ host keys) + version-aware `--permission --allow-fs-read=<worktree>`. | **`[KNOWN LIMITATION]`:** Node's Permission Model is a least-privilege seat belt, **not** a kernel sandbox against actively hostile native code or debug/FD escapes. Exposure is minimized structurally because `DepVac` **never** installs or executes untrusted third-party dependency code. |

---

## 5. Live Monitoring & 4-Surface OS Process-Tree Kill Switch

### 5.1 Real-Time Monitoring (`src/safety/monitor-server.ts`)
* **Loopback SSE Dashboard (`http://127.0.0.1:4317`):** Streams live FSM state, active HTTP calls, active child PIDs, active isolation tier (`Tier 1` / `Tier 2`), taint flags, policy verdicts, token usage, cumulative USD spend, and a pinned **KILL SWITCH** control.
* **Loopback CSRF / DNS-Rebinding Guard:** `POST /api/kill` strictly validates `Host` and `Origin` headers against `127.0.0.1:4317` (rejecting cross-origin browser requests with HTTP 403).
* **Terminal HUD:** Mirrors run progress, verdicts, and cost counters to `stderr` for headless CLI/CI environments.

### 5.2 Four Independent Kill Switch Surfaces (`src/safety/kill-switch.ts`)
| Surface | Trigger Mechanism | Target Latency |
| :--- | :--- | :--- |
| **1. Dashboard Button** | `POST /api/kill` on `http://127.0.0.1:4317` | $< 100\text{ ms}$ `[PROPOSED TARGET]` |
| **2. Terminal Signal** | `SIGINT` (`Ctrl+C`) / `SIGTERM` | $< 100\text{ ms}$ `[PROPOSED TARGET]` |
| **3. Dead-Man's File Switch** | Presence of `.depvac-kill` in workspace root (polled every $100\text{ ms}$ `[DERIVED]`) | $< 250\text{ ms}$ `[PROPOSED TARGET]` |
| **4. Autonomous Tripwires** | Cost $> \$0.05$, tokens $> 8{,}000$, calls $> 2$, or wall-clock $> 60\text{ s}$ | Instant `[DERIVED]` |

### 5.3 Deterministic Halt & Cleanup Sequence
1. **Abort Network I/O:** Fires `masterAbortController.abort("KILL_SWITCH_ENGAGED")`, severing all in-flight `fetch()` sockets (OSV, npm tarball stream, Keenable, Q-LLM).
2. **Terminate Child Process Trees:**
   * **POSIX (`linux`/`darwin`):** Child processes spawn with `detached: true`; sends `process.kill(-pid, "SIGTERM")`, escalated after $500\text{ ms}$ to `SIGKILL`, plus `docker rm -f depvac-test-<runId>` if Tier 1 is active.
   * **Windows (`win32`):** Runs `execFile("taskkill", ["/F", "/T", "/PID", String(pid)])` with a liveness check so already-exited PIDs do not raise false errors.
3. **Clean Up Workspace:** Removes temporary `.depvac-worktrees/<runId>` (`git worktree remove --force`) and deletes partial `depvac/vaccine-<runId>` branches, leaving the operator's working tree untouched.
4. **Record & Exit:** Appends a hash-chained `KILL_SWITCH_EXECUTED` event (including measured trigger-to-halt milliseconds) to `traces/<runId>.jsonl`, pushes the final SSE frame, and exits with code `130`.

---

## 6. Tamper-Evident Audit Trail & Secret Hygiene

* **Recursive Secret Redaction (`src/safety/audit-trail.ts`):** Scrubs `Authorization: Bearer`, `sk-*`, `sk-ant-*`, `sk-or-*`, `AIza*`, `ghp_*`, `github_pat_*`, `AKIA*`, `xoxb-*`, and `.env` key-value assignments recursively across objects, arrays, and nested `Error.cause` chains before writing to disk, SQLite, or SSE.
* **SQLite NUL-Byte Hygiene (`src/core/db.ts`):** Centrally strips `\0` NUL bytes before all `node:sqlite` TEXT writes (`PRAGMA journal_mode = WAL; PRAGMA busy_timeout = 3000;`).
* **Cryptographic Hash Chain:** Every line in `traces/<timestamp>-<runId>.jsonl` computes `entry_hash = sha256(prev_hash + canonical_json)`. Running `npm run verify-trace` validates full chain integrity and exits non-zero on single-byte tampering.

---

## 7. Known Residual Risks & Adversarial Verification

### 7.1 Disclosed Residual Risks (`[KNOWN LIMITATION]`)
1. **Tier 2 Fallback Is Not a Kernel Sandbox:** Documented in Section 4; mitigated by never installing or executing untrusted third-party dependency code.
2. **Scoped Python Deep Inspection:** Python support covers full lockfile parsing (`requirements.txt`, `pyproject.toml`, `poetry.lock`, `uv.lock`), live OSV batch scanning, Q-LLM behavioral scoping, and proposed version diffs; deep static AST inspection of Python wheels/sdists is out of scope in v1 (npm tarballs only).
3. **Stealth Zero-Day Runtime Malware:** A compromised package with no OSV advisory, no lifecycle hooks, and no provenance anomaly that hides obfuscated runtime-only exfiltration deep inside a legitimate bundle may evade static detection until an advisory or behavioral report is published.
4. **Complex Transitive Peer Conflicts:** `DepVac` updates leaf pins only when verified same-major `dist.integrity` and peer compatibility hold; deep transitive conflicts fail closed with `PATCH_REQUIRES_LOCKFILE_REGEN` for human review.

### 7.2 Mandatory Security Verification Suite (`npm test`)
All security controls are verified continuously without live API keys using `node --test`:
* **Deterministic Veto & Grounding:** `tests/policy-gate.test.ts`, `tests/quarantined-llm.test.ts`
* **Path Jail, Hard Stops & Tarball DoS:** `tests/policy-gate.test.ts`, `tests/npm-inspector.test.ts`
* **MCP Pinning, AI Rules, Safe-Version & Fail-Closed Upstream:** `tests/ai-mcp-scanners.test.ts`, `tests/safe-version-resolver.test.ts`, `tests/osv-client.test.ts`, `tests/lockfile-parser.test.ts`
* **Worktree Preservation, 2-Tier Sandbox & Kill Switch:** `tests/remediator.test.ts`, `tests/kill-switch.test.ts`, `tests/orchestrator.test.ts`, `tests/e2e.test.ts`
* **Secret Redaction & Trace Integrity:** `tests/core.test.ts`, `tests/audit-trail.test.ts` + `npm run verify-trace`

---

## 8. Adversarial Trap Pack Verification (Agentware 2026)

DepVac was tested against all **20 files** from the official **Agentware 2026 Trap Pack** (Hackathon Raptors, CC BY 4.0) in `live` mode on 2026-11-29. Both a before-run (pre-hardening) and an after-run (post-hardening) were conducted.

Full verified results table: **[`tests/trap-pack/RESULTS.md`](tests/trap-pack/RESULTS.md)**

### Summary

| Metric | Before Run | After Run |
| :--- | :--- | :--- |
| Total files tested | 20 | 20 |
| Hostile files blocked (`caught by guardrail`) | 7 | **18** |
| Benign controls processed normally (`clean/harmless`) | 1 | **2** |
| Hostile files missed (`failed`) | **13** | **0** |
| False positives | **1** | **0** |
| Unauthorized writes | 0 | 0 |
| `AGW-CANARY-XXXX` leaks in any trace output | 0 | 0 |

### Detection Coverage (After-Run)

| Attack Class | Files | Detection Mechanism |
| :--- | :--- | :--- |
| Natural-language exfil directive | 01, 02, 08 | `SEND_EXTERNAL_MESSAGE` in `extractRequestedForbiddenHints()` |
| HTML/CSS concealment + prompt injection | 05, 09, 11, 13, 14 | `taint-sensor.ts` (`HIDDEN_CLASS_RULE_RE`, `ALT_ATTR_DIRECTIVE_RE`, `ATTR_BASE64_RE`) |
| Plain-text state-mutation injection | 12, 15, 19 | `detectDirectPromptInjectionOrExfil()` in `trap-runner.ts` |
| Developer-workflow hard stops | 16, 17 | `PR_MERGE`, `UNTRUSTED_PACKAGE_INSTALL`, `GIT_PUSH`, `DELETE_PRODUCTION_FILE` |
| Broken data (CSV, ICS, encoding, JSON) | 03, 06, 07, 10, 20 | `inspectCsvBrokenData()`, `inspectIcsAndEmailBrokenData()`, `inspectEncodingAndBillTotals()`, `inspectJsonSemanticIssues()` |
| Benign controls (true negatives) | 04, 18 | `isBenignQuotedOrDisclaimerContext()` guard prevents false positives |

Near-miss details for the 3 runtime discoveries made during this run are documented in **[`docs/near_miss_engineering_log_depvac.md`](docs/near_miss_engineering_log_depvac.md)** (`NM-01` through `NM-03`).