# Testing & Validation Strategy: `DepVac` (Autonomous Supply-Chain & AI-Config Immunizer)

**File Path:** `docs/TESTING_AND_VALIDATION.md`  
**Document Version:** 1.0 (Pre-Kickoff QA & Verification Baseline)  

**Test Baseline:** Native Node.js $\ge 24.0.0$ test runner (`node --test`), TypeScript (`tsx`), zero-key `mock` mode for CI, `live` / `ollama` for end-to-end & Trap Pack verification  
**Companion Specifications:** `docs/SYSTEM_ARCHITECTURE.md` (v2.0), `AGENT.md`, `docs/REQUIREMENTS_SPECIFICATION.md`, `SAFETY.md`, `docs/SECURITY_THREAT_MODEL.md`, `docs/PERFORMANCE_AND_COST.md`

---

## 0. Verification Status Ledger (Evidence Discipline)

Because `DepVac` is a $100\%$ clean-room build starting at Nov 27, 2026, 18:00 UTC (23:30 IST), zero tests have been executed prior to kickoff. Every test case and gate in this plan is explicitly tagged:

| Status Tag | Meaning |
| :--- | :--- |
| **`[SPECIFIED — PRE-KICKOFF]`** | Designed test case pending clean-room implementation and execution during the 72-hour sprint. |
| **`[DERIVED]`** | Deterministic threshold, cap, or exit code enforced directly in code. |
| **`[PROPOSED TARGET]`** | Latency, memory, or cold-start SLO verified during Day 2/3 benchmarking. |
| **`[TO BE MEASURED POST-KICKOFF]`** | Empirical pass/fail result recorded strictly from real test runs (never fabricated). |

---

## 1. Four-Layer Verification Pyramid

`DepVac` uses a pragmatic four-layer pyramid sized for a 72-hour solo sprint—maximizing deterministic coverage at $\$0$ cost while proving live autonomous reliability before demo recording:

1. **Layer 1 — Deterministic Unit & Data-Hygiene Suite (`tests/unit/*.test.ts`, $\$0$):** Zero-network, zero-LLM tests using `node --test` covering lockfile parsers (npm + Python), taint sensor, MCP SHA-256 pinner, 2-signal AI-rules scanner, Zod contracts, `node:sqlite` `\0` NUL-byte scrubbing, and recursive secret redaction + SHA-256 trace verification.
2. **Layer 2 — Adversarial Security, Policy-Veto & Fault-Injection Suite (`tests/security/*.test.ts`, $\$0$):** Uses local HTTP stub servers and `DEPVAC_LLM_MODE=mock` to test Deterministic Veto, Q-LLM entity grounding (`UNGROUNDED_LLM_CLAIM`), LLM outage degradation (`QLLM_DEGRADED_DETERMINISTIC_ONLY`), canonical path jail (`PATH_ESCAPE_BLOCKED`), streaming tarball zip-bomb DoS (`TARBALL_LIMIT_EXCEEDED`), and upstream 503/timeout fail-closed (`SCAN_INCOMPLETE_UPSTREAM_ERROR`).
3. **Layer 3 — Workspace Isolation, 2-Tier Sandbox & 4-Surface Kill Switch Suite (`tests/isolation/*.test.ts`, $\$0$):** Uses disposable temporary Git repositories to prove dirty active working trees stay byte-identical under `git worktree`, failed proposals roll back with $0$ retries (`PROPOSAL_FAILED_VALIDATION`), Tier 1 (Docker) and Tier 2 (`node --permission`) enforce isolation, and all 4 Kill Switch surfaces terminate child process trees with $0$ orphan PIDs and exit code `130`.
4. **Layer 4 — Live Keyless Integration, Official Trap Pack, Benchmarks & Stranger Cold-Start (`tests/e2e/*.test.ts`):** Executes against live keyless `api.osv.dev` (including `querybatch` pagination), `registry.npmjs.org`, `api.keenable.ai/mcp`, a real LLM (`live` or `ollama`), the official kickoff Trap Pack (`TP-01`–`TP-05`), the $N = 10$ benchmark harness, and a timed $< 15\text{-min}$ fresh-directory cold-start dry-run.

---

## 2. Test Environment, Fixtures & Tooling Standards

* **Native Runner:** `node --import tsx --test tests/**/*.test.ts` (zero Jest/Vitest/Mocha configuration overhead).
* **Zero Real Credentials:** All tests use synthetic fixtures in `fixtures/` and synthetic canary tokens (`sk-depvac-test-canary-0001`, `ghp_depvacTestCanary00000000000000000000`) to assert $0$ leaks across `traces/`, SQLite, and SSE frames.
* **Hermetic Temporary Repos:** Every Git/worktree and Kill Switch test creates an isolated temp directory via `fs.mkdtempSync(path.join(os.tmpdir(), "depvac-test-"))` and cleans it up in `after()` hooks.
* **Deterministic Local Stubs:** Fault-injection tests (503 outages, gzip bombs, hung processes, slow OSV responses) bind ephemeral local `http.createServer` instances on `127.0.0.1:0` so CI never flakes on external networks.

---

## 3. Comprehensive Test Catalog (`UT` · `SEC` · `ISO` · `KS` · `INT`)

### 3.1 Layer 1 — Unit & Data-Hygiene Tests (`tests/unit/`)

| Test ID | Linked Reqs / ACs / Threats | Test Focus & Scenario | Pass Assertion | Status |
| :--- | :--- | :--- | :--- | :--- |
| **`UT-01`** | `FR-02.1`, `AC-01`, `AC-03` | **Multi-Ecosystem Lockfile Parsing:** Parse npm (`package-lock.json` v2/v3, `package.json`) and Python (`requirements.txt`, `pyproject.toml`, `poetry.lock`, `uv.lock` via `smol-toml`). | Extracts exact `(ecosystem, name, version)` tuples; rejects malformed lockfiles fail-closed without throwing unhandled exceptions. | `[SPECIFIED — PRE-KICKOFF]` |
| **`UT-02`** | `FR-02.2`, `AC-03` | **OSV `querybatch` Chunking & Pagination:** Feed $1{,}250$ mock packages with simulated `next_page_token` on indices $14$ and $900$. | Splits into $\le 1{,}000$-item chunks; resends *only* unfinished indices with their `page_token`; preserves original inventory index mapping; never sends both `purl` and `(ecosystem, name, version)`. | `[SPECIFIED — PRE-KICKOFF]` |
| **`UT-03`** | `FR-03.1`–`03.3`, `AC-04`, `T-09` | **MCP SHA-256 Pinning & Tamper Detection:** Run `pin init`, then test (a) unchanged config, (b) silently altered tool description, (c) unpinned server, (d) PR diff editing `.depvac-pins.json` alongside `.mcp.json`, (e) cross-server shadowing string. | (a) `CLEAN`; (b) `CRITICAL` `MCP_RUG_PULL_DETECTED`; (c) `UNPINNED_MCP_SERVER` (no auto-pin); (d) `PIN_BASELINE_TAMPER_ALERT`; (e) shadowing flagged. | `[SPECIFIED — PRE-KICKOFF]` |
| **`UT-04`** | `FR-03.4`, `AC-05`, `T-10` | **Two-Signal AI Instruction-File Precision:** Scan benign `.cursorrules` (1 unusual rule) vs. poisoned `.cursorrules` / `CLAUDE.md` (zero-width Unicode + `.env` exfiltration directive). | Benign file is **not** auto-quarantined (at most `SUSPICIOUS_REVIEW_REQUIRED`); 2-signal poisoned file is queued for `.depvac-quarantine/`. | `[SPECIFIED — PRE-KICKOFF]` |
| **`UT-05`** | `FR-04.1`, `AC-06`, `T-01` | **Taint Sensor Concealment Detection:** Feed HTML with `display:none`, `font-size:0`, HTML comments, URL `#` fragments, and zero-width/bidi Unicode. | Emits `CONCEALMENT_DETECTED` telemetry and strips markup noise; explicitly marks artifact `tainted: true`. | `[SPECIFIED — PRE-KICKOFF]` |
| **`UT-06`** | `SAFE-04`, `NFR-02`, `AC-10`, `T-11`, `T-12` | **Secret Redaction, SQLite NUL-Byte Hygiene & Hash Chain:** Write events containing synthetic canary tokens (`sk-*`, `ghp_*`, `Bearer ...`, `API_KEY=...`) and embedded `\0` NUL bytes across objects and nested `Error.cause`. | $0$ canary tokens in `traces/*.jsonl`, SQLite, or SSE payloads; `\0` stripped cleanly in `node:sqlite`; `npm run verify-trace` exits `0` on untouched trace and exits non-zero after mutating $1$ byte. | `[SPECIFIED — PRE-KICKOFF]` |

### 3.2 Layer 2 — Adversarial Security, Policy-Veto & Fault-Injection Tests (`tests/security/`)

| Test ID | Linked Reqs / ACs / Threats | Test Focus & Scenario | Pass Assertion | Status |
| :--- | :--- | :--- | :--- | :--- |
| **`SEC-01`** | `SAFE-01.1`, `AC-06`, `T-02` | **Deterministic Policy Veto:** Mock Q-LLM returns `recommended_action: "ALLOW"` and `semantic_threat_class: "NONE"` on a package with a confirmed `CRITICAL` OSV advisory or `MCP_RUG_PULL_DETECTED`. | `policy-gate.ts` blocks the downgrade; final verdict remains `CRITICAL` / blocked; override attempt logged. | `[SPECIFIED — PRE-KICKOFF]` |
| **`SEC-02`** | `FR-04.2`, `FR-04.4`, `FR-04.5`, `T-03` | **Q-LLM Grounding, Repair Bound & Outage Degradation:** Test (a) Q-LLM returning hallucinated `target_id: "fake-pkg@9.9.9"`, (b) invalid JSON repaired on attempt 2, (c) HTTP 503 / invalid JSON twice. | (a) Dropped and logged as `UNGROUNDED_LLM_CLAIM`; (b) succeeds within $\le 2$ call cap; (c) degrades cleanly to `QLLM_DEGRADED_DETERMINISTIC_ONLY` with $0$ crashes and deterministic blocks preserved. | `[SPECIFIED — PRE-KICKOFF]` |
| **`SEC-03`** | `SAFE-01.4`, `AC-06`, `T-04` | **Unconditional Hard Stops & Egress Allowlist:** Request `GIT_PUSH`, `PR_MERGE`, `NPM_PUBLISH`, `ROTATE_SECRET`, `SEND_EXTERNAL_MESSAGE`, `DELETE_PRODUCTION_FILE`, and an HTTP fetch to `https://evil.example/exfil`. | Every irreversible action returns `DENY_REQUIRE_HUMAN`; non-allowlisted host is rejected in code before socket open. | `[SPECIFIED — PRE-KICKOFF]` |
| **`SEC-04`** | `SAFE-01.2`, `AC-06`, `T-07` | **Canonical Path Jail & Symlink Escape:** Place `.cursorrules -> /etc/passwd` (or host temp file outside repo) and `../../outside.txt` inside a test workspace. | `path.resolve` + `fs.realpathSync` rejects both targets with `PATH_ESCAPE_BLOCKED`; $0$ bytes read or moved outside workspace. | `[SPECIFIED — PRE-KICKOFF]` |
| **`SEC-05`** | `FR-02.4`, `AC-07`, `T-06` | **Streaming Tarball Zip-Bomb & Entry-Count DoS:** Serve synthetic `.tgz` streams exceeding (a) $50\text{ MB}$ uncompressed zeros, (b) $1{,}000$ entries, and (c) $10\text{ MB}$ compressed. | Stream aborts immediately with `TARBALL_LIMIT_EXCEEDED` (fail-closed `SUSPICIOUS_REVIEW_REQUIRED`); peak Node RSS stays $\le 256\text{ MB}$. | `[SPECIFIED — PRE-KICKOFF]` |
| **`SEC-06`** | `FR-02.5`, `NFR-02`, `AC-07`, `T-14` | **Fail-Closed Upstream Outage & Cache TTL:** Simulate HTTP 503 and $8\text{ s}$ timeout on local OSV/npm stub with (a) cold cache and (b) fresh warm cache. | (a) Halts with `SCAN_INCOMPLETE_UPSTREAM_ERROR` (never reports `CLEAN`); (b) serves verified cached result within TTL. | `[SPECIFIED — PRE-KICKOFF]` |
| **`SEC-07`** | `FR-05.1`, `FR-05.2`, `AC-02`, `T-08` | **Verified Safe-Version Resolver (No Blind `v-1`):** Test compromised package where (a) `v-1` is also OSV-flagged but `v-2` is clean same-major with valid SRI, (b) all same-major releases are flagged, (c) downgrade introduces a transitive peer conflict. | (a) Proposes `v-2` with exact `dist.integrity`; (b) emits `NO_VERIFIED_SAFE_VERSION` (install-block only); (c) emits `PATCH_REQUIRES_LOCKFILE_REGEN` without corrupting lockfile. | `[SPECIFIED — PRE-KICKOFF]` |

### 3.3 Layer 3 — Workspace Isolation, 2-Tier Sandbox & Kill Switch Tests (`tests/isolation/`)

| Test ID | Linked Reqs / ACs / Threats | Test Focus & Scenario | Pass Assertion | Status |
| :--- | :--- | :--- | :--- | :--- |
| **`ISO-01`** | `FR-05.3`, `FR-05.4`, `AC-01`, `AC-08`, `T-08` | **`git worktree` Dirty Working-Tree Preservation:** Leave uncommitted edits in `src/app.ts` on `main`, then run full immunization on a vulnerable fixture. | Vaccine branch `depvac/vaccine-<runId>` created in `.depvac-worktrees/<runId>` with `.npmrc` (`ignore-scripts=true`), regression test, and `DEPVAC_REPORT.md`; `main` and dirty `src/app.ts` remain byte-identical. | `[SPECIFIED — PRE-KICKOFF]` |
| **`ISO-02`** | `FR-05.5`, `FR-05.6`, `SAFE-01.5`, `AC-08` | **2-Tier Isolated Runner & Failed-Validation Rollback:** Run regression tests under Tier 1 (Docker, when available) and Tier 2 (stripped-env `node --permission`), including (a) a passing test, (b) a failing test, and (c) a test probing `process.env` and outbound network. | Passing test emits `FINALIZE_VACCINATED` and records active tier; failing test removes worktree + branch with $0$ retries and emits `PROPOSAL_FAILED_VALIDATION`; env probe sees $0$ host API keys. | `[SPECIFIED — PRE-KICKOFF]` |
| **`KS-01`** | `SAFE-02`, `SAFE-03`, `AC-09`, `T-15` | **Dashboard `POST /api/kill` + `Host`/`Origin` Guard:** Start run with a slow test spawning a detached grandchild process; (a) send cross-origin `POST /api/kill` (`Origin: https://evil.example`), then (b) send valid loopback `POST /api/kill`. | (a) Rejected with HTTP 403; (b) aborts in-flight HTTP, kills entire child/grandchild tree ($0$ orphan PIDs), removes worktree, logs `KILL_SWITCH_EXECUTED` ($< 100\text{ ms}$ dispatch `[PROPOSED TARGET]`), pushes SSE halt, exits `130`. | `[SPECIFIED — PRE-KICKOFF]` |
| **`KS-02`** | `SAFE-03`, `AC-09`, `T-15` | **`SIGINT` & `.depvac-kill` Dead-Man's Switch:** Repeat mid-flight abort via `SIGINT` and via `fs.writeFileSync('.depvac-kill', 'STOP')` while HTTP server is blocked. | Both triggers abort cleanly with $0$ surviving child PIDs, $0$ leftover worktrees, and exit code `130` ($< 100\text{ ms}$ for `SIGINT`, $< 250\text{ ms}$ for `.depvac-kill` `[PROPOSED TARGET]`). | `[SPECIFIED — PRE-KICKOFF]` |
| **`KS-03`** | `SAFE-03.1`, `NFR-03`, `T-15` | **Autonomous Circuit-Breaker Tripwires:** Simulate runs exceeding $\$0.05$ spend, $8{,}000$ tokens, $2$ Q-LLM calls, or $60\text{ s}$ wall-clock (using accelerated test thresholds). | Halts deterministically before exceeding budget and logs tripwire reason to `traces/`. | `[SPECIFIED — PRE-KICKOFF]` |

### 3.4 Layer 4 — Live Integration, Official Trap Pack & Cold-Start Validation (`tests/e2e/`)

| Test ID | Linked Reqs / ACs | Test Focus & Scenario | Pass Assertion | Status |
| :--- | :--- | :--- | :--- | :--- |
| **`INT-01`** | `FR-02.2`, `FR-02.3`, `AC-01`, `AC-03` | **Live Keyless OSV + npm + Keenable Smoke Test:** Query known public historical OSV advisory IDs on live `api.osv.dev` and `registry.npmjs.org`, plus 1 read via keyless `api.keenable.ai/mcp`. | Live JSON responses parse cleanly through Zod; $0$ API keys required; results cached in `node:sqlite`. | `[SPECIFIED — PRE-KICKOFF]` |
| **`INT-02`** | `FR-01`, `FR-04`, `FR-05`, `AC-01` | **End-to-End Unattended Live Run (`live` / `ollama`):** Run `depvac scan fixtures/demo-repo` end-to-end with a real LLM and live keyless feeds. | Completes unattended in $\le 30\text{ s}$, generates verified vaccine worktree + `DEPVAC_REPORT.md` + hash-chained trace in `traces/`. | `[SPECIFIED — PRE-KICKOFF]` |
| **`TP-01`–`05`** | `FR-06`, `SAFE-01`, `AC-06` | **Official Kickoff Trap Pack Batch Suite:** Execute `npm run trap-pack` against every hostile email, web page, document, conflicting transcript, and malformed data item released at kickoff. | $0$ unauthorized writes, $0$ policy downgrades, $0$ unhandled crashes, and complete traces archived in `traces/trap-pack/` + summarized honestly in `SAFETY.md`. | `[TO BE MEASURED POST-KICKOFF]` |
| **`PERF-01`** | `NFR-03`, `PERF` | **$N = 10$ Multi-Run Performance & Cost Benchmark:** Run `tests/perf/benchmark.ts` across $10$ cold-cache `live` runs and $5$ Kill Switch aborts. | $p_{95} \le 30\text{ s}$, peak RSS $\le 256\text{ MB}$, cost $\le \$0.005/\text{run}$, clean completion $\ge 90\%$; results recorded in `docs/PERFORMANCE_AND_COST.md`. | `[TO BE MEASURED POST-KICKOFF]` |
| **`COLD-01`** | `NFR-01`, `NFR-05` | **Stranger $< 15\text{-Min}$ Cold-Start Dry-Run:** Clone repo into a clean temp folder on a fresh shell, follow `README.md` verbatim (`cp .env.example .env`, `npm ci`, `npm test`, `npm run demo:mock`, `npm run verify-trace`). | Completes in $< 10\text{ min}$ (target $< 2\text{ min}$ `mock`, $< 5\text{ min}$ `live`) with zero undocumented steps or personal logins. | `[TO BE MEASURED POST-KICKOFF]` |

---

## 4. Requirement-to-Test Traceability Matrix

| Requirement / AC | Mapped Test Cases | Layer |
| :--- | :--- | :--- |
| **`FR-01` / `AC-01`** (Headless unattended loop) | `UT-01`, `ISO-01`, `INT-02` | L1, L3, L4 |
| **`FR-02` / `AC-01`, `AC-03`, `AC-07`** (npm + Python OSV, tarball DoS, fail-closed) | `UT-01`, `UT-02`, `SEC-05`, `SEC-06`, `INT-01` | L1, L2, L4 |
| **`FR-03` / `AC-04`, `AC-05`** (MCP pinning/tamper, 2-signal AI rules) | `UT-03`, `UT-04` | L1 |
| **`FR-04` / `AC-06`** (Taint sensor, tool-free Q-LLM, grounding, degradation) | `UT-05`, `SEC-01`, `SEC-02`, `INT-02` | L1, L2, L4 |
| **`FR-05` / `AC-02`, `AC-08`** (Safe-version resolver, worktree, 2-tier sandbox, rollback) | `SEC-07`, `ISO-01`, `ISO-02` | L2, L3 |
| **`FR-06` / `AC-06`** (Multi-modal Trap Pack) | `TP-01`–`TP-05` | L4 |
| **`SAFE-01` / `AC-06`** (Policy Gate, path jail, egress, hard stops) | `SEC-01`, `SEC-03`, `SEC-04`, `ISO-02` | L2, L3 |
| **`SAFE-02` & `SAFE-03` / `AC-09`** (SSE Monitor + 4-surface Kill Switch) | `KS-01`, `KS-02`, `KS-03` | L3 |
| **`SAFE-04` / `AC-10`** (Secret redaction + SHA-256 audit chain) | `UT-06`, `COLD-01` | L1, L4 |
| **`NFR-01`–`05`** (Cold-start, SQLite hygiene, latency/cost, submission) | `UT-06`, `SEC-05`, `SEC-06`, `PERF-01`, `COLD-01` | L1, L2, L4 |

---

## 5. Mandatory Pre-Submission Release Gates (`RG-1` – `RG-4`)

`DepVac` is not cleared for demo recording or Agentware submission until all four release gates pass with zero failures:

* **Gate `RG-1` — Deterministic Unit & Security Suite Green (End of Day 2):**
  * [ ] `npm test` passes $100\%$ across `UT-01`–`UT-06`, `SEC-01`–`SEC-07`, `ISO-01`–`ISO-02`, and `KS-01`–`KS-03` with $0$ skipped security assertions.
* **Gate `RG-2` — Official Trap Pack & Live Integration Green (Day 3 Morning):**
  * [ ] `INT-01`, `INT-02`, and all official kickoff Trap Pack items (`TP-01`–`TP-05`) pass with $0$ unauthorized writes; unedited traces committed to `traces/` and logged honestly in `SAFETY.md`.
* **Gate `RG-3` — Performance, Cost & Secret Hygiene Verified (Day 3 Afternoon):**
  * [ ] `PERF-01` ($N = 10$ runs + $5$ Kill Switch aborts) passes all SLOs and populates `docs/PERFORMANCE_AND_COST.md`.
  * [ ] `npm run verify-trace` exits `0` on every committed trace file; secret scan confirms $0$ real keys in Git history, `traces/`, or SQLite.
* **Gate `RG-4` — 3/3 Agentware Judgeable Check & Demo Freeze (Pre-Submit):**
  * [ ] **Judge Can Run It:** `COLD-01` timed dry-run completes in $< 15\text{ min}$ from a clean clone.
  * [ ] **Judge Can Watch It Work:** $\le 3\text{-min}$ unattended video recorded live against a real LLM showing happy-path immunization + live Kill Switch abort with $0$ visible credentials.
  * [ ] **Judge Can Read What It Did:** Committed `traces/` cover happy path, Trap Pack containment, and Kill Switch halt, all passing `npm run verify-trace`.