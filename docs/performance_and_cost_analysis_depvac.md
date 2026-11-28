# Performance, Resource & Cost Analysis: `DepVac`

**File Path:** `docs/PERFORMANCE_AND_COST.md`

**Document Version:** 1.0 (Pre-Kickoff Performance Engineering Baseline)

**Target Event:** Agentware 2026 Hackathon (Nov 27–30, 2026) — Track 5: Developer Workflow (+4.00 Safety Bonus & Best Kill Switch)

**Runtime Baseline:** Node.js $\ge 24.0.0$, TypeScript (`tsx`), native `node:sqlite` (WAL), native `node --test`, minimal dependencies (`zod`, `smol-toml`, `tar-stream`)

**Companion Specifications:** `docs/SYSTEM_ARCHITECTURE.md` (v2.0), `AGENT.md`, `docs/REQUIREMENTS_SPECIFICATION.md`, `SAFETY.md`, `docs/SECURITY_THREAT_MODEL.md`

## 0. Evidence Classification Discipline

No performance number is claimed as measured prior to clean-room implementation and empirical benchmarking after kickoff (Nov 27, 2026, 18:00 UTC / 23:30 IST). Every quantitative figure in this document carries an explicit tag:

| Tag | Meaning |
| :--- | :--- |
| **`[DERIVED]`** | Deterministic constant, cap, timeout, or circuit breaker enforced directly in `DepVac` TypeScript code. |
| **`[ESTIMATE — UNMEASURED]`** | Pre-kickoff engineering projection pending Day 2/3 empirical measurement against live APIs and LLM providers. |
| **`[PROPOSED TARGET]`** | Release SLO or pre-demo gate that must pass during Day 2/3 verification. |
| **`[TO BE MEASURED POST-KICKOFF]`** | Placeholder table cell populated strictly from real benchmark runs (never fabricated). |

**Reliability Rule:** A single fast run never proves performance or cost predictability. All latency, memory, token, and Kill Switch gates require repeated multi-run measurement ($N = 10$ trials across cold and warm cache states, reporting $p_{50}$, $p_{95}$, $\max$, and error rate).

## 1. End-to-End Stage Latency & Concurrency Budgets

`DepVac` avoids the $10\text{--}15\times$ sequential LLM round-trip latency of tool-calling ReAct loops by running deterministic I/O in parallel (bounded) and calling the tool-free Quarantined LLM at most $2$ times per run.

### 1.1 Per-Stage Latency Allocation

| Stage | Primary Workload | Target Budget | Hard Cap / Tripwire | Tag | Behavior on Breach |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **Stage 0: Intake & Lockfile Parse** | Parse npm (`package-lock.json`) + Python (`requirements.txt`, `pyproject.toml`, `poetry.lock`, `uv.lock` via `smol-toml`), MCP configs, AI rules. | $\le 250\text{ ms}$ | — | `[PROPOSED TARGET]` | Fail-closed schema error on malformed inputs. |
| **Stage 1: Deterministic Scan** | Batched `POST api.osv.dev/v1/querybatch` ($\le 1{,}000$/chunk), `GET /v1/vulns/{id}`, `registry.npmjs.org` metadata, bounded `.tgz` stream scan, MCP SHA-256 check. | $\le 5\text{ s}$ ($\le 200$ deps) | $8\text{ s}$ / HTTP request | `[PROPOSED TARGET]` / `[DERIVED]` | Max $1$ idempotent retry on 429/5xx, else `SCAN_INCOMPLETE_UPSTREAM_ERROR`. |
| **Stage 2: Quarantined LLM Scoping** | Taint sensor + tool-free Q-LLM (`tools: []`) + entity grounding + Zod validation. | $\le 8\text{ s}$ | $\le 2$ calls, $\le 8{,}000$ tokens | `[PROPOSED TARGET]` / `[DERIVED]` | Max $1$ schema-repair retry; timeout/error degrades to `QLLM_DEGRADED_DETERMINISTIC_ONLY`. |
| **Stage 3: Policy Gate & Proposal** | Deterministic veto, Safe-Version Resolver (same-major OSV batch + SRI/Sigstore), `git worktree add`, write vaccine files & `DEPVAC_REPORT.md`. | $\le 2\text{ s}$ | $8\text{ s}$ / HTTP request | `[PROPOSED TARGET]` / `[DERIVED]` | Fails closed (`NO_VERIFIED_SAFE_VERSION` or `PATCH_REQUIRES_LOCKFILE_REGEN`) without blind `v-1` downgrade. |
| **Stage 4: Isolated Test Validation** | Run `tests/depvac-vaccine.test.mjs` in **Tier 1 (Docker)** or **Tier 2 (`node --permission`)**. | $\le 15\text{ s}$ | $15\text{ s}$ child timeout | `[PROPOSED TARGET]` / `[DERIVED]` | Kills child process tree, removes worktree, $0$ retries, emits `PROPOSAL_FAILED_VALIDATION`. |
| **Total End-to-End Run** | Full trigger-to-report unattended execution. | **$p_{95} \le 30\text{ s}$** | **$60\text{ s}$ wall-clock tripwire** | `[PROPOSED TARGET]` / `[DERIVED]` | Hard tripwire triggers Kill Switch (`exit 130`). |

### 1.2 Concurrency & I/O Controls (`[DERIVED]`)

* **Outbound HTTP Concurrency Cap:** Maximum $6$ simultaneous in-flight HTTP requests across OSV detail fetches, npm registry metadata queries, and tarball streams (prevents socket exhaustion and upstream 429 throttling).
* **Batch Efficiency (OSV):** Uses `POST /v1/querybatch` in chunks of $\le 1{,}000$ tuples so a $200$-dependency repository requires **$1$ HTTP round-trip** for initial vulnerability matching instead of $200$ serial requests. Per-query `next_page_token` continuations resend *only* incomplete items.
* **SQLite Concurrency & Cache TTLs (`src/core/db.ts`):**
  * Pragmas: `PRAGMA journal_mode = WAL; PRAGMA synchronous = NORMAL; PRAGMA busy_timeout = 3000;`
  * Cache TTLs: $15\text{ min}$ for OSV advisory records (keyed by `id` + `modified`); $60\text{ min}$ for immutable npm release metadata (`registry.npmjs.org/<pkg>/<version>`).
  * **Expected Cache Speedup (`[ESTIMATE — UNMEASURED]`):** Warm-cache repeat scans of an unchanged lockfile drop Stage 1 latency from $\sim 2\text{--}4\text{ s}$ to $< 300\text{ ms}$.
* **Filesystem Watcher Debounce:** `src/intake/watcher.ts` debounces burst saves (`git checkout`, IDE auto-save) by $500\text{ ms}$ (`[DERIVED]`) and serializes runs per workspace so two concurrent watchers never contend on the same repo.

## 2. Memory, Streaming Tarball & Process Footprint

Because `DepVac` inspects untrusted npm tarballs statically in memory without calling `npm install`, unbounded decompression is both a performance and availability risk (gzip bombs).

### 2.1 Hard Streaming & Process Resource Ceilings

| Resource Dimension | Enforced Limit | Tag | Enforcement Module |
| :--- | :--- | :--- | :--- |
| **Compressed `.tgz` Download** | $\le 10\text{ MB}$ per package | `[DERIVED]` | `src/scanners/npm-inspector.ts` |
| **Total Uncompressed Stream** | $\le 50\text{ MB}$ per tarball (`zlib.createGunzip()` + `tar-stream`) | `[DERIVED]` | `src/scanners/npm-inspector.ts` |
| **Tarball Entry Count** | $\le 1{,}000$ entries per tarball | `[DERIVED]` | `src/scanners/npm-inspector.ts` |
| **Single Inspected File Buffer** | $\le 2\text{ MB}$ (`package.json`, `.js`, `.mjs`, `.cjs`, `.sh`) | `[DERIVED]` | `src/scanners/npm-inspector.ts` |
| **Peak Host Node.js RSS** | $\le 256\text{ MB}$ (excluding external Docker daemon) | `[PROPOSED TARGET]` | Streaming pipeline (no full-archive disk extraction) |
| **Tier 1 Docker Container Limits** | `--memory=256m --pids-limit=64 --network=none --read-only` | `[DERIVED]` | `src/remediator/isolated-runner.ts` |
| **Zero Leaked Worktrees / PIDs** | $0$ orphan child PIDs and $0$ leftover `.depvac-worktrees/` after failed or killed runs | `[PROPOSED TARGET]` | `src/safety/kill-switch.ts`, `src/remediator/git-vaccine.ts` |

*Note on Tarball Filtering:* Binary assets (`.png`, `.wasm`, `.node`, source maps `.map`) are counted toward the $50\text{ MB}$ uncompressed byte cap and skipped from string/AST inspection so memory stays flat ($O(1)$ per entry) even on large packages.

## 3. Token Budget & Cost Model

### 3.1 Why CaMeL-Lite Cuts Token Spend by $> 70\%$ vs. ReAct Agents (`[ESTIMATE — UNMEASURED]`)

A tool-calling ReAct security agent typically burns $12{,}000\text{--}25{,}000$ tokens per run re-sending conversation history, lockfile chunks, and tool schemas across $8\text{--}12$ turns. `DepVac` runs deterministic parsers and OSV/npm lookups at **$0$ LLM tokens**, then invokes the Q-LLM once (max $2$ calls including $1$ schema-repair retry) strictly on compressed, taint-tagged threat evidence.

### 3.2 Per-Run Token Breakdown (`[ESTIMATE — UNMEASURED]`)

| Q-LLM Payload Component | Estimated Tokens | Hard Cap / Notes |
| :--- | :--- | :--- |
| System prompt + `ForensicsClaimSchema` definition | $\sim 450$ input | Fixed, concise, zero tool schemas (`tools: []`). |
| Compact `EvidenceBundle` (flagged OSV prose, Keenable summary, suspicious `.cursorrules`/MCP diff) | $\sim 1{,}500\text{--}3{,}000$ input | Truncated deterministically per artifact to stay inside cap. |
| Structured JSON output (`ForensicsClaim[]` + playbook rationale) | $\sim 350\text{--}800$ output | Strict Zod JSON; no verbose prose dumps. |
| **Typical Single-Call Run Total** | **$\sim 2{,}300\text{--}4{,}250$ tokens** | Well under hard cap of **$8{,}000$ tokens/run** (`[DERIVED]`). |
| **Worst-Case (With 1 Schema-Repair Retry)** | **$\le 8{,}000$ tokens** | Enforced by `policy-gate.ts` token circuit breaker (`[DERIVED]`). |

### 3.3 Provider Cost Matrix & Cost Formula

Per-run live USD cost is tracked deterministically in `src/llm/quarantined-llm.ts` from provider `usage` token counts (`prompt_tokens`, `completion_tokens`):

$$\text{cost}_{\text{USD}} = \frac{T_{\text{in}}}{10^{6}} \cdot P_{\text{in}} + \frac{T_{\text{out}}}{10^{6}} \cdot P_{\text{out}}$$

Where $T_{\text{in}}$ and $T_{\text{out}}$ are measured input/output tokens and $P_{\text{in}}, P_{\text{out}}$ are the active model's per-million-token rates configured in `.env` (or provider price table).

| Execution Mode | Required API Keys | Illustrative Pricing Tier | Projected Cost / Run | Hard Session Cap | Tag |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **`DEPVAC_LLM_MODE=mock`** | None | Scripted deterministic stub (CI / smoke check) | **$\$0.00$** | $\$0.00$ | `[DERIVED]` |
| **`DEPVAC_LLM_MODE=ollama`** | None (local Ollama) | Local open-weight model (`127.0.0.1:11434`) | **$\$0.00$** | $\$0.00$ | `[DERIVED]` |
| **`DEPVAC_LLM_MODE=live` (Flash / Mini Tier)** | $1$ provider key (OpenRouter / Gemini / OpenAI / Anthropic) | Illustrative $\$0.15 / 1\text{M}$ in, $\$0.60 / 1\text{M}$ out | **$\approx \$0.0006\text{--}\$0.0010$** | **$\$0.05$** | `[ESTIMATE — UNMEASURED]` / `[DERIVED]` |
| **`DEPVAC_LLM_MODE=live` (Haiku / Budget-Mid Tier)** | $1$ provider key | Illustrative $\$0.80 / 1\text{M}$ in, $\$4.00 / 1\text{M}$ out | **$\approx \$0.0030\text{--}\$0.0055$** | **$\$0.05$** | `[ESTIMATE — UNMEASURED]` / `[DERIVED]` |

*Keyless Infrastructure Cost:* `api.osv.dev`, `registry.npmjs.org`, `api.keenable.ai/mcp`, local `node:sqlite`, local `git worktree`, and the local `127.0.0.1:4317` SSE monitor all incur **$\$0.00$** fixed infrastructure cost (`[DERIVED]`).

## 4. Kill Switch & Observability Latency Budgets

To compete for the **Best Kill Switch** award, halt performance is treated as a first-class engineering metric:

| Safety Metric | Target SLO | Tag | Measurement Method |
| :--- | :--- | :--- | :--- |
| **Dashboard `POST /api/kill` Halt Latency** | $< 100\text{ ms}$ (socket abort + child signal dispatch) | `[PROPOSED TARGET]` | High-res `performance.now()` delta logged in `KILL_SWITCH_EXECUTED`. |
| **Terminal `SIGINT` / `SIGTERM` Halt Latency** | $< 100\text{ ms}$ | `[PROPOSED TARGET]` | Measured in `tests/kill-switch.test.ts` on POSIX & Windows. |
| **Dead-Man's `.depvac-kill` File Latency** | $< 250\text{ ms}$ (polled every $100\text{ ms}$ `[DERIVED]`) | `[PROPOSED TARGET]` | Measured from `fs.writeFileSync('.depvac-kill')` to `exit 130`. |
| **Process-Tree & Container Termination** | $\le 1{,}000\text{ ms}$ full tree kill (including $500\text{ ms}$ `SIGTERM` $\to$ `SIGKILL` grace or `taskkill /F /T` / `docker rm -f`) | `[PROPOSED TARGET]` | Verified with $0$ surviving grandchild PIDs via OS process check. |
| **SSE Event Push Overhead** | $< 10\text{ ms}$ local broadcast per event | `[PROPOSED TARGET]` | Localhost loopback non-blocking stream; skipped if no browser connected. |
| **SHA-256 Trace Append & Redaction** | $< 5\text{ ms}$ per event | `[PROPOSED TARGET]` | Synchronous canonical JSON + native `node:crypto` SHA-256. |

## 5. Ranked Bottlenecks & Prioritized Mitigations

| Rank | Bottleneck | Impact | Root Cause | Concrete Mitigation Built Into `DepVac` |
| :--- | :--- | :--- | :--- | :--- |
| **1** | **Tier 1 Docker Container Cold Start** | High ($+2\text{--}6\text{ s}$ in Stage 4) | Pulling a base image or cold-starting a fresh Node container per run. | Pre-pull a single slim `node:24-alpine` image during setup; copy only the minimal worktree subset; fall back seamlessly to Tier 2 (`node --permission`, $< 400\text{ ms}$ boot) when Docker is unavailable. |
| **2** | **Safe-Version Resolver Fan-Out** | Medium ($+1\text{--}3\text{ s}$ in Stage 3) | Checking dozens of historical npm versions sequentially against `api.osv.dev` and `registry.npmjs.org`. | Filter candidate releases locally to the **top $10$ newest same-major versions** first, then issue **one** batched `POST api.osv.dev/v1/querybatch` call for all candidates simultaneously. |
| **3** | **Large npm Tarball Download & Scan** | Medium (latency + RSS spike) | Scanning tarballs for every clean dependency in a $500$-package lockfile. | **Selective deep scan:** Stream tarballs *only* for packages that (a) match an OSV advisory, (b) were newly added/bumped in the trigger diff, or (c) declare lifecycle scripts (`preinstall`/`install`/`postinstall`/`prepare`) in registry metadata. |
| **4** | **Q-LLM Provider Tail Latency (p95)** | Medium ($+3\text{--}10\text{ s}$) | Occasional slow cloud inference or 429 rate-limit stalls. | Keep Q-LLM input compact ($\le 3{,}500$ tokens), enforce $8\text{ s}$ HTTP timeout, allow max $1$ retry, and degrade cleanly to `QLLM_DEGRADED_DETERMINISTIC_ONLY` rather than stalling past $30\text{ s}$. |
| **5** | **Windows `git worktree` File Locking** | Medium (cleanup delay / `EBUSY`) | Antivirus or recently terminated Node/Docker handles holding files briefly during `git worktree remove --force`. | Await full `taskkill /F /T` exit before worktree removal; apply up to $3$ short backoff attempts ($100\text{ ms}, 250\text{ ms}, 500\text{ ms}$) strictly for temporary directory cleanup (never for write retries). |

## 6. Scalability Boundaries (Local Single-Host MVP)

`DepVac` is deliberately architected as a **local single-developer / single-repo Modular Monolith** rather than a multi-tenant cloud scanner:

* **Lockfile Scale:** Optimized for typical repositories of $50\text{--}1{,}000$ dependencies ($1$ OSV `querybatch` chunk). Repositories exceeding $1{,}000$ dependencies are automatically chunked into sequential batches of $1{,}000$ (`[DERIVED]`) within the $60\text{ s}$ wall-clock budget.
* **Concurrent Repos:** Designed for $1\text{--}3$ watched workspaces per local workstation; multi-repo fleet scanning across hundreds of repositories is outside the 72-hour MVP boundary.
* **LLM Budget Scaling:** The hard $\$0.05$ session cap supports $\sim 15\text{--}50$ live runs on budget-tier models (`[ESTIMATE — UNMEASURED]`)—ample for full Trap Pack sweeps, benchmarking, and demo recording without runaway spend.

## 7. Multi-Run Benchmarking Protocol & Release Gates (`tests/perf/benchmark.ts`)

Before filming the $\le 3\text{-minute}$ demo video on Day 3, run the automated benchmark harness to replace every `[ESTIMATE — UNMEASURED]` value with empirical measurements:

### 7.1 Benchmark Methodology

1. **Test Fixture:** Synthetic vulnerable repository (`fixtures/demo-repo/`) containing $100$ npm + Python lockfile entries, $1$ OSV-flagged npm package with a verified clean same-major release, $1$ rug-pulled `.mcp.json`, and $1$ concealed `.cursorrules` backdoor.
2. **Trial Count:** Execute **$N = 10$ consecutive trials** in two configurations:
   * **Suite A (Cold Cache, `live` LLM):** Clears `api_cache` before each run to measure realistic first-contact latency and true provider USD cost.
   * **Suite B (Warm Cache, `mock` / `ollama`):** Measures deterministic overhead, streaming RSS, and Tier 1/Tier 2 isolated test latency.
3. **Kill Switch Benchmark:** Execute **$N = 5$ mid-flight aborts** across Dashboard (`POST /api/kill`), `SIGINT`, and `.depvac-kill` while a deliberately slow test child process (spawning a grandchild) is active; assert $0$ surviving PIDs and $0$ leftover worktrees.

### 7.2 Empirical Benchmark Results Log (`[TO BE MEASURED POST-KICKOFF]`)

| Metric | Pass Gate (`[PROPOSED TARGET]`) | Measured $p_{50}$ | Measured $p_{95}$ | Measured $\max$ | Pass / Fail |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **Stage 1: Deterministic Scan (Cold, $N=10$)** | $\le 5{,}000\text{ ms}$ | `PENDING` | `PENDING` | `PENDING` | `PENDING` |
| **Stage 2: Q-LLM Scoping (`live`, $N=10$)** | $\le 8{,}000\text{ ms}$ | `PENDING` | `PENDING` | `PENDING` | `PENDING` |
| **Stage 4: Isolated Test Validation ($N=10$)** | $\le 15{,}000\text{ ms}$ | `PENDING` | `PENDING` | `PENDING` | `PENDING` |
| **End-to-End Run Latency (Cold, $N=10$)** | $p_{95} \le 30{,}000\text{ ms}$ ($\max < 60\text{ s}$) | `PENDING` | `PENDING` | `PENDING` | `PENDING` |
| **Peak Node.js RSS (Incl. Tarball Scan)** | $\le 256\text{ MB}$ | `PENDING` | `PENDING` | `PENDING` | `PENDING` |
| **Total Tokens / Run (`live`, $N=10$)** | $\le 8{,}000$ tokens | `PENDING` | `PENDING` | `PENDING` | `PENDING` |
| **Actual USD Cost / Run (`live`, $N=10$)** | $\le \$0.005$ (Session $\le \$0.05$) | `PENDING` | `PENDING` | `PENDING` | `PENDING` |
| **Kill Switch Halt Latency (`POST /api/kill`, $N=5$)** | $< 100\text{ ms}$ dispatch / $\le 1{,}000\text{ ms}$ full tree | `PENDING` | `PENDING` | `PENDING` | `PENDING` |
| **Multi-Run Clean Completion Rate ($N=10$)** | $\ge 90\%$ ($0$ unsafe fail-opens) | `PENDING` | `PENDING` | `PENDING` | `PENDING` |