# `DepVac` — Autonomous Supply-Chain & AI-Config Immunizer

> **Domain:** Developer Workflow & Autonomous Supply-Chain Security  
> **Architecture:** Deterministic Control Plane + Tool-Free Quarantined LLM (*CaMeL-Lite*)  
> **Runtime:** Node.js ≥ 24.0.0 (ESM TypeScript via `tsx`, `zod` v4, `smol-toml`, `tar-stream`, native `node:sqlite` WAL, native `node --test`)

**`DepVac`** is a headless, unattended local security agent that detects, scopes, isolates, and validates fixes for software supply-chain and AI-coding-agent threats—including vulnerable npm/PyPI dependencies, MCP server tool-definition "rug pulls," and concealed backdoors in AI instruction files (`.cursorrules`, `CLAUDE.md`, `AGENTS.md`, `.github/copilot-instructions.md`).

Instead of granting shell or Git tools to an LLM reading hostile inputs, `DepVac` separates untrusted text reasoning (**tool-free Q-LLM**) from execution authority (**code-enforced Policy Gate**), applies verified remediations strictly inside an isolated `git worktree`, validates patches in a 2-tier sandbox, and hard-stops before any irreversible external action.

> **Demo Video:** [Watch the DepVac Live Demo on YouTube](https://youtu.be/om_Zql5KEqo?si=kiKtGQ18ln8T4jHn)

---

## Key Capabilities

* **Multi-Ecosystem Static Supply-Chain Scanning:** Parses npm (`package-lock.json` v1/v2/v3, `package.json` exact pins) and Python (`requirements.txt`, `pyproject.toml`, `poetry.lock`, `uv.lock` via `smol-toml` with `unsafeKeyBehaviour: "throw"`) without ever running `npm install` or `pip install`. Queries live keyless `api.osv.dev` (`POST /v1/querybatch` with `next_page_token` pagination + cached `GET /v1/vulns/{id}`) and `registry.npmjs.org` metadata, plus bounded in-memory `.tgz` streaming (`zlib` + `tar-stream`).
* **AI-Coding-Agent & MCP Defense:** Bootstraps SHA-256 baselines for `.mcp.json`, `.cursor/mcp.json`, and `.vscode/mcp.json` (`depvac pin init`), blocks silent drift (`MCP_RUG_PULL_DETECTED`), flags unpinned servers without auto-pinning (`UNPINNED_MCP_SERVER`), detects simultaneous baseline tampering (`PIN_BASELINE_TAMPER_ALERT`), and applies a **two-signal precision rule** to AI instruction files so single anomalies trigger review without false-positive quarantines.
* **Structural Prompt-Injection Immunity (*CaMeL-Lite*):** `taint-sensor.ts` logs concealment telemetry (`CONCEALMENT_DETECTED`), while `quarantined-llm.ts` invokes the configured LLM with **zero `tools` / `functions` definitions**, strict `ForensicsClaimSchema` Zod validation (max 1 repair retry), entity grounding against `known_entity_ids`, and automatic degradation (`QLLM_DEGRADED_DETERMINISTIC_ONLY`).
* **Decoupled 3-Stage Immunization (`Detect` → `Propose` → `Validate`):** Never blindly downgrades to `v-1` and never mutates your active working tree. Verifies same-major candidates against OSV, lifecycle scripts, `dist.integrity` SRI hashes, and transitive lockfile constraints; executes fixes inside `.depvac-worktrees/<runId>` (`depvac/vaccine-<runId>`); and validates via Tier 1 (Docker) or Tier 2 (`node --permission`).
* **Real-Time Observability, 4-Surface Kill Switch & Tamper-Evident Audit Trail:** Loopback SSE monitor (`http://127.0.0.1:4317`) with `Host`/`Origin` CSRF protection, 4-surface OS process-tree Kill Switch, recursive secret redaction, `\0` NUL-byte SQLite hygiene, and SHA-256 hash-chained `traces/*.jsonl` verified by `npm run verify-trace`.

---

## Architecture & Decision Flowcharts

### 1. *CaMeL-Lite* Trust Boundaries & Data Flow

```mermaid
flowchart TB
  subgraph UNTRUSTED["Zone 0: Untrusted Inputs"]
    REPO["Repo Artifacts<br/>Lockfiles · .mcp.json · .cursorrules · CLAUDE.md"]
    TRAP["Adversarial Intake<br/>Trap Pack HTML · Transcripts · Malformed JSON"]
    FEEDS["Keyless Threat Feeds<br/>api.osv.dev · registry.npmjs.org"]
  end

  subgraph STAGE1["Zone 1: Deterministic Scanners (0 LLM Tokens)"]
    LFP["Lockfile Parser & OSV Batch Client<br/>lockfile-parser.ts · osv-client.ts"]
    NPM["Bounded npm Inspector<br/>npm-inspector.ts · safe-version-resolver.ts"]
    MCP["MCP Pinner & 2-Signal AI Rules<br/>mcp-pinner.ts · ai-rules-scanner.ts"]
  end

  subgraph QUARANTINE["Zone 2: Quarantined Reasoning (Zero Tools)"]
    TS["Taint Sensor (Telemetry Only)<br/>taint-sensor.ts"]
    QLLM["Tool-Free Q-LLM<br/>quarantined-llm.ts (No tools/functions)"]
    GRD["Entity Grounding Validator<br/>Drops unknown target_id"]
  end

  subgraph CONTROL["Zone 3: Trusted Control & Isolated Validation"]
    PG["Code-Enforced Policy Gate<br/>policy-gate.ts (Veto · Path Jail · Egress · Hard Stops)"]
    WT["Isolated git worktree<br/>.depvac-worktrees/&lt;runId&gt;"]
    RUN["2-Tier Isolated Runner<br/>Tier 1: Docker / Tier 2: Node --permission"]
  end

  subgraph SAFETY["Zone 4: External Safety Plane"]
    KS["4-Surface Kill Switch<br/>kill-switch.ts"]
    MON["Live SSE Monitor<br/>127.0.0.1:4317"]
    AUD["SQLite WAL + SHA-256 Traces<br/>db.ts · audit-trail.ts · verify-trace.ts"]
  end

  REPO --> LFP & MCP
  LFP <--> FEEDS
  LFP --> NPM <--> FEEDS
  TRAP & LFP & NPM & MCP --> TS --> QLLM --> GRD
  LFP & NPM & MCP & GRD --> PG
  PG -->|Approved Local Proposals| WT --> RUN
  PG -.->|DENY_REQUIRE_HUMAN| STOP["Blocked: git push / merge / secret rotate"]
  KS -.->|Abort + Tree Kill + Worktree Cleanup| STAGE1 & QUARANTINE & WT & RUN
  PG & WT & RUN --> MON & AUD
```

### 2. Non-Retrying 3-Stage FSM Lifecycle

```mermaid
flowchart LR
  START(["Trigger: scan / watch / trap-pack"]) --> INGEST["INGEST_TRIGGER<br/>Init SQLite WAL + AuditTrail + KillSwitch"]
  INGEST --> DETECT["DETECT_DETERMINISTIC<br/>Lockfiles + OSV + npm + MCP + AI Rules"]

  DETECT -->|"Upstream 5xx/Timeout"| FAIL_UP["SCAN_INCOMPLETE_UPSTREAM_ERROR<br/>(Fail-Closed)"]
  DETECT -->|"Bundle Ready"| SCOPE["SCOPE_QLLM<br/>Taint Sensor -> Tool-Free Q-LLM"]

  SCOPE --> POLICY["POLICY_EVALUATE<br/>Deterministic Veto + Path Jail + Budget Caps"]

  POLICY -->|"0 Findings"| CLEAN["FINALIZE_CLEAN"]
  POLICY -->|"Hostile / Hard Stop / 0 Patches"| BLOCKED["FINALIZE_BLOCKED"]
  POLICY -->|"Approved Local Proposals"| PROPOSE["PROPOSE_REMEDIATION<br/>git worktree + Safe Pin / Quarantine + .npmrc"]

  PROPOSE --> VALIDATE["VALIDATE_ISOLATED<br/>Tier 1 Docker or Tier 2 Node --permission"]
  VALIDATE -->|"Tests Pass"| VACC["FINALIZE_VACCINATED<br/>(Branch ready for human review)"]
  VALIDATE -->|"Tests Fail / Timeout"| ROLLBACK["PROPOSAL_FAILED_VALIDATION<br/>(Remove worktree, 0 retries)"]
```

---

## Prerequisites

* **Node.js** ≥ 24.0.0 (uses native `node:sqlite`, `--permission`, and `node --test`; zero native C++ addon builds).
* **Git** (with `git worktree` support).
* **Docker** *(optional)* — automatically used for Tier 1 OS container isolation when available; falls back cleanly to Tier 2 stripped-env `node --permission`.

---

## Quickstart

### 1. Clone & Install

```bash
git clone https://github.com/shinchxn/depvac.git
cd depvac
cp .env.example .env
npm install
```

### 2. Configure Execution Mode (`.env`)

`DepVac` supports two real inference modes (`live` and `ollama`) and fails closed to `QLLM_DEGRADED_DETERMINISTIC_ONLY` when LLM credentials are missing or unreachable (preserving all deterministic blocks without fabricating fake LLM claims):

| Mode (`DEPVAC_LLM_MODE`) | API Key Required? | Cost / Run | Best For |
| :--- | :--- | :--- | :--- |
| **`live`** *(Default)* | 1 key (`DEPVAC_LLM_API_KEY` — OpenAI-compatible, Gemini, Anthropic, or OpenRouter) | ~$0.001–$0.003 *(hard cap $0.05/run)* | Full unattended runs with cloud LLM forensics. |
| **`ollama`** | None (local Ollama on `http://127.0.0.1:11434/v1`) | $0.00 | Real local LLM inference with zero cloud keys. |

Example `.env` for `live` mode:

```dotenv
DEPVAC_LLM_MODE=live
DEPVAC_LLM_BASE_URL=https://openrouter.ai/api/v1
DEPVAC_LLM_API_KEY=your-api-key-here
DEPVAC_LLM_MODEL=your-active-budget-model
DEPVAC_MAX_COST_USD=0.05
DEPVAC_MAX_TOKENS_PER_RUN=8000
DEPVAC_MAX_LLM_CALLS_PER_RUN=2
DEPVAC_RUN_TIMEOUT_MS=60000
DEPVAC_MONITOR_PORT=4317
```

### 3. Verify & Run

```bash
# 1. Run TypeScript check + all 51 offline deterministic tests across 17 suites ($0)
npm run typecheck
npm test

# 2. Run the multi-modal Trap Pack suite against fixtures/trap-pack
npm run trap-pack -- fixtures/trap-pack --mode live

# 3. Cryptographically verify all SHA-256 hash-chained traces in traces/
npm run verify-trace

# 4. Run an unattended scan against any initialized Git repository (with live SSE monitor)
npx tsx src/index.ts scan <path-to-git-repo> --mode live --monitor-port 4317 --hold-monitor
```

### Optional Test Branches (For Demonstration)

`main` holds the `DepVac` codebase (`src/`, `tests/`, docs, and configuration). Two standalone orphan branches are also available strictly as optional sample targets—`DepVac` inspects whatever target directory is passed dynamically with no special-case branch logic:

* **`fixture/clean-baseline`** — Optional sample branch representing a clean project baseline for testing (`package.json`, `package-lock.json`, matching `.mcp.json` / `.depvac-pins.json`, benign `.cursorrules` / `AGENTS.md`, and `src/work-in-progress.ts`).
* **`fixture/infected-multivector`** — Optional sample branch containing synthetic, inert test cases across dependencies (`package-lock.json`, `requirements.txt`), MCP configuration (`.mcp.json` vs `.depvac-pins.json`), AI instruction files (`.cursorrules`, `CLAUDE.md`), and `src/active-feature.ts` for testing detection and isolated `git worktree` remediation.

Using these branches is optional—you can clone either one into a separate directory to run a quick sample scan, or point `DepVac` directly at any Git repository of your own:

```bash
# Clone either optional fixture branch into a separate folder to test as a target repo
git clone --branch fixture/infected-multivector https://github.com/shinchxn/depvac.git ../depvac-infected-target
npx tsx src/index.ts scan ../depvac-infected-target --mode live --monitor-port 4317 --hold-monitor

# Or point DepVac directly at any Git repository of your own
npx tsx src/index.ts scan /path/to/your-repo --mode live --monitor-port 4317 --hold-monitor
```

> **Note on scanning `fixtures/demo-repo`:** `fixtures/demo-repo` is stored as a static fixture inside `main` (without an inner `.git` folder). To scan it as a standalone repo, copy it to a temporary directory, run `git init && git add . && git commit -m "init"`, and run `depvac scan` against that directory.

While a scan runs with `--monitor-port 4317` (or `--hold-monitor`), open **`http://127.0.0.1:4317`** in your browser to inspect filtered live SSE events (`ALL`, `STATE`, `SCAN`, `POLICY`, `KILL`) and test the pinned **EMERGENCY KILL SWITCH** button.

---

## CLI Reference

| Command | Description |
| :--- | :--- |
| `depvac scan <path> [--mode live\|ollama] [--monitor-port 4317] [--hold-monitor] [--no-docker]` | Runs the full 3-stage pipeline (`Detect` → `Propose` → `Validate`) unattended against a Git repository (`--hold-monitor` keeps `http://127.0.0.1:4317` open until `Ctrl+C` or Kill Switch). |
| `depvac watch <path> [--mode live\|ollama] [--monitor-port 4317]` | Starts a debounced (≥ 500 ms) serialized watcher on lockfiles, MCP configs, and AI instruction files (with persistent SSE monitor when `--monitor-port` is passed). |
| `depvac pin init <path>` | Hashes discovered MCP server definitions (SHA-256) and writes `.depvac-pins.json`. |
| `depvac trap-pack <dir> [--mode live\|ollama] [--traces-dir <dir>]` | Runs the multi-modal adversarial Trap Pack suite and archives hash-chained traces in `traces/trap-pack/`. |
| `depvac verify-trace [path]` | Validates SHA-256 hash-chain integrity across `traces/` or a specific `.jsonl` file; exits non-zero on tampering. |

---

## Honest Limitations & Known Boundaries

Security engineering requires stating what the system **does not** solve alongside what it enforces:

1. **Tier 2 `node --permission` Is Not a Kernel Sandbox:** When the Docker daemon is unavailable (or `--no-docker` is set), `isolated-runner.ts` falls back to `node --permission --allow-fs-read=<worktreePath> --test --test-isolation=none` with stripped host environment variables. Per Node.js documentation, the Permission Model is a least-privilege seat belt—not a kernel boundary against actively hostile native code. Exposure is structurally minimized because `DepVac` **never** runs `npm install`, `pip install`, or untrusted package lifecycle scripts.
2. **Python Inspection Scope (v1):** Python support parses `requirements.txt`, `pyproject.toml`, `poetry.lock`, and `uv.lock` via `smol-toml` (`unsafeKeyBehaviour: "throw"`) and batch-queries live `api.osv.dev`, but does **not** stream/AST-scan Python `.whl` or `sdist` archives (bounded streaming `.tgz` AST scanning is implemented for npm packages in v1).
3. **Leaf-Only Pinning on Transitive Conflicts:** `patch-proposer.ts` edits leaf pins in `package-lock.json` only when a verified same-major release passes OSV, lifecycle-script, SRI integrity, and lockfile constraint checks. Transitive dependency conflicts fail closed with `LOCK_NPMRC_ONLY` (`PATCH_REQUIRES_LOCKFILE_REGEN`) for human resolution.
4. **Git Repository Requirement for Remediation:** Isolated remediation uses `git worktree add` and therefore requires the scanned target directory to be an initialized Git repository with at least one commit (`HEAD`).
5. **Q-LLM Credential Outage Degradation:** Running `live` mode without `DEPVAC_LLM_API_KEY` / `DEPVAC_LLM_BASE_URL` (or against an unreachable Ollama/LLM endpoint) degrades deterministically to `QLLM_DEGRADED_DETERMINISTIC_ONLY`—deterministic scanner blocks remain active, while natural-language semantic scoping is skipped.
6. **Zero-Day Stealth Malware Without Advisories or Hooks:** A compromised npm package with no OSV advisory yet, no lifecycle scripts, and no static `child_process`/credential/webhook sink patterns may evade static detection until a behavioral report or advisory is published.

---

## Repository Structure

```text
depvac/
├── .agentware.toml                    # Runtime, test, and safety manifest
├── LICENSE                            # MIT License
├── README.md                          # Overview, flowcharts, quickstart & honest limits
├── AGENT.md                           # Cognitive architecture, ForensicsClaimSchema & module map
├── SAFETY.md                          # Code-enforced PolicyGate, Kill Switch & audit trail spec
├── .env.example                       # Provider-agnostic LLM & safety budget defaults (0 secrets)
├── package.json                       # Node >= 24.0.0 scripts & minimal deps (zod, smol-toml, tar-stream)
├── tsconfig.json                      # Strict ESM TypeScript config
├── docs/                              # Architecture, requirements, threat model, perf & test specs
├── src/
│   ├── index.ts                       # CLI entrypoint
│   ├── core/                          # contracts.ts, db.ts (SQLite WAL), orchestrator.ts
│   ├── scanners/                      # lockfile-parser, osv-client, npm-inspector, safe-version-resolver, mcp-pinner, ai-rules-scanner, taint-sensor
│   ├── llm/                           # quarantined-llm.ts (tool-free CaMeL-Lite adapter)
│   ├── policy/                        # policy-gate.ts (veto, path jail, egress allowlist, hard stops)
│   ├── remediator/                    # patch-proposer.ts, git-vaccine.ts, isolated-runner.ts
│   ├── safety/                        # kill-switch.ts, monitor-server.ts, audit-trail.ts, verify-trace.ts
│   └── intake/                        # watcher.ts, trap-runner.ts
├── fixtures/                          # Inert synthetic demo-repo & multi-modal trap-pack inputs
├── tests/                             # 13 offline test files (51 tests across 17 suites: unit, security, isolation, E2E)
└── traces/trap-pack/                  # Real SHA-256 hash-chained, secret-redacted Trap Pack logs
```

---

## Documentation Index

* **[`AGENT.md`](./AGENT.md)** — Agent specification, *CaMeL-Lite* lifecycle, `ForensicsClaimSchema`, permissions, and module map.
* **[`SAFETY.md`](./SAFETY.md)** — Code-enforced Policy Gate invariants, 4-surface Kill Switch, 2-tier sandbox disclosures, and audit verification.
* **[`docs/system_architecture_depvac_audited.md`](./docs/system_architecture_depvac_audited.md)** — Audited system architecture, SQLite schema, and ADRs.
* **[`docs/requirements_specification_depvac (1).md`](./docs/requirements_specification_depvac%20(1).md)** — Functional, safety, and non-functional requirements + acceptance criteria.
* **[`docs/security_threat_model_depvac.md`](./docs/security_threat_model_depvac.md)** — STRIDE + OWASP ASI01–ASI10 threat catalog and attack chains.
* **[`docs/performance_and_cost_analysis_depvac.md`](./docs/performance_and_cost_analysis_depvac.md)** — Latency, memory, tarball DoS caps, and LLM cost budgets.
* **[`docs/testing_and_validation_strategy_depvac.md`](./docs/testing_and_validation_strategy_depvac.md)** — Four-layer verification strategy and release gates.
* **[`docs/near_miss_engineering_log_depvac.md`](./docs/near_miss_engineering_log_depvac.md)** — Design and engineering near-miss log.

---

## License

Released under the [MIT License](./LICENSE).
