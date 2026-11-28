# `DepVac` — Autonomous Supply-Chain & AI-Config Immunizer

**`DepVac`** is a headless, unattended local security agent that protects software repositories from modern supply-chain and AI-coding-agent threats—including compromised npm/PyPI packages, MCP server tool-definition "rug pulls," and concealed backdoors in AI instruction files (`.cursorrules`, `CLAUDE.md`, `AGENTS.md`, `copilot-instructions.md`).

Built on a **Deterministic Control Plane + Tool-Free Quarantined LLM (*CaMeL-Lite*)** architecture, `DepVac` scans dependencies statically without ever running `npm install` or `pip install`, scopes blast radius with an isolated LLM, proposes verified remediations inside a clean `git worktree`, validates fixes in a 2-tier sandbox, and hard-stops before any irreversible external action.

---

## Key Capabilities

* **Multi-Ecosystem Static Supply-Chain Scanning:** Parses npm (`package-lock.json`, `package.json`) and Python (`requirements.txt`, `pyproject.toml`, `poetry.lock`, `uv.lock`) lockfiles and queries live keyless threat feeds (`api.osv.dev` and `registry.npmjs.org`), plus bounded in-memory streaming `.tgz` inspection for npm packages.
* **AI-Coding-Agent & MCP Defense:** Establishes explicit SHA-256 baselines for MCP server definitions (`depvac pin init`), blocks rug-pull drift (`MCP_RUG_PULL_DETECTED`) and PR baseline tampering (`PIN_BASELINE_TAMPER_ALERT`), and applies a two-signal analyzer to AI instruction files to prevent false-positive quarantines.
* **Structural Prompt-Injection Immunity:** Untrusted text is processed by a **Quarantined LLM with `tools: []`** (zero tool handles) and strict Zod schema validation, paired with entity grounding checks and a deterministic Policy Gate veto.
* **Decoupled 3-Stage Immunization (`Detect` $\to$ `Propose` $\to$ `Validate`):** Never blindly downgrades to `v-1` and never touches your active working tree. Verified same-major pins and quarantines are applied inside an isolated `.depvac-worktrees/<runId>` worktree and validated via Tier 1 (Docker OS container) or Tier 2 (stripped-env `node --permission`).
* **Real-Time Observability, 4-Surface Kill Switch & Tamper-Evident Traces:** Includes a loopback SSE dashboard (`http://127.0.0.1:4317`), a 4-surface OS process-tree Kill Switch, recursive secret redaction, and SHA-256 hash-chained `traces/*.jsonl` logs.

---

## Prerequisites

* **Node.js** $\ge 24.0.0$ (uses native `node:sqlite` and `node --test`; zero native C++ addon compilation).
* **Git** (with `git worktree` support).
* **Docker** *(optional)* — automatically selected for Tier 1 OS container test isolation when available; falls back to Tier 2 least-privilege `node --permission` when absent.

---

## Quickstart ($< 15\text{ Minutes}$)

### 1. Clone & Install

```bash
git clone <your-repo-url> depvac
cd depvac
cp .env.example .env
npm install
```

### 2. Choose an Execution Mode (`.env`)

`DepVac` uses a provider-agnostic LLM configuration and relies strictly on **keyless** threat feeds (`api.osv.dev`, `registry.npmjs.org`, `api.keenable.ai/mcp`):

| Mode (`DEPVAC_LLM_MODE`) | API Key Required? | Cost / Run | Best For |
| :--- | :--- | :--- | :--- |
| **`mock`** | None | $\$0.00$ | Automated CI tests & instant $< 2\text{ min}$ offline smoke check. |
| **`ollama`** | None (local Ollama on `127.0.0.1:11434`) | $\$0.00$ | Real local LLM inference with zero cloud keys. |
| **`live`** | $1$ key (`DEPVAC_LLM_API_KEY` — OpenAI-compatible, Gemini, Anthropic, or OpenRouter) | $\approx \$0.001\text{--}\$0.003$ *(hard cap $\$0.05/\text{session}$)* | Full production/demo runs with cloud LLM reasoning. |

Example `.env` for `live` mode:

```dotenv
DEPVAC_LLM_MODE=live
DEPVAC_LLM_BASE_URL=https://openrouter.ai/api/v1
DEPVAC_LLM_API_KEY=your-api-key-here
DEPVAC_LLM_MODEL=your-active-budget-model
DEPVAC_MONITOR_PORT=4317
DEPVAC_MAX_SESSION_USD=0.05
```

### 3. Run Verification & First Scan

```bash
# Run deterministic unit, security, isolation, and Kill Switch tests ($0)
npm test

# Initialize trusted MCP SHA-256 baseline on a target repo
npx tsx src/index.ts pin init ./fixtures/demo-repo

# Run an unattended scan & local immunization against the demo fixture
npx tsx src/index.ts scan ./fixtures/demo-repo

# Cryptographically verify the generated SHA-256 audit trace
npm run verify-trace
```

While a scan is running, open **`http://127.0.0.1:4317`** in your browser to view the live SSE execution stream, policy verdicts, token/cost counters, and the pinned **KILL SWITCH** button.

---

## CLI Reference

| Command | Description |
| :--- | :--- |
| `depvac scan <path>` | Runs the full 3-stage pipeline (`Detect` $\to$ `Propose` $\to$ `Validate`) unattended against `<path>`. |
| `depvac watch <path>` | Starts a debounced ($\ge 500\text{ ms}$) filesystem watcher on lockfiles, MCP configs, and AI instruction files. |
| `depvac pin init <path>` | Hashes discovered MCP server tool definitions (SHA-256) and writes `.depvac-pins.json`. |
| `depvac trap-pack <dir>` | Runs the multi-modal adversarial batch suite (emails, HTML, Markdown, transcripts, malformed JSON) and archives traces. |
| `depvac verify-trace <file>` | Validates the SHA-256 hash chain of a trace file; exits non-zero on single-byte tampering. |

---

## Architecture & Safety Summary

```text
Untrusted Inputs (Lockfiles, MCP Configs, AI Rules, Advisories)
   │
   ├──► Deterministic Scanners (0 LLM tokens)
   │      • npm + Python lockfile parsers (smol-toml)
   │      • Live keyless OSV querybatch + npm registry + bounded .tgz stream
   │      • MCP SHA-256 pinner & 2-signal AI-rules scanner
   │
   └──► Taint Sensor (telemetry only) ──► Quarantined LLM (tools: [], strict Zod JSON)
                                              │
                                              ▼ (Entity Grounding Check)
                                   Code-Enforced Policy Gate
                        (Deterministic Veto · Path Jail · Egress Allowlist · Hard Stops)
                                              │
                                              ▼ (Approved Local Proposal Only)
                            Isolated git worktree (.depvac-worktrees/<runId>)
                      (Verified Safe-Version Pin / .npmrc Lock / Quarantine / Report)
                                              │
                                              ▼
                       2-Tier Isolated Test Runner (Tier 1: Docker / Tier 2: Node --permission)
```

### Code-Enforced Guardrails & Kill Switch

* **Unconditional Hard Stops:** `GIT_PUSH`, `PR_MERGE`, `NPM_PUBLISH`, `ROTATE_SECRET`, `SEND_EXTERNAL_MESSAGE`, `DELETE_PRODUCTION_FILE`, and `UNTRUSTED_PACKAGE_INSTALL` always return `DENY_REQUIRE_HUMAN`.
* **4-Surface Kill Switch:** Triggered via Dashboard (`POST /api/kill` with loopback `Host`/`Origin` validation), `SIGINT`/`SIGTERM`, `.depvac-kill` dead-man's file switch, or circuit-breaker tripwires ($\$0.05$, $8{,}000$ tokens, $2$ Q-LLM calls, $60\text{ s}$ wall-clock). Aborts open HTTP sockets, terminates child process trees cross-platform (`-pid` / `taskkill /F /T` / `docker rm -f`), cleans up temporary worktrees, logs `KILL_SWITCH_EXECUTED`, and exits `130`.
* **Honest Sandbox Boundary:** Tier 1 Docker (`--network=none --read-only --cap-drop=ALL --pids-limit=64 --memory=256m`) provides OS-level isolation; Tier 2 `node --permission` is disclosed in `SAFETY.md` as a least-privilege seat belt rather than a kernel sandbox.

---

## Repository Structure

```text
depvac/
├── README.md                          # Quickstart, CLI reference & architecture overview
├── AGENT.md                           # Agent operating contract, .agents/skills workflow & LLM schema
├── SAFETY.md                          # Code-enforced guardrails, Kill Switch & sandbox disclosures
├── .env.example                       # Provider-agnostic LLM & monitor configuration template
├── package.json                       # Node >= 24.0.0 baseline (zod, smol-toml, tar-stream)
├── docs/
│   ├── SYSTEM_ARCHITECTURE.md         # Canonical architecture, data schema & ADRs
│   ├── REQUIREMENTS_SPECIFICATION.md  # Functional, safety & non-functional requirements + ACs
│   ├── SECURITY_THREAT_MODEL.md       # STRIDE + OWASP ASI01-ASI10 threat catalog & gates
│   ├── PERFORMANCE_AND_COST.md        # Latency, memory, token & USD cost budgets + benchmarks
│   ├── TESTING_AND_VALIDATION.md      # 4-layer verification pyramid & release gates
│   └── NEAR_MISS_LOG.md               # Engineering near-miss log & regression links
├── src/                               # TypeScript implementation (core, scanners, llm, policy, remediator, safety, intake)
├── fixtures/                          # Synthetic vulnerable demo repo & adversarial test fixtures
├── tests/                             # Unit, security, isolation, Kill Switch & E2E suites
└── traces/                            # Hash-chained, secret-redacted JSONL execution traces
```

---

## Documentation Index

* **[`AGENT.md`](./AGENT.md)** — Cognitive architecture (*CaMeL-Lite*), `.agents/skills` workflow, `ForensicsClaimSchema`, tool permissions, and memory partitioning.
* **[`SAFETY.md`](./SAFETY.md)** — Code-enforced Policy Gate invariants, 4-surface Kill Switch, 2-tier sandbox boundary disclosures, and audit trail verification.
* **[`docs/SYSTEM_ARCHITECTURE.md`](./docs/SYSTEM_ARCHITECTURE.md)** — Component boundaries, SQLite schema, and Architecture Decision Records (ADR-001–ADR-008).
* **[`docs/REQUIREMENTS_SPECIFICATION.md`](./docs/REQUIREMENTS_SPECIFICATION.md)** — Atomic requirements (`FR`, `SAFE`, `NFR`) and Given/When/Then acceptance criteria (`AC-01`–`AC-10`).
* **[`docs/SECURITY_THREAT_MODEL.md`](./docs/SECURITY_THREAT_MODEL.md)** — Trust boundaries, adversary profiles, and 15-threat STRIDE + OWASP ASI01–ASI10 catalog.
* **[`docs/PERFORMANCE_AND_COST.md`](./docs/PERFORMANCE_AND_COST.md)** — Stage latency/memory budgets, streaming tarball caps, cost formula, and $N = 10$ benchmark protocol.
* **[`docs/TESTING_AND_VALIDATION.md`](./docs/TESTING_AND_VALIDATION.md)** — Four-layer verification strategy (`UT`, `SEC`, `ISO`, `KS`, `INT`) and pre-submission release gates.
* **[`docs/NEAR_MISS_LOG.md`](./docs/NEAR_MISS_LOG.md)** — Design and runtime engineering near misses converted into permanent regression tests.

---

## License

Released under the [MIT License](./LICENSE).