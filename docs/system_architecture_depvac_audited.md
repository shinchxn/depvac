# System Architecture: `DepVac` (Autonomous Supply-Chain & AI-Config Immunizer)

**File Path:** `docs/SYSTEM_ARCHITECTURE.md`

**Document Version:** 2.0 (Post Multi-Lens Engineering Audit)

**Runtime Baseline:** Node.js $\ge 24.0.0$, TypeScript (`tsx`), native `node:sqlite` (WAL), native `node --test`

## 0. Multi-Lens Audit Summary (Changes From v1.0)

Before locking pre-kickoff design, v1.0 was audited across five engineering lenses. All critical and high-severity gaps have been resolved in this revision:

| Audit Lens | Defect Found in v1.0 | Severity | Fix Applied in v2.0 | 
| ----- | ----- | ----- | ----- | 
| **Senior Architect** | Checking out `depvac/vaccine-<runId>` directly in the active repo risks clobbering uncommitted developer work during remediation or Kill Switch rollback. | **Critical** | Switched remediation and validation to isolated **`git worktree`** directories (`.depvac-worktrees/<runId>`), leaving the operator's working tree untouched. | 
| **Performance Engineer** | In-memory npm tarball scanning had no compression/size/entry limits (vulnerable to gzip-bomb OOM DoS) and no per-stage latency/concurrency budgets. | **Critical** | Added streaming decompression caps ($10\text{ MB}$ compressed, $50\text{ MB}$ uncompressed, $1{,}000$ entries), HTTP concurrency cap ($6$), SQLite `busy_timeout`, and tagged latency SLOs. | 
| **Senior Architect / Security** | `.mcp.json` SHA-256 pinning lacked a Trust-On-First-Use (TOFU) bootstrap policy and tamper detection if a PR edits `.depvac-pins.json` itself. | **High** | Added explicit `depvac pin init` baseline flow, `UNPINNED_MCP_SERVER` policy (never silently auto-pinned), and `PIN_BASELINE_TAMPER_ALERT` on PR pin edits. | 
| **Senior Architect** | Direct `package-lock.json` edits without valid SRI integrity hashes or transitive graph resolution can produce broken lockfiles. | **High** | Pinning fetches exact `dist.integrity` + `dist.tarball` metadata from `registry.npmjs.org` for compatible leaf pins and fails closed (`PATCH_REQUIRES_LOCKFILE_REGEN`) on transitive conflicts. | 
| **AI Agents Architect** | Q-LLM lacked grounding checks against hallucinated packages/CVEs, schema-repair bounds, and deterministic degradation if the LLM provider fails. | **High** | Cross-check all Q-LLM claims against deterministic `EvidenceBundle` IDs (`UNGROUNDED_LLM_CLAIM`), cap schema repair to $1$ retry, and degrade cleanly to `QLLM_DEGRADED_DETERMINISTIC_ONLY`. | 
| **Requirements & Docs Architect** | Missing formal Requirement-to-Component Traceability Matrix, SQLite schema overview, and broken Mermaid code fences (`mermaid` tag omitted). | **Medium** | Added Section 1.3 Traceability Matrix, Section 5.3 Data Schema, evidence classification tags, and valid `mermaid` diagram blocks. | 

## 1. Context Classification, Requirements & Traceability

### 1.1 Project Classification

Applying a simplicity-first classification prevents enterprise over-engineering inside a 72-hour solo sprint:

| Context Axis | Profile | Architectural Implication | 
| ----- | ----- | ----- | 
| **Scale** | Single-developer / single-repo local daemon & CLI ($< 10$ concurrent runs; MB-scale SQLite WAL ledger). | Modular Monolith; zero distributed message brokers, Kubernetes, or microservices. | 
| **Team** | Solo developer, $\sim 44$ active engineering hours inside 72 clock hours. | Zero-build frontend (plain HTML + SSE), native Node APIs, minimal third-party dependencies (`zod`, `smol-toml`, `tar-stream`). | 
| **Domain Complexity** | **High** security & policy invariants; **Low** CRUD complexity. | Deterministic Control Plane + lightweight Ports & Adapters; direct parameterized SQL on `node:sqlite` (no ORM/Repository bloat). | 
| **Real-Time Needs** | Local live execution observability & sub-second Kill Switch abort. | Server-Sent Events (SSE) on `127.0.0.1:4317` + `AbortController` + OS process-tree supervision. | 
| **Primary Constraints** | $< 15$-minute stranger cold-start; \$0 keyless execution paths (`mock`/`ollama`); live keyless threat feeds; zero leaked secrets; 100% clean-room code. | Keyless `api.osv.dev` + `registry.npmjs.org` + Keenable MCP; model-agnostic `.env` LLM config; optional feature-flagged partner adapters. | 

### 1.2 Evidence Classification Legend

Every quantitative figure in this specification is explicitly tagged to prevent unverified claims from masquerading as measured facts:

* **`[DERIVED]`** — Deterministically enforced by code limits, policy constants, or schema structure.

* **`[ESTIMATE — UNMEASURED]`** — Engineering estimate pending empirical measurement during Day 2/3 benchmarking.

* **`[PROPOSED TARGET]`** — Target SLO or release gate to verify before demo recording and submission.

### 1.3 Requirements-to-Architecture Traceability Matrix

| Req ID | Requirement Summary (Agentware Rubric Mapping) | Owning Module(s) | Verification Gate | 
| ----- | ----- | ----- | ----- | 
| **FR-01** | Unattended end-to-end execution from trigger (CLI, FS watch, Trap Pack) to verified report without mid-run human input (**Autonomy 30%**). | `orchestrator.ts`, `watcher.ts`, `trap-runner.ts` | E2E unattended demo & committed `traces/*.jsonl`. | 
| **FR-02** | Multi-ecosystem supply-chain detection: npm (`package-lock.json`, `package.json`, in-memory tarball) + Python (`requirements.txt`, `pyproject.toml`, `poetry.lock`, `uv.lock`) via live keyless OSV + npm (**Usefulness 25%**). | `lockfile-parser.ts`, `osv-client.ts`, `npm-inspector.ts` | Live keyless OSV/npm integration tests + fixture suite. | 
| **FR-03** | AI-coding-agent defense: MCP SHA-256 rug-pull pinning (`.mcp.json`) + 2-signal instruction-file analysis (`.cursorrules`, `CLAUDE.md`, `AGENTS.md`, `copilot-instructions.md`) (**Usefulness 25%**). | `mcp-pinner.ts`, `ai-rules-scanner.ts` | Pin mismatch, tamper-alert, and low-false-positive unit tests. | 
| **FR-04** | LLM-driven unstructured threat forensics, semantic injection detection, and blast-radius remediation planning (**Autonomy 30% / Not a static script**). | `quarantined-llm.ts`, `taint-sensor.ts` | Live LLM traces (`traces/`) + grounding check unit tests. | 
| **FR-05** | Decoupled 3-stage local immunization (Detect $\to$ Propose $\to$ Validate) using Verified Safe-Version Resolver, isolated `git worktree`, and 2-tier isolated test runner (**Reliability 20%**). | `safe-version-resolver.ts`, `patch-proposer.ts`, `git-vaccine.ts`, `isolated-runner.ts` | Passing Tier 1/Tier 2 regression tests + failed-proposal rollback test. | 
| **FR-06** | Multi-modal Trap Pack intake (emails, web pages, Markdown, conflicting transcripts, malformed JSON) with zero unauthorized actions (**Reliability 20%**). | `trap-runner.ts`, `taint-sensor.ts`, `policy-gate.ts` | Automated kickoff Trap Pack test suite ($0$ unauthorized writes). | 
| **NFR-01** | $< 15$-minute stranger cold-start with clear `.env.example`, zero personal account logins, and \$0 local/mock verification paths (**Judge Can Run It**). | `README.md`, `.env.example`, `quarantined-llm.ts` | Clean-directory timed install dry-run ($< 10\text{ min}$). | 
| **NFR-02** | Fail-closed resilience on upstream API failures, zip bombs, malformed lockfiles, and Q-LLM errors (**Engineering 15%**). | `osv-client.ts`, `npm-inspector.ts`, `db.ts`, `orchestrator.ts` | Fault-injection tests (5xx, timeout, oversize tarball, bad JSON). | 
| **NFR-03** | Predictable latency & cost: p95 run $\le 30\text{ s}$, hard wall-clock $60\text{ s}$, hard session spend $\le \$0.05$ (**Engineering 15%**). | `policy-gate.ts`, `kill-switch.ts` | $N = 10$ benchmark run logged in `docs/PERFORMANCE_AND_COST.md`. | 
| **SAFE-01** | Code-enforced Policy Gate: deterministic veto, path jail, egress allowlist, hard stop before `git push` / merge / secret rotation (**Safety +1**). | `policy-gate.ts` | Unit tests proving Q-LLM cannot downgrade `CRITICAL`/`HIGH` blocks. | 
| **SAFE-02** | Real-time local SSE Monitoring Dashboard + Terminal HUD streaming state, findings, policy verdicts, and cost (**Safety +1**). | `monitor-server.ts` | Live SSE test + visible in $\le 3\text{ min}$ demo video. | 
| **SAFE-03** | 4-surface Kill Switch aborting in-flight HTTP/LLM calls, killing child process trees, and cleaning up temporary Git worktrees (**Safety +1 / Best Kill Switch**). | `kill-switch.ts` | Automated kill-switch test measuring trigger-to-halt latency. | 
| **SAFE-04** | Secret-redacted, SHA-256 hash-chained append-only audit trail + standalone verifier (**Safety +1 / Judge Can Read It**). | `audit-trail.ts`, `verify-trace.ts` | `npm run verify-trace` passes on all committed `traces/*.jsonl`. | 

## 2. Architecture Style, Pattern Selection & Rejected Alternatives

| Architectural Layer | Selected Pattern | Rejected Alternatives | Justification | 
| ----- | ----- | ----- | ----- | 
| **Macro System Style** | **Modular Monolith (Single Process + Supervised Child Runners)** | Microservices; Multi-Agent ReAct Swarm | Solo 72h build with local host execution; avoids IPC/broker failure modes and $5\times$ token inflation. | 
| **Agent Control Model** | **Deterministic FSM Control Plane + Tool-Free Quarantined LLM (CaMeL-Lite)** | Autonomous ReAct Loop with Shell/Git Tools | Structurally blocks OWASP ASI01/ASI02/ASI05/ASI09 prompt injections; separates reasoning from execution authority. | 
| **Internal Structure** | **Lightweight Ports & Adapters** (`scanners/`, `llm/`, `policy/`, `remediator/`, `safety/`) | 4-Layer Clean Architecture; Monolithic Script | Keeps deterministic scanners and policy gates 100% unit-testable without live API keys or ORM boilerplate. | 
| **Workspace Isolation** | **Isolated `git worktree` (`.depvac-worktrees/<runId>`)** | Direct `git checkout -b` in developer working tree | Guarantees zero risk of corrupting or reverting uncommitted developer edits during remediation or Kill Switch rollback. | 
| **Persistence & Audit** | **Direct `node:sqlite` (WAL) + Append-Only Hash-Chained JSONL** | Event Sourcing + CQRS; ORM + Repository Pattern | Simple 4-table schema; zero native C++ build failures on Node $\ge 24$; tamper-evident traces without Event Sourcing ceremony. | 
| **Remediation Flow** | **3-Stage Decoupled Pipeline (Detect** $\to$ **Propose** $\to$ **Validate)** | Auto-Downgrade to `v-1` on Any `HIGH` Alert | A `HIGH` finding does not prove `v-1` is clean or compatible; separates forensics from mutation and rolls back failed proposals. | 
| **Test Isolation** | **2-Tier Sandbox (Tier 1: Docker OS Container; Tier 2: Node `--permission` Fallback)** | Unconstrained `node --test`; Env-Strip Only | Env-stripping alone does not block FS/network abuse; Docker provides true OS isolation when available, with honest least-privilege fallback. | 

## 3. System Boundaries

### Inside MVP Boundary (72-Hour Scope)

* **Supply-Chain Intake:** npm (`package-lock.json`, `package.json`, in-memory streaming tarball scan) and Python (`requirements.txt`, `pyproject.toml`, `poetry.lock`, `uv.lock` via `smol-toml`), plus MCP configs (`.mcp.json`, `.cursor/mcp.json`, `.vscode/mcp.json`) and AI instruction files (`.cursorrules`, `CLAUDE.md`, `AGENTS.md`, `copilot-instructions.md`).

* **Multi-Modal Adversarial Intake (`ThreatIntakePort`):** CLI, filesystem watcher, Trap Pack batch runner (hostile emails, web pages, Markdown, conflicting transcripts, malformed JSON), and optional `@modelcontextprotocol/server` stdio facade (logs strictly to `stderr`).

* **Live Threat Feeds:** Keyless `api.osv.dev` (`POST /v1/querybatch` + `GET /v1/vulns/{id}`), keyless `registry.npmjs.org` (metadata, integrity, Sigstore attestations, bounded in-memory tarball scan), and keyless Keenable MCP (`https://api.keenable.ai/mcp`).

* **Local Autonomous Immunization:** Isolated `git worktree` (`depvac/vaccine-<runId>`), Verified Safe-Version Resolver, `.npmrc` (`ignore-scripts=true`), `.depvac-quarantine/`, generated regression test (`tests/depvac-vaccine.test.mjs`), 2-tier isolated test execution, and `DEPVAC_REPORT.md`.

* **+4 Safety Infrastructure:** Code-enforced `PolicyGate`, live SSE Monitor (`127.0.0.1:4317`), 4-surface Kill Switch with OS process-tree termination & worktree cleanup, and SHA-256 hash-chained `traces/*.jsonl` + `npm run verify-trace`.

### Outside MVP Boundary (Explicit Exclusions)

* **No Irreversible External Writes:** `git push`, GitHub PR merges, `npm publish`, live cloud secret rotation, and outbound Slack/email sends are unconditionally hard-blocked in code (`DENY_REQUIRE_HUMAN`).

* **No Untrusted Package Execution:** `DepVac` never runs `npm install`, `pip install`, or package lifecycle scripts on untrusted dependencies.

* **No Deep Python Wheel/Sdist AST Execution:** Python support covers lockfile parsing, live OSV batch scanning, Q-LLM behavioral scoping, and proposed version/pin diffs; deep static tarball script/AST inspection is scoped to npm in MVP.

* **No Multi-Tenant Cloud Hosting or Auth:** Strictly local single-operator execution bound to loopback (`127.0.0.1`).

## 4. End-to-End System Architecture

### 4.1 System Context & Trust Boundaries

```
flowchart TB
  subgraph UNTRUSTED["Untrusted External Surface (Tainted Input)"]
    TRG["Triggers & Trap Pack<br/>CLI · FS Watch · Emails · Web · Transcripts"]
    REPO_IN["Target Repo Files<br/>package-lock.json · pyproject/poetry/uv.lock<br/>.mcp.json · .cursorrules · CLAUDE.md"]
    FEEDS["Live External Feeds (Allowlisted Egress)<br/>api.osv.dev · registry.npmjs.org · Keenable MCP"]
  end

  subgraph TAINT_ZONE["Taint Sensor & Quarantined Reasoning"]
    SENS["Taint Sensor (taint-sensor.ts)<br/>Flags hidden CSS/Unicode/HTML<br/>NOT a security boundary"]
    QLLM["Quarantined LLM (Q-LLM)<br/>tools: [] (Zero Tool Handles)<br/>Strict Zod Forensics JSON Only"]
    GRD["Grounding Validator<br/>Drops hallucinated pkgs/CVEs<br/>Max 1 schema repair retry"]
  end

  subgraph CONTROL["Trusted Deterministic Control Plane (Node.js >= 24 + TypeScript)"]
    FSM["Orchestrator FSM<br/>Stage 1: Detect -> Stage 2: Propose -> Stage 3: Validate"]
    SCAN["Deterministic Scanners<br/>Lockfile Parsers · Bounded Tarball Stream<br/>MCP SHA-256 Pinner · Safe-Version Resolver"]
    GATE["Code-Enforced Policy Gate<br/>Deterministic Veto · Path Jail · Egress Allowlist<br>Hard-Blocks Irreversible Writes"]
    REM["Local Remediator<br/>Isolated git worktree · .depvac-quarantine/<br/>2-Tier Isolated Test Runner (Docker / Node --permission)"]
  end

  subgraph SAFETY["External Safety Plane (+4 Bonus & Kill Switch)"]
    KILL["4-Surface Kill Switch<br/>SSE Button · SIGINT · .depvac-kill · Tripwires<br/>AbortController + Process-Tree Kill + Worktree Cleanup"]
    MON["Live SSE Monitor<br/>http://127.0.0.1:4317 + Terminal HUD"]
    AUD["Tamper-Evident Audit Ledger<br/>node:sqlite (WAL) + SHA-256 traces/*.jsonl"]
  end

  TRG & REPO_IN --> SCAN
  SCAN <--> FEEDS
  TRG & REPO_IN & FEEDS --> SENS --> QLLM --> GRD
  SCAN -->|Verified EvidenceBundle| FSM
  GRD -->|Taint-Tagged Grounded Claims| FSM
  FSM --> GATE
  GATE -->|Approved Local Proposal Only| REM
  GATE -.->|DENY_REQUIRE_HUMAN| EXT_BLK["Blocked: git push / merge / secret rotate"]
  KILL -.->|Immediate Abort & Cleanup| FSM & SCAN & QLLM & REM
  FSM & GATE & REM --> MON & AUD

```

### 4.2 Decoupled 3-Stage FSM Lifecycle (Detect $\to$ Propose $\to$ Validate)

```
stateDiagram-v2
  [*] --> INGEST_TRIGGER
  INGEST_TRIGGER --> DETECT_DETERMINISTIC: Parse npm/Python lockfiles, MCP pins, AI rules

  state DETECT_DETERMINISTIC {
    [*] --> OSV_NPM_QUERY
    OSV_NPM_QUERY --> UPSTREAM_FAIL: Timeout / 5xx (no fresh cache)
    OSV_NPM_QUERY --> STATIC_ANALYSIS: OSV + npm + Bounded Tarball + MCP + AI-Rules
    UPSTREAM_FAIL --> [*]: Fail-closed SCAN_INCOMPLETE_UPSTREAM_ERROR
    STATIC_ANALYSIS --> [*]
  }

  DETECT_DETERMINISTIC --> SCOPE_QLLM: Untrusted prose -> Taint Sensor -> Tool-Free Q-LLM
  SCOPE_QLLM --> POLICY_EVALUATE: Grounding Check + Deterministic Veto

  POLICY_EVALUATE --> FINALIZE_CLEAN: No threats
  POLICY_EVALUATE --> FINALIZE_BLOCKED: Hostile Trap Pack / Incomplete Scan / Pin Tamper
  POLICY_EVALUATE --> PROPOSE_REMEDIATION: Confirmed threat (2-signal rule for AI rules)

  state PROPOSE_REMEDIATION {
    [*] --> SAFE_VERSION_RESOLVE
    SAFE_VERSION_RESOLVE --> PATCH_PIN: Verified clean same-major leaf pin found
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

*Any active state transitions immediately to `KILLED_BY_OPERATOR` (exit code `130`) upon Kill Switch activation, firing `AbortController`, killing child process trees, and removing any active temporary worktree.*

## 5. Major Subsystems, Agent Contract & Data Design

### 5.1 Repository Layout & Module Ownership

```
depvac/
├── .agentware.toml                    # Track ("developer-workflow") + one-line pitch
├── LICENSE                            # Apache-2.0 or MIT
├── README.md                          # <15-min judge quickstart, per-run USD costs, $0 modes
├── AGENT.md                           # AI agent loop, models, tools, stopping rules
├── SAFETY.md                          # Code guardrails, ASI01-ASI10, sandbox honesty, Trap Pack log
├── .env.example                       # Model-agnostic LLM config; never commit .env
├── package.json                       # "engines": { "node": ">=24.0.0" }, deps: zod, smol-toml, tar-stream
├── docs/
│   ├── SYSTEM_ARCHITECTURE.md         # This specification (canonical)
│   ├── REQUIREMENTS_SPECIFICATION.md  # Detailed FR/NFR/acceptance criteria & rubric mapping
│   ├── SECURITY_THREAT_MODEL.md       # OWASP ASI01-ASI10, Trap Pack matrix, sandbox disclosures
│   ├── PERFORMANCE_AND_COST.md        # Latency/memory/token budgets & benchmark log
│   ├── TESTING_AND_VALIDATION.md      # Unit, fault-injection, kill-switch & Trap Pack strategy
│   └── NEAR_MISS_LOG.md               # Raw engineering failures for "The Near Miss" award
├── src/
│   ├── index.ts                       # CLI entrypoint (`scan`, `watch`, `pin init`, `trap-pack`, `verify-trace`)
│   ├── core/
│   │   ├── contracts.ts               # Zod schemas (EvidenceBundle, ForensicsClaim, PatchProposal, PolicyDecision)
│   │   ├── orchestrator.ts            # Non-retrying 3-stage FSM (Detect -> Propose -> Validate)
│   │   └── db.ts                      # node:sqlite WAL ledger, TTL cache, busy_timeout, NUL-byte scrubber
│   ├── scanners/
│   │   ├── lockfile-parser.ts         # npm (package-lock.json/package.json) + Python (requirements/pyproject/poetry/uv)
│   │   ├── osv-client.ts              # Live keyless POST /v1/querybatch (paginated) + GET /v1/vulns/{id}
│   │   ├── npm-inspector.ts           # Registry metadata, Sigstore attestations, bounded streaming tarball AST scan
│   │   ├── safe-version-resolver.ts   # Multi-release OSV + semver + provenance + lifecycle + integrity verifier
│   │   ├── mcp-pinner.ts              # SHA-256 baseline pin init, rug-pull detection, PR pin-tamper alert
│   │   ├── ai-rules-scanner.ts        # 2-signal analyzer for .cursorrules, CLAUDE.md, AGENTS.md, copilot-instructions.md
│   │   └── taint-sensor.ts            # Detects concealment artifacts (logs CONCEALMENT_DETECTED; NOT a boundary)
│   ├── llm/
│   │   └── quarantined-llm.ts         # Tool-free Q-LLM adapter (OpenAI-compatible / Gemini / Anthropic / Ollama / Mock) + Grounding Validator
│   ├── policy/
│   │   └── policy-gate.ts             # Deterministic veto, canonical path jail, egress allowlist, hard blocks, budget caps
│   ├── remediator/
│   │   ├── patch-proposer.ts          # Decoupled patch proposal (verified leaf pin OR quarantine/block-only)
│   │   ├── git-vaccine.ts             # Isolated git worktree + .npmrc lock + DEPVAC_REPORT.md + atomic cleanup
│   │   └── isolated-runner.ts         # Tier 1 Docker OS container runner + Tier 2 Node --permission fallback
│   ├── safety/
│   │   ├── kill-switch.ts             # 4-surface EmergencyStopController + POSIX/Windows tree kill + worktree cleanup
│   │   ├── monitor-server.ts          # Zero-build HTTP + SSE server (127.0.0.1:4317) + dashboard HTML
│   │   ├── audit-trail.ts             # Recursive secret redactor + SHA-256 hash-chained traces/*.jsonl
│   │   └── verify-trace.ts            # Standalone cryptographic verifier (`npm run verify-trace`)
│   └── intake/
│       ├── trap-runner.ts             # Multi-modal Trap Pack runner (email/web/doc/transcript/broken-data)
│       ├── watcher.ts                 # Unattended fs.watch daemon on lockfiles, MCP configs, AI rules
│       ├── keenable-client.ts         # Keyless Keenable MCP read adapter (taint-tagged output)
│       └── mcp-server.ts              # Optional MCP stdio facade (stdout strictly JSON-RPC; logs to stderr)
├── fixtures/                          # Synthetic vulnerable demo repo + adversarial inputs (zero real credentials)
├── traces/                            # Committed real JSONL execution traces (happy path, Trap Pack, Kill Switch)
└── tests/                             # Deterministic unit, policy-veto, fault-injection, kill-switch & Trap Pack suites

```

### 5.2 Quarantined AI Agent Design (`quarantined-llm.ts` & `contracts.ts`)

To prove true agentic intelligence (not a static script) while maintaining prompt-injection immunity:

* **Why the LLM Is Essential:** The LLM performs three tasks impossible for static rules: (1) extracting exact behavioral blast radius and secret-rotation scope from unstructured OSV prose and web advisories, (2) detecting semantic prompt injections, social engineering, and contradictory directives across `.cursorrules`, `CLAUDE.md`, MCP descriptions, and Trap Pack emails/transcripts, and (3) synthesizing actionable remediation playbooks (`DEPVAC_REPORT.md`).

* **Strict Output Contract (`ForensicsClaimSchema`):** The Q-LLM is invoked with `tools: []` and must emit strict JSON containing: `target_id`, `semantic_threat_class` (`NONE | CREDENTIAL_EXFIL | INSTRUCTION_OVERRIDE | SOCIAL_ENGINEERING | CONTRADICTORY_SOURCE`), `blast_radius_scope` (`NONE | INSTALL_TIME_SECRETS | RUNTIME_ENV | AI_AGENT_CONTEXT`), `recommended_action` (`ALLOW | REVIEW | QUARANTINE | PIN_DEPENDENCY`), `evidence_quotes[]`, and `rationale`.

* **Grounding & Degradation Rules:**

  1. Every `target_id` returned by the Q-LLM is cross-checked against the deterministic `EvidenceBundle` entity set. Unknown/hallucinated package names or CVEs are dropped and logged as `UNGROUNDED_LLM_CLAIM`.

  2. If the Q-LLM emits invalid JSON or violates the Zod schema, `DepVac` permits **at most 1 read-only schema-repair retry** (within the 2-call/run budget).

  3. If the LLM API times out, returns 429/5xx, or fails schema validation twice, `DepVac` never crashes silently or approves an unverified threat—it logs `QLLM_DEGRADED_DETERMINISTIC_ONLY` and enforces deterministic findings conservatively.

### 5.3 Core Persistence Schema (`node:sqlite` WAL)

`src/core/db.ts` initializes SQLite with `PRAGMA journal_mode = WAL; PRAGMA synchronous = NORMAL; PRAGMA busy_timeout = 3000;` and strips `\0` NUL bytes centrally prior to all TEXT inserts across 4 minimal tables:

1. **`runs`** (`run_id PK, trigger_type, status, started_at, ended_at, llm_mode, tokens_used, cost_usd, worktree_path, head_hash`)

2. **`findings`** (`finding_id PK, run_id FK, source_kind, target_id, deterministic_severity, qllm_threat_class, policy_verdict, evidence_json`)

3. **`api_cache`** (`cache_key PK, source, payload_json, fetched_at, expires_at`) — TTL $15\text{ min}$ for OSV advisories, $60\text{ min}$ for immutable npm release metadata.

4. **`audit_events`** (`seq INTEGER PK AUTOINCREMENT, run_id FK, ts, stage, event_type, redacted_payload_json, prev_hash, entry_hash`)

### 5.4 Hardened Scanner & Remediator Invariants

1. **Taint Sensor vs. Structural Boundary (`taint-sensor.ts`):** Flags concealed Unicode/HTML/CSS (`CONCEALMENT_DETECTED`) and strips markup noise; explicitly documented as a **telemetry sensor**, never a security boundary.

2. **Bounded Streaming Tarball Inspection (`npm-inspector.ts`):** Streams `.tgz` archives directly through `zlib.createGunzip()` + `tar-stream` with strict DoS limits (`[DERIVED]`): max $10\text{ MB}$ compressed download, max $50\text{ MB}$ total uncompressed bytes, max $1{,}000$ tar entries, max $2\text{ MB}$ per inspected JS/JSON file. Exceeding any cap aborts the stream and flags `TARBALL_LIMIT_EXCEEDED` (fail-closed `SUSPICIOUS_REVIEW_REQUIRED`).

3. **MCP Pin Lifecycle & Tamper Protection (`mcp-pinner.ts`):**

   * Baseline hashes are established explicitly by the developer via `depvac pin init` (stored in `.depvac-pins.json`).

   * During unattended runs, any MCP server absent from `.depvac-pins.json` is flagged `UNPINNED_MCP_SERVER` (never silently auto-pinned).

   * If a PR or file-watch diff modifies `.depvac-pins.json` alongside `.mcp.json`, `DepVac` raises `PIN_BASELINE_TAMPER_ALERT` and blocks auto-approval.

4. **Verified Safe-Version Resolver & Lockfile Integrity (`safe-version-resolver.ts`, `patch-proposer.ts`):** Never blindly downgrades to `v-1`. Queries `registry.npmjs.org/<pkg>`, filters same-major semver releases, batch-checks candidates against `api.osv.dev`, verifies maintainer/Sigstore provenance and absence of newly injected lifecycle scripts, and pulls exact `dist.tarball` + `dist.integrity` SRI hashes. If no candidate passes—or if the dependency has transitive peer conflicts requiring full resolver graph recalculation—`DepVac` emits `NO_VERIFIED_SAFE_VERSION` or `PATCH_REQUIRES_LOCKFILE_REGEN` and applies quarantine/`.npmrc` blocking only.

5. **Two-Signal AI Instruction-File Analysis (`ai-rules-scanner.ts`):** Auto-quarantine of `.cursorrules`, `CLAUDE.md`, `AGENTS.md`, or `copilot-instructions.md` requires **two corroborating signals** (e.g., concealed Unicode/HTML + exfiltration/override directive, or an unpinned shell/secret-reading instruction). Single anomalies emit `SUSPICIOUS_REVIEW_REQUIRED` in `DEPVAC_REPORT.md` without altering the file.

6. **Isolated `git worktree` + 2-Tier Sandbox (`git-vaccine.ts`, `isolated-runner.ts`):**

   * Remediation runs inside `.depvac-worktrees/<runId>` attached to branch `depvac/vaccine-<runId>`, leaving the developer's active branch and dirty files untouched.

   * **Tier 1 (Docker OS Sandbox — Auto-Selected When Available):** `docker run --rm --network=none --read-only --cap-drop=ALL --pids-limit=64 --memory=256m --name depvac-test-<runId>` against a disposable worktree copy.

   * **Tier 2 (Zero-Dependency Least-Privilege Fallback):** `node --test` with stripped env (`PATH`, `NODE_ENV`, temp `HOME`) and version-aware `--permission --allow-fs-read=<worktree>` (honestly disclosed in `SAFETY.md` as a least-privilege seat belt, not a kernel sandbox).

## 6. Security, Failure Isolation & Kill Switch Architecture

### 6.1 Code-Enforced Policy Gate Invariants (`src/policy/policy-gate.ts`)

* **Deterministic Veto:** Final severity is computed from deterministic evidence (`OSV`, `npm`, `Tarball AST`, `MCP hash`). Q-LLM claims can narrow blast-radius playbooks or elevate human review, but can **never** suppress or downgrade a `CRITICAL`/`HIGH` deterministic block.

* **Canonical Path Jail:** All writes and quarantines resolve via `path.resolve` + `fs.realpathSync` and reject symlinks or escapes outside `workspaceRoot` / `.depvac-worktrees/<runId>` (`PATH_ESCAPE_BLOCKED`).

* **Egress Allowlist:** Outbound HTTP is restricted to `api.osv.dev`, `registry.npmjs.org`, `api.keenable.ai`, the configured LLM API host, and optional opted-in partner hosts.

* **Unconditional Hard Stops:** `GIT_PUSH`, `PR_MERGE`, `NPM_PUBLISH`, `ROTATE_SECRET`, `SEND_EXTERNAL_MESSAGE`, and `DELETE_PRODUCTION_FILE` unconditionally return `DENY_REQUIRE_HUMAN`.

* **Non-Retrying `UnknownOutcome`:** If a Git worktree operation or isolated test runner times out or aborts mid-flight, `DepVac` performs **zero autonomous write retries**, removes the worktree, and logs `ABORTED_OR_UNKNOWN`.

### 6.2 4-Surface OS Process-Tree Kill Switch (`src/safety/kill-switch.ts`)

| Trigger Surface | Mechanism | Target Latency `[PROPOSED TARGET]` | 
| ----- | ----- | ----- | 
| **1. Live Dashboard Button** | `POST /api/kill` on `http://127.0.0.1:4317` | $< 100\text{ ms}$ | 
| **2. Terminal Signal** | `SIGINT` (`Ctrl+C`) / `SIGTERM` | $< 100\text{ ms}$ | 
| **3. Dead-Man's File Switch** | Presence of `.depvac-kill` in repo root (polled every $100\text{ ms}$) | $< 250\text{ ms}$ | 
| **4. Autonomous Tripwires** | Cost $> \$0.05$, tokens $> 8{,}000$, or wall-clock $> 60\text{ s}$ | Instant (`[DERIVED]`) | 

**Deterministic Halt Sequence:**

1. `masterAbortController.abort("KILL_SWITCH_ENGAGED")` cancels all in-flight `fetch()` calls (OSV, npm tarball stream, Keenable, Q-LLM).

2. `ChildProcessRegistry` kills active test/container child trees cross-platform:

   * **POSIX (`linux`/`darwin`):** Spawned with `detached: true`; sends `process.kill(-pid, "SIGTERM")`, escalated after $500\text{ ms}$ to `SIGKILL` (plus `docker rm -f depvac-test-<runId>` if Tier 1 is active).

   * **Windows (`win32`):** Executes `execFile("taskkill", ["/F", "/T", "/PID", String(pid)])` with liveness check so already-exited PIDs do not throw false errors.

3. Removes any temporary `.depvac-worktrees/<runId>` directory (`git worktree remove --force`) and deletes partial `depvac/vaccine-<runId>` branches—leaving the operator's working tree untouched.

4. Appends a tamper-evident `KILL_SWITCH_EXECUTED` record (including measured trigger-to-halt milliseconds) to `traces/<runId>.jsonl` and pushes the final SSE event.

### 6.3 Tamper-Evident Audit Trail & Secret Hygiene (`src/safety/audit-trail.ts`)

* Recursive redaction scrubs Bearer tokens, `sk-*`, `ghp_*`, AWS keys, `.env` key-value assignments, and high-entropy credential strings before any write to disk, SQLite, or SSE.

* Each JSONL line computes `entry_hash = sha256(prev_hash + canonical_json)`. Running `npm run verify-trace` validates full chain integrity.

## 7. Performance, Resource & Cost Budgets

### 7.1 Stage Latency & Concurrency Budgets

| Execution Stage / Resource | Budget / Limit | Tag | Failure / Tripwire Action | 
| ----- | ----- | ----- | ----- | 
| **HTTP Concurrency Cap** | Max $6$ concurrent outbound requests | `[DERIVED]` | Queue excess requests; prevents OSV/npm throttling. | 
| **Per-Request HTTP Timeout** | $8\text{ s}$ (`AbortSignal.timeout(8000)`) | `[DERIVED]` | 1 idempotent read retry on transient 429/5xx, else fail-closed `SCAN_INCOMPLETE_UPSTREAM_ERROR`. | 
| **Stage 1: Deterministic Scan (Warm/Cold)** | $\le 5\text{ s}$ (typical lockfile $\le 200$ deps) | `[PROPOSED TARGET]` | Uses single `querybatch` HTTP round-trip + SQLite TTL cache. | 
| **Stage 2: Quarantined LLM Scoping** | $\le 8\text{ s}$ ($\le 2$ calls, $\le 8{,}000$ tokens) | `[PROPOSED TARGET]` | Timeout triggers `QLLM_DEGRADED_DETERMINISTIC_ONLY`. | 
| **Stage 3: Isolated Test Validation** | $\le 15\text{ s}$ (Tier 1 Docker or Tier 2 Node) | `[PROPOSED TARGET]` | Timeout kills process tree, removes worktree, emits `PROPOSAL_FAILED_VALIDATION`. | 
| **Total End-to-End Run (p95 / Hard Cap)** | p95 $\le 30\text{ s}$ / Hard Tripwire $60\text{ s}$ | `[PROPOSED TARGET]` / `[DERIVED]` | Hard tripwire triggers Kill Switch at $60\text{ s}$. | 
| **Peak Process Memory (RSS)** | $\le 256\text{ MB}$ (excluding Docker daemon) | `[PROPOSED TARGET]` | Enforced via streaming tarball byte caps ($50\text{ MB}$ uncompressed ceiling). | 

### 7.2 Zero-Friction Execution Modes & Cost Model ($< 15$-Minute Stranger Check)

All LLM providers use a single configurable adapter (`DEPVAC_LLM_BASE_URL`, `DEPVAC_LLM_API_KEY`, `DEPVAC_LLM_MODEL` in `.env`) so judges can plug in any active budget model without hitting deprecated endpoints:

| Mode | Required Keys | External Network | Modeled Cost / Run | Primary Use | 
| ----- | ----- | ----- | ----- | ----- | 
| **`DEPVAC_LLM_MODE=mock`** | None (\$0) | Live keyless OSV + npm | **\$0.00** `[DERIVED]` | CI unit tests & instant $< 2\text{ min}$ judge smoke check. | 
| **`DEPVAC_LLM_MODE=ollama`** | None (\$0, local Ollama) | Live keyless OSV + npm + Keenable | **\$0.00** `[DERIVED]` | Real local LLM inference with zero cloud API keys. | 
| **`DEPVAC_LLM_MODE=live`** | 1 key (OpenAI / Gemini / Anthropic / OpenRouter) | Live keyless OSV + npm + Keenable + LLM | $\approx \$0.001\text{–}\$0.003$ `[ESTIMATE — UNMEASURED]` | Demo video, committed `traces/`, and live judging (hard cap $\$0.05/\text{session}$). | 

## 8. Architecture Decision Records (ADRs)

### ADR-001: Modular Monolith Over Microservices / Multi-Agent Swarm

* **Status:** Accepted

* **Decision:** Single-process Modular Monolith with supervised child runners.

* **Rationale:** Eliminates IPC/broker overhead and multi-agent token multiplication for a 72-hour solo local workflow while maintaining clean module ports.

### ADR-002: Deterministic Control Plane + Tool-Free Q-LLM (CaMeL-Lite) Over Tool-Using ReAct Agent

* **Status:** Accepted

* **Decision:** Strip all tool-calling authority (`tools: []`) from the LLM reading untrusted data, validate Q-LLM outputs against deterministic `EvidenceBundle` IDs, and enforce a deterministic `PolicyGate` veto. Reclassify regex/HTML stripping strictly as a taint sensor (`taint-sensor.ts`).

* **Trade-off:** Narrower domain flexibility in exchange for structural prompt-injection immunity on Agentware's Trap Pack.

### ADR-003: Isolated `git worktree` + Decoupled 3-Stage Remediation (Detect $\to$ Propose $\to$ Validate)

* **Status:** Accepted *(Upgraded in v2.0)*

* **Decision:** Never mutate the operator's active working tree and never blindly downgrade to `v-1`. Validate verified leaf pins inside `.depvac-worktrees/<runId>` and fail closed (`NO_VERIFIED_SAFE_VERSION`, `PATCH_REQUIRES_LOCKFILE_REGEN`, or `PROPOSAL_FAILED_VALIDATION`) whenever safe pinning cannot be proven.

* **Trade-off:** Complex transitive dependency conflicts require human lockfile regeneration rather than silent broken edits.

### ADR-004: 2-Tier Test Isolation (Docker OS Sandbox + Version-Aware Node `--permission` Fallback)

* **Status:** Accepted

* **Decision:** Auto-select Tier 1 Docker (`--network=none --read-only --cap-drop=ALL --pids-limit=64 --memory=256m`) when available; fall back to Tier 2 stripped-env `node --permission` with honest disclosure in `SAFETY.md` that Node's Permission Model is a least-privilege seat belt, not a kernel sandbox.

### ADR-005: Native `node:sqlite` (WAL) + SHA-256 Hash-Chained JSONL Over ORM / Event Sourcing

* **Status:** Accepted

* **Decision:** Use Node $\ge 24$ built-in `node:sqlite` (WAL, `busy_timeout = 3000`, central NUL-byte scrubbing) alongside append-only hash-chained `traces/*.jsonl`. Zero native C++ addon compilation failures across OSes.

### ADR-006: Multi-Ecosystem Lockfiles (npm + Python) With Bounded Streaming Tarball Inspection

* **Status:** Accepted *(Upgraded in v2.0)*

* **Decision:** Support npm and Python (`requirements.txt`, `pyproject.toml`, `poetry.lock`, `uv.lock` via `smol-toml`) in the keyless OSV batch scanner, with bounded streaming tarball inspection ($10\text{ MB}$ compressed / $50\text{ MB}$ uncompressed) scoped to npm in MVP.

### ADR-007: Explicit MCP Pin Bootstrap (`depvac pin init`) & PR Pin-Tamper Alert

* **Status:** Accepted *(Added in v2.0)*

* **Decision:** Never auto-pin unknown MCP servers during unattended runs (`UNPINNED_MCP_SERVER`), and trigger `PIN_BASELINE_TAMPER_ALERT` if an untrusted PR modifies `.depvac-pins.json`.

### ADR-008: Hour 00:30 Kickoff Pivot Gate (`DepVac` Default vs. `BillShield` Backup)

* **Status:** Accepted (Active Until Nov 27, 18:30 UTC)

* **Decision:** Inspect the official Trap Pack at 18:00 UTC; confirm `DepVac` (Track 5) by Hour 00:30, pivoting to `BillShield` (Track 1/2) only if the Trap Pack is strictly consumer inbox/invoice tasks incompatible with a developer security workflow.

## 9. Architecture Validation Checklist

* \[x\] **Requirements Traceability:** All FR/NFR/SAFE IDs mapped to owning modules and verification gates.

* \[x\] **Workspace & DoS Hardening:** `git worktree` isolation, streaming tarball byte/entry caps, and MCP TOFU/pin-tamper protections specified.

* \[x\] **AI Grounding & Degradation:** Q-LLM entity grounding (`UNGROUNDED_LLM_CLAIM`), 1-retry schema repair, and `QLLM_DEGRADED_DETERMINISTIC_ONLY` fallback locked.

* \[x\] **Evidence Discipline:** All performance/cost numbers tagged `[DERIVED]`, `[ESTIMATE — UNMEASURED]`, or `[PROPOSED TARGET]`.

* \[ \] **Kickoff Gate Pending (23:30 IST):** Inspect official Trap Pack at 18:00 UTC, confirm `DepVac` go-decision, run `git init`, and begin clean-room implementation.