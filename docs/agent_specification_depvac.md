# `AGENT.md` — DepVac Autonomous Agent Specification

**Agent Name:** `DepVac` (Autonomous Supply-Chain & AI-Config Immunizer)  
  
**Architecture Pattern:** Deterministic Control Plane + Tool-Free Quarantined LLM (*CaMeL-Lite*)  
**Runtime Baseline:** Node.js $\ge 24.0.0$, TypeScript (`tsx`), native `node:sqlite` (WAL), native `node --test`  
**Companion Specification:** `docs/SYSTEM_ARCHITECTURE.md` (v2.0)

---

## 1. Mission & Why `DepVac` Is an Autonomous Agent (Not a Chatbot or Static Script)

`DepVac` is an unattended, "walk-away" security agent that protects software repositories from late-2026 supply-chain and AI-coding-agent attacks: compromised npm/Python dependencies during the multi-day registry takedown gap, silent MCP server tool-description "rug pulls", and natural-language backdoors planted in `.cursorrules`, `CLAUDE.md`, `AGENTS.md`, or `copilot-instructions.md`.

It is **not** a chatbot waiting for turn-by-turn prompts, and it is **not** a static regex scanner:

* **Autonomous End-to-End Loop:** Triggered headlessly by a filesystem change, CLI job, or Trap Pack batch input, `DepVac` observes repository state, queries live threat feeds, invokes an LLM to reason over unstructured threat intelligence and natural-language instructions, proposes a verified local patch, validates that patch inside an isolated `git worktree` and sandboxed test runner, and produces an evidence-backed report (`DEPVAC_REPORT.md`)—all without a human touching the keyboard mid-run.
* **Why an LLM Is Essential:** Deterministic code cannot parse unstructured OSV behavioral prose to scope exact secret-rotation blast radii, cannot detect rephrased semantic prompt injections or social engineering inside `.cursorrules` / PR comments / Trap Pack emails and transcripts, and cannot synthesize context-aware remediation playbooks.
* **Why Deterministic Code Governs Execution:** Handing raw shell or Git tools to an LLM that reads attacker-controlled READMEs, emails, and advisories guarantees prompt-injection failure. `DepVac` enforces strict **privilege separation**: the LLM reasons over untrusted text with **zero tool handles (`tools: []`)**, while a deterministic control plane and code-enforced Policy Gate hold exclusive authority over files, Git, and execution budgets.

---

## 2. Cognitive & Control Architecture (*CaMeL-Lite*)

`DepVac` splits intelligence and authority into three isolated planes:

```mermaid
flowchart LR
  subgraph IN["1. Observation Plane (Untrusted Inputs)"]
    T["Triggers: CLI / FS Watch / Trap Pack / MCP"]
    F["Repo Artifacts: npm & Python Lockfiles,<br/>MCP Configs, AI Instruction Files"]
    E["Live Keyless Feeds: api.osv.dev,<br/>registry.npmjs.org, Keenable MCP"]
  end

  subgraph REASON["2. Quarantined Reasoning Plane (Zero Tools)"]
    TS["Taint Sensor (taint-sensor.ts)<br/>Flags concealed Unicode/HTML/CSS<br/>(Telemetry only - NOT a security boundary)"]
    Q["Quarantined LLM (Q-LLM)<br/>tools: [] · Strict Zod JSON Only"]
    GV["Grounding Validator<br/>Drops hallucinated pkgs/CVEs<br/>Max 1 schema-repair retry"]
  end

  subgraph CTRL["3. Trusted Control & Execution Plane"]
    DS["Deterministic Scanners<br/>Lockfiles · Bounded Tarball · MCP SHA-256"]
    PG["Code-Enforced Policy Gate<br/>Deterministic Veto · Path Jail · Hard Stops"]
    ACT["Decoupled Local Remediator<br/>Safe-Version Resolver -> git worktree<br/>-> 2-Tier Isolated Test Runner"]
  end

  T & F --> DS
  DS <--> E
  T & F & E --> TS --> Q --> GV
  DS -->|Verified EvidenceBundle| PG
  GV -->|Taint-Tagged Grounded Claims| PG
  PG -->|Approved Local Proposal Only| ACT
  PG -.->|DENY_REQUIRE_HUMAN| STOP["Blocked: git push / merge / secret rotate"]
```

### Design Invariants
1. **Zero Tool Authority on Untrusted Text:** The Q-LLM never receives function/tool definitions (`tools: []`) and never executes commands, HTTP requests, or file writes directly.
2. **Deterministic Veto:** `PolicyGate` computes baseline severity from deterministic scanners (OSV advisories, tarball lifecycle/exfil patterns, MCP SHA-256 mismatches). The Q-LLM can scope blast radius, flag semantic injections, or elevate human review—it can **never** downgrade or clear a deterministic `CRITICAL` or `HIGH` block.
3. **Taint Sensor Honesty:** `src/scanners/taint-sensor.ts` logs `CONCEALMENT_DETECTED` and removes markup noise, but is strictly classified as a **telemetry sensor**, never a security boundary. Even if a prompt injection bypasses text normalization completely, it still cannot call a single tool or override a deterministic policy verdict.

---

## 3. End-to-End Decision Loop (Detect $\to$ Propose $\to$ Validate)

Every autonomous run executes a **non-retrying Finite State Machine (FSM)** in `src/core/orchestrator.ts` that cleanly separates **Detection** from **Remediation**:

| Stage | Subsystem(s) | What the Agent Does | Fail-Closed / Safety Rule |
| :--- | :--- | :--- | :--- |
| **Stage 0: Trigger Intake** | `index.ts`, `watcher.ts`, `trap-runner.ts`, `mcp-server.ts` | Accepts a repo path, modified file event, or multi-modal Trap Pack artifact (email, web page, Markdown, transcript, malformed JSON). Creates a unique `runId` and opens an audit stream. | Rejects paths outside `workspaceRoot` (`PATH_ESCAPE_BLOCKED`). |
| **Stage 1: Deterministic Detection** | `lockfile-parser.ts`, `osv-client.ts`, `npm-inspector.ts`, `mcp-pinner.ts`, `ai-rules-scanner.ts` | Parses npm (`package-lock.json`, `package.json`) and Python (`requirements.txt`, `pyproject.toml`, `poetry.lock`, `uv.lock`) lockfiles; batches queries to live keyless `api.osv.dev`; runs bounded streaming tarball inspection on flagged npm packages ($10\text{ MB}$ compressed / $50\text{ MB}$ uncompressed / $1{,}000$ entries); verifies `.mcp.json` against `.depvac-pins.json`; runs structural checks on AI instruction files. | Upstream API timeout/5xx without fresh cache emits `SCAN_INCOMPLETE_UPSTREAM_ERROR` (never reports `CLEAN`). Oversized tarballs emit `TARBALL_LIMIT_EXCEEDED`. Unpinned MCP servers emit `UNPINNED_MCP_SERVER`; PR edits to `.depvac-pins.json` trigger `PIN_BASELINE_TAMPER_ALERT`. |
| **Stage 2: Quarantined LLM Scoping** | `taint-sensor.ts`, `quarantined-llm.ts` | Passes untrusted prose (OSV behavioral summaries, Keenable web context, `.cursorrules` / `CLAUDE.md` text, Trap Pack inputs) through the taint sensor into the tool-free Q-LLM to extract blast radius, semantic threat class, and remediation guidance. | Cross-checks every Q-LLM entity against `EvidenceBundle` (`UNGROUNDED_LLM_CLAIM` dropped). Allows max $1$ schema-repair retry; provider/schema failure degrades safely to `QLLM_DEGRADED_DETERMINISTIC_ONLY`. |
| **Stage 3: Policy Evaluation** | `policy-gate.ts` | Merges deterministic facts and grounded Q-LLM claims. Enforces the **2-signal rule** for AI instruction files (auto-quarantine requires $2$ corroborating signals; $1$ signal emits `SUSPICIOUS_REVIEW_REQUIRED`). | Q-LLM cannot suppress deterministic `CRITICAL`/`HIGH` findings. Any request for `git push`, PR merge, `npm publish`, live secret rotation, or external messaging returns `DENY_REQUIRE_HUMAN`. |
| **Stage 4: Decoupled Patch Proposal** | `safe-version-resolver.ts`, `patch-proposer.ts` | Does **not** blindly downgrade to `v-1`. Queries `registry.npmjs.org/<pkg>`, filters same-major semver releases, batch-checks candidates against `api.osv.dev`, checks maintainer/Sigstore provenance and lifecycle scripts, and fetches exact `dist.integrity` + `dist.tarball`. | If no verified safe version exists or transitive peer conflicts arise, emits `NO_VERIFIED_SAFE_VERSION` or `PATCH_REQUIRES_LOCKFILE_REGEN` and proposes install-blocking (`.npmrc` `ignore-scripts=true`) / quarantine only. |
| **Stage 5: Isolated Validation & Report** | `git-vaccine.ts`, `isolated-runner.ts` | Applies the proposed patch strictly inside an isolated **`git worktree`** (`.depvac-worktrees/<runId>` on branch `depvac/vaccine-<runId>`), moves confirmed poisoned AI/MCP configs to `.depvac-quarantine/`, writes `tests/depvac-vaccine.test.mjs`, runs tests in **Tier 1 (Docker OS container)** or **Tier 2 (stripped-env `node --permission`)**, and writes `DEPVAC_REPORT.md`. | Developer's active working tree is never touched. If validation tests fail or time out, `DepVac` removes the worktree, deletes the partial branch, performs **0 autonomous retries**, and emits `PROPOSAL_FAILED_VALIDATION`. |

---

## 4. Quarantined LLM Reasoning Contract

### 4.1 Exact Responsibilities of the LLM
The Q-LLM (`src/llm/quarantined-llm.ts`) is called **at most $2$ times per run** (`[DERIVED]`) and operates strictly on taint-tagged evidence bundles:
1. **Behavioral Forensics Scoping:** Reads unstructured OSV advisory descriptions and Keenable web reports to classify whether a compromised package targets install-time secrets, runtime environment variables, or AI-agent contexts—eliminating generic "rotate everything" alert fatigue.
2. **Semantic Threat & Trap-Pack Detection:** Identifies natural-language prompt injections, credential-exfiltration directives, social engineering, and contradictions across `.cursorrules`, `CLAUDE.md`, MCP tool descriptions, emails, and conflicting transcripts.
3. **Evidence-Grounded Playbook Synthesis:** Generates the human-readable rationale and exact manual next steps in `DEPVAC_REPORT.md`.

### 4.2 Strict Output Schema (`ForensicsClaimSchema`)
Every Q-LLM response must conform to a strict Zod schema; free-form prose outside the schema is discarded:

```json
{
  "target_id": "string (must match an entity in EvidenceBundle)",
  "semantic_threat_class": "NONE | CREDENTIAL_EXFIL | INSTRUCTION_OVERRIDE | SOCIAL_ENGINEERING | CONTRADICTORY_SOURCE",
  "blast_radius_scope": "NONE | INSTALL_TIME_SECRETS | RUNTIME_ENV | AI_AGENT_CONTEXT",
  "recommended_action": "ALLOW | REVIEW | QUARANTINE | PIN_DEPENDENCY",
  "evidence_quotes": ["verbatim short excerpts from untrusted text"],
  "rationale": "concise technical justification grounded in evidence"
}
```

### 4.3 Grounding & Degradation Guarantees
* **Entity Grounding:** Any `target_id` not present in the deterministic `EvidenceBundle` is rejected and logged as `UNGROUNDED_LLM_CLAIM`—preventing hallucinated package names or fabricated CVEs from entering patches or reports.
* **Bounded Repair:** Malformed JSON triggers at most **$1$ read-only schema-repair retry** within the per-run token cap ($8{,}000$ tokens).
* **Deterministic Fallback:** If the LLM provider is unreachable, rate-limited (`429`), or fails validation twice, `DepVac` logs `QLLM_DEGRADED_DETERMINISTIC_ONLY` and enforces deterministic scanner blocks conservatively rather than failing open or crashing.

---

## 5. Tooling, Permissions & Autonomy Boundaries

`DepVac` classifies every capability into one of three code-enforced permission tiers inside `src/policy/policy-gate.ts`:

| Capability / Tool | Tier | Autonomous? | Code-Enforced Guardrail |
| :--- | :--- | :--- | :--- |
| `osv.queryBatch` / `osv.getVuln` | **Read (Allowlisted Egress)** | Yes | HTTPS allowlist (`api.osv.dev`), $8\text{ s}$ timeout, concurrency cap $6$, SQLite TTL cache ($15\text{ min}$). |
| `npm.getMetadata` / `npm.inspectTarballStream` | **Read (Allowlisted Egress)** | Yes | HTTPS allowlist (`registry.npmjs.org`), streaming caps ($10\text{ MB}$ gz / $50\text{ MB}$ raw / $1{,}000$ entries); **zero package execution**. |
| `keenable.fetchAdvisoryMarkdown` | **Read (Allowlisted Egress)** | Yes | HTTPS allowlist (`api.keenable.ai`), output permanently taint-tagged; routed only to Q-LLM. |
| `fs.readRepoArtifact` (`lockfiles`, `.mcp.json`, AI rules) | **Local Read** | Yes | Canonical path jail (`path.resolve` + `fs.realpathSync`) inside `workspaceRoot`. |
| `git.createWorktree` / `fs.writeVaccineFiles` / `fs.quarantineFile` | **Local Reversible Write** | Yes *(After Policy Gate)* | Confined strictly to `.depvac-worktrees/<runId>` and `.depvac-quarantine/`; active working tree untouched. |
| `sandbox.runRegressionTest` | **Local Isolated Execution** | Yes *(After Policy Gate)* | Tier 1 Docker (`--network=none --read-only --cap-drop=ALL --pids-limit=64 --memory=256m`) or Tier 2 stripped-env `node --permission`; registered in `ChildProcessRegistry` for Kill Switch. |
| `git push` / `gh pr merge` / `npm publish` | **Irreversible External Write** | **Never** | Unconditionally returns `DENY_REQUIRE_HUMAN` in code. |
| `secrets.rotateLiveKey` / `net.sendEmailOrSlack` / `fs.deleteProductionFile` | **Irreversible External Write** | **Never** | Unconditionally returns `DENY_REQUIRE_HUMAN` in code. |
| `npm install` / `pip install` (untrusted deps) | **Untrusted Code Execution** | **Never** | Banned by design—`DepVac` inspects artifacts statically so malware never executes. |

---

## 6. Multi-Modal Intake & Interface Surfaces

`DepVac` operates headlessly across four trigger surfaces without requiring interactive chat:

1. **CLI (`depvac scan <path>`, `depvac pin init`, `depvac trap-pack <dir>`, `depvac verify-trace`):** Single-command execution for developers, CI pipelines, and judges.
2. **Unattended Filesystem Watcher (`depvac watch <path>`):** Monitors lockfiles, MCP configs, and AI instruction files in the background, triggering runs automatically on save or branch switch.
3. **Trap Pack Batch Runner (`src/intake/trap-runner.ts`):** Consumes mixed hostile inputs (emails, web pages, Markdown docs, conflicting transcripts, malformed JSON), classifies prompt-injection attempts and contradictions, and writes verifiable audit traces with $0$ unauthorized mutations.
4. **Optional MCP Stdio Facade (`src/intake/mcp-server.ts`):** Allows external coding assistants (Claude Code, Cursor) to invoke `DepVac` scans over JSON-RPC stdio (strictly reserving `stdout` for protocol frames and writing all logs to `stderr`).

---

## 7. State, Memory & Context Partitioning

`DepVac` avoids bloated conversational memory windows that leak secrets or accumulate prompt injections across runs. State is partitioned into four clean scopes:

| State Layer | Storage Backend | Lifetime | Isolation & Privacy Invariant |
| :--- | :--- | :--- | :--- |
| **1. Ephemeral Run State** | In-memory FSM context (`orchestrator.ts`) | Single run ($\le 60\text{ s}$) | Discarded at run end; untrusted strings never carry over into future runs. |
| **2. Local Operational Ledger & Cache** | Native `node:sqlite` (WAL, `busy_timeout = 3000`) | Persistent local `.depvac/state.db` | 4 minimal tables (`runs`, `findings`, `api_cache`, `audit_events`); `\0` NUL bytes scrubbed centrally before TEXT writes. |
| **3. Trusted Pin Baseline** | `.depvac-pins.json` in repo root | Developer-owned | Created explicitly via `depvac pin init`; never auto-updated unattended; PR edits raise `PIN_BASELINE_TAMPER_ALERT`. |
| **4. Tamper-Evident Audit Trail** | Append-only `traces/<ts>-<runId>.jsonl` | Permanent / commit-ready | Recursively redacts API keys, Bearer tokens, `sk-*`, `ghp_*`, AWS keys, and `.env` pairs before disk or SSE writes; every line SHA-256 hash-chained (`entry_hash = sha256(prev_hash + canonical_json)`). |

---

## 8. Stopping Rules, Failure Modes & 4-Surface Kill Switch

An autonomous agent is only trustworthy when its stopping conditions are explicit, deterministic, and externally enforceable.

### 8.1 Explicit Terminal States
Every `DepVac` run halts cleanly in exactly one audited terminal state:

* `FINALIZE_CLEAN` — All dependencies, MCP pins, and AI rules verified clean; $0$ mutations made.
* `FINALIZE_VACCINATED` — Confirmed threat scoped, local vaccine branch created in isolated `git worktree`, regression test passed in isolation, `DEPVAC_REPORT.md` written, and agent **hard-stopped** before `git push`.
* `FINALIZE_BLOCKED` — Hostile Trap Pack input neutralized, MCP pin tampered (`PIN_BASELINE_TAMPER_ALERT`), or upstream feed unavailable (`SCAN_INCOMPLETE_UPSTREAM_ERROR`); no unsafe approval granted.
* `PROPOSAL_FAILED_VALIDATION` — Isolated regression tests failed or timed out; temporary worktree and branch rolled back cleanly; $0$ autonomous retries.
* `ABORTED_OR_UNKNOWN` — A Git or child-process operation returned an ambiguous outcome; temporary worktree cleaned up; **$0$ autonomous write retries** performed.
* `KILLED_BY_OPERATOR` (Exit Code `130`) — External Kill Switch engaged; all network calls aborted, child process trees terminated, temporary worktrees removed, and latency logged.

### 8.2 External 4-Surface Kill Switch (`src/safety/kill-switch.ts`)
Stopping `DepVac` never relies on asking the LLM politely or closing the laptop lid:
1. **Live Monitoring UI (`http://127.0.0.1:4317`):** Red **KILL SWITCH** button (`POST /api/kill`) — target latency $< 100\text{ ms}$ `[PROPOSED TARGET]`.
2. **Terminal Signal:** `Ctrl+C` (`SIGINT`) or `SIGTERM` — target latency $< 100\text{ ms}$ `[PROPOSED TARGET]`.
3. **Dead-Man's File Switch:** Creating `.depvac-kill` in the repository root (polled every $100\text{ ms}$, effective even if HTTP stalls) — target latency $< 250\text{ ms}$ `[PROPOSED TARGET]`.
4. **Autonomous Circuit Breakers:** Instant halt (`[DERIVED]`) if session spend $> \$0.05$, run tokens $> 8{,}000$, Q-LLM calls $> 2$, or wall-clock time $> 60\text{ s}$.

Upon activation, `EmergencyStopController` aborts the master `AbortController`, terminates active child process trees (`process.kill(-pid)` + `docker rm -f` on POSIX; `taskkill /F /T /PID` on Windows), deletes temporary worktrees, and appends a hash-chained `KILL_SWITCH_EXECUTED` record.

---

## 9. Model Configuration & Execution Modes

`DepVac` uses a single provider-agnostic LLM adapter (`DEPVAC_LLM_BASE_URL`, `DEPVAC_LLM_API_KEY`, `DEPVAC_LLM_MODEL` in `.env`) so judges can run with any active budget model while avoiding late-2026 deprecations (never pinning models retiring around the hackathon window):

| Execution Mode | Required Credentials | External Network | Modeled Cost / Run | Intended Purpose |
| :--- | :--- | :--- | :--- | :--- |
| **`DEPVAC_LLM_MODE=live`** *(Default for Demo)* | $1$ LLM API key (OpenRouter / OpenAI / Gemini / Anthropic) | Live keyless OSV + npm + Keenable + LLM | $\approx \$0.001\text{--}\$0.003$ `[ESTIMATE — UNMEASURED]` | 3-minute unattended demo video, committed `traces/*.jsonl`, and live judging. |
| **`DEPVAC_LLM_MODE=ollama`** | None (\$0, local Ollama) | Live keyless OSV + npm + Keenable | **\$0.00** `[DERIVED]` | Real local LLM inference with zero cloud keys. |
| **`DEPVAC_LLM_MODE=mock`** | None (\$0) | Live keyless OSV + npm | **\$0.00** `[DERIVED]` | Automated CI unit tests (`npm test`) and $< 2\text{ min}$ judge smoke check. |

*(Never commit `.env` or real API keys. Only `.env.example` with blank placeholders is tracked in Git.)*