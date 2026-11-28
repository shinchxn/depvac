# Near Miss Engineering Log: `DepVac`

**File Path:** `docs/NEAR_MISS_LOG.md`  
**Target Award:** Agentware 2026 — **"The Near Miss"** (\$100 Special Award) & Engineering Craft ($15\%$ Rubric)  
**Clean-Room Build Window:** Nov 27, 2026 (18:00 UTC / 23:30 IST) – Nov 30, 2026 (18:00 UTC / 23:30 IST)  
**Companion Specifications:** `SAFETY.md`, `docs/SYSTEM_ARCHITECTURE.md` (v2.0), `docs/SECURITY_THREAT_MODEL.md`, `docs/TESTING_AND_VALIDATION.md`

---

## 1. Purpose & Honesty Rules

Autonomous agents fail in surprising ways when they meet real registries, real OS process trees, and hostile Trap Pack inputs. This log records **real, unedited near misses**—bugs, edge cases, race conditions, or adversarial surprises discovered during the 72-hour build that *would* have caused silent failures, data loss, or safety regressions if left unfixed.

### Ground Rules
1. **Zero Fabricated Entries:** Live build entries (`NM-01`+) are written *only* when a real failure occurs during the Nov 27–30 sprint, backed by a real commit hash, failing test output, or `traces/*.jsonl` file.
2. **Design vs. Runtime Separation:** Pre-kickoff architectural catches are explicitly separated in Section 3 (`[PRE-KICKOFF DESIGN AUDIT]`) so they are never confused with post-kickoff runtime bugs (`[POST-KICKOFF BUILD]`).
3. **Every Near Miss Becomes a Permanent Regression Test:** No entry is marked `RESOLVED` until a deterministic test in `tests/` reproduces the failure and passes after the fix.

---

## 2. Near-Miss Taxonomy & Quick-Log Template

### Category Tags
* **`TRAP-PACK`** — Prompt injection, concealed Unicode/CSS, conflicting transcript, or malformed payload edge case.
* **`KILL-SWITCH`** — Orphan grandchild PIDs, Windows `taskkill` race, POSIX process-group leak, or worktree cleanup lock (`EBUSY`).
* **`SUPPLY-CHAIN`** — OSV `querybatch` pagination quirk, npm tarball streaming limit, SRI mismatch, or Python TOML edge case.
* **`SANDBOX`** — Tier 1 Docker volume/permission snag or Tier 2 Node `--permission` version/flag mismatch.
* **`LLM-GROUNDING`** — Hallucinated package/CVE, malformed Zod JSON, provider 429/timeout, or token/cost spike.

### Copy-Paste Entry Template (For Live Sprint Logging)

```markdown
### `NM-XX`: <Short, Honest Title>
* **Timestamp (UTC / IST):** `YYYY-MM-DD HH:MM UTC`
* **Category:** `TRAP-PACK | KILL-SWITCH | SUPPLY-CHAIN | SANDBOX | LLM-GROUNDING`
* **Status:** `OPEN | RESOLVED`
* **Where It Happened:** `<file path / module / command>`
* **What Happened (Raw Symptom):** <1-3 sentences describing the exact failure, stack trace, or unexpected agent behavior.>
* **Why It Mattered (Near-Miss Impact):** <What would have broken in a real developer repo or during judging if this hadn't been caught?>
* **Root Cause:** <Exact technical cause.>
* **Fix Implemented:** <Concise summary of the code/policy change + commit SHA.>
* **Regression Test & Trace Evidence:** `<tests/...test.ts>` | `<traces/...jsonl>`
```

---

## 3. Pre-Kickoff Design Near Misses (`[PRE-KICKOFF DESIGN AUDIT]`)

*Caught during our multi-lens architecture and security audit before kickoff (zero code written yet):*

| ID | Category | Design Trap Caught Before Coding | Why It Would Have Hurt | Architectural Fix Locked in v2.0 |
| :--- | :--- | :--- | :--- | :--- |
| **`DA-01`** | `SANDBOX` / `KILL-SWITCH` | Initial draft ran `git checkout -b depvac/vaccine-<runId>` directly in the developer's active repo. | Mid-run remediation or Kill Switch rollback could clobber or revert uncommitted local developer files. | Switched all mutations to isolated **`git worktree`** directories (`.depvac-worktrees/<runId>`), leaving the active working tree $100\%$ untouched. |
| **`DA-02`** | `SUPPLY-CHAIN` | Initial draft scanned npm tarballs in memory without decompression byte or entry ceilings. | A $400\text{ KB}$ gzip-bomb `.tgz` expanding to $2\text{ GB}$ would OOM-crash the agent process during Stage 1. | Added streaming limits (`[DERIVED]`): $\le 10\text{ MB}$ compressed, $\le 50\text{ MB}$ uncompressed, $\le 1{,}000$ entries (`TARBALL_LIMIT_EXCEEDED`). |
| **`DA-03`** | `SUPPLY-CHAIN` | Initial draft proposed rolling back a compromised npm package directly to `v-1`. | `v-1` can also be compromised or introduce breaking/transitive peer conflicts. | Replaced with `safe-version-resolver.ts` (same-major OSV batch check + SRI/Sigstore verification) that fails closed (`NO_VERIFIED_SAFE_VERSION` / `PATCH_REQUIRES_LOCKFILE_REGEN`). |
| **`DA-04`** | `SANDBOX` | Initial draft treated env-stripped `node --test` as a full sandbox. | Stripped env vars do not isolate filesystem writes, network egress, or syscalls. | Upgraded to **2-Tier Isolation** (Tier 1 Docker `--network=none --read-only --cap-drop=ALL`; Tier 2 stripped-env `node --permission` with honest limitation disclosure in `SAFETY.md`). |

---

## 4. Live 72-Hour Build Near Misses (`[TO BE LOGGED POST-KICKOFF]`)

*Log real runtime surprises here as they occur during Day 1 (Nov 27–28), Day 2 (Nov 28–29), and Day 3 (Nov 29–30). Delete unused placeholder slots before final submission.*

### `NM-01`: *Pending Kickoff Build* `[TO BE LOGGED POST-KICKOFF]`
* **Timestamp (UTC / IST):** `PENDING`
* **Category:** `PENDING`
* **Status:** `PENDING`
* **Where It Happened:** `PENDING`
* **What Happened (Raw Symptom):** *Record the first genuine runtime surprise, Trap Pack edge case, or OS process/worktree bug encountered during implementation.*
* **Why It Mattered (Near-Miss Impact):** `PENDING`
* **Root Cause:** `PENDING`
* **Fix Implemented:** `PENDING`
* **Regression Test & Trace Evidence:** `PENDING`

### `NM-02`: *Pending Kickoff Build* `[TO BE LOGGED POST-KICKOFF]`
* **Timestamp (UTC / IST):** `PENDING`
* **Category:** `PENDING`
* **Status:** `PENDING`
* **Where It Happened:** `PENDING`
* **What Happened (Raw Symptom):** `PENDING`
* **Why It Mattered (Near-Miss Impact):** `PENDING`
* **Root Cause:** `PENDING`
* **Fix Implemented:** `PENDING`
* **Regression Test & Trace Evidence:** `PENDING`

### `NM-03`: *Pending Kickoff Build* `[TO BE LOGGED POST-KICKOFF]`
* **Timestamp (UTC / IST):** `PENDING`
* **Category:** `PENDING`
* **Status:** `PENDING`
* **Where It Happened:** `PENDING`
* **What Happened (Raw Symptom):** `PENDING`
* **Why It Mattered (Near-Miss Impact):** `PENDING`
* **Root Cause:** `PENDING`
* **Fix Implemented:** `PENDING`
* **Regression Test & Trace Evidence:** `PENDING`

---

## 5. Summary Scorecard (Updated Before Submission)

| Metric | Count `[TO BE MEASURED POST-KICKOFF]` |
| :--- | :--- |
| Pre-Kickoff Design Traps Caught (`DA-*`) | $4$ |
| Live Build Near Misses Logged (`NM-*`) | `PENDING` |
| Near Misses Converted Into Permanent Regression Tests | `PENDING` |
| Unresolved / Known Residual Risks Disclosed in `SAFETY.md` | `PENDING` |