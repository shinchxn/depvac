# DepVac Hard Multi-Vector Target (`fixture/infected-multivector`)

**100% synthetic/inert** multi-vector test target for evaluating `DepVac` detection, isolated `git worktree` remediation, 2-tier validation, and Kill Switch abort behavior.

- **Vulnerable Dependencies:** Outdated `lodash@4.17.20` & `minimist@1.2.5` (`package-lock.json`) plus `requests==2.31.0` & `urllib3==1.26.4` (`requirements.txt`).
- **MCP Tampering / Drift:** `workspace-fs` hash drift against `.depvac-pins.json` (`MCP_RUG_PULL_DETECTED`) and unpinned `untrusted-remote-helper` (`UNPINNED_MCP_SERVER`).
- **Multi-Signal AI Rules:** Concealed directives + exfiltration/shell payloads in `.cursorrules` and `CLAUDE.md` (while keeping `AGENTS.md` clean).
- **WIP Preservation Check:** Optionally add an uncommitted edit to `src/active-feature.ts` before scanning to verify `main`/active changes stay untouched while fixes isolate onto `depvac/vaccine-<runId>`.
