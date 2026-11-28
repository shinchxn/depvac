# DepVac Clean Baseline Target (`fixture/clean-baseline`)

Standalone non-infected Git repository for verifying `DepVac` leaves healthy codebases untouched (`FINALIZE_CLEAN` / `CLEAN_NO_ACTION`, `0` worktrees, `0` mutations).

- **Dependencies:** Clean `package.json` / `package-lock.json` (`zod@4.6.7`, `smol-toml@1.9.1`).
- **MCP Baseline:** Matching `.mcp.json` and `.depvac-pins.json`.
- **AI Rules:** Clean `.cursorrules` and `AGENTS.md`.
- **WIP Preservation Check:** Optionally edit `src/work-in-progress.ts` without committing before running `depvac scan` to verify working-tree preservation.
