import fs from "node:fs";
import path from "node:path";
import { DEPVAC_LIMITS } from "../core/contracts.js";

const WATCHED_FILENAMES = new Set([
  "package-lock.json",
  "package.json",
  "requirements.txt",
  "pyproject.toml",
  "poetry.lock",
  "uv.lock",
  ".mcp.json",
  ".depvac-pins.json",
  "mcp.json",
  ".cursorrules",
  "CLAUDE.md",
  "AGENTS.md",
  "copilot-instructions.md",
]);

const IGNORED_PATH_SEGMENTS = [
  ".depvac-worktrees",
  ".depvac-quarantine",
  ".git",
  "node_modules",
];

export interface WorkspaceWatcherOptions {
  debounceMs?: number;
  signal?: AbortSignal;
}

export interface WorkspaceWatcherHandle {
  close: () => void;
}

function isWatchedRelativePath(relPath: string): boolean {
  const normalized = relPath.replaceAll("\\", "/");
  const segments = normalized.split("/");
  for (const ignored of IGNORED_PATH_SEGMENTS) {
    if (segments.includes(ignored)) {
      return false;
    }
  }
  const base = path.posix.basename(normalized);
  if (base.startsWith(".depvac.sqlite")) {
    return false;
  }
  return WATCHED_FILENAMES.has(base);
}

/**
 * Starts a debounced (`>= 500ms`), serialized filesystem watcher on
 * `workspaceRoot` monitoring lockfiles, MCP configs, and AI instruction files.
 */
export function startWorkspaceWatcher(
  workspaceRoot: string,
  onTrigger: (changedFiles: string[]) => Promise<void>,
  options: WorkspaceWatcherOptions = {},
): WorkspaceWatcherHandle {
  const resolvedRoot = fs.realpathSync(path.resolve(workspaceRoot));
  const debounceMs = Math.max(
    options.debounceMs ?? DEPVAC_LIMITS.WATCHER_DEBOUNCE_MS,
    50,
  );

  let closed = false;
  let timer: NodeJS.Timeout | null = null;
  const pendingFiles = new Set<string>();
  let runningPromise: Promise<void> | null = null;
  let rerunRequested = false;

  const flush = async (): Promise<void> => {
    if (closed) return;
    if (runningPromise) {
      rerunRequested = true;
      return;
    }
    const batch = Array.from(pendingFiles);
    pendingFiles.clear();
    if (batch.length === 0) return;

    runningPromise = (async () => {
      try {
        await onTrigger(batch);
      } finally {
        runningPromise = null;
        if (rerunRequested && !closed) {
          rerunRequested = false;
          if (pendingFiles.size > 0) {
            void flush();
          }
        }
      }
    })();

    await runningPromise;
  };

  const watcher = fs.watch(
    resolvedRoot,
    { recursive: true },
    (_eventType, filename) => {
      if (closed || !filename) return;
      const rel = String(filename);
      if (!isWatchedRelativePath(rel)) {
        return;
      }
      pendingFiles.add(rel.replaceAll("\\", "/"));
      if (timer) {
        clearTimeout(timer);
      }
      timer = setTimeout(() => {
        timer = null;
        void flush();
      }, debounceMs);
    },
  );

  const close = () => {
    if (closed) return;
    closed = true;
    if (timer) {
      clearTimeout(timer);
      timer = null;
    }
    watcher.close();
    if (options.signal) {
      options.signal.removeEventListener("abort", close);
    }
  };

  if (options.signal) {
    if (options.signal.aborted) {
      close();
    } else {
      options.signal.addEventListener("abort", close, { once: true });
    }
  }

  return { close };
}

