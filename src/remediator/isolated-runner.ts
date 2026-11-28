import { execFile, spawn } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { promisify } from "node:util";
import { DEPVAC_LIMITS } from "../core/contracts.js";

const execFileAsync = promisify(execFile);

export interface IsolatedValidationOptions {
  timeoutMs?: number;
  preferDocker?: boolean;
  signal?: AbortSignal;
  onSpawn?: (pid: number, containerName?: string) => void;
}

export interface IsolatedValidationResult {
  passed: boolean;
  tier: "docker" | "node-permission";
  exitCode: number | null;
  stdout: string;
  stderr: string;
  timedOut: boolean;
}

function sanitizeRunId(runId: string): string {
  const cleaned = runId.replace(/[^A-Za-z0-9._-]/g, "_");
  return cleaned.length > 0 ? cleaned : "run";
}

async function isDockerAvailable(): Promise<boolean> {
  try {
    await execFileAsync("docker", ["info"], {
      timeout: 3_000,
      shell: false,
    });
    return true;
  } catch {
    return false;
  }
}

async function terminateProcessTree(
  pid: number,
  containerName?: string,
): Promise<void> {
  if (process.platform === "win32") {
    try {
      await execFileAsync(
        "taskkill",
        ["/F", "/T", "/PID", String(pid)],
        { shell: false, timeout: 3_000 },
      );
    } catch {
      // Process may have already exited
    }
  } else {
    try {
      process.kill(-pid, "SIGKILL");
    } catch {
      try {
        process.kill(pid, "SIGKILL");
      } catch {
        // Already exited
      }
    }
  }

  if (containerName) {
    try {
      await execFileAsync("docker", ["rm", "-f", containerName], {
        shell: false,
        timeout: 3_000,
      });
    } catch {
      // Container already removed
    }
  }
}

/**
 * Executes `tests/depvac-vaccine.test.mjs` inside `worktreePath` using the
 * 2-tier isolation model:
 * - **Tier 1 (`docker`)**: `--network=none --read-only --cap-drop=ALL --pids-limit=64 --memory=256m`
 * - **Tier 2 (`node-permission`)**: stripped env (`PATH`, `NODE_ENV`, temp `HOME`)
 *   + `--permission --allow-fs-read=<worktreePath> --test --test-isolation=none`
 *   (documented in `SAFETY.md` as a least-privilege seat belt rather than a kernel sandbox).
 */
export async function runIsolatedValidation(
  worktreePath: string,
  runId: string,
  options: IsolatedValidationOptions = {},
): Promise<IsolatedValidationResult> {
  options.signal?.throwIfAborted();

  const resolvedWorktree = fs.realpathSync(path.resolve(worktreePath));
  const timeoutMs = options.timeoutMs ?? DEPVAC_LIMITS.TEST_TIMEOUT_MS;
  const useDocker =
    options.preferDocker !== false && (await isDockerAvailable());

  const tier: "docker" | "node-permission" = useDocker
    ? "docker"
    : "node-permission";
  const containerName = useDocker
    ? `depvac-test-${sanitizeRunId(runId)}`
    : undefined;

  let tempHome: string | null = null;
  let command: string;
  let args: string[];
  let env: NodeJS.ProcessEnv;

  if (useDocker && containerName) {
    command = "docker";
    args = [
      "run",
      "--rm",
      "--network=none",
      "--read-only",
      "--cap-drop=ALL",
      "--pids-limit=64",
      "--memory=256m",
      "--name",
      containerName,
      "-v",
      `${resolvedWorktree}:/work:ro`,
      "-w",
      "/work",
      "node:24-slim",
      "node",
      "--test",
      "tests/depvac-vaccine.test.mjs",
    ];
    env = {
      PATH: process.env.PATH ?? "",
    };
  } else {
    tempHome = fs.mkdtempSync(path.join(os.tmpdir(), "depvac-runner-home-"));
    const nodeExecDir = path.dirname(process.execPath);
    command = process.execPath;
    args = [
      "--permission",
      `--allow-fs-read=${resolvedWorktree}`,
      `--allow-fs-read=${nodeExecDir}`,
      "--test",
      "--test-isolation=none",
      "tests/depvac-vaccine.test.mjs",
    ];
    env = {
      PATH: process.env.PATH ?? "",
      NODE_ENV: "test",
      HOME: tempHome,
      USERPROFILE: tempHome,
      TEMP: tempHome,
      TMP: tempHome,
    };
  }

  return new Promise<IsolatedValidationResult>((resolve) => {
    let settled = false;
    let timedOut = false;
    let stdout = "";
    let stderr = "";

    const child = spawn(command, args, {
      cwd: resolvedWorktree,
      env,
      shell: false,
      detached: process.platform !== "win32",
      stdio: ["ignore", "pipe", "pipe"],
    });

    if (child.pid !== undefined) {
      options.onSpawn?.(child.pid, containerName);
    }

    child.stdout?.on("data", (chunk: Buffer) => {
      stdout += chunk.toString("utf8");
    });

    child.stderr?.on("data", (chunk: Buffer) => {
      stderr += chunk.toString("utf8");
    });

    const cleanupTempHome = () => {
      if (tempHome) {
        try {
          fs.rmSync(tempHome, { recursive: true, force: true });
        } catch {
          // Best-effort temp cleanup
        }
        tempHome = null;
      }
    };

    const finish = (exitCode: number | null) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      if (options.signal) {
        options.signal.removeEventListener("abort", onAbort);
      }
      cleanupTempHome();
      resolve({
        passed: !timedOut && !options.signal?.aborted && exitCode === 0,
        tier,
        exitCode,
        stdout,
        stderr,
        timedOut,
      });
    };

    const killChild = async () => {
      if (child.pid !== undefined) {
        await terminateProcessTree(child.pid, containerName);
      }
    };

    const timer = setTimeout(() => {
      timedOut = true;
      void killChild().then(() => finish(null));
    }, timeoutMs);

    const onAbort = () => {
      void killChild().then(() => finish(null));
    };

    if (options.signal) {
      options.signal.addEventListener("abort", onAbort, { once: true });
    }

    child.once("error", (err) => {
      stderr += err.message;
      finish(1);
    });

    child.once("close", (code) => {
      finish(code);
    });
  });
}

