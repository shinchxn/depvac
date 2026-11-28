import { execFile } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import { promisify } from "node:util";
import { DEPVAC_LIMITS } from "../core/contracts.js";
import { type AuditTrail } from "./audit-trail.js";

const execFileAsync = promisify(execFile);

export type KillSwitchSurface =
  | "DASHBOARD_API"
  | "OS_SIGNAL"
  | "KILL_FILE"
  | "CIRCUIT_BREAKER";

export interface TriggerKillOptions {
  exitProcess?: boolean;
}

export interface KillSwitchResult {
  surface: KillSwitchSurface;
  latencyMs: number;
  killedPids: number[];
}

export interface TripwireMetrics {
  costUsd: number;
  tokensUsed: number;
  llmCalls: number;
  elapsedMs: number;
}

async function killProcessTree(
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
      // Child may have already exited
    }
  } else {
    try {
      process.kill(-pid, "SIGKILL");
    } catch {
      try {
        process.kill(pid, "SIGKILL");
      } catch {
        // Child may have already exited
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
      // Container already removed or absent
    }
  }
}

/**
 * 4-Surface OS Process-Tree Kill Switch (`DASHBOARD_API`, `OS_SIGNAL`,
 * `KILL_FILE` `.depvac-kill`, and `CIRCUIT_BREAKER` tripwires).
 * Operates deterministically outside any LLM loop.
 */
export class EmergencyStopController {
  public readonly masterAbortController = new AbortController();
  private readonly childProcesses = new Map<
    number,
    { containerName?: string }
  >();
  private readonly cleanupCallbacks: Array<() => Promise<void> | void> = [];
  private auditTrail: AuditTrail | undefined;
  private monitorEmitter: ((event: string, data: unknown) => void) | undefined;
  private killFileTimer: NodeJS.Timeout | null = null;
  private sigintHandler: (() => void) | null = null;
  private sigtermHandler: (() => void) | null = null;
  private inFlightTrigger: Promise<KillSwitchResult> | null = null;
  private triggeredResult: KillSwitchResult | null = null;

  attachAuditTrail(trail: AuditTrail): void {
    this.auditTrail = trail;
  }

  attachMonitorEmitter(emitter: (event: string, data: unknown) => void): void {
    this.monitorEmitter = emitter;
  }

  registerChildProcess(pid: number, containerName?: string): void {
    if (containerName !== undefined) {
      this.childProcesses.set(pid, { containerName });
    } else {
      this.childProcesses.set(pid, {});
    }
  }

  unregisterChildProcess(pid: number): void {
    this.childProcesses.delete(pid);
  }

  getRegisteredPids(): number[] {
    return Array.from(this.childProcesses.keys());
  }

  registerWorktreeCleanup(callback: () => Promise<void> | void): void {
    this.cleanupCallbacks.push(callback);
  }

  isTriggered(): boolean {
    return (
      this.triggeredResult !== null ||
      this.inFlightTrigger !== null ||
      this.masterAbortController.signal.aborted
    );
  }

  installSignalHandlers(): void {
    if (this.sigintHandler || this.sigtermHandler) {
      return;
    }
    this.sigintHandler = () => {
      void this.trigger("OS_SIGNAL");
    };
    this.sigtermHandler = () => {
      void this.trigger("OS_SIGNAL");
    };
    process.on("SIGINT", this.sigintHandler);
    process.on("SIGTERM", this.sigtermHandler);
  }

  uninstallSignalHandlers(): void {
    if (this.sigintHandler) {
      process.off("SIGINT", this.sigintHandler);
      this.sigintHandler = null;
    }
    if (this.sigtermHandler) {
      process.off("SIGTERM", this.sigtermHandler);
      this.sigtermHandler = null;
    }
  }

  startKillFileWatcher(workspaceRoot: string, pollMs = 100): void {
    this.stopKillFileWatcher();
    const killFilePath = path.join(path.resolve(workspaceRoot), ".depvac-kill");

    this.killFileTimer = setInterval(() => {
      if (fs.existsSync(killFilePath)) {
        this.stopKillFileWatcher();
        void this.trigger("KILL_FILE", { exitProcess: false });
      }
    }, pollMs);

    this.killFileTimer.unref?.();
  }

  stopKillFileWatcher(): void {
    if (this.killFileTimer) {
      clearInterval(this.killFileTimer);
      this.killFileTimer = null;
    }
  }

  async checkTripwires(
    metrics: TripwireMetrics,
    options?: TriggerKillOptions,
  ): Promise<boolean> {
    const exceeded =
      metrics.costUsd > DEPVAC_LIMITS.MAX_COST_USD ||
      metrics.tokensUsed > DEPVAC_LIMITS.MAX_TOKENS_PER_RUN ||
      metrics.llmCalls > DEPVAC_LIMITS.MAX_QLLM_CALLS_PER_RUN ||
      metrics.elapsedMs > DEPVAC_LIMITS.RUN_TIMEOUT_MS;

    if (exceeded) {
      await this.trigger("CIRCUIT_BREAKER", options);
      return true;
    }
    return false;
  }

  async trigger(
    surface: KillSwitchSurface,
    options: TriggerKillOptions = {},
  ): Promise<KillSwitchResult> {
    if (this.triggeredResult) {
      return this.triggeredResult;
    }
    if (this.inFlightTrigger) {
      return this.inFlightTrigger;
    }

    this.inFlightTrigger = this.executeHalt(surface, options);
    const result = await this.inFlightTrigger;
    this.triggeredResult = result;
    return result;
  }

  private async executeHalt(
    surface: KillSwitchSurface,
    options: TriggerKillOptions,
  ): Promise<KillSwitchResult> {
    const startMs = performance.now();

    if (!this.masterAbortController.signal.aborted) {
      this.masterAbortController.abort("KILL_SWITCH_ENGAGED");
    }

    this.stopKillFileWatcher();
    this.uninstallSignalHandlers();

    const pidEntries = Array.from(this.childProcesses.entries());
    const killedPids: number[] = [];

    await Promise.all(
      pidEntries.map(async ([pid, meta]) => {
        killedPids.push(pid);
        await killProcessTree(pid, meta.containerName);
        this.childProcesses.delete(pid);
      }),
    );

    await Promise.allSettled(
      this.cleanupCallbacks.map((cb) => Promise.resolve(cb())),
    );

    const latencyMs = Math.round(performance.now() - startMs);
    const eventPayload = {
      surface,
      latency_ms: latencyMs,
      killed_pids: killedPids,
    };

    this.auditTrail?.append(
      "KILLED_BY_OPERATOR",
      "KILL_SWITCH_EXECUTED",
      eventPayload,
    );
    this.monitorEmitter?.("KILL_SWITCH_EXECUTED", eventPayload);

    const result: KillSwitchResult = {
      surface,
      latencyMs,
      killedPids,
    };

    if (options.exitProcess !== false) {
      process.exit(130);
    }

    return result;
  }
}

