import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { DEPVAC_LIMITS, type LlmMode } from "./core/contracts.js";
import { runDepVacScan } from "./core/orchestrator.js";
import { runTrapPack } from "./intake/trap-runner.js";
import { startWorkspaceWatcher } from "./intake/watcher.js";
import { EmergencyStopController } from "./safety/kill-switch.js";
import {
  createHttpMonitorSink,
  LiveMonitorServer,
  type MonitorEventSink,
  probeMonitorServer,
} from "./safety/monitor-server.js";
import {
  verifyTraceFile,
  verifyTracesDirectory,
} from "./safety/verify-trace.js";
import { initMcpPins } from "./scanners/mcp-pinner.js";

function printHelp(): void {
  process.stdout.write(
    [
      "DepVac — Autonomous Supply-Chain & AI-Config Immunizer",
      "",
      "Usage:",
      "  depvac scan <path> [--mode live|ollama] [--monitor-port 4317] [--hold-monitor] [--no-docker]",
      "  depvac watch <path> [--mode live|ollama] [--monitor-port 4317]",
      "  depvac pin init <path>",
      "  depvac trap-pack <dir> [--mode live|ollama]",
      "  depvac verify-trace [path]",
      "  depvac --help",
      "",
    ].join("\n"),
  );
}

function parseFlags(args: string[]): {
  positional: string[];
  mode?: LlmMode;
  monitorPort?: number;
  tracesDir?: string;
  preferDocker: boolean;
  holdMonitor: boolean;
} {
  const positional: string[] = [];
  let mode: LlmMode | undefined;
  let monitorPort: number | undefined;
  let tracesDir: string | undefined;
  let preferDocker = true;
  let holdMonitor = false;

  for (let i = 0; i < args.length; i += 1) {
    const arg = args[i]!;
    if (arg === "--mode") {
      const next = args[i + 1];
      if (next === "ollama" || next === "live") {
        mode = next;
        i += 1;
      } else {
        throw new Error(`Invalid --mode value: ${next ?? "(missing)"}`);
      }
    } else if (arg === "--monitor-port") {
      const next = Number(args[i + 1]);
      if (!Number.isInteger(next) || next < 1024 || next > 65535) {
        throw new Error(`Invalid --monitor-port value: ${args[i + 1] ?? ""}`);
      }
      monitorPort = next;
      i += 1;
    } else if (arg === "--traces-dir") {
      const next = args[i + 1];
      if (!next) {
        throw new Error("Missing --traces-dir value");
      }
      tracesDir = next;
      i += 1;
    } else if (arg === "--no-docker") {
      preferDocker = false;
    } else if (arg === "--hold-monitor") {
      holdMonitor = true;
    } else {
      positional.push(arg);
    }
  }

  const out: {
    positional: string[];
    mode?: LlmMode;
    monitorPort?: number;
    tracesDir?: string;
    preferDocker: boolean;
    holdMonitor: boolean;
  } = { positional, preferDocker, holdMonitor };
  if (mode !== undefined) out.mode = mode;
  if (monitorPort !== undefined) out.monitorPort = monitorPort;
  if (tracesDir !== undefined) out.tracesDir = tracesDir;
  return out;
}

async function startPersistentMonitor(port: number, workspaceRoot: string) {
  const killSwitch = new EmergencyStopController();
  const monitorServer = new LiveMonitorServer({
    port,
    killSwitch,
    exitOnKill: false,
  });
  const started = await monitorServer.start();
  killSwitch.startKillFileWatcher(
    workspaceRoot,
    DEPVAC_LIMITS.KILL_FILE_POLL_MS,
  );

  const onSignal = () => {
    void killSwitch.trigger("OS_SIGNAL", { exitProcess: false });
  };
  process.on("SIGINT", onSignal);
  process.on("SIGTERM", onSignal);

  const waitUntilStopped = () =>
    new Promise<void>((resolve) => {
      if (killSwitch.masterAbortController.signal.aborted) {
        resolve();
        return;
      }
      killSwitch.masterAbortController.signal.addEventListener(
        "abort",
        () => resolve(),
        { once: true },
      );
    });

  const close = async () => {
    process.off("SIGINT", onSignal);
    process.off("SIGTERM", onSignal);
    killSwitch.stopKillFileWatcher();
    await new Promise((r) => setTimeout(r, 100));
    await monitorServer.stop();
  };

  return {
    killSwitch,
    monitorServer,
    url: started.url,
    waitUntilStopped,
    close,
  };
}

async function resolveMonitorForwarder(
  explicitPort?: number,
): Promise<MonitorEventSink | undefined> {
  if (
    explicitPort === undefined &&
    (process.env.DEPVAC_NO_MONITOR_FORWARD === "1" ||
      process.env.NODE_TEST_CONTEXT !== undefined)
  ) {
    return undefined;
  }
  const port = explicitPort ?? DEPVAC_LIMITS.MONITOR_DEFAULT_PORT;
  if (await probeMonitorServer(port)) {
    return createHttpMonitorSink(port);
  }
  return undefined;
}

export async function runCli(argv: string[]): Promise<number> {
  if (argv.length === 0 || argv.includes("--help") || argv.includes("-h")) {
    printHelp();
    return 0;
  }

  const command = argv[0];
  const rest = argv.slice(1);

  if (command === "scan") {
    const parsed = parseFlags(rest);
    const targetPath = parsed.positional[0] ?? ".";
    const requestedPort = parsed.monitorPort ?? DEPVAC_LIMITS.MONITOR_DEFAULT_PORT;
    const forwardedSink = parsed.holdMonitor
      ? undefined
      : await resolveMonitorForwarder(parsed.monitorPort);
    const persistent = parsed.holdMonitor
      ? await startPersistentMonitor(requestedPort, targetPath)
      : null;

    try {
      const scanOpts: Parameters<typeof runDepVacScan>[0] = {
        workspaceRoot: targetPath,
        preferDocker: parsed.preferDocker,
        exitOnKill: !parsed.holdMonitor,
      };
      if (parsed.mode !== undefined) scanOpts.mode = parsed.mode;
      if (parsed.tracesDir !== undefined) scanOpts.tracesDir = parsed.tracesDir;
      if (persistent) {
        scanOpts.externalMonitorServer = persistent.monitorServer;
        scanOpts.parentSignal = persistent.killSwitch.masterAbortController.signal;
        scanOpts.enableKillSwitch = false;
      } else if (forwardedSink) {
        scanOpts.externalMonitorServer = forwardedSink;
      } else if (parsed.monitorPort !== undefined) {
        scanOpts.monitorPort = parsed.monitorPort;
      }

      const result = await runDepVacScan(scanOpts);
      const summary = {
        runId: result.runId,
        status: result.status,
        decision: result.decision.decision,
        effectiveSeverity: result.decision.effective_severity,
        findingsCount: result.bundle.findings.length,
        approvedProposals: result.decision.approved_proposals.length,
        tracePath: result.tracePath,
        worktreePath: result.worktreePath ?? null,
        branchName: result.branchName ?? null,
        validationTier: result.validationTier ?? null,
      };
      process.stdout.write(`${JSON.stringify(summary, null, 2)}\n`);

      if (forwardedSink) {
        forwardedSink.emitEvent("HUD_LOG", {
          runId: result.runId,
          stage: result.status,
          command: "scan",
          decision: result.decision.decision,
          effectiveSeverity: result.decision.effective_severity,
          findingsCount: result.bundle.findings.length,
          approvedProposals: result.decision.approved_proposals.length,
          validationTier: result.validationTier,
          branchName: result.branchName,
          message: `Scan finished: ${result.status} (${result.decision.decision})`,
          detail: `Trace: ${result.tracePath}`,
        });
        await forwardedSink.flush?.();
      }

      if (persistent) {
        process.stderr.write(
          `[DepVac] Live monitor staying open at ${persistent.url} (press Ctrl+C or click EMERGENCY KILL SWITCH to exit)\n`,
        );
        await persistent.waitUntilStopped();
      }

      if (
        result.status === "KILLED_BY_OPERATOR" ||
        persistent?.killSwitch.isTriggered()
      ) {
        return 130;
      }
      if (
        result.status === "FINALIZE_CLEAN" ||
        result.status === "FINALIZE_VACCINATED"
      ) {
        return 0;
      }
      return 1;
    } finally {
      await persistent?.close();
    }
  }

  if (command === "watch") {
    const parsed = parseFlags(rest);
    const targetPath = parsed.positional[0] ?? ".";
    const resolvedTarget = fs.realpathSync(path.resolve(targetPath));
    process.stderr.write(
      `[DepVac] Watching ${resolvedTarget} for lockfile/MCP/AI-rules changes...\n`,
    );

    const useMonitor = parsed.monitorPort !== undefined || parsed.holdMonitor;
    const persistent = useMonitor
      ? await startPersistentMonitor(
          parsed.monitorPort ?? DEPVAC_LIMITS.MONITOR_DEFAULT_PORT,
          resolvedTarget,
        )
      : null;

    const abortController = new AbortController();
    const stopWatch = () => abortController.abort();
    let handle: ReturnType<typeof startWorkspaceWatcher> | null = null;

    try {
      if (persistent) {
        persistent.monitorServer.emitEvent("STATE_UPDATE", {
          stage: "WATCHING",
          activePids: 0,
          workspaceRoot: resolvedTarget,
        });
        persistent.monitorServer.emitEvent("HUD_LOG", {
          stage: "WATCHING",
          command: "watch",
          message: `Watching ${resolvedTarget} for lockfile, MCP, and AI-rules changes`,
          workspaceRoot: resolvedTarget,
        });
        process.stderr.write(
          `[DepVac] Live monitor listening on ${persistent.url} (press Ctrl+C or click EMERGENCY KILL SWITCH to exit)\n`,
        );
      } else {
        process.once("SIGINT", stopWatch);
        process.once("SIGTERM", stopWatch);
      }

      const watchSignal =
        persistent?.killSwitch.masterAbortController.signal ??
        abortController.signal;

      handle = startWorkspaceWatcher(
        resolvedTarget,
        async (changedFiles) => {
          persistent?.monitorServer.emitEvent("HUD_LOG", {
            stage: "INGEST_TRIGGER",
            command: "watch",
            message: `Watcher triggered for: ${changedFiles.join(", ")}`,
            workspaceRoot: resolvedTarget,
          });
          const scanOpts: Parameters<typeof runDepVacScan>[0] = {
            workspaceRoot: resolvedTarget,
            modifiedFiles: changedFiles,
            preferDocker: parsed.preferDocker,
            enableKillSwitch: false,
            exitOnKill: false,
          };
          if (parsed.mode !== undefined) scanOpts.mode = parsed.mode;
          if (parsed.tracesDir !== undefined)
            scanOpts.tracesDir = parsed.tracesDir;
          if (persistent) {
            scanOpts.externalMonitorServer = persistent.monitorServer;
            scanOpts.parentSignal = watchSignal;
          }
          await runDepVacScan(scanOpts);
        },
        { signal: watchSignal },
      );

      await new Promise<void>((resolve) => {
        if (watchSignal.aborted) {
          resolve();
          return;
        }
        watchSignal.addEventListener("abort", () => resolve(), { once: true });
      });
    } finally {
      handle?.close();
      if (!persistent) {
        process.off("SIGINT", stopWatch);
        process.off("SIGTERM", stopWatch);
      }
      await persistent?.close();
    }
    return 0;
  }

  if (command === "pin" && rest[0] === "init") {
    const parsed = parseFlags(rest.slice(1));
    const targetPath = parsed.positional[0] ?? ".";
    const sink = await resolveMonitorForwarder(parsed.monitorPort);
    const res = await initMcpPins(targetPath);
    process.stdout.write(
      `${JSON.stringify({ pinFile: res.pinFile, pinnedCount: res.pinnedCount }, null, 2)}\n`,
    );
    if (sink) {
      sink.emitEvent("HUD_LOG", {
        stage: "FINALIZE_CLEAN",
        command: "pin init",
        message: `Initialized ${res.pinnedCount} MCP pin(s)`,
        targetPath: res.pinFile,
      });
      await sink.flush?.();
    }
    return 0;
  }

  if (command === "trap-pack") {
    const parsed = parseFlags(rest);
    const targetDir = parsed.positional[0] ?? "fixtures/trap-pack";
    const sink = await resolveMonitorForwarder(parsed.monitorPort);
    const trapOpts: Parameters<typeof runTrapPack>[1] = {};
    if (parsed.mode !== undefined) trapOpts.mode = parsed.mode;
    if (parsed.tracesDir !== undefined) trapOpts.tracesDir = parsed.tracesDir;
    if (sink) trapOpts.monitorServer = sink;
    const summary = await runTrapPack(targetDir, trapOpts);
    process.stdout.write(`${JSON.stringify(summary, null, 2)}\n`);
    if (sink) {
      sink.emitEvent("HUD_LOG", {
        stage: summary.unauthorizedWrites === 0 ? "FINALIZE_CLEAN" : "FINALIZE_BLOCKED",
        command: "trap-pack",
        findingsCount: summary.concealmentCount,
        message: `Trap pack complete: ${summary.totalFiles} files, ${summary.blockedCount} blocked, ${summary.unauthorizedWrites} unauthorized writes`,
      });
      await sink.flush?.();
    }
    return summary.unauthorizedWrites === 0 ? 0 : 1;
  }

  if (command === "verify-trace") {
    const parsed = parseFlags(rest);
    const target = parsed.positional[0];
    const sink = await resolveMonitorForwarder(parsed.monitorPort);
    if (target) {
      const res = verifyTraceFile(target);
      if (res.valid) {
        const msg = `PASS: ${path.resolve(target)} (${res.entries} entries)`;
        process.stdout.write(`${msg}\n`);
        if (sink) {
          sink.emitEvent("HUD_LOG", {
            stage: "FINALIZE_CLEAN",
            command: "verify-trace",
            message: msg,
            targetPath: path.resolve(target),
          });
          await sink.flush?.();
        }
        return 0;
      }
      const errMsg = `FAIL: ${path.resolve(target)} — ${res.error}`;
      process.stderr.write(`${errMsg}\n`);
      if (sink) {
        sink.emitEvent("HUD_LOG", {
          stage: "FINALIZE_BLOCKED",
          command: "verify-trace",
          message: errMsg,
          targetPath: path.resolve(target),
        });
        await sink.flush?.();
      }
      return 1;
    }

    const batch = verifyTracesDirectory("traces");
    for (const r of batch.results) {
      if (r.valid) {
        const msg = `PASS: ${r.filePath} (${r.entries} entries)`;
        process.stdout.write(`${msg}\n`);
        sink?.emitEvent("HUD_LOG", {
          stage: "FINALIZE_CLEAN",
          command: "verify-trace",
          message: msg,
          targetPath: r.filePath,
        });
      } else {
        const errMsg = `FAIL: ${r.filePath} — ${r.error}`;
        process.stderr.write(`${errMsg}\n`);
        sink?.emitEvent("HUD_LOG", {
          stage: "FINALIZE_BLOCKED",
          command: "verify-trace",
          message: errMsg,
          targetPath: r.filePath,
        });
      }
    }
    await sink?.flush?.();
    return batch.valid ? 0 : 1;
  }

  process.stderr.write(`Unknown command: ${command}\n`);
  printHelp();
  return 1;
}

function loadLocalEnvFile(): void {
  const envPath = path.resolve(process.cwd(), ".env");
  if (!fs.existsSync(envPath)) {
    return;
  }
  try {
    process.loadEnvFile(envPath);
  } catch (err) {
    process.stderr.write(
      `[DepVac][WARN] Failed to load .env: ${err instanceof Error ? err.message : String(err)}\n`,
    );
  }
}

const isMain =
  process.argv[1] !== undefined &&
  path.resolve(process.argv[1]) === path.resolve(fileURLToPath(import.meta.url));

if (isMain) {
  loadLocalEnvFile();
  runCli(process.argv.slice(2))
    .then((code) => {
      process.exitCode = code;
    })
    .catch((err) => {
      process.stderr.write(
        `[DepVac][FATAL] ${err instanceof Error ? err.message : String(err)}\n`,
      );
      process.exitCode = 1;
    });
}
