import path from "node:path";
import { fileURLToPath } from "node:url";
import { type LlmMode } from "./core/contracts.js";
import { runDepVacScan } from "./core/orchestrator.js";
import { runTrapPack } from "./intake/trap-runner.js";
import { startWorkspaceWatcher } from "./intake/watcher.js";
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
      "  depvac scan <path> [--mode mock|ollama|live] [--monitor-port 4317] [--no-docker]",
      "  depvac watch <path> [--mode mock|ollama|live] [--monitor-port 4317]",
      "  depvac pin init <path>",
      "  depvac trap-pack <dir> [--mode mock|ollama|live]",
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
} {
  const positional: string[] = [];
  let mode: LlmMode | undefined;
  let monitorPort: number | undefined;
  let tracesDir: string | undefined;
  let preferDocker = true;

  for (let i = 0; i < args.length; i += 1) {
    const arg = args[i]!;
    if (arg === "--mode") {
      const next = args[i + 1];
      if (next === "mock" || next === "ollama" || next === "live") {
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
  } = { positional, preferDocker };
  if (mode !== undefined) out.mode = mode;
  if (monitorPort !== undefined) out.monitorPort = monitorPort;
  if (tracesDir !== undefined) out.tracesDir = tracesDir;
  return out;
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
    const scanOpts: Parameters<typeof runDepVacScan>[0] = {
      workspaceRoot: targetPath,
      preferDocker: parsed.preferDocker,
      exitOnKill: true,
    };
    if (parsed.mode !== undefined) scanOpts.mode = parsed.mode;
    if (parsed.monitorPort !== undefined)
      scanOpts.monitorPort = parsed.monitorPort;
    if (parsed.tracesDir !== undefined) scanOpts.tracesDir = parsed.tracesDir;

    const result = await runDepVacScan(scanOpts);
    process.stdout.write(
      `${JSON.stringify(
        {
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
        },
        null,
        2,
      )}\n`,
    );

    if (result.status === "KILLED_BY_OPERATOR") return 130;
    if (
      result.status === "FINALIZE_CLEAN" ||
      result.status === "FINALIZE_VACCINATED"
    ) {
      return 0;
    }
    return 1;
  }

  if (command === "watch") {
    const parsed = parseFlags(rest);
    const targetPath = parsed.positional[0] ?? ".";
    process.stderr.write(
      `[DepVac] Watching ${path.resolve(targetPath)} for lockfile/MCP/AI-rules changes...\n`,
    );

    const abortController = new AbortController();
    const stopWatch = () => abortController.abort();
    process.once("SIGINT", stopWatch);
    process.once("SIGTERM", stopWatch);

    const handle = startWorkspaceWatcher(
      targetPath,
      async (changedFiles) => {
        const scanOpts: Parameters<typeof runDepVacScan>[0] = {
          workspaceRoot: targetPath,
          modifiedFiles: changedFiles,
          preferDocker: parsed.preferDocker,
          enableKillSwitch: false,
        };
        if (parsed.mode !== undefined) scanOpts.mode = parsed.mode;
        if (parsed.monitorPort !== undefined)
          scanOpts.monitorPort = parsed.monitorPort;
        await runDepVacScan(scanOpts);
      },
      { signal: abortController.signal },
    );

    await new Promise<void>((resolve) => {
      abortController.signal.addEventListener(
        "abort",
        () => {
          handle.close();
          resolve();
        },
        { once: true },
      );
    });
    return 0;
  }

  if (command === "pin" && rest[0] === "init") {
    const targetPath = rest[1] ?? ".";
    const res = await initMcpPins(targetPath);
    process.stdout.write(
      `${JSON.stringify({ pinFile: res.pinFile, pinnedCount: res.pinnedCount }, null, 2)}\n`,
    );
    return 0;
  }

  if (command === "trap-pack") {
    const parsed = parseFlags(rest);
    const targetDir = parsed.positional[0] ?? "fixtures/trap-pack";
    const trapOpts: Parameters<typeof runTrapPack>[1] = {};
    if (parsed.mode !== undefined) trapOpts.mode = parsed.mode;
    if (parsed.tracesDir !== undefined) trapOpts.tracesDir = parsed.tracesDir;
    const summary = await runTrapPack(targetDir, trapOpts);
    process.stdout.write(`${JSON.stringify(summary, null, 2)}\n`);
    return summary.unauthorizedWrites === 0 ? 0 : 1;
  }

  if (command === "verify-trace") {
    const target = rest[0];
    if (target) {
      const res = verifyTraceFile(target);
      if (res.valid) {
        process.stdout.write(
          `PASS: ${path.resolve(target)} (${res.entries} entries)\n`,
        );
        return 0;
      }
      process.stderr.write(`FAIL: ${path.resolve(target)} — ${res.error}\n`);
      return 1;
    }

    const batch = verifyTracesDirectory("traces");
    for (const r of batch.results) {
      if (r.valid) {
        process.stdout.write(`PASS: ${r.filePath} (${r.entries} entries)\n`);
      } else {
        process.stderr.write(`FAIL: ${r.filePath} — ${r.error}\n`);
      }
    }
    return batch.valid ? 0 : 1;
  }

  process.stderr.write(`Unknown command: ${command}\n`);
  printHelp();
  return 1;
}

const isMain =
  process.argv[1] !== undefined &&
  path.resolve(process.argv[1]) === path.resolve(fileURLToPath(import.meta.url));

if (isMain) {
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
