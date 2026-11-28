import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import fs from "node:fs";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import { after, describe, it } from "node:test";
import { AuditTrail } from "../src/safety/audit-trail.js";
import { EmergencyStopController } from "../src/safety/kill-switch.js";
import { LiveMonitorServer } from "../src/safety/monitor-server.js";

function isPidAlive(pid: number): boolean {
  try {
    process.kill(pid, 0);
    return true;
  } catch {
    return false;
  }
}

async function waitForPidExit(pid: number, timeoutMs = 2000): Promise<boolean> {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    if (!isPidAlive(pid)) {
      return true;
    }
    await new Promise((r) => setTimeout(r, 25));
  }
  return !isPidAlive(pid);
}

describe("4-Surface OS Process-Tree Kill Switch & Live SSE Monitor", () => {
  const tempDirs: string[] = [];

  function makeTempDir(prefix: string): string {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), prefix));
    tempDirs.push(dir);
    return dir;
  }

  after(() => {
    for (const dir of tempDirs) {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  it("terminates real child process, aborts masterAbortController, and logs KILL_SWITCH_EXECUTED with latency_ms", async () => {
    const dir = makeTempDir("depvac-ks-proc-");
    const trail = new AuditTrail({ runId: "ks-proc-1", tracesDir: dir });
    const controller = new EmergencyStopController();
    controller.attachAuditTrail(trail);

    let cleanupRan = false;
    controller.registerWorktreeCleanup(() => {
      cleanupRan = true;
    });

    const child = spawn(process.execPath, ["-e", "setInterval(() => {}, 1000)"], {
      shell: false,
      detached: process.platform !== "win32",
      stdio: "ignore",
    });
    assert.ok(child.pid && child.pid > 0);
    controller.registerChildProcess(child.pid);
    assert.equal(isPidAlive(child.pid), true);

    const res = await controller.trigger("DASHBOARD_API", {
      exitProcess: false,
    });

    assert.equal(controller.masterAbortController.signal.aborted, true);
    assert.equal(cleanupRan, true);
    assert.deepEqual(res.killedPids, [child.pid]);
    assert.equal(await waitForPidExit(child.pid), true, "Child PID still alive");

    const traceContent = fs.readFileSync(trail.filePath, "utf8");
    assert.ok(traceContent.includes("KILL_SWITCH_EXECUTED"));
    assert.ok(traceContent.includes("latency_ms"));
  });

  it("enforces Origin/Host CSRF guard on POST /api/kill and triggers kill on valid localhost request", async () => {
    const controller = new EmergencyStopController();
    const server = new LiveMonitorServer({
      port: 0,
      killSwitch: controller,
      exitOnKill: false,
    });

    const { port, url } = await server.start();
    try {
      // Cross-origin request via node:http (fetch strips forbidden Origin header)
      const evilStatus = await new Promise<number>((resolve, reject) => {
        const req = http.request(
          {
            hostname: "127.0.0.1",
            port,
            path: "/api/kill",
            method: "POST",
            headers: {
              Host: `127.0.0.1:${port}`,
              Origin: "https://evil.example",
            },
          },
          (res) => {
            res.resume();
            resolve(res.statusCode ?? 0);
          },
        );
        req.on("error", reject);
        req.end();
      });

      assert.equal(evilStatus, 403);
      assert.equal(controller.isTriggered(), false);

      // Dashboard HTML check
      const dashRes = await fetch(`${url}/`);
      assert.equal(dashRes.status, 200);
      const html = await dashRes.text();
      assert.ok(html.includes("EMERGENCY KILL SWITCH"));
      assert.ok(html.includes("KILLED_BY_OPERATOR"));
      assert.ok(html.includes("QLLM_DEGRADED_DETERMINISTIC_ONLY"));
      assert.ok(html.includes('data-filter="ALL"'));
      assert.ok(html.includes('data-filter="STATE"'));
      assert.ok(html.includes('data-filter="SCAN"'));
      assert.ok(html.includes('data-filter="POLICY"'));
      assert.ok(html.includes('data-filter="KILL"'));
      assert.ok(!html.includes("linear-gradient"));

      // Valid localhost POST /api/kill
      const killRes = await fetch(`${url}/api/kill`, { method: "POST" });
      assert.equal(killRes.status, 200);
      const body = (await killRes.json()) as {
        status: string;
        latency_ms: number;
      };
      assert.equal(body.status, "KILLED");
      assert.equal(typeof body.latency_ms, "number");
      assert.equal(controller.isTriggered(), true);
    } finally {
      await server.stop();
    }
  });

  it("triggers kill within <500ms when .depvac-kill dead-man file appears and trips autonomous circuit breakers", async () => {
    const dir = makeTempDir("depvac-ks-file-");
    const controller = new EmergencyStopController();
    controller.startKillFileWatcher(dir, 50);

    try {
      const start = performance.now();
      fs.writeFileSync(path.join(dir, ".depvac-kill"), "STOP\n", "utf8");

      while (!controller.isTriggered() && performance.now() - start < 500) {
        await new Promise((r) => setTimeout(r, 20));
      }
      const elapsed = performance.now() - start;
      assert.equal(controller.isTriggered(), true);
      assert.ok(elapsed < 500, `Kill file switch took ${elapsed}ms`);
    } finally {
      controller.stopKillFileWatcher();
    }

    const cbController = new EmergencyStopController();
    const tripped = await cbController.checkTripwires(
      {
        costUsd: 0.06,
        tokensUsed: 1000,
        llmCalls: 1,
        elapsedMs: 1000,
      },
      { exitProcess: false },
    );
    assert.equal(tripped, true);
    assert.equal(cbController.isTriggered(), true);
  });

  it("replays recent scrubbed SSE frames when a dashboard client connects late", async () => {
    const controller = new EmergencyStopController();
    const server = new LiveMonitorServer({
      port: 0,
      killSwitch: controller,
      exitOnKill: false,
    });

    const { url } = await server.start();
    try {
      server.emitEvent("STATE_UPDATE", {
        stage: "FINALIZE_CLEAN",
        tokensUsed: 120,
        costUsd: 0.0001,
        secretCheck: "sk-proj-should-redact-1234567890abcdef",
      });

      const controllerAbort = new AbortController();
      const res = await fetch(`${url}/api/events`, {
        signal: controllerAbort.signal,
      });
      assert.equal(res.status, 200);
      const reader = res.body?.getReader();
      assert.ok(reader);
      const decoder = new TextDecoder();
      let text = "";
      while (!text.includes("FINALIZE_CLEAN")) {
        const chunk = await reader.read();
        if (chunk.done) break;
        text += decoder.decode(chunk.value, { stream: true });
      }
      controllerAbort.abort();
      assert.ok(text.includes("FINALIZE_CLEAN"));
      assert.ok(text.includes("[REDACTED]"));
      assert.ok(!text.includes("sk-proj-should-redact"));
    } finally {
      await server.stop();
    }
  });
});

