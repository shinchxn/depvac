import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import fs from "node:fs";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import { after, describe, it } from "node:test";
import vm from "node:vm";
import { AuditTrail } from "../src/safety/audit-trail.js";
import { EmergencyStopController } from "../src/safety/kill-switch.js";
import {
  createHttpMonitorSink,
  LiveMonitorServer,
  probeMonitorServer,
} from "../src/safety/monitor-server.js";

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
      assert.ok(html.includes("EMERGENCY KILL"));
      assert.ok(html.includes("SSE: LIVE"));
      assert.ok(html.includes("System Online"));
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

  it("resets dashboard kill switch, banners, SSE pill, and sidebar status on SSE reconnect or new scan run", async () => {
    const controller = new EmergencyStopController();
    const server = new LiveMonitorServer({
      port: 0,
      killSwitch: controller,
      exitOnKill: false,
    });
    const { url } = await server.start();

    try {
      const dashRes = await fetch(`${url}/`);
      assert.equal(dashRes.status, 200);
      const html = await dashRes.text();
      const scriptMatch = html.match(/<script>([\s\S]*?)<\/script>/);
      assert.ok(scriptMatch?.[1], "Expected inline dashboard <script>");

      const makeClassList = (initial = "") => {
        const set = new Set(initial.split(/\s+/).filter(Boolean));
        return {
          add: (...cls: string[]) => cls.forEach((c) => set.add(c)),
          remove: (...cls: string[]) => cls.forEach((c) => set.delete(c)),
          toggle: (c: string, force?: boolean) => {
            if (force === true) set.add(c);
            else if (force === false) set.delete(c);
            else if (set.has(c)) set.delete(c);
            else set.add(c);
          },
          contains: (c: string) => set.has(c),
        };
      };

      const makeNode = (id = "", initialClass = ""): any => {
        const attrs = new Map<string, string>();
        let cls = initialClass;
        const classList = makeClassList(initialClass);
        const node: any = {
          id,
          disabled: false,
          value: "",
          textContent: "",
          scrollTop: 0,
          scrollHeight: 0,
          style: {},
          children: [],
          classList,
          get className() {
            return cls;
          },
          set className(next: string) {
            cls = next;
            const fresh = makeClassList(next);
            node.classList.add = fresh.add;
            node.classList.remove = fresh.remove;
            node.classList.toggle = fresh.toggle;
            node.classList.contains = fresh.contains;
          },
          addEventListener: () => {},
          querySelectorAll: () => [],
          appendChild: (c: any) => node.children.push(c),
          replaceChildren: () => {
            node.children.length = 0;
          },
          setAttribute: (k: string, v: string) => attrs.set(k, v),
          getAttribute: (k: string) => attrs.get(k) ?? null,
          removeAttribute: (k: string) => attrs.delete(k),
        };
        return node;
      };

      const elements = new Map<string, any>([
        ["killBtn", makeNode("killBtn", "kill-btn")],
        ["killBtnText", (() => { const n = makeNode("killBtnText"); n.textContent = "EMERGENCY KILL"; return n; })()],
        ["killedBanner", makeNode("killedBanner", "banner banner-killed")],
        ["degradedBanner", makeNode("degradedBanner", "banner banner-degraded")],
        ["connPill", makeNode("connPill", "pill pill-neutral mono")],
        ["connText", (() => { const n = makeNode("connText"); n.textContent = "SSE: CONNECTING"; return n; })()],
        ["sidebarStatus", makeNode("sidebarStatus", "status-line")],
        ["sidebarStatusText", (() => { const n = makeNode("sidebarStatusText"); n.textContent = "System Online"; return n; })()],
      ]);

      let activeEs: any = null;
      class MockEventSource {
        listeners = new Map<string, Array<(ev: { data: string }) => void>>();
        onopen: (() => void) | null = null;
        onerror: (() => void) | null = null;
        onmessage: ((ev: { data: string }) => void) | null = null;
        constructor(_url: string) {
          activeEs = this;
        }
        addEventListener(type: string, cb: (ev: { data: string }) => void) {
          const list = this.listeners.get(type) ?? [];
          list.push(cb);
          this.listeners.set(type, list);
        }
        emit(type: string, payload: unknown) {
          const ev = { data: JSON.stringify(payload) };
          if (type === "MESSAGE") {
            this.onmessage?.(ev);
            return;
          }
          for (const cb of this.listeners.get(type) ?? []) {
            cb(ev);
          }
        }
      }

      const sandbox: Record<string, unknown> = {
        EventSource: MockEventSource,
        fetch: async () => ({ text: async () => "{}" }),
        document: {
          getElementById: (id: string) => {
            if (!elements.has(id)) elements.set(id, makeNode(id));
            return elements.get(id);
          },
          createElement: (tag: string) => makeNode(tag),
        },
      };

      vm.runInNewContext(scriptMatch[1], sandbox);
      assert.ok(activeEs);

      const getEl = (id: string) => elements.get(id)!;

      // 1. Connect and simulate kill + degraded state in run-1
      activeEs.onopen?.();
      assert.equal(getEl("connText").textContent, "SSE: LIVE");
      assert.equal(getEl("sidebarStatusText").textContent, "System Online");

      activeEs.emit("STATE_UPDATE", { runId: "run-1", stage: "INGEST_TRIGGER", activePids: 1 });
      activeEs.emit("QLLM_DEGRADED_DETERMINISTIC_ONLY", {
        runId: "run-1",
        reason: "API_UNAVAILABLE",
      });
      activeEs.emit("KILL_SWITCH_EXECUTED", {
        surface: "DASHBOARD_API",
        latency_ms: 42,
        killed_pids: [101],
      });

      assert.equal(getEl("killBtn").disabled, true);
      assert.equal(getEl("killBtnText").textContent, "KILL ENGAGED");
      assert.equal(getEl("killedBanner").classList.contains("visible"), true);
      assert.equal(getEl("degradedBanner").classList.contains("visible"), true);
      assert.equal(getEl("sidebarStatusText").textContent, "System Halted");
      assert.equal(getEl("sidebarStatus").classList.contains("halted"), true);

      // 2. Simulate server restart on same port: onerror -> onopen
      activeEs.onerror?.();
      assert.equal(getEl("connText").textContent, "SSE: HALTED");

      activeEs.onopen?.();
      assert.equal(getEl("killBtn").disabled, false);
      assert.equal(getEl("killBtn").className, "kill-btn");
      assert.equal(getEl("killBtnText").textContent, "EMERGENCY KILL");
      assert.equal(getEl("killedBanner").classList.contains("visible"), false);
      assert.equal(getEl("degradedBanner").classList.contains("visible"), false);
      assert.equal(getEl("connText").textContent, "SSE: LIVE");
      assert.equal(getEl("sidebarStatusText").textContent, "System Online");
      assert.equal(getEl("sidebarStatus").classList.contains("halted"), false);

      // 3. Simulate same-connection new run starting via onmessage INGEST_TRIGGER after kill
      activeEs.emit("QLLM_DEGRADED_DETERMINISTIC_ONLY", {
        runId: "run-2",
        reason: "TIMEOUT",
      });
      activeEs.emit("KILL_SWITCH_EXECUTED", {
        surface: "DASHBOARD_API",
        latency_ms: 35,
        killed_pids: [202],
      });
      assert.equal(getEl("killBtn").disabled, true);
      assert.equal(getEl("killedBanner").classList.contains("visible"), true);
      assert.equal(getEl("degradedBanner").classList.contains("visible"), true);

      activeEs.emit("MESSAGE", {
        runId: "run-3",
        stage: "INGEST_TRIGGER",
        activePids: 0,
      });
      assert.equal(getEl("killBtn").disabled, false);
      assert.equal(getEl("killBtn").className, "kill-btn");
      assert.equal(getEl("killBtnText").textContent, "EMERGENCY KILL");
      assert.equal(getEl("killedBanner").classList.contains("visible"), false);
      assert.equal(getEl("degradedBanner").classList.contains("visible"), false);
      assert.equal(getEl("connText").textContent, "SSE: LIVE");
      assert.equal(getEl("sidebarStatusText").textContent, "System Online");
      assert.equal(getEl("stage").textContent, "INGEST_TRIGGER");

      // 4. Verify rich event types (HUD_LOG, SCAN_FINDING, QLLM_CLAIM, POLICY_PROPOSAL) render cleanly
      activeEs.emit("HUD_LOG", {
        runId: "run-3",
        stage: "DETECT_DETERMINISTIC",
        message: "Scanned 4 dependencies: 1 finding(s), 0 upstream error(s)",
      });
      activeEs.emit("SCAN_FINDING", {
        runId: "run-3",
        stage: "DETECT_DETERMINISTIC",
        id: "npm:lodash@4.17.20",
        ecosystem: "npm",
        source: "osv",
        severity: "CRITICAL",
        code: "OSV-VULN",
        summary: "Prototype pollution in lodash",
      });
      activeEs.emit("QLLM_CLAIM", {
        runId: "run-3",
        stage: "SCOPE_QLLM",
        id: "npm:lodash@4.17.20",
        semanticThreatClass: "PROTOTYPE_POLLUTION",
        blastRadius: "WORKSPACE",
        action: "PIN_VERIFIED_VERSION",
        detail: "Upgrade lodash to patched minor release",
      });
      activeEs.emit("POLICY_PROPOSAL", {
        runId: "run-3",
        stage: "POLICY_EVALUATE",
        status: "APPROVED",
        action: "PIN_VERIFIED_VERSION",
        targetPath: "package-lock.json",
        detail: "Pin safe lodash version",
      });

      const renderedText = JSON.stringify(getEl("eventList").children);
      assert.ok(renderedText.includes("[DETECT_DETERMINISTIC] Scanned 4 dependencies"));
      assert.ok(renderedText.includes("[CRITICAL] OSV-VULN on npm:lodash@4.17.20"));
      assert.ok(renderedText.includes("Prototype pollution in lodash"));
      assert.ok(renderedText.includes("Q-LLM: PROTOTYPE_POLLUTION on npm:lodash@4.17.20"));
      assert.ok(renderedText.includes("Proposal APPROVED: PIN_VERIFIED_VERSION on package-lock.json"));
    } finally {
      await server.stop();
    }
  });

  it("enforces Origin/Host guard on POST /api/events and forwards CLI events via HTTP sink", async () => {
    const controller = new EmergencyStopController();
    const server = new LiveMonitorServer({
      port: 0,
      killSwitch: controller,
      exitOnKill: false,
    });
    const { port, url } = await server.start();

    try {
      assert.equal(await probeMonitorServer(port), true);
      assert.equal(await probeMonitorServer(port + 1), false);

      // Cross-origin POST /api/events must be rejected with 403
      const forbidden = await fetch(`${url}/api/events`, {
        method: "POST",
        headers: {
          "content-type": "application/json",
          origin: "https://evil.example",
        },
        body: JSON.stringify({ event: "HUD_LOG", data: { message: "evil" } }),
      });
      assert.equal(forbidden.status, 403);

      // Forward scrubbed events from external sink -> SSE stream
      const sink = createHttpMonitorSink(port);
      sink.emitEvent("HUD_LOG", {
        runId: "cli-fwd-1",
        stage: "DETECT_DETERMINISTIC",
        message: "Forwarded CLI scan log",
      });
      sink.emitEvent("SCAN_FINDING", {
        runId: "cli-fwd-1",
        stage: "DETECT_DETERMINISTIC",
        id: "mcp:.mcp.json",
        severity: "CRITICAL",
        code: "MCP_RUG_PULL",
        summary: "Tampered MCP server config; token=sk-proj-secret1234567890",
      });
      await sink.flush?.();

      const abort = new AbortController();
      const res = await fetch(`${url}/api/events`, { signal: abort.signal });
      assert.equal(res.status, 200);
      const reader = res.body?.getReader();
      assert.ok(reader);
      const decoder = new TextDecoder();
      let sseText = "";
      while (!sseText.includes("MCP_RUG_PULL")) {
        const chunk = await reader.read();
        if (chunk.done) break;
        sseText += decoder.decode(chunk.value, { stream: true });
      }
      abort.abort();
      assert.ok(sseText.includes("event: HUD_LOG"));
      assert.ok(sseText.includes("Forwarded CLI scan log"));
      assert.ok(sseText.includes("event: SCAN_FINDING"));
      assert.ok(sseText.includes("[REDACTED]"));
      assert.ok(!sseText.includes("sk-proj-secret"));
    } finally {
      await server.stop();
    }
  });
});

