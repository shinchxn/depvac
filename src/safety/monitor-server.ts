import http from "node:http";
import { type AddressInfo } from "node:net";
import { DEPVAC_LIMITS } from "../core/contracts.js";
import { redactSecrets } from "./audit-trail.js";
import { type EmergencyStopController } from "./kill-switch.js";

export interface LiveMonitorServerOptions {
  port?: number;
  killSwitch: EmergencyStopController;
  exitOnKill?: boolean;
}

function buildDashboardHtml(port: number): string {
  return `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <title>DepVac Live Safety Monitor</title>
  <style>
    body { font-family: ui-monospace, SFMono-Regular, Menlo, monospace; background: #0f172a; color: #e2e8f0; margin: 24px; }
    .header { display: flex; justify-content: space-between; align-items: center; border-bottom: 1px solid #334155; padding-bottom: 16px; }
    .kill-btn { background: #dc2626; color: #fff; border: none; padding: 12px 20px; font-weight: 700; cursor: pointer; border-radius: 6px; }
    .kill-btn:hover { background: #b91c1c; }
    .metrics { display: grid; grid-template-columns: repeat(4, 1fr); gap: 12px; margin: 16px 0; }
    .card { background: #1e293b; padding: 12px; border-radius: 6px; border: 1px solid #334155; }
    pre { background: #020617; padding: 14px; border-radius: 6px; height: 340px; overflow-y: auto; border: 1px solid #1e293b; }
  </style>
</head>
<body>
  <div class="header">
    <div>
      <h1>DepVac Live Safety Monitor</h1>
      <small>Loopback 127.0.0.1:${port} | CaMeL-Lite Control Plane</small>
    </div>
    <button class="kill-btn" id="killBtn">EMERGENCY KILL SWITCH</button>
  </div>
  <div class="metrics">
    <div class="card"><strong>FSM Stage</strong><div id="stage">INIT</div></div>
    <div class="card"><strong>Active PIDs</strong><div id="pids">0</div></div>
    <div class="card"><strong>Tokens Used</strong><div id="tokens">0 / 8000</div></div>
    <div class="card"><strong>Cost (USD)</strong><div id="cost">$0.0000 / $0.05</div></div>
  </div>
  <pre id="log"></pre>
  <script>
    const logEl = document.getElementById("log");
    const es = new EventSource("/api/events");
    es.onmessage = (ev) => {
      logEl.textContent += ev.data + "\\n";
      logEl.scrollTop = logEl.scrollHeight;
    };
    es.addEventListener("STATE_UPDATE", (ev) => {
      const data = JSON.parse(ev.data);
      if (data.stage) document.getElementById("stage").textContent = data.stage;
      if (data.activePids !== undefined) document.getElementById("pids").textContent = String(data.activePids);
      if (data.tokensUsed !== undefined) document.getElementById("tokens").textContent = data.tokensUsed + " / 8000";
      if (data.costUsd !== undefined) document.getElementById("cost").textContent = "$" + Number(data.costUsd).toFixed(4) + " / $0.05";
      logEl.textContent += "[STATE] " + ev.data + "\\n";
    });
    es.addEventListener("KILL_SWITCH_EXECUTED", (ev) => {
      document.getElementById("stage").textContent = "KILLED_BY_OPERATOR";
      logEl.textContent += "[KILL] " + ev.data + "\\n";
    });
    document.getElementById("killBtn").addEventListener("click", async () => {
      const res = await fetch("/api/kill", { method: "POST" });
      logEl.textContent += "[POST /api/kill] " + await res.text() + "\\n";
    });
  </script>
</body>
</html>`;
}

/**
 * Loopback-only (`127.0.0.1`) HTTP + Server-Sent Events monitor with strict
 * `Host`/`Origin` DNS-rebinding & CSRF protection on `POST /api/kill`.
 */
export class LiveMonitorServer {
  private readonly requestedPort: number;
  private readonly killSwitch: EmergencyStopController;
  private readonly exitOnKill: boolean;
  private readonly sseClients = new Set<http.ServerResponse>();
  private readonly recentFrames: string[] = [];
  private pendingKillReply: Promise<void> | null = null;
  private server: http.Server | null = null;
  private actualPort = 0;

  constructor(options: LiveMonitorServerOptions) {
    this.requestedPort = options.port ?? DEPVAC_LIMITS.MONITOR_DEFAULT_PORT;
    this.killSwitch = options.killSwitch;
    this.exitOnKill = options.exitOnKill ?? true;
  }

  private isValidLoopbackRequest(req: http.IncomingMessage): boolean {
    const hostHeader = req.headers.host?.trim().toLowerCase();
    const expectedHosts = new Set([
      `127.0.0.1:${this.actualPort}`,
      `localhost:${this.actualPort}`,
    ]);
    if (!hostHeader || !expectedHosts.has(hostHeader)) {
      return false;
    }

    const originHeader = req.headers.origin?.trim().toLowerCase();
    if (originHeader !== undefined) {
      const expectedOrigins = new Set([
        `http://127.0.0.1:${this.actualPort}`,
        `http://localhost:${this.actualPort}`,
      ]);
      if (!expectedOrigins.has(originHeader)) {
        return false;
      }
    }

    return true;
  }

  emitEvent(eventType: string, payload: unknown): void {
    const scrubbed = redactSecrets(payload);
    const frame = `event: ${eventType}\ndata: ${JSON.stringify(scrubbed)}\n\n`;
    this.recentFrames.push(frame);
    if (this.recentFrames.length > 50) {
      this.recentFrames.shift();
    }
    for (const client of this.sseClients) {
      if (!client.writableEnded) {
        client.write(frame);
      }
    }
  }

  async start(): Promise<{ port: number; url: string }> {
    if (this.server) {
      return {
        port: this.actualPort,
        url: `http://127.0.0.1:${this.actualPort}`,
      };
    }

    this.server = http.createServer((req, res) => {
      const urlPath = (req.url ?? "/").split("?")[0];

      if (req.method === "GET" && urlPath === "/") {
        res.writeHead(200, { "content-type": "text/html; charset=utf-8" });
        res.end(buildDashboardHtml(this.actualPort));
        return;
      }

      if (req.method === "GET" && urlPath === "/api/events") {
        res.writeHead(200, {
          "content-type": "text/event-stream",
          "cache-control": "no-cache",
          connection: "keep-alive",
        });
        res.write(": connected\n\n");
        for (const frame of this.recentFrames) {
          if (!res.writableEnded) {
            res.write(frame);
          }
        }
        this.sseClients.add(res);
        req.on("close", () => {
          this.sseClients.delete(res);
        });
        return;
      }

      if (req.method === "POST" && urlPath === "/api/kill") {
        if (!this.isValidLoopbackRequest(req)) {
          res.writeHead(403, { "content-type": "application/json" });
          res.end(JSON.stringify({ error: "FORBIDDEN_CROSS_ORIGIN" }));
          return;
        }

        let resolveReply!: () => void;
        this.pendingKillReply = new Promise<void>((resolve) => {
          resolveReply = resolve;
        });

        void this.killSwitch
          .trigger("DASHBOARD_API", { exitProcess: false })
          .then((result) => {
            const finishReply = () => {
              resolveReply();
              this.pendingKillReply = null;
              if (this.exitOnKill) {
                const timer = setTimeout(() => process.exit(130), 25);
                timer.unref?.();
              }
            };
            if (!res.writableEnded) {
              res.writeHead(200, { "content-type": "application/json" });
              res.end(
                JSON.stringify({
                  status: "KILLED",
                  latency_ms: result.latencyMs,
                  killed_pids: result.killedPids,
                }),
                finishReply,
              );
            } else {
              finishReply();
            }
          })
          .catch(() => {
            resolveReply();
            this.pendingKillReply = null;
          });
        return;
      }

      res.writeHead(404, { "content-type": "application/json" });
      res.end(JSON.stringify({ error: "NOT_FOUND" }));
    });

    await new Promise<void>((resolve, reject) => {
      this.server!.once("error", reject);
      this.server!.listen(this.requestedPort, "127.0.0.1", () => {
        const addr = this.server!.address() as AddressInfo;
        this.actualPort = addr.port;
        resolve();
      });
    });

    this.killSwitch.attachMonitorEmitter((event, data) => {
      this.emitEvent(event, data);
    });

    return {
      port: this.actualPort,
      url: `http://127.0.0.1:${this.actualPort}`,
    };
  }

  async stop(): Promise<void> {
    if (this.pendingKillReply) {
      await Promise.race([
        this.pendingKillReply,
        new Promise<void>((resolve) => setTimeout(resolve, 250)),
      ]);
    }

    for (const client of this.sseClients) {
      if (!client.writableEnded) {
        client.end();
      }
    }
    this.sseClients.clear();

    if (!this.server) {
      return;
    }

    const srv = this.server;
    this.server = null;
    srv.closeAllConnections?.();
    await new Promise<void>((resolve) => {
      srv.close(() => resolve());
    });
  }
}

