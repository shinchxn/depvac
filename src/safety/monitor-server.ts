import http from "node:http";
import { type AddressInfo } from "node:net";
import { DEPVAC_LIMITS } from "../core/contracts.js";
import { redactSecrets } from "./audit-trail.js";
import { type EmergencyStopController } from "./kill-switch.js";

export interface MonitorEventSink {
  emitEvent(eventType: string, payload: unknown): void;
  flush?: () => Promise<void>;
}

export interface LiveMonitorServerOptions {
  port?: number;
  killSwitch: EmergencyStopController;
  exitOnKill?: boolean;
}

const MAX_RECENT_FRAMES = 200;
const MAX_INGEST_BODY_BYTES = 64 * 1024;

/**
 * Checks whether a DepVac Live Safety Monitor HTTP server is actively
 * listening on loopback `host:port`.
 */
export async function probeMonitorServer(
  port: number,
  host = "127.0.0.1",
): Promise<boolean> {
  return new Promise<boolean>((resolve) => {
    const req = http.get(
      { host, port, path: "/", timeout: 200 },
      (res) => {
        let body = "";
        res.setEncoding("utf8");
        res.on("data", (chunk: string) => {
          if (body.length < 1024) {
            body += chunk;
          }
        });
        res.on("end", () => {
          resolve(
            res.statusCode === 200 && body.includes("DepVac Live Safety Monitor"),
          );
        });
      },
    );
    req.on("timeout", () => {
      req.destroy();
      resolve(false);
    });
    req.on("error", () => resolve(false));
  });
}

/**
 * Creates a FIFO-ordered HTTP forwarder that pushes CLI/worker events to an
 * already-running loopback `LiveMonitorServer` over `POST /api/events`.
 */
export function createHttpMonitorSink(
  port: number,
  host = "127.0.0.1",
): MonitorEventSink {
  let queue: Promise<void> = Promise.resolve();

  const postFrame = (eventType: string, payload: unknown): Promise<void> =>
    new Promise<void>((resolve) => {
      const body = JSON.stringify({ event: eventType, data: payload });
      const req = http.request(
        {
          host,
          port,
          path: "/api/events",
          method: "POST",
          headers: {
            "content-type": "application/json",
            "content-length": Buffer.byteLength(body),
          },
          timeout: 500,
        },
        (res) => {
          res.resume();
          res.on("end", () => resolve());
        },
      );
      req.on("timeout", () => {
        req.destroy();
        resolve();
      });
      req.on("error", () => resolve());
      req.end(body);
    });

  return {
    emitEvent(eventType: string, payload: unknown): void {
      queue = queue.then(() => postFrame(eventType, payload));
    },
    async flush(): Promise<void> {
      await queue;
    },
  };
}

function buildDashboardHtml(port: number): string {
  return `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>DepVac Live Safety Monitor</title>
  <style>
    :root {
      --bg: #0b0c0f;
      --sidebar: #0e1014;
      --surface: #14161a;
      --surface-alt: #1a1d23;
      --surface-hover: #20242c;
      --border: #24272e;
      --border-strong: #343844;
      --text: #f3f4f6;
      --muted: #9ca3af;
      --dim: #6b7280;
      --orange: #f97316;
      --orange-bg: #2a170b;
      --orange-border: #7c2d12;
      --red: #dc2626;
      --red-bright: #ef4444;
      --red-bg: #280d10;
      --red-border: #7f1d1d;
      --amber: #d97706;
      --amber-bright: #f59e0b;
      --amber-bg: #271a08;
      --amber-border: #78350f;
      --green: #22c55e;
      --green-bg: #0a2415;
      --green-border: #14532d;
      --slate-bg: #1c2028;
      --mono: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
      --sans: ui-sans-serif, system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif;
    }
    * { box-sizing: border-box; }
    body {
      margin: 0;
      background: var(--bg);
      color: var(--text);
      font-family: var(--sans);
      line-height: 1.45;
      -webkit-font-smoothing: antialiased;
    }
    .mono { font-family: var(--mono); font-variant-numeric: tabular-nums; }
    .app-layout {
      display: flex;
      min-height: 100vh;
    }
    .sidebar {
      width: 220px;
      flex-shrink: 0;
      position: fixed;
      top: 0;
      left: 0;
      bottom: 0;
      background: var(--sidebar);
      border-right: 1px solid var(--border);
      display: flex;
      flex-direction: column;
      padding: 18px 0 16px;
      z-index: 20;
    }
    .sidebar-brand {
      display: flex;
      flex-direction: column;
      align-items: center;
      text-align: center;
      padding: 4px 16px 18px;
      border-bottom: 1px solid var(--border);
      gap: 6px;
    }
    .brand-title {
      font-size: 16px;
      font-weight: 700;
      color: var(--text);
      letter-spacing: 0.01em;
    }
    .brand-sub {
      font-size: 11px;
      color: var(--muted);
    }
    .nav-list {
      display: flex;
      flex-direction: column;
      gap: 4px;
      padding: 14px 10px;
    }
    .nav-item {
      position: relative;
      display: flex;
      align-items: center;
      gap: 10px;
      width: 100%;
      padding: 9px 12px;
      background: transparent;
      border: 1px solid transparent;
      border-radius: 6px;
      color: var(--muted);
      font-family: var(--sans);
      font-size: 13px;
      font-weight: 500;
      cursor: pointer;
      text-align: left;
    }
    .nav-item:hover {
      background: var(--surface);
      color: var(--text);
    }
    .nav-item.active {
      background: var(--orange-bg);
      color: var(--text);
      border-color: var(--orange-border);
      font-weight: 600;
    }
    .nav-item.active::before {
      content: "";
      position: absolute;
      left: -10px;
      top: 6px;
      bottom: 6px;
      width: 3px;
      background: var(--orange);
      border-radius: 0 2px 2px 0;
    }
    .nav-item svg {
      width: 16px;
      height: 16px;
      flex-shrink: 0;
      color: var(--dim);
    }
    .nav-item.active svg {
      color: var(--orange);
    }
    .sidebar-footer {
      margin-top: auto;
      padding: 0 12px;
    }
    .status-box {
      background: var(--surface);
      border: 1px solid var(--border);
      border-radius: 8px;
      padding: 12px;
      display: flex;
      flex-direction: column;
      gap: 6px;
      font-size: 11px;
    }
    .status-line {
      display: flex;
      align-items: center;
      gap: 7px;
      font-weight: 600;
      color: var(--green);
      font-size: 12px;
    }
    .status-line.halted { color: var(--red-bright); }
    .status-meta { color: var(--muted); }
    .status-divider {
      height: 1px;
      background: var(--border);
      margin: 4px 0;
    }
    .status-motto {
      color: var(--muted);
      font-size: 11px;
      line-height: 1.35;
    }
    .accent-bar-sm {
      width: 28px;
      height: 3px;
      background: var(--orange);
      border-radius: 2px;
      margin-top: 2px;
    }
    .main-shell {
      flex: 1;
      margin-left: 220px;
      min-width: 0;
      padding: 20px 26px 32px;
      display: flex;
      flex-direction: column;
      gap: 16px;
    }
    .topbar {
      display: flex;
      justify-content: space-between;
      align-items: center;
      gap: 16px;
      flex-wrap: wrap;
      padding-bottom: 4px;
    }
    .header-title-wrap {
      display: flex;
      align-items: stretch;
      gap: 12px;
    }
    .header-bar {
      width: 3px;
      background: var(--orange);
      border-radius: 2px;
      flex-shrink: 0;
    }
    .header-title-wrap h1 {
      margin: 0;
      font-size: 20px;
      font-weight: 700;
      letter-spacing: -0.01em;
      color: var(--text);
    }
    .header-sub {
      margin-top: 2px;
      font-size: 12px;
      color: var(--muted);
    }
    .actions {
      display: flex;
      align-items: center;
      gap: 10px;
      flex-wrap: wrap;
    }
    .pill {
      display: inline-flex;
      align-items: center;
      gap: 7px;
      padding: 6px 12px;
      border-radius: 999px;
      border: 1px solid var(--border);
      background: var(--surface);
      font-size: 11px;
      font-weight: 600;
      letter-spacing: 0.03em;
      text-transform: uppercase;
    }
    .pill svg { width: 13px; height: 13px; flex-shrink: 0; }
    .pill-ok { color: var(--green); background: var(--green-bg); border-color: var(--green-border); }
    .pill-warn { color: var(--amber-bright); background: var(--amber-bg); border-color: var(--amber-border); }
    .pill-danger { color: var(--red-bright); background: var(--red-bg); border-color: var(--red-border); }
    .pill-neutral { color: var(--muted); background: var(--surface); border-color: var(--border); }
    .pill-hidden { display: none; }
    .dot {
      width: 7px;
      height: 7px;
      border-radius: 999px;
      background: currentColor;
      flex-shrink: 0;
    }
    .kill-btn {
      display: inline-flex;
      align-items: center;
      gap: 8px;
      background: var(--red);
      color: #ffffff;
      border: 1px solid #ef4444;
      padding: 8px 16px;
      font-family: var(--mono);
      font-size: 12px;
      font-weight: 700;
      letter-spacing: 0.04em;
      border-radius: 6px;
      cursor: pointer;
    }
    .kill-btn svg { width: 15px; height: 15px; flex-shrink: 0; }
    .kill-btn:hover:not(:disabled) { background: #b91c1c; }
    .kill-btn:disabled { opacity: 0.85; cursor: not-allowed; }
    .banner {
      display: none;
      padding: 12px 16px;
      border-radius: 8px;
      border: 1px solid var(--border);
      font-size: 13px;
    }
    .banner.visible {
      display: flex;
      justify-content: space-between;
      align-items: center;
      gap: 14px;
      flex-wrap: wrap;
    }
    .banner-left {
      display: flex;
      align-items: center;
      gap: 12px;
      min-width: 0;
    }
    .banner-icon {
      width: 22px;
      height: 22px;
      flex-shrink: 0;
    }
    .banner-killed {
      background: var(--red-bg);
      border-color: var(--red-border);
      color: #fee2e2;
    }
    .banner-killed .banner-icon { color: var(--red-bright); }
    .banner-degraded {
      background: var(--amber-bg);
      border-color: var(--amber-border);
      color: #fef3c7;
    }
    .banner-degraded .banner-icon { color: var(--amber-bright); }
    .banner-title {
      font-family: var(--mono);
      font-weight: 700;
      font-size: 12px;
      letter-spacing: 0.03em;
    }
    .banner-detail {
      font-size: 12px;
      color: var(--text);
      opacity: 0.88;
      margin-top: 2px;
      word-break: break-word;
    }
    .metrics {
      display: grid;
      grid-template-columns: repeat(4, minmax(0, 1fr));
      gap: 14px;
    }
    .card {
      background: var(--surface);
      border: 1px solid var(--border);
      border-left: 3px solid var(--border-strong);
      border-radius: 8px;
      padding: 14px 16px;
      display: flex;
      align-items: flex-start;
      gap: 12px;
    }
    .card-stage { border-left-color: var(--green); }
    .card-stage.is-killed { border-left-color: var(--red); }
    .card-stage.is-active { border-left-color: var(--orange); }
    .card-pids { border-left-color: #4b5563; }
    .card-tokens { border-left-color: var(--orange); }
    .card-cost { border-left-color: #4b5563; }
    .card-icon {
      width: 34px;
      height: 34px;
      border-radius: 999px;
      background: var(--surface-alt);
      border: 1px solid var(--border);
      display: flex;
      align-items: center;
      justify-content: center;
      flex-shrink: 0;
      color: var(--muted);
      margin-top: 2px;
    }
    .card-icon svg { width: 16px; height: 16px; }
    .card-body {
      min-width: 0;
      flex: 1;
      display: flex;
      flex-direction: column;
      gap: 4px;
    }
    .card-label {
      font-size: 11px;
      font-weight: 600;
      text-transform: uppercase;
      letter-spacing: 0.05em;
      color: var(--muted);
    }
    .card-val {
      font-size: 17px;
      font-weight: 700;
      color: var(--text);
      word-break: break-word;
    }
    .card-stage.is-killed .card-val { color: var(--red-bright); }
    .card-sub {
      font-size: 11px;
      color: var(--dim);
      word-break: break-word;
    }
    .meter-row {
      display: flex;
      align-items: center;
      gap: 8px;
      margin-top: 4px;
    }
    .meter {
      flex: 1;
      height: 5px;
      background: var(--surface-alt);
      border: 1px solid var(--border);
      border-radius: 999px;
      overflow: hidden;
    }
    .meter-fill {
      height: 100%;
      width: 0%;
      background: var(--orange);
      border-radius: 999px;
      transition: width 150ms ease;
    }
    .meter-pct {
      font-size: 11px;
      color: var(--muted);
      min-width: 30px;
      text-align: right;
    }
    .stream-panel {
      background: var(--surface);
      border: 1px solid var(--border);
      border-radius: 8px;
      display: flex;
      flex-direction: column;
      overflow: hidden;
    }
    .stream-toolbar {
      display: flex;
      justify-content: space-between;
      align-items: center;
      gap: 12px;
      flex-wrap: wrap;
      padding: 12px 16px;
      background: var(--surface);
      border-bottom: 1px solid var(--border);
    }
    .filters { display: flex; gap: 8px; flex-wrap: wrap; }
    .filter-btn {
      background: var(--surface-alt);
      color: var(--muted);
      border: 1px solid var(--border);
      padding: 5px 12px;
      border-radius: 999px;
      font-family: var(--sans);
      font-size: 12px;
      font-weight: 600;
      cursor: pointer;
    }
    .filter-btn:hover { border-color: var(--border-strong); color: var(--text); }
    .filter-btn.active {
      background: var(--orange);
      color: #ffffff;
      border-color: var(--orange);
    }
    .stream-controls {
      display: flex;
      align-items: center;
      gap: 8px;
      flex-wrap: wrap;
    }
    .search-wrap {
      position: relative;
      display: flex;
      align-items: center;
    }
    .search-wrap svg {
      position: absolute;
      left: 10px;
      width: 14px;
      height: 14px;
      color: var(--dim);
      pointer-events: none;
    }
    .search-input {
      background: var(--surface-alt);
      color: var(--text);
      border: 1px solid var(--border);
      border-radius: 6px;
      padding: 6px 10px 6px 30px;
      font-family: var(--sans);
      font-size: 12px;
      width: 210px;
      outline: none;
    }
    .search-input::placeholder { color: var(--dim); }
    .search-input:focus { border-color: var(--orange); }
    .clear-btn {
      display: inline-flex;
      align-items: center;
      gap: 6px;
      background: var(--surface-alt);
      color: var(--muted);
      border: 1px solid var(--border);
      padding: 6px 12px;
      border-radius: 6px;
      font-family: var(--sans);
      font-size: 12px;
      font-weight: 500;
      cursor: pointer;
    }
    .clear-btn svg { width: 13px; height: 13px; }
    .clear-btn:hover { color: var(--text); border-color: var(--border-strong); }
    .event-list {
      min-height: 320px;
      max-height: 460px;
      overflow-y: auto;
      display: flex;
      flex-direction: column;
    }
    .event-list.expanded {
      max-height: calc(100vh - 230px);
    }
    .empty-state {
      padding: 52px 20px;
      text-align: center;
      color: var(--muted);
      font-size: 13px;
    }
    .empty-state strong { display: block; color: var(--text); font-weight: 600; margin-bottom: 6px; }
    .event-row {
      display: grid;
      grid-template-columns: 92px 74px minmax(0, 1fr) auto;
      gap: 12px;
      align-items: center;
      padding: 11px 16px;
      border-bottom: 1px solid var(--border);
      font-size: 12px;
    }
    .event-row:hover { background: var(--surface-alt); }
    .event-row:last-child { border-bottom: none; }
    .ev-time { color: var(--muted); font-size: 11px; }
    .ev-badge {
      display: inline-block;
      text-align: center;
      padding: 2px 7px;
      border-radius: 4px;
      border: 1px solid var(--border);
      font-size: 10px;
      font-weight: 700;
      letter-spacing: 0.04em;
    }
    .badge-STATE { color: #cbd5e1; background: var(--slate-bg); border-color: var(--border-strong); }
    .badge-SCAN { color: var(--orange); background: var(--orange-bg); border-color: var(--orange-border); }
    .badge-POLICY { color: var(--green); background: var(--green-bg); border-color: var(--green-border); }
    .badge-KILL { color: var(--red-bright); background: var(--red-bg); border-color: var(--red-border); }
    .ev-main { min-width: 0; display: flex; flex-direction: column; gap: 5px; }
    .ev-title { font-weight: 600; color: var(--text); word-break: break-word; }
    .ev-detail { font-size: 11px; color: var(--muted); word-break: break-word; line-height: 1.4; }
    .ev-meta {
      display: flex;
      gap: 8px;
      flex-wrap: wrap;
      font-size: 11px;
      color: var(--muted);
    }
    .ev-kv {
      background: var(--surface-alt);
      border: 1px solid var(--border);
      border-radius: 4px;
      padding: 2px 7px;
    }
    .ev-status {
      display: inline-flex;
      align-items: center;
      gap: 6px;
      font-size: 11px;
      font-weight: 600;
      white-space: nowrap;
      color: var(--green);
    }
    .ev-status.status-active { color: var(--orange); }
    .ev-status.status-halted { color: var(--red-bright); }
    .ev-status.status-degraded { color: var(--amber-bright); }
    .info-panel {
      display: none;
      background: var(--surface);
      border: 1px solid var(--border);
      border-radius: 8px;
      padding: 18px 20px;
      flex-direction: column;
      gap: 14px;
    }
    .info-panel.visible { display: flex; }
    .info-panel h2 {
      margin: 0;
      font-size: 15px;
      font-weight: 600;
      color: var(--text);
    }
    .info-grid {
      display: grid;
      grid-template-columns: repeat(2, minmax(0, 1fr));
      gap: 12px;
    }
    .info-item {
      background: var(--surface-alt);
      border: 1px solid var(--border);
      border-radius: 6px;
      padding: 12px 14px;
      display: flex;
      flex-direction: column;
      gap: 4px;
    }
    .info-k { font-size: 11px; color: var(--muted); text-transform: uppercase; letter-spacing: 0.04em; }
    .info-v { font-size: 13px; color: var(--text); font-weight: 600; word-break: break-word; }
    .is-hidden { display: none !important; }
    @media (max-width: 1024px) {
      .metrics { grid-template-columns: repeat(2, minmax(0, 1fr)); }
    }
    @media (max-width: 820px) {
      .sidebar {
        position: static;
        width: 100%;
        border-right: none;
        border-bottom: 1px solid var(--border);
        padding: 12px 14px;
      }
      .app-layout { flex-direction: column; }
      .main-shell { margin-left: 0; padding: 16px; }
      .nav-list { flex-direction: row; flex-wrap: wrap; padding: 10px 0; }
      .nav-item { width: auto; }
      .nav-item.active::before { display: none; }
      .sidebar-footer { display: none; }
      .info-grid { grid-template-columns: 1fr; }
      .event-row { grid-template-columns: 84px 66px minmax(0, 1fr); }
      .ev-status { display: none; }
    }
  </style>
</head>
<body>
  <div class="app-layout">
    <aside class="sidebar" aria-label="Primary Navigation">
      <div class="sidebar-brand">
        <svg width="34" height="34" viewBox="0 0 24 24" fill="none" aria-hidden="true">
          <path d="M12 2L4 5.5V11.5C4 16.8 7.4 21.6 12 23C16.6 21.6 20 16.8 20 11.5V5.5L12 2Z" fill="#f97316" />
          <path d="M12 6.2L8 8V11.5C8 14.3 9.7 16.9 12 17.9C14.3 16.9 16 14.3 16 11.5V8L12 6.2Z" fill="#0e1014" />
          <circle cx="12" cy="11.5" r="1.7" fill="#f97316" />
        </svg>
        <div>
          <div class="brand-title">DepVac</div>
          <div class="brand-sub">Safety Monitor</div>
        </div>
      </div>

      <nav class="nav-list" id="navList">
        <button class="nav-item active" type="button" data-section="dashboard">
          <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" aria-hidden="true">
            <rect x="3" y="3" width="7" height="7" rx="1" />
            <rect x="14" y="3" width="7" height="7" rx="1" />
            <rect x="3" y="14" width="7" height="7" rx="1" />
            <rect x="14" y="14" width="7" height="7" rx="1" />
          </svg>
          <span>Dashboard</span>
        </button>
        <button class="nav-item" type="button" data-section="logs">
          <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" aria-hidden="true">
            <path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z" />
            <polyline points="14 2 14 8 20 8" />
            <line x1="8" y1="13" x2="16" y2="13" />
            <line x1="8" y1="17" x2="14" y2="17" />
          </svg>
          <span>Activity Logs</span>
        </button>
        <button class="nav-item" type="button" data-section="policies">
          <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" aria-hidden="true">
            <path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z" />
            <path d="m9 12 2 2 4-4" />
          </svg>
          <span>Policies</span>
        </button>
        <button class="nav-item" type="button" data-section="settings">
          <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" aria-hidden="true">
            <circle cx="12" cy="12" r="3" />
            <path d="M19.4 15a1.65 1.65 0 0 0 .33 1.82l.06.06a2 2 0 1 1-2.83 2.83l-.06-.06a1.65 1.65 0 0 0-1.82-.33 1.65 1.65 0 0 0-1 1.51V21a2 2 0 0 1-4 0v-.09A1.65 1.65 0 0 0 9 19.4a1.65 1.65 0 0 0-1.82.33l-.06.06a2 2 0 1 1-2.83-2.83l.06-.06a1.65 1.65 0 0 0 .33-1.82 1.65 1.65 0 0 0-1.51-1H3a2 2 0 0 1 0-4h.09A1.65 1.65 0 0 0 4.6 9a1.65 1.65 0 0 0-.33-1.82l-.06-.06a2 2 0 1 1 2.83-2.83l.06.06a1.65 1.65 0 0 0 1.82.33H9a1.65 1.65 0 0 0 1-1.51V3a2 2 0 0 1 4 0v.09a1.65 1.65 0 0 0 1 1.51 1.65 1.65 0 0 0 1.82-.33l.06-.06a2 2 0 1 1 2.83 2.83l-.06.06a1.65 1.65 0 0 0-.33 1.82V9a1.65 1.65 0 0 0 1.51 1H21a2 2 0 0 1 0 4h-.09a1.65 1.65 0 0 0-1.51 1z" />
          </svg>
          <span>Settings</span>
        </button>
        <button class="nav-item" type="button" data-section="about">
          <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" aria-hidden="true">
            <circle cx="12" cy="12" r="10" />
            <line x1="12" y1="16" x2="12" y2="12" />
            <line x1="12" y1="8" x2="12.01" y2="8" />
          </svg>
          <span>About</span>
        </button>
      </nav>

      <div class="sidebar-footer">
        <div class="status-box">
          <div class="status-line" id="sidebarStatus">
            <span class="dot"></span>
            <span id="sidebarStatusText">System Online</span>
          </div>
          <div class="status-meta mono">v1.0.0</div>
          <div class="status-meta mono">127.0.0.1:${port}</div>
          <div class="status-divider"></div>
          <div class="status-motto">Build Safer.<br />Monitor Smarter.</div>
          <div class="accent-bar-sm"></div>
        </div>
      </div>
    </aside>

    <main class="main-shell">
      <header class="topbar">
        <div class="header-title-wrap">
          <div class="header-bar"></div>
          <div>
            <h1>DepVac Live Safety Monitor</h1>
            <div class="header-sub">Real-time security &amp; policy enforcement dashboard</div>
          </div>
        </div>
        <div class="actions">
          <span class="pill pill-neutral mono" id="connPill"><span class="dot"></span><span id="connText">SSE: CONNECTING</span></span>
          <span class="pill pill-neutral mono" id="qllmPill">
            <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" aria-hidden="true">
              <polyline points="22 12 18 12 15 21 9 3 6 12 2 12" />
            </svg>
            <span id="qllmText">Q-LLM: STANDBY</span>
          </span>
          <button class="kill-btn" id="killBtn" type="button" aria-label="EMERGENCY KILL SWITCH">
            <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" aria-hidden="true">
              <circle cx="9" cy="12" r="1" />
              <circle cx="15" cy="12" r="1" />
              <path d="M8 20v2h8v-2" />
              <path d="m12.5 17-.5-1-.5 1h1z" />
              <path d="M16 20a2 2 0 0 0 1.56-3.25 8 8 0 1 0-11.12 0A2 2 0 0 0 8 20" />
            </svg>
            <span id="killBtnText">EMERGENCY KILL</span>
          </button>
        </div>
      </header>

      <section class="banner banner-killed" id="killedBanner" role="alert" aria-live="assertive">
        <div class="banner-left">
          <svg class="banner-icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" aria-hidden="true">
            <path d="m21.73 18-8-14a2 2 0 0 0-3.48 0l-8 14A2 2 0 0 0 4 21h16a2 2 0 0 0 1.73-3Z" />
            <line x1="12" y1="9" x2="12" y2="13" />
            <line x1="12" y1="17" x2="12.01" y2="17" />
          </svg>
          <div>
            <div class="banner-title">KILLED_BY_OPERATOR — EMERGENCY HALT ENGAGED</div>
            <div class="banner-detail mono" id="killedDetail">Worktree cleanup &amp; trace flush complete</div>
          </div>
        </div>
        <span class="pill pill-danger mono" id="killedLatency">LATENCY: --</span>
      </section>

      <section class="banner banner-degraded" id="degradedBanner" role="status" aria-live="polite">
        <div class="banner-left">
          <svg class="banner-icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" aria-hidden="true">
            <circle cx="12" cy="12" r="10" />
            <line x1="12" y1="16" x2="12" y2="12" />
            <line x1="12" y1="8" x2="12.01" y2="8" />
          </svg>
          <div>
            <div class="banner-title">QLLM_DEGRADED_DETERMINISTIC_ONLY</div>
            <div class="banner-detail" id="degradedDetail">Tool-free Q-LLM unavailable or failed schema validation; deterministic scanners and PolicyGate remain active.</div>
          </div>
        </div>
        <span class="pill pill-warn mono">FAIL-CLOSED ACTIVE</span>
      </section>

      <section class="metrics" id="metricsSection" aria-label="Execution Metrics">
        <div class="card card-stage" id="stageCard">
          <div class="card-icon" aria-hidden="true">
            <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2">
              <polyline points="16 18 22 12 16 6" />
              <polyline points="8 6 2 12 8 18" />
            </svg>
          </div>
          <div class="card-body">
            <div class="card-label">FSM Stage</div>
            <div class="card-val mono" id="stage">WAITING</div>
            <div class="card-sub mono" id="runMeta">No active run</div>
          </div>
        </div>

        <div class="card card-pids">
          <div class="card-icon" aria-hidden="true">
            <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2">
              <line x1="12" y1="20" x2="12" y2="10" />
              <line x1="18" y1="20" x2="18" y2="4" />
              <line x1="6" y1="20" x2="6" y2="16" />
            </svg>
          </div>
          <div class="card-body">
            <div class="card-label">Active PIDs</div>
            <div class="card-val mono" id="pids">0</div>
            <div class="card-sub" id="pidMeta">Tracked sandbox processes</div>
          </div>
        </div>

        <div class="card card-tokens">
          <div class="card-icon" aria-hidden="true">
            <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2">
              <polygon points="12 2 2 7 12 12 22 7 12 2" />
              <polyline points="2 17 12 22 22 17" />
              <polyline points="2 12 12 17 22 12" />
            </svg>
          </div>
          <div class="card-body">
            <div class="card-label">Tokens Used</div>
            <div class="card-val mono" id="tokens">0 / ${DEPVAC_LIMITS.MAX_TOKENS_PER_RUN}</div>
            <div class="meter-row">
              <div class="meter"><div class="meter-fill" id="tokensBar"></div></div>
              <span class="meter-pct mono" id="tokensPct">0%</span>
            </div>
          </div>
        </div>

        <div class="card card-cost">
          <div class="card-icon" aria-hidden="true">
            <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2">
              <line x1="12" y1="1" x2="12" y2="23" />
              <path d="M17 5H9.5a3.5 3.5 0 0 0 0 7h5a3.5 3.5 0 0 1 0 7H6" />
            </svg>
          </div>
          <div class="card-body">
            <div class="card-label">Cost (USD)</div>
            <div class="card-val mono" id="cost">$0.0000 / $${DEPVAC_LIMITS.MAX_COST_USD.toFixed(2)}</div>
            <div class="card-sub mono" id="policyMeta">Decision: PENDING</div>
          </div>
        </div>
      </section>

      <section class="stream-panel" id="streamPanel" aria-label="Live Safety Event Stream">
        <div class="stream-toolbar">
          <div class="filters" id="filterBar" role="tablist" aria-label="Event category filters">
            <button class="filter-btn active" type="button" data-filter="ALL">All (0)</button>
            <button class="filter-btn" type="button" data-filter="STATE">State (0)</button>
            <button class="filter-btn" type="button" data-filter="SCAN">Scan (0)</button>
            <button class="filter-btn" type="button" data-filter="POLICY">Policy (0)</button>
            <button class="filter-btn" type="button" data-filter="KILL">Kill (0)</button>
          </div>
          <div class="stream-controls">
            <div class="search-wrap">
              <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" aria-hidden="true">
                <circle cx="11" cy="11" r="8" />
                <line x1="21" y1="21" x2="16.65" y2="16.65" />
              </svg>
              <input class="search-input" id="searchInput" type="search" placeholder="Search events..." aria-label="Search events" />
            </div>
            <button class="clear-btn" id="clearBtn" type="button">
              <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" aria-hidden="true">
                <polyline points="3 6 5 6 21 6" />
                <path d="M19 6v14a2 2 0 0 1-2 2H7a2 2 0 0 1-2-2V6m3 0V4a2 2 0 0 1 2-2h4a2 2 0 0 1 2 2v2" />
              </svg>
              <span>Clear Log</span>
            </button>
          </div>
        </div>
        <div class="event-list" id="eventList">
          <div class="empty-state" id="emptyState">
            <strong>Waiting for DepVac pipeline events</strong>
            Connected to loopback <span class="mono">/api/events</span>. Run a scan or edit a watched file to stream live FSM, scan, policy, and safety telemetry.
          </div>
        </div>
      </section>

      <section class="info-panel" id="policiesPanel" aria-label="Enforced Policies">
        <h2>PolicyGate &amp; Hard Execution Limits</h2>
        <div class="info-grid">
          <div class="info-item">
            <div class="info-k">Max Tokens Per Run</div>
            <div class="info-v mono">${DEPVAC_LIMITS.MAX_TOKENS_PER_RUN} tokens</div>
          </div>
          <div class="info-item">
            <div class="info-k">Max Cost Per Run</div>
            <div class="info-v mono">$${DEPVAC_LIMITS.MAX_COST_USD.toFixed(2)} USD</div>
          </div>
          <div class="info-item">
            <div class="info-k">Q-LLM Isolation Mode</div>
            <div class="info-v">Tool-free JSON schema only; fail-closed fallback to deterministic scanners</div>
          </div>
          <div class="info-item">
            <div class="info-k">Remediation Gate</div>
            <div class="info-v">Isolated git worktree validation required before any workspace mutation</div>
          </div>
        </div>
      </section>

      <section class="info-panel" id="settingsPanel" aria-label="Monitor Settings">
        <h2>Loopback Monitor Configuration</h2>
        <div class="info-grid">
          <div class="info-item">
            <div class="info-k">Bind Address</div>
            <div class="info-v mono">127.0.0.1:${port}</div>
          </div>
          <div class="info-item">
            <div class="info-k">Telemetry Stream</div>
            <div class="info-v mono">GET /api/events (Secret-Scrubbed SSE)</div>
          </div>
          <div class="info-item">
            <div class="info-k">Emergency Kill Endpoint</div>
            <div class="info-v mono">POST /api/kill (Strict Host &amp; Origin Guard)</div>
          </div>
          <div class="info-item">
            <div class="info-k">Log Retention</div>
            <div class="info-v mono">Up to 200 recent events in client buffer</div>
          </div>
        </div>
      </section>

      <section class="info-panel" id="aboutPanel" aria-label="About DepVac">
        <h2>DepVac Live Safety Monitor</h2>
        <div class="info-grid">
          <div class="info-item">
            <div class="info-k">Version</div>
            <div class="info-v mono">v1.0.0</div>
          </div>
          <div class="info-item">
            <div class="info-k">Architecture</div>
            <div class="info-v">CaMeL-Lite dual-layer deterministic + tool-free Q-LLM pipeline</div>
          </div>
          <div class="info-item">
            <div class="info-k">Delivery</div>
            <div class="info-v">Zero-build loopback HTML/CSS/JS with zero external dependencies</div>
          </div>
          <div class="info-item">
            <div class="info-k">Safety Guarantee</div>
            <div class="info-v">Operator kill switch terminates tracked PIDs and flushes audit trace</div>
          </div>
        </div>
      </section>
    </main>
  </div>

  <script>
    const MAX_TOKENS = ${DEPVAC_LIMITS.MAX_TOKENS_PER_RUN};
    const MAX_COST = ${DEPVAC_LIMITS.MAX_COST_USD};
    const FILTER_LABELS = {
      ALL: "All",
      STATE: "State",
      SCAN: "Scan",
      POLICY: "Policy",
      KILL: "Kill"
    };
    const state = {
      section: "dashboard",
      filter: "ALL",
      query: "",
      entries: [],
      killed: false,
      degraded: false,
      disconnected: false,
      activeRunId: null
    };

    const el = {
      navList: document.getElementById("navList"),
      metricsSection: document.getElementById("metricsSection"),
      streamPanel: document.getElementById("streamPanel"),
      policiesPanel: document.getElementById("policiesPanel"),
      settingsPanel: document.getElementById("settingsPanel"),
      aboutPanel: document.getElementById("aboutPanel"),
      sidebarStatus: document.getElementById("sidebarStatus"),
      sidebarStatusText: document.getElementById("sidebarStatusText"),
      connPill: document.getElementById("connPill"),
      connText: document.getElementById("connText"),
      qllmPill: document.getElementById("qllmPill"),
      qllmText: document.getElementById("qllmText"),
      killBtn: document.getElementById("killBtn"),
      killBtnText: document.getElementById("killBtnText"),
      killedBanner: document.getElementById("killedBanner"),
      killedDetail: document.getElementById("killedDetail"),
      killedLatency: document.getElementById("killedLatency"),
      degradedBanner: document.getElementById("degradedBanner"),
      degradedDetail: document.getElementById("degradedDetail"),
      stageCard: document.getElementById("stageCard"),
      stage: document.getElementById("stage"),
      runMeta: document.getElementById("runMeta"),
      pids: document.getElementById("pids"),
      pidMeta: document.getElementById("pidMeta"),
      tokens: document.getElementById("tokens"),
      tokensBar: document.getElementById("tokensBar"),
      tokensPct: document.getElementById("tokensPct"),
      cost: document.getElementById("cost"),
      policyMeta: document.getElementById("policyMeta"),
      filterBar: document.getElementById("filterBar"),
      searchInput: document.getElementById("searchInput"),
      clearBtn: document.getElementById("clearBtn"),
      eventList: document.getElementById("eventList"),
      emptyState: document.getElementById("emptyState")
    };

    function switchSection(section) {
      state.section = section;
      const items = el.navList.querySelectorAll(".nav-item");
      for (const item of items) {
        item.classList.toggle("active", item.getAttribute("data-section") === section);
      }
      el.metricsSection.classList.toggle("is-hidden", section !== "dashboard");
      el.streamPanel.classList.toggle("is-hidden", section !== "dashboard" && section !== "logs");
      el.eventList.classList.toggle("expanded", section === "logs");
      el.policiesPanel.classList.toggle("visible", section === "policies");
      el.settingsPanel.classList.toggle("visible", section === "settings");
      el.aboutPanel.classList.toggle("visible", section === "about");
    }

    el.navList.addEventListener("click", (ev) => {
      const btn = ev.target.closest(".nav-item");
      if (!btn) return;
      const next = btn.getAttribute("data-section");
      if (next) switchSection(next);
    });

    function parsePayload(raw) {
      try {
        return JSON.parse(raw);
      } catch {
        return { message: String(raw) };
      }
    }

    function formatTime(isoOrUndef) {
      const d = isoOrUndef ? new Date(isoOrUndef) : new Date();
      if (Number.isNaN(d.getTime())) return "--:--:--";
      return d.toISOString().slice(11, 23);
    }

    function classifyEntry(eventType, data) {
      const stage = typeof data.stage === "string" ? data.stage : "";
      if (
        eventType === "KILL_SWITCH_EXECUTED" ||
        stage === "KILLED_BY_OPERATOR" ||
        stage === "ABORTED_OR_UNKNOWN" ||
        eventType.startsWith("KILL")
      ) {
        return { primary: "KILL", groups: ["ALL", "KILL", "STATE"] };
      }
      if (
        eventType === "SCAN_FINDING" ||
        eventType === "QLLM_CLAIM" ||
        eventType === "QLLM_DEGRADED_DETERMINISTIC_ONLY" ||
        stage === "DETECT_DETERMINISTIC" ||
        stage === "SCOPE_QLLM" ||
        stage === "SCAN_INCOMPLETE_UPSTREAM_ERROR" ||
        eventType.startsWith("SCAN")
      ) {
        return { primary: "SCAN", groups: ["ALL", "SCAN", "STATE"] };
      }
      if (
        eventType === "POLICY_PROPOSAL" ||
        stage === "POLICY_EVALUATE" ||
        stage === "PROPOSE_REMEDIATION" ||
        stage === "VALIDATE_ISOLATED" ||
        stage === "FINALIZE_CLEAN" ||
        stage === "FINALIZE_BLOCKED" ||
        stage === "FINALIZE_VACCINATED" ||
        stage === "PROPOSAL_FAILED_VALIDATION" ||
        eventType.startsWith("POLICY")
      ) {
        return { primary: "POLICY", groups: ["ALL", "POLICY", "STATE"] };
      }
      return { primary: "STATE", groups: ["ALL", "STATE"] };
    }

    function summarizeEntry(eventType, data) {
      if (eventType === "KILL_SWITCH_EXECUTED") {
        const surface = data.surface || "UNKNOWN";
        const lat = data.latency_ms !== undefined ? data.latency_ms + " ms" : "--";
        return "KILL_SWITCH_EXECUTED via " + surface + " (" + lat + ")";
      }
      if (eventType === "QLLM_DEGRADED_DETERMINISTIC_ONLY") {
        return "QLLM_DEGRADED_DETERMINISTIC_ONLY" + (data.reason ? " | " + data.reason : "");
      }
      if (eventType === "SCAN_FINDING") {
        const sev = data.severity ? "[" + data.severity + "] " : "";
        const code = data.code || "FINDING";
        const target = data.id ? " on " + data.id : "";
        return sev + code + target;
      }
      if (eventType === "QLLM_CLAIM") {
        const threat = data.semanticThreatClass || "CLAIM";
        const target = data.id || "target";
        const act = data.action ? " -> " + data.action : "";
        return "Q-LLM: " + threat + " on " + target + act;
      }
      if (eventType === "POLICY_PROPOSAL") {
        const st = data.status || "APPROVED";
        const act = data.action || "ACTION";
        const tgt = data.targetPath ? " on " + data.targetPath : "";
        return "Proposal " + st + ": " + act + tgt;
      }
      if (eventType === "HUD_LOG") {
        if (data.message) {
          return data.stage ? "[" + data.stage + "] " + data.message : data.message;
        }
        return data.stage || eventType;
      }
      if (data.stage) {
        let line = data.stage;
        if (data.decision) line += " | " + data.decision;
        if (data.effectiveSeverity) line += " (" + data.effectiveSeverity + ")";
        if (data.degradationCode === "QLLM_DEGRADED_DETERMINISTIC_ONLY") {
          line += " | QLLM_DEGRADED_DETERMINISTIC_ONLY";
        }
        return line;
      }
      return eventType + (data.status ? " | " + data.status : "");
    }

    function markDegraded(reason) {
      state.degraded = true;
      el.degradedBanner.classList.add("visible");
      if (reason) {
        el.degradedDetail.textContent = "Degraded reason: " + reason + " Deterministic scanners and PolicyGate remain active.";
      }
      el.qllmPill.className = "pill pill-warn mono";
      el.qllmText.textContent = "Q-LLM: DEGRADED (Deterministic Only)";
    }

    function markKilled(data) {
      state.killed = true;
      el.stage.textContent = "KILLED_BY_OPERATOR";
      el.stageCard.classList.remove("is-active");
      el.stageCard.classList.add("is-killed");
      el.sidebarStatus.classList.add("halted");
      el.sidebarStatusText.textContent = "System Halted";
      el.killBtn.disabled = true;
      el.killBtnText.textContent = "KILL ENGAGED";
      el.killedBanner.classList.add("visible");
      const lat = data && data.latency_ms !== undefined ? data.latency_ms + " MS" : "--";
      const surface = (data && data.surface) || "DASHBOARD_API";
      const pids = Array.isArray(data && data.killed_pids) ? data.killed_pids : [];
      el.killedLatency.textContent = "LATENCY: " + lat;
      el.killedDetail.textContent =
        "Surface=" +
        surface +
        " | Killed PIDs=" +
        (pids.length > 0 ? pids.join(", ") : "0") +
        " | Worktree cleanup & trace flush complete";
    }

    function resetRunState(resetMetrics) {
      state.killed = false;
      state.degraded = false;
      el.connPill.className = "pill pill-ok mono";
      el.connText.textContent = "SSE: LIVE";
      el.sidebarStatus.classList.remove("halted");
      el.sidebarStatusText.textContent = "System Online";
      el.killBtn.disabled = false;
      el.killBtn.className = "kill-btn";
      el.killBtn.removeAttribute("style");
      el.killBtnText.textContent = "EMERGENCY KILL";
      el.killedBanner.classList.remove("visible");
      el.killedLatency.textContent = "LATENCY: --";
      el.killedDetail.textContent = "Worktree cleanup & trace flush complete";
      el.degradedBanner.classList.remove("visible");
      el.degradedDetail.textContent =
        "Tool-free Q-LLM unavailable or failed schema validation; deterministic scanners and PolicyGate remain active.";
      el.qllmPill.className = "pill pill-neutral mono";
      el.qllmText.textContent = "Q-LLM: STANDBY";
      el.stageCard.classList.remove("is-killed", "is-active");
      if (resetMetrics) {
        el.stage.textContent = "WAITING";
        el.runMeta.textContent = "No active run";
        el.pids.textContent = "0";
        el.tokens.textContent = "0 / " + MAX_TOKENS;
        el.tokensBar.style.width = "0%";
        el.tokensBar.style.background = "";
        el.tokensPct.textContent = "0%";
        el.cost.textContent = "$0.0000 / $" + MAX_COST.toFixed(2);
        el.policyMeta.textContent = "Decision: PENDING";
      }
    }

    function applyMetrics(eventType, data) {
      const isKillEvent =
        eventType === "KILL_SWITCH_EXECUTED" || data.stage === "KILLED_BY_OPERATOR";
      const incomingRunId =
        typeof data.runId === "string" && data.runId.length > 0 ? data.runId : null;
      const isIngestTrigger =
        eventType === "INGEST_TRIGGER" ||
        data.stage === "INGEST_TRIGGER" ||
        data.event === "INGEST_TRIGGER" ||
        data.type === "INGEST_TRIGGER";
      const isNewRunId =
        incomingRunId !== null &&
        ((state.activeRunId !== null && incomingRunId !== state.activeRunId) ||
          (state.activeRunId === null && (state.killed || state.degraded)));

      if (!isKillEvent && (isIngestTrigger || isNewRunId)) {
        resetRunState(true);
        state.activeRunId = incomingRunId;
      } else if (incomingRunId !== null) {
        state.activeRunId = incomingRunId;
      }

      if (data.stage) {
        el.stage.textContent = data.stage;
        if (!state.killed) {
          const isAlertStage = data.stage === "KILLED_BY_OPERATOR" || data.stage === "FINALIZE_BLOCKED";
          el.stageCard.classList.toggle("is-killed", isAlertStage);
          el.stageCard.classList.toggle("is-active", !isAlertStage && data.stage !== "WAITING");
        }
      }
      if (data.runId) el.runMeta.textContent = "Run: " + data.runId;
      if (data.workspaceRoot && !data.runId) el.runMeta.textContent = data.workspaceRoot;
      if (data.activePids !== undefined) el.pids.textContent = String(data.activePids);

      if (data.tokensUsed !== undefined) {
        const toks = Number(data.tokensUsed) || 0;
        el.tokens.textContent = toks + " / " + MAX_TOKENS;
        const pct = Math.min(100, Math.round((toks / MAX_TOKENS) * 100));
        el.tokensBar.style.width = pct + "%";
        el.tokensPct.textContent = pct + "%";
        if (pct >= 85) el.tokensBar.style.background = "var(--red-bright)";
      }
      if (data.costUsd !== undefined) {
        const usd = Number(data.costUsd) || 0;
        el.cost.textContent = "$" + usd.toFixed(4) + " / $" + MAX_COST.toFixed(2);
      }
      if (data.decision) {
        const sev = data.effectiveSeverity ? " (" + data.effectiveSeverity + ")" : "";
        el.policyMeta.textContent = "Decision: " + data.decision + sev;
      }

      if (
        eventType === "QLLM_DEGRADED_DETERMINISTIC_ONLY" ||
        data.degradationCode === "QLLM_DEGRADED_DETERMINISTIC_ONLY" ||
        data.degraded === true
      ) {
        markDegraded(data.reason || data.degradationCode);
      } else if (data.stage === "SCOPE_QLLM" && data.tokensUsed !== undefined && !state.degraded) {
        el.qllmPill.className = "pill pill-ok mono";
        el.qllmText.textContent = "Q-LLM: ACTIVE (TOOL-FREE)";
      }

      if (eventType === "KILL_SWITCH_EXECUTED" || data.stage === "KILLED_BY_OPERATOR") {
        markKilled(data);
      }
    }

    function renderFilterCounts() {
      const counts = { ALL: 0, STATE: 0, SCAN: 0, POLICY: 0, KILL: 0 };
      for (const item of state.entries) {
        for (const g of item.groups) {
          if (counts[g] !== undefined) counts[g] += 1;
        }
      }
      const buttons = el.filterBar.querySelectorAll(".filter-btn");
      for (const btn of buttons) {
        const key = btn.getAttribute("data-filter");
        const label = FILTER_LABELS[key] || key;
        btn.textContent = label + " (" + (counts[key] ?? 0) + ")";
        btn.classList.toggle("active", key === state.filter);
      }
    }

    function buildEntryNode(entry) {
      const row = document.createElement("div");
      row.className = "event-row";

      const timeEl = document.createElement("div");
      timeEl.className = "ev-time mono";
      timeEl.textContent = entry.time;

      const badgeWrap = document.createElement("div");
      const badgeEl = document.createElement("span");
      badgeEl.className = "ev-badge badge-" + entry.primary + " mono";
      badgeEl.textContent = entry.primary;
      badgeWrap.appendChild(badgeEl);

      const mainEl = document.createElement("div");
      mainEl.className = "ev-main";

      const titleEl = document.createElement("div");
      titleEl.className = "ev-title";
      titleEl.textContent = entry.summary;
      mainEl.appendChild(titleEl);

      const d = entry.data || {};
      const detailText =
        typeof d.summary === "string" && d.summary && d.summary !== entry.summary
          ? d.summary
          : typeof d.detail === "string" && d.detail && d.detail !== entry.summary
            ? d.detail
            : typeof d.error === "string" && d.error
              ? d.error
              : "";
      if (detailText) {
        const detailEl = document.createElement("div");
        detailEl.className = "ev-detail";
        detailEl.textContent = detailText;
        mainEl.appendChild(detailEl);
      }

      const kvPairs = [];
      if (d.runId) kvPairs.push(["run", d.runId]);
      if (d.ecosystem) kvPairs.push(["eco", d.ecosystem]);
      if (d.source) kvPairs.push(["source", d.source]);
      if (d.severity) kvPairs.push(["severity", d.severity]);
      if (d.code) kvPairs.push(["code", d.code]);
      if (d.blastRadius) kvPairs.push(["blast", d.blastRadius]);
      if (d.targetPath || d.file) kvPairs.push(["target", d.targetPath || d.file]);
      if (d.validationTier) kvPairs.push(["tier", d.validationTier]);
      if (d.branchName) kvPairs.push(["branch", d.branchName]);
      if (d.tracePath) kvPairs.push(["trace", d.tracePath]);
      if (d.command) kvPairs.push(["cmd", d.command]);
      if (d.findingsCount !== undefined) kvPairs.push(["findings", String(d.findingsCount)]);
      if (d.approvedProposals !== undefined) kvPairs.push(["proposals", String(d.approvedProposals)]);
      if (d.tokensUsed !== undefined) kvPairs.push(["tokens", String(d.tokensUsed)]);
      if (d.costUsd !== undefined) kvPairs.push(["cost", "$" + Number(d.costUsd).toFixed(4)]);
      if (d.latency_ms !== undefined) kvPairs.push(["latency", d.latency_ms + "ms"]);
      if (Array.isArray(d.killed_pids)) kvPairs.push(["killed_pids", String(d.killed_pids.length)]);

      if (kvPairs.length > 0) {
        const metaEl = document.createElement("div");
        metaEl.className = "ev-meta mono";
        for (const [k, v] of kvPairs) {
          const span = document.createElement("span");
          span.className = "ev-kv";
          span.textContent = k + "=" + v;
          metaEl.appendChild(span);
        }
        mainEl.appendChild(metaEl);
      }

      const statusEl = document.createElement("div");
      statusEl.className = "ev-status";
      let statusLabel = "Completed";
      const stStage = typeof d.stage === "string" ? d.stage : "";
      if (entry.primary === "KILL") {
        statusEl.classList.add("status-halted");
        statusLabel = "Halted";
      } else if (
        stStage === "FINALIZE_BLOCKED" ||
        stStage === "PROPOSAL_FAILED_VALIDATION" ||
        stStage === "SCAN_INCOMPLETE_UPSTREAM_ERROR" ||
        d.status === "DENIED" ||
        d.severity === "CRITICAL" ||
        d.severity === "HIGH"
      ) {
        statusEl.classList.add("status-halted");
        statusLabel = d.severity ? d.severity : (d.status === "DENIED" ? "Denied" : "Blocked");
      } else if (
        d.degraded === true ||
        d.degradationCode === "QLLM_DEGRADED_DETERMINISTIC_ONLY" ||
        d.severity === "MEDIUM"
      ) {
        statusEl.classList.add("status-degraded");
        statusLabel = d.severity === "MEDIUM" ? "MEDIUM" : "Degraded";
      } else if (
        stStage === "INGEST_TRIGGER" ||
        stStage === "DETECT_DETERMINISTIC" ||
        stStage === "SCOPE_QLLM" ||
        stStage === "POLICY_EVALUATE" ||
        stStage === "PROPOSE_REMEDIATION" ||
        stStage === "VALIDATE_ISOLATED" ||
        stStage === "WATCHING"
      ) {
        statusEl.classList.add("status-active");
        statusLabel = stStage === "WATCHING" ? "Watching" : "Active";
      }
      const statusDot = document.createElement("span");
      statusDot.className = "dot";
      const statusText = document.createElement("span");
      statusText.textContent = statusLabel;
      statusEl.appendChild(statusDot);
      statusEl.appendChild(statusText);

      row.appendChild(timeEl);
      row.appendChild(badgeWrap);
      row.appendChild(mainEl);
      row.appendChild(statusEl);
      return row;
    }

    function matchesSearch(item, q) {
      if (!q) return true;
      const needle = q.toLowerCase();
      if (item.summary.toLowerCase().includes(needle)) return true;
      if (item.primary.toLowerCase().includes(needle)) return true;
      const d = item.data || {};
      const fields = [
        d.runId,
        d.stage,
        d.decision,
        d.code,
        d.id,
        d.source,
        d.severity,
        d.ecosystem,
        d.message,
        d.detail,
        d.summary,
        d.command,
        d.file,
        d.targetPath,
        d.branchName,
        d.tracePath,
        d.semanticThreatClass
      ];
      for (const f of fields) {
        if (typeof f === "string" && f.toLowerCase().includes(needle)) return true;
      }
      return false;
    }

    function renderEntries() {
      renderFilterCounts();
      const visible = state.entries.filter(
        (item) => item.groups.includes(state.filter) && matchesSearch(item, state.query)
      );
      el.eventList.replaceChildren();
      if (visible.length === 0) {
        el.emptyState.style.display = "block";
        el.eventList.appendChild(el.emptyState);
        return;
      }
      for (const item of visible) {
        el.eventList.appendChild(buildEntryNode(item));
      }
      el.eventList.scrollTop = el.eventList.scrollHeight;
    }

    function recordEvent(eventType, rawData) {
      const data = parsePayload(rawData);
      applyMetrics(eventType, data);
      const cls = classifyEntry(eventType, data);
      state.entries.push({
        time: formatTime(data.timestamp),
        primary: cls.primary,
        groups: cls.groups,
        summary: summarizeEntry(eventType, data),
        data
      });
      if (state.entries.length > 200) {
        state.entries.shift();
      }
      renderEntries();
    }

    el.filterBar.addEventListener("click", (ev) => {
      const btn = ev.target.closest(".filter-btn");
      if (!btn) return;
      const next = btn.getAttribute("data-filter");
      if (next) {
        state.filter = next;
        renderEntries();
      }
    });

    el.searchInput.addEventListener("input", () => {
      state.query = el.searchInput.value.trim();
      renderEntries();
    });

    el.clearBtn.addEventListener("click", () => {
      state.entries.length = 0;
      renderEntries();
    });

    const es = new EventSource("/api/events");
    es.onopen = () => {
      if (state.killed || state.degraded || state.disconnected) {
        state.activeRunId = null;
        resetRunState(true);
      } else {
        el.connPill.className = "pill pill-ok mono";
        el.connText.textContent = "SSE: LIVE";
        el.sidebarStatus.classList.remove("halted");
        el.sidebarStatusText.textContent = "System Online";
      }
      state.disconnected = false;
    };
    es.onerror = () => {
      state.disconnected = true;
      el.connPill.className = state.killed ? "pill pill-warn mono" : "pill pill-neutral mono";
      el.connText.textContent = state.killed ? "SSE: HALTED" : "SSE: RECONNECTING";
    };
    es.onmessage = (ev) => recordEvent("MESSAGE", ev.data);
    es.addEventListener("INGEST_TRIGGER", (ev) => recordEvent("INGEST_TRIGGER", ev.data));
    es.addEventListener("STATE_UPDATE", (ev) => recordEvent("STATE_UPDATE", ev.data));
    es.addEventListener("HUD_LOG", (ev) => recordEvent("HUD_LOG", ev.data));
    es.addEventListener("SCAN_FINDING", (ev) => recordEvent("SCAN_FINDING", ev.data));
    es.addEventListener("QLLM_CLAIM", (ev) => recordEvent("QLLM_CLAIM", ev.data));
    es.addEventListener("POLICY_PROPOSAL", (ev) => recordEvent("POLICY_PROPOSAL", ev.data));
    es.addEventListener("KILL_SWITCH_EXECUTED", (ev) => recordEvent("KILL_SWITCH_EXECUTED", ev.data));
    es.addEventListener("QLLM_DEGRADED_DETERMINISTIC_ONLY", (ev) =>
      recordEvent("QLLM_DEGRADED_DETERMINISTIC_ONLY", ev.data)
    );

    el.killBtn.addEventListener("click", async () => {
      el.killBtn.disabled = true;
      try {
        const res = await fetch("/api/kill", { method: "POST" });
        const text = await res.text();
        recordEvent("KILL_SWITCH_EXECUTED", text);
      } catch (err) {
        recordEvent("KILL_SWITCH_EXECUTED", JSON.stringify({
          surface: "DASHBOARD_API",
          reason: err instanceof Error ? err.message : String(err)
        }));
      }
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
    const stampedPayload =
      payload !== null &&
      typeof payload === "object" &&
      !Array.isArray(payload) &&
      !("timestamp" in payload)
        ? { timestamp: new Date().toISOString(), ...payload }
        : payload;
    const scrubbed = redactSecrets(stampedPayload);
    const frame = `event: ${eventType}\ndata: ${JSON.stringify(scrubbed)}\n\n`;
    this.recentFrames.push(frame);
    if (this.recentFrames.length > MAX_RECENT_FRAMES) {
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

      if (req.method === "POST" && urlPath === "/api/events") {
        if (!this.isValidLoopbackRequest(req)) {
          res.writeHead(403, { "content-type": "application/json" });
          res.end(JSON.stringify({ error: "FORBIDDEN_CROSS_ORIGIN" }));
          return;
        }

        let size = 0;
        let aborted = false;
        const chunks: Buffer[] = [];
        req.on("data", (chunk: Buffer) => {
          size += chunk.length;
          if (size > MAX_INGEST_BODY_BYTES) {
            aborted = true;
            if (!res.writableEnded) {
              res.writeHead(413, { "content-type": "application/json" });
              res.end(JSON.stringify({ error: "PAYLOAD_TOO_LARGE" }));
            }
            req.destroy();
            return;
          }
          chunks.push(chunk);
        });
        req.on("end", () => {
          if (aborted || res.writableEnded) return;
          try {
            const raw = Buffer.concat(chunks).toString("utf8");
            const parsed = JSON.parse(raw) as Record<string, unknown>;
            const eventType =
              typeof parsed.event === "string" &&
              /^[A-Za-z0-9_:-]{1,64}$/.test(parsed.event)
                ? parsed.event
                : "STATE_UPDATE";
            const payload = parsed.data !== undefined ? parsed.data : parsed;
            this.emitEvent(eventType, payload);
            res.writeHead(200, { "content-type": "application/json" });
            res.end(JSON.stringify({ ok: true }));
          } catch {
            res.writeHead(400, { "content-type": "application/json" });
            res.end(JSON.stringify({ error: "INVALID_JSON" }));
          }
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

