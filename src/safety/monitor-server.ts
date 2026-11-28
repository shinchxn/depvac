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
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>DepVac Live Safety Monitor</title>
  <style>
    :root {
      --bg: #0b0f14;
      --surface: #11161d;
      --surface-alt: #161c24;
      --border: #242d3a;
      --border-strong: #334155;
      --text: #e6edf3;
      --muted: #8b949e;
      --emerald: #10b981;
      --emerald-bg: #06281e;
      --emerald-border: #115e46;
      --amber: #f59e0b;
      --amber-bg: #271a06;
      --amber-border: #78480a;
      --rose: #f43f5e;
      --rose-bg: #2a0a12;
      --rose-border: #881337;
      --slate-bg: #1c2430;
      --mono: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
      --sans: ui-sans-serif, system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif;
    }
    * { box-sizing: border-box; }
    body {
      margin: 0;
      padding: 20px 24px 32px;
      background: var(--bg);
      color: var(--text);
      font-family: var(--sans);
      line-height: 1.45;
      -webkit-font-smoothing: antialiased;
    }
    .shell { max-width: 1200px; margin: 0 auto; display: flex; flex-direction: column; gap: 14px; }
    .mono { font-family: var(--mono); font-variant-numeric: tabular-nums; }
    .topbar {
      display: flex;
      justify-content: space-between;
      align-items: center;
      gap: 16px;
      flex-wrap: wrap;
      background: var(--surface);
      border: 1px solid var(--border);
      border-radius: 6px;
      padding: 14px 18px;
    }
    .brand h1 { margin: 0; font-size: 16px; font-weight: 600; letter-spacing: 0.01em; }
    .subline {
      margin-top: 4px;
      display: flex;
      align-items: center;
      gap: 10px;
      flex-wrap: wrap;
      font-size: 12px;
      color: var(--muted);
    }
    .pill {
      display: inline-flex;
      align-items: center;
      gap: 6px;
      padding: 2px 8px;
      border-radius: 4px;
      border: 1px solid var(--border);
      background: var(--surface-alt);
      font-size: 11px;
      font-weight: 600;
      letter-spacing: 0.03em;
      text-transform: uppercase;
    }
    .pill-ok { color: var(--emerald); background: var(--emerald-bg); border-color: var(--emerald-border); }
    .pill-warn { color: var(--amber); background: var(--amber-bg); border-color: var(--amber-border); }
    .pill-danger { color: var(--rose); background: var(--rose-bg); border-color: var(--rose-border); }
    .pill-neutral { color: var(--muted); background: var(--slate-bg); border-color: var(--border); }
    .dot { width: 6px; height: 6px; border-radius: 999px; background: currentColor; }
    .actions { display: flex; align-items: center; gap: 10px; }
    .kill-btn {
      background: #be123c;
      color: #fff1f2;
      border: 1px solid #f43f5e;
      padding: 10px 16px;
      font-family: var(--mono);
      font-size: 12px;
      font-weight: 700;
      letter-spacing: 0.04em;
      border-radius: 5px;
      cursor: pointer;
    }
    .kill-btn:hover:not(:disabled) { background: #9f1239; }
    .kill-btn:disabled { opacity: 0.6; cursor: not-allowed; }
    .banner {
      display: none;
      padding: 12px 16px;
      border-radius: 6px;
      border: 1px solid var(--border);
      font-size: 13px;
    }
    .banner.visible { display: flex; justify-content: space-between; align-items: center; gap: 12px; flex-wrap: wrap; }
    .banner-killed {
      background: var(--rose-bg);
      border-color: var(--rose-border);
      color: #ffe4e6;
    }
    .banner-degraded {
      background: var(--amber-bg);
      border-color: var(--amber-border);
      color: #fef3c7;
    }
    .banner-title { font-family: var(--mono); font-weight: 700; font-size: 12px; letter-spacing: 0.04em; }
    .banner-detail { font-size: 12px; color: var(--text); opacity: 0.9; }
    .metrics {
      display: grid;
      grid-template-columns: repeat(4, minmax(0, 1fr));
      gap: 12px;
    }
    @media (max-width: 820px) {
      .metrics { grid-template-columns: repeat(2, minmax(0, 1fr)); }
    }
    .card {
      background: var(--surface);
      border: 1px solid var(--border);
      border-radius: 6px;
      padding: 12px 14px;
      display: flex;
      flex-direction: column;
      gap: 6px;
    }
    .card-label {
      font-size: 11px;
      font-weight: 600;
      text-transform: uppercase;
      letter-spacing: 0.05em;
      color: var(--muted);
    }
    .card-val { font-size: 16px; font-weight: 600; color: var(--text); word-break: break-word; }
    .card-sub { font-size: 11px; color: var(--muted); }
    .meter {
      height: 3px;
      width: 100%;
      background: var(--surface-alt);
      border: 1px solid var(--border);
      border-radius: 2px;
      overflow: hidden;
    }
    .meter-fill { height: 100%; width: 0%; background: var(--emerald); transition: width 150ms ease; }
    .stream-panel {
      background: var(--surface);
      border: 1px solid var(--border);
      border-radius: 6px;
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
      padding: 10px 14px;
      background: var(--surface-alt);
      border-bottom: 1px solid var(--border);
    }
    .filters { display: flex; gap: 6px; flex-wrap: wrap; }
    .filter-btn {
      background: var(--surface);
      color: var(--muted);
      border: 1px solid var(--border);
      padding: 4px 10px;
      border-radius: 4px;
      font-family: var(--mono);
      font-size: 11px;
      font-weight: 600;
      cursor: pointer;
    }
    .filter-btn:hover { border-color: var(--border-strong); color: var(--text); }
    .filter-btn.active {
      background: var(--slate-bg);
      color: var(--text);
      border-color: var(--border-strong);
    }
    .clear-btn {
      background: transparent;
      color: var(--muted);
      border: 1px solid var(--border);
      padding: 4px 10px;
      border-radius: 4px;
      font-family: var(--mono);
      font-size: 11px;
      cursor: pointer;
    }
    .clear-btn:hover { color: var(--text); border-color: var(--border-strong); }
    .event-list {
      min-height: 320px;
      max-height: 460px;
      overflow-y: auto;
      display: flex;
      flex-direction: column;
    }
    .empty-state {
      padding: 48px 20px;
      text-align: center;
      color: var(--muted);
      font-size: 13px;
    }
    .empty-state strong { display: block; color: var(--text); font-weight: 600; margin-bottom: 6px; }
    .event-row {
      display: grid;
      grid-template-columns: 92px 74px minmax(0, 1fr);
      gap: 12px;
      align-items: start;
      padding: 10px 14px;
      border-bottom: 1px solid var(--border);
      font-size: 12px;
    }
    .event-row:last-child { border-bottom: none; }
    .ev-time { color: var(--muted); font-size: 11px; padding-top: 2px; }
    .ev-badge {
      display: inline-block;
      text-align: center;
      padding: 2px 6px;
      border-radius: 4px;
      border: 1px solid var(--border);
      font-size: 10px;
      font-weight: 700;
      letter-spacing: 0.04em;
    }
    .badge-STATE { color: #cbd5e1; background: var(--slate-bg); border-color: var(--border-strong); }
    .badge-SCAN { color: var(--amber); background: var(--amber-bg); border-color: var(--amber-border); }
    .badge-POLICY { color: var(--emerald); background: var(--emerald-bg); border-color: var(--emerald-border); }
    .badge-KILL { color: var(--rose); background: var(--rose-bg); border-color: var(--rose-border); }
    .ev-main { min-width: 0; display: flex; flex-direction: column; gap: 4px; }
    .ev-title { font-weight: 600; color: var(--text); word-break: break-word; }
    .ev-meta {
      display: flex;
      gap: 10px;
      flex-wrap: wrap;
      font-size: 11px;
      color: var(--muted);
    }
    .ev-kv {
      background: var(--surface-alt);
      border: 1px solid var(--border);
      border-radius: 3px;
      padding: 1px 6px;
    }
  </style>
</head>
<body>
  <main class="shell">
    <header class="topbar">
      <div class="brand">
        <h1>DepVac Live Safety Monitor</h1>
        <div class="subline">
          <span class="mono">127.0.0.1:${port}</span>
          <span>CaMeL-Lite Control Plane</span>
          <span class="pill pill-neutral mono" id="connPill"><span class="dot"></span><span id="connText">SSE: CONNECTING</span></span>
          <span class="pill pill-neutral mono" id="qllmPill">Q-LLM: STANDBY</span>
        </div>
      </div>
      <div class="actions">
        <button class="kill-btn" id="killBtn" type="button">EMERGENCY KILL SWITCH</button>
      </div>
    </header>

    <section class="banner banner-killed" id="killedBanner" role="alert" aria-live="assertive">
      <div>
        <div class="banner-title">KILLED_BY_OPERATOR — EMERGENCY HALT ENGAGED</div>
        <div class="banner-detail mono" id="killedDetail">Process tree terminated and isolated worktrees cleaned.</div>
      </div>
      <span class="pill pill-danger mono" id="killedLatency">LATENCY: --</span>
    </section>

    <section class="banner banner-degraded" id="degradedBanner" role="status" aria-live="polite">
      <div>
        <div class="banner-title">QLLM_DEGRADED_DETERMINISTIC_ONLY</div>
        <div class="banner-detail" id="degradedDetail">Tool-free Q-LLM unavailable or failed schema validation; deterministic scanners and PolicyGate remain strictly enforced.</div>
      </div>
      <span class="pill pill-warn mono">FAIL-CLOSED ACTIVE</span>
    </section>

    <section class="metrics" aria-label="Execution Metrics">
      <div class="card">
        <div class="card-label">FSM Stage</div>
        <div class="card-val mono" id="stage">WAITING</div>
        <div class="card-sub mono" id="runMeta">No active run</div>
      </div>
      <div class="card">
        <div class="card-label">Active PIDs</div>
        <div class="card-val mono" id="pids">0</div>
        <div class="card-sub" id="pidMeta">Tracked sandbox processes</div>
      </div>
      <div class="card">
        <div class="card-label">Tokens Used</div>
        <div class="card-val mono" id="tokens">0 / 8000</div>
        <div class="meter"><div class="meter-fill" id="tokensBar"></div></div>
      </div>
      <div class="card">
        <div class="card-label">Cost (USD)</div>
        <div class="card-val mono" id="cost">$0.0000 / $0.05</div>
        <div class="card-sub mono" id="policyMeta">Decision: PENDING</div>
      </div>
    </section>

    <section class="stream-panel" aria-label="Live Safety Event Stream">
      <div class="stream-toolbar">
        <div class="filters" id="filterBar" role="tablist" aria-label="Event category filters">
          <button class="filter-btn active" type="button" data-filter="ALL">ALL (0)</button>
          <button class="filter-btn" type="button" data-filter="STATE">STATE (0)</button>
          <button class="filter-btn" type="button" data-filter="SCAN">SCAN (0)</button>
          <button class="filter-btn" type="button" data-filter="POLICY">POLICY (0)</button>
          <button class="filter-btn" type="button" data-filter="KILL">KILL (0)</button>
        </div>
        <button class="clear-btn" id="clearBtn" type="button">CLEAR LOG</button>
      </div>
      <div class="event-list" id="eventList">
        <div class="empty-state" id="emptyState">
          <strong>Waiting for DepVac pipeline events</strong>
          Connected to loopback <span class="mono">/api/events</span>. Run a scan or edit a watched file to stream live FSM, scan, policy, and safety telemetry.
        </div>
      </div>
    </section>
  </main>

  <script>
    const MAX_TOKENS = ${DEPVAC_LIMITS.MAX_TOKENS_PER_RUN};
    const MAX_COST = ${DEPVAC_LIMITS.MAX_COST_USD};
    const state = {
      filter: "ALL",
      entries: [],
      killed: false,
      degraded: false
    };

    const el = {
      connPill: document.getElementById("connPill"),
      connText: document.getElementById("connText"),
      qllmPill: document.getElementById("qllmPill"),
      killBtn: document.getElementById("killBtn"),
      killedBanner: document.getElementById("killedBanner"),
      killedDetail: document.getElementById("killedDetail"),
      killedLatency: document.getElementById("killedLatency"),
      degradedBanner: document.getElementById("degradedBanner"),
      degradedDetail: document.getElementById("degradedDetail"),
      stage: document.getElementById("stage"),
      runMeta: document.getElementById("runMeta"),
      pids: document.getElementById("pids"),
      pidMeta: document.getElementById("pidMeta"),
      tokens: document.getElementById("tokens"),
      tokensBar: document.getElementById("tokensBar"),
      cost: document.getElementById("cost"),
      policyMeta: document.getElementById("policyMeta"),
      filterBar: document.getElementById("filterBar"),
      clearBtn: document.getElementById("clearBtn"),
      eventList: document.getElementById("eventList"),
      emptyState: document.getElementById("emptyState")
    };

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
        eventType === "QLLM_DEGRADED_DETERMINISTIC_ONLY" ||
        stage === "DETECT_DETERMINISTIC" ||
        stage === "SCOPE_QLLM" ||
        stage === "SCAN_INCOMPLETE_UPSTREAM_ERROR" ||
        eventType.startsWith("SCAN")
      ) {
        return { primary: "SCAN", groups: ["ALL", "SCAN", "STATE"] };
      }
      if (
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
        return "QLLM_DEGRADED_DETERMINISTIC_ONLY" + (data.reason ? " — " + data.reason : "");
      }
      if (data.stage) {
        let line = data.stage;
        if (data.decision) line += " — " + data.decision;
        if (data.effectiveSeverity) line += " (" + data.effectiveSeverity + ")";
        if (data.degradationCode === "QLLM_DEGRADED_DETERMINISTIC_ONLY") {
          line += " [QLLM_DEGRADED_DETERMINISTIC_ONLY]";
        }
        return line;
      }
      return eventType + (data.status ? " — " + data.status : "");
    }

    function markDegraded(reason) {
      state.degraded = true;
      el.degradedBanner.classList.add("visible");
      if (reason) {
        el.degradedDetail.textContent = "Degraded reason: " + reason + " Deterministic scanners and PolicyGate remain active.";
      }
      el.qllmPill.className = "pill pill-warn mono";
      el.qllmPill.textContent = "Q-LLM: DEGRADED (DETERMINISTIC ONLY)";
    }

    function markKilled(data) {
      state.killed = true;
      el.stage.textContent = "KILLED_BY_OPERATOR";
      el.killBtn.disabled = true;
      el.killBtn.textContent = "KILL ENGAGED";
      el.killedBanner.classList.add("visible");
      const lat = data && data.latency_ms !== undefined ? data.latency_ms + " ms" : "--";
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

    function applyMetrics(eventType, data) {
      if (data.stage) el.stage.textContent = data.stage;
      if (data.runId) el.runMeta.textContent = "Run: " + data.runId;
      if (data.workspaceRoot && !data.runId) el.runMeta.textContent = data.workspaceRoot;
      if (data.activePids !== undefined) el.pids.textContent = String(data.activePids);

      if (data.tokensUsed !== undefined) {
        const toks = Number(data.tokensUsed) || 0;
        el.tokens.textContent = toks + " / " + MAX_TOKENS;
        const pct = Math.min(100, Math.round((toks / MAX_TOKENS) * 100));
        el.tokensBar.style.width = pct + "%";
        if (pct >= 85) el.tokensBar.style.background = "var(--amber)";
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
        el.qllmPill.textContent = "Q-LLM: ACTIVE (TOOL-FREE)";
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
        btn.textContent = key + " (" + (counts[key] ?? 0) + ")";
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

      const kvPairs = [];
      const d = entry.data || {};
      if (d.runId) kvPairs.push(["run", d.runId]);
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

      row.appendChild(timeEl);
      row.appendChild(badgeWrap);
      row.appendChild(mainEl);
      return row;
    }

    function renderEntries() {
      renderFilterCounts();
      const visible = state.entries.filter((item) => item.groups.includes(state.filter));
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

    el.clearBtn.addEventListener("click", () => {
      state.entries.length = 0;
      renderEntries();
    });

    const es = new EventSource("/api/events");
    es.onopen = () => {
      el.connPill.className = "pill pill-ok mono";
      el.connText.textContent = "SSE: CONNECTED";
    };
    es.onerror = () => {
      el.connPill.className = "pill pill-neutral mono";
      el.connText.textContent = state.killed ? "SSE: HALTED" : "SSE: CLOSED / RECONNECTING";
    };
    es.onmessage = (ev) => recordEvent("MESSAGE", ev.data);
    es.addEventListener("STATE_UPDATE", (ev) => recordEvent("STATE_UPDATE", ev.data));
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

