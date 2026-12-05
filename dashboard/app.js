// NetGuard dashboard. Plain JavaScript: one REST load at start, then live updates over the WebSocket.
// Everything shown from alerts is set with textContent, never innerHTML: evidence can contain
// the attacker's own text (e.g. "<script>"), and the dashboard must not be the XSS victim.
"use strict";

const PROTOS = ["TCP", "UDP", "ICMP", "ARP", "OTHER"];
const PROTO_COLOURS = { TCP: "#22d3ee", UDP: "#a78bfa", ICMP: "#fbbf24", ARP: "#34d399", OTHER: "#94a3b8" };
const SEV = {
  LOW: "bg-sky-500/15 text-sky-300",
  MEDIUM: "bg-amber-500/15 text-amber-300",
  HIGH: "bg-red-500/15 text-red-300",
  CRITICAL: "bg-fuchsia-500/20 text-fuchsia-300",
};
const MAX_FEED = 100;
const POINTS = 60;

const $ = (id) => document.getElementById(id);
const state = { blocks: new Map(), latencies: [], feed: [] };

function el(tag, cls, text) {
  const e = document.createElement(tag);
  if (cls) e.className = cls;
  if (text !== undefined && text !== null) e.textContent = String(text);
  return e;
}
const fmtTime = (ts) => new Date(ts * 1000).toLocaleTimeString([], { hour12: false });
const fmtNum = (n) => Number(n || 0).toLocaleString();
const hostOf = (key) => (key || "").replace(/^(ip|mac):/, "");

async function api(path, opts = {}) {
  // Actions (POST) must carry X-NetGuard: 1. Other websites can't add it, so they can't act for us.
  const r = await fetch(path, { ...opts, headers: { "X-NetGuard": "1", ...(opts.headers || {}) } });
  if (!r.ok) throw new Error(`${r.status} ${await r.text()}`);
  const type = r.headers.get("content-type") || "";
  return type.includes("json") ? r.json() : r.text();
}

function toast(text, kind = "info") {
  const colours = { info: "bg-slate-800", block: "bg-red-600", ok: "bg-emerald-600", err: "bg-amber-600" };
  const t = el("div", `${colours[kind]} text-white text-sm rounded-lg shadow-lg px-4 py-2 max-w-sm`, text);
  $("toasts").appendChild(t);
  setTimeout(() => t.remove(), 4000);
}

async function copyText(text) {
  // navigator.clipboard only works on localhost/HTTPS; fall back to a hidden textarea otherwise.
  try {
    await navigator.clipboard.writeText(text);
  } catch {
    const ta = el("textarea");
    ta.value = text;
    ta.style.position = "fixed";
    ta.style.opacity = "0";
    document.body.appendChild(ta);
    ta.select();
    document.execCommand("copy");
    ta.remove();
  }
  toast("Copied to clipboard", "ok");
}

// ---------------------------------------------------------------- traffic chart
const chart = new Chart($("traffic"), {
  type: "line",
  data: {
    labels: Array(POINTS).fill(""),
    datasets: PROTOS.map((p) => ({
      label: p, data: Array(POINTS).fill(0), borderColor: PROTO_COLOURS[p],
      backgroundColor: PROTO_COLOURS[p] + "22", borderWidth: 2, pointRadius: 0, tension: 0.3, fill: false,
    })),
  },
  options: {
    animation: false, responsive: true, maintainAspectRatio: false,
    interaction: { mode: "index", intersect: false },
    scales: {
      x: { ticks: { color: "#64748b", maxTicksLimit: 7 }, grid: { color: "#1e293b" } },
      y: { beginAtZero: true, ticks: { color: "#64748b" }, grid: { color: "#1e293b" } },
    },
    plugins: { legend: { labels: { color: "#cbd5e1", boxWidth: 12 } } },
  },
});

function pushTraffic(row) {
  chart.data.labels.push(fmtTime(row.ts));
  chart.data.labels.shift();
  chart.data.datasets.forEach((ds) => { ds.data.push(row.counts[ds.label] || 0); ds.data.shift(); });
  chart.update("none");
  $("k-pps").textContent = fmtNum(row.packets);
}

// ---------------------------------------------------------------- alerts
function alertRow(a, flash) {
  const li = el("li", "py-2.5 px-1" + (flash ? " flash" : ""));
  const top = el("div", "flex items-center gap-2 flex-wrap");
  top.append(
    el("span", `text-[11px] font-semibold px-2 py-0.5 rounded ${SEV[a.severity] || ""}`, a.severity),
    el("span", "font-medium", a.attack),
    el("span", "text-xs text-slate-400", `${a.src_ip || a.src_mac || "?"} → ${a.dst_ip || "?"}`),
    el("span", "ml-auto text-xs text-slate-500", fmtTime(a.ts)),
  );
  const mid = el("div", "text-xs text-slate-400 mt-1 break-all", a.evidence);
  const bottom = el("div", "flex items-center gap-3 mt-1 text-xs");
  bottom.append(el("span", "text-slate-500", `risk ${a.risk_score}`),
    el("span", a.action.startsWith("BLOCKED") ? "text-red-400 font-medium" : "text-slate-500", a.action),
    el("span", "text-slate-600", a.layer));
  if (a.cisco_acl) {
    const b = el("button", "ml-auto text-cyan-400 hover:text-cyan-300", "copy ACL");
    b.onclick = () => copyText(a.cisco_acl);
    bottom.append(b);
  }
  li.append(top, mid, bottom);
  return li;
}

function filterFeed() {
  const query = $("feed-query").value.trim().toLowerCase();
  const severity = $("feed-severity").value;
  let visible = 0;
  for (const { alert, row } of state.feed) {
    const searchable = [alert.attack, alert.src_ip, alert.src_mac, alert.dst_ip, alert.evidence]
      .join(" ").toLowerCase();
    row.hidden = Boolean((severity && alert.severity !== severity) || !searchable.includes(query));
    if (!row.hidden) visible++;
  }
  const total = state.feed.length;
  $("feed-count").textContent = `${visible} of ${total} alerts`;
  $("feed-empty").hidden = visible > 0;
  $("feed-empty").textContent = total ? "No live alerts match these filters." : "Waiting for alerts…";
}

function clearFeed() {
  state.feed = [];
  $("feed").replaceChildren();
  filterFeed();
}

function addAlert(a, live) {
  const row = alertRow(a, live);
  state.feed.unshift({ alert: a, row });
  $("feed").prepend(row);
  if (state.feed.length > MAX_FEED) state.feed.pop().row.remove();
  if (live) filterFeed();
  if (live) {
    // O5 measurement: how long from the packet that triggered the alert to it appearing here.
    const latency = Date.now() / 1000 - a.ts;
    if (latency >= 0 && latency < 60) {
      state.latencies.push(latency);
      if (state.latencies.length > 50) state.latencies.shift();
      const avg = state.latencies.reduce((x, y) => x + y, 0) / state.latencies.length;
      $("k-latency").textContent = `dashboard latency ${(latency * 1000).toFixed(0)} ms (avg ${(avg * 1000).toFixed(0)} ms)`;
      console.log(`[NetGuard] ${a.attack} from ${a.src_ip}: shown ${(latency * 1000).toFixed(1)} ms after packet`);
    }
  }
}

// ---------------------------------------------------------------- risk scores
function renderScores(scores) {
  const ul = $("scores");
  ul.replaceChildren();
  $("scores-empty").hidden = scores.length > 0;
  const top = scores[0];
  $("k-risk").textContent = top ? top.score : 0;
  $("k-risk").className = "text-2xl font-semibold mt-1 " + (!top ? "" : top.score >= 70 ? "text-red-400" : top.score >= 35 ? "text-amber-300" : "");
  $("k-risk-who").textContent = top ? `${hostOf(top.key)} · ${top.last_attack}` : "–";
  for (const s of scores.slice(0, 8)) {
    const colour = s.score >= 70 ? "bg-red-500" : s.score >= 35 ? "bg-amber-400" : "bg-sky-500";
    const li = el("li");
    const row = el("div", "flex justify-between text-xs mb-1");
    row.append(el("span", "font-mono", hostOf(s.key)), el("span", "text-slate-400", `${s.score} · ${s.last_attack}`));
    const bar = el("div", "h-2 rounded bg-slate-800 overflow-hidden");
    const fill = el("div", `h-full ${colour}`);
    fill.style.width = `${Math.min(100, s.score)}%`;
    bar.append(fill);
    li.append(row, bar);
    ul.append(li);
  }
}

// ---------------------------------------------------------------- blocks
function renderBlocks() {
  const tbody = $("blocks");
  tbody.replaceChildren();
  const list = [...state.blocks.values()].sort((a, b) => b.blocked_at - a.blocked_at);
  $("blocks-empty").hidden = list.length > 0;
  $("k-blocked").textContent = list.length;
  for (const b of list) {
    const tr = el("tr");
    const host = el("td", "py-2 pr-2 font-mono text-xs");
    host.append(el("div", "", b.value), el("div", "text-[10px] text-slate-500 uppercase", b.kind));
    const left = Math.max(0, Math.round(b.expires_at - Date.now() / 1000));
    const actions = el("td", "text-right whitespace-nowrap");
    const unblock = el("button", "text-xs bg-slate-800 hover:bg-slate-700 rounded px-2 py-1 mr-1", "Unblock");
    unblock.onclick = async () => {
      try { await api(`/api/blocks/${encodeURIComponent(b.key)}/unblock`, { method: "POST" }); }
      catch (e) { toast(`Unblock failed: ${e.message}`, "err"); }
    };
    actions.append(unblock);
    if (b.cisco_acl) {
      const copy = el("button", "text-xs bg-cyan-700 hover:bg-cyan-600 rounded px-2 py-1", "Copy ACL");
      copy.onclick = () => copyText(b.cisco_acl);
      actions.append(copy);
    }
    tr.append(host, el("td", "pr-2 text-xs text-slate-300", b.reason),
      el("td", "pr-2 text-xs text-slate-400", `${Math.floor(left / 60)}:${String(left % 60).padStart(2, "0")}`), actions);
    tbody.append(tr);
  }
}

async function refreshAcl() {
  try { $("acl").textContent = await api("/api/acl"); } catch { /* server restarting */ }
}

// ---------------------------------------------------------------- history search
let historyRequest = 0;
async function search(ev) {
  if (ev) ev.preventDefault();
  const request = ++historyRequest;
  $("hist-count").textContent = "Searching…";
  const f = new FormData($("search"));
  const q = new URLSearchParams({ limit: "500" });
  for (const k of ["attack", "ip", "severity"]) if (f.get(k)) q.set(k, f.get(k));
  if (f.get("minutes")) q.set("since", String(Date.now() / 1000 - Number(f.get("minutes")) * 60));
  try {
    const rows = await api(`/api/alerts?${q}`);
    if (request !== historyRequest) return;
    const tbody = $("history");
    tbody.replaceChildren();
    for (const a of rows) {
      const tr = el("tr", "align-top");
      tr.title = a.evidence;
      tr.append(el("td", "py-1.5 pr-3 text-xs text-slate-400 whitespace-nowrap", new Date(a.ts * 1000).toLocaleString([], { hour12: false })),
        el("td", "pr-3", a.attack),
        (() => { const td = el("td", "pr-3"); td.append(el("span", `text-[11px] px-1.5 py-0.5 rounded ${SEV[a.severity] || ""}`, a.severity)); return td; })(),
        el("td", "pr-3 font-mono text-xs", a.src_ip || a.src_mac || "–"), el("td", "pr-3 font-mono text-xs", a.dst_ip || "–"),
        el("td", "pr-3", a.risk_score), el("td", "text-xs text-slate-400", a.action));
      tbody.append(tr);
    }
    $("hist-count").textContent = `${rows.length} alert${rows.length === 1 ? "" : "s"}`;
  } catch (e) {
    if (request !== historyRequest) return;
    $("history").replaceChildren();
    $("hist-count").textContent = `Search failed: ${e.message}`;
  }
}

// ---------------------------------------------------------------- stats
function renderStats(s) {
  $("k-packets").textContent = fmtNum(s.packets);
  $("k-alerts").textContent = fmtNum(s.alerts);
  $("k-drops").textContent = `capture drops ${fmtNum(s.capture_dropped || 0)} · rate-limited ${fmtNum(s.alerts_rate_limited)}`;
  $("mode").textContent = `mode ${s.mode}`;
  $("fw").textContent = `firewall ${s.firewall}`;
  $("fw").className = "px-2.5 py-1 rounded-full " + (s.firewall === "iptables" ? "bg-emerald-900/60 text-emerald-300" : "bg-amber-900/50 text-amber-300");
  $("db").textContent = `db ${s.database}${s.db_errors ? ` (${s.db_errors} errors)` : ""}`;
  const u = s.uptime_s;
  $("uptime").textContent = `up ${Math.floor(u / 3600)}h ${Math.floor((u % 3600) / 60)}m ${u % 60}s`;
  $("rules").textContent = `rules: ${s.rules.join(", ")}`;
}

// ---------------------------------------------------------------- WebSocket
let retry = 1000;
function connect() {
  const ws = new WebSocket(`${location.protocol === "https:" ? "wss" : "ws"}://${location.host}/ws`);
  ws.onopen = () => {
    retry = 1000;
    $("conn-dot").className = "w-2 h-2 rounded-full bg-emerald-400 animate-pulse";
    $("conn-text").textContent = "live";
    loadInitial();
  };
  ws.onclose = () => {
    $("conn-dot").className = "w-2 h-2 rounded-full bg-red-500";
    $("conn-text").textContent = "disconnected, retrying";
    setTimeout(connect, retry);
    retry = Math.min(retry * 2, 10000);
  };
  ws.onmessage = (m) => {
    const msg = JSON.parse(m.data);
    const d = msg.data;
    switch (msg.type) {
      case "hello": renderStats(d.stats); break;
      case "alert": addAlert(d, true); break;
      case "block":
        api("/api/blocks").then((list) => { state.blocks = new Map(list.map((b) => [b.key, b])); renderBlocks(); });
        toast(`Blocked ${d.value}: ${d.reason}`, "block");
        refreshAcl();
        break;
      case "unblock":
        state.blocks.delete(d.key); renderBlocks(); refreshAcl();
        toast(`Unblocked ${hostOf(d.key)} (${d.by})`, "ok");
        break;
      case "tick":
        pushTraffic(d.traffic); renderScores(d.scores); renderStats(d.stats); renderBlocks();
        break;
      case "reset":
        state.blocks.clear(); renderBlocks(); refreshAcl(); toast("NetGuard state reset", "info");
        break;
    }
  };
}

async function loadInitial() {
  try {
    const [alerts, blocks, scores, traffic] = await Promise.all([
      api("/api/alerts?limit=50"), api("/api/blocks"), api("/api/scores"), api(`/api/traffic?seconds=${POINTS}`),
    ]);
    clearFeed();
    alerts.slice().reverse().forEach((a) => addAlert(a, false));
    filterFeed();
    state.blocks = new Map(blocks.map((b) => [b.key, b]));
    renderBlocks();
    renderScores(scores);
    chart.data.labels = Array(POINTS).fill("");  // after a reconnect: start the chart again
    chart.data.datasets.forEach((ds) => { ds.data = Array(POINTS).fill(0); });
    traffic.forEach(pushTraffic);
    refreshAcl();
    search();
  } catch (e) {
    console.error("initial load failed", e);
  }
}

$("search").addEventListener("submit", search);
$("copy-acl").onclick = () => copyText($("acl").textContent);
$("clear-feed").onclick = clearFeed;
$("feed-query").addEventListener("input", filterFeed);
$("feed-severity").addEventListener("change", filterFeed);
filterFeed();
connect();
