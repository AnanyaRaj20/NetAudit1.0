"use strict";
/* NetAudit dashboard. Banners come from the network and are UNTRUSTED, so every value
   is inserted with textContent / createElement only (no HTML-string sinks). */

const $ = (id) => document.getElementById(id);
const RISKS = ["High", "Medium", "Low"];
const ui = { data: null, q: "", risk: "", selected: null, timer: null };

function el(tag, opts = {}, ...kids) {
  const node = document.createElement(tag);
  if (opts.cls) node.className = opts.cls;
  if (opts.text !== undefined) node.textContent = opts.text;
  for (const [k, v] of Object.entries(opts.attrs || {})) node.setAttribute(k, v);
  for (const kid of kids) node.append(kid);
  return node;
}

async function api(path, method = "GET", body) {
  const init = { method, headers: {} };
  if (body !== undefined) {
    init.headers["Content-Type"] = "application/json";
    init.body = JSON.stringify(body);
  }
  let res;
  try { res = await fetch(path, init); } catch (e) { throw new Error("Cannot reach the dashboard server."); }
  let data = {};
  try { data = await res.json(); } catch (e) { /* non-JSON response */ }
  if (!res.ok) throw new Error(data.error || "Request failed (" + res.status + ")");
  return data;
}

function showAlert(msg) {
  const box = $("alert");
  box.hidden = !msg;
  box.textContent = msg || "";
}

async function refresh() {
  try {
    ui.data = await api("/api/state");
    showAlert(ui.data.error);
  } catch (e) { showAlert(e.message); return; }
  render();
  const running = ui.data.status === "running";
  if (running && !ui.timer) ui.timer = setInterval(refresh, 700);
  if (!running && ui.timer) { clearInterval(ui.timer); ui.timer = null; }
}

function filtered() {
  const rows = (ui.data && ui.data.report && ui.data.report.findings) || [];
  const q = ui.q.trim().toLowerCase();
  return rows.filter((f) => {
    if (ui.risk && f.risk !== ui.risk) return false;
    if (!q) return true;
    return [f.host, String(f.port), f.service, f.banner, f.risk].join(" ").toLowerCase().includes(q);
  });
}

function render() {
  const d = ui.data;
  const status = d.status;
  const pill = $("status-pill");
  pill.className = "pill " + status;
  pill.textContent = { idle: "Idle", running: "Scanning...", done: "Scan complete", error: "Error" }[status];
  $("btn-scan").disabled = status === "running";
  $("btn-reset").disabled = status === "running";
  $("btn-lab").disabled = d.lab.running;
  $("btn-lab").textContent = d.lab.running ? "Demo lab running" : "Start demo lab";

  const lab = $("lab-line");
  const names = Object.entries(d.lab.ports).map(([n, p]) => n + ":" + p);
  lab.textContent = d.lab.running
    ? "Demo lab on 127.0.0.1 - " + names.join("  ") +
      (Object.keys(d.lab.skipped).length ? "  (some ports busy and skipped)" : "")
    : "Demo lab is stopped. Start it to scan safe, fake services on this computer.";

  const s = d.report ? d.report.summary : { total: 0, High: 0, Medium: 0, Low: 0 };
  $("c-total").textContent = s.total;
  $("c-high").textContent = s.High;
  $("c-medium").textContent = s.Medium;
  $("c-low").textContent = s.Low;
  renderBreakdown(s);
  renderRows(status);
}

function renderBreakdown(s) {
  const bar = $("breakdown");
  bar.replaceChildren();
  if (s.total > 0) {
    for (const r of RISKS) {
      if (s[r] === 0) continue;
      const seg = el("span", { cls: "seg-" + r, attrs: { title: r + ": " + s[r] } });
      seg.style.width = (s[r] / s.total * 100) + "%";
      bar.append(seg);
    }
  }
  $("breakdown-legend").textContent = s.total
    ? "High " + s.High + "  |  Medium " + s.Medium + "  |  Low " + s.Low
    : "No data yet.";
}

function renderRows(status) {
  const body = $("rows");
  const empty = $("empty");
  body.replaceChildren();
  empty.replaceChildren();
  const hasReport = ui.data.report !== null;
  const rows = filtered();

  if (status === "running") {
    empty.append(el("span", { cls: "spinner" }), "Scanning, please wait...");
    return;
  }
  if (!hasReport) { empty.textContent = "No results yet. Start the demo lab, then run a scan."; return; }
  if (ui.data.report.summary.total === 0) { empty.textContent = "Scan finished: no open ports found in that range."; return; }
  if (rows.length === 0) { empty.textContent = "No results match your filters."; return; }

  for (const f of rows) {
    const tr = el("tr", { attrs: { tabindex: "0", "aria-label": f.risk + " risk, port " + f.port + " " + f.service } });
    if (ui.selected && ui.selected.host === f.host && ui.selected.port === f.port) tr.classList.add("selected");
    tr.append(
      el("td", {}, el("span", { cls: "badge badge-" + f.risk, text: f.risk })),
      el("td", { cls: "mono", text: f.host }),
      el("td", { cls: "mono", text: String(f.port) }),
      el("td", { text: f.service }),
      el("td", { text: f.risk_source }),
      el("td", { cls: "mono banner", text: (f.banner || "").replace(/\s+/g, " ") || "(no banner)" }),
    );
    const open = () => openDrawer(f);
    tr.addEventListener("click", open);
    tr.addEventListener("keydown", (e) => { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); open(); } });
    body.append(tr);
  }
}

function field(label, value, cls) {
  const dd = el("dd", { cls: cls || "", text: value });
  return el("dl", { cls: "field" }, el("dt", { text: label }), dd);
}

function openDrawer(f) {
  ui.selected = f;
  const body = $("d-body");
  body.replaceChildren(
    el("div", { cls: "field" }, el("span", { cls: "badge badge-" + f.risk, text: f.risk })),
    field("Target", f.host + ":" + f.port, "mono"),
    field("Service", f.service),
    field("Rated by", f.risk_source === "banner" ? "Banner (overrides the port-number guess)"
      : f.risk_source === "port" ? "Well-known port list" : "Default for unknown services"),
    field("Why it matters", f.reason),
    field("How to fix", f.advice, "fix"),
  );
  const banner = el("dl", { cls: "field" }, el("dt", { text: "Banner (untrusted text from the service)" }));
  banner.append(el("pre", { cls: "banner-box", text: f.banner || "(no banner returned)" }));
  body.append(banner);
  const drawer = $("drawer");
  drawer.classList.add("open");
  drawer.setAttribute("aria-hidden", "false");
  $("d-close").focus();
  renderRows(ui.data.status);
}

function closeDrawer() {
  ui.selected = null;
  $("drawer").classList.remove("open");
  $("drawer").setAttribute("aria-hidden", "true");
  if (ui.data) renderRows(ui.data.status);
}

async function act(fn) {
  showAlert("");
  try { await fn(); } catch (e) { showAlert(e.message); }
  await refresh();
}

$("btn-lab").addEventListener("click", () => act(() => api("/api/lab/start", "POST", {})));
$("btn-reset").addEventListener("click", () => act(async () => { closeDrawer(); await api("/api/reset", "POST", {}); }));
$("btn-scan").addEventListener("click", () => act(() =>
  api("/api/scan", "POST", { target: $("target").value, ports: $("ports").value })));
$("f-search").addEventListener("input", (e) => { ui.q = e.target.value; if (ui.data) renderRows(ui.data.status); });
$("f-risk").addEventListener("change", (e) => { ui.risk = e.target.value; if (ui.data) renderRows(ui.data.status); });
$("f-clear").addEventListener("click", () => {
  ui.q = ""; ui.risk = ""; $("f-search").value = ""; $("f-risk").value = "";
  if (ui.data) renderRows(ui.data.status);
});
$("x-json").addEventListener("click", () => { window.location.href = "/api/export.json"; });
$("x-txt").addEventListener("click", () => { window.location.href = "/api/export.txt"; });
$("d-close").addEventListener("click", closeDrawer);
document.addEventListener("keydown", (e) => { if (e.key === "Escape") closeDrawer(); });

refresh();
