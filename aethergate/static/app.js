"use strict";

// The admin key lives in sessionStorage: it is gone when the tab closes.
const KEY_STORE = "aethergate.adminKey";
const WINDOW_STORE = "aethergate.window";
const $ = (id) => document.getElementById(id);

function storage(op, key, value) {
  try {
    if (op === "get") return sessionStorage.getItem(key);
    if (op === "set") sessionStorage.setItem(key, value);
    if (op === "del") sessionStorage.removeItem(key);
  } catch (e) { /* storage blocked: the key just won't persist */ }
  return null;
}

let adminKey = storage("get", KEY_STORE);
let timer = null;

// Build DOM nodes without innerHTML so nothing from the API is parsed as HTML.
function h(tag, attrs, ...children) {
  const el = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs || {})) {
    if (k === "class") el.className = v;
    else if (k === "onclick") el.addEventListener("click", v);
    else if (k === "width") el.style.width = v;
    else el.setAttribute(k, v);
  }
  for (const c of children.flat()) {
    if (c !== null && c !== undefined) el.append(c instanceof Node ? c : String(c));
  }
  return el;
}

const pct = (v) => (v === null || v === undefined ? "n/a" : (v * 100).toFixed(1) + "%");
const ago = (ts) => {
  const s = Math.max(0, Date.now() / 1000 - ts);
  if (s < 60) return Math.round(s) + "s ago";
  if (s < 3600) return Math.round(s / 60) + "m ago";
  if (s < 86400) return Math.round(s / 3600) + "h ago";
  return Math.round(s / 86400) + "d ago";
};
const until = (ts) => {
  const s = ts - Date.now() / 1000;
  if (s <= 0) return "expired";
  if (s < 3600) return "in " + Math.ceil(s / 60) + "m";
  return "in " + (s / 3600).toFixed(1) + "h";
};

async function api(path, options = {}) {
  const res = await fetch(path, {
    ...options,
    headers: { ...(options.headers || {}), "X-Admin-Key": adminKey },
  });
  if (res.status === 401) {
    signOut("That admin key was not accepted.");
    throw new Error("unauthorised");
  }
  if (!res.ok) throw new Error(`${path}: HTTP ${res.status}`);
  return res.json();
}

function setRate(id, fracId, rate, text) {
  const el = $(id);
  el.textContent = pct(rate.value);
  el.classList.toggle("na", rate.value === null);
  $(fracId).textContent = text;
}

function renderMetrics(m) {
  const c = m.counts, r = m.rates;
  setRate("denial_rate", "denial_frac", r.denial_rate, `${c.denied} denied of ${c.attempted} attempted`);
  const finished = c.allowed - c.in_flight;
  setRate("failure_rate", "failure_frac", r.failure_rate,
    `${c.failed} failed of ${finished} allowed` + (c.in_flight ? ` (${c.in_flight} still running)` : ""));
  setRate("downstream_failure_rate", "downstream_frac", r.downstream_failure_rate,
    `${c.downstream_failures} failed of ${c.executed} executed`);

  const max = Math.max(c.attempted, 1);
  const rows = [
    ["Attempted", c.attempted, "", "f-total"],
    ["Denied by policy", c.denied, "i1", "f-deny"],
    ["Allowed", c.allowed, "i1", "f-ok"],
    ["Gateway failures", c.gateway_failures, "i2", "f-fail"],
    ["Executed", c.executed, "i2", "f-ok"],
    ["Downstream failures", c.downstream_failures, "i2", "f-down"],
    ["Succeeded", c.succeeded, "i2", "f-ok"],
  ];
  if (c.in_flight) rows.push(["Still running", c.in_flight, "i2", "f-total"]);
  $("funnel").replaceChildren(...rows.map(([label, n, indent, color]) =>
    h("div", { class: "row" },
      h("span", { class: indent }, label),
      h("div", { class: "track" }, h("div", { class: "fill " + color, width: (n / max * 100) + "%" })),
      h("span", { class: "n" }, n))));

  const kv = (obj, none) => {
    const entries = Object.entries(obj);
    return entries.length
      ? entries.map(([k, v]) => h("div", { class: "kv" }, h("code", {}, k), h("b", {}, v)))
      : [h("div", { class: "empty" }, none)];
  };
  $("reasons").replaceChildren(...kv(m.denied_by_reason, "No denials in this window."));
  $("failures").replaceChildren(...kv(m.failed_by_reason, "No failures in this window."));

  const tools = Object.entries(m.by_tool);
  $("tools").replaceChildren(...(tools.length ? [
    h("tr", {}, h("th", {}, "Tool"), h("th", { class: "num" }, "Attempted"),
      h("th", { class: "num" }, "Denied / attempted"), h("th", { class: "num" }, "Failed / allowed"),
      h("th", { class: "num" }, "Downstream / executed")),
    ...tools.map(([name, t]) => {
      const tc = t.counts, tr = t.rates;
      const cell = (rate, a, b) => h("td", { class: "num" }, pct(rate.value) + " ", h("span", { class: "muted" }, `(${a}/${b})`));
      return h("tr", {}, h("td", {}, h("code", {}, name)), h("td", { class: "num" }, tc.attempted),
        cell(tr.denial_rate, tc.denied, tc.attempted),
        cell(tr.failure_rate, tc.failed, tc.allowed - tc.in_flight),
        cell(tr.downstream_failure_rate, tc.downstream_failures, tc.executed));
    }),
  ] : [h("tr", {}, h("td", { class: "empty" }, "No tool calls in this window."))]));
}

function renderActivity(rows) {
  $("activity").replaceChildren(...(rows.length ? [
    h("tr", {}, h("th", {}, "When"), h("th", {}, "Agent"), h("th", {}, "Tool"), h("th", {}, "Result"),
      h("th", {}, "Reason"), h("th", { class: "num" }, "ms")),
    ...rows.map((r) => {
      const status = r.decision === "denied" ? "denied" : (r.outcome || "in_flight");
      return h("tr", {},
        h("td", { title: new Date(r.ts * 1000).toISOString() }, ago(r.ts)),
        h("td", {}, r.agent_id || h("span", { class: "muted" }, "unknown")),
        h("td", {}, h("code", {}, r.tool)),
        h("td", {}, h("span", { class: "pill p-" + status }, status.replace("_", " "))),
        h("td", { class: "wrap" }, r.reason ? h("code", {}, r.reason) : "", r.detail ? h("span", { class: "muted" }, " " + r.detail) : ""),
        h("td", { class: "num" }, r.duration_ms === null ? "" : r.duration_ms.toFixed(1)));
    }),
  ] : [h("tr", {}, h("td", { class: "empty" }, "No calls yet."))]));
}

function renderGrants(grants, total) {
  $("grant-count").textContent = total === grants.length ? `(${total})` : `(${grants.length} of ${total})`;
  $("grants").replaceChildren(...(grants.length ? [
    h("tr", {}, h("th", {}, "Agent"), h("th", {}, "Task"), h("th", {}, "Tools"),
      h("th", { class: "num" }, "Calls"), h("th", {}, "Expires"), h("th", {}, "")),
    ...grants.map((g) => h("tr", {},
      h("td", {}, g.agent_id, g.parent_id ? h("div", { class: "muted small" }, "delegated") : null),
      h("td", { class: "wrap" }, g.task),
      h("td", { class: "wrap" }, g.scopes.map((s) => s.tool).join(", ")),
      h("td", { class: "num" }, g.max_calls ? `${g.calls_used} / ${g.max_calls}` : g.calls_used),
      h("td", {}, until(g.expires_at)),
      h("td", {}, h("button", { class: "danger", type: "button", onclick: () => revoke(g) }, "Revoke")))),
  ] : [h("tr", {}, h("td", { class: "empty" }, "No active grants."))]));
}

async function revoke(grant) {
  if (!confirm(`Revoke the grant for ${grant.agent_id}? Grants delegated from it are revoked too.`)) return;
  try {
    await api(`/v1/grants/${encodeURIComponent(grant.grant_id)}`, { method: "DELETE" });
  } catch (e) { alert("Could not revoke: " + e.message); }
  refresh();
}

async function refresh() {
  const win = $("window").value;
  try {
    const [m, activity, grants] = await Promise.all([
      api(`/v1/metrics?window=${encodeURIComponent(win)}`),
      api(`/v1/audit?limit=25&window=${encodeURIComponent(win)}`),
      api("/v1/grants?active=true&limit=100"),
    ]);
    renderMetrics(m);
    renderActivity(activity);
    renderGrants(grants, m.active_grants);
    $("updated").textContent = "Updated " + new Date().toLocaleTimeString();
  } catch (e) {
    if (e.message !== "unauthorised") $("updated").textContent = "Cannot reach the gateway";
  }
}

function showApp() {
  $("login").hidden = true;
  $("app").hidden = false;
  $("controls").hidden = false;
  refresh();
  clearInterval(timer);
  timer = setInterval(refresh, 5000);
}

function signOut(message) {
  adminKey = null;
  storage("del", KEY_STORE);
  clearInterval(timer);
  $("app").hidden = true;
  $("controls").hidden = true;
  $("login").hidden = false;
  $("login-error").textContent = message || "";
  $("key").focus();
}

document.addEventListener("DOMContentLoaded", () => {
  const savedWindow = storage("get", WINDOW_STORE);
  if (savedWindow) $("window").value = savedWindow;
  $("window").addEventListener("change", () => { storage("set", WINDOW_STORE, $("window").value); refresh(); });
  $("signout").addEventListener("click", () => signOut());
  $("login-form").addEventListener("submit", (ev) => {
    ev.preventDefault();
    adminKey = $("key").value.trim();
    $("key").value = "";
    storage("set", KEY_STORE, adminKey);
    showApp();
  });
  if (adminKey) showApp(); else signOut();
});
