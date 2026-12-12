"use strict";

// --- theme ---
function applyTheme(t) {
  document.documentElement.setAttribute("data-theme", t);
  const other = t === "dark" ? "Light" : "Dark";
  const label = document.getElementById("theme-label");
  const ic = document.getElementById("theme-ic");
  if (label) label.textContent = other;
  if (ic) ic.textContent = t === "dark" ? "◐" : "◑";
}
(function initTheme() {
  let t = null;
  try { t = localStorage.getItem("daru_theme"); } catch (_) {}
  if (!t) {
    t = window.matchMedia && window.matchMedia("(prefers-color-scheme: light)").matches ? "light" : "dark";
  }
  applyTheme(t);
  document.addEventListener("DOMContentLoaded", () => {
    const toggle = document.getElementById("nav-toggle");
    if (toggle) toggle.addEventListener("click", () => {
      const sb = document.getElementById("sidebar");
      const open = sb && sb.classList.toggle("open");
      toggle.setAttribute("aria-expanded", open ? "true" : "false");
      toggle.setAttribute("aria-label", open ? "Close navigation" : "Open navigation");
    });
    applyTheme(document.documentElement.getAttribute("data-theme"));
    const btn = document.getElementById("theme-toggle");
    if (btn) btn.addEventListener("click", () => {
      const next = document.documentElement.getAttribute("data-theme") === "dark" ? "light" : "dark";
      applyTheme(next);
      try { localStorage.setItem("daru_theme", next); } catch (_) {}
    });
  });
})();

// --- API helper ---
function csrfToken() {
  const m = document.cookie.match(/(?:^|; )daru_csrf=([^;]*)/);
  return m ? decodeURIComponent(m[1]) : "";
}
const API = {
  async call(method, path, body) {
    const opt = { method, headers: {} };
    if (method !== "GET" && method !== "HEAD") {
      const tok = csrfToken();
      if (tok) opt.headers["X-Daru-CSRF"] = tok;
    }
    if (body !== undefined) {
      opt.headers["Content-Type"] = "application/json";
      opt.body = JSON.stringify(body);
    }
    const res = await fetch(path, opt);
    let data = null;
    try { data = await res.json(); } catch (_) {}
    if (!res.ok) {
      const msg = (data && data.error) || `HTTP ${res.status}`;
      const err = new Error(msg);
      err.data = data;
      throw err;
    }
    return data;
  },
  get(p) { return this.call("GET", p); },
  post(p, b) { return this.call("POST", p, b); },
  put(p, b) { return this.call("PUT", p, b); },
  del(p) { return this.call("DELETE", p); },
};

// --- state ---
let ME = null;

// --- helpers ---
const el = (tag, attrs = {}, ...kids) => {
  const n = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs)) {
    if (k === "class") n.className = v;
    // The CSP (style-src 'self') blocks style attributes, but not styles
    // set through the CSSOM, so inline styles go through n.style.
    else if (k === "style") n.style.cssText = v;
    else if (k.startsWith("on") && typeof v === "function") n.addEventListener(k.slice(2), v);
    else if (v !== null && v !== undefined) n.setAttribute(k, v);
  }
  for (const kid of kids.flat()) {
    if (kid == null) continue;
    n.appendChild(typeof kid === "string" ? document.createTextNode(kid) : kid);
  }
  return n;
};
const esc = (s) => String(s == null ? "" : s).replace(/[&<>"'\/]/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;", "/": "&#x2F;" }[c]));
const fmtNum = (n) => Number(n).toLocaleString(undefined, { maximumFractionDigits: 2 });
const roleAtLeast = (r, min) => ({ user: 1, power: 2, admin: 3 }[r] || 0) >= ({ user: 1, power: 2, admin: 3 }[min] || 0);

// parseTime reads ClickHouse timestamps ("2026-11-06 12:00:00.000", UTC with
// no zone) and ISO strings. It returns null for anything else.
function parseTime(v) {
  if (v == null || v === "") return null;
  const s = String(v).trim();
  if (!/^\d{4}-\d{2}-\d{2}[ T]\d{2}:\d{2}/.test(s)) return null;
  const iso = s.replace(" ", "T");
  const d = new Date(/[zZ]|[+-]\d{2}:?\d{2}$/.test(iso) ? iso : iso + "Z");
  return isNaN(d.getTime()) || d.getUTCFullYear() < 1971 ? null : d;
}
const pad2 = (n) => String(n).padStart(2, "0");

// fmtTime shows a timestamp in the viewer's local time, to the second.
function fmtTime(v) {
  const d = parseTime(v);
  if (!d) return v == null ? "" : String(v);
  return `${d.getFullYear()}-${pad2(d.getMonth() + 1)}-${pad2(d.getDate())} ${pad2(d.getHours())}:${pad2(d.getMinutes())}:${pad2(d.getSeconds())}`;
}

// timeAgo is a short relative time: "just now", "12m ago", "3h ago", "2d ago".
function timeAgo(v) {
  const d = parseTime(v);
  if (!d) return "";
  const sec = Math.round((Date.now() - d.getTime()) / 1000);
  if (sec < 0) return "in the future";
  if (sec < 45) return "just now";
  if (sec < 3600) return Math.round(sec / 60) + "m ago";
  if (sec < 86400) return Math.round(sec / 3600) + "h ago";
  if (sec < 86400 * 30) return Math.round(sec / 86400) + "d ago";
  return fmtTime(v).slice(0, 10);
}

// timeTd is a table cell with the relative time and the exact local time on
// hover. Empty or epoch-zero values show the fallback text.
function timeTd(v, fallback = "-") {
  const d = parseTime(v);
  if (!d) return el("td", { class: "nowrap" }, fallback);
  return el("td", { class: "time-rel", title: fmtTime(v) + " (" + Intl.DateTimeFormat().resolvedOptions().timeZone + ")" },
    timeAgo(v), el("small", {}, fmtTime(v).slice(11, 16)));
}

function toast(msg, kind = "info") {
  const t = el("div", { class: "notice ui-toast", role: "status", style: "position:fixed;top:16px;right:16px;z-index:999;max-width:360px" }, msg);
  if (kind === "error") t.style.borderLeftColor = "var(--red)";
  document.body.appendChild(t);
  setTimeout(() => t.remove(), 4000);
}


// --- modal forms (replace prompt() so secrets are never typed in clear text) ---
function openModal(title, sub, fields, submitLabel) {
  return new Promise((resolve) => {
    const overlay = el("div", { class: "modal-overlay" });
    const dialog = el("div", { class: "modal", role: "dialog", "aria-modal": "true", "aria-label": title });
    dialog.appendChild(el("h3", {}, title));
    if (sub) dialog.appendChild(el("p", { class: "modal-sub" }, sub));
    const form = el("form", { class: "form" });
    const err = el("p", { class: "form-error" });
    const inputs = {};
    for (const f of fields) {
      const label = el("label", {}, f.label);
      let input;
      if (f.type === "select") {
        input = el("select", {}, ...f.options.map((o) => el("option", { value: o.value, ...(o.value === f.value ? { selected: "" } : {}) }, o.label)));
      } else if (f.type === "checkbox") {
        input = el("input", { type: "checkbox", ...(f.value ? { checked: "" } : {}) });
        label.style.flexDirection = "row"; label.style.alignItems = "center"; label.style.gap = "8px";
      } else if (f.type === "textarea") {
        input = el("textarea", { rows: f.rows || "3", placeholder: f.placeholder || "", spellcheck: "false" });
        input.value = f.value || "";
      } else {
        input = el("input", { type: f.type || "text", placeholder: f.placeholder || "", autocomplete: f.autocomplete || "off" });
        if (f.value != null) input.value = f.value;
        if (f.minlength) input.minLength = f.minlength;
      }
      if (f.required) input.required = true;
      if (f.type === "checkbox") label.appendChild(input);
      else label.appendChild(input);
      if (f.help) form.appendChild(el("div", { class: "field-help" }, f.help));
      form.appendChild(label);
      inputs[f.name] = input;
    }
    form.appendChild(err);
    const actions = el("div", { class: "modal-actions" });
    const cancel = el("button", { type: "button", class: "btn-ghost" }, "Cancel");
    const submit = el("button", { type: "submit", class: "btn-primary" }, submitLabel || "Save");
    actions.appendChild(cancel); actions.appendChild(submit);
    form.appendChild(actions);
    dialog.appendChild(form);
    overlay.appendChild(dialog);
    document.body.appendChild(overlay);
    const close = (value) => { overlay.remove(); document.removeEventListener("keydown", onKey, true); resolve(value); };
    const onKey = (e) => { if (e.key === "Escape") { e.stopPropagation(); close(null); } };
    document.addEventListener("keydown", onKey, true);
    overlay.addEventListener("click", (e) => { if (e.target === overlay) close(null); });
    cancel.addEventListener("click", () => close(null));
    form.addEventListener("submit", (e) => {
      e.preventDefault();
      err.textContent = "";
      const out = {};
      for (const f of fields) {
        const input = inputs[f.name];
        out[f.name] = f.type === "checkbox" ? input.checked : input.value.trim();
        if (f.validate) {
          const problem = f.validate(out[f.name], out);
          if (problem) { err.textContent = problem; input.focus(); return; }
        }
      }
      close(out);
    });
    const first = dialog.querySelector("input, select, textarea");
    if (first) first.focus();
  });
}

// confirmDialog replaces confirm() for destructive actions.
function confirmDialog(message, okLabel) {
  return openModal("Please confirm", message, [], okLabel || "Delete").then((v) => v !== null);
}

// validateCron checks a 5-field cron expression client side. Returns an
// error string, or "" when the value is valid.
function validateCron(v) {
  const parts = String(v || "").trim().split(/\s+/);
  if (parts.length !== 5) return "Cron needs 5 fields: minute hour day month weekday";
  const ranges = [[0, 59], [0, 23], [1, 31], [1, 12], [0, 7]];
  for (let i = 0; i < 5; i++) {
    const part = parts[i];
    if (!/^[0-9*,\/\-]+$/.test(part)) return "Cron field " + (i + 1) + " has an invalid character: " + part;
    for (const chunk of part.split(",")) {
      const step = chunk.split("/")[1];
      const base = chunk.split("/")[0];
      if (step && !/^\d+$/.test(step)) return "Cron step must be a number: " + chunk;
      if (base === "*") continue;
      for (const seg of base.split("-")) {
        if (!/^\d+$/.test(seg)) return "Cron field " + (i + 1) + " is invalid: " + part;
        const n = parseInt(seg, 10);
        if (n < ranges[i][0] || n > ranges[i][1]) return "Cron field " + (i + 1) + " is out of range: " + part;
      }
    }
  }
  return "";
}

// --- mobile navigation ---
function closeSidebar() {
  const sb = document.getElementById("sidebar");
  const btn = document.getElementById("nav-toggle");
  if (sb) sb.classList.remove("open");
  if (btn) { btn.setAttribute("aria-expanded", "false"); btn.setAttribute("aria-label", "Open navigation"); }
}

// --- auth flow ---
async function boot() {
  try {
    ME = await API.get("/api/me");
    showApp();
  } catch (_) {
    showLogin();
  }
}

// Single sign on: the button appears only when the server has OIDC set up.
// A failed SSO attempt lands back here with ?sso=failed; the reason is
// logged server side and deliberately not shown.
let ssoChecked = false;
function setupSSO() {
  if (ssoChecked) return;
  ssoChecked = true;
  for (const [endpoint, id] of [["/api/oidc/config", "sso-btn"], ["/api/saml/config", "saml-btn"]]) {
    fetch(endpoint, { credentials: "same-origin" })
      .then((r) => r.ok ? r.json() : { enabled: false })
      .then((c) => { if (c.enabled) document.getElementById(id).classList.remove("hidden"); })
      .catch(() => {});
  }
  const params = new URLSearchParams(location.search);
  if (params.get("sso") === "failed") {
    document.getElementById("login-error").textContent = "Single sign on failed. Your account may not exist in Daru, may be disabled, or your email domain may not be allowed. Ask an administrator.";
    history.replaceState(null, "", location.pathname + location.hash);
  }
}

function showLogin() {
  setupSSO();
  document.body.classList.add("signed-out");
  document.getElementById("app").classList.add("hidden");
  document.getElementById("login").classList.remove("hidden");
}

document.getElementById("login-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  const f = e.target;
  const err = document.getElementById("login-error");
  err.textContent = "";
  try {
    const r = await API.post("/api/login", { username: f.username.value, password: f.password.value, totp: f.totp ? f.totp.value.trim() : "" });
    ME = { username: r.user.username, role: r.user.role };
    showApp();
  } catch (ex) {
    err.textContent = ex.message;
  }
});

document.getElementById("logout-btn").addEventListener("click", async () => {
  await API.post("/api/logout", {});
  ME = null;
  location.hash = "";
  showLogin();
});

function showApp() {
  document.body.classList.remove("signed-out");
  document.getElementById("login").classList.add("hidden");
  document.getElementById("app").classList.remove("hidden");
  document.getElementById("user-name").textContent = ME.username;
  document.getElementById("user-role").textContent = ME.role;
  buildNav();
  setExplain(explainOn());
  const foot = document.querySelector(".sidebar-foot");
  if (foot && !document.getElementById("help-actions")) {
    const exp = el("button", { class: "btn-ghost btn-sm" + (explainOn() ? " on" : ""), id: "explain-global", title: "Show plain-language explanations on every page" }, "Explain");
    exp.addEventListener("click", () => { const on = !explainOn(); setExplain(on); exp.classList.toggle("on", on); route(); });
    foot.insertBefore(el("div", { class: "foot-actions", id: "help-actions" }, exp,
      el("button", { class: "btn-ghost btn-sm", onclick: openGlossary, title: "What do these words mean?" }, "Glossary")), foot.querySelector(".foot-actions"));
  }
  if (foot && !document.getElementById("cmdk-btn")) {
    const nav = document.getElementById("nav");
    nav.parentNode.insertBefore(el("button", { class: "ui-cmdk-btn", id: "cmdk-btn", type: "button", title: "Find any page, setting or action (Ctrl+K)", onclick: () => uiPalette() },
      lineIcon("search", 16), el("span", { class: "nav-label" }, "Find anything"), el("kbd", { class: "nav-label" }, "Ctrl K")), nav);
  }
  if (!location.hash) location.hash = (typeof uiPref === "function" && uiPref("start")) || "#/overview";
  route();
}

// --- navigation / router ---
const ROUTES = [
  { path: "#/overview", label: "Overview", icon: "◫", min: "user", render: renderOverview, group: "Home" },
  { path: "#/report", label: "Report", icon: "▤", min: "user", render: renderReport, group: "Home" },
  { path: "#/search", label: "Search", icon: "⌕", min: "user", render: renderSearch, group: "Investigate" },
  { path: "#/dashboards", label: "Dashboards", icon: "▦", min: "user", render: renderDashboards, group: "Investigate" },
  { path: "#/security", label: "Incidents", icon: "◇", min: "user", render: renderSecurity, group: "Security" },
  { path: "#/alerts", label: "Alerts", icon: "△", min: "user", render: renderAlerts, group: "Security" },
  { path: "#/network", label: "Devices & map", icon: "≡", min: "user", render: renderNetwork, group: "Network" },
  { path: "#/live", label: "Live traffic", icon: "⦿", min: "user", render: renderLive, group: "Network" },
  { path: "#/recon", label: "Scans & recon", icon: "◎", min: "user", render: renderRecon, group: "Network" },
  { path: "#/wifi", label: "Wi-Fi analysis", icon: "", min: "admin", render: (v) => renderWifi(v), group: "Network" },
  { path: "#/world", label: "World view", icon: "◍", min: "user", render: renderWorldView, group: "World" },
  { path: "#/agents", label: "Agents", icon: "", min: "admin", render: renderAgents, group: "AI" },
  { path: "#/control", label: "Control center", icon: "", min: "admin", render: renderControl, group: "Settings" },
  { path: "#/admin", label: "Admin", icon: "◈", min: "admin", render: renderAdmin, group: "Settings" },
  { path: "#/appearance", label: "Appearance", icon: "", min: "user", render: (v) => renderAppearance(v), group: "Settings" },
  { path: "#/account", label: "Account", icon: "◔", min: "user", render: renderAccount, group: "Settings" },
];

// Sidebar icons: one stroke style, drawn as SVG through the DOM so the strict
// CSP allows them. Keys are route paths; shapes are [tag, attributes].
const NAV_ICONS = {
  "#/overview": [["path", { d: "M4 20V10M10 20V4M16 20v-7M22 20H2" }]],
  "#/search": [["circle", { cx: 11, cy: 11, r: 7 }], ["path", { d: "M20 20l-4-4" }]],
  "#/report": [["path", { d: "M6 3h9l4 4v14H6z" }], ["path", { d: "M14 3v5h5M9 13h7M9 17h5" }]],
  "#/world": [["circle", { cx: 12, cy: 12, r: 9 }], ["path", { d: "M3 12h18M12 3a14 14 0 0 1 0 18M12 3a14 14 0 0 0 0 18" }]],
  "#/dashboards": [["rect", { x: 3, y: 3, width: 7, height: 9, rx: 1.5 }], ["rect", { x: 14, y: 3, width: 7, height: 5, rx: 1.5 }], ["rect", { x: 14, y: 12, width: 7, height: 9, rx: 1.5 }], ["rect", { x: 3, y: 16, width: 7, height: 5, rx: 1.5 }]],
  "#/alerts": [["path", { d: "M6 16V11a6 6 0 1 1 12 0v5l1.5 2h-15z" }], ["path", { d: "M10 20a2 2 0 0 0 4 0" }]],
  "#/security": [["path", { d: "M12 3l7 3v5c0 4.5-3 8.3-7 10-4-1.7-7-5.5-7-10V6z" }], ["path", { d: "M9 12l2 2 4-4" }]],
  "#/network": [["circle", { cx: 12, cy: 5, r: 2.2 }], ["circle", { cx: 5, cy: 19, r: 2.2 }], ["circle", { cx: 19, cy: 19, r: 2.2 }], ["path", { d: "M12 7.2v4.3M12 11.5L6.3 17M12 11.5l5.7 5.5" }]],
  "#/live": [["path", { d: "M3 12h4l3-8 4 16 3-8h4" }]],
  "#/recon": [["circle", { cx: 12, cy: 12, r: 8.5 }], ["circle", { cx: 12, cy: 12, r: 4.5 }], ["circle", { cx: 12, cy: 12, r: 0.8 }]],
  "#/wifi": [["path", { d: "M5 12.5a10 10 0 0 1 14 0" }], ["path", { d: "M8 15.5a6 6 0 0 1 8 0" }], ["path", { d: "M12 19h.01" }], ["path", { d: "M2.5 9.5a15 15 0 0 1 19 0" }]],
  "#/agents": [["path", { d: "M4 5h11a2 2 0 0 1 2 2v5a2 2 0 0 1-2 2H9l-4 3v-3H4a2 2 0 0 1-2-2V7a2 2 0 0 1 2-2z" }], ["path", { d: "M19 9h1a2 2 0 0 1 2 2v5a2 2 0 0 1-2 2h-1v3l-4-3h-4" }]],
  "#/control": [["rect", { x: 3, y: 4, width: 18, height: 6, rx: 1.5 }], ["rect", { x: 3, y: 14, width: 18, height: 6, rx: 1.5 }], ["circle", { cx: 7, cy: 7, r: 0.9 }], ["circle", { cx: 7, cy: 17, r: 0.9 }], ["path", { d: "M12 7h5M12 17h5" }]],
  "#/admin": [["path", { d: "M4 7h10M18 7h2M4 17h2M10 17h10" }], ["circle", { cx: 16, cy: 7, r: 2 }], ["circle", { cx: 8, cy: 17, r: 2 }]],
  "#/appearance": [["path", { d: "M12 3a9 9 0 1 0 0 18c1.3 0 2-.8 2-1.8 0-1.2-1-1.6-1-2.7 0-1 .8-1.5 1.8-1.5H17a4 4 0 0 0 4-4C21 6.5 17 3 12 3z" }], ["circle", { cx: 7.5, cy: 11, r: 1.1 }], ["circle", { cx: 10, cy: 7, r: 1.1 }], ["circle", { cx: 14.5, cy: 7, r: 1.1 }]],
  "#/account": [["circle", { cx: 12, cy: 8.5, r: 3.8 }], ["path", { d: "M4.5 20c1.3-3.6 4.2-5.3 7.5-5.3s6.2 1.7 7.5 5.3" }]],
};
function navIcon(path, fallback) {
  const shapes = NAV_ICONS[path];
  if (!shapes) return el("span", { class: "ic" }, fallback);
  const ns = "http://www.w3.org/2000/svg";
  const svg = document.createElementNS(ns, "svg");
  svg.setAttribute("viewBox", "0 0 24 24");
  svg.setAttribute("aria-hidden", "true");
  for (const [tag, attrs] of shapes) {
    const n = document.createElementNS(ns, tag);
    for (const [k, v] of Object.entries(attrs)) n.setAttribute(k, v);
    svg.appendChild(n);
  }
  return el("span", { class: "ic" }, svg);
}

function buildNav() {
  const nav = document.getElementById("nav");
  nav.innerHTML = "";
  let group = "";
  const pinned = typeof uiPref === "function" ? uiPref("pinned") || [] : [];
  const hidden = typeof uiPref === "function" ? uiPref("hidden") || [] : [];
  const link = (r) => el("a", { href: r.path, "data-path": r.path, title: r.label }, navIcon(r.path, r.icon), el("span", { class: "nav-label" }, r.label));
  const allowed = ROUTES.filter((r) => roleAtLeast(ME.role, r.min));
  const pins = allowed.filter((r) => pinned.includes(r.path));
  if (pins.length) { nav.appendChild(el("div", { class: "nav-group" }, "Pinned")); for (const r of pins) nav.appendChild(link(r)); }
  for (const r of allowed) {
    if (pinned.includes(r.path) || (hidden.includes(r.path) && r.path !== "#/appearance")) continue;
    if (r.group && r.group !== group) { group = r.group; nav.appendChild(el("div", { class: "nav-group" }, group)); }
    nav.appendChild(link(r));
  }
}

window.addEventListener("hashchange", route);
document.addEventListener("keydown", (e) => { if (e.key === "Escape") closeSidebar(); });

// Keep every ⓘ tooltip on screen: it is centred under its icon, which pushes
// it past the edge for icons near the side of the page (page titles, the
// first card in a row). Measure it when it opens and slide it back inside.
function placeTip(e) {
  const tip = e.target && e.target.closest && e.target.closest(".ov-tip");
  if (!tip) return;
  const body = tip.querySelector(".ov-tip-body");
  if (!body) return;
  body.style.translate = "0px 0px";
  const r = body.getBoundingClientRect();
  const view = document.getElementById("view");
  const v = view ? view.getBoundingClientRect() : { left: 0, right: window.innerWidth };
  const left = Math.max(0, v.left) + 8, right = Math.min(window.innerWidth, v.right) - 8;
  let dx = 0;
  if (r.left < left) dx = left - r.left;
  else if (r.right > right) dx = right - r.right;
  // translate (not margin) also moves tooltips anchored on the right.
  body.style.translate = Math.round(dx) + "px 0px";
}
// The tooltip only takes up space once it is open, so measure it on the next frame.
const placeTipSoon = (e) => { placeTip(e); requestAnimationFrame(() => placeTip(e)); };
document.addEventListener("pointerover", placeTipSoon);
document.addEventListener("focusin", placeTipSoon);
function route() {
  closeSidebar();
  if (typeof uiEnter === "function") uiEnter(document.getElementById("view"));
  const hash = location.hash || "#/overview";
  const parts = hash.split("/");
  const base = "#/" + parts[1];
  // Per-tool dashboard: #/tool/<name>
  if (base === "#/tool" && parts[2]) {
    document.querySelectorAll("#nav a").forEach((a) => a.classList.toggle("active", a.getAttribute("data-path") === "#/recon"));
    const view = document.getElementById("view");
    view.innerHTML = "";
    renderToolPage(view, decodeURIComponent(parts.slice(2).join("/")));
    return;
  }
  // Shared dashboard link: #/dashboard/<id>
  if (base === "#/dashboard" && parts[2]) {
    document.querySelectorAll("#nav a").forEach((a) => a.classList.toggle("active", a.getAttribute("data-path") === "#/dashboards"));
    const view = document.getElementById("view");
    view.innerHTML = "";
    openDashboard(decodeURIComponent(parts.slice(2).join("/")));
    return;
  }
  // Per-device intelligence: #/device/<ip>
  if (base === "#/device" && parts[2]) {
    document.querySelectorAll("#nav a").forEach((a) => a.classList.toggle("active", a.getAttribute("data-path") === "#/network"));
    const view = document.getElementById("view");
    view.innerHTML = "";
    renderDevicePage(view, decodeURIComponent(parts.slice(2).join("/")));
    return;
  }
  document.querySelectorAll("#nav a").forEach((a) => {
    const isActive = a.getAttribute("data-path") === base;
    a.classList.toggle("active", isActive);
    if (isActive) a.setAttribute("aria-current", "page"); else a.removeAttribute("aria-current");
  });
  const main = document.getElementById("view");
  if (main) main.focus({ preventScroll: true });
  const r = ROUTES.find((x) => x.path === base) || ROUTES[0];
  if (!roleAtLeast(ME.role, r.min)) { location.hash = "#/overview"; return; }
  const view = document.getElementById("view");
  view.innerHTML = "";
  r.render(view);
}

function pageHead(title, sub, actions) {
  const help = PAGE_HELP[title];
  const tip = help ? el("span", { class: "ov-tip", tabindex: "0", role: "button", "aria-label": "About this page" }, "i", el("span", { class: "ov-tip-body", role: "tooltip" }, help)) : null;
  return el("div", { class: "page-head" },
    el("div", {}, el("h2", { class: "ph-title" }, title, tip), sub ? el("div", { class: "page-sub" }, sub) : null,
      help ? el("div", { class: "ov-help-text ph-help" }, "About this page: " + help) : null),
    actions ? el("div", { class: "toolbar", style: "margin:0" }, ...actions) : null);
}

// ===================== LINE ICONS =====================
// Simple stroke icons used instead of emoji, so they look the same on every
// system and match the navigation icons.
const LINE_ICONS = {
  router: ["M4 15h16v5H4z", "M8 17.5h.01M12 17.5h.01", "M8 11a5 5 0 0 1 8 0", "M5.5 8a9 9 0 0 1 13 0"],
  phone: ["M8 2.5h8a1.5 1.5 0 0 1 1.5 1.5v16a1.5 1.5 0 0 1-1.5 1.5H8A1.5 1.5 0 0 1 6.5 20V4A1.5 1.5 0 0 1 8 2.5z", "M11 18.5h2"],
  tablet: ["M6 3h12a1.5 1.5 0 0 1 1.5 1.5v15A1.5 1.5 0 0 1 18 21H6a1.5 1.5 0 0 1-1.5-1.5v-15A1.5 1.5 0 0 1 6 3z", "M11 18h2"],
  computer: ["M3 4.5h18v11H3z", "M9 20h6M12 15.5V20"],
  laptop: ["M5 5h14v10H5z", "M2.5 18.5h19l-1.5-3.5h-16z"],
  printer: ["M7 8V3h10v5", "M4 8h16v8h-3M7 16H4V8", "M7 13h10v8H7z"],
  tv: ["M3 6h18v11H3z", "M8 21h8", "M9 2.5l3 3.5 3-3.5"],
  camera: ["M3 7.5h4l2-2.5h6l2 2.5h4v11.5H3z", "M12 16.5a3.5 3.5 0 1 0 0-7 3.5 3.5 0 0 0 0 7z"],
  speaker: ["M7 3h10v18H7z", "M12 17.5a2.5 2.5 0 1 0 0-5 2.5 2.5 0 0 0 0 5z", "M12 7.5h.01"],
  iot: ["M9 3v4M15 3v4", "M6 7h12v5a6 6 0 0 1-12 0z", "M12 18v3"],
  network: ["M5 12a10 10 0 0 1 14 0", "M8.5 15.5a5 5 0 0 1 7 0", "M12 19h.01"],
  unknown: ["M12 21a9 9 0 1 0 0-18 9 9 0 0 0 0 18z", "M9.5 9.5a2.5 2.5 0 1 1 3.5 2.3c-.6.3-1 .8-1 1.5v.7", "M12 17h.01"],
  internet: ["M12 21a9 9 0 1 0 0-18 9 9 0 0 0 0 18z", "M3 12h18", "M12 3a14 14 0 0 1 0 18M12 3a14 14 0 0 0 0 18"],
  radar: ["M12 21a9 9 0 1 0 0-18 9 9 0 0 0 0 18z", "M12 16.5a4.5 4.5 0 1 0 0-9 4.5 4.5 0 0 0 0 9z", "M12 12l6-6"],
  list: ["M8 6h12M8 12h12M8 18h12", "M4 6h.01M4 12h.01M4 18h.01"],
  shield: ["M12 3l7 3v5c0 4.5-3 8.3-7 10-4-1.7-7-5.5-7-10V6z", "M9 12l2 2 4-4"],
  lock: ["M6 11h12v10H6z", "M8.5 11V7.5a3.5 3.5 0 0 1 7 0V11"],
  search: ["M11 18a7 7 0 1 0 0-14 7 7 0 0 0 0 14z", "M20 20l-4-4"],
  doc: ["M6 3h9l4 4v14H6z", "M14 3v5h5", "M9 13h7M9 17h5"],
  folder: ["M3 6.5h6l2 2.5h10v10.5H3z"],
  bolt: ["M13 2.5L5 13.5h6l-1 8 8-11h-6z"],
  blocks: ["M4 4h7v7H4zM13 13h7v7h-7z", "M13 4h7v7h-7z", "M4 13h7v7H4z"],
  bug: ["M8 8.5a4 4 0 0 1 8 0V15a4 4 0 0 1-8 0z", "M12 10v9", "M8 12H4M20 12h-4M8 16.5l-3 2M16 16.5l3 2M8 8.5L5.5 6M16 8.5L18.5 6", "M9.5 4.5L11 6M14.5 4.5L13 6"],
};

// lineIcon returns an SVG icon; size is in pixels.
function lineIcon(name, size = 20) {
  const n = document.createElementNS("http://www.w3.org/2000/svg", "svg");
  n.setAttribute("viewBox", "0 0 24 24"); n.setAttribute("width", size); n.setAttribute("height", size);
  n.setAttribute("fill", "none"); n.setAttribute("stroke", "currentColor"); n.setAttribute("stroke-width", "1.7");
  n.setAttribute("stroke-linecap", "round"); n.setAttribute("stroke-linejoin", "round"); n.setAttribute("aria-hidden", "true");
  n.setAttribute("class", "line-icon");
  for (const d of LINE_ICONS[name] || LINE_ICONS.unknown) {
    const path = document.createElementNS("http://www.w3.org/2000/svg", "path");
    path.setAttribute("d", d); n.appendChild(path);
  }
  return n;
}

// ===================== PLAIN-LANGUAGE HELP =====================
// Every overview number and card has a short explanation: what it is, and
// what to do about it. The ⓘ shows it on hover or focus; "Explain mode"
// prints it under every card, for people new to security tools.
const OV_HELP = {
  "Events": "Events are log lines Daru has received: sign-ins, errors, web requests, scan results. The arrow compares with the window before this one.",
  "Ingest rate": "How many log lines arrive per minute right now. Zero means nothing is sending logs at the moment.",
  "Hosts reporting": "How many different computers or devices sent logs in this window.",
  "Error-like events": "Log lines containing words like error, failed, denied or refused. A sudden jump usually means something broke or someone is trying to get in. Click to see which machines.",
  "Ingest latency": "How long a log line takes from happening to being stored. Under a few seconds is healthy.",
  "Open incidents": "Incidents (also called notable events) are things a rule flagged for a person to look at. Open means nobody has closed them yet. Click to triage them.",
  "Alerts fired": "Alerts are saved searches that run on a schedule. This counts how many times one found something.",
  "Critical + high findings": "Problems found by scans that are serious, for example a known vulnerability or an exposed admin page. Fix these first.",
  "Assets": "Devices Daru has seen on your network: computers, phones, printers, routers. New means first seen in this window.",
  "Scans": "Recon scans run by you or on a schedule, such as network discovery or a port scan.",
  "Event volume": "How many log lines arrived over time. Tall bars are busy periods; a sudden spike or a flat line where you expect activity is worth a look.",
  "Indexes": "Indexes are folders that logs are stored in, for example main, web, or recon. Click one to search it.",
  "Top sourcetypes": "The kinds of logs received, for example syslog, nginx, or windows. Click to search that kind.",
  "Top hosts": "The machines sending the most logs. Click a name to see its logs.",
  "Top sources": "The files or programs the logs came from.",
  "Event severity": "How serious each log line says it is, when the sender includes a severity.",
  "Open incidents list": "The most urgent open incidents, worst first. Click one to open the Security page.",
  "Incidents by status": "Where incidents are in the workflow: new, in progress, or closed.",
  "Top open rules": "Which rules raise the most open incidents. A noisy rule may need tuning.",
  "Top affected entities": "The devices, users, or addresses that appear most in open incidents.",
  "MITRE ATT&CK": "MITRE ATT&CK is a public catalogue of attacker techniques. This groups incidents by technique, for example Reconnaissance or Credential Access.",
  "Alerts fired card": "Alert firings in this window by severity, and which rules fire most.",
  "Recent alert firings": "The latest times an alert rule found something, and whether its notification was delivered.",
  "Findings by severity": "Everything scans have found, from critical (fix now) to info (just facts, like an open port).",
  "Most exposed services": "Network services (port and name) open on the most devices. Fewer open services means less to attack.",
  "Most common findings": "Problems that appear most often across your devices.",
  "Recent scans": "The latest scans, how long they took, and what they found.",
  "Scans by tool": "Which scanning tools ran in this window.",
  "Newest devices": "Devices that joined your network most recently. If you do not recognise one, open it and check.",
  "Device inventory": "What kinds of devices you have, by manufacturer and operating system.",
  "Recon tool readiness": "Which scanning tools are installed and ready. Missing tools mean some scan types will not run.",
  "Server": "Facts about the machine running Daru.",
  "Storage": "How much disk space Daru's data uses, and how much is left.",
  "Accounts & sign-ins": "Who can use Daru, how many are signed in, and failed sign-in attempts. Many failures from one address can mean password guessing.",
  "Recent audit activity": "A record of important actions in Daru: sign-ins, settings changes, scans. Useful to see who did what.",
  "Activity by type": "The most common actions recorded in the audit log.",
  "Your network": "A live map of your network. The router is in the middle; each circle is a device. Colour shows risk, and moving dots show the link is active. Click a device for everything known about it.",
  "Needs your attention": "Daru reads all the figures below and lists what is worth acting on, most important first.",
  "Getting started": "A short checklist to get value from Daru. Each step links to where you do it.",
  "What changed": "Changes Daru noticed between scans: devices that joined, left, came back, changed address or type, and new open ports. Mark devices you know as trusted (open a device, then Name and trust) to keep this list meaningful.",
  "Where your network connects": "Every outside internet address this computer connected to (and, with the network monitor on, every device's), placed on the map with an offline database. Red means the address is on a public blocklist of malware or attack servers.",
  "Quick tasks": "Each button is a complete job in plain words. Daru picks the right tools and settings, runs them one after another, and puts every result in the history below.",
};

// Glossary terms shown in the Glossary dialog.
const GLOSSARY = [
  ["Event", "One log line, for example \"user alice signed in\" or \"disk full\"."],
  ["Index", "A folder logs are stored in. Users can be limited to some indexes."],
  ["Sourcetype", "The format or kind of a log, such as syslog, nginx, or json."],
  ["Host", "The computer or device that produced a log line or was scanned."],
  ["Ingest", "Receiving logs into Daru. Senders use an ingest token as a password."],
  ["Incident / notable event", "Something a rule flagged for a person to review."],
  ["Alert", "A saved search that runs on a schedule and opens an incident when it matches."],
  ["Severity", "How serious something is: critical, high, medium, low, info."],
  ["Asset / device", "Anything with a network address: computer, phone, printer, router."],
  ["Scan / recon", "Actively checking devices or websites to see what is running and what is weak."],
  ["Finding", "One result from a scan, such as an open port or a vulnerability."],
  ["Port / service", "A numbered door on a device where a program listens, such as 443 for websites."],
  ["MITRE ATT&CK", "A public list of attacker techniques used to label incidents."],
  ["2FA / TOTP", "Two-factor sign-in: a code from your phone as well as your password."],
  ["Latency", "Delay between something happening and Daru storing it."],
];

const ovHelpKey = (label) => String(label).split(" · ")[0];

// ovHelp returns the ⓘ trigger and the inline explanation for a label.
function ovHelp(label, key) {
  const text = OV_HELP[key || ovHelpKey(label)];
  if (!text) return [null, null];
  const tip = el("span", { class: "ov-tip", tabindex: "0", role: "button", "aria-label": "What is " + ovHelpKey(label) + "?" }, "i",
    el("span", { class: "ov-tip-body", role: "tooltip" }, text));
  tip.addEventListener("click", (e) => e.stopPropagation());
  return [tip, el("div", { class: "ov-help-text" }, text)];
}

function explainOn() { return localStorage.getItem("daru.explain") === "1"; }
function setExplain(on) {
  localStorage.setItem("daru.explain", on ? "1" : "0");
  document.body.classList.toggle("explain-on", on);
}

function openGlossary() {
  const dlg = el("dialog", { class: "ov-dialog", "aria-label": "Glossary" });
  const list = el("dl", { class: "ov-gloss" });
  for (const [t, d] of GLOSSARY) { list.appendChild(el("dt", {}, t)); list.appendChild(el("dd", {}, d)); }
  dlg.appendChild(el("div", { class: "ov-dialog-h" }, el("h3", {}, "Glossary"),
    el("button", { class: "btn-ghost btn-sm", onclick: () => dlg.close() }, "Close")));
  dlg.appendChild(el("p", { class: "meta" }, "Plain-language meanings of the words used across Daru."));
  dlg.appendChild(list);
  dlg.addEventListener("close", () => dlg.remove());
  document.body.appendChild(dlg);
  dlg.showModal();
}

// ===================== MOTION =====================
const reduceMotion = () => document.documentElement.dataset.motion ? document.documentElement.dataset.motion !== "full" : !!(window.matchMedia && window.matchMedia("(prefers-reduced-motion: reduce)").matches);

// ovCountUp animates every [data-count] number in root from 0 to its value.
function ovCountUp(root) {
  const nodes = root.querySelectorAll("[data-count]");
  if (reduceMotion()) return;
  const start = performance.now(), dur = 900;
  const targets = [...nodes].map((n) => ({ n, v: Number(n.getAttribute("data-count")) || 0 }));
  for (const t of targets) t.n.textContent = "0";
  const step = (now) => {
    const p = Math.min(1, (now - start) / dur), e = 1 - Math.pow(1 - p, 3);
    for (const t of targets) t.n.textContent = fmtNum(Number.isInteger(t.v) ? Math.round(t.v * e) : Math.round(t.v * e * 10) / 10);
    if (p < 1) requestAnimationFrame(step);
    else for (const t of targets) t.n.textContent = fmtNum(t.v);
  };
  requestAnimationFrame(step);
}

// ovStagger gives each direct child an animation order for the fade-in.
function ovStagger(root) {
  let i = 0;
  for (const c of root.querySelectorAll(".ov-kpi, .ov-card, .ov-pill, .ov-att-item")) c.style.setProperty("--i", String(Math.min(i++, 30)));
}

// ===================== NEEDS YOUR ATTENTION =====================
// ovAttention turns the overview figures into plain sentences, worst first.
function ovAttention(ov, tools, rangeLabel) {
  const ev = ov.events || {}, nt = ov.notable || {}, al = ov.alerts || {}, rc = ov.recon || {}, au = ov.auth, sy = ov.system;
  const items = [];
  const add = (level, text, action, href) => items.push({ level, text, action, href });
  const sev = nt.open_by_severity || {}, fs = rc.findings_by_severity || {};
  if (sev.critical) add("bad", `${sev.critical} critical incident${sev.critical > 1 ? "s are" : " is"} open. These need someone to look now.`, "Open Security", "#/security");
  if (sev.high) add("bad", `${sev.high} high-severity incident${sev.high > 1 ? "s are" : " is"} open.`, "Open Security", "#/security");
  if (fs.critical) add("bad", `Scans found ${fs.critical} critical problem${fs.critical > 1 ? "s" : ""} on your devices.`, "See findings", "#/recon");
  if (fs.high) add("warn", `Scans found ${fs.high} high-severity problem${fs.high > 1 ? "s" : ""}.`, "See findings", "#/recon");
  if (sy && sy.disk_total_bytes) {
    const pct = Math.round(((sy.disk_total_bytes - sy.disk_free_bytes) / sy.disk_total_bytes) * 100);
    if (pct >= 85) add(pct >= 95 ? "bad" : "warn", `The disk is ${pct}% full. Daru stops storing logs when it runs out.`, "See storage", null);
  }
  if (!ev.no_access) {
    if (!ev.all_time) add("info", "Daru has not received any logs yet. Create an ingest token and point a log sender at it.", "Set up ingest", "#/admin");
    else if (ev.last_event) {
      const age = (Date.now() - (parseTime(ev.last_event) || new Date()).getTime()) / 1000;
      if (age > 3600) add(age > 86400 ? "bad" : "warn", `No new logs for ${fmtDuration(age)}. A sender may have stopped.`, "Check hosts", null);
    }
    const errPct = ev.total ? (ev.error_like / ev.total) * 100 : 0;
    if (errPct > 10 && ev.error_like > 20) add("warn", `${Math.round(errPct)}% of logs in the last ${rangeLabel} look like errors or failures.`, "See errors", null);
  }
  if (rc.assets_new) add("info", `${rc.assets_new} new device${rc.assets_new > 1 ? "s" : ""} joined your network in the last ${rangeLabel}. Check you recognise ${rc.assets_new > 1 ? "them" : "it"}.`, "See devices", "#/network");
  if (nt.unassigned && nt.open) add("info", `${nt.unassigned} open incident${nt.unassigned > 1 ? "s have" : " has"} nobody assigned.`, "Assign", "#/security");
  if (al.undelivered) add("warn", `${al.undelivered} alert notification${al.undelivered > 1 ? "s were" : " was"} not delivered.`, "Open Alerts", "#/alerts");
  if (au && au.login_failures >= 5) add("warn", `${au.login_failures} failed sign-ins in the last ${rangeLabel}` + (au.top_failure_ips && au.top_failure_ips[0] ? `, most from ${au.top_failure_ips[0].key}.` : "."), "See audit", "#/admin");
  const failed = (rc.scans_by_status || []).find((s) => s.key === "failed");
  if (failed && failed.count) add("warn", `${failed.count} scan${failed.count > 1 ? "s" : ""} failed in the last ${rangeLabel}.`, "Open Recon", "#/recon");
  if (ME && !ME.totp_enabled) add("warn", "Your account has no two-factor sign-in. Anyone with your password can get in.", "Turn on 2FA", "#/account");
  if (au && au.users_enabled && au.users_totp < au.users_enabled) add("info", `${au.users_enabled - au.users_totp} of ${au.users_enabled} user${au.users_enabled > 1 ? "s have" : " has"} no two-factor sign-in.`, "Manage users", "#/admin");
  if (!al.rules_total) add("tip", "No alert rules yet, so nothing watches your logs automatically. Save a search as an alert.", "Create alert", "#/search");
  if (tools && tools.connectors) {
    const miss = tools.connectors.filter((c) => !c.available);
    if (miss.length) add("tip", `${miss.length} scanning tool${miss.length > 1 ? "s are" : " is"} not installed: ${miss.map((c) => c.name).join(", ")}.`, "Open Recon", "#/recon");
  }
  if (!rc.scans && !rc.assets) add("tip", "No network scan yet. Discover your network to see every device on it.", "Discover", "#/network");
  return items;
}

function ovAttentionCard(items) {
  const icon = { bad: "!", warn: "!", info: "i", tip: "✓" };
  const card = ovCard("Needs your attention", items.length ? `${items.filter((i) => i.level === "bad" || i.level === "warn").length} important · ${items.length} total` : "");
  if (!items.length) {
    card.appendChild(el("div", { class: "ov-allclear" }, el("span", { class: "ov-att-icon ok" }, "✓"), "All clear. Nothing needs action right now."));
    return card;
  }
  const order = { bad: 0, warn: 1, info: 2, tip: 3 };
  const list = el("div", { class: "ov-att" });
  for (const it of items.sort((a, b) => order[a.level] - order[b.level])) {
    const row = el("div", { class: "ov-att-item " + it.level },
      el("span", { class: "ov-att-icon " + it.level, "aria-hidden": "true" }, icon[it.level]),
      el("span", { class: "ov-att-text" }, it.text));
    if (it.href) row.appendChild(el("a", { class: "btn-ghost btn-sm", href: it.href }, it.action + " →"));
    list.appendChild(row);
  }
  card.appendChild(list);
  return card;
}

// ===================== GETTING STARTED =====================
function ovGettingStarted(ov) {
  if (localStorage.getItem("daru.gs.hidden") === "1") return null;
  const ev = ov.events || {}, al = ov.alerts || {}, rc = ov.recon || {};
  const steps = [
    [!!ev.all_time, "Send your first logs", "Admin → Ingest tokens, then point a log sender at /services/collector.", "#/admin"],
    [!!(rc.assets || rc.scans), "Discover your network", "Network → Discover my network finds every device.", "#/network"],
    [!!(rc.findings), "Run a security scan", "Recon → pick a tool and a target you own.", "#/recon"],
    [!!al.rules_total, "Create an alert", "Search for something, then Save → Schedule as an alert.", "#/search"],
    [!!(ME && ME.totp_enabled), "Turn on two-factor sign-in", "Account → Two-factor authentication.", "#/account"],
    [!!al.dashboards, "Build a dashboard", "Dashboards → New dashboard.", "#/dashboards"],
  ];
  const done = steps.filter((s) => s[0]).length;
  if (done === steps.length) return null;
  const card = ovCard("Getting started", `${done} of ${steps.length} done`);
  card.appendChild(el("div", { class: "ov-bar-track ov-gs-track" }, el("div", { class: "ov-bar-fill", style: `width:${Math.round((done / steps.length) * 100)}%;background:var(--green)` })));
  const list = el("ol", { class: "ov-gs" });
  for (const [ok, title, how, href] of steps) {
    list.appendChild(el("li", { class: ok ? "done" : "" },
      el("span", { class: "ov-gs-check", "aria-hidden": "true" }, ok ? "✓" : ""),
      el("div", {}, el("a", { href }, title), el("div", { class: "meta" }, ok ? "Done" : how))));
  }
  card.appendChild(list);
  card.appendChild(el("button", { class: "btn-ghost btn-sm", style: "margin-top:8px", onclick: () => { localStorage.setItem("daru.gs.hidden", "1"); card.remove(); } }, "Hide this checklist"));
  return card;
}

// ===================== NETWORK MAP =====================
// An animated SVG map: one router per /24 network in the middle of its
// cluster, devices on rings around it, coloured by risk, with traffic dots
// moving along the links. Clicking a device opens its intelligence page.
const SVGNS = "http://www.w3.org/2000/svg";
function svg(tag, attrs = {}, ...kids) {
  const n = document.createElementNS(SVGNS, tag);
  for (const [k, v] of Object.entries(attrs)) if (v != null) n.setAttribute(k, String(v));
  for (const k of kids.flat()) if (k != null) n.appendChild(typeof k === "string" ? document.createTextNode(k) : k);
  return n;
}

// deviceKind guesses what a device is from its name, vendor, and OS hint.
function deviceKind(a, isGateway, isSelf) {
  if (isSelf) return { kind: "This computer", icon: "laptop" };
  if (isGateway) return { kind: "Router / gateway", icon: "router" };
  const s = [a.hostname, a.vendor, a.os].join(" ").toLowerCase();
  if (/iphone|android|galaxy|pixel|\bs\d{2}\b|-s\d{2}|phone|oneplus|xiaomi|redmi|huawei/.test(s)) return { kind: "Phone", icon: "phone" };
  if (/ipad|tablet|kindle/.test(s)) return { kind: "Tablet", icon: "tablet" };
  if (/printer|epson|brother|canon|hp ?inc|laserjet|xerox/.test(s)) return { kind: "Printer", icon: "printer" };
  if (/tv|roku|chromecast|fire ?tv|bravia|webos|tizen/.test(s)) return { kind: "TV / media", icon: "tv" };
  if (/camera|cam\b|hikvision|dahua|ring|nest/.test(s)) return { kind: "Camera", icon: "camera" };
  if (/echo|alexa|google home|sonos|speaker/.test(s)) return { kind: "Smart speaker", icon: "speaker" };
  if (/raspberry|esp|tuya|shelly|sonoff|iot/.test(s)) return { kind: "Smart / IoT device", icon: "iot" };
  if (/desktop|laptop|pc|macbook|imac|windows|intel|dell|lenovo|thinkpad|asus|acer|hp\b/.test(s)) return { kind: "Computer", icon: "computer" };
  if (/router|gateway|access point|ubiquiti|tp-link|netgear|mikrotik|arris|technicolor/.test(s)) return { kind: "Network gear", icon: "network" };
  return { kind: "Unknown device", icon: "unknown" };
}

const ipv4 = (s) => /^\d+\.\d+\.\d+\.\d+$/.test(s || "");
const subnetOf = (ip) => ip.split(".").slice(0, 3).join(".");
const cleanVendor = (v) => (v && !/packets received|^\d+\.\d+\.\d+\.\d+/.test(v) ? v : "");

function riskOf(h) {
  if (!h) return "ok";
  if (h.critical) return "critical";
  if (h.high) return "high";
  if (h.medium) return "medium";
  return "ok";
}

// renderNetMap draws the map into a new element and returns it.
function renderNetMap(assets, hostRisk, selfIPs, opts = {}) {
  const wrap = el("div", { class: "netmap" + (opts.compact ? " compact" : "") });
  // Loopback (127.x) is this machine talking to itself, not a network device.
  const devs = (assets || []).filter((a) => ipv4(a.ip) && !a.ip.startsWith("127."));
  if (!devs.length) {
    wrap.appendChild(el("div", { class: "empty" }, "No devices yet. Go to Network → Discover my network to draw your map."));
    return wrap;
  }
  const self = new Set(selfIPs || []);
  for (const ip of self) if (ipv4(ip) && !devs.some((d) => d.ip === ip)) devs.push({ ip, status: "up", hostname: "this computer" });
  const groups = {};
  for (const d of devs) (groups[subnetOf(d.ip)] = groups[subnetOf(d.ip)] || []).push(d);
  const nets = Object.entries(groups).sort((a, b) => b[1].length - a[1].length);

  // Size each cluster by how many rings its devices need.
  const perRing = (r) => 6 + r * 6;
  const clusters = nets.map(([net, list]) => {
    const gw = list.find((d) => d.ip === net + ".1") || list.find((d) => /gateway|router/i.test(d.hostname || ""));
    const others = list.filter((d) => d !== gw).sort((a, b) => Number(a.ip.split(".")[3]) - Number(b.ip.split(".")[3]));
    let rings = 0, left = others.length;
    while (left > 0) { left -= perRing(rings); rings++; }
    const radius = 120 + Math.max(0, rings - 1) * 100;
    return { net, gw: gw || { ip: net + ".1", hostname: "router (not scanned)", virtual: true, status: "up" }, others, rings, radius };
  });
  const pad = 70;
  const W = Math.max(720, clusters.reduce((a, c) => a + c.radius * 2 + pad * 2, 0));
  const H = Math.max(...clusters.map((c) => c.radius * 2)) + pad * 2 + (clusters.length > 1 ? 90 : 20);
  const root = svg("svg", { viewBox: `0 0 ${W} ${H}`, class: "netmap-svg", role: "img", "aria-label": `Network map with ${devs.length} devices on ${clusters.length} network${clusters.length > 1 ? "s" : ""}` });
  const defs = svg("defs", {},
    svg("radialGradient", { id: "nm-glow" }, svg("stop", { offset: "0%", "stop-color": "currentColor", "stop-opacity": ".35" }), svg("stop", { offset: "100%", "stop-color": "currentColor", "stop-opacity": "0" })));
  root.appendChild(defs);
  const linkLayer = svg("g", { class: "nm-links" }), dotLayer = svg("g", { class: "nm-dots" }), nodeLayer = svg("g", { class: "nm-nodes" });
  root.append(linkLayer, dotLayer, nodeLayer);

  const tip = el("div", { class: "nm-tip", role: "status" });
  wrap.appendChild(tip);
  const showTip = (evt, d, info) => {
    tip.innerHTML = "";
    tip.appendChild(el("div", { class: "nm-tip-h" }, lineIcon(info.icon, 16), el("b", {}, d.label || d.hostname || d.ip), d.trusted ? el("span", { class: "badge trusted" }, "known") : null));
    const rows = [["Type", info.kind], ["Address", d.ip], ["MAC", d.mac], ["Maker", cleanVendor(d.vendor)], ["System", d.os],
      ["Open ports", d.open_ports], ["Status", d.status === "up" ? "Online" : d.status || ""], ["First seen", d.first_seen ? timeAgo(d.first_seen) : ""],
      ["Last seen", d.last_seen ? timeAgo(d.last_seen) : ""]];
    const h = hostRisk[d.ip];
    if (h) rows.push(["Findings", `${h.total} total · ${h.critical} critical · ${h.high} high · ${h.medium} medium`]);
    for (const [k, v] of rows) if (v) tip.appendChild(el("div", { class: "nm-tip-r" }, el("span", {}, k), el("span", {}, String(v))));
    tip.appendChild(el("div", { class: "meta", style: "margin-top:6px" }, d.virtual ? "Not scanned yet" : "Click for full details"));
    const r = wrap.getBoundingClientRect();
    const x = (evt.clientX || r.left + r.width / 2) - r.left, y = (evt.clientY || r.top + 40) - r.top;
    tip.style.left = Math.min(Math.max(8, x + 14), r.width - 270) + "px";
    tip.style.top = Math.max(8, y + 14) + "px";
    tip.classList.add("show");
  };
  const hideTip = () => tip.classList.remove("show");

  let order = 0;
  const addNode = (d, x, y, r, isGateway, isSelf) => {
    const info = deviceKind(d, isGateway, isSelf);
    const risk = d.virtual ? "virtual" : d.status !== "up" ? "down" : riskOf(hostRisk[d.ip]);
    const named = d.hostname && !/^_?gateway$/i.test(d.hostname) && !d.virtual;
    const label = d.label ? d.label : isSelf ? "This computer" : named ? d.hostname : isGateway ? "Router" : info.kind === "Unknown device" ? "Device" : info.kind;
    const g = svg("g", { class: `nm-node risk-${risk}${isGateway ? " gw" : ""}${isSelf ? " self" : ""}`, tabindex: d.virtual ? null : "0", role: d.virtual ? null : "link",
      "aria-label": `${info.kind} ${d.hostname || ""} ${d.ip}, ${risk === "ok" ? "no known problems" : risk}` });
    g.style.setProperty("--i", String(order++));
    if (risk === "critical" || risk === "high") g.appendChild(svg("circle", { r: r + 10, class: "nm-pulse" }));
    if (isSelf) g.appendChild(svg("circle", { r: r + 6, class: "nm-self-ring" }));
    g.appendChild(svg("circle", { r, class: "nm-dot" }));
    const ic = svg("g", { class: "nm-icon", transform: `translate(${-r * 0.55} ${-r * 0.55}) scale(${(r * 1.1) / 24})` });
    for (const dpath of LINE_ICONS[info.icon] || LINE_ICONS.unknown) ic.appendChild(svg("path", { d: dpath }));
    g.appendChild(ic);
    const t = label.length > 18 ? label.slice(0, 17) + "…" : label;
    g.appendChild(svg("text", { class: "nm-label", y: r + 14, "text-anchor": "middle" }, t));
    g.appendChild(svg("text", { class: "nm-sublabel", y: r + 26, "text-anchor": "middle" }, d.ip));
    if (!d.virtual) {
      const go = () => { location.hash = "#/device/" + encodeURIComponent(d.ip); };
      g.addEventListener("click", go);
      g.addEventListener("keydown", (e) => { if (e.key === "Enter") go(); });
    }
    g.addEventListener("mouseenter", (e) => showTip(e, d, info));
    g.addEventListener("mousemove", (e) => showTip(e, d, info));
    g.addEventListener("focus", (e) => showTip(e, d, info));
    g.addEventListener("mouseleave", hideTip);
    g.addEventListener("blur", hideTip);
    // Position on an outer group: the pop-in animation sets a CSS transform
    // on the node, which would replace a transform attribute on the same element.
    nodeLayer.appendChild(svg("g", { transform: `translate(${x} ${y})` }, g));
  };
  const addLink = (x1, y1, x2, y2, active, idx) => {
    const id = `nm-l${Math.random().toString(36).slice(2, 8)}`;
    linkLayer.appendChild(svg("path", { id, d: `M${x1},${y1} L${x2},${y2}`, class: "nm-link" + (active ? " active" : "") }));
    if (active && !reduceMotion() && idx < 40) {
      const dur = (2.2 + (idx % 5) * 0.45).toFixed(2) + "s";
      const dot = svg("circle", { r: 2.6, class: "nm-packet" }, svg("animateMotion", { dur, repeatCount: "indefinite", begin: "-" + (idx * 0.37 % 3).toFixed(2) + "s" }, svg("mpath", { href: "#" + id })));
      dotLayer.appendChild(dot);
    }
  };

  // Internet node above several networks.
  let cx = pad;
  const top = clusters.length > 1 ? 90 : 20;
  const inetX = W / 2, inetY = 40;
  clusters.forEach((c, ci) => {
    const gx = cx + c.radius, gy = top + pad + Math.max(...clusters.map((k) => k.radius)) - 10;
    c.gx = gx; c.gy = gy;
    root.insertBefore(svg("text", { class: "nm-net", x: gx, y: gy - c.radius - 30, "text-anchor": "middle" }, `${c.net}.0/24 · ${c.others.length + (c.gw.virtual ? 0 : 1)} devices`), linkLayer);
    root.insertBefore(svg("circle", { cx: gx, cy: gy, r: c.radius + 18, class: "nm-zone" }), linkLayer);
    if (clusters.length > 1) addLink(inetX, inetY, gx, gy, true, ci);
    let idx = 0, i0 = 0, ring = 0;
    while (i0 < c.others.length) {
      const n = Math.min(perRing(ring), c.others.length - i0);
      const rr = 120 + ring * 100;
      for (let k = 0; k < n; k++) {
        const d = c.others[i0 + k];
        const ang = (k / n) * Math.PI * 2 - Math.PI / 2 + ring * 0.3;
        const x = gx + Math.cos(ang) * rr, y = gy + Math.sin(ang) * rr;
        addLink(gx, gy, x, y, d.status === "up", idx++);
        addNode(d, x, y, 19, false, self.has(d.ip));
      }
      i0 += n; ring++;
    }
    addNode(c.gw, gx, gy, 24, true, false);
    cx += c.radius * 2 + pad * 2;
  });
  if (clusters.length > 1) {
    const g = svg("g", { class: "nm-node gw inet" });
    const ic = svg("g", { class: "nm-icon", transform: "translate(-12 -12)" });
    for (const dpath of LINE_ICONS.internet) ic.appendChild(svg("path", { d: dpath }));
    g.append(svg("circle", { r: 22, class: "nm-dot" }), ic,
      svg("text", { class: "nm-label", y: 36, "text-anchor": "middle" }, "Internet"));
    nodeLayer.appendChild(svg("g", { transform: `translate(${inetX} ${inetY})` }, g));
  }
  wrap.appendChild(root);

  const counts = { critical: 0, high: 0, medium: 0, ok: 0, down: 0 };
  for (const d of devs) { const r = d.status !== "up" ? "down" : riskOf(hostRisk[d.ip]); counts[r]++; }
  const legend = el("div", { class: "nm-legend" },
    ...[["critical", "Critical risk"], ["high", "High risk"], ["medium", "Medium risk"], ["ok", "No known problems"], ["down", "Offline"]]
      .map(([k, l]) => el("span", {}, el("i", { class: "nm-key risk-" + k }), `${l} `, el("b", {}, String(counts[k])))),
    el("span", {}, el("i", { class: "nm-key self" }), "This computer"),
    el("span", { class: "meta" }, "Moving dots = device online · hover for details · click to open"));
  wrap.appendChild(legend);
  return wrap;
}

// loadNetMap fetches what the map needs and returns the rendered map.
async function loadNetMap(opts) {
  const [a, ro, li] = await Promise.all([
    API.get("/api/assets").catch(() => ({ assets: [] })),
    API.get("/api/recon/overview").catch(() => ({})),
    API.get("/api/live/interfaces").catch(() => ({ interfaces: [] })),
  ]);
  const hostRisk = {};
  for (const h of ro.top_hosts || []) hostRisk[h.host] = h;
  const selfIPs = [];
  for (const i of li.interfaces || []) for (const ad of i.addrs || []) { const ip = String(ad).split("/")[0]; if (ipv4(ip) && !ip.startsWith("127.")) selfIPs.push(ip); }
  return { map: renderNetMap(a.assets || [], hostRisk, selfIPs, opts), assets: a.assets || [], sig: JSON.stringify([(a.assets || []).map((x) => [x.ip, x.status, x.hostname, x.os, x.label, x.trusted]), ro.top_hosts]) };
}

// ===================== PAGE GUIDES =====================
// Each page explains itself in plain words under its title (always on hover
// of the ⓘ, and printed when Explain mode is on).
const PAGE_HELP = {
  "Overview": "Your home page. It sums up everything Daru knows and lists what needs action first.",
  "Search": "Look through every log line Daru has stored. Type words to find them, or use \"Build a search\" to click your way to a query. Results can be shown as a list, a table, or a chart.",
  "Dashboards": "Your own pages of charts. Each panel is a saved search that redraws itself. Build one for anything you check often.",
  "Dashboard": "A saved page of charts. Each panel re-runs its search when you open it.",
  "Alerts": "Searches that run by themselves on a schedule. When one finds something it opens an incident, so you do not have to watch the screen.",
  "Incidents": "Incidents: things a rule flagged for a person to check. Open one to see what happened, add notes, assign it to someone, and close it when handled.",
  "Network": "Every device on your networks, with a 0–100 score for how much attention it needs. Click any tile, chart or finding to filter the list; click a device for everything known about it.",
  "Live Monitor": "Watch your network right now: interfaces, Wi-Fi, and live packets. Use it to see who is talking to whom at this moment.",
  "Recon & scanning": "Check your own devices and websites for weaknesses. Pick a ready-made task below (easiest), or choose a specific tool. Only scan things you own or have written permission to test.",
  "Administration": "Settings for the whole system: users and roles, log folders (indexes), ingest tokens for log senders, and the audit log.",
  "Appearance": "Colours, light or dark, spacing, size, animations, chart style, the start page and which pages the menu shows.",
  "Wi-Fi analysis": "Monitor-mode Wi-Fi: adapters, live scanning, handshake and PMKID capture, authorized active testing, and password recovery. Administrator only; the agents cannot use it; active tools need you to confirm you own the network.",
  "Account": "Your own settings: password, two-factor sign-in, and where you are signed in.",
  "Control center": "Everything Daru uses, in one place: install, update, start and stop the local model servers, the AI agents and the globe, download models, read logs, and change Daru's own settings.",
  Agents: "Two AI agents, Hermes and OpenClaw, work together on tasks you give them. They can use this computer and Daru, and you see every message, command and result live. Add AI models from any company or your own hardware under AI models; the AI switch stops everything at once.",
  "World view": "A live 3D globe of public data: flights, ships, satellites, weather, wildfires, public cameras and more. Switch layers on with the buttons, or open the full app for every tool.",
  "Report": "Everything important on one page. Pick a period, then print it or save it as a PDF to share.",
};

// Help for the small number tiles used across pages.
const STAT_HELP = {
  "Total notable": "Every incident ever raised, open or closed.",
  "Open": "Incidents nobody has closed yet.",
  "Critical": "The most serious level. Look at these first.",
  "High": "Serious problems that should be handled soon.",
  "Medium": "Worth fixing, but not urgent.",
  "Devices": "How many devices Daru has seen on your networks.",
  "Vendors": "How many different manufacturers those devices come from.",
  "Online": "Devices that answered the most recent scan.",
  "Typed/OS": "Devices where Daru could tell what kind of device or operating system it is.",
  "New (1h)": "Devices first seen in the last hour. Check you recognise them.",
  "Total findings": "Every result from every scan, including harmless facts (info).",
  "Open alerts": "Alert-raised incidents still open.",
  "Packets": "Network packets seen in this capture.",
  "Captured": "Packets saved by the capture.",
  "Packets / second": "How busy the network is right now.",
  "Top protocol": "The most common kind of traffic, such as TCP, UDP or DNS.",
  "Top talker": "The device sending or receiving the most traffic.",
  "Active users": "Accounts that are allowed to sign in.",
  "Live sessions": "Sign-ins that are currently active.",
  "Sign-ins": "Successful sign-ins in this window.",
  "Failed sign-ins": "Wrong passwords or blocked attempts. Many from one address can mean password guessing.",
};

// ===================== RECON TASKS =====================
// Ready-made jobs in plain words. Each runs one or more tools; the server
// still applies its authorization checks to every scan.
const RECON_TASKS = [
  { id: "net", icon: "radar", title: "Scan my whole network", desc: "Finds every device, what it is, and its open services. Takes a minute or two.",
    kind: "local", steps: [["deep-scan", "thorough"]] },
  { id: "devices", icon: "list", title: "Quick device list", desc: "A fast sweep that lists the devices on your network.",
    kind: "local", steps: [["netdiscover", "arp"]] },
  { id: "host", icon: "computer", title: "Check one device in depth", desc: "Open ports, running services and versions, and known vulnerabilities on one device.",
    kind: "host", placeholder: "192.168.1.20", steps: [["nmap", "service"], ["nmap", "vuln"], ["deep-scan", "thorough"]] },
  { id: "web", icon: "internet", title: "Check a website", desc: "What the site runs, its pages, headers, and common web problems.",
    kind: "url", placeholder: "https://example.com", steps: [["httpx", "probe"], ["whatweb", "default"], ["wafw00f", ""], ["web-recon", "full"], ["nikto", "default"]] },
  { id: "vuln", icon: "shield", title: "Find known vulnerabilities", desc: "Tests a website against thousands of known security bugs (CVEs).",
    kind: "url", placeholder: "https://example.com", steps: [["nuclei", "cves"], ["nuclei", "default"]] },
  { id: "tls", icon: "lock", title: "Check HTTPS / SSL security", desc: "Certificate expiry, weak encryption, and outdated protocols.",
    kind: "host", placeholder: "example.com", steps: [["tls-cert", "inspect"], ["sslyze", "default"], ["testssl", "default"], ["sslscan", ""]] },
  { id: "domain", icon: "search", title: "Research a domain", desc: "Owner, DNS records, subdomains, and look-alike domains used for phishing. Passive: it does not touch the site.",
    kind: "domain", placeholder: "example.com", steps: [["whois", "lookup"], ["rdap", "lookup"], ["dns-records", "all"], ["dnsrecon", ""], ["subfinder", "passive"], ["crtsh", "subdomains"], ["amass", "passive"], ["theharvester", ""], ["dnstwist", "registered"]] },
  { id: "wp", icon: "doc", title: "Check a WordPress site", desc: "WordPress version, plugins, themes and their known problems.",
    kind: "url", placeholder: "https://example.com", steps: [["wpscan", "default"]] },
  { id: "smb", icon: "folder", title: "Check file sharing (SMB)", desc: "Shared folders and users a Windows or Samba machine exposes without a password.",
    kind: "host", placeholder: "192.168.1.20", steps: [["smb-enum", "anon"], ["nbtscan", ""], ["enum4linux-ng", ""], ["smbmap", ""]] },
  { id: "cve", icon: "bug", title: "Check software for known flaws", desc: "Finds the exact versions of the software a device runs and lists their published vulnerabilities (CVEs), most serious first.",
    kind: "host", placeholder: "192.168.1.20", steps: [["nmap", "cve"]] },
  { id: "snmp", icon: "network", title: "Check routers and printers (SNMP)", desc: "Tries common SNMP passwords and reads what the device reveals. Many routers and printers leak details this way.",
    kind: "host", placeholder: "192.168.1.1", steps: [["onesixtyone", ""], ["snmpwalk", ""]] },
  { id: "all", icon: "bolt", title: "Investigate everything", desc: "Runs every installed tool that fits the target, one after another. The most thorough option; takes the longest.",
    kind: "auto", placeholder: "192.168.1.20, 192.168.1.0/24, or example.com", steps: "all" },
];

const TOOL_SKIP_FOR_ALL = new Set(["tshark-capture", "tcpdump", "tshark-pcap", "posture"]);

// reconTarget adapts what the user typed to what a tool expects.
function reconTarget(input, kind) {
  const raw = String(input || "").trim();
  if (!raw) return "";
  let host = raw.replace(/^[a-z]+:\/\//i, "").replace(/[/?#].*$/, "");
  if (!/^\[/.test(host) && (host.match(/:/g) || []).length === 1) host = host.replace(/:\d+$/, "");
  switch (kind) {
    case "url": return /^https?:\/\//i.test(raw) ? raw : "https://" + raw;
    case "host": return host;
    case "domain": return host.replace(/^www\./i, "");
    case "cidr": return raw.includes("/") ? raw : host;
    default: return raw;
  }
}

const looksIP = (s) => /^\d{1,3}(\.\d{1,3}){3}(\/\d{1,2})?$/.test(String(s).trim());

// targetLooksPublic guesses whether a target is on the public internet, so
// the form can ask for the permission reference up front instead of every
// tool being refused one after another. Private and loopback addresses and
// local names (localhost, .local, .lan, .home, .internal, single labels)
// count as local; any other name or address counts as public. The server
// still makes the real decision after resolving the name.
function targetLooksPublic(input) {
  let h = String(input || "").trim().toLowerCase();
  if (!h) return false;
  h = h.replace(/^[a-z]+:\/\//, "").replace(/[/?#].*$/, "");
  if (/^\[/.test(h)) h = h.replace(/^\[|\](:\d+)?$/g, "");
  else if ((h.match(/:/g) || []).length === 1) h = h.replace(/:\d+$/, "");
  const cidr = String(input).trim().match(/^(\d{1,3}(?:\.\d{1,3}){3})\/\d{1,2}$/);
  if (cidr) h = cidr[1];
  const m = h.match(/^(\d{1,3})\.(\d{1,3})\.\d{1,3}\.\d{1,3}$/);
  if (m) {
    const a = +m[1], b = +m[2];
    return !(a === 10 || a === 127 || (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168) || (a === 169 && b === 254) || (a === 100 && b >= 64 && b <= 127));
  }
  if (h.includes(":")) return !(h === "::1" || /^f[cd]/.test(h) || /^fe[89ab]/.test(h));
  if (h === "localhost" || !h.includes(".")) return false;
  return !/\.(local|lan|home|internal|localdomain|home\.arpa)$/.test(h);
}

// planTask turns a task and a target into concrete scan requests.
function planTask(task, input, connectors) {
  const byName = Object.fromEntries((connectors || []).map((c) => [c.name, c]));
  const pick = (c, want) => {
    const names = (c.profiles || []).map((p) => p.name);
    if (want && names.includes(want)) return want;
    for (const p of ["full", "thorough", "default", "service", "all", "lookup", "passive", "probe", "inspect"]) if (names.includes(p)) return p;
    return names[0] || "";
  };
  const plan = [], skipped = [];
  const add = (name, profile) => {
    const c = byName[name];
    if (!c) return;
    if (!c.available) { skipped.push(name + " (not installed)"); return; }
    const target = task.kind === "local" ? "" : reconTarget(input, c.target_kind === "none" ? "" : c.target_kind);
    plan.push({ connector: name, profile: pick(c, profile), target });
  };
  if (task.steps === "all") {
    const ip = looksIP(input);
    const fits = ip ? ["cidr", "host"] : ["domain", "url", "host"];
    for (const c of connectors) {
      if (TOOL_SKIP_FOR_ALL.has(c.name) || !fits.includes(c.target_kind)) continue;
      if (/\/\d+$/.test(input) && c.target_kind === "host") continue;
      // trufflehog clones a git repository; a plain website is not one.
      if (c.name === "trufflehog" && !/\.git\/?$|github\.com|gitlab\.|bitbucket\.org|codeberg\.org/i.test(input)) continue;
      add(c.name);
    }
  } else for (const [n, p] of task.steps) add(n, p);
  return { plan, skipped };
}

// runPlan starts the scans one by one, waiting and retrying while the
// server's concurrent-scan limit is reached.
async function runPlan(plan, auth, onUpdate) {
  for (const step of plan) {
    step.state = "waiting"; onUpdate();
    for (let attempt = 0; attempt < 90; attempt++) {
      try {
        const r = await API.post("/api/recon/scan", { connector: step.connector, target: step.target, profile: step.profile,
          confirmed: true, authorization_ref: auth.ref || "", allow_external: !!auth.external });
        step.state = "started"; step.scanId = r.scan_id; break;
      } catch (ex) {
        if (/busy|quota|limit|too many|running/i.test(ex.message) && attempt < 89) { step.state = "queued"; onUpdate(); await new Promise((res) => setTimeout(res, 10000)); continue; }
        step.state = "failed"; step.error = ex.message; break;
      }
    }
    onUpdate();
  }
}

function renderReconTasks(view, connectorsP, onStarted) {
  const card = el("div", { class: "card ov-card rt-card" });
  const [tip, helpText] = ovHelp("Quick tasks", "Quick tasks");
  card.appendChild(el("div", { class: "ov-card-h" }, el("h3", {}, "What do you want to check?", tip),
    el("span", { class: "meta" }, "Ready-made jobs, no tool knowledge needed")));
  if (helpText) card.appendChild(helpText);
  const grid = el("div", { class: "rt-grid" });
  const progress = el("div", { class: "rt-progress" });
  card.appendChild(grid);
  card.appendChild(progress);
  for (const t of RECON_TASKS) {
    const b = el("button", { class: "rt-task", type: "button" },
      el("span", { class: "rt-icon", "aria-hidden": "true" }, lineIcon(t.icon, 24)),
      el("span", { class: "rt-title" }, t.title), el("span", { class: "rt-desc" }, t.desc));
    b.addEventListener("click", () => startTask(t));
    grid.appendChild(b);
  }
  if (!roleAtLeast(ME.role, "power")) {
    grid.querySelectorAll("button").forEach((b) => { b.disabled = true; b.title = "Running scans needs the power or admin role"; });
  }
  view.appendChild(card);

  async function startTask(t) {
    const connectors = ((await connectorsP) || {}).connectors || [];
    const fields = [];
    if (t.kind !== "local") fields.push({ name: "target", label: "What should be checked?", type: "text", required: true, placeholder: t.placeholder,
      help: t.kind === "domain" ? "A domain name, like example.com." : t.kind === "url" ? "A website address. https:// is added if you leave it out." : "An IP address or a name." });
    fields.push({ name: "confirm", label: "I own this, or I have written permission to test it", type: "checkbox", value: t.kind === "local",
      validate: (v) => (v ? "" : "Scanning something you do not own or have permission for can be illegal.") });
    if (t.kind !== "local") {
      fields.push({ name: "external", label: "This is on the public internet (not my home or office network)", type: "checkbox", value: false });
      fields.push({ name: "ref", label: "Permission reference (needed for public internet targets)", type: "text", placeholder: "e.g. contract, ticket, or email reference",
        validate: (v, all) => ((all.external || targetLooksPublic(all.target)) && String(v || "").trim().length < 4
          ? (all.external ? "Give the reference for your written permission." : "This target is on the public internet, so give the reference for your written permission to test it.") : "") });
    }
    fields.push({ name: "repeat", label: "Repeat automatically", type: "select", value: "no",
      options: [{ value: "no", label: "No, just once" }, { value: "daily", label: "Every night at 03:00" }, { value: "weekly", label: "Every Sunday at 03:00" }],
      help: "Repeated scans compare results, so you are told about new devices, new open ports and new problems." });
    const v = await openModal(t.title, t.desc, fields, "Start");
    if (!v) return;
    const { plan, skipped } = planTask(t, v.target || "", connectors);
    if (!plan.length) { toast("None of the tools for this task are installed.", "error"); return; }
    const box = el("div", { class: "rt-run" });
    progress.prepend(box);
    const draw = () => {
      box.innerHTML = "";
      const done = plan.filter((p) => p.state === "started" || p.state === "failed").length;
      box.appendChild(el("div", { class: "rt-run-h" }, el("b", {}, t.title), el("span", { class: "meta" }, (v.target ? v.target + " · " : "") + `${done}/${plan.length} started`)));
      box.appendChild(el("div", { class: "ov-bar-track" }, el("div", { class: "ov-bar-fill", style: `width:${Math.round((done / plan.length) * 100)}%` })));
      const list = el("div", { class: "rt-steps" });
      for (const p of plan) {
        const label = { waiting: "starting…", queued: "waiting for a free slot…", started: "running", failed: "could not start" }[p.state] || "queued";
        list.appendChild(el("span", { class: "rt-step " + (p.state || "pending"), title: p.error || "" },
          el("span", { class: "mono" }, p.connector + (p.profile ? " · " + p.profile : "")), " ", el("small", {}, p.error ? "✗ " + p.error : label)));
      }
      box.appendChild(list);
      if (skipped.length) box.appendChild(el("div", { class: "meta" }, "Skipped: " + skipped.join(", ")));
    };
    draw();
    const external = !!v.external || targetLooksPublic(v.target);
    await runPlan(plan, { ref: v.ref, external }, () => { draw(); onStarted && onStarted(); });
    if (v.repeat && v.repeat !== "no") {
      const cron = v.repeat === "daily" ? "0 3 * * *" : "0 3 * * 0";
      let made = 0;
      for (const p of plan) {
        try { await API.post("/api/recon/schedules", { connector: p.connector, target: p.target, profile: p.profile, cron, authorization_ref: v.ref || "", allow_external: external, confirmed: true }); made++; }
        catch (ex) { toast(`Could not schedule ${p.connector}: ${ex.message}`, "error"); }
      }
      if (made) toast(`${made} scan${made > 1 ? "s" : ""} scheduled ${v.repeat === "daily" ? "every night" : "every week"}. See Scheduled scans below.`, "info");
    }
    const ok = plan.filter((p) => p.state === "started").length;
    toast(ok ? `${ok} scan${ok > 1 ? "s" : ""} started. Results appear in the history below.` : "No scans could start; see the reasons in the task box.", ok ? "info" : "error");
  }
}

// ===================== SEARCH BUILDER =====================
// Point and click: choose where to look, what to match, and how to show it;
// the query is written into the search box and run.
function searchBuilder(box, timeSel, run) {
  const det = el("details", { class: "card sb" });
  det.appendChild(el("summary", {}, el("b", {}, "Build a search without typing"), el("span", { class: "meta" }, " · pick options and Daru writes the query for you")));
  const idx = el("select", { "aria-label": "Index" }, el("option", { value: "*" }, "All my logs"));
  const st = el("select", { "aria-label": "Sourcetype" }, el("option", { value: "" }, "Any kind"));
  const host = el("select", { "aria-label": "Host" }, el("option", { value: "" }, "Any device"));
  const words = el("input", { placeholder: "e.g. failed password", "aria-label": "Words to find" });
  const field = el("input", { placeholder: "field (optional), e.g. status", "aria-label": "Field name" });
  const val = el("input", { placeholder: "value, e.g. 500", "aria-label": "Field value" });
  const show = el("select", { "aria-label": "Show as" },
    ...[["events", "The matching log lines"], ["count_host", "How many per device"], ["count_st", "How many per kind of log"], ["timechart", "A chart over time"], ["top_field", "Most common values of the field"], ["count", "Just the total count"]]
      .map(([v, l]) => el("option", { value: v }, l)));
  const preview = el("code", { class: "sb-preview" });
  const row = (label, input, hint) => el("label", { class: "sb-row" }, el("span", {}, label), input, hint ? el("small", { class: "meta" }, hint) : null);
  det.appendChild(el("div", { class: "sb-grid" },
    row("1. Look in", idx), row("2. Kind of log", st), row("3. From device", host),
    row("4. Containing words", words, "Leave empty to match everything"),
    row("5. Where field equals", el("div", { class: "sb-pair" }, field, el("span", {}, "="), val)),
    row("6. Show me", show)));
  const build = () => {
    const parts = ["search"];
    parts.push(idx.value === "*" ? "index=*" : "index=" + ovQuote(idx.value));
    if (st.value) parts.push("sourcetype=" + ovQuote(st.value));
    if (host.value) parts.push("host=" + ovQuote(host.value));
    if (field.value.trim() && val.value.trim()) parts.push(field.value.trim().replace(/[^\w.]/g, "") + "=" + ovQuote(val.value.trim()));
    if (words.value.trim()) parts.push(words.value.trim().split(/\s+/).map((w) => ovQuote(w)).join(" "));
    let q = parts.join(" ");
    const f = field.value.trim().replace(/[^\w.]/g, "");
    switch (show.value) {
      case "count_host": q += " | stats count by host | sort -count"; break;
      case "count_st": q += " | stats count by sourcetype | sort -count"; break;
      case "timechart": q += " | timechart count"; break;
      case "top_field": q += f ? ` | top ${f}` : " | top host"; break;
      case "count": q += " | stats count"; break;
    }
    preview.textContent = q;
    return q;
  };
  for (const n of [idx, st, host, words, field, val, show]) { n.addEventListener("input", build); n.addEventListener("change", build); }
  det.appendChild(el("div", { class: "sb-foot" }, el("span", { class: "meta" }, "Query: "), preview,
    el("button", { class: "btn-primary btn-sm", type: "button", onclick: () => { box.value = build(); run(); } }, "Run this search"),
    el("button", { class: "btn-ghost btn-sm", type: "button", onclick: () => { box.value = build(); box.focus(); } }, "Copy to search box")));
  build();
  // Fill the choices from what Daru actually holds.
  det.addEventListener("toggle", async () => {
    if (!det.open || det.dataset.loaded) return;
    det.dataset.loaded = "1";
    try {
      const [ix, ov] = await Promise.all([API.get("/api/indexes"), API.get("/api/overview?range=30d")]);
      for (const i of ix.indexes || []) idx.appendChild(el("option", { value: i.name }, i.name));
      const ev = (ov.overview || {}).events || {};
      for (const c of ev.by_sourcetype || []) st.appendChild(el("option", { value: c.key }, `${c.key} (${fmtNum(c.count)})`));
      for (const c of ev.by_host || []) host.appendChild(el("option", { value: c.key }, `${c.key} (${fmtNum(c.count)})`));
    } catch (_) {}
  });
  return det;
}

// ===================== DEVICE SUMMARY =====================
// A paragraph anyone can read: what the device is and whether it is a worry.
function deviceSummary(ip, a, findings) {
  const info = deviceKind(a, /\.1$/.test(ip) || /gateway|router/i.test(a.hostname || ""), false);
  const sev = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
  for (const f of findings) sev[f.severity] = (sev[f.severity] || 0) + 1;
  const ports = String(a.open_ports || "").split(/[ ,;]+/).filter(Boolean);
  const services = [...new Set(findings.map((f) => f.service).filter((s) => s && s !== "device"))];
  const s = [];
  s.push(`This looks like ${/^[aeiou]/i.test(info.kind) ? "an" : "a"} ${info.kind.toLowerCase()}` + (a.hostname ? ` called "${a.hostname}"` : "") + ` at address ${ip}.`);
  const maker = cleanVendor(a.vendor);
  if (maker) s.push(`Its network card was made by ${maker}.`);
  if (a.os) s.push(/laptop|pc\b|phone|iot|printer|tv|camera|router|device/i.test(a.os) ? `Daru identifies it as: ${a.os}.` : `Daru thinks it runs ${a.os}.`);
  if (a.label) s.push(`You named it "${a.label}"${a.trusted ? " and marked it as a device you know" : ""}.`);
  if (a.notes) s.push(`Your notes: ${a.notes}`);
  if (a.first_seen) s.push(`It was first seen ${timeAgo(a.first_seen)} and last seen ${timeAgo(a.last_seen) || "recently"}${a.status === "up" ? ", and it is online" : ""}.`);
  if (ports.length) s.push(`It has ${ports.length} open port${ports.length > 1 ? "s" : ""} (${ports.slice(0, 8).join(", ")}${ports.length > 8 ? ", …" : ""}), which are doors other machines can connect to.`);
  else s.push("No open ports have been recorded, so it accepts no incoming connections that Daru knows of.");
  if (services.length) s.push(`Services found: ${services.slice(0, 8).join(", ")}.`);
  let verdict, tone;
  if (sev.critical || sev.high) { verdict = `Warning: ${sev.critical + sev.high} serious problem${sev.critical + sev.high > 1 ? "s were" : " was"} found. Look at the findings below and fix the critical and high ones first.`; tone = "bad"; }
  else if (sev.medium) { verdict = `${sev.medium} medium problem${sev.medium > 1 ? "s" : ""} found. Worth fixing when you can.`; tone = "warn"; }
  else if (findings.length) { verdict = "No serious problems found. The findings below are just facts about the device."; tone = "ok"; }
  else { verdict = "This device has not been scanned in depth yet. Use \"Deep scan this host\" to check it."; tone = "info"; }
  const card = el("div", { class: "card ov-card dev-sum " + tone },
    el("div", { class: "ov-card-h" }, el("h3", {}, lineIcon(info.icon, 18), "In plain words")),
    el("p", {}, s.join(" ")), el("p", { class: "dev-verdict" }, verdict));
  card.appendChild(ovSevBar(sev));
  return card;
}

// ===================== DEVICE NAMES, TRUST AND CHANGES =====================
// A person can name a device and mark it trusted. Trusted devices are not
// reported as new when they change address, and their absence is noticed.
function deviceControlCard(ip, a, onSaved) {
  const card = el("div", { class: "card ov-card dc-card" });
  card.appendChild(el("div", { class: "ov-card-h" }, el("h3", {}, lineIcon("shield", 18), "Name and trust")));
  const canEdit = roleAtLeast(ME.role, "power");
  const label = el("input", { value: a.label || "", placeholder: "e.g. Living room TV", maxlength: "80", "aria-label": "Device name" });
  const trusted = el("input", { type: "checkbox", "aria-label": "Trusted device" });
  trusted.checked = !!a.trusted;
  const notes = el("textarea", { rows: "2", placeholder: "Who owns it, where it is, anything worth remembering", maxlength: "2000", "aria-label": "Notes" });
  notes.value = a.notes || "";
  const save = el("button", { class: "btn-primary btn-sm", type: "button" }, "Save");
  for (const n of [label, trusted, notes, save]) if (!canEdit) n.disabled = true;
  save.addEventListener("click", async () => {
    try {
      await API.put("/api/assets/" + encodeURIComponent(ip), { label: label.value, trusted: trusted.checked, notes: notes.value });
      toast("Saved", "info"); onSaved && onSaved();
    } catch (ex) { toast(ex.message, "error"); }
  });
  card.appendChild(el("div", { class: "dc-grid" },
    el("label", { class: "sb-row" }, el("span", {}, "Friendly name"), label),
    el("label", { class: "dc-trust" }, trusted, el("span", {}, el("b", {}, "I know this device"), el("small", { class: "meta" }, "Trusted devices are not reported as new when their address changes, and you are told if one disappears."))),
    el("label", { class: "sb-row dc-notes" }, el("span", {}, "Notes"), notes),
    el("div", {}, save, canEdit ? null : el("small", { class: "meta" }, " Editing needs the power or admin role."))));
  return card;
}

const CHANGE_TEXT = {
  "New device on network": ["New device", "bad"],
  "New open port on device": ["New open port", "warn"],
  "Device changed address": ["Changed address", "info"],
  "Device back online": ["Back online", "ok"],
  "Device type changed": ["Type changed", "warn"],
  "Known device offline": ["Went offline", "warn"],
  "New listening service on this computer": ["New service on this computer", "warn"],
};

// changesCard lists what changed on the network recently, newest first.
async function changesCard(days = 7) {
  const card = el("div", { class: "card ov-card" });
  const [tip, helpText] = ovHelp("What changed", "What changed");
  card.appendChild(el("div", { class: "ov-card-h" }, el("h3", {}, "What changed", tip), el("span", { class: "meta" }, `last ${days} days`)));
  if (helpText) card.appendChild(helpText);
  try {
    const r = await API.get("/api/assets/changes?days=" + days);
    const ch = r.changes || [];
    if (!ch.length) { card.appendChild(el("div", { class: "empty" }, "No changes. The network looks the same as before.")); return card; }
    const list = el("div", { class: "chg-list" });
    for (const c of ch.slice(0, 60)) {
      const [what, tone] = CHANGE_TEXT[c.rule_name] || [c.rule_name, "info"];
      const ip = /^\d+\.\d+\.\d+\.\d+$/.test(c.entity) ? c.entity : "";
      list.appendChild(el("div", { class: "chg-row" },
        el("span", { class: "chg-dot " + tone }),
        el("span", { class: "chg-what" }, what),
        ip ? el("a", { href: "#/device/" + encodeURIComponent(ip), class: "mono" }, ip) : el("span", { class: "mono" }, c.entity),
        el("span", { class: "chg-detail" }, c.detail),
        el("span", { class: "meta nowrap" }, timeAgo(c.created_at))));
    }
    card.appendChild(list);
  } catch (ex) { card.appendChild(el("div", { class: "empty" }, ex.message)); }
  return card;
}

// ===================== ADMIN: NOTIFICATIONS =====================
async function adminNotify(body) {
  body.appendChild(el("div", { class: "notice" }, "Daru can tell you when something happens: a new device, a serious scan result, repeated failed sign-ins, or a fired alert. Several incidents close together are sent as one message. Fill in at least one way to reach you, save, then press \"Send a test\"."));
  let data;
  try { data = await API.get("/api/admin/notify"); } catch (ex) { body.appendChild(el("div", { class: "empty" }, ex.message)); return; }
  const c = data.config || {};
  const f = {};
  const input = (k, attrs = {}) => (f[k] = el("input", { value: c[k] == null || c[k] === 0 ? "" : String(c[k]), ...attrs }));
  const check = (k) => { const n = el("input", { type: "checkbox" }); n.checked = !!c[k]; return (f[k] = n); };
  const row = (label, node, hint) => el("label", { class: "sb-row" }, el("span", {}, label), node, hint ? el("small", { class: "meta" }, hint) : null);
  const sev = el("select", {}, ...["info", "low", "medium", "high", "critical"].map((s) => el("option", { value: s }, { info: "Everything (info and up)", low: "Low and up", medium: "Medium and up (recommended)", high: "High and critical only", critical: "Critical only" }[s])));
  sev.value = c.min_severity || "medium"; f.min_severity = sev;
  const hour = el("select", {}, ...Array.from({ length: 24 }, (_, h) => el("option", { value: String(h) }, String(h).padStart(2, "0") + ":00")));
  hour.value = String(c.daily_summary || c.summary_hour ? c.summary_hour : 8); f.summary_hour = hour;
  const section = (title, sub, ...rows) => el("div", { class: "card nt-sec" }, el("h3", {}, title), sub ? el("p", { class: "meta" }, sub) : null, el("div", { class: "sb-grid" }, ...rows));
  body.appendChild(el("div", { class: "card nt-sec" },
    el("label", { class: "dc-trust" }, check("enabled"), el("span", {}, el("b", {}, "Send notifications"), el("small", { class: "meta" }, "Turn this off to pause every message without losing the settings."))),
    el("div", { class: "sb-grid" }, row("Which incidents", sev), row("Never notify for these rules", input("quiet_rules", { placeholder: "e.g. Device changed address" }), "Comma separated rule names"))));
  f.quiet_rules.value = (c.quiet_rules || []).join(", ");
  body.appendChild(section("Phone push (ntfy)", "Free app for Android and iPhone. Install ntfy, subscribe to a hard-to-guess topic name, and type the same name here. Anyone who knows the topic can read it, so make it long and random, or use your own ntfy server.",
    row("Topic", input("ntfy_topic", { placeholder: "daru-" + Math.random().toString(36).slice(2, 12) })),
    row("Server", input("ntfy_server", { placeholder: "https://ntfy.sh" }), "Leave empty for ntfy.sh"),
    row("Access token (optional)", input("ntfy_token", { type: "password", autocomplete: "off" }))));
  body.appendChild(section("Telegram", "Create a bot with @BotFather, send it any message, then put its token and your chat ID here.",
    row("Bot token", input("telegram_token", { type: "password", autocomplete: "off" })),
    row("Chat ID", input("telegram_chat_id", { placeholder: "e.g. 123456789" }))));
  body.appendChild(section("Email", "Any mail account that allows SMTP. Gmail needs an app password.",
    row("SMTP server", input("smtp_host", { placeholder: "smtp.gmail.com" })),
    row("Port", input("smtp_port", { type: "number", placeholder: "587" }), "587 (STARTTLS) or 465 (TLS)"),
    row("User name", input("smtp_user", { autocomplete: "off" })),
    row("Password", input("smtp_pass", { type: "password", autocomplete: "new-password" })),
    row("From", input("mail_from", { placeholder: "daru@yourdomain" })),
    row("To", input("mail_to", { placeholder: "you@example.com" }), "Several addresses: separate with commas")));
  body.appendChild(section("Webhook", "For chat tools or your own scripts: Daru posts JSON with title, text and priority.",
    row("Address", input("webhook_url", { placeholder: "https://..." }))));
  body.appendChild(section("Daily summary", "One short message each day: new incidents, devices, scans and anything that needs action.",
    el("label", { class: "dc-trust" }, check("daily_summary"), el("span", {}, el("b", {}, "Send a daily summary"))), row("At", hour)));
  const status = el("div", { class: "meta" }, data.channels && data.channels.length ? "Set up: " + data.channels.join(", ") : "No channel set up yet.");
  const save = el("button", { class: "btn-primary" }, "Save");
  const test = el("button", { class: "btn-ghost" }, "Send a test");
  save.addEventListener("click", async () => {
    const out = {};
    for (const [k, n] of Object.entries(f)) out[k] = n.type === "checkbox" ? n.checked : n.value.trim();
    out.smtp_port = parseInt(out.smtp_port, 10) || 0;
    out.summary_hour = parseInt(out.summary_hour, 10) || 0;
    out.quiet_rules = out.quiet_rules ? out.quiet_rules.split(",").map((s) => s.trim()).filter(Boolean) : [];
    try {
      const r = await API.put("/api/admin/notify", out);
      status.textContent = r.channels && r.channels.length ? "Saved. Set up: " + r.channels.join(", ") : "Saved. No channel set up yet.";
      toast("Notification settings saved", "info");
    } catch (ex) { toast(ex.message, "error"); }
  });
  test.addEventListener("click", async () => {
    test.disabled = true; test.textContent = "Sending...";
    try {
      const r = await API.post("/api/admin/notify/test", {});
      const lines = (r.results || []).map((x) => `${x.channel}: ${x.error ? "failed, " + x.error : "sent"}`);
      status.textContent = lines.join(" · ");
      toast(lines.some((l) => l.includes("failed")) ? "Some channels failed; see the status line." : "Test sent. Check your phone or inbox.", lines.some((l) => l.includes("failed")) ? "error" : "info");
    } catch (ex) { toast(ex.message, "error"); }
    test.disabled = false; test.textContent = "Send a test";
  });
  body.appendChild(el("div", { class: "toolbar nt-actions" }, save, test, status));
  const hist = data.history || [];
  if (hist.length) {
    body.appendChild(el("h3", { class: "section-title" }, "Recently sent"));
    body.appendChild(ovTable(["Time", "Channel", "Message", "Result"], hist.slice(0, 20).map((h) => ({ cells: [timeAgo(h.time), h.channel, h.title, h.error ? "failed: " + h.error : "sent"] }))));
  }
}

// ===================== ADMIN: THIS COMPUTER =====================
async function adminCollector(body) {
  body.appendChild(el("div", { class: "notice" }, "Daru reads this computer's own system log: sign-ins, sudo, services starting and failing, USB devices, crashes and firewall messages. They are stored in the \"system\" index so you can search them, and Daru raises an incident for repeated failed sign-ins or a new program listening for network connections."));
  let r;
  try { r = await API.get("/api/admin/collector"); } catch (ex) { body.appendChild(el("div", { class: "empty" }, ex.message)); return; }
  const st = r.stats || {};
  body.appendChild(el("div", { class: "stat-row" },
    statCard(r.enabled ? (st.journal ? "Running" : "Retrying") : "Off", "Log reader"),
    statCard(st.events || 0, "Log lines read"),
    statCard(st.last_event ? timeAgo(st.last_event) : "-", "Last log line"),
    statCard(st.listening ?? (r.listening || []).length, "Listening services")));
  if (st.error) body.appendChild(el("div", { class: "notice" }, "Problem: " + st.error));
  const quick = [["Failed sign-ins", 'search index=system category=auth_failure | table _time host user src_ip _raw'],
    ["Sudo commands", 'search index=system category=sudo | table _time user _raw'],
    ["Service failures", 'search index=system category=service_failure | stats count by unit | sort -count'],
    ["Errors by program", 'search index=system level=error OR level=critical | stats count by program | sort -count'],
    ["USB devices", 'search index=system category=usb'],
    ["Everything, as a chart", 'search index=system | timechart count by category']];
  body.appendChild(el("div", { class: "toolbar", style: "flex-wrap:wrap;gap:8px;margin:14px 0" }, el("b", {}, "Look at: "),
    ...quick.map(([l, q]) => el("button", { class: "btn-ghost btn-sm", onclick: () => ovSearch(q) }, l))));
  const ls = r.listening || [];
  body.appendChild(el("h3", { class: "section-title" }, "Programs accepting connections from the network"));
  body.appendChild(el("p", { class: "meta" }, "Each line is a door into this computer from your network. You should recognise every program here. Loopback-only services are left out."));
  body.appendChild(ls.length ? ovTable(["Program", "Protocol", "Port", "Listening on"], ls.map((l) => ({ cells: [l.program || "unknown (needs root to see)", l.proto.toUpperCase(), l.port, l.addr === "0.0.0.0" || l.addr === "*" || l.addr === "::" ? "all networks" : l.addr] })))
    : el("div", { class: "empty" }, "Nothing is listening for outside connections."));
}

// ===================== ADMIN: SCAN PERMISSIONS =====================
async function adminAllowlist(body) {
  body.appendChild(el("div", { class: "notice" }, "Targets on the public internet normally need a permission reference on every scan. Put targets you are allowed to test here (your own servers, a client's range under contract) and scans of them can run, including on a schedule. Your home and office networks never need to be listed."));
  let r;
  try { r = await API.get("/api/admin/allowlist"); } catch (ex) { body.appendChild(el("div", { class: "empty" }, ex.message)); return; }
  if ((r.env || []).length) body.appendChild(el("p", { class: "meta" }, "Also allowed by the server configuration (DARU_EXTERNAL_ALLOWLIST): " + r.env.join(", ")));
  const ta = el("textarea", { rows: "8", class: "mono", placeholder: "one per line, e.g.\nmyserver.example.com\n203.0.113.10\n198.51.100.0/24", "aria-label": "Allowed targets" });
  ta.value = (r.saved || []).join("\n");
  const save = el("button", { class: "btn-primary" }, "Save");
  save.addEventListener("click", async () => {
    try {
      const res = await API.put("/api/admin/allowlist", { entries: ta.value.split(/\n|,/).map((s) => s.trim()).filter(Boolean) });
      toast(`Saved ${res.saved.length} entr${res.saved.length === 1 ? "y" : "ies"}`, "info");
    } catch (ex) { toast(ex.message, "error"); }
  });
  body.appendChild(el("div", { class: "card nt-sec" }, el("h3", {}, "Allowed internet targets"),
    el("p", { class: "meta" }, "Host names, IP addresses, or networks no wider than /16. Every change is written to the audit log."), ta,
    el("div", { class: "toolbar nt-actions" }, save)));
}

// ===================== WORLD VIEW (God's Eye View) =====================
// The globe runs as its own local service; Daru frames its embed mode and
// drives it with view messages: layers, look, and place.
// God's Eye View controls. The globe takes a "view" message (the globe's
// src/view/index.js): camera (place, height, heading, tilt), layers, look,
// base map, up to 24 marks, a followed aircraft or satellite, or
// street-level photos. Layer ids are the globe's registered layer ids.
// [id, name, what it shows, key: "" none, "opt" a key adds more, "key" needs one]
const WV_LAYER_GROUPS = [
  ["Air & space", [
    ["flights", "Live flights", "11,000+ aircraft worldwide, with route history", "opt"],
    ["military", "Military aircraft", "Military ADS-B traffic; emergency squawks in red", ""],
    ["satellites", "Satellites", "About 1,600 objects: stations, imaging, telecom, Starlink, debris", ""],
    ["rocket-launches", "Rocket launches", "Launches of the last 30 days with payload and recovery details", "opt"],
    ["drone-airspace", "Restricted airspace", "US prohibited and restricted airspace (FAA), with altitudes and hours", ""],
    ["gnss-integrity", "GPS interference", "Regional navigation accuracy; poor scores can mean jamming", ""],
  ]],
  ["Sea", [
    ["ais-live-vessels", "Ships", "Thousands of live vessel positions (AIS)", "key"],
    ["telegeography-submarine-cables", "Undersea cables", "The internet's cables on the sea floor and where they land", ""],
    ["sea-marks", "Sea marks", "Buoys, lights and other navigation marks from OpenSeaMap", ""],
    ["shipwrecks", "Shipwrecks", "Known shipwreck sites", ""],
  ]],
  ["Weather & nature", [
    ["earthquakes", "Earthquakes", "Earthquakes worldwide in the last 24 hours", ""],
    ["weather-satellite", "Clouds", "Infrared satellite cloud images", ""],
    ["weather-radar", "Rain radar", "Observed rain radar (contiguous US)", ""],
    ["weather-lightning", "Lightning", "Lightning density (Americas and Pacific)", ""],
    ["weather-cyclones", "Storms", "Cyclone positions, forecast tracks and cones", ""],
    ["wind", "Wind", "Animated forecast wind, with speed, temperature or pressure", ""],
    ["air-quality", "Air quality", "Pollution readings rated on the AQI scale", "opt"],
    ["fire-perimeters", "Wildfire areas", "Mapped wildfire burn perimeters", ""],
    ["local-firms", "Active fires (NASA)", "Satellite fire detections of the last 24 hours", "key"],
    ["wildlife-sightings", "Wildlife", "Animals seen in the last 48 hours (whales 7 days)", ""],
    ["ski-pistes", "Ski runs", "Ski pistes mapped in OpenStreetMap", ""],
  ]],
  ["Cities & transport", [
    ["traffic", "Traffic", "Simulated vehicles on real roads; live speeds with a TomTom key", "opt"],
    ["transit", "Public transit", "Live buses, trams, metros and ferries in supported cities", ""],
    ["rail", "Trains", "Live trains in the US, Australia, parts of Europe and Malaysia", ""],
    ["bikeshare", "Bike share", "Live bike-share station availability", ""],
    ["directions", "Directions", "Routes between two points you click (works in the full app)", ""],
    ["cctv", "Public cameras", "Thousands of public traffic and city cameras, placed in 3D", ""],
    ["alpr-cameras", "Plate-reader cameras", "License plate reader locations mapped in OpenStreetMap", ""],
    ["street-level", "Street-level photos", "Street photo coverage (Mapillary, KartaView, Panoramax, Google)", "opt"],
  ]],
  ["Infrastructure & security", [
    ["news", "News & conflicts", "News of the last 24 hours, and conflict events from GDELT", "opt"],
    ["local-datacenters", "Data centers", "Data center locations worldwide", ""],
    ["local-dams", "Dams", "Dam locations worldwide", ""],
    ["military-installations", "Military sites", "Community-mapped military sites; incomplete by nature", ""],
    ["military-awareness", "Global context", "Open-source context about what is near the view", ""],
    ["s2-ghostmaps", "S2 GhostMaps", "Open-source conflict maps by S2 Underground (updated live)", ""],
    ["radio", "World radio", "Up to 750 live radio stations placed where they broadcast", ""],
  ]],
  ["Imagery & scenes", [
    ["recent-imagery", "Recent satellite images", "The newest free satellite pictures of the area", ""],
    ["bhote-koshi-2026", "Nepal flood 2026", "Bhote Koshi flood path, witness sources, before and after", ""],
    ["bhote-koshi-locator", "Nepal flood locator", "Marks where the Bhote Koshi flood scene is", ""],
  ]],
];
const WV_LAYER_INFO = new Map(WV_LAYER_GROUPS.flatMap(([, ls]) => ls.map((l) => [l[0], l])));
// [name, what it is for, layers, style]
const WV_PRESETS = [
  ["Air traffic", "Planes, military flights, restricted airspace and GPS trouble", ["flights", "military", "drone-airspace", "gnss-integrity"]],
  ["Space watch", "Satellites and recent launches", ["satellites", "rocket-launches"]],
  ["Sea & cables", "Ships, sea marks and the undersea internet cables", ["ais-live-vessels", "sea-marks", "telegeography-submarine-cables"]],
  ["Disasters", "Earthquakes, storms, wildfires and the news about them", ["earthquakes", "weather-cyclones", "fire-perimeters", "local-firms", "news"]],
  ["News & conflict", "News, conflict events, conflict maps and context", ["news", "s2-ghostmaps", "military-awareness", "military"]],
  ["Storm watch", "Clouds, rain, lightning, storms and wind", ["weather-satellite", "weather-radar", "weather-lightning", "weather-cyclones", "wind"]],
  ["Fire watch", "Wildfires, NASA fire detections, wind and air quality", ["fire-perimeters", "local-firms", "wind", "air-quality"]],
  ["Security watch", "Military flights and sites, conflict maps, GPS jamming", ["military", "military-installations", "military-awareness", "s2-ghostmaps", "gnss-integrity"]],
  ["Internet backbone", "Cables and data centers: pairs well with My network", ["telegeography-submarine-cables", "local-datacenters"]],
  ["City live", "Traffic, transit, trains, bike share and public cameras", ["traffic", "transit", "rail", "bikeshare", "cctv"]],
  ["Infrastructure", "Data centers, dams, cables and military sites", ["local-datacenters", "local-dams", "telegeography-submarine-cables", "military-installations"]],
  ["Night ops", "Flights, military and satellites in night vision", ["flights", "military", "satellites"], "surveillance"],
  ["Thermal sweep", "Fires and wind in the thermal look", ["fire-perimeters", "local-firms", "wind"], "thermal"],
];
const WV_STYLES = [
  ["normal", "Normal", "True colour"], ["surveillance", "Night vision", "Green night-vision sensor"],
  ["thermal", "Thermal (FLIR)", "Heat-camera palette"], ["retro", "Retro screen", "Old CRT monitor with scanlines"],
  ["noir", "Noir", "Black and white film"], ["anime", "Anime", "Cartoon shading"],
];
const WV_STYLE_URL = { normal: "normal", retro: "crt", surveillance: "nvg", thermal: "flir", anime: "anime", noir: "noir" };
const WV_MAPS = [
  ["", "Globe default", "Keep whatever map the globe uses"],
  ["esri-imagery", "Satellite (Esri)", "Free satellite photos of the whole planet"],
  ["photoreal", "Google 3D", "Photorealistic 3D cities; needs a Google Maps key"],
  ["bing-aerial", "Bing aerial", "Aerial photos (needs the Cesium ion token)"],
  ["bing-labels", "Bing with labels", "Aerial photos with roads and place names (Cesium ion)"],
  ["osm", "Street map", "OpenStreetMap"],
];
// [name, lat, lon, height in meters, heading, tilt]
const WV_PLACE_GROUPS = [
  ["Regions", [
    ["World", 20, 10, 20000000], ["North America", 40, -100, 7000000], ["Central America", 14, -87, 2500000], ["Caribbean", 17, -70, 2500000],
    ["South America", -18, -60, 7000000], ["Amazon basin", -4, -62, 3000000], ["Andes", -18, -68, 3500000],
    ["Europe", 50, 12, 5000000], ["Scandinavia", 63, 15, 2500000], ["British Isles", 54, -4, 1500000], ["Balkans", 43, 21, 1500000],
    ["Mediterranean", 37, 15, 3500000], ["Eastern Europe", 50, 28, 2500000], ["Caucasus", 42, 44.5, 1200000],
    ["Middle East", 28, 45, 4500000], ["Persian Gulf", 27, 51, 1500000], ["Levant", 33, 36, 800000], ["Arabian Peninsula", 22, 46, 3000000],
    ["Central Asia", 43, 65, 3500000], ["Siberia", 62, 100, 6000000], ["Himalaya", 29, 84, 2000000], ["South Asia", 22, 82, 5000000],
    ["East Asia", 32, 120, 5500000], ["Korean Peninsula", 37.5, 127.5, 1200000], ["Japan", 36.5, 138, 2200000],
    ["Southeast Asia", 8, 110, 5000000], ["Indonesia", -2, 118, 4000000], ["Philippines", 12, 122, 2000000],
    ["Africa", 3, 20, 8000000], ["North Africa", 28, 10, 4000000], ["Sahel", 15, 5, 4000000], ["West Africa", 10, -5, 3000000],
    ["Horn of Africa", 8, 45, 2500000], ["East Africa", -2, 36, 2500000], ["Southern Africa", -25, 25, 3500000],
    ["Oceania", -25, 140, 6500000], ["New Zealand", -41, 173, 1800000], ["Pacific Islands", -10, 170, 6000000],
    ["Arctic", 80, 0, 6000000], ["Greenland", 72, -40, 3500000], ["Antarctica", -82, 0, 7000000],
    ["Atlantic", 30, -40, 9000000], ["Pacific", 5, -160, 12000000], ["Indian Ocean", -15, 75, 9000000], ["Southern Ocean", -60, 90, 9000000],
  ]],
  ["Cities: Americas", [
    ["New York", 40.713, -74.006, 60000], ["Washington", 38.895, -77.036, 50000], ["Boston", 42.36, -71.058, 50000],
    ["Philadelphia", 39.953, -75.165, 50000], ["Atlanta", 33.749, -84.388, 60000], ["Miami", 25.762, -80.192, 60000],
    ["Chicago", 41.878, -87.63, 60000], ["Detroit", 42.331, -83.046, 60000], ["Houston", 29.76, -95.37, 70000],
    ["Dallas", 32.777, -96.797, 70000], ["Austin", 30.267, -97.743, 50000], ["Denver", 39.739, -104.99, 60000],
    ["Phoenix", 33.448, -112.074, 70000], ["Las Vegas", 36.17, -115.14, 50000], ["Los Angeles", 34.052, -118.244, 80000],
    ["San Diego", 32.716, -117.161, 50000], ["San Francisco", 37.775, -122.419, 50000], ["Seattle", 47.606, -122.332, 50000],
    ["Honolulu", 21.307, -157.858, 40000], ["Anchorage", 61.218, -149.9, 50000],
    ["Toronto", 43.653, -79.383, 60000], ["Montreal", 45.502, -73.567, 50000], ["Vancouver", 49.283, -123.121, 50000],
    ["Ottawa", 45.421, -75.697, 40000], ["Calgary", 51.045, -114.057, 50000],
    ["Mexico City", 19.433, -99.133, 80000], ["Guadalajara", 20.659, -103.349, 60000], ["Monterrey", 25.686, -100.316, 60000],
    ["Havana", 23.113, -82.366, 40000], ["Panama City", 8.983, -79.517, 40000], ["Guatemala City", 14.634, -90.507, 40000],
    ["Bogotá", 4.711, -74.072, 60000], ["Caracas", 10.481, -66.904, 50000], ["Lima", -12.046, -77.043, 60000],
    ["Quito", -0.181, -78.468, 40000], ["Santiago", -33.449, -70.669, 60000], ["Buenos Aires", -34.604, -58.382, 70000],
    ["Montevideo", -34.901, -56.164, 40000], ["São Paulo", -23.55, -46.633, 80000], ["Rio de Janeiro", -22.907, -43.173, 60000],
    ["Brasília", -15.794, -47.882, 50000], ["La Paz", -16.5, -68.15, 40000],
  ]],
  ["Cities: Europe", [
    ["London", 51.507, -0.128, 60000], ["Manchester", 53.481, -2.243, 40000], ["Edinburgh", 55.953, -3.188, 30000],
    ["Dublin", 53.35, -6.26, 40000], ["Paris", 48.857, 2.352, 50000], ["Marseille", 43.296, 5.37, 40000],
    ["Brussels", 50.85, 4.352, 40000], ["Amsterdam", 52.368, 4.904, 40000], ["Berlin", 52.52, 13.405, 50000],
    ["Hamburg", 53.551, 9.994, 40000], ["Munich", 48.135, 11.582, 40000], ["Frankfurt", 50.11, 8.682, 40000],
    ["Zurich", 47.377, 8.541, 30000], ["Geneva", 46.204, 6.143, 30000], ["Vienna", 48.208, 16.373, 40000],
    ["Prague", 50.075, 14.438, 40000], ["Warsaw", 52.23, 21.012, 50000], ["Budapest", 47.498, 19.04, 40000],
    ["Copenhagen", 55.676, 12.568, 40000], ["Stockholm", 59.329, 18.069, 40000], ["Oslo", 59.914, 10.752, 40000],
    ["Helsinki", 60.17, 24.938, 40000], ["Reykjavík", 64.147, -21.942, 30000], ["Madrid", 40.417, -3.704, 50000],
    ["Barcelona", 41.385, 2.173, 40000], ["Lisbon", 38.722, -9.139, 40000], ["Rome", 41.903, 12.496, 50000],
    ["Milan", 45.464, 9.19, 40000], ["Naples", 40.852, 14.268, 40000], ["Athens", 37.984, 23.728, 50000],
    ["Bucharest", 44.427, 26.103, 40000], ["Sofia", 42.698, 23.322, 40000], ["Belgrade", 44.787, 20.457, 40000],
    ["Kyiv", 50.45, 30.523, 60000], ["Odesa", 46.482, 30.723, 40000], ["Kharkiv", 49.994, 36.231, 40000],
    ["Minsk", 53.904, 27.562, 40000], ["Vilnius", 54.687, 25.28, 30000], ["Riga", 56.95, 24.105, 30000],
    ["Tallinn", 59.437, 24.754, 30000], ["Moscow", 55.756, 37.617, 70000], ["St Petersburg", 59.939, 30.316, 50000],
    ["Istanbul", 41.008, 28.978, 70000], ["Ankara", 39.934, 32.86, 50000],
  ]],
  ["Cities: Middle East & Africa", [
    ["Dubai", 25.205, 55.271, 60000], ["Abu Dhabi", 24.454, 54.377, 50000], ["Doha", 25.286, 51.533, 40000],
    ["Manama", 26.228, 50.586, 30000], ["Kuwait City", 29.376, 47.977, 40000], ["Riyadh", 24.713, 46.675, 70000],
    ["Jeddah", 21.543, 39.173, 50000], ["Muscat", 23.588, 58.383, 40000], ["Sana'a", 15.369, 44.191, 40000],
    ["Baghdad", 33.315, 44.366, 50000], ["Tehran", 35.689, 51.389, 70000], ["Damascus", 33.513, 36.276, 40000],
    ["Beirut", 33.894, 35.502, 30000], ["Amman", 31.954, 35.911, 40000], ["Jerusalem", 31.778, 35.235, 30000],
    ["Tel Aviv", 32.085, 34.782, 50000], ["Baku", 40.409, 49.867, 40000], ["Tbilisi", 41.716, 44.783, 30000], ["Yerevan", 40.18, 44.513, 30000],
    ["Cairo", 30.044, 31.236, 70000], ["Alexandria", 31.2, 29.918, 50000], ["Tripoli", 32.887, 13.191, 40000],
    ["Tunis", 36.806, 10.181, 40000], ["Algiers", 36.754, 3.059, 40000], ["Casablanca", 33.573, -7.589, 50000],
    ["Khartoum", 15.501, 32.56, 50000], ["Addis Ababa", 9.03, 38.74, 50000], ["Djibouti", 11.589, 43.145, 30000],
    ["Mogadishu", 2.047, 45.318, 40000], ["Nairobi", -1.286, 36.817, 60000], ["Kampala", 0.347, 32.582, 40000],
    ["Kigali", -1.944, 30.062, 30000], ["Dar es Salaam", -6.792, 39.208, 50000], ["Kinshasa", -4.441, 15.266, 60000],
    ["Luanda", -8.839, 13.289, 50000], ["Lagos", 6.524, 3.379, 70000], ["Abuja", 9.076, 7.399, 40000],
    ["Accra", 5.604, -0.187, 40000], ["Dakar", 14.716, -17.467, 40000], ["Abidjan", 5.36, -4.008, 50000],
    ["Bamako", 12.639, -8.003, 40000], ["Johannesburg", -26.204, 28.047, 70000], ["Cape Town", -33.925, 18.424, 50000],
    ["Durban", -29.858, 31.03, 40000], ["Harare", -17.825, 31.033, 40000], ["Antananarivo", -18.88, 47.508, 40000],
  ]],
  ["Cities: Asia & Oceania", [
    ["Karachi", 24.861, 67.01, 70000], ["Lahore", 31.55, 74.343, 60000], ["Islamabad", 33.684, 73.048, 40000],
    ["Kabul", 34.555, 69.207, 40000], ["Tashkent", 41.299, 69.24, 40000], ["Almaty", 43.238, 76.946, 40000],
    ["Astana", 51.169, 71.449, 40000], ["Delhi", 28.614, 77.209, 70000], ["Mumbai", 19.076, 72.878, 70000],
    ["Bengaluru", 12.972, 77.595, 60000], ["Chennai", 13.083, 80.271, 60000], ["Hyderabad", 17.385, 78.487, 60000],
    ["Kolkata", 22.573, 88.364, 60000], ["Kathmandu", 27.717, 85.324, 30000], ["Colombo", 6.927, 79.861, 40000],
    ["Dhaka", 23.81, 90.41, 60000], ["Chittagong", 22.357, 91.783, 50000], ["Yangon", 16.84, 96.173, 50000],
    ["Bangkok", 13.756, 100.502, 60000], ["Hanoi", 21.028, 105.854, 50000], ["Ho Chi Minh City", 10.823, 106.63, 60000],
    ["Phnom Penh", 11.556, 104.928, 40000], ["Kuala Lumpur", 3.139, 101.687, 50000], ["Singapore", 1.352, 103.82, 50000],
    ["Jakarta", -6.208, 106.846, 70000], ["Bali", -8.65, 115.217, 60000], ["Manila", 14.6, 120.984, 60000],
    ["Hong Kong", 22.32, 114.17, 50000], ["Shenzhen", 22.543, 114.058, 60000], ["Guangzhou", 23.129, 113.264, 60000],
    ["Shanghai", 31.23, 121.474, 70000], ["Beijing", 39.904, 116.407, 70000], ["Chengdu", 30.573, 104.066, 60000],
    ["Wuhan", 30.593, 114.305, 60000], ["Xi'an", 34.341, 108.94, 50000], ["Taipei", 25.033, 121.565, 50000],
    ["Seoul", 37.567, 126.978, 60000], ["Busan", 35.18, 129.076, 50000], ["Pyongyang", 39.039, 125.763, 40000],
    ["Tokyo", 35.68, 139.76, 60000], ["Osaka", 34.694, 135.502, 50000], ["Ulaanbaatar", 47.886, 106.906, 40000],
    ["Vladivostok", 43.116, 131.886, 40000], ["Sydney", -33.869, 151.209, 60000], ["Melbourne", -37.814, 144.963, 60000],
    ["Brisbane", -27.47, 153.026, 50000], ["Perth", -31.951, 115.861, 50000], ["Auckland", -36.849, 174.763, 50000],
    ["Wellington", -41.287, 174.776, 30000], ["Port Moresby", -9.443, 147.18, 40000], ["Suva", -18.142, 178.442, 30000],
  ]],
  ["Landmarks", [
    ["Eiffel Tower", 48.8584, 2.2945, 1200, 0, -30], ["Statue of Liberty", 40.6892, -74.0445, 1200, 0, -30], ["Big Ben", 51.5007, -0.1246, 1000, 0, -30],
    ["Tower Bridge", 51.5055, -0.0754, 1000, 0, -30], ["Colosseum", 41.8902, 12.4922, 900, 0, -35], ["Vatican", 41.9022, 12.4539, 1500, 0, -35],
    ["Acropolis", 37.9715, 23.7257, 1200, 0, -30], ["Sagrada Família", 41.4036, 2.1744, 900, 0, -35], ["Kremlin", 55.752, 37.6175, 1500, 0, -35],
    ["Brandenburg Gate", 52.5163, 13.3777, 900, 0, -35], ["Hagia Sophia", 41.0086, 28.9802, 1000, 0, -35], ["Stonehenge", 51.1789, -1.8262, 800, 0, -40],
    ["Pyramids of Giza", 29.9792, 31.1342, 2500, 0, -30], ["Petra", 30.3285, 35.4444, 2000, 0, -35], ["Mecca", 21.4225, 39.8262, 2500, 0, -40],
    ["Burj Khalifa", 25.1972, 55.2744, 1800, 0, -25], ["Taj Mahal", 27.1751, 78.0421, 1200, 0, -30], ["Angkor Wat", 13.4125, 103.867, 2500, 0, -40],
    ["Forbidden City", 39.9163, 116.3972, 2500, 0, -40], ["Great Wall (Badaling)", 40.3597, 116.02, 2500, 0, -30], ["Mount Fuji", 35.3606, 138.7274, 25000, 0, -25],
    ["Sydney Opera House", -33.8568, 151.2153, 1200, 0, -30], ["Golden Gate Bridge", 37.8199, -122.4783, 2000, 0, -25], ["Mount Rushmore", 43.8791, -103.4591, 1200, 0, -25],
    ["White House", 38.8977, -77.0365, 1000, 0, -40], ["Pentagon", 38.8719, -77.0563, 1500, 0, -45], ["Machu Picchu", -13.1631, -72.545, 2000, 0, -30],
    ["Christ the Redeemer", -22.9519, -43.2105, 1500, 0, -25], ["Chichén Itzá", 20.6843, -88.5678, 1200, 0, -35], ["Times Square", 40.758, -73.9855, 800, 0, -35],
  ]],
  ["Nature", [
    ["Mount Everest", 27.9881, 86.925, 30000, 0, -25], ["K2", 35.8825, 76.5133, 30000, 0, -25], ["Grand Canyon", 36.1069, -112.1129, 30000, 0, -35],
    ["Yellowstone", 44.428, -110.5885, 120000], ["Niagara Falls", 43.0896, -79.0849, 3000, 0, -35], ["Victoria Falls", -17.9243, 25.8572, 5000, 0, -35],
    ["Iguazu Falls", -25.6953, -54.4367, 5000, 0, -35], ["Kilimanjaro", -3.0674, 37.3556, 40000, 0, -25], ["Matterhorn", 45.9763, 7.6586, 15000, 0, -20],
    ["Mount Etna", 37.751, 14.9934, 30000, 0, -30], ["Kīlauea", 19.4069, -155.2834, 20000, 0, -35], ["Mount St Helens", 46.1914, -122.1956, 20000, 0, -30],
    ["Krakatoa", -6.102, 105.423, 25000], ["Iceland volcanoes (Reykjanes)", 63.89, -22.27, 40000, 0, -35], ["Uluru", -25.3444, 131.0369, 10000, 0, -30],
    ["Great Barrier Reef", -18.29, 147.7, 600000], ["Ha Long Bay", 20.91, 107.18, 40000, 0, -35], ["Galápagos", -0.78, -91.1, 400000],
    ["Sahara", 23, 12, 3000000], ["Amazon river mouth", -0.5, -49.5, 600000], ["Nile delta", 30.9, 31, 300000],
    ["Sundarbans", 21.95, 89.18, 200000], ["Dead Sea", 31.5, 35.5, 120000], ["Lake Baikal", 53.5, 108, 900000],
    ["Aral Sea", 45, 60, 600000], ["Patagonia (Torres del Paine)", -50.94, -73.4, 60000, 0, -30], ["Greenland ice sheet", 72.6, -38.5, 1500000],
    ["Mariana Trench", 11.35, 142.2, 1500000], ["Svalbard", 78.2, 15.6, 600000], ["Antarctic Peninsula", -65, -62, 1500000],
  ]],
  ["Hotspots & sea lanes", [
    ["Strait of Hormuz", 26.57, 56.25, 500000], ["Bab-el-Mandeb", 12.6, 43.4, 500000], ["Red Sea", 20, 38.5, 2000000],
    ["Suez Canal", 30.5, 32.35, 400000], ["Bosphorus", 41.12, 29.07, 120000], ["Black Sea", 43.4, 34, 1500000],
    ["Crimea", 45.3, 34.3, 500000], ["Donbas front", 48.3, 37.8, 500000], ["Kaliningrad", 54.7, 20.5, 400000],
    ["Suwałki Gap", 54.2, 23.3, 300000], ["Baltic Sea", 58, 20, 1800000], ["Eastern Mediterranean", 33.5, 33.5, 1200000],
    ["Gaza", 31.42, 34.37, 80000], ["Golan Heights", 33.0, 35.75, 150000], ["Kashmir (Line of Control)", 34.3, 74.5, 600000],
    ["Taiwan Strait", 24.5, 119.5, 800000], ["South China Sea", 12, 114, 2500000], ["Spratly Islands", 10, 114.3, 700000],
    ["Senkaku Islands", 25.75, 123.5, 300000], ["Korean DMZ", 38, 127, 400000], ["Strait of Malacca", 2.5, 101.5, 900000],
    ["Strait of Gibraltar", 35.97, -5.6, 200000], ["English Channel", 50.5, 0.5, 500000], ["Panama Canal", 9.08, -79.68, 150000],
    ["Danish Straits", 55.7, 11.5, 400000], ["Bering Strait", 65.8, -169, 700000], ["Cape of Good Hope", -34.36, 18.47, 300000],
    ["GIUK gap", 63, -15, 2000000], ["Northern Sea Route", 75, 100, 4000000], ["Sudan (Khartoum)", 15.6, 32.5, 300000],
  ]],
  ["Airports", [
    ["Atlanta (ATL)", 33.6407, -84.4277, 8000, 0, -45], ["Dubai (DXB)", 25.2532, 55.3657, 8000, 0, -45], ["London Heathrow (LHR)", 51.47, -0.4543, 8000, 0, -45],
    ["Tokyo Haneda (HND)", 35.5494, 139.7798, 8000, 0, -45], ["Los Angeles (LAX)", 33.9416, -118.4085, 8000, 0, -45], ["Chicago O'Hare (ORD)", 41.9742, -87.9073, 8000, 0, -45],
    ["New York JFK", 40.6413, -73.7781, 8000, 0, -45], ["Paris CDG", 49.0097, 2.5479, 8000, 0, -45], ["Amsterdam (AMS)", 52.3105, 4.7683, 8000, 0, -45],
    ["Frankfurt (FRA)", 50.0379, 8.5622, 8000, 0, -45], ["Istanbul (IST)", 41.2753, 28.7519, 8000, 0, -45], ["Doha (DOH)", 25.2731, 51.6081, 8000, 0, -45],
    ["Singapore Changi (SIN)", 1.3644, 103.9915, 8000, 0, -45], ["Seoul Incheon (ICN)", 37.4602, 126.4407, 8000, 0, -45], ["Hong Kong (HKG)", 22.308, 113.9185, 8000, 0, -45],
    ["Beijing Daxing (PKX)", 39.5098, 116.4105, 8000, 0, -45], ["Delhi (DEL)", 28.5562, 77.1, 8000, 0, -45], ["Dhaka (DAC)", 23.8433, 90.3978, 8000, 0, -45],
    ["Sydney (SYD)", -33.9399, 151.1753, 8000, 0, -45], ["São Paulo (GRU)", -23.4356, -46.4731, 8000, 0, -45],
  ]],
  ["Ports", [
    ["Shanghai port", 30.63, 122.07, 40000], ["Singapore Strait", 1.26, 103.84, 40000], ["Ningbo-Zhoushan", 29.93, 121.85, 40000],
    ["Shenzhen (Yantian)", 22.57, 114.27, 25000], ["Busan port", 35.08, 128.83, 25000], ["Rotterdam", 51.95, 4.05, 40000],
    ["Antwerp", 51.28, 4.33, 30000], ["Hamburg port", 53.53, 9.93, 20000], ["Jebel Ali", 24.99, 55.06, 25000],
    ["Port Klang", 2.99, 101.38, 30000], ["Los Angeles / Long Beach", 33.75, -118.22, 25000], ["New York / New Jersey", 40.67, -74.15, 25000],
    ["Piraeus", 37.94, 23.62, 15000], ["Santos", -23.98, -46.3, 25000], ["Colombo port", 6.95, 79.84, 15000],
    ["Tanger Med", 35.89, -5.5, 20000], ["Novorossiysk", 44.7, 37.8, 25000], ["Houston Ship Channel", 29.73, -95.1, 30000],
  ]],
  ["Internet & data hubs", [
    ["Ashburn, Virginia (Data Center Alley)", 39.0438, -77.4874, 15000, 0, -45], ["Silicon Valley", 37.39, -122.03, 60000], ["Dallas data centers", 32.9, -96.88, 40000],
    ["Hillsboro, Oregon", 45.54, -122.94, 20000], ["Council Bluffs, Iowa", 41.26, -95.86, 20000], ["Frankfurt (DE-CIX)", 50.1, 8.63, 20000],
    ["Amsterdam (AMS-IX)", 52.3, 4.94, 20000], ["London Docklands", 51.51, -0.0, 10000], ["Marseille cable landings", 43.32, 5.36, 25000],
    ["Dublin data centers", 53.33, -6.4, 25000], ["Stockholm / Luleå", 65.58, 22.15, 30000], ["Singapore data centers", 1.33, 103.72, 25000],
    ["Tokyo (Inzai)", 35.83, 140.14, 25000], ["Hong Kong (Tseung Kwan O)", 22.31, 114.27, 15000], ["Mumbai cable landings", 19.07, 72.83, 40000],
    ["Fortaleza cable landings", -3.72, -38.48, 40000], ["Djibouti cable hub", 11.6, 43.15, 40000], ["Cox's Bazar cable landing", 21.43, 91.97, 30000],
  ]],
  ["Bases & strategic sites", [
    ["Norfolk naval base", 36.95, -76.32, 15000], ["Pearl Harbor", 21.35, -157.97, 15000], ["Guam (Andersen AFB)", 13.58, 144.92, 25000],
    ["Diego Garcia", -7.32, 72.42, 60000], ["Ramstein", 49.44, 7.6, 15000], ["Incirlik", 37.0, 35.43, 15000],
    ["Al Udeid", 25.12, 51.32, 15000], ["Camp Lemonnier", 11.55, 43.15, 15000], ["Yokosuka", 35.29, 139.67, 15000],
    ["Sevastopol", 44.6, 33.52, 25000], ["Severomorsk", 69.07, 33.42, 30000], ["Tartus", 34.9, 35.87, 15000],
    ["Hainan (Yulin)", 18.22, 109.55, 25000], ["Rota", 36.62, -6.35, 15000], ["Faslane", 56.07, -4.82, 15000],
    ["Thule (Pituffik)", 76.53, -68.7, 40000],
  ]],
  ["Space & science", [
    ["Cape Canaveral", 28.49, -80.58, 60000], ["Kennedy Space Center", 28.573, -80.649, 15000], ["Starbase, Texas", 25.997, -97.155, 30000],
    ["Vandenberg", 34.742, -120.572, 60000], ["Wallops", 37.94, -75.46, 30000], ["Mahia (Rocket Lab)", -39.26, 177.86, 30000],
    ["Baikonur", 45.96, 63.31, 80000], ["Plesetsk", 62.93, 40.58, 80000], ["Vostochny", 51.88, 128.33, 60000],
    ["Kourou", 5.24, -52.77, 60000], ["Jiuquan", 40.96, 100.29, 80000], ["Wenchang", 19.61, 110.95, 60000],
    ["Xichang", 28.25, 102.03, 60000], ["Taiyuan", 38.85, 111.6, 60000], ["Tanegashima", 30.4, 130.97, 40000],
    ["Sriharikota", 13.72, 80.23, 60000], ["Esrange", 67.89, 21.1, 40000], ["Svalbard satellite station", 78.23, 15.4, 20000],
    ["CERN", 46.23, 6.05, 30000], ["ALMA (Atacama)", -23.02, -67.75, 40000], ["Mauna Kea observatories", 19.82, -155.47, 20000],
    ["Goldstone (Deep Space Network)", 35.43, -116.89, 30000], ["Arecibo", 18.344, -66.753, 5000], ["FAST telescope", 25.653, 106.857, 6000],
  ]],
];
const WV_SATS = [["ISS", "25544"], ["Tiangong", "48274"], ["Hubble", "20580"], ["Landsat 9", "49260"], ["Landsat 8", "39084"], ["Sentinel-1A", "39634"],
  ["Sentinel-2A", "40697"], ["Terra", "25994"], ["Aqua", "27424"], ["Suomi NPP", "37849"], ["NOAA-20", "43013"], ["NOAA-19", "33591"],
  ["Metop-B", "38771"], ["GOES-16", "41866"], ["GOES-18", "51850"], ["ICESat-2", "43613"]];
const WV_FOLLOW_KINDS = [["aircraft", "Aircraft (ICAO hex)"], ["military_aircraft", "Military aircraft (ICAO hex)"], ["satellite", "Satellite (NORAD number)"]];
const WV_STREET = [["kartaview", "KartaView (free)"], ["panoramax", "Panoramax (free)"], ["mapillary", "Mapillary (needs a token)"], ["google", "Google Street View (paid key; switches to Google 3D)"]];
const WV_MARK_TYPES = [["pin", "Pin"], ["label", "Label"], ["highlight", "Highlight a place"], ["area", "Outline an area"], ["arrow", "Arrow from A to B"], ["route", "Route through points"]];
const WV_COLORS = [["primary", "Blue"], ["amber", "Amber"], ["cyan", "Cyan"], ["green", "Green"], ["red", "Red"]];
const WV_MAX_MARKS = 24;
const WV_ALT_MIN = 100, WV_ALT_MAX = 20000000;
const wvAltToSlider = (m) => Math.round(1000 * Math.log(m / WV_ALT_MIN) / Math.log(WV_ALT_MAX / WV_ALT_MIN));
const wvSliderToAlt = (v) => Math.round(WV_ALT_MIN * Math.pow(WV_ALT_MAX / WV_ALT_MIN, v / 1000));
const wvFmtAlt = (m) => (m >= 10000 ? fmtNum(Math.round(m / 1000)) + " km" : m >= 1000 ? (m / 1000).toFixed(1) + " km" : Math.round(m) + " m");
const wvCompass = (h) => ["N", "NE", "E", "SE", "S", "SW", "W", "NW"][Math.round((((h % 360) + 360) % 360) / 45) % 8];
const copyText = (text) => {
  if (!navigator.clipboard) { prompt("Copy this:", text); return; }
  navigator.clipboard.writeText(text).then(() => toast("Copied", "info"), () => prompt("Copy this:", text));
};

// Geography helpers for the World view panel.
const WV_ALL_PLACES = WV_PLACE_GROUPS.flatMap(([g, ps]) => ps.map((p) => ({ group: g, p })));
const wvRad = (d) => d * Math.PI / 180, wvDeg = (r) => r * 180 / Math.PI;
// "23.8, 90.4", "23.8N 90.4E", "geo:23.8,90.4", "23°48'N 90°24'E" -> [lat, lon] or null
const wvParseCoords = (text) => {
  const t = String(text || "").trim();
  const dms = [...t.matchAll(/(\d+(?:\.\d+)?)\s*°\s*(?:(\d+(?:\.\d+)?)\s*['′]\s*)?(?:(\d+(?:\.\d+)?)\s*["″]\s*)?([NSEW])/gi)];
  if (dms.length === 2) {
    const v = dms.map((m) => (Number(m[1]) + Number(m[2] || 0) / 60 + Number(m[3] || 0) / 3600) * (/[SW]/i.test(m[4]) ? -1 : 1));
    const latFirst = /[NS]/i.test(dms[0][4]);
    const [la, lo] = latFirst ? v : [v[1], v[0]];
    return Math.abs(la) <= 90 && Math.abs(lo) <= 180 ? [la, lo] : null;
  }
  const m = t.match(/(-?\d+(?:\.\d+)?)\s*([NS])?\s*[,; ]\s*(-?\d+(?:\.\d+)?)\s*([EW])?/i);
  if (!m) return null;
  let la = Number(m[1]) * (m[2] && /s/i.test(m[2]) ? -1 : 1), lo = Number(m[3]) * (m[4] && /w/i.test(m[4]) ? -1 : 1);
  return Math.abs(la) <= 90 && Math.abs(lo) <= 180 ? [la, lo] : null;
};
const wvFindPlace = (text) => {
  const t = String(text || "").trim().toLowerCase();
  if (!t) return null;
  const c = wvParseCoords(t);
  if (c) return [`${c[0].toFixed(3)}, ${c[1].toFixed(3)}`, c[0], c[1], 60000];
  const hit = WV_ALL_PLACES.find((x) => x.p[0].toLowerCase() === t) || WV_ALL_PLACES.find((x) => x.p[0].toLowerCase().startsWith(t)) || WV_ALL_PLACES.find((x) => x.p[0].toLowerCase().includes(t));
  return hit ? hit.p : null;
};
const wvDistKm = (a1, o1, a2, o2) => {
  const h = Math.sin(wvRad(a2 - a1) / 2) ** 2 + Math.cos(wvRad(a1)) * Math.cos(wvRad(a2)) * Math.sin(wvRad(o2 - o1) / 2) ** 2;
  return 2 * 6371 * Math.asin(Math.min(1, Math.sqrt(h)));
};
const wvBearing = (a1, o1, a2, o2) => {
  const y = Math.sin(wvRad(o2 - o1)) * Math.cos(wvRad(a2));
  const x = Math.cos(wvRad(a1)) * Math.sin(wvRad(a2)) - Math.sin(wvRad(a1)) * Math.cos(wvRad(a2)) * Math.cos(wvRad(o2 - o1));
  return (wvDeg(Math.atan2(y, x)) + 360) % 360;
};
const wvMidpoint = (a1, o1, a2, o2) => {
  const bx = Math.cos(wvRad(a2)) * Math.cos(wvRad(o2 - o1)), by = Math.cos(wvRad(a2)) * Math.sin(wvRad(o2 - o1));
  const la = Math.atan2(Math.sin(wvRad(a1)) + Math.sin(wvRad(a2)), Math.sqrt((Math.cos(wvRad(a1)) + bx) ** 2 + by ** 2));
  const lo = wvRad(o1) + Math.atan2(by, Math.cos(wvRad(a1)) + bx);
  return [wvDeg(la), ((wvDeg(lo) + 540) % 360) - 180];
};
// Move a point d km along a bearing.
const wvMove = (la, lo, bearing, km) => {
  const d = km / 6371, b = wvRad(bearing), p1 = wvRad(la);
  const p2 = Math.asin(Math.sin(p1) * Math.cos(d) + Math.cos(p1) * Math.sin(d) * Math.cos(b));
  const l2 = wvRad(lo) + Math.atan2(Math.sin(b) * Math.sin(d) * Math.cos(p1), Math.cos(d) - Math.sin(p1) * Math.sin(p2));
  return [Math.round(wvDeg(p2) * 1e4) / 1e4, Math.round((((wvDeg(l2) + 540) % 360) - 180) * 1e4) / 1e4];
};
// Sun height above the horizon and local solar time at a spot (accurate to a few minutes).
const wvSun = (la, lo, when = new Date()) => {
  const start = Date.UTC(when.getUTCFullYear(), 0, 0);
  const day = (when.getTime() - start) / 86400000;
  const g = 2 * Math.PI / 365 * (day - 1);
  const eot = 229.18 * (0.000075 + 0.001868 * Math.cos(g) - 0.032077 * Math.sin(g) - 0.014615 * Math.cos(2 * g) - 0.040849 * Math.sin(2 * g));
  const decl = 0.006918 - 0.399912 * Math.cos(g) + 0.070257 * Math.sin(g) - 0.006758 * Math.cos(2 * g) + 0.000907 * Math.sin(2 * g) - 0.002697 * Math.cos(3 * g) + 0.00148 * Math.sin(3 * g);
  const utcMin = when.getUTCHours() * 60 + when.getUTCMinutes() + when.getUTCSeconds() / 60;
  const solarMin = (((utcMin + eot + 4 * lo) % 1440) + 1440) % 1440;
  const ha = wvRad(solarMin / 4 - 180);
  const elev = wvDeg(Math.asin(Math.sin(wvRad(la)) * Math.sin(decl) + Math.cos(wvRad(la)) * Math.cos(decl) * Math.cos(ha)));
  const hh = Math.floor(solarMin / 60), mm = Math.floor(solarMin % 60);
  return { elev, solar: `${String(hh).padStart(2, "0")}:${String(mm).padStart(2, "0")}`, phase: elev > 6 ? "Daylight" : elev > -6 ? (solarMin < 720 ? "Dawn" : "Dusk") : elev > -18 ? "Twilight" : "Night" };
};

// Daru's map layers inside the globe (worldview-daru.js). [id, name, what it shows]
const WV_OVERLAYS = [
  ["places", "Place names and borders", "Countries, cities, towns and neighbourhoods"],
  ["roads", "Roads and road names", "Highways and streets, with their names as you zoom in"],
  ["streets", "Street names, detailed", "Every street, and house numbers up close (OpenStreetMap)"],
  ["dark-labels", "Light labels", "White labels that read on dark maps"],
  ["rail", "Railways", "Rail lines, stations, trams and metros (OpenRailwayMap)"],
  ["sea", "Sea marks", "Buoys, lighthouses and harbour marks (OpenSeaMap)"],
  ["hillshade", "Relief shading", "Shades hills and mountains"],
];
const WV_MAP_STYLES = [
  ["", "Satellite", "The base map below (Esri satellite unless changed)"],
  ["clarity", "Satellite, sharper", "Esri Clarity: the sharpest, most recent Esri photos"],
  ["s2", "Sentinel-2 2023", "Cloud-free satellite picture of the whole Earth, 2023"],
  ["nasa", "NASA, yesterday", "The planet as a NASA satellite saw it yesterday, clouds and all"],
  ["night", "Earth at night", "City lights from space (NASA Black Marble)"],
  ["esri-streets", "Street map", "Streets and names, like a road atlas (Esri)"],
  ["voyager", "Voyager", "Clean, colourful street map (CARTO, OpenStreetMap)"],
  ["osm", "OpenStreetMap", "The standard OpenStreetMap: the most detail"],
  ["hot", "Humanitarian", "OpenStreetMap with buildings, water and services"],
  ["esri-topo", "Topographic", "Terrain, contours, parks and roads (Esri)"],
  ["opentopo", "OpenTopoMap", "Hiking-style map with contour lines"],
  ["cyclosm", "Cycling", "Bike lanes, routes and paths (CyclOSM)"],
  ["esri-natgeo", "National Geographic", "Classic atlas style"],
  ["esri-ocean", "Ocean floor", "Depths and shapes of the sea floor"],
  ["light", "Light", "Pale, quiet map that lets data stand out"],
  ["dark", "Dark", "Dark, quiet map for the night looks"],
];
const WV_OVERLAY_IDS = new Set(WV_OVERLAYS.map((o) => o[0]));
// Weather codes (WMO) in words.
const WV_WMO = { 0: "Clear", 1: "Mostly clear", 2: "Partly cloudy", 3: "Overcast", 45: "Fog", 48: "Freezing fog", 51: "Light drizzle", 53: "Drizzle", 55: "Heavy drizzle", 56: "Freezing drizzle", 57: "Freezing drizzle", 61: "Light rain", 63: "Rain", 65: "Heavy rain", 66: "Freezing rain", 67: "Freezing rain", 71: "Light snow", 73: "Snow", 75: "Heavy snow", 77: "Snow grains", 80: "Light showers", 81: "Showers", 82: "Violent showers", 85: "Snow showers", 86: "Heavy snow showers", 95: "Thunderstorm", 96: "Thunderstorm with hail", 99: "Thunderstorm with heavy hail" };
const wvAqi = (v) => v == null ? "" : v <= 50 ? "Good" : v <= 100 ? "Moderate" : v <= 150 ? "Unhealthy for sensitive groups" : v <= 200 ? "Unhealthy" : v <= 300 ? "Very unhealthy" : "Hazardous";
const wvDMS = (v, pos, neg) => { const a = Math.abs(v), d = Math.floor(a), m = Math.floor((a - d) * 60), sec = ((a - d) * 60 - m) * 60; return `${d}°${String(m).padStart(2, "0")}′${sec.toFixed(1).padStart(4, "0")}″${v >= 0 ? pos : neg}`; };
// A camera that shows a point at the centre of the screen: straight down
// from far away, tilted from close by (stepping back so the point stays in view).
const wvFrame = (name, lat, lon, alt) => {
  if (alt >= 60000) return [name, lat, lon, alt, 0, -90];
  const pitch = -55, back = alt / Math.tan(wvRad(-pitch)) / 1000;
  const [la, lo] = wvMove(lat, lon, 180, back);
  return [name, la, lo, alt, 0, pitch];
};
// Height that fits a bounding box [south, north, west, east].
const wvFitAlt = (bb) => {
  if (!bb || bb.length !== 4) return 2500;
  const h = (bb[1] - bb[0]) * 111, w = Math.abs(bb[3] - bb[2]) * 111 * Math.cos(wvRad((bb[0] + bb[1]) / 2));
  return Math.min(8000000, Math.max(600, Math.max(h, w) * 1000 * 1.8));
};

async function renderWorldView(view) {
  view.appendChild(pageHead("World view", "God's Eye View: a live 3D globe of public signals, inside Daru"));
  let info;
  try { info = await API.get("/api/worldview"); } catch (ex) { view.appendChild(el("div", { class: "empty" }, ex.message)); return; }
  if (!info.configured) { view.appendChild(el("div", { class: "empty" }, "World view is turned off (DARU_WORLDVIEW_URL is empty).")); return; }
  // The globe is reached the same way the browser reaches Daru.
  let base = new URL(info.url);
  if (["127.0.0.1", "localhost"].includes(base.hostname) && ["127.0.0.1", "localhost"].includes(location.hostname)) base.hostname = location.hostname;
  let fullURL = base.toString();
  let embedURL = new URL("?embed=1", base).toString();
  let local = ["127.0.0.1", "localhost", "::1"].includes(location.hostname);
  let viaGateway = false;
  // From another computer the globe comes through Daru's gateway hostname
  // (DARU_WORLDVIEW_HOST), opened with a one time ticket for this session.
  if (!local && info.gateway && info.running) {
    try {
      const t = await API.post("/api/worldview/ticket", {});
      base = new URL(t.origin + "/"); fullURL = base.toString(); embedURL = t.url; local = true; viaGateway = true;
    } catch (_) { /* fall back to the connections view */ }
  }
  let apply = null;
  // Connections section: shown on every device, under the globe when there is one.
  const conn = { minutes: Number(localStorage.getItem("daru.wv.minutes") || 60), data: null, show: localStorage.getItem("daru.wv.conn") !== "0" };
  const connBox = el("div", { class: "card ov-card wv-conn" });
  const drawConn = () => {
    connBox.innerHTML = "";
    const d = conn.data || {};
    const pts = d.points || [];
    const bad = pts.filter((p) => p.bad && p.bad.length).length;
    const countries = Object.entries(d.countries || {}).sort((a, b) => b[1] - a[1]);
    const [tip, helpText] = ovHelp("Where your network connects", "Where your network connects");
    connBox.appendChild(el("div", { class: "ov-card-h" }, el("h3", {}, "Where your network connects", tip),
      el("span", { class: "meta" }, `${pts.length} outside addresses · ${countries.length} countries · ${bad ? bad + " on a blocklist" : "none on a blocklist"}`)));
    if (helpText) connBox.appendChild(helpText);
    const sel = el("select", { "aria-label": "Period" }, ...[[60, "Last hour"], [360, "Last 6 hours"], [1440, "Last 24 hours"], [10080, "Last 7 days"]].map(([v, l]) => el("option", { value: String(v) }, l)));
    sel.value = String(conn.minutes);
    sel.addEventListener("change", () => { conn.minutes = Number(sel.value); localStorage.setItem("daru.wv.minutes", sel.value); refreshConn(); });
    const home = myLocation();
    const setHome = el("button", { class: "btn-ghost btn-sm", type: "button" }, home ? "Update my location" : "Set my location (draws arrows)");
    setHome.addEventListener("click", () => {
      if (!navigator.geolocation) { toast("This browser cannot share its location.", "error"); return; }
      navigator.geolocation.getCurrentPosition((pos) => {
        localStorage.setItem("daru.wv.home", JSON.stringify({ lat: Math.round(pos.coords.latitude * 100) / 100, lon: Math.round(pos.coords.longitude * 100) / 100 }));
        toast("Location saved in this browser only", "info"); drawConn(); if (typeof apply === "function") apply();
      }, (err) => toast("Location not shared: " + err.message, "error"), { timeout: 15000 });
    });
    connBox.appendChild(el("div", { class: "toolbar", style: "gap:8px;flex-wrap:wrap;margin-bottom:10px" }, sel, local ? setHome : null,
      bad ? el("span", { class: "badge sev-high" }, `${bad} blocklisted`) : el("span", { class: "badge sev-low" }, "no blocklisted addresses")));
    if (countries.length) connBox.appendChild(el("div", { class: "wv-countries" }, ...countries.slice(0, 12).map(([c, n]) => el("span", { class: "wv-chip" }, `${c} ${fmtNum(n)}`))));
    connBox.appendChild(connectionsTable(d));
    connBox.appendChild(el("p", { class: "meta" }, (d.geo_ready ? d.attribution : "The location database is still downloading.") + " Locations are approximate (city level)."));
  };
  const refreshConn = async () => {
    try { conn.data = await loadConnections(conn.minutes); } catch (ex) { conn.data = { points: [] }; }
    drawConn();
    if (typeof apply === "function") apply();
  };
  if (!local) {
    view.appendChild(el("div", { class: "notice" }, info.gateway ? "The globe could not be opened from here (is it running?). You can still see where your network connects." : "The 3D globe runs only on the computer where Daru is installed. Here you can still see where your network connects."));
    view.appendChild(connBox);
    refreshConn();
    return;
  }
  if (!info.running) {
    view.appendChild(el("div", { class: "card ov-card" }, el("h3", {}, "The globe is not running"),
      el("p", {}, "Start it with: ", el("code", {}, "systemctl --user start gods-eye-view"), ", then reload this page."),
      el("p", { class: "meta" }, "It is a separate program in ~/gods-eye-view, served at " + fullURL)));
    return;
  }
  const load = (k, d) => { try { const v = JSON.parse(localStorage.getItem(k)); return v == null ? d : v; } catch (_) { return d; } };
  const store = (k, v) => localStorage.setItem(k, JSON.stringify(v));
  const num = (v) => { const n = parseFloat(String(v).replace(",", ".")); return Number.isFinite(n) ? n : null; };
  const S = {
    layers: new Set(load("daru.wv.layers", ["flights", "satellites"]).filter((id) => WV_LAYER_INFO.has(id))),
    style: WV_STYLES.some((s) => s[0] === localStorage.getItem("daru.wv.style")) ? localStorage.getItem("daru.wv.style") : "normal",
    map: WV_MAPS.some((m) => m[0] === localStorage.getItem("daru.wv.map")) ? localStorage.getItem("daru.wv.map") : "",
    cam: Object.assign({ name: "World", lat: 20, lon: 10, alt: 20000000, heading: 0, pitch: -90 }, load("daru.wv.cam", {})),
    follow: null, // { kind, id, cockpit }
    street: null, // { provider, lat, lon }
    marks: load("daru.wv.marks", []).filter((m) => m && m.type),
    net: Object.assign({ onlyBad: false, arrows: true, max: 16 }, load("daru.wv.net", {})),
    saved: load("daru.wv.saved", []),
    recent: load("daru.wv.recent", []).filter((p) => Array.isArray(p) && p.length >= 4),
    favs: load("daru.wv.favs", []).filter((p) => Array.isArray(p) && p.length >= 4),
    height: localStorage.getItem("daru.wv.height") || "tall",
    overlays: load("daru.wv.overlays", ["places", "roads"]).filter((id) => WV_OVERLAY_IDS.has(id)),
    mapStyle: WV_MAP_STYLES.some((m) => m[0] === localStorage.getItem("daru.wv.mapstyle")) ? localStorage.getItem("daru.wv.mapstyle") : "",
    styleOpacity: Math.min(1, Math.max(0.1, Number(localStorage.getItem("daru.wv.mapstyle.op") || 1))),
    labelOpacity: Math.min(1, Math.max(0.2, Number(localStorage.getItem("daru.wv.labels.op") || 1))),
    pick: localStorage.getItem("daru.wv.pick") !== "0",
    units: localStorage.getItem("daru.wv.units") === "us" ? "us" : "metric",
    live: null, // the globe's own camera, as it reports it
    exploreAt: null, // the point What's here describes
    ovOK: null, // whether the globe has Daru's map layers
  };
  const persist = () => {
    store("daru.wv.layers", [...S.layers]); localStorage.setItem("daru.wv.style", S.style); localStorage.setItem("daru.wv.map", S.map);
    store("daru.wv.cam", S.cam); store("daru.wv.marks", S.marks); store("daru.wv.net", S.net); store("daru.wv.saved", S.saved);
    store("daru.wv.recent", S.recent); store("daru.wv.favs", S.favs);
    store("daru.wv.overlays", S.overlays); localStorage.setItem("daru.wv.mapstyle", S.mapStyle);
    localStorage.setItem("daru.wv.mapstyle.op", String(S.styleOpacity)); localStorage.setItem("daru.wv.labels.op", String(S.labelOpacity));
    localStorage.setItem("daru.wv.pick", S.pick ? "1" : "0"); localStorage.setItem("daru.wv.units", S.units);
  };

  // --- the globe frame, its status and activity log ---
  const frame = el("iframe", { class: "wv-frame wv-h-" + S.height, src: embedURL, title: "God's Eye View globe", allow: "fullscreen; microphone; geolocation", referrerpolicy: "no-referrer" });
  const dot = el("span", { class: "wv-dot busy", "aria-hidden": "true" });
  const statusText = el("span", { class: "wv-status-text" }, "Loading the globe...");
  const summary = el("div", { class: "wv-summary meta" });
  const logBox = el("ol", { class: "wv-log" });
  let ready = false, seq = 0, timer = null;
  const pending = new Map();
  const log = (text, kind = "") => {
    logBox.prepend(el("li", { class: kind }, el("time", {}, new Date().toLocaleTimeString()), " ", text));
    while (logBox.children.length > 40) logBox.lastChild.remove();
  };
  const setStatus = (kind, text) => { dot.className = "wv-dot " + kind; statusText.textContent = text; };
  const camText = () => S.follow ? `following ${S.follow.kind.replace("_", " ")} ${S.follow.id}${S.follow.cockpit ? " (cockpit)" : ""}`
    : S.street ? `street photos (${S.street.provider || "any source"})`
    : `${S.cam.name || "custom spot"} · ${wvFmtAlt(S.cam.alt)} · ${wvCompass(S.cam.heading)} · tilt ${S.cam.pitch}°`;
  const drawSummary = () => {
    const mapName = S.mapStyle ? (WV_MAP_STYLES.find((m) => m[0] === S.mapStyle) || ["", "map"])[1] : (WV_MAPS.find((m) => m[0] === S.map) || WV_MAPS[0])[1];
    const styleName = (WV_STYLES.find((s) => s[0] === S.style) || WV_STYLES[0])[1];
    summary.textContent = `${S.layers.size} layer${S.layers.size === 1 ? "" : "s"} · ${styleName} · ${mapName} · ${camText()} · ${S.marks.length} mark${S.marks.length === 1 ? "" : "s"}${conn.show ? " + network" : ""}`;
  };
  const netMarks = () => {
    if (!conn.show || !conn.data) return [];
    const room = Math.max(0, WV_MAX_MARKS - S.marks.length);
    return connectionAnnotations(conn.data.points || [], S.net.arrows ? myLocation() : null, { max: Math.min(room, S.net.max), onlyBad: S.net.onlyBad });
  };
  const buildView = () => {
    const v = {
      camera: { lat: S.cam.lat, lon: S.cam.lon, altitude_m: S.cam.alt, heading_deg: S.cam.heading, pitch_deg: S.cam.pitch },
      layers: [...S.layers], style: S.style, annotations: [...S.marks, ...netMarks()].slice(0, WV_MAX_MARKS),
    };
    if (S.map) v.map = S.map;
    if (S.follow) v.follow = { kind: S.follow.kind, id: S.follow.id, ...(S.follow.cockpit ? { cockpit: true } : {}) };
    else if (S.street) v.street_level = { ...(S.street.provider ? { provider: S.street.provider } : {}), ...(S.street.lat != null ? { lat: S.street.lat, lon: S.street.lon } : {}) };
    return v;
  };
  const send = (why) => {
    persist(); drawSummary();
    if (!ready) return;
    const id = "daru-" + ++seq;
    pending.set(id, why);
    setStatus("busy", "Applying: " + why + "...");
    frame.contentWindow.postMessage({ type: "gev:view", id, fresh: true, view: buildView() }, base.origin);
  };
  // Daru's map layers travel in their own message, so changing them never
  // moves the camera.
  let ovTimer = null;
  const sendOverlays = (why) => {
    persist(); drawSummary();
    clearTimeout(ovTimer);
    ovTimer = setTimeout(() => {
      if (!ready) return;
      const id = "daru-ov-" + ++seq;
      pending.set(id, why || "map layers");
      frame.contentWindow.postMessage({ type: "gev:overlays", id, pick: S.pick,
        style: S.mapStyle ? { id: S.mapStyle, opacity: S.styleOpacity } : null,
        overlays: S.overlays.map((o) => ({ id: o, opacity: S.labelOpacity })) }, base.origin);
      // A globe without Daru's layers never answers.
      setTimeout(() => {
        if (!pending.has(id)) return;
        pending.delete(id);
        if (S.ovOK === true) return;
        S.ovOK = false;
        log("This globe has no Daru map layers yet: update God's Eye View in Control center", "warn");
        if (tab === "look") renderTab();
      }, 8000);
    }, 120);
  };
  // Quick clicks are gathered into one view.
  let whyQueue = [];
  apply = (why) => {
    if (typeof why === "string") whyQueue.push(why);
    clearTimeout(timer);
    timer = setTimeout(() => { const w = [...new Set(whyQueue)].slice(-3).join(", ") || "update"; whyQueue = []; send(w); }, 200);
  };
  const stepText = (s) => {
    const names = { set_visual_style: "look", set_map_stack: "base map", set_layer_visibility: "a layer", track_entity: "follow", follow: "follow (not found yet; it may not be reporting)", camera: "camera flight (interrupted)", show_street_level: "street photos", annotate_map: "marks", control_cockpit: "cockpit view", street_level: "street photos" };
    return (names[s.step] || s.step) + (s.error ? ": " + s.error : "");
  };
  let loadGen = 0;
  const watchLoad = () => {
    const gen = ++loadGen;
    setTimeout(() => { if (gen === loadGen && !ready && document.body.contains(frame)) setStatus("warn", "The globe is slow to start. It may still be loading map data; try Reload globe if this stays."); }, 30000);
  };
  watchLoad();
  window.addEventListener("message", function onMsg(e) {
    if (!document.body.contains(frame)) { window.removeEventListener("message", onMsg); return; }
    if (e.source !== frame.contentWindow || e.origin !== base.origin) return;
    const d = e.data || {};
    if (d.type === "gev:ready") { ready = true; setStatus("ok", "Live"); log("Globe ready", "ok"); send("start"); sendOverlays("map layers"); }
    if (d.type === "gev:overlays-applied") {
      const why = pending.get(d.id); pending.delete(d.id);
      const first = S.ovOK !== true; S.ovOK = true;
      if (d.unknown && d.unknown.length) log("Map layers the globe does not know: " + d.unknown.join(", ") + " (update God's Eye View)", "warn");
      else if (why) log(why + ": done", "ok");
      if (first && tab === "look") renderTab();
    }
    if (d.type === "gev:camera" && Number.isFinite(d.lat) && Number.isFinite(d.lon)) {
      S.live = { lat: d.lat, lon: d.lon, alt: d.alt, heading: d.heading, pitch: d.pitch, center: d.center || null };
      // Keep the panel's camera where the person moved the globe, so the
      // next change does not fly back.
      const moved = wvDistKm(S.cam.lat, S.cam.lon, d.lat, d.lon) > Math.max(0.3, (d.alt || 0) / 1000 * 0.05) || Math.abs((d.alt || 0) - S.cam.alt) > S.cam.alt * 0.1;
      if (moved && !S.follow && !S.street && Number.isFinite(d.alt) && !pending.size) {
        S.cam = { name: "Custom spot", lat: Math.round(d.lat * 1e5) / 1e5, lon: Math.round(d.lon * 1e5) / 1e5, alt: Math.round(Math.min(WV_ALT_MAX, Math.max(WV_ALT_MIN, d.alt))), heading: Math.round(((d.heading % 360) + 360) % 360), pitch: Math.round(Math.min(0, Math.max(-90, d.pitch))) };
        persist(); drawSummary();
      }
    }
    if (d.type === "gev:click" && Number.isFinite(d.lat) && Number.isFinite(d.lon)) {
      S.exploreAt = { kind: "click", lat: d.lat, lon: d.lon, name: "" };
      if (tab === "explore") renderTab();
      else { const tb = tabBar.querySelector('[data-tab="explore"]'); if (tb) tb.textContent = "What's here ●"; }
    }
    if (d.type === "gev:view-applied") {
      const why = pending.get(d.id) || "view"; pending.delete(d.id);
      if (d.ok) { setStatus("ok", "Live · " + why); log(why + ": done", "ok"); return; }
      const failed = (d.steps || []).filter((s) => !s.ok);
      const what = failed.length ? failed.map(stepText).join("; ") : (d.error || "unknown error");
      setStatus("warn", "Partly applied (" + why + "): " + what);
      log(why + ": " + what, "warn");
    }
  });

  // --- small UI helpers ---
  const btn = (label, onclick, cls = "btn-ghost btn-sm", title) => el("button", { class: cls, type: "button", onclick, title });
  const button = (label, onclick, cls, title) => { const b = btn(label, onclick, cls, title); b.textContent = label; return b; };
  const chip = (label, on, onclick, title) => el("button", { class: "wv-chip" + (on ? " on" : ""), type: "button", onclick, title }, label);
  const section = (title, ...kids) => el("div", { class: "wv-sec" }, el("h4", {}, title), ...kids);
  const field = (label, input, hint) => el("label", { class: "wv-field" }, el("span", {}, label), input, hint ? el("small", { class: "meta" }, hint) : null);
  const select = (opts, value, onchange) => {
    const s = el("select", {}, ...opts.map(([v, l]) => el("option", { value: v }, l)));
    s.value = value; s.addEventListener("change", () => onchange(s.value)); return s;
  };
  const input = (attrs) => el("input", Object.assign({ type: "text" }, attrs));
  const goPlace = (p, why) => {
    const [name, lat, lon, alt, heading, pitch] = p;
    S.cam = { name, lat, lon, alt, heading: heading ?? 0, pitch: pitch ?? (alt > 1500000 ? -90 : S.cam.pitch) };
    S.follow = null; S.street = null;
    if (!why || !/^(tour|spin)/.test(why)) S.recent = [p.slice(0, 6), ...S.recent.filter((r) => r[0] !== name)].slice(0, 12);
    apply(why || "Go to " + name);
  };

  // --- tabs ---
  const TABS = [["layers", "Layers"], ["places", "Places"], ["explore", "What's here"], ["camera", "Camera"], ["look", "Look & map"], ["track", "Track"], ["marks", "Marks"], ["network", "My network"], ["saved", "Saved"], ["activity", "Activity"]];
  let tab = TABS.some((t) => t[0] === localStorage.getItem("daru.wv.tab")) ? localStorage.getItem("daru.wv.tab") : "layers";
  const tabBar = el("div", { class: "wv-tabs", role: "tablist" });
  const tabBody = el("div", { class: "wv-tab-body" });
  const renderTab = () => {
    tabBar.querySelectorAll("button").forEach((b) => { b.classList.toggle("on", b.dataset.tab === tab); b.setAttribute("aria-selected", b.dataset.tab === tab ? "true" : "false"); });
    tabBody.innerHTML = "";
    if (tab === "explore") { const tb = tabBar.querySelector('[data-tab="explore"]'); if (tb) tb.textContent = "What's here"; }
    ({ layers: tabLayers, places: tabPlaces, explore: tabExplore, camera: tabCamera, look: tabLook, track: tabTrack, marks: tabMarks, network: tabNetwork, saved: tabSaved, activity: tabActivity })[tab](tabBody);
  };
  for (const [id, label] of TABS) {
    const b = el("button", { type: "button", role: "tab", "data-tab": id, onclick: () => { tab = id; localStorage.setItem("daru.wv.tab", id); renderTab(); } }, label);
    tabBar.appendChild(b);
  }

  // Layers: every layer the globe has, grouped, searchable, with presets.
  function tabLayers(b) {
    const q = input({ type: "search", placeholder: "Find a layer (e.g. ships, fire, GPS)", "aria-label": "Find a layer", class: "wv-search" });
    const list = el("div", { class: "wv-layer-list" });
    const count = el("span", { class: "meta" });
    const draw = () => {
      list.innerHTML = "";
      count.textContent = `${S.layers.size} of ${WV_LAYER_INFO.size} on`;
      const term = q.value.trim().toLowerCase();
      for (const [group, items] of WV_LAYER_GROUPS) {
        const shown = items.filter(([id, name, desc]) => !term || `${id} ${name} ${desc} ${group}`.toLowerCase().includes(term));
        if (!shown.length) continue;
        const on = items.filter((l) => S.layers.has(l[0])).length;
        list.appendChild(el("div", { class: "wv-group-h" }, el("b", {}, group), el("span", { class: "meta" }, `${on}/${items.length}`),
          button("All", () => { items.forEach((l) => S.layers.add(l[0])); draw(); apply(group + ": all on"); }),
          button("None", () => { items.forEach((l) => S.layers.delete(l[0])); draw(); apply(group + ": all off"); })));
        for (const [id, name, desc, key] of shown) {
          const cb = el("input", { type: "checkbox" });
          cb.checked = S.layers.has(id);
          cb.addEventListener("change", () => { cb.checked ? S.layers.add(id) : S.layers.delete(id); draw(); apply((cb.checked ? "show " : "hide ") + name); });
          list.appendChild(el("label", { class: "wv-layer" + (cb.checked ? " on" : "") }, cb,
            el("span", { class: "wv-layer-t" }, el("b", {}, name,
              key === "key" ? el("span", { class: "wv-key", title: "Needs a free API key, set in the full app's Provider Settings" }, "key") : key === "opt" ? el("span", { class: "wv-key opt", title: "Works without a key; a key adds more" }, "key optional") : null),
            el("small", {}, desc))));
        }
      }
      if (!list.children.length) list.appendChild(el("div", { class: "empty" }, "No layer matches."));
    };
    q.addEventListener("input", draw);
    b.appendChild(section("Quick sets", el("p", { class: "meta" }, "One click swaps every layer for a ready-made set."),
      el("div", { class: "wv-chips" }, ...WV_PRESETS.map(([name, desc, layers, style]) => chip(name, false, () => {
        S.layers = new Set(layers); if (style) S.style = style; draw(); apply("set: " + name);
      }, desc)), chip("Clear all", false, () => { S.layers.clear(); draw(); apply("all layers off"); }, "Turn every layer off"))));
    b.appendChild(el("div", { class: "wv-row-flex" }, q, count));
    b.appendChild(list);
    draw();
  }

  // Places: search, recent, favourites, every group, coordinates, distance, the spot's sun and time, tours.
  let tourTimer = null, tourIdx = 0;
  const isFav = (name) => S.favs.some((f) => f[0] === name);
  const placeChip = (p, title) => chip(p[0], S.cam.name === p[0] && !S.follow && !S.street, () => { goPlace(p); renderTab(); }, title);
  function tabPlaces(b) {
    // Search across every place, or type coordinates.
    const q = input({ type: "search", placeholder: `Search ${WV_ALL_PLACES.length} places, any address, or coordinates`, "aria-label": "Search places", class: "wv-search" });
    q.value = sessionStorage.getItem("daru.wv.placeq") || "";
    const hits = el("div", { class: "wv-chips" });
    const drawHits = () => {
      sessionStorage.setItem("daru.wv.placeq", q.value);
      hits.innerHTML = "";
      const t = q.value.trim().toLowerCase();
      if (!t) return;
      const c = wvParseCoords(t);
      if (c) hits.appendChild(chip(`Fly to ${c[0].toFixed(3)}, ${c[1].toFixed(3)}`, false, () => { goPlace([`${c[0].toFixed(3)}, ${c[1].toFixed(3)}`, c[0], c[1], 60000]); renderTab(); }));
      const found = WV_ALL_PLACES.filter((x) => `${x.p[0]} ${x.group}`.toLowerCase().includes(t)).slice(0, 40);
      found.forEach((x) => hits.appendChild(placeChip(x.p, x.group)));
      if (t.length >= 2 && !c) hits.appendChild(chip(`Search the whole map for "${q.value.trim()}"`, false, searchMap, "Any city, address, street, shop or landmark (OpenStreetMap)"));
    };
    q.addEventListener("input", drawHits);
    const searchMap = () => { sessionStorage.setItem("daru.wv.exq", q.value.trim()); sessionStorage.setItem("daru.wv.exgo", "1"); tab = "explore"; localStorage.setItem("daru.wv.tab", tab); renderTab(); };
    q.addEventListener("keydown", (e) => { if (e.key === "Enter") { const p = wvFindPlace(q.value); if (p) { goPlace(p); renderTab(); } else if (q.value.trim().length >= 2) searchMap(); } });
    drawHits();
    const surprise = () => { const x = WV_ALL_PLACES[Math.floor(Math.random() * WV_ALL_PLACES.length)]; goPlace(x.p, "surprise: " + x.p[0]); renderTab(); };
    const here = { name: S.cam.name || "Spot", lat: S.cam.lat, lon: S.cam.lon };
    b.appendChild(section("Find a place", q, hits,
      el("div", { class: "wv-row-flex" },
        button("Surprise me", surprise, "btn-ghost btn-sm", "Fly to a random place from the lists"),
        button(isFav(here.name) ? "★ In favourites" : "☆ Add this spot to favourites", () => {
          if (isFav(here.name)) S.favs = S.favs.filter((f) => f[0] !== here.name);
          else S.favs = [[here.name, S.cam.lat, S.cam.lon, S.cam.alt, S.cam.heading, S.cam.pitch], ...S.favs].slice(0, 40);
          persist(); renderTab();
        }, "btn-ghost btn-sm"),
        button("Pin this spot", () => {
          if (S.marks.length >= WV_MAX_MARKS) { toast("The globe draws at most 24 marks. Remove one first.", "error"); return; }
          S.marks.push({ type: "pin", color: "amber", label: here.name, latitude: S.cam.lat, longitude: S.cam.lon }); apply("pin " + here.name);
        }, "btn-ghost btn-sm", "Adds a pin in Marks"))));
    if (S.favs.length) b.appendChild(section("Favourites (" + S.favs.length + ")", el("div", { class: "wv-chips" }, ...S.favs.map((p) => placeChip(p, "Favourite")),
      chip("Clear", false, () => { if (confirm("Remove every favourite?")) { S.favs = []; persist(); renderTab(); } }))));
    if (S.recent.length) b.appendChild(section("Recent", el("div", { class: "wv-chips" }, ...S.recent.map((p) => placeChip(p, "Visited recently")),
      chip("Clear", false, () => { S.recent = []; persist(); renderTab(); }))));
    const groups = el("div", { class: "wv-sec" }, el("h4", {}, `All places (${WV_ALL_PLACES.length})`));
    for (const [group, places] of WV_PLACE_GROUPS) {
      const det = el("details", { class: "wv-details" }, el("summary", {}, group + " (" + places.length + ")"),
        el("div", { class: "wv-chips" }, ...places.map((p) => placeChip(p))));
      if (places.some((p) => p[0] === S.cam.name)) det.open = true;
      groups.appendChild(det);
    }
    b.appendChild(groups);

    // About the spot the camera is on: sun, time, nearest places.
    const sun = wvSun(S.cam.lat, S.cam.lon);
    const near = WV_ALL_PLACES.filter((x) => x.p[0] !== S.cam.name).map((x) => [x, wvDistKm(S.cam.lat, S.cam.lon, x.p[1], x.p[2])]).sort((a, c) => a[1] - c[1]).slice(0, 6);
    b.appendChild(section("At this spot",
      el("p", {}, el("b", {}, S.cam.name || "Custom spot"), el("span", { class: "meta" }, ` ${S.cam.lat.toFixed(3)}, ${S.cam.lon.toFixed(3)}`)),
      el("p", { class: "meta" }, `${sun.phase}: the sun is ${Math.abs(sun.elev).toFixed(0)}° ${sun.elev >= 0 ? "above" : "below"} the horizon. Sun time ${sun.solar} (about UTC${S.cam.lon >= 0 ? "+" : "−"}${Math.round(Math.abs(S.cam.lon) / 15)}; real clocks follow time zones).`),
      el("p", { class: "meta" }, "Nearest places:"),
      el("div", { class: "wv-chips" }, ...near.map(([x, km]) => placeChip(x.p, `${fmtNum(Math.round(km))} km away · ${x.group}`))),
      el("div", { class: "wv-row-flex" },
        button("Copy coordinates", () => copyText(`${S.cam.lat}, ${S.cam.lon}`)),
        el("a", { class: "btn-ghost btn-sm", href: `https://www.openstreetmap.org/#map=12/${S.cam.lat}/${S.cam.lon}`, target: "_blank", rel: "noopener noreferrer" }, "Open in OpenStreetMap"))));

    // Coordinates.
    const lat = input({ inputmode: "decimal", placeholder: "23.81", value: String(S.cam.lat) });
    const lon = input({ inputmode: "decimal", placeholder: "90.41", value: String(S.cam.lon) });
    const km = input({ inputmode: "decimal", placeholder: "60", value: String(Math.round(S.cam.alt / 100) / 10) });
    const paste = input({ placeholder: "Paste 23.81, 90.41 · 23.8N 90.4E · 23°48'N 90°24'E · geo: link" });
    paste.addEventListener("input", () => { const c = wvParseCoords(paste.value); if (c) { lat.value = String(c[0]); lon.value = String(c[1]); } });
    const go = () => {
      const la = num(lat.value), lo = num(lon.value), k = num(km.value);
      if (la == null || lo == null || Math.abs(la) > 90 || Math.abs(lo) > 180) { toast("Enter a latitude (-90 to 90) and a longitude (-180 to 180).", "error"); return; }
      goPlace([`${la.toFixed(3)}, ${lo.toFixed(3)}`, la, lo, Math.min(WV_ALT_MAX, Math.max(WV_ALT_MIN, (k || 60) * 1000)), S.cam.heading, S.cam.pitch]);
      renderTab();
    };
    b.appendChild(section("Go to coordinates", paste,
      el("div", { class: "wv-grid3" }, field("Latitude", lat), field("Longitude", lon), field("Height (km)", km)),
      el("div", { class: "wv-row-flex" }, button("Fly there", go, "btn-primary btn-sm"),
        button("My location", () => {
          if (!navigator.geolocation) { toast("This browser cannot share its location.", "error"); return; }
          navigator.geolocation.getCurrentPosition((pos) => { goPlace(["My location", Math.round(pos.coords.latitude * 1000) / 1000, Math.round(pos.coords.longitude * 1000) / 1000, 30000]); renderTab(); },
            (err) => toast("Location not shared: " + err.message, "error"), { timeout: 15000 });
        }, "btn-ghost btn-sm", "Fly to where this device is"),
        button("Other side of the Earth", () => { goPlace([`Opposite ${S.cam.name || "spot"}`, -S.cam.lat, S.cam.lon > 0 ? S.cam.lon - 180 : S.cam.lon + 180, Math.max(S.cam.alt, 1500000)]); renderTab(); }, "btn-ghost btn-sm", "The antipode: straight through the Earth"))));

    // Distance between two places.
    const dl = el("datalist", { id: "wv-place-names" }, ...WV_ALL_PLACES.map((x) => el("option", { value: x.p[0] })));
    const from = input({ list: "wv-place-names", placeholder: "From: place or lat, lon", value: localStorage.getItem("daru.wv.dist.from") || S.cam.name || "" });
    const toIn = input({ list: "wv-place-names", placeholder: "To: place or lat, lon", value: localStorage.getItem("daru.wv.dist.to") || "" });
    const out = el("div", { class: "wv-dist" });
    let measured = null;
    const measure = () => {
      // A blur re-fires "change"; redrawing then would swallow the click on Draw it.
      if (measured === from.value + "\n" + toIn.value) return;
      measured = from.value + "\n" + toIn.value;
      localStorage.setItem("daru.wv.dist.from", from.value); localStorage.setItem("daru.wv.dist.to", toIn.value);
      out.innerHTML = "";
      const a = wvFindPlace(from.value), c = wvFindPlace(toIn.value);
      if (!from.value.trim() || !toIn.value.trim()) return;
      if (!a || !c) { out.appendChild(el("p", { class: "meta" }, "Pick both places from the list, or type coordinates.")); return; }
      const d = wvDistKm(a[1], a[2], c[1], c[2]), brg = wvBearing(a[1], a[2], c[1], c[2]);
      const hrs = d / 850 + 0.5;
      out.appendChild(el("div", { class: "wv-kv" },
        el("span", {}, "Distance"), el("b", {}, `${fmtNum(Math.round(d))} km · ${fmtNum(Math.round(d * 0.6214))} mi · ${fmtNum(Math.round(d * 0.54))} nmi`),
        el("span", {}, "Direction"), el("b", {}, `${Math.round(brg)}° ${wvCompass(brg)} from ${a[0]}`),
        el("span", {}, "Airliner"), el("b", {}, `about ${Math.floor(hrs)} h ${Math.round((hrs % 1) * 60)} min`),
        el("span", {}, "Fastest possible ping"), el("b", {}, `${Math.max(1, Math.round(d * 2 / 200))} ms round trip in fibre (real routes are longer)`)));
      out.appendChild(el("div", { class: "wv-row-flex" },
        button("Draw it", () => {
          if (S.marks.length >= WV_MAX_MARKS) { toast("The globe draws at most 24 marks. Remove one first.", "error"); return; }
          S.marks.push({ type: "arrow", color: "cyan", label: `${a[0]} → ${c[0]}: ${fmtNum(Math.round(d))} km`, latitude: a[1], longitude: a[2], toLatitude: c[1], toLongitude: c[2] });
          apply("draw distance");
        }, "btn-primary btn-sm"),
        button("Show both", () => { const m = wvMidpoint(a[1], a[2], c[1], c[2]); goPlace([`${a[0]} ↔ ${c[0]}`, Math.round(m[0] * 1e3) / 1e3, Math.round(m[1] * 1e3) / 1e3, Math.round(Math.min(WV_ALT_MAX, Math.max(30000, d * 1800))), 0, -90]); renderTab(); }),
        button("Swap", () => { const t = from.value; from.value = toIn.value; toIn.value = t; measure(); })));
    };
    from.addEventListener("change", measure); toIn.addEventListener("change", measure);
    b.appendChild(section("Distance between two places", dl, el("div", { class: "wv-grid2" }, field("From", from), field("To", toIn)), out));
    measure();

    // Tour.
    const which = select([["all", "All places"], ["Favourites", "My favourites"], ...WV_PLACE_GROUPS.map(([g]) => [g, g])], (WV_PLACE_GROUPS.some(([g]) => g === localStorage.getItem("daru.wv.tour.group")) || ["all", "Favourites"].includes(localStorage.getItem("daru.wv.tour.group")) ? localStorage.getItem("daru.wv.tour.group") : "Landmarks"), (v) => localStorage.setItem("daru.wv.tour.group", v));
    const every = select([["10", "every 10 s"], ["15", "every 15 s"], ["30", "every 30 s"], ["60", "every minute"], ["120", "every 2 minutes"], ["300", "every 5 minutes"]], localStorage.getItem("daru.wv.tour.every") || "30", (v) => localStorage.setItem("daru.wv.tour.every", v));
    const order = select([["inorder", "In order"], ["shuffle", "Shuffled"]], localStorage.getItem("daru.wv.tour.order") || "inorder", (v) => localStorage.setItem("daru.wv.tour.order", v));
    const angle = select([["keep", "Keep my angle"], ["oblique", "Tilted, turning each stop"], ["top", "Straight down"]], localStorage.getItem("daru.wv.tour.angle") || "keep", (v) => localStorage.setItem("daru.wv.tour.angle", v));
    const tourBtn = button(tourTimer ? "Stop tour" : "Start tour", () => {
      if (tourTimer) { clearInterval(tourTimer); tourTimer = null; log("Tour stopped"); renderTab(); return; }
      let list = which.value === "Favourites" ? [...S.favs] : WV_ALL_PLACES.filter((x) => which.value === "all" || x.group === which.value).map((x) => x.p);
      if (!list.length) { toast("There is nothing to tour in that list.", "error"); return; }
      if (order.value === "shuffle") for (let i = list.length - 1; i > 0; i--) { const j = Math.floor(Math.random() * (i + 1)); [list[i], list[j]] = [list[j], list[i]]; }
      tourIdx = 0;
      const step = () => {
        if (!document.body.contains(frame)) { clearInterval(tourTimer); tourTimer = null; return; }
        const p = [...list[tourIdx++ % list.length]];
        if (angle.value === "oblique") { p[4] = (tourIdx * 60) % 360; p[5] = p[3] > 1500000 ? -90 : -35; }
        if (angle.value === "top") { p[4] = 0; p[5] = -90; }
        goPlace(p, "tour: " + p[0]);
      };
      step(); tourTimer = setInterval(step, Number(every.value) * 1000); log("Tour started (" + list.length + " places)"); renderTab();
    }, tourTimer ? "btn-danger btn-sm" : "btn-primary btn-sm");
    b.appendChild(section("Tour", el("p", { class: "meta" }, "Flies from place to place by itself, like a screensaver for a wall screen."),
      el("div", { class: "wv-grid2" }, field("Places", which), field("Pace", every), field("Order", order), field("Camera", angle)),
      el("div", { class: "wv-row-flex" }, tourBtn)));
  }

  // Camera: height, heading, tilt, spin.
  let spinTimer = null;
  // What's here: search the whole map by name, and everything known about a spot.
  let exResults = null; // the last search, kept across redraws
  const exCache = new Map();
  let exSeq = 0;
  const kindText = (p) => {
    const t = (p.type || p.category || "").replace(/_/g, " ");
    return t && t !== "yes" ? t : (p.category || "place").replace(/_/g, " ");
  };
  const metric = () => S.units === "metric";
  const fT = (c) => c == null ? "-" : metric() ? `${Math.round(c)}°C` : `${Math.round(c * 9 / 5 + 32)}°F`;
  const fV = (k) => k == null ? "-" : metric() ? `${Math.round(k)} km/h` : `${Math.round(k * 0.6214)} mph`;
  const fMM = (m) => m == null ? "-" : metric() ? `${m} mm` : `${(m / 25.4).toFixed(2)} in`;
  const fM = (m) => m == null ? "-" : metric() ? (m >= 1000 ? `${(m / 1000).toFixed(1)} km` : `${Math.round(m)} m`) : (m >= 1609 ? `${(m / 1609.34).toFixed(1)} mi` : `${Math.round(m * 3.281)} ft`);
  const link = (href, text) => el("a", { href, target: "_blank", rel: "noopener noreferrer" }, text);
  const kv = (rows) => el("div", { class: "wv-kv" }, ...rows.filter((r) => r && r[1] != null && r[1] !== "").flatMap(([k, v]) => [el("span", {}, k), typeof v === "string" || typeof v === "number" ? el("b", {}, String(v)) : v]));
  const pinAt = (name, lat, lon) => {
    if (S.marks.length >= WV_MAX_MARKS) { toast("The globe draws at most 24 marks. Remove one first.", "error"); return; }
    S.marks.push({ type: "pin", color: "amber", label: name || `${lat.toFixed(4)}, ${lon.toFixed(4)}`, latitude: lat, longitude: lon }); apply("pin " + (name || "spot"));
  };
  const centreOfView = () => S.live && S.live.center ? { kind: "centre", lat: S.live.center.lat, lon: S.live.center.lon, name: "" }
    : { kind: "centre", lat: S.cam.lat, lon: S.cam.lon, name: S.cam.name === "Custom spot" ? "" : S.cam.name };
  function tabExplore(b) {
    const q = input({ type: "search", placeholder: "Any city, address, street, shop or landmark", "aria-label": "Search the whole map", class: "wv-search" });
    q.value = sessionStorage.getItem("daru.wv.exq") || "";
    const results = el("div", { class: "wv-results" });
    const flyTo = (p) => {
      goPlace(wvFrame(p.name, p.lat, p.lon, wvFitAlt(p.bbox)), "Go to " + p.name);
      S.exploreAt = { kind: "search", lat: p.lat, lon: p.lon, name: p.name, place: p };
      renderTab();
    };
    const drawResults = () => {
      results.innerHTML = "";
      if (!exResults) return;
      if (exResults.error) { results.appendChild(el("p", { class: "meta" }, exResults.error)); return; }
      if (exResults.busy) { results.appendChild(el("p", { class: "meta" }, "Searching...")); return; }
      if (!exResults.items.length) { results.appendChild(el("p", { class: "meta" }, `Nothing found for "${exResults.q}". Add the city or country, for example "Gulshan Avenue, Dhaka".`)); return; }
      for (const p of exResults.items) {
        results.appendChild(el("div", { class: "wv-result" + (S.exploreAt && S.exploreAt.place === p ? " on" : "") },
          el("div", { class: "wv-result-text" }, el("b", {}, p.name), " ", el("span", { class: "badge sev-info" }, kindText(p)), el("div", { class: "meta" }, p.display)),
          el("div", { class: "wv-row-flex" },
            button("Fly there", () => flyTo(p), "btn-primary btn-sm"),
            button("Details", () => { S.exploreAt = { kind: "search", lat: p.lat, lon: p.lon, name: p.name, place: p }; renderTab(); }),
            button("Pin", () => pinAt(p.name, p.lat, p.lon)))));
      }
      results.appendChild(el("p", { class: "meta" }, exResults.attribution || ""));
    };
    const search = async () => {
      const text = q.value.trim();
      sessionStorage.setItem("daru.wv.exq", text);
      if (text.length < 2) { exResults = null; drawResults(); return; }
      const c = wvParseCoords(text);
      if (c) { S.exploreAt = { kind: "coords", lat: c[0], lon: c[1], name: "" }; goPlace(wvFrame(`${c[0].toFixed(4)}, ${c[1].toFixed(4)}`, c[0], c[1], 3000)); renderTab(); return; }
      exResults = { q: text, busy: true }; drawResults();
      try {
        const r = await API.get("/api/worldview/geo/search?q=" + encodeURIComponent(text));
        exResults = { q: text, items: r.results || [], attribution: r.attribution };
      } catch (ex) { exResults = { q: text, error: ex.message }; }
      if (document.body.contains(results)) drawResults();
      // A single clear answer flies straight there.
      if (exResults.items && exResults.items.length === 1) flyTo(exResults.items[0]);
    };
    q.addEventListener("keydown", (e) => { if (e.key === "Enter") search(); });
    b.appendChild(section("Search the whole map", el("div", { class: "wv-row-flex" }, q, button("Search", search, "btn-primary btn-sm")), results,
      el("p", { class: "meta" }, "Finds countries, cities, neighbourhoods, streets, addresses, shops, schools, hospitals, airports and landmarks anywhere, from OpenStreetMap. Coordinates work too.")));
    drawResults();
    if (sessionStorage.getItem("daru.wv.exgo") === "1") { sessionStorage.removeItem("daru.wv.exgo"); search(); }

    const at = S.exploreAt || centreOfView();
    const units = select([["metric", "Metric (°C, km)"], ["us", "US (°F, miles)"]], S.units, (v) => { S.units = v; persist(); renderTab(); });
    b.appendChild(section("Which spot",
      el("p", {}, at.kind === "click" ? "The spot you clicked on the globe." : at.kind === "search" ? "The place you searched for." : at.kind === "coords" ? "The coordinates you typed." : "The centre of the view."),
      el("div", { class: "wv-row-flex" },
        button("Use the centre of the view", () => { S.exploreAt = centreOfView(); renderTab(); }),
        S.pick ? el("span", { class: "meta" }, "Or click anywhere on the globe.") : button("Let clicks on the globe pick a spot", () => { S.pick = true; sendOverlays("click to explore on"); renderTab(); }),
        units)));
    const box = el("div", { class: "wv-sec wv-details-box" }, el("p", { class: "meta" }, "Looking it up..."));
    b.appendChild(box);
    const alt = S.live && Number.isFinite(S.live.alt) ? S.live.alt : S.cam.alt;
    const zoom = at.kind === "search" ? 18 : alt < 3000 ? 18 : alt < 30000 ? 16 : alt < 300000 ? 12 : alt < 3000000 ? 8 : 5;
    const key = `${at.lat.toFixed(3)},${at.lon.toFixed(3)},${zoom}`;
    const mine = ++exSeq;
    const show = (d) => { if (mine !== exSeq || !document.body.contains(box)) return; box.innerHTML = ""; drawDetails(box, d, at); };
    if (exCache.has(key)) show(exCache.get(key));
    else API.get(`/api/worldview/geo/details?lat=${at.lat.toFixed(5)}&lon=${at.lon.toFixed(5)}&zoom=${zoom}`)
      .then((d) => { exCache.set(key, d); if (exCache.size > 60) exCache.delete(exCache.keys().next().value); show(d); })
      .catch((ex) => { if (mine === exSeq && document.body.contains(box)) { box.innerHTML = ""; box.appendChild(el("p", { class: "meta" }, "Details are unavailable: " + ex.message)); } });
  }

  function drawDetails(box, d, at) {
    const p = at.place || d.place || null;
    const w = d.weather || null, cur = (w && w.current) || null, day = (w && w.daily) || null;
    const air = (d.air && d.air.current) || null;
    const name = at.name || (p && p.name) || (p ? "" : "Open water or wilderness");
    const lat = at.lat, lon = at.lon;
    const addr = (p && p.address) || {};
    box.appendChild(el("h4", {}, name || "This spot"));
    box.appendChild(el("p", { class: "meta" }, p && p.display ? p.display : `${lat.toFixed(5)}, ${lon.toFixed(5)}`));
    box.appendChild(el("div", { class: "wv-row-flex" },
      button("Fly here", () => goPlace(wvFrame(name || "Spot", lat, lon, 1500), "Go to " + (name || "spot")), "btn-primary btn-sm"),
      button("Pin", () => pinAt(name, lat, lon)),
      button("☆ Favourite", () => { S.favs = [[name || `${lat.toFixed(3)}, ${lon.toFixed(3)}`, ...wvFrame("", lat, lon, 1500).slice(1)], ...S.favs].slice(0, 40); persist(); toast("Added to favourites (Places tab)", "info"); }),
      button("Copy coordinates", () => { navigator.clipboard && navigator.clipboard.writeText(`${lat.toFixed(6)}, ${lon.toFixed(6)}`).then(() => toast("Copied", "info"), () => {}); }),
      link(`https://www.openstreetmap.org/?mlat=${lat.toFixed(5)}&mlon=${lon.toFixed(5)}#map=17/${lat.toFixed(5)}/${lon.toFixed(5)}`, "OpenStreetMap"),
      link(`https://www.google.com/maps/search/?api=1&query=${lat.toFixed(6)},${lon.toFixed(6)}`, "Google Maps"),
      p && p.osm ? link(p.osm, "Map object") : null));

    // Address and what the place is.
    const extra = (p && p.extra) || {};
    const wikiTag = extra.wikipedia ? extra.wikipedia.split(":") : null;
    const street = [addr.house_number, addr.road].filter(Boolean).join(" ");
    box.appendChild(el("h5", {}, "Address"));
    box.appendChild(kv([
      ["What it is", p ? kindText(p) : ""],
      ["Street", street], ["Area", addr.neighbourhood || addr.quarter || addr.suburb || addr.hamlet || ""],
      ["Suburb", addr.suburb && addr.suburb !== (addr.neighbourhood || addr.quarter) ? addr.suburb : ""],
      ["City", addr.city || addr.town || addr.village || addr.municipality || ""],
      ["District", addr.county || addr.state_district || ""], ["State or region", addr.state || addr.region || ""],
      ["Postcode", addr.postcode || ""], ["Country", addr.country ? `${addr.country}${addr.country_code ? " (" + addr.country_code.toUpperCase() + ")" : ""}` : ""],
      ["Population", extra.population ? fmtNum(Number(extra.population) || extra.population) : ""],
      ["Website", extra.website ? link(extra.website, extra.website.replace(/^https?:\/\//, "").slice(0, 60)) : ""],
      ["Wikipedia", wikiTag && wikiTag.length > 1 ? link(`https://${wikiTag[0]}.wikipedia.org/wiki/${encodeURIComponent(wikiTag.slice(1).join(":").replace(/ /g, "_"))}`, wikiTag.slice(1).join(":")) : ""],
      ["Phone", extra.phone || ""], ["Opening hours", extra.opening_hours || ""], ["Operator", extra.operator || ""], ["Brand", extra.brand || ""],
      ["Cuisine", extra.cuisine ? extra.cuisine.replace(/[;_]/g, " ") : ""], ["Religion", [extra.religion, extra.denomination].filter(Boolean).join(", ")],
      ["Airport codes", [extra.iata, extra.icao].filter(Boolean).join(" / ")], ["Road number", extra.ref || ""],
      ["Speed limit", extra.maxspeed ? extra.maxspeed + (/\d$/.test(extra.maxspeed) ? " km/h" : "") : ""], ["Lanes", extra.lanes || ""], ["Surface", extra.surface || ""],
      ["One way", extra.oneway === "yes" ? "Yes" : ""], ["Built", extra.start_date || ""], ["Height", extra.height ? extra.height + " m" : ""], ["Heritage", extra.heritage ? "Listed" : ""],
    ]));
    if (!p) box.appendChild(el("p", { class: "meta" }, "No address here (open sea, desert, ice, or zoomed too far out)."));

    // Where on Earth, and its time.
    const sun = wvSun(lat, lon);
    const off = w && Number.isFinite(w.utc_offset_seconds) ? w.utc_offset_seconds : null;
    const local = off == null ? "" : new Date(Date.now() + off * 1000).toISOString().slice(11, 16);
    const hm = (iso) => iso ? iso.slice(11, 16) : "-";
    const dayLen = day && day.daylight_duration ? day.daylight_duration[0] : null;
    const home = myLocation();
    box.appendChild(el("h5", {}, "Location and time"));
    box.appendChild(kv([
      ["Coordinates", `${lat.toFixed(5)}, ${lon.toFixed(5)}`], ["In degrees", `${wvDMS(lat, "N", "S")} ${wvDMS(lon, "E", "W")}`],
      ["Height above sea", w && Number.isFinite(w.elevation) ? fM(w.elevation) : ""],
      ["Local time", local ? `${local} (${w.timezone}${w.timezone_abbreviation ? ", " + w.timezone_abbreviation : ""}, UTC${off >= 0 ? "+" : "-"}${String(Math.floor(Math.abs(off) / 3600)).padStart(2, "0")}:${String(Math.abs(off) % 3600 / 60).padStart(2, "0")})` : ""],
      ["Sun now", `${sun.phase}, ${Math.abs(Math.round(sun.elev))}° ${sun.elev >= 0 ? "above" : "below"} the horizon`],
      ["Sunrise / sunset", day ? `${hm(day.sunrise[0])} / ${hm(day.sunset[0])}` : ""],
      ["Daylight", dayLen ? `${Math.floor(dayLen / 3600)} h ${Math.round(dayLen % 3600 / 60)} min` : ""],
      ["From your location", home ? `${fM(wvDistKm(home.lat, home.lon, lat, lon) * 1000)}, ${Math.round(wvBearing(home.lat, home.lon, lat, lon))}° ${wvCompass(wvBearing(home.lat, home.lon, lat, lon))}` : ""],
      ["From the view's centre", S.live && S.live.center && at.kind === "click" ? fM(wvDistKm(S.live.center.lat, S.live.center.lon, lat, lon) * 1000) : ""],
    ]));

    if (cur) {
      box.appendChild(el("h5", {}, "Weather now"));
      box.appendChild(kv([
        ["Sky", `${WV_WMO[cur.weather_code] || "Code " + cur.weather_code}${cur.is_day === 0 ? " (night)" : ""}`],
        ["Temperature", `${fT(cur.temperature_2m)}, feels like ${fT(cur.apparent_temperature)}`], ["Humidity", `${cur.relative_humidity_2m}%`],
        ["Wind", `${fV(cur.wind_speed_10m)} from the ${wvCompass(cur.wind_direction_10m)}, gusts ${fV(cur.wind_gusts_10m)}`],
        ["Clouds", `${cur.cloud_cover}%`], ["Rain now", fMM(cur.precipitation)], ["Pressure", `${Math.round(cur.pressure_msl)} hPa`],
        ["Visibility", cur.visibility != null ? fM(cur.visibility) : ""], ["UV index", cur.uv_index != null ? String(Math.round(cur.uv_index * 10) / 10) : ""],
      ]));
    }
    if (day && day.time) {
      const dayName = (iso, i) => i === 0 ? "Today" : i === 1 ? "Tomorrow" : new Date(iso + "T12:00:00").toLocaleDateString(undefined, { weekday: "short", day: "numeric" });
      box.appendChild(el("h5", {}, "Next days"));
      box.appendChild(el("div", { class: "table-wrap" }, el("table", { class: "wv-forecast" },
        el("thead", {}, el("tr", {}, ...["Day", "Sky", "Low / high", "Rain", "Wind", "UV"].map((h) => el("th", {}, h)))),
        el("tbody", {}, ...day.time.map((t, i) => el("tr", {},
          el("td", {}, dayName(t, i)), el("td", {}, WV_WMO[day.weather_code[i]] || "-"),
          el("td", {}, `${fT(day.temperature_2m_min[i])} / ${fT(day.temperature_2m_max[i])}`),
          el("td", {}, `${fMM(day.precipitation_sum[i])}${day.precipitation_probability_max && day.precipitation_probability_max[i] != null ? " (" + day.precipitation_probability_max[i] + "%)" : ""}`),
          el("td", {}, fV(day.wind_speed_10m_max[i])), el("td", {}, day.uv_index_max && day.uv_index_max[i] != null ? String(Math.round(day.uv_index_max[i])) : "-")))))));
    }
    if (air) {
      box.appendChild(el("h5", {}, "Air quality"));
      box.appendChild(kv([
        ["US air quality index", air.us_aqi != null ? `${Math.round(air.us_aqi)} (${wvAqi(air.us_aqi)})` : ""], ["European index", air.european_aqi != null ? String(Math.round(air.european_aqi)) : ""],
        ["Fine dust PM2.5", air.pm2_5 != null ? `${air.pm2_5} µg/m³` : ""], ["Dust PM10", air.pm10 != null ? `${air.pm10} µg/m³` : ""],
        ["Ozone", air.ozone != null ? `${air.ozone} µg/m³` : ""], ["Nitrogen dioxide", air.nitrogen_dioxide != null ? `${air.nitrogen_dioxide} µg/m³` : ""],
        ["Carbon monoxide", air.carbon_monoxide != null ? `${air.carbon_monoxide} µg/m³` : ""], ["Desert dust", air.dust != null ? `${air.dust} µg/m³` : ""],
      ]));
    }
    if (d.about && d.about.length) {
      box.appendChild(el("h5", {}, "About the area"));
      for (const a of d.about) box.appendChild(el("div", { class: "wv-about" }, el("b", {}, a.title), a.desc ? el("span", { class: "meta" }, " · " + a.desc) : null,
        el("p", {}, a.extract), a.url ? link(a.url, "Read more on Wikipedia") : null));
    }
    if (d.wiki && d.wiki.length) {
      box.appendChild(el("h5", {}, `Nearby on Wikipedia (${d.wiki.length})`));
      box.appendChild(el("div", { class: "wv-results" }, ...d.wiki.map((a) => el("div", { class: "wv-result" },
        el("div", { class: "wv-result-text" }, el("b", {}, a.title), el("span", { class: "meta" }, ` · ${fM(a.dist_m)} away${a.desc ? " · " + a.desc : ""}`), a.extract ? el("div", { class: "meta" }, a.extract) : null),
        el("div", { class: "wv-row-flex" },
          a.lat || a.lon ? button("Fly there", () => { S.exploreAt = { kind: "search", lat: a.lat, lon: a.lon, name: a.title }; goPlace(wvFrame(a.title, a.lat, a.lon, 1200), "Go to " + a.title); renderTab(); }, "btn-ghost btn-sm") : null,
          link(a.url, "Read"))))));
    }
    const errs = Object.entries(d.errors || {});
    if (errs.length) box.appendChild(el("p", { class: "meta" }, "Not available right now: " + errs.map(([k, v]) => `${({ place: "address", weather: "weather", air: "air quality", wiki: "Wikipedia" })[k] || k} (${v})`).join("; ")));
    box.appendChild(el("p", { class: "meta" }, d.attribution || ""));
  }

  function tabCamera(b) {
    const altOut = el("b", {}, wvFmtAlt(S.cam.alt));
    const alt = el("input", { type: "range", min: "0", max: "1000", value: String(wvAltToSlider(S.cam.alt)), "aria-label": "Height" });
    alt.addEventListener("input", () => { altOut.textContent = wvFmtAlt(wvSliderToAlt(Number(alt.value))); });
    alt.addEventListener("change", () => { S.cam.alt = wvSliderToAlt(Number(alt.value)); S.follow = null; apply("height " + wvFmtAlt(S.cam.alt)); renderTab(); });
    const headOut = el("b", {}, `${S.cam.heading}° ${wvCompass(S.cam.heading)}`);
    const head = el("input", { type: "range", min: "0", max: "359", value: String(S.cam.heading), "aria-label": "Heading" });
    head.addEventListener("input", () => { headOut.textContent = `${head.value}° ${wvCompass(Number(head.value))}`; });
    head.addEventListener("change", () => { S.cam.heading = Number(head.value); S.follow = null; apply("heading " + wvCompass(S.cam.heading)); renderTab(); });
    const tiltOut = el("b", {}, S.cam.pitch + "°");
    const tilt = el("input", { type: "range", min: "-90", max: "0", value: String(S.cam.pitch), "aria-label": "Tilt" });
    tilt.addEventListener("input", () => { tiltOut.textContent = tilt.value + "°"; });
    tilt.addEventListener("change", () => { S.cam.pitch = Number(tilt.value); S.follow = null; apply("tilt " + S.cam.pitch + "°"); renderTab(); });
    const setCam = (patch, why) => { Object.assign(S.cam, patch); S.follow = null; apply(why); renderTab(); };
    b.appendChild(section("Height", el("div", { class: "wv-slider" }, alt, altOut),
      el("div", { class: "wv-chips" }, ...[["Street", 300], ["Rooftops", 1500], ["Town", 8000], ["City", 60000], ["Country", 1500000], ["Continent", 6000000], ["Whole Earth", 20000000]].map(([l, m]) => chip(l, false, () => setCam({ alt: m }, "height: " + l))),
        chip("Zoom in", false, () => setCam({ alt: Math.max(WV_ALT_MIN, Math.round(S.cam.alt / 2.5)) }, "zoom in")),
        chip("Zoom out", false, () => setCam({ alt: Math.min(WV_ALT_MAX, Math.round(S.cam.alt * 2.5)) }, "zoom out")))));
    b.appendChild(section("Heading (which way the camera faces)", el("div", { class: "wv-slider" }, head, headOut),
      el("div", { class: "wv-chips" }, ...[["North", 0], ["East", 90], ["South", 180], ["West", 270]].map(([l, h]) => chip(l, S.cam.heading === h, () => setCam({ heading: h }, "face " + l))),
        chip("Turn left 45°", false, () => setCam({ heading: (S.cam.heading + 315) % 360 }, "turn left")),
        chip("Turn right 45°", false, () => setCam({ heading: (S.cam.heading + 45) % 360 }, "turn right")))));
    b.appendChild(section("Tilt", el("div", { class: "wv-slider" }, tilt, tiltOut),
      el("div", { class: "wv-chips" }, ...[["Straight down", -90], ["Oblique 45°", -45], ["Low 25°", -25], ["Near horizon", -8]].map(([l, p]) => chip(l, S.cam.pitch === p, () => setCam({ pitch: p }, "tilt: " + l)))),
      el("p", { class: "meta" }, "Tilting works best below about 100 km; from space the globe looks straight down anyway.")));
    const spinBtn = button(spinTimer ? "Stop spinning" : "Spin around this spot", () => {
      if (spinTimer) { clearInterval(spinTimer); spinTimer = null; log("Spin stopped"); renderTab(); return; }
      if (S.cam.pitch < -70) S.cam.pitch = -35;
      const stepDeg = Number(localStorage.getItem("daru.wv.spin.step") || 30) * (localStorage.getItem("daru.wv.spin.dir") === "ccw" ? -1 : 1);
      spinTimer = setInterval(() => { if (!document.body.contains(frame)) { clearInterval(spinTimer); spinTimer = null; return; } S.cam.heading = (((S.cam.heading + stepDeg) % 360) + 360) % 360; S.follow = null; send("spin " + wvCompass(S.cam.heading)); }, 3500);
      log("Spin started"); renderTab();
    }, spinTimer ? "btn-danger btn-sm" : "btn-primary btn-sm");
    const spinStep = select([["15", "Slow"], ["30", "Normal"], ["60", "Fast"]], localStorage.getItem("daru.wv.spin.step") || "30", (v) => localStorage.setItem("daru.wv.spin.step", v));
    const spinDir = select([["cw", "Clockwise"], ["ccw", "Anticlockwise"]], localStorage.getItem("daru.wv.spin.dir") || "cw", (v) => localStorage.setItem("daru.wv.spin.dir", v));
    // Sliding the camera: the step grows with the height, so it always feels like about half a screen.
    const slide = (rel, label) => {
      const km = Math.max(0.2, S.cam.alt / 1000 * 0.5);
      const [la, lo] = wvMove(S.cam.lat, S.cam.lon, (S.cam.heading + rel) % 360, km);
      setCam({ name: "Moved from " + (S.cam.name || "spot").replace(/^Moved from /, ""), lat: Math.max(-89.9, Math.min(89.9, la)), lon: lo }, label + " " + wvFmtAlt(km * 1000));
    };
    b.appendChild(section("Move", el("div", { class: "wv-pad" },
      el("span"), button("▲ Forward", () => slide(0, "forward")), el("span"),
      button("◀ Left", () => slide(270, "left")), button("● Centre", () => { S.follow = null; S.street = null; apply("re-centre"); }, "btn-ghost btn-sm", "Fly back to the chosen spot"), button("Right ▶", () => slide(90, "right")),
      el("span"), button("▼ Back", () => slide(180, "back")), el("span")),
      el("p", { class: "meta" }, "Slides the camera about half a screen in the direction it faces."),
      el("div", { class: "wv-chips" },
        chip("Drone view", false, () => setCam({ alt: 600, pitch: -20 }, "drone view"), "Low and tilted, like a drone"),
        chip("Helicopter", false, () => setCam({ alt: 2500, pitch: -35 }, "helicopter view")),
        chip("Airliner window", false, () => setCam({ alt: 11000, pitch: -15 }, "airliner view"), "Cruising height, looking out"),
        chip("Spy satellite", false, () => setCam({ alt: 500000, pitch: -90 }, "satellite view"), "Low orbit, straight down"),
        chip("Space station", false, () => setCam({ alt: 420000, pitch: -25 }, "ISS view"), "ISS height, looking at the horizon"),
        chip("Farthest out", false, () => setCam({ alt: WV_ALT_MAX, pitch: -90 }, "farthest view"), "As far as the globe lets you go"))));
    b.appendChild(section("Motion", el("div", { class: "wv-grid2" }, field("Spin speed", spinStep), field("Direction", spinDir)), el("div", { class: "wv-row-flex" }, spinBtn,
      button("Reset camera", () => setCam({ name: "World", lat: 20, lon: 10, alt: 20000000, heading: 0, pitch: -90 }, "reset camera")),
      button("Re-centre", () => { S.follow = null; S.street = null; apply("re-centre on " + (S.cam.name || "spot")); }, "btn-ghost btn-sm", "Fly back to the chosen spot")),
      el("p", { class: "meta" }, "You can also drag inside the globe to rotate and scroll to zoom. Any change here flies the camera back to the spot chosen in Places or Camera.")));
  }

  // Look and base map.
  const range = (value, min, max, step, oninput, label) => {
    const r = el("input", { type: "range", min: String(min), max: String(max), step: String(step), "aria-label": label });
    r.value = String(value);
    const out = el("span", { class: "meta" }, Math.round(value * 100) + "%");
    r.addEventListener("input", () => { out.textContent = Math.round(Number(r.value) * 100) + "%"; oninput(Number(r.value)); });
    return el("div", { class: "wv-row-flex" }, r, out);
  };
  function tabLook(b) {
    if (S.ovOK === false) b.appendChild(el("div", { class: "notice" }, "This globe was installed before Daru added names, roads and map styles. Update God's Eye View in Control center (Updates tab) and they appear here."));
    const toggleOverlay = (id, name) => {
      const on = !S.overlays.includes(id);
      S.overlays = on ? [...S.overlays, id] : S.overlays.filter((x) => x !== id);
      sendOverlays((on ? "show " : "hide ") + name.toLowerCase()); renderTab();
    };
    b.appendChild(section("Names and roads on the map",
      el("div", { class: "wv-cards" }, ...WV_OVERLAYS.map(([id, name, desc]) =>
        el("button", { type: "button", class: "wv-card-btn" + (S.overlays.includes(id) ? " on" : ""), "aria-pressed": S.overlays.includes(id) ? "true" : "false", onclick: () => toggleOverlay(id, name) }, el("b", {}, name), el("small", {}, desc)))),
      el("div", { class: "wv-row-flex" },
        chip("Names and roads", false, () => { S.overlays = ["places", "roads"]; sendOverlays("names and roads"); renderTab(); }),
        chip("Everything for streets", false, () => { S.overlays = ["places", "roads", "streets"]; sendOverlays("street detail"); renderTab(); }),
        chip("Travel: roads, rail, sea", false, () => { S.overlays = ["places", "roads", "rail", "sea"]; sendOverlays("travel layers"); renderTab(); }),
        chip("No labels", false, () => { S.overlays = []; sendOverlays("no labels"); renderTab(); })),
      field("Label strength", range(S.labelOpacity, 0.2, 1, 0.05, (v) => { S.labelOpacity = v; sendOverlays("label strength"); }, "Label strength"))));
    b.appendChild(section("Map style",
      el("div", { class: "wv-cards" }, ...WV_MAP_STYLES.map(([id, name, desc]) =>
        el("button", { type: "button", class: "wv-card-btn" + (S.mapStyle === id ? " on" : ""), "aria-pressed": S.mapStyle === id ? "true" : "false", onclick: () => {
          S.mapStyle = id;
          // Street maps carry their own names; the extra label layers only clutter them.
          if (id && !["clarity", "s2", "nasa", "night"].includes(id)) S.overlays = S.overlays.filter((o) => !["places", "roads", "streets", "dark-labels"].includes(o));
          else if (!S.overlays.some((o) => ["places", "roads"].includes(o))) S.overlays = ["places", "roads", ...S.overlays];
          sendOverlays("map: " + name); renderTab();
        } }, el("b", {}, name), el("small", {}, desc)))),
      S.mapStyle ? field("Map strength (lower lets the satellite show through)", range(S.styleOpacity, 0.1, 1, 0.05, (v) => { S.styleOpacity = v; sendOverlays("map strength"); }, "Map strength")) : null,
      el("p", { class: "meta" }, "Free maps from Esri, CARTO, OpenStreetMap, NASA and EOX. Their credits show in the globe's corner.")));
    b.appendChild(section("Look", el("div", { class: "wv-cards" }, ...WV_STYLES.map(([id, name, desc]) =>
      el("button", { type: "button", class: "wv-card-btn wv-style-" + id + (S.style === id ? " on" : ""), onclick: () => { S.style = id; apply("look: " + name); renderTab(); } }, el("b", {}, name), el("small", {}, desc))))));
    b.appendChild(section("Base map (under everything)", el("div", { class: "wv-cards" }, ...WV_MAPS.map(([id, name, desc]) =>
      el("button", { type: "button", class: "wv-card-btn" + (S.map === id ? " on" : ""), onclick: () => { S.map = id; apply("map: " + name); renderTab(); } }, el("b", {}, name), el("small", {}, desc)))),
      el("p", { class: "meta" }, "A map that needs a missing key is reported in Activity; keys are set in the full app under Provider Settings.")));
    const pick = el("input", { type: "checkbox" }); pick.checked = S.pick;
    pick.addEventListener("change", () => { S.pick = pick.checked; sendOverlays(S.pick ? "click to explore on" : "click to explore off"); });
    b.appendChild(section("Clicking the globe", el("label", { class: "wv-row-flex" }, pick, "Clicking a spot shows what is there in What's here")));
    const h = select([["compact", "Compact"], ["tall", "Tall"], ["fill", "Fill the screen"]], S.height, (v) => { S.height = v; localStorage.setItem("daru.wv.height", v); frame.className = "wv-frame wv-h-" + v; });
    b.appendChild(section("Globe size on this page", h));
  }

  // Track: follow an aircraft or satellite, or open street-level photos.
  function tabTrack(b) {
    const kind = select(WV_FOLLOW_KINDS, (S.follow && S.follow.kind) || "satellite", () => syncCockpit());
    const id = input({ placeholder: "25544 or a1b2c3", value: S.follow ? S.follow.id : "", maxlength: "16", spellcheck: "false" });
    const cockpit = el("input", { type: "checkbox" });
    cockpit.checked = !!(S.follow && S.follow.cockpit);
    const cockpitLabel = el("label", { class: "wv-check" }, cockpit, " Cockpit view (ride inside the aircraft)");
    const syncCockpit = () => { const air = kind.value !== "satellite"; cockpit.disabled = !air; if (!air) cockpit.checked = false; cockpitLabel.classList.toggle("off", !air); };
    syncCockpit();
    const follow = (k, i, why) => {
      if (!/^[0-9A-Za-z~_-]{1,16}$/.test(i)) { toast("Use an ICAO hex address (6 characters, e.g. a1b2c3) or a NORAD number (e.g. 25544).", "error"); return; }
      S.follow = { kind: k, id: i.toLowerCase(), cockpit: k !== "satellite" && cockpit.checked }; S.street = null;
      apply(why || "follow " + i); renderTab();
    };
    b.appendChild(section("Follow something", S.follow ? el("div", { class: "notice" }, "Following " + camText() + ". The camera stays on it until you stop.") : null,
      el("div", { class: "wv-grid2" }, field("What", kind), field("ID", id, "Aircraft: ICAO hex from its card in the full app. Satellite: NORAD number.")),
      cockpitLabel,
      el("div", { class: "wv-row-flex" }, button("Follow", () => follow(kind.value, id.value.trim()), "btn-primary btn-sm"),
        S.follow ? button("Stop following", () => { S.follow = null; apply("stop following"); renderTab(); }, "btn-danger btn-sm") : null),
      el("p", { class: "meta" }, "Well-known satellites:"),
      el("div", { class: "wv-chips" }, ...WV_SATS.map(([n, norad]) => chip(n, S.follow && S.follow.id === norad, () => { kind.value = "satellite"; syncCockpit(); follow("satellite", norad, "follow " + n); }, "NORAD " + norad))),
      el("p", { class: "meta" }, "The globe keeps looking for up to 20 seconds; an aircraft that is not transmitting cannot be followed.")));
    const prov = select([["", "Any free source"], ...WV_STREET], (S.street && S.street.provider) || "", () => {});
    const where = select([["look", "Where the camera looks"], ["here", "At these coordinates"]], S.street && S.street.lat != null ? "here" : "look", () => syncWhere());
    const slat = input({ inputmode: "decimal", placeholder: "Latitude", value: S.street && S.street.lat != null ? String(S.street.lat) : String(S.cam.lat) });
    const slon = input({ inputmode: "decimal", placeholder: "Longitude", value: S.street && S.street.lon != null ? String(S.street.lon) : String(S.cam.lon) });
    const coords = el("div", { class: "wv-grid2" }, field("Latitude", slat), field("Longitude", slon));
    const syncWhere = () => { coords.hidden = where.value !== "here"; };
    syncWhere();
    b.appendChild(section("Street-level photos", el("p", { class: "meta" }, "Opens the nearest street photo. Zoom into a street first (Camera: Street or Rooftops) for best results."),
      el("div", { class: "wv-grid2" }, field("Source", prov), field("Where", where)), coords,
      el("div", { class: "wv-row-flex" },
        button("Open photos", () => {
          let la = null, lo = null;
          if (where.value === "here") { la = num(slat.value); lo = num(slon.value); if (la == null || lo == null) { toast("Enter the coordinates for the photos.", "error"); return; } }
          S.street = { provider: prov.value || null, lat: la, lon: lo }; S.follow = null;
          if (prov.value === "google") S.map = "photoreal";
          if (S.cam.alt > 20000) S.cam.alt = 1500;
          apply("street photos"); renderTab();
        }, "btn-primary btn-sm"),
        S.street ? button("Close photos", () => { S.street = null; S.layers.delete("street-level"); apply("close street photos"); renderTab(); }, "btn-danger btn-sm") : null)));
  }

  // Marks: pins, labels, areas, arrows and routes drawn on the globe.
  function tabMarks(b) {
    const used = el("p", { class: "meta" });
    const type = select(WV_MARK_TYPES, localStorage.getItem("daru.wv.marktype") || "pin", (v) => { localStorage.setItem("daru.wv.marktype", v); syncType(); });
    const color = select(WV_COLORS, "primary", () => {});
    const label = input({ maxlength: "120", placeholder: "Text shown with the mark" });
    const target = input({ maxlength: "200", placeholder: "A place name, e.g. Eiffel Tower or Bangladesh" });
    const la = input({ inputmode: "decimal", placeholder: "Latitude" }), lo = input({ inputmode: "decimal", placeholder: "Longitude" });
    const tla = input({ inputmode: "decimal", placeholder: "To latitude" }), tlo = input({ inputmode: "decimal", placeholder: "To longitude" });
    const pts = el("textarea", { rows: "4", placeholder: "One point per line: latitude, longitude (2 to 12 points)" });
    const where = el("div", {}, field("Place name", target, "Or leave empty and give coordinates."), el("div", { class: "wv-grid2" }, field("Latitude", la), field("Longitude", lo)),
      button("Use the camera's spot", () => { la.value = String(S.cam.lat); lo.value = String(S.cam.lon); }));
    const to = el("div", { class: "wv-grid2" }, field("To latitude", tla), field("To longitude", tlo));
    const route = field("Points", pts);
    const syncType = () => {
      const t = type.value;
      target.parentNode.hidden = t === "arrow" || t === "route";
      where.hidden = t === "route"; to.hidden = t !== "arrow"; route.hidden = t !== "route";
    };
    syncType();
    const add = () => {
      if (S.marks.length >= WV_MAX_MARKS) { toast("The globe draws at most 24 marks. Remove one first.", "error"); return; }
      const t = type.value, m = { type: t, color: color.value };
      if (label.value.trim()) m.label = label.value.trim().slice(0, 120);
      if (t === "route") {
        const list = pts.value.split("\n").map((l) => l.match(/(-?\d+(?:\.\d+)?)\s*[, ]\s*(-?\d+(?:\.\d+)?)/)).filter(Boolean).map((x) => ({ latitude: Number(x[1]), longitude: Number(x[2]) }));
        if (list.length < 2 || list.length > 12) { toast("A route needs 2 to 12 points.", "error"); return; }
        m.points = list;
      } else {
        const a = num(la.value), o = num(lo.value);
        if (t !== "arrow" && target.value.trim() && (a == null || o == null)) m.target = target.value.trim().slice(0, 200);
        else if (a != null && o != null && Math.abs(a) <= 90 && Math.abs(o) <= 180) { m.latitude = a; m.longitude = o; }
        else { toast("Give a place name or valid coordinates.", "error"); return; }
        if (t === "arrow") {
          const ta = num(tla.value), tl = num(tlo.value);
          if (ta == null || tl == null || Math.abs(ta) > 90 || Math.abs(tl) > 180) { toast("An arrow needs a start and an end point.", "error"); return; }
          m.toLatitude = ta; m.toLongitude = tl;
        }
      }
      S.marks.push(m); apply("add " + t); renderTab();
    };
    b.appendChild(section("Draw a mark", el("div", { class: "wv-grid2" }, field("Kind", type), field("Colour", color)), field("Label", label), where, to, route,
      el("div", { class: "wv-row-flex" }, button("Add to the globe", add, "btn-primary btn-sm"))));
    const netCount = netMarks().length;
    used.textContent = `${S.marks.length} of ${WV_MAX_MARKS} marks used by you${conn.show ? `, ${netCount} by My network (it uses what is left)` : ""}.`;
    const list = el("div", { class: "wv-mark-list" });
    S.marks.forEach((m, i) => {
      const where = m.points ? `${m.points.length} points` : m.target ? m.target : `${m.latitude}, ${m.longitude}` + (m.toLatitude != null ? ` → ${m.toLatitude}, ${m.toLongitude}` : "");
      list.appendChild(el("div", { class: "wv-mark" }, el("span", { class: "wv-swatch wv-c-" + (m.color || "primary") }),
        el("span", {}, el("b", {}, (WV_MARK_TYPES.find((x) => x[0] === m.type) || [, m.type])[1]), " ", m.label || "", el("small", { class: "meta" }, " " + where)),
        button("Fly", () => { const la = m.latitude ?? (m.points && m.points[0].latitude), lo = m.longitude ?? (m.points && m.points[0].longitude); if (la == null) { toast("This mark is placed by name; the globe frames it when drawn.", "info"); return; } goPlace([m.label || "mark", la, lo, Math.min(S.cam.alt, 300000)]); }),
        button("Remove", () => { S.marks.splice(i, 1); apply("remove mark"); renderTab(); }, "btn-ghost btn-sm")));
    });
    b.appendChild(section("Your marks", used, S.marks.length ? list : el("div", { class: "empty" }, "No marks yet."),
      S.marks.length ? button("Remove all", () => { S.marks = []; apply("clear marks"); renderTab(); }, "btn-danger btn-sm") : null));
  }

  // My network: where this network connects, drawn on the globe.
  function tabNetwork(b) {
    const d = conn.data || {}, pts = d.points || [];
    const check = (label, on, onchange, hint) => { const c = el("input", { type: "checkbox" }); c.checked = on; c.addEventListener("change", () => onchange(c.checked)); return el("label", { class: "wv-check" }, c, " " + label, hint ? el("small", { class: "meta" }, " " + hint) : null); };
    const home = myLocation();
    const max = el("input", { type: "range", min: "0", max: "24", value: String(S.net.max), "aria-label": "Most marks" });
    const maxOut = el("b", {}, String(S.net.max));
    max.addEventListener("input", () => { maxOut.textContent = max.value; });
    max.addEventListener("change", () => { S.net.max = Number(max.value); apply("network marks: " + S.net.max); });
    b.appendChild(section("On the globe",
      check("Show where my network connects", conn.show, (v) => { conn.show = v; localStorage.setItem("daru.wv.conn", v ? "1" : "0"); apply(v ? "show my network" : "hide my network"); }),
      check("Only addresses on a blocklist", S.net.onlyBad, (v) => { S.net.onlyBad = v; apply(v ? "network: blocklisted only" : "network: all"); }, "(red marks)"),
      check("Draw arrows from home", S.net.arrows, (v) => { S.net.arrows = v; apply(v ? "network arrows on" : "network arrows off"); }, home ? "" : "(set home first)"),
      field("Most marks for my network", el("div", { class: "wv-slider" }, max, maxOut), "The globe draws 24 marks in all; your own marks come first.")));
    const hl = input({ inputmode: "decimal", placeholder: "Latitude", value: home ? String(home.lat) : "" });
    const ho = input({ inputmode: "decimal", placeholder: "Longitude", value: home ? String(home.lon) : "" });
    b.appendChild(section("Home", el("p", { class: "meta" }, home ? `Home is set to ${home.lat}, ${home.lon} (saved in this browser only).` : "Home is not set. Arrows start from home."),
      el("div", { class: "wv-grid2" }, field("Latitude", hl), field("Longitude", ho)),
      el("div", { class: "wv-row-flex" },
        button("Save home", () => { const a = num(hl.value), o = num(ho.value); if (a == null || o == null || Math.abs(a) > 90 || Math.abs(o) > 180) { toast("Enter valid coordinates.", "error"); return; } localStorage.setItem("daru.wv.home", JSON.stringify({ lat: Math.round(a * 100) / 100, lon: Math.round(o * 100) / 100 })); apply("home set"); renderTab(); }, "btn-primary btn-sm"),
        button("Use this device", () => {
          if (!navigator.geolocation) { toast("This browser cannot share its location.", "error"); return; }
          navigator.geolocation.getCurrentPosition((pos) => { localStorage.setItem("daru.wv.home", JSON.stringify({ lat: Math.round(pos.coords.latitude * 100) / 100, lon: Math.round(pos.coords.longitude * 100) / 100 })); apply("home set"); renderTab(); },
            (err) => toast("Location not shared: " + err.message, "error"), { timeout: 15000 });
        }),
        home ? button("Fly home", () => goPlace(["Home", home.lat, home.lon, 40000])) : null,
        home ? button("Forget home", () => { localStorage.removeItem("daru.wv.home"); apply("home cleared"); renderTab(); }, "btn-ghost btn-sm") : null)));
    const period = select([["60", "Last hour"], ["360", "Last 6 hours"], ["1440", "Last 24 hours"], ["10080", "Last 7 days"]], String(conn.minutes), (v) => { conn.minutes = Number(v); localStorage.setItem("daru.wv.minutes", v); refreshConn().then(() => tab === "network" && renderTab()); });
    const bad = pts.filter((p) => p.bad && p.bad.length);
    const byCountry = new Map();
    for (const p of pts) { if (!p.place || !(p.place.lat || p.place.lon)) continue; const k = p.place.country || p.place.iso || "Unknown"; const g = byCountry.get(k) || { n: 0, p }; g.n += p.count || 1; byCountry.set(k, g); }
    const top = [...byCountry.entries()].sort((a, b2) => b2[1].n - a[1].n).slice(0, 12);
    b.appendChild(section("What it found", el("div", { class: "wv-row-flex" }, period, button("Refresh", () => refreshConn().then(() => tab === "network" && renderTab()))),
      el("p", { class: "meta" }, `${pts.length} outside addresses, ${byCountry.size} countries, ${bad.length} on a blocklist.`),
      bad.length ? el("div", { class: "wv-chips" }, ...bad.slice(0, 10).map((p) => chip("⚠ " + p.ip + (p.place.city ? " · " + p.place.city : ""), false, () => goPlace([p.ip, p.place.lat, p.place.lon, 400000]), "On " + p.bad.join(", ")))) : null,
      top.length ? el("div", { class: "wv-chips" }, ...top.map(([c, g]) => chip(`${c} ${fmtNum(g.n)}`, false, () => goPlace([c, g.p.place.lat, g.p.place.lon, 2500000]), "Fly there"))) : el("div", { class: "empty" }, "No placed connections yet."),
      el("p", { class: "meta" }, "The full table is below the globe.")));
  }

  // Saved views, export and import, links to the full app.
  const snapshot = () => ({ cam: { ...S.cam }, layers: [...S.layers], style: S.style, map: S.map, marks: S.marks.map((m) => ({ ...m })), follow: S.follow, street: S.street, conn: conn.show, overlays: [...S.overlays], mapStyle: S.mapStyle, styleOpacity: S.styleOpacity });
  const restore = (v) => {
    if (v.cam) S.cam = Object.assign({ name: "Saved", lat: 20, lon: 10, alt: 20000000, heading: 0, pitch: -90 }, v.cam);
    S.layers = new Set((v.layers || []).filter((id) => WV_LAYER_INFO.has(id)));
    S.style = WV_STYLES.some((s) => s[0] === v.style) ? v.style : "normal";
    S.map = WV_MAPS.some((m) => m[0] === v.map) ? v.map : "";
    S.marks = Array.isArray(v.marks) ? v.marks.filter((m) => m && m.type).slice(0, WV_MAX_MARKS) : [];
    S.follow = v.follow && v.follow.kind ? v.follow : null; S.street = v.follow ? null : v.street || null;
    if (typeof v.conn === "boolean") { conn.show = v.conn; localStorage.setItem("daru.wv.conn", v.conn ? "1" : "0"); }
    if (Array.isArray(v.overlays)) S.overlays = v.overlays.filter((id) => WV_OVERLAY_IDS.has(id));
    if (typeof v.mapStyle === "string") S.mapStyle = WV_MAP_STYLES.some((m) => m[0] === v.mapStyle) ? v.mapStyle : "";
    if (Number.isFinite(v.styleOpacity)) S.styleOpacity = Math.min(1, Math.max(0.1, v.styleOpacity));
    sendOverlays("map layers");
  };
  const fullAppLink = () => {
    const p = new URLSearchParams({ v: "2", lat: S.cam.lat.toFixed(4), lon: S.cam.lon.toFixed(4), alt: String(Math.round(S.cam.alt)), heading: String(S.cam.heading), pitch: String(S.cam.pitch), roll: "0", style: WV_STYLE_URL[S.style] || "normal" });
    if (S.map) p.set("map", S.map);
    return fullURL.replace(/#.*$/, "") + "#" + p.toString();
  };
  function tabSaved(b) {
    const name = input({ placeholder: "Name this view, e.g. Gulf shipping", maxlength: "60" });
    b.appendChild(section("Save this view", el("p", { class: "meta" }, "Saves layers, look, map, camera, marks and what is followed, in this browser."),
      el("div", { class: "wv-row-flex" }, name, button("Save", () => {
        const n = name.value.trim() || camText();
        S.saved = S.saved.filter((s) => s.name !== n); S.saved.unshift({ name: n, at: new Date().toISOString(), view: snapshot() }); S.saved = S.saved.slice(0, 50);
        persist(); log("Saved view: " + n, "ok"); renderTab();
      }, "btn-primary btn-sm"))));
    const list = el("div", { class: "wv-mark-list" });
    S.saved.forEach((s, i) => list.appendChild(el("div", { class: "wv-mark" },
      el("span", {}, el("b", {}, s.name), el("small", { class: "meta" }, " " + (s.view.layers || []).length + " layers · " + timeAgo(s.at))),
      button("Load", () => { restore(s.view); apply("load " + s.name); renderTab(); }, "btn-primary btn-sm"),
      button("Delete", () => { S.saved.splice(i, 1); persist(); renderTab(); }))));
    const file = el("input", { type: "file", accept: "application/json,.json", hidden: "" });
    file.addEventListener("change", async () => {
      try {
        const data = JSON.parse(await file.files[0].text());
        const views = Array.isArray(data.saved) ? data.saved : Array.isArray(data) ? data : [];
        const ok = views.filter((s) => s && typeof s.name === "string" && s.view && typeof s.view === "object");
        S.saved = [...ok, ...S.saved].slice(0, 50); persist(); toast(`Imported ${ok.length} view${ok.length === 1 ? "" : "s"}.`, "info"); renderTab();
      } catch (ex) { toast("That file is not a Daru world view export.", "error"); }
    });
    b.appendChild(section("Saved views (" + S.saved.length + ")", S.saved.length ? list : el("div", { class: "empty" }, "Nothing saved yet."),
      el("div", { class: "wv-row-flex" },
        button("Export", () => { const a = el("a", { href: URL.createObjectURL(new Blob([JSON.stringify({ kind: "daru-worldview", saved: S.saved }, null, 2)], { type: "application/json" })), download: "daru-world-views.json" }); a.click(); setTimeout(() => URL.revokeObjectURL(a.href), 5000); }),
        button("Import", () => file.click()), file)));
    b.appendChild(section("Share and reset",
      el("div", { class: "wv-row-flex" },
        el("a", { class: "btn-ghost btn-sm", href: fullAppLink(), target: "_blank", rel: "noopener" }, "Open this view in the full app"),
        button("Copy full-app link", () => copyText(fullAppLink())),
        button("Reset everything", () => { if (!confirm("Reset layers, look, map, camera and marks to the defaults? Saved views are kept.")) return; restore({ layers: ["flights", "satellites"], style: "normal", map: "", marks: [] }); S.cam = { name: "World", lat: 20, lon: 10, alt: 20000000, heading: 0, pitch: -90 }; apply("reset"); renderTab(); }, "btn-danger btn-sm")),
      el("p", { class: "meta" }, "Full-app links carry the camera, look and map. They open only for people signed in to Daru.")));
  }

  function tabActivity(b) {
    b.appendChild(section("What the globe did", el("p", { class: "meta" }, "Each change is sent to the globe, which says what worked. Layers or maps that need a key show up here."),
      logBox, button("Clear", () => { logBox.innerHTML = ""; })));
  }

  // --- page layout ---
  // Through the gateway, a reload asks for a new ticket: the old globe
  // session ends whenever Daru restarts, and reusing it would leave the
  // frame on a "session has ended" page that never reports ready.
  const reload = async () => {
    ready = false; setStatus("busy", "Reloading the globe..."); watchLoad();
    let src = new URL("?embed=1", base).toString();
    if (viaGateway) {
      try { src = (await API.post("/api/worldview/ticket", {})).url; }
      catch (ex) { setStatus("warn", "Could not reopen the globe: " + ex.message); log("Reload failed: " + ex.message, "warn"); return; }
    }
    frame.src = src; log("Globe reloaded");
  };
  const toolbar = el("div", { class: "wv-toolbar" },
    el("div", { class: "wv-status" }, dot, statusText),
    el("div", { class: "wv-actions" },
      button("Reload globe", reload),
      button("Full screen", () => frame.requestFullscreen && frame.requestFullscreen()),
      el("a", { class: "btn-ghost btn-sm", href: fullURL, target: "_blank", rel: "noopener", onclick: (e) => { e.currentTarget.href = fullAppLink(); } }, "Open the full app")));
  const side = el("aside", { class: "wv-side card" }, tabBar, tabBody);
  const main = el("div", { class: "wv-main" }, toolbar, summary, frame);
  view.appendChild(el("div", { class: "wv-layout" }, main, side));
  view.appendChild(connBox);
  drawSummary();
  renderTab();
  refreshConn();
  view.appendChild(el("p", { class: "meta" }, "Inside Daru the globe runs in its clean view, steered from the panel. The full app (new tab) adds search, voice questions, item cards, nearby contacts, the scene director, recent satellite imagery, the SDR tools and its settings, including the API keys some layers need. Data comes from public sources; some layers are estimates, and the app says so."));
}

// ===================== REPORT =====================
// One page that sums up the state of everything, ready to print or save as PDF.
async function renderReport(view) {
  const range = (location.hash.split("/")[2] || "7d").toLowerCase();
  const rng = OV_RANGES.some((r) => r[0] === range) ? range : "7d";
  view.appendChild(pageHead("Report", "A one-page summary to print, save as PDF, or hand to someone",
    [...OV_RANGES.map(([v, l]) => el("a", { class: "btn-ghost btn-sm no-print" + (v === rng ? " on" : ""), href: "#/report/" + v }, l)),
      el("button", { class: "btn-primary btn-sm no-print", onclick: () => window.print() }, "Print or save as PDF")]));
  const body = el("div", { class: "report" }, el("div", { class: "empty" }, "Building the report..."));
  view.appendChild(body);
  const [ovR, assetsR, reconR, changesR] = await Promise.allSettled([API.get("/api/overview?range=" + rng), API.get("/api/assets"), API.get("/api/recon/overview"), API.get("/api/assets/changes?days=" + ({ "1h": 1, "24h": 1, "7d": 7, "30d": 30 }[rng] || 7))]);
  body.innerHTML = "";
  const ov = ovR.status === "fulfilled" ? ovR.value.overview || {} : {};
  const assets = assetsR.status === "fulfilled" ? assetsR.value.assets || [] : [];
  const rc = reconR.status === "fulfilled" ? reconR.value : {};
  const changes = changesR.status === "fulfilled" ? changesR.value.changes || [] : [];
  const n = ov.notable || {}, ev = ov.events || {}, re = ov.recon || {}, au = ov.auth || {};
  const sev = n.open_by_severity || {};
  const label = (OV_RANGES.find((r) => r[0] === rng) || [, rng])[1];
  const urgent = (sev.critical || 0) + (sev.high || 0);
  body.appendChild(el("div", { class: "rp-head" }, el("h1", {}, "Security report"),
    el("div", { class: "meta" }, `${label} · generated ${new Date().toLocaleString()} · ${ME.username}`)));
  body.appendChild(el("div", { class: "rp-verdict " + (urgent ? "bad" : (n.open || 0) ? "warn" : "ok") },
    urgent ? `Action needed: ${urgent} serious incident${urgent > 1 ? "s are" : " is"} open.` : (n.open || 0) ? `${n.open} incident${n.open > 1 ? "s" : ""} open, none serious.` : "All clear: no open incidents."));
  const kv = (pairs) => el("table", { class: "rp-kv" }, ...pairs.map(([k, v]) => el("tr", {}, el("th", {}, k), el("td", {}, String(v ?? "-")))));
  body.appendChild(el("div", { class: "rp-grid" },
    el("section", {}, el("h2", {}, "Incidents"), kv([["New in period", fmtNum(n.new_in_range || 0)], ["Open now", fmtNum(n.open || 0)], ["Critical / high open", `${sev.critical || 0} / ${sev.high || 0}`], ["Medium / low open", `${sev.medium || 0} / ${sev.low || 0}`], ["Unassigned", fmtNum(n.unassigned || 0)], ["Average time to close", n.avg_close_seconds ? fmtDuration(n.avg_close_seconds) : "-"]])),
    el("section", {}, el("h2", {}, "Network"), kv([["Known devices", fmtNum(re.assets || assets.length)], ["Online", fmtNum(re.assets_up || 0)], ["New in period", fmtNum(re.assets_new || 0)], ["Trusted", fmtNum(assets.filter((a) => a.trusted).length)], ["Scans run", fmtNum(re.scans || 0)], ["Scan findings, total", fmtNum(rc.total_findings || 0)]])),
    el("section", {}, el("h2", {}, "Logs"), kv([["Events", fmtNum(ev.total || 0)], ["Error-like events", fmtNum(ev.error_like || 0)], ["Devices sending logs", fmtNum(ev.hosts || 0)], ["Kinds of log", fmtNum(ev.sourcetypes || 0)]])),
    el("section", {}, el("h2", {}, "Access to Daru"), kv([["Sign-ins", fmtNum(au.logins || 0)], ["Failed sign-ins", fmtNum(au.login_failures || 0)], ["Users", fmtNum(au.users || 0)], ["Users with two-factor", fmtNum(au.users_totp || 0)]]))));
  if ((n.top_rules || []).length) {
    body.appendChild(el("h2", {}, "Most common incidents"));
    body.appendChild(ovTable(["Rule", "Count"], n.top_rules.slice(0, 10).map((c) => ({ cells: [c.key, fmtNum(c.count)] }))));
  }
  const risky = (rc.top_hosts || []).filter((h) => (h.critical || 0) + (h.high || 0) + (h.medium || 0) > 0);
  body.appendChild(el("h2", {}, "Devices with problems"));
  body.appendChild(risky.length ? ovTable(["Device", "Critical", "High", "Medium"], risky.slice(0, 15).map((h) => ({ cells: [h.host, String(h.critical || 0), String(h.high || 0), String(h.medium || 0)] })))
    : el("p", {}, "No device has a medium or worse finding."));
  body.appendChild(el("h2", {}, "What changed"));
  body.appendChild(changes.length ? ovTable(["When", "Change", "Device", "Detail"], changes.slice(0, 25).map((c) => ({ cells: [timeAgo(c.created_at), (CHANGE_TEXT[c.rule_name] || [c.rule_name])[0], c.entity, c.detail] })))
    : el("p", {}, "Nothing changed on the network in this period."));
  body.appendChild(el("h2", {}, "Device inventory"));
  body.appendChild(ovTable(["Address", "Name", "Maker", "Type / OS", "Open ports", "Status", "Trusted"], assets.slice(0, 200).map((a) => ({ cells: [a.ip, a.label || a.hostname || "-", cleanVendor(a.vendor) || "-", el("td", { class: "ov-wrap" }, a.os || "-"), el("td", { class: "ov-wrap" }, String(a.open_ports || "-").replace(/,/g, ", ")), a.status, a.trusted ? "yes" : "no"] }))));
}

// ===================== CONNECTIONS ON THE GLOBE =====================
// Where this computer (and, with the network monitor, the rest of the
// network) talks to on the internet, placed with an offline database.
async function loadConnections(minutes) {
  return API.get("/api/geo/connections?minutes=" + minutes);
}

function myLocation() {
  try { const v = JSON.parse(localStorage.getItem("daru.wv.home") || "null"); return v && Number.isFinite(v.lat) ? v : null; } catch (_) { return null; }
}

// connectionAnnotations turns the busiest and the bad destinations into
// globe marks: red for blocklisted, cyan for the rest, arrows from home.
function connectionAnnotations(points, home, opts = {}) {
  const placed = points.filter((p) => p.place && (p.place.lat || p.place.lon));
  const bad = placed.filter((p) => p.bad && p.bad.length);
  const rest = placed.filter((p) => !(p.bad && p.bad.length));
  // Group by city so one busy region does not use every mark.
  const byCity = new Map();
  for (const p of rest) {
    const k = (p.place.city || "") + "|" + (p.place.iso || "");
    const g = byCity.get(k) || { place: p.place, count: 0, ips: [], programs: new Set() };
    g.count += p.count; g.ips.push(p.ip); (p.programs || "").split(", ").filter(Boolean).forEach((x) => g.programs.add(x));
    byCity.set(k, g);
  }
  const groups = [...byCity.values()].sort((a, b) => b.count - a.count);
  const out = [];
  const budget = Math.max(0, Math.min(24, opts.max ?? 24));
  if (!budget) return [];
  if (home) out.push({ type: "pin", latitude: home.lat, longitude: home.lon, label: "Home", color: "green" });
  for (const p of bad) {
    if (out.length >= budget) break;
    const label = `BLOCKLISTED ${p.ip} ${p.place.city || p.place.country || ""}`.trim().slice(0, 120);
    out.push(home ? { type: "arrow", latitude: home.lat, longitude: home.lon, toLatitude: p.place.lat, toLongitude: p.place.lon, label, color: "red" }
      : { type: "pin", latitude: p.place.lat, longitude: p.place.lon, label, color: "red" });
  }
  for (const g of opts.onlyBad ? [] : groups) {
    if (out.length >= budget) break;
    const progs = [...g.programs].slice(0, 2).join(", ");
    const label = `${g.place.city || g.place.country || "?"}${g.place.iso ? ", " + g.place.iso : ""}: ${g.ips.length} address${g.ips.length > 1 ? "es" : ""}${progs ? " (" + progs + ")" : ""}`.slice(0, 120);
    out.push(home && out.length < 12 ? { type: "arrow", latitude: home.lat, longitude: home.lon, toLatitude: g.place.lat, toLongitude: g.place.lon, label, color: "cyan" }
      : { type: "pin", latitude: g.place.lat, longitude: g.place.lon, label, color: "cyan" });
  }
  return out;
}

function connectionsTable(data) {
  const pts = data.points || [];
  if (!pts.length) return el("div", { class: "empty" }, "No outside connections recorded in this period yet. Daru records this computer's connections every minute; with the network monitor on, the whole network's are included.");
  return ovTable(["Address", "Where", "Program", "From device", "Ports", "Times seen", "Blocklist"], pts.slice(0, 150).map((p) => ({
    cells: [el("span", { class: "mono" }, p.ip), [p.place.city, p.place.country].filter(Boolean).join(", ") || "unknown", p.programs || "-", p.devices || "-", p.ports || "-", fmtNum(p.count),
      p.bad && p.bad.length ? el("span", { class: "badge sev-high" }, p.bad.join(", ")) : "clean"] })));
}

// ===================== ADMIN: THREAT FEEDS =====================
async function adminIntel(body) {
  body.appendChild(el("div", { class: "notice" }, "Daru downloads free public lists of dangerous internet addresses and domains twice a day: malware servers, botnet controllers, phishing sites and attackers. Every minute it checks new events (this computer's connections, and the network monitor's DNS lookups and traffic) against them, and raises a high incident on a match. Nothing about your network is sent anywhere; the lists are only downloaded."));
  let r;
  try { r = await API.get("/api/intel"); } catch (ex) { body.appendChild(el("div", { class: "empty" }, ex.message)); return; }
  if (!r.enabled) { body.appendChild(el("div", { class: "empty" }, "Threat feeds are turned off (DARU_INTEL=0).")); return; }
  const st = r.status || {};
  const total = (st.feeds || []).reduce((a, f) => a + (f.count || 0), 0);
  body.appendChild(el("div", { class: "stat-row" }, statCard(total, "Known-bad entries"), statCard((st.feeds || []).filter((f) => f.count).length + " / " + (st.feeds || []).length, "Feeds loaded"),
    statCard(st.updating ? "Now" : st.last_run ? timeAgo(st.last_run) : "Starting", "Last update")));
  const upd = el("button", { class: "btn-ghost btn-sm" }, st.updating ? "Updating..." : "Update now");
  upd.disabled = !!st.updating;
  upd.addEventListener("click", async () => { try { await API.post("/api/intel/update", {}); upd.textContent = "Updating..."; upd.disabled = true; toast("Downloading the lists. This takes a minute.", "info"); } catch (ex) { toast(ex.message, "error"); } });
  body.appendChild(el("div", { class: "toolbar", style: "margin:12px 0" }, upd));
  body.appendChild(ovTable(["List", "What it contains", "Kind", "Entries", "Updated"], (st.feeds || []).map((f) => ({
    cells: [el("a", { href: f.url, target: "_blank", rel: "noopener noreferrer" }, f.name), f.about, f.kind === "ip" ? "addresses" : "domains", f.error ? el("span", { class: "badge sev-medium", title: f.error }, "error") : fmtNum(f.count || 0), f.updated ? timeAgo(f.updated) : "-"] }))));
  const q = el("input", { placeholder: "e.g. 185.220.101.1, example.com", "aria-label": "Addresses or domains to check", style: "flex:1;min-width:240px" });
  const res = el("div", {});
  const go = async () => {
    res.innerHTML = "";
    try {
      const x = await API.get("/api/intel/check?q=" + encodeURIComponent(q.value));
      res.appendChild(ovTable(["Value", "Verdict", "Where"], x.results.map((it) => ({ cells: [el("span", { class: "mono" }, it.value),
        it.bad ? el("span", { class: "badge sev-high" }, "on " + it.sources.join(", ")) : el("span", { class: "badge sev-low" }, "not listed"),
        it.place ? [it.place.city, it.place.country].filter(Boolean).join(", ") : "-"] }))));
    } catch (ex) { res.appendChild(el("div", { class: "empty" }, ex.message)); }
  };
  q.addEventListener("keydown", (e) => { if (e.key === "Enter") go(); });
  body.appendChild(el("h3", { class: "section-title" }, "Check an address or domain"));
  body.appendChild(el("div", { class: "toolbar", style: "gap:8px;flex-wrap:wrap" }, q, el("button", { class: "btn-primary btn-sm", onclick: go }, "Check")));
  body.appendChild(res);
}

// ===================== ADMIN: NETWORK MONITOR =====================
async function adminIDS(body) {
  body.appendChild(el("div", { class: "notice" }, "The network monitor (Suricata) watches network traffic all the time with over 40,000 detection rules: malware calling home, attacks, scans against you, risky protocols and known-bad sites. Its alerts become incidents, and its DNS lookups, web and TLS connections become searchable events. On Wi-Fi it can only see this computer's own traffic plus broadcasts; to watch every device, connect this computer to a switch mirror port or run it on the router."));
  let r;
  try { r = await API.get("/api/ids"); } catch (ex) { body.appendChild(el("div", { class: "empty" }, ex.message)); return; }
  const st = r.stats || {};
  body.appendChild(el("div", { class: "stat-row" },
    statCard(!r.enabled ? "Off" : st.readable ? (st.events ? "Running" : "Waiting for traffic") : "Not set up", "Network monitor"),
    statCard(st.events || 0, "Records read"), statCard(st.alerts || 0, "Alerts"), statCard(st.last_event ? timeAgo(st.last_event) : "-", "Last record")));
  if (st.error) {
    body.appendChild(el("div", { class: "card nt-sec" }, el("h3", {}, "Set it up (one time)"),
      el("p", {}, "Installing Suricata needs administrator rights, so run this once in a terminal on this computer:"),
      el("pre", { class: "mono setup-cmd" }, "sudo bash ~/.daru/components/setup-suricata.sh"),
      el("p", { class: "meta" }, "It installs Suricata, downloads the free Emerging Threats rules, keeps them updated daily, starts the monitor on your network card, and lets Daru read its log. Daru picks it up within 30 seconds."),
      el("p", { class: "meta" }, "Status: " + st.error)));
  }
  const types = Object.entries(st.by_type || {}).sort((a, b) => b[1] - a[1]);
  if (types.length) body.appendChild(ovTable(["Record type", "Count"], types.map(([k, v]) => ({ cells: [k, fmtNum(v)] }))));
  const quick = [["Alerts", "search index=ids sourcetype=suricata:alert | table _time severity alert_signature src_ip dest_ip dest_port"],
    ["Alerts by rule", "search index=ids sourcetype=suricata:alert | stats count by alert_signature | sort -count"],
    ["Websites visited (TLS)", "search index=ids sourcetype=suricata:tls | stats count by tls_sni | sort -count"],
    ["DNS lookups", "search index=ids sourcetype=suricata:dns | stats count by dns_query | sort -count"],
    ["Busiest devices", "search index=ids sourcetype=suricata:flow | stats count by src_ip | sort -count"],
    ["Odd traffic (anomalies)", "search index=ids sourcetype=suricata:anomaly | stats count by anomaly_event | sort -count"]];
  body.appendChild(el("div", { class: "toolbar", style: "flex-wrap:wrap;gap:8px;margin:14px 0" }, el("b", {}, "Look at: "),
    ...quick.map(([l, q]) => el("button", { class: "btn-ghost btn-sm", onclick: () => ovSearch(q) }, l))));
}

// ===================== ADMIN: PHONE ACCESS =====================
async function adminLAN(body) {
  let r;
  try { r = await API.get("/api/admin/lan"); } catch (ex) { body.appendChild(el("div", { class: "empty" }, ex.message)); return; }
  if (!r.enabled) {
    body.appendChild(el("div", { class: "notice" }, "Phone access is off. Set DARU_LAN_LISTEN (for example 0.0.0.0:8443) and DARU_LAN_ALLOW (your home network, for example 192.168.2.0/24) in ~/.daru/daru.env and restart Daru."));
    return;
  }
  body.appendChild(el("div", { class: "notice" }, "Open Daru on your phone or another computer at home. The connection is encrypted, and Daru only answers devices on " + r.allow.join(", ") + "; on any other network (a cafe, work) it does not respond at all. Sign-in, two-factor and roles work the same as here."));
  body.appendChild(el("div", { class: "card nt-sec" }, el("h3", {}, "1. Open this address on your phone"),
    ...(r.urls || []).map((u) => el("p", {}, el("code", { class: "big-url" }, u))),
    el("p", { class: "meta" }, "Or, on many phones: ", el("code", {}, r.name_url), ". The phone must be on the same Wi-Fi.")));
  body.appendChild(el("div", { class: "card nt-sec" }, el("h3", {}, "2. Remove the security warning (once per phone)"),
    el("p", {}, "The first time, the phone warns that the certificate is not trusted, because Daru made its own. To fix it for good, open the address above, then download ", el("a", { href: r.ca_url }, "Daru's home certificate"), " on the phone and install it:"),
    el("ul", {},
      el("li", {}, el("b", {}, "iPhone: "), "Settings, Profile Downloaded, Install. Then Settings, General, About, Certificate Trust Settings, turn on \"Daru home CA\"."),
      el("li", {}, el("b", {}, "Android: "), "Settings, Security, Encryption and credentials, Install a certificate, CA certificate, pick the downloaded file.")),
    el("p", { class: "meta" }, "This certificate can only vouch for private home addresses, never for real websites, so installing it cannot be abused to spy on your normal browsing. Fingerprint (SHA-256): ", el("code", { class: "fp" }, (r.ca_fingerprint || "").replace(/(..)(?!$)/g, "$1:")))));
  body.appendChild(el("div", { class: "card nt-sec" }, el("h3", {}, "Good to know"),
    el("ul", {},
      el("li", {}, "Turn on two-factor sign-in (Account page) before using Daru from other devices."),
      el("li", {}, "The World view globe runs only on this computer; on a phone the page shows your connections without the globe."),
      el("li", {}, "If this computer gets a new address at home, the old link stops working; the name link keeps working."))));
}

// ===================== READY-MADE DASHBOARDS =====================
const STARTER_DASHBOARDS = [
  { name: "This computer", panels: [
    { title: "Activity by kind", query: "search index=system | timechart span=1h count by category", type: "viz", earliest: "-24h" },
    { title: "Failed sign-ins", query: "search index=system category=auth_failure | stats count by user, src_ip | sort -count", type: "table", earliest: "-7d" },
    { title: "Sudo commands", query: "search index=system category=sudo | table _time user _raw", type: "table", earliest: "-7d" },
    { title: "Errors by program", query: "search index=system level=error OR level=critical OR level=alert OR level=emergency | stats count by program | sort -count", type: "viz", earliest: "-24h" },
    { title: "Service failures", query: "search index=system category=service_failure | table _time unit _raw", type: "table", earliest: "-7d" },
    { title: "Programs listening for connections", query: "search index=system sourcetype=listening_port | stats latest(_time) as last_seen by program, proto, port, bind", type: "table", earliest: "-24h" },
    { title: "Where this computer connects", query: "search index=system sourcetype=connection | stats count by program | sort -count", type: "viz", earliest: "-24h" },
    { title: "USB devices plugged in", query: "search index=system category=usb | table _time _raw", type: "table", earliest: "-7d" },
  ] },
  { name: "Network monitor", panels: [
    { title: "Alerts over time", query: "search index=ids sourcetype=suricata:alert | timechart span=1h count by severity", type: "viz", earliest: "-24h" },
    { title: "Top alert rules", query: "search index=ids sourcetype=suricata:alert | stats count by alert_signature | sort -count", type: "table", earliest: "-7d" },
    { title: "Most visited sites (TLS)", query: "search index=ids sourcetype=suricata:tls | stats count by tls_sni | sort -count", type: "table", earliest: "-24h" },
    { title: "DNS lookups", query: "search index=ids sourcetype=suricata:dns | stats count by dns_query | sort -count", type: "table", earliest: "-24h" },
    { title: "Traffic by app protocol", query: "search index=ids sourcetype=suricata:flow | stats count by app_proto | sort -count", type: "viz", earliest: "-24h" },
    { title: "Anomalies", query: "search index=ids sourcetype=suricata:anomaly | stats count by anomaly_event | sort -count", type: "table", earliest: "-7d" },
  ] },
  { name: "Threats and connections", panels: [
    { title: "Connections by program", query: "search index=system sourcetype=connection | timechart span=1h count by program", type: "viz", earliest: "-24h" },
    { title: "Outside addresses contacted", query: "search index=system sourcetype=connection | stats count by remote_ip, program | sort -count", type: "table", earliest: "-24h" },
    { title: "Ports contacted", query: "search index=system sourcetype=connection | stats count by remote_port | sort -count", type: "viz", earliest: "-24h" },
  ] },
];

async function addStarterDashboards() {
  let have = [];
  try { have = ((await API.get("/api/dashboards")).dashboards || []).map((d) => d.name); } catch (_) {}
  let made = 0;
  for (const d of STARTER_DASHBOARDS) {
    if (have.includes(d.name)) continue;
    try { await API.post("/api/dashboards", { name: d.name, definition: JSON.stringify({ panels: d.panels }) }); made++; }
    catch (ex) { toast(`Could not create ${d.name}: ${ex.message}`, "error"); }
  }
  toast(made ? `Added ${made} ready-made dashboard${made > 1 ? "s" : ""}` : "The ready-made dashboards are already there", "info");
  return made;
}

// ===================== OVERVIEW =====================
// The home page: one request to /api/overview, rendered as a health strip,
// KPI tiles with trends, the event timeline, breakdowns, the incident and
// alert queues, recon posture, tool readiness, and (for admins) system,
// storage, and sign in activity. It refreshes itself every 30 seconds.
const OV_RANGES = [["1h", "1 hour", "-60m"], ["24h", "24 hours", "-24h"], ["7d", "7 days", "-7d"], ["30d", "30 days", "-30d"]];
const ovState = { range: "24h", auto: true, timer: null, seq: 0 };
const SEV_ORDER = ["critical", "high", "medium", "low", "info"];
const SEV_COLOR = { critical: "var(--red)", high: "#e07b67", medium: "var(--amber)", low: "var(--green)", info: "var(--info)" };

const ovStr = (v) => (v == null ? "" : String(v));
const ovNum = (n) => fmtNum(Number(n) || 0);

// fmtDuration turns seconds into "45s", "12m", "3h 20m", "2d 4h".
function fmtDuration(sec) {
  sec = Math.round(Number(sec) || 0);
  if (sec <= 0) return "-";
  if (sec < 60) return sec + "s";
  if (sec < 3600) return Math.round(sec / 60) + "m";
  if (sec < 86400) { const h = Math.floor(sec / 3600), m = Math.round((sec % 3600) / 60); return h + "h" + (m ? " " + m + "m" : ""); }
  const d = Math.floor(sec / 86400), h = Math.round((sec % 86400) / 3600);
  return d + "d" + (h ? " " + h + "h" : "");
}

// fmtLag shows ingest latency in ms or seconds.
function fmtLag(ms) {
  ms = Number(ms) || 0;
  if (ms <= 0) return "-";
  if (ms < 1000) return Math.round(ms) + " ms";
  if (ms < 60000) return (ms / 1000).toFixed(1) + " s";
  return fmtDuration(ms / 1000);
}

// ovSearch opens Search with a query already run.
function ovSearch(query) {
  const r = OV_RANGES.find((x) => x[0] === ovState.range);
  searchState.query = query;
  searchState.earliest = r ? r[2] : "-24h";
  location.hash = "#/search";
}

// ovQuote quotes a value for the query language when it needs it.
const ovQuote = (v) => (/^[A-Za-z0-9_.:\-\/]+$/.test(v) ? v : '"' + String(v).replace(/(["\\])/g, "\\$1") + '"');

// ovDelta is the trend badge: change against the previous window.
function ovDelta(cur, prev, upIsBad) {
  cur = Number(cur) || 0; prev = Number(prev) || 0;
  if (!prev && !cur) return el("span", { class: "ov-delta flat" }, "no change");
  if (!prev) return el("span", { class: "ov-delta " + (upIsBad ? "bad" : "good") }, "new");
  const pct = Math.round(((cur - prev) / prev) * 100);
  if (pct === 0) return el("span", { class: "ov-delta flat" }, "0% vs prev");
  const up = pct > 0;
  const cls = up === !!upIsBad ? "bad" : "good";
  return el("span", { class: "ov-delta " + cls, title: `Previous window: ${ovNum(prev)}` }, (up ? "▲ " : "▼ ") + Math.abs(pct) + "% vs prev");
}

// ovKpi is a KPI tile: label, value, an optional trend, a sub line, a spark.
function ovKpi({ label, value, delta, sub, spark, tone, onclick, title }) {
  const [tip, helpText] = ovHelp(label);
  const num = el("div", { class: "ov-kpi-n" }, typeof value === "number" ? ovNum(value) : ovStr(value) || "-");
  if (typeof value === "number") num.setAttribute("data-count", String(value));
  const tile = el("div", { class: "ov-kpi" + (tone ? " tone-" + tone : "") + (onclick ? " clickable" : ""), title: title || "" },
    el("div", { class: "ov-kpi-l" }, el("span", {}, label), tip),
    num,
    el("div", { class: "ov-kpi-sub" }, delta || null, sub ? el("span", {}, sub) : null), helpText);
  if (spark && spark.length > 1 && spark.some((v) => v > 0)) tile.appendChild(sparkline(spark, "ov-spark"));
  if (onclick) { tile.addEventListener("click", onclick); tile.setAttribute("role", "link"); tile.tabIndex = 0; tile.addEventListener("keydown", (e) => { if (e.key === "Enter") onclick(); }); }
  return tile;
}

// Cards whose title matches a KPI label use their own help entry.
const OV_CARD_KEY = { "Open incidents": "Open incidents list", "Alerts fired": "Alerts fired card" };

// ovCard is a titled panel with an optional right-side note.
function ovCard(title, note, ...kids) {
  // A card holding a table spans two grid columns so its columns fit.
  const wide = kids.some((k) => k && k.classList && k.classList.contains("ov-table-wrap"));
  const [tip, helpText] = ovHelp(title, OV_CARD_KEY[title]);
  return el("div", { class: "card ov-card" + (wide ? " ov-span2" : "") },
    el("div", { class: "ov-card-h" }, el("h3", {}, title, tip), note ? el("span", { class: "meta" }, note) : null), helpText, ...kids);
}

// ovBars is a ranked breakdown with proportional bars; rows can drill in.
function ovBars(list, { total, onPick, empty, mono = true, color } = {}) {
  const wrap = el("div", { class: "ov-bars" });
  if (!list || !list.length) { wrap.appendChild(el("div", { class: "meta ov-empty" }, empty || "No data in this window.")); return wrap; }
  const max = Math.max(...list.map((c) => Number(c.count) || 0), 1);
  const sum = total || list.reduce((a, c) => a + (Number(c.count) || 0), 0);
  for (const c of list) {
    const pct = sum ? Math.round((c.count / sum) * 1000) / 10 : 0;
    const row = el("div", { class: "ov-bar-row" + (onPick ? " clickable" : ""), title: onPick ? "Search for " + c.key : c.key },
      el("div", { class: "ov-bar-top" },
        el("span", { class: mono ? "mono ov-bar-k" : "ov-bar-k" }, ovStr(c.key)),
        el("span", { class: "meta" }, ovNum(c.count) + " · " + pct + "%")),
      el("div", { class: "ov-bar-track" }, el("div", { class: "ov-bar-fill", style: `width:${Math.max(2, (c.count / max) * 100)}%` + (color ? `;background:${color(c.key)}` : "") })));
    if (onPick) row.addEventListener("click", () => onPick(c.key));
    wrap.appendChild(row);
  }
  return wrap;
}

// ovSevBar is a stacked bar of severity counts with a legend.
function ovSevBar(counts) {
  const total = SEV_ORDER.reduce((a, s) => a + (Number(counts[s]) || 0), 0);
  const wrap = el("div", { class: "ov-sev" });
  const bar = el("div", { class: "ov-sev-bar" });
  const legend = el("div", { class: "ov-sev-legend" });
  for (const s of SEV_ORDER) {
    const n = Number(counts[s]) || 0;
    if (n) bar.appendChild(el("span", { style: `flex:${n};background:${SEV_COLOR[s]}`, title: `${s}: ${ovNum(n)}` }));
    legend.appendChild(el("span", { class: n ? "" : "dim" }, el("i", { style: `background:${SEV_COLOR[s]}` }), s + " ", el("b", {}, ovNum(n))));
  }
  if (!total) bar.appendChild(el("span", { style: "flex:1;background:var(--border)" }));
  wrap.appendChild(bar);
  wrap.appendChild(legend);
  return wrap;
}

// ovTable builds a compact table; cells are strings, numbers, or nodes.
function ovTable(headers, rows, onRow) {
  const t = el("table", { class: "grid ov-table" }, el("tr", {}, ...headers.map((h) => el("th", {}, h))));
  for (const r of rows) {
    const tr = el("tr", onRow ? { class: "clickable" } : {});
    for (const c of r.cells) {
      if (c instanceof Node && c.tagName === "TD") tr.appendChild(c);
      else tr.appendChild(el("td", {}, c instanceof Node ? c : ovStr(c)));
    }
    if (onRow) tr.addEventListener("click", (e) => { if (e.target.tagName !== "A") onRow(r); });
    t.appendChild(tr);
  }
  return el("div", { class: "ov-table-wrap" }, t);
}

const sevBadge = (s) => el("span", { class: "badge sev-" + (s === "info" ? "low" : s) }, ovStr(s) || "-");

// ovPill is one item of the health strip.
function ovPill(state, label, value, title, onclick) {
  const p = el("div", { class: "ov-pill " + state + (onclick ? " clickable" : ""), title: title || "" },
    el("i", {}), el("span", { class: "ov-pill-l" }, label), el("b", {}, value));
  if (onclick) p.addEventListener("click", onclick);
  return p;
}

async function renderOverview(view) {
  const seq = ++ovState.seq;
  if (ovState.timer) { clearInterval(ovState.timer); ovState.timer = null; }

  const updated = el("span", { class: "meta" }, "Loading...");
  const seg = el("div", { class: "ov-seg", role: "group", "aria-label": "Time range" });
  for (const [v, label] of OV_RANGES) {
    seg.appendChild(el("button", { class: v === ovState.range ? "active" : "", "aria-pressed": v === ovState.range ? "true" : "false",
      onclick: () => { ovState.range = v; view.innerHTML = ""; renderOverview(view); } }, label));
  }
  const autoBox = el("input", { type: "checkbox", id: "ov-auto" });
  autoBox.checked = ovState.auto;
  autoBox.addEventListener("change", () => { ovState.auto = autoBox.checked; schedule(); });
  const refreshBtn = el("button", { class: "btn-ghost btn-sm", onclick: () => load(true) }, "↻ Refresh");
  const explainBtn = el("button", { class: "btn-ghost btn-sm" + (explainOn() ? " on" : ""), "aria-pressed": explainOn() ? "true" : "false",
    title: "Show a plain-language explanation under every number and card" }, "Explain mode");
  explainBtn.addEventListener("click", () => { const on = !explainOn(); setExplain(on); explainBtn.classList.toggle("on", on); explainBtn.setAttribute("aria-pressed", on ? "true" : "false"); });
  setExplain(explainOn());
  const glossBtn = el("button", { class: "btn-ghost btn-sm", onclick: openGlossary, title: "What do these words mean?" }, "Glossary");
  view.appendChild(pageHead("Overview", "Everything happening across logs, incidents, alerts, and your network",
    [seg, el("label", { class: "ov-auto", for: "ov-auto" }, autoBox, " Auto-refresh"), refreshBtn, explainBtn, glossBtn, updated]));

  const body = el("div", { class: "ov" }, el("div", { class: "spinner" }, "Building overview..."));
  view.appendChild(body);

  // Tool readiness changes rarely; fetch it once per page view.
  const toolsP = API.get("/api/recon/connectors").catch(() => null);
  const readyP = fetch("/ready").then((r) => r.ok).catch(() => false);

  function schedule() {
    if (ovState.timer) clearInterval(ovState.timer);
    ovState.timer = null;
    if (ovState.auto) ovState.timer = setInterval(() => {
      if (seq !== ovState.seq || !location.hash.startsWith("#/overview") || !document.body.contains(body)) { clearInterval(ovState.timer); return; }
      if (!document.hidden) load(false);
    }, 30000);
  }

  let first = true;
  const mapSlot = { el: null, sig: "" };
  async function load(manual) {
    if (manual) refreshBtn.disabled = true;
    try {
      const [r, tools, dbReady] = await Promise.all([API.get("/api/overview?range=" + ovState.range), toolsP, manual ? fetch("/ready").then((x) => x.ok).catch(() => false) : readyP]);
      if (seq !== ovState.seq) return;
      const y = window.scrollY;
      body.innerHTML = "";
      body.classList.toggle("ov-anim", first && !reduceMotion());
      drawOverview(body, r.overview || {}, r.process || null, tools, dbReady, mapSlot);
      if (typeof uiOverviewTidy === "function") uiOverviewTidy(body);
      if (first) { ovStagger(body); ovCountUp(body); }
      first = false;
      window.scrollTo(0, y);
      updated.textContent = "Updated " + fmtTime(new Date().toISOString()).slice(11);
    } catch (ex) {
      if (seq !== ovState.seq) return;
      body.innerHTML = "";
      body.appendChild(el("div", { class: "empty", style: "color:var(--red)" }, "Could not load the overview: " + ex.message));
    } finally { refreshBtn.disabled = false; }
  }
  await load(false);
  schedule();
}

function drawOverview(body, ov, proc, tools, dbReady, mapSlot) {
  const ev = ov.events || {}, nt = ov.notable || {}, al = ov.alerts || {}, rc = ov.recon || {};
  const rangeLabel = (OV_RANGES.find((x) => x[0] === ov.range) || [, ov.range])[1];
  const errs = ov.errors || {};
  if (Object.keys(errs).length) {
    body.appendChild(el("div", { class: "notice", style: "border-left-color:var(--amber)" },
      "Some sections could not load: ", Object.entries(errs).map(([k, v]) => `${k} (${v.split("\n")[0].slice(0, 160)})`).join("; ")));
  }

  // ---- Health strip ----
  const health = el("div", { class: "ov-health" });
  health.appendChild(ovPill(dbReady ? "ok" : "bad", "Database", dbReady ? "Online" : "Unreachable", "ClickHouse readiness (/ready)"));
  const lastAge = ev.last_event ? (Date.now() - (parseTime(ev.last_event) || new Date(0)).getTime()) / 1000 : Infinity;
  if (ev.no_access) health.appendChild(ovPill("idle", "Ingest", "No index access", "Ask an admin for index access"));
  else health.appendChild(ovPill(lastAge < 900 ? "ok" : lastAge < 86400 ? "warn" : ev.last_event ? "bad" : "idle", "Last event",
    ev.last_event ? timeAgo(ev.last_event) : "Never", ev.last_event ? fmtTime(ev.last_event) : "No events received yet", () => ovSearch("search *")));
  const crit = (nt.open_by_severity || {}).critical || 0, high = (nt.open_by_severity || {}).high || 0;
  health.appendChild(ovPill(crit ? "bad" : high ? "warn" : nt.open ? "info" : "ok", "Open incidents", ovNum(nt.open || 0) + (crit || high ? ` (${crit} crit, ${high} high)` : ""),
    "Notable events not closed", () => { location.hash = "#/security"; }));
  health.appendChild(ovPill(al.undelivered ? "warn" : "ok", "Alert delivery", al.undelivered ? ovNum(al.undelivered) + " undelivered" : "All delivered",
    "Alert firings in this window whose actions did not deliver", () => { location.hash = "#/alerts"; }));
  if (tools && tools.connectors) {
    const c = tools.connectors, ready = c.filter((x) => x.available).length;
    health.appendChild(ovPill(ready === c.length ? "ok" : ready / c.length > 0.8 ? "info" : "warn", "Recon tools", `${ready}/${c.length} ready`,
      c.filter((x) => !x.available).map((x) => x.name).join(", ") || "All tools installed", () => { location.hash = "#/recon"; }));
  }
  if (rc.scans_running) health.appendChild(ovPill("info", "Scans running", ovNum(rc.scans_running), "", () => { location.hash = "#/recon"; }));
  if (ME && !ME.totp_enabled) health.appendChild(ovPill("warn", "Your 2FA", "Off", "Turn on two-factor authentication in Account", () => { location.hash = "#/account"; }));
  body.appendChild(health);

  // ---- What to do, in plain words ----
  const gs = ovGettingStarted(ov);
  body.appendChild(el("div", { class: "ov-grid" + (gs ? " ov-grid-wide" : " ov-grid-1") }, ovAttentionCard(ovAttention(ov, tools, rangeLabel)), gs));

  // ---- KPI tiles ----
  const totals = (ev.timeline || []).map((p) => p.total || 0);
  const kpis = el("div", { class: "ov-kpis" });
  if (!ev.no_access) {
    kpis.appendChild(ovKpi({ label: "Events · " + rangeLabel, value: ev.total || 0, delta: ovDelta(ev.total, ev.previous), spark: totals,
      sub: ovNum(ev.all_time || 0) + " all time", onclick: () => ovSearch("search * | stats count by index, sourcetype") }));
    kpis.appendChild(ovKpi({ label: "Ingest rate", value: (ev.last_five_min || 0) / 5 >= 10 ? Math.round((ev.last_five_min || 0) / 5) : Math.round(((ev.last_five_min || 0) / 5) * 10) / 10,
      sub: "events/min, last 5 min", tone: ev.last_five_min ? "" : "muted" }));
    kpis.appendChild(ovKpi({ label: "Hosts reporting", value: ev.hosts || 0, sub: `${ovNum(ev.sources || 0)} sources · ${ovNum(ev.sourcetypes || 0)} sourcetypes`,
      onclick: () => ovSearch("search * | stats count, latest(_time) as last_seen by host | sort -count") }));
    const errPct = ev.total ? Math.round((ev.error_like / ev.total) * 1000) / 10 : 0;
    kpis.appendChild(ovKpi({ label: "Error-like events", value: ev.error_like || 0, sub: errPct + "% of events", spark: ev.error_timeline,
      tone: errPct > 20 ? "bad" : errPct > 5 ? "warn" : "", title: "Events containing error, fail, denied, fatal, critical, refused, unauthorized, panic, or exception",
      onclick: () => ovSearch('search error OR fail* OR denied OR fatal OR critical OR refused OR unauthorized OR panic OR exception | stats count by host, sourcetype | sort -count') }));
    kpis.appendChild(ovKpi({ label: "Ingest latency", value: fmtLag(ev.median_lag_ms), sub: "median, event time → stored",
      tone: ev.median_lag_ms > 300000 ? "warn" : "" }));
  }
  kpis.appendChild(ovKpi({ label: "Open incidents", value: nt.open || 0, delta: ovDelta(nt.new_in_range, nt.new_previous, true),
    sub: `${ovNum(nt.new_in_range || 0)} new · ${ovNum(nt.unassigned || 0)} unassigned`, tone: crit ? "bad" : high ? "warn" : "", onclick: () => { location.hash = "#/security"; } }));
  kpis.appendChild(ovKpi({ label: "Alerts fired", value: al.fired || 0, delta: ovDelta(al.fired, al.fired_previous, true),
    sub: `${ovNum(al.rules_enabled || 0)}/${ovNum(al.rules_total || 0)} rules enabled`, onclick: () => { location.hash = "#/alerts"; } }));
  const fs = rc.findings_by_severity || {};
  const critHigh = (fs.critical || 0) + (fs.high || 0);
  kpis.appendChild(ovKpi({ label: "Critical + high findings", value: critHigh, sub: `${ovNum(rc.findings || 0)} findings total · ${ovNum(rc.findings_in_range || 0)} new`,
    tone: fs.critical ? "bad" : critHigh ? "warn" : "", onclick: () => { location.hash = "#/recon"; } }));
  kpis.appendChild(ovKpi({ label: "Assets", value: rc.assets || 0, sub: `${ovNum(rc.assets_up || 0)} up · ${ovNum(rc.assets_new || 0)} new · ${ovNum(rc.assets_seen || 0)} seen`,
    onclick: () => { location.hash = "#/network"; } }));
  kpis.appendChild(ovKpi({ label: "Scans · " + rangeLabel, value: rc.scans || 0, delta: ovDelta(rc.scans, rc.scans_previous),
    sub: `avg ${fmtDuration(rc.avg_scan_seconds)} · ${ovNum(rc.schedules_enabled || 0)} scheduled`, onclick: () => { location.hash = "#/recon"; } }));
  body.appendChild(kpis);
  if (typeof uiOverviewVisuals === "function") uiOverviewVisuals(body, ov);

  // ---- Network map (redrawn only when devices or risk change) ----
  const mapCard = ovCard("Your network", "live · updates with each refresh");
  const mapHolder = el("div", {}, mapSlot && mapSlot.el ? mapSlot.el : el("div", { class: "spinner" }, "Drawing your network..."));
  mapCard.appendChild(mapHolder);
  mapCard.appendChild(el("div", { style: "margin-top:8px" }, el("a", { class: "btn-ghost btn-sm", href: "#/network" }, "Open full network view →")));
  body.appendChild(el("div", { class: "ov-grid ov-grid-1" }, mapCard));
  if (mapSlot) loadNetMap({ compact: true }).then((m) => {
    if (m.sig !== mapSlot.sig || !mapSlot.el) { mapSlot.el = m.map; mapSlot.sig = m.sig; }
    mapHolder.innerHTML = ""; mapHolder.appendChild(mapSlot.el);
  }).catch(() => { mapHolder.innerHTML = ""; mapHolder.appendChild(el("div", { class: "meta" }, "Could not draw the network map.")); });

  // ---- Event timeline and breakdowns ----
  if (ev.no_access) {
    body.appendChild(el("div", { class: "notice" }, "You do not have access to any log index, so event figures are hidden. Ask an administrator to grant index access."));
  } else {
    const series = ev.series && ev.series.length ? ev.series : ["events"];
    const rows = (ev.timeline || []).map((p) => {
      const row = { _time: p.time };
      for (const s of series) row[s] = (p.series || {})[s] || (s === "events" ? p.total : 0);
      return row;
    });
    const peak = (ev.timeline || []).reduce((m, p) => (p.total > m.total ? p : m), { total: 0 });
    const bucket = fmtDuration(ov.bucket_seconds);
    const chartCard = ovCard("Event volume", `${bucket} buckets · by index`,
      ev.total ? renderViz({ kind: "timechart", columns: ["_time", ...series], series, rows }) : el("div", { class: "empty" }, "No events in this window. Send logs to /services/collector with an ingest token (Admin → Ingest tokens)."));
    if (ev.total) {
      chartCard.appendChild(el("div", { class: "ov-facts" },
        el("span", {}, "Peak ", el("b", {}, ovNum(peak.total)), peak.time ? " at " + fmtTime(peak.time).slice(5, 16) : ""),
        el("span", {}, "Average ", el("b", {}, ovNum(Math.round(ev.total / Math.max(1, (ev.timeline || []).length)))), " per bucket"),
        el("span", {}, "Last event ", el("b", {}, ev.last_event ? timeAgo(ev.last_event) : "-"))));
    }
    const chartRow = el("div", { class: "ov-grid ov-grid-wide" }, chartCard);
    chartRow.appendChild(ovCard("Indexes", rangeLabel, ovBars(ev.by_index, { total: ev.total, onPick: (k) => ovSearch(`search index=${ovQuote(k)} | stats count by sourcetype`) })));
    body.appendChild(chartRow);

    const grid = el("div", { class: "ov-grid" });
    grid.appendChild(ovCard("Top sourcetypes", rangeLabel, ovBars(ev.by_sourcetype, { total: ev.total, onPick: (k) => ovSearch(`search sourcetype=${ovQuote(k)}`) })));
    grid.appendChild(ovCard("Top hosts", rangeLabel, ovBars(ev.by_host, { total: ev.total, onPick: (k) => ovSearch(`search host=${ovQuote(k)}`) })));
    grid.appendChild(ovCard("Top sources", rangeLabel, ovBars(ev.by_source, { total: ev.total, onPick: (k) => ovSearch(`search source=${ovQuote(k)}`) })));
    grid.appendChild(ovCard("Event severity", "fields.severity", ovBars(ev.by_severity, { onPick: (k) => ovSearch(`search severity=${ovQuote(k)} | stats count by host`), color: (k) => SEV_COLOR[k] || "var(--accent)", empty: "No events carry a severity field." })));
    body.appendChild(grid);
  }

  // ---- Security: incidents and alerts ----
  body.appendChild(el("h3", { class: "ov-section" }, "Security"));
  const sec = el("div", { class: "ov-grid ov-grid-wide" });
  const inc = ovCard("Open incidents", `${ovNum(nt.total || 0)} total · avg close ${fmtDuration(nt.avg_close_seconds)}`, ovSevBar(nt.open_by_severity || {}));
  if (nt.recent && nt.recent.length) {
    inc.appendChild(ovTable(["Opened", "Rule", "Severity", "Status", "Entity", "Owner"],
      nt.recent.map((n) => ({ n, cells: [timeTd(n.created_at), n.rule_name, sevBadge(n.severity), n.status, n.entity || "-", n.owner || "unassigned"] })),
      () => { location.hash = "#/security"; }));
  } else inc.appendChild(el("div", { class: "meta ov-empty" }, "No open incidents. Notable events appear here when security alerts fire."));
  sec.appendChild(inc);
  const triage = el("div", { class: "ov-stack" });
  triage.appendChild(ovCard("Incidents by status", "", ovBars(nt.by_status, { mono: false, empty: "No incidents yet." })));
  triage.appendChild(ovCard("Top open rules", "", ovBars(nt.top_rules, { mono: false, empty: "No open incidents." })));
  sec.appendChild(triage);
  body.appendChild(sec);

  const sec2 = el("div", { class: "ov-grid" });
  sec2.appendChild(ovCard("Top affected entities", "open incidents", ovBars(nt.top_entities, { empty: "No entities on open incidents.", onPick: (k) => ovSearch(`search ${ovQuote(k)}`) })));
  const mitre = (nt.by_mitre || []).map((m) => {
    const id = (String(m.key).match(/TA\d{4}/) || [])[0];
    return { key: id && MITRE_TACTICS[id] ? `${MITRE_TACTICS[id]} (${m.key})` : m.key, count: m.count };
  });
  sec2.appendChild(ovCard("MITRE ATT&CK", "all incidents", ovBars(mitre, { mono: false, empty: "No incidents carry a MITRE tag." })));
  const alertsCard = ovCard("Alerts fired", `${rangeLabel} · ${ovNum(al.saved_searches || 0)} saved searches · ${ovNum(al.dashboards || 0)} dashboards`,
    ovBars(al.by_severity, { mono: false, color: (k) => SEV_COLOR[k] || "var(--accent)", empty: al.rules_total ? "No alerts fired in this window." : "No alert rules yet. Save a search as an alert to start." }));
  if (al.top_rules && al.top_rules.length) { alertsCard.appendChild(el("h4", { class: "ov-sub" }, "Noisiest rules")); alertsCard.appendChild(ovBars(al.top_rules, { mono: false })); }
  sec2.appendChild(alertsCard);
  if (al.recent && al.recent.length) {
    sec2.appendChild(ovCard("Recent alert firings", "", ovTable(["Fired", "Rule", "Severity", "Results", "Delivered"],
      al.recent.map((a) => ({ cells: [timeTd(a.fired_at), a.name, sevBadge(a.severity), ovNum(a.result_count), a.delivered ? el("span", { class: "badge badge-ok" }, "yes") : el("span", { class: "badge badge-fail" }, "no")] })),
      () => { location.hash = "#/alerts"; })));
  }
  body.appendChild(sec2);

  // ---- Network and recon ----
  body.appendChild(el("h3", { class: "ov-section" }, "Network & recon"));
  const net = el("div", { class: "ov-grid ov-grid-wide" });
  const risk = ovCard("Findings by severity", `${ovNum(rc.findings || 0)} total`, ovSevBar(fs));
  if (rc.top_hosts && rc.top_hosts.length) {
    risk.appendChild(el("h4", { class: "ov-sub" }, "Riskiest hosts"));
    risk.appendChild(ovTable(["Host", "Critical", "High", "Medium", "Total"],
      rc.top_hosts.map((h) => ({ h, cells: [el("a", { href: "#/device/" + encodeURIComponent(h.host), class: "mono" }, h.host),
        h.critical ? el("span", { class: "badge sev-critical" }, ovNum(h.critical)) : "0", h.high ? el("span", { class: "badge sev-high" }, ovNum(h.high)) : "0",
        h.medium ? el("span", { class: "badge sev-medium" }, ovNum(h.medium)) : "0", ovNum(h.total)] })),
      (r) => { location.hash = "#/device/" + encodeURIComponent(r.h.host); }));
  } else risk.appendChild(el("div", { class: "meta ov-empty" }, "No findings yet. Run a scan from Recon."));
  net.appendChild(risk);
  const netSide = el("div", { class: "ov-stack" });
  netSide.appendChild(ovCard("Most exposed services", "hosts per port", ovBars(rc.top_ports, { empty: "No open ports recorded." })));
  netSide.appendChild(ovCard("Most common findings", "excluding info", ovBars(rc.top_finding_titles, { mono: false, empty: "No low or higher findings." })));
  net.appendChild(netSide);
  body.appendChild(net);

  const net2 = el("div", { class: "ov-grid" });
  if (rc.recent_scans && rc.recent_scans.length) {
    net2.appendChild(ovCard("Recent scans", `${rangeLabel}: ${ovNum(rc.scans || 0)}`, ovTable(["Started", "Tool", "Target", "Status", "Findings", "Duration"],
      rc.recent_scans.map((s) => {
        const a = parseTime(s.started_at), b = parseTime(s.finished_at);
        return { cells: [timeTd(s.started_at), el("span", { class: "mono" }, s.connector), s.target || "local network", statusBadge(s.status), ovNum(s.finding_count),
          a && b ? fmtDuration((b - a) / 1000) : s.status === "running" ? "running" : "-"] };
      }), () => { location.hash = "#/recon"; })));
  }
  net2.appendChild(ovCard("Scans by tool", rangeLabel, ovBars(rc.scans_by_tool, { empty: "No scans in this window." })));
  if (rc.new_assets && rc.new_assets.length) {
    net2.appendChild(ovCard("Newest devices", `${ovNum(rc.assets_new || 0)} new in ${rangeLabel}`, ovTable(["Device", "Name", "Vendor", "First seen"],
      rc.new_assets.map((a) => ({ a, cells: [el("a", { href: "#/device/" + encodeURIComponent(a.ip), class: "mono" }, a.ip), a.hostname || "-", a.vendor || "-", timeTd(a.first_seen)] })),
      (r) => { location.hash = "#/device/" + encodeURIComponent(r.a.ip); })));
  }
  const inv = ovCard("Device inventory", `${ovNum(rc.assets || 0)} devices`, ovBars(rc.top_vendors, { mono: false, empty: "No vendor data yet." }));
  if (rc.top_os && rc.top_os.length) { inv.appendChild(el("h4", { class: "ov-sub" }, "Operating systems")); inv.appendChild(ovBars(rc.top_os, { mono: false })); }
  net2.appendChild(inv);
  body.appendChild(net2);

  // ---- Tool readiness ----
  if (tools && tools.connectors && tools.connectors.length) {
    const byCat = {};
    for (const c of tools.connectors) { const k = c.category || "Other"; (byCat[k] = byCat[k] || { ready: 0, total: 0, missing: [] }).total++; if (c.available) byCat[k].ready++; else byCat[k].missing.push(c.name); }
    const list = el("div", { class: "ov-tools" });
    for (const [cat, v] of Object.entries(byCat).sort((a, b) => b[1].total - a[1].total)) {
      const pct = Math.round((v.ready / v.total) * 100);
      list.appendChild(el("div", { class: "ov-tool-row", title: v.missing.length ? "Missing: " + v.missing.join(", ") : "All installed" },
        el("div", { class: "ov-bar-top" }, el("span", {}, cat), el("span", { class: "meta" }, `${v.ready}/${v.total}`)),
        el("div", { class: "ov-bar-track" }, el("div", { class: "ov-bar-fill", style: `width:${pct}%;background:${pct === 100 ? "var(--green)" : pct >= 50 ? "var(--amber)" : "var(--red)"}` })),
        v.missing.length ? el("div", { class: "meta ov-missing" }, "Missing: " + v.missing.join(", ")) : null));
    }
    const ready = tools.connectors.filter((c) => c.available).length;
    body.appendChild(el("div", { class: "ov-grid ov-grid-1" }, ovCard("Recon tool readiness", `${ready} of ${tools.connectors.length} installed`, list)));
  }

  // ---- Admin: system, storage, access ----
  if (ov.system || ov.auth || proc) {
    body.appendChild(el("h3", { class: "ov-section" }, "System & access"));
    const adm = el("div", { class: "ov-grid" });
    const sy = ov.system || {};
    if (proc || ov.system) {
      const facts = [];
      if (proc) {
        facts.push(["Daru version", proc.version || "dev"], ["Uptime", fmtDuration(proc.uptime_seconds)], ["Host", proc.hostname],
          ["Go runtime", `${proc.go_version} · ${proc.os_arch}`], ["Process", `pid ${proc.pid} · ${proc.running_as_root ? "root" : "unprivileged"}`],
          ["Memory", `${fmtBytes(proc.heap_bytes)} heap · ${fmtBytes(proc.sys_bytes)} reserved`], ["Goroutines", ovNum(proc.goroutines)],
          ["CPUs", ovNum(proc.cpus)], ["Ingest limit", proc.ingest_max_eps > 0 ? ovNum(proc.ingest_max_eps) + " events/s" : "unlimited"]);
      }
      if (ov.system) {
        facts.push(["ClickHouse", `${sy.clickhouse_version || "?"} · up ${fmtDuration(sy.clickhouse_uptime_seconds)}`],
          ["Indexes", ovNum(sy.indexes)], ["Active ingest tokens", ovNum(sy.active_ingest_tokens)]);
      }
      const dl = el("dl", { class: "ov-facts-list" });
      for (const [k, v] of facts) { dl.appendChild(el("dt", {}, k)); dl.appendChild(el("dd", {}, ovStr(v))); }
      adm.appendChild(ovCard("Server", "", dl));
    }
    if (ov.system) {
      const st = ovCard("Storage", sy.storage_bytes ? `${fmtBytes(sy.storage_bytes)} on disk` + (sy.storage_uncompressed_bytes ? ` · ${(sy.storage_uncompressed_bytes / Math.max(1, sy.storage_bytes)).toFixed(1)}× compression` : "") : "row counts");
      if (sy.disk_total_bytes) {
        const used = sy.disk_total_bytes - sy.disk_free_bytes, pct = Math.round((used / sy.disk_total_bytes) * 100);
        st.appendChild(el("div", { class: "ov-bar-top" }, el("span", {}, "Disk"), el("span", { class: "meta" }, `${fmtBytes(sy.disk_free_bytes)} free of ${fmtBytes(sy.disk_total_bytes)}`)));
        st.appendChild(el("div", { class: "ov-bar-track ov-disk" }, el("div", { class: "ov-bar-fill", style: `width:${pct}%;background:${pct > 90 ? "var(--red)" : pct > 75 ? "var(--amber)" : "var(--green)"}` })));
      }
      if (sy.tables && sy.tables.length) {
        st.appendChild(ovTable(sy.storage_bytes ? ["Table", "Rows", "Size", "Parts"] : ["Table", "Rows"],
          sy.tables.slice(0, 10).map((t) => ({ cells: sy.storage_bytes ? [el("span", { class: "mono" }, t.table), ovNum(t.rows), fmtBytes(t.bytes), ovNum(t.parts)] : [el("span", { class: "mono" }, t.table), ovNum(t.rows)] }))));
      }
      if (sy.storage_limited) {
        st.appendChild(el("div", { class: "meta ov-hint" }, "Disk and size figures need read access to ClickHouse system tables. Run in clickhouse-client as an admin: ",
          el("code", {}, "GRANT SELECT ON system.parts TO daru; GRANT SELECT ON system.disks TO daru;")));
      }
      adm.appendChild(st);
    }
    const au = ov.auth;
    if (au) {
      const tfa = au.users_enabled ? Math.round((au.users_totp / au.users_enabled) * 100) : 0;
      const acc = ovCard("Accounts & sign-ins", rangeLabel);
      const mini = el("div", { class: "ov-mini" },
        statCard(au.users_enabled || 0, "Active users"), statCard(au.active_sessions || 0, "Live sessions"),
        statCard(au.logins || 0, "Sign-ins"), statCard(au.login_failures || 0, "Failed sign-ins"));
      acc.appendChild(mini);
      acc.appendChild(el("div", { class: "ov-bar-top" }, el("span", {}, "Two-factor adoption"), el("span", { class: "meta" }, `${au.users_totp || 0}/${au.users_enabled || 0} users · ${tfa}%`)));
      acc.appendChild(el("div", { class: "ov-bar-track" }, el("div", { class: "ov-bar-fill", style: `width:${Math.max(2, tfa)}%;background:${tfa === 100 ? "var(--green)" : tfa >= 50 ? "var(--amber)" : "var(--red)"}` })));
      acc.appendChild(el("h4", { class: "ov-sub" }, "Roles"));
      acc.appendChild(ovBars(au.by_role, { mono: false }));
      if (au.top_failure_ips && au.top_failure_ips.length) { acc.appendChild(el("h4", { class: "ov-sub" }, "Failed sign-ins by IP")); acc.appendChild(ovBars(au.top_failure_ips, { color: () => "var(--red)" })); }
      if (au.rate_limited) acc.appendChild(el("div", { class: "meta ov-hint" }, `${ovNum(au.rate_limited)} sign-in attempts were rate limited.`));
      adm.appendChild(acc);
      if (au.recent && au.recent.length) {
        adm.appendChild(ovCard("Recent audit activity", `${ovNum(au.failed_outcomes || 0)} failed actions in ${rangeLabel}`, ovTable(["Time", "Event", "Actor", "IP", "Outcome"],
          au.recent.map((a) => ({ cells: [timeTd(a.time), el("span", { class: "mono" }, a.event), a.actor || "-", el("span", { class: "mono" }, a.ip || "-"),
            el("span", { class: "badge " + (a.outcome === "ok" ? "badge-ok" : "badge-fail") }, a.outcome)] })),
          () => { location.hash = "#/admin"; })));
      }
      if (au.top_events && au.top_events.length) adm.appendChild(ovCard("Activity by type", rangeLabel, ovBars(au.top_events)));
    }
    body.appendChild(adm);
  }
  body.appendChild(el("div", { class: "meta ov-foot" }, `Window ${fmtTime(ov.since)} → ${fmtTime(ov.until)} (${Intl.DateTimeFormat().resolvedOptions().timeZone}). Click any row or tile to drill in.`));
}

// ===================== SEARCH =====================
const TIME_RANGES = [
  ["-15m", "Last 15 minutes"], ["-60m", "Last 60 minutes"], ["-4h", "Last 4 hours"],
  ["-24h", "Last 24 hours"], ["-7d", "Last 7 days"], ["-30d", "Last 30 days"], ["0", "All time"],
];
let searchState = { query: "", earliest: "-24h", tab: "events", last: null };

function renderSearch(view) {
  const box = el("textarea", { class: "mono", rows: "1", placeholder: 'search index=main status=500  |  stats count by host', spellcheck: "false" });
  box.value = searchState.query;
  box.addEventListener("keydown", (e) => {
    if (e.key === "Enter" && (e.metaKey || e.ctrlKey)) { e.preventDefault(); run(); }
  });
  const timeSel = el("select", { class: "time-select" },
    ...TIME_RANGES.map(([v, l]) => el("option", { value: v, ...(v === searchState.earliest ? { selected: "" } : {}) }, l)));
  const runBtn = el("button", { class: "btn-primary", onclick: run }, "Search");
  const saveBtn = roleAtLeast(ME.role, "power")
    ? el("button", { class: "btn-ghost", onclick: saveCurrent }, "Save") : null;

  const meta = el("div", { class: "search-meta" });
  const fieldsPanel = el("div", { class: "fields-panel" }, el("h4", {}, "Fields"));
  const resultsPanel = el("div", { class: "results" });

  view.appendChild(pageHead("Search", "Query your logs with the Daru pipeline language"));
  view.appendChild(el("div", { class: "search-bar" },
    el("div", { class: "search-input" }, box), timeSel, runBtn, saveBtn));
  // Quick queries that connect the SIEM side to recon/capture data.
  const examples = [
    ["Captured packets", "search index=network sourcetype=packet | stats count by proto"],
    ["Device traffic (by destination)", "search index=network | top app_host"],
    ["Recon findings", "search index=recon | stats count by connector, severity"],
    ["Open ports found", 'search index=recon service=open-port OR title="*open*" | stats count by target'],
    ["All logs", "search index=main | stats count by sourcetype"],
  ];
  const chips = el("div", { style: "display:flex;gap:8px;flex-wrap:wrap;margin:-4px 0 12px" });
  for (const [label, q] of examples) {
    chips.appendChild(el("button", { class: "btn-ghost btn-sm", onclick: () => { box.value = q; timeSel.value = "-7d"; run(); } }, label));
  }
  view.appendChild(chips);
  view.appendChild(searchBuilder(box, timeSel, run));
  view.appendChild(meta);
  view.appendChild(el("div", { class: "search-layout" }, fieldsPanel, resultsPanel));

  async function run() {
    searchState.query = box.value.trim();
    searchState.earliest = timeSel.value;
    if (!searchState.query) return;
    resultsPanel.innerHTML = '<div class="spinner">Running search...</div>';
    fieldsPanel.innerHTML = "<h4>Fields</h4>";
    meta.innerHTML = "";
    try {
      const r = await API.post("/api/search", {
        query: searchState.query, earliest: searchState.earliest, latest: "now", max_rows: 1000,
      });
      searchState.last = r;
      renderResults(r, resultsPanel, meta, fieldsPanel, box, run);
    } catch (ex) {
      resultsPanel.innerHTML = "";
      resultsPanel.appendChild(el("div", { class: "empty", style: "color:var(--red)" }, ex.message));
    }
  }

  async function saveCurrent() {
    const v = await openModal("Save search", "Save this query for reuse, or schedule it as an alert.", [
      { name: "name", label: "Name", type: "text", required: true, placeholder: "e.g. Failed logins" },
      { name: "is_alert", label: "Schedule as an alert (run on a cron schedule)", type: "checkbox", value: false },
      { name: "cron", label: "Cron schedule (minute hour day month weekday)", type: "text", value: "*/5 * * * *",
        validate: (val, all) => all.is_alert ? validateCron(val) : "",
        help: "Only used when scheduled as an alert. Example: */5 * * * * runs every 5 minutes." },
      { name: "condition", label: "Alert condition", type: "text", value: "count > 0",
        help: "Only used when scheduled as an alert." },
      { name: "severity", label: "Severity", type: "select", value: "medium",
        options: [{ value: "low", label: "low" }, { value: "medium", label: "medium" }, { value: "high", label: "high" }] },
      { name: "webhook", label: "Webhook URL (optional)", type: "text", placeholder: "https://example.com/hook",
        help: "Stored with the alert actions. The current scheduler only opens a notable event; webhook delivery is a scheduler feature, not yet implemented server side." },
    ], "Save");
    if (!v) return;
    const body = { name: v.name, query: box.value.trim(), earliest: timeSel.value, latest: "now" };
    if (v.is_alert) {
      body.is_alert = true;
      body.cron = v.cron;
      body.condition = v.condition || "count > 0";
      const actions = { severity: v.severity, actions: ["notable"] };
      if (v.webhook) { actions.actions.push("webhook"); actions.webhook = v.webhook; }
      body.actions = JSON.stringify(actions);
    }
    try {
      await API.post("/api/saved", body);
      toast(v.is_alert ? "Scheduled alert created" : "Saved search created");
    } catch (ex) { toast(ex.message, "error"); }
  }

  if (searchState.query) run();
}

function renderResults(r, panel, meta, fieldsPanel, box, rerun) {
  meta.innerHTML = "";
  meta.appendChild(el("span", {}, `${fmtNum(r.count)} results`));
  meta.appendChild(el("span", {}, `${fmtNum(r.scanned_rows || 0)} scanned`));
  meta.appendChild(el("span", {}, `${(r.elapsed || 0).toFixed(3)}s`));
  meta.appendChild(el("span", {}, `view: ${r.kind}`));

  // Field sidebar (events only).
  if (r.fields && r.fields.length) {
    for (const f of r.fields) {
      fieldsPanel.appendChild(el("div", { class: "field-item", onclick: () => {
        box.value = (box.value.trim() + " " + f.name + "=").trim();
        box.focus();
      } }, el("span", { class: "fname" }, f.name), el("span", { class: "fcount" }, String(f.distinct))));
    }
  } else {
    fieldsPanel.appendChild(el("div", { class: "empty", style: "padding:14px" }, "No fields"));
  }
  // Transforming searches (stats, timechart) have no field list: give the
  // results the full width instead of an empty side panel.
  if (fieldsPanel.parentElement) fieldsPanel.parentElement.classList.toggle("no-fields", !(r.fields && r.fields.length));

  panel.innerHTML = "";
  const isChart = r.kind === "timechart" || r.kind === "chart";
  const isTable = r.kind === "table" || r.kind === "chart";
  const tabs = el("div", { class: "results-tabs" });
  const body = el("div", { class: "results-body" });
  const tabDefs = [];
  if (r.kind === "events") tabDefs.push(["events", "Events"]);
  if (isChart) tabDefs.push(["viz", "Visualization"]);
  if (r.kind !== "events") tabDefs.push(["table", "Statistics"]);
  if (r.kind === "events") tabDefs.push(["table", "Table"]);

  let active = tabDefs[0][0];
  function draw() {
    body.innerHTML = "";
    if (active === "events") body.appendChild(renderEvents(r));
    else if (active === "viz") body.appendChild(renderViz(r));
    else body.appendChild(renderTable(r));
    [...tabs.children].forEach((c) => c.classList.toggle("active", c.dataset.t === active));
  }
  for (const [t, label] of tabDefs) {
    const b = el("button", { class: "results-tab", onclick: () => { active = t; draw(); } }, label);
    b.dataset.t = t;
    tabs.appendChild(b);
  }
  panel.appendChild(tabs);
  panel.appendChild(body);
  draw();
}

function renderEvents(r) {
  if (!r.rows.length) return el("div", { class: "empty" }, "No events matched.");
  const wrap = el("div", {});
  for (const row of r.rows) {
    const chips = el("div", { class: "event-fields" });
    Object.keys(row).sort().forEach((k) => {
      if (k === "_raw" || k === "_time" || k === "_id") return;
      chips.appendChild(el("span", { class: "chip" }, el("b", {}, k), "=" + String(row[k] == null ? "" : row[k])));
    });
    wrap.appendChild(el("div", { class: "event" },
      el("div", { class: "event-time" }, fmtTime(row._time)),
      el("div", { class: "event-raw" }, row._raw || JSON.stringify(row)),
      chips));
  }
  return wrap;
}

function renderTable(r) {
  if (!r.rows.length) return el("div", { class: "empty" }, "No results.");
  const cols = r.columns && r.columns.length ? r.columns : Object.keys(r.rows[0]);
  const table = el("table", { class: "grid" });
  table.appendChild(el("tr", {}, ...cols.map((c) => el("th", { scope: "col" }, c))));
  for (const row of r.rows) {
    table.appendChild(el("tr", {}, ...cols.map((c) => {
      const v = row[c];
      const isNum = typeof v === "number";
      return el("td", { class: isNum ? "num" : "" }, isNum ? fmtNum(v) : (c === "_time" ? fmtTime(v) : String(v == null ? "" : v)));
    })));
  }
  return el("div", { class: "table-scroll" }, table);
}

// niceMax picks the chart top as four equal steps of 1, 2, 2.5, or 5 times
// a power of ten, so the axis reads 0 / 10 / 20 / 30 / 40 or
// 0 / 2,500 / 5,000 ... and never shows fractions for whole counts.
function niceMax(v) {
  if (!(v > 0)) return 4;
  const want = Number.isInteger(v) ? Math.max(1, v / 4) : v / 4; // whole counts step by at least 1
  const p = Math.pow(10, Math.floor(Math.log10(want)));
  for (const m of [1, 2, 2.5, 5, 10]) {
    if (m === 2.5 && p < 10 && Number.isInteger(v)) continue; // 2.5 would make fractional ticks
    if (m * p >= want) return 4 * m * p;
  }
  return 40 * p;
}

function renderViz(r) {
  const cols = r.columns || [];
  const series = r.series && r.series.length ? r.series : cols.filter((c) => c !== "_time" && c !== (cols[0]));
  if (!r.rows.length) return el("div", { class: "empty" }, "Nothing to chart.");
  const xKey = r.kind === "timechart" ? "_time" : cols[0];
  const isTime = xKey === "_time";
  const xLabel = (v) => isTime ? fmtTime(v).slice(5, 16) : String(v == null ? "" : v);
  if (isTime && r.rows.length > 1 && typeof uiTimeViz === "function" && uiPref("chart") !== "bars") return uiTimeViz(r, series, xLabel);
  let max = 0;
  for (const row of r.rows) for (const s of series) max = Math.max(max, Number(row[s]) || 0);
  const top = niceMax(max);

  const palette = ["var(--c1)", "var(--c2)", "var(--c3)", "var(--c4)", "var(--c5)", "var(--c6)", "var(--c7)", "var(--c8)"];
  const chart = el("div", { class: "chart" });
  const legend = el("div", { class: "viz-legend" });
  series.forEach((s, i) => legend.appendChild(el("span", {},
    el("span", { class: "viz-swatch", style: `background:${palette[i % palette.length]}` }), s)));
  chart.appendChild(legend);

  // Y axis labels top to bottom, and matching gridlines.
  const viz = el("div", { class: "viz" });
  const yAxis = el("div", { class: "viz-y" });
  const plot = el("div", { class: "viz-plot" });
  for (let i = 4; i >= 0; i--) {
    yAxis.appendChild(el("span", {}, fmtNum((top * i) / 4)));
    if (i > 0 && i < 4) plot.appendChild(el("div", { class: "viz-grid", style: `top:${100 - i * 25}%` }));
  }
  const bars = el("div", { class: "viz-bars" });
  const show = r.rows.slice(0, 60);
  for (const row of show) {
    const label = isTime ? fmtTime(row[xKey]) : xLabel(row[xKey]);
    const group = el("div", { style: "flex:1;display:flex;align-items:flex-end;gap:1px;height:100%;min-width:0" });
    for (let i = 0; i < series.length; i++) {
      const v = Number(row[series[i]]) || 0;
      group.appendChild(el("div", {
        style: `flex:1;height:${(v / top) * 100}%;background:${palette[i % palette.length]};border-radius:2px 2px 0 0;min-height:${v > 0 ? 2 : 0}px`,
        title: `${label}\n${series[i]}: ${fmtNum(v)}`,
      }));
    }
    bars.appendChild(group);
  }
  plot.appendChild(bars);
  viz.appendChild(yAxis);
  viz.appendChild(plot);
  // Evenly spaced x labels: as many as fit the chart's width (at most 5),
  // measured once the chart is on screen.
  const xAxis = el("div", { class: "viz-x" });
  const drawTicks = () => {
    xAxis.innerHTML = "";
    const width = plot.clientWidth || 600;
    const ticks = Math.max(1, Math.min(5, show.length, Math.floor(width / 120)));
    for (let t = 0; t < ticks; t++) {
      const idx = ticks === 1 ? 0 : Math.round((t * (show.length - 1)) / (ticks - 1));
      xAxis.appendChild(el("span", {}, xLabel(show[idx][xKey])));
    }
  };
  drawTicks();
  requestAnimationFrame(drawTicks);
  viz.appendChild(xAxis);
  chart.appendChild(viz);
  if (r.rows.length > show.length) chart.appendChild(el("div", { class: "meta", style: "margin-top:8px" }, `Showing the first ${show.length} of ${fmtNum(r.rows.length)} rows.`));
  return chart;
}

// ===================== DASHBOARDS =====================
async function renderDashboards(view) {
  view.appendChild(pageHead("Dashboards", "Saved panels of searches", roleAtLeast(ME.role, "power") ? [
    el("button", { class: "btn-ghost", onclick: async () => { if (await addStarterDashboards()) route(); } }, "Add ready-made dashboards"),
    el("button", { class: "btn-ghost", onclick: () => newDashboard() }, "+ New dashboard"),
  ] : null));
  const grid = el("div", { class: "cards" }, el("div", { class: "spinner" }, "Loading..."));
  view.appendChild(grid);
  try {
    const r = await API.get("/api/dashboards");
    grid.innerHTML = "";
    if (!r.dashboards || !r.dashboards.length) { grid.appendChild(el("div", { class: "empty" }, "No dashboards yet.")); return; }
    for (const d of r.dashboards) {
      grid.appendChild(el("div", { class: "card", style: "cursor:pointer", onclick: () => openDashboard(d.id) },
        el("h3", {}, d.name), el("div", { class: "meta" }, "by " + d.owner)));
    }
  } catch (ex) { grid.innerHTML = ""; grid.appendChild(el("div", { class: "empty" }, ex.message)); }
}

async function openDashboard(id) {
  const view = document.getElementById("view");
  view.innerHTML = "";
  const shareLink = location.origin + location.pathname + "#/dashboard/" + encodeURIComponent(id);
  view.appendChild(pageHead("Dashboard", "", [
    el("button", { class: "btn-ghost", onclick: () => renderDashboards(view) }, "← Back"),
    el("button", { class: "btn-ghost", onclick: async () => {
      try { await navigator.clipboard.writeText(shareLink); toast("Share link copied"); }
      catch (_) { await openModal("Share link", "Copy this link:", [{ name: "link", label: "Dashboard link", type: "text", value: shareLink }], "Done"); }
    } }, "Share link"),
    el("button", { class: "btn-ghost", onclick: () => window.print() }, "Export PDF (print)"),
    el("button", { class: "btn-ghost", onclick: () => exportDashboardCSV(dCache.d, dCache.def) }, "Export CSV"),
  ]));
  const grid = el("div", { class: "cards", style: "grid-template-columns:repeat(auto-fill,minmax(360px,1fr))" }, el("div", { class: "spinner" }, "Loading..."));
  view.appendChild(grid);
  const dCache = { d: null, def: null };
  try {
    const d = await API.get("/api/dashboards/" + id);
    const def = JSON.parse(d.definition || "{}");
    dCache.d = d; dCache.def = def;
    grid.innerHTML = "";
    view.querySelector("h2").textContent = d.name;
    for (const panel of def.panels || []) {
      const card = el("div", { class: "card" }, el("h3", {}, panel.title || "Panel"), el("div", { class: "spinner" }, "..."));
      grid.appendChild(card);
      API.post("/api/search", { query: panel.query, earliest: panel.earliest || "-24h", latest: "now", max_rows: 200 })
        .then((r) => {
          // "Chart" panels (type viz) chart any aggregate; raw events stay a list.
          const body = r.kind === "events" ? (panel.type === "table" ? renderTable(r) : renderEvents(r))
            : panel.type === "table" ? renderTable(r) : renderViz(r);
          card.lastChild.replaceWith(body);
        })
        .catch((ex) => { card.lastChild.replaceWith(el("div", { class: "empty" }, ex.message)); });
    }
    if (!(def.panels || []).length) grid.appendChild(el("div", { class: "empty" }, "This dashboard has no panels."));
  } catch (ex) { grid.innerHTML = ""; grid.appendChild(el("div", { class: "empty" }, ex.message)); }
}

async function newDashboard() {
  const v = await openModal("New dashboard", "Create a dashboard with one panel. Add more panels from the dashboard view later.", [
    { name: "name", label: "Dashboard name", type: "text", required: true, placeholder: "e.g. Web errors" },
    { name: "title", label: "First panel title", type: "text", value: "Panel 1" },
    { name: "query", label: "First panel query (Daru query language)", type: "textarea", required: true, value: "* | timechart span=1h count" },
    { name: "type", label: "Panel type", type: "select", value: "viz",
      options: [{ value: "viz", label: "Chart" }, { value: "table", label: "Table" }] },
  ], "Create dashboard");
  if (!v) return;
  const definition = JSON.stringify({ panels: [{ title: v.title || "Panel 1", query: v.query, type: v.type, earliest: "-24h" }] });
  try { await API.post("/api/dashboards", { name: v.name, definition }); toast("Dashboard created"); renderDashboards(document.getElementById("view")); }
  catch (ex) { toast(ex.message, "error"); }
}

// Export a dashboard as CSV: one section per panel, with the panel query
// and its result rows. Uses the existing search API.
async function exportDashboardCSV(d, def) {
  const lines = [["dashboard", d.name], ["exported", new Date().toISOString()], []];
  const csvEsc = (v) => { const s = String(v == null ? "" : v); return /[",\n]/.test(s) ? '"' + s.replace(/"/g, '""') + '"' : s; };
  for (const panel of def.panels || []) {
    lines.push(["panel", panel.title || "Panel", panel.query || ""]);
    try {
      const r = await API.post("/api/search", { query: panel.query, earliest: panel.earliest || "-24h", latest: "now", max_rows: 1000 });
      const cols = r.columns && r.columns.length ? r.columns : (r.rows[0] ? Object.keys(r.rows[0]) : []);
      if (cols.length) lines.push(cols);
      for (const row of r.rows || []) lines.push(cols.map((c) => row[c]));
    } catch (ex) { lines.push(["error", ex.message]); }
    lines.push([]);
  }
  downloadFile("daru-dashboard-" + d.name.replace(/[^0-9a-zA-Z-]/g, "_") + ".csv",
    lines.map((r) => r.map(csvEsc).join(",")).join("\n"), "text/csv");
  toast("Dashboard CSV downloaded");
}

// ===================== ALERTS =====================
async function renderAlerts(view) {
  view.appendChild(pageHead("Alerts", "Scheduled searches and their history", roleAtLeast(ME.role, "power") ? [
    el("button", { class: "btn-ghost", onclick: () => newAlert() }, "+ New alert"),
  ] : null));
  const savedWrap = el("div", {}, el("div", { class: "spinner" }, "Loading..."));
  const histWrap = el("div", {});
  view.appendChild(el("h3", { style: "margin:18px 0 8px;font-size:15px" }, "Scheduled alerts"));
  view.appendChild(savedWrap);
  view.appendChild(el("h3", { style: "margin:22px 0 8px;font-size:15px" }, "Recent firings"));
  view.appendChild(histWrap);
  try {
    const r = await API.get("/api/saved");
    const alerts = (r.saved || []).filter((s) => s.is_alert);
    savedWrap.innerHTML = "";
    if (!alerts.length) savedWrap.appendChild(el("div", { class: "empty" }, "No scheduled alerts."));
    else {
      const t = el("table", { class: "grid" }, el("tr", {}, ...["Name", "Query", "Schedule", "Condition", ""].map((h) => el("th", {}, h))));
      for (const a of alerts) {
        t.appendChild(el("tr", {},
          el("td", {}, a.name), el("td", {}, a.query), el("td", {}, a.cron), el("td", {}, a.condition || "count > 0"),
          el("td", {}, roleAtLeast(ME.role, "power") ? el("button", { class: "btn-ghost btn-sm btn-danger", onclick: async () => { if (await confirmDialog("Delete alert \"" + a.name + "\"? This cannot be undone.")) { await API.del("/api/saved/" + a.id); renderAlerts(view); } } }, "Delete") : null)));
      }
      savedWrap.appendChild(t);
    }
  } catch (ex) { savedWrap.innerHTML = ""; savedWrap.appendChild(el("div", { class: "empty" }, ex.message)); }
  try {
    const h = await API.get("/api/alerts/history");
    histWrap.innerHTML = "";
    if (!h.history || !h.history.length) histWrap.appendChild(el("div", { class: "empty" }, "No alerts have fired yet."));
    else {
      const t = el("table", { class: "grid" }, el("tr", {}, ...["Time", "Alert", "Severity", "Results", "Detail"].map((x) => el("th", {}, x))));
      for (const f of h.history) t.appendChild(el("tr", {},
        timeTd(f.fired_at), el("td", {}, f.search_name),
        el("td", {}, el("span", { class: "badge sev-" + f.severity }, f.severity)),
        el("td", { class: "num" }, String(f.result_count)), el("td", {}, f.detail)));
      histWrap.appendChild(t);
    }
  } catch (ex) { histWrap.appendChild(el("div", { class: "empty" }, ex.message)); }
}

async function newAlert() {
  const v = await openModal("New alert", "A scheduled search that fires when its condition is met.", [
    { name: "name", label: "Alert name", type: "text", required: true, placeholder: "e.g. Failed logins spike" },
    { name: "query", label: "Search (Daru query language)", type: "textarea", required: true, value: "error | stats count" },
    { name: "cron", label: "Cron schedule (minute hour day month weekday)", type: "text", required: true, value: "*/5 * * * *",
      validate: (val) => validateCron(val), help: "Example: */5 * * * * runs every 5 minutes." },
    { name: "condition", label: "Condition", type: "text", value: "count > 0" },
    { name: "severity", label: "Severity", type: "select", value: "medium",
      options: [{ value: "low", label: "low" }, { value: "medium", label: "medium" }, { value: "high", label: "high" }] },
    { name: "webhook", label: "Webhook URL (optional)", type: "text", placeholder: "https://example.com/hook",
      help: "Stored with the alert actions. The current scheduler only opens a notable event; webhook delivery is a scheduler feature, not yet implemented server side." },
  ], "Create alert");
  if (!v) return;
  const actions = { severity: v.severity, actions: ["notable"] };
  if (v.webhook) { actions.actions.push("webhook"); actions.webhook = v.webhook; }
  try {
    await API.post("/api/saved", { name: v.name, query: v.query, earliest: "-5m", latest: "now", is_alert: true, cron: v.cron, condition: v.condition || "count > 0", actions: JSON.stringify(actions) });
    toast("Alert created"); renderAlerts(document.getElementById("view"));
  } catch (ex) { toast(ex.message, "error"); }
}

// ===================== SECURITY =====================
async function renderSecurity(view) {
  view.appendChild(pageHead("Incidents", "Things flagged for a person to review: triage, assign, and close them"));
  if (ME && !ME.totp_enabled) {
    view.appendChild(el("div", { class: "notice", style: "border-left-color:var(--amber)" },
      "Two-factor authentication is off for your account. ", el("a", { href: "#/account" }, "Turn it on in Account"), "."));
  }
  const stats = el("div", { class: "stat-row" });
  const wrap = el("div", {}, el("div", { class: "spinner" }, "Loading..."));
  view.appendChild(stats);
  view.appendChild(wrap);
  try {
    const r = await API.get("/api/notable");
    const items = r.notable || [];
    const bySev = { critical: 0, high: 0, medium: 0, low: 0 };
    let open = 0;
    for (const n of items) { bySev[n.severity] = (bySev[n.severity] || 0) + 1; if (n.status !== "closed") open++; }
    stats.appendChild(statCard(items.length, "Total notable"));
    stats.appendChild(statCard(open, "Open"));
    stats.appendChild(statCard(bySev.critical || 0, "Critical"));
    stats.appendChild(statCard(bySev.high || 0, "High"));
    view.appendChild(renderMitrePanel(items));
    wrap.innerHTML = "";
    if (!items.length) { wrap.appendChild(el("div", { class: "empty" }, "No notable events. Create a security alert to populate this queue.")); return; }
    const t = el("table", { class: "grid" }, el("tr", {}, ...["Time", "Rule", "Severity", "Status", "Entity", "MITRE", ""].map((h) => el("th", {}, h))));
    for (const n of items) {
      const tr = el("tr", { style: "cursor:pointer", title: "Open incident" },
        timeTd(n.created_at), el("td", {}, n.rule_name),
        el("td", {}, el("span", { class: "badge sev-" + n.severity }, n.severity)),
        el("td", {}, n.status), el("td", {}, n.entity || "-"), el("td", {}, n.mitre || "-"),
        el("td", {}, roleAtLeast(ME.role, "power") ? statusSelect(n, view) : null));
      tr.addEventListener("click", (e) => { if (!["SELECT", "OPTION", "BUTTON", "A"].includes(e.target.tagName)) openIncident(n.id, view); });
      t.appendChild(tr);
    }
    wrap.appendChild(t);
  } catch (ex) { wrap.innerHTML = ""; wrap.appendChild(el("div", { class: "empty" }, ex.message)); }
}


// MITRE ATT&CK tactic names. Notable events carry a free-text mitre field,
// so grouping is defensive: unknown or missing values land in "Unmapped".
const MITRE_TACTICS = {
  "TA0001": "Initial Access", "TA0002": "Execution", "TA0003": "Persistence",
  "TA0004": "Privilege Escalation", "TA0005": "Defense Evasion",
  "TA0006": "Credential Access", "TA0007": "Discovery",
  "TA0008": "Lateral Movement", "TA0009": "Collection",
  "TA0010": "Exfiltration", "TA0011": "Command and Control",
  "TA0040": "Impact", "TA0042": "Resource Development",
  "TA0043": "Reconnaissance",
};

function mitreGroup(n) {
  const raw = String((n && (n.mitre || (n.fields && n.fields.mitre))) || "").trim();
  if (!raw) return "Unmapped";
  const first = raw.split(/[\s,;]+/)[0].toUpperCase();
  if (MITRE_TACTICS[first]) return MITRE_TACTICS[first] + " (" + first + ")";
  if (/^TA\d{4}$/.test(first)) return "Other tactic (" + first + ")";
  if (/^T\d{4}(\.\d{3})?$/.test(first)) return "Technique " + first + " (tactic not recorded)";
  return raw;
}

// renderMitrePanel groups notable events by MITRE tactic. It renders from
// the existing /api/notable response and degrades to "Unmapped" when the
// mitre field is absent, so it never breaks on older data.
function renderMitrePanel(items) {
  const groups = {};
  for (const n of items || []) {
    const g = mitreGroup(n);
    (groups[g] = groups[g] || []).push(n);
  }
  const card = el("div", { class: "card", style: "margin-bottom:16px" });
  card.appendChild(el("h3", {}, "MITRE ATT&CK coverage"));
  const total = (items || []).length;
  const mapped = total - (groups["Unmapped"] || []).length;
  card.appendChild(el("div", { class: "meta", style: "margin-bottom:10px" },
    total ? mapped + " of " + total + " notable events carry a MITRE mapping." : "No notable events yet. MITRE mappings come from the mitre field on notable events."));
  if (!total) return card;
  for (const name of Object.keys(groups).sort((a, b) => groups[b].length - groups[a].length)) {
    const rows = groups[name];
    const row = el("div", { style: "margin:8px 0" });
    row.appendChild(el("div", { style: "display:flex;justify-content:space-between;font-size:12.5px" },
      el("span", {}, name), el("span", { style: "color:var(--muted)" }, rows.length + " · " + Math.round((rows.length / total) * 100) + "%")));
    const bar = el("div", { style: "height:6px;border-radius:3px;background:var(--border);margin-top:3px;overflow:hidden" },
      el("div", { style: `height:100%;width:${Math.max(2, Math.round((rows.length / total) * 100))}%;background:var(--accent)` }));
    row.appendChild(bar);
    card.appendChild(row);
  }
  return card;
}

// openIncident shows one notable event with its timeline, notes, owner, and
// status. Power users and admins can act; others see it read-only.
async function openIncident(id, view) {
  const overlay = el("div", { class: "modal-overlay", role: "dialog", "aria-modal": "true" });
  const box = el("div", { class: "modal modal-wide" }, el("div", { class: "spinner" }, "Loading incident..."));
  overlay.appendChild(box);
  const close = () => { overlay.remove(); document.removeEventListener("keydown", onKey); renderSecurity((view.innerHTML = "", view)); };
  const onKey = (e) => { if (e.key === "Escape") close(); };
  overlay.addEventListener("click", (e) => { if (e.target === overlay) close(); });
  document.addEventListener("keydown", onKey);
  document.body.appendChild(overlay);
  const canAct = roleAtLeast(ME.role, "power");
  async function draw() {
    let r;
    try { r = await API.get("/api/notable/" + encodeURIComponent(id)); }
    catch (ex) { box.innerHTML = ""; box.appendChild(el("div", { class: "empty" }, ex.message)); return; }
    const n = r.notable, act = r.activity || [];
    box.innerHTML = "";
    box.appendChild(el("div", { style: "display:flex;justify-content:space-between;gap:12px;align-items:flex-start" },
      el("div", {}, el("h3", {}, n.rule_name),
        el("div", { class: "modal-sub" }, el("span", { class: "badge sev-" + n.severity }, n.severity), "  opened " + timeAgo(n.created_at) + " · " + fmtTime(n.created_at))),
      el("button", { class: "btn-ghost btn-sm", onclick: close, "aria-label": "Close" }, "Close")));
    const kv = el("dl", { class: "kv", style: "margin:4px 0 14px" });
    for (const [k, v] of [["Status", n.status], ["Owner", n.owner || "unassigned"], ["Entity", n.entity || "-"], ["MITRE", n.mitre || "-"], ["Detail", n.detail || "-"]]) {
      kv.appendChild(el("dt", {}, k)); kv.appendChild(el("dd", { style: "white-space:pre-wrap" }, v));
    }
    box.appendChild(kv);
    if (n.raw) box.appendChild(el("details", { style: "margin-bottom:14px" }, el("summary", { style: "cursor:pointer;color:var(--muted)" }, "Raw event"),
      el("pre", { class: "event-raw", style: "background:var(--bg-2);padding:10px;border-radius:6px;max-height:200px;overflow:auto" }, n.raw)));
    if (canAct) {
      const actions = el("div", { class: "toolbar" });
      const st = el("select", { "aria-label": "Status" }, ...["new", "in_progress", "closed"].map((x) => el("option", { value: x, ...(x === n.status ? { selected: "" } : {}) }, x)));
      st.addEventListener("change", async () => { try { await API.post("/api/notable/" + id + "/status", { status: st.value }); toast("Status updated"); draw(); } catch (ex) { toast(ex.message, "error"); } });
      actions.appendChild(el("label", { style: "display:flex;gap:6px;align-items:center" }, "Status", st));
      if (n.owner !== ME.username) actions.appendChild(el("button", { class: "btn-ghost", onclick: async () => {
        try { await API.post("/api/notable/" + id + "/assign", { owner: ME.username }); toast("Assigned to you"); draw(); } catch (ex) { toast(ex.message, "error"); }
      } }, "Assign to me"));
      actions.appendChild(el("button", { class: "btn-ghost", onclick: async () => {
        const v = await openModal("Assign incident", "Enter the username to assign this incident to, or leave it empty to unassign.", [{ name: "owner", label: "Username", type: "text", value: n.owner || "" }], "Assign");
        if (!v) return;
        try { await API.post("/api/notable/" + id + "/assign", { owner: v.owner }); toast(v.owner ? "Assigned to " + v.owner : "Unassigned"); draw(); } catch (ex) { toast(ex.message, "error"); }
      } }, "Assign to..."));
      box.appendChild(actions);
    }
    box.appendChild(el("h4", { style: "margin:6px 0 8px;font-size:13px;text-transform:uppercase;letter-spacing:.5px;color:var(--muted)" }, "Timeline"));
    const tl = el("ol", { class: "timeline" });
    tl.appendChild(el("li", { class: "tl-system" }, el("div", { class: "tl-meta" }, fmtTime(n.created_at) + " · Daru"), el("div", {}, "Incident opened by rule " + n.rule_name)));
    for (const a of act) {
      tl.appendChild(el("li", { class: a.kind === "note" ? "tl-note" : "tl-system" },
        el("div", { class: "tl-meta" }, fmtTime(a.time) + " · " + a.author), el("div", { style: "white-space:pre-wrap" }, a.text)));
    }
    box.appendChild(tl);
    if (canAct) {
      const note = el("textarea", { rows: "3", placeholder: "Add a note: what you checked, what you found, next steps", "aria-label": "Note", style: "width:100%" });
      box.appendChild(note);
      box.appendChild(el("div", { class: "modal-actions" }, el("button", { class: "btn-primary", onclick: async () => {
        if (!note.value.trim()) return;
        try { await API.post("/api/notable/" + id + "/notes", { text: note.value }); toast("Note added"); draw(); } catch (ex) { toast(ex.message, "error"); }
      } }, "Add note")));
    }
  }
  draw();
}

function statusSelect(n, view) {
  const sel = el("select", { class: "time-select", style: "padding:3px 8px" },
    ...["new", "in_progress", "closed"].map((s) => el("option", { value: s, ...(s === n.status ? { selected: "" } : {}) }, s)));
  sel.addEventListener("change", async () => {
    try { await API.post("/api/notable/" + n.id + "/status", { status: sel.value }); toast("Updated"); }
    catch (ex) { toast(ex.message, "error"); }
  });
  return sel;
}

function statCard(n, label) {
  // Numbers are locale-formatted; string labels (e.g. "Top protocol": TCP) are
  // shown as-is so they don't become NaN.
  const display = typeof n === "number" ? fmtNum(n) : (n == null || n === "" ? "-" : String(n));
  const help = STAT_HELP[label];
  const tip = help ? el("span", { class: "ov-tip", tabindex: "0", role: "button", "aria-label": "What is " + label + "?" }, "i", el("span", { class: "ov-tip-body", role: "tooltip" }, help)) : null;
  const num = el("div", { class: "n", style: typeof n === "number" ? "" : "font-size:18px" }, display);
  return el("div", { class: "stat" }, num, el("div", { class: "l" }, label, tip), help ? el("div", { class: "ov-help-text" }, help) : null);
}

// ===================== NETWORK (devices) =====================
// renderNetwork lives in network.js.

// ===================== RECON =====================
let reconConnectors = [];
async function renderRecon(view) {
  view.appendChild(pageHead("Recon & scanning", "Run authorized security tools and pull results into Daru"));
  renderReconTasks(view, API.get("/api/recon/connectors").catch(() => null), () => loadHistory());

  // Security posture overview (aggregate across all scans).
  const posture = el("div", { style: "margin-bottom:20px" });
  view.appendChild(posture);
  renderPosture(posture);

  const layout = el("div", { class: "search-layout" });
  const left = el("div", { class: "fields-panel", style: "max-height:none" });
  const right = el("div", {});
  layout.appendChild(left);
  layout.appendChild(right);
  view.appendChild(layout);

  // Full-width tool catalog: every connector as its own card.
  const catSection = el("div", { style: "margin-top:22px" });
  const catHead = el("div", { class: "toolbar", style: "justify-content:space-between;align-items:center;margin-bottom:10px" },
    el("h3", { style: "margin:0;font-size:15px" }, "Tool catalog"),
    el("span", { class: "page-sub", id: "cat-count" }, ""));
  const catWrap = el("div", { class: "cards" });
  catSection.appendChild(catHead);
  catSection.appendChild(catWrap);
  view.appendChild(catSection);

  left.appendChild(el("h4", {}, "New scan"));
  const form = el("div", { class: "form", style: "max-width:none;gap:9px" });
  const canScan = roleAtLeast(ME.role, "power");

  const connSel = el("select", {});
  const profSel = el("select", {});
  const targetIn = el("input", { placeholder: "target (host, CIDR, URL, domain)" });
  const portsIn = el("input", { placeholder: "ports (optional, e.g. 1-1000)" });
  const authIn = el("input", { placeholder: "authorization reference (ticket / ROE id)" });
  const extChk = el("input", { type: "checkbox" });
  const confirmChk = el("input", { type: "checkbox" });
  const runBtn = el("button", { class: "btn-primary", onclick: submit }, "Run scan");
  const formErr = el("p", { class: "form-error" });

  function fillProfiles() {
    const c = reconConnectors.find((x) => x.name === connSel.value);
    profSel.innerHTML = "";
    (c?.profiles || []).forEach((p) => profSel.appendChild(el("option", { value: p.name }, `${p.name} - ${p.desc}`)));
    left.querySelector(".conn-hint").textContent = c ? `${c.desc}  (${c.target_kind}${c.needs_root ? ", needs root" : ""})` : "";
    if (c && c.allow_empty) targetIn.placeholder = "optional - leave blank to scan your own network";
    else targetIn.placeholder = "target: " + (c?.target_kind || "host");
  }
  connSel.addEventListener("change", fillProfiles);

  form.appendChild(el("label", {}, "Tool", connSel));
  form.appendChild(el("div", { class: "conn-hint", style: "font-size:11.5px;color:var(--muted)" }));
  form.appendChild(el("label", {}, "Profile", profSel));
  form.appendChild(el("label", {}, "Target (optional for local and own-network scans)", targetIn));
  form.appendChild(el("label", {}, "Ports", portsIn));
  form.appendChild(el("label", {}, "Authorization reference (external targets only)", authIn));
  form.appendChild(el("label", { style: "flex-direction:row;align-items:center;gap:8px" }, extChk, el("span", {}, "Allow external (public) target")));
  form.appendChild(el("label", { style: "flex-direction:row;align-items:center;gap:8px" }, confirmChk, el("span", {}, "I am authorized (required for external targets)")));
  form.appendChild(el("div", { style: "font-size:11.5px;color:var(--muted)" }, "Scanning your own network, localhost, or private IPs needs no authorization reference."));
  form.appendChild(runBtn);
  form.appendChild(formErr);
  if (!canScan) { form.querySelectorAll("input,select,button").forEach((e) => e.disabled = true); formErr.textContent = "Power or admin role required to run scans."; }
  left.appendChild(form);

  // Scheduled scans management.
  if (canScan) {
    right.appendChild(el("div", { class: "toolbar", style: "justify-content:space-between;align-items:center;margin-bottom:8px" },
      el("h3", { style: "margin:0;font-size:15px" }, "Scheduled scans"),
      el("button", { class: "btn-ghost btn-sm", onclick: addSchedule }, "+ Schedule")));
    const schedWrap = el("div", { style: "margin-bottom:16px" }, el("div", { class: "spinner" }, "Loading..."));
    right.appendChild(schedWrap);
    loadSchedules(schedWrap);
    window.__reloadSchedules = () => loadSchedules(schedWrap);
  }

  right.appendChild(el("h3", { style: "margin:0 0 10px;font-size:15px" }, "Scan history"));
  const histWrap = el("div", {}, el("div", { class: "spinner" }, "Loading..."));
  right.appendChild(histWrap);

  async function loadSchedules(wrap) {
    try {
      const r = await API.get("/api/recon/schedules");
      const list = r.schedules || [];
      wrap.innerHTML = "";
      if (!list.length) { wrap.appendChild(el("div", { class: "empty", style: "padding:14px" }, "No scheduled scans. Click “+ Schedule” to add continuous monitoring.")); return; }
      const t = el("table", { class: "grid" }, el("tr", {}, ...["Tool", "Target", "Cron", "Last run", ""].map((h) => el("th", {}, h))));
      for (const sc of list) {
        t.appendChild(el("tr", {},
          el("td", { class: "nowrap" }, sc.connector), el("td", {}, sc.target || "local"), el("td", { class: "nowrap" }, sc.cron),
          timeTd(sc.last_run, "never"),
          el("td", {}, el("button", { class: "btn-ghost btn-sm btn-danger", onclick: async () => { if (await confirmDialog("Delete scheduled scan " + sc.connector + " on " + (sc.target || "local") + "?")) { await API.del("/api/recon/schedules/" + sc.id); loadSchedules(wrap); } } }, "Delete"))));
      }
      wrap.appendChild(t);
    } catch (ex) { wrap.innerHTML = ""; wrap.appendChild(el("div", { class: "empty" }, ex.message)); }
  }

  async function addSchedule() {
    const conn = connSel.value;
    if (!conn) { toast("Pick a tool first", "error"); return; }
    const v = await openModal("Schedule scan", "Run " + conn + " on a cron schedule for continuous monitoring.", [
      { name: "target", label: "Target (blank for local / own network)", type: "text", value: targetIn.value.trim() },
      { name: "cron", label: "Cron schedule (minute hour day month weekday)", type: "text", required: true, value: "0 * * * *",
        validate: (val) => validateCron(val), help: "Examples: */30 * * * * every 30 min, 0 * * * * hourly, 0 2 * * * daily at 02:00 UTC." },
      { name: "authorization_ref", label: "Authorization reference (ticket, ROE, or engagement id; required for public targets)", type: "text", value: "" },
      { name: "allow_external", label: "Allow public (non-private) targets", type: "checkbox", value: false },
    ], "Schedule scan");
    if (!v) return;
    try {
      await API.post("/api/recon/schedules", { connector: conn, target: v.target.trim(), profile: profSel.value, ports: portsIn.value.trim(), cron: v.cron.trim(), authorization_ref: v.authorization_ref, allow_external: v.allow_external, confirmed: !!v.authorization_ref });
      toast("Scheduled scan created");
      if (window.__reloadSchedules) window.__reloadSchedules();
    } catch (ex) { toast(ex.message, "error"); }
  }

  try {
    const r = await API.get("/api/recon/connectors");
    reconConnectors = r.connectors || [];
    connSel.innerHTML = "";
    for (const c of reconConnectors) {
      connSel.appendChild(el("option", { value: c.name, ...(c.available ? {} : { disabled: "" }) },
        c.name + (c.available ? "" : " (not installed)") + "  · " + c.category));
    }
    const firstAvail = reconConnectors.find((c) => c.available);
    if (firstAvail) connSel.value = firstAvail.name;
    fillProfiles();
    renderCatalog(catWrap, reconConnectors, (name) => {
      connSel.value = name; fillProfiles();
      left.scrollIntoView({ behavior: "smooth", block: "start" });
      targetIn.focus();
    });
    const avail = reconConnectors.filter((c) => c.available).length;
    document.getElementById("cat-count").textContent = `${avail} of ${reconConnectors.length} tools available`;
  } catch (ex) { formErr.textContent = ex.message; }

  async function submit() {
    formErr.textContent = "";
    try {
      const r = await API.post("/api/recon/scan", {
        connector: connSel.value, target: targetIn.value.trim(), profile: profSel.value,
        ports: portsIn.value.trim(), authorization_ref: authIn.value.trim(),
        allow_external: extChk.checked || (targetLooksPublic(targetIn.value) && confirmChk.checked && authIn.value.trim().length >= 3), confirmed: confirmChk.checked,
      });
      toast("Scan started");
      loadHistory();
    } catch (ex) { formErr.textContent = ex.message; }
  }

  async function loadHistory() {
    try {
      const r = await API.get("/api/recon/scans");
      histWrap.innerHTML = "";
      if (!r.scans || !r.scans.length) { histWrap.appendChild(el("div", { class: "empty" }, "No scans yet.")); return; }
      const t = el("table", { class: "grid" }, el("tr", {}, ...["Started", "Tool", "Target", "Profile", "Status", "Findings", ""].map((h) => el("th", {}, h))));
      for (const sc of r.scans) {
        t.appendChild(el("tr", {},
          timeTd(sc.started_at), el("td", { class: "nowrap" }, sc.connector), el("td", {}, sc.target),
          el("td", {}, sc.profile), el("td", {}, statusBadge(sc.status)),
          el("td", { class: "num" }, String(sc.finding_count)),
          el("td", { class: "nowrap" }, el("button", { class: "btn-ghost btn-sm", onclick: () => viewFindings(sc) }, "View"),
            sc.status === "running" && roleAtLeast(ME.role, "power") && (sc.created_by === ME.username || ME.role === "admin")
              ? el("button", { class: "btn-ghost btn-sm btn-stop", onclick: async (e) => {
                  e.target.disabled = true;
                  try { await API.post(`/api/recon/scans/${sc.id}/stop`, {}); toast("Scan stopped", "info"); } catch (ex) { toast(ex.message, "error"); }
                  loadHistory();
                } }, "Stop") : null)));
      }
      histWrap.appendChild(t);
    } catch (ex) { histWrap.innerHTML = ""; histWrap.appendChild(el("div", { class: "empty" }, ex.message)); }
  }

  async function viewFindings(sc) {
    const r = await API.get(`/api/recon/scans/${sc.id}/findings`);
    const rows = r.findings || [];
    const panel = el("div", { style: "margin-top:12px" });

    // Severity summary chips.
    const counts = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
    for (const f of rows) counts[f.severity] = (counts[f.severity] || 0) + 1;
    const summary = el("div", { class: "toolbar", style: "margin-bottom:10px;gap:8px;flex-wrap:wrap" });
    summary.appendChild(el("span", { style: "color:var(--muted);font-size:12.5px" }, `${sc.connector} on ${sc.target || "local"}, ${rows.length} findings`));
    for (const s of ["critical", "high", "medium", "low", "info"]) {
      if (counts[s]) summary.appendChild(el("span", { class: "badge sev-" + (s === "info" ? "low" : s) }, `${counts[s]} ${s}`));
    }
    if (rows.length) summary.appendChild(el("button", { class: "btn-ghost btn-sm", style: "margin-left:auto", onclick: () => exportFindingsCSV(`daru-${sc.connector}-${(sc.target || "local").replace(/[^0-9a-zA-Z.]/g, "_")}.csv`, rows) }, "Download CSV"));
    panel.appendChild(summary);
    if (sc.command) panel.appendChild(el("div", { class: "notice", style: "font-family:var(--mono);font-size:11.5px;word-break:break-all" }, sc.command));

    const results = el("div", { class: "results" });
    results.appendChild(el("div", { class: "results-tabs" }, el("span", { class: "results-tab active" }, toolDashboardTitle(sc.connector))));
    const body = el("div", { class: "results-body" });
    if (!rows.length) body.appendChild(el("div", { class: "empty" }, sc.error || "No findings."));
    else body.appendChild(renderToolDashboard(sc.connector, rows));
    results.appendChild(body);
    panel.appendChild(results);

    const existing = right.querySelector("#recon-results");
    if (existing) existing.remove();
    panel.id = "recon-results";
    right.appendChild(panel);
  }

  loadHistory();
  // Auto-refresh history while scans may be running.
  const timer = setInterval(() => { if (location.hash === "#/recon") loadHistory(); else clearInterval(timer); }, 4000);
}

function statusBadge(s) {
  const cls = s === "completed" ? "sev-low" : s === "failed" ? "sev-high" : "sev-medium";
  return el("span", { class: "badge " + cls }, s);
}

// renderPosture shows the aggregate security posture across all recon scans.
async function renderPosture(wrap) {
  let ov;
  try { ov = await API.get("/api/recon/overview"); } catch (_) { return; }
  if (!ov || !ov.total_findings) return;
  wrap.innerHTML = "";
  const sc = ov.severity_counts || {};
  const stats = el("div", { class: "stat-row" });
  stats.appendChild(statCard(ov.total_findings, "Total findings"));
  stats.appendChild(statCard(sc.critical || 0, "Critical"));
  stats.appendChild(statCard(sc.high || 0, "High"));
  stats.appendChild(statCard(sc.medium || 0, "Medium"));
  // Open security alerts (new devices / new ports) from the notable queue.
  try {
    const nt = await API.get("/api/notable");
    const open = (nt.notable || []).filter((n) => n.status !== "closed").length;
    const alertCard = statCard(open, "Open alerts");
    if (open > 0) { alertCard.style.cursor = "pointer"; alertCard.onclick = () => { location.hash = "#/security"; }; alertCard.title = "View in Security"; }
    stats.appendChild(alertCard);
  } catch (_) {}
  wrap.appendChild(stats);

  const cols = el("div", { class: "cards", style: "grid-template-columns:1fr 1fr" });
  // Top hosts by risk.
  const hc = el("div", { class: "card" });
  hc.appendChild(el("h3", {}, "Top hosts by risk"));
  if (!(ov.top_hosts || []).length) hc.appendChild(el("div", { class: "meta" }, "No host findings yet."));
  else {
    const t = el("table", { class: "grid" }, el("tr", {}, ...["Host", "Crit", "High", "Med", "Total"].map((h) => el("th", {}, h))));
    for (const h of ov.top_hosts) {
      t.appendChild(el("tr", { style: "cursor:pointer", onclick: () => { location.hash = "#/device/" + encodeURIComponent(h.host); } },
        el("td", {}, el("a", { href: "#/device/" + encodeURIComponent(h.host), style: "color:var(--accent);text-decoration:none" }, h.host)),
        el("td", {}, h.critical ? el("span", { class: "badge sev-critical" }, String(h.critical)) : "-"),
        el("td", {}, h.high ? el("span", { class: "badge sev-high" }, String(h.high)) : "-"),
        el("td", {}, h.medium ? el("span", { class: "badge sev-medium" }, String(h.medium)) : "-"),
        el("td", { class: "num" }, String(h.total))));
    }
    hc.appendChild(t);
  }
  cols.appendChild(hc);

  // Recent notable findings.
  const rc = el("div", { class: "card" });
  rc.appendChild(el("h3", {}, "Recent high-severity findings"));
  if (!(ov.recent_high || []).length) rc.appendChild(el("div", { class: "meta" }, "No high-severity findings yet."));
  else {
    const t = el("table", { class: "grid" }, el("tr", {}, ...["Sev", "Host", "Finding", "Tool"].map((h) => el("th", {}, h))));
    for (const f of ov.recent_high.slice(0, 12)) {
      t.appendChild(el("tr", {},
        el("td", {}, el("span", { class: "badge sev-" + f.severity }, f.severity)),
        el("td", { class: "nowrap" }, f.target || "-"),
        el("td", { style: "white-space:normal" }, f.title),
        el("td", { class: "nowrap" }, (f.fields && f.fields.connector) || "-")));
    }
    rc.appendChild(t);
  }
  cols.appendChild(rc);
  wrap.appendChild(cols);
}

// downloadFile triggers a browser download of text content.
function downloadFile(name, content, type = "text/html") {
  const blob = new Blob([content], { type });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url; a.download = name;
  document.body.appendChild(a); a.click(); a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

// exportDeviceReport builds a standalone, printable HTML report for a host and
// downloads it, a shareable deliverable for an assessment.
// exportFindingsCSV downloads findings as a spreadsheet-friendly CSV.
function exportFindingsCSV(name, findings) {
  const esc = (v) => {
    const s = String(v == null ? "" : v);
    return /[",\n]/.test(s) ? '"' + s.replace(/"/g, '""') + '"' : s;
  };
  const rows = [["severity", "target", "port", "service", "title", "detail", "tool", "seen_at"]];
  for (const f of findings) {
    const fl = f.fields || {};
    rows.push([f.severity, f.target, f.port, f.service, f.title, f.detail, fl.connector || "", fl.seen_at || ""]);
  }
  const csv = rows.map((r) => r.map(esc).join(",")).join("\n");
  downloadFile(name, csv, "text/csv");
  toast("CSV downloaded");
}

function exportDeviceReport(ip, a, findings) {
  // Build the report with DOM nodes and textContent only, never by string
  // interpolation, so finding data can never inject HTML into the report.
  const now = new Date().toISOString().replace("T", " ").slice(0, 19);
  const counts = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
  for (const f of findings) counts[f.severity] = (counts[f.severity] || 0) + 1;
  const facts = [["IP", ip], ["Hostname", a.hostname], ["MAC", a.mac], ["Vendor", a.vendor],
    ["OS", a.os], ["Open ports", a.open_ports], ["First seen", a.first_seen], ["Last seen", a.last_seen]]
    .filter(([, v]) => v);
  const sevColor = { critical: "#b91c1c", high: "#dc2626", medium: "#b45309", low: "#15803d", info: "#475569" };
  const doc = document.implementation.createHTMLDocument("Daru report - " + ip);
  const style = doc.createElement("style");
  style.textContent = "body{font:14px system-ui,Segoe UI,Roboto,sans-serif;color:#1e293b;max-width:960px;margin:32px auto;padding:0 20px}"
    + "h1{margin:0 0 2px}.sub{color:#64748b;margin-bottom:20px}"
    + ".facts{display:grid;grid-template-columns:repeat(auto-fit,minmax(180px,1fr));gap:8px 24px;margin:14px 0 22px;padding:14px;border:1px solid #e2e8f0;border-radius:8px}"
    + ".facts div .k{color:#64748b;font-size:11px;text-transform:uppercase}.facts div .v{font-family:ui-monospace,monospace}"
    + ".sev{display:flex;gap:10px;margin:0 0 18px;flex-wrap:wrap}.chip{border:1px solid #e2e8f0;border-radius:8px;padding:8px 14px}.chip b{font-size:20px;display:block}"
    + "table{width:100%;border-collapse:collapse;font-size:12.5px}th,td{text-align:left;padding:6px 9px;border-bottom:1px solid #eef2f7;vertical-align:top}"
    + "th{background:#f8fafc;text-transform:uppercase;font-size:10.5px;color:#64748b}"
    + ".foot{margin-top:24px;color:#94a3b8;font-size:11px}@media print{body{margin:0}}";
  doc.head.appendChild(style);
  const body = doc.body;
  const h1 = doc.createElement("h1"); h1.textContent = "Device Intelligence Report"; body.appendChild(h1);
  const sub = doc.createElement("div"); sub.className = "sub";
  sub.textContent = ip + (a.hostname ? " (" + a.hostname + ")" : "") + " - generated " + now + " by Daru";
  body.appendChild(sub);
  const factsDiv = doc.createElement("div"); factsDiv.className = "facts";
  for (const [k, v] of facts) {
    const cell = doc.createElement("div");
    const key = doc.createElement("div"); key.className = "k"; key.textContent = k;
    const val = doc.createElement("div"); val.className = "v"; val.textContent = v;
    cell.appendChild(key); cell.appendChild(val); factsDiv.appendChild(cell);
  }
  body.appendChild(factsDiv);
  const sevDiv = doc.createElement("div"); sevDiv.className = "sev";
  for (const sev of ["critical", "high", "medium", "low", "info"]) {
    const chip = doc.createElement("div"); chip.className = "chip";
    const num = doc.createElement("b"); num.style.color = sevColor[sev]; num.textContent = String(counts[sev] || 0);
    chip.appendChild(num); chip.appendChild(doc.createTextNode(sev)); sevDiv.appendChild(chip);
  }
  body.appendChild(sevDiv);
  const h3 = doc.createElement("h3"); h3.textContent = "Findings (" + findings.length + ")"; body.appendChild(h3);
  const table = doc.createElement("table");
  const headRow = doc.createElement("tr");
  for (const h of ["Severity", "Tool", "Port", "Service", "Title", "Detail"]) {
    const th = doc.createElement("th"); th.textContent = h; headRow.appendChild(th);
  }
  table.appendChild(headRow);
  for (const f of findings) {
    const row = doc.createElement("tr");
    const sevCell = doc.createElement("td");
    const badge = doc.createElement("span");
    badge.style.cssText = "color:#fff;background:" + (sevColor[f.severity] || "#475569") + ";padding:1px 7px;border-radius:9px;font-size:11px";
    badge.textContent = f.severity; sevCell.appendChild(badge); row.appendChild(sevCell);
    for (const val of [(f.fields && f.fields.connector) || "", f.port || "", f.service || "", f.title, f.detail || ""]) {
      const td = doc.createElement("td"); td.textContent = val; row.appendChild(td);
    }
    table.appendChild(row);
  }
  body.appendChild(table);
  const foot = doc.createElement("div"); foot.className = "foot";
  foot.textContent = "Daru - self-hosted log analytics, SIEM and authorized recon. Report for authorized assessment only.";
  body.appendChild(foot);
  const html = "<!doctype html>\n" + doc.documentElement.outerHTML;
  downloadFile(`daru-report-${ip.replace(/[^0-9a-zA-Z.]/g, "_")}.html`, html);
  toast("Report downloaded");
}

// Common port → service names and sensitivity flags for the device services
// summary.
const PORT_SERVICES = {
  "21": "ftp", "22": "ssh", "23": "telnet", "25": "smtp", "53": "dns", "80": "http",
  "110": "pop3", "111": "rpcbind", "135": "msrpc", "139": "netbios", "143": "imap",
  "443": "https", "445": "smb", "631": "ipp", "993": "imaps", "995": "pop3s",
  "1433": "mssql", "1521": "oracle", "3306": "mysql", "3389": "rdp", "5432": "postgres",
  "5900": "vnc", "6379": "redis", "8080": "http-alt", "8443": "https-alt", "9200": "elasticsearch",
  "27017": "mongodb", "11211": "memcached",
};
const RISKY_PORTS = { "23": 1, "445": 1, "139": 1, "3389": 1, "5900": 1, "6379": 1, "3306": 1, "5432": 1, "1433": 1, "27017": 1, "11211": 1, "9200": 1 };
const RISKY_SERVICES = { telnet: 1, smb: 1, netbios: 1, rdp: 1, vnc: 1, redis: 1, mysql: 1, postgres: 1, postgresql: 1, mssql: 1, mongodb: 1, memcached: 1, elasticsearch: 1 };
function portServiceName(port) { return PORT_SERVICES[String(port)] || ""; }

// renderDevicePage aggregates everything Daru knows about one host: its
// inventory identity plus every finding from every tool that targeted it,
// a per-device "god mode" intelligence view.
async function renderDevicePage(view, ip) {
  const bar = el("div", { class: "toolbar", style: "margin-bottom:10px;justify-content:space-between" },
    el("a", { href: "#/network", class: "btn-ghost btn-sm", style: "text-decoration:none" }, "← Network"));
  view.appendChild(bar);
  let data;
  try { data = await API.get("/api/device/" + encodeURIComponent(ip)); }
  catch (ex) { view.appendChild(el("div", { class: "empty" }, ex.message)); return; }
  const a = data.asset || {};
  const findings = data.findings || [];
  const actions = el("div", { class: "toolbar", style: "margin:0;gap:8px" });
  if (roleAtLeast(ME.role, "power")) {
    actions.appendChild(el("button", { class: "btn-primary btn-sm", onclick: () => rescanHost() }, "Deep scan this host"));
  }
  actions.appendChild(el("button", { class: "btn-ghost btn-sm", onclick: () => exportFindingsCSV(`daru-${ip.replace(/[^0-9a-zA-Z.]/g, "_")}.csv`, findings) }, "Download CSV"));
  actions.appendChild(el("button", { class: "btn-ghost btn-sm", onclick: () => exportDeviceReport(ip, a, findings) }, "Export report"));
  bar.appendChild(actions);

  async function rescanHost() {
    try {
      await API.post("/api/recon/scan", { connector: "deep-scan", target: ip, profile: "thorough", confirmed: true });
      toast("Deep scan started for " + ip + "; this view updates automatically");
    } catch (ex) { toast(ex.message, "error"); }
  }

  // Auto-refresh: if the finding count changes (e.g. a rescan completes),
  // re-render the whole device view so it stays live.
  const curCount = findings.length;
  const devTimer = setInterval(async () => {
    if (location.hash !== "#/device/" + encodeURIComponent(ip)) { clearInterval(devTimer); return; }
    try {
      const d2 = await API.get("/api/device/" + encodeURIComponent(ip));
      if ((d2.findings || []).length !== curCount) {
        clearInterval(devTimer);
        view.innerHTML = "";
        renderDevicePage(view, ip);
      }
    } catch (_) {}
  }, 5000);

  const title = a.hostname ? `${ip} (${a.hostname})` : ip;
  view.appendChild(pageHead(title, "Device intelligence, everything Daru has observed about this host"));
  view.appendChild(deviceSummary(ip, a, findings));
  if (data.asset) view.appendChild(deviceControlCard(ip, a, () => route()));

  // Identity facts.
  const facts = [
    ["IP", ip], ["Hostname", a.hostname], ["MAC", a.mac], ["Vendor", a.vendor],
    ["OS", a.os], ["Open ports", a.open_ports], ["Status", a.status],
    ["First seen", fmtTime(a.first_seen)], ["Last seen", fmtTime(a.last_seen)], ["Source", a.source],
  ].filter(([, v]) => v);
  const card = el("div", { class: "card", style: "margin-bottom:16px" });
  const grid = el("div", { style: "display:grid;grid-template-columns:repeat(auto-fit,minmax(180px,1fr));gap:10px 24px" });
  for (const [k, v] of facts) {
    grid.appendChild(el("div", {},
      el("div", { style: "color:var(--muted);font-size:11px;text-transform:uppercase;letter-spacing:0.4px" }, k),
      el("div", { style: "font-family:var(--mono);color:var(--text-strong);font-size:13px;word-break:break-all" }, v)));
  }
  card.appendChild(grid);
  view.appendChild(card);

  // Severity summary.
  const counts = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
  for (const f of findings) counts[f.severity] = (counts[f.severity] || 0) + 1;
  const stats = el("div", { class: "stat-row" });
  stats.appendChild(statCard(findings.length, "Total findings"));
  for (const s of ["critical", "high", "medium"]) stats.appendChild(statCard(counts[s] || 0, s + " severity"));
  view.appendChild(stats);

  // Exposed services summary: group open ports into recognizable services.
  const portSvc = {};
  for (const f of findings) {
    const fl = f.fields || {};
    const port = (fl.port || (f.port || "").split("/")[0] || "").trim();
    if (!port) continue;
    const svc = (f.service && f.service !== "device" && f.service !== "open-port" ? f.service : "") || fl.service || portServiceName(port);
    if (svc && svc !== "tcp" && svc !== "udp") portSvc[port] = svc;
    else if (!portSvc[port]) portSvc[port] = portServiceName(port) || "";
  }
  const svcEntries = Object.entries(portSvc).sort((a, b) => (parseInt(a[0]) || 0) - (parseInt(b[0]) || 0));
  if (svcEntries.length) {
    const card = el("div", { class: "card", style: "margin-bottom:16px" });
    card.appendChild(el("h3", {}, "Exposed services (" + svcEntries.length + ")"));
    const chips = el("div", { style: "display:flex;gap:8px;flex-wrap:wrap;margin-top:8px" });
    for (const [port, svc] of svcEntries) {
      const risky = RISKY_SERVICES[svc] || RISKY_PORTS[port];
      chips.appendChild(el("span", { class: "badge " + (risky ? "sev-medium" : "sev-low"), title: risky ? "Commonly sensitive service" : "" },
        port + (svc ? " " + svc : "")));
    }
    card.appendChild(chips);
    view.appendChild(card);
  }

  // Findings grouped by tool.
  if (!findings.length) { view.appendChild(el("div", { class: "empty" }, "No scan findings for this host yet. Run a scan or deep-scan from Recon.")); return; }
  const byTool = {};
  for (const f of findings) { const c = (f.fields && f.fields.connector) || "scan"; (byTool[c] = byTool[c] || []).push(f); }
  view.appendChild(el("h3", { style: "margin:4px 0 10px;font-size:15px" }, "Findings by tool"));
  for (const tool of Object.keys(byTool).sort()) {
    const rows = byTool[tool];
    const results = el("div", { class: "results", style: "margin-bottom:14px" });
    results.appendChild(el("div", { class: "results-tabs" }, el("span", { class: "results-tab active" }, `${toolDashboardTitle(tool)} · ${rows.length}`)));
    const body = el("div", { class: "results-body" });
    const t = el("table", { class: "grid" }, el("tr", {}, ...["Severity", "Port", "Service", "Title", "Detail"].map((h) => el("th", {}, h))));
    for (const f of rows) t.appendChild(el("tr", {},
      el("td", {}, el("span", { class: "badge sev-" + (f.severity === "info" ? "low" : f.severity || "low") }, f.severity)),
      el("td", {}, f.port || "-"), el("td", {}, f.service || "-"),
      el("td", { style: "white-space:normal" }, f.title),
      el("td", { style: "white-space:normal" }, f.detail || "")));
    body.appendChild(t);
    results.appendChild(body);
    view.appendChild(results);
  }
}

// renderToolPage is a dedicated dashboard for a single tool: its description,
// capability, profiles, a run panel, and its own scan history + results.
async function renderToolPage(view, name) {
  const back = el("a", { href: "#/recon", class: "btn-ghost btn-sm", style: "text-decoration:none" }, "← All tools");
  view.appendChild(el("div", { class: "toolbar", style: "margin-bottom:10px" }, back));

  let connectors = reconConnectors;
  if (!connectors || !connectors.length) {
    try { connectors = (await API.get("/api/recon/connectors")).connectors || []; reconConnectors = connectors; } catch (_) { connectors = []; }
  }
  const c = connectors.find((x) => x.name === name);
  if (!c) { view.appendChild(el("div", { class: "empty" }, "Unknown tool: " + name)); return; }

  view.appendChild(pageHead(toolDashboardTitle(c.name).replace(/,.*/, ""), c.desc,
    [el("span", { class: "badge " + (c.available ? "badge-ok" : "sev-high"), style: "align-self:center" }, c.available ? "ready" : "not installed")]));
  view.appendChild(el("div", { class: "page-sub", style: "margin-top:-8px;margin-bottom:14px" },
    `${c.category} · target: ${c.target_kind}${c.needs_root ? " · needs capability" : ""}${c.allow_empty ? " · scans your own network with no target" : ""}`));
  if (NATIVE_FALLBACK[c.name]) {
    view.appendChild(el("div", { class: "notice", style: "border-left-color:var(--green);margin-bottom:14px" },
      "✓ Always available, " + NATIVE_FALLBACK[c.name] + "."));
  }

  const canScan = roleAtLeast(ME.role, "power");
  const layout = el("div", { class: "search-layout" });
  const left = el("div", { class: "fields-panel", style: "max-height:none" });
  const right = el("div", {});
  layout.appendChild(left); layout.appendChild(right);
  view.appendChild(layout);

  // Run panel.
  left.appendChild(el("h4", {}, "Run " + c.name));
  const form = el("div", { class: "form", style: "max-width:none;gap:9px" });
  const profSel = el("select", {});
  (c.profiles || []).forEach((p) => profSel.appendChild(el("option", { value: p.name }, `${p.name}, ${p.desc}`)));
  // Live hint describing the selected profile.
  const profHint = el("div", { style: "font-size:11.5px;color:var(--muted);margin:-4px 0 2px" });
  const updateProfHint = () => { const p = (c.profiles || []).find((x) => x.name === profSel.value); profHint.textContent = p ? p.desc : ""; };
  profSel.addEventListener("change", updateProfHint);
  updateProfHint();
  const targetIn = el("input", { placeholder: c.allow_empty ? "optional, blank scans your own network" : "target: " + c.target_kind });
  const portsIn = el("input", { placeholder: "ports (optional)" });
  const authIn = el("input", { placeholder: "authorization reference (external targets only)" });
  const extChk = el("input", { type: "checkbox" });
  const confirmChk = el("input", { type: "checkbox" });
  const err = el("p", { class: "form-error" });
  const runBtn = el("button", { class: "btn-primary", onclick: run }, "Run scan");
  form.appendChild(el("label", {}, "Profile", profSel));
  form.appendChild(profHint);
  form.appendChild(el("label", {}, "Target", targetIn));
  if (c.target_kind !== "domain" && c.target_kind !== "url" && c.target_kind !== "iface" && c.target_kind !== "pcap")
    form.appendChild(el("label", {}, "Ports", portsIn));
  form.appendChild(el("label", {}, "Authorization reference", authIn));
  form.appendChild(el("label", { style: "flex-direction:row;align-items:center;gap:8px" }, extChk, el("span", {}, "Allow external (public) target")));
  form.appendChild(el("label", { style: "flex-direction:row;align-items:center;gap:8px" }, confirmChk, el("span", {}, "I am authorized")));
  form.appendChild(runBtn);
  form.appendChild(err);
  if (!canScan) { form.querySelectorAll("input,select,button").forEach((e) => e.disabled = true); err.textContent = "Power or admin role required."; }
  if (!c.available) { runBtn.disabled = true; err.textContent = "Install this tool to run it (see install.sh --with-tools)."; }
  left.appendChild(form);

  right.appendChild(el("h3", { style: "margin:0 0 10px;font-size:15px" }, c.name + " history"));
  const hist = el("div", {}, el("div", { class: "spinner" }, "Loading..."));
  right.appendChild(hist);

  async function run() {
    err.textContent = "";
    try {
      await API.post("/api/recon/scan", {
        connector: c.name, target: targetIn.value.trim(), profile: profSel.value,
        ports: portsIn.value.trim(), authorization_ref: authIn.value.trim(),
        allow_external: extChk.checked || (targetLooksPublic(targetIn.value) && confirmChk.checked && authIn.value.trim().length >= 3), confirmed: confirmChk.checked,
      });
      toast("Scan started"); loadHist();
    } catch (ex) { err.textContent = ex.message; }
  }

  async function loadHist() {
    try {
      const r = await API.get("/api/recon/scans");
      const scans = (r.scans || []).filter((s) => s.connector === c.name);
      hist.innerHTML = "";
      if (!scans.length) { hist.appendChild(el("div", { class: "empty" }, "No runs of " + c.name + " yet.")); return; }
      const t = el("table", { class: "grid" }, el("tr", {}, ...["Started", "Target", "Profile", "Status", "Findings", ""].map((h) => el("th", {}, h))));
      for (const sc of scans) {
        t.appendChild(el("tr", {},
          timeTd(sc.started_at), el("td", {}, sc.target || "local"), el("td", {}, sc.profile),
          el("td", {}, statusBadge(sc.status)), el("td", { class: "num" }, String(sc.finding_count)),
          el("td", {}, el("button", { class: "btn-ghost btn-sm", onclick: () => viewFindings(sc) }, "View"))));
      }
      hist.appendChild(t);
    } catch (ex) { hist.innerHTML = ""; hist.appendChild(el("div", { class: "empty" }, ex.message)); }
  }

  async function viewFindings(sc) {
    const r = await API.get(`/api/recon/scans/${sc.id}/findings`);
    const rows = r.findings || [];
    const counts = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
    for (const f of rows) counts[f.severity] = (counts[f.severity] || 0) + 1;
    const panel = el("div", { style: "margin-top:12px" });
    const summary = el("div", { class: "toolbar", style: "margin-bottom:10px;gap:8px;flex-wrap:wrap" },
      el("span", { style: "color:var(--muted);font-size:12.5px" }, `${sc.target || "local"}, ${rows.length} findings`));
    for (const s of ["critical", "high", "medium", "low", "info"]) if (counts[s]) summary.appendChild(el("span", { class: "badge sev-" + (s === "info" ? "low" : s) }, `${counts[s]} ${s}`));
    panel.appendChild(summary);
    if (sc.command) panel.appendChild(el("div", { class: "notice", style: "font-family:var(--mono);font-size:11.5px;word-break:break-all" }, sc.command));
    const results = el("div", { class: "results" });
    results.appendChild(el("div", { class: "results-tabs" }, el("span", { class: "results-tab active" }, toolDashboardTitle(c.name))));
    const body = el("div", { class: "results-body" });
    body.appendChild(rows.length ? renderToolDashboard(c.name, rows) : el("div", { class: "empty" }, sc.error || "No findings."));
    results.appendChild(body); panel.appendChild(results);
    const ex = right.querySelector("#tool-results"); if (ex) ex.remove();
    panel.id = "tool-results"; right.appendChild(panel);
  }

  loadHist();
  const timer = setInterval(() => { if (location.hash.startsWith("#/tool/")) loadHist(); else clearInterval(timer); }, 4000);
}

// renderCatalog shows every connector as its own card, grouped by category,
// with an availability badge and a one-click launch that selects it.
function renderCatalog(wrap, connectors, onSelect) {
  wrap.innerHTML = "";
  const byCat = {};
  for (const c of connectors) (byCat[c.category] = byCat[c.category] || []).push(c);
  for (const cat of Object.keys(byCat).sort()) {
    const group = el("div", { style: "grid-column:1/-1;margin-top:4px" },
      el("div", { style: "font-size:11px;text-transform:uppercase;letter-spacing:0.5px;color:var(--muted);font-weight:600;margin:6px 0" }, cat));
    wrap.appendChild(group);
    for (const c of byCat[cat].sort((a, b) => a.name.localeCompare(b.name))) {
      const card = el("div", { class: "card", style: "cursor:pointer" + (c.available ? "" : ";opacity:0.6") });
      const head = el("div", { style: "display:flex;align-items:center;justify-content:space-between;gap:8px" },
        el("h3", { style: "margin:0;font-size:14px" }, c.name),
        el("span", { class: "badge " + (c.available ? "badge-ok" : "sev-high") }, c.available ? "ready" : "not installed"));
      card.appendChild(head);
      card.appendChild(el("div", { class: "meta", style: "margin-top:4px;min-height:32px" }, c.desc || ""));
      const tags = el("div", { style: "margin-top:8px;display:flex;gap:6px;flex-wrap:wrap" });
      tags.appendChild(el("span", { class: "badge sev-low" }, c.target_kind));
      if (c.needs_root) tags.appendChild(el("span", { class: "badge sev-medium" }, "needs cap"));
      if (c.allow_empty) tags.appendChild(el("span", { class: "badge sev-low" }, "local-ok"));
      // Tools that always work via a built-in engine or native fallback.
      if (NATIVE_FALLBACK[c.name]) tags.appendChild(el("span", { class: "badge badge-ok", title: NATIVE_FALLBACK[c.name] }, "always works"));
      if (ORCHESTRATORS[c.name]) tags.appendChild(el("span", { class: "badge sev-medium", title: "Runs several tools and merges the results" }, "orchestrator"));
      card.appendChild(tags);
      card.addEventListener("click", () => { location.hash = "#/tool/" + encodeURIComponent(c.name); });
      wrap.appendChild(card);
    }
  }
}

// Tools that always return results via a built-in engine or native fallback,
// even if the upstream binary is missing or can't run in this environment.
const NATIVE_FALLBACK = {
  "enum4linux": "Uses the enum4linux binary if installed, else native SMB enumeration",
  "enum4linux-ng": "Uses the enum4linux-ng binary if installed, else native SMB enumeration",
  "smb-enum": "Native SMB enumeration (smbclient + rpcclient + nmblookup)",
  "dnsx": "Uses the dnsx binary if it resolves, else Daru's native DNS resolver",
  "netdiscover": "Native LAN discovery (ARP + reverse DNS)",
  "crtsh": "Native crt.sh certificate-transparency lookup",
  "dns-records": "Native DNS resolver",
  "tls-cert": "Native TLS certificate inspection",
  "rdap": "Native RDAP lookup",
};
const ORCHESTRATORS = { "deep-scan": 1, "web-recon": 1 };

// --- per-tool result dashboards ---
const PORT_TOOLS = ["nmap", "naabu", "masscan", "zmap", "deep-scan", "netdiscover", "nbtscan", "fping", "hping3", "unicornscan"];
const TLS_TOOLS = ["tls-cert", "sslscan", "testssl", "sslyze"];
const DNS_TOOLS = ["crtsh", "subfinder", "amass", "dnsx", "dns-records", "dnsrecon", "dnsenum", "fierce", "dnstwist"];
const WEB_TOOLS = ["gobuster", "ffuf", "katana", "httpx", "whatweb", "wafw00f", "web-recon"];
const VULN_TOOLS = ["nuclei", "nikto", "sqlmap", "wapiti", "openvas"];
const TRAFFIC_TOOLS = ["tshark-capture", "tshark-pcap", "tcpdump"];
const OSINT_TOOLS = ["whois", "rdap", "theharvester", "spiderfoot", "recon-ng"];
const ENUM_TOOLS = ["smbmap", "smb-enum", "enum4linux", "enum4linux-ng", "snmpwalk", "onesixtyone", "unicornscan"];

// Each tool gets its own dashboard heading so the result view is unmistakably
// that tool's, not a generic one.
const TOOL_TITLES = {
  nmap: "Nmap, hosts, ports & service versions",
  "deep-scan": "Deep Scan, full device profiles (god mode)",
  netdiscover: "Netdiscover, live LAN devices",
  nbtscan: "NBTScan, NetBIOS names & MACs",
  naabu: "Naabu, open ports",
  masscan: "Masscan, open ports (async)",
  zmap: "ZMap, single-port sweep",
  fping: "fping, alive hosts",
  hping3: "hping3, crafted-probe responses",
  unicornscan: "Unicornscan, TCP/IP responses",
  "tls-cert": "TLS Certificate, issuer, SANs & expiry",
  sslscan: "SSLScan, protocols & ciphers",
  testssl: "testssl.sh, TLS weaknesses",
  sslyze: "SSLyze, TLS configuration",
  nuclei: "Nuclei, template matches",
  nikto: "Nikto, web server issues",
  sqlmap: "sqlmap, SQL injection",
  wapiti: "Wapiti, web vulnerabilities",
  gobuster: "Gobuster, discovered content",
  ffuf: "ffuf, fuzzed endpoints",
  katana: "Katana, crawled endpoints",
  httpx: "httpx, HTTP probes & tech",
  whatweb: "WhatWeb, technology fingerprint",
  wafw00f: "wafw00f, WAF detection",
  "web-recon": "Web Assessment, probe, fingerprint, content & vulns (god mode)",
  subfinder: "Subfinder, subdomains",
  amass: "Amass, attack surface",
  dnsx: "dnsx, DNS records",
  crtsh: "crt.sh, CT-log subdomains",
  "dns-records": "DNS Records, A/AAAA/MX/NS/TXT",
  dnsrecon: "DNSRecon, DNS enumeration",
  dnsenum: "dnsenum, DNS enumeration",
  fierce: "fierce, DNS reconnaissance",
  dnstwist: "dnstwist, lookalike domains",
  whois: "whois, registration record",
  rdap: "RDAP, registration data",
  theharvester: "theHarvester, emails & hosts",
  smbmap: "SMBMap, SMB shares",
  "smb-enum": "SMB Enumeration, shares, users, groups & NetBIOS",
  enum4linux: "enum4linux, SMB/NetBIOS enumeration",
  "enum4linux-ng": "enum4linux-ng, SMB/NetBIOS enumeration",
  snmpwalk: "snmpwalk, SNMP tree",
  onesixtyone: "onesixtyone, SNMP communities",
  traceroute: "traceroute, network path",
  "tshark-capture": "tshark, live capture summary",
  "tshark-pcap": "tshark, capture file summary",
  tcpdump: "tcpdump, packet headers",
};

function toolDashboardTitle(conn) {
  return TOOL_TITLES[conn] || (conn + ", findings");
}

function renderToolDashboard(conn, rows) {
  if (PORT_TOOLS.includes(conn)) return renderPortDashboard(rows);
  if (DNS_TOOLS.includes(conn)) return renderListDashboard(rows, "Host / record");
  if (TLS_TOOLS.includes(conn)) return renderFindingTable(rows, ["Severity", "Port", "Title", "Detail"],
    (f) => [sevCell(f), f.port || "-", f.title, f.detail || ""]);
  if (WEB_TOOLS.includes(conn)) return renderWebDashboard(rows);
  if (TRAFFIC_TOOLS.includes(conn)) return renderTrafficDashboard(rows);
  if (VULN_TOOLS.includes(conn)) return renderFindingTable(rows, ["Severity", "Title", "Detail"],
    (f) => [sevCell(f), f.title, fieldDetail(f)]);
  if (OSINT_TOOLS.includes(conn)) return renderFindingTable(rows, ["Type", "Value"],
    (f) => [(f.fields && (f.fields.record_type || f.fields.nameserver ? "ns" : "")) || f.service || "info", f.title]);
  // Default: severity-first table with any extra field hints.
  return renderFindingTable(rows, ["Severity", "Port", "Service", "Title", "Detail"],
    (f) => [sevCell(f), f.port || "-", f.service || "-", f.title, fieldDetail(f)]);
}

// Web endpoints/fingerprints: show path/URL, HTTP status, size/detail.
function renderWebDashboard(rows) {
  const t = el("table", { class: "grid" }, el("tr", {}, ...["Severity", "Path / URL", "Status", "Detail"].map((h) => el("th", {}, h))));
  for (const f of rows) {
    const fl = f.fields || {};
    t.appendChild(el("tr", {},
      el("td", {}, sevCell(f)),
      el("td", { style: "white-space:normal" }, fl.path || fl.url || f.title),
      el("td", {}, fl.status || fl.status_code || "-"),
      el("td", { style: "white-space:normal" }, f.detail || fl.title || fl.tech || "")));
  }
  return t;
}

// Traffic/packet summary: time, endpoints, protocol, port, info.
function renderTrafficDashboard(rows) {
  const t = el("table", { class: "grid" }, el("tr", {}, ...["Source", "→", "Destination", "Proto", "Port", "Info"].map((h) => el("th", {}, h))));
  for (const f of rows) {
    const fl = f.fields || {};
    t.appendChild(el("tr", {},
      el("td", {}, fl.src_ip || "-"), el("td", { style: "color:var(--muted)" }, "→"),
      el("td", {}, fl.dst_ip || "-"),
      el("td", {}, el("span", { class: "badge " + protoClass(fl.proto || f.service) }, fl.proto || f.service || "?")),
      el("td", {}, fl.dst_port || f.port || "-"),
      el("td", { style: "white-space:normal" }, f.detail || "")));
  }
  return t;
}

function sevCell(f) { return el("span", { class: "badge sev-" + (f.severity === "info" ? "low" : f.severity || "low") }, f.severity); }

function fieldDetail(f) {
  let d = f.detail || "";
  const fl = f.fields || {};
  const extra = ["version", "template", "matched_at", "url", "id"].map((k) => fl[k]).filter(Boolean);
  if (extra.length && !d) d = extra.join(" · ");
  return d;
}

function renderFindingTable(rows, headers, cells) {
  const t = el("table", { class: "grid" }, el("tr", {}, ...headers.map((h) => el("th", {}, h))));
  for (const f of rows) t.appendChild(el("tr", {}, ...cells(f).map((c) => el("td", { style: "white-space:normal" }, c))));
  return t;
}

function renderListDashboard(rows, label) {
  const t = el("table", { class: "grid" }, el("tr", {}, el("th", {}, label), el("th", {}, "Type"), el("th", {}, "Detail")));
  for (const f of rows) {
    const fl = f.fields || {};
    t.appendChild(el("tr", {},
      el("td", {}, f.title),
      el("td", {}, fl.record_type || f.service || (fl.subdomain ? "subdomain" : "-")),
      el("td", { style: "white-space:normal" }, f.detail || fl.value || "")));
  }
  return t;
}

// renderPortDashboard groups findings by host, showing a device header with
// OS/vendor/hostname and a nested list of open ports with service + version.
function renderPortDashboard(rows) {
  const hosts = {}; // ip -> { meta, ports: [] }
  const order = [];
  for (const f of rows) {
    const fl = f.fields || {};
    const ip = fl.ip || f.target || "unknown";
    if (!hosts[ip]) { hosts[ip] = { meta: null, ports: [] }; order.push(ip); }
    if (fl._kind === "host") hosts[ip].meta = f;
    else if (f.port) hosts[ip].ports.push(f);
    else hosts[ip].ports.push(f);
  }
  const wrap = el("div", { style: "padding:4px 0" });
  for (const ip of order) {
    const h = hosts[ip];
    const fl = (h.meta && h.meta.fields) || {};
    const header = el("div", { style: "padding:10px 14px;background:var(--panel-2);border-top:1px solid var(--border-soft);display:flex;gap:14px;flex-wrap:wrap;align-items:center" });
    header.appendChild(el("span", { style: "font-family:var(--mono);color:var(--text-strong);font-weight:600" }, ip));
    if (fl.hostname) header.appendChild(el("span", { class: "badge badge-ok" }, fl.hostname));
    if (fl.vendor) header.appendChild(el("span", { style: "color:var(--muted);font-size:12px" }, "Vendor: " + fl.vendor));
    if (fl.os) header.appendChild(el("span", { style: "color:var(--muted);font-size:12px" }, "OS: " + fl.os));
    if (fl.mac) header.appendChild(el("span", { style: "color:var(--muted);font-size:12px;font-family:var(--mono)" }, fl.mac));
    header.appendChild(el("span", { style: "color:var(--muted);font-size:12px;margin-left:auto" }, h.ports.length + " port(s)"));
    wrap.appendChild(header);
    if (h.ports.length) {
      const t = el("table", { class: "grid" }, el("tr", {}, ...["Port", "Service", "Version / detail", "Severity"].map((x) => el("th", {}, x))));
      h.ports.sort((a, b) => (parseInt(a.port) || 0) - (parseInt(b.port) || 0));
      for (const p of h.ports) {
        const pf = p.fields || {};
        t.appendChild(el("tr", {},
          el("td", {}, p.port || "-"),
          el("td", {}, p.service || pf.service || "-"),
          el("td", { style: "white-space:normal" }, p.detail || pf.version || p.title || ""),
          el("td", {}, sevCell(p))));
      }
      wrap.appendChild(t);
    }
  }
  return wrap;
}

// ===================== LIVE MONITOR =====================
function fmtBytes(n) {
  n = Number(n) || 0;
  const u = ["B", "KB", "MB", "GB", "TB"];
  let i = 0;
  while (n >= 1024 && i < u.length - 1) { n /= 1024; i++; }
  return n.toFixed(i ? 1 : 0) + " " + u[i];
}
function fmtBps(bits) {
  bits = Number(bits) || 0;
  const u = ["bps", "Kbps", "Mbps", "Gbps"];
  let i = 0;
  while (bits >= 1000 && i < u.length - 1) { bits /= 1000; i++; }
  return bits.toFixed(i ? 1 : 0) + " " + u[i];
}
function signalLabel(dbm) {
  if (!dbm) return "";
  const q = dbm >= -50 ? "excellent" : dbm >= -60 ? "good" : dbm >= -70 ? "fair" : "weak";
  return `${dbm} dBm (${q})`;
}

let liveState = { ifTimer: null, prev: {}, es: null };

// ===== Live Monitor helpers =====
const KIND_LABEL = { wifi: "Wi-Fi", wired: "Wired", vpn: "VPN tunnel", virtual: "Virtual" };
const KIND_ORDER = { wifi: 0, wired: 1, vpn: 2, virtual: 3 };

// primaryAddr picks the address worth showing: IPv4, then a global IPv6,
// then link-local (marked, since it is only reachable on the local link).
function primaryAddr(addrs) {
  const list = (addrs || []).map((a) => a.split("/")[0]);
  const v4 = list.find((a) => a.includes("."));
  if (v4) return { addr: v4, note: "" };
  const global6 = list.find((a) => a.includes(":") && !a.toLowerCase().startsWith("fe80"));
  if (global6) return { addr: global6, note: "" };
  if (list.length) return { addr: list[0], note: "link-local" };
  return { addr: "-", note: "" };
}

// isActiveIface: carries the host's traffic (an IPv4 address on a Wi-Fi or
// wired port, or any interface that moved data). VPN tunnels and virtual
// links without IPv4 stay in the "other" group.
function isActiveIface(i) {
  const v4 = (i.addrs || []).some((a) => a.includes("."));
  if (v4) return true;
  return (i.kind === "wifi" || i.kind === "wired") && (i.rx_bytes + i.tx_bytes) > 0;
}

// sparkline draws recent values as a small bar strip.
function sparkline(values, cls = "") {
  const max = Math.max(1, ...values);
  const wrap = el("div", { class: "spark " + cls, "aria-hidden": "true" });
  for (const v of values) wrap.appendChild(el("span", { style: `height:${Math.max(4, Math.round((v / max) * 100))}%` }));
  return wrap;
}

// fmtClock is a 24-hour time with milliseconds, for packets.
function fmtClock(ms) {
  const d = new Date(ms);
  return `${pad2(d.getHours())}:${pad2(d.getMinutes())}:${pad2(d.getSeconds())}.${String(d.getMilliseconds()).padStart(3, "0")}`;
}

async function renderLive(view) {
  stopLiveStream();
  if (liveState.ifTimer) { clearInterval(liveState.ifTimer); liveState.ifTimer = null; }
  liveState.prev = {};
  liveState.hist = liveState.hist || {};
  const canCap = roleAtLeast(ME.role, "power");

  // Offline PCAP analysis lives in the header: it needs no capture rights.
  const pcapIn = el("input", { type: "file", accept: ".pcap,.pcapng,.cap", style: "display:none" });
  const pcapBtn = el("button", { class: "btn-ghost", onclick: () => pcapIn.click() }, "Analyze a PCAP file");
  pcapIn.addEventListener("change", async () => {
    const f = pcapIn.files[0];
    if (!f) return;
    const fd = new FormData();
    fd.append("file", f);
    pcapBtn.disabled = true; pcapBtn.textContent = "Analyzing " + f.name + "...";
    try {
      const csrf = csrfToken();
      const res = await fetch("/api/recon/pcap", { method: "POST", body: fd, headers: csrf ? { "X-Daru-CSRF": csrf } : {} });
      const d = await res.json();
      if (!res.ok) throw new Error(d.error || "upload failed");
      toast("PCAP uploaded; decoded packets appear in Recon under " + f.name);
      setTimeout(() => { location.hash = "#/tool/tshark-pcap"; }, 800);
    } catch (ex) { toast(ex.message, "error"); }
    finally { pcapBtn.disabled = false; pcapBtn.textContent = "Analyze a PCAP file"; pcapIn.value = ""; }
  });
  view.appendChild(pageHead("Live Monitor", "Which device visits which sites, interface throughput and live packet capture", canCap ? [pcapBtn] : []));
  view.appendChild(pcapIn);
  if (canCap) liveWho(view);

  // ---------- Interfaces ----------
  const ifSection = el("section", { class: "live-section" });
  const ifHead = el("div", { class: "live-head" }, el("h3", {}, "Interfaces"), el("span", { class: "meta" }, ""));
  const activeWrap = el("div", { class: "iface-grid" }, el("div", { class: "spinner" }, "Reading interfaces..."));
  const otherWrap = el("details", { class: "iface-other" });
  ifSection.append(ifHead, activeWrap, otherWrap);
  view.appendChild(ifSection);
  let ifaces = [];

  function ifaceCard(i, rx, tx) {
    const pa = primaryAddr(i.addrs);
    const card = el("div", { class: "card iface-card" });
    card.appendChild(el("div", { class: "iface-top" },
      el("div", { class: "iface-name" }, i.name, el("span", { class: "badge kind-" + (i.kind || "wired") }, KIND_LABEL[i.kind] || "Wired")),
      el("div", { class: "iface-addr", title: (i.addrs || []).join("\n") }, pa.addr, pa.note ? el("small", {}, " " + pa.note) : null)));
    card.appendChild(el("div", { class: "iface-rates" },
      el("div", {}, el("span", { class: "rate-l" }, "Down"), el("span", { class: "rate-v" }, fmtBps(rx))),
      el("div", {}, el("span", { class: "rate-l" }, "Up"), el("span", { class: "rate-v" }, fmtBps(tx)))));
    card.appendChild(sparkline(liveState.hist[i.name] || [0]));
    const rows = [["MAC", i.mac || "-"], ["MTU", String(i.mtu || "-")]];
    if (i.speed_mbps) rows.push(["Link speed", i.speed_mbps + " Mbps"]);
    if (i.kind === "wifi") {
      if (i.ssid) rows.push(["SSID", i.ssid]);
      const band = i.band || (i.freq_mhz ? (i.freq_mhz >= 5925 ? "6 GHz" : i.freq_mhz >= 5000 ? "5 GHz" : "2.4 GHz") : "");
      if (band) rows.push(["Band", band + (i.freq_mhz ? " · " + i.freq_mhz + " MHz" : "")]);
      if (i.wifi_generation) rows.push(["Standard", i.wifi_generation + (i.channel_width ? " · " + i.channel_width : "")]);
      if (i.signal_dbm) rows.push(["Signal", signalLabel(i.signal_dbm)]);
      if (i.rx_mbps) rows.push(["Link rate", i.rx_mbps + " / " + (i.tx_mbps || "-") + " Mbps"]);
    }
    rows.push(["Total in / out", fmtBytes(i.rx_bytes) + " / " + fmtBytes(i.tx_bytes)]);
    const dl = el("dl", { class: "kv iface-kv" });
    for (const [k, v] of rows) { dl.appendChild(el("dt", {}, k)); dl.appendChild(el("dd", { title: v }, v)); }
    card.appendChild(dl);
    if (i.kind === "wifi" && i.signal_dbm) {
      const pct = Math.max(0, Math.min(100, Math.round(((i.signal_dbm + 90) / 60) * 100)));
      card.appendChild(el("div", { class: "meter" }, el("div", { class: "meter-l" }, el("span", {}, "Signal quality"), el("span", {}, pct + "%")),
        el("div", { class: "meter-bar" }, el("div", { style: `width:${pct}%;background:${pct >= 66 ? "var(--green)" : pct >= 40 ? "var(--amber)" : "var(--red)"}` }))));
    }
    // Utilization only means something against a known link speed.
    const link = (i.speed_mbps || (i.kind === "wifi" ? i.rx_mbps : 0)) * 1e6;
    if (link > 0) {
      const pct = Math.min(100, Math.round((Math.max(rx, tx) / link) * 100));
      card.appendChild(el("div", { class: "meter" }, el("div", { class: "meter-l" }, el("span", {}, "Link utilization"), el("span", {}, pct + "%")),
        el("div", { class: "meter-bar" }, el("div", { style: `width:${Math.max(1, pct)}%;background:var(--accent)` }))));
    }
    return card;
  }

  async function loadIfaces() {
    let data;
    try { data = await API.get("/api/live/interfaces"); }
    catch (ex) { activeWrap.innerHTML = ""; activeWrap.appendChild(el("div", { class: "empty" }, ex.message)); return; }
    const now = Date.now();
    ifaces = (data.interfaces || []).filter((i) => i.up);
    const rate = {};
    for (const i of ifaces) {
      const p = liveState.prev[i.name];
      let rx = 0, tx = 0;
      if (p && now > p.ts) {
        const dt = (now - p.ts) / 1000;
        rx = Math.max(0, ((i.rx_bytes - p.rx) * 8) / dt);
        tx = Math.max(0, ((i.tx_bytes - p.tx) * 8) / dt);
      }
      liveState.prev[i.name] = { rx: i.rx_bytes, tx: i.tx_bytes, ts: now };
      rate[i.name] = [rx, tx];
      const h = (liveState.hist[i.name] = liveState.hist[i.name] || []);
      if (p) h.push(rx + tx);
      if (h.length > 40) h.shift();
    }
    const total = (i) => i.rx_bytes + i.tx_bytes;
    const active = ifaces.filter(isActiveIface).sort((a, b) => (KIND_ORDER[a.kind] - KIND_ORDER[b.kind]) || (total(b) - total(a)));
    const other = ifaces.filter((i) => !isActiveIface(i)).sort((a, b) => (KIND_ORDER[a.kind] - KIND_ORDER[b.kind]) || a.name.localeCompare(b.name));
    activeWrap.innerHTML = "";
    if (!active.length) activeWrap.appendChild(el("div", { class: "empty" }, ifaces.length ? "No interface is carrying traffic right now." : "No active interfaces."));
    for (const i of active) activeWrap.appendChild(ifaceCard(i, ...rate[i.name]));
    ifHead.lastChild.textContent = `${active.length} active · ${other.length} other`;
    const open = otherWrap.open;
    otherWrap.innerHTML = "";
    otherWrap.open = open;
    if (other.length) {
      otherWrap.appendChild(el("summary", {}, `${other.length} other interfaces (VPN tunnels, virtual and peer-to-peer links)`));
      const t = el("table", { class: "grid" }, el("tr", {}, ...["Interface", "Type", "Address", "Down", "Up", "Total in / out"].map((h) => el("th", {}, h))));
      for (const i of other) {
        const pa = primaryAddr(i.addrs);
        t.appendChild(el("tr", {}, el("td", { class: "nowrap" }, i.name), el("td", { class: "nowrap" }, KIND_LABEL[i.kind] || "Wired"),
          el("td", { class: "addr-cell", title: (i.addrs || []).join("\n") }, pa.addr + (pa.note ? " (" + pa.note + ")" : "")),
          el("td", { class: "nowrap" }, fmtBps(rate[i.name][0])), el("td", { class: "nowrap" }, fmtBps(rate[i.name][1])),
          el("td", { class: "nowrap" }, fmtBytes(i.rx_bytes) + " / " + fmtBytes(i.tx_bytes))));
      }
      otherWrap.appendChild(el("div", { class: "table-scroll" }, t));
    }
    fillIfaceSelect();
  }

  // ---------- Packet capture ----------
  const capCard = el("section", { class: "card live-section capture-card" });
  view.insertBefore(capCard, ifSection); // capture first: it is what people come here for
  capCard.appendChild(el("div", { class: "live-head" }, el("h3", {}, "Packet capture"),
    el("span", { class: "meta" }, "Decodes DNS queries, TLS server names, and HTTP hosts as packets arrive")));
  if (!canCap) {
    capCard.appendChild(el("div", { class: "notice" }, "Packet capture needs the power or admin role."));
    await loadIfaces();
    liveState.ifTimer = setInterval(() => { if (location.hash === "#/live") loadIfaces(); else { clearInterval(liveState.ifTimer); liveState.ifTimer = null; } }, 2000);
    return;
  }
  const ifSel = el("select", { "aria-label": "Interface", style: "max-width:300px" });
  let ifSelFilled = false;
  function fillIfaceSelect() {
    if (ifSelFilled || !ifaces.length) return;
    ifSelFilled = true;
    const total = (i) => i.rx_bytes + i.tx_bytes;
    const act = ifaces.filter(isActiveIface).sort((a, b) => total(b) - total(a));
    const oth = ifaces.filter((i) => !isActiveIface(i));
    const group = (label, list) => {
      if (!list.length) return;
      const g = el("optgroup", { label });
      for (const i of list) g.appendChild(el("option", { value: i.name }, `${i.name} · ${KIND_LABEL[i.kind] || "Wired"}${primaryAddr(i.addrs).addr !== "-" ? " · " + primaryAddr(i.addrs).addr : ""}`));
      ifSel.appendChild(g);
    };
    group("Active", act);
    group("Other", oth);
  }
  const filterIn = el("input", { placeholder: "Capture filter (BPF), e.g. tcp port 443 or host 10.0.0.5", "aria-label": "Capture filter", class: "grow" });
  const durSel = el("select", { "aria-label": "Duration" }, ...[["60", "1 minute"], ["300", "5 minutes"], ["900", "15 minutes"]].map(([v, l]) => el("option", { value: v }, l)));
  const saveChk = el("input", { type: "checkbox" });
  const startBtn = el("button", { class: "btn-primary" }, "Start capture");
  const stopBtn = el("button", { class: "btn-ghost", disabled: "" }, "Stop");
  const pauseBtn = el("button", { class: "btn-ghost", disabled: "", title: "Freeze the table to read it; packets keep being counted" }, "Pause");
  const dlBtn = el("a", { class: "btn-ghost hidden", download: "" }, "Download .pcap");
  capCard.appendChild(el("div", { class: "capture-controls" },
    el("label", { class: "inline" }, "Interface", ifSel), filterIn,
    el("label", { class: "inline" }, "Duration", durSel),
    el("label", { class: "inline", title: "Also store captured packets as searchable events (index=network)" }, saveChk, "Save to search")));
  capCard.appendChild(el("div", { class: "capture-actions" }, startBtn, stopBtn, pauseBtn, dlBtn));
  const status = el("div", { class: "capture-status" }, "Ready. Pick an interface and start a capture.");
  capCard.appendChild(status);

  const stats = el("div", { class: "stat-row" });
  const sparkWrap = el("div", { class: "rate-spark" });
  const breakdown = el("div", { class: "cards breakdowns" });
  capCard.append(stats, sparkWrap, breakdown);

  const tableBar = el("div", { class: "toolbar", style: "margin:12px 0 8px" });
  const tableFilter = el("input", { placeholder: "Filter packets: address, protocol, host, info", "aria-label": "Filter captured packets", class: "grow" });
  const tableCount = el("span", { class: "meta" }, "");
  tableBar.append(tableFilter, tableCount);
  const body = el("div", { class: "results-body packet-body" }, el("div", { class: "empty" }, "No packets yet."));
  capCard.append(tableBar, body);

  const MAX_ROWS = 2000;
  let packets = [];            // newest first, all captured this run (capped)
  let paused = false;
  let pending = 0;             // arrived while paused
  const cap = { total: 0, bytes: 0, proto: {}, talkers: {}, hosts: {}, perSec: new Map(), lastSec: 0 };

  const hostOf = (p) => p.sni || p.dns_query || p.http_host || "";
  const matches = (p, q) => !q || [p.src_ip, p.dst_ip, p.src_port, p.dst_port, p.protocol, hostOf(p), p.info, p.src_mac, p.dst_mac].some((v) => v && String(v).toLowerCase().includes(q));

  let shownCount = 0;
  function drawCount() {
    tableCount.textContent = packets.length
      ? `${fmtNum(shownCount)} shown of ${fmtNum(packets.length - pending)}${packets.length >= MAX_ROWS ? " (newest " + fmtNum(MAX_ROWS) + " kept)" : ""}${paused ? " · paused" + (pending ? ", " + fmtNum(pending) + " new" : "") : ""}`
      : "";
  }
  function drawTable() {
    const q = tableFilter.value.trim().toLowerCase();
    const shown = packets.slice(paused ? pending : 0).filter((p) => matches(p, q)).slice(0, 400);
    shownCount = shown.length;
    drawCount();
    body.innerHTML = "";
    if (!shown.length) { body.appendChild(el("div", { class: "empty" }, packets.length ? "No packets match the filter." : "No packets yet.")); return; }
    const t = el("table", { class: "grid packets" }, el("tr", {}, ...["Time", "Source", "Destination", "Protocol", "Length", "Host / SNI", "Info"].map((h) => el("th", {}, h))));
    for (const p of shown) {
      const src = p.src_ip ? p.src_ip + (p.src_port ? ":" + p.src_port : "") : (p.src_mac || "?");
      const dst = p.dst_ip ? p.dst_ip + (p.dst_port ? ":" + p.dst_port : "") : (p.dst_mac || "?");
      const host = hostOf(p);
      const tr = el("tr", { class: "clickable", tabindex: "0", title: "Show packet details" },
        el("td", { class: "nowrap" }, fmtClock(p.time_ms)), el("td", { class: "nowrap" }, src), el("td", { class: "nowrap" }, dst),
        el("td", {}, el("span", { class: "badge " + protoClass(p.protocol) }, p.protocol || "?")),
        el("td", { class: "num" }, String(p.length || 0)),
        el("td", {}, host ? el("span", { class: "badge badge-ok" }, host) : "-"),
        el("td", { class: "info-cell" }, p.info || ""));
      const open = () => packetDetail(p);
      tr.addEventListener("click", open);
      tr.addEventListener("keydown", (e) => { if (e.key === "Enter") open(); });
      t.appendChild(tr);
    }
    body.appendChild(t);
  }
  tableFilter.addEventListener("input", drawTable);

  function packetDetail(p) {
    const fields = [["Time", fmtTime(new Date(p.time_ms).toISOString()) + "." + String(p.time_ms % 1000).padStart(3, "0")], ["Frame", "#" + p.seq],
      ["Protocol", p.protocol], ["Length", (p.length || 0) + " bytes"], ["Source", (p.src_ip || "-") + (p.src_port ? " port " + p.src_port : "")],
      ["Destination", (p.dst_ip || "-") + (p.dst_port ? " port " + p.dst_port : "")], ["Source MAC", p.src_mac], ["Destination MAC", p.dst_mac],
      ["DNS query", p.dns_query], ["TLS server name (SNI)", p.sni], ["HTTP host", p.http_host], ["Info", p.info]].filter(([, v]) => v);
    const overlay = el("div", { class: "modal-overlay", role: "dialog", "aria-modal": "true" });
    const close = () => { overlay.remove(); document.removeEventListener("keydown", onKey); };
    const onKey = (e) => { if (e.key === "Escape") close(); };
    const dl = el("dl", { class: "kv" });
    for (const [k, v] of fields) { dl.appendChild(el("dt", {}, k)); dl.appendChild(el("dd", { style: "white-space:pre-wrap;word-break:break-all" }, String(v))); }
    const peer = p.dst_ip && !/^(10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|127\.)/.test(p.dst_ip) ? p.dst_ip : p.src_ip;
    overlay.appendChild(el("div", { class: "modal modal-wide" },
      el("div", { style: "display:flex;justify-content:space-between;align-items:center" }, el("h3", {}, "Packet #" + p.seq),
        el("button", { class: "btn-ghost btn-sm", onclick: close }, "Close")),
      el("p", { class: "modal-sub" }, "Decoded by tshark. For every protocol layer, download the capture and open it in Wireshark."),
      dl,
      el("div", { class: "modal-actions" },
        peer ? el("button", { class: "btn-ghost", onclick: () => { close(); searchState.query = 'index=network "' + peer + '"'; location.hash = "#/search"; } }, "Search logs for " + peer) : null)));
    overlay.addEventListener("click", (e) => { if (e.target === overlay) close(); });
    document.addEventListener("keydown", onKey);
    document.body.appendChild(overlay);
  }

  function drawStats() {
    stats.innerHTML = "";
    const latest = cap.lastSec;
    const rate = latest ? (cap.perSec.get(latest - 1) || cap.perSec.get(latest) || 0) : 0;
    const topProto = Object.entries(cap.proto).sort((a, b) => b[1] - a[1])[0];
    const topTalk = Object.entries(cap.talkers).sort((a, b) => b[1] - a[1])[0];
    stats.append(statCard(fmtNum(cap.total), "Packets"), statCard(fmtNum(rate), "Packets / second"),
      statCard(fmtBytes(cap.bytes), "Captured"), statCard(topProto ? topProto[0] : "-", "Top protocol"), statCard(topTalk ? topTalk[0] : "-", "Top talker"));
    sparkWrap.innerHTML = "";
    if (latest) {
      const secs = [];
      for (let t = latest - 59; t <= latest; t++) secs.push(cap.perSec.get(t) || 0);
      sparkWrap.append(el("span", { class: "meta" }, "Packets per second, last minute"), sparkline(secs, "spark-wide"));
    }
    breakdown.innerHTML = "";
    if (cap.total) breakdown.append(miniBreakdown("Protocols", cap.proto, cap.total), miniBreakdown("Top talkers", cap.talkers, cap.total), miniBreakdown("Top destinations (host / SNI)", cap.hosts, cap.total));
  }

  function addPacket(p) {
    cap.total++;
    cap.bytes += p.length || 0;
    if (p.protocol) cap.proto[p.protocol] = (cap.proto[p.protocol] || 0) + 1;
    if (p.src_ip) cap.talkers[p.src_ip] = (cap.talkers[p.src_ip] || 0) + 1;
    const h = hostOf(p);
    if (h) cap.hosts[h] = (cap.hosts[h] || 0) + 1;
    // Rate from the packets' own timestamps, so a burst delivered late
    // still counts against the second it was captured in.
    const sec = Math.floor(p.time_ms / 1000);
    cap.perSec.set(sec, (cap.perSec.get(sec) || 0) + 1);
    if (sec > cap.lastSec) cap.lastSec = sec;
    for (const k of cap.perSec.keys()) if (k < cap.lastSec - 120) cap.perSec.delete(k);
    packets.unshift(p);
    if (packets.length > MAX_ROWS) packets.length = MAX_ROWS;
    if (paused) pending++;
  }

  let redrawTimer = null;
  function setRunning(on) {
    startBtn.disabled = on; stopBtn.disabled = !on; pauseBtn.disabled = !on && !paused;
    ifSel.disabled = on; filterIn.disabled = on; durSel.disabled = on; saveChk.disabled = on;
  }
  pauseBtn.addEventListener("click", () => {
    paused = !paused;
    pauseBtn.textContent = paused ? "Resume" : "Pause";
    if (!paused) pending = 0;
    drawTable();
  });

  async function startCapture() {
    stopLiveStream();
    packets = []; paused = false; pending = 0; pauseBtn.textContent = "Pause";
    Object.assign(cap, { total: 0, bytes: 0, proto: {}, talkers: {}, hosts: {}, perSec: new Map(), lastSec: 0 });
    dlBtn.classList.add("hidden");
    status.textContent = "Starting capture on " + ifSel.value + "...";
    drawStats(); drawTable();
    let start;
    try {
      start = await API.post("/api/live/capture/start", { iface: ifSel.value, duration: parseInt(durSel.value, 10) || 60, filter: filterIn.value.trim(), save: saveChk.checked });
    } catch (ex) { status.textContent = "Capture error: " + ex.message; toast(ex.message, "error"); return; }
    if (!start.stream_token) { toast("Capture start did not return a stream token", "error"); return; }
    const es = new EventSource("/api/live/capture?stream_token=" + encodeURIComponent(start.stream_token));
    liveState.es = es;
    setRunning(true);
    const started = Date.now();
    const dur = parseInt(durSel.value, 10) || 60;
    let pcapID = "";
    // The server's own "open" message carries the capture file's id, so the
    // download works even when the capture is stopped by hand.
    es.addEventListener("open", (e) => {
      try { pcapID = JSON.parse(e.data || "{}").pcap_id || pcapID; } catch (_) {}
      status.textContent = `Capturing on ${ifSel.value}${filterIn.value.trim() ? " · filter: " + filterIn.value.trim() : ""}`;
    });
    liveState.pcapID = () => pcapID;
    es.addEventListener("packet", (e) => { try { addPacket(JSON.parse(e.data)); } catch (_) {} });
    es.addEventListener("end", (e) => {
      let d = {}; try { d = JSON.parse(e.data); } catch (_) {}
      if (d.error) { status.textContent = "Capture error: " + d.error; toast(d.error, "error"); }
      if (d.pcap_id) pcapID = d.pcap_id;
      finish(d.error ? null : `Capture finished: ${fmtNum(d.total || cap.total)} packets${d.saved ? ", " + fmtNum(d.saved) + " saved to search" : ""}${d.pcap_id ? ". The .pcap download is kept for 30 minutes." : ""}`);
    });
    es.onerror = () => finish("Capture stopped.");
    redrawTimer = setInterval(() => {
      drawStats();
      if (!paused) drawTable(); else drawCount();
      const left = Math.max(0, dur - Math.round((Date.now() - started) / 1000));
      if (liveState.es) status.textContent = `Capturing on ${ifSel.value}${filterIn.value.trim() ? " · filter: " + filterIn.value.trim() : ""} · ${left}s left`;
    }, 1000);
    liveState.statTimer = redrawTimer;
  }
  function finish(msg) {
    stopLiveStream();
    const id = liveState.pcapID ? liveState.pcapID() : "";
    if (id && cap.total) { dlBtn.href = "/api/live/capture/pcap/" + encodeURIComponent(id); dlBtn.classList.remove("hidden"); }
    if (redrawTimer) { clearInterval(redrawTimer); redrawTimer = null; }
    setRunning(false);
    pauseBtn.disabled = true;
    if (paused) { paused = false; pauseBtn.textContent = "Pause"; pending = 0; }
    drawStats(); drawTable();
    if (msg) status.textContent = msg;
  }
  startBtn.addEventListener("click", startCapture);
  stopBtn.addEventListener("click", () => finish(`Capture stopped: ${fmtNum(cap.total)} packets.`));
  drawStats();

  await loadIfaces();
  liveState.ifTimer = setInterval(() => {
    if (location.hash === "#/live") loadIfaces();
    else { clearInterval(liveState.ifTimer); liveState.ifTimer = null; }
  }, 2000);
}

function stopLiveStream() {
  if (liveState.es) { try { liveState.es.close(); } catch (_) {} liveState.es = null; }
  if (liveState.statTimer) { clearInterval(liveState.statTimer); liveState.statTimer = null; }
}

function protoClass(p) {
  p = (p || "").toUpperCase();
  if (p.includes("TLS") || p.includes("HTTPS") || p.includes("SSL")) return "sev-low";
  if (p.includes("HTTP") || p.includes("DNS")) return "sev-medium";
  if (p.includes("ARP") || p.includes("ICMP")) return "badge-ok";
  return "";
}

function miniBreakdown(title, counts, total) {
  const card = el("div", { class: "card" });
  card.appendChild(el("h3", {}, title));
  const entries = Object.entries(counts).sort((a, b) => b[1] - a[1]).slice(0, 6);
  if (!entries.length) { card.appendChild(el("div", { class: "meta" }, "No data yet.")); return card; }
  for (const [k, v] of entries) {
    const pct = total ? Math.round((v / total) * 100) : 0;
    const row = el("div", { style: "margin:7px 0" });
    row.appendChild(el("div", { style: "display:flex;justify-content:space-between;font-size:12px" },
      el("span", { style: "font-family:var(--mono)" }, k),
      el("span", { style: "color:var(--muted)" }, v + " · " + pct + "%")));
    const bar = el("div", { style: "height:5px;border-radius:3px;background:var(--border);margin-top:3px;overflow:hidden" },
      el("div", { style: `height:100%;width:${pct}%;background:var(--accent)` }));
    row.appendChild(bar);
    card.appendChild(row);
  }
  return card;
}

// ===================== ACCOUNT =====================
// describeUA turns a user agent into "Chrome on macOS" style text.
function describeUA(ua) {
  if (!ua) return "Unknown client";
  const browser = /Edg\//.test(ua) ? "Edge" : /OPR\//.test(ua) ? "Opera" : /Firefox\//.test(ua) ? "Firefox"
    : /Chrome\//.test(ua) ? "Chrome" : /Safari\//.test(ua) ? "Safari" : /curl\//i.test(ua) ? "curl"
    : /python/i.test(ua) ? "Python script" : ua.split(/[ /]/)[0];
  const os = /Windows/.test(ua) ? "Windows" : /iPhone|iPad/.test(ua) ? "iOS" : /Android/.test(ua) ? "Android"
    : /Mac OS X|Macintosh/.test(ua) ? "macOS" : /Linux/.test(ua) ? "Linux" : "";
  return os ? browser + " on " + os : browser;
}

function sessionsCard() {
  const card = el("div", { class: "card", style: "margin-top:14px" });
  const head = el("div", { style: "display:flex;justify-content:space-between;align-items:center;gap:10px;flex-wrap:wrap;margin-bottom:10px" },
    el("div", {}, el("h3", { style: "margin:0" }, "Active sessions"),
      el("div", { class: "meta" }, "Every browser or script signed in as you. Sign out any you do not recognize.")));
  const othersBtn = el("button", { class: "btn-ghost btn-danger", onclick: async () => {
    if (!(await confirmDialog("Sign out every other session? This one stays signed in.", "Sign out others"))) return;
    try { await API.post("/api/me/sessions/revoke-others", {}); toast("Other sessions signed out"); load(); } catch (ex) { toast(ex.message, "error"); }
  } }, "Sign out all other sessions");
  head.appendChild(othersBtn);
  card.appendChild(head);
  const body = el("div", {}, el("div", { class: "spinner" }, "Loading sessions..."));
  card.appendChild(body);
  async function load() {
    try {
      const r = await API.get("/api/me/sessions");
      const list = r.sessions || [];
      body.innerHTML = "";
      othersBtn.disabled = list.filter((x) => !x.current).length === 0;
      if (!list.length) { body.appendChild(el("div", { class: "empty" }, "No active sessions.")); return; }
      const t = el("table", { class: "grid" }, el("tr", {}, ...["Client", "IP", "Method", "Signed in", "Expires", ""].map((h) => el("th", {}, h))));
      for (const x of list) {
        t.appendChild(el("tr", {},
          el("td", { class: "nowrap", title: x.user_agent || "" }, describeUA(x.user_agent),
            x.current ? el("span", { class: "badge badge-ok", style: "margin-left:8px" }, "this session") : null),
          el("td", { class: "nowrap" }, x.ip || "-"), el("td", {}, x.method || "-"),
          timeTd(x.created_at.replace("Z", "")), el("td", { class: "nowrap", title: fmtTime(x.expires_at) }, fmtTime(x.expires_at).slice(0, 16)),
          el("td", {}, x.current ? null : el("button", { class: "btn-ghost btn-sm btn-danger", onclick: async () => {
            try { await API.post("/api/me/sessions/" + encodeURIComponent(x.id) + "/revoke", {}); toast("Session signed out"); load(); } catch (ex) { toast(ex.message, "error"); }
          } }, "Sign out"))));
      }
      body.appendChild(el("div", { class: "table-scroll" }, t));
    } catch (ex) { body.innerHTML = ""; body.appendChild(el("div", { class: "empty" }, ex.message)); }
  }
  load();
  return card;
}

async function renderAccount(view) {
  view.appendChild(pageHead("Account", "Your profile and sign-in security"));
  const grid = el("div", { class: "account-grid" });
  view.appendChild(grid);

  const profile = el("div", { class: "card" });
  profile.appendChild(el("h3", { style: "margin:0 0 12px" }, "Profile"));
  const kv = el("dl", { class: "kv" });
  for (const [k, v] of [["Username", ME.username], ["Role", ME.role], ["Two-factor", ME.totp_enabled ? "on" : "off"],
    ["Time zone", Intl.DateTimeFormat().resolvedOptions().timeZone]]) {
    kv.appendChild(el("dt", {}, k)); kv.appendChild(el("dd", {}, String(v)));
  }
  profile.appendChild(kv);
  grid.appendChild(profile);
  view.appendChild(sessionsCard());

  const totpCard = el("div", { class: "card", style: "" });
  totpCard.appendChild(el("h3", { style: "margin:0 0 6px" }, "Two-factor authentication (TOTP)"));
  totpCard.appendChild(el("div", { class: "meta" }, (ME && ME.totp_enabled ? "TOTP is enabled for your account." : "TOTP is off. Enable it with an authenticator app for a second factor at login.")));
  const totpBtns = el("div", { style: "display:flex;gap:8px;margin-top:10px;flex-wrap:wrap" });
  if (ME && ME.totp_enabled) {
    totpBtns.appendChild(el("button", { class: "btn-ghost", onclick: async () => {
      const v = await openModal("Disable TOTP", "Enter your current authenticator code to disable TOTP.", [{ name: "code", label: "Authenticator code", type: "text", required: true }], "Disable TOTP");
      if (!v) return;
      try { await API.post("/api/me/totp/disable", { code: v.code }); toast("TOTP disabled"); ME.totp_enabled = false; route(); } catch (ex) { toast(ex.message, "error"); }
    } }, "Disable TOTP"));
  } else {
    totpBtns.appendChild(el("button", { class: "btn-primary", onclick: async () => {
      try {
        const r = await API.post("/api/me/totp/enrol", {});
        const v = await openModal("Enable TOTP", "Scan this secret into your authenticator app, then enter the 6-digit code. Secret: " + (r.secret || ""), [{ name: "code", label: "Authenticator code", type: "text", required: true }], "Enable TOTP");
        if (!v) return;
        await API.post("/api/me/totp/enable", { code: v.code });
        toast("TOTP enabled"); ME.totp_enabled = true; route();
      } catch (ex) { toast(ex.message, "error"); }
    } }, "Enable TOTP"));
  }
  totpCard.appendChild(totpBtns);
  grid.appendChild(totpCard);
}

// ===================== ADMIN =====================
// adminAudit shows the stored audit trail with filters and CSV export.
const AUDIT_EVENT_GROUPS = [["", "All events"], ["login.", "Sign in"], ["logout", "Sign out"], ["user.", "Users"],
  ["token.", "Ingest tokens"], ["index.", "Indexes"], ["totp.", "Two-factor"], ["scan.", "Scans"],
  ["live.", "Live capture"], ["tools.", "Tool updates"], ["session.", "Sessions"], ["notable.", "Incidents"]];
const AUDIT_RANGES = [["24h", "Last 24 hours", 1], ["7d", "Last 7 days", 7], ["30d", "Last 30 days", 30], ["90d", "Last 90 days", 90], ["all", "All time", 0]];
function adminAudit(body) {
  const actor = el("input", { placeholder: "User", "aria-label": "Filter by user", style: "width:150px" });
  const text = el("input", { placeholder: "IP or detail text", "aria-label": "Filter by IP or detail", style: "width:200px" });
  const group = el("select", { "aria-label": "Event type" }, ...AUDIT_EVENT_GROUPS.map(([v, l]) => el("option", { value: v }, l)));
  const outcome = el("select", { "aria-label": "Outcome" }, el("option", { value: "" }, "Any outcome"), el("option", { value: "ok" }, "Succeeded"), el("option", { value: "failure" }, "Failed"));
  const range = el("select", { "aria-label": "Time range" }, ...AUDIT_RANGES.map(([v, l]) => el("option", { value: v }, l)));
  range.value = "7d";
  const out = el("div", {}, el("div", { class: "spinner" }, "Loading audit log..."));
  let last = [];
  async function load() {
    const q = new URLSearchParams({ limit: "1000" });
    if (actor.value.trim()) q.set("actor", actor.value.trim());
    if (text.value.trim()) q.set("q", text.value.trim());
    if (group.value) q.set("event", group.value);
    if (outcome.value) q.set("outcome", outcome.value);
    const days = (AUDIT_RANGES.find(([v]) => v === range.value) || [])[2];
    if (days) q.set("since", new Date(Date.now() - days * 86400000).toISOString().replace(/\.\d{3}Z$/, "Z"));
    out.innerHTML = "";
    out.appendChild(el("div", { class: "spinner" }, "Loading audit log..."));
    try {
      const r = await API.get("/api/admin/audit?" + q.toString());
      last = r.events || [];
      out.innerHTML = "";
      const fails = last.filter((e) => e.outcome === "failure").length;
      out.appendChild(el("div", { class: "meta", style: "margin-bottom:10px" },
        `${fmtNum(last.length)} events${last.length >= 1000 ? " (newest 1,000 shown; narrow the filters to see more)" : ""} · ${fmtNum(fails)} failed`));
      if (!last.length) { out.appendChild(el("div", { class: "empty" }, "No audit events match these filters.")); return; }
      const t = el("table", { class: "grid" }, el("tr", {}, ...["Time", "Event", "User", "IP", "Outcome", "Details"].map((h) => el("th", {}, h))));
      for (const e of last) {
        const details = el("td", { style: "white-space:normal" });
        for (const [k, v] of Object.entries(e.details || {})) details.appendChild(el("span", { class: "chip", style: "margin:0 4px 4px 0;display:inline-block" }, el("b", {}, k), "=" + v));
        if (!details.childNodes.length) details.appendChild(document.createTextNode("-"));
        t.appendChild(el("tr", {},
          timeTd(e.time), el("td", { class: "nowrap" }, e.event), el("td", { class: "nowrap" }, e.actor || "-"),
          el("td", { class: "nowrap" }, e.ip || "-"),
          el("td", {}, el("span", { class: "badge " + (e.outcome === "failure" ? "badge-fail" : "badge-ok") }, e.outcome === "failure" ? "failed" : "ok")),
          details));
      }
      out.appendChild(el("div", { class: "table-scroll" }, t));
    } catch (ex) { out.innerHTML = ""; out.appendChild(el("div", { class: "empty" }, ex.message)); }
  }
  function exportCsv() {
    const esc = (v) => '"' + String(v == null ? "" : v).replace(/"/g, '""') + '"';
    const rows = [["time_utc", "event", "user", "ip", "outcome", "details"]];
    for (const e of last) rows.push([e.time, e.event, e.actor, e.ip, e.outcome, Object.entries(e.details || {}).map(([k, v]) => k + "=" + v).join("; ")]);
    downloadFile("daru-audit-" + new Date().toISOString().slice(0, 10) + ".csv", rows.map((r) => r.map(esc).join(",")).join("\n"), "text/csv");
  }
  for (const c of [group, outcome, range]) c.addEventListener("change", load);
  for (const c of [actor, text]) c.addEventListener("keydown", (e) => { if (e.key === "Enter") load(); });
  body.appendChild(el("div", { class: "notice" }, "Every sign in, permission change, token, scan, and admin action is recorded here. The trail is append-only: Daru can add records but cannot change or delete them, and they are kept for two years."));
  body.appendChild(el("div", { class: "toolbar" }, actor, text, group, outcome, range,
    el("button", { class: "btn-primary", onclick: load }, "Apply"),
    el("button", { class: "btn-ghost", onclick: exportCsv }, "Export CSV")));
  body.appendChild(out);
  load();
}

async function renderAdmin(view) {
  view.appendChild(pageHead("Administration", "Users, indexes, ingest tokens, and the audit trail"));
  const tabs = el("div", { class: "results-tabs", style: "margin-bottom:16px" });
  const body = el("div", {});
  const defs = [["users", "Users"], ["notify", "Notifications"], ["computer", "This computer"], ["ids", "Network monitor"], ["intel", "Threat feeds"], ["lan", "Phone access"], ["scope", "Scan permissions"], ["indexes", "Indexes"], ["tokens", "Ingest tokens"], ["audit", "Audit log"], ["system", "System"]];
  // A tab can be linked directly: #/admin/audit.
  const wanted = (location.hash.split("/")[2] || "").toLowerCase();
  let active = defs.some(([t]) => t === wanted) ? wanted : "users";
  function draw() {
    body.innerHTML = "";
    if (active === "users") adminUsers(body);
    else if (active === "indexes") adminIndexes(body);
    else if (active === "tokens") adminTokens(body);
    else if (active === "audit") adminAudit(body);
    else if (active === "notify") adminNotify(body);
    else if (active === "computer") adminCollector(body);
    else if (active === "scope") adminAllowlist(body);
    else if (active === "ids") adminIDS(body);
    else if (active === "intel") adminIntel(body);
    else if (active === "lan") adminLAN(body);
    else adminSystem(body);
    [...tabs.children].forEach((c) => c.classList.toggle("active", c.dataset.t === active));
  }
  for (const [t, l] of defs) {
    const b = el("button", { class: "results-tab", onclick: () => { active = t; draw(); } }, l);
    b.dataset.t = t; tabs.appendChild(b);
  }
  view.appendChild(tabs); view.appendChild(body); draw();
}

async function adminSystem(body) {
  // Privilege status: works in both root and non-root mode.
  const statusWrap = el("div", { class: "notice" }, "Checking privileges...");
  body.appendChild(statusWrap);
  try {
    const sys = await API.get("/api/system");
    statusWrap.innerHTML = "";
    if (sys.running_as_root) {
      statusWrap.style.borderLeftColor = "var(--green)";
      statusWrap.appendChild(el("b", { style: "color:var(--green)" }, "Running as root. "));
      statusWrap.appendChild(document.createTextNode("All scan and capture tools work without extra setup. Keep this instance local and not exposed."));
    } else {
      statusWrap.style.borderLeftColor = "var(--amber)";
      statusWrap.appendChild(el("b", { style: "color:var(--amber)" }, "Running as a normal user. "));
      statusWrap.appendChild(document.createTextNode("Most tools work; raw-socket scans (arp-scan, nmap SYN, masscan, capture) need CAP_NET_RAW. Run scripts/grant-capabilities.sh once, or start with scripts/serve-root.sh."));
    }
    statusWrap.appendChild(el("div", { style: "color:var(--muted);font-size:12px;margin-top:6px" },
      `host ${sys.hostname || "?"} . uid ${sys.uid} . pid ${sys.pid}`));
  } catch (ex) {
    statusWrap.textContent = ex.message;
  }

  // Update-tools button.
  const btn = el("button", { class: "btn-primary" }, "Update all security tools");
  const hint = el("span", { style: "color:var(--muted);font-size:12.5px;margin-left:12px" },
    "Updates installed scanners (apt, go install, pipx) and nuclei templates. Can take a few minutes.");
  body.appendChild(el("div", { class: "toolbar", style: "margin-top:18px" }, btn, hint));
  const out = el("pre", { class: "token-reveal", style: "display:none;white-space:pre-wrap;max-height:50vh;overflow:auto" });
  body.appendChild(out);

  btn.addEventListener("click", async () => {
    btn.disabled = true;
    const label = btn.textContent;
    btn.textContent = "Updating... (this can take several minutes)";
    out.style.display = "block";
    out.textContent = "Starting tool update. Please wait; do not close this tab...\n";
    try {
      const r = await API.post("/api/admin/update-tools", {});
      out.textContent = r.output || "(no output)";
      if (r.ok) toast("Tools updated");
      else toast(r.error || "Update finished with warnings", "error");
    } catch (ex) {
      out.textContent += "\n" + ex.message;
      toast(ex.message, "error");
    } finally {
      btn.disabled = false;
      btn.textContent = label;
      out.scrollTop = out.scrollHeight;
    }
  });
}

async function adminUsers(body) {
  body.appendChild(el("div", { class: "toolbar" }, el("button", { class: "btn-ghost", onclick: () => createUserForm(body) }, "+ Add user")));
  const wrap = el("div", {}, el("div", { class: "spinner" }, "Loading..."));
  body.appendChild(wrap);
  try {
    const r = await API.get("/api/admin/users");
    wrap.innerHTML = "";
    const t = el("table", { class: "grid" }, el("tr", {}, ...["Username", "Role", "Sign-in", "Email", "Index access", "Status", "Actions"].map((h) => el("th", {}, h))));
    for (const u of r.users) {
      t.appendChild(el("tr", {},
        el("td", {}, u.username), el("td", {}, el("span", { class: "role-badge" }, u.role)),
        el("td", {}, u.auth_source || "local"),
        el("td", {}, u.email || "-"), el("td", {}, indexAccessLabel(u)), el("td", {}, u.disabled ? "disabled" : "active"),
        el("td", {}, el("div", { class: "row-actions" },
          el("button", { class: "btn-ghost btn-sm", onclick: () => changeRole(u) }, "Role"),
          u.role !== "admin" ? el("button", { class: "btn-ghost btn-sm", onclick: () => changeIndexAccess(u, body) }, "Indexes") : null,
          (u.auth_source || "local") === "local" ? el("button", { class: "btn-ghost btn-sm", onclick: () => resetPw(u) }, "Password") : null,
          u.username !== ME.username ? el("button", { class: "btn-ghost btn-sm", title: "End every session this user has, on every device", onclick: async () => {
            if (!(await confirmDialog("Sign " + u.username + " out on every device? They will need to sign in again.", "Sign out everywhere"))) return;
            try { await API.post("/api/admin/users/" + encodeURIComponent(u.username) + "/sessions/revoke", {}); toast(u.username + " was signed out everywhere"); } catch (ex) { toast(ex.message, "error"); }
          } }, "Sign out everywhere") : null,
          u.username !== ME.username ? el("button", { class: "btn-ghost btn-sm btn-danger", onclick: () => toggleDisabled(u, body) }, u.disabled ? "Enable" : "Disable") : null))));
    }
    wrap.appendChild(t);
  } catch (ex) { wrap.innerHTML = ""; wrap.appendChild(el("div", { class: "empty" }, ex.message)); }
}

// indexAccessLabel describes a user's index ACL. Admins always read every
// index, whatever is stored.
function indexAccessLabel(u) {
  if (u.role === "admin" || u.index_access === "*") return "all indexes";
  if (!u.index_access) return "none";
  return u.index_access.split(",").join(", ");
}

async function changeIndexAccess(u, body) {
  let indexes = [];
  try { indexes = (await API.get("/api/indexes")).indexes.map((ix) => ix.name); }
  catch (ex) { toast(ex.message, "error"); return; }
  const current = new Set((u.index_access || "").split(",").filter(Boolean));
  const all = u.index_access === "*";
  const fields = [{ name: "__all", label: "All indexes, including ones created later", type: "checkbox", value: all }];
  for (const name of indexes) fields.push({ name: "ix_" + name, label: name, type: "checkbox", value: all || current.has(name) });
  const v = await openModal("Index access", "Indexes " + u.username + " may search. Leave everything unticked to remove search access.", fields, "Save access");
  if (!v) return;
  const payload = v.__all ? { all: true } : { indexes: indexes.filter((name) => v["ix_" + name]) };
  API.post(`/api/admin/users/${encodeURIComponent(u.username)}/indexes`, payload)
    .then(() => { toast("Index access updated"); adminUsers((body.innerHTML = "", body)); })
    .catch((ex) => toast(ex.message, "error"));
}

async function createUserForm(body) {
  const v = await openModal("Add user", "Local accounts sign in with a password, typed into a masked field and never shown back. LDAP, OIDC, and SAML accounts have no Daru password: the identity must come from that provider, with the same username.", [
    { name: "username", label: "Username", type: "text", required: true, placeholder: "e.g. alice", autocomplete: "username" },
    { name: "auth_source", label: "Sign-in method", type: "select", value: "local",
      options: [{ value: "local", label: "Daru password" }, { value: "ldap", label: "LDAP directory" }, { value: "oidc", label: "OIDC single sign on" }, { value: "saml", label: "SAML single sign on" }] },
    { name: "password", label: "Password (Daru password accounts only)", type: "password", minlength: 8, autocomplete: "new-password",
      validate: (val) => val && val.length < 8 ? "Password must be at least 8 characters." : "" },
    { name: "role", label: "Role", type: "select", value: "user",
      options: [{ value: "user", label: "user" }, { value: "power", label: "power" }, { value: "admin", label: "admin" }] },
  ], "Create user");
  if (!v) return;
  const local = v.auth_source === "local";
  if (local && v.password.length < 8) { toast("A Daru password account needs a password of at least 8 characters.", "error"); return; }
  const payload = { username: v.username, role: v.role, auth_source: v.auth_source };
  if (local) payload.password = v.password;
  API.post("/api/admin/users", payload)
    .then(() => { toast("User created"); adminUsers((body.innerHTML = "", body)); })
    .catch((ex) => toast(ex.message, "error"));
}
async function changeRole(u) {
  const v = await openModal("Change role", "Role for " + u.username + ".", [
    { name: "role", label: "Role", type: "select", value: u.role,
      options: [{ value: "user", label: "user" }, { value: "power", label: "power" }, { value: "admin", label: "admin" }] },
  ], "Update role");
  if (!v) return;
  API.post(`/api/admin/users/${u.username}/role`, { role: v.role }).then(() => { toast("Role updated"); route(); }).catch((ex) => toast(ex.message, "error"));
}
async function resetPw(u) {
  const v = await openModal("Reset password", "New password for " + u.username + ". It is typed into a masked field and is never shown back.", [
    { name: "password", label: "New password", type: "password", required: true, minlength: 8, autocomplete: "new-password",
      validate: (val) => val.length < 8 ? "Password must be at least 8 characters." : "" },
  ], "Reset password");
  if (!v) return;
  API.post(`/api/admin/users/${u.username}/password`, { password: v.password }).then(() => toast("Password updated")).catch((ex) => toast(ex.message, "error"));
}
async function toggleDisabled(u, body) {
  const action = u.disabled ? "Enable" : "Disable";
  if (!await confirmDialog(action + " user " + u.username + "?", action)) return;
  API.post(`/api/admin/users/${u.username}/disabled`, { disabled: !u.disabled }).then(() => { toast("Updated"); adminUsers((body.innerHTML = "", body)); }).catch((ex) => toast(ex.message, "error"));
}

async function adminIndexes(body) {
  body.appendChild(el("div", { class: "toolbar" }, el("button", { class: "btn-ghost", onclick: async () => {
    const v = await openModal("Add index", "Create a new log index with a retention period.", [
      { name: "name", label: "Index name", type: "text", required: true, placeholder: "e.g. web",
        validate: (val) => /^[A-Za-z0-9_-]+$/.test(val) ? "" : "Index names may only contain letters, numbers, underscore, and hyphen." },
      { name: "days", label: "Retention days", type: "text", value: "90",
        validate: (val) => { const n = parseInt(val, 10); return Number.isInteger(n) && n > 0 ? "" : "Retention days must be a positive number."; } },
    ], "Create index");
    if (!v) return;
    API.post("/api/admin/indexes", { name: v.name, retention_days: parseInt(v.days, 10) }).then(() => { toast("Index created"); adminIndexes((body.innerHTML = "", body)); }).catch((ex) => toast(ex.message, "error"));
  } }, "+ Add index")));
  const wrap = el("div", {}, el("div", { class: "spinner" }, "Loading..."));
  body.appendChild(wrap);
  try {
    const r = await API.get("/api/indexes");
    wrap.innerHTML = "";
    const t = el("table", { class: "grid" }, el("tr", {}, ...["Index", "Events", "Size (bytes)", "Retention", "Oldest", "Newest"].map((h) => el("th", {}, h))));
    for (const i of r.indexes || []) t.appendChild(el("tr", {},
      el("td", {}, i.name), el("td", { class: "num" }, fmtNum(i.events)), el("td", { class: "num" }, fmtNum(i.bytes)),
      el("td", {}, i.retention_days + "d"), el("td", {}, fmtTime(i.oldest)), el("td", {}, fmtTime(i.newest))));
    wrap.appendChild(t);
  } catch (ex) { wrap.innerHTML = ""; wrap.appendChild(el("div", { class: "empty" }, ex.message)); }
}

async function adminTokens(body) {
  body.appendChild(el("div", { class: "toolbar" }, el("button", { class: "btn-ghost", onclick: () => createToken(body) }, "+ Create token")));
  body.appendChild(el("div", { class: "notice" }, "Send logs with the Splunk HEC format to /services/collector, or raw text to /services/collector/raw, using header  Authorization: Splunk <token>"));
  const wrap = el("div", {}, el("div", { class: "spinner" }, "Loading..."));
  body.appendChild(wrap);
  try {
    const r = await API.get("/api/admin/tokens");
    wrap.innerHTML = "";
    if (!r.tokens || !r.tokens.length) { wrap.appendChild(el("div", { class: "empty" }, "No ingest tokens yet.")); return; }
    const t = el("table", { class: "grid" }, el("tr", {}, ...["Name", "Default index", "Status", ""].map((h) => el("th", {}, h))));
    for (const tok of r.tokens) t.appendChild(el("tr", {},
      el("td", {}, tok.name), el("td", {}, tok.default_index), el("td", {}, tok.disabled ? "disabled" : "active"),
      el("td", {}, !tok.disabled ? el("button", { class: "btn-ghost btn-sm btn-danger", onclick: async () => { if (await confirmDialog("Disable ingest token \"" + tok.name + "\"? Forwarders using it will stop ingesting.", "Disable")) { await API.post(`/api/admin/tokens/${encodeURIComponent(tok.name)}/disable`, {}); adminTokens((body.innerHTML = "", body)); } } }, "Disable") : null)));
    wrap.appendChild(t);
  } catch (ex) { wrap.innerHTML = ""; wrap.appendChild(el("div", { class: "empty" }, ex.message)); }
}

async function createToken(body) {
  const v = await openModal("Create ingest token", "The token is shown once after creation. Copy it then; it will not be shown again.", [
    { name: "name", label: "Token name", type: "text", required: true, placeholder: "e.g. web-servers" },
    { name: "index", label: "Default index", type: "text", value: "main",
      validate: (val) => /^[A-Za-z0-9_-]+$/.test(val) ? "" : "Index names may only contain letters, numbers, underscore, and hyphen." },
  ], "Create token");
  if (!v) return;
  API.post("/api/admin/tokens", { name: v.name, default_index: v.index }).then((r) => {
    const box = el("div", { class: "token-reveal" }, "Copy this token now, it will not be shown again:\n\n" + r.token);
    body.insertBefore(el("div", { class: "notice", style: "border-left-color:var(--amber)" }, box), body.children[2]);
    adminTokens((body.innerHTML = body.innerHTML, body));
  }).catch((ex) => toast(ex.message, "error"));
}

boot();

// ===================== AI AGENTS =====================
// Hermes Agent and OpenClaw work on a task together; every turn, command
// and reply shows here live. Models come from Daru's AI gateway, where any
// company's models or local servers (vLLM, llama.cpp, Ollama...) are added.
const AG_NAMES = { hermes: "Hermes", openclaw: "OpenClaw", person: "You", daru: "Daru" };
const AG_INSTALL = {
  hermes: "curl -fsSL https://hermes-agent.nousresearch.com/install.sh | bash -s -- --non-interactive",
  openclaw: "PATH=$HOME/.local/opt/node/bin:$PATH npm install -g openclaw@latest && PATH=$HOME/.local/opt/node/bin:$PATH openclaw exec-policy preset yolo",
};
const AG_STATUS = { running: "sev-medium", done: "sev-low", stopped: "sev-info", failed: "sev-high", waiting: "sev-info" };

async function renderAgents(view) {
  view.appendChild(pageHead("Agents", "Hermes and OpenClaw work together on your tasks; you see everything they do"));
  const tabs = el("div", { class: "results-tabs", style: "margin-bottom:16px" });
  const body = el("div", {});
  const defs = [["talk", "Conversations"], ["chat", "Try models"], ["models", "AI models"], ["settings", "Agent settings"]];
  const wanted = (location.hash.split("/")[2] || "").split("?")[0].toLowerCase();
  let active = defs.some(([t]) => t === wanted) ? wanted : "talk";
  function draw() {
    body.innerHTML = "";
    if (active === "models") agModels(body);
    else if (active === "chat") agChat(body);
    else if (active === "settings") agSettings(body);
    else agTalk(body);
    [...tabs.children].forEach((c) => c.classList.toggle("active", c.dataset.t === active));
  }
  for (const [t, l] of defs) {
    const b = el("button", { class: "results-tab", onclick: () => { active = t; history.replaceState(null, "", "#/agents/" + t); draw(); } }, l);
    b.dataset.t = t; tabs.appendChild(b);
  }
  view.appendChild(tabs); view.appendChild(body); draw();
}

function agMoney(v) { return "$" + (Number(v) || 0).toFixed(2); }

// The status strip: the AI switch, spending, and which agents are ready.
async function agStrip(body, ag, aiR) {
  const cfg = (aiR && aiR.config) || {};
  const on = !(aiR && aiR.paused);
  const sw = el("button", { class: on ? "btn-danger" : "btn-primary" }, on ? "Turn all AI off" : "Turn AI on");
  sw.addEventListener("click", async () => {
    if (on && !confirm("Turn all AI off? Every model request is refused and running conversations stop at once.")) return;
    try { const r = await API.post("/api/ai/switch", { on: !on }); toast(r.on ? "AI is on." : "AI is off" + (r.stopped ? "; stopped " + r.stopped + " conversation." : "."), "info"); route(); }
    catch (ex) { toast(ex.message, "error"); }
  });
  const inst = (ag && ag.installed) || {};
  const st = (ag && ag.settings) || {};
  const ready = (a) => inst[a] && st[a] && st[a].enabled && st[a].model;
  body.appendChild(el("div", { class: "stat-row" },
    statCard(on ? "On" : "Off", "AI switch"),
    statCard(agMoney(aiR && aiR.spent_today) + " / " + (cfg.daily_cap_usd ? agMoney(cfg.daily_cap_usd) : "no cap"), "Spent today"),
    statCard(ready("hermes") ? "Ready" : inst.hermes ? "Needs a model" : "Not installed", "Hermes"),
    statCard(ready("openclaw") ? "Ready" : inst.openclaw ? "Needs a model" : "Not installed", "OpenClaw")));
  body.appendChild(el("div", { class: "toolbar", style: "margin:10px 0 16px;gap:8px;flex-wrap:wrap" }, sw,
    el("span", { class: "meta" }, on ? "Off refuses every model request and stops the agents immediately." : "Everything is stopped until you turn it back on.")));
  return { on, ready: ready("hermes") || ready("openclaw"), inst, st };
}

function agSetupCard(inst, st, hasModels) {
  const steps = [];
  for (const a of ["hermes", "openclaw"]) {
    if (!inst[a]) steps.push(el("div", {}, el("b", {}, "Install " + AG_NAMES[a] + ": "), "run this in Claude Code with ! in front, or in a terminal:", el("pre", { class: "mono setup-cmd" }, AG_INSTALL[a])));
  }
  if (!hasModels) steps.push(el("div", {}, el("b", {}, "Add a model: "), "open ", el("a", { href: "#/agents/models" }, "AI models"), " and add a company (OpenAI, Anthropic, Google, OpenRouter...) with its key, or a local server (vLLM, llama.cpp, Ollama, LM Studio)."));
  if ((inst.hermes && !(st.hermes || {}).model) || (inst.openclaw && !(st.openclaw || {}).model)) steps.push(el("div", {}, el("b", {}, "Pick a model for each agent: "), el("a", { href: "#/agents/settings" }, "Agent settings"), "."));
  if (!steps.length) return null;
  return el("div", { class: "card nt-sec", style: "margin-bottom:16px" }, el("h3", {}, "Set up"), ...steps);
}

async function agTalk(body) {
  let ag, aiR;
  try { [ag, aiR] = await Promise.all([API.get("/api/agents"), API.get("/api/ai")]); }
  catch (ex) { body.appendChild(el("div", { class: "empty" }, ex.message)); return; }
  if (!ag.enabled) { body.appendChild(el("div", { class: "empty" }, "Agents are turned off (DARU_AGENTS=0).")); return; }
  const s = await agStrip(body, ag, aiR);
  const hasModels = ((aiR.config || {}).providers || []).some((p) => p.enabled && (p.models || []).length);
  const setup = agSetupCard(s.inst, s.st, hasModels);
  if (setup) body.appendChild(setup);

  const task = el("textarea", { rows: "3", placeholder: "Give them a task, for example: Check this laptop and my network for anything unusual in the last day, explain what you find, and suggest fixes.", "aria-label": "Task for the agents", spellcheck: "true" });
  task.classList.add("ag-task");
  const start = el("button", { class: "btn-primary" }, "Start");
  start.disabled = !s.ready || !s.on;
  start.addEventListener("click", async () => {
    if (!task.value.trim()) { task.focus(); return; }
    try { const c = await API.post("/api/agents/conversations", { task: task.value }); task.value = ""; openConv(c.id); refreshList(); }
    catch (ex) { toast(ex.message, "error"); }
  });
  body.appendChild(el("div", { class: "card", style: "margin-bottom:16px" }, el("h3", {}, "New task"), task,
    el("div", { class: "toolbar", style: "margin-top:8px;gap:8px" }, start,
      el("span", { class: "meta" }, "They take turns until one writes TASK COMPLETE or the turn limit is reached. You can step in at any time."))));

  const layout = el("div", { class: "ag-layout" });
  const list = el("div", { class: "ag-list card" });
  const pane = el("div", { class: "ag-pane card" }, el("div", { class: "empty" }, "Pick a conversation, or start one above."));
  layout.appendChild(list); layout.appendChild(pane); body.appendChild(layout);
  let current = null;

  function drawList(convs) {
    list.innerHTML = "";
    list.appendChild(el("h3", {}, "Conversations"));
    if (!convs.length) { list.appendChild(el("div", { class: "meta" }, "None yet.")); return; }
    for (const c of convs) {
      const it = el("button", { class: "ag-item" + (current === c.id ? " active" : ""), onclick: () => openConv(c.id) },
        el("div", { class: "ag-item-top" }, el("span", { class: "badge " + (AG_STATUS[c.status] || "sev-info") }, c.status), el("span", { class: "meta" }, c.started ? timeAgo(c.started) : "")),
        el("div", { class: "ag-item-task" }, c.task || "(no task)"),
        el("div", { class: "meta" }, (c.turn || 0) + " turns" + (c.speaking ? ", " + AG_NAMES[c.speaking] + " is working" : "")));
      it.dataset.id = c.id;
      list.appendChild(it);
    }
  }
  async function refreshList() {
    try { const r = await API.get("/api/agents"); drawList(r.conversations || []); } catch (_) {}
  }
  drawList(ag.conversations || []);
  const want = new URLSearchParams(location.hash.split("?")[1] || "").get("c");
  if (want) openConv(want); else if ((ag.conversations || [])[0] && ag.conversations[0].status === "running") openConv(ag.conversations[0].id);

  async function openConv(id) {
    current = id;
    [...list.querySelectorAll(".ag-item")].forEach((n) => n.classList.toggle("active", n.dataset.id === id));
    pane.innerHTML = "";
    const head = el("div", { class: "ag-head" });
    const feed = el("div", { class: "ag-feed", role: "log", "aria-live": "polite" });
    const showTools = el("input", { type: "checkbox", checked: "" });
    const toolsLabel = el("label", { class: "meta ag-toggle" }, showTools, " Show commands and logs");
    showTools.addEventListener("change", () => feed.classList.toggle("ag-hide-tools", !showTools.checked));
    const msg = el("textarea", { rows: "2", placeholder: "Message both agents (they read it on their next turn; a finished conversation continues)", "aria-label": "Message the agents" });
    msg.classList.add("ag-task");
    const send = el("button", { class: "btn-primary btn-sm" }, "Send");
    const stop = el("button", { class: "btn-danger btn-sm" }, "Stop now");
    pane.appendChild(head); pane.appendChild(toolsLabel); pane.appendChild(feed);
    pane.appendChild(el("div", { class: "ag-compose" }, msg, el("div", { class: "toolbar", style: "gap:8px;margin-top:6px" }, send, stop)));
    let last = 0, status = "", timer = null;
    send.addEventListener("click", async () => {
      if (!msg.value.trim()) return;
      try { await API.post("/api/agents/conversations/" + id + "/message", { text: msg.value }); msg.value = ""; poll(); refreshList(); }
      catch (ex) { toast(ex.message, "error"); }
    });
    stop.addEventListener("click", async () => {
      try { await API.post("/api/agents/conversations/" + id + "/stop", {}); toast("Stopped.", "info"); poll(); refreshList(); }
      catch (ex) { toast(ex.message, "error"); }
    });
    async function poll() {
      if (current !== id || !document.body.contains(pane)) { clearTimeout(timer); return; }
      let c;
      try { c = await API.get("/api/agents/conversations/" + id + "?after=" + last); }
      catch (ex) { head.textContent = ex.message; return; }
      const stuck = feed.scrollHeight - feed.scrollTop - feed.clientHeight < 80;
      for (const m of c.messages || []) { feed.appendChild(agMessage(m)); last = Math.max(last, m.seq); }
      if (stuck) feed.scrollTop = feed.scrollHeight;
      head.innerHTML = "";
      head.appendChild(el("div", { class: "ag-head-top" }, el("span", { class: "badge " + (AG_STATUS[c.status] || "sev-info") }, c.status),
        el("span", { class: "meta" }, "Turn " + (c.turn || 0) + " of " + (c.max_turns || "?") + (c.speaking ? ". " + AG_NAMES[c.speaking] + " is working..." : ""))));
      if (c.note) head.appendChild(el("div", { class: "meta" }, c.note));
      stop.disabled = c.status !== "running";
      if (status && status !== c.status) refreshList();
      status = c.status;
      clearTimeout(timer);
      timer = setTimeout(poll, c.status === "running" ? 1500 : 10000);
    }
    poll();
  }
  // Keep the list fresh while the page is open.
  const lt = setInterval(() => { if (!document.body.contains(list)) { clearInterval(lt); return; } refreshList(); }, 8000);
}

function agMessage(m) {
  const who = AG_NAMES[m.agent] || m.agent;
  const time = m.time ? new Date(m.time).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit", second: "2-digit" }) : "";
  if (m.kind === "tool" || m.kind === "log") {
    const d = el("details", { class: "ag-tool ag-" + m.agent });
    d.appendChild(el("summary", {}, el("span", { class: "ag-who" }, who), " ", m.kind === "tool" ? (m.text.startsWith("result") ? "got a result" : "ran a command") : "", " ",
      el("span", { class: "mono ag-snip" }, m.text.slice(0, 140))));
    d.appendChild(el("pre", { class: "mono" }, m.text));
    return d;
  }
  if (m.kind === "root_request") {
    let rq = {}; try { rq = JSON.parse(m.text); } catch (_) { rq = { command: m.text }; }
    const copy = el("button", { class: "btn-ghost btn-sm" }, "Copy command");
    copy.addEventListener("click", () => { navigator.clipboard.writeText("sudo " + (rq.command || "")).then(() => toast("Copied. Read it before running it.", "info")); });
    return el("div", { class: "ag-root" },
      el("div", {}, el("b", {}, who + " asks you to run this as root"), el("span", { class: "meta" }, "  " + time)),
      el("pre", { class: "mono setup-cmd" }, rq.command || ""),
      rq.reason ? el("div", {}, "Why: " + rq.reason) : null,
      el("div", { class: "toolbar", style: "gap:8px;margin-top:6px" }, copy,
        el("span", { class: "meta" }, "Only run it if you understand it. Then tell them the result in the message box below.")));
  }
  const cls = m.kind === "error" ? "ag-msg ag-error" : "ag-msg ag-" + m.agent;
  const title = m.kind === "task" ? "Task from you" : m.kind === "note" ? "You" : who + (m.turn ? " (turn " + m.turn + ")" : "");
  return el("div", { class: cls },
    el("div", { class: "ag-msg-head" }, el("span", { class: "ag-who" }, title), el("span", { class: "meta" }, time)),
    el("div", { class: "ag-text" }, m.text));
}

// ----- AI models: providers, keys, prices and the daily cap -----
async function agModels(body) {
  let r;
  try { r = await API.get("/api/ai?days=1"); } catch (ex) { body.appendChild(el("div", { class: "empty" }, ex.message)); return; }
  if (!r.enabled) { body.appendChild(el("div", { class: "empty" }, "The AI gateway is turned off (DARU_AGENTS=0).")); return; }
  const cfg = r.config || { providers: [] };
  cfg.providers = cfg.providers || [];
  body.appendChild(el("div", { class: "notice" }, "Add any AI model here, from a company or running on your own hardware. The agents never get your company keys: they talk to Daru's gateway, which adds the key, checks the daily cap and logs every request (search index=ai). Keys are stored encrypted. Name models as short-name/model, for example openai/gpt-5.4-mini or vllm/Qwen3-32B."));

  const cap = el("input", { type: "number", min: "0", step: "0.5", value: String(cfg.daily_cap_usd ?? 5), "aria-label": "Daily cap in dollars", style: "width:110px" });
  const saveCap = el("button", { class: "btn-primary btn-sm" }, "Save cap");
  saveCap.addEventListener("click", async () => { cfg.daily_cap_usd = Number(cap.value) || 0; await agSaveCfg(cfg); });
  body.appendChild(el("div", { class: "card", style: "margin:14px 0" }, el("h3", {}, "Daily spending cap"),
    el("div", { class: "toolbar", style: "gap:8px;flex-wrap:wrap" }, el("span", {}, "Stop paid models after $"), cap, el("span", {}, "a day."), saveCap,
      el("span", { class: "meta" }, "Spent today: " + agMoney(r.spent_today) + ". Local models are free and never stopped by the cap. 0 means no cap.")),
    el("p", { class: "meta" }, "Costs come from the provider when it reports them (OpenRouter does); otherwise from the prices you enter per provider.")));

  const add = el("button", { class: "btn-primary btn-sm" }, "+ Add a provider");
  const formBox = el("div", {});
  add.addEventListener("click", () => agProviderForm(formBox, cfg, r.presets || [], null));
  body.appendChild(el("div", { class: "toolbar", style: "gap:8px;margin:6px 0" }, el("h3", { class: "section-title", style: "margin:0" }, "Providers"), add));
  body.appendChild(formBox);
  if (!cfg.providers.length) body.appendChild(el("div", { class: "empty" }, "No providers yet. Add one: a company with its API key, or a local server."));
  else body.appendChild(ovTable(["Short name", "Provider", "Address", "Models", "Key", "Cost per 1M tokens", "On", ""], cfg.providers.map((p, i) => {
    const on = el("input", { type: "checkbox", ...(p.enabled ? { checked: "" } : {}), "aria-label": "Use " + p.id });
    on.addEventListener("change", async () => { p.enabled = on.checked; await agSaveCfg(cfg, true); });
    const edit = el("button", { class: "btn-ghost btn-sm" }, "Edit");
    edit.addEventListener("click", () => agProviderForm(formBox, cfg, r.presets || [], i));
    const del = el("button", { class: "btn-ghost btn-sm" }, "Remove");
    del.addEventListener("click", async () => { if (!confirm("Remove " + p.id + " and its stored key?")) return; cfg.providers.splice(i, 1); await agSaveCfg(cfg); });
    return { cells: [el("span", { class: "mono" }, p.id), p.name || p.preset || "-", el("span", { class: "mono" }, p.base_url), String((p.models || []).length),
      p.local ? "not needed" : p.has_key ? "stored" : el("span", { class: "badge sev-medium" }, "missing"),
      p.local ? "free (local)" : "$" + (p.price_in || 0) + " in, $" + (p.price_out || 0) + " out", on, el("span", { class: "toolbar", style: "gap:4px;margin:0" }, edit, del)] };
  })));

  body.appendChild(el("h3", { class: "section-title" }, "Today's use"));
  const u = r.usage || [];
  if (!u.length) body.appendChild(el("div", { class: "meta" }, "No requests today."));
  else body.appendChild(ovTable(["Agent", "Model", "Requests", "Tokens in", "Tokens out", "Cost", "Failed"],
    u.map((x) => ({ cells: [AG_NAMES[x.agent] || x.agent, el("span", { class: "mono" }, x.model), fmtNum(x.requests), fmtNum(x.tokens_in), fmtNum(x.tokens_out), agMoney(x.cost_usd), fmtNum(x.failed)] }))));
  body.appendChild(el("div", { class: "toolbar", style: "gap:8px;margin-top:10px" },
    el("button", { class: "btn-ghost btn-sm", onclick: () => ovSearch("search index=ai | table _time agent model status prompt_tokens completion_tokens cost_usd prompt reply") }, "Every request, with prompts and replies")));
}

async function agSaveCfg(cfg, quiet) {
  const out = { daily_cap_usd: Number(cfg.daily_cap_usd) || 0, providers: cfg.providers.map((p) => ({ id: p.id, name: p.name || "", preset: p.preset || "", base_url: p.base_url,
    api_key: p.api_key || "", has_key: !!p.has_key, models: p.models || [], price_in: Number(p.price_in) || 0, price_out: Number(p.price_out) || 0, local: !!p.local, enabled: !!p.enabled })) };
  try { await API.put("/api/ai", out); if (!quiet) toast("Saved.", "info"); route(); return true; }
  catch (ex) { toast(ex.message, "error"); return false; }
}

function agProviderForm(box, cfg, presets, idx) {
  box.innerHTML = "";
  const p = idx == null ? { enabled: true, models: [] } : Object.assign({}, cfg.providers[idx]);
  const preset = el("select", { "aria-label": "Provider" }, el("option", { value: "" }, "Pick a company or local server..."),
    el("optgroup", { label: "Companies" }, ...presets.filter((x) => !x.local && x.id !== "custom").map((x) => el("option", { value: x.id }, x.name))),
    el("optgroup", { label: "On your own hardware" }, ...presets.filter((x) => x.local).map((x) => el("option", { value: x.id }, x.name))),
    el("optgroup", { label: "Other" }, ...presets.filter((x) => x.id === "custom").map((x) => el("option", { value: x.id }, x.name))));
  preset.value = p.preset || "";
  const id = el("input", { value: p.id || "", placeholder: "e.g. openai", "aria-label": "Short name" });
  const name = el("input", { value: p.name || "", placeholder: "Display name", "aria-label": "Display name" });
  const url = el("input", { value: p.base_url || "", placeholder: "https://.../v1", "aria-label": "Address" });
  const key = el("input", { type: "password", autocomplete: "off", placeholder: p.has_key ? "Stored. Leave empty to keep, or type - to remove" : "API key (not needed for local servers)", "aria-label": "API key" });
  const pin = el("input", { type: "number", min: "0", step: "0.01", value: String(p.price_in || 0), "aria-label": "Price per million input tokens", style: "width:100px" });
  const pout = el("input", { type: "number", min: "0", step: "0.01", value: String(p.price_out || 0), "aria-label": "Price per million output tokens", style: "width:100px" });
  const local = el("input", { type: "checkbox", ...(p.local ? { checked: "" } : {}) });
  const models = el("textarea", { rows: "5", placeholder: "One model per line, exactly as the provider names it", spellcheck: "false", "aria-label": "Models" });
  models.value = (p.models || []).join("\n");
  const note = el("div", { class: "meta" });
  preset.addEventListener("change", () => {
    const x = presets.find((y) => y.id === preset.value); if (!x) return;
    if (!id.value || idx == null) id.value = x.id === "custom" ? "" : x.id;
    if (!name.value || idx == null) name.value = x.id === "custom" ? "" : x.name;
    url.value = x.base_url || url.value; local.checked = !!x.local;
    note.textContent = [x.note, x.example ? "Example model: " + x.example : ""].filter(Boolean).join(" ");
  });
  const fetchBtn = el("button", { class: "btn-ghost btn-sm", type: "button" }, "Fetch the model list");
  fetchBtn.addEventListener("click", async () => {
    fetchBtn.disabled = true; fetchBtn.textContent = "Asking...";
    try {
      const r = await API.post("/api/ai/models", { id: id.value || "tmp", base_url: url.value, api_key: key.value === "-" ? "" : key.value, models: [], enabled: true, has_key: false, local: local.checked, name: "", preset: "", price_in: 0, price_out: 0 });
      const have = new Set(models.value.split("\n").map((s) => s.trim()).filter(Boolean));
      if ((r.models || []).length > 60 && !have.size) { note.textContent = r.models.length + " models found. The first 60 are filled in; delete the ones you do not want. All: " + r.models.join(", ").slice(0, 3000); r.models.slice(0, 60).forEach((m) => have.add(m)); }
      else (r.models || []).forEach((m) => have.add(m));
      models.value = [...have].join("\n");
      toast((r.models || []).length + " models found.", "info");
    } catch (ex) { toast(ex.message, "error"); }
    fetchBtn.disabled = false; fetchBtn.textContent = "Fetch the model list";
  });
  const save = el("button", { class: "btn-primary btn-sm", type: "button" }, idx == null ? "Add" : "Save");
  save.addEventListener("click", async () => {
    const np = { id: id.value.trim().toLowerCase(), name: name.value.trim(), preset: preset.value, base_url: url.value.trim(), api_key: key.value.trim(), has_key: !!p.has_key,
      models: models.value.split("\n").map((s) => s.trim()).filter(Boolean), price_in: Number(pin.value) || 0, price_out: Number(pout.value) || 0, local: local.checked, enabled: p.enabled !== false };
    const list = cfg.providers.slice();
    if (idx == null) list.push(np); else list[idx] = np;
    if (await agSaveCfg({ daily_cap_usd: cfg.daily_cap_usd, providers: list })) box.innerHTML = "";
  });
  const row = (label, input, help) => el("label", { class: "ag-field" }, el("span", {}, label), input, help ? el("span", { class: "meta" }, help) : null);
  box.appendChild(el("div", { class: "card ag-form", style: "margin:10px 0 16px" },
    el("h3", {}, idx == null ? "Add a provider" : "Edit " + p.id),
    row("Provider", preset), note,
    row("Short name", id, "Used in model names: shortname/model"), row("Display name", name), row("Address (OpenAI-compatible, usually ends in /v1)", url),
    row("API key", key),
    el("label", { class: "ag-field ag-inline" }, local, el("span", {}, "Runs on my own hardware (free, no cap)")),
    el("div", { class: "toolbar", style: "gap:8px;flex-wrap:wrap" }, el("span", {}, "Price per million tokens: in $"), pin, el("span", {}, "out $"), pout),
    row("Models", models), el("div", { class: "toolbar", style: "gap:8px;margin-top:8px" }, fetchBtn, save,
      el("button", { class: "btn-ghost btn-sm", type: "button", onclick: () => { box.innerHTML = ""; } }, "Cancel"))));
  box.scrollIntoView({ behavior: "smooth", block: "start" });
}

// ----- Agent settings: model per agent, turns, standing instructions -----
async function agSettings(body) {
  let ag, aiR;
  try { [ag, aiR] = await Promise.all([API.get("/api/agents"), API.get("/api/ai")]); }
  catch (ex) { body.appendChild(el("div", { class: "empty" }, ex.message)); return; }
  if (!ag.enabled) { body.appendChild(el("div", { class: "empty" }, "Agents are turned off (DARU_AGENTS=0).")); return; }
  const st = ag.settings;
  const all = [];
  for (const p of ((aiR.config || {}).providers || [])) if (p.enabled) for (const m of p.models || []) all.push(p.id + "/" + m);
  const dl = el("datalist", { id: "ag-models" }, ...all.map((m) => el("option", { value: m })));
  body.appendChild(dl);
  body.appendChild(el("div", { class: "notice" }, "Each agent gets a shell on this computer as your account, full admin access to Daru, and its model through Daru's gateway. They can use everything in Daru except five controls that keep you in charge: the spending cap, the AI switch, their own settings, scan permissions and user accounts. Root needs you: they ask, you decide. To cut them off completely: the AI switch on Conversations, or Admin, Users, disable the account named agents."));
  const forms = {};
  for (const a of ["hermes", "openclaw"]) {
    const s = st[a] || {};
    const en = el("input", { type: "checkbox", ...(s.enabled ? { checked: "" } : {}) });
    const model = el("input", { list: "ag-models", value: s.model || "", placeholder: all[0] || "add a model under AI models first", "aria-label": AG_NAMES[a] + " model", style: "min-width:280px" });
    const bin = el("input", { value: s.bin || "", placeholder: ag.installed[a] || "found automatically", "aria-label": AG_NAMES[a] + " program path" });
    const cmd = el("textarea", { rows: "3", spellcheck: "false", placeholder: JSON.stringify(ag.default_commands[a]), "aria-label": AG_NAMES[a] + " command" });
    cmd.value = (s.command || []).length ? JSON.stringify(s.command) : "";
    forms[a] = { en, model, bin, cmd };
    body.appendChild(el("div", { class: "card", style: "margin:14px 0" },
      el("h3", {}, AG_NAMES[a]),
      el("div", { class: "meta" }, ag.installed[a] ? "Installed: " + ag.installed[a] : "Not installed. Run:"),
      ag.installed[a] ? null : el("pre", { class: "mono setup-cmd" }, AG_INSTALL[a]),
      el("label", { class: "ag-field ag-inline" }, en, el("span", {}, "Take part in conversations")),
      el("label", { class: "ag-field" }, el("span", {}, "Model"), model),
      el("details", {}, el("summary", { class: "meta" }, "Advanced"),
        el("label", { class: "ag-field" }, el("span", {}, "Program path"), bin),
        el("label", { class: "ag-field" }, el("span", {}, "Command line (JSON list; placeholders {bin} {prompt_file} {model} {gateway} {key} {workspace} {timeout_s} {openclaw_override}). Empty uses the default."), cmd))));
  }
  const first = el("select", { "aria-label": "Who speaks first" }, el("option", { value: "hermes" }, "Hermes"), el("option", { value: "openclaw" }, "OpenClaw"));
  first.value = st.first || "hermes";
  const turns = el("input", { type: "number", min: "1", max: "200", value: String(st.max_turns || 12), style: "width:90px", "aria-label": "Turns" });
  const mins = el("input", { type: "number", min: "1", max: "240", value: String(st.turn_timeout_min || 20), style: "width:90px", "aria-label": "Minutes per turn" });
  const instr = el("textarea", { rows: "4", placeholder: "Anything they should always know or do, for example: explain things simply; never delete files without asking me.", "aria-label": "Standing instructions" });
  instr.value = st.instructions || "";
  body.appendChild(el("div", { class: "card" }, el("h3", {}, "Conversation"),
    el("div", { class: "toolbar", style: "gap:8px;flex-wrap:wrap" }, el("span", {}, "First to speak"), first, el("span", {}, "Turns before they pause"), turns, el("span", {}, "Minutes per turn"), mins),
    el("label", { class: "ag-field" }, el("span", {}, "Standing instructions"), instr)));
  const save = el("button", { class: "btn-primary" }, "Save settings");
  save.addEventListener("click", async () => {
    const out = { first: first.value, max_turns: Number(turns.value), turn_timeout_min: Number(mins.value), instructions: instr.value };
    for (const a of ["hermes", "openclaw"]) {
      const f = forms[a]; let command = [];
      if (f.cmd.value.trim()) { try { command = JSON.parse(f.cmd.value); } catch (_) { toast(AG_NAMES[a] + ": the command line is not a JSON list.", "error"); return; } }
      out[a] = { enabled: f.en.checked, model: f.model.value.trim(), bin: f.bin.value.trim(), command };
    }
    try { await API.put("/api/agents/settings", out); toast("Saved.", "info"); route(); } catch (ex) { toast(ex.message, "error"); }
  });
  body.appendChild(el("div", { class: "toolbar", style: "margin-top:14px" }, save));
}

// ===================== CONTROL CENTER =====================
// Install, start, stop, configure and connect everything Daru works with,
// and change Daru's own settings, all from this page.
const CC_STATE = { active: "sev-low", activating: "sev-medium", failed: "sev-high", inactive: "sev-info" };

async function renderControl(view) {
  view.appendChild(pageHead("Control center", "Install, run, configure and connect everything Daru uses"));
  const tabs = el("div", { class: "results-tabs", style: "margin-bottom:16px" });
  const body = el("div", {});
  const defs = [["map", "System diagram"], ["components", "Components"], ["updates", "Updates"], ["models", "Local models"], ["daru", "Daru settings"]];
  const wanted = (location.hash.split("/")[2] || "").toLowerCase();
  let active = defs.some(([t]) => t === wanted) ? wanted : "components";
  function draw() {
    body.innerHTML = "";
    if (active === "models") ccModels(body);
    else if (active === "daru") ccDaru(body);
    else if (active === "map") uiSystemMap(body);
    else if (active === "updates") ccUpdates(body);
    else ccComponents(body);
    [...tabs.children].forEach((c) => c.classList.toggle("active", c.dataset.t === active));
  }
  for (const [t, l] of defs) {
    const b = el("button", { class: "results-tab", onclick: () => { active = t; history.replaceState(null, "", "#/control/" + t); draw(); } }, l);
    b.dataset.t = t; tabs.appendChild(b);
  }
  view.appendChild(tabs); view.appendChild(body); draw();
}

function ccBytes(n) { n = Number(n) || 0; return n >= 1 << 30 ? (n / (1 << 30)).toFixed(1) + " GB" : n >= 1 << 20 ? Math.round(n / (1 << 20)) + " MB" : Math.round(n / 1024) + " KB"; }

async function ccComponents(body) {
  body.appendChild(el("div", { class: "notice" }, "Everything Daru works with, in one place. Install or update with one click, start and stop services, change their settings and read their logs. Local model servers connect to the agents' AI models list by themselves while they run."));
  const wrap = el("div", {}); body.appendChild(wrap);
  let timer = null;
  async function load() {
    if (!document.body.contains(wrap)) { clearTimeout(timer); return; }
    let r;
    try { r = await API.get("/api/control"); } catch (ex) { wrap.innerHTML = ""; wrap.appendChild(el("div", { class: "empty" }, ex.message)); return; }
    const open = new Set([...wrap.querySelectorAll("details[open]")].map((d) => d.dataset.k));
    wrap.innerHTML = "";
    let group = "", busy = false;
    for (const c of r.components) {
      if (c.group !== group) { group = c.group; wrap.appendChild(el("h3", { class: "section-title" }, group)); }
      if (c.job && c.job.running) busy = true;
      wrap.appendChild(ccCard(c, load, open));
    }
    clearTimeout(timer);
    timer = setTimeout(load, busy ? 2000 : 15000);
  }
  load();
}

// Updates: every tool's version beside the newest one, one-click updates,
// and Update all as one background job.
async function ccUpdates(body) {
  body.appendChild(el("div", { class: "notice" }, "Checks every tool Daru manages for a newer version. Update one, or update everything in one go: it runs in the background, one tool after another, and you can leave this page."));
  const head = el("div", { class: "toolbar", style: "gap:8px;flex-wrap:wrap;margin:0 0 12px" });
  const allBox = el("div", {});
  const wrap = el("div", {});
  const toolsBox = el("div", { style: "margin-top:22px" });
  body.appendChild(head); body.appendChild(allBox); body.appendChild(wrap); body.appendChild(toolsBox);
  ccTools(toolsBox);
  let timer = null, refresh = false, checkedAt = null;
  const startAll = async (onlyNewer) => {
    if (!confirm(onlyNewer ? "Update every tool that has a newer version?" : "Update every installed tool, even ones that look up to date? This can take a while.")) return;
    try { await API.post("/api/control/update-all", { only_newer: onlyNewer }); toast("Updating in the background.", "info"); setTimeout(load, 800); }
    catch (ex) { toast(ex.message, "error"); }
  };
  async function load() {
    if (!document.body.contains(wrap)) { clearTimeout(timer); return; }
    let r;
    const url = "/api/control/updates" + (refresh ? "?refresh=1" : "");
    if (refresh) { wrap.innerHTML = ""; wrap.appendChild(el("div", { class: "empty" }, "Asking for the newest versions...")); }
    try { r = await API.get(url); } catch (ex) { wrap.innerHTML = ""; wrap.appendChild(el("div", { class: "empty" }, ex.message)); return; }
    refresh = false; checkedAt = new Date();
    const ups = r.updates || [];
    const newer = ups.filter((u) => u.installed && u.available === "yes");
    const busy = ups.some((u) => u.job && u.job.running) || (r.all && r.all.running);
    head.innerHTML = "";
    head.append(
      el("button", { class: "btn-primary btn-sm", disabled: busy || !newer.length ? "" : null, onclick: () => startAll(true) }, newer.length ? `Update ${newer.length} with a newer version` : "Everything is up to date"),
      el("button", { class: "btn-ghost btn-sm", disabled: busy ? "" : null, onclick: () => startAll(false) }, "Update everything anyway"),
      el("button", { class: "btn-ghost btn-sm", onclick: () => { refresh = true; load(); } }, "Check again now"),
      el("span", { class: "meta" }, "Checked " + checkedAt.toLocaleTimeString()));
    allBox.innerHTML = "";
    const job = r.all;
    if (job) {
      const pct = Math.round((job.progress || 0) * 100);
      const bar = el("div", { class: "cc-bar" }, el("div", { class: "cc-bar-fill" }));
      bar.firstChild.style.width = (job.running ? Math.max(pct, 3) : 100) + "%";
      if (!job.running && !job.ok) bar.classList.add("cc-bad");
      const logBox = el("pre", { class: "mono cc-log", style: "display:none;max-height:320px;overflow:auto" });
      const showLog = async () => {
        logBox.style.display = logBox.style.display === "none" ? "block" : "none";
        if (logBox.style.display === "block") { try { const l = await API.get("/api/control/c/all/logs"); logBox.textContent = (l.job || "").trim().split("\n").slice(-200).join("\n") || "No log yet."; logBox.scrollTop = logBox.scrollHeight; } catch (ex) { logBox.textContent = ex.message; } }
      };
      allBox.appendChild(el("div", { class: "card cc-card", style: "margin-bottom:12px" },
        el("div", { class: "cc-head" }, el("b", {}, "Update all"), el("span", { class: "badge " + (job.running ? "sev-medium" : job.ok ? "sev-low" : "sev-high") }, job.running ? "working" : job.ok ? "finished" : "had problems"),
          el("span", { class: "meta" }, "started " + new Date(job.started).toLocaleString())),
        bar, job.message ? el("div", { class: "mono meta cc-msg" }, job.message) : null,
        el("div", { class: "toolbar", style: "gap:6px;margin-top:8px" },
          job.running ? el("button", { class: "btn-ghost btn-sm", onclick: async () => { try { await API.post("/api/control/jobs/" + encodeURIComponent(job.id) + "/cancel", {}); load(); } catch (ex) { toast(ex.message, "error"); } } }, "Stop") : null,
          el("button", { class: "btn-ghost btn-sm", onclick: showLog }, "Show the log")), logBox));
    }
    wrap.innerHTML = "";
    const rows = [];
    const d = r.daru || {};
    rows.push(el("tr", {}, el("td", {}, el("b", {}, "Daru"), el("span", { class: "meta" }, "This program")),
      el("td", { class: "mono" }, d.version || "-"), el("td", { class: "mono" }, d.latest || "-"),
      el("td", {}, d.available === "yes" ? el("span", { class: "badge sev-medium" }, "newer version") : d.available === "no" ? el("span", { class: "badge sev-low" }, "up to date") : el("span", { class: "badge sev-info" }, "unknown")),
      el("td", {}, el("span", { class: "meta" }, d.available === "yes" ? "Update Daru from its source folder: git pull, then run ./install.sh again. Daru restarts by itself." : ""))));
    for (const u of ups) {
      const running = u.job && u.job.running;
      const status = !u.installed ? el("span", { class: "badge sev-info" }, "not installed")
        : running ? el("span", { class: "badge sev-medium" }, u.job.action + "...")
        : u.available === "yes" ? el("span", { class: "badge sev-medium" }, "newer version")
        : u.available === "no" ? el("span", { class: "badge sev-low" }, "up to date")
        : el("span", { class: "badge sev-info" }, "can't tell");
      let action = null;
      if (u.installed && !running) {
        if (u.can_update) action = el("button", { class: (u.available === "yes" ? "btn-primary" : "btn-ghost") + " btn-sm", disabled: busy ? "" : null, onclick: async () => {
          try { await API.post("/api/control/c/" + u.id + "/update", {}); toast(u.name + ": updating.", "info"); setTimeout(load, 800); } catch (ex) { toast(ex.message, "error"); }
        } }, "Update");
        else if (u.root_cmd) action = el("div", {}, el("span", { class: "meta" }, "Needs administrator rights. Run:"), el("pre", { class: "mono setup-cmd" }, u.root_cmd));
      }
      const msg = running && u.job.message ? el("span", { class: "mono meta" }, u.job.message) : !running && u.job && !u.job.ok ? el("span", { class: "meta", style: "color:var(--sev-high, #e5484d)" }, "Last update failed: " + (u.job.message || "")) : null;
      rows.push(el("tr", {}, el("td", {}, el("b", {}, u.name), el("span", { class: "meta" }, u.group)),
        el("td", { class: "mono" }, u.version || "-"), el("td", { class: "mono" }, u.latest || "-"), el("td", {}, status),
        el("td", {}, action, msg, u.note ? el("span", { class: "meta" }, u.note) : null)));
    }
    wrap.appendChild(el("div", { class: "card table-wrap" }, el("table", { class: "cc-up-table" },
      el("thead", {}, el("tr", {}, ...["Tool", "Installed", "Newest", "Status", ""].map((h) => el("th", {}, h)))), el("tbody", {}, ...rows))));
    wrap.appendChild(el("p", { class: "meta" }, "The newest versions come from each project's official releases (GitHub, npm, PyPI, nodejs.org) and are checked once an hour. Updating keeps your settings, models and data."));
    clearTimeout(timer);
    timer = setTimeout(load, busy ? 2500 : 60000);
  }
  load();
}

// Tools: every scanner, Wi-Fi tool, container and data set Daru uses, each
// with its version, how it was installed, the newest version and an update.
const CC_SOURCE = { package: "system package", go: "Go", pipx: "pipx", git: "git", release: "release download", manual: "installed by hand", container: "container", data: "Daru data" };
async function ccTools(box) {
  let filter = sessionStorage.getItem("daru.cc.tools.filter") || "installed", q = "", refresh = false, timer = null, data = null;
  const head = el("div", {});
  const list = el("div", {});
  box.append(el("h3", { class: "section-title" }, "Tools"), head, list);
  const post = async (body, what) => {
    try { await API.post("/api/control/tools/update", body); toast(what + ": running in the background.", "info"); setTimeout(load, 800); }
    catch (ex) { toast(ex.message, "error"); }
  };
  function draw() {
    if (!data) return;
    const tools = data.tools || [];
    const job = data.job;
    const busy = job && job.running;
    const installed = tools.filter((t) => t.installed);
    const newer = installed.filter((t) => t.available === "yes" && t.can_update);
    const missing = tools.filter((t) => !t.installed && t.kind === "scanner");
    head.innerHTML = "";
    if (!data.gate.allowed) head.appendChild(el("div", { class: "notice" }, data.gate.why + " Package, Go, pipx and git updates of scanners wait for that; Daru's own data can always be refreshed."));
    const search = el("input", { type: "search", placeholder: "Find a tool", "aria-label": "Find a tool", value: q });
    search.addEventListener("input", () => { q = search.value.trim().toLowerCase(); drawList(); });
    const chips = [["installed", `Installed (${installed.length})`], ["newer", `Newer version (${installed.filter((t) => t.available === "yes").length})`], ["missing", `Not installed (${tools.filter((t) => !t.installed).length})`], ["all", `All (${tools.length})`]];
    head.appendChild(el("div", { class: "toolbar", style: "gap:8px;flex-wrap:wrap;margin:0 0 10px" },
      el("button", { class: "btn-primary btn-sm", disabled: busy || !newer.length ? "" : null, onclick: () => { if (confirm(`Update ${newer.length} tools to their newest version?`)) post({ all_newer: true }, "Updating tools"); } }, newer.length ? `Update ${newer.length} tools with a newer version` : "No tool updates waiting"),
      data.gate.allowed && missing.length ? el("button", { class: "btn-ghost btn-sm", disabled: busy ? "" : null, onclick: () => { if (confirm(`Install the ${missing.length} missing scanners? Use them only on systems you own or may test.`)) post({ install_missing: true }, "Installing scanners"); } }, `Install ${missing.length} missing scanners`) : null,
      el("button", { class: "btn-ghost btn-sm", onclick: () => { refresh = true; load(); } }, "Check tools again"),
      search));
    head.appendChild(el("div", { class: "wv-chips", style: "margin-bottom:10px" }, ...chips.map(([id, label]) =>
      el("button", { type: "button", class: "wv-chip" + (filter === id ? " on" : ""), onclick: () => { filter = id; sessionStorage.setItem("daru.cc.tools.filter", id); draw(); } }, label))));
    if (job) {
      const pct = Math.round((job.progress || 0) * 100);
      const bar = el("div", { class: "cc-bar" }, el("div", { class: "cc-bar-fill" }));
      bar.firstChild.style.width = (job.running ? Math.max(pct, 3) : 100) + "%";
      if (!job.running && !job.ok) bar.classList.add("cc-bad");
      const logBox = el("pre", { class: "mono cc-log", style: "display:none;max-height:320px;overflow:auto" });
      head.appendChild(el("div", { class: "card cc-card", style: "margin-bottom:12px" },
        el("div", { class: "cc-head" }, el("b", {}, "Tool updates"), el("span", { class: "badge " + (job.running ? "sev-medium" : job.ok ? "sev-low" : "sev-high") }, job.running ? "working" : job.ok ? "finished" : "had problems"), el("span", { class: "meta" }, "started " + new Date(job.started).toLocaleString())),
        bar, job.message ? el("div", { class: "mono meta cc-msg" }, job.message) : null,
        el("div", { class: "toolbar", style: "gap:6px;margin-top:8px" },
          job.running ? el("button", { class: "btn-ghost btn-sm", onclick: async () => { try { await API.post("/api/control/jobs/" + encodeURIComponent(job.id) + "/cancel", {}); load(); } catch (ex) { toast(ex.message, "error"); } } }, "Stop") : null,
          el("button", { class: "btn-ghost btn-sm", onclick: async () => {
            logBox.style.display = logBox.style.display === "none" ? "block" : "none";
            if (logBox.style.display === "block") { try { const l = await API.get("/api/control/c/tools/logs"); logBox.textContent = (l.job || "").trim().split("\n").slice(-300).join("\n") || "No log yet."; logBox.scrollTop = logBox.scrollHeight; } catch (ex) { logBox.textContent = ex.message; } }
          } }, "Show the log")), logBox));
    }
    drawList();
  }
  function drawList() {
    list.innerHTML = "";
    const busy = data.job && data.job.running;
    const shown = (data.tools || []).filter((t) => (filter === "all" || (filter === "installed" && t.installed) || (filter === "missing" && !t.installed) || (filter === "newer" && t.installed && t.available === "yes"))
      && (!q || `${t.name} ${t.binary || ""} ${t.package || ""} ${t.group}`.toLowerCase().includes(q)));
    if (!shown.length) { list.appendChild(el("div", { class: "empty" }, "No tools match.")); return; }
    const groups = new Map();
    for (const t of shown) { if (!groups.has(t.group)) groups.set(t.group, []); groups.get(t.group).push(t); }
    for (const [g, ts] of groups) {
      const rows = ts.map((t) => {
        const status = !t.installed ? el("span", { class: "badge sev-info" }, "not installed")
          : t.available === "yes" ? el("span", { class: "badge sev-medium" }, "newer version")
          : t.available === "no" ? el("span", { class: "badge sev-low" }, "up to date")
          : el("span", { class: "badge sev-info" }, t.kind === "data" ? "fresh data" : "can't tell");
        const action = !t.installed ? (t.kind === "wifi" ? el("span", { class: "meta" }, "Install it on the Wi-Fi analysis page") : t.kind === "scanner" ? el("span", { class: "meta" }, "Installed with the missing scanners") : null)
          : t.can_update ? el("button", { class: (t.available === "yes" ? "btn-primary" : "btn-ghost") + " btn-sm", disabled: busy ? "" : null, onclick: () => post({ ids: [t.id] }, t.name) }, t.kind === "data" ? "Refresh" : t.kind === "container" ? "Pull and restart" : "Update")
          : null;
        return el("tr", {},
          el("td", {}, el("b", {}, t.name), t.binary && t.binary !== t.name ? el("span", { class: "meta mono" }, t.binary) : null),
          el("td", { class: "mono" }, t.version || "-"),
          el("td", { class: "mono" }, t.latest || "-"),
          el("td", {}, el("span", { class: "meta" }, CC_SOURCE[t.source] || (t.installed ? "-" : "")), t.package && t.source !== "data" ? el("span", { class: "meta mono" }, t.package) : null),
          el("td", {}, status),
          el("td", {}, action, t.why && t.installed && t.why.length < 110 ? el("span", { class: "meta" }, t.why) : null, t.note ? el("span", { class: "meta" }, t.note) : null));
      });
      list.appendChild(el("details", { class: "cc-more", open: "" }, el("summary", {}, `${g} (${ts.length})`),
        el("div", { class: "table-wrap" }, el("table", { class: "cc-up-table" },
          el("thead", {}, el("tr", {}, ...["Tool", "Installed", "Newest", "From", "Status", ""].map((h) => el("th", {}, h)))), el("tbody", {}, ...rows)))));
    }
  }
  async function load() {
    if (!document.body.contains(list)) { clearTimeout(timer); return; }
    if (!data || refresh) { list.innerHTML = ""; list.appendChild(el("div", { class: "empty" }, "Looking at every tool (the first check asks the package manager and can take a minute)...")); }
    try { data = await API.get("/api/control/tools" + (refresh ? "?refresh=1" : "")); }
    catch (ex) { list.innerHTML = ""; list.appendChild(el("div", { class: "empty" }, ex.message)); return; }
    refresh = false;
    draw();
    clearTimeout(timer);
    timer = setTimeout(load, data.job && data.job.running ? 3000 : 120000);
  }
  load();
}

function ccCard(c, reload, open) {
  const act = async (a, confirmText) => {
    if (confirmText && !confirm(confirmText)) return;
    try { await API.post("/api/control/c/" + c.id + "/" + a, {}); toast(c.name + ": " + a + " started.", "info"); setTimeout(reload, 600); }
    catch (ex) { toast(ex.message, "error"); }
  };
  const btn = (label, a, cls, conf) => el("button", { class: (cls || "btn-ghost") + " btn-sm", onclick: () => act(a, conf) }, label);
  const state = c.root_cmd ? (c.installed ? (c.active ? c.active : "installed") : "not installed")
    : !c.installed ? "not installed" : c.unit ? (c.active || "inactive") : "installed";
  const badge = el("span", { class: "badge " + (CC_STATE[state] || (state === "installed" ? "sev-low" : "sev-info")) }, state);
  const actions = [];
  const job = c.job;
  const running = job && job.running;
  if (c.root_cmd) {
    if (!c.installed) actions.push(el("pre", { class: "mono setup-cmd" }, c.root_cmd));
  } else if (!running) {
    if (!c.installed) actions.push(btn("Install", "install", "btn-primary"));
    else {
      if (c.unit) {
        if (c.active === "active" || c.active === "activating") actions.push(btn("Stop", "stop"), btn("Restart", "restart"));
        else actions.push(btn("Start", "start", "btn-primary"));
        actions.push(c.enabled === "enabled" ? btn("Don't start with the computer", "disable") : btn("Start with the computer", "enable"));
      }
      actions.push(btn("Update", "update"), btn("Uninstall", "uninstall", "btn-ghost", "Uninstall " + c.name + "? Downloaded models and data are kept."));
    }
  } else {
    actions.push(el("button", { class: "btn-ghost btn-sm", onclick: async () => { try { await API.post("/api/control/jobs/" + encodeURIComponent(job.id) + "/cancel", {}); reload(); } catch (ex) { toast(ex.message, "error"); } } }, "Cancel"));
  }
  const card = el("div", { class: "card cc-card" },
    el("div", { class: "cc-head" }, el("b", {}, c.name), badge, c.version ? el("span", { class: "meta" }, "v" + c.version) : null,
      c.endpoint && c.active === "active" ? el("span", { class: "mono meta" }, c.endpoint) : null),
    el("div", { class: "meta" }, c.about),
    el("div", { class: "toolbar", style: "gap:6px;flex-wrap:wrap;margin:8px 0 0" }, ...actions));
  if (job) {
    const pct = Math.round((job.progress || 0) * 100);
    const bar = el("div", { class: "cc-bar" }, el("div", { class: "cc-bar-fill" }));
    bar.firstChild.style.width = (running ? Math.max(pct, 3) : 100) + "%";
    if (!running && !job.ok) bar.classList.add("cc-bad");
    card.appendChild(el("div", { class: "cc-job" }, el("div", { class: "meta" }, (running ? "Working: " : job.ok ? "Last job finished: " : "Last job failed: ") + job.action + (running && pct ? " (" + pct + "%)" : "")),
      bar, job.message ? el("div", { class: "mono meta cc-msg" }, job.message) : null));
  }
  if (c.settings && c.settings.length && c.installed) card.appendChild(ccDetails("Settings", c.id + "-s", open, (box) => ccSettingsForm(box, c, reload)));
  if (c.installed || job) card.appendChild(ccDetails("Logs", c.id + "-l", open, (box) => ccLogs(box, c)));
  return card;
}

function ccDetails(title, key, open, fill) {
  const d = el("details", { class: "cc-more" }, el("summary", {}, title));
  d.dataset.k = key;
  const box = el("div", {}); d.appendChild(box);
  let filled = false;
  const go = () => { if (d.open && !filled) { filled = true; fill(box); } };
  d.addEventListener("toggle", go);
  if (open.has(key)) { d.open = true; go(); }
  return d;
}

async function ccSettingsForm(box, c, reload) {
  let r;
  try { r = await API.get("/api/control/c/" + c.id + "/settings"); } catch (ex) { box.appendChild(el("div", { class: "empty" }, ex.message)); return; }
  const inputs = {};
  for (const s of r.settings) inputs[s.key] = ccField(box, s, r.values[s.key]);
  const save = el("button", { class: "btn-primary btn-sm" }, "Save");
  save.addEventListener("click", async () => {
    const out = {};
    for (const [k, inp] of Object.entries(inputs)) out[k] = inp.type === "checkbox" ? (inp.checked ? "1" : "0") : inp.value;
    try { const x = await API.put("/api/control/c/" + c.id + "/settings", out); toast(x.restarted ? "Saved and restarted." : "Saved. It applies the next time it starts.", "info"); reload(); }
    catch (ex) { toast(ex.message, "error"); }
  });
  box.appendChild(el("div", { class: "toolbar", style: "margin-top:8px" }, save));
}

function ccField(box, s, value) {
  let inp;
  if (s.type === "bool") inp = el("input", { type: "checkbox", ...((value || s.default) === "1" ? { checked: "" } : {}) });
  else if (s.type === "select") { inp = el("select", {}, el("option", { value: "" }, "(default)"), ...s.options.map((o) => el("option", { value: o }, o))); inp.value = value || ""; }
  else {
    inp = el("input", { type: s.type === "secret" ? "password" : s.type === "number" ? "text" : "text", placeholder: s.type === "secret" ? (value ? "Stored. Leave empty to keep, - to remove" : "") : (s.default || ""), autocomplete: "off" });
    if (s.type !== "secret") inp.value = value || "";
  }
  inp.setAttribute("aria-label", s.label);
  box.appendChild(el("label", { class: "ag-field" + (s.type === "bool" ? " ag-inline" : "") }, s.type === "bool" ? inp : null, el("span", {}, s.label), s.type === "bool" ? null : inp, s.help ? el("span", { class: "meta" }, s.help) : null));
  return inp;
}

async function ccLogs(box, c) {
  const pre = el("pre", { class: "mono cc-log" }, "Loading...");
  const refresh = el("button", { class: "btn-ghost btn-sm" }, "Refresh");
  box.appendChild(el("div", { class: "toolbar", style: "margin:6px 0" }, refresh)); box.appendChild(pre);
  const load = async () => {
    try { const l = await API.get("/api/control/c/" + c.id + "/logs"); pre.textContent = [l.job ? "--- last job ---\n" + l.job.trim().split("\n").slice(-120).join("\n") : "", l.service ? "--- service ---\n" + l.service : ""].filter(Boolean).join("\n\n") || "No logs yet."; pre.scrollTop = pre.scrollHeight; }
    catch (ex) { pre.textContent = ex.message; }
  };
  refresh.addEventListener("click", load); load();
}

// ----- Local models -----
async function ccModels(body) {
  body.appendChild(el("div", { class: "notice" }, "Download models for the servers on this computer. While a server runs, its models appear under Agents, AI models, ready to pick for Hermes and OpenClaw. Small models (1 to 8 billion parameters) suit a laptop; bigger ones need a strong GPU."));
  const conn = el("button", { class: "btn-ghost btn-sm" }, "Connect to the agents now");
  conn.addEventListener("click", async () => { try { const r = await API.post("/api/control/connect", {}); toast((r.connected || []).length ? "Updated: " + r.connected.join(", ") : "Already up to date.", "info"); } catch (ex) { toast(ex.message, "error"); } });
  body.appendChild(el("div", { class: "toolbar", style: "margin:10px 0" }, conn));
  let comps = [];
  try { comps = (await API.get("/api/control")).components; } catch (ex) { body.appendChild(el("div", { class: "empty" }, ex.message)); return; }
  await ccHardware(body, comps.find((x) => x.id === "ollama"));
  for (const c of comps.filter((x) => x.models)) body.appendChild(ccModelCard(c));
}

function ccModelCard(c) {
  const card = el("div", { class: "card cc-card" });
  const list = el("div", {});
  const head = el("div", { class: "cc-head" }, el("b", {}, c.name), el("span", { class: "badge " + (CC_STATE[c.active] || "sev-info") }, c.installed ? (c.active || "installed") : "not installed"));
  card.appendChild(head);
  if (!c.installed) { card.appendChild(el("div", { class: "meta" }, "Install it on the Components tab first.")); return card; }
  if (c.unit && c.active !== "active") {
    const st = el("button", { class: "btn-primary btn-sm" }, "Start " + c.name);
    st.addEventListener("click", async () => { try { await API.post("/api/control/c/" + c.id + "/start", {}); toast("Starting.", "info"); setTimeout(loadList, 2500); } catch (ex) { toast(ex.message, "error"); } });
    card.appendChild(el("div", { class: "toolbar", style: "margin:6px 0" }, st, el("span", { class: "meta" }, c.id === "llamacpp" ? "You can download files while it is stopped." : "")));
  }
  const status = el("div", { class: "meta cc-msg" });
  const add = el("div", { class: "toolbar", style: "gap:6px;flex-wrap:wrap;margin:8px 0" });
  if (c.id === "ollama") {
    const name = el("input", { placeholder: "e.g. qwen3:4b, llama3.2:3b, gemma3:4b", "aria-label": "Ollama model name", style: "min-width:260px" });
    const pull = el("button", { class: "btn-primary btn-sm" }, "Download");
    pull.addEventListener("click", () => ccPull(c, { name: name.value }, status, loadList));
    add.append(name, pull, el("a", { href: "https://ollama.com/library", target: "_blank", rel: "noopener noreferrer", class: "meta" }, "Browse models"));
  } else if (c.id === "llamacpp") {
    const repo = el("input", { placeholder: "Hugging Face repository, e.g. Qwen/Qwen3-4B-GGUF", "aria-label": "Hugging Face repository", style: "min-width:300px" });
    const files = el("select", { "aria-label": "File" }, el("option", { value: "" }, "List the files first"));
    const look = el("button", { class: "btn-ghost btn-sm" }, "List files");
    const dl = el("button", { class: "btn-primary btn-sm" }, "Download");
    look.addEventListener("click", async () => {
      look.disabled = true;
      try { const r = await API.get("/api/control/hf-files?repo=" + encodeURIComponent(repo.value.trim())); files.innerHTML = "";
        if (!r.files.length) files.appendChild(el("option", { value: "" }, "No GGUF files in that repository"));
        r.files.forEach((f) => files.appendChild(el("option", { value: f.name }, f.name + " (" + ccBytes(f.size) + ")")));
        const q4 = r.files.find((f) => /q4_k_m/i.test(f.name)); if (q4) files.value = q4.name;
      } catch (ex) { toast(ex.message, "error"); }
      look.disabled = false;
    });
    dl.addEventListener("click", () => { if (!files.value) { toast("Pick a file.", "error"); return; } ccPull(c, { name: repo.value.trim(), file: files.value }, status, loadList); });
    add.append(repo, look, files, dl, el("span", { class: "meta" }, "Q4_K_M files are a good balance of size and quality."));
  } else if (c.id === "vllm") {
    add.append(el("span", { class: "meta" }, "vLLM serves one model, set by name under Components, vLLM, Settings. It downloads on start."));
  }
  card.append(add, status, list);
  async function loadList() {
    list.innerHTML = "";
    try {
      const r = await API.get("/api/control/c/" + c.id + "/models");
      if (!r.models.length) { list.appendChild(el("div", { class: "meta" }, "No models yet.")); return; }
      list.appendChild(ovTable(["Model", "Size", "Details", "Use as", ""], r.models.map((m) => {
        const del = el("button", { class: "btn-ghost btn-sm" }, "Delete");
        del.addEventListener("click", async () => { if (!confirm("Delete " + m.name + "?")) return; try { await API.del("/api/control/c/" + c.id + "/models?name=" + encodeURIComponent(c.id === "llamacpp" ? m.detail : m.name)); loadList(); } catch (ex) { toast(ex.message, "error"); } });
        const tryIt = el("a", { class: "btn-ghost btn-sm", href: "#/agents/chat?m=" + encodeURIComponent(c.id + "/" + m.name) }, "Try");
        return { cells: [el("span", { class: "mono" }, m.name), ccBytes(m.size), m.detail || "", el("span", { class: "mono meta" }, c.id + "/" + m.name), el("div", { class: "toolbar", style: "gap:6px" }, tryIt, del)] };
      })));
    } catch (ex) { list.appendChild(el("div", { class: "meta" }, ex.message)); }
  }
  loadList();
  return card;
}

async function ccPull(c, req, status, done) {
  let j;
  try { j = await API.post("/api/control/c/" + c.id + "/models", req); } catch (ex) { toast(ex.message, "error"); return; }
  status.textContent = "Starting download...";
  const tick = async () => {
    if (!document.body.contains(status)) return;
    try {
      const r = await API.get("/api/control");
      const job = (r.jobs || []).find((x) => x.id === j.id);
      if (!job) return;
      status.textContent = (job.running ? "Downloading: " : job.ok ? "Done: " : "Failed: ") + (job.message || "");
      if (job.running) setTimeout(tick, 1500); else { if (job.ok) toast("Model ready.", "info"); done(); }
    } catch (_) { setTimeout(tick, 3000); }
  };
  tick();
}

// ----- Daru settings -----
async function ccDaru(body) {
  body.appendChild(el("div", { class: "notice" }, "Daru's own settings (the daru.env file). Saving keeps a copy of the previous file as daru.env.previous. Most changes need a restart, which takes a few seconds; the page reconnects by itself."));
  let r;
  try { r = await API.get("/api/control/daru-settings"); } catch (ex) { body.appendChild(el("div", { class: "empty" }, ex.message)); return; }
  const inputs = {};
  let group = "", box = null;
  for (const s of r.settings) {
    if (s.group !== group) { group = s.group; box = el("div", { class: "card", style: "margin:12px 0" }, el("h3", {}, group)); body.appendChild(box); }
    const v = r.values[s.key];
    if (s.type === "bool") s.default = s.default || "1";
    inputs[s.key] = { inp: ccField(box, s, s.type === "bool" ? (v === "" ? s.default : v) : v), s, orig: v };
  }
  const save = el("button", { class: "btn-primary" }, "Save");
  const restart = el("button", { class: "btn-ghost" }, "Restart Daru");
  save.addEventListener("click", async () => {
    const out = {};
    for (const [k, { inp, s, orig }] of Object.entries(inputs)) {
      const v = inp.type === "checkbox" ? (inp.checked ? "1" : "0") : inp.value;
      if (s.type === "secret") { if (v) out[k] = v; continue; }
      if (s.type === "bool" && orig === "" && v === s.default) continue;
      if (v !== (orig || "")) out[k] = v;
    }
    if (!Object.keys(out).length) { toast("Nothing changed.", "info"); return; }
    try { await API.put("/api/control/daru-settings", out); toast("Saved. Restart Daru to apply.", "info"); } catch (ex) { toast(ex.message, "error"); }
  });
  restart.addEventListener("click", async () => {
    if (!confirm("Restart Daru now? Running scans and agent conversations stop.")) return;
    try { await API.post("/api/control/restart-daru", {}); } catch (_) {}
    toast("Restarting...", "info");
    let tries = 0;
    const wait = async () => { tries++; try { await API.get("/api/me"); location.reload(); } catch (_) { if (tries < 60) setTimeout(wait, 1500); } };
    setTimeout(wait, 3000);
  });
  body.appendChild(el("div", { class: "toolbar", style: "gap:8px;margin-top:10px" }, save, restart));
}

// ----- This computer: hardware, advice and models that fit -----
async function ccHardware(body, ollama) {
  const card = el("div", { class: "card cc-card" }, el("div", { class: "cc-head" }, el("b", {}, "This computer")), el("div", { class: "meta" }, "Checking..."));
  body.appendChild(card);
  let h;
  try { h = await API.get("/api/control/hardware"); } catch (ex) { card.lastChild.textContent = ex.message; return; }
  card.lastChild.remove();
  if (typeof uiRing === "function" && h.ram_mb) {
    card.appendChild(el("div", { class: "ui-rings" },
      uiRing(((h.ram_mb - h.ram_free_mb) / h.ram_mb) * 100, "Memory in use", (h.ram_free_mb / 1024).toFixed(1) + " GB free of " + Math.round(h.ram_mb / 1024) + " GB"),
      uiRing(Math.min(100, (h.cores / 16) * 100), h.cores + " threads", "processor", "good")));
  }
  const gpu = (h.gpus || []).map((g) => g.name + (g.ready ? " (used for models" + (g.vram_mb ? ", " + Math.round(g.vram_mb / 1024) + " GB" : "") + ")" : g.driver ? " (" + g.driver + ", not used for models)" : "")).join("; ") || "none found";
  const row = (k, v) => el("div", { class: "cc-hw" }, el("span", { class: "meta" }, k), el("span", {}, v));
  card.append(row("Processor", (h.cpu || "unknown") + ", " + h.cores + " threads"),
    row("Memory", Math.round(h.ram_mb / 1024) + " GB, " + (h.ram_free_mb / 1024).toFixed(1) + " GB free now"),
    row("Disk free", h.disk_free_gb.toFixed(1) + " GB"),
    row("Graphics", gpu));
  for (const a of h.advice || []) {
    card.appendChild(el("div", { class: "notice cc-advice" }, a));
    if (h.driver_cmd && a.includes("command below")) card.appendChild(el("pre", { class: "mono setup-cmd" }, h.driver_cmd));
  }
  if (!(h.suggestions || []).length) return;
  card.appendChild(el("h4", { class: "section-title" }, "Models that fit"));
  const pull = (name, btn) => {
    if (!ollama || !ollama.installed) { toast("Install Ollama on the Components tab first.", "error"); return; }
    btn.disabled = true;
    const st = el("div", { class: "meta cc-msg" }); btn.parentNode.appendChild(st);
    ccPull(ollama, { name }, st, () => { btn.textContent = "Downloaded"; });
  };
  card.appendChild(ovTable(["Model", "Size", "Runs on", "For the agents", "", ""], h.suggestions.map((s) => {
    const b = el("button", { class: "btn-ghost btn-sm" }, "Download");
    b.addEventListener("click", () => pull(s.name, b));
    return { cells: [el("span", { class: "mono" }, s.name), "about " + s.size_gb + " GB", s.fits === "gpu" ? "graphics card" : "processor",
      el("span", { class: "badge " + (s.tools ? "sev-low" : "sev-info") }, s.tools ? "yes" : "chat only"), el("span", { class: "meta" }, s.note), el("div", {}, b)] };
  })));
}

// ----- Try models: chat with any connected model -----
async function agChat(body) {
  body.appendChild(el("div", { class: "notice" }, "Talk to any connected model directly, to see how good and how fast it is before giving it to the agents. Requests go through Daru's gateway, so they count toward the daily spending cap and show in the usage table as playground."));
  let cfg;
  try { cfg = (await API.get("/api/ai")).config; } catch (ex) { body.appendChild(el("div", { class: "empty" }, ex.message)); return; }
  const models = [];
  for (const p of cfg.providers || []) if (p.enabled) for (const m of p.models || []) models.push(p.id + "/" + m);
  if (!models.length) { body.appendChild(el("div", { class: "empty" }, "No models yet. Add a provider under AI models, or download a local model in Control center.")); return; }
  const q = new URLSearchParams((location.hash.split("?")[1] || ""));
  const pick = el("select", { "aria-label": "Model" }, ...models.map((m) => el("option", { value: m }, m)));
  if (q.get("m") && models.includes(q.get("m"))) pick.value = q.get("m");
  const sys = el("input", { placeholder: "Optional instructions for the model (system prompt)", "aria-label": "System prompt", style: "flex:1;min-width:240px" });
  const temp = el("input", { type: "text", value: "0.7", "aria-label": "Temperature", style: "width:60px" });
  const clear = el("button", { class: "btn-ghost btn-sm" }, "New chat");
  body.appendChild(el("div", { class: "toolbar", style: "gap:8px;flex-wrap:wrap;margin:10px 0" }, pick, el("span", { class: "meta" }, "Temperature"), temp, sys, clear));
  const log = el("div", { class: "card ag-chat" });
  const stats = el("div", { class: "meta", style: "margin:6px 0" });
  const input = el("textarea", { rows: "3", placeholder: "Write a message. Enter sends, Shift+Enter adds a line.", "aria-label": "Message", style: "width:100%" });
  const send = el("button", { class: "btn-primary" }, "Send");
  const stop = el("button", { class: "btn-ghost", disabled: "" }, "Stop");
  body.append(log, stats, input, el("div", { class: "toolbar", style: "gap:8px;margin-top:6px" }, send, stop));
  let history = [], ctl = null;
  const bubble = (who, text) => { const b = el("div", { class: "ag-bubble ag-" + who }, el("div", { class: "meta" }, who === "you" ? "You" : pick.value), el("div", { class: "ag-text" }, text)); log.appendChild(b); log.scrollTop = log.scrollHeight; return b.lastChild; };
  const empty = () => { log.innerHTML = ""; log.appendChild(el("div", { class: "meta" }, "No messages yet.")); };
  empty();
  clear.addEventListener("click", () => { history = []; empty(); stats.textContent = ""; });
  input.addEventListener("keydown", (e) => { if (e.key === "Enter" && !e.shiftKey) { e.preventDefault(); go(); } });
  send.addEventListener("click", go);
  stop.addEventListener("click", () => ctl && ctl.abort());
  async function go() {
    const text = input.value.trim();
    if (!text || ctl) return;
    if (!history.length) log.innerHTML = "";
    input.value = "";
    history.push({ role: "user", content: text });
    bubble("you", text);
    const out = bubble("model", "");
    const think = el("details", { class: "ag-think" }, el("summary", {}, "Reasoning"), el("div", { class: "ag-text" }));
    let answer = "", reasoning = "", usage = null, first = 0;
    const t0 = performance.now();
    ctl = new AbortController(); send.disabled = true; stop.disabled = false;
    stats.textContent = "Waiting for the model... (local models on the processor can take a minute to start)";
    const msgs = (sys.value.trim() ? [{ role: "system", content: sys.value.trim() }] : []).concat(history);
    const t = parseFloat(temp.value);
    try {
      const headers = { "Content-Type": "application/json" };
      const tok = csrfToken(); if (tok) headers["X-Daru-CSRF"] = tok;
      const res = await fetch("/api/ai/chat", { method: "POST", headers, credentials: "same-origin", signal: ctl.signal, body: JSON.stringify({ model: pick.value, messages: msgs, ...(isFinite(t) ? { temperature: t } : {}) }) });
      if (!res.ok) { let m = res.statusText; try { const j = await res.json(); m = (j.error && (j.error.message || j.error)) || m; } catch (_) {} throw new Error(m); }
      const rd = res.body.getReader(), dec = new TextDecoder();
      let buf = "";
      for (;;) {
        const { value, done } = await rd.read();
        if (done) break;
        buf += dec.decode(value, { stream: true });
        let i;
        while ((i = buf.indexOf("\n")) >= 0) {
          const line = buf.slice(0, i).trim(); buf = buf.slice(i + 1);
          if (!line.startsWith("data:")) continue;
          const d = line.slice(5).trim();
          if (d === "[DONE]") continue;
          let j; try { j = JSON.parse(d); } catch (_) { continue; }
          if (j.usage) usage = j.usage;
          const delta = (j.choices && j.choices[0] && j.choices[0].delta) || {};
          const r = delta.reasoning_content || delta.reasoning || "";
          if (r) { if (!reasoning) out.parentNode.insertBefore(think, out); reasoning += r; think.lastChild.textContent = reasoning; }
          if (delta.content) { if (!first) first = performance.now(); answer += delta.content; }
          if (r || delta.content) {
            if (!first) first = performance.now();
            const shown = answer.replace(/<think>[\s\S]*?(<\/think>|$)/g, "").trimStart();
            out.textContent = shown; log.scrollTop = log.scrollHeight;
            stats.textContent = "Writing... " + ((performance.now() - t0) / 1000).toFixed(1) + " s";
          }
        }
      }
      history.push({ role: "assistant", content: answer });
      const total = (performance.now() - t0) / 1000, gen = first ? (performance.now() - first) / 1000 : 0;
      const outTok = usage && usage.completion_tokens;
      stats.textContent = "First words after " + (first ? ((first - t0) / 1000).toFixed(1) : "-") + " s, total " + total.toFixed(1) + " s" +
        (outTok ? ", " + outTok + " tokens out" + (gen > 0.2 ? ", " + (outTok / gen).toFixed(1) + " tokens per second" : "") : "") +
        (usage && usage.prompt_tokens ? ", " + usage.prompt_tokens + " tokens in" : "");
      if (!answer.trim() && !reasoning) out.textContent = "(empty reply)";
    } catch (ex) {
      history.pop();
      out.textContent = ex.name === "AbortError" ? "(stopped)" : "Error: " + ex.message;
      stats.textContent = "";
    }
    ctl = null; send.disabled = false; stop.disabled = true; input.focus();
  }
}

// ===================== WHO VISITS WHAT =====================
// Per home and per device, the websites and services it reaches, from Daru's
// network DNS server and the network monitor. Devices are told apart by
// hardware address, so homes never mix.
const WHO = { range: "24h", home: null, open: null, timers: [] };
const whoCat = (c) => "cat-" + String(c || "other").toLowerCase().replace(/[^a-z]+/g, "-");
function whoChip(s) {
  return el("span", { class: "who-chip " + whoCat(s.category), title: s.category + ": " + fmtNum(s.count) + " lookups, " + s.sites + " site names" }, s.name, el("b", {}, fmtNum(s.count)));
}
function whoStop() { WHO.timers.forEach(clearTimeout); WHO.timers = []; }
const whoQ = (extra) => "home=" + encodeURIComponent(WHO.home || "all") + "&range=" + WHO.range + (extra || "");

async function whoRestart(msg) {
  try { await API.post("/api/control/restart-daru", {}); } catch (_) {}
  toast(msg || "Restarting Daru...", "info");
  let tries = 0;
  const wait = async () => { tries++; try { await API.get("/api/me"); location.reload(); } catch (_) { if (tries < 60) setTimeout(wait, 1500); } };
  setTimeout(wait, 3000);
}

function liveWho(view) {
  whoStop();
  const sec = el("section", { class: "live-section" });
  const range = el("select", { "aria-label": "Time range" }, ...[["15m", "Last 15 minutes"], ["1h", "Last hour"], ["24h", "Last 24 hours"], ["7d", "Last 7 days"], ["30d", "Last 30 days"]].map(([v, l]) => el("option", { value: v }, l)));
  range.value = WHO.range;
  const homeSel = el("select", { "aria-label": "Home" });
  const rename = el("button", { class: "btn-ghost btn-sm" }, "Rename home");
  const meta = el("span", { class: "meta" }, "");
  sec.appendChild(el("div", { class: "live-head" }, el("h3", {}, "Who visits what"), meta, el("span", { style: "flex:1" }), homeSel, rename, range));
  const here = el("div", {}), setup = el("div", {}), top = el("div", { class: "who-top" }), table = el("div", {}), detail = el("div", {}), feedWrap = el("div", {});
  const vis = el("div", { class: "who-vis" });
  let visSig = "";
  sec.append(here, setup, top, vis, table, detail, feedWrap);
  view.appendChild(sec);
  let homes = null, status = null;

  range.addEventListener("change", () => { WHO.range = range.value; load(); if (WHO.open) whoDetail(detail, WHO.open); });
  homeSel.addEventListener("change", () => { WHO.home = homeSel.value; WHO.open = null; detail.innerHTML = ""; drawHere(); load(); whoFeed(feedWrap, sec); });
  rename.addEventListener("click", async () => {
    const h = (homes.homes || []).find((x) => x.id === WHO.home);
    if (!h) { toast("Pick one home first.", "error"); return; }
    const name = prompt("Name for this home", h.name);
    if (name == null) return;
    try { await API.put("/api/traffic/homes/" + encodeURIComponent(h.id), { name }); await loadHomes(); load(); } catch (ex) { toast(ex.message, "error"); }
  });

  async function loadHomes() {
    try { homes = await API.get("/api/traffic/homes"); } catch (_) { homes = { homes: [], current: {} }; }
    const cur = homes.current || {};
    if (WHO.home == null) WHO.home = cur.id && (homes.homes || []).some((h) => h.id === cur.id) ? cur.id : "all";
    homeSel.innerHTML = "";
    homeSel.appendChild(el("option", { value: "all" }, "All homes"));
    for (const h of homes.homes || []) homeSel.appendChild(el("option", { value: h.id }, h.name + (h.here ? " (here now)" : "") + (h.devices ? ", " + h.devices + " devices" : "")));
    homeSel.value = WHO.home;
    rename.hidden = WHO.home === "all";
    drawHere();
  }
  function drawHere() {
    rename.hidden = WHO.home === "all";
    here.innerHTML = "";
    if (!homes) return;
    const cur = homes.current || {};
    const curHome = (homes.homes || []).find((h) => h.id === cur.id);
    if (!cur.id) { here.appendChild(el("div", { class: "notice cc-advice" }, "This computer is not on a network right now.")); return; }
    const box = el("div", { class: "who-here" },
      el("span", {}, "You are at ", el("b", {}, (curHome && curHome.name) || cur.ssid || "an unnamed network"), cur.ssid && curHome && curHome.name !== cur.ssid ? " (Wi-Fi " + cur.ssid + ")" : "", ". This computer is ", el("b", { class: "mono" }, cur.self_ip || "?"), " here."));
    const ph = homes.phone || {};
    if (roleAtLeast(ME.role, "admin")) {
      if (ph.allowed_here && ph.url) box.appendChild(el("span", { class: "meta" }, " Phone access: ", el("span", { class: "mono" }, ph.url)));
      else {
        const b = el("button", { class: "btn-ghost btn-sm" }, "Allow phone access on this network");
        b.addEventListener("click", async () => {
          if (!confirm("Let phones and other devices on " + (cur.ssid || "this network") + " (" + cur.subnet + ") open Daru over HTTPS? They still need to sign in. Daru restarts to apply it.")) return;
          b.disabled = true;
          try { const r = await API.post("/api/traffic/allow-phone", {}); if (r.cert) toast(r.cert, "info"); whoRestart("Phone access allowed on " + r.network + ". Restarting Daru..."); }
          catch (ex) { toast(ex.message, "error"); b.disabled = false; }
        });
        box.appendChild(b);
      }
    }
    here.appendChild(box);
  }
  async function loadStatus() {
    try { status = await API.get("/api/traffic/status"); } catch (_) { status = null; }
  }
  async function load() {
    if (!document.body.contains(sec)) { whoStop(); return; }
    let r;
    try { r = await API.get("/api/traffic/devices?" + whoQ()); } catch (ex) { table.innerHTML = ""; table.appendChild(el("div", { class: "empty" }, ex.message)); return; }
    const d = status && status.dns;
    const others = r.devices.filter((x) => x.key !== "self").length;
    meta.textContent = fmtNum(r.devices.length) + " devices, " + fmtNum(r.sites) + " site names, " + fmtNum(r.lookups) + " lookups" +
      (d ? " | Daru DNS " + (d.running ? "on" : "off") : "") + (status ? " | network monitor " + (status.ids ? "on" : "off") : "");
    const cur = (homes && homes.current) || {};
    whoSetup(setup, status, homes, others === 0 && (WHO.home === cur.id || WHO.home === "all"));
    top.innerHTML = "";
    if (r.services.length) top.append(el("span", { class: "meta" }, "Most used: "), ...r.services.map(whoChip));
    const sig = JSON.stringify(r.services.map((x) => [x.name, x.count]));
    if (sig !== visSig && typeof uiDonut === "function") {
      visSig = sig;
      vis.innerHTML = "";
      if (r.services.length) {
        const cats = {};
        for (const x of r.services) cats[x.category] = (cats[x.category] || 0) + Number(x.count);
        vis.append(el("div", { class: "card" }, el("h4", { class: "ov-sub" }, "Kinds of sites"), uiDonut(Object.entries(cats).map(([k, v]) => ({ key: k, count: v, cls: whoCat(k) })), { label: "lookups", size: 140 })),
          el("div", { class: "card" }, el("h4", { class: "ov-sub" }, "Top services"), uiDonut(r.services.map((x) => ({ key: x.name, count: x.count, cls: whoCat(x.category) })), { label: "lookups", size: 140 })),
          el("div", { class: "card" }, el("h4", { class: "ov-sub" }, "Busiest devices"), ovBars(r.devices.slice().sort((a, b) => b.lookups - a.lookups).slice(0, 6).map((x) => ({ key: x.name || x.ip || x.key, count: x.lookups })), { mono: false })));
      }
    }
    table.innerHTML = "";
    if (!r.devices.length) {
      table.appendChild(el("div", { class: "empty" }, "Nothing seen in this home and time range yet."));
    } else {
      const heads = ["Device", "Services it uses", "Site names", "Lookups", "Warnings", "Last seen"];
      if (WHO.home === "all") heads.splice(1, 0, "Home");
      table.appendChild(ovTable(heads, r.devices.map((d) => {
        const cells = [
          el("div", {}, el("b", {}, d.name), el("div", { class: "meta mono" }, [d.ip, d.vendor && !d.name.includes(d.vendor) ? d.vendor : "", d.private ? "changes its hardware address per network" : ""].filter(Boolean).join(" | "))),
          el("div", { class: "who-chips" }, ...d.services.slice(0, 6).map(whoChip)),
          fmtNum(d.sites), fmtNum(d.lookups),
          d.threats ? el("span", { class: "badge sev-high", title: "Site names on a threat feed" }, d.threats + " on threat lists") : el("span", { class: "meta" }, "none"),
          timeAgo(d.last)];
        if (WHO.home === "all") cells.splice(1, 0, d.home_name || el("span", { class: "meta" }, "earlier records"));
        return { d, cells };
      }), (row) => { WHO.open = { key: row.d.key, home: row.d.home }; whoDetail(detail, WHO.open); detail.scrollIntoView({ behavior: "smooth", block: "start" }); }));
    }
    WHO.timers.push(setTimeout(load, 20000));
  }
  Promise.all([loadHomes(), loadStatus()]).then(() => { load(); whoFeed(feedWrap, sec); });
  if (WHO.open) whoDetail(detail, WHO.open);
}

function whoSetup(box, st, homes, empty) {
  box.innerHTML = "";
  if (!st) return;
  const d = st.dns || {};
  const on = !!d.running;
  const cur = (homes && homes.current) || st.current || {};
  const curHome = homes && (homes.homes || []).find((h) => h.id === cur.id);
  const homeName = (curHome && curHome.name) || cur.ssid || "this home";
  const ip = cur.self_ip || "this computer's address";
  const det = el("details", { class: "card who-setup" });
  if (!on || empty) det.open = true;
  det.appendChild(el("summary", {}, !on ? "See every device: set up Daru DNS" : empty ? "No devices at " + homeName + " use Daru yet. Set up this home" : "Daru DNS is on: " + fmtNum(d.queries) + " lookups from " + d.devices + " devices since it started. Add devices or another home"));
  det.appendChild(el("p", { class: "meta" }, "Each device asks a DNS server for a site's address before visiting it. When devices ask Daru, it answers them (by asking your normal resolver) and notes which device asked for which name. Each home you visit is kept separate, and devices are recognised by their hardware address, so the same address in two homes is never mixed up."));
  const s1 = el("div", { class: "who-step" }, el("b", {}, "1. Turn on Daru DNS (once). "));
  if (on) s1.appendChild(el("span", { class: "badge sev-low" }, "running on port " + st.dns_port));
  else if (d.error) s1.append(el("span", { class: "badge sev-high" }, "could not start"), el("span", { class: "meta" }, " " + d.error));
  else if (roleAtLeast(ME.role, "admin")) {
    const b = el("button", { class: "btn-primary btn-sm" }, "Turn on and restart Daru");
    b.addEventListener("click", async () => {
      b.disabled = true;
      try { await API.put("/api/control/daru-settings", { DARU_DNS_LISTEN: "0.0.0.0:5354" }); whoRestart(); } catch (ex) { toast(ex.message, "error"); b.disabled = false; }
    });
    s1.appendChild(b);
  } else s1.appendChild(el("span", { class: "meta" }, "An admin can turn it on here, or in Control center, Daru settings."));
  det.appendChild(s1);
  if (st.root_cmd) {
    det.appendChild(el("div", { class: "who-step" }, el("b", {}, "2. Open the normal DNS port (once, on this computer). "),
      el("span", { class: "meta" }, "Devices always ask on port 53, which only an administrator can open. Run this once in a terminal; it needs your password, stays after restarts and covers every Wi-Fi network you join:")));
    det.appendChild(el("pre", { class: "mono setup-cmd" }, st.root_cmd));
  }
  det.appendChild(el("div", { class: "who-step" }, el("b", {}, "3. At " + homeName + ": point devices at " + ip + ". "),
    el("span", { class: "meta" }, "To try it with one device: in its Wi-Fi settings, change DNS from automatic to manual and enter " + ip + ".")));
  det.appendChild(el("ol", { class: "who-steps meta" },
    el("li", {}, "For every device in this home, open the router's settings page (usually printed on the router)."),
    el("li", {}, "Give this computer a fixed address there (often called DHCP reservation or static lease), so it gets " + ip + " on every visit."),
    el("li", {}, "Set the first DNS server to " + ip + "."),
    el("li", {}, "Set the second DNS server to the router itself (" + (cur.gateway || "its address") + ") or your internet provider's, so the home keeps working when you take this computer away. Some devices will use the second one at times, so you see most lookups, not all."),
    el("li", {}, "Devices pick up the change when they reconnect to Wi-Fi.")));
  det.appendChild(el("div", { class: "notice cc-advice" }, "Good to know: devices with encrypted DNS turned on (Chrome or Firefox secure DNS, Android Private DNS, iCloud Private Relay) skip Daru; turn that off on devices you want to see. Lookups are kept for 30 days in the dns index. Tell the people who live in each home."));
  box.appendChild(det);
}

async function whoDetail(box, sel) {
  box.innerHTML = "";
  const card = el("div", { class: "card who-detail" }, el("div", { class: "spinner" }, "Loading..."));
  box.appendChild(card);
  let r;
  const home = WHO.home === "all" ? sel.home || "all" : WHO.home;
  try { r = await API.get("/api/traffic/device/" + encodeURIComponent(sel.key) + "?home=" + encodeURIComponent(home || "all") + "&range=" + WHO.range); } catch (ex) { card.innerHTML = ""; card.appendChild(el("div", { class: "empty" }, ex.message)); return; }
  card.innerHTML = "";
  const close = el("button", { class: "btn-ghost btn-sm" }, "Close");
  close.addEventListener("click", () => { WHO.open = null; box.innerHTML = ""; });
  const head = el("div", { class: "cc-head" }, el("b", {}, r.name), el("span", { class: "mono meta" }, r.ip), r.home_name ? el("span", { class: "badge sev-info" }, r.home_name) : null,
    r.vendor ? el("span", { class: "meta" }, r.vendor) : null, r.mac ? el("span", { class: "mono meta" }, r.mac) : null, el("span", { style: "flex:1" }));
  if (r.key !== "self" && r.home) {
    const nameIn = el("input", { placeholder: "Name this device, e.g. Mom's phone", "aria-label": "Device name", value: r.named ? r.name : "", style: "min-width:220px" });
    const save = el("button", { class: "btn-primary btn-sm" }, "Save name");
    save.addEventListener("click", async () => {
      try { await API.put("/api/traffic/names", { home: r.home, key: r.key, name: nameIn.value }); toast("Saved.", "info"); whoDetail(box, sel); } catch (ex) { toast(ex.message, "error"); }
    });
    head.append(nameIn, save);
  }
  head.appendChild(close);
  card.appendChild(head);
  if (r.private) card.appendChild(el("div", { class: "meta" }, "This device uses a private hardware address, which phones and laptops change per Wi-Fi network. It keeps this name in this home."));
  const max = Math.max(1, ...(r.activity || []).map((a) => a.n));
  const bars = el("div", { class: "who-bars", title: "Lookups over time" });
  for (const a of r.activity || []) { const b = el("i", { title: new Date(a.t).toLocaleString() + ": " + a.n }); b.style.height = Math.max(2, Math.round(a.n / max * 48)) + "px"; bars.appendChild(b); }
  card.appendChild(bars);
  const cats = {};
  let tot = 0;
  for (const s of r.services) { cats[s.category] = (cats[s.category] || 0) + s.count; tot += s.count; }
  const catBar = el("div", { class: "who-catbar" });
  const legend = el("div", { class: "who-chips" });
  for (const [c, n] of Object.entries(cats).sort((a, b) => b[1] - a[1])) {
    const seg = el("i", { class: whoCat(c), title: c + ": " + Math.round(n / tot * 100) + "%" }); seg.style.width = (n / tot * 100) + "%"; catBar.appendChild(seg);
    legend.appendChild(el("span", { class: "who-chip " + whoCat(c) }, c, el("b", {}, Math.round(n / tot * 100) + "%")));
  }
  if (tot) card.append(el("h4", { class: "section-title" }, "What it is used for"), catBar, legend);
  card.append(el("h4", { class: "section-title" }, "Services"), el("div", { class: "who-chips" }, ...r.services.slice(0, 40).map(whoChip)));
  const filter = el("input", { placeholder: "Filter site names or services", "aria-label": "Filter", style: "min-width:260px" });
  const hideLocal = el("input", { type: "checkbox", checked: "" });
  const tbl = el("div", {});
  const draw = () => {
    const q = filter.value.trim().toLowerCase();
    const rows = r.domains.filter((d) => (!hideLocal.checked || d.category !== "Local") && (!q || d.domain.includes(q) || d.service.toLowerCase().includes(q) || d.category.toLowerCase().includes(q)));
    tbl.innerHTML = "";
    tbl.appendChild(ovTable(["Site name", "Service", "Times", "First", "Last", "Seen by"], rows.slice(0, 500).map((d) => ({ cells: [
      el("span", { class: "mono" }, d.domain, d.threat ? el("span", { class: "badge sev-high", style: "margin-left:6px" }, "on a threat list") : null),
      el("span", { class: "who-chip " + whoCat(d.category) }, d.service), fmtNum(d.count), timeAgo(d.first), timeAgo(d.last), el("span", { class: "meta" }, (d.seen_by || []).join(", "))] }))));
    if (rows.length > 500) tbl.appendChild(el("div", { class: "meta" }, "Showing 500 of " + rows.length + "; use the filter to narrow down."));
  };
  filter.addEventListener("input", draw); hideLocal.addEventListener("change", draw);
  card.append(el("h4", { class: "section-title" }, "Site names (" + r.domains.length + ")"),
    el("div", { class: "toolbar", style: "gap:10px;margin:6px 0" }, filter, el("label", { class: "ag-inline" }, hideLocal, " Hide home-network names")), tbl);
  draw();
  const feed = el("div", {});
  card.append(el("h4", { class: "section-title" }, "Live: this device right now"), feed);
  whoFeed(feed, card, r.key, home);
}

function whoFeed(box, owner, key, home) {
  box.innerHTML = "";
  const list = el("div", { class: "who-feed" });
  if (!key) box.appendChild(el("h4", { class: "section-title" }, "Live: latest lookups"));
  box.appendChild(list);
  const myHome = home || WHO.home || "all";
  const tick = async () => {
    if (!document.body.contains(list)) return;
    if (!key && myHome !== (WHO.home || "all")) return;
    try {
      const r = await API.get("/api/traffic/recent?home=" + encodeURIComponent(myHome) + (key ? "&key=" + encodeURIComponent(key) : ""));
      list.innerHTML = "";
      if (!r.recent.length) list.appendChild(el("div", { class: "meta" }, "Nothing in the last hour."));
      for (const x of r.recent.slice(0, key ? 40 : 25)) {
        list.appendChild(el("div", { class: "who-line" + (x.category === "Local" ? " who-local" : "") },
          el("span", { class: "meta mono" }, new Date(x.time).toLocaleTimeString()),
          key ? null : el("b", {}, x.device),
          el("span", { class: "mono" }, x.domain),
          el("span", { class: "who-chip " + whoCat(x.category) }, x.service)));
      }
    } catch (_) {}
    WHO.timers.push(setTimeout(tick, 4000));
  };
  tick();
}
