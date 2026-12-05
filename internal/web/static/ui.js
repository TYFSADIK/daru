"use strict";
// Daru UI extras: appearance and customizing, command palette, keyboard
// shortcuts, the chart kit (area, line, donut, gauge, ring) and diagrams.
// Loaded after app.js and shares its globals (el, API, ROUTES, ME, toast).

// ===================== PREFERENCES =====================
const UI_ACCENTS = {
  indigo: [277, 0.17], violet: [300, 0.18], blue: [255, 0.16], sky: [232, 0.13], teal: [190, 0.12], emerald: [160, 0.14],
  lime: [130, 0.15], amber: [72, 0.15], orange: [45, 0.17], rose: [15, 0.18], pink: [350, 0.18], graphite: [262, 0.03],
};
const UI_SURFACES = {
  dark: [["aurora", "Aurora", "Deep navy with a soft glow"], ["midnight", "Midnight", "Almost black, easy at night"], ["forest", "Forest", "Dark green and calm"], ["slate", "Slate", "The classic Daru blue grey"]],
  light: [["daylight", "Daylight", "Clean cool white"], ["paper", "Paper", "Warm and soft on the eyes"], ["mist", "Mist", "Pale blue grey"]],
};
const UI_DEFAULTS = {
  surfaceDark: "aurora", surfaceLight: "daylight", accent: "indigo", density: "comfortable", scale: 100, corners: "soft",
  motion: "auto", sidebar: "full", glow: true, chart: "area", start: "#/overview", hidden: [], pinned: [], ovHide: [], font: "system",
};
const UI_FONTS = {
  system: 'system-ui, -apple-system, "Segoe UI", Roboto, Helvetica, sans-serif',
  rounded: '"Nunito", "Varela Round", "Quicksand", system-ui, sans-serif',
  humanist: '"Inter", "Noto Sans", "Open Sans", system-ui, sans-serif',
  serif: '"Iowan Old Style", "Charter", "Georgia", "Noto Serif", serif',
  mono: 'ui-monospace, "JetBrains Mono", "SF Mono", Menlo, Consolas, monospace',
};

function uiLoad() {
  let p = {};
  try { p = JSON.parse(localStorage.getItem("daru_ui") || "{}") || {}; } catch (_) { p = {}; }
  return Object.assign({}, UI_DEFAULTS, p);
}
let UI = uiLoad();
function uiPref(k) { return UI[k]; }
function uiSet(k, v) {
  UI[k] = v;
  try { localStorage.setItem("daru_ui", JSON.stringify(UI)); } catch (_) {}
  uiApply();
}
function uiMode() { let t = null; try { t = localStorage.getItem("daru_theme"); } catch (_) {} return t === "dark" || t === "light" ? t : "auto"; }

// hexToOklch turns a picked colour into the hue and chroma the theme uses.
function hexToOklch(hex) {
  const n = parseInt(String(hex).replace("#", ""), 16);
  if (!Number.isFinite(n)) return [277, 0.17];
  const lin = (v) => { v /= 255; return v <= 0.04045 ? v / 12.92 : Math.pow((v + 0.055) / 1.055, 2.4); };
  const r = lin((n >> 16) & 255), g = lin((n >> 8) & 255), b = lin(n & 255);
  const l = Math.cbrt(0.4122214708 * r + 0.5363325363 * g + 0.0514459929 * b);
  const m = Math.cbrt(0.2119034982 * r + 0.6806995451 * g + 0.1073969566 * b);
  const s = Math.cbrt(0.0883024619 * r + 0.2817188376 * g + 0.6299787005 * b);
  const A = 1.9779984951 * l - 2.428592205 * m + 0.4505937099 * s, B = 0.0259040371 * l + 0.7827717662 * m - 0.808675766 * s;
  return [Math.round((Math.atan2(B, A) * 180) / Math.PI + 360) % 360, Math.max(0.02, Math.min(0.2, Math.hypot(A, B)))];
}

function uiApply() {
  const root = document.documentElement;
  const theme = root.getAttribute("data-theme") === "light" ? "light" : "dark";
  root.dataset.surface = theme === "light" ? UI.surfaceLight : UI.surfaceDark;
  root.dataset.density = UI.density;
  root.dataset.corners = UI.corners;
  const motion = UI.motion === "auto" ? (window.matchMedia && matchMedia("(prefers-reduced-motion: reduce)").matches ? "subtle" : "full") : UI.motion;
  root.dataset.motion = motion;
  root.dataset.sidebar = UI.sidebar;
  root.dataset.glow = UI.glow ? "on" : "off";
  const [h, c] = String(UI.accent).startsWith("#") ? hexToOklch(UI.accent) : UI_ACCENTS[UI.accent] || UI_ACCENTS.indigo;
  root.style.setProperty("--acc-h", String(h));
  root.style.setProperty("--acc-c", String(c));
  root.style.setProperty("--acc2-h", String((h + 273) % 360));
  root.style.setProperty("--sans", UI_FONTS[UI.font] || UI_FONTS.system);
  if (document.body) document.body.style.zoom = UI.scale && UI.scale !== 100 ? String(UI.scale / 100) : "";
}
uiApply();
document.addEventListener("DOMContentLoaded", uiApply);
// Re-apply when the light or dark switch flips, so the surface follows.
new MutationObserver(uiApply).observe(document.documentElement, { attributes: true, attributeFilter: ["data-theme"] });
if (window.matchMedia) {
  matchMedia("(prefers-color-scheme: light)").addEventListener("change", (e) => { if (uiMode() === "auto") applyTheme(e.matches ? "light" : "dark"); });
}
function uiSetMode(mode) {
  try { if (mode === "auto") localStorage.removeItem("daru_theme"); else localStorage.setItem("daru_theme", mode); } catch (_) {}
  applyTheme(mode === "auto" ? (window.matchMedia && matchMedia("(prefers-color-scheme: light)").matches ? "light" : "dark") : mode);
}

// ===================== SMALL BUILDING BLOCKS =====================
const UI_NS = "http://www.w3.org/2000/svg";
function uiSvg(tag, attrs = {}, ...kids) {
  const n = document.createElementNS(UI_NS, tag);
  for (const [k, v] of Object.entries(attrs)) {
    if (v == null) continue;
    if (k === "style") n.style.cssText = v; else if (k === "class") n.setAttribute("class", v); else n.setAttribute(k, v);
  }
  for (const kid of kids.flat()) if (kid != null) n.appendChild(typeof kid === "string" ? document.createTextNode(kid) : kid);
  return n;
}
let uiIdSeq = 0;
const uiId = (p) => p + "-" + (++uiIdSeq);
const UI_COLORS = ["var(--c1)", "var(--c2)", "var(--c3)", "var(--c4)", "var(--c5)", "var(--c6)", "var(--c7)", "var(--c8)"];
const uiShort = (n) => { n = Number(n) || 0; const a = Math.abs(n); return a >= 1e9 ? (n / 1e9).toFixed(1) + "B" : a >= 1e6 ? (n / 1e6).toFixed(1) + "M" : a >= 1e4 ? Math.round(n / 1e3) + "k" : fmtNum(Math.round(n * 10) / 10); };

// uiSeg is a segmented control. opts is [[value, label], ...].
function uiSeg(opts, value, onPick, label) {
  const g = el("div", { class: "ov-seg ui-seg", role: "group", "aria-label": label || "" });
  for (const [v, l] of opts) {
    const b = el("button", { type: "button", class: v === value ? "active" : "", "aria-pressed": v === value ? "true" : "false" }, l);
    b.addEventListener("click", () => { [...g.children].forEach((c) => { c.classList.remove("active"); c.setAttribute("aria-pressed", "false"); }); b.classList.add("active"); b.setAttribute("aria-pressed", "true"); onPick(v); });
    g.appendChild(b);
  }
  return g;
}

// ===================== CHART KIT =====================
// uiArea draws time series as an area or line chart that redraws to fit its
// width, with a hover crosshair and a tooltip. rows: [{x, label, values:{}}].
function uiArea(rows, series, { height = 220, kind = "area", fmtX = (v) => v, fmtTip = null, stacked = false } = {}) {
  const box = el("div", { class: "ui-chart" });
  const legend = el("div", { class: "viz-legend" });
  if (series.length > 1) series.forEach((s, i) => legend.appendChild(el("span", {}, el("span", { class: "viz-swatch", style: "background:" + UI_COLORS[i % 8] }), s)));
  const holder = el("div", { class: "ui-chart-plot" });
  const tip = el("div", { class: "ui-tip hidden" });
  box.append(legend, holder, tip);
  if (!rows.length) { holder.appendChild(el("div", { class: "empty" }, "Nothing to chart.")); return box; }
  let lastW = 0, drawn = false;
  const draw = () => {
    const W = Math.max(260, Math.round(holder.clientWidth || 600));
    if (W === lastW) return;
    lastW = W;
    const H = height, L = 44, R = 10, T = 10, B = 24;
    const pw = W - L - R, ph = H - T - B;
    const stack = rows.map((r) => { let acc = 0; return series.map((s) => { const v = Number(r.values[s]) || 0; acc = stacked ? acc + v : v; return acc; }); });
    let max = 0; for (const vs of stack) for (const v of vs) max = Math.max(max, v);
    const top = typeof niceMax === "function" ? niceMax(max) || 1 : max || 1;
    const x = (i) => L + (rows.length === 1 ? pw / 2 : (i * pw) / (rows.length - 1));
    const y = (v) => T + ph - (v / top) * ph;
    const svg = uiSvg("svg", { width: W, height: H, viewBox: `0 0 ${W} ${H}`, class: "ui-area-svg", role: "img", "aria-label": "Chart of " + series.join(", ") });
    const defs = uiSvg("defs");
    svg.appendChild(defs);
    for (let i = 0; i <= 4; i++) {
      const yy = T + (ph * i) / 4;
      svg.appendChild(uiSvg("line", { x1: L, x2: W - R, y1: yy, y2: yy, class: "ui-grid" }));
      svg.appendChild(uiSvg("text", { x: L - 6, y: yy + 4, "text-anchor": "end", class: "ui-axis" }, uiShort((top * (4 - i)) / 4)));
    }
    const ticks = Math.max(2, Math.min(6, rows.length, Math.floor(pw / 110)));
    for (let t = 0; t < ticks; t++) {
      const idx = Math.round((t * (rows.length - 1)) / (ticks - 1));
      svg.appendChild(uiSvg("text", { x: x(idx), y: H - 6, "text-anchor": t === 0 ? "start" : t === ticks - 1 ? "end" : "middle", class: "ui-axis" }, fmtX(rows[idx].x)));
    }
    const smooth = (pts) => {
      if (pts.length < 3) return pts.map((p, i) => (i ? "L" : "M") + p[0].toFixed(1) + "," + p[1].toFixed(1)).join("");
      let d = "M" + pts[0][0].toFixed(1) + "," + pts[0][1].toFixed(1);
      for (let i = 0; i < pts.length - 1; i++) {
        const p0 = pts[i - 1] || pts[i], p1 = pts[i], p2 = pts[i + 1], p3 = pts[i + 2] || p2;
        const c1x = p1[0] + (p2[0] - p0[0]) / 6, c1y = p1[1] + (p2[1] - p0[1]) / 6, c2x = p2[0] - (p3[0] - p1[0]) / 6, c2y = p2[1] - (p3[1] - p1[1]) / 6;
        d += `C${c1x.toFixed(1)},${Math.min(T + ph, c1y).toFixed(1)} ${c2x.toFixed(1)},${Math.min(T + ph, c2y).toFixed(1)} ${p2[0].toFixed(1)},${p2[1].toFixed(1)}`;
      }
      return d;
    };
    const order = stacked ? [...series.keys()].reverse() : [...series.keys()];
    for (const si of order) {
      const pts = rows.map((_, i) => [x(i), y(stack[i][si])]);
      const line = smooth(pts);
      const color = UI_COLORS[si % 8];
      if (kind === "area") {
        const gid = uiId("ug");
        const grad = uiSvg("linearGradient", { id: gid, x1: 0, y1: 0, x2: 0, y2: 1 },
          uiSvg("stop", { offset: "0%", style: `stop-color:${color};stop-opacity:${series.length > 1 && !stacked ? 0.28 : 0.42}` }),
          uiSvg("stop", { offset: "100%", style: `stop-color:${color};stop-opacity:0.02` }));
        defs.appendChild(grad);
        svg.appendChild(uiSvg("path", { d: line + `L${x(rows.length - 1).toFixed(1)},${T + ph}L${x(0).toFixed(1)},${T + ph}Z`, class: "ui-fill" + (drawn ? "" : " ui-fade"), style: `fill:url(#${gid})` }));
      }
      svg.appendChild(uiSvg("path", { d: line, pathLength: 1, class: "ui-line" + (drawn ? "" : " ui-draw"), style: "stroke:" + color }));
    }
    const cross = uiSvg("line", { y1: T, y2: T + ph, class: "ui-cross hidden" });
    const dots = series.map((_, si) => uiSvg("circle", { r: 4, class: "ui-dot hidden", style: "fill:" + UI_COLORS[si % 8] }));
    svg.append(cross, ...dots);
    const hit = uiSvg("rect", { x: L, y: T, width: pw, height: ph, class: "ui-hit" });
    svg.appendChild(hit);
    const move = (e) => {
      const rect = svg.getBoundingClientRect();
      const px = ((e.clientX - rect.left) / rect.width) * W;
      const i = Math.max(0, Math.min(rows.length - 1, Math.round(((px - L) / pw) * (rows.length - 1))));
      cross.setAttribute("x1", x(i)); cross.setAttribute("x2", x(i)); cross.classList.remove("hidden");
      dots.forEach((d, si) => { d.setAttribute("cx", x(i)); d.setAttribute("cy", y(stack[i][si])); d.classList.remove("hidden"); });
      tip.innerHTML = "";
      tip.appendChild(el("b", {}, rows[i].label != null ? rows[i].label : String(rows[i].x)));
      series.forEach((s, si) => tip.appendChild(el("div", {}, el("span", { class: "viz-swatch", style: "background:" + UI_COLORS[si % 8] }), (series.length > 1 ? s + ": " : ""), el("b", {}, fmtTip ? fmtTip(rows[i].values[s]) : fmtNum(Number(rows[i].values[s]) || 0)))));
      tip.classList.remove("hidden");
      const left = (x(i) / W) * rect.width;
      tip.style.left = Math.min(rect.width - tip.offsetWidth - 4, Math.max(4, left + 12)) + "px";
      tip.style.top = "8px";
    };
    hit.addEventListener("pointermove", move);
    hit.addEventListener("pointerleave", () => { tip.classList.add("hidden"); cross.classList.add("hidden"); dots.forEach((d) => d.classList.add("hidden")); });
    holder.innerHTML = "";
    holder.appendChild(svg);
    drawn = true;
  };
  requestAnimationFrame(draw);
  if (window.ResizeObserver) new ResizeObserver(() => { if (document.body.contains(holder)) draw(); }).observe(holder);
  return box;
}

// uiDonut draws parts of a whole with a legend. items: [{key, count, color?, cls?}].
function uiDonut(items, { label = "total", onPick = null, size = 168, max = 7, fmt = fmtNum } = {}) {
  const wrap = el("div", { class: "ui-donut" });
  let list = (items || []).filter((i) => Number(i.count) > 0).sort((a, b) => b.count - a.count);
  if (!list.length) { wrap.appendChild(el("div", { class: "meta ov-empty" }, "No data in this window.")); return wrap; }
  if (list.length > max) {
    const rest = list.slice(max - 1).reduce((a, i) => a + Number(i.count), 0);
    list = list.slice(0, max - 1).concat([{ key: "Other", count: rest, color: "var(--muted)", other: true }]);
  }
  const total = list.reduce((a, i) => a + Number(i.count), 0);
  const r = 15.9155, C = 100;
  const svg = uiSvg("svg", { viewBox: "0 0 42 42", width: size, height: size, class: "ui-donut-svg", role: "img", "aria-label": list.map((i) => i.key + " " + Math.round((i.count / total) * 100) + "%").join(", ") });
  svg.appendChild(uiSvg("circle", { cx: 21, cy: 21, r, class: "ui-donut-track" }));
  const center = el("div", { class: "ui-donut-center" }, el("b", { "data-count": String(total) }, uiShort(total)), el("span", {}, label));
  const legend = el("div", { class: "ui-legend" });
  let off = 0;
  const segs = [];
  list.forEach((it, i) => {
    const pct = (it.count / total) * C;
    const color = it.color || UI_COLORS[i % 8];
    const seg = uiSvg("circle", { cx: 21, cy: 21, r, class: "ui-donut-seg" + (it.cls ? " " + it.cls : ""), "stroke-dasharray": `0 ${C}`, "stroke-dashoffset": String(25 - off), style: it.cls ? "" : "stroke:" + color });
    const target = `${Math.max(0, pct - (list.length > 1 ? 0.6 : 0))} ${C - pct + (list.length > 1 ? 0.6 : 0)}`;
    segs.push([seg, target]);
    off += pct;
    svg.appendChild(seg);
    const sw = el("span", { class: "viz-swatch" + (it.cls ? " " + it.cls + " ui-sw-who" : ""), style: it.cls ? "" : "background:" + color });
    const row = el("div", { class: "ui-legend-row" + (onPick && !it.other ? " clickable" : "") }, sw, el("span", { class: "ui-legend-k" }, String(it.key)), el("span", { class: "meta" }, fmt(it.count) + " · " + Math.round((it.count / total) * 1000) / 10 + "%"));
    const hl = (on) => { wrap.classList.toggle("ui-hl", on); seg.classList.toggle("on", on); row.classList.toggle("on", on); if (on) { center.firstChild.textContent = uiShort(it.count); center.lastChild.textContent = String(it.key); } else { center.firstChild.textContent = uiShort(total); center.lastChild.textContent = label; } };
    for (const n of [seg, row]) { n.addEventListener("pointerenter", () => hl(true)); n.addEventListener("pointerleave", () => hl(false)); }
    if (onPick && !it.other) { row.addEventListener("click", () => onPick(it.key)); seg.addEventListener("click", () => onPick(it.key)); }
    legend.appendChild(row);
  });
  const ring = el("div", { class: "ui-donut-ring" }, svg, center);
  ring.style.width = size + "px"; ring.style.height = size + "px";
  wrap.append(ring, legend);
  const go = () => segs.forEach(([s, t]) => s.setAttribute("stroke-dasharray", t));
  if (document.documentElement.dataset.motion === "off") go(); else requestAnimationFrame(() => requestAnimationFrame(go));
  return wrap;
}

// uiGauge is a half circle from 0 to 100 with a big number in the middle.
function uiGauge(value, { label = "", sub = "", tone = null } = {}) {
  const v = Math.max(0, Math.min(100, Math.round(Number(value) || 0)));
  const t = tone || (v >= 80 ? "good" : v >= 50 ? "warn" : "bad");
  const gid = uiId("gg");
  const svg = uiSvg("svg", { viewBox: "0 0 120 70", class: "ui-gauge-svg ui-tone-" + t, role: "img", "aria-label": `${label} ${v} out of 100` },
    uiSvg("defs", {}, uiSvg("linearGradient", { id: gid }, uiSvg("stop", { offset: "0%", class: "ui-g0" }), uiSvg("stop", { offset: "100%", class: "ui-g1" }))),
    uiSvg("path", { d: "M10 62 A50 50 0 0 1 110 62", class: "ui-gauge-track", pathLength: 100 }));
  const arc = uiSvg("path", { d: "M10 62 A50 50 0 0 1 110 62", class: "ui-gauge-arc", pathLength: 100, "stroke-dasharray": "0 100", style: `stroke:url(#${gid})` });
  svg.appendChild(arc);
  for (let i = 0; i <= 10; i++) {
    const a = Math.PI - (i / 10) * Math.PI, r1 = 41, r2 = i % 5 ? 38 : 35;
    svg.appendChild(uiSvg("line", { x1: 60 + r1 * Math.cos(a), y1: 62 - r1 * Math.sin(a), x2: 60 + r2 * Math.cos(a), y2: 62 - r2 * Math.sin(a), class: "ui-gauge-tick" }));
  }
  const num = el("b", { "data-count": String(v) }, String(v));
  const box = el("div", { class: "ui-gauge ui-tone-" + t }, svg, el("div", { class: "ui-gauge-n" }, num, el("span", {}, label)), sub ? el("div", { class: "meta ui-gauge-sub" }, sub) : null);
  const go = () => arc.setAttribute("stroke-dasharray", `${v} 100`);
  if (document.documentElement.dataset.motion === "off") go(); else requestAnimationFrame(() => requestAnimationFrame(go));
  return box;
}

// uiRing is a small round progress ring with a percentage.
function uiRing(pct, label, sub, tone) {
  const v = Math.max(0, Math.min(100, Math.round(Number(pct) || 0)));
  const t = tone || (v >= 90 ? "bad" : v >= 75 ? "warn" : "good");
  const arc = uiSvg("circle", { cx: 21, cy: 21, r: 15.9155, class: "ui-ring-arc", "stroke-dasharray": "0 100", transform: "rotate(-90 21 21)" });
  const box = el("div", { class: "ui-ring ui-tone-" + t },
    el("div", { class: "ui-ring-c" }, uiSvg("svg", { viewBox: "0 0 42 42", role: "img", "aria-label": `${label} ${v}%` }, uiSvg("circle", { cx: 21, cy: 21, r: 15.9155, class: "ui-ring-track" }), arc), el("b", {}, v + "%")),
    el("div", {}, el("div", { class: "ui-ring-l" }, label), sub ? el("div", { class: "meta" }, sub) : null));
  requestAnimationFrame(() => requestAnimationFrame(() => arc.setAttribute("stroke-dasharray", `${v} 100`)));
  return box;
}

// uiTimeViz replaces the bar chart for time series when the person picked
// area or line charts in Appearance.
function uiTimeViz(r, series, xLabel) {
  const rows = r.rows.slice(-240).map((row) => {
    const values = {};
    for (const s of series) values[s] = Number(row[s]) || 0;
    return { x: row._time != null ? row._time : row[r.columns[0]], label: fmtTime(row._time != null ? row._time : row[r.columns[0]]), values };
  });
  return uiArea(rows, series, { kind: UI.chart === "line" ? "line" : "area", fmtX: (v) => xLabel(v), stacked: UI.chart === "area" && series.length > 1 });
}

// ===================== OVERVIEW VISUALS =====================
function uiScore(ov) {
  const nt = ov.notable || {}, al = ov.alerts || {}, rc = ov.recon || {}, ev = ov.events || {};
  const sev = nt.open_by_severity || {}, fs = rc.findings_by_severity || {};
  const factors = [];
  const pen = (n, each, cap, text) => { if (n > 0) { const p = Math.min(cap, n * each); factors.push([p, text]); } };
  pen(sev.critical || 0, 15, 45, `${sev.critical} critical incident${sev.critical > 1 ? "s" : ""} open`);
  pen(sev.high || 0, 7, 28, `${sev.high} high incident${sev.high > 1 ? "s" : ""} open`);
  pen(fs.critical || 0, 8, 32, `${fs.critical} critical scan finding${fs.critical > 1 ? "s" : ""}`);
  pen(fs.high || 0, 3, 18, `${fs.high} high scan finding${fs.high > 1 ? "s" : ""}`);
  pen(al.undelivered || 0, 2, 10, `${al.undelivered} alert${al.undelivered > 1 ? "s" : ""} not delivered`);
  if (ME && !ME.totp_enabled) factors.push([10, "Two-factor sign-in is off"]);
  if (!ev.no_access && !ev.last_event) factors.push([5, "No logs received yet"]);
  factors.sort((a, b) => b[0] - a[0]);
  return { score: Math.max(0, 100 - factors.reduce((a, f) => a + f[0], 0)), factors };
}

function uiOverviewVisuals(body, ov) {
  if ((UI.ovHide || []).includes("visuals")) return;
  const ev = ov.events || {}, nt = ov.notable || {}, rc = ov.recon || {};
  const row = el("div", { class: "ov-grid ui-vis-row" });
  const { score, factors } = uiScore(ov);
  const scoreCard = ovCard("Safety score", "out of 100", uiGauge(score, { label: score >= 80 ? "Looking good" : score >= 50 ? "Needs care" : "At risk" }));
  const fl = el("ul", { class: "ui-factors" });
  if (!factors.length) fl.appendChild(el("li", { class: "ok" }, "Nothing is pulling the score down."));
  for (const [p, t] of factors.slice(0, 4)) fl.appendChild(el("li", {}, el("b", {}, "-" + p), " " + t));
  scoreCard.appendChild(fl);
  row.appendChild(scoreCard);
  if (!ev.no_access) {
    row.appendChild(ovCard("Where logs come from", "by sourcetype", uiDonut((ev.by_sourcetype || []).map((c) => ({ key: c.key, count: c.count })), {
      label: "events", onPick: (k) => ovSearch(`search sourcetype=${ovQuote(k)}`) })));
  }
  const sev = (nt.open || 0) ? nt.open_by_severity || {} : rc.findings_by_severity || {};
  const title = (nt.open || 0) ? "Open incidents by severity" : "Scan findings by severity";
  row.appendChild(ovCard(title, "", uiDonut(SEV_ORDER.map((s) => ({ key: s, count: Number(sev[s]) || 0, color: SEV_COLOR[s] })), {
    label: (nt.open || 0) ? "open" : "findings", onPick: () => { location.hash = (nt.open || 0) ? "#/security" : "#/recon"; } })));
  body.appendChild(row);
}

// uiOverviewTidy hides the overview parts the person turned off.
function uiOverviewTidy(body) {
  const hide = new Set(UI.ovHide || []);
  const h = (sel) => { const n = typeof sel === "string" ? body.querySelector(sel) : sel; if (n) n.classList.add("hidden"); };
  if (hide.has("health")) h(".ov-health");
  if (hide.has("kpis")) h(".ov-kpis");
  for (const c of body.querySelectorAll(".ov-card")) {
    const t = (c.querySelector("h3") || {}).textContent || "";
    if (hide.has("attention") && t.startsWith("Needs your attention")) h(c.parentElement);
    if (hide.has("map") && t.startsWith("Your network")) h(c.parentElement);
  }
  if (hide.has("security") || hide.has("recon")) {
    let cur = null;
    for (const n of [...body.children]) {
      if (n.tagName === "H3" && n.classList.contains("ov-section")) cur = n.textContent.startsWith("Security") ? "security" : n.textContent.startsWith("Network") ? "recon" : null;
      if (cur && hide.has(cur)) n.classList.add("hidden");
    }
  }
}

// ===================== SYSTEM DIAGRAM =====================
// uiSystemMap draws how Daru's parts connect, with each part's live state.
async function uiSystemMap(body) {
  body.appendChild(el("div", { class: "notice" }, "How the parts of Daru connect. Lines move while data flows; each box shows whether that part is running right now. Click a box to open it."));
  const holder = el("div", { class: "card ui-sysmap" }, el("div", { class: "spinner" }, "Drawing..."));
  body.appendChild(holder);
  const [ctl, traffic, ready, ai] = await Promise.all([
    API.get("/api/control").catch(() => null), API.get("/api/traffic/status").catch(() => null),
    fetch("/ready").then((r) => r.ok).catch(() => false), API.get("/api/ai").catch(() => null)]);
  const comp = {};
  for (const c of (ctl && ctl.components) || []) comp[c.id] = c;
  const st = (id) => { const c = comp[id]; if (!c || !c.installed) return "off"; if (!c.unit) return "ok"; return c.active === "active" ? "ok" : "idle"; };
  const dns = traffic && traffic.dns && traffic.dns.running ? "ok" : "off";
  const lan = traffic && traffic.lan && traffic.lan.listen ? "ok" : "off";
  const provs = ai && ai.config ? (ai.config.providers || []).filter((p) => p.enabled).length : 0;
  const N = {
    devices: { x: 100, y: 70, t: "Home devices", s: "phones, TVs and more", ic: "phone", st: dns === "ok" ? "ok" : "idle" },
    logs: { x: 100, y: 175, t: "This computer", s: "system logs", ic: "computer", st: "ok" },
    remote: { x: 100, y: 280, t: "Other machines", s: "syslog and HTTP", ic: "network", st: "idle" },
    ids: { x: 100, y: 385, t: "Network monitor", s: "Suricata", ic: "shield", st: st("suricata") === "off" ? "off" : traffic && traffic.ids ? "ok" : "idle", href: "#/control/components" },
    dns: { x: 320, y: 70, t: "Daru DNS", s: dns === "ok" ? "answering" : "off", ic: "radar", st: dns, href: "#/live" },
    recon: { x: 320, y: 450, t: "Scans", s: "nmap and friends", ic: "search", st: st("recon"), href: "#/recon" },
    core: { x: 540, y: 250, t: "Daru", s: "search, alerts, rules", ic: "blocks", st: "ok", big: true, href: "#/overview" },
    db: { x: 540, y: 450, t: "ClickHouse", s: ready ? "storing" : "unreachable", ic: "folder", st: ready ? "ok" : "bad" },
    phone: { x: 540, y: 60, t: "Phone access", s: lan === "ok" ? "on" : "off", ic: "lock", st: lan, href: "#/control/daru" },
    gw: { x: 760, y: 250, t: "AI gateway", s: provs + " provider" + (provs === 1 ? "" : "s"), ic: "bolt", st: provs ? "ok" : "idle", href: "#/agents/models" },
    world: { x: 760, y: 450, t: "World view", s: "3D globe", ic: "internet", st: st("worldview"), href: "#/world" },
    ollama: { x: 940, y: 70, t: "Ollama", s: "local models", ic: "computer", st: st("ollama"), href: "#/control/models" },
    llama: { x: 940, y: 165, t: "llama.cpp", s: "local models", ic: "computer", st: st("llamacpp"), href: "#/control/components" },
    vllm: { x: 940, y: 260, t: "vLLM", s: "fast serving", ic: "computer", st: st("vllm"), href: "#/control/components" },
    hermes: { x: 940, y: 355, t: "Hermes", s: "agent", ic: "bug", st: st("hermes"), href: "#/agents" },
    openclaw: { x: 940, y: 450, t: "OpenClaw", s: "agent", ic: "bug", st: st("openclaw"), href: "#/agents" },
  };
  const E = [["devices", "dns"], ["dns", "core"], ["logs", "core"], ["remote", "core"], ["ids", "core"], ["recon", "core"], ["core", "db"], ["core", "phone"],
    ["core", "gw"], ["core", "world"], ["gw", "ollama"], ["gw", "llama"], ["gw", "vllm"], ["hermes", "gw"], ["openclaw", "gw"]];
  const W = 1030, H = 515;
  const svg = uiSvg("svg", { viewBox: `0 0 ${W} ${H}`, class: "ui-sysmap-svg", role: "img", "aria-label": "Diagram of how Daru's parts connect" });
  const bw = (n) => (n.big ? 176 : 166), bh = (n) => (n.big ? 86 : 58);
  const links = uiSvg("g"), nodes = uiSvg("g");
  svg.append(links, nodes);
  E.forEach(([a, b], i) => {
    const A = N[a], B = N[b];
    const id = uiId("sm");
    let d;
    if (Math.abs(A.x - B.x) < 5) d = `M${A.x},${A.y + (B.y > A.y ? bh(A) / 2 : -bh(A) / 2)} L${B.x},${B.y + (B.y > A.y ? -bh(B) / 2 : bh(B) / 2)}`;
    else {
      const x1 = A.x + (B.x > A.x ? bw(A) / 2 : -bw(A) / 2), x2 = B.x + (B.x > A.x ? -bw(B) / 2 : bw(B) / 2), mx = (x1 + x2) / 2;
      d = `M${x1},${A.y} C${mx},${A.y} ${mx},${B.y} ${x2},${B.y}`;
    }
    const live = A.st === "ok" && B.st === "ok";
    links.appendChild(uiSvg("path", { id, d, class: "ui-sm-link" + (live ? " live" : "") }));
    if (live) {
      const dot = uiSvg("circle", { r: 3, class: "ui-sm-packet" });
      dot.appendChild(uiSvg("animateMotion", { dur: (2.2 + (i % 4) * 0.4).toFixed(1) + "s", repeatCount: "indefinite", begin: "-" + ((i * 0.53) % 2).toFixed(2) + "s" }, uiSvg("mpath", { href: "#" + id })));
      links.appendChild(dot);
    }
  });
  const label = { ok: "running", idle: "stopped", off: "not set up", bad: "problem" };
  for (const [k, n] of Object.entries(N)) {
    const w = bw(n), h = bh(n);
    const g = uiSvg("g", { class: "ui-sm-node st-" + n.st + (n.big ? " big" : "") + (n.href ? " clickable" : ""), transform: `translate(${n.x - w / 2} ${n.y - h / 2})`, tabindex: n.href ? "0" : null, role: n.href ? "link" : null, "aria-label": `${n.t}: ${label[n.st]}` });
    g.appendChild(uiSvg("rect", { width: w, height: h, rx: 12, class: "ui-sm-box" }));
    if (n.big) g.appendChild(uiSvg("rect", { width: w, height: h, rx: 12, class: "ui-sm-halo" }));
    const ic = uiSvg("g", { class: "ui-sm-ic", transform: `translate(12 ${h / 2 - 11}) scale(0.92)` });
    for (const p of LINE_ICONS[n.ic] || LINE_ICONS.unknown) ic.appendChild(uiSvg("path", { d: p }));
    g.appendChild(ic);
    g.appendChild(uiSvg("text", { x: 44, y: h / 2 - 4, class: "ui-sm-t" }, n.t));
    g.appendChild(uiSvg("text", { x: 44, y: h / 2 + 12, class: "ui-sm-s" }, n.s));
    g.appendChild(uiSvg("circle", { cx: w - 12, cy: 12, r: 4, class: "ui-sm-dot" }));
    g.appendChild(uiSvg("title", {}, `${n.t}: ${label[n.st]}`));
    if (n.href) {
      const go = () => { location.hash = n.href; };
      g.addEventListener("click", go);
      g.addEventListener("keydown", (e) => { if (e.key === "Enter") go(); });
    }
    nodes.appendChild(g);
    void k;
  }
  holder.innerHTML = "";
  holder.appendChild(svg);
  holder.appendChild(el("div", { class: "ui-sm-legend" }, ...Object.entries(label).map(([k, v]) => el("span", { class: "st-" + k }, el("i", {}), v))));
}

// ===================== APPEARANCE PAGE =====================
function renderAppearance(view) {
  view.appendChild(pageHead("Appearance", "Make Daru look and feel the way you like. Changes apply right away and are kept in this browser.", [
    el("button", { class: "btn-ghost btn-sm", onclick: uiExport }, "Export"),
    el("button", { class: "btn-ghost btn-sm", onclick: uiImport }, "Import"),
    el("button", { class: "btn-ghost btn-sm", onclick: () => { if (confirm("Put every appearance setting back to the default?")) { UI = Object.assign({}, UI_DEFAULTS); uiSet("accent", UI.accent); uiSetMode("auto"); buildNav(); route(); } } }, "Reset all"),
  ]));
  const grid = el("div", { class: "ui-ap" });
  const left = el("div", { class: "ui-ap-controls" });
  const preview = uiPreview();
  grid.append(left, el("div", { class: "ui-ap-side" }, preview));
  view.appendChild(grid);
  const sec = (title, sub, ...kids) => { const c = el("div", { class: "card ui-ap-card" }, el("h3", {}, title), sub ? el("div", { class: "meta" }, sub) : null, ...kids); left.appendChild(c); return c; };
  const row = (label, ctl, help) => el("div", { class: "ui-ap-row" }, el("div", {}, el("div", { class: "ui-ap-l" }, label), help ? el("div", { class: "meta" }, help) : null), ctl);
  const redraw = () => { view.innerHTML = ""; renderAppearance(view); };

  // Colours
  const sw = el("div", { class: "ui-swatches" });
  for (const [name, [h, c]] of Object.entries(UI_ACCENTS)) {
    const b = el("button", { type: "button", class: "ui-swatch" + (UI.accent === name ? " on" : ""), title: name, "aria-label": "Accent " + name, "aria-pressed": UI.accent === name ? "true" : "false" });
    b.style.background = `linear-gradient(135deg, oklch(0.62 ${c} ${h}), oklch(0.72 ${Math.min(c, 0.12)} ${(h + 273) % 360}))`;
    b.addEventListener("click", () => { uiSet("accent", name); [...sw.children].forEach((x) => x.classList.remove("on")); b.classList.add("on"); });
    sw.appendChild(b);
  }
  const pick = el("input", { type: "color", class: "ui-color", "aria-label": "Pick any accent colour", value: String(UI.accent).startsWith("#") ? UI.accent : "#6366f1" });
  pick.addEventListener("input", () => { uiSet("accent", pick.value); [...sw.children].forEach((x) => x.classList.remove("on")); });
  const surf = (mode) => {
    const g = el("div", { class: "ui-surfaces" });
    for (const [v, l, d] of UI_SURFACES[mode]) {
      const key = mode === "dark" ? "surfaceDark" : "surfaceLight";
      const b = el("button", { type: "button", class: "ui-surface sf-" + v + (UI[key] === v ? " on" : ""), "aria-pressed": UI[key] === v ? "true" : "false" },
        el("span", { class: "ui-surface-chip" }, el("i", {}), el("i", {}), el("i", {})), el("b", {}, l), el("span", { class: "meta" }, d));
      b.addEventListener("click", () => { uiSet(key, v); if (uiMode() !== mode) uiSetMode(mode); redraw(); });
      g.appendChild(b);
    }
    return g;
  };
  sec("Colours", "Pick light or dark, a background style and an accent colour.",
    row("Light or dark", uiSeg([["auto", "Follow system"], ["dark", "Dark"], ["light", "Light"]], uiMode(), (v) => { uiSetMode(v); redraw(); }, "Light or dark")),
    el("div", { class: "ui-ap-l ui-ap-gap" }, "Dark backgrounds"), surf("dark"),
    el("div", { class: "ui-ap-l ui-ap-gap" }, "Light backgrounds"), surf("light"),
    row("Accent colour", el("div", { class: "ui-accent-row" }, sw, el("label", { class: "ui-color-wrap" }, pick, "Any colour")), "Buttons, links, charts and highlights."),
    row("Background glow", uiCheck(UI.glow, (v) => uiSet("glow", v)), "A soft coloured light behind the pages."));

  // Layout
  sec("Layout and text", "",
    row("Spacing", uiSeg([["compact", "Compact"], ["comfortable", "Comfortable"], ["spacious", "Spacious"]], UI.density, (v) => uiSet("density", v), "Spacing"), "Compact shows more on screen."),
    row("Size", uiRange(UI.scale, (v) => uiSet("scale", v)), "Makes everything bigger or smaller."),
    row("Corners", uiSeg([["sharp", "Sharp"], ["soft", "Soft"], ["round", "Round"]], UI.corners, (v) => uiSet("corners", v), "Corners")),
    row("Font", uiSelect([["system", "System"], ["humanist", "Clean sans"], ["rounded", "Rounded"], ["serif", "Serif"], ["mono", "Monospace"]], UI.font, (v) => uiSet("font", v)), "Fonts that are not on this computer fall back to the system font."),
    row("Side menu", uiSeg([["full", "Icons and names"], ["icons", "Icons only"]], UI.sidebar, (v) => uiSet("sidebar", v), "Side menu")));

  // Motion and charts
  sec("Motion and charts", "",
    row("Animations", uiSeg([["auto", "Follow system"], ["full", "Full"], ["subtle", "Subtle"], ["off", "Off"]], UI.motion, (v) => uiSet("motion", v), "Animations"), "Off removes every movement."),
    row("Time charts", uiSeg([["area", "Area"], ["line", "Line"], ["bars", "Bars"]], UI.chart, (v) => { uiSet("chart", v); preview.replaceWith(uiPreview()); redraw(); }, "Time charts"), "Used on Overview, Search and Dashboards."));

  // Pages
  const startSel = uiSelect(ROUTES.filter((r) => roleAtLeast(ME.role, r.min)).map((r) => [r.path, r.label]), UI.start, (v) => uiSet("start", v));
  const pages = el("div", { class: "ui-pages" });
  for (const r of ROUTES) {
    if (!roleAtLeast(ME.role, r.min) || r.path === "#/appearance") continue;
    const pinned = (UI.pinned || []).includes(r.path), hidden = (UI.hidden || []).includes(r.path);
    const pinB = el("button", { type: "button", class: "btn-ghost btn-sm" + (pinned ? " on" : ""), "aria-pressed": pinned ? "true" : "false" }, pinned ? "Pinned" : "Pin");
    pinB.addEventListener("click", () => { const s = new Set(UI.pinned || []); if (s.has(r.path)) s.delete(r.path); else s.add(r.path); uiSet("pinned", [...s]); buildNav(); redraw(); });
    const showB = uiCheck(!hidden, (v) => { const s = new Set(UI.hidden || []); if (v) s.delete(r.path); else s.add(r.path); uiSet("hidden", [...s]); buildNav(); });
    pages.appendChild(el("div", { class: "ui-page-row" }, navIcon(r.path, r.icon), el("span", {}, r.label), el("span", { class: "meta" }, r.group || ""), showB, pinB));
  }
  sec("Pages", "Choose the first page after sign-in, pin favourites to the top of the menu and hide pages you never use. Hidden pages still open from Ctrl+K.",
    row("Start page", startSel), pages);

  // Overview
  const ov = el("div", { class: "ui-checks" });
  for (const [k, l] of [["health", "Health strip"], ["attention", "Needs your attention"], ["kpis", "Number tiles"], ["visuals", "Safety score and donut charts"], ["map", "Network map"], ["security", "Security section"], ["recon", "Network and recon section"]]) {
    ov.appendChild(el("label", {}, uiCheck(!(UI.ovHide || []).includes(k), (v) => { const s = new Set(UI.ovHide || []); if (v) s.delete(k); else s.add(k); uiSet("ovHide", [...s]); }), l));
  }
  sec("Overview page", "Pick what the Overview shows.", ov);

  sec("Keyboard", "",
    el("div", { class: "ui-keys" }, ...UI_KEYS.map(([k, d]) => el("div", {}, el("span", { class: "ui-kbd-group" }, ...k.split(" ").map((x) => el("kbd", {}, x))), el("span", {}, d)))));
}

function uiCheck(on, onChange) {
  const i = el("input", { type: "checkbox", class: "ui-switch" });
  i.checked = !!on;
  i.addEventListener("change", () => onChange(i.checked));
  return i;
}
function uiSelect(opts, value, onChange) {
  const s = el("select", { class: "ui-select" }, ...opts.map(([v, l]) => el("option", { value: v }, l)));
  s.value = value;
  s.addEventListener("change", () => onChange(s.value));
  return s;
}
function uiRange(value, onChange) {
  const out = el("b", {}, value + "%");
  const r = el("input", { type: "range", min: "80", max: "130", step: "5", value: String(value), "aria-label": "Interface size", class: "ui-range" });
  r.addEventListener("change", () => onChange(Number(r.value)));
  r.addEventListener("input", () => { out.textContent = r.value + "%"; });
  return el("div", { class: "ui-range-wrap" }, r, out);
}

function uiPreview() {
  const days = Array.from({ length: 24 }, (_, i) => ({ x: i, label: `${i}:00`, values: { events: Math.round(60 + 40 * Math.sin(i / 3) + 25 * Math.sin(i * 1.7) + i * 3) } }));
  const chart = UI.chart === "bars" ? renderViz({ kind: "chart", columns: ["hour", "events"], series: ["events"], rows: days.map((d) => ({ hour: d.label, events: d.values.events })) })
    : uiArea(days, ["events"], { height: 150, kind: UI.chart === "line" ? "line" : "area", fmtX: (v) => v + ":00" });
  return el("div", { class: "card ui-preview" },
    el("div", { class: "ui-ap-l" }, "Preview"),
    el("div", { class: "ui-preview-kpis" },
      el("div", { class: "ov-kpi" }, el("div", { class: "ov-kpi-l" }, "Events"), el("div", { class: "ov-kpi-n" }, "12,480"), el("div", { class: "ov-kpi-sub" }, el("span", { class: "ov-delta good" }, "8% vs prev"))),
      el("div", { class: "ov-kpi tone-warn" }, el("div", { class: "ov-kpi-l" }, "Open incidents"), el("div", { class: "ov-kpi-n" }, "3"), el("div", { class: "ov-kpi-sub" }, el("span", {}, "1 high")))),
    chart,
    el("div", { class: "ui-preview-row" }, el("button", { class: "btn-primary btn-sm", type: "button" }, "Primary"), el("button", { class: "btn-ghost btn-sm", type: "button" }, "Secondary"),
      el("span", { class: "badge sev-critical" }, "critical"), el("span", { class: "badge sev-medium" }, "medium"), el("span", { class: "badge sev-low" }, "low")),
    uiDonut([{ key: "Video", count: 42, cls: "cat-video" }, { key: "Social", count: 25, cls: "cat-social" }, { key: "Work", count: 18, cls: "cat-work" }, { key: "AI", count: 9, cls: "cat-ai" }], { label: "lookups", size: 120 }));
}

function uiExport() {
  const blob = new Blob([JSON.stringify({ daru_ui: UI, mode: uiMode() }, null, 2)], { type: "application/json" });
  const a = el("a", { href: URL.createObjectURL(blob), download: "daru-appearance.json" });
  document.body.appendChild(a); a.click(); a.remove();
  setTimeout(() => URL.revokeObjectURL(a.href), 2000);
}
function uiImport() {
  const f = el("input", { type: "file", accept: "application/json,.json" });
  f.addEventListener("change", async () => {
    try {
      const j = JSON.parse(await f.files[0].text());
      const p = j.daru_ui || j;
      const clean = {};
      for (const k of Object.keys(UI_DEFAULTS)) if (k in p && typeof p[k] === typeof UI_DEFAULTS[k]) clean[k] = p[k];
      if (clean.accent && !UI_ACCENTS[clean.accent] && !/^#[0-9a-fA-F]{6}$/.test(clean.accent)) delete clean.accent;
      UI = Object.assign({}, UI_DEFAULTS, clean);
      uiSet("accent", UI.accent);
      if (j.mode === "dark" || j.mode === "light" || j.mode === "auto") uiSetMode(j.mode);
      buildNav(); route(); toast("Appearance imported.", "info");
    } catch (ex) { toast("That file could not be read: " + ex.message, "error"); }
  });
  f.click();
}

// ===================== COMMAND PALETTE =====================
const UI_KEYS = [["Ctrl K", "Open the command palette"], ["?", "Show keyboard shortcuts"], ["g o", "Go to Overview"], ["g s", "Go to Search"], ["g d", "Go to Dashboards"],
  ["g i", "Go to Incidents"], ["g a", "Go to Alerts"], ["g n", "Go to Devices and map"], ["g l", "Go to Live traffic"], ["g r", "Go to Scans and recon"],
  ["g w", "Go to World view"], ["g c", "Go to Control center"], ["g p", "Go to Appearance"], ["t", "Switch light or dark"], ["[", "Collapse or expand the side menu"]];
const UI_GO = { o: "#/overview", s: "#/search", d: "#/dashboards", i: "#/security", a: "#/alerts", n: "#/network", l: "#/live", r: "#/recon", w: "#/world", c: "#/control", p: "#/appearance", g: "#/agents" };

function uiCommands() {
  const cmds = [];
  const can = (min) => ME && roleAtLeast(ME.role, min);
  for (const r of ROUTES) if (can(r.min)) cmds.push({ t: r.label, s: "Page · " + (r.group || ""), k: r.path, go: () => { location.hash = r.path; } });
  const sub = [["#/control/map", "System diagram", "admin"], ["#/control/components", "Components", "admin"], ["#/control/models", "Local models", "admin"], ["#/control/daru", "Daru settings", "admin"],
    ["#/agents/chat", "Try models (chat)", "admin"], ["#/agents/models", "AI models", "admin"], ["#/agents/settings", "Agent settings", "admin"], ["#/agents/talk", "Agent conversations", "admin"]];
  for (const [h, t, min] of sub) if (can(min)) cmds.push({ t, s: "Page · " + (h.startsWith("#/control") ? "Control center" : "Agents"), go: () => { location.hash = h; } });
  cmds.push({ t: "Switch light or dark", s: "Action", key: "t", go: () => uiSetMode(document.documentElement.getAttribute("data-theme") === "dark" ? "light" : "dark") });
  for (const name of Object.keys(UI_ACCENTS)) cmds.push({ t: "Accent colour: " + name, s: "Appearance", go: () => uiSet("accent", name) });
  for (const [v] of UI_SURFACES.dark) cmds.push({ t: "Background: " + v, s: "Appearance", go: () => { uiSet("surfaceDark", v); uiSetMode("dark"); } });
  for (const [v] of UI_SURFACES.light) cmds.push({ t: "Background: " + v, s: "Appearance", go: () => { uiSet("surfaceLight", v); uiSetMode("light"); } });
  cmds.push({ t: "Animations on", s: "Appearance", go: () => uiSet("motion", "full") }, { t: "Animations off", s: "Appearance", go: () => uiSet("motion", "off") });
  cmds.push({ t: "Compact spacing", s: "Appearance", go: () => uiSet("density", "compact") }, { t: "Comfortable spacing", s: "Appearance", go: () => uiSet("density", "comfortable") });
  cmds.push({ t: "Side menu: icons only", s: "Appearance", key: "[", go: () => uiSet("sidebar", "icons") }, { t: "Side menu: icons and names", s: "Appearance", go: () => uiSet("sidebar", "full") });
  cmds.push({ t: "Area charts", s: "Appearance", go: () => { uiSet("chart", "area"); route(); } }, { t: "Bar charts", s: "Appearance", go: () => { uiSet("chart", "bars"); route(); } });
  cmds.push({ t: "Explain mode on or off", s: "Help", go: () => { setExplain(!explainOn()); route(); } });
  cmds.push({ t: "Glossary", s: "Help", go: () => openGlossary() });
  cmds.push({ t: "Keyboard shortcuts", s: "Help", key: "?", go: () => uiShortcuts() });
  cmds.push({ t: "Reload this page's data", s: "Action", go: () => route() });
  cmds.push({ t: "Full screen", s: "Action", go: () => (document.fullscreenElement ? document.exitFullscreen() : document.documentElement.requestFullscreen()).catch(() => {}) });
  cmds.push({ t: "Print or save this page as PDF", s: "Action", go: () => setTimeout(() => window.print(), 200) });
  cmds.push({ t: "Sign out", s: "Account", go: () => { const b = document.getElementById("logout-btn"); if (b) b.click(); } });
  return cmds;
}

function uiFuzzy(q, text) {
  q = q.toLowerCase(); text = text.toLowerCase();
  if (!q) return 1;
  const at = text.indexOf(q);
  if (at >= 0) return 100 - at;
  let i = 0, score = 0, last = -1;
  for (let j = 0; j < text.length && i < q.length; j++) if (text[j] === q[i]) { score += last === j - 1 ? 3 : 1; last = j; i++; }
  return i === q.length ? score : 0;
}

function uiPalette() {
  if (!ME || document.querySelector(".ui-cmdk")) return;
  const dlg = el("dialog", { class: "ui-cmdk", "aria-label": "Command palette" });
  const input = el("input", { type: "text", placeholder: "Type a page, a setting or an action. Or search your logs.", "aria-label": "Command", autocomplete: "off", spellcheck: "false" });
  const list = el("div", { class: "ui-cmdk-list", role: "listbox" });
  const foot = el("div", { class: "ui-cmdk-foot meta" }, el("span", {}, el("kbd", {}, "Up"), el("kbd", {}, "Down"), " move"), el("span", {}, el("kbd", {}, "Enter"), " open"), el("span", {}, el("kbd", {}, "Esc"), " close"));
  dlg.append(el("div", { class: "ui-cmdk-in" }, lineIcon("search", 18), input), list, foot);
  const all = uiCommands();
  let shown = [], sel = 0;
  const run = (c) => { dlg.close(); c.go(); };
  const draw = () => {
    const q = input.value.trim();
    shown = all.map((c) => ({ c, s: uiFuzzy(q, c.t + " " + c.s) })).filter((x) => x.s > 0).sort((a, b) => b.s - a.s).slice(0, 12).map((x) => x.c);
    if (q && roleAtLeast(ME.role, "user")) shown.push({ t: `Search logs for "${q}"`, s: "Search", go: () => { searchState.query = q.startsWith("search ") ? q : "search " + q; location.hash = "#/search"; if (location.hash === "#/search") route(); } });
    sel = Math.min(sel, shown.length - 1);
    list.innerHTML = "";
    shown.forEach((c, i) => {
      const item = el("div", { class: "ui-cmdk-item" + (i === sel ? " on" : ""), role: "option", "aria-selected": i === sel ? "true" : "false" },
        c.k && NAV_ICONS[c.k] ? navIcon(c.k, "") : el("span", { class: "ic" }), el("span", { class: "ui-cmdk-t" }, c.t), el("span", { class: "meta" }, c.s), c.key ? el("kbd", {}, c.key) : null);
      item.addEventListener("click", () => run(c));
      item.addEventListener("pointermove", () => { if (sel !== i) { sel = i; draw(); } });
      list.appendChild(item);
    });
    if (!shown.length) list.appendChild(el("div", { class: "meta ui-cmdk-empty" }, "Nothing matches."));
  };
  input.addEventListener("input", () => { sel = 0; draw(); });
  input.addEventListener("keydown", (e) => {
    if (e.key === "ArrowDown") { e.preventDefault(); sel = (sel + 1) % Math.max(1, shown.length); draw(); list.children[sel] && list.children[sel].scrollIntoView({ block: "nearest" }); }
    else if (e.key === "ArrowUp") { e.preventDefault(); sel = (sel - 1 + shown.length) % Math.max(1, shown.length); draw(); list.children[sel] && list.children[sel].scrollIntoView({ block: "nearest" }); }
    else if (e.key === "Enter" && shown[sel]) { e.preventDefault(); run(shown[sel]); }
  });
  dlg.addEventListener("click", (e) => { if (e.target === dlg) dlg.close(); });
  dlg.addEventListener("close", () => dlg.remove());
  document.body.appendChild(dlg);
  dlg.showModal();
  draw();
  input.focus();
}

function uiShortcuts() {
  const dlg = el("dialog", { class: "modal ui-keys-dlg" }, el("h3", {}, "Keyboard shortcuts"),
    el("div", { class: "ui-keys" }, ...UI_KEYS.map(([k, d]) => el("div", {}, el("span", { class: "ui-kbd-group" }, ...k.split(" ").map((x) => el("kbd", {}, x))), el("span", {}, d)))),
    el("div", { class: "modal-actions" }, el("button", { class: "btn-primary", onclick: () => dlg.close() }, "Close")));
  dlg.addEventListener("close", () => dlg.remove());
  document.body.appendChild(dlg);
  dlg.showModal();
}

let uiG = 0;
document.addEventListener("keydown", (e) => {
  if ((e.ctrlKey || e.metaKey) && !e.altKey && (e.key === "k" || e.key === "K")) { e.preventDefault(); uiPalette(); return; }
  if (!ME || e.ctrlKey || e.metaKey || e.altKey || document.querySelector("dialog[open]")) return;
  const t = e.target;
  if (t && (t.isContentEditable || /^(INPUT|TEXTAREA|SELECT)$/.test(t.tagName))) return;
  if (uiG && Date.now() - uiG < 1200) {
    uiG = 0;
    const h = UI_GO[e.key.toLowerCase()];
    if (h && ROUTES.some((r) => r.path === h && roleAtLeast(ME.role, r.min))) { e.preventDefault(); location.hash = h; }
    return;
  }
  if (e.key === "g") { uiG = Date.now(); return; }
  if (e.key === "?") { e.preventDefault(); uiShortcuts(); }
  else if (e.key === "t") uiSetMode(document.documentElement.getAttribute("data-theme") === "dark" ? "light" : "dark");
  else if (e.key === "[") uiSet("sidebar", UI.sidebar === "icons" ? "full" : "icons");
});

// ===================== MOTION HELPERS =====================
// Buttons get a ripple where they are pressed.
document.addEventListener("pointerdown", (e) => {
  const b = e.target.closest && e.target.closest(".btn-primary, .btn-ghost, .results-tab, .ov-seg button, .nav a");
  if (!b || document.documentElement.dataset.motion !== "full") return;
  const r = b.getBoundingClientRect(), d = Math.max(r.width, r.height) * 2;
  const z = parseFloat(document.body.style.zoom) || 1;
  const s = el("span", { class: "ui-ripple" });
  s.style.width = s.style.height = d + "px";
  s.style.left = (e.clientX / z - r.left / z - d / 2) + "px";
  s.style.top = (e.clientY / z - r.top / z - d / 2) + "px";
  b.appendChild(s);
  setTimeout(() => s.remove(), 650);
});

// uiEnter plays the page entrance after each route change.
function uiEnter(view) {
  view.classList.remove("ui-enter");
  void view.offsetWidth;
  view.classList.add("ui-enter");
}
