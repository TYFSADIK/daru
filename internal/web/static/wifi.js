"use strict";
// Daru Wi-Fi analysis section. Monitor mode, live scanning, capture, authorized
// active testing and cracking, all from the page. Uses app.js globals (el, API,
// toast, pageHead, ovTable, lineIcon, fmtNum, timeAgo, roleAtLeast, ME).
// Every active tool is confined to networks the operator confirms they own.

const WIFI = {
  tab: "adapters", scanId: null, scanTimer: null, jobTimer: null, authorized: false,
  monitor: null, watch: null,
  // Live scan state, kept so the view redraws without refetching or flicker.
  scanData: { aps: [], clients: [] }, scanStats: null, scanRunning: false, scanStart: 0, scanIface: "",
  expanded: new Set(), // BSSIDs whose client list is open
  sort: "power", desc: true, filter: "", secFilter: "all",
};

function wfBytes(n) {
  n = Number(n) || 0;
  return n >= 1 << 30 ? (n / (1 << 30)).toFixed(1) + " GB" : n >= 1 << 20 ? (n / (1 << 20)).toFixed(1) + " MB" : n >= 1024 ? Math.round(n / 1024) + " KB" : n + " B";
}

// wfBars draws a 4-bar signal glyph plus the dBm value, coloured by strength.
function wfSignal(dbm) {
  dbm = Number(dbm) || -100;
  const pct = Math.max(0, Math.min(100, 2 * (dbm + 100))); // -100..-50 -> 0..100
  const cls = pct > 66 ? "good" : pct > 40 ? "warn" : "bad";
  const lit = pct > 80 ? 4 : pct > 55 ? 3 : pct > 30 ? 2 : pct > 5 ? 1 : 0;
  const bars = el("span", { class: "wf-bars wf-" + cls, title: dbm + " dBm" });
  for (let i = 1; i <= 4; i++) bars.appendChild(el("i", { class: i <= lit ? "on" : "", style: "height:" + (3 + i * 2.5) + "px" }));
  return el("span", { class: "wf-sig2" }, bars, el("small", { class: "mono" }, dbm === -100 ? "–" : dbm + ""));
}

const WF_SEC = {
  open: { label: "Open", cls: "sev-high", tip: "No encryption — anyone can read traffic" },
  wep: { label: "WEP", cls: "sev-high", tip: "WEP is broken and recoverable in minutes" },
  wpa: { label: "WPA", cls: "sev-medium", tip: "Legacy WPA (TKIP); weak" },
  wpa2: { label: "WPA2", cls: "sev-low", tip: "WPA2 — standard home/office security" },
  wpa3: { label: "WPA3", cls: "sev-low", tip: "WPA3 — strongest consumer security" },
};
function wfSecBadge(ap) {
  const s = WF_SEC[ap.security] || WF_SEC.wpa2;
  const detail = [ap.privacy, ap.cipher, ap.auth].filter((x) => x && x !== "").join(" ");
  return el("span", { class: "badge " + s.cls, title: (detail || s.label) + " · " + s.tip }, s.label);
}
const wfBandBadge = (b) => b ? el("span", { class: "badge wf-band wf-band-" + (b[0] === "2" ? "24" : b[0] === "5" ? "5" : "6") }, b) : null;

async function renderWifi(view) {
  wfStopTimers();
  view.appendChild(pageHead("Wi-Fi analysis", "Monitor mode, live scanning, capture, authorized testing and password recovery, from a monitor-capable adapter"));
  if (!roleAtLeast(ME.role, "admin")) { view.appendChild(el("div", { class: "empty" }, "Wi-Fi analysis is for administrators.")); return; }
  const tabs = el("div", { class: "results-tabs", style: "margin-bottom:14px" });
  const body = el("div", {});
  const defs = [["adapters", "Adapters & monitor"], ["scan", "Scan"], ["capture", "Captures"], ["attacks", "Active testing"], ["defense", "Defense & kill switch"], ["crack", "Password recovery"], ["tools", "Tools"]];
  const wanted = (location.hash.split("/")[2] || "").split("?")[0].toLowerCase();
  WIFI.tab = defs.some(([t]) => t === wanted) ? wanted : "adapters";
  function draw() {
    wfStopTimers();
    body.innerHTML = "";
    ({ adapters: wfAdapters, scan: wfScan, capture: wfCaptures, attacks: wfAttacks, defense: wfDefense, crack: wfCrack, tools: wfTools }[WIFI.tab] || wfAdapters)(body);
    [...tabs.children].forEach((c) => c.classList.toggle("active", c.dataset.t === WIFI.tab));
  }
  for (const [t, l] of defs) {
    const b = el("button", { class: "results-tab", onclick: () => { WIFI.tab = t; history.replaceState(null, "", "#/wifi/" + t); draw(); } }, l);
    b.dataset.t = t; tabs.appendChild(b);
  }
  view.appendChild(tabs); view.appendChild(body); draw();
}

function wfStopTimers() {
  for (const k of ["scanTimer", "jobTimer", "watch"]) { if (WIFI[k]) { clearInterval(WIFI[k]); WIFI[k] = null; } }
}

async function wfGetStatus() { return API.get("/api/wifi"); }

// wfStatTile is a compact figure tile, matching the Overview KPIs.
function wfStatTile(label, value, tone, sub) {
  return el("div", { class: "ov-kpi" + (tone ? " tone-" + tone : "") },
    el("div", { class: "ov-kpi-l" }, label),
    el("div", { class: "ov-kpi-n" }, typeof value === "number" ? fmtNum(value) : value),
    sub ? el("div", { class: "ov-kpi-sub" }, el("span", {}, sub)) : null);
}

// ---------- Adapters & monitor ----------
async function wfAdapters(body) {
  body.appendChild(el("div", { class: "notice" }, "Wi-Fi tools need an adapter that supports monitor mode and, usually, this app running with administrator rights. Put the USB adapter into monitor mode here; your normal Wi-Fi card keeps your internet."));
  const wrap = el("div", {}); body.appendChild(wrap);
  async function load() {
    let st;
    try { st = await wfGetStatus(); } catch (ex) { wrap.innerHTML = ""; wrap.appendChild(el("div", { class: "empty" }, ex.message)); return; }
    WIFI.monitor = st.monitor;
    wrap.innerHTML = "";
    const ready = st.adapters.filter((a) => a.monitor_ready).length;
    const mon = st.adapters.filter((a) => a.mode === "monitor").length;
    wrap.appendChild(el("div", { class: "ov-kpis", style: "margin-bottom:14px" },
      wfStatTile("Adapters", st.adapters.length),
      wfStatTile("Monitor capable", ready, ready ? "" : "warn"),
      wfStatTile("In monitor mode", mon, mon ? "" : "muted"),
      wfStatTile("Wi-Fi tools", (st.tools.filter((t) => t.installed).length) + " / " + st.tools.length)));
    if (!st.adapters.length) wrap.appendChild(el("div", { class: "empty" }, "No wireless adapters found. Plug in a monitor-mode USB adapter."));
    for (const a of st.adapters) wrap.appendChild(wfAdapterCard(a, load));
    wrap.appendChild(wfJobsPanel());
    wfPollJobs();
  }
  load();
}

function wfAdapterCard(a, reload) {
  const mon = a.mode === "monitor";
  const badges = el("div", { class: "wf-badges" },
    el("span", { class: "badge " + (mon ? "sev-low" : "sev-info") }, mon ? "monitor mode" : (a.mode || "?")),
    a.monitor_ready ? el("span", { class: "badge sev-low" }, "monitor capable") : el("span", { class: "badge sev-high" }, "no monitor mode"),
    a.usb ? el("span", { class: "badge sev-info" }, "USB") : null,
    a.carries_internet ? el("span", { class: "badge sev-medium" }, "carrying internet") : null);
  const info = el("div", { class: "wf-adapter-info" },
    el("div", {}, el("span", { class: "meta" }, "Driver"), el("b", {}, a.driver || "?")),
    el("div", {}, el("span", { class: "meta" }, "Chipset / phy"), el("b", { class: "mono" }, a.phy || "?")),
    el("div", {}, el("span", { class: "meta" }, "Address"), el("b", { class: "mono" }, a.mac || "?")),
    el("div", {}, el("span", { class: "meta" }, "Bands"), el("b", {}, (a.bands || []).join(", ") || "?")),
    el("div", {}, el("span", { class: "meta" }, "Channel"), el("b", {}, a.channel ? String(a.channel) + (wfBandFor(a.channel) ? " · " + wfBandFor(a.channel) : "") : "-")),
    el("div", {}, el("span", { class: "meta" }, "Modes"), el("b", { style: "font-size:12px" }, (a.modes || []).join(", ") || "?")),
    a.connected ? el("div", {}, el("span", { class: "meta" }, "Connected to"), el("b", {}, a.connected)) : null);
  const actions = el("div", { class: "toolbar", style: "gap:8px;flex-wrap:wrap;margin:0" });
  const act = (path, label, primary) => {
    const btn = el("button", { class: (primary ? "btn-primary" : "btn-ghost") + " btn-sm" }, label);
    btn.addEventListener("click", async () => {
      if (a.carries_internet && path === "/api/wifi/monitor/start" && !confirm(a.iface + " looks like it is carrying your internet. Monitor mode will cut its connection. Continue?")) return;
      btn.disabled = true;
      try { const r = await API.post(path, { iface: a.iface }); toast(label + ": done", "info"); if (r.log) wfShowLog(label, r.log); reload(); }
      catch (ex) { toast(ex.message, "error"); if (ex.data && ex.data.log) wfShowLog(label + " failed", ex.message + "\n\n" + ex.data.log); btn.disabled = false; }
    });
    return btn;
  };
  if (a.monitor_ready && !mon) actions.appendChild(act("/api/wifi/monitor/start", "Start monitor mode", true));
  if (mon) actions.appendChild(act("/api/wifi/monitor/stop", "Stop monitor mode"));
  const macSel = el("select", { class: "ui-select" }, el("option", { value: "random" }, "Random address"), el("option", { value: "permanent" }, "Restore original"));
  const macBtn = el("button", { class: "btn-ghost btn-sm" }, "Change address");
  macBtn.addEventListener("click", async () => {
    macBtn.disabled = true;
    try { const r = await API.post("/api/wifi/mac", { iface: a.iface, mode: macSel.value }); toast("Address changed", "info"); if (r.log) wfShowLog("macchanger", r.log); reload(); }
    catch (ex) { toast(ex.message, "error"); macBtn.disabled = false; }
  });
  actions.append(macSel, macBtn);
  if (mon) actions.appendChild(el("a", { class: "btn-ghost btn-sm", href: "#/wifi/scan" }, "Scan with this adapter →"));
  return el("div", { class: "card wf-adapter" }, el("div", { class: "wf-adapter-head" }, el("b", { class: "mono" }, a.iface), badges), info, actions);
}

function wfBandFor(ch) { ch = Number(ch) || 0; return ch <= 0 ? "" : ch <= 14 ? "2.4 GHz" : ch <= 177 ? "5 GHz" : "6 GHz"; }

// ---------- Scan ----------
async function wfScan(body) {
  let st; try { st = await wfGetStatus(); } catch (ex) { body.appendChild(el("div", { class: "empty" }, ex.message)); return; }
  const mons = st.adapters.filter((a) => a.mode === "monitor");
  if (!mons.length) { body.appendChild(el("div", { class: "notice" }, "No adapter is in monitor mode yet. ", el("a", { href: "#/wifi/adapters" }, "Set one up on the Adapters tab."))); return; }

  const ifaceSel = el("select", { class: "ui-select" }, ...mons.map((a) => el("option", { value: a.iface }, a.iface)));
  const bandSel = el("select", { class: "ui-select", title: "Which band to sweep" }, el("option", { value: "" }, "All bands"), el("option", { value: "bg" }, "2.4 GHz"), el("option", { value: "a" }, "5 GHz"));
  const chIn = el("input", { type: "number", min: "0", max: "196", placeholder: "lock ch", style: "width:92px", "aria-label": "Lock to one channel", title: "Lock to one channel (optional) — catches more from a single network" });
  const start = el("button", { class: "btn-primary" }, "Start scan");
  const stop = el("button", { class: "btn-ghost", disabled: "" }, "Stop");
  const live = el("span", { class: "wf-live" });
  body.appendChild(el("div", { class: "toolbar", style: "gap:8px;flex-wrap:wrap;margin-bottom:12px" },
    el("span", { class: "meta" }, "Adapter"), ifaceSel, bandSel, chIn, start, stop, live));

  // Headline figures.
  const statRow = el("div", { class: "ov-kpis", style: "margin-bottom:14px;display:none" });
  body.appendChild(statRow);

  // Filter / sort controls (static — never rebuilt, so typing is not interrupted).
  const search = el("input", { placeholder: "Filter by name, address or vendor…", style: "min-width:220px;flex:1", "aria-label": "Filter networks" });
  search.addEventListener("input", () => { WIFI.filter = search.value.trim().toLowerCase(); wfRedrawScan(apBox, clBox, statRow); });
  const sortSel = el("select", { class: "ui-select", "aria-label": "Sort by" },
    ...[["power", "Strongest signal"], ["essid", "Name"], ["channel", "Channel"], ["clients", "Most devices"], ["data", "Most traffic"], ["beacons", "Most beacons"]].map(([v, l]) => el("option", { value: v }, l)));
  sortSel.value = WIFI.sort;
  sortSel.addEventListener("change", () => { WIFI.sort = sortSel.value; wfRedrawScan(apBox, clBox, statRow); });
  const secSel = el("select", { class: "ui-select", "aria-label": "Security filter" },
    ...[["all", "All security"], ["insecure", "Insecure only (Open/WEP)"], ["open", "Open only"], ["wpa2", "WPA2"], ["wpa3", "WPA3"]].map(([v, l]) => el("option", { value: v }, l)));
  secSel.value = WIFI.secFilter;
  secSel.addEventListener("change", () => { WIFI.secFilter = secSel.value; wfRedrawScan(apBox, clBox, statRow); });
  const controls = el("div", { class: "toolbar wf-scan-controls", style: "gap:8px;flex-wrap:wrap;display:none" }, search, sortSel, secSel);
  body.appendChild(controls);

  const apBox = el("div", { class: "card" }, el("div", { class: "meta" }, "Start a scan to see nearby networks. Leave the channel blank to sweep every channel, or lock one to catch more from a single network."));
  const clBox = el("div", { class: "card", style: "display:none" });
  body.append(apBox, clBox);
  const jobs = wfJobsPanel(); body.appendChild(jobs); wfPollJobs();

  const setLive = () => {
    if (!WIFI.scanId) { live.textContent = ""; return; }
    const secs = Math.max(0, Math.round((Date.now() - WIFI.scanStart) / 1000));
    live.innerHTML = "";
    live.append(el("span", { class: "wf-dot" + (WIFI.scanRunning ? " on" : "") }),
      el("span", { class: "meta" }, WIFI.scanRunning ? "Listening · " + wfDur(secs) : "Stopped"));
  };

  start.addEventListener("click", async () => {
    try {
      const r = await API.post("/api/wifi/scan", { iface: ifaceSel.value, channel: Number(chIn.value) || 0, band: bandSel.value });
      WIFI.scanId = r.job; WIFI.scanRunning = true; WIFI.scanStart = Date.now(); WIFI.scanIface = ifaceSel.value;
      WIFI.scanData = { aps: [], clients: [] }; WIFI.expanded = new Set();
      start.disabled = true; stop.disabled = false; controls.style.display = "flex"; statRow.style.display = "grid";
      apBox.innerHTML = ""; apBox.appendChild(el("div", { class: "spinner" }, "Listening for beacons…"));
      setLive();
      WIFI.scanTimer = setInterval(async () => { await wfScanTick(); wfRedrawScan(apBox, clBox, statRow); setLive(); }, 2000);
    } catch (ex) { toast(ex.message, "error"); }
  });
  stop.addEventListener("click", async () => {
    if (WIFI.scanId) { try { await API.post("/api/wifi/jobs/" + WIFI.scanId + "/cancel", {}); } catch (_) {} }
    if (WIFI.scanTimer) { clearInterval(WIFI.scanTimer); WIFI.scanTimer = null; }
    WIFI.scanRunning = false; start.disabled = false; stop.disabled = true; setLive();
  });
}

function wfDur(secs) {
  const m = Math.floor(secs / 60), s = secs % 60;
  return m ? m + "m " + String(s).padStart(2, "0") + "s" : s + "s";
}

// wfScanTick fetches the latest snapshot into WIFI state.
async function wfScanTick() {
  if (!WIFI.scanId) return;
  let r; try { r = await API.get("/api/wifi/scan/" + WIFI.scanId); } catch (_) { return; }
  WIFI.scanData = r.result || { aps: [], clients: [] };
  WIFI.scanStats = r.stats || null;
  WIFI.scanRunning = !!r.running;
  if (!r.running && WIFI.scanTimer) { clearInterval(WIFI.scanTimer); WIFI.scanTimer = null; }
}

// wfRedrawScan rebuilds the tables from WIFI.scanData, preserving the user's
// sort/filter choices, the open rows and the table scroll position.
function wfRedrawScan(apBox, clBox, statRow) {
  const data = WIFI.scanData || { aps: [], clients: [] };
  const aps = data.aps || [], clients = data.clients || [];
  const essidByBssid = {}; for (const ap of aps) essidByBssid[ap.bssid] = ap.essid;

  // Stats.
  if (statRow) {
    const s = WIFI.scanStats || {};
    statRow.innerHTML = "";
    statRow.append(
      wfStatTile("Networks", s.aps || aps.length),
      wfStatTile("Devices", s.clients != null ? s.clients : clients.length),
      wfStatTile("Insecure", s.insecure || 0, (s.insecure ? "bad" : "muted"), (s.open || 0) + " open · " + (s.wep || 0) + " WEP"),
      wfStatTile("2.4 / 5 / 6 GHz", (s.band_24 || 0) + " / " + (s.band_5 || 0) + " / " + (s.band_6 || 0)),
      wfStatTile("Strongest", (s.strongest ? s.strongest + " dBm" : "–")));
  }

  // Filter + sort.
  const f = WIFI.filter, sf = WIFI.secFilter;
  let list = aps.filter((ap) => {
    if (f && !((ap.essid || "").toLowerCase().includes(f) || (ap.bssid || "").toLowerCase().includes(f) || (ap.vendor || "").toLowerCase().includes(f))) return false;
    if (sf === "insecure") return ap.security === "open" || ap.security === "wep";
    if (sf === "open") return ap.security === "open";
    if (sf === "wpa2") return ap.security === "wpa2";
    if (sf === "wpa3") return ap.security === "wpa3";
    return true;
  });
  const key = WIFI.sort;
  list.sort((a, b) => {
    if (key === "essid") return (a.essid || "￿").localeCompare(b.essid || "￿");
    return (Number(b[key]) || 0) - (Number(a[key]) || 0);
  });

  const wrap = apBox.querySelector(".ov-table-wrap");
  const keepScroll = wrap ? wrap.scrollTop : 0;
  apBox.innerHTML = "";
  apBox.appendChild(el("div", { class: "wf-sec-h" },
    el("h3", {}, "Access points"),
    el("span", { class: "meta" }, list.length + (list.length !== aps.length ? " of " + aps.length : "") + " shown" + (WIFI.scanRunning ? " · live" : " · stopped"))));
  if (!aps.length) { apBox.appendChild(el("div", { class: "meta" }, WIFI.scanRunning ? "Nothing yet — give it a few seconds. Switch to All bands to sweep." : "No networks seen.")); }
  else if (!list.length) apBox.appendChild(el("div", { class: "meta" }, "No networks match this filter."));
  else {
    const table = el("table", { class: "grid ov-table wf-ap-table" },
      el("tr", {}, ...["Network", "Signal", "Ch", "Band", "Security", "Devices", "Beacons", "Data", "Seen", ""].map((h) => el("th", {}, h))));
    for (const ap of list) {
      const open = WIFI.expanded.has(ap.bssid);
      const kids = clients.filter((c) => c.bssid === ap.bssid);
      const nameCell = el("td", {}, el("div", { class: "wf-apname" },
        el("b", {}, ap.essid || el("span", { class: "meta" }, "(hidden)")),
        el("div", { class: "meta mono" }, ap.bssid),
        ap.vendor ? el("div", { class: "wf-vendor" }, ap.vendor) : null));
      const expBtn = kids.length
        ? el("button", { class: "btn-ghost btn-sm wf-exp" + (open ? " open" : "") }, String(kids.length))
        : el("span", { class: "meta" }, ap.clients || 0);
      if (kids.length) expBtn.addEventListener("click", () => {
        if (WIFI.expanded.has(ap.bssid)) WIFI.expanded.delete(ap.bssid); else WIFI.expanded.add(ap.bssid);
        wfRedrawScan(apBox, clBox, statRow);
      });
      const tr = el("tr", { class: "wf-ap-row" + (open ? " expanded" : "") },
        nameCell,
        el("td", {}, wfSignal(ap.power)),
        el("td", { class: "mono" }, String(ap.channel || "-")),
        el("td", {}, wfBandBadge(ap.band) || "-"),
        el("td", {}, wfSecBadge(ap)),
        el("td", {}, expBtn),
        el("td", { class: "num mono" }, fmtNum(ap.beacons || 0)),
        el("td", { class: "num mono" }, fmtNum(ap.data || 0)),
        el("td", { class: "meta" }, wfSeen(ap)),
        el("td", {}, wfApActions(ap)));
      table.appendChild(tr);
      if (open) {
        const inner = el("td", { colspan: "10" }, wfClientMini(kids));
        table.appendChild(el("tr", { class: "wf-ap-clients" }, inner));
      }
    }
    const tw = el("div", { class: "ov-table-wrap" }, table); apBox.appendChild(tw); tw.scrollTop = keepScroll;
  }

  // Unassociated / all clients.
  if (clBox) {
    const unassoc = clients.filter((c) => !c.bssid || c.bssid === "(not associated)");
    clBox.style.display = clients.length ? "block" : "none";
    clBox.innerHTML = "";
    clBox.appendChild(el("div", { class: "wf-sec-h" }, el("h3", {}, "Devices"),
      el("span", { class: "meta" }, clients.length + " seen · " + unassoc.length + " roaming")));
    if (clients.length) clBox.appendChild(ovTable(["Device", "Vendor", "Signal", "Connected to", "Packets", "Probing for"], clients.slice().sort((a, b) => b.power - a.power).map((c) => ({
      cells: [el("span", { class: "mono" }, c.mac), c.vendor || el("span", { class: "meta" }, "?"), wfSignal(c.power),
        c.bssid && c.bssid !== "(not associated)" ? el("span", {}, essidByBssid[c.bssid] || el("span", { class: "mono" }, c.bssid)) : el("span", { class: "meta" }, "roaming"),
        fmtNum(c.packets || 0), (c.probes || []).join(", ") || el("span", { class: "meta" }, "—")],
    }))));
  }
}

function wfSeen(ap) {
  if (!ap.last_seen && !ap.first_seen) return "—";
  const t = ap.last_seen || ap.first_seen;
  try { return timeAgo(t); } catch (_) { return t; }
}

// wfClientMini renders the devices attached to one AP, inside its expanded row.
function wfClientMini(kids) {
  if (!kids.length) return el("div", { class: "meta" }, "No associated devices seen.");
  const box = el("div", { class: "wf-client-mini" });
  box.appendChild(el("div", { class: "meta", style: "margin-bottom:4px" }, kids.length + " connected device" + (kids.length > 1 ? "s" : "")));
  for (const c of kids.slice().sort((a, b) => b.power - a.power)) {
    box.appendChild(el("div", { class: "wf-cm-row" },
      el("span", { class: "mono" }, c.mac),
      el("span", { class: "meta" }, c.vendor || ""),
      wfSignal(c.power),
      el("span", { class: "meta mono" }, fmtNum(c.packets || 0) + " pkts")));
  }
  return box;
}

function wfApActions(ap) {
  const iface = WIFI.scanIface;
  const box = el("div", { class: "wf-row-actions" });
  const cap = el("button", { class: "btn-ghost btn-sm", title: "Record frames from this network to catch a handshake" }, "Capture");
  cap.addEventListener("click", async () => {
    try { const r = await API.post("/api/wifi/capture", { iface, bssid: ap.bssid, channel: ap.channel, essid: ap.essid }); toast("Capturing on " + (ap.essid || ap.bssid), "info"); wfOpenJob(r.job); }
    catch (ex) { toast(ex.message, "error"); }
  });
  box.appendChild(cap);
  const de = el("button", { class: "btn-ghost btn-sm wf-off", title: "Deauthentication test (authorized networks only)" }, "Deauth");
  de.addEventListener("click", () => wfConfirmActive("Deauthentication test against " + (ap.essid || ap.bssid), () => API.post("/api/wifi/deauth", { iface, bssid: ap.bssid, count: 0, engine: "aireplay", authorized: true }).then((r) => wfOpenJob(r.job))));
  box.appendChild(de);
  const wps = el("button", { class: "btn-ghost btn-sm wf-off", title: "WPS PIN test (authorized networks only)" }, "WPS");
  wps.addEventListener("click", () => wfConfirmActive("WPS PIN test against " + (ap.essid || ap.bssid), () => API.post("/api/wifi/wps", { iface, bssid: ap.bssid, channel: ap.channel, tool: "reaver", pixie: true, authorized: true }).then((r) => wfOpenJob(r.job))));
  box.appendChild(wps);
  return box;
}

// ---------- Captures ----------
async function wfCaptures(body) {
  let st; try { st = await wfGetStatus(); } catch (ex) { body.appendChild(el("div", { class: "empty" }, ex.message)); return; }
  body.appendChild(el("div", { class: "notice" }, "Captured handshakes and PMKIDs are saved here. Convert one to a hashcat file, then recover the password on the Password recovery tab. Captures are stored in " + st.captures_dir + "."));
  const mon = (st.adapters.find((a) => a.mode === "monitor") || {}).iface;
  const bar = el("div", { class: "toolbar", style: "gap:8px;margin-bottom:10px" });
  if (mon) {
    const pm = el("button", { class: "btn-ghost wf-off" }, "Capture PMKIDs (" + mon + ")");
    pm.addEventListener("click", () => wfConfirmActive("PMKID capture on " + mon, () => API.post("/api/wifi/pmkid", { iface: mon, authorized: true }).then((r) => wfOpenJob(r.job))));
    bar.appendChild(pm);
  } else bar.appendChild(el("span", { class: "meta" }, "Put an adapter in monitor mode to capture."));
  body.appendChild(bar);
  const box = el("div", { class: "card" }); body.appendChild(box);
  function load() {
    wfGetStatus().then((s) => {
      box.innerHTML = "";
      box.appendChild(el("div", { class: "wf-sec-h" }, el("h3", {}, "Saved captures"), el("span", { class: "meta" }, (s.captures.length || 0) + " file" + (s.captures.length === 1 ? "" : "s"))));
      if (!s.captures.length) { box.appendChild(el("div", { class: "meta" }, "No captures yet. Capture a handshake from the Scan tab.")); return; }
      box.appendChild(ovTable(["File", "Type", "Network", "Status", "Size", "When", "Actions"], s.captures.map((c) => ({
        cells: [el("span", { class: "mono" }, c.name), el("span", { class: "badge sev-info" }, c.kind),
          c.essid || el("span", { class: "meta" }, "—"),
          c.handshake ? el("span", { class: "badge sev-low" }, "handshake") : c.pmkid ? el("span", { class: "badge sev-low" }, "PMKID") : el("span", { class: "meta" }, "check"),
          wfBytes(c.size), timeAgo(c.modified), wfCapActions(c, load)],
      }))));
    }).catch((ex) => { box.innerHTML = ""; box.appendChild(el("div", { class: "empty" }, ex.message)); });
  }
  load();
  body.appendChild(wfJobsPanel()); wfPollJobs();
}

function wfCapActions(c, reload) {
  const box = el("div", { class: "wf-row-actions" });
  const inspect = el("button", { class: "btn-ghost btn-sm", title: "Check whether this file holds a usable handshake" }, "Check");
  inspect.addEventListener("click", async () => {
    inspect.disabled = true;
    try { const r = await API.post("/api/wifi/captures/" + encodeURIComponent(c.name) + "/inspect", {}); toast(r.handshake ? "Usable handshake found" : r.pmkid ? "PMKID present" : "No handshake found yet", r.handshake || r.pmkid ? "info" : "error"); reload(); }
    catch (ex) { toast(ex.message, "error"); } finally { inspect.disabled = false; }
  });
  const conv = el("button", { class: "btn-ghost btn-sm", title: "Make a hashcat 22000 file" }, "Convert");
  conv.addEventListener("click", async () => { try { const r = await API.post("/api/wifi/captures/" + encodeURIComponent(c.name) + "/convert", {}); wfShowLog("Convert", r.log); reload(); } catch (ex) { toast(ex.message, "error"); } });
  const crack = el("a", { class: "btn-ghost btn-sm", href: "#/wifi/crack?cap=" + encodeURIComponent(c.name) }, "Crack");
  const dl = el("a", { class: "btn-ghost btn-sm", href: "/api/wifi/captures/" + encodeURIComponent(c.name) + "/download" }, "Download");
  const del = el("button", { class: "btn-ghost btn-sm" }, "Delete");
  del.addEventListener("click", async () => { if (!confirm("Delete " + c.name + "?")) return; try { await API.del("/api/wifi/captures/" + encodeURIComponent(c.name)); reload(); } catch (ex) { toast(ex.message, "error"); } });
  box.append(inspect, conv, crack, dl, del);
  return box;
}

// ---------- Active testing ----------
async function wfAttacks(body) {
  let st; try { st = await wfGetStatus(); } catch (ex) { body.appendChild(el("div", { class: "empty" }, ex.message)); return; }
  const mon = (st.adapters.find((a) => a.mode === "monitor") || {}).iface;
  body.appendChild(el("div", { class: "notice wf-warn" }, el("b", {}, "Authorized testing only. "), "Use these against networks you own or have written permission to test. Every action is recorded in the audit log. The agents' account can never run them."));
  if (!mon) { body.appendChild(el("div", { class: "notice" }, "Put an adapter in monitor mode first on the Adapters tab.")); return; }
  const gate = el("label", { class: "wf-gate" }, wfCheck((v) => { WIFI.authorized = v; }), el("span", {}, "I own this network, or I have written permission to test it."));
  body.appendChild(gate);
  const grid = el("div", { class: "cards" }); body.appendChild(grid);
  const card = (title, desc, ...kids) => grid.appendChild(el("div", { class: "card" }, el("h3", {}, title), el("div", { class: "meta", style: "margin-bottom:8px" }, desc), ...kids));
  const dB = el("input", { placeholder: "AP address (BSSID)", class: "mono", style: "width:100%;margin-bottom:6px" });
  const dC = el("input", { placeholder: "one device (optional)", class: "mono", style: "width:100%;margin-bottom:6px" });
  const dCount = el("input", { type: "number", value: "0", title: "0 = continuous", style: "width:90px" });
  const dEng = el("select", { class: "ui-select" }, el("option", { value: "aireplay" }, "aireplay-ng"), el("option", { value: "mdk4" }, "MDK4"));
  const dBtn = el("button", { class: "btn-primary btn-sm" }, "Start deauth test");
  dBtn.addEventListener("click", () => wfRunActive(mon, { path: "/api/wifi/deauth", b: { iface: mon, bssid: dB.value.trim(), client: dC.value.trim(), count: Number(dCount.value) || 0, engine: dEng.value } }, "Deauth"));
  card("Deauthentication test", "Measure how your network and its devices cope with deauth frames.", dB, dC, el("div", { class: "toolbar", style: "gap:8px;margin:0" }, el("span", { class: "meta" }, "Frames"), dCount, dEng, dBtn));
  const washBtn = el("button", { class: "btn-ghost btn-sm" }, "Scan for WPS");
  washBtn.addEventListener("click", () => wfRunActive(mon, { path: "/api/wifi/wps/scan", b: { iface: mon } }, "WPS scan", true));
  const wB = el("input", { placeholder: "AP address (BSSID)", class: "mono", style: "width:100%;margin:6px 0" });
  const wTool = el("select", { class: "ui-select" }, el("option", { value: "reaver" }, "Reaver"), el("option", { value: "bully" }, "Bully"));
  const wPix = wfCheck(() => {}, true);
  const wBtn = el("button", { class: "btn-primary btn-sm" }, "Start WPS test");
  wBtn.addEventListener("click", () => wfRunActive(mon, { path: "/api/wifi/wps", b: { iface: mon, bssid: wB.value.trim(), tool: wTool.value, pixie: wPix.checked } }, "WPS test"));
  card("WPS testing", "Find WPS-enabled APs and test PIN strength on one you own.", washBtn, wB, el("div", { class: "toolbar", style: "gap:8px;margin:0" }, wTool, el("label", { class: "wf-inline" }, wPix, "pixie-dust"), wBtn));
  const bBtn = el("button", { class: "btn-primary btn-sm" }, "Start beacon flood");
  bBtn.addEventListener("click", () => wfRunActive(mon, { path: "/api/wifi/beacon", b: { iface: mon } }, "Beacon flood"));
  card("Beacon flood", "Flood the air with fake SSIDs to see how your devices and APs react (MDK4).", bBtn);
  const rB = el("input", { placeholder: "your AP address (BSSID)", class: "mono", style: "width:100%;margin-bottom:6px" });
  const rC = el("input", { placeholder: "one device (optional)", class: "mono", style: "width:100%;margin-bottom:6px" });
  const rRounds = el("input", { type: "number", value: "64", min: "1", max: "1024", title: "rounds (capped at 1024)", style: "width:90px" });
  const rEng = el("select", { class: "ui-select" }, el("option", { value: "aireplay" }, "aireplay-ng"), el("option", { value: "mdk4" }, "MDK4"));
  const rBtn = el("button", { class: "btn-primary btn-sm" }, "Run resilience test");
  rBtn.addEventListener("click", () => wfRunActive(mon, { path: "/api/wifi/resilience", b: { iface: mon, bssid: rB.value.trim(), client: rC.value.trim(), rounds: Number(rRounds.value) || 64, engine: rEng.value } }, "Resilience test"));
  card("Resilience self-test", "A short, bounded deauth burst against your own AP to measure how fast clients reconnect. Unlike the raw deauth test it will not run endlessly — the burst is capped.", rB, rC, el("div", { class: "toolbar", style: "gap:8px;margin:0" }, el("span", { class: "meta" }, "Rounds"), rRounds, rEng, rBtn));
  body.appendChild(wfJobsPanel()); wfPollJobs();
}

async function wfRunActive(mon, req, label, allowNoGate) {
  if (!allowNoGate && !WIFI.authorized) { toast("Tick the authorization box first.", "error"); return; }
  try { const r = await API.post(req.path, Object.assign({ authorized: true }, req.b)); toast(label + " started", "info"); if (r.job) wfOpenJob(r.job); }
  catch (ex) { toast(ex.message, "error"); }
}
function wfConfirmActive(label, run) {
  const dlg = el("dialog", { class: "modal" }, el("h3", {}, "Authorized testing"), el("p", { class: "modal-sub" }, label + ". Only do this on a network you own or are allowed to test. This is recorded."),
    el("label", { class: "wf-inline", style: "margin:8px 0" }, (() => { const c = wfCheck(() => {}); dlg._chk = c; return c; })(), "I own this network or am authorized to test it."),
    el("div", { class: "modal-actions" }, el("button", { class: "btn-ghost", onclick: () => dlg.close() }, "Cancel"),
      el("button", { class: "btn-primary", onclick: async () => { if (!dlg._chk.checked) { toast("Tick the box to confirm.", "error"); return; } dlg.close(); try { await run(); toast("Started", "info"); } catch (ex) { toast(ex.message, "error"); } } }, "Run")));
  dlg.addEventListener("close", () => dlg.remove());
  document.body.appendChild(dlg); dlg.showModal();
}

// ---------- Defense & kill switch ----------
async function wfDefense(body) {
  let st; try { st = await wfGetStatus(); } catch (ex) { body.appendChild(el("div", { class: "empty" }, ex.message)); return; }
  const mon = (st.adapters.find((a) => a.mode === "monitor") || {}).iface;

  // Kill switch — only ever touches radios on this host.
  body.appendChild(el("div", { class: "notice wf-warn" }, el("b", {}, "Kill switch. "),
    "Turns the Wi-Fi radios on this machine off or on. It can only affect this host — it cannot reach anyone else's device. If you manage Daru over Wi-Fi, turning the radio off will cut your own connection."));
  const radioCard = el("div", { class: "card" }, el("h3", {}, "Radio kill switch"));
  const radioBox = el("div", { class: "wf-radios" });
  radioCard.appendChild(radioBox);
  const offAll = el("button", { class: "btn-danger btn-sm" }, "Turn all Wi-Fi off");
  const onAll = el("button", { class: "btn-primary btn-sm" }, "Turn all Wi-Fi back on");
  radioCard.appendChild(el("div", { class: "toolbar", style: "gap:8px;margin:12px 0 0" }, offAll, onAll));
  body.appendChild(radioCard);

  async function loadRadios() {
    radioBox.innerHTML = "";
    let r; try { r = await API.get("/api/wifi/radio"); } catch (ex) { radioBox.appendChild(el("div", { class: "meta" }, ex.message)); return; }
    const radios = r.radios || [];
    if (!radios.length) { radioBox.appendChild(el("div", { class: "meta" }, "No Wi-Fi radios found on this host.")); return; }
    for (const rd of radios) {
      const row = el("div", { class: "wf-radio" },
        el("span", { class: "wf-job-ico" }, lineIcon("shield", 16)),
        el("span", { class: "wf-apname" }, rd.iface || rd.device, el("span", { class: "wf-vendor" }, " " + rd.device)),
        el("span", { class: "badge " + (rd.blocked ? "sev-high" : "sev-low") }, rd.blocked ? "radio off" : "radio on"),
        rd.hard ? el("span", { class: "meta" }, "hardware switch — software can't change it") : null,
        el("span", { style: "flex:1" }),
        el("button", { class: "btn-ghost btn-sm", disabled: rd.hard || null, onclick: () => toggleRadio(rd.iface, !rd.blocked) }, rd.blocked ? "Turn on" : "Turn off"));
      radioBox.appendChild(row);
    }
  }
  async function toggleRadio(iface, block) {
    try { await API.post("/api/wifi/radio", { iface: iface || "", block }); toast(block ? "Radio off" : "Radio on", "info"); } catch (ex) { toast(ex.message, "error"); }
    loadRadios();
  }
  offAll.addEventListener("click", () => wfConfirmActive("This turns off every Wi-Fi radio on this machine, cutting any network it serves or uses", async () => { await API.post("/api/wifi/radio", { block: true }); loadRadios(); }));
  onAll.addEventListener("click", async () => { try { await API.post("/api/wifi/radio", { block: false }); toast("Wi-Fi back on", "info"); } catch (ex) { toast(ex.message, "error"); } loadRadios(); });
  loadRadios();

  // Jamming / deauth-flood detector — passive, transmits nothing.
  const detCard = el("div", { class: "card" }, el("h3", {}, "Jamming / deauth-flood detector"),
    el("div", { class: "meta", style: "margin-bottom:10px" }, "Listens on a monitor interface for the deauthentication and disassociation frames a jammer uses to knock devices off a network. It only listens — it transmits nothing. By default it hops across every channel the adapter supports so it catches a flood anywhere; lock it to one channel to watch a single network. When a flood is seen the job below shows a verdict with the likely source address."));
  if (!mon) {
    detCard.appendChild(el("div", { class: "notice" }, "Put an adapter in monitor mode first on the Adapters tab to run the detector."));
  } else {
    const dCh = el("input", { type: "number", min: "0", max: "196", value: "0", title: "0 = hop all channels", style: "width:90px" });
    const dBtn = el("button", { class: "btn-primary btn-sm" }, "Start detector on " + mon);
    dBtn.addEventListener("click", async () => { try { const r = await API.post("/api/wifi/detect", { iface: mon, channel: Number(dCh.value) || 0 }); toast("Detector listening", "info"); if (r.job) wfOpenJob(r.job); } catch (ex) { toast(ex.message, "error"); } });
    detCard.appendChild(el("div", { class: "toolbar", style: "gap:8px;margin:0" }, el("span", { class: "meta" }, "Channel"), dCh, el("span", { class: "meta" }, "(0 = hop all)"), dBtn));
  }
  body.appendChild(detCard);
  body.appendChild(wfJobsPanel()); wfPollJobs();
}

// ---------- Password recovery ----------
async function wfCrack(body) {
  let st; try { st = await wfGetStatus(); } catch (ex) { body.appendChild(el("div", { class: "empty" }, ex.message)); return; }
  body.appendChild(el("div", { class: "notice" }, "Recover a Wi-Fi password from a captured handshake or PMKID with a wordlist. Hashcat uses your graphics card when it can; the others use the processor."));
  const q = new URLSearchParams((location.hash.split("?")[1] || ""));
  const capSel = el("select", { class: "ui-select", style: "min-width:240px" }, ...(st.captures || []).map((c) => el("option", { value: c.name }, c.name + (c.handshake ? " ✓handshake" : c.pmkid ? " ✓PMKID" : ""))));
  if (q.get("cap")) capSel.value = q.get("cap");
  const eng = el("select", { class: "ui-select" }, el("option", { value: "aircrack" }, "Aircrack-ng"), el("option", { value: "hashcat" }, "Hashcat (22000 file)"), el("option", { value: "cowpatty" }, "coWPAtty"), el("option", { value: "john" }, "John the Ripper"));
  const wl = el("select", { class: "ui-select", style: "min-width:200px" }, ...(st.wordlists || []).map((w) => el("option", { value: w.name }, w.name + " (" + wfBytes(w.size) + ")")));
  const essid = el("input", { placeholder: "network name (for coWPAtty)", style: "width:200px" });
  const go = el("button", { class: "btn-primary" }, "Start");
  go.addEventListener("click", async () => {
    if (!capSel.value) { toast("No capture selected.", "error"); return; }
    if (!wl.value) { toast("Add a wordlist below first.", "error"); return; }
    try { const r = await API.post("/api/wifi/crack", { engine: eng.value, capture: capSel.value, wordlist: wl.value, essid: essid.value.trim() }); toast("Cracking started", "info"); wfOpenJob(r.job); }
    catch (ex) { toast(ex.message, "error"); }
  });
  body.appendChild(el("div", { class: "card" }, el("h3", {}, "Recover a password"),
    el("div", { class: "toolbar", style: "gap:8px;flex-wrap:wrap;margin-top:8px;margin-bottom:0" }, el("span", { class: "meta" }, "Capture"), capSel, eng, wl, essid, go),
    st.captures.length ? null : el("div", { class: "meta", style: "margin-top:6px" }, "No captures yet. Catch a handshake on the Scan tab.")));
  const wlBox = el("div", { class: "card" }); body.appendChild(wlBox);
  function loadWL() {
    wfGetStatus().then((s) => {
      wlBox.innerHTML = "";
      wlBox.appendChild(el("div", { class: "wf-sec-h" }, el("h3", {}, "Wordlists"), el("span", { class: "meta" }, (s.wordlists.length || 0) + " available")));
      const up = el("input", { type: "file", style: "display:none" });
      up.addEventListener("change", async () => {
        const fd = new FormData(); fd.append("file", up.files[0]);
        const tok = csrfToken();
        try { await fetch("/api/wifi/wordlists", { method: "POST", body: fd, headers: tok ? { "X-Daru-CSRF": tok } : {} }).then((r) => { if (!r.ok) throw new Error("upload failed"); }); toast("Uploaded", "info"); loadWL(); }
        catch (ex) { toast(ex.message, "error"); }
      });
      const upBtn = el("button", { class: "btn-ghost btn-sm" }, "Upload a wordlist");
      upBtn.addEventListener("click", () => up.click());
      wlBox.append(el("div", { class: "toolbar", style: "gap:8px;margin:6px 0" }, upBtn, up));
      if (s.wordlists.length) wlBox.appendChild(ovTable(["Name", "Size", "Source", ""], s.wordlists.map((w) => ({
        cells: [el("span", { class: "mono" }, w.name), wfBytes(w.size), w.system ? "system" : "yours",
          w.system ? "" : (() => { const d = el("button", { class: "btn-ghost btn-sm" }, "Delete"); d.addEventListener("click", async () => { try { await API.del("/api/wifi/wordlists/" + encodeURIComponent(w.name)); loadWL(); } catch (ex) { toast(ex.message, "error"); } }); return d; })()],
      }))));
      const mn = el("input", { type: "number", value: "8", style: "width:70px" }), mx = el("input", { type: "number", value: "8", style: "width:70px" });
      const cs = el("input", { placeholder: "characters (default a-z0-9)", style: "width:220px" }), nm = el("input", { placeholder: "name", style: "width:140px" });
      const cb = el("button", { class: "btn-ghost btn-sm" }, "Generate with Crunch");
      cb.addEventListener("click", async () => { try { const r = await API.post("/api/wifi/crunch", { min: Number(mn.value), max: Number(mx.value), charset: cs.value, name: nm.value }); wfShowLog("Crunch", r.log); loadWL(); } catch (ex) { toast(ex.message, "error"); } });
      wlBox.appendChild(el("div", { class: "wf-crunch" }, el("span", { class: "meta" }, "Make one"), el("span", { class: "meta" }, "length"), mn, el("span", { class: "meta" }, "to"), mx, cs, nm, cb));
    });
  }
  loadWL();
  body.appendChild(wfJobsPanel()); wfPollJobs();
}

// ---------- Tools ----------
async function wfTools(body) {
  let st; try { st = await wfGetStatus(); } catch (ex) { body.appendChild(el("div", { class: "empty" }, ex.message)); return; }
  const missing = st.tools.filter((t) => !t.installed).length;
  body.appendChild(el("div", { class: "ov-kpis", style: "margin-bottom:14px" },
    wfStatTile("Tools", st.tools.length),
    wfStatTile("Installed", st.tools.length - missing, missing ? "" : ""),
    wfStatTile("Missing", missing, missing ? "warn" : "muted")));
  const head = el("div", { class: "notice" }, missing ? (missing + " of " + st.tools.length + " tools are not installed. Install them in one step below (needs your password), then come back.") : "All Wi-Fi tools are installed.");
  body.appendChild(head);
  const inst = el("button", { class: "btn-primary btn-sm" }, "Show install command");
  inst.addEventListener("click", async () => { const r = await API.get("/api/wifi/install"); wfShowLog("Run this once, as root", r.script, true); });
  body.appendChild(el("div", { class: "toolbar", style: "margin-bottom:12px" }, inst));
  const mon = (st.adapters.find((a) => a.mode === "monitor") || {}).iface;
  const byGroup = {};
  for (const t of st.tools) (byGroup[t.group] = byGroup[t.group] || []).push(t);
  for (const g of st.groups) {
    const list = byGroup[g]; if (!list) continue;
    body.appendChild(el("h3", { class: "section-title" }, g));
    const grid = el("div", { class: "cards" });
    for (const t of list) grid.appendChild(wfToolCard(t, mon));
    body.appendChild(grid);
  }
  body.appendChild(wfJobsPanel()); wfPollJobs();
}

function wfToolCard(t, mon) {
  const badges = el("div", { class: "wf-badges" },
    el("span", { class: "badge " + (t.installed ? "sev-low" : "sev-info") }, t.installed ? "installed" : "not installed"),
    t.offensive ? el("span", { class: "badge sev-medium", title: "Active tool; authorized use only" }, "active") : null,
    t.needs_monitor ? el("span", { class: "badge sev-info" }, "monitor") : null);
  const actions = el("div", { class: "toolbar", style: "gap:6px;margin:8px 0 0;flex-wrap:wrap" });
  if (t.installed && ["kismet", "bettercap", "wifite", "horst", "wavemon", "airgeddon", "fern", "wifiphisher", "eaphammer", "hostapd-wpe"].includes(t.id)) {
    const launch = el("button", { class: "btn-ghost btn-sm" }, "Launch");
    launch.addEventListener("click", () => {
      const run = () => API.post("/api/wifi/framework", { id: t.id, iface: mon, authorized: true }).then((r) => wfOpenJob(r.job));
      if (t.offensive) wfConfirmActive("Launch " + t.name, run); else run().then(() => toast("Started", "info")).catch((ex) => toast(ex.message, "error"));
    });
    actions.appendChild(launch);
  }
  if (t.web_ui) actions.appendChild(el("a", { class: "btn-ghost btn-sm", href: t.web_ui, target: "_blank", rel: "noopener noreferrer" }, "Open " + t.web_ui));
  if (!t.installed) actions.appendChild(el("span", { class: "meta" }, "from " + t.source));
  return el("div", { class: "card wf-tool" }, el("div", { class: "wf-adapter-head" }, el("b", {}, t.name), badges), el("div", { class: "meta" }, t.desc), actions);
}

// ---------- jobs panel ----------
function wfCheck(onChange, checked) {
  const i = el("input", { type: "checkbox", class: "ui-switch" });
  if (checked) i.checked = true;
  i.addEventListener("change", () => onChange(i.checked));
  return i;
}
const WF_JOB_ICON = { scan: "radar", capture: "doc", pmkid: "doc", deauth: "bolt", wps: "lock", crack: "lock", framework: "blocks", wash: "radar", beacon: "bolt", resilience: "shield", detect: "radar" };
function wfJobsPanel() {
  const box = el("div", { class: "card wf-jobs", id: "wf-jobs" }, el("div", { class: "spinner" }, "..."));
  return box;
}
function wfPollJobs() {
  const render = async () => {
    const box = document.getElementById("wf-jobs"); if (!box) { if (WIFI.jobTimer) clearInterval(WIFI.jobTimer); return; }
    let r; try { r = await API.get("/api/wifi/jobs"); } catch (_) { return; }
    const jobs = r.jobs || [];
    const running = jobs.filter((j) => j.running).length;
    box.innerHTML = "";
    box.appendChild(el("div", { class: "wf-sec-h" }, el("h3", {}, "Jobs"),
      el("span", { class: "meta" }, running ? running + " running" : jobs.length ? "idle" : "")));
    if (!jobs.length) { box.appendChild(el("div", { class: "meta" }, "No jobs yet. Scans, captures and tests appear here.")); return; }
    for (const j of jobs.slice(0, 14)) {
      const state = j.running ? "running" : j.error ? "error" : "done";
      const secs = j.started ? Math.max(0, Math.round(((j.finished && !j.running ? new Date(j.finished) : new Date()) - new Date(j.started)) / 1000)) : 0;
      const row = el("div", { class: "wf-job" + (j.running ? " on" : "") },
        el("span", { class: "wf-job-ico" }, lineIcon(WF_JOB_ICON[j.kind] || "bolt", 16)),
        el("span", { class: "badge " + (j.running ? "sev-info" : j.error ? "sev-high" : "sev-low") }, state),
        el("span", { class: "wf-job-t" }, j.title, j.error ? el("span", { class: "wf-job-err" }, " — " + j.error) : j.result ? el("span", { class: "wf-job-r" }, " · " + j.result) : null),
        el("span", { class: "meta mono", title: "elapsed" }, wfDur(secs)),
        el("span", { class: "meta" }, timeAgo(j.started)),
        el("button", { class: "btn-ghost btn-sm", onclick: () => wfOpenJob(j.id) }, "Log"),
        j.running ? el("button", { class: "btn-ghost btn-sm", onclick: async () => { try { await API.post("/api/wifi/jobs/" + j.id + "/cancel", {}); toast("Stopping", "info"); } catch (_) {} } }, "Stop") : null);
      box.appendChild(row);
    }
  };
  render();
  WIFI.jobTimer = setInterval(render, 2500);
}
async function wfOpenJob(id) {
  const pre = el("pre", { class: "wf-log mono" }, "Loading…");
  const sub = el("div", { class: "meta", style: "margin-bottom:6px" });
  const stopBtn = el("button", { class: "btn-ghost", onclick: async () => { try { await API.post("/api/wifi/jobs/" + id + "/cancel", {}); toast("Stopped", "info"); } catch (_) {} } }, "Stop job");
  const dlg = el("dialog", { class: "modal wf-log-dlg" }, el("h3", {}, "Job output"), sub, pre,
    el("div", { class: "modal-actions" }, stopBtn, el("button", { class: "btn-primary", onclick: () => dlg.close() }, "Close")));
  let timer = null, stick = true;
  pre.addEventListener("scroll", () => { stick = pre.scrollTop + pre.clientHeight >= pre.scrollHeight - 20; });
  const tick = async () => {
    try {
      const r = await API.get("/api/wifi/jobs/" + id);
      pre.textContent = (r.lines || []).join("\n") || "(no output yet)";
      if (stick) pre.scrollTop = pre.scrollHeight;
      if (r.job) {
        const secs = r.job.started ? Math.round(((r.job.finished && !r.job.running ? new Date(r.job.finished) : new Date()) - new Date(r.job.started)) / 1000) : 0;
        sub.textContent = (r.job.running ? "running · " : r.job.error ? "error · " : "finished · ") + wfDur(Math.max(0, secs)) + (r.job.target ? " · " + r.job.target : "");
        if (!r.job.running) { stopBtn.disabled = true; if (timer) { clearInterval(timer); timer = null; } }
      }
    } catch (_) {}
  };
  dlg.addEventListener("close", () => { if (timer) clearInterval(timer); dlg.remove(); });
  document.body.appendChild(dlg); dlg.showModal(); tick(); timer = setInterval(tick, 1200);
}
function wfShowLog(title, text, copyable) {
  const pre = el("pre", { class: "wf-log mono" }, text);
  const actions = el("div", { class: "modal-actions" });
  if (copyable) { const c = el("button", { class: "btn-ghost" }, "Copy"); c.addEventListener("click", () => { navigator.clipboard && navigator.clipboard.writeText(text); toast("Copied", "info"); }); actions.appendChild(c); }
  const dlg = el("dialog", { class: "modal wf-log-dlg" }, el("h3", {}, title), pre, actions);
  actions.appendChild(el("button", { class: "btn-primary", onclick: () => dlg.close() }, "Close"));
  dlg.addEventListener("close", () => dlg.remove());
  document.body.appendChild(dlg); dlg.showModal();
}
