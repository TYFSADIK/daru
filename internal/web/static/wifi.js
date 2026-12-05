"use strict";
// Daru Wi-Fi analysis section. Monitor mode, live scanning, capture, authorized
// active testing and cracking, all from the page. Uses app.js globals (el, API,
// toast, pageHead, ovTable, lineIcon, fmtNum, timeAgo, roleAtLeast, ME).
// Every active tool is confined to networks the operator confirms they own.

const WIFI = { tab: "adapters", scanId: null, scanTimer: null, jobTimer: null, authorized: false, monitor: null, watch: null };

function wfBytes(n) {
  n = Number(n) || 0;
  return n >= 1 << 30 ? (n / (1 << 30)).toFixed(1) + " GB" : n >= 1 << 20 ? (n / (1 << 20)).toFixed(1) + " MB" : n >= 1024 ? Math.round(n / 1024) + " KB" : n + " B";
}
// wfSignal draws a small signal strength bar from a dBm power value.
function wfSignal(dbm) {
  dbm = Number(dbm) || -100;
  const pct = Math.max(0, Math.min(100, 2 * (dbm + 100))); // -100..-50 -> 0..100
  const cls = pct > 66 ? "good" : pct > 33 ? "warn" : "bad";
  return el("span", { class: "wf-sig wf-" + cls, title: dbm + " dBm" }, el("i", { style: "width:" + pct + "%" }), el("small", {}, dbm));
}
const wfEnc = (ap) => [ap.privacy, ap.cipher, ap.auth].filter((x) => x && x !== "").join(" ") || "Open";

async function renderWifi(view) {
  wfStopTimers();
  view.appendChild(pageHead("Wi-Fi analysis", "Monitor mode, scanning, capture, authorized testing and password recovery, from a monitor-capable adapter"));
  if (!roleAtLeast(ME.role, "admin")) { view.appendChild(el("div", { class: "empty" }, "Wi-Fi analysis is for administrators.")); return; }
  const tabs = el("div", { class: "results-tabs", style: "margin-bottom:14px" });
  const body = el("div", {});
  const defs = [["adapters", "Adapters & monitor"], ["scan", "Scan"], ["capture", "Captures"], ["attacks", "Active testing"], ["crack", "Password recovery"], ["tools", "Tools"]];
  const wanted = (location.hash.split("/")[2] || "").split("?")[0].toLowerCase();
  WIFI.tab = defs.some(([t]) => t === wanted) ? wanted : "adapters";
  function draw() {
    wfStopTimers();
    body.innerHTML = "";
    ({ adapters: wfAdapters, scan: wfScan, capture: wfCaptures, attacks: wfAttacks, crack: wfCrack, tools: wfTools }[WIFI.tab] || wfAdapters)(body);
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

// ---------- Adapters & monitor ----------
async function wfAdapters(body) {
  body.appendChild(el("div", { class: "notice" }, "Wi-Fi tools need an adapter that supports monitor mode and, usually, this app running with administrator rights. Put the USB adapter into monitor mode here; your normal Wi-Fi card keeps your internet."));
  const wrap = el("div", {}); body.appendChild(wrap);
  async function load() {
    let st;
    try { st = await wfGetStatus(); } catch (ex) { wrap.innerHTML = ""; wrap.appendChild(el("div", { class: "empty" }, ex.message)); return; }
    WIFI.monitor = st.monitor;
    wrap.innerHTML = "";
    if (!st.adapters.length) { wrap.appendChild(el("div", { class: "empty" }, "No wireless adapters found. Plug in a monitor-mode USB adapter.")); }
    for (const a of st.adapters) wrap.appendChild(wfAdapterCard(a, load));
    wrap.appendChild(wfJobsPanel());
    wfPollJobs();
  }
  load();
}

function wfAdapterCard(a, reload) {
  const mon = a.mode === "monitor";
  const badges = el("div", { class: "wf-badges" },
    el("span", { class: "badge " + (mon ? "sev-low" : "sev-info") }, a.mode || "?"),
    a.monitor_ready ? el("span", { class: "badge sev-low" }, "monitor capable") : el("span", { class: "badge sev-high" }, "no monitor mode"),
    a.usb ? el("span", { class: "badge sev-info" }, "USB") : null,
    a.carries_internet ? el("span", { class: "badge sev-medium" }, "carrying internet") : null);
  const info = el("div", { class: "wf-adapter-info" },
    el("div", {}, el("span", { class: "meta" }, "Driver"), el("b", {}, a.driver || "?")),
    el("div", {}, el("span", { class: "meta" }, "Address"), el("b", { class: "mono" }, a.mac || "?")),
    el("div", {}, el("span", { class: "meta" }, "Bands"), el("b", {}, (a.bands || []).join(", ") || "?")),
    el("div", {}, el("span", { class: "meta" }, "Channel"), el("b", {}, a.channel ? String(a.channel) : "-")),
    a.connected ? el("div", {}, el("span", { class: "meta" }, "Connected"), el("b", {}, a.connected)) : null);
  const actions = el("div", { class: "toolbar", style: "gap:8px;flex-wrap:wrap" });
  const act = (path, label) => {
    const btn = el("button", { class: "btn-ghost btn-sm" }, label);
    btn.addEventListener("click", async () => {
      if (a.carries_internet && path === "/api/wifi/monitor/start" && !confirm(a.iface + " looks like it is carrying your internet. Monitor mode will cut its connection. Continue?")) return;
      btn.disabled = true;
      try { const r = await API.post(path, { iface: a.iface }); toast(label + ": done", "info"); if (r.log) wfShowLog(label, r.log); reload(); }
      catch (ex) { toast(ex.message, "error"); if (ex.data && ex.data.log) wfShowLog(label + " failed", ex.message + "\n\n" + ex.data.log); btn.disabled = false; }
    });
    return btn;
  };
  if (a.monitor_ready && !mon) actions.appendChild(act("/api/wifi/monitor/start", "Start monitor mode"));
  if (mon) actions.appendChild(act("/api/wifi/monitor/stop", "Stop monitor mode"));
  // MAC changer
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

// ---------- Scan ----------
async function wfScan(body) {
  let st; try { st = await wfGetStatus(); } catch (ex) { body.appendChild(el("div", { class: "empty" }, ex.message)); return; }
  const mons = st.adapters.filter((a) => a.mode === "monitor");
  if (!mons.length) { body.appendChild(el("div", { class: "notice" }, "No adapter is in monitor mode yet. ", el("a", { href: "#/wifi/adapters" }, "Set one up on the Adapters tab."))); return; }
  const ifaceSel = el("select", { class: "ui-select" }, ...mons.map((a) => el("option", { value: a.iface }, a.iface)));
  const bandSel = el("select", { class: "ui-select" }, el("option", { value: "" }, "All channels"), el("option", { value: "bg" }, "2.4 GHz"), el("option", { value: "a" }, "5 GHz"));
  const chIn = el("input", { type: "number", min: "0", max: "196", placeholder: "lock channel", style: "width:110px", "aria-label": "Lock channel" });
  const start = el("button", { class: "btn-primary" }, "Start scan");
  const stop = el("button", { class: "btn-ghost", disabled: "" }, "Stop");
  body.appendChild(el("div", { class: "toolbar", style: "gap:8px;flex-wrap:wrap;margin-bottom:10px" },
    el("span", { class: "meta" }, "Adapter"), ifaceSel, bandSel, chIn, start, stop));
  const apBox = el("div", { class: "card" }, el("div", { class: "meta" }, "Start a scan to see nearby networks."));
  const clBox = el("div", { class: "card" });
  body.append(apBox, clBox);
  start.addEventListener("click", async () => {
    try {
      const r = await API.post("/api/wifi/scan", { iface: ifaceSel.value, channel: Number(chIn.value) || 0, band: bandSel.value });
      WIFI.scanId = r.job; start.disabled = true; stop.disabled = false;
      apBox.innerHTML = ""; apBox.appendChild(el("div", { class: "spinner" }, "Listening..."));
      WIFI.scanTimer = setInterval(() => wfScanTick(apBox, clBox, ifaceSel.value), 2000);
    } catch (ex) { toast(ex.message, "error"); }
  });
  stop.addEventListener("click", async () => {
    if (WIFI.scanId) { try { await API.post("/api/wifi/jobs/" + WIFI.scanId + "/cancel", {}); } catch (_) {} }
    wfStopTimers(); start.disabled = false; stop.disabled = true;
  });
}

async function wfScanTick(apBox, clBox, iface) {
  if (!WIFI.scanId) return;
  let r; try { r = await API.get("/api/wifi/scan/" + WIFI.scanId); } catch (_) { return; }
  const aps = (r.result.aps || []).slice().sort((a, b) => b.power - a.power);
  const cls = (r.result.clients || []).slice().sort((a, b) => b.power - a.power);
  apBox.innerHTML = "";
  apBox.appendChild(el("div", { class: "wf-sec-h" }, el("h3", {}, "Access points"), el("span", { class: "meta" }, aps.length + " seen" + (r.running ? " · listening" : " · stopped"))));
  if (!aps.length) { apBox.appendChild(el("div", { class: "meta" }, "Nothing yet. Give it a few seconds; switch to All channels to sweep.")); }
  else apBox.appendChild(ovTable(["Network", "Signal", "Ch", "Security", "Clients", "Data", "Actions"], aps.map((ap) => ({
    cells: [
      el("div", {}, el("b", {}, ap.essid), el("div", { class: "meta mono" }, ap.bssid)),
      wfSignal(ap.power), String(ap.channel), wfEnc(ap), String(ap.clients || 0), fmtNum(ap.data || 0),
      wfApActions(ap, iface),
    ],
  }))));
  clBox.innerHTML = "";
  clBox.appendChild(el("div", { class: "wf-sec-h" }, el("h3", {}, "Devices (clients)"), el("span", { class: "meta" }, cls.length + " seen")));
  if (cls.length) clBox.appendChild(ovTable(["Device", "Signal", "Connected to", "Packets", "Looking for"], cls.map((c) => ({
    cells: [el("span", { class: "mono" }, c.mac), wfSignal(c.power), el("span", { class: "mono" }, c.bssid || "-"), fmtNum(c.packets || 0), (c.probes || []).join(", ")],
  }))));
}

function wfApActions(ap, iface) {
  const box = el("div", { class: "wf-row-actions" });
  const cap = el("button", { class: "btn-ghost btn-sm", title: "Record frames from this network to catch a handshake" }, "Capture");
  cap.addEventListener("click", async () => {
    try { const r = await API.post("/api/wifi/capture", { iface, bssid: ap.bssid, channel: ap.channel, essid: ap.essid }); toast("Capturing on " + ap.essid, "info"); wfOpenJob(r.job); }
    catch (ex) { toast(ex.message, "error"); }
  });
  box.appendChild(cap);
  const de = el("button", { class: "btn-ghost btn-sm wf-off", title: "Deauthentication test (authorized networks only)" }, "Deauth");
  de.addEventListener("click", () => wfConfirmActive("Deauthentication test against " + ap.essid, () => API.post("/api/wifi/deauth", { iface, bssid: ap.bssid, count: 0, engine: "aireplay", authorized: true }).then((r) => wfOpenJob(r.job))));
  box.appendChild(de);
  const wps = el("button", { class: "btn-ghost btn-sm wf-off", title: "WPS PIN test (authorized networks only)" }, "WPS");
  wps.addEventListener("click", () => wfConfirmActive("WPS PIN test against " + ap.essid, () => API.post("/api/wifi/wps", { iface, bssid: ap.bssid, channel: ap.channel, tool: "reaver", pixie: true, authorized: true }).then((r) => wfOpenJob(r.job))));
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
  }
  body.appendChild(bar);
  const box = el("div", { class: "card" }); body.appendChild(box);
  function load() {
    wfGetStatus().then((s) => {
      box.innerHTML = "";
      if (!s.captures.length) { box.appendChild(el("div", { class: "meta" }, "No captures yet. Capture a handshake from the Scan tab.")); return; }
      box.appendChild(ovTable(["File", "Type", "Size", "When", "Actions"], s.captures.map((c) => ({
        cells: [el("span", { class: "mono" }, c.name), c.kind, wfBytes(c.size), timeAgo(c.modified), wfCapActions(c, load)],
      }))));
    }).catch((ex) => { box.innerHTML = ""; box.appendChild(el("div", { class: "empty" }, ex.message)); });
  }
  load();
  body.appendChild(wfJobsPanel()); wfPollJobs();
}

function wfCapActions(c, reload) {
  const box = el("div", { class: "wf-row-actions" });
  const inspect = el("button", { class: "btn-ghost btn-sm" }, "Check");
  inspect.addEventListener("click", async () => {
    inspect.disabled = true;
    try { const r = await API.post("/api/wifi/captures/" + encodeURIComponent(c.name) + "/inspect", {}); toast(r.handshake ? "Usable handshake found" : r.pmkid ? "PMKID present" : "No handshake found yet", r.handshake || r.pmkid ? "info" : "error"); }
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
  // Authorization gate
  const gate = el("label", { class: "wf-gate" }, wfCheck((v) => { WIFI.authorized = v; }), el("span", {}, "I own this network, or I have written permission to test it."));
  body.appendChild(gate);
  const grid = el("div", { class: "cards" }); body.appendChild(grid);
  const card = (title, desc, ...kids) => grid.appendChild(el("div", { class: "card" }, el("h3", {}, title), el("div", { class: "meta", style: "margin-bottom:8px" }, desc), ...kids));
  // Deauth
  const dB = el("input", { placeholder: "AP address (BSSID)", class: "mono", style: "width:100%;margin-bottom:6px" });
  const dC = el("input", { placeholder: "one device (optional)", class: "mono", style: "width:100%;margin-bottom:6px" });
  const dCount = el("input", { type: "number", value: "0", title: "0 = continuous", style: "width:90px" });
  const dEng = el("select", { class: "ui-select" }, el("option", { value: "aireplay" }, "aireplay-ng"), el("option", { value: "mdk4" }, "MDK4"));
  const dBtn = el("button", { class: "btn-primary btn-sm" }, "Start deauth test");
  dBtn.addEventListener("click", () => wfRunActive(mon, { path: "/api/wifi/deauth", b: { iface: mon, bssid: dB.value.trim(), client: dC.value.trim(), count: Number(dCount.value) || 0, engine: dEng.value } }, "Deauth"));
  card("Deauthentication test", "Measure how your network and its devices cope with deauth frames.", dB, dC, el("div", { class: "toolbar", style: "gap:8px" }, el("span", { class: "meta" }, "Frames"), dCount, dEng, dBtn));
  // WPS
  const washBtn = el("button", { class: "btn-ghost btn-sm" }, "Scan for WPS");
  washBtn.addEventListener("click", () => wfRunActive(mon, { path: "/api/wifi/wps/scan", b: { iface: mon } }, "WPS scan", true));
  const wB = el("input", { placeholder: "AP address (BSSID)", class: "mono", style: "width:100%;margin:6px 0" });
  const wTool = el("select", { class: "ui-select" }, el("option", { value: "reaver" }, "Reaver"), el("option", { value: "bully" }, "Bully"));
  const wPix = wfCheck(() => {}, true);
  const wBtn = el("button", { class: "btn-primary btn-sm" }, "Start WPS test");
  wBtn.addEventListener("click", () => wfRunActive(mon, { path: "/api/wifi/wps", b: { iface: mon, bssid: wB.value.trim(), tool: wTool.value, pixie: wPix.checked } }, "WPS test"));
  card("WPS testing", "Find WPS-enabled APs and test PIN strength on one you own.", washBtn, wB, el("div", { class: "toolbar", style: "gap:8px" }, wTool, el("label", { class: "wf-inline" }, wPix, "pixie-dust"), wBtn));
  // Beacon flood
  const bBtn = el("button", { class: "btn-primary btn-sm" }, "Start beacon flood");
  bBtn.addEventListener("click", () => wfRunActive(mon, { path: "/api/wifi/beacon", b: { iface: mon } }, "Beacon flood"));
  card("Beacon flood", "Flood the air with fake SSIDs to see how your devices and APs react (MDK4).", bBtn);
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

// ---------- Password recovery ----------
async function wfCrack(body) {
  let st; try { st = await wfGetStatus(); } catch (ex) { body.appendChild(el("div", { class: "empty" }, ex.message)); return; }
  body.appendChild(el("div", { class: "notice" }, "Recover a Wi-Fi password from a captured handshake or PMKID with a wordlist. Hashcat uses your graphics card when it can; the others use the processor."));
  const q = new URLSearchParams((location.hash.split("?")[1] || ""));
  const capSel = el("select", { class: "ui-select", style: "min-width:240px" }, ...(st.captures || []).map((c) => el("option", { value: c.name }, c.name)));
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
    el("div", { class: "toolbar", style: "gap:8px;flex-wrap:wrap;margin-top:8px" }, el("span", { class: "meta" }, "Capture"), capSel, eng, wl, essid, go),
    st.captures.length ? null : el("div", { class: "meta", style: "margin-top:6px" }, "No captures yet. Catch a handshake on the Scan tab.")));
  // Wordlists
  const wlBox = el("div", { class: "card" }); body.appendChild(wlBox);
  function loadWL() {
    wfGetStatus().then((s) => {
      wlBox.innerHTML = "";
      wlBox.appendChild(el("h3", {}, "Wordlists"));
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
      // crunch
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
  const actions = el("div", { class: "toolbar", style: "gap:6px;margin-top:8px;flex-wrap:wrap" });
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
function wfJobsPanel() {
  const box = el("div", { class: "card wf-jobs", id: "wf-jobs" }, el("div", { class: "spinner" }, "..."));
  return box;
}
function wfPollJobs() {
  const render = async () => {
    const box = document.getElementById("wf-jobs"); if (!box) { if (WIFI.jobTimer) clearInterval(WIFI.jobTimer); return; }
    let r; try { r = await API.get("/api/wifi/jobs"); } catch (_) { return; }
    const jobs = r.jobs || [];
    box.innerHTML = "";
    box.appendChild(el("div", { class: "wf-sec-h" }, el("h3", {}, "Jobs"), el("span", { class: "meta" }, jobs.filter((j) => j.running).length + " running")));
    if (!jobs.length) { box.appendChild(el("div", { class: "meta" }, "No jobs yet.")); return; }
    for (const j of jobs.slice(0, 12)) {
      const row = el("div", { class: "wf-job" + (j.running ? " on" : "") },
        el("span", { class: "badge " + (j.running ? "sev-info" : j.error ? "sev-high" : "sev-low") }, j.running ? "running" : j.error ? "error" : "done"),
        el("span", { class: "wf-job-t" }, j.title), j.result ? el("span", { class: "wf-job-r" }, j.result) : null,
        el("span", { class: "meta" }, timeAgo(j.started)),
        el("button", { class: "btn-ghost btn-sm", onclick: () => wfOpenJob(j.id) }, "Log"),
        j.running ? el("button", { class: "btn-ghost btn-sm", onclick: async () => { try { await API.post("/api/wifi/jobs/" + j.id + "/cancel", {}); } catch (_) {} } }, "Stop") : null);
      box.appendChild(row);
    }
  };
  render();
  WIFI.jobTimer = setInterval(render, 2500);
}
async function wfOpenJob(id) {
  const pre = el("pre", { class: "wf-log mono" }, "Loading...");
  const dlg = el("dialog", { class: "modal wf-log-dlg" }, el("h3", {}, "Job output"), pre,
    el("div", { class: "modal-actions" }, el("button", { class: "btn-ghost", onclick: async () => { try { await API.post("/api/wifi/jobs/" + id + "/cancel", {}); toast("Stopped", "info"); } catch (_) {} } }, "Stop job"),
      el("button", { class: "btn-primary", onclick: () => dlg.close() }, "Close")));
  let timer = null;
  const tick = async () => { try { const r = await API.get("/api/wifi/jobs/" + id); pre.textContent = (r.lines || []).join("\n") || "(no output yet)"; pre.scrollTop = pre.scrollHeight; if (r.job && !r.job.running && timer) { clearInterval(timer); } } catch (_) {} };
  dlg.addEventListener("close", () => { if (timer) clearInterval(timer); dlg.remove(); });
  document.body.appendChild(dlg); dlg.showModal(); tick(); timer = setInterval(tick, 1500);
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
