// ===================== NETWORK (god mode) =====================
// The Network page: every device Daru knows about, scored, classified and
// drawn several ways. Everything here is computed in the browser from data
// the server already has (inventory, scan findings, Suricata alerts, DNS
// activity, interface addresses), so it adds no new server load beyond a few
// reads every few seconds.
//
// Loaded before app.js; it only uses helpers from app.js and ui.js at call
// time, after every script has loaded.

// Well known ports: a friendly name, a weight for the risk score, and why it
// matters. Weight 0 means "normal, not a concern on a home network".
const NG_PORTS = {
  21: ["FTP", 15, "File transfer without encryption: passwords travel in clear text."],
  22: ["SSH", 3, "Remote shell. Fine if you use it; make sure passwords are strong or keys are used."],
  23: ["Telnet", 30, "Remote login without encryption. Almost always a weak, outdated device."],
  25: ["SMTP", 6, "Mail server."],
  53: ["DNS", 0, "Name lookups. Normal on a router."],
  67: ["DHCP", 0, "Hands out addresses. Normal on a router."],
  69: ["TFTP", 15, "Unauthenticated file transfer, often used to reflash devices."],
  80: ["HTTP", 4, "Web page without encryption, often a device's admin page."],
  110: ["POP3", 6, "Mail without encryption."],
  111: ["RPC", 10, "Unix RPC portmapper; rarely needed on a home network."],
  135: ["MS-RPC", 12, "Windows remote procedure calls."],
  137: ["NetBIOS", 8, "Old Windows naming."],
  139: ["NetBIOS", 10, "Old Windows file sharing."],
  143: ["IMAP", 6, "Mail without encryption."],
  161: ["SNMP", 12, "Device management; default community strings leak a lot."],
  443: ["HTTPS", 1, "Encrypted web page."],
  445: ["SMB", 15, "Windows / Samba file sharing. A favourite target for worms and ransomware."],
  515: ["LPD", 4, "Printer queue."],
  548: ["AFP", 6, "Apple file sharing."],
  554: ["RTSP", 10, "Video stream, typical of cameras. Check it needs a password."],
  631: ["IPP", 3, "Printing."],
  873: ["rsync", 12, "File sync daemon; often open without a password."],
  1080: ["SOCKS", 15, "Proxy; can be abused to relay traffic."],
  1433: ["MSSQL", 20, "Database exposed to the network."],
  1883: ["MQTT", 12, "Smart-home messaging, often with no password."],
  1900: ["SSDP", 6, "UPnP discovery."],
  2049: ["NFS", 15, "Network file system; check exports."],
  2323: ["Telnet", 30, "Telnet on an alternate port, typical of cheap IoT."],
  3000: ["Web app", 3, "Development or app web server."],
  3306: ["MySQL", 20, "Database exposed to the network."],
  3389: ["RDP", 20, "Windows Remote Desktop. Keep it off the internet and patched."],
  5000: ["UPnP/AirPlay", 4, "AirPlay or a device web service."],
  5353: ["mDNS", 0, "Local name discovery."],
  5432: ["PostgreSQL", 20, "Database exposed to the network."],
  5555: ["ADB", 30, "Android debug bridge: full control of the device with no password."],
  5900: ["VNC", 20, "Remote screen; often weak or no password."],
  5985: ["WinRM", 15, "Windows remote management."],
  6379: ["Redis", 25, "Database that has no password by default."],
  7000: ["AirPlay", 2, "Apple AirPlay receiver."],
  8000: ["HTTP-alt", 4, "Web service on an alternate port."],
  8008: ["Cast", 2, "Chromecast / Google Cast."],
  8009: ["Cast", 2, "Chromecast / Google Cast."],
  8080: ["HTTP-alt", 4, "Web service on an alternate port."],
  8081: ["HTTP-alt", 4, "Web service on an alternate port."],
  8082: ["HTTP-alt", 4, "Web service on an alternate port."],
  8443: ["HTTPS-alt", 2, "Encrypted web service on an alternate port."],
  8888: ["HTTP-alt", 4, "Web service on an alternate port."],
  9000: ["UPnP/web", 5, "Device web service or UPnP."],
  9100: ["JetDirect", 6, "Raw printing; anyone can send print jobs."],
  9200: ["Elasticsearch", 25, "Search database; often open with no password."],
  11211: ["Memcached", 20, "Cache server with no authentication."],
  27017: ["MongoDB", 25, "Database that may have no password."],
  49152: ["UPnP", 6, "UPnP device control."],
  62078: ["iOS sync", 1, "iPhone / iPad sync service. Normal for Apple devices."],
};
const ngPortName = (p) => (NG_PORTS[p] ? NG_PORTS[p][0] : "port " + p);
const ngPortWeight = (p) => (NG_PORTS[p] ? NG_PORTS[p][1] : 3);
const NG_RISK_BANDS = [[70, "critical"], [45, "high"], [20, "medium"], [0, "low"]];
const ngBand = (score) => NG_RISK_BANDS.find(([min]) => score >= min)[1];
const NG_BAND_COLOR = { critical: "var(--red)", high: "#e07b67", medium: "var(--amber)", low: "var(--green)" };

// A MAC whose first byte has the "locally administered" bit set was made up
// by the device itself (iOS, Android and Windows do this per network for
// privacy). Such a MAC has no vendor, so Daru cannot name the maker.
function ngPrivateMAC(mac) {
  const m = /^([0-9a-f]{2})[:-]/i.exec(mac || "");
  return !!m && (parseInt(m[1], 16) & 0x02) === 0x02;
}

function ngPorts(a) {
  return String(a.open_ports || "").split(/[,\s]+/).map((p) => parseInt(p, 10)).filter((p) => p > 0 && p < 65536);
}

// ngOSFamily folds nmap's long OS guesses into a few families.
function ngOSFamily(a, kind) {
  const s = [a.os, a.hostname, a.vendor].join(" ").toLowerCase();
  if (/apple tv|tvos/.test(s)) return "Apple tvOS";
  if (/iphone|ipad/.test([a.hostname, a.label].join(" ").toLowerCase()) || (kind && kind.kind === "Phone" && /apple|ios|macos/.test(s))) return "Apple iOS";
  if (/ios|iphone|ipad/.test(s) && !/macos|mac os/.test(s)) return "Apple iOS";
  if (/macos|mac os|darwin|\bmac\b/.test(s)) return "Apple macOS / iOS";
  if (/android/.test(s)) return "Android";
  if (/windows/.test(s)) return "Windows";
  if (/openwrt|dd-wrt|routeros|mikrotik|embedded|busybox|vxworks|freertos|lwip/.test(s)) return "Embedded / router";
  if (/linux/.test(s)) return "Linux";
  if (/bsd/.test(s)) return "BSD";
  if (kind && kind.kind === "Phone") return "Phone (OS unknown)";
  return a.os ? "Other OS" : "Not identified";
}

// ngKind improves on deviceKind (names only) with the OS fingerprint and the
// services a device offers, which identify most home devices.
function ngKind(a, isGw, isSelf, ports) {
  const k = deviceKind(a, isGw, isSelf);
  if (k.kind !== "Unknown device") return k;
  const s = [a.hostname, a.label, a.os].join(" ").toLowerCase();
  const has = (...ps) => ps.some((p) => ports.includes(p));
  if (/apple tv|tvos/.test(s) || has(8008, 8009)) return { kind: "TV / media", icon: "tv" };
  if (has(9100, 515, 631) && !/linux|windows|mac/.test(s)) return { kind: "Printer", icon: "printer" };
  if (has(554)) return { kind: "Camera", icon: "camera" };
  if (has(62078)) return { kind: "Phone", icon: "phone" };
  if (/\bair\b|-air|macbook|\bmac\b|imac|mac ?mini/.test(s) || (/macos|mac os/.test(s) && has(5000, 7000))) return { kind: "Computer", icon: "laptop" };
  if (/windows/.test(s)) return { kind: "Computer", icon: "computer" };
  if (has(1883)) return { kind: "Smart / IoT device", icon: "iot" };
  if (/linux/.test(s) && has(22)) return { kind: "Computer / server", icon: "computer" };
  return k;
}

// ngEnrich adds everything the page shows to each device.
function ngEnrich(assets, ctx) {
  const now = Date.now();
  const out = [];
  for (const a of assets) {
    // Skip loopback and containers behind this computer's virtual bridges (Docker etc.).
    if (!ipv4(a.ip) || a.ip.startsWith("127.") || ctx.virtualNets.has(a.ip.split(".").slice(0, 2).join("."))) continue;
    const isSelf = ctx.selfIPs.has(a.ip);
    const isGw = ctx.gateways.has(a.ip);
    const ports = ngPorts(a);
    const kind = ngKind(a, isGw, isSelf, ports);
    const first = parseTime(a.first_seen), last = parseTime(a.last_seen);
    const ageH = first ? (now - first.getTime()) / 3600e3 : 1e9;
    const sinceH = last ? (now - last.getTime()) / 3600e3 : 1e9;
    const priv = ngPrivateMAC(a.mac);
    const hr = ctx.hostRisk[a.ip] || {};
    const alerts = ctx.alerts[a.ip] || 0;
    const dns = ctx.dns[a.ip] || null;
    const reasons = [];
    let score = 0;
    let portScore = 0;
    for (const p of ports) {
      const w = ngPortWeight(p);
      // DNS/web on the router is expected; do not count it against the router.
      if (isGw && [53, 67, 80, 443, 1900, 5000, 9000, 49152].includes(p)) continue;
      if (w >= 10) reasons.push(`${ngPortName(p)} (${p}) open`);
      portScore += w;
    }
    score += Math.min(55, portScore);
    if (hr.critical) { score += 40; reasons.push(`${hr.critical} critical finding${hr.critical > 1 ? "s" : ""}`); }
    if (hr.high) { score += 25; reasons.push(`${hr.high} high finding${hr.high > 1 ? "s" : ""}`); }
    if (hr.medium) { score += 10; reasons.push(`${hr.medium} medium finding${hr.medium > 1 ? "s" : ""}`); }
    if (alerts) { score += Math.min(20, 4 + alerts); reasons.push(`${alerts} network alert${alerts > 1 ? "s" : ""} (24h)`); }
    if (ageH < 24 && !isSelf) { score += 8; reasons.push("new in the last 24h"); }
    if (kind.kind === "Unknown device" && !a.label) { score += 6; reasons.push("unidentified"); }
    if (!a.trusted && !isSelf && !isGw) score += 4;
    if (a.trusted) score = Math.max(0, score - 10);
    score = Math.max(0, Math.min(100, Math.round(score)));
    out.push({
      ...a, kind, ports, isSelf, isGw, priv, alerts, dns, findings: hr.total || 0,
      osFamily: ngOSFamily(a, kind), first, last, ageH, sinceH,
      online: a.status !== "down" && sinceH < 24,
      isNew: ageH < 24, stale: sinceH > 24,
      name: a.label || (a.hostname && a.hostname.toLowerCase() !== (a.mac || "").toLowerCase() ? a.hostname : ""),
      risk: score, band: ngBand(score), reasons,
    });
  }
  return out.sort((x, y) => y.risk - x.risk || ipNum(x.ip) - ipNum(y.ip));
}
const ipNum = (ip) => ip.split(".").reduce((a, o) => a * 256 + Number(o), 0);

// ngInsights turns the devices into plain-language observations, worst first.
function ngInsights(devs) {
  const out = [];
  const add = (tone, text, filter) => out.push({ tone, text, filter });
  const byPort = (p) => devs.filter((d) => d.ports.includes(p));
  for (const [p, label] of [[23, "Telnet"], [2323, "Telnet"], [5555, "Android debug (ADB)"], [6379, "Redis"], [27017, "MongoDB"], [9200, "Elasticsearch"], [3389, "Remote Desktop (RDP)"], [5900, "VNC"]]) {
    const l = byPort(p);
    if (l.length) add("bad", `${l.length} device${l.length > 1 ? "s" : ""} expose ${label} on port ${p}: ${l.map((d) => d.name || d.ip).slice(0, 4).join(", ")}. ${NG_PORTS[p][2]}`, { port: p });
  }
  const smb = byPort(445).filter((d) => !d.isSelf);
  if (smb.length) add("warn", `${smb.length} device${smb.length > 1 ? "s" : ""} share files over SMB (445): ${smb.map((d) => d.name || d.ip).slice(0, 4).join(", ")}. Make sure guest access is off.`, { port: 445 });
  const ftp = byPort(21);
  if (ftp.length) add("warn", `${ftp.length} device${ftp.length > 1 ? "s" : ""} run FTP, which sends passwords unencrypted.`, { port: 21 });
  const alerted = devs.filter((d) => d.alerts).sort((a, b) => b.alerts - a.alerts);
  if (alerted.length) add("warn", `The network monitor raised ${alerted.reduce((a, d) => a + d.alerts, 0)} alert${alerted.length > 1 ? "s" : ""} in the last 24 hours involving ${alerted.length} device${alerted.length > 1 ? "s" : ""}, most for ${alerted[0].name || alerted[0].ip}.`, { chip: "alerts" });
  const news = devs.filter((d) => d.isNew && !d.isSelf);
  if (news.length) add("info", `${news.length} device${news.length > 1 ? "s" : ""} joined in the last 24 hours. If you do not recognise one, open it and check what it is.`, { chip: "new" });
  const unknown = devs.filter((d) => d.kind.kind === "Unknown device" && !d.label);
  if (unknown.length) add("info", `${unknown.length} device${unknown.length > 1 ? " are" : " is"} not identified yet. A Deep scan or giving them a name makes the map clearer.`, { chip: "unknown" });
  const priv = devs.filter((d) => d.priv);
  if (priv.length) add("info", `${priv.length} device${priv.length > 1 ? "s use" : " uses"} a private (random) MAC address, which phones and laptops do for privacy. That is why the maker is blank; the address can change when the device rejoins.`, { chip: "private" });
  const gw = devs.find((d) => d.isGw);
  if (gw && /2\.4\.|linux 2\.|0\.9 -/.test((gw.os || "").toLowerCase())) add("info", `The router's fingerprint looks like a very old Linux (${gw.os}). Fingerprints of routers are often wrong, but check its firmware is up to date.`, { ip: gw.ip });
  const offline = devs.filter((d) => d.stale);
  if (offline.length) add("info", `${offline.length} device${offline.length > 1 ? "s have" : " has"} not been seen for over a day.`, { chip: "offline" });
  const trusted = devs.filter((d) => d.trusted).length;
  if (devs.length && !trusted) add("info", "No device is marked as known yet. Open the devices you recognise and mark them known; Daru then treats anything else as worth a look.", { chip: "untrusted" });
  if (!out.length) add("good", "Nothing stands out: no risky services, no alerts and no new devices.", null);
  return out;
}

async function renderNetwork(view) {
  const canScan = roleAtLeast(ME.role, "power");
  const actions = [];
  if (canScan) {
    actions.push(el("button", { class: "btn-primary", onclick: discover }, "Discover my network"));
    actions.push(el("button", { class: "btn-ghost", onclick: deepScan }, "Deep scan"));
  }
  actions.push(el("button", { class: "btn-ghost", onclick: () => exportCSV() }, "Export inventory"));
  actions.push(el("button", { class: "btn-ghost", onclick: () => { sig = ""; load(true); } }, "Refresh"));
  view.appendChild(pageHead("Network", "Every device on your networks: who it is, what it exposes, and how much attention it needs", actions));

  // State shared by every view on the page.
  const st = { q: "", chip: "all", kind: "", os: "", port: 0, sort: "risk", dir: -1, layout: "table" };
  let devs = [], ctxCache = null, sig = "";

  const ctxBar = el("div", { class: "ng-ctx" }, el("span", { class: "meta" }, "Reading your networks..."));
  const hero = el("div", { class: "ng-hero" });
  const insightCard = el("div", { class: "card ov-card ng-insights" });
  const mapCard = el("div", { class: "card ov-card" },
    el("div", { class: "ov-card-h" }, el("h3", {}, lineIcon("network", 16), "Network map"), el("span", { class: "meta" }, "Hover a device for details, click to open it")));
  const mapHolder = el("div", {}, el("div", { class: "spinner" }, "Drawing your network..."));
  mapCard.appendChild(mapHolder);
  const grid = el("div", { class: "ov-grid ng-grid" });
  const chgSlot = el("div", { class: "ng-section" });
  const invHead = el("div", { class: "ng-inv-head" });
  const invBody = el("div", {}, el("div", { class: "spinner" }, "Loading devices..."));
  const inventory = el("div", { class: "card ov-card ng-inventory", id: "ng-inventory" }, invHead, invBody);
  view.append(ctxBar, hero, el("div", { class: "ov-grid ov-grid-wide ng-section" }, mapCard, insightCard), grid, chgSlot, inventory);
  changesCard(7).then((c) => chgSlot.appendChild(c)).catch(() => {});

  // ----- data -----
  async function context() {
    const [ro, li, nets, alertsRes, dnsRes] = await Promise.all([
      API.get("/api/recon/overview").catch(() => ({})),
      API.get("/api/live/interfaces").catch(() => ({ interfaces: [] })),
      API.get("/api/recon/networks").catch(() => ({ networks: [] })),
      API.post("/api/search", { query: "sourcetype=suricata:alert | stats count by src_ip, dest_ip", earliest: "-24h" }).catch(() => null),
      canScan ? API.get("/api/traffic/devices").catch(() => null) : Promise.resolve(null),
    ]);
    const hostRisk = {};
    for (const h of ro.top_hosts || []) hostRisk[h.host] = h;
    const selfIPs = new Set(), virtualNets = new Set(), ifaces = [];
    for (const i of li.interfaces || []) {
      for (const ad of i.addrs || []) {
        const ip = String(ad).split("/")[0];
        if (!ipv4(ip) || ip.startsWith("127.")) continue;
        if (i.kind === "virtual" || /^(docker|br-|veth|virbr)/.test(i.name || "")) virtualNets.add(ip.split(".").slice(0, 2).join(".")); else selfIPs.add(ip);
      }
      if (i.kind !== "virtual" && i.up && (i.addrs || []).length) ifaces.push(i);
    }
    const alerts = {};
    let ownScans = 0;
    for (const r of (alertsRes && alertsRes.rows) || []) {
      const n = Number(r.count) || 0;
      // Alerts this computer set off (Daru's own scans tripping "scan detected"
      // rules) say nothing about the device being scanned, so they are left out.
      if (selfIPs.has(r.src_ip)) { ownScans += n; continue; }
      for (const ip of [r.src_ip, r.dest_ip]) if (ipv4(ip)) alerts[ip] = (alerts[ip] || 0) + n;
    }
    const dns = {};
    for (const d of (dnsRes && dnsRes.devices) || []) if (ipv4(d.ip)) dns[d.ip] = d;
    const networks = (nets.networks || []).filter((n) => !virtualNets.has(String(n).split(".").slice(0, 2).join(".")));
    return { hostRisk, selfIPs, virtualNets, ifaces, networks, alerts, ownScans, dns, dnsOK: !!dnsRes };
  }

  async function load(force) {
    try {
      const [a, ctx] = await Promise.all([API.get("/api/assets"), ctxCache && !force ? Promise.resolve(ctxCache) : context()]);
      ctxCache = ctx;
      const assets = a.assets || [];
      ctx.gateways = new Set(assets.filter((x) => /\.1$/.test(x.ip) || /router|gateway/i.test(x.hostname || "")).map((x) => x.ip));
      const s = JSON.stringify([assets.map((x) => [x.ip, x.status, x.hostname, x.os, x.open_ports, x.label, x.trusted, x.last_seen]), Object.keys(ctx.alerts).length, ctx.dnsOK]);
      if (s === sig) return;
      sig = s;
      devs = ngEnrich(assets, ctx);
      drawAll(ctx);
      mapHolder.innerHTML = "";
      mapHolder.appendChild(renderNetMap(devs, ctx.hostRisk, [...ctx.selfIPs], {}));
    } catch (ex) { invBody.innerHTML = ""; invBody.appendChild(el("div", { class: "empty" }, ex.message)); }
  }
  // Context (alerts, DNS, findings) refreshes every 30 s, the inventory every 5 s.
  let tick = 0;
  const timer = setInterval(() => {
    if (location.hash.split("?")[0] !== "#/network") { clearInterval(timer); return; }
    tick++; load(tick % 6 === 0);
  }, 5000);

  // ----- drawing -----
  function drawAll(ctx) {
    drawContext(ctx);
    drawHero();
    drawInsights();
    drawGrid(ctx);
    drawInventory();
  }

  function drawContext(ctx) {
    ctxBar.innerHTML = "";
    const gw = devs.find((d) => d.isGw);
    const self = devs.find((d) => d.isSelf);
    const lastScan = devs.reduce((m, d) => (d.last && d.last > m ? d.last : m), null);
    const item = (icon, k, v, title) => el("div", { class: "ng-ctx-item", title: title || "" }, lineIcon(icon, 15), el("span", { class: "meta" }, k), el("b", {}, v));
    if (ctx.networks.length) ctxBar.appendChild(item("network", "Networks", ctx.networks.join(", ")));
    if (gw) ctxBar.appendChild(item("router", "Router", gw.ip + (gw.name ? " · " + gw.name : ""), gw.os));
    if (self || ctx.selfIPs.size) ctxBar.appendChild(item("laptop", "This computer", self ? self.ip : [...ctx.selfIPs][0]));
    for (const i of ctx.ifaces.slice(0, 2)) if (i.ssid) ctxBar.appendChild(item("network", "Wi-Fi", `${i.ssid}${i.band ? " · " + i.band : ""}${i.signal_dbm ? " · " + i.signal_dbm + " dBm" : ""}${i.rx_bitrate ? " · " + String(i.rx_bitrate).split(" ").slice(0, 2).join(" ") : ""}`, i.rx_bitrate || i.name));
    ctxBar.appendChild(item("unknown", "Last seen data", lastScan ? timeAgo(lastScan.toISOString()) : "never"));
    const srcs = [...new Set(devs.map((d) => d.source).filter(Boolean))];
    if (srcs.length) ctxBar.appendChild(item("computer", "Found by", srcs.join(", ")));
  }

  function drawHero() {
    hero.innerHTML = "";
    const scored = devs.filter((d) => !d.isSelf);
    const avg = scored.length ? scored.reduce((a, d) => a + d.risk, 0) / scored.length : 0;
    const max = scored.length ? Math.max(...scored.map((d) => d.risk)) : 0;
    const safety = Math.round(100 - Math.min(100, 0.6 * avg + 0.4 * max));
    const need = devs.filter((d) => d.band === "critical" || d.band === "high").length;
    const gauge = el("div", { class: "card ng-gauge-card" },
      uiGauge(safety, { label: "Network safety" }),
      el("div", { class: "meta ng-gauge-sub" }, devs.length ? (need ? `${need} device${need > 1 ? "s" : ""} need${need > 1 ? "" : "s"} attention` : "No device needs attention") : "Scan your network to get a score"));
    const pick = (chip) => () => setFilter({ chip });
    const tile = (n, label, sub, chip, tone) => {
      const t = el("button", { class: "ng-tile" + (tone ? " ng-tone-" + tone : "") + (st.chip === chip ? " on" : ""), onclick: pick(chip), title: "Show these devices" },
        el("b", {}, fmtNum(n)), el("span", { class: "ng-tile-l" }, label), sub ? el("span", { class: "meta" }, sub) : null);
      return t;
    };
    const online = devs.filter((d) => d.online).length;
    const portsTotal = devs.reduce((a, d) => a + d.ports.length, 0);
    const riskySvc = devs.reduce((a, d) => a + d.ports.filter((p) => ngPortWeight(p) >= 10).length, 0);
    const tiles = el("div", { class: "ng-tiles" },
      tile(devs.length, "Devices", `${online} online`, "all"),
      tile(devs.filter((d) => d.isNew && !d.isSelf).length, "New (24h)", "first seen today", "new", "info"),
      tile(devs.filter((d) => d.band === "critical" || d.band === "high").length, "Need attention", "high risk score", "risky", "bad"),
      tile(riskySvc, "Risky services", `${portsTotal} open ports in all`, "exposed", riskySvc ? "warn" : ""),
      tile(devs.filter((d) => d.alerts).length, "With alerts", "network monitor, 24h", "alerts", devs.some((d) => d.alerts) ? "warn" : ""),
      tile(devs.filter((d) => d.kind.kind === "Unknown device" && !d.label).length, "Unidentified", "type not known", "unknown"),
      tile(devs.filter((d) => d.priv).length, "Private MAC", "maker hidden", "private"),
      tile(devs.filter((d) => d.stale).length, "Offline", "not seen for 24h", "offline"));
    hero.append(gauge, tiles);
  }

  function drawInsights() {
    insightCard.innerHTML = "";
    insightCard.appendChild(el("div", { class: "ov-card-h" }, el("h3", {}, lineIcon("unknown", 16), "What Daru sees"), el("span", { class: "meta" }, "Click one to see those devices")));
    const list = el("div", { class: "ng-insight-list" });
    for (const i of ngInsights(devs).slice(0, 9)) {
      const row = el("div", { class: "ng-insight ng-tone-" + i.tone + (i.filter ? " clickable" : ""), role: i.filter ? "button" : null, tabindex: i.filter ? "0" : null }, el("i", {}), el("span", {}, i.text));
      if (i.filter) {
        const go = () => { if (i.filter.ip) location.hash = "#/device/" + encodeURIComponent(i.filter.ip); else setFilter(i.filter); };
        row.addEventListener("click", go);
        row.addEventListener("keydown", (e) => { if (e.key === "Enter") go(); });
      }
      list.appendChild(row);
    }
    insightCard.appendChild(list);
  }

  function card(title, note, ...kids) {
    return el("div", { class: "card ov-card" }, el("div", { class: "ov-card-h" }, el("h3", {}, title), note ? el("span", { class: "meta" }, note) : null), ...kids);
  }
  const countBy = (list, f) => { const m = new Map(); for (const d of list) { const k = f(d); if (k) m.set(k, (m.get(k) || 0) + 1); } return [...m].map(([key, count]) => ({ key, count })).sort((a, b) => b.count - a.count); };

  function drawGrid(ctx) {
    grid.innerHTML = "";
    if (!devs.length) return;
    grid.appendChild(card("Device types", "click a slice to filter", uiDonut(countBy(devs, (d) => d.kind.kind), { label: "devices", onPick: (k) => setFilter({ kind: k }), max: 8 })));
    grid.appendChild(card("Operating systems", "from fingerprints", uiDonut(countBy(devs, (d) => d.osFamily), { label: "devices", onPick: (k) => setFilter({ os: k }), max: 8 })));
    grid.appendChild(riskCard());
    grid.appendChild(servicesCard());
    grid.appendChild(addressCard());
    grid.appendChild(identityCard());
    grid.appendChild(matrixCard());
    grid.appendChild(timelineCard());
    grid.appendChild(alertsCard(ctx));
    grid.appendChild(dnsCard(ctx));
  }

  function riskCard() {
    const top = devs.filter((d) => !d.isSelf).slice(0, 8);
    const list = el("div", { class: "ng-risk-list" });
    for (const d of top) {
      const row = el("a", { class: "ng-risk-row", href: "#/device/" + encodeURIComponent(d.ip), title: d.reasons.join(" · ") || "No specific concerns" },
        el("span", { class: "ng-ic" }, lineIcon(d.kind.icon, 16)),
        el("span", { class: "ng-risk-name" }, el("b", {}, d.name || d.ip), el("small", { class: "meta" }, d.name ? d.ip : d.kind.kind)),
        el("span", { class: "ng-risk-bar" }, el("span", { style: `width:${Math.max(3, d.risk)}%;background:${NG_BAND_COLOR[d.band]}` })),
        el("b", { class: "ng-risk-n", style: `color:${NG_BAND_COLOR[d.band]}` }, String(d.risk)));
      list.appendChild(row);
      if (d.reasons.length) list.appendChild(el("div", { class: "ng-risk-why meta" }, d.reasons.slice(0, 3).join(" · ")));
    }
    const bands = { critical: 0, high: 0, medium: 0, low: 0 };
    for (const d of devs) bands[d.band]++;
    const legend = el("div", { class: "ng-band-legend" }, ...Object.entries(bands).map(([b, n]) =>
      el("button", { class: "ng-band" + (st.chip === "band:" + b ? " on" : ""), onclick: () => setFilter({ chip: "band:" + b }) }, el("i", { style: "background:" + NG_BAND_COLOR[b] }), b + " ", el("b", {}, String(n)))));
    return card("Riskiest devices", "score 0–100", legend, list);
  }

  function servicesCard() {
    const m = new Map();
    for (const d of devs) for (const p of d.ports) m.set(p, (m.get(p) || 0) + 1);
    const list = [...m].sort((a, b) => ngPortWeight(b[0]) * 10 + b[1] - (ngPortWeight(a[0]) * 10 + a[1])).slice(0, 10);
    const wrap = el("div", { class: "ng-svc-list" });
    if (!list.length) wrap.appendChild(el("div", { class: "meta ov-empty" }, "No open ports known yet. Run a Deep scan to see services."));
    const maxN = Math.max(1, ...list.map((x) => x[1]));
    for (const [p, n] of list) {
      const w = ngPortWeight(p);
      const tone = w >= 20 ? "bad" : w >= 10 ? "warn" : "ok";
      const row = el("div", { class: "ng-svc ng-tone-" + tone + " clickable", title: (NG_PORTS[p] || [, , "Open port"])[2], onclick: () => setFilter({ port: p }) },
        el("span", { class: "ng-svc-p mono" }, String(p)),
        el("span", { class: "ng-svc-n" }, ngPortName(p)),
        el("span", { class: "ng-svc-bar" }, el("span", { style: `width:${(n / maxN) * 100}%` })),
        el("span", { class: "meta" }, n + " device" + (n > 1 ? "s" : "")));
      wrap.appendChild(row);
    }
    return card("Exposed services", "red = risky, click to filter", wrap);
  }

  // A 32×8 grid per /24: every address on the network, coloured by what is there.
  function addressCard() {
    const nets = {};
    for (const d of devs) (nets[subnetOf(d.ip)] = nets[subnetOf(d.ip)] || {})[Number(d.ip.split(".")[3])] = d;
    const wrap = el("div", { class: "ng-addr-wrap" });
    const entries = Object.entries(nets).sort((a, b) => Object.keys(b[1]).length - Object.keys(a[1]).length).slice(0, 3);
    for (const [net, hosts] of entries) {
      const g = el("div", { class: "ng-addr", role: "img", "aria-label": `${net}.0/24: ${Object.keys(hosts).length} addresses in use` });
      for (let i = 0; i < 256; i++) {
        const d = hosts[i];
        let cls = "ng-cell";
        if (i === 0 || i === 255) cls += " res";
        else if (d) cls += d.isGw ? " gw" : d.isSelf ? " self" : !d.online ? " off" : d.band === "critical" || d.band === "high" ? " risky" : d.isNew ? " new" : " on";
        const c = el(d ? "a" : "span", { class: cls, title: d ? `${d.ip} · ${d.name || d.kind.kind} · risk ${d.risk}` : `${net}.${i} free` });
        if (d) c.setAttribute("href", "#/device/" + encodeURIComponent(d.ip));
        g.appendChild(c);
      }
      wrap.appendChild(el("div", {}, el("div", { class: "meta ng-addr-t" }, `${net}.0/24 · ${Object.keys(hosts).length} of 254 used`), g));
    }
    const legend = el("div", { class: "ng-addr-legend meta" }, ...[["gw", "router"], ["self", "this computer"], ["on", "online"], ["new", "new"], ["risky", "needs attention"], ["off", "offline"], ["", "free"]].map(([c, l]) => el("span", {}, el("i", { class: "ng-cell " + c }), l)));
    const c = card("Address space", "every address, click a square", wrap, legend);
    return c;
  }

  function identityCard() {
    const n = devs.length || 1;
    const named = devs.filter((d) => d.name).length;
    const typed = devs.filter((d) => d.kind.kind !== "Unknown device").length;
    const fp = devs.filter((d) => d.os).length;
    const vendor = devs.filter((d) => cleanVendor(d.vendor)).length;
    const known = devs.filter((d) => d.trusted).length;
    const rings = el("div", { class: "ng-rings" },
      uiRing((named / n) * 100, "Have a name", `${named} of ${devs.length}`, "good"),
      uiRing((typed / n) * 100, "Type known", `${typed} of ${devs.length}`, "good"),
      uiRing((fp / n) * 100, "OS fingerprinted", `${fp} of ${devs.length}`, "good"),
      uiRing((vendor / n) * 100, "Maker known", `${vendor} of ${devs.length}`, "good"),
      uiRing((known / n) * 100, "Marked known", `${known} of ${devs.length}`, known ? "good" : "warn"));
    const priv = devs.filter((d) => d.priv).length;
    return card("How well Daru knows them", priv ? `${priv} use private MACs` : "", rings,
      el("div", { class: "meta ng-note" }, "Raise these by running a Deep scan, naming devices and marking the ones you recognise as known."));
  }

  // Devices × common ports heatmap.
  function matrixCard() {
    const m = new Map();
    for (const d of devs) for (const p of d.ports) m.set(p, (m.get(p) || 0) + 1);
    const cols = [...m.keys()].sort((a, b) => (m.get(b) - m.get(a)) || a - b).slice(0, 14).sort((a, b) => a - b);
    const rows = devs.filter((d) => d.ports.length).sort((a, b) => ipNum(a.ip) - ipNum(b.ip)).slice(0, 24);
    const c = el("div", { class: "card ov-card ov-span2" }, el("div", { class: "ov-card-h" }, el("h3", {}, "Port map"), el("span", { class: "meta" }, "which device has which port open")));
    if (!rows.length) { c.appendChild(el("div", { class: "meta ov-empty" }, "No open ports known yet. Run a Deep scan.")); return c; }
    const t = el("table", { class: "ng-matrix" });
    t.appendChild(el("tr", {}, el("th", {}, "Device"), ...cols.map((p) => el("th", { title: ngPortName(p) }, el("span", {}, String(p)), el("small", {}, ngPortName(p))))));
    for (const d of rows) {
      const tr = el("tr", {}, el("td", {}, el("a", { href: "#/device/" + encodeURIComponent(d.ip) }, d.name || d.ip), d.name ? el("small", { class: "meta" }, " " + d.ip) : null));
      for (const p of cols) {
        const on = d.ports.includes(p);
        const w = ngPortWeight(p);
        tr.appendChild(el("td", { class: "ng-mx" + (on ? (w >= 20 ? " bad" : w >= 10 ? " warn" : " on") : ""), title: on ? `${d.ip}: ${p} ${ngPortName(p)} open` : "" }, on ? "●" : ""));
      }
      t.appendChild(tr);
    }
    c.appendChild(el("div", { class: "ov-table-wrap" }, t));
    return c;
  }

  function timelineCard() {
    // When devices were first seen (per day, 14 days) and how recently each was last seen.
    const days = 14, now = new Date();
    const buckets = Array(days).fill(0);
    for (const d of devs) if (d.first) { const ago = Math.floor((now - d.first) / 864e5); if (ago >= 0 && ago < days) buckets[days - 1 - ago]++; }
    const maxB = Math.max(1, ...buckets);
    const bars = el("div", { class: "ng-tl" });
    buckets.forEach((n, i) => {
      const day = new Date(now.getTime() - (days - 1 - i) * 864e5);
      bars.appendChild(el("div", { class: "ng-tl-col", title: `${day.toLocaleDateString()}: ${n} new device${n === 1 ? "" : "s"}` },
        el("span", { class: "ng-tl-n meta" }, n ? String(n) : ""),
        el("span", { class: "ng-tl-bar", style: `height:${n ? Math.max(8, (n / maxB) * 100) : 2}%` }),
        el("span", { class: "ng-tl-d meta" }, i % 2 === (days - 1) % 2 ? day.toLocaleDateString(undefined, { day: "numeric", month: "short" }) : "")));
    });
    const rec = [["< 5 min", (d) => d.sinceH < 1 / 12], ["< 1 hour", (d) => d.sinceH >= 1 / 12 && d.sinceH < 1], ["< 1 day", (d) => d.sinceH >= 1 && d.sinceH < 24], ["older", (d) => d.sinceH >= 24]];
    const recency = ovBars(rec.map(([k, f]) => ({ key: k, count: devs.filter(f).length })), { mono: false });
    return card("Arrivals and activity", "first seen per day · last seen", bars, el("div", { class: "meta ng-sub-h" }, "Last seen"), recency);
  }

  function alertsCard(ctx) {
    const list = devs.filter((d) => d.alerts).sort((a, b) => b.alerts - a.alerts).slice(0, 8).map((d) => ({ key: (d.name ? d.name + " " : "") + d.ip, count: d.alerts, ip: d.ip }));
    const body = ovBars(list, { mono: false, empty: "No network-monitor alerts for your devices in the last 24 hours.", onPick: (k) => { const it = list.find((x) => x.key === k); if (it) location.hash = "#/device/" + encodeURIComponent(it.ip); }, color: () => "var(--amber)" });
    const total = Object.values(ctx.alerts).reduce((a, n) => a + n, 0);
    const note = (total ? `${fmtNum(total)} in 24h` : "Suricata, 24h") + (ctx.ownScans ? ` · ${fmtNum(ctx.ownScans)} from your own scans not counted` : "");
    return card("Network monitor alerts", note, body);
  }

  function dnsCard(ctx) {
    if (!ctx.dnsOK) return card("What they talk to", "", el("div", { class: "meta ov-empty" }, canScan ? "Turn on Who visits what (Live traffic page) to see which sites each device uses." : "Needs the power or admin role."));
    const list = devs.filter((d) => d.dns).sort((a, b) => (b.dns.lookups || 0) - (a.dns.lookups || 0)).slice(0, 8)
      .map((d) => ({ key: (d.name || d.ip) + (d.dns.sites ? ` · ${d.dns.sites} sites` : ""), count: d.dns.lookups || 0, ip: d.ip }));
    return card("What they talk to", "DNS lookups per device", ovBars(list, { mono: false, empty: "No lookups seen yet. Point your router's DNS at this computer (Live traffic page).", onPick: (k) => { const it = list.find((x) => x.key === k); if (it) location.hash = "#/device/" + encodeURIComponent(it.ip); } }));
  }

  // ----- inventory -----
  const CHIPS = [["all", "All"], ["online", "Online"], ["new", "New"], ["risky", "Need attention"], ["exposed", "Risky services"], ["alerts", "Alerts"], ["unknown", "Unidentified"], ["untrusted", "Not marked known"], ["private", "Private MAC"], ["offline", "Offline"]];
  const chipTest = {
    all: () => true, online: (d) => d.online, new: (d) => d.isNew && !d.isSelf, risky: (d) => d.band === "critical" || d.band === "high",
    exposed: (d) => d.ports.some((p) => ngPortWeight(p) >= 10), alerts: (d) => d.alerts > 0, unknown: (d) => d.kind.kind === "Unknown device" && !d.label,
    untrusted: (d) => !d.trusted && !d.isSelf, private: (d) => d.priv, offline: (d) => d.stale,
  };
  function setFilter(f) {
    Object.assign(st, { chip: "all", kind: "", os: "", port: 0 }, f);
    drawHero(); drawInventory();
    document.getElementById("ng-inventory").scrollIntoView({ behavior: document.documentElement.dataset.motion === "off" ? "auto" : "smooth", block: "start" });
  }
  function filtered() {
    const q = st.q.toLowerCase();
    const test = st.chip.startsWith("band:") ? ((d) => d.band === st.chip.slice(5)) : chipTest[st.chip] || chipTest.all;
    return devs.filter((d) => test(d)
      && (!st.kind || d.kind.kind === st.kind) && (!st.os || d.osFamily === st.os) && (!st.port || d.ports.includes(st.port))
      && (!q || [d.ip, d.name, d.hostname, d.mac, d.vendor, d.os, d.open_ports, d.kind.kind, d.osFamily, d.ports.map(ngPortName).join(" ")].some((v) => String(v || "").toLowerCase().includes(q))));
  }
  const SORTS = {
    risk: (d) => d.risk, ip: (d) => ipNum(d.ip), name: (d) => (d.name || "~").toLowerCase(), kind: (d) => d.kind.kind, os: (d) => d.osFamily,
    ports: (d) => d.ports.length, alerts: (d) => d.alerts, dns: (d) => (d.dns ? d.dns.lookups : 0), first: (d) => (d.first ? d.first.getTime() : 0), last: (d) => (d.last ? d.last.getTime() : 0),
  };

  const search = el("input", { placeholder: "Search IP, name, MAC, maker, OS, service…", class: "ng-search", "aria-label": "Search devices" });
  search.addEventListener("input", () => { st.q = search.value.trim(); drawInventory(); });
  function drawInventory() {
    invHead.innerHTML = "";
    const chips = el("div", { class: "ng-chips" });
    for (const [k, l] of CHIPS) {
      const n = devs.filter(chipTest[k]).length;
      chips.appendChild(el("button", { class: "ng-chip" + (st.chip === k ? " on" : ""), onclick: () => { st.chip = k; drawHero(); drawInventory(); } }, l, el("b", {}, String(n))));
    }
    const active = [];
    if (st.kind) active.push(["Type: " + st.kind, () => { st.kind = ""; drawInventory(); }]);
    if (st.os) active.push(["OS: " + st.os, () => { st.os = ""; drawInventory(); }]);
    if (st.port) active.push([`Port ${st.port} (${ngPortName(st.port)})`, () => { st.port = 0; drawInventory(); }]);
    if (st.chip.startsWith("band:")) active.push(["Risk: " + st.chip.slice(5), () => { st.chip = "all"; drawInventory(); }]);
    const layout = el("div", { class: "ng-layout" },
      el("button", { class: "ng-chip" + (st.layout === "table" ? " on" : ""), onclick: () => { st.layout = "table"; drawInventory(); } }, "Table"),
      el("button", { class: "ng-chip" + (st.layout === "cards" ? " on" : ""), onclick: () => { st.layout = "cards"; drawInventory(); } }, "Cards"));
    invHead.append(
      el("div", { class: "ov-card-h" }, el("h3", {}, lineIcon("computer", 16), "All devices"), layout),
      el("div", { class: "ng-toolbar" }, search, ...active.map(([l, f]) => el("button", { class: "ng-active", onclick: f, title: "Remove this filter" }, l, " ×"))),
      chips);
    invBody.innerHTML = "";
    if (!devs.length) {
      invBody.appendChild(el("div", { class: "empty" }, canScan ? "No devices yet. Click “Discover my network” to scan your LAN, then “Deep scan” for full profiles." : "No devices discovered yet."));
      return;
    }
    const key = SORTS[st.sort] || SORTS.risk;
    const list = filtered().sort((a, b) => { const x = key(a), y = key(b); return (x < y ? -1 : x > y ? 1 : 0) * st.dir || ipNum(a.ip) - ipNum(b.ip); });
    invBody.appendChild(el("div", { class: "meta ng-count" }, `${list.length} of ${devs.length} devices`));
    if (!list.length) { invBody.appendChild(el("div", { class: "empty" }, "No devices match these filters.")); return; }
    invBody.appendChild(st.layout === "cards" ? cardsView(list) : tableView(list));
  }

  function portChips(d, max = 8) {
    const box = el("span", { class: "ng-ports" });
    for (const p of d.ports.slice(0, max)) {
      const w = ngPortWeight(p);
      box.appendChild(el("span", { class: "ng-port" + (w >= 20 ? " bad" : w >= 10 ? " warn" : ""), title: (NG_PORTS[p] || [, , "Open port"])[2] }, `${p}`, el("small", {}, ngPortName(p))));
    }
    if (d.ports.length > max) box.appendChild(el("span", { class: "meta" }, "+" + (d.ports.length - max)));
    if (!d.ports.length) box.appendChild(el("span", { class: "meta" }, "-"));
    return box;
  }
  function badges(d) {
    const b = [];
    if (d.isSelf) b.push(el("span", { class: "badge ng-b-self" }, "this computer"));
    if (d.isGw) b.push(el("span", { class: "badge ng-b-gw" }, "router"));
    if (d.isNew && !d.isSelf) b.push(el("span", { class: "badge sev-medium", title: "First seen in the last 24 hours" }, "NEW"));
    if (d.trusted) b.push(el("span", { class: "badge trusted", title: "You marked this as a device you know" }, "known"));
    if (d.stale) b.push(el("span", { class: "badge ng-b-off", title: "Not seen in over 24 hours" }, "offline"));
    return b;
  }

  function tableView(list) {
    const cols = [["risk", "Risk"], ["name", "Device"], ["ip", "Address"], [null, "MAC / maker"], ["os", "Operating system"], ["ports", "Open ports"], ["alerts", "Alerts"], ...(ctxCache && ctxCache.dnsOK ? [["dns", "Lookups"]] : []), ["first", "First seen"], ["last", "Last seen"]];
    const head = el("tr", {}, ...cols.map(([k, l]) => {
      if (!k) return el("th", {}, l);
      const th = el("th", { class: "ng-sort" + (st.sort === k ? " on" : ""), title: "Sort by " + l.toLowerCase(), onclick: () => { if (st.sort === k) st.dir = -st.dir; else { st.sort = k; st.dir = ["name", "ip", "kind", "os"].includes(k) ? 1 : -1; } drawInventory(); } }, l, st.sort === k ? (st.dir > 0 ? " ▲" : " ▼") : "");
      return th;
    }));
    const t = el("table", { class: "grid ng-table" }, head);
    for (const d of list) {
      const tr = el("tr", { class: "ng-row", title: d.reasons.length ? "Why: " + d.reasons.join(" · ") : "Open device intelligence" },
        el("td", {}, el("span", { class: "ng-score ng-band-" + d.band, title: `Risk ${d.risk}/100 (${d.band})` }, String(d.risk))),
        el("td", {}, el("div", { class: "ng-dev" }, el("span", { class: "ng-ic" }, lineIcon(d.kind.icon, 18)),
          el("span", {}, el("b", {}, d.name || d.kind.kind), el("small", { class: "meta" }, d.name ? d.kind.kind : ""), ...badges(d)))),
        el("td", { class: "mono nowrap" }, el("a", { href: "#/device/" + encodeURIComponent(d.ip) }, d.ip)),
        el("td", { class: "nowrap" }, el("span", { class: "mono" }, d.mac || "-"), d.priv ? el("span", { class: "badge ng-b-priv", title: "Private (random) MAC chosen by the device; the maker cannot be looked up" }, "private") : null,
          cleanVendor(d.vendor) ? el("small", { class: "meta ng-block" }, cleanVendor(d.vendor)) : null),
        el("td", { title: d.os || "" }, el("span", {}, d.osFamily), d.os ? el("small", { class: "meta ng-block ng-clip" }, d.os) : null),
        el("td", {}, portChips(d, 6)),
        el("td", {}, d.alerts ? el("span", { class: "badge sev-high" }, String(d.alerts)) : el("span", { class: "meta" }, "-")),
        ...(ctxCache && ctxCache.dnsOK ? [el("td", {}, d.dns ? fmtNum(d.dns.lookups || 0) : el("span", { class: "meta" }, "-"))] : []),
        timeTd(d.first_seen), timeTd(d.last_seen));
      tr.addEventListener("click", (e) => { if (e.target.tagName !== "A") location.hash = "#/device/" + encodeURIComponent(d.ip); });
      t.appendChild(tr);
    }
    return el("div", { class: "ov-table-wrap" }, t);
  }

  function cardsView(list) {
    const g = el("div", { class: "ng-cards" });
    for (const d of list) {
      const c = el("a", { class: "ng-dcard ng-band-l-" + d.band, href: "#/device/" + encodeURIComponent(d.ip) },
        el("div", { class: "ng-dcard-h" }, el("span", { class: "ng-ic big" }, lineIcon(d.kind.icon, 26)),
          el("div", { class: "ng-dcard-t" }, el("b", {}, d.name || d.kind.kind), el("span", { class: "mono meta" }, d.ip)),
          el("span", { class: "ng-score ng-band-" + d.band, title: `Risk ${d.risk}/100` }, String(d.risk))),
        el("div", { class: "ng-dcard-b" }, ...badges(d), d.priv ? el("span", { class: "badge ng-b-priv" }, "private MAC") : null),
        el("div", { class: "meta ng-dcard-os" }, d.osFamily + (d.os ? " · " + d.os : "")),
        portChips(d, 5),
        d.reasons.length ? el("div", { class: "meta ng-dcard-why" }, d.reasons.slice(0, 2).join(" · ")) : null,
        el("div", { class: "meta ng-dcard-f" }, (d.alerts ? `${d.alerts} alert(s) · ` : "") + "seen " + (timeAgo(d.last_seen) || "never")));
      g.appendChild(c);
    }
    return g;
  }

  // ----- actions -----
  function exportCSV() {
    const rows = [["ip", "name", "type", "risk", "risk_band", "risk_reasons", "mac", "private_mac", "vendor", "os_family", "os", "open_ports", "alerts_24h", "dns_lookups", "status", "trusted", "source", "first_seen", "last_seen"]];
    for (const d of devs) rows.push([d.ip, d.name, d.kind.kind, d.risk, d.band, d.reasons.join("; "), d.mac, d.priv ? "yes" : "no", cleanVendor(d.vendor), d.osFamily, d.os, d.open_ports, d.alerts, d.dns ? d.dns.lookups : "", d.status, d.trusted ? "yes" : "no", d.source, d.first_seen, d.last_seen]);
    const esc = (v) => { const s = String(v == null ? "" : v); return /[",\n]/.test(s) ? '"' + s.replace(/"/g, '""') + '"' : s; };
    downloadFile("daru-inventory.csv", rows.map((r) => r.map(esc).join(",")).join("\n"), "text/csv");
    toast("Inventory CSV downloaded");
  }
  async function discover() {
    try {
      await API.post("/api/recon/scan", { connector: "netdiscover", target: "", profile: "arp", confirmed: true });
      toast("Discovery started; devices will appear shortly");
      let n = 0;
      const t = setInterval(() => { if (location.hash === "#/network" && n++ < 15) load(true); else clearInterval(t); }, 3000);
    } catch (ex) { toast(ex.message, "error"); }
  }
  async function deepScan() {
    if (!await confirmDialog("Deep scan fuses discovery + nmap OS/service detection + NetBIOS names into full device profiles for your local network. This can take a few minutes.", "Start deep scan")) return;
    try {
      await API.post("/api/recon/scan", { connector: "deep-scan", target: "", profile: "thorough", confirmed: true });
      toast("Deep scan started; device profiles will fill in as it runs");
      let n = 0;
      const t = setInterval(() => { if (location.hash === "#/network" && n++ < 40) load(true); else clearInterval(t); }, 4000);
    } catch (ex) { toast(ex.message, "error"); }
  }

  load(true);
}
