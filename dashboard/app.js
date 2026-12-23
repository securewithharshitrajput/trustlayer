"use strict";
const $ = (s, r = document) => r.querySelector(s);
const $$ = (s, r = document) => [...r.querySelectorAll(s)];
const esc = (t) => String(t).replace(/[&<>"]/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;" }[c]));

const LAYER_INFO = {
  sig:   ["Is it from an enrolled vehicle, and unchanged?", "have"],
  fresh: ["Generated in the last 500 ms, and not a duplicate", "new"],
  guard: ["Module confirms CAN brake data with its own IMU before signing", "new"],
  mbd:   ["Physics checks on every sender, reports, revocation list", "new"],
  flood: ["Cheap checks before crypto, rate limits, brake frames first", "new"],
  time:  ["Distrust GNSS time that jumps against the holdover clock", "new"],
};
const FIELD_COLORS = ["#64748b", "#9887ef", "#338ced", "#338ced", "#00a888", "#0aac23", "#0aac23", "#0aac23", "#e76624", "#eb6263"];
const PRESET_ORDER = ["No security", "Signatures only", "TrustLayer"];

let cur = null, prev = null, tCur = 0;
const seen = {};                       // last rendered JSON per panel, to skip unchanged work
let bannerUntil = 0, lastResultKey = null;

// ------------------------------------------------------------------ helpers
async function post(path, body = {}) {
  try {
    const r = await fetch(path, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body) });
    const j = await r.json();
    toast(j.message, j.ok);
    return j;
  } catch (e) {
    toast("Server not reachable: is run.py still running?", false);
  }
}
let toastTimer;
function toast(msg, ok = true) {
  const t = $("#toast");
  t.textContent = msg;
  t.className = "toast" + (ok ? "" : " err");
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => t.classList.add("hidden"), 3800);
}
function changed(key, value) {
  const j = JSON.stringify(value);
  if (seen[key] === j) return false;
  seen[key] = j;
  return true;
}

// ---------------------------------------------------------------- controls
$$(".tabs button").forEach((b) => b.addEventListener("click", () => {
  $$(".tabs button").forEach((x) => x.classList.toggle("on", x === b));
  $$(".tab").forEach((t) => t.classList.toggle("on", t.id === "tab-" + b.dataset.tab));
}));
$$("[data-preset]").forEach((b) => b.addEventListener("click", () => post("/api/defenses", { preset: b.dataset.preset })));
$$("[data-attack]").forEach((b) => b.addEventListener("click", () => post("/api/attack", { name: b.dataset.attack })));
$("[data-action=reset]").addEventListener("click", () => post("/api/reset"));
$("[data-action=clear-results]").addEventListener("click", () => post("/api/clear-results"));
$$("[data-fleet]").forEach((b) => b.addEventListener("click", () => post("/api/fleet/" + b.dataset.fleet)));
$$("[data-fleet-attack]").forEach((b) => b.addEventListener("click", () => post("/api/fleet/attack", { name: b.dataset.fleetAttack })));
$("#fleet-defended").addEventListener("change", (e) => post("/api/fleet/defended", { on: e.target.checked }));

function buildLayers(layers) {
  const box = $("#layers");
  box.innerHTML = "";
  for (const [key, name] of Object.entries(layers)) {
    const [desc, kind] = LAYER_INFO[key] || ["", "new"];
    const row = document.createElement("label");
    row.className = "layer";
    row.innerHTML = `<span class="switch"><input type="checkbox" data-layer="${key}"><span></span></span>
      <div><div class="t">${esc(name)}</div><div class="d">${esc(desc)}</div></div>
      <span class="badge ${kind}">${kind === "have" ? "you have this" : "TrustLayer"}</span>`;
    row.querySelector("input").addEventListener("change", (e) => post("/api/defenses", { layer: key, on: e.target.checked }));
    box.appendChild(row);
  }
}

// ------------------------------------------------------------------ render
function render(s) {
  if (!seen.layersBuilt) { buildLayers(s.layers); seen.layersBuilt = true; }
  for (const [k, on] of Object.entries(s.defenses)) {
    const i = $(`input[data-layer="${k}"]`);
    if (i && i.checked !== on) i.checked = on;
  }
  $$("[data-preset]").forEach((b) => b.classList.toggle("on", b.textContent.trim() === s.label));

  $$("[data-attack]").forEach((b) => {
    const needs = b.hasAttribute("data-needs-capture") && !s.captured;
    b.disabled = (!!s.busy && b.dataset.attack !== "real-brake") || needs;
    b.title = needs ? "Press 'Real emergency brake' first so the attacker can record a frame" : "";
  });
  $("#status").textContent = s.busy ? `Running: ${s.attacks[s.busy] || s.busy}…` : (s.captured ? "" : "Tip: press Real emergency brake first; the attacker records it for the replay attacks.");

  renderTiles(s.metrics);
  renderBanner(s);
  if (changed("events", s.events.at(-1))) renderLog($("#events"), s.events);
  if (changed("frame", s.frame.hex)) renderHex(s.frame);
  if (changed("matrix", s.matrix)) renderMatrix(s.matrix, s.attacks);
  if (changed("fleet", s.fleet)) renderFleet(s.fleet);
}

function tile(k, v, sub, cls = "") {
  return `<div class="tile ${cls}"><div class="k">${k}</div><div class="v">${v}</div><div class="s">${sub}</div></div>`;
}
function renderTiles(m) {
  const html = [
    tile("Phantom brakes", m.phantom, "cars braked for a fake warning", m.phantom ? "bad" : "ok"),
    tile("Real warnings", m.genuine_warnings, `${m.missed} lost`, m.missed ? "bad" : ""),
    tile("Worst warning delay", `${m.worst_latency_ms} ms`, "safety budget 100 ms", m.worst_latency_ms > 100 ? "bad" : ""),
    tile("Near misses", m.near_miss, "gap under 6 m", m.near_miss ? "bad" : ""),
    tile("Frames blocked", m.blocked.toLocaleString(), "by a defence layer"),
    tile("Cars revoked", m.revocations, m.innocent ? `${m.innocent} innocent` : "by the authority", m.innocent ? "bad" : ""),
    tile("Receiver CPU", `${Math.round(m.load * 100)}%`, `queue ${m.backlog} frames`, m.load > 0.95 ? "bad" : ""),
    tile("Message size", "96 B", "signed beacon"),
  ].join("");
  if (changed("tiles", html)) $("#tiles").innerHTML = html;
}

function renderBanner(s) {
  const b = $("#banner");
  const last = [...s.events].reverse().find((e) => e.level === "result");
  const key = last ? last.t + last.text : null;
  if (!seen.bannerInit) {          // don't replay an old result when the page first loads
    seen.bannerInit = true;
    lastResultKey = key;
  } else if (key && key !== lastResultKey) {
    bannerUntil = performance.now() + 9000;
    lastResultKey = key;
  }
  if (s.window) {
    b.className = "banner running";
    b.innerHTML = `<span class="chip running">ATTACK RUNNING</span><span>${esc(s.attacks[s.window.name] || s.window.name)} · defences: ${esc(s.window.label)}</span>`;
  } else if (last && performance.now() < bannerUntil) {
    const harm = !/→ (Blocked by|No effect)/.test(last.text);
    const txt = last.text.replace(/^RESULT \(([^)]*)\): /, "");
    b.className = "banner " + (harm ? "harm" : "blocked");
    b.innerHTML = `<span class="chip ${harm ? "harm" : "blocked"}">${harm ? "✕ HARM" : "✓ BLOCKED"}</span><span>${esc(txt)}</span>`;
  } else {
    b.className = "banner hidden";
  }
}

function renderLog(box, events) {
  box.innerHTML = [...events].reverse().map((e) =>
    `<div class="ev ${e.level}"><span class="tm">${e.t.toFixed(1)}s</span><span>${esc(e.text)}</span></div>`).join("");
}

function renderHex(f) {
  if (!f.hex) return;
  const bytes = f.hex.match(/../g);
  let i = 0, html = "", legend = "";
  f.fields.forEach(([name, n], k) => {
    const c = FIELD_COLORS[k % FIELD_COLORS.length];
    for (let j = 0; j < n; j++, i++) html += `<span style="background:${c}33;color:#e6ebf5" title="${esc(name)}">${bytes[i] || ""}</span>`;
    legend += `<span><i style="background:${c}"></i>${esc(name)} ${n}</span>`;
  });
  $("#hex").innerHTML = html;
  $("#hex-legend").innerHTML = legend;
  $("#frame-len").textContent = `· ${f.len} bytes, fits one 127-byte radio frame`;
}

function renderMatrix(matrix, attacks) {
  const cols = [...PRESET_ORDER];
  Object.values(matrix).forEach((row) => Object.keys(row).forEach((l) => { if (!cols.includes(l)) cols.push(l); }));
  let html = `<tr><th>Attack</th>${cols.map((c) => `<th>${esc(c)}</th>`).join("")}</tr>`;
  for (const [key, name] of Object.entries(attacks)) {
    html += `<tr><td>${esc(name)}</td>`;
    for (const c of cols) {
      const r = (matrix[key] || {})[c];
      html += r
        ? `<td><span class="chip ${r.verdict}">${r.verdict === "harm" ? "✕ HARM" : "✓ BLOCKED"}</span><div class="cell-sum">${esc(r.summary)}</div></td>`
        : `<td class="empty">not run yet</td>`;
    }
    html += "</tr>";
  }
  $("#matrix").innerHTML = html;
}

// ------------------------------------------------------------------- fleet
function renderFleet(f) {
  $("#fleet-defended").checked = f.defended;
  $("#fleet-vehicles").innerHTML = `<tr><th>Vehicle</th><th>Installed model</th><th class="num">Pedestrian detection</th><th>Last update</th></tr>` +
    f.vehicles.map((v) => `<tr><td>${esc(v.name)}</td><td>v${v.installed}</td>
      <td class="num ${v.pedestrian < 90 ? "pill-bad" : "pill-ok"}">${v.pedestrian}%</td><td>${esc(v.log)}</td></tr>`).join("");
  $("#q-total").textContent = `· ${f.quarantine_total} records`;
  $("#r-total").textContent = `· ${f.rejected_total} records`;
  $("#quarantine").innerHTML = f.quarantine.slice().reverse().map((q) => `<div><b>${esc(q.v)} #${q.seq}</b> · ${esc(q.why)}</div>`).join("") || `<span class="muted">empty</span>`;
  $("#rejected").innerHTML = f.rejected.slice().reverse().map((q) => `<div><b>${esc(q.v)} #${q.seq}</b> · ${esc(q.why)}</div>`).join("") || `<span class="muted">empty</span>`;
  renderLog($("#fleet-events"), f.events);
  renderChart(f.history);
}

function renderChart(hist) {
  const svg = $("#chart");
  const W = svg.clientWidth || 520, H = 260, L = 40, R = 12, T = 16, B = 44;
  const n = Math.max(hist.length, 1);
  const bw = Math.min(54, (W - L - R) / n - 10);
  const y = (p) => T + (H - T - B) * (1 - p / 100);
  let g = "";
  for (const p of [0, 50, 100]) {
    g += `<line x1="${L}" x2="${W - R}" y1="${y(p)}" y2="${y(p)}" stroke="#243049" stroke-width="1"/>
          <text x="${L - 8}" y="${y(p) + 4}" fill="#9aa6bd" font-size="11" text-anchor="end">${p}%</text>`;
  }
  g += `<line x1="${L}" x2="${W - R}" y1="${y(95)}" y2="${y(95)}" stroke="#9aa6bd" stroke-dasharray="4 4" stroke-width="1"/>
        <text x="${W - R}" y="${y(95) - 5}" fill="#9aa6bd" font-size="11" text-anchor="end">target 95%</text>`;
  const minP = Math.min(...hist.map((h) => h.recall.pedestrian));
  hist.forEach((h, i) => {
    const p = h.recall.pedestrian;
    const slot = (W - L - R) / n;
    const x = L + slot * i + (slot - bw) / 2;
    const top = y(p), base = y(0), r = Math.min(4, bw / 2);
    const path = `M${x},${base} L${x},${top + r} Q${x},${top} ${x + r},${top} L${x + bw - r},${top} Q${x + bw},${top} ${x + bw},${top + r} L${x + bw},${base} Z`;
    g += `<path d="${path}" fill="#338ced"/>`;
    g += `<rect x="${x - 4}" y="${T}" width="${bw + 8}" height="${H - T - B}" fill="transparent" data-i="${i}" class="hit"/>`;
    g += `<text x="${x + bw / 2}" y="${H - B + 16}" fill="#9aa6bd" font-size="11" text-anchor="middle">v${h.version}</text>`;
    if (i === hist.length - 1 || p === minP) g += `<text x="${x + bw / 2}" y="${top - 6}" fill="#eef2f8" font-size="12" font-weight="600" text-anchor="middle">${p}%</text>`;
    if (h.note !== "normal round" && !h.note.startsWith("factory")) g += `<text x="${x + bw / 2}" y="${H - B + 30}" fill="#9aa6bd" font-size="10" text-anchor="middle">${esc(h.note)}</text>`;
  });
  svg.setAttribute("viewBox", `0 0 ${W} ${H}`);
  svg.innerHTML = g;
  const tip = $("#chart-tip");
  $$(".hit", svg).forEach((el) => {
    el.addEventListener("mouseenter", () => {
      const h = hist[+el.dataset.i];
      tip.innerHTML = `<b>Model v${h.version}</b> · ${esc(h.note)}<br>Pedestrian detection ${h.recall.pedestrian}%<br>Overall accuracy ${h.accuracy}%`;
      tip.classList.remove("hidden");
      tip.style.left = Math.min(+el.getAttribute("x"), W - 190) + "px";
      tip.style.top = "8px";
    });
    el.addEventListener("mouseleave", () => tip.classList.add("hidden"));
  });
  $("#chart-table").innerHTML = `<tr><th>Model</th><th>Round</th><th class="num">Pedestrian</th><th class="num">Accuracy</th></tr>` +
    hist.map((h) => `<tr><td>v${h.version}</td><td>${esc(h.note)}</td><td class="num">${h.recall.pedestrian}%</td><td class="num">${h.accuracy}%</td></tr>`).join("");
}

// ------------------------------------------------------------------- canvas
const canvas = $("#road");
const ctx = canvas.getContext("2d");
function ringDelta(a, b, ring) { let d = ((a - b) % ring + ring) % ring; return d > ring / 2 ? d - ring : d; }

function draw() {
  requestAnimationFrame(draw);
  if (!cur) return;
  const dpr = window.devicePixelRatio || 1;
  const size = canvas.clientWidth;
  if (canvas.width !== Math.round(size * dpr)) { canvas.width = Math.round(size * dpr); canvas.height = Math.round(size * dpr); }
  ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
  ctx.clearRect(0, 0, size, size);
  const ring = cur.ring, Rm = ring / (2 * Math.PI);
  const cx = size / 2, cy = size / 2, R = size * 0.36, roadW = size * 0.055;
  const alpha = Math.min(1, (performance.now() - tCur) / 100);
  const pos = (s) => { const th = s / Rm; return [cx + R * Math.cos(th), cy - R * Math.sin(th), th]; };
  const now = performance.now();

  // road
  ctx.lineWidth = roadW; ctx.strokeStyle = "#1a2337"; ctx.beginPath(); ctx.arc(cx, cy, R, 0, Math.PI * 2); ctx.stroke();
  ctx.lineWidth = 1.5; ctx.strokeStyle = "#33415f";
  for (const off of [-roadW / 2, roadW / 2]) { ctx.beginPath(); ctx.arc(cx, cy, R + off, 0, Math.PI * 2); ctx.stroke(); }
  ctx.setLineDash([8, 10]); ctx.strokeStyle = "#3a4867"; ctx.beginPath(); ctx.arc(cx, cy, R, 0, Math.PI * 2); ctx.stroke(); ctx.setLineDash([]);

  // attacker radio (a parked van on the overpass)
  const radio = cur.busy && ["forge", "replay", "gnss-replay", "flood"].includes(cur.busy);
  const ax = size * 0.94, ay = size * 0.05;
  ctx.fillStyle = radio ? "#f59e0b" : "#4b587a"; ctx.strokeStyle = ctx.fillStyle; ctx.lineWidth = 2;
  ctx.beginPath(); ctx.moveTo(ax, ay + 18); ctx.lineTo(ax, ay - 2); ctx.stroke();
  ctx.beginPath(); ctx.arc(ax, ay - 4, 3.5, 0, Math.PI * 2); ctx.fill();
  if (radio) for (let k = 1; k <= 3; k++) {
    const ph = ((now / 600) + k / 3) % 1;
    ctx.globalAlpha = 1 - ph; ctx.beginPath(); ctx.arc(ax, ay - 4, 6 + ph * 26, Math.PI * 0.6, Math.PI * 1.4); ctx.stroke();
  }
  ctx.globalAlpha = 1; ctx.font = "11px system-ui"; ctx.textAlign = "right"; ctx.fillStyle = "#9aa6bd";
  ctx.fillText("attacker radio", ax + 8, ay + 32);

  // centre text
  ctx.textAlign = "center";
  ctx.fillStyle = "#9aa6bd"; ctx.font = "12px system-ui"; ctx.fillText("DEFENCES", cx, cy - 34);
  ctx.fillStyle = cur.label === "TrustLayer" ? "#2dd4bf" : cur.label === "No security" ? "#ff8da1" : "#eef2f8";
  ctx.font = `700 ${Math.round(size * 0.042)}px system-ui`; ctx.fillText(cur.label.length > 26 ? "Custom" : cur.label, cx, cy - 6);
  ctx.fillStyle = "#9aa6bd"; ctx.font = "12px system-ui";
  ctx.fillText("1 km ring road · 10 signed beacons/s per car", cx, cy + 18);
  const speeds = cur.vehicles.map((v) => Math.round(v.kmh));
  ctx.fillText(`speeds: ${speeds.join(" · ")} km/h`, cx, cy + 36);

  // vehicles
  const prevBy = {};
  if (prev) prev.vehicles.forEach((v) => (prevBy[v.name] = v));
  for (const v of cur.vehicles) {
    const p0 = prevBy[v.name];
    const s = p0 ? p0.s + ringDelta(v.s, p0.s, ring) * alpha : v.s;
    const [x, y, th] = pos(s);
    // halo
    if (v.phantom || v.near_miss) {
      const pulse = 0.5 + 0.5 * Math.sin(now / 120);
      ctx.fillStyle = `rgba(244,63,94,${0.25 + 0.35 * pulse})`; ctx.beginPath(); ctx.arc(x, y, 22, 0, Math.PI * 2); ctx.fill();
    } else if (v.v2v) {
      ctx.fillStyle = "rgba(245,158,11,.28)"; ctx.beginPath(); ctx.arc(x, y, 19, 0, Math.PI * 2); ctx.fill();
    }
    if (v.guard || v.spoof_detected) {
      ctx.strokeStyle = "#22c55e"; ctx.lineWidth = 2.5; ctx.beginPath(); ctx.arc(x, y, 20, 0, Math.PI * 2); ctx.stroke();
    }
    // body, pointing along the direction of travel (anticlockwise)
    ctx.save(); ctx.translate(x, y); ctx.rotate(-th - Math.PI / 2);
    const Lc = 24, Wc = 13;
    ctx.fillStyle = v.revoked ? "#475569" : v.compromised ? "#a78bfa" : "#38bdf8";
    roundRect(-Lc / 2, -Wc / 2, Lc, Wc, 4); ctx.fill();
    ctx.fillStyle = "rgba(10,15,28,.55)"; roundRect(-Lc / 2 + 13, -Wc / 2 + 2, 6, Wc - 4, 2); ctx.fill();  // windscreen
    if (v.braking || v.v2v) { ctx.fillStyle = "#ff2d55"; ctx.shadowColor = "#ff2d55"; ctx.shadowBlur = 12;
      ctx.fillRect(-Lc / 2 - 1, -Wc / 2 + 1, 3, 3); ctx.fillRect(-Lc / 2 - 1, Wc / 2 - 4, 3, 3); ctx.shadowBlur = 0; }
    ctx.restore();
    // label outside the ring
    const lx = cx + (R + roadW + 22) * Math.cos(th), ly = cy - (R + roadW + 22) * Math.sin(th);
    ctx.textAlign = "center"; ctx.fillStyle = "#eef2f8"; ctx.font = "600 12px system-ui";
    ctx.fillText(v.name.replace("Car ", "C"), lx, ly - 2);
    ctx.fillStyle = "#9aa6bd"; ctx.font = "11px system-ui"; ctx.fillText(`${Math.round(v.kmh)} km/h`, lx, ly + 11);
    const tags = [];
    if (v.revoked) tags.push(["REVOKED", "#a78bfa"]);
    if (v.compromised) tags.push(["HACKED", "#a78bfa"]);
    if (v.injected) tags.push(["OBD DONGLE", "#f59e0b"]);
    if (v.spoofed) tags.push(["GNSS SPOOFED", "#f59e0b"]);
    if (v.guard) tags.push(["GUARD HELD", "#22c55e"]);
    if (v.spoof_detected) tags.push(["SPOOF CAUGHT", "#22c55e"]);
    if (v.phantom) tags.push(["PHANTOM BRAKE", "#f43f5e"]);
    if (v.distrusted && !v.revoked) tags.push([`DISTRUSTED ×${v.distrusted}`, "#22c55e"]);
    tags.forEach(([t, c], k) => { ctx.fillStyle = c; ctx.font = "700 10px system-ui"; ctx.fillText(t, lx, ly + 24 + k * 12); });
    // ghost car invented by a hacked module
    if (v.ghost_s !== null && v.ghost_s !== undefined) {
      const [gx, gy, gth] = pos(v.ghost_s);
      ctx.save(); ctx.translate(gx, gy); ctx.rotate(-gth - Math.PI / 2);
      ctx.setLineDash([3, 3]); ctx.strokeStyle = "#a78bfa"; ctx.lineWidth = 1.5; roundRect(-12, -6.5, 24, 13, 4); ctx.stroke(); ctx.setLineDash([]);
      ctx.restore();
      const glx = cx + (R - roadW - 16) * Math.cos(gth), gly = cy - (R - roadW - 16) * Math.sin(gth);
      ctx.fillStyle = "#a78bfa"; ctx.font = "700 10px system-ui"; ctx.fillText("GHOST", glx, gly);
    }
  }
}
function roundRect(x, y, w, h, r) {
  ctx.beginPath(); ctx.moveTo(x + r, y); ctx.arcTo(x + w, y, x + w, y + h, r); ctx.arcTo(x + w, y + h, x, y + h, r);
  ctx.arcTo(x, y + h, x, y, r); ctx.arcTo(x, y, x + w, y, r); ctx.closePath();
}

// -------------------------------------------------------------------- feed
function connect() {
  const es = new EventSource("/events");
  es.onopen = () => { $("#conn").textContent = "live"; $("#conn").classList.add("live"); };
  es.onmessage = (e) => {
    const s = JSON.parse(e.data);
    prev = cur; cur = s; tCur = performance.now();
    render(s);
  };
  es.onerror = () => { $("#conn").textContent = "reconnecting…"; $("#conn").classList.remove("live"); };
}
connect();
requestAnimationFrame(draw);

// ------------------------------------------------------------- guided demo
// A step-by-step run of the demo with a talk track. Each step sets the defences
// and launches the attack through the same API as the buttons above.
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const preset = (p) => post("/api/defenses", { preset: p });
const layer = (l, on = true) => post("/api/defenses", { layer: l, on });
const attack = (name) => post("/api/attack", { name });
const fleet = (what, body) => post("/api/fleet/" + what, body);
const showTab = (name) => $(`.tabs button[data-tab=${name}]`).click();
const resetRoad = async () => { await post("/api/reset"); await sleep(1000); };   // let every car hear the others first
const recordBrake = async () => { await attack("real-brake"); await sleep(1500); };

const GUIDE = [
  { part: "1 · Opening", tab: "v2v", t: "Set up: clean road, no security",
    say: "“Your V2X module already signs every message in a secure element. That's the right foundation. But a signature proves <b>who</b> sent a message, not that it is <b>true</b>.”",
    act: async () => { await resetRoad(); await post("/api/clear-results"); await preset("none"); } },
  { part: "1 · Opening", tab: "v2v", t: "Real emergency brake, Car 1",
    say: "“Car 1 brakes hard. Every car behind gets the warning within 100 ms. That's V2V working. The attacker's radio, top right, has just recorded the warning.”",
    act: () => attack("real-brake") },
  { part: "2 · Outsiders", tab: "v2v", t: "No security → forged hard brake",
    say: "“Anyone with a cheap radio can fake a hard-brake warning. Every car brakes for nothing.”",
    act: async () => { await preset("none"); await attack("forge"); } },
  { part: "2 · Outsiders", tab: "v2v", t: "Signatures only → forged hard brake",
    say: "“This is what your secure element gives you: the forged message has a bad signature and is dropped.”",
    act: async () => { await preset("baseline"); await attack("forge"); } },
  { part: "2 · Outsiders", tab: "v2v", t: "Signatures only → replay a recorded brake",
    say: "“Now the attacker replays the real warning it recorded. The signature is valid because it is a real message. Cars brake again.” <i>(Waits for traffic, about 10–20 s.)</i>",
    act: async () => { await preset("baseline"); await attack("replay"); } },
  { part: "2 · Outsiders", tab: "v2v", t: "TrustLayer → replay",
    say: "“With a 500 ms freshness window, an old message is stale and dropped.”",
    act: async () => { await preset("trustlayer"); await attack("replay"); } },
  { part: "3 · The signed lie", tab: "v2v", t: "Signatures only → OBD dongle fakes a brake on Car 2",
    say: "“A cheap OBD dongle injects brake-pressure frames on Car 2's CAN bus. The module reads the bus and signs what it reads. Four cars brake, <b>with valid signatures</b>. The key is fine; the input is a lie.”",
    act: async () => { await resetRoad(); await preset("baseline"); await attack("can-inject"); } },
  { part: "3 · The signed lie", tab: "v2v", t: "Signatures + misbehaviour detection only",
    say: "“Detecting it at the receivers works: no phantom brakes. But innocent Car 2 is revoked, and its owner loses V2V because of a dongle.”",
    act: async () => { await preset("baseline"); await layer("mbd"); await attack("can-inject"); } },
  { part: "3 · The signed lie", tab: "v2v", t: "TrustLayer → same dongle attack",
    say: "“Car 2 shows GUARD HELD. Its own IMU says it isn't braking, so it never signs the warning. Your module already has a 6-axis IMU, so this check is almost free.”",
    act: async () => { await resetRoad(); await preset("trustlayer"); await attack("can-inject"); } },
  { part: "3 · The signed lie", tab: "v2v", t: "TrustLayer → hacked module sends fake brakes (Car 3)",
    say: "“Now the module itself is hacked and lies with its real key. The receivers' physics checks catch it: it claims −8 m/s² but its own speed isn't changing. Two cars report it with evidence, and it is revoked.”",
    act: async () => { await preset("trustlayer"); await attack("compromise-fake"); } },   // set the preset so the step works even if you jump to it
  { part: "3 · The signed lie", tab: "v2v", t: "TrustLayer → hacked module invents a ghost car (Car 4)",
    say: "“A ghost car 60 m ahead. Its position jumps further than its speed allows, so it's caught as a teleport and revoked.”",
    act: async () => { await preset("trustlayer"); await attack("compromise-ghost"); } },   // set the preset so the step works even if you jump to it
  { part: "4 · Abusing the defence", tab: "v2v", t: "Signatures only → hacked cars frame honest Car 2",
    say: "“Reporting is itself a weapon. Two hacked cars report honest Car 2. If the authority just counts reports, Car 2 is blacklisted.”",
    act: async () => { await resetRoad(); await preset("baseline"); await attack("false-report"); } },
  { part: "4 · Abusing the defence", tab: "v2v", t: "TrustLayer → same framing attempt",
    say: "“TrustLayer's authority checks the evidence: Car 2's own signed messages, re-checked with the same physics. They pass, so the reports are provably false, and the two liars are revoked instead.”",
    act: async () => { await resetRoad(); await preset("trustlayer"); await attack("false-report"); } },
  { part: "5 · Time and floods", tab: "v2v", t: "Signatures + freshness → GNSS spoof and replay on Car 5",
    say: "“Freshness depends on time, and the module takes its clock from GNSS. A spoofer moves Car 5's clock back. Now Car 5's own messages look stale to every other car, and it rejects their real ones: it is silenced and deaf. (The replayed warning itself is caught, because it is older than the last message Car 5 heard from that car.)” <i>(About 10–20 s.)</i>",
    act: async () => { await resetRoad(); await preset("baseline"); await layer("fresh"); await recordBrake(); await attack("gnss-replay"); } },
  { part: "5 · Time and floods", tab: "v2v", t: "TrustLayer → GNSS spoof and replay",
    say: "“SPOOF CAUGHT: GNSS time jumped against the module's own holdover clock, so it is ignored.”",
    act: async () => { await preset("trustlayer"); await attack("gnss-replay"); } },
  { part: "5 · Time and floods", tab: "v2v", t: "Signatures only → junk flood during a real brake",
    say: "“2,500 junk frames a second. Every one costs a signature check, so the receivers fall behind and the real warning arrives far too late.”",
    act: async () => { await preset("baseline"); await attack("flood"); } },
  { part: "5 · Time and floods", tab: "v2v", t: "TrustLayer → same flood",
    say: "“Cheap checks first, about 90 times cheaper than a signature check (measured), plus per-sender rate limits and brake warnings first. The warning is on time: worst delay 0 ms.”",
    act: async () => { await resetRoad(); await preset("trustlayer"); await attack("flood"); } },   // reset so the delay tile shows this run only
  { part: "6 · Fleet learning", tab: "fleet", t: "No checks → one hacked car poisons the fleet",
    say: "“With collective learning, one compromised vehicle uploads pedestrian scenes labelled ‘empty road’. Pedestrian detection falls <b>across the whole fleet</b>.”",
    act: async () => { await fleet("reset"); await fleet("defended", { on: false }); await fleet("round"); await fleet("attack", { name: "poison" }); } },
  { part: "6 · Fleet learning", tab: "fleet", t: "Fleet trust checks → same poisoning",
    say: "“Signed, hash-chained records, screened against the trusted model. Car 3 is flagged and quarantined; detection stays about 97%.”",
    act: async () => { await fleet("reset"); await fleet("defended", { on: true }); await fleet("round"); await fleet("attack", { name: "poison" }); } },
  { part: "6 · Fleet learning", tab: "fleet", t: "Tampered model and rollback",
    say: "“A modified model without the release key, and a validly signed but old model. All six vehicles refuse both.”",
    act: async () => { await fleet("attack", { name: "tamper-model" }); await sleep(600); await fleet("attack", { name: "rollback" }); } },
  { part: "7 · Close", tab: "results", t: "Results: every attack against every defence level",
    say: "“Everything here comes from your public pages; I haven't touched your systems. These are the questions I'd want to answer in my first month.” Then open docs/FINDINGS.md.",
    act: async () => {} },
];

let gStep = Math.min(+localStorage.getItem("tl-guide-step") || 0, GUIDE.length - 1);
let gRanAt = -1;
function guideRender() {
  const s = GUIDE[gStep];
  $("#g-part").textContent = s.part;
  $("#g-count").textContent = `${gStep + 1} of ${GUIDE.length}`;
  $("#g-title").textContent = s.t;
  $("#g-say").innerHTML = s.say;            // fixed strings above, never server data
  $("#g-prev").disabled = gStep === 0;
  $("#g-next").disabled = gStep === GUIDE.length - 1;
  const run = $("#g-run");
  run.textContent = gRanAt === gStep ? "✓ Ran · run again" : "Run this step";
  run.classList.toggle("done", gRanAt === gStep);
  localStorage.setItem("tl-guide-step", gStep);
}
function guideGo(i) {
  gStep = Math.max(0, Math.min(GUIDE.length - 1, i));
  showTab(GUIDE[gStep].tab);
  guideRender();
}
function guideToggle(open = $("#guide").classList.contains("hidden")) {
  $("#guide").classList.toggle("hidden", !open);
  document.body.classList.toggle("guide-open", open);
  $("#guide-btn").classList.toggle("on", open);
  if (open) guideGo(gStep);
}
async function guideRun() {
  const run = $("#g-run");
  if (run.disabled) return;
  run.disabled = true;
  try {
    const t0 = performance.now();       // never change defences under a running attack
    while (cur && cur.busy && performance.now() - t0 < 30000) {
      run.textContent = "Waiting for the last attack…";
      await sleep(250);
    }
    run.textContent = "Running…";
    showTab(GUIDE[gStep].tab);
    await GUIDE[gStep].act();
    gRanAt = gStep;
  } finally {
    run.disabled = false;
    guideRender();
  }
}
$("#guide-btn").addEventListener("click", () => guideToggle());
$("#g-close").addEventListener("click", () => guideToggle(false));
$("#g-prev").addEventListener("click", () => guideGo(gStep - 1));
$("#g-next").addEventListener("click", () => guideGo(gStep + 1));
$("#g-run").addEventListener("click", guideRun);
document.addEventListener("keydown", (e) => {
  if (e.target.closest("input, textarea, select") || e.ctrlKey || e.metaKey || e.altKey) return;
  const open = !$("#guide").classList.contains("hidden");
  if (e.key === "g" || e.key === "G") { guideToggle(); e.preventDefault(); return; }
  if (!open) return;
  if (e.key === "ArrowRight" || e.key === "PageDown") { guideGo(gStep + 1); e.preventDefault(); }
  else if (e.key === "ArrowLeft" || e.key === "PageUp") { guideGo(gStep - 1); e.preventDefault(); }
  else if (e.key === "r" || e.key === "R") { guideRun(); e.preventDefault(); }
});
