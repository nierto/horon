import { parseHtt } from "../readers/js/htt_reader.mjs";

// --- State -----------------------------------------------------------------

let wasmExports = null;
let fzstdModule = null;
let currentFile = null;       // Parsed HttFile
let currentFileName = "";
let positions = new Map();    // key -> [x, y, z, w] in Poincaré ball
let semanticVecs = new Map(); // key -> Float64Array (user dims 16+)
let gaclBands = new Map();    // key -> Float64Array (dims 0..11)
let visibleKeys = [];
let selectedKey = null;
let mode = "poincare";        // "poincare" | "semantic"

// View transform state
let center2d = [0, 0];        // Möbius recenter target in active 2D plane
let zoom = 1.0;
let rotYaw = 0.45;
let rotPitch = 0.25;
let panX = 0;
let panY = 0;
let dragging = false;
let dragMoved = false;
let lastMouse = [0, 0];
let screenPts = [];           // [{ key, sx, sy, r, depth }]

// --- DOM refs --------------------------------------------------------------

const canvas = document.getElementById("stage");
const ctx = canvas.getContext("2d");
const dropZone = document.getElementById("dropZone");
const emptyPrompt = document.getElementById("emptyPrompt");
const stageHud = document.getElementById("stageHud");
const wasmBadge = document.getElementById("wasmBadge");
const fileInput = document.getElementById("fileInput");
const sampleSelect = document.getElementById("sampleSelect");
const tabPoincare = document.getElementById("tabPoincare");
const tabSemantic = document.getElementById("tabSemantic");
const poincareControls = document.getElementById("poincareControls");
const semanticControls = document.getElementById("semanticControls");
const projSelect = document.getElementById("projSelect");
const showEdges = document.getElementById("showEdges");
const showLabels = document.getElementById("showLabels");
const semX = document.getElementById("semX");
const semY = document.getElementById("semY");
const semSummary = document.getElementById("semSummary");
const searchInput = document.getElementById("searchInput");
const statsLine = document.getElementById("statsLine");
const resetViewBtn = document.getElementById("resetViewBtn");
const headerInfo = document.getElementById("headerInfo");
const nodeInfo = document.getElementById("nodeInfo");
const nodeList = document.getElementById("nodeList");
const nodeCountBadge = document.getElementById("nodeCountBadge");

// --- WASM loader -----------------------------------------------------------

async function initWasm() {
  try {
    const resp = await fetch("./horon_engine.wasm");
    if (!resp.ok) throw new Error(`HTTP ${resp.status}`);
    const bytes = await resp.arrayBuffer();
    const { instance } = await WebAssembly.instantiate(bytes, {});
    wasmExports = instance.exports;
    wasmBadge.textContent = "WASM horon-engine ready";
    wasmBadge.className = "badge badge-ok";
  } catch (err) {
    console.warn("WASM horon-engine unavailable, falling back to radial layout:", err);
    wasmBadge.textContent = "Fallback layout (no WASM)";
    wasmBadge.className = "badge badge-fallback";
  }
}

function embedViaWasm(httFile) {
  if (!wasmExports) return null;
  const tauRaw = le16ToSignedBigInt(httFile.header.tau).toString();
  const nodes = [];
  for (const [key, node] of httFile.nodes.entries()) {
    const ciStr = node.internalMeta?.get("_child_index");
    const ci = ciStr !== undefined ? Number.parseInt(ciStr, 10) : null;
    nodes.push({
      key,
      child_index: Number.isInteger(ci) && ci >= 0 ? ci : null,
    });
  }
  const reqBytes = new TextEncoder().encode(JSON.stringify({ tau_raw: tauRaw, nodes }));
  const inPtr = wasmExports.alloc(reqBytes.length);
  new Uint8Array(wasmExports.memory.buffer, inPtr, reqBytes.length).set(reqBytes);

  const packed = wasmExports.embed_tree_json(inPtr, reqBytes.length);
  wasmExports.dealloc(inPtr, reqBytes.length);

  const outPtr = Number(packed >> 32n);
  const outLen = Number(packed & 0xffffffffn);
  const outBytes = new Uint8Array(wasmExports.memory.buffer, outPtr, outLen).slice();
  wasmExports.dealloc(outPtr, outLen);

  const parsed = JSON.parse(new TextDecoder().decode(outBytes));
  if (!parsed.ok) {
    throw new Error(parsed.error || "WASM embed failed");
  }
  const map = new Map();
  for (const [k, coords] of Object.entries(parsed.positions)) {
    map.set(k, coords);
  }
  return { positions: map, maxDepth: parsed.max_depth, skipped: parsed.skipped || [] };
}

function fallbackRadialEmbed(httFile) {
  const map = new Map();
  map.set("/", [0, 0, 0, 0]);
  const byParent = new Map();
  for (const key of httFile.nodes.keys()) {
    const parent = parentOf(key);
    if (!byParent.has(parent)) byParent.set(parent, []);
    byParent.get(parent).push(key);
  }
  const golden = Math.PI * (3 - Math.sqrt(5));
  const queue = [["/", 0, 0, Math.PI * 2]];
  while (queue.length > 0) {
    const [p, depth, a0, a1] = queue.shift();
    const kids = (byParent.get(p) || []).sort();
    kids.forEach((k, idx) => {
      const frac = (idx + 0.5) / Math.max(kids.length, 1);
      const angle = a0 + frac * (a1 - a0) + depth * golden * 0.1;
      const r = Math.tanh((depth + 1) * 0.5);
      map.set(k, [r * Math.cos(angle), r * Math.sin(angle), 0, 0]);
      const span = (a1 - a0) / Math.max(kids.length, 1);
      queue.push([k, depth + 1, a0 + idx * span, a0 + (idx + 1) * span]);
    });
  }
  return { positions: map, maxDepth: 21, skipped: [] };
}

// --- Fixed-point Q64.64 helpers (display boundary only) --------------------

const TWO_64 = 18446744073709551616;

function le16ToSignedBigInt(bytes, offset = 0) {
  let v = 0n;
  for (let i = 15; i >= 0; i--) {
    v = (v << 8n) | BigInt(bytes[offset + i]);
  }
  if (v & (1n << 127n)) v -= 1n << 128n;
  return v;
}

function q64ToNumber(bytes, offset = 0) {
  const raw = le16ToSignedBigInt(bytes, offset);
  return Number(raw) / TWO_64;
}

function parentOf(key) {
  if (key === "/") return null;
  const idx = key.lastIndexOf("/");
  return idx <= 0 ? "/" : key.slice(0, idx);
}

function depthOf(key) {
  if (key === "/") return 0;
  return key.split("/").filter(Boolean).length;
}

// --- Optional browser zstd via CDN fzstd -----------------------------------

async function browserDecompress(blob, algorithm) {
  if (algorithm !== "zstd") {
    throw new Error(`Unsupported compression algorithm in browser: ${algorithm}`);
  }
  if (!fzstdModule) {
    fzstdModule = await import("https://esm.sh/fzstd@0.1.1");
  }
  return fzstdModule.decompress(blob);
}

// --- Load .htt bytes -------------------------------------------------------

async function loadHttBytes(bytes, name) {
  try {
    const file = await parseHtt(bytes, { decompress: browserDecompress });
    currentFile = file;
    currentFileName = name;
    selectedKey = null;

    // Decode semantic vectors (dims 16+) & GACL bands (dims 0..11) for display.
    semanticVecs = new Map();
    gaclBands = new Map();
    const userDims = file.header.userDims;
    for (const [key, node] of file.nodes.entries()) {
      if (node.semantic && node.semantic.length >= 16) {
        const dims = Math.floor(node.semantic.length / 16);
        if (file.header.gacl && dims >= 12) {
          const bands = new Float64Array(12);
          for (let i = 0; i < 12; i++) bands[i] = q64ToNumber(node.semantic, i * 16);
          gaclBands.set(key, bands);
        }
        if (userDims > 0 && dims >= 16 + userDims) {
          const vec = new Float64Array(userDims);
          for (let d = 0; d < userDims; d++) {
            vec[d] = q64ToNumber(node.semantic, (16 + d) * 16);
          }
          semanticVecs.set(key, vec);
        }
      }
    }

    // Compute exact Poincaré positions via WASM horon-engine (or fallback).
    const t0 = performance.now();
    const embed = embedViaWasm(file) ?? fallbackRadialEmbed(file);
    const embedMs = (performance.now() - t0).toFixed(1);
    positions = embed.positions;

    // Populate semantic axis selectors.
    semX.innerHTML = "";
    semY.innerHTML = "";
    for (let d = 0; d < Math.max(userDims, 2); d++) {
      const optX = new Option(`dim ${16 + d}`, String(d));
      const optY = new Option(`dim ${16 + d}`, String(d));
      semX.add(optX);
      semY.add(optY);
    }
    semX.value = "0";
    semY.value = userDims > 1 ? "1" : "0";
    semSummary.textContent = userDims > 0
      ? `${semanticVecs.size} nodes with ${userDims} user semantic dims`
      : "No user semantic dims in this file";

    emptyPrompt.classList.add("hidden");
    stageHud.classList.remove("hidden");

    renderHeaderPanel(file, name, embedMs, embed.maxDepth, embed.skipped.length);
    applyFilter();
    resetView();
    renderNodeInspector(null);
  } catch (err) {
    alert(`Failed to load ${name}: ${err.message}`);
    console.error(err);
  }
}

function renderHeaderPanel(file, name, embedMs, maxDepth, skipped) {
  const h = file.header;
  const tau = q64ToNumber(h.tau, 0).toFixed(4);
  const flags = [];
  if (h.compressed) flags.push(h.algorithm || "zstd");
  if (h.hasSemantic) flags.push(`sem(${h.semanticDims})`);
  if (h.gacl) flags.push("GACL");
  if (h.meaningAddressed) flags.push("meaning-addressed");
  if (h.quantized) flags.push("TQ1.9");
  if (h.walBlockCompressed) flags.push("wal-zstd");

  headerInfo.className = "kv";
  headerInfo.innerHTML = `
    <span class="k">File</span><span class="v">${escapeHtml(name)}</span>
    <span class="k">Format</span><span class="v">v${h.version} (dim ${h.dimension}, tau ${tau})</span>
    <span class="k">Flags</span><span class="v">${flags.join(", ") || "plain"}</span>
    <span class="k">Nodes</span><span class="v">${file.nodes.size} (snap ${file.snapshotNodeCount}, WAL ${file.walEntriesRead})</span>
    <span class="k">Epoch</span><span class="v">${file.epoch.toString()}</span>
    <span class="k">Embed</span><span class="v">${wasmExports ? "WASM Q64.64" : "radial"} · ${embedMs} ms (maxDepth ${maxDepth}${skipped ? `, ${skipped} skipped` : ""})</span>
  `;
}

function applyFilter() {
  if (!currentFile) return;
  const q = searchInput.value.trim().toLowerCase();
  const keys = ["/", ...[...currentFile.nodes.keys()].sort()];
  visibleKeys = q ? keys.filter((k) => k.toLowerCase().includes(q)) : keys;
  nodeCountBadge.textContent = String(currentFile.nodes.size);
  statsLine.textContent = `${visibleKeys.length} shown`;
  renderNodeList();
  draw();
}

function renderNodeList() {
  nodeList.innerHTML = "";
  const limit = Math.min(visibleKeys.length, 400);
  const frag = document.createDocumentFragment();
  for (let i = 0; i < limit; i++) {
    const key = visibleKeys[i];
    const li = document.createElement("li");
    li.textContent = key;
    if (key === selectedKey) li.className = "selected";
    li.addEventListener("click", () => selectNode(key, true));
    frag.appendChild(li);
  }
  if (visibleKeys.length > limit) {
    const li = document.createElement("li");
    li.className = "muted";
    li.textContent = `… ${visibleKeys.length - limit} more (use filter)`;
    frag.appendChild(li);
  }
  nodeList.appendChild(frag);
}

function selectNode(key, recenter = false) {
  selectedKey = key;
  renderNodeInspector(key);
  renderNodeList();
  if (recenter && mode === "poincare" && projSelect.value !== "3d") {
    const pt = project2dRaw(positions.get(key) || [0, 0, 0, 0]);
    const r2 = pt[0] * pt[0] + pt[1] * pt[1];
    if (r2 < 0.9999) center2d = [pt[0], pt[1]];
  }
  draw();
}

function renderNodeInspector(key) {
  if (!key || !currentFile) {
    nodeInfo.className = "muted";
    nodeInfo.textContent = "Click any node in the visualization to inspect it.";
    return;
  }
  const node = currentFile.nodes.get(key);
  const pos = positions.get(key) || [0, 0, 0, 0];
  const norm = Math.hypot(pos[0], pos[1], pos[2], pos[3]);
  const hypR = norm < 0.999999999 ? 2 * Math.atanh(norm) : 28.3;

  let html = `<div class="kv">
    <span class="k">Key</span><span class="v">${escapeHtml(key)}</span>
    <span class="k">Depth</span><span class="v">${depthOf(key)}</span>
    <span class="k">Poincaré</span><span class="v">[${pos.map((v) => v.toFixed(5)).join(", ")}]</span>
    <span class="k">|p| / r_H</span><span class="v">${norm.toFixed(6)} / ${hypR.toFixed(3)}</span>
  `;

  if (node) {
    html += `<span class="k">Payload</span><span class="v">${node.data.length} bytes</span>`;
    for (const [mk, mv] of node.meta.entries()) {
      html += `<span class="k">meta.${escapeHtml(mk)}</span><span class="v">${escapeHtml(mv)}</span>`;
    }
    const ci = node.internalMeta?.get("_child_index");
    if (ci !== undefined) {
      html += `<span class="k">_child_index</span><span class="v">${escapeHtml(ci)}</span>`;
    }
  }
  html += `</div>`;

  if (node && node.data.length > 0) {
    const preview = decodePayloadPreview(node.data);
    html += `<div class="payload-box">${escapeHtml(preview)}</div>`;
  }

  const vec = semanticVecs.get(key);
  if (vec && vec.length > 0) {
    const maxAbs = Math.max(1e-6, ...Array.from(vec, (v) => Math.abs(v)));
    html += `<div class="sem-bars">`;
    const count = Math.min(vec.length, 8);
    for (let i = 0; i < count; i++) {
      const pct = Math.min(100, (Math.abs(vec[i]) / maxAbs) * 100);
      html += `<div class="sem-bar-row">
        <span>d${16 + i}</span>
        <div class="sem-bar-track"><div class="sem-bar-fill" style="width:${pct.toFixed(1)}%"></div></div>
        <span>${vec[i].toFixed(3)}</span>
      </div>`;
    }
    html += `</div>`;
  }

  const bands = gaclBands.get(key);
  if (bands) {
    const active = [];
    for (let i = 0; i < 6; i++) {
      const lo = bands[i * 2];
      const hi = bands[i * 2 + 1];
      if (lo !== 0 || hi !== 0) active.push(`b${i}:[${lo.toFixed(2)},${hi.toFixed(2)}]`);
    }
    if (active.length) {
      html += `<div class="payload-box">GACL: ${escapeHtml(active.join(" "))}</div>`;
    }
  }

  nodeInfo.className = "";
  nodeInfo.innerHTML = html;
}

function decodePayloadPreview(bytes) {
  const slice = bytes.subarray(0, 512);
  try {
    const txt = new TextDecoder("utf-8", { fatal: true }).decode(slice);
    try {
      return JSON.stringify(JSON.parse(txt), null, 2);
    } catch {
      return txt;
    }
  } catch {
    return Array.from(slice.subarray(0, 64), (b) => b.toString(16).padStart(2, "0")).join(" ");
  }
}

function escapeHtml(s) {
  return String(s).replace(/[&<>"']/g, (c) => ({
    "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;",
  }[c]));
}

// --- Geometry & Rendering --------------------------------------------------

function project2dRaw(p) {
  const sel = projSelect.value;
  if (sel === "3d") return [p[0], p[1]];
  const [a, b] = sel.split(",").map(Number);
  return [p[a] || 0, p[b] || 0];
}

// Complex Möbius transformation sending `c` to the origin: (z - c) / (1 - conj(c) * z)
function mobiusShift(zx, zy, cx, cy) {
  const nx = zx - cx;
  const ny = zy - cy;
  const dx = 1 - (cx * zx + cy * zy);
  const dy = -(cx * zy - cy * zx);
  const denom = dx * dx + dy * dy || 1e-12;
  return [(nx * dx + ny * dy) / denom, (ny * dx - nx * dy) / denom];
}

function project3d(p) {
  const cy = Math.cos(rotYaw), sy = Math.sin(rotYaw);
  const cp = Math.cos(rotPitch), sp = Math.sin(rotPitch);
  const x1 = p[0] * cy - p[2] * sy;
  const z1 = p[0] * sy + p[2] * cy;
  const y2 = p[1] * cp - z1 * sp;
  const z2 = p[1] * sp + z1 * cp;
  const persp = 2.6 / (2.6 - z2 * 0.75);
  return [x1 * persp, y2 * persp, z2];
}

function depthColor(depth) {
  const hue = (205 + depth * 28) % 360;
  return `hsl(${hue}, 82%, 66%)`;
}

function resizeCanvas() {
  const dpr = window.devicePixelRatio || 1;
  const rect = canvas.getBoundingClientRect();
  canvas.width = Math.max(1, Math.floor(rect.width * dpr));
  canvas.height = Math.max(1, Math.floor(rect.height * dpr));
  ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
  draw();
}

function resetView() {
  center2d = [0, 0];
  zoom = 1.0;
  panX = 0;
  panY = 0;
  rotYaw = 0.45;
  rotPitch = 0.25;
  draw();
}

function draw() {
  const rect = canvas.getBoundingClientRect();
  const W = rect.width;
  const H = rect.height;
  ctx.clearRect(0, 0, W, H);
  screenPts = [];
  if (!currentFile) return;

  if (mode === "poincare") {
    drawPoincare(W, H);
  } else {
    drawSemantic(W, H);
  }
}

function drawPoincare(W, H) {
  const cx = W / 2 + panX;
  const cy = H / 2 + panY;
  const R = Math.min(W, H) * 0.43 * zoom;
  const is3d = projSelect.value === "3d";

  // Unit boundary circle & concentric hyperbolic radius rings (r = 1, 2, 4, 8)
  ctx.save();
  ctx.beginPath();
  ctx.arc(cx, cy, R, 0, Math.PI * 2);
  ctx.fillStyle = "rgba(18, 28, 58, 0.55)";
  ctx.fill();
  ctx.strokeStyle = "rgba(106, 166, 255, 0.45)";
  ctx.lineWidth = 1.5;
  ctx.stroke();

  for (const rHyp of [1, 2, 4, 8]) {
    const rEuc = Math.tanh(rHyp / 2);
    ctx.beginPath();
    ctx.arc(cx, cy, R * rEuc, 0, Math.PI * 2);
    ctx.strokeStyle = "rgba(139, 155, 196, 0.12)";
    ctx.lineWidth = 1;
    ctx.stroke();
  }
  ctx.restore();

  const visibleSet = new Set(visibleKeys);
  const projected = new Map();

  for (const key of visibleKeys) {
    const raw = positions.get(key) || [0, 0, 0, 0];
    let sx, sy, zDepth = 0;
    if (is3d) {
      const [x3, y3, z3] = project3d(raw);
      sx = cx + x3 * R;
      sy = cy - y3 * R;
      zDepth = z3;
    } else {
      const [px, py] = project2dRaw(raw);
      const [mx, my] = mobiusShift(px, py, center2d[0], center2d[1]);
      sx = cx + mx * R;
      sy = cy - my * R;
    }
    projected.set(key, { sx, sy, zDepth, depth: depthOf(key) });
  }

  // Parent -> child edges (quadratic curve bent slightly toward origin like geodesics)
  if (showEdges.checked) {
    ctx.save();
    ctx.lineWidth = 1;
    for (const key of visibleKeys) {
      const pKey = parentOf(key);
      if (!pKey || !visibleSet.has(pKey)) continue;
      const a = projected.get(pKey);
      const b = projected.get(key);
      if (!a || !b) continue;
      const isHighlight = key === selectedKey || pKey === selectedKey;
      ctx.strokeStyle = isHighlight
        ? "rgba(94, 234, 212, 0.9)"
        : "rgba(106, 166, 255, 0.28)";
      ctx.beginPath();
      ctx.moveTo(a.sx, a.sy);
      const midX = (a.sx + b.sx) * 0.5;
      const midY = (a.sy + b.sy) * 0.5;
      // Pull midpoint gently toward disk center for hyperbolic geodesic feel
      const ctrlX = midX + (cx - midX) * 0.14;
      const ctrlY = midY + (cy - midY) * 0.14;
      ctx.quadraticCurveTo(ctrlX, ctrlY, b.sx, b.sy);
      ctx.stroke();
    }
    ctx.restore();
  }

  // Sort back-to-front in 3D mode
  const ordered = [...visibleKeys].sort((ka, kb) => {
    const a = projected.get(ka);
    const b = projected.get(kb);
    return a.zDepth - b.zDepth;
  });

  // Draw nodes
  for (const key of ordered) {
    const p = projected.get(key);
    const isSel = key === selectedKey;
    const radius = isSel ? 7 : Math.max(2.8, 5.8 - p.depth * 0.22);
    ctx.beginPath();
    ctx.arc(p.sx, p.sy, radius, 0, Math.PI * 2);
    ctx.fillStyle = isSel ? "#5eead4" : depthColor(p.depth);
    ctx.fill();
    if (isSel) {
      ctx.strokeStyle = "#ffffff";
      ctx.lineWidth = 2;
      ctx.stroke();
    }
    screenPts.push({ key, sx: p.sx, sy: p.sy, r: Math.max(radius + 4, 8) });

    if (showLabels.checked && (isSel || p.depth <= 2 || visibleKeys.length <= 45)) {
      const label = key === "/" ? "/" : key.slice(key.lastIndexOf("/") + 1);
      ctx.font = isSel ? "bold 11px monospace" : "10px monospace";
      ctx.fillStyle = isSel ? "#ffffff" : "rgba(230, 236, 255, 0.82)";
      ctx.fillText(label, p.sx + radius + 4, p.sy + 3);
    }
  }
}

function drawSemantic(W, H) {
  const dx = Number(semX.value) || 0;
  const dy = Number(semY.value) || 0;
  const pts = [];
  for (const key of visibleKeys) {
    const vec = semanticVecs.get(key);
    if (!vec) continue;
    pts.push({ key, x: vec[dx] ?? 0, y: vec[dy] ?? 0, depth: depthOf(key) });
  }

  if (pts.length === 0) {
    ctx.fillStyle = "#8b9bc4";
    ctx.font = "14px sans-serif";
    ctx.textAlign = "center";
    ctx.fillText("No user semantic coordinates (dims 16+) in the current filter.", W / 2, H / 2);
    ctx.textAlign = "left";
    return;
  }

  let minX = Infinity, maxX = -Infinity, minY = Infinity, maxY = -Infinity;
  for (const p of pts) {
    if (p.x < minX) minX = p.x;
    if (p.x > maxX) maxX = p.x;
    if (p.y < minY) minY = p.y;
    if (p.y > maxY) maxY = p.y;
  }
  const spanX = (maxX - minX) || 1;
  const spanY = (maxY - minY) || 1;
  const pad = 56;
  const plotW = Math.max(40, W - pad * 2);
  const plotH = Math.max(40, H - pad * 2);

  // Axes box
  ctx.strokeStyle = "rgba(139, 155, 196, 0.25)";
  ctx.strokeRect(pad, pad, plotW, plotH);
  ctx.fillStyle = "#8b9bc4";
  ctx.font = "11px monospace";
  ctx.fillText(`dim ${16 + dx}: [${minX.toFixed(3)}, ${maxX.toFixed(3)}]`, pad, H - 18);
  ctx.fillText(`dim ${16 + dy}: [${minY.toFixed(3)}, ${maxY.toFixed(3)}]`, pad, pad - 12);

  for (const p of pts) {
    const sx = pad + ((p.x - minX) / spanX) * plotW;
    const sy = pad + (1 - (p.y - minY) / spanY) * plotH;
    const isSel = p.key === selectedKey;
    const radius = isSel ? 7 : 4.5;
    ctx.beginPath();
    ctx.arc(sx, sy, radius, 0, Math.PI * 2);
    ctx.fillStyle = isSel ? "#5eead4" : depthColor(p.depth);
    ctx.fill();
    if (isSel) {
      ctx.strokeStyle = "#ffffff";
      ctx.lineWidth = 2;
      ctx.stroke();
    }
    screenPts.push({ key: p.key, sx, sy, r: 9 });
    if (isSel || pts.length <= 40) {
      const label = p.key.slice(p.key.lastIndexOf("/") + 1);
      ctx.font = isSel ? "bold 11px monospace" : "10px monospace";
      ctx.fillStyle = isSel ? "#ffffff" : "rgba(230, 236, 255, 0.78)";
      ctx.fillText(label, sx + 7, sy + 3);
    }
  }
}

// --- Interactions ----------------------------------------------------------

function hitTest(x, y) {
  let best = null;
  let bestD = Infinity;
  for (const p of screenPts) {
    const d = Math.hypot(x - p.sx, y - p.sy);
    if (d <= p.r && d < bestD) {
      bestD = d;
      best = p.key;
    }
  }
  return best;
}

canvas.addEventListener("mousedown", (e) => {
  dragging = true;
  dragMoved = false;
  lastMouse = [e.clientX, e.clientY];
});

window.addEventListener("mousemove", (e) => {
  if (!dragging) return;
  const dx = e.clientX - lastMouse[0];
  const dy = e.clientY - lastMouse[1];
  if (Math.hypot(dx, dy) > 3) dragMoved = true;
  lastMouse = [e.clientX, e.clientY];
  if (mode === "poincare" && projSelect.value === "3d") {
    rotYaw += dx * 0.008;
    rotPitch = Math.max(-1.4, Math.min(1.4, rotPitch + dy * 0.008));
  } else {
    panX += dx;
    panY += dy;
  }
  draw();
});

window.addEventListener("mouseup", (e) => {
  if (!dragging) return;
  dragging = false;
  if (!dragMoved) {
    const rect = canvas.getBoundingClientRect();
    const hit = hitTest(e.clientX - rect.left, e.clientY - rect.top);
    if (hit) selectNode(hit, true);
  }
});

canvas.addEventListener("wheel", (e) => {
  e.preventDefault();
  const factor = e.deltaY < 0 ? 1.12 : 0.89;
  zoom = Math.max(0.4, Math.min(8.0, zoom * factor));
  draw();
}, { passive: false });

// File input + drag/drop + corpus loader
fileInput.addEventListener("change", async (e) => {
  const f = e.target.files?.[0];
  if (!f) return;
  const bytes = new Uint8Array(await f.arrayBuffer());
  await loadHttBytes(bytes, f.name);
});

sampleSelect.addEventListener("change", async () => {
  const url = sampleSelect.value;
  if (!url) return;
  const resp = await fetch(url);
  if (!resp.ok) {
    alert(`Could not fetch ${url} (serve the horon repo root via python3 -m http.server)`);
    return;
  }
  const bytes = new Uint8Array(await resp.arrayBuffer());
  await loadHttBytes(bytes, url.split("/").pop());
});

dropZone.addEventListener("dragover", (e) => {
  e.preventDefault();
  dropZone.classList.add("drag-over");
});
dropZone.addEventListener("dragleave", () => dropZone.classList.remove("drag-over"));
dropZone.addEventListener("drop", async (e) => {
  e.preventDefault();
  dropZone.classList.remove("drag-over");
  const f = e.dataTransfer?.files?.[0];
  if (!f) return;
  const bytes = new Uint8Array(await f.arrayBuffer());
  await loadHttBytes(bytes, f.name);
});

tabPoincare.addEventListener("click", () => {
  mode = "poincare";
  tabPoincare.classList.add("active");
  tabSemantic.classList.remove("active");
  poincareControls.classList.remove("hidden");
  semanticControls.classList.add("hidden");
  draw();
});

tabSemantic.addEventListener("click", () => {
  mode = "semantic";
  tabSemantic.classList.add("active");
  tabPoincare.classList.remove("active");
  semanticControls.classList.remove("hidden");
  poincareControls.classList.add("hidden");
  draw();
});

for (const el of [projSelect, showEdges, showLabels, semX, semY]) {
  el.addEventListener("change", () => draw());
}
searchInput.addEventListener("input", () => applyFilter());
resetViewBtn.addEventListener("click", () => resetView());
window.addEventListener("resize", () => resizeCanvas());

resizeCanvas();
initWasm();
