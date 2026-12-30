"use strict";

const $ = (id) => document.getElementById(id);
const SVG = "http://www.w3.org/2000/svg";

// Everything shown comes from recordings and policies, so it is only ever
// set as text, never as HTML.
function el(name, attrs = {}, ...children) {
  const e = document.createElement(name);
  for (const [k, v] of Object.entries(attrs)) {
    if (k.startsWith("on")) e.addEventListener(k.slice(2), v);
    else if (v !== false && v != null) e.setAttribute(k, v === true ? "" : v);
  }
  e.append(...children);
  return e;
}
function svg(name, attrs = {}, ...children) {
  const e = document.createElementNS(SVG, name);
  for (const [k, v] of Object.entries(attrs)) e.setAttribute(k, v);
  e.append(...children);
  return e;
}
const count = (n, what) => `${n.toLocaleString("en")} ${what}${n === 1 ? "" : "s"}`;

let state;            // GET api/state, with addresses folded
let byId;             // its nodes
let first;            // simulation of the policies the page opened with
let now;              // latest simulation that worked
let picked = null;    // {node: id} or {link: key}
let view = { x: 0, y: 0, k: 1 };
let bounds = { w: 1, h: 1 };

async function api(path, body) {
  const res = await fetch("api/" + path, body === undefined ? {} : {
    method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body),
  });
  const data = await res.json();
  if (!res.ok) throw new Error(data.error);
  return data;
}

// ---- model ----

const OUTSIDE = "";
const MAX_ADDRESSES = 12;

// A workload can talk to hundreds of addresses. Past a few, those nothing is
// known about become one node.
function fold(s) {
  const plain = s.nodes.filter((n) => n.plain);
  if (plain.length <= MAX_ADDRESSES) return s;
  const gone = new Set(plain.map((n) => n.id));
  const id = "external/*";
  s.nodes = s.nodes.filter((n) => !gone.has(n.id));
  s.nodes.push({ id, name: count(plain.length, "other address").replace(/addresss$/, "addresses") });
  for (const c of s.connections) {
    if (gone.has(c.src)) { c.srcName = c.src.slice("external/".length); c.src = id; }
    if (gone.has(c.dst)) { c.dstName = c.dst.slice("external/".length); c.dst = id; }
  }
  return s;
}

const linkKey = (c) => c.src + "\n" + c.dst;

function visible() {
  const ns = $("namespace").value;
  const find = $("find").value.trim().toLowerCase();
  const only = $("only-blocked").checked;
  const inNs = (id) => byId.get(id).namespace === ns;
  const found = (id) => (byId.get(id).name + " " + id).toLowerCase().includes(find);
  const links = new Map();
  state.connections.forEach((c, i) => {
    if (ns && !inNs(c.src) && !inNs(c.dst)) return;
    if (find && !found(c.src) && !found(c.dst)) return;
    const key = linkKey(c);
    if (!links.has(key)) links.set(key, { key, src: c.src, dst: c.dst, items: [], blocked: "", fixed: false });
    const l = links.get(key);
    l.items.push(i);
    if (now?.verdicts[i].blocked) l.blocked = now.verdicts[i].blocked;
    if (first?.verdicts[i].blocked && !now.verdicts[i].blocked) l.fixed = true;
  });
  const list = [...links.values()].filter((l) => !only || l.blocked);
  const used = new Set(list.flatMap((l) => [l.src, l.dst]));
  return { links: list, nodes: state.nodes.filter((n) => used.has(n.id)) };
}

// ---- layout: one lane per namespace, columns by depth in the call chain ----

const NODE = { w: 160, h: 32 }, COL = 206, ROW = 46, LANE = { top: 40, bottom: 16, gap: 12, side: 22 };

function columns(nodes, links) {
  const out = new Map(nodes.map((n) => [n.id, []]));
  const hasIn = new Set();
  for (const l of links) if (l.src !== l.dst) { out.get(l.src).push(l.dst); hasIn.add(l.dst); }
  // Drop the links that close a cycle, then take the longest path.
  const mark = new Map(), order = [], forward = new Map(nodes.map((n) => [n.id, []]));
  const roots = [...nodes.filter((n) => !hasIn.has(n.id)), ...nodes];
  for (const root of roots) {
    if (mark.has(root.id)) continue;
    const stack = [[root.id, 0]];
    mark.set(root.id, 1);
    while (stack.length) {
      const top = stack[stack.length - 1];
      const next = out.get(top[0])[top[1]++];
      if (next === undefined) { mark.set(top[0], 2); order.push(top[0]); stack.pop(); continue; }
      if (mark.get(next) === 1) continue;
      forward.get(top[0]).push(next);
      if (!mark.has(next)) { mark.set(next, 1); stack.push([next, 0]); }
    }
  }
  const col = new Map(nodes.map((n) => [n.id, 0]));
  for (const id of order.reverse()) for (const d of forward.get(id)) col.set(d, Math.max(col.get(d), col.get(id) + 1));
  return col;
}

function layout(nodes, links) {
  const col = columns(nodes, links);
  const lanes = new Map();
  for (const n of nodes) {
    const ns = n.namespace ?? OUTSIDE;
    if (!lanes.has(ns)) lanes.set(ns, []);
    lanes.get(ns).push(n);
  }
  const mean = (l) => l.reduce((s, n) => s + col.get(n.id), 0) / l.length;
  const names = [...lanes.keys()].sort((a, b) =>
    (a !== OUTSIDE) - (b !== OUTSIDE) || mean(lanes.get(a)) - mean(lanes.get(b)) || a.localeCompare(b));
  const pos = new Map(), boxes = [];
  const width = LANE.side * 2 + Math.max(...col.values(), 0) * COL + NODE.w;
  let y = 0;
  for (const ns of names) {
    const cells = new Map();
    for (const n of lanes.get(ns)) {
      const c = col.get(n.id);
      if (!cells.has(c)) cells.set(c, []);
      cells.get(c).push(n);
    }
    let rows = 0;
    for (const [c, list] of cells) {
      // Next to what they talk to, as far as it is placed already.
      const pull = (n) => {
        const ys = links.flatMap((l) => l.src === n.id ? [l.dst] : l.dst === n.id ? [l.src] : []).map((id) => pos.get(id)?.y).filter((v) => v !== undefined);
        return ys.length ? ys.reduce((a, b) => a + b) / ys.length : Infinity;
      };
      const pulls = new Map(list.map((n) => [n.id, pull(n)]));
      list.sort((a, b) => (pulls.get(a.id) === pulls.get(b.id) ? a.name.localeCompare(b.name) : pulls.get(a.id) - pulls.get(b.id)));
      // Neighbouring columns are half a row apart, so links between nodes
      // further away don't run straight through the ones in between.
      list.forEach((n, i) => pos.set(n.id, { x: LANE.side + c * COL, y: y + LANE.top + i * ROW + (c % 2) * (ROW / 2), col: c }));
      rows = Math.max(rows, list.length + (c % 2) / 2);
    }
    const h = LANE.top + rows * ROW - (ROW - NODE.h) + LANE.bottom;
    boxes.push({ ns, y, h, width });
    y += h + LANE.gap;
  }
  bounds = { w: width, h: y - LANE.gap };
  return { pos, boxes };
}

// ---- drawing ----

function curve(a, b) {
  const y1 = a.y + NODE.h / 2, y2 = b.y + NODE.h / 2, x1 = a.x + NODE.w, x2 = b.x;
  if (b.col > a.col) {
    const bend = Math.max(40, (x2 - x1) / 2);
    return `M${x1} ${y1}C${x1 + bend} ${y1} ${x2 - bend} ${y2} ${x2} ${y2}`;
  }
  const lift = a === b ? 34 : 60; // backwards or in the same column: loop around
  return `M${x1} ${y1}C${x1 + lift} ${y1 + (a === b ? 30 : 0)} ${x2 - lift} ${y2 + (a === b ? 30 : 0)} ${x2} ${y2}`;
}

function drawLink(l, pos) {
  const names = [label(l.src), label(l.dst)];
  const status = l.blocked ? "blocked" : l.fixed ? "allowed by your changes" : "allowed";
  const g = svg("g", { class: "link", tabindex: 0, role: "button", "aria-label": `${names[0]} to ${names[1]}, ${status}` });
  const d = curve(pos.get(l.src), pos.get(l.dst));
  const whole = svg("path", { d, class: "edge" + (l.fixed && !l.blocked ? " fixed" : "") });
  g.append(svg("title", {}, `${names[0]} to ${names[1]}: ${status}`), svg("path", { d, class: "hit" }));
  if (!l.blocked) g.append(whole);
  g.addEventListener("click", () => pick({ link: l.key }));
  $("view").append(g);
  if (l.blocked) {
    // The line runs from the source to where the traffic stops.
    const len = whole.getTotalLength();
    const at = l.blocked === "egress" ? Math.min(26, len / 3) : Math.max(len - 26, len * 2 / 3);
    const p = whole.getPointAtLength(at), q = whole.getPointAtLength(at + 1);
    const a = Math.atan2(q.y - p.y, q.x - p.x), nx = -Math.sin(a) * 9, ny = Math.cos(a) * 9;
    const solid = svg("path", { d, class: "edge blocked", "stroke-dasharray": `${at} ${len}` });
    const rest = svg("path", { d, class: "edge rest" });
    g.append(rest, solid, svg("path", { class: "cut", d: `M${p.x - nx} ${p.y - ny}L${p.x + nx} ${p.y + ny}` }));
  }
  return g;
}

let drawn = { links: [], nodes: [] };

function label(id) {
  const n = byId.get(id);
  return n.namespace ? n.namespace + "/" + n.name : n.name;
}

function draw() {
  const { nodes, links } = visible();
  const root = $("view");
  root.replaceChildren();
  $("empty").hidden = nodes.length > 0;
  $("empty").textContent = state.connections.length === 0 ? "The recording has no connections. Record for longer, or check which namespaces it covered."
    : $("only-blocked").checked ? "Nothing here would be blocked." : "Nothing matches the filters.";
  drawn = { links, nodes };
  if (!nodes.length) return;
  const { pos, boxes } = layout(nodes, links);
  for (const b of boxes) {
    root.append(svg("rect", { class: "lane", x: 0, y: b.y, width: b.width, height: b.h, rx: 6 }),
      svg("text", { class: "lane-name", x: LANE.side, y: b.y + 25 }, b.ns === OUTSIDE ? "Outside the cluster" : b.ns));
  }
  // Blocked links last, so that they stay on top.
  const rank = (l) => (l.blocked ? 2 : l.fixed ? 1 : 0);
  for (const l of [...links].sort((a, b) => rank(a) - rank(b))) l.g = drawLink(l, pos);
  const open = new Set(now?.open);
  for (const n of nodes) {
    const p = pos.get(n.id);
    const short = n.name.length > 20 ? n.name.slice(0, 19) + "…" : n.name;
    const kind = !n.namespace ? " outside" : open.has(n.id) ? " open" : "";
    n.g = svg("g", { class: "node", tabindex: 0, role: "button", transform: `translate(${p.x} ${p.y})`, "aria-label": label(n.id) },
      svg("title", {}, label(n.id) + (n.kind ? ` (${n.kind})` : "")),
      svg("rect", { class: "box" + kind, width: NODE.w, height: NODE.h, rx: 4 }),
      svg("text", { x: 9, y: 21.5 }, short));
    n.g.addEventListener("click", () => pick({ node: n.id }));
    root.append(n.g);
  }
  highlight();
}

const touches = (l) => !picked || (picked.link ? l.key === picked.link : l.src === picked.node || l.dst === picked.node);

function highlight() {
  if (picked && !drawn.links.some(touches)) picked = null;
  const near = new Set(picked?.node ? [picked.node] : []);
  for (const l of drawn.links) {
    if (touches(l)) { near.add(l.src); near.add(l.dst); }
    l.g.classList.toggle("dim", !touches(l));
    l.g.classList.toggle("picked", l.key === picked?.link);
  }
  for (const n of drawn.nodes) {
    n.g.classList.toggle("dim", !!picked && !near.has(n.id));
    n.g.classList.toggle("picked", n.id === picked?.node);
  }
  list();
}

function pick(what) {
  const same = picked && picked.node === what?.node && picked.link === what?.link;
  picked = same ? null : what;
  highlight();
}

// ---- panel ----

const MAX_LISTED = 200;

function list() {
  if (!now) return;
  const items = drawn.links.filter(touches).flatMap((l) => l.items);
  const shown = picked ? items : items.filter((i) => now.verdicts[i].blocked || first.verdicts[i].blocked);
  shown.sort((a, b) => !!now.verdicts[b].blocked - !!now.verdicts[a].blocked || a - b);
  $("clear").hidden = !picked;
  $("list-title").textContent = picked?.node ? `Connections of ${label(picked.node)}`
    : picked ? `${label(picked.link.split("\n")[0])} to ${label(picked.link.split("\n")[1])}`
    : shown.length ? "Blocked and changed connections" : "Pick a workload or a line on the map to see its connections";
  $("connections").replaceChildren(...shown.slice(0, MAX_LISTED).map(row));
  if (shown.length > MAX_LISTED) $("connections").append(el("li", {}, `${shown.length - MAX_LISTED} more. Narrow it down with the filters.`));
}

function row(i) {
  const c = state.connections[i], v = now.verdicts[i], before = first.verdicts[i];
  const fixed = before.blocked && !v.blocked;
  const what = v.blocked === "egress" ? "Blocked leaving the source" : v.blocked === "ingress" ? "Blocked entering the destination" : "Allowed";
  const change = v.blocked && !before.blocked ? ", because of your changes" : fixed ? " by your changes" : "";
  const by = el("p", {}, what + change);
  if (v.by?.length) {
    by.append(v.blocked || !change ? " by " : ", in ");
    v.by.forEach((name, k) => by.append(k ? ", " : "", el("button", { type: "button", class: "policy", onclick: () => jump(name) }, name)));
  } else if (!v.blocked && !change) by.append(": no policy applies");
  return el("li", { class: v.blocked ? "blocked" : fixed ? "fixed" : false },
    `${c.srcName ?? label(c.src)} to ${c.dstName ?? label(c.dst)}, port ${c.port}/${c.protocol}`, by,
    ...(c.count ? [el("p", {}, `Seen ${count(c.count, "time")}`)] : []));
}

// jump selects the policy's name in the editor.
function jump(name) {
  const yaml = $("yaml");
  const id = name.replace(/#spec\d+$/, "").split("/").pop().replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  const ns = name.includes("/") ? name.split("/")[0] : "";
  let at = 0, best = null;
  for (const doc of yaml.value.split(/^---\s*$/m)) {
    const m = new RegExp(`\\bname:\\s*["']?(${id})["']?\\s*([,}]|$)`, "m").exec(doc);
    if (m) {
      const start = yaml.value.indexOf(doc, at) + m.index + m[0].indexOf(m[1]);
      if (!best || doc.includes(ns)) best = [start, start + m[1].length];
      if (doc.includes(ns)) break;
    }
    at += doc.length;
  }
  if (!best) return;
  yaml.focus();
  yaml.setSelectionRange(...best);
  const line = yaml.value.slice(0, best[0]).split("\n").length;
  yaml.scrollTop = (line - 4) * parseFloat(getComputedStyle(yaml).lineHeight);
}

function summary() {
  const total = state.connections.length;
  $("headline").textContent = now.blocked ? `${now.blocked} of ${count(total, "connection")} would be blocked` : `All ${count(total, "connection")} would be allowed`;
  $("headline").classList.toggle("bad", now.blocked > 0);
  let stopped = 0, freed = 0;
  now.verdicts.forEach((v, i) => {
    if (v.blocked && !first.verdicts[i].blocked) stopped++;
    if (!v.blocked && first.verdicts[i].blocked) freed++;
  });
  const parts = [stopped && `block ${stopped} more`, freed && `allow ${freed} that ${freed === 1 ? "was" : "were"} blocked`].filter(Boolean);
  $("delta").textContent = parts.length ? `Your changes ${parts.join(" and ")}.` : `With ${count(now.policies, "policy").replace(/policys$/, "policies")}.`;
  const notes = [...(now.warnings ?? []), ...(state.notes ?? [])];
  $("notes").hidden = !notes.length;
  $("notes").querySelector("summary").textContent = count(notes.length, "thing") + " to keep in mind";
  $("notes").querySelector("ul").replaceChildren(...notes.map((n) => el("li", {}, n)));
}

// ---- simulation ----

let run = 0, timer;

async function simulate() {
  const mine = ++run;
  const text = $("yaml").value;
  $("reset").disabled = text === state.policies;
  try {
    const res = await api("simulate", { policies: text });
    if (mine !== run) return; // a newer edit is on its way
    now = res;
    first ??= res;
    $("error").hidden = true;
    summary();
    draw();
  } catch (e) {
    if (mine !== run) return;
    $("error").textContent = e instanceof TypeError ? "npadvisor stopped answering. Start it again and open the new address."
      : `Can't read the policies, so the map still shows the last version that worked. ${e.message}`;
    $("error").hidden = false;
  }
}

function setPolicies(text) {
  $("yaml").value = text;
  $("yaml").scrollTop = 0;
  return simulate();
}

const mayReplace = () => $("yaml").value.trim() === "" || $("yaml").value === state.policies || confirm("Replace your changes?");

// ---- zoom and pan ----

function apply() { $("view").setAttribute("transform", `translate(${view.x} ${view.y}) scale(${view.k})`); }

function fit() {
  const { width, height } = $("canvas").getBoundingClientRect();
  const pad = 20;
  // Smaller than this the names can't be read: start at the top left instead.
  const k = Math.min(1.25, Math.max(0.55, Math.min((width - 2 * pad) / bounds.w, (height - 2 * pad) / bounds.h)));
  view = { k, x: Math.max(pad, (width - bounds.w * k) / 2), y: Math.max(pad, (height - bounds.h * k) / 2) };
  apply();
}

function zoom(factor, cx, cy) {
  const k = Math.min(4, Math.max(0.1, view.k * factor));
  view = { k, x: cx - (cx - view.x) * (k / view.k), y: cy - (cy - view.y) * (k / view.k) };
  apply();
}

function wire() {
  const canvas = $("canvas");
  canvas.addEventListener("wheel", (e) => {
    e.preventDefault();
    const r = canvas.getBoundingClientRect();
    zoom(Math.exp(-e.deltaY * (e.deltaMode ? 0.05 : 0.0015)), e.clientX - r.left, e.clientY - r.top);
  }, { passive: false });
  let from = null, moved = false;
  canvas.addEventListener("pointerdown", (e) => { from = { x: e.clientX - view.x, y: e.clientY - view.y, sx: e.clientX, sy: e.clientY }; moved = false; });
  window.addEventListener("pointermove", (e) => {
    if (!from) return;
    if (!moved && Math.hypot(e.clientX - from.sx, e.clientY - from.sy) < 4) return;
    moved = true;
    canvas.classList.add("dragging");
    view.x = e.clientX - from.x;
    view.y = e.clientY - from.y;
    apply();
  });
  const drop = () => { from = null; canvas.classList.remove("dragging"); };
  window.addEventListener("pointerup", drop);
  window.addEventListener("pointercancel", drop);
  // A drag that ends on a node isn't a click on it.
  canvas.addEventListener("click", (e) => { if (moved) { e.stopPropagation(); moved = false; } }, true);
  canvas.addEventListener("click", (e) => { if (!e.target.closest(".node, .link")) pick(null); });
  canvas.addEventListener("keydown", (e) => {
    if ((e.key === "Enter" || e.key === " ") && e.target.closest(".node, .link")) {
      e.preventDefault();
      e.target.dispatchEvent(new MouseEvent("click", { bubbles: true }));
    }
  });
  window.addEventListener("keydown", (e) => { if (e.key === "Escape" && picked) pick(null); });
  $("zoom").addEventListener("click", (e) => {
    const how = e.target.dataset.zoom, r = canvas.getBoundingClientRect();
    if (how === "fit") fit();
    else if (how) zoom(how === "in" ? 1.3 : 1 / 1.3, r.width / 2, r.height / 2);
  });
  for (const id of ["namespace", "find", "only-blocked"]) $(id).addEventListener("input", () => { draw(); fit(); });
  $("clear").addEventListener("click", () => pick(null));
  $("yaml").addEventListener("input", () => { clearTimeout(timer); timer = setTimeout(simulate, 250); });
  $("reset").addEventListener("click", () => { if (confirm("Undo all your changes?")) setPolicies(state.policies); });
  $("generate").addEventListener("click", async () => {
    if (!mayReplace()) return;
    try { await setPolicies((await api("generate", {})).policies); } catch (e) { $("error").textContent = e.message; $("error").hidden = false; }
  });
  $("download").addEventListener("click", () => {
    const url = URL.createObjectURL(new Blob([$("yaml").value], { type: "application/yaml" }));
    el("a", { href: url, download: "policies.yaml" }).click();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  });
  window.addEventListener("beforeunload", (e) => { if ($("yaml").value !== state.policies) e.preventDefault(); });
}

async function main() {
  state = fold(await api("state"));
  byId = new Map(state.nodes.map((n) => [n.id, n]));
  const span = state.start ? `, recorded ${new Date(state.start).toLocaleString()} to ${new Date(state.end).toLocaleString()}` : "";
  $("about").textContent = (state.cluster ? `Cluster ${state.cluster}` : "Recording") + span;
  for (const ns of [...new Set(state.nodes.map((n) => n.namespace).filter(Boolean))].sort()) $("namespace").append(el("option", { value: ns }, ns));
  if (state.fixed.length) {
    $("fixed").textContent = `Always applied, from the cluster: ${state.fixed.join(", ")}`;
    $("fixed").hidden = false;
  }
  wire();
  await setPolicies(state.policies);
  draw();
  fit();
}

main().catch((e) => { $("headline").textContent = "Can't load the recording"; $("delta").textContent = e.message; });
