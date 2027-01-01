"use strict";
/* CROSSWITNESS frontend. Plain JavaScript, no build step.
   Every value from the server is escaped before it reaches the DOM. Routing uses the URL hash, and
   falls back to in-memory state where the page runs in a sandboxed frame. */

const $ = (s, r = document) => r.querySelector(s);
const $$ = (s, r = document) => [...r.querySelectorAll(s)];
const esc = v => String(v ?? "").replace(/[&<>"']/g, c => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
const num = v => (v === "" || v == null || Number.isNaN(Number(v))) ? null : Number(v);
const pct = (v, d = 1) => { const n = num(v); return n == null ? "–" : (n * 100).toFixed(d) + "%"; };
const fix = (v, d = 3) => { const n = num(v); return n == null ? esc(v ?? "–") : Number.isInteger(n) ? n.toLocaleString() : n.toFixed(d); };
const ago = t => {
  if (!t) return "";
  const s = (Date.now() - new Date(t).getTime()) / 1000;
  if (s < 45) return "just now";
  if (s < 3600) return Math.round(s / 60) + " min ago";
  if (s < 86400) return Math.round(s / 3600) + " h ago";
  return new Date(t).toLocaleDateString(undefined, { day: "numeric", month: "short", year: "numeric" });
};
/* Identifiers (API operations, probes, sources) may break only at their own joints – after ".", "/", ":", "_"
   or "-" – never inside a word; hashes, which have no joints, use .hash-text and may break anywhere. */
const ident = s => esc(s).replace(/([./:_-])/g, "$1<wbr>");
const stamp = t => t ? new Date(t).toLocaleString(undefined, { day: "numeric", month: "short", year: "numeric", hour: "2-digit", minute: "2-digit", second: "2-digit" }) : "";
const sourceDate = t => t ? new Date(`${t}T00:00:00Z`).toLocaleDateString(undefined, { day: "numeric", month: "short", year: "numeric", timeZone: "UTC" }) : "date not recorded";
const localDateTime = t => { const d = new Date(t); d.setMinutes(d.getMinutes() - d.getTimezoneOffset()); return d.toISOString().slice(0, 16); };
const store = {
  get(k, f = "") { try { return localStorage.getItem(k) ?? f; } catch { return f; } },
  set(k, v) { try { localStorage.setItem(k, v); } catch { /* storage blocked */ } },
};
const natural = (a, b) => String(a).localeCompare(String(b), undefined, { numeric: true, sensitivity: "base" });
const reduceMotion = () => matchMedia("(prefers-reduced-motion: reduce)").matches;

/* ------------------------------------------------------------------ API */
class ApiError extends Error { constructor(msg, status) { super(msg); this.status = status; } }
async function api(path, opts = {}) {
  const headers = Object.assign({}, opts.headers || {});
  const token = $("#token").value.trim();
  if (token) headers.Authorization = "Bearer " + token;
  if (opts.json !== undefined) { headers["Content-Type"] = "application/json"; opts.body = JSON.stringify(opts.json); }
  let r;
  try { r = await fetch(path, { ...opts, headers }); }
  catch { throw new ApiError("Can't reach the CROSSWITNESS server. Check that it is still running, then retry.", 0); }
  const ct = r.headers.get("content-type") || "";
  const body = ct.includes("json") ? await r.json().catch(() => ({})) : await r.text();
  if (!r.ok) {
    const d = typeof body === "object" ? body.detail : body;
    const msg = typeof d === "string" ? d : Array.isArray(d) ? d.map(x => x.msg).join("; ") : `Request failed (${r.status})`;
    throw new ApiError(r.status === 401 ? "This server needs an API token. Enter it in the sidebar." : msg, r.status);
  }
  return body;
}

async function protectedFile(path, filename, openInTab = false) {
  const popup = openInTab ? window.open("about:blank", "_blank") : null;
  if (openInTab && !popup) { toast("Allow pop-ups to open the analyst console.", { bad: true }); return; }
  const headers = {};
  const token = $("#token").value.trim();
  if (token) headers.Authorization = "Bearer " + token;
  try {
    const response = await fetch(path, { headers });
    if (!response.ok) {
      const body = await response.json().catch(() => ({}));
      throw new ApiError(response.status === 401 ? "This server needs an API token. Enter it in the sidebar." : (body.detail || `Request failed (${response.status})`), response.status);
    }
    const url = URL.createObjectURL(await response.blob());
    if (popup) { popup.opener = null; popup.location.replace(url); }
    else {
      const link = document.createElement("a");
      link.href = url; link.download = filename; document.body.append(link); link.click(); link.remove();
    }
    setTimeout(() => URL.revokeObjectURL(url), 60_000);
  } catch (error) {
    popup?.close();
    fail(error);
  }
}

document.addEventListener("click", event => {
  if (event.target.closest(".skip")) { event.preventDefault(); $("#page").focus(); return; }
  if (event.target.closest("[data-open-palette]")) { openPalette(); return; }
  const open = event.target.closest("[data-api-open]");
  const download = event.target.closest("[data-api-download]");
  if (open) protectedFile(open.dataset.apiOpen, "", true);
  else if (download) protectedFile(download.dataset.apiDownload, download.dataset.filename || "download");
});

/* ------------------------------------------------------------------ toasts */
function toast(message, { action, onAction, bad = false, timeout } = {}) {
  const el = document.createElement("div");
  el.className = "toast" + (bad ? " bad" : "");
  const span = document.createElement("span"); span.textContent = message; el.append(span);
  let done = false;
  const close = () => { if (!done) { done = true; el.remove(); } };
  if (action) {
    const b = document.createElement("button"); b.type = "button"; b.textContent = action;
    b.addEventListener("click", () => { close(); onAction?.(); }); el.append(b);
  }
  $("#toasts").append(el);
  setTimeout(close, timeout ?? (bad ? 9000 : action ? 6500 : 3500));
  return { close, get closed() { return done; } };
}
const fail = (e, retry) => toast(e.message, { bad: true, action: retry ? "Retry" : undefined, onAction: retry });
async function busy(btn, fn) {
  if (btn.getAttribute("aria-busy") === "true") return;
  btn.setAttribute("aria-busy", "true"); btn.disabled = true;
  try { return await fn(); } finally { btn.removeAttribute("aria-busy"); btn.disabled = false; }
}

/* ------------------------------------------------------------------ routing */
let memoryRoute = "/";
function currentRoute() {
  let h = "";
  try { h = location.hash; } catch { /* sandboxed */ }
  const raw = (h && h.startsWith("#/")) ? h.slice(1) : memoryRoute;
  const [path, query = ""] = raw.split("?");
  return { path: path || "/", params: new URLSearchParams(query) };
}
function go(path) {
  memoryRoute = path;
  let changed = false;
  try { if (location.hash !== "#" + path) { location.hash = path; changed = true; } } catch { /* sandboxed */ }
  if (!changed) render();
}
function setQuery(params) {
  const { path } = currentRoute();
  const q = params.toString();
  memoryRoute = path + (q ? "?" + q : "");
  try { history.replaceState(null, "", "#" + memoryRoute); } catch { /* sandboxed: state kept in memory */ }
}
window.addEventListener("hashchange", () => render());

const routes = [
  [/^\/$/, () => views.overview()],
  [/^\/datasets$/, () => views.datasets()],
  [/^\/datasets\/(\d+)$/, m => views.dataset(+m[1])],
  [/^\/evaluations$/, () => views.evaluations()],
  [/^\/evaluations\/(\d+)$/, m => views.evaluation(+m[1])],
  [/^\/scenarios$/, () => views.scenarios()],
  [/^\/scenarios\/([A-Za-z0-9]+)$/, m => views.scenario(m[1])],
  [/^\/campaign$/, () => views.campaign()],
  [/^\/collector$/, () => views.collector()],
  [/^\/audit$/, () => views.audit()],
];
let renderSeq = 0, pollTimer = null;
async function render() {
  const seq = ++renderSeq;
  clearTimeout(pollTimer);
  closeDrawer(true); closeNav();
  const { path } = currentRoute();
  const hit = routes.map(([re, fn]) => [path.match(re), fn]).find(([m]) => m);
  const page = $("#page");
  page.innerHTML = skeleton();
  const navKey = path === "/" ? "overview" : path.split("/")[1];
  $$("#nav a").forEach(a => a.dataset.nav === navKey ? a.setAttribute("aria-current", "page") : a.removeAttribute("aria-current"));
  try {
    const out = hit ? await hit[1](hit[0]) : views.notFound(path);
    if (seq !== renderSeq) return;                 // a newer navigation won
    page.innerHTML = out.html;
    crumbs(out.crumbs || []);
    document.title = (out.title ? out.title + " · " : "") + "CROSSWITNESS";
    out.mount?.(page);
  } catch (e) {
    if (seq !== renderSeq) return;
    page.innerHTML = `<div class="notice bad"><div><b>${e.status === 404 ? "Not found." : "This page couldn't load."}</b> ${esc(e.message)}</div></div>
      <div class="actions"><button class="btn" id="retry" type="button">Retry</button><a class="btn quiet" href="#/">Back to overview</a></div>`;
    crumbs([]); $("#retry")?.addEventListener("click", render);
  }
  refreshChain();
}
function crumbs(items) {
  const all = [["Overview", "#/"], ...items];
  $("#crumbs").innerHTML = all.map(([label, href], i) => i === all.length - 1
    ? `<span aria-current="page">${esc(label)}</span>` : `<a href="${esc(href)}">${esc(label)}</a><span aria-hidden="true">/</span>`).join(" ");
}
const skeleton = () => `<div class="skeleton" aria-busy="true" aria-label="Loading">${[38, 62, 90, 84, 88, 70].map(w => `<i style="width:${w}%"></i>`).join("")}</div>`;

async function refreshChain() {
  try {
    const v = await api("/api/audit/verify");
    $("#chain").dataset.ok = String(v.ok);
    $("#chain-text").textContent = v.ok ? (v.entries ? `intact · ${v.entries} entries` : "empty") : `broken at entry ${v.broken_at}`;
  } catch { $("#chain").dataset.ok = "unknown"; $("#chain-text").textContent = "unavailable"; }
}

/* ------------------------------------------------------------------ table component */
function table({ id, columns, rows, sort, href, cards = true, pageSize = 50, selected, empty }) {
  const state = { sort: sort || null, page: 0 };
  const el = document.createElement("div");
  function sorted() {
    if (!state.sort) return rows;
    const c = columns.find(x => x.key === state.sort.key);
    const val = c.sortValue || (r => r[c.key]);
    return [...rows].sort((a, b) => {
      const x = val(a), y = val(b);
      const r = (typeof x === "number" && typeof y === "number") ? x - y : natural(x ?? "", y ?? "");
      return state.sort.dir === "asc" ? r : -r;
    });
  }
  function draw() {
    if (!rows.length) { el.innerHTML = empty || `<div class="empty"><p>Nothing to show.</p></div>`; return; }
    const all = sorted(), pages = Math.ceil(all.length / pageSize);
    state.page = Math.min(state.page, pages - 1);
    const slice = all.slice(state.page * pageSize, (state.page + 1) * pageSize);
    el.innerHTML = `<div class="table-wrap"><table class="${cards ? "cards" : ""}" ${id ? `id="${esc(id)}"` : ""}><thead><tr>${columns.map(c => {
      const s = state.sort?.key === c.key ? (state.sort.dir === "asc" ? "ascending" : "descending") : c.sortable === false ? "" : "none";
      return `<th scope="col" class="${c.num ? "num" : ""}" ${s ? `aria-sort="${s}"` : ""}>${c.sortable === false ? esc(c.label) : `<button type="button" data-sort="${esc(c.key)}">${esc(c.label)}</button>`}</th>`;
    }).join("")}</tr></thead><tbody>${slice.map(r => `<tr ${href ? `data-href="${esc(href(r))}" tabindex="0"` : ""} ${selected?.(r) ? 'aria-selected="true"' : ""} ${r._pending ? "data-pending-delete" : ""}>${columns.map(c =>
      `<td class="${c.num ? "num" : ""} ${c.cls || ""}" data-label="${esc(c.label)}">${c.render ? c.render(r) : c.num ? fix(r[c.key]) : esc(r[c.key])}</td>`).join("")}</tr>`).join("")}</tbody></table></div>
      ${pages > 1 ? `<div class="pager"><span>${state.page * pageSize + 1}–${Math.min(all.length, (state.page + 1) * pageSize)} of ${all.length.toLocaleString()}</span>
        <button class="btn" type="button" data-page="-1" ${state.page === 0 ? "disabled" : ""}>Previous</button>
        <button class="btn" type="button" data-page="1" ${state.page >= pages - 1 ? "disabled" : ""}>Next</button></div>` : ""}`;
  }
  el.addEventListener("click", e => {
    const s = e.target.closest("[data-sort]");
    if (s) {
      const k = s.dataset.sort;
      state.sort = state.sort?.key === k ? { key: k, dir: state.sort.dir === "asc" ? "desc" : "asc" } : { key: k, dir: "asc" };
      draw(); el.querySelector(`[data-sort="${CSS.escape(k)}"]`)?.focus(); return;
    }
    const p = e.target.closest("[data-page]");
    if (p) { state.page += +p.dataset.page; draw(); return; }
    const tr = e.target.closest("tr[data-href]");
    if (tr && !e.target.closest("a,button")) openHref(tr.dataset.href);
  });
  el.addEventListener("keydown", e => { const tr = e.target.closest("tr[data-href]"); if (tr && e.key === "Enter") openHref(tr.dataset.href); });
  draw();
  return { el, redraw: (next) => { if (next) rows = next; draw(); }, get rows() { return rows; } };
}
const rowActions = new Map();
function openHref(h) { if (h.startsWith("#")) go(h.slice(1)); else rowActions.get(h)?.(); }
const mountTable = (host, t) => { host.replaceChildren(t.el); return t; };

/* ------------------------------------------------------------------ drawer */
let drawerReturn = null;
function openDrawer(title, html, after) {
  drawerReturn = document.activeElement;
  $("#drawer-title").textContent = title; $("#drawer-body").innerHTML = html;
  $("#drawer").dataset.open = "true"; $("#drawer").setAttribute("aria-hidden", "false"); $("#drawer-scrim").hidden = false;
  after?.($("#drawer-body")); $("#drawer-close").focus();
}
function closeDrawer(silent) {
  if ($("#drawer").dataset.open !== "true") return;
  $("#drawer").dataset.open = "false"; $("#drawer").setAttribute("aria-hidden", "true"); $("#drawer-scrim").hidden = true;
  if (!silent) drawerReturn?.focus?.();
}
$("#drawer-close").addEventListener("click", () => closeDrawer());
$("#drawer-scrim").addEventListener("click", () => closeDrawer());

/* ------------------------------------------------------------------ charts (SVG, drawn from the evaluation tables) */
const tipEl = $("#tip");
function wireTips(root) {
  root.addEventListener("pointermove", e => {
    const t = e.target.closest("[data-tip]");
    if (!t) { tipEl.hidden = true; return; }
    tipEl.innerHTML = t.dataset.tip; tipEl.hidden = false;
    const x = Math.min(innerWidth - tipEl.offsetWidth - 12, e.clientX + 14), y = Math.max(8, e.clientY - tipEl.offsetHeight - 12);
    tipEl.style.left = x + "px"; tipEl.style.top = y + "px";
  });
  root.addEventListener("pointerleave", () => { tipEl.hidden = true; });
}
const ticks01 = [0, 0.25, 0.5, 0.75, 1];

/* Detection: attack-run vs benign-run alert rate per detector, with Wilson intervals (dot plot). */
function detectionChart(rows, width = 880) {
  const data = rows.map(r => ({ d: r.detector, a: num(r.attack_rate), al: num(r.attack_ci_low), ah: num(r.attack_ci_high),
    b: num(r.benign_rate), bl: num(r.benign_ci_low), bh: num(r.benign_ci_high) })).filter(r => r.a != null);
  data.sort((x, y) => (y.a - (y.b ?? 0)) - (x.a - (x.b ?? 0)));
  const W = Math.max(320, width), L = W < 560 ? 92 : 120, R = 20, rowH = 26, T = 8, H = T + data.length * rowH + 28;
  const x = v => L + v * (W - L - R);
  const noBenign = data.every(r => r.b == null);        // no runs is not a rate of 0 %: draw nothing and say so
  const dot = (v, lo, hi, cy, color, label, d) => v == null ? "" : `<line x1="${x(lo)}" x2="${x(hi)}" y1="${cy}" y2="${cy}" stroke="${color}" stroke-width="2" stroke-opacity=".45"/>
    <circle cx="${x(v)}" cy="${cy}" r="4.5" fill="${color}" stroke="var(--surface)" stroke-width="2"/>
    <rect class="hit" x="${x(lo) - 6}" y="${cy - 9}" width="${Math.max(12, x(hi) - x(lo) + 12)}" height="18" data-tip="<b>${esc(d)}</b> · ${label}<br>${pct(v)} (95% CI ${pct(lo)}–${pct(hi)})"/>`;
  const body = data.map((r, i) => {
    const cy = T + i * rowH + rowH / 2, hi = r.d === "TEDD";
    return `<text class="lab ${hi ? "" : "dim"}" x="${L - 10}" y="${cy + 4}" text-anchor="end" ${hi ? 'font-weight="600"' : ""}>${esc(r.d)}</text>
      ${dot(r.b, r.bl, r.bh, cy + 4, "var(--series-2)", "benign runs", r.d)}${dot(r.a, r.al, r.ah, cy - 4, "var(--series-1)", "attack runs", r.d)}`;
  }).join("");
  const grid = ticks01.map(t => `<line x1="${x(t)}" x2="${x(t)}" y1="${T}" y2="${H - 24}"/>`).join("");
  const axis = ticks01.map(t => `<text class="tick" x="${x(t)}" y="${H - 8}" text-anchor="middle">${t * 100}%</text>`).join("");
  return `<div class="legend" aria-hidden="true"><span><i style="background:var(--series-1)"></i>Attack runs alerted</span><span><i style="background:var(--series-2)"></i>Benign runs alerted${noBenign ? ": none in this dataset" : ""}</span></div>
    <svg viewBox="0 0 ${W} ${H}" role="img" aria-label="Alert rate on attack and benign runs for each detector, sorted by the gap between them. Table view below."><g class="grid">${grid}</g>${body}<g class="axis">${axis}</g></svg>`;
}
/* Coverage against budget: one series with its CI band. */
function budgetChart(rows, width = 560) {
  const d = rows.map(r => ({ b: num(r.budget), c: num(r.coverage), lo: num(r.ci_low), hi: num(r.ci_high) })).filter(r => r.b != null).sort((p, q) => p.b - q.b);
  const W = Math.max(300, width), H = 260, L = 48, R = 16, T = 12, B = 40, maxB = Math.max(...d.map(r => r.b), 1);
  const x = v => L + (v / maxB) * (W - L - R), y = v => T + (1 - v) * (H - T - B);
  const band = `M${d.map(r => `${x(r.b)},${y(r.hi)}`).join("L")}L${[...d].reverse().map(r => `${x(r.b)},${y(r.lo)}`).join("L")}Z`;
  const line = `M${d.map(r => `${x(r.b)},${y(r.c)}`).join("L")}`;
  const grid = ticks01.map(t => `<line x1="${L}" x2="${W - R}" y1="${y(t)}" y2="${y(t)}"/><text class="tick" x="${L - 8}" y="${y(t) + 4}" text-anchor="end">${t * 100}%</text>`).join("");
  const xt = d.map(r => `<text class="tick" x="${x(r.b)}" y="${H - 14}" text-anchor="middle">${r.b}</text>`).join("");
  const pts = d.map(r => `<circle cx="${x(r.b)}" cy="${y(r.c)}" r="4" fill="var(--series-1)" stroke="var(--surface)" stroke-width="2"/>
    <rect class="hit" x="${x(r.b) - 14}" y="${T}" width="28" height="${H - T - B}" data-tip="Budget ${r.b} copy units<br><b>${pct(r.c)}</b> coverage (95% CI ${pct(r.lo)}–${pct(r.hi)})"/>`).join("");
  return `<svg viewBox="0 0 ${W} ${H}" role="img" aria-label="ECAL coverage of TEDD plus VEPA at each per-alert budget, with 95% intervals. Table view below.">
    <g class="grid">${grid}</g><path d="${band}" fill="var(--series-1)" fill-opacity=".14"/><path d="${line}" fill="none" stroke="var(--series-1)" stroke-width="2"/>${pts}
    <text class="tick" x="${(L + W - R) / 2}" y="${H}" text-anchor="middle">Budget per alert (copy units)</text>${xt}</svg>`;
}
/* ECAL coverage per defence: bars with whiskers; TEDD+VEPA carries the accent, the rest stay neutral. */
function ecalChart(rows, width = 880) {
  const dur = s => s >= 7200 ? `${Math.round(s / 3600)} h` : s >= 120 ? `${Math.round(s / 60)} min` : `${s} s`;
  const name = k => k.replace(/^continuous replication, cost matched to TEDD\+VEPA \(every (\d+) s\)$/, (_, s) => `replication at TEDD+VEPA's cost (every ${dur(+s)})`)
    .replace(/^continuous replication, every (\d+) s$/, (_, s) => `replication every ${dur(+s)}`);
  const d = rows.map(r => ({ k: name(r.defence), c: num(r.coverage), lo: num(r.coverage_ci_low), hi: num(r.coverage_ci_high), p: num(r.preserved_markers) }))
    .filter(r => r.c != null && !/alert only/.test(r.k)).sort((a, b) => b.c - a.c || natural(a.k, b.k));
  const W = Math.max(320, width), L = Math.min(330, Math.round(W * 0.48)), R = 20, rowH = 22, T = 4, H = T + d.length * rowH + 26;
  const maxChars = Math.floor((L - 14) / 6.4), cut = s => s.length > maxChars ? s.slice(0, maxChars - 1) + "…" : s;
  const x = v => L + v * (W - L - R);
  const body = d.map((r, i) => {
    const y = T + i * rowH, me = r.k === "TEDD+VEPA";
    const fill = me ? "var(--series-1)" : "var(--ink-3)";
    return `<text class="lab ${me ? "" : "dim"}" x="${L - 8}" y="${y + 12.5}" text-anchor="end" ${me ? 'font-weight="600"' : ""}>${esc(cut(r.k))}</text>
      <rect x="${L}" y="${y + 4}" width="${Math.max(1, x(r.c) - L)}" height="${rowH - 8}" rx="2" fill="${fill}" fill-opacity="${me ? 1 : .45}"/>
      <line x1="${x(r.lo)}" x2="${x(r.hi)}" y1="${y + rowH / 2}" y2="${y + rowH / 2}" stroke="var(--ink)" stroke-width="1.25"/>
      <rect class="hit" x="${L}" y="${y}" width="${W - L - R}" height="${rowH}" data-tip="<b>${esc(r.k)}</b><br>${pct(r.c)} coverage (95% CI ${pct(r.lo)}–${pct(r.hi)})${r.p != null ? `<br>${r.p} markers preserved` : ""}"/>`;
  }).join("");
  const grid = ticks01.map(t => `<line x1="${x(t)}" x2="${x(t)}" y1="${T}" y2="${H - 22}"/><text class="tick" x="${x(t)}" y="${H - 6}" text-anchor="middle">${t * 100}%</text>`).join("");
  return `<svg viewBox="0 0 ${W} ${H}" role="img" aria-label="Evidence coverage per defence over attack runs, highest first, with 95% intervals. Table view below."><g class="grid">${grid}</g>${body}</svg>`;
}
/* TEDD+VEPA against each baseline. Baselines whose rows are identical in every number are one group, named
   member by member, so a tie reads as a tie rather than as fifteen copies of a result. Reach says why a
   baseline ties: if its alerts reach no evidence a copy could still save, it equals no response. */
function effectsCard(host, rows, note, conf) {
  const pv = v => { const n = num(v); return n == null ? "–" : n >= 1 ? "1" : String(+n.toPrecision(3)); };
  const isTrue = v => v === true || v === "True" || v === "true";
  const key = r => ["coverage_diff", "diff_ci_low", "diff_ci_high", "cliffs_delta", "p_holm", "informative_scenarios", "savable_markers_reached"]
    .map(k => fix(r[k], 4)).join("|") + "|" + isTrue(r.same_as_no_response);
  const groups = [];
  for (const r of rows) {
    const g = groups.find(x => x.key === key(r));
    g ? g.members.push(r) : groups.push({ key: key(r), r, members: [r] });
  }
  groups.sort((a, b) => num(b.r.coverage_diff) - num(a.r.coverage_diff) || b.members.length - a.members.length);
  const ks = [...new Set(rows.map(r => num(r.informative_scenarios)))].filter(k => k != null).sort((a, b) => a - b);
  const list = xs => xs.length < 2 ? String(xs[0]) : `${xs.slice(0, -1).join(", ")} or ${xs[xs.length - 1]}`;
  const floorLine = ks.length ? `Only scenarios that lose evidence a copy could still save can differ: here ${list(ks)} of ${esc(rows[0]?.scenarios)}. With k such scenarios the exact sign-flip test cannot give p below 2<sup>1−k</sup> (${ks.map(k => `k = ${k}: ${pv(2 ** (1 - k))}`).join(", ")}), so a single comparison cannot reach 0.05 here however large the effect.` : "";
  const name = r => r.baseline.replace(/\+VEPA$/, "");
  const confBlock = conf ? `<div class="notice" style="background:var(--surface-2);margin:0 0 18px">
      <div><b style="color:var(--ink)">Against the best shipped rule (descriptive):</b> ${esc(conf.contrast)}<br>
      <span class="small">Difference ${pct(conf.coverage_diff)} (95% CI ${pct(conf.diff_ci_low)} to ${pct(conf.diff_ci_high)}) · one-sided p ${pv(conf.p_one_sided)}, floor ${pv(conf.min_attainable_p)} with ${esc(conf.informative_scenarios)} scenarios that differ · α ${esc(conf.alpha)} · baseline ${esc(conf.baseline_selection)}.
      ${conf.verdict && conf.verdict.startsWith("cannot") ? "Too few scenarios can differ for this comparison to decide." : ""}</span></div></div>` : "";
  host.innerHTML = `${confBlock}<h3>TEDD+VEPA against each baseline <span class="small muted" style="font-weight:400">(descriptive)</span></h3>
    <p class="sub">Paired by run, clustered by scenario; Holm-adjusted sign-flip p. ${esc(note.reach || "")}</p>
    <div class="table-wrap"><table class="cards"><thead><tr>
      <th scope="col" style="min-width:240px">Baseline with VEPA</th><th scope="col" class="num">Attack runs alerted</th><th scope="col" class="num">Savable markers reached</th>
      <th scope="col" class="num">Coverage difference (95% CI)</th><th scope="col" class="num">Cliff's δ</th><th scope="col" class="num">Scenarios that differ</th><th scope="col" class="num" style="min-width:104px">p (Holm)</th></tr></thead>
    <tbody>${groups.map(g => {
      const r = g.r, many = g.members.length > 1, tie = isTrue(r.same_as_no_response);
      const lo = Math.min(...g.members.map(m => +m.attack_runs_alerted)), hi = Math.max(...g.members.map(m => +m.attack_runs_alerted));
      const alerted = lo === hi ? fix(lo) : `${lo}–${hi}`;
      return `<tr>
        <td data-label="Baseline with VEPA">${many ? `<b>${g.members.length} rules</b>` : `<b>${esc(name(r))}</b>`}${tie ? ` <span class="small muted">tie with no response</span>` : ""}
          ${many ? `<div class="small muted" style="margin-top:2px">${g.members.map(m => `<span style="white-space:nowrap">${esc(name(m))}</span>`).join(", ")}</div>` : ""}</td>
        <td class="num" data-label="Attack runs alerted">${alerted}</td>
        <td class="num" data-label="Savable markers reached">${fix(r.savable_markers_reached)}</td>
        <td class="num" data-label="Coverage difference">${pct(r.coverage_diff)} <span class="muted small">(${pct(r.diff_ci_low)} to ${pct(r.diff_ci_high)})</span></td>
        <td class="num" data-label="Cliff's δ">${fix(r.cliffs_delta)}<div class="small muted">${esc(r.magnitude)}</div></td>
        <td class="num" data-label="Scenarios that differ">${fix(r.informative_scenarios)} of ${fix(r.scenarios)}</td>
        <td class="num" data-label="p (Holm)">${pv(r.p_holm)}<div class="small muted" style="white-space:nowrap">raw ${pv(r.p)}</div><div class="small muted" style="white-space:nowrap">floor ${pv(r.min_attainable_p)}</div></td></tr>`;
    }).join("")}</tbody></table></div>
    ${floorLine ? `<p class="small muted" style="margin-top:12px;max-width:90ch">${floorLine}</p>` : ""}
    ${tableView(rows, "every baseline, one row each")}`;
}

function tableView(rows, label) {
  if (!rows?.length) return "";
  const cols = Object.keys(rows[0]);
  return `<details class="tv"><summary>Table view: ${esc(label)}</summary><div class="table-wrap" style="max-height:360px"><table><thead><tr>${cols.map(c => `<th scope="col">${esc(c)}</th>`).join("")}</tr></thead>
    <tbody>${rows.map(r => `<tr>${cols.map(c => `<td class="${num(r[c]) != null ? "num" : ""}">${num(r[c]) != null ? fix(r[c]) : esc(r[c])}</td>`).join("")}</tr>`).join("")}</tbody></table></div></details>`;
}

/* ------------------------------------------------------------------ shared bits */
const tag = (v, cls) => `<span class="tag ${esc(cls ?? v)}">${esc(v)}</span>`;
const short = h => h ? `<span class="mono">${esc(h.slice(0, 12))}</span>` : "";
const syntheticNotice = `<div class="notice"><div><b>Synthetic data.</b> Invented runs for exercising the pipeline. No figure on this page is a measured result.</div></div>`;
const DOC = { a: "Fully documented: the provider states what is lost and when.", b: "Partly documented: the provider is vague on scope or timing.", c: "Undocumented: only the measurement can say." };

/* Audit entries in words: "Dataset 1 created (360 runs)" rather than "dataset.synthetic". */
function describe(r) {
  const id = (r.target || "").split(":")[1] || "", d = r.detail || {};
  switch (r.action) {
    case "dataset.synthetic": return `Synthetic dataset ${id} created${d.runs ? ` (${d.runs} runs)` : ""}`;
    case "dataset.upload": return `Results uploaded as dataset ${id}${d.runs ? ` (${d.runs} runs)` : ""}`;
    case "dataset.delete": return `Dataset ${id} deleted`;
    case "evaluation.start": return `Evaluation ${id} started on dataset ${d.dataset ?? ""}`;
    case "evaluation.done": return `Evaluation ${id} finished${d.seconds ? ` in ${d.seconds} s` : ""}`;
    case "evaluation.failed": return `Evaluation ${id} failed`;
    case "session.create": return `Collector session ${id} created (${d.scenario ?? ""} arm ${d.arm ?? ""})`;
    default: return `${r.action} ${r.target}`;
  }
}

/* ------------------------------------------------------------------ views */
const views = {};

views.overview = async () => {
  const [s, evs, ds] = await Promise.all([api("/api/stats"), api("/api/evaluations"), api("/api/datasets")]);
  const lastDone = evs.find(e => e.status === "done");
  const ev = lastDone ? await api(`/api/evaluations/${lastDone.id}`) : null;
  const evDs = ev ? ds.find(d => d.id === ev.dataset_id) : null;
  const measured = ds.filter(d => d.provenance === "measured").length;
  const lede = !ds.length
    ? `No results yet. Start with a <em>synthetic dataset</em> to exercise the pipeline before the measurement campaign.`
    : measured
      ? `<em>${measured} measured</em> and ${ds.length - measured} synthetic dataset${ds.length - measured === 1 ? "" : "s"} on record.`
      : `<em>No measured data yet.</em> ${ds.length} synthetic dataset${ds.length === 1 ? "" : "s"} on record; the measurement campaign has not run.`;
  let figs = "";
  if (ev) {
    const t = Object.fromEntries((ev.tables.table_detection || []).map(r => [r.detector, r]));
    const tedd = t.TEDD || {}, ecal = Object.fromEntries((ev.tables.table_ecal || []).map(r => [r.defence, r]));
    const tv = ecal["TEDD+VEPA"] || {}, none = ecal["no response"] || {};
    figs = `<section aria-labelledby="h-latest">
      <div class="section-head"><h2 id="h-latest">Latest evaluation</h2><a href="#/evaluations/${ev.id}">Evaluation ${ev.id} · ${esc(evDs?.name || "dataset " + ev.dataset_id)} · ${esc(ago(ev.finished_at))}</a></div>
      ${evDs?.provenance === "synthetic" ? syntheticNotice : ""}
      <div class="figures">
        <div class="figure"><div class="label">Attack runs TEDD flags</div><div class="value">${pct(tedd.attack_rate)}</div><div class="ci">95% CI ${pct(tedd.attack_ci_low)}–${pct(tedd.attack_ci_high)} · ${esc(tedd.attack_runs)} runs</div></div>
        <div class="figure"><div class="label">Benign look-alikes TEDD flags</div><div class="value">${pct(tedd.benign_rate)}</div><div class="ci">${num(tedd.benign_runs) ? `95% CI ${pct(tedd.benign_ci_low)}–${pct(tedd.benign_ci_high)} · ${esc(tedd.benign_runs)} runs` : "no look-alike runs in this dataset"}</div></div>
        <div class="figure"><div class="label">Evidence covered, TEDD+VEPA</div><div class="value">${pct(tv.coverage)}</div><div class="ci">vs ${pct(none.coverage)} with no response</div></div>
      </div></section>`;
  }
  const steps = [
    [ds.length > 0, "Load results", "Generate synthetic data to check the analysis, or export and bundle measured collector results.", "#/datasets", "Open datasets"],
    [evs.some(e => e.status === "done"), "Evaluate", "Run TEDD, the 16 pinned rules and VEPA to produce the RQ0–RQ3 outputs supported by the dataset.", ds[0] ? `#/datasets/${ds[0].id}` : "#/datasets", "Open a dataset"],
    [s.sessions > 0, "Plan a trial", "Create a collector session for a scenario arm and check its marker schedule. Planning only.", "#/collector", "Plan a trial"],
    [measured > 0, "Measure", "Run the campaign in the isolated test accounts after the legal confirmation and the plan freeze.", "#/campaign", "View the campaign"],
  ];
  return {
    title: "Overview", crumbs: [],
    html: `<div class="page-head"><div><h1>Evidence-loss study</h1><p class="lede" style="margin-top:12px">${lede}</p></div></div>
      ${figs}
      <section aria-labelledby="h-steps" class="two">
        <div><div class="section-head"><h2 id="h-steps">Where the study stands</h2></div>
          <ol class="steps">${steps.map(([done, t, p, href, cta]) => `<li data-done="${done}"><span class="mark" aria-hidden="true">${done ? '<svg width="12" height="12" viewBox="0 0 12 12"><path d="M2.5 6.2 5 8.6 9.5 3.6" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"/></svg>' : ""}</span>
            <div><b>${esc(t)}</b><span class="visually-hidden">${done ? " (done)" : " (to do)"}</span><p>${esc(p)}</p></div>${done ? "" : `<a class="btn" href="${href}">${esc(cta)}</a>`}</li>`).join("")}</ol></div>
        <div><div class="section-head"><h2>Recent activity</h2><a href="#/audit">Audit log</a></div><div id="recent"></div></div>
      </section>`,
    mount(p) {
      mountTable($("#recent", p), table({ cards: false, pageSize: 8, rows: s.recent, columns: [
        { key: "action", label: "Action", sortable: false, render: r => esc(describe(r)) },
        { key: "at", label: "When", sortable: false, render: r => `<span class="muted">${esc(ago(r.at))}</span>` }],
        empty: `<div class="empty"><p>Nothing recorded yet. Every change made here is written to a hash-chained audit log.</p></div>` }));
    },
  };
};

views.datasets = async () => {
  const rows = await api("/api/datasets");
  return {
    title: "Datasets", crumbs: [["Datasets"]],
    html: `<div class="page-head"><div><h1>Datasets</h1><p>Results directories the app evaluates: synthetic for testing the pipeline, measured once the campaign runs.</p></div></div>
      <section aria-labelledby="h-new"><h2 id="h-new" class="visually-hidden">Add a dataset</h2><div class="composer">
        <form id="synth" novalidate>
          <h3>Generate synthetic runs</h3><p class="small muted">Invented trials over the full catalogue, stamped SYNTHETIC on every output.</p>
          <div class="row">
            <label class="field">Name<input name="name" value="Synthetic" maxlength="200" required></label>
            <label class="field">Runs per scenario<input name="runs" type="number" value="12" min="1" max="60" inputmode="numeric" style="width:110px"></label>
            <label class="field">Seed<input name="seed" type="number" value="3" min="0" inputmode="numeric" style="width:90px"></label>
          </div><p class="err" id="synth-err"></p>
          <div><button class="btn primary" type="submit">Generate dataset</button></div>
        </form>
        <form id="upload" novalidate>
          <h3>Upload results</h3><p class="small muted">Export with <code>crosswitness.collect export</code>, package the results with <code>crosswitness.collect bundle</code>, then upload the ZIP. Measured bundles must include P4 states, custody logs, and the separate custody anchor JSON that export writes beside the results directory.</p>
          <label class="field">Results zip<input name="file" type="file" accept=".zip,application/zip" required></label>
          <label class="field">Custody anchor JSON (measured bundles)<input name="anchor" type="file" accept=".json,application/json"></label>
          <label class="field">Name<input name="name" value="Results" maxlength="200"></label><p class="err" id="upload-err"></p>
          <div><button class="btn" type="submit">Upload and validate</button></div>
        </form></div></section>
      <section aria-labelledby="h-all"><div class="section-head"><h2 id="h-all">All datasets</h2><span class="muted small">${rows.length} on record</span></div><div id="ds-table"></div></section>`,
    mount(p) {
      mountTable($("#ds-table", p), table({ rows, href: r => `#/datasets/${r.id}`, sort: { key: "id", dir: "desc" }, columns: [
        { key: "name", label: "Name", render: r => `<b>${esc(r.name)}</b>` },
        { key: "provenance", label: "Provenance", render: r => tag(r.provenance) },
        { key: "runs", label: "Runs", num: true },
        { key: "created_at", label: "Added", render: r => esc(ago(r.created_at)), sortValue: r => r.created_at },
        { key: "sha256", label: "SHA-256", sortable: false, cls: "hash", render: r => short(r.sha256) },
        { key: "id", label: "ID", num: true }],
        empty: `<div class="empty"><h3>No datasets yet</h3><p>Generate synthetic runs above to try the evaluation, the console and the audit log.</p></div>` }));
      $("#synth", p).addEventListener("submit", async e => {
        e.preventDefault(); const f = new FormData(e.target), err = $("#synth-err", p);
        const n = +f.get("runs"), name = String(f.get("name")).trim();
        const runs = e.target.elements.runs;
        if (!name) { err.textContent = "Give the dataset a name."; e.target.elements.name.focus(); return; }
        if (!(n >= 1 && n <= 60)) { err.textContent = "Runs per scenario must be between 1 and 60."; runs.setAttribute("aria-invalid", "true"); runs.focus(); return; }
        err.textContent = ""; runs.removeAttribute("aria-invalid");
        await busy(e.submitter, async () => {
          try { const d = await api("/api/datasets/synthetic", { method: "POST", json: { name, seed: +f.get("seed") || 0, runs_per_scenario: n } });
            toast(`Dataset ${d.id} created: ${d.runs.toLocaleString()} runs`); go(`/datasets/${d.id}`); }
          catch (x) { err.textContent = x.message; }
        });
      });
      $("#upload", p).addEventListener("submit", async e => {
        e.preventDefault(); const err = $("#upload-err", p), file = e.target.elements.file;
        if (!file.files.length) { err.textContent = "Choose a results zip first."; file.focus(); return; }
        err.textContent = "";
        await busy(e.submitter, async () => {
          try { const d = await api("/api/datasets/upload", { method: "POST", body: new FormData(e.target) }); toast(`Uploaded and validated: ${d.runs.toLocaleString()} runs`); go(`/datasets/${d.id}`); }
          catch (x) { err.textContent = x.message; }
        });
      });
    },
  };
};

views.dataset = async id => {
  const { params } = currentRoute();
  const [d, runs, evs] = await Promise.all([api(`/api/datasets/${id}`), api(`/api/datasets/${id}/runs?limit=5000`), api(`/api/evaluations?dataset_id=${id}`)]);
  const scenarios = [...new Set(runs.rows.map(r => r.scenario))].sort(natural);
  let label = params.get("label") || "all", scen = params.get("scenario") || "";
  const lost = d.by_scenario.reduce((a, r) => a + r.markers_lost, 0), markers = d.by_scenario.reduce((a, r) => a + r.markers, 0);
  return {
    title: d.name, crumbs: [["Datasets", "#/datasets"], [d.name]],
    html: `<div class="page-head"><div><h1>${esc(d.name)}</h1>
        <p>${tag(d.provenance)} &nbsp;${d.runs.toLocaleString()} runs · ${markers.toLocaleString()} evidence markers, ${lost.toLocaleString()} lost without a response · τ = ${esc(d.meta.tedd_threshold)} · budget ${esc(d.meta.budget_per_alert)} per alert</p></div>
        <div class="actions"><button class="btn primary" id="run-ev" type="button">Run evaluation</button>
          <button class="btn" type="button" data-api-open="/api/datasets/${id}/console">Open analyst console</button>
          <button class="btn quiet danger" id="del" type="button">Delete</button></div></div>
      ${d.provenance === "synthetic" ? syntheticNotice : ""}
      <section aria-labelledby="h-evs"><div class="section-head"><h2 id="h-evs">Evaluations</h2></div><div id="ev-table"></div></section>
      <section aria-labelledby="h-runs"><div class="section-head"><h2 id="h-runs">Runs</h2><span class="muted small mono" title="SHA-256 of meta.json, graph.json and runs.jsonl">${esc(d.sha256.slice(0, 16))}…</span></div>
        <div class="toolbar" role="group" aria-label="Filter runs">
          <div class="seg" id="label-seg">${["all", "attack", "benign"].map(v => `<button type="button" data-v="${v}" aria-pressed="${v === label}">${v === "all" ? "All runs" : v === "attack" ? "Attack" : "Benign"}</button>`).join("")}</div>
          <label class="visually-hidden" for="scen">Scenario</label>
          <select id="scen"><option value="">All scenarios</option>${scenarios.map(s => `<option ${s === scen ? "selected" : ""}>${esc(s)}</option>`).join("")}</select>
          <span class="count" id="run-count"></span></div>
        <div id="run-table"></div></section>`,
    mount(p) {
      mountTable($("#ev-table", p), table({ rows: evs, cards: false, href: r => `#/evaluations/${r.id}`, columns: [
        { key: "id", label: "Evaluation", render: r => `<b>Evaluation ${r.id}</b>` },
        { key: "status", label: "Status", render: r => tag(r.status) },
        { key: "seconds", label: "Seconds", num: true, render: r => fix(r.seconds, 1) },
        { key: "created_at", label: "Started", render: r => esc(ago(r.created_at)) }],
        empty: `<div class="empty"><h3>Not evaluated yet</h3><p>Run an evaluation to get detection rates, evidence coverage and VEPA's optimality gap for this dataset.</p></div>` }));
      const filtered = () => runs.rows.filter(r => (label === "all" || r.label === label) && (!scen || r.scenario === scen));
      const runKey = r => `run:${r.seq}`;
      runs.rows.forEach(r => rowActions.set(runKey(r), () => showRun(id, r.seq)));
      const t = mountTable($("#run-table", p), table({ rows: filtered(), href: runKey, columns: [
        { key: "seq", label: "#", num: true },
        { key: "scenario", label: "Scenario", sortValue: r => r.scenario },
        { key: "label", label: "Label", render: r => tag(r.label) },
        { key: "operation", label: "Operation", cls: "mono", render: r => `<span class="mono">${ident(r.operation)}</span>` },
        { key: "timestamp", label: "Time (UTC)", render: r => esc(r.timestamp.replace("T", " ").slice(0, 16)) },
        { key: "markers", label: "Markers", num: true },
        { key: "markers_lost", label: "Lost", num: true, render: r => r.markers_lost ? `<span style="color:var(--bad)">${r.markers_lost}</span>` : "0" }] }));
      const count = () => { $("#run-count", p).textContent = `${t.rows.length.toLocaleString()} of ${runs.total.toLocaleString()} runs`; };
      count();
      const apply = () => { const q = new URLSearchParams(); if (label !== "all") q.set("label", label); if (scen) q.set("scenario", scen); setQuery(q); t.redraw(filtered()); count(); };
      $("#label-seg", p).addEventListener("click", e => { const b = e.target.closest("button"); if (!b) return; label = b.dataset.v; $$("#label-seg button", p).forEach(x => x.setAttribute("aria-pressed", String(x === b))); apply(); });
      $("#scen", p).addEventListener("change", e => { scen = e.target.value; apply(); });
      $("#run-ev", p).addEventListener("click", e => busy(e.currentTarget, async () => {
        try { const ev = await api(`/api/datasets/${id}/evaluations`, { method: "POST" }); go(`/evaluations/${ev.id}`); } catch (x) { fail(x); }
      }));
      $("#del", p).addEventListener("click", () => {
        let undone = false;
        $("#page").style.opacity = ".4"; $("#page").style.pointerEvents = "none";
        const commit = async () => {
          if (undone) return;
          try { await api(`/api/datasets/${id}`, { method: "DELETE" }); }
          catch (x) { fail(x); }
        };
        const timer = setTimeout(commit, 6000);
        toast(`Deleting “${d.name}” and its evaluations`, { action: "Undo", timeout: 6000, onAction: () => {
          undone = true; clearTimeout(timer); $("#page").style.opacity = ""; $("#page").style.pointerEvents = ""; toast("Delete undone");
        } });
        setTimeout(() => { if (!undone) { $("#page").style.opacity = ""; $("#page").style.pointerEvents = ""; if (currentRoute().path === `/datasets/${id}`) go("/datasets"); } }, 6100);
      });
    },
  };
};
async function showRun(id, seq) {
  try {
    const r = await api(`/api/datasets/${id}/runs/${seq}`);
    const ev = r.event || {}, mk = r.markers || [];
    openDrawer(`Run ${seq} · ${r.scenario}`, `
      <dl class="kv"><dt>Label</dt><dd>${tag(r.label)}</dd><dt>Operation</dt><dd class="mono">${ident(ev.operation)}</dd><dt>Time</dt><dd>${esc(ev.timestamp)}</dd>
        <dt>Actor</dt><dd>${esc(ev.actor)}</dd><dt>Resource</dt><dd>${esc(ev.resource)}</dd><dt>Outcome</dt><dd>${esc(ev.outcome)}</dd>
        <dt>Configuration</dt><dd>${esc(r.config)}</dd><dt>Look-alike signals</dt><dd>${esc((r.signals || []).join(", ") || "none")}</dd></dl>
      <div><h3 style="margin-bottom:8px">Evidence markers (${mk.length})</h3><div class="table-wrap" style="max-height:300px"><table><thead><tr><th>Marker</th><th>Source</th><th>State</th><th class="num">Deadline</th></tr></thead><tbody>
        ${mk.map(m => `<tr><td class="mono">${esc(m.id.split("-").pop())}</td><td>${ident(m.source)}</td><td>${m.lost ? tag("lost", "bad") : tag("kept", "good")}</td><td class="num">${m.lost ? fix(m.deadline_s, 0) + " s" : "–"}</td></tr>`).join("")}
      </tbody></table></div></div>
      <details class="tv"><summary>Raw record (JSON)</summary><pre class="json">${esc(JSON.stringify(r, null, 2))}</pre></details>`);
  } catch (e) { fail(e, () => showRun(id, seq)); }
}

const h2Card = h => h ? `<div class="notice" style="background:var(--surface-2);margin:0 0 18px"><div><b style="color:var(--ink)">Confirmatory statement:</b> ${esc(h.hypothesis)} ${tag(...({ supported: ["supported", "good"], "not supported": ["not supported", "bad"] }[h.verdict] || ["undecided", "queued"]))}<br>
      <span class="small">${h.broken && h.broken !== "none" ? `Broken: ${esc(h.broken)}` : h.verdict === "supported" ? `No trial broke one. With 95% confidence at most ${[["full", h], ["short", h]].filter(([k]) => +h[`arms_${k}`]).map(([k]) => `${pct(h[`breaks_95_${k}`])} of operations act before the documented floor (${esc(h[`trials_${k}`])} trials per arm)`).join(", ")}.` : esc(h.verdict[0].toUpperCase() + h.verdict.slice(1) + ".")}</span></div></div>` : "";

views.evaluations = async () => {
  const [evs, ds] = await Promise.all([api("/api/evaluations"), api("/api/datasets")]);
  const name = Object.fromEntries(ds.map(d => [d.id, d.name]));
  return {
    title: "Evaluations", crumbs: [["Evaluations"]],
    html: `<div class="page-head"><div><h1>Evaluations</h1><p>Each evaluation holds computed loss, copy plan and probes against the trials of one dataset, compares the first version and the 16 pinned vendor rules as baselines, and writes the paper's tables and figures.</p></div></div><div id="t"></div>`,
    mount(p) {
      mountTable($("#t", p), table({ rows: evs, href: r => `#/evaluations/${r.id}`, sort: { key: "id", dir: "desc" }, columns: [
        { key: "id", label: "Evaluation", render: r => `<b>Evaluation ${r.id}</b>`, sortValue: r => r.id },
        { key: "dataset_id", label: "Dataset", render: r => esc(name[r.dataset_id] || `Dataset ${r.dataset_id}`) },
        { key: "status", label: "Status", render: r => tag(r.status) },
        { key: "seconds", label: "Seconds", num: true, render: r => fix(r.seconds, 1) },
        { key: "created_at", label: "Started", render: r => esc(ago(r.created_at)), sortValue: r => r.created_at },
        { key: "error", label: "Error", render: r => r.error ? `<span style="color:var(--bad)">${esc(r.error)}</span>` : "" }],
        empty: `<div class="empty"><h3>No evaluations yet</h3><p>Open a dataset and choose Run evaluation.</p><a class="btn" href="#/datasets">Open datasets</a></div>` }));
    },
  };
};

views.evaluation = async id => {
  const e = await api(`/api/evaluations/${id}`);
  const d = await api(`/api/datasets/${e.dataset_id}`).catch(() => null);
  const stateSummary = await api(`/api/datasets/${e.dataset_id}/rq0/states?limit=1`).catch(() => null);
  const base = { title: `Evaluation ${id}`, crumbs: [["Evaluations", "#/evaluations"], [`Evaluation ${id}`]] };
  if (e.status === "queued" || e.status === "running") {
    return { ...base, html: `<div class="page-head"><div><h1>Evaluation ${id}</h1><p>${tag(e.status)} &nbsp;Scoring every run with TEDD and the pinned rules, planning copies with VEPA, then computing intervals. This usually takes a few seconds.</p></div></div>${skeleton()}`,
      mount() { pollTimer = setTimeout(render, 1200); } };
  }
  if (e.status === "failed") {
    return { ...base, html: `<div class="page-head"><div><h1>Evaluation ${id}</h1></div></div><div class="notice bad"><div><b>The evaluation failed.</b> ${esc(e.error)}</div></div>
      <a class="btn" href="#/datasets/${e.dataset_id}">Back to the dataset</a>` };
  }
  const T = e.tables, files = e.files || [];
  const gap = T.table_vepa_gap || [];
  const costs = T.table_rq3_cost || [];
  const sensitivity = T.table_tedd_sensitivity || [];
  return {
    ...base,
    html: `<div class="page-head"><div><h1>Evaluation ${id}</h1><p>${esc(d?.name || "Dataset " + e.dataset_id)} · ${d?.provenance === "measured" ? "measured input" : "synthetic input"} · finished ${esc(ago(e.finished_at))} in ${esc(e.seconds)} s</p></div>
        <div class="actions"><a class="btn" href="#/datasets/${e.dataset_id}">Open dataset</a><button class="btn" type="button" data-api-open="/api/datasets/${e.dataset_id}/console">Analyst console</button></div></div>
      ${d?.provenance === "synthetic" ? syntheticNotice : ""}
      <section aria-labelledby="h-rq0"><div class="section-head"><h2 id="h-rq0">RQ0 · What evidence is lost, how long is it recoverable, and what survives?</h2></div>
        <div class="chart"><p class="sub">Loss estimates and recovery-window summaries by evidence source: per scenario arm where the dataset has trial records, otherwise from its evidence graph, which pools the arms of one operation. The interval shown for loss probability is Wilson; the window columns are graph summaries, not confidence intervals.</p>
          ${stateSummary?.available ? `<p class="sub">P4 marker-state records · ${fix(stateSummary.total)} source observations · last observation ${esc(stamp(stateSummary.observed_on))}</p>${tableView(Object.entries(stateSummary.counts).map(([state, count]) => ({ state, markers: count })).concat([{ state: "delayed (surviving marker missed earlier)", markers: stateSummary.delayed }]), "P4 evidence-state counts")}${stateSummary.uncontrolled ? `<p class="sub">Excluded from P4 loss and survival counts: ${fix(stateSummary.uncontrolled)} marker observations that are uncontrolled (the controls do not attribute the absence to the operation) or unobserved (the source could not be read at the horizon).</p>` : ""}` : `<p class="sub">This results bundle contains no trial-level P4 state file; state counts are unavailable for this dataset.</p>`}
          ${(T.table_rq0_cells?.length ? tableView(T.table_rq0_cells, "loss by scenario arm, operation, configuration and evidence source") : tableView(T.table_rq0_arcs, "loss arcs by operation, configuration and evidence source")) || `<div class="empty"><p>No RQ0 loss arcs are available in this evaluation.</p></div>`}</div></section>
      <section aria-labelledby="h-rq1"><div class="section-head"><h2 id="h-rq1">RQ1 · Is the computed loss the loss that occurs, and does the bound cover the blind time?</h2></div>
        <div class="chart"><h3>Computed loss and probes</h3><p class="sub">TEDD computes from the logging settings before and after each operation what is no longer recorded; the trials say what was lost. The certificate bounds the blind time from a random tenth of the markers.</p>
          ${tableView(T.table_computed_loss, "computed against measured loss (H1)")}${tableView(T.table_probes, "certificate on known blackouts (H1c)")}${T.table_computed_loss?.length || T.table_probes?.length ? "" : `<div class="empty"><p>This dataset has no trial records, so neither can be judged.</p></div>`}</div>
        <div class="chart"><h3>Baseline: alert rate by detector</h3><p class="sub">The first version of TEDD and the pinned rules. Share of runs each detector alerted on, 95% Wilson intervals. Sorted by the gap between attack and benign runs.</p>
          <div class="plot" data-chart="detection"></div>${tableView(T.table_detection, "alert rates")}${tableView(T.table_detection_by_scenario, "alert rates per scenario")}${tableView(sensitivity, "TEDD discount and ranking sensitivity")}</div></section>
      <section aria-labelledby="h-rq2"><div class="section-head"><h2 id="h-rq2">RQ2 · Do the premises of the copy plan hold, and how much evidence does it keep?</h2></div>
        ${h2Card((T.table_confirmatory || [])[0])}
        <div class="chart"><h3>Copies made ahead</h3><p class="sub">Per source: records that came later than planned, copies that took too long, and records lost before the documented floor. Then the worst case of the plan with documented and with measured floors.</p>
          ${tableView(T.table_premises, "premises per source (H2)")}${tableView(T.table_floors, "floors per arm")}${tableView(T.table_copy_plan, "worst case of the copy plan")}${T.table_premises?.length || T.table_floors?.length ? "" : `<div class="empty"><p>This dataset has no trial records, so the premises cannot be judged.</p></div>`}</div>
        <h3 style="margin:18px 0 8px">Baseline: copies after an alert</h3>
        <div class="chart-grid">
          <div class="chart wide"><h3>Coverage per defence</h3><p class="sub">Share of all test markers still recoverable at the end of an attack run, from an original source, a surviving witness or a vault copy (ECAL coverage), with each detector driving VEPA, and with continuous replication for comparison. Alert-only rows are in the table view.</p><div class="plot" data-chart="ecal"></div>${tableView(T.table_ecal, "ECAL profile, all defences")}</div>
          <div class="chart"><h3>Coverage against budget</h3><p class="sub">TEDD+VEPA at each per-alert copy budget.</p><div class="plot" data-chart="budget"></div>${tableView(T.table_budget, "coverage per budget")}${tableView(T.table_shared_budget, "coverage under the shared 24-hour budget")}
          </div>
          <div class="chart"><h3>VEPA against the exact optimum</h3><p class="sub">Planner gap to the exact optimum on the same instances, and how often a deadline constrains the plan.</p>
            <div class="table-wrap"><table><thead><tr><th>Planner</th><th class="num">Instances</th><th class="num">Mean gap</th><th class="num">Max gap</th><th class="num">Deadline binds</th></tr></thead>
            <tbody>${gap.map(g => `<tr><td>${esc(g.planner)}</td><td class="num">${fix(g.instances)}</td><td class="num">${fix(g.mean_gap)}</td><td class="num">${fix(g.max_gap)}</td><td class="num">${pct(g.deadline_binds_fraction, 0)} of ${esc(g.deadline_instances)}</td></tr>`).join("")}</tbody></table></div></div>
          <div class="chart wide" id="effects-card"></div>
        </div></section>
      <section aria-labelledby="h-rq3"><div class="section-head"><h2 id="h-rq3">RQ3 · What does each component cost?</h2></div>
        <div class="chart"><p class="sub">Compute time per event on the evaluation machine named in the result rows. Cloud API calls, transferred bytes and storage use still need collector instrumentation before RQ3 is complete; these timings do not represent those costs.</p>
          ${tableView(costs, "TEDD and VEPA compute time, with evaluation machine") || `<div class="empty"><p>No component timing rows are available.</p></div>`}</div></section>
      <section aria-labelledby="h-files"><div class="section-head"><h2 id="h-files">Outputs</h2><span class="muted small">LaTeX tables, CSVs and figures as the paper uses them</span></div>
        <div class="table-wrap"><table><tbody>${files.map(f => `<tr><td class="mono">${esc(f)}</td><td class="num"><button class="btn quiet" type="button" data-api-download="/api/evaluations/${id}/files/${encodeURIComponent(f)}" data-filename="${esc(f)}">Download</button></td></tr>`).join("")}</tbody></table></div></section>`,
    mount(p) {
      const draw = { detection: w => detectionChart(T.table_detection || [], w), ecal: w => ecalChart(T.table_ecal || [], w), budget: w => budgetChart(T.table_budget || [], w) };
      const paint = () => $$(".plot[data-chart]", p).forEach(el => { const w = Math.round(el.clientWidth); if (w && +el.dataset.w !== w) { el.dataset.w = w; el.innerHTML = draw[el.dataset.chart](w); } });
      paint(); $$(".plot", p).forEach(wireTips);
      if (window.ResizeObserver) { const ro = new ResizeObserver(() => requestAnimationFrame(paint)); $$(".plot", p).forEach(el => ro.observe(el)); }
      effectsCard($("#effects-card", p), T.table_effects || [], (T.notes || [])[0] || {}, (T.table_signflip || [])[0]);
    },
  };
};

views.scenarios = async () => {
  const rows = await api("/api/scenarios");
  const { params } = currentRoute();
  let kind = params.get("kind") || "all", q = params.get("q") || "";
  const group = r => r.kind === "attack" ? (r.id.startsWith("V") ? "variant" : "attack") : "benign";
  const counts = Object.fromEntries(["attack", "variant", "benign"].map(k => [k, rows.filter(r => group(r) === k).length]));
  const order = r => "SVB".indexOf(r.id[0]) * 1000 + parseInt(r.id.slice(1), 10);
  const shadows = {};   // look-alike -> attacks that list it
  rows.forEach(r => r.lookalikes.forEach(b => (shadows[b] ||= []).push(r.id)));
  return {
    title: "Scenario catalogue", crumbs: [["Scenario catalogue"]],
    html: `<div class="page-head"><div><h1>Scenario catalogue</h1><p>Browse the documented attack and benign scenarios, their operations, evidence and source records.</p></div></div>
      <div class="toolbar"><div class="seg" id="kind">${[["all", `All (${rows.length})`], ["attack", `Attacks (${counts.attack})`], ["variant", `Variants (${counts.variant})`], ["benign", `Benign (${counts.benign})`]].map(([v, l]) => `<button type="button" data-v="${v}" aria-pressed="${v === kind}">${l}</button>`).join("")}</div>
        <label class="visually-hidden" for="sq">Search scenarios</label><input id="sq" type="search" placeholder="Search operation or title" value="${esc(q)}" style="min-width:240px">
        <span class="count" id="sc-count"></span></div><div id="t"></div>`,
    mount(p) {
      const filtered = () => rows.filter(r => (kind === "all" || group(r) === kind) &&
        (!q || (r.id + " " + r.title + " " + r.operations.join(" ")).toLowerCase().includes(q.toLowerCase())));
      const t = mountTable($("#t", p), table({ rows: filtered(), pageSize: 100, href: r => `#/scenarios/${r.id}`, sort: { key: "id", dir: "asc" }, columns: [
        { key: "id", label: "ID", render: r => `<b>${esc(r.id)}</b>`, sortValue: order },
        { key: "provider", label: "Cloud", render: r => esc(r.provider.toUpperCase()) },
        { key: "title", label: "What happens", render: r => `${esc(r.title)}${r.held_out ? ' <span class="muted small">· held out</span>' : ""}` },
        { key: "lookalikes", label: "Paired with", sortable: false, render: r => esc([...new Set([...r.lookalikes, ...r.resembles, ...r.variant_of, ...(shadows[r.id] || [])])].sort(natural).join(", ") || "–") },
        { key: "arm_count", label: "Arms", num: true }] }));
      const count = () => { $("#sc-count", p).textContent = `${t.rows.length} of ${rows.length}`; };
      const apply = () => { const s = new URLSearchParams(); if (kind !== "all") s.set("kind", kind); if (q) s.set("q", q); setQuery(s); t.redraw(filtered()); count(); };
      count();
      $("#kind", p).addEventListener("click", e => { const b = e.target.closest("button"); if (!b) return; kind = b.dataset.v; $$("#kind button", p).forEach(x => x.setAttribute("aria-pressed", String(x === b))); apply(); });
      let tm; $("#sq", p).addEventListener("input", e => { clearTimeout(tm); tm = setTimeout(() => { q = e.target.value.trim(); apply(); }, 200); });
    },
  };
};

views.scenario = async sid => {
  const s = await api(`/api/scenarios/${encodeURIComponent(sid)}`);
  return {
    title: s.id, crumbs: [["Scenario catalogue", "#/scenarios"], [s.id]],
    html: `<div class="page-head"><div><h1>${esc(s.id)} · ${esc(s.title)}</h1>
        <p>${esc(s.provider.toUpperCase())} · ${s.kind === "attack" ? "attack" : "benign look-alike"}${s.held_out ? " (held out, not used to design TEDD's signals)" : ""}</p></div></div>
      <div class="two">
        <section><h2 style="margin-bottom:10px">Operations</h2><p class="mono small">${s.operations.map(ident).join("<br>")}</p>
          <h2 style="margin:28px 0 10px">Evidence at risk</h2><p class="small muted" style="margin-bottom:6px">A hypothesis; RQ0 measures it.</p>
          <ul class="small">${s.evidence_at_risk.map(x => `<li>${esc(x)}</li>`).join("")}</ul></section>
        <section style="margin-top:0"><h2 style="margin-bottom:10px">Paired scenarios</h2>
          <p class="small">${[...s.lookalikes.map(x => `<a href="#/scenarios/${esc(x)}">${esc(x)}</a> (look-alike)`), ...s.resembles.map(x => `<a href="#/scenarios/${esc(x)}">${esc(x)}</a> (resembles)`), ...s.variant_of.map(x => `<a href="#/scenarios/${esc(x)}">${esc(x)}</a> (variant of)`)].join(" · ") || "None"}</p></section>
      </div>
      <section aria-labelledby="h-arms"><div class="section-head"><h2 id="h-arms">Arms and what the documentation predicts</h2><span class="small muted">Predictions frozen ${esc(sourceDate(s.predictions_frozen_on))}</span></div>
        <p class="small muted" style="margin-bottom:12px">${Object.entries(DOC).map(([k, v]) => `<span class="doc ${k}">${k}</span> ${esc(v)}`).join(" &nbsp; ")}</p><div id="arms"></div></section>`,
    mount(p) {
      mountTable($("#arms", p), table({ rows: s.arms, pageSize: 100, columns: [
        { key: "arm", label: "Arm", render: r => `<b>${esc(r.arm)}</b>` },
        { key: "label", label: "Change" },
        { key: "class", label: "Doc.", render: r => `<span class="doc ${esc(r.class)}" title="${esc(DOC[r.class] || "")}">${esc(r.class)}</span>` },
        { key: "lost", label: "Predicted loss", sortable: false },
        { key: "window", label: "Read-only window", sortable: false, render: r => esc(r.window_read_only?.kind || "–") + (r.window_read_only?.hours != null ? ` · ${r.window_read_only.hours} h` : "") },
        { key: "survivors", label: "What survives", sortable: false, render: r => esc((r.survivors || []).join("; ") || "–") },
        { key: "sources", label: "Sources checked", sortable: false, render: r => (r.sources || []).map(x => `<a href="${esc(x.ref)}" target="_blank" rel="noopener noreferrer">${esc(sourceDate(x.read_on))}</a>`).join(" · ") || "–" }],
        empty: `<div class="empty"><p>Benign look-alikes have no documentation prediction; they share the arms of the attack they resemble.</p></div>` }));
    },
  };
};

views.campaign = async () => {
  const c = await api("/api/campaign");
  const max = Math.max(1, ...c.rows.map(r => r.trial_days));
  return {
    title: "Campaign plan", crumbs: [["Campaign plan"]],
    html: `<div class="page-head"><div><h1>Campaign plan</h1><p>Counts and horizons are calculated from the current campaign rules and runbooks.</p></div></div>
      <div class="figures"><div class="figure"><div class="label">Arm–configuration cells</div><div class="value">${c.cells}</div></div>
        <div class="figure"><div class="label">Runs including controls</div><div class="value">${c.runs.toLocaleString()}</div></div>
        <div class="figure"><div class="label">Trial-days</div><div class="value">${Math.round(c.trial_days).toLocaleString()}</div><div class="ci">trials × horizon, not calendar time</div></div></div>
      <p class="small muted" style="margin:14px 0 32px">${esc(c.rules)}</p>
      <section aria-labelledby="h-cells" style="margin-top:0"><div class="section-head"><h2 id="h-cells">Cells</h2></div><div id="t"></div></section>`,
    mount(p) {
      mountTable($("#t", p), table({ rows: c.rows, pageSize: 100, sort: { key: "trial_days", dir: "desc" }, columns: [
        { key: "scenario", label: "Cell", render: r => `<a href="#/scenarios/${esc(r.scenario)}">${esc(r.scenario)}</a> arm ${esc(r.arm)}`, sortValue: r => r.scenario + r.arm },
        { key: "configs", label: "Configurations", num: true },
        { key: "horizon_days", label: "Horizon", num: true, render: r => r.horizon_days < 1 ? `${Math.round(r.horizon_days * 24)} h` : `${fix(r.horizon_days, 0)} d` },
        { key: "n", label: "Trials (n)", num: true },
        { key: "runs", label: "Runs", num: true },
        { key: "trial_days", label: "Trial-days", num: true, render: r => `<span style="display:inline-flex;gap:10px;align-items:center;justify-content:flex-end">${fix(r.trial_days, 1)}<span aria-hidden="true" style="display:inline-block;width:80px;height:6px;background:var(--surface-2);border-radius:2px"><span style="display:block;height:6px;width:${(r.trial_days / max * 100).toFixed(1)}%;background:var(--series-1);border-radius:2px"></span></span></span>` }] }));
    },
  };
};

views.collector = async () => {
  const [sessions, scen] = await Promise.all([api("/api/sessions"), api("/api/scenarios")]);
  const { params } = currentRoute(); const open = params.get("session");
  return {
    title: "Collector plans", crumbs: [["Collector plans"]],
    html: `<div class="page-head"><div><h1>Cloud collector</h1><p>Configure an isolated test account, verify the host login, then review the collection plan.</p></div></div>
      <div class="notice"><div><b>Identity checks are read-only.</b> AWS uses the named local profiles; Azure uses the host's Azure CLI login. Only identities listed in the session allowlist can pass. This app does not run the scenario operation.</div></div>
      <div class="two"><section style="margin-top:0"><div class="composer" style="grid-template-columns:1fr"><form id="new" novalidate>
          <h3>New session</h3>
          <div class="row"><label class="field">Trial ID<input name="trial" id="trial" placeholder="S2-A-001" maxlength="100" autocomplete="off" required aria-describedby="trial-err"></label>
            <label class="field">Scenario<select name="scenario">${scen.map(s => `<option value="${esc(s.id)}">${esc(s.id)}</option>`).join("")}</select></label>
            <label class="field">Arm<input name="arm" value="A" maxlength="1" style="width:64px" autocomplete="off" aria-describedby="trial-err"></label></div>
          <label class="field">Cloud account settings (JSON)<textarea name="provider" rows="9" spellcheck="false" placeholder='{"aws":{"account_ids":["123456789012"],"region":"us-east-1","reader_profile":"cw-reader","operator_profile":"cw-operator","marker_bucket":"cw-markers-123456789012","data_markers":false},"sources":[{"name":"aws.event_history","probe":"aws_event_history","independence_group":"aws-control-plane"},{"name":"aws.trail_s3","probe":"aws_trail_s3","independence_group":"trail","params":{"bucket":"cw-trail-123456789012","prefix":"AWSLogs/123456789012/CloudTrail/us-east-1/"}},{"name":"aws.trail_s3.versions","probe":"aws_s3_versions","recovers":"aws.trail_s3","independence_group":"trail","params":{"bucket":"cw-trail-123456789012","prefix":"AWSLogs/123456789012/CloudTrail/us-east-1/"}}]}'></textarea></label>
          <p class="small muted">Paste the provider block and source list from your isolated account's infrastructure outputs and runbook. For Azure, provide <code>"aws": null</code>, an <code>azure</code> block with <code>subscription_ids</code>, <code>marker_resource_id</code>, <code>marker_kind</code> and <code>target_resource_id</code> (what the operation changes), plus Azure probes in <code>sources</code>. Credentials stay on this computer; never paste keys or passwords here.</p>
          <p class="err" id="trial-err"></p><div><button class="btn primary" type="submit">Create session</button></div></form></div>
        <div class="section-head" style="margin-top:32px"><h2>Sessions</h2></div><div id="t"></div></section>
        <section style="margin-top:0" id="plan" aria-live="polite"><div class="empty"><h3>No session selected</h3><p>Choose a session to see its sources, offsets and the marker schedule for a planned operation time.</p></div></section></div>`,
    mount(p) {
      const t = mountTable($("#t", p), table({ rows: sessions, cards: false, href: r => `session:${r.id}`, columns: [
        { key: "trial", label: "Trial", render: r => `<b>${esc(r.trial)}</b>` }, { key: "scenario", label: "Scenario" }, { key: "arm", label: "Arm" },
        { key: "created_at", label: "Created", render: r => esc(ago(r.created_at)), sortValue: r => r.created_at }],
        empty: `<div class="empty"><p>No sessions yet. Create one above, for example trial S2-A-001.</p></div>` }));
      sessions.forEach(s => rowActions.set(`session:${s.id}`, () => showPlan(s.id)));
      const form = $("#new", p), err = $("#trial-err", p);
      const check = () => {
        const tr = form.elements.trial.value.trim(), arm = form.elements.arm.value.trim();
        let msg = "";
        if (!/^[A-Za-z0-9][A-Za-z0-9_.-]{0,99}$/.test(tr)) msg = "Trial ID: start with a letter or digit; then letters, digits, “.”, “_” or “-”.";
        else if (!/^[A-Z]$/.test(arm)) msg = "Arm is one capital letter, as in the runbook (A, B, C…).";
        err.textContent = msg; form.elements.trial.setAttribute("aria-invalid", String(msg.startsWith("Trial"))); form.elements.arm.setAttribute("aria-invalid", String(msg.startsWith("Arm")));
        return !msg;
      };
      form.addEventListener("focusout", e => { if (e.target.name && form.elements.trial.value) check(); });
      form.addEventListener("input", () => { if (err.textContent) check(); });
      form.addEventListener("submit", e => { e.preventDefault(); if (!check()) return;
        const f = new FormData(form);
        busy(e.submitter, async () => {
          try {
            let overrides = {};
            const providerText = f.get("provider").trim();
            if (providerText) { try { overrides = JSON.parse(providerText); } catch { throw new Error("Cloud account settings must be valid JSON."); } }
            const s = await api("/api/sessions", { method: "POST", json: { trial: f.get("trial").trim(), scenario: f.get("scenario"), arm: f.get("arm").trim(), overrides } });
            sessions.unshift(s); rowActions.set(`session:${s.id}`, () => showPlan(s.id)); t.redraw(sessions); form.reset(); form.elements.arm.value = "A";
            toast(`Session ${s.trial} created`); showPlan(s.id); }
          catch (x) { err.textContent = x.message; }
        });
      });
      async function showPlan(sid) {
        const host = $("#plan", p); host.innerHTML = skeleton();
        const q = new URLSearchParams(); q.set("session", sid); setQuery(q);
        try {
          const [s, health] = await Promise.all([api(`/api/sessions/${sid}`), api("/api/health")]);
          const zone = Intl.DateTimeFormat().resolvedOptions().timeZone || "local time";
          host.innerHTML = `<div class="section-head"><h2>${esc(s.trial)}</h2><span class="small muted">${esc(s.scenario)} arm ${esc(s.arm)}</span></div>
            <div class="toolbar"><button class="btn primary" id="connect-cloud" type="button">Check cloud connection</button><span class="small muted">Runs read-only identity checks against the configured allowlists.</span></div><div id="connect-result" role="status"></div>
            <form id="pl" class="toolbar"><label class="field">Planned operation time (${esc(zone)})<input name="t0" type="datetime-local" value="${esc(localDateTime(health.time))}" required style="min-width:230px"></label>
              <button class="btn" type="submit" style="align-self:end">Check schedule</button></form><div id="plan-out"></div>
            <details class="tv"><summary>Session file (JSON)</summary><pre class="json">${esc(JSON.stringify(s.body, null, 2))}</pre></details>`;
          const runPlan = async (btn) => {
            const out = $("#plan-out", host);
            const doit = async () => {
              try { const input = new FormData($("#pl", host)).get("t0"); if (!input) throw new Error("Choose a planned operation time.");
                const r = await api(`/api/sessions/${sid}/plan`, { method: "POST", json: { planned_t0: new Date(input).toISOString() } });
                out.innerHTML = `<dl class="kv" style="margin:8px 0 16px"><dt>Operation</dt><dd class="mono">${ident(r.operation)}</dd><dt>Configuration</dt><dd>${esc(r.config)}</dd>
                  <dt>Markers</dt><dd><b>${r.marker_count}</b> writes of ${esc(r.marker_kinds.join(", "))}, ${esc(stamp(r.first_marker))} to ${esc(stamp(r.last_marker))}</dd>
                  <dt>Offsets</dt><dd>${esc(r.offsets.join(", "))}; horizon ${esc(r.horizon)}</dd></dl>
                  <div class="table-wrap"><table><thead><tr><th>Source</th><th>Probe</th><th>Recovers</th></tr></thead><tbody>${r.sources.map(x => `<tr><td>${ident(x.name)}</td><td class="mono">${ident(x.probe)}</td><td>${x.recovers ? ident(x.recovers) : "–"}</td></tr>`).join("")}</tbody></table></div>`; }
              catch (x) { out.innerHTML = `<p class="err">${esc(x.message)}</p>`; }
            };
            return btn ? busy(btn, doit) : doit();
          };
          $("#connect-cloud", host).addEventListener("click", e => busy(e.currentTarget, async () => {
            const out = $("#connect-result", host);
            try {
              const r = await api(`/api/sessions/${sid}/connect`, { method: "POST" });
              out.innerHTML = `<p class="good">Connected: ${Object.entries(r.providers).map(([name, v]) => `${esc(name.toUpperCase())} · ${esc(Object.values(v.identities || {}).join(", ") || v.subscription)}`).join("; ")}</p>`;
            } catch (x) { out.innerHTML = `<p class="err">${esc(x.message)}</p>`; }
          }));
          $("#pl", host).addEventListener("submit", e => { e.preventDefault(); runPlan(e.submitter); });
          runPlan();
        } catch (x) { host.innerHTML = `<p class="err">${esc(x.message)}</p>`; }
      }
      if (open) showPlan(+open);
    },
  };
};

views.audit = async () => {
  const [rows, v] = await Promise.all([api("/api/audit?limit=2000"), api("/api/audit/verify")]);
  return {
    title: "Audit log", crumbs: [["Audit log"]],
    html: `<div class="page-head"><div><h1>Audit log</h1><p>Every change made through this app, each entry hashed with the one before it. Editing any entry breaks the chain from that point.</p></div></div>
      <div class="figures" style="grid-template-columns:1fr 2fr;margin-bottom:40px">
        <div class="figure"><div class="label">Chain</div><div class="value" style="color:var(${v.ok ? "--good" : "--bad"})">${v.ok ? "Intact" : "Broken"}</div><div class="ci">${v.ok ? `${v.entries} entries verified` : `first bad entry: ${esc(v.broken_at)}`}</div></div>
        <div class="figure"><div class="label">Head hash</div><div class="mono hash-text" style="margin-top:10px">${esc(v.head || "–")}</div></div></div>
      <div id="t"></div>`,
    mount(p) {
      mountTable($("#t", p), table({ rows, sort: { key: "id", dir: "desc" }, pageSize: 100, columns: [
        { key: "id", label: "#", num: true },
        { key: "at", label: "When (local)", render: r => esc(stamp(r.at)), sortValue: r => r.at },
        { key: "action", label: "What happened", render: r => esc(describe(r)), sortValue: r => r.action }, { key: "actor", label: "Actor" },
        { key: "detail", label: "Detail", sortable: false, render: r => `<span class="small muted">${esc(Object.entries(r.detail || {}).filter(([, x]) => x !== "" && x != null).map(([k, x]) => `${k}: ${typeof x === "string" && x.length > 20 ? x.slice(0, 12) + "…" : x}`).join(" · "))}</span>` },
        { key: "hash", label: "Hash", sortable: false, cls: "hash", render: r => short(r.hash) }],
        empty: `<div class="empty"><p>No entries yet.</p></div>` }));
    },
  };
};

views.notFound = path => ({
  title: "Not found", crumbs: [["Not found"]],
  html: `<div class="page-head"><div><h1>Nothing at this address</h1><p>There is no page at <code>${esc(path)}</code>. It may have been deleted, or the link is mistyped.</p></div></div>
    <div class="actions"><a class="btn primary" href="#/">Go to the overview</a><button class="btn" type="button" data-open-palette>Search <kbd>Ctrl K</kbd></button></div>`,
});

/* ------------------------------------------------------------------ command palette */
const pal = $("#palette"), palIn = $("#palette-input"), palList = $("#palette-list");
let palItems = [], palShown = [], palActive = 0, palReturn = null;
function fuzzy(q, t) {
  q = q.toLowerCase().trim(); t = t.toLowerCase(); if (!q) return 0;
  const i = t.indexOf(q); if (i >= 0) return 1000 - i;
  let pos = 0, s = 0; for (const ch of q) { const k = t.indexOf(ch, pos); if (k < 0) return -1; s += 1; pos = k + 1; } return s;
}
async function openPalette() {
  palReturn = document.activeElement;
  const base = [
    ["Overview", "/", "Page"], ["Datasets", "/datasets", "Page"], ["Evaluations", "/evaluations", "Page"], ["Scenario catalogue", "/scenarios", "Page"],
    ["Campaign plan", "/campaign", "Page"], ["Collector plans", "/collector", "Page"], ["Audit log", "/audit", "Page"],
  ].map(([label, path, kind]) => ({ label, kind, run: () => go(path) }));
  base.push({ label: "Generate a synthetic dataset", kind: "Command", run: () => go("/datasets") });
  base.push({ label: "Toggle dark theme", kind: "Command", run: () => $("#theme").click() });
  palItems = base;
  pal.hidden = false; palIn.value = ""; palActive = 0; drawPalette(); palIn.focus();
  try {
    const [ds, sc] = await Promise.all([api("/api/datasets"), api("/api/scenarios")]);
    palItems = [...base, ...ds.map(d => ({ label: d.name, hint: `${d.runs} runs`, kind: "Dataset", run: () => go(`/datasets/${d.id}`) })),
      ...ds.map(d => ({ label: `Run evaluation on ${d.name}`, kind: "Command", run: async () => { try { const e = await api(`/api/datasets/${d.id}/evaluations`, { method: "POST" }); go(`/evaluations/${e.id}`); } catch (x) { fail(x); } } })),
      ...sc.map(s => ({ label: `${s.id} ${s.title}`, kind: "Scenario", run: () => go(`/scenarios/${s.id}`) }))];
    if (!pal.hidden) drawPalette();
  } catch { /* pages still work */ }
}
function drawPalette() {
  const q = palIn.value;
  palShown = palItems.map(it => ({ it, s: fuzzy(q, it.label + " " + it.kind) })).filter(x => x.s >= 0).sort((a, b) => b.s - a.s).slice(0, 40).map(x => x.it);
  palActive = Math.min(palActive, Math.max(0, palShown.length - 1));
  palList.innerHTML = palShown.length ? palShown.map((it, i) => `<li role="option" id="pal-${i}" aria-selected="${i === palActive}" data-i="${i}"><span>${esc(it.label)}${it.hint ? ` <small>${esc(it.hint)}</small>` : ""}</span><small>${esc(it.kind)}</small></li>`).join("")
    : `<li class="none" role="option" aria-disabled="true">No match. Try a scenario ID like S5, or a dataset name.</li>`;
  if (palShown.length) { palIn.setAttribute("aria-activedescendant", `pal-${palActive}`); $(`#pal-${palActive}`)?.scrollIntoView({ block: "nearest" }); }
}
function closePalette() { pal.hidden = true; palReturn?.focus?.(); }
palIn.addEventListener("input", () => { palActive = 0; drawPalette(); });
palIn.addEventListener("keydown", e => {
  if (e.key === "ArrowDown") { e.preventDefault(); palActive = (palActive + 1) % Math.max(1, palShown.length); drawPalette(); }
  else if (e.key === "ArrowUp") { e.preventDefault(); palActive = (palActive - 1 + palShown.length) % Math.max(1, palShown.length); drawPalette(); }
  else if (e.key === "Enter") { e.preventDefault(); const it = palShown[palActive]; if (it) { pal.hidden = true; it.run(); } }
  else if (e.key === "Escape") { e.preventDefault(); closePalette(); }
  else if (e.key === "Tab") e.preventDefault();
});
palList.addEventListener("click", e => { const li = e.target.closest("li[data-i]"); if (li) { pal.hidden = true; palShown[+li.dataset.i].run(); } });
pal.addEventListener("mousedown", e => { if (e.target === pal) closePalette(); });
$("#open-palette").addEventListener("click", openPalette);
window.openPalette = openPalette;

/* ------------------------------------------------------------------ shortcuts */
const SHORT = { "g o": ["/", "Overview"], "g d": ["/datasets", "Datasets"], "g e": ["/evaluations", "Evaluations"], "g s": ["/scenarios", "Scenario catalogue"],
  "g p": ["/campaign", "Campaign plan"], "g c": ["/collector", "Collector plans"], "g a": ["/audit", "Audit log"] };
$("#help").innerHTML = `<h3 style="margin-bottom:8px">Keyboard shortcuts</h3><table><tbody>
  <tr><td><kbd>Ctrl K</kbd></td><td>Search pages, datasets, scenarios and commands</td></tr>
  ${Object.entries(SHORT).map(([k, [, l]]) => `<tr><td><kbd>${k}</kbd></td><td>${esc(l)}</td></tr>`).join("")}
  <tr><td><kbd>?</kbd></td><td>Show or hide this list</td></tr><tr><td><kbd>Esc</kbd></td><td>Close a panel</td></tr></tbody></table>`;
let seq = "", seqTimer;
document.addEventListener("keydown", e => {
  if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === "k") { e.preventDefault(); pal.hidden ? openPalette() : closePalette(); return; }
  if (e.key === "Escape") { if (!$("#help").hidden) $("#help").hidden = true; else if ($("#drawer").dataset.open === "true") closeDrawer(); else closeNav(); return; }
  const t = e.target; if (t.isContentEditable || /^(INPUT|TEXTAREA|SELECT)$/.test(t.tagName) || e.ctrlKey || e.metaKey || e.altKey || !pal.hidden) return;
  if (e.key === "?") { e.preventDefault(); $("#help").hidden = !$("#help").hidden; return; }
  seq = (seq ? seq + " " : "") + e.key.toLowerCase(); clearTimeout(seqTimer); seqTimer = setTimeout(() => { seq = ""; }, 900);
  if (SHORT[seq]) { e.preventDefault(); go(SHORT[seq][0]); seq = ""; }
  else if (!Object.keys(SHORT).some(k => k.startsWith(seq + " "))) seq = "";
});
$("#keys").addEventListener("click", () => { $("#help").hidden = !$("#help").hidden; });

/* ------------------------------------------------------------------ theme, mobile nav, token, server */
function themeLabel() { const dark = document.documentElement.dataset.theme === "dark"; $("#theme").textContent = dark ? "Switch to light theme" : "Switch to dark theme"; $("#theme").setAttribute("aria-pressed", String(dark)); }
$("#theme").addEventListener("click", () => {
  const next = document.documentElement.dataset.theme === "dark" ? "light" : "dark";
  const apply = () => { document.documentElement.dataset.theme = next; store.set("cw-theme", next); themeLabel(); };
  if (document.startViewTransition && !reduceMotion()) document.startViewTransition(apply); else apply();
});
themeLabel();
function closeNav() { $("#shell").dataset.nav = ""; $("#nav-scrim").hidden = true; $("#menu").setAttribute("aria-expanded", "false"); }
$("#menu").addEventListener("click", () => { const open = $("#shell").dataset.nav !== "open"; $("#shell").dataset.nav = open ? "open" : ""; $("#nav-scrim").hidden = !open; $("#menu").setAttribute("aria-expanded", String(open)); if (open) $("#nav a").focus(); });
$("#nav-scrim").addEventListener("click", closeNav);
$("#nav").addEventListener("click", e => { if (e.target.closest("a")) closeNav(); });
$("#token").value = (() => { try { return sessionStorage.getItem("cw-token") || ""; } catch { return ""; } })();
$("#token").addEventListener("change", e => {
  try { sessionStorage.setItem("cw-token", e.target.value); } catch { /* storage blocked */ }
  render();
});
api("/api/health").then(h => { $("#server").innerHTML = `Server ${esc(h.version)} · ${esc(h.database)}${h.auth ? " · token required" : " · local"}`; })
  .catch(() => { $("#server").textContent = "Server unreachable"; });

if ("serviceWorker" in navigator && (location.protocol === "https:" || location.hostname === "localhost" || location.hostname === "127.0.0.1")) {
  navigator.serviceWorker.register("/service-worker.js").catch(() => {});
}

render();
