"use strict";
// CROSSWITNESS frontend: plain JavaScript, no build step. Every value from the server is escaped.
const $ = (s, r = document) => r.querySelector(s);
const esc = v => String(v ?? "").replace(/[&<>"']/g, c => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
const fmt = v => { const n = Number(v); return v === "" || v == null ? "" : Number.isFinite(n) && String(v).trim() !== "" && !Number.isInteger(n) ? n.toFixed(3) : esc(v); };
const when = t => t ? new Date(t).toLocaleString() : "";
const store = { get(k) { try { return sessionStorage.getItem(k) || ""; } catch { return ""; } }, set(k, v) { try { sessionStorage.setItem(k, v); } catch { } } };

async function api(path, opts = {}) {
  const headers = Object.assign({}, opts.headers || {});
  const token = $("#token").value.trim();
  if (token) headers.Authorization = "Bearer " + token;
  if (opts.json !== undefined) { headers["Content-Type"] = "application/json"; opts.body = JSON.stringify(opts.json); }
  const r = await fetch(path, { ...opts, headers });
  const ct = r.headers.get("content-type") || "";
  const body = ct.includes("json") ? await r.json() : await r.text();
  if (!r.ok) throw new Error(typeof body === "object" ? (typeof body.detail === "string" ? body.detail : JSON.stringify(body.detail)) : body);
  return body;
}
function toast(msg, err) { const d = document.createElement("div"); d.textContent = msg; if (err) d.className = "err"; $("#toast").append(d); setTimeout(() => d.remove(), err ? 7000 : 3500); }
const guard = fn => async (...a) => { try { await fn(...a); } catch (e) { toast(e.message, true); } };
function table(cols, rows, onClick) {
  if (!rows.length) return `<div class="empty">Nothing here yet.</div>`;
  return `<div class="scroll"><table><thead><tr>${cols.map(c => `<th scope="col">${esc(c[1])}</th>`).join("")}</tr></thead><tbody>${rows.map((r, i) =>
    `<tr${onClick ? ` class="click" tabindex="0" data-i="${i}"` : ""}>${cols.map(c => `<td>${c[2] ? c[2](r) : fmt(r[c[0]])}</td>`).join("")}</tr>`).join("")}</tbody></table></div>`;
}
function wireRows(rows, onClick) {
  document.querySelectorAll("tbody tr.click").forEach(tr => {
    const go = () => onClick(rows[+tr.dataset.i]);
    tr.addEventListener("click", go); tr.addEventListener("keydown", e => { if (e.key === "Enter") go(); });
  });
}
const chip = (v, cls) => `<span class="chip ${esc(cls ?? v)}">${esc(v)}</span>`;

// ---------------------------------------------------------------- navigation (no History API: works in sandboxed frames)
const views = {};
let current = "overview", poll = null;
function go(view, arg) {
  current = view; clearInterval(poll); poll = null;
  const navOf = { dataset: "datasets", evaluation: "evaluations", scenario: "catalogue" }[view] || view;
  document.querySelectorAll("#nav button").forEach(b => { if (b.dataset.view !== navOf) b.removeAttribute("aria-current"); else b.setAttribute("aria-current", "page"); });
  $("#top-actions").innerHTML = ""; $("#view").innerHTML = `<div class="muted">Loading…</div>`;
  try { if (location.hash !== "#" + view) history.replaceState(null, "", "#" + view); } catch { }
  guard(views[view])(arg);
}
$("#nav").addEventListener("click", e => { const b = e.target.closest("button"); if (b) go(b.dataset.view); });
$("#token").value = store.get("cw-token"); $("#token").addEventListener("change", e => store.set("cw-token", e.target.value));
const setTitle = t => { $("#title").textContent = t; document.title = t + " · CROSSWITNESS"; };

// ---------------------------------------------------------------- overview
views.overview = async () => {
  setTitle("Overview");
  const s = await api("/api/stats");
  $("#view").innerHTML = `
    <div class="grid">${[["datasets", "Datasets"], ["runs", "Runs stored"], ["evaluations", "Evaluations"], ["scenarios", "Scenarios"], ["sessions", "Collector sessions"], ["audit_events", "Audit entries"]]
      .map(([k, l]) => `<div class="card stat"><b>${esc(s[k])}</b><span>${l}</span></div>`).join("")}</div>
    <div class="banner">No measurement has been run yet. Results in this app are SYNTHETIC unless a dataset says “measured”; the collector here only plans (dry run) and never touches a cloud account.</div>
    <h2>Get started</h2>
    <div class="card"><ol style="margin:0;padding-left:18px">
      <li>Datasets → <b>Generate synthetic dataset</b> (or upload a results zip from <span class="mono">python -m crosswitness.collect export</span>).</li>
      <li>Open the dataset → <b>Run evaluation</b> to get the paper's tables and figures (RQ1–RQ3).</li>
      <li><b>Open analyst console</b> for the ranked events, at-risk evidence, VEPA budget and custody check.</li></ol></div>
    <h2>Recent activity</h2>
    ${table([["at", "When", r => esc(when(r.at))], ["actor", "Who"], ["action", "Action"], ["target", "Target"]], s.recent)}`;
};

// ---------------------------------------------------------------- datasets
views.datasets = async () => {
  setTitle("Datasets");
  const rows = await api("/api/datasets");
  $("#view").innerHTML = `
    <div class="card"><form class="row" id="synth">
      <label>Name<input name="name" value="synthetic" maxlength="200" required></label>
      <label>Seed<input name="seed" type="number" value="3" min="0"></label>
      <label>Runs per scenario<input name="runs" type="number" value="12" min="1" max="60"></label>
      <button class="btn primary">Generate synthetic dataset</button></form>
      <form class="row" id="up" style="margin-top:12px">
      <label>Results zip (meta.json, graph.json, runs.jsonl)<input name="file" type="file" accept=".zip" required></label>
      <label>Name<input name="name" value="uploaded results" maxlength="200"></label>
      <button class="btn">Upload</button></form></div>
    <h2>All datasets</h2>
    ${table([["id", "#"], ["name", "Name"], ["provenance", "Provenance", r => chip(r.provenance)], ["runs", "Runs"], ["created_at", "Created", r => esc(when(r.created_at))], ["sha256", "SHA-256", r => `<span class="mono">${esc(r.sha256.slice(0, 16))}…</span>`]], rows, true)}`;
  wireRows(rows, r => go("dataset", r.id));
  $("#synth").addEventListener("submit", guard(async e => {
    e.preventDefault(); const f = new FormData(e.target); e.submitter.disabled = true;
    try { const d = await api("/api/datasets/synthetic", { method: "POST", json: { name: f.get("name"), seed: +f.get("seed"), runs_per_scenario: +f.get("runs") } }); toast(`Dataset #${d.id}: ${d.runs} runs`); go("dataset", d.id); }
    finally { e.submitter.disabled = false; }
  }));
  $("#up").addEventListener("submit", guard(async e => {
    e.preventDefault(); const f = new FormData(e.target);
    const d = await api("/api/datasets/upload", { method: "POST", body: f }); toast(`Uploaded #${d.id}`); go("dataset", d.id);
  }));
};

views.dataset = async id => {
  const d = await api(`/api/datasets/${id}`);
  setTitle(`Dataset #${d.id} · ${d.name}`);
  $("#top-actions").innerHTML = `<button class="btn primary" id="ev">Run evaluation</button> <button class="btn" id="con">Open analyst console</button> <button class="btn danger" id="del">Delete</button>`;
  const runs = await api(`/api/datasets/${id}/runs?limit=1000`);
  const evs = await api(`/api/evaluations?dataset_id=${id}`);
  $("#view").innerHTML = `
    ${d.provenance === "synthetic" ? `<div class="banner">SYNTHETIC – not a measured result.</div>` : ""}
    <div class="grid"><div class="card stat"><b>${esc(d.runs)}</b><span>runs</span></div><div class="card stat"><b>${esc(d.meta.tedd_threshold)}</b><span>TEDD threshold τ</span></div>
      <div class="card stat"><b>${esc(d.meta.budget_per_alert)}</b><span>budget per alert</span></div><div class="card stat"><b>${esc(evs.length)}</b><span>evaluations</span></div></div>
    <p class="muted mono">SHA-256 ${esc(d.sha256)}</p>
    <div class="split"><div><h2>Runs by scenario</h2>${table([["scenario", "Scenario"], ["label", "Label", r => chip(r.label)], ["runs", "Runs"], ["markers", "Markers"], ["markers_lost", "Lost"]], d.by_scenario)}</div>
    <div><h2>Evaluations</h2>${table([["id", "#"], ["status", "Status", r => chip(r.status)], ["seconds", "Seconds"], ["created_at", "Started", r => esc(when(r.created_at))]], evs, true)}</div></div>
    <h2>Runs (${esc(runs.total)})</h2><div id="runs">${table([["seq", "#"], ["scenario", "Scenario"], ["label", "Label"], ["operation", "Operation", r => `<span class="mono">${esc(r.operation)}</span>`], ["timestamp", "Time"], ["markers", "Markers"], ["markers_lost", "Lost"]], runs.rows, true)}</div>
    <h2 id="run-h" hidden>Run detail</h2><pre id="run-detail" hidden></pre>`;
  document.querySelectorAll("#runs tbody tr.click").forEach(tr => tr.addEventListener("click", guard(async () => {
    const r = await api(`/api/datasets/${id}/runs/${runs.rows[+tr.dataset.i].seq}`);
    $("#run-h").hidden = $("#run-detail").hidden = false; $("#run-detail").textContent = JSON.stringify(r, null, 2); $("#run-h").scrollIntoView({ block: "start" });
  })));
  document.querySelectorAll(".split tbody tr.click").forEach(tr => tr.addEventListener("click", () => go("evaluation", evs[+tr.dataset.i].id)));
  $("#ev").onclick = guard(async () => { const e = await api(`/api/datasets/${id}/evaluations`, { method: "POST" }); toast(`Evaluation #${e.id} started`); go("evaluation", e.id); });
  $("#con").onclick = () => window.open(`/api/datasets/${id}/console`, "_blank", "noopener");
  $("#del").onclick = guard(async () => {
    if (!confirm(`Delete dataset #${id}, its runs and evaluations? This cannot be undone.`)) return;
    await api(`/api/datasets/${id}`, { method: "DELETE" }); toast("Deleted"); go("datasets");
  });
};

// ---------------------------------------------------------------- evaluations
views.evaluations = async () => {
  setTitle("Evaluations");
  const evs = await api("/api/evaluations");
  $("#view").innerHTML = table([["id", "#"], ["dataset_id", "Dataset"], ["status", "Status", r => chip(r.status)], ["seconds", "Seconds"], ["created_at", "Started", r => esc(when(r.created_at))], ["error", "Error"]], evs, true);
  wireRows(evs, r => go("evaluation", r.id));
};
views.evaluation = async id => {
  const e = await api(`/api/evaluations/${id}`);
  setTitle(`Evaluation #${e.id} (dataset #${e.dataset_id})`);
  if (e.status === "queued" || e.status === "running") {
    $("#view").innerHTML = `<div class="card">${chip(e.status)} Running the evaluation (TEDD, the 16 pinned rules, VEPA planners, statistics)…</div>`;
    poll = setInterval(guard(async () => { const x = await api(`/api/evaluations/${id}`); if (x.status !== e.status || x.status === "done" || x.status === "failed") go("evaluation", id); }), 1500);
    return;
  }
  if (e.status === "failed") { $("#view").innerHTML = `<div class="banner">${esc(e.error)}</div>`; return; }
  const titles = { table_detection: "RQ1 – alert rates (Wilson 95% CI)", table_detection_by_scenario: "RQ1 – per scenario", table_ecal: "RQ2 – ECAL profile per defence", table_effects: "RQ2 – TEDD+VEPA vs baselines (paired, Holm)", table_vepa_gap: "RQ2 – VEPA optimality gap", table_budget: "RQ2 – coverage per budget" };
  const figs = e.files.filter(f => f.endsWith(".png"));
  let html = `<p class="muted">${chip(e.status)} in ${esc(e.seconds)} s · finished ${esc(when(e.finished_at))}</p>`;
  if (figs.length) html += `<div class="figs">${figs.map(f => `<figure class="card" style="margin:0"><img alt="${esc(f)}" src="/api/evaluations/${id}/files/${encodeURIComponent(f)}"><figcaption class="muted">${esc(f)}</figcaption></figure>`).join("")}</div>`;
  for (const [name, rows] of Object.entries(e.tables)) {
    const cols = rows.length ? Object.keys(rows[0]).map(k => [k, k]) : [];
    html += `<h2>${esc(titles[name] || name)}</h2>${table(cols, rows)}`;
  }
  html += `<h2>Files</h2><div class="card">${e.files.map(f => `<a href="/api/evaluations/${id}/files/${encodeURIComponent(f)}" download>${esc(f)}</a>`).join(" · ")}</div>`;
  $("#view").innerHTML = html;
};

// ---------------------------------------------------------------- catalogue
views.catalogue = async () => {
  setTitle("Scenario catalogue");
  const rows = await api("/api/scenarios");
  $("#view").innerHTML = `<p class="muted">S = attack, V = evasive variant, B = benign look-alike (B13–B15 held out). Click a row for its arms and the documentation prediction frozen before the pilot.</p>` +
    table([["id", "ID"], ["kind", "Kind", r => chip(r.kind)], ["provider", "Cloud"], ["title", "Operation"], ["lookalikes", "Look-alikes", r => esc((r.lookalikes || []).concat(r.resembles || []).join(", "))], ["arm_count", "Arms"]], rows, true);
  wireRows(rows, r => go("scenario", r.id));
};
views.scenario = async id => {
  const s = await api(`/api/scenarios/${encodeURIComponent(id)}`);
  setTitle(`${s.id} · ${s.kind}`);
  $("#view").innerHTML = `<div class="card"><b>${esc(s.title)}</b><p class="mono">${s.operations.map(esc).join("<br>")}</p>
    <p><b>Evidence at risk (hypothesis):</b> ${s.evidence_at_risk.map(esc).join("; ")}</p>
    <p class="muted">Look-alikes: ${esc(s.lookalikes.join(", ") || "–")} ${s.held_out ? "· held out" : ""}</p></div>
    <h2>Arms and documentation prediction</h2>` +
    table([["arm", "Arm"], ["label", "Arm"], ["class", "Doc. class", r => chip(r.class, r.class)], ["lost", "Predicted loss"], ["window_read_only", "Read-only window", r => esc(r.window_read_only?.kind + (r.window_read_only?.hours != null ? ` (${r.window_read_only.hours} h)` : ""))], ["survivors", "Survivors", r => esc((r.survivors || []).join("; "))]], s.arms) +
    `<p><button class="btn" id="back">← Catalogue</button></p>`;
  $("#back").onclick = () => go("catalogue");
};

// ---------------------------------------------------------------- campaign
views.campaign = async () => {
  setTitle("Campaign plan");
  const c = await api("/api/campaign");
  $("#view").innerHTML = `<div class="grid"><div class="card stat"><b>${esc(c.cells)}</b><span>arm–configuration cells</span></div><div class="card stat"><b>${esc(c.runs.toLocaleString())}</b><span>runs incl. controls</span></div><div class="card stat"><b>${esc(c.trial_days.toLocaleString())}</b><span>trial-days</span></div></div>
    <p class="muted">${esc(c.rules)}</p>` +
    table([["scenario", "Scenario"], ["arm", "Arm"], ["configs", "Configs"], ["horizon_days", "Horizon (d)"], ["n", "n"], ["runs", "Runs"], ["trial_days", "Trial-days"]], c.rows);
};

// ---------------------------------------------------------------- collector (dry run)
views.collector = async () => {
  setTitle("Collector (dry run)");
  const [sessions, scen] = await Promise.all([api("/api/sessions"), api("/api/scenarios")]);
  $("#view").innerHTML = `<div class="banner">Planning only. Writing markers and probing accounts happens from a terminal with <span class="mono">--execute</span>, after the legal confirmation (task 54) and the plan freeze (task 52).</div>
    <div class="card"><form class="row" id="new">
      <label>Trial id<input name="trial" required pattern="[A-Za-z0-9][A-Za-z0-9_.\\-]{0,99}" placeholder="S2-A-001"></label>
      <label>Scenario<select name="scenario">${scen.map(s => `<option>${esc(s.id)}</option>`).join("")}</select></label>
      <label>Arm<input name="arm" value="A" pattern="[A-Z]" maxlength="1" size="2"></label>
      <button class="btn primary">Create session</button></form></div>
    <h2>Sessions</h2>${table([["id", "#"], ["trial", "Trial"], ["scenario", "Scenario"], ["arm", "Arm"], ["created_at", "Created", r => esc(when(r.created_at))]], sessions, true)}
    <div id="plan"></div>`;
  wireRows(sessions, r => showPlan(r.id));
  $("#new").addEventListener("submit", guard(async e => {
    e.preventDefault(); const f = new FormData(e.target);
    const s = await api("/api/sessions", { method: "POST", json: { trial: f.get("trial"), scenario: f.get("scenario"), arm: f.get("arm") } });
    toast(`Session ${s.trial} created`); await views.collector(); showPlan(s.id);
  }));
};
const showPlan = guard(async id => {
  const s = await api(`/api/sessions/${id}`);
  $("#plan").innerHTML = `<h2>Plan for ${esc(s.trial)}</h2><form class="row" id="pl"><label>Planned t0 (UTC)<input name="t0" value="2026-12-20T10:00:00Z"></label><button class="btn">Dry-run plan</button></form><div id="plan-out"></div><h2>Session file</h2><pre>${esc(JSON.stringify(s.body, null, 2))}</pre>`;
  $("#pl").addEventListener("submit", guard(async e => {
    e.preventDefault();
    const p = await api(`/api/sessions/${id}/plan`, { method: "POST", json: { planned_t0: new FormData(e.target).get("t0") } });
    $("#plan-out").innerHTML = `<div class="card"><p><b>${esc(p.marker_count)}</b> marker times × ${esc(p.marker_kinds.join(", "))}, ${esc(when(p.first_marker))} → ${esc(when(p.last_marker))}</p>
      <p>Offsets ${esc(p.offsets.join(", "))}; horizon ${esc(p.horizon)}</p>${table([["name", "Source"], ["probe", "Probe"], ["recovers", "Recovers"]], p.sources)}<p class="muted">${esc(p.note)}</p></div>`;
  }));
});

// ---------------------------------------------------------------- audit
views.audit = async () => {
  setTitle("Audit log");
  const [rows, v] = await Promise.all([api("/api/audit"), api("/api/audit/verify")]);
  $("#view").innerHTML = `<div class="card">${v.ok ? `${chip("chain intact", "done")} ${esc(v.entries)} entries · head <span class="mono">${esc((v.head || "").slice(0, 16))}…</span>` : `${chip("chain broken", "failed")} at entry ${esc(v.broken_at)}`}</div><h2>Entries (newest first)</h2>` +
    table([["id", "#"], ["at", "When", r => esc(when(r.at))], ["actor", "Who"], ["action", "Action"], ["target", "Target"], ["detail", "Detail", r => `<span class="mono">${esc(JSON.stringify(r.detail))}</span>`], ["hash", "Hash", r => `<span class="mono">${esc(r.hash.slice(0, 12))}…</span>`]], rows);
};

// ---------------------------------------------------------------- start
guard(async () => {
  const h = await api("/api/health");
  $("#health").innerHTML = `<b>${esc(h.status)}</b> · v${esc(h.version)}<br>${esc(h.database)}${h.auth ? " · token required for changes" : ""}`;
})();
let start = "overview"; try { const h = location.hash.slice(1); if (views[h] && !["dataset", "evaluation", "scenario"].includes(h)) start = h; } catch { }
go(start);
