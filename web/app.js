/* Post_Quantum_Crypto_Vulns · interfaz web local (sin dependencias). */
"use strict";

const $ = (s, r = document) => r.querySelector(s);
const $$ = (s, r = document) => [...r.querySelectorAll(s)];
const esc = (v) => String(v ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[c]);
const fmtTime = (s) => { s = Math.max(0, s | 0); return [s / 3600, (s % 3600) / 60, s % 60].map((x) => String(x | 0).padStart(2, "0")).join(":"); };
const fmtDate = (iso) => { if (!iso) return ""; const d = new Date(iso); return d.toLocaleString("es-ES", { dateStyle: "medium", timeStyle: "short" }); };
const store = { get(k, d) { try { return JSON.parse(localStorage.getItem(k)) ?? d; } catch { return d; } },
                set(k, v) { try { localStorage.setItem(k, JSON.stringify(v)); } catch { /* sin almacenamiento */ } } };

const STATE_LABEL = { running: "En curso", stopping: "Deteniendo…", completed: "Completado", stopped: "Detenido · informe parcial",
                      error: "Error", lost: "Sin seguimiento", starting: "Iniciando" };
const SHORT_PHASE = ["nmap", "TLS", "crt.sh", "Análisis", "CVE por versión", "CVE: NVD/KEV/EPSS", "Informes"];

const S = { health: null, validation: null, running: null, viewing: null, logFrom: 0, poll: null, stopAt: 0, nvdTouched: false };

/* ---------- API ---------- */
async function api(path, opts = {}) {
  const res = await fetch(path, { ...opts, credentials: "same-origin",
    headers: { "X-PQCV": "1", ...(opts.body ? { "Content-Type": "application/json" } : {}), ...(opts.headers || {}) } });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) throw new Error(data.error || `Error ${res.status}`);
  return data;
}
const post = (p, body) => api(p, { method: "POST", body: JSON.stringify(body || {}) });

/* ---------- herramientas ---------- */
async function loadHealth() {
  S.health = await api("/api/health");
  const h = S.health;
  $("#tools").innerHTML = h.tools.map((t) =>
    `<li class="${t.found ? "" : "missing"} ${t.required ? "required" : ""}" title="${esc(t.found ? t.path || "" : t.hint)}">${esc(t.name)}
      <span class="v">${esc(t.found ? t.version || "instalado" : t.required ? "falta" : "no disponible")}</span></li>`).join("") +
    `<li class="cores">${h.cores} núcleos</li>`;
  const missing = h.tools.filter((t) => !t.found);
  const banner = $("#banner");
  if (missing.length) {
    const req = missing.some((t) => t.required);
    banner.hidden = false;
    banner.className = "banner" + (req ? "" : " info");
    banner.innerHTML = `<b>${req ? "Falta una herramienta obligatoria: no se puede escanear todavía." : "Algunas comprobaciones no estarán disponibles en este equipo."}</b>
      <ul>${missing.map((t) => `<li><b>${esc(t.name)}</b>: ${esc(t.hint)}</li>`).join("")}</ul>`;
  } else banner.hidden = true;
  const n = h.default_ports.split(",").length;
  $("#default-ports-count").textContent = `(${n} puertos: HTTPS, SSH, correo, LDAP, RDP, bases de datos…)`;
  $("#default-ports-count").title = h.default_ports;
  const nm = Math.min(32, Math.max(8, 8 * h.cores)), tl = Math.min(48, Math.max(3, 3 * h.cores));
  $("#auto-desc").textContent = `(con ${h.cores} núcleos: ${nm} activos con nmap y ${tl} servicios TLS a la vez)`;
  if (h.nvd_key_in_env) $("#nvd-hint").textContent = "Hay una clave en la variable NVD_API_KEY del servidor: se usará si deja este campo vacío.";
  buildPhases(h.phases);
  refreshLaunch();
}

/* ---------- editor de activos ---------- */
const ta = $("#assets"), gutter = $("#gutter");
function renderGutter() {
  const n = Math.max(1, ta.value.split("\n").length);
  const bad = new Map((S.validation?.lines || []).filter((l) => l.status !== "ok").map((l) => [l.line, l.status]));
  let html = "";
  for (let i = 1; i <= n; i++) html += `<div${bad.has(i) ? ` class="${bad.get(i) === "error" ? "err" : "dup"}"` : ""}>${i}</div>`;
  gutter.innerHTML = html;
  gutter.scrollTop = ta.scrollTop;
}
ta.addEventListener("scroll", () => { gutter.scrollTop = ta.scrollTop; });
let vTimer;
ta.addEventListener("input", () => { renderGutter(); clearTimeout(vTimer); vTimer = setTimeout(validate, 250); });

async function validate() {
  const text = ta.value;
  if (!text.trim()) { S.validation = null; renderValidation(); renderGutter(); refreshLaunch(); return; }
  try { S.validation = await post("/api/validate", { assets: text }); } catch (e) { S.validation = null; $("#validation").textContent = e.message; }
  renderValidation(); renderGutter(); refreshLaunch();
}
function renderValidation() {
  const box = $("#validation"), v = S.validation;
  if (!v) { box.innerHTML = `<span class="muted">Añada al menos un activo para poder lanzar el escaneo.</span>`; return; }
  const c = v.counts;
  const parts = [[c.dns, "nombres DNS"], [c.ip, "IP"], [c.cidr, "rangos CIDR"], [c.with_port, "con puerto"]].filter(([n]) => n);
  const issues = v.lines.filter((l) => l.status !== "ok");
  box.innerHTML = `<div class="counts"><span><b>${c.ok}</b> ${c.ok === 1 ? "activo válido" : "activos válidos"}</span>
      ${parts.map(([n, l]) => `<span class="muted">${n} ${l}</span>`).join("")}
      ${c.error ? `<span><b class="err-n">${c.error}</b> ${c.error === 1 ? "línea no válida" : "líneas no válidas"} (no se escanearán)</span>` : ""}
      ${c.duplicate ? `<span class="muted">${c.duplicate} ${c.duplicate === 1 ? "duplicado" : "duplicados"}</span>` : ""}</div>
    ${issues.length ? `<ul class="issues">${issues.slice(0, 200).map((l) =>
      `<li><span class="ln ${l.status === "duplicate" ? "dup" : ""}">línea ${l.line}</span><span class="raw">${esc(l.raw)} <span class="muted">— ${esc(l.status === "duplicate" ? "duplicado de una línea anterior" : l.error)}</span></span></li>`).join("")}</ul>` : ""}`;
}
$("#clear").addEventListener("click", () => { ta.value = ""; ta.dispatchEvent(new Event("input")); ta.focus(); });
$("#example").addEventListener("click", () => {
  const ex = "# Ejemplo: sustitúyalo por sus activos\nwww.ejemplo.es\nmail.ejemplo.es:587\nhttps://intranet.ejemplo.es:8443/\n192.0.2.10\n198.51.100.0/28\n";
  ta.value = (ta.value.trim() ? ta.value.replace(/\s*$/, "\n") : "") + ex; ta.dispatchEvent(new Event("input"));
});
function loadFile(file) {
  if (!file) return;
  if (file.size > 4 * 1024 * 1024) { alert("El fichero supera 4 MB."); return; }
  file.text().then((t) => { ta.value = t; ta.dispatchEvent(new Event("input")); });
}
$("#file").addEventListener("change", (e) => { loadFile(e.target.files[0]); e.target.value = ""; });
const editor = $("#editor");
["dragenter", "dragover"].forEach((ev) => editor.addEventListener(ev, (e) => { e.preventDefault(); editor.classList.add("drag"); }));
["dragleave", "drop"].forEach((ev) => editor.addEventListener(ev, () => editor.classList.remove("drag")));
editor.addEventListener("drop", (e) => { e.preventDefault(); loadFile(e.dataTransfer.files[0]); });

/* ---------- opciones ---------- */
const form = $("#options");
const OPT_KEY = "pqcv-options";
function readOptions() {
  const f = form.elements, o = {};
  o.ports_mode = f.ports_mode.value;
  o.top_ports = f.top_ports.value;
  o.ports = f.ports.value;
  o.testssl_mode = f.testssl_mode.value;
  o.skip_testssl = !f.use_testssl.checked;
  o.skip_sslscan = !f.use_sslscan.checked;
  o.skip_pqc_probe = !f.use_pqc_probe.checked;
  o.offline = f.offline.checked;
  o.crtsh = f.crtsh.checked;
  o.crtsh_subdomains = f.crtsh_subdomains.checked;
  o.cve = f.cve.checked;
  o.cpe_cves = f.cpe_cves.checked;
  o.crtsh_deep = f.crtsh_deep.value;
  if (!f.auto_parallel.checked) { o.workers = f.workers.value; o.tls_workers = f.tls_workers.value; }
  o.max_per_host = f.max_per_host.value;
  for (const k of ["host_timeout", "script_timeout", "tool_timeout", "testssl_path", "openssl_path", "nmap_args"]) o[k] = f[k].value;
  o.no_cache = f.no_cache.checked;
  return o;
}
function saveOptions() {
  const f = form.elements, keep = {};
  for (const el of f) {
    if (!el.name || el.name === "nvd_key") continue; // la clave nunca se guarda
    keep[el.name] = el.type === "checkbox" ? el.checked : el.type === "radio" ? (el.checked ? el.value : keep[el.name]) : el.value;
  }
  store.set(OPT_KEY, keep);
}
function restoreOptions() {
  const keep = store.get(OPT_KEY, null);
  if (!keep) return;
  for (const el of form.elements) {
    if (!el.name || !(el.name in keep)) continue;
    if (el.type === "checkbox") el.checked = !!keep[el.name];
    else if (el.type === "radio") el.checked = el.value === keep[el.name];
    else el.value = keep[el.name];
  }
}
function syncOptionStates() {
  const f = form.elements;
  const setOn = (sel, on) => $$(sel).forEach((el) => { el.classList.toggle("is-disabled", !on); $$("input,button", el).forEach((i) => (i.disabled = !on)); });
  setOn(".online-only", !f.offline.checked);
  setOn(".manual-only", !f.auto_parallel.checked);
  if (!f.offline.checked) {
    f.crtsh_subdomains.disabled = !f.crtsh.checked;
    f.cpe_cves.disabled = !f.cve.checked;
    f.nvd_key.disabled = !f.cve.checked;
  }
  f.top_ports.disabled = f.ports_mode.value !== "top";
  f.ports.disabled = f.ports_mode.value !== "custom";
}
let pTimer;
async function preview() {
  try {
    const r = await post("/api/preview", { options: readOptions(), nvd_key: !!form.elements.nvd_key.value.trim() });
    $("#command").textContent = r.command; S.optionError = null;
  } catch (e) { $("#command").textContent = ""; S.optionError = e.message; }
  refreshLaunch();
}
form.addEventListener("input", () => { syncOptionStates(); saveOptions(); clearTimeout(pTimer); pTimer = setTimeout(preview, 200); });
form.addEventListener("submit", (e) => e.preventDefault());
$("#toggle-key").addEventListener("click", (e) => {
  const k = form.elements.nvd_key, show = k.type === "password";
  k.type = show ? "text" : "password"; e.currentTarget.textContent = show ? "Ocultar" : "Mostrar"; e.currentTarget.setAttribute("aria-pressed", show);
});
$("#copy-cmd").addEventListener("click", async (e) => {
  try { await navigator.clipboard.writeText($("#command").textContent); e.currentTarget.textContent = "Copiado"; } catch { /* sin portapapeles */ }
  setTimeout(() => ($("#copy-cmd").textContent = "Copiar"), 1500);
});

/* ---------- lanzamiento ---------- */
function launchBlocker() {
  if (!S.health) return "Comprobando las herramientas instaladas…";
  if (S.health.tools.some((t) => t.required && !t.found)) return "Instale nmap para poder escanear.";
  if (S.running) return "Hay un escaneo en curso. Espere a que termine o deténgalo.";
  if (!S.validation || !S.validation.counts.ok) return "Añada al menos un activo válido.";
  if (S.optionError) return S.optionError;
  if (!$("#consent").checked) return "Confirme que tiene autorización para escanear estos activos.";
  return "";
}
function refreshLaunch() {
  const why = launchBlocker();
  $("#launch").disabled = !!why;
  const n = S.validation?.counts.ok || 0;
  $("#launch").textContent = n ? `Lanzar escaneo de ${n} ${n === 1 ? "activo" : "activos"}` : "Lanzar escaneo";
  $("#launch-why").textContent = why;
}
$("#consent").addEventListener("change", refreshLaunch);
$("#launch").addEventListener("click", async () => {
  const btn = $("#launch");
  btn.disabled = true; $("#launch-why").textContent = "Lanzando…";
  try {
    const r = await post("/api/scans", { assets: ta.value, options: readOptions(), nvd_key: form.elements.nvd_key.value });
    $("#consent").checked = false;
    S.running = r.id;
    openScan(r.id, true);
    loadHistory();
  } catch (e) { $("#launch-why").textContent = e.message; btn.disabled = false; }
});

/* ---------- seguimiento del escaneo ---------- */
function buildPhases(phases) {
  $("#track").innerHTML = phases.map((p, i) => `<div class="seg-phase" data-i="${i}" title="${esc(p.name)} (${p.weight} %)"><div class="fill"></div></div>`).join("");
  $$("#track .seg-phase").forEach((el, i) => (el.style.flexGrow = phases[i].weight)); // CSP: estilos sólo vía CSSOM
  $("#phases").innerHTML = phases.map((p, i) => `<li data-i="${i}"><span>${esc(SHORT_PHASE[i] || p.name)}</span><span class="w" data-w="${i}">${p.weight} %</span></li>`).join("");
  $$("#phases li").forEach((li, i) => (li.title = phases[i].name));
}
function paintProgress(st) {
  const phases = S.health?.phases || st.phases || [];
  const idx = st.phase_index ?? -1, done = st.done || 0, total = st.total || 0;
  const completed = st.state === "completed";
  $$("#track .seg-phase").forEach((el, i) => {
    let frac = i < idx || completed ? 1 : i === idx ? (total ? done / total : 1) : 0;
    el.querySelector(".fill").style.width = `${Math.round(frac * 100)}%`;
    el.classList.toggle("done", frac >= 1 && (i < idx || completed));
    el.classList.toggle("current", i === idx && !completed);
  });
  $$("#phases li").forEach((li, i) => {
    li.classList.toggle("done", i < idx || completed);
    li.classList.toggle("current", i === idx && !completed);
    const w = li.querySelector(".w");
    w.textContent = i === idx && !completed && total ? `${done}/${total}` : `${phases[i]?.weight ?? ""} %`;
  });
  const pct = completed ? 100 : st.percent || 0;
  $("#pct").textContent = `${pct.toFixed(pct >= 100 || pct === 0 ? 0 : 1)} %`;
  $("#track").setAttribute("aria-valuenow", String(Math.round(pct)));
  $("#phase-now").textContent = idx >= 0 && !completed ? `Fase ${idx + 1} de ${phases.length}: ${phases[idx]?.name || ""}` :
    completed ? "Escaneo terminado" : "Preparando…";
  $("#last-test").textContent = st.label && !completed ? `Última prueba terminada: ${st.label}` : "";
  $("#elapsed").textContent = fmtTime(st.elapsed || 0);
}
function paintElapsed(info) {
  // Mientras corre, el tiempo se calcula aquí: el escáner solo informa al terminar cada prueba
  const live = info.state === "running" || info.state === "stopping";
  const secs = live ? (Date.now() - Date.parse(info.meta.created)) / 1000 : info.status?.elapsed || 0;
  $("#elapsed").textContent = fmtTime(secs);
}

function classify(line) {
  if (/\b(ERROR|Traceback|Error)\b/.test(line)) return "e";
  if (/\bWARN(ING)?\b/.test(line)) return "w";
  if (/\[progreso\]/.test(line)) return "p";
  return "";
}
function appendLog(text, reset) {
  const con = $("#console");
  if (reset) con.textContent = "";
  if (!text) return;
  const onlyWarn = $("#only-warn").checked;
  const frag = document.createDocumentFragment();
  for (const line of text.split("\n")) {
    if (!line) continue;
    const c = classify(line);
    const span = document.createElement("span");
    span.textContent = line + "\n";
    if (c) span.className = c;
    span.dataset.lv = c || "i";
    if (onlyWarn && !(c === "w" || c === "e")) span.hidden = true;
    frag.appendChild(span);
  }
  con.appendChild(frag);
  while (con.childNodes.length > 4000) con.removeChild(con.firstChild);
  if ($("#follow").checked) con.scrollTop = con.scrollHeight;
}
$("#only-warn").addEventListener("change", (e) => {
  $$("#console span").forEach((s) => (s.hidden = e.target.checked && !(s.dataset.lv === "w" || s.dataset.lv === "e")));
});

function openScan(id, scroll) {
  S.viewing = id; S.logFrom = 0;
  $("#run").hidden = false;
  appendLog("", true);
  $("#results").hidden = true;
  $$("#history tr").forEach((tr) => tr.classList.toggle("sel", tr.dataset.id === id));
  clearInterval(S.poll);
  tick();
  S.poll = setInterval(tick, 1000);
  if (scroll) $("#run").scrollIntoView({ behavior: matchMedia("(prefers-reduced-motion: reduce)").matches ? "auto" : "smooth", block: "start" });
}
async function tick() {
  const id = S.viewing;
  if (!id) return;
  let info;
  try { info = await api(`/api/scans/${encodeURIComponent(id)}?log_from=${S.logFrom}`); }
  catch (e) { clearInterval(S.poll); $("#run-sub").textContent = e.message; return; }
  if (id !== S.viewing) return;
  appendLog(info.log, false);
  S.logFrom = info.log_next ?? S.logFrom;
  renderRun(info);
  const live = info.state === "running" || info.state === "stopping";
  if (!live) {
    clearInterval(S.poll);
    if (S.running === id) { S.running = null; refreshLaunch(); loadHistory(); }
  }
}
function renderRun(info) {
  const m = info.meta, st = info.status || {};
  $("#run-title").textContent = `Escaneo del ${fmtDate(m.created)}`;
  $("#run-sub").textContent = `${m.n_assets} ${m.n_assets === 1 ? "activo" : "activos"} · ${m.command}`;
  const state = $("#run-state");
  state.textContent = STATE_LABEL[info.state] || info.state;
  state.className = `state ${info.state}`;
  paintProgress(info.state === "completed" || info.state === "stopped" ? { ...st, state: "completed" } : st);
  paintElapsed(info);
  $("#run").classList.toggle("stopped", info.state === "stopped");
  if (info.state === "stopped") {
    $("#pct").textContent = "Parcial";
    $("#phase-now").textContent = "Escaneo detenido: el informe incluye lo recogido hasta ese momento";
  }

  const acts = $("#run-actions");
  const enc = encodeURIComponent(info.id);
  if (info.state === "running") {
    acts.innerHTML = `<button class="btn" id="stop">Detener y generar informe</button>
      <span class="muted">Las pruebas en curso se interrumpen y el informe se genera con lo recogido.</span>`;
    $("#stop").onclick = () => stopScan(info.id, false);
  } else if (info.state === "stopping") {
    S.stopAt ||= Date.now();
    const canForce = Date.now() - S.stopAt > 20000;
    acts.innerHTML = `<span class="muted">Deteniendo las pruebas y generando el informe…</span>` +
      (canForce ? ` <button class="btn danger" id="force">Forzar la detención (sin informe)</button>` : "");
    if (canForce) $("#force").onclick = () => stopScan(info.id, true);
  } else {
    S.stopAt = 0;
    acts.innerHTML = reportButtons(info, enc) + `<button class="btn ghost" id="new-scan">Preparar otro escaneo</button>`;
    $("#new-scan").onclick = () => { $("#compose").scrollIntoView({ block: "start" }); ta.focus(); };
  }

  const res = $("#results");
  if (info.state === "completed" || info.state === "stopped") {
    const k = st.kpis || [];
    res.hidden = false;
    res.innerHTML = `<div class="kpis">${k.map(([l, v]) => `<div class="kpi"><b>${esc(v)}</b><span>${esc(l)}</span></div>`).join("")}</div>`;
  } else if (info.state === "error" || info.state === "lost") {
    res.hidden = false;
    res.innerHTML = `<div class="errbox">${info.state === "lost"
      ? "La interfaz se reinició mientras este escaneo se ejecutaba y ya no puede seguirlo. Si generó informes, aparecen arriba."
      : `El escaneo terminó con un error${st.error ? `: <b>${esc(st.error)}</b>` : ""}. Revise el registro de abajo para ver la causa.`}</div>`;
  } else res.hidden = true;
}
function reportButtons(info, enc) {
  const html = info.files.find((f) => f.endsWith(".html")), xlsx = info.files.find((f) => f.endsWith(".xlsx"));
  return (html ? `<a class="btn primary" href="/scans/${enc}/${encodeURIComponent(html)}" target="_blank" rel="noopener">Abrir informe HTML</a>` : "") +
    (xlsx ? `<a class="btn" href="/scans/${enc}/${encodeURIComponent(xlsx)}" download>Descargar XLSX</a>` : "") +
    `<a class="btn ghost" href="/scans/${enc}/scan.log?download" download>Descargar registro</a>`;
}
async function stopScan(id, force) {
  try { await post(`/api/scans/${encodeURIComponent(id)}/stop`, { force }); S.stopAt = Date.now(); tick(); }
  catch (e) { alert(e.message); }
}

/* ---------- historial ---------- */
function kpi(list, name) { const k = (list || []).find(([l]) => l === name); return k ? k[1] : "—"; }
async function loadHistory() {
  let data;
  try { data = await api("/api/scans"); } catch (e) { $("#history").innerHTML = `<tr><td colspan="7" class="empty">${esc(e.message)}</td></tr>`; return; }
  if (data.running && !S.running) { S.running = data.running; if (!S.viewing) openScan(data.running, false); }
  refreshLaunch();
  const tb = $("#history");
  if (!data.scans.length) { tb.innerHTML = `<tr><td colspan="7" class="empty">Todavía no hay escaneos. Los informes de cada escaneo aparecerán aquí.</td></tr>`; return; }
  tb.innerHTML = data.scans.map((s) => {
    const enc = encodeURIComponent(s.id), live = s.state === "running" || s.state === "stopping";
    const html = s.files.find((f) => f.endsWith(".html")), xlsx = s.files.find((f) => f.endsWith(".xlsx"));
    return `<tr data-id="${esc(s.id)}" class="${s.id === S.viewing ? "sel" : ""}">
      <td>${esc(fmtDate(s.created))}</td><td>${esc(s.n_assets)}</td>
      <td><span class="state ${s.state}">${esc(STATE_LABEL[s.state] || s.state)}${live && s.percent != null ? ` · ${Math.round(s.percent)} %` : ""}</span></td>
      <td>${s.elapsed != null ? fmtTime(s.elapsed) : "—"}</td>
      <td>${esc(kpi(s.kpis, "Vulnerabilidades distintas"))}</td><td>${esc(kpi(s.kpis, "CVE en CISA KEV"))}</td>
      <td><div class="actions">
        <button class="btn ghost small" data-act="view">${live ? "Seguir" : "Ver detalle"}</button>
        ${html ? `<a class="btn ghost small" href="/scans/${enc}/${encodeURIComponent(html)}" target="_blank" rel="noopener">Informe HTML</a>` : ""}
        ${xlsx ? `<a class="btn ghost small" href="/scans/${enc}/${encodeURIComponent(xlsx)}" download>XLSX</a>` : ""}
        ${live ? "" : `<button class="btn ghost small danger" data-act="del">Eliminar</button>`}
      </div></td></tr>`;
  }).join("");
}
$("#history").addEventListener("click", async (e) => {
  const btn = e.target.closest("button[data-act]");
  if (!btn) return;
  const id = btn.closest("tr").dataset.id;
  if (btn.dataset.act === "view") openScan(id, true);
  if (btn.dataset.act === "del") {
    const dlg = $("#confirm");
    $("#confirm-text").textContent = `¿Eliminar el escaneo del ${btn.closest("tr").children[0].textContent} con sus informes y evidencias? No se puede deshacer.`;
    dlg.returnValue = "";
    dlg.showModal();
    dlg.addEventListener("close", async function onClose() {
      dlg.removeEventListener("close", onClose);
      if (dlg.returnValue !== "ok") return;
      try { await api(`/api/scans/${encodeURIComponent(id)}`, { method: "DELETE" }); } catch (err) { alert(err.message); }
      if (S.viewing === id) { S.viewing = null; clearInterval(S.poll); $("#run").hidden = true; }
      loadHistory();
    });
  }
});

/* ---------- arranque ---------- */
(async function init() {
  restoreOptions();
  syncOptionStates();
  renderGutter();
  renderValidation();
  try { await loadHealth(); } catch (e) {
    const b = $("#banner"); b.hidden = false; b.textContent = `No se puede contactar con el servidor local: ${e.message}`;
  }
  preview();
  await loadHistory();
  setInterval(() => { if (!S.running) return; loadHistory(); }, 5000);
})();
