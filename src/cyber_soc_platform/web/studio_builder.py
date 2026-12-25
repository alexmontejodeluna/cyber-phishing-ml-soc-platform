"""Builds self-contained offline 7-tab HTML5 SOC Workbench (docs/index.html)."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any


def build_7tab_soc_workbench(payload: dict[str, Any], out_path: Path) -> None:
    out_path.parent.mkdir(parents=True, exist_ok=True)
    data_json = json.dumps(payload, ensure_ascii=False).replace("</", "<\\/")
    html = f"""<!doctype html>
<html lang="es">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>SOC Phishing ML & NIS2 Defense Studio · UCI #327 (n=11.055)</title>
<style>
  :root {{
    --bg:#f8fafc; --card:#fff; --ink:#0f172a; --muted:#475569; --line:#cbd5e1;
    --green:#059669; --green-bg:#ecfdf5; --red:#dc2626; --red-bg:#fef2f2;
    --amber:#d97706; --amber-bg:#fffbeb; --blue:#2563eb; --blue-bg:#eff6ff;
  }}
  * {{ box-sizing:border-box; }}
  body {{ margin:0; font-family:system-ui,-apple-system,Segoe UI,Roboto,sans-serif; background:var(--bg); color:var(--ink); line-height:1.45; }}
  header {{ background:#0f172a; color:#fff; padding:22px 20px; }}
  header h1 {{ margin:0 0 6px; font-size:1.45rem; }}
  header p {{ margin:0; color:#cbd5e1; font-size:0.92rem; max-width:1100px; }}
  main {{ max-width:1240px; margin:0 auto; padding:18px 16px 42px; }}
  .tabs {{ display:flex; flex-wrap:wrap; gap:8px; margin-bottom:16px; }}
  .tab-btn {{ border:1px solid var(--line); background:#fff; color:var(--ink); padding:9px 13px; border-radius:10px; font-weight:700; font-size:0.82rem; cursor:pointer; }}
  .tab-btn.active {{ background:#0f172a; color:#fff; border-color:#0f172a; }}
  .panel {{ background:var(--card); border:1px solid var(--line); border-radius:12px; padding:16px; margin-bottom:16px; box-shadow:0 1px 2px rgba(15,23,42,.04); }}
  .hidden {{ display:none; }}
  .kpis {{ display:grid; grid-template-columns:repeat(auto-fit,minmax(175px,1fr)); gap:12px; margin-top:12px; }}
  .kpi {{ background:#f8fafc; border:1px solid var(--line); border-radius:10px; padding:12px; }}
  .kpi .lbl {{ font-size:0.72rem; color:var(--muted); text-transform:uppercase; letter-spacing:.03em; }}
  .kpi .val {{ font-size:1.30rem; font-weight:800; margin-top:2px; }}
  .kpi .sub {{ font-size:0.75rem; color:var(--muted); }}
  .badge {{ display:inline-block; padding:2px 8px; border-radius:999px; font-size:0.72rem; font-weight:700; }}
  .b-pass {{ background:var(--green-bg); color:var(--green); border:1px solid #a7f3d0; }}
  .b-block {{ background:var(--red-bg); color:var(--red); border:1px solid #fecaca; }}
  .b-rev {{ background:var(--amber-bg); color:var(--amber); border:1px solid #fde68a; }}
  button.ctrl {{ border:1px solid var(--line); background:#fff; padding:7px 12px; border-radius:8px; font-weight:600; font-size:0.82rem; cursor:pointer; }}
  button.ctrl.active {{ background:var(--blue); color:#fff; border-color:var(--blue); }}
  button.export {{ background:#0f172a; color:#fff; border:1px solid #0f172a; padding:8px 14px; border-radius:8px; font-weight:700; cursor:pointer; }}
  .table-wrap {{ overflow-x:auto; max-height:420px; overflow-y:auto; border:1px solid var(--line); border-radius:10px; margin-top:12px; }}
  table {{ width:100%; border-collapse:collapse; font-size:0.82rem; }}
  th, td {{ padding:7px 9px; border-bottom:1px solid #e2e8f0; text-align:left; white-space:nowrap; }}
  th {{ position:sticky; top:0; background:#f1f5f9; z-index:1; }}
  .grid-2 {{ display:grid; grid-template-columns:1fr 1fr; gap:14px; }}
  @media (max-width:860px) {{ .grid-2 {{ grid-template-columns:1fr; }} }}
  .bar-track {{ height:10px; background:#e2e8f0; border-radius:999px; overflow:hidden; margin:4px 0; }}
  .bar-fill {{ height:100%; border-radius:999px; }}
  .div-track {{ position:relative; height:12px; background:#f1f5f9; border-radius:6px; overflow:hidden; margin:4px 0; }}
  .div-mid {{ position:absolute; left:50%; top:0; bottom:0; width:1px; background:#64748b; }}
  .div-bar {{ position:absolute; top:1px; bottom:1px; border-radius:4px; }}
  .form-grid {{ display:grid; grid-template-columns:repeat(auto-fit,minmax(195px,1fr)); gap:10px; }}
  .field label {{ display:block; font-size:0.76rem; font-weight:700; color:var(--muted); margin-bottom:3px; }}
  .field select {{ width:100%; padding:6px 8px; border:1px solid var(--line); border-radius:7px; font-size:0.84rem; }}
  footer {{ text-align:center; font-size:0.8rem; color:var(--muted); margin-top:24px; }}
</style>
</head>
<body>
<header>
  <h1>SOC Phishing ML & NIS2 / ISO 27001 Defense Studio · 11.055 Sitios Reales</h1>
  <p>Banco de trabajo interactivo offline sobre <strong>UCI #327 (CC BY 4.0, 0 filas sintéticas)</strong>: almacén Medallion SQLite (8 aserciones), cascada por coste/latencia Tier-1/2/3, Mondrian Conformal 95 % HITL, pruebas de evasión HTTPS/Zero-Day, 5-fold CV y simulador en vivo con atribución exacta log-odds.</p>
</header>
<main>
  <div class="tabs">
    <button class="tab-btn active" data-tab="bench">1. Niveles y 5-Fold CV</button>
    <button class="tab-btn" data-tab="hitl">2. Cola Mondrian HITL</button>
    <button class="tab-btn" data-tab="cost">3. Coste SOC y Cascada</button>
    <button class="tab-btn" data-tab="evasion">4. Evasión HTTPS y Shift</button>
    <button class="tab-btn" data-tab="calc">5. Simulador URL + Dossier</button>
    <button class="tab-btn" data-tab="explain">6. Telemetría y MITRE</button>
    <button class="tab-btn" data-tab="harden">7. Hardening y SLA</button>
  </div>

  <section id="tab-bench">
    <div class="panel">
      <h3 style="margin-top:0;">Holdout real (n = {payload['metrics']['n_test']}) y estabilidad 5-fold CV (n = {payload['metrics']['n_total']})</h3>
      <div class="kpis" id="benchKpis"></div>
      <div class="table-wrap">
        <table>
          <thead><tr><th>Modelo</th><th>Nivel</th><th>Latencia</th><th>ROC-AUC (IC 95 %)</th><th>PR-AUC (IC 95 %)</th><th>Brier</th><th>ECE</th></tr></thead>
          <tbody id="benchBody"></tbody>
        </table>
      </div>
      <h4 style="margin-top:16px;">Validación cruzada estratificada 5-fold (calibración Platt interna sin fuga)</h4>
      <div class="table-wrap">
        <table>
          <thead><tr><th>Modelo</th><th>ROC-AUC (5-fold)</th><th>PR-AUC (5-fold)</th><th>Brier medio</th><th>ECE medio</th></tr></thead>
          <tbody id="cvBody"></tbody>
        </table>
      </div>
    </div>
  </section>

  <section id="tab-hitl" class="hidden">
    <div class="panel">
      <div style="display:flex;flex-wrap:wrap;gap:10px;justify-content:space-between;align-items:center;">
        <div id="setBtns">
          <button class="ctrl active" data-sf="ALL">Todos (muestra 150)</button>
          <button class="ctrl" data-sf="SINGLE_PHISHING">Phishing {{1}}</button>
          <button class="ctrl" data-sf="UNCERTAIN_HITL">Cola HITL {{0,1}}</button>
          <button class="ctrl" data-sf="SINGLE_LEGIT">Legítimo {{0}}</button>
        </div>
        <button class="export" id="exportHitlBtn">Exportar CSV SOC</button>
      </div>
      <div class="kpis" id="confKpis"></div>
      <div class="table-wrap">
        <table>
          <thead><tr><th>ID</th><th>SSL</th><th>Prob. GBT+Platt</th><th>Conjunto Mondrian</th><th>Real</th><th>Acción Analista</th></tr></thead>
          <tbody id="hitlBody"></tbody>
        </table>
      </div>
    </div>
  </section>

  <section id="tab-cost" class="hidden">
    <div class="panel">
      <h3 style="margin-top:0;">Economía asimétrica SOC (€4.500 brecha FN · €25 bloqueo FP · €12 revisión HITL)</h3>
      <div class="kpis" id="costKpis"></div>
      <div class="table-wrap">
        <table>
          <thead><tr><th>Política</th><th>Recall</th><th>FPR</th><th>Brechas FN</th><th>Bloqueos FP</th><th>HITL</th><th>Coste Total</th><th>Latencia media</th></tr></thead>
          <tbody id="costBody"></tbody>
        </table>
      </div>
    </div>
  </section>

  <section id="tab-evasion" class="hidden">
    <div class="panel">
      <h3 style="margin-top:0;">Estrés adversarial (HTTPS válido, punto ciego Zero-Day) y cambio de régimen SSL</h3>
      <div class="table-wrap">
        <table>
          <thead><tr><th>Escenario</th><th>Modelo</th><th>ROC-AUC</th><th>Recall</th><th>Brechas FN</th><th>Coste FN (€)</th></tr></thead>
          <tbody id="evasionBody"></tbody>
        </table>
      </div>
      <div class="panel" style="background:#f8fafc;margin-top:14px;margin-bottom:0;" id="shiftBox"></div>
    </div>
  </section>

  <section id="tab-calc" class="hidden">
    <div class="panel">
      <div style="display:flex;flex-wrap:wrap;justify-content:space-between;align-items:center;gap:10px;margin-bottom:12px;">
        <h3 style="margin:0;">Simulador interactivo en vivo (pesos reales Tier-3 IRLS + Platt + Mondrian 95 %)</h3>
        <div style="display:flex;gap:8px;flex-wrap:wrap;">
          <button class="ctrl" id="toggleHttpsBtn">Simular evasión HTTPS válido</button>
          <button class="export" id="dossierBtn">Descargar Dossier NIS2 (.md)</button>
        </div>
      </div>
      <div class="form-grid" id="calcForm"></div>
      <div class="kpis" id="calcOut" style="margin-top:14px;"></div>
      <div class="panel" style="margin-top:14px;background:#f8fafc;">
        <h4 style="margin-top:0;">Atribución exacta log-odds (top 8 señales activas)</h4>
        <div id="calcAttr"></div>
      </div>
    </div>
  </section>

  <section id="tab-explain" class="hidden">
    <div class="panel">
      <h3 style="margin-top:0;">Top-10 importancia por permutación (holdout real n = {payload['metrics']['n_test']}) y caso MITRE ATT&CK</h3>
      <div class="grid-2">
        <div class="panel" style="margin:0;background:#f8fafc;">
          <h4 style="margin-top:0;">Importancia por familia de telemetría (caída PR-AUC)</h4>
          <div id="permBars"></div>
        </div>
        <div class="panel" style="margin:0;background:#f8fafc;">
          <h4 style="margin-top:0;" id="exTitle">Ejemplo real analista SOC</h4>
          <div id="exWaterfall"></div>
        </div>
      </div>
    </div>
  </section>

  <section id="tab-harden" class="hidden">
    <div class="panel">
      <h3 style="margin-top:0;">Hardening adversarial, SLA de 3 zonas y auditoría operativa en 4 ejes reales (v2.0)</h3>
      <div class="kpis" id="hardenKpis"></div>
      <div class="table-wrap">
        <table>
          <thead><tr><th>Escenario</th><th>Modelo</th><th>ROC-AUC</th><th>Recall</th><th>FPR</th><th>Brechas FN</th><th>Coste total</th></tr></thead>
          <tbody id="hardenBody"></tbody>
        </table>
      </div>
      <h4 style="margin-top:16px;">Auditoría operativa por subgrupos reales (brechas ΔFPR y ΔFNR en pp)</h4>
      <div class="table-wrap">
        <table>
          <thead><tr><th>Eje</th><th>ΔFPR Estándar</th><th>ΔFPR Hardened</th><th>ΔFNR Estándar</th><th>ΔFNR Hardened</th></tr></thead>
          <tbody id="sliceBody"></tbody>
        </table>
      </div>
    </div>
  </section>

  <footer>
    Datos reales: UCI ML Repository #327 (Mohammad et al., 2012/2015, CC BY 4.0, n = 11.055, 0 filas sintéticas) · Código MIT © 2026 Alejandro Montejo de Luna ·
    <a href="https://github.com/alexmontejodeluna/cyber-phishing-ml-soc-platform">Código, FastAPI, Docker y guía 16 h en GitHub</a>
  </footer>
</main>
<script id="payload" type="application/json">{data_json}</script>
<script>
(() => {{
  const DATA = JSON.parse(document.getElementById("payload").textContent);
  const M = DATA.metrics;
  const LP = DATA.live_model;
  let sf = "ALL";
  const overrides = {{}};

  document.querySelectorAll(".tab-btn").forEach(btn => btn.addEventListener("click", () => {{
    document.querySelectorAll(".tab-btn").forEach(b => b.classList.remove("active"));
    btn.classList.add("active");
    ["bench","hitl","cost","evasion","calc","explain","harden"].forEach(t => document.getElementById("tab-" + t).classList.toggle("hidden", t !== btn.dataset.tab));
  }}));

  // Tab 1
  const gbt = M.models.find(m => m.model === "tier3_gbt_platt");
  const t1 = M.models.find(m => m.model === "tier1_url_irls");
  document.getElementById("benchKpis").innerHTML = `
    <div class="kpi"><div class="lbl">Sitios reales</div><div class="val">${{M.n_total.toLocaleString("es-ES")}}</div><div class="sub">UCI #327 (0 sintéticos)</div></div>
    <div class="kpi"><div class="lbl">Tier-3 GBT + Platt</div><div class="val" style="color:#059669">${{gbt.roc_auc.toFixed(4)}}</div><div class="sub">PR ${{gbt.pr_auc.toFixed(4)}} · ECE ${{gbt.ece.toFixed(4)}}</div></div>
    <div class="kpi"><div class="lbl">Tier-1 URL (0,2 ms)</div><div class="val" style="color:#2563eb">${{t1.roc_auc.toFixed(4)}}</div><div class="sub">Sin red ni DOM</div></div>
    <div class="kpi"><div class="lbl">Ledger SHA-256</div><div class="val">${{M.sqlite_ledger_rows}}</div><div class="sub">valid = ${{M.sqlite_ledger_valid}}</div></div>
  `;
  document.getElementById("benchBody").innerHTML = M.models.map(m => `
    <tr><td><strong>${{m.label_es}}</strong></td><td><code>${{m.tier}}</code></td><td>${{m.latency_ms}} ms</td>
    <td><strong>${{m.roc_auc.toFixed(4)}}</strong> [${{m.roc_ci_low.toFixed(3)}}, ${{m.roc_ci_high.toFixed(3)}}]</td>
    <td><strong>${{m.pr_auc.toFixed(4)}}</strong> [${{m.pr_ci_low.toFixed(3)}}, ${{m.pr_ci_high.toFixed(3)}}]</td>
    <td>${{m.brier.toFixed(4)}}</td><td>${{m.ece.toFixed(4)}}</td></tr>
  `).join("");
  document.getElementById("cvBody").innerHTML = M.cv_5fold.map(c => `
    <tr><td><strong>${{c.label_es}}</strong></td><td><strong>${{c.roc_mean.toFixed(4)}}</strong> ± ${{c.roc_std.toFixed(4)}}</td>
    <td><strong>${{c.pr_mean.toFixed(4)}}</strong> ± ${{c.pr_std.toFixed(4)}}</td>
    <td>${{c.brier_mean.toFixed(4)}} ± ${{c.brier_std.toFixed(4)}}</td><td>${{c.ece_mean.toFixed(4)}} ± ${{c.ece_std.toFixed(4)}}</td></tr>
  `).join("");

  // Tab 2: HITL
  const marg = M.conformal.marginal, mond = M.conformal.mondrian;
  document.getElementById("confKpis").innerHTML = `
    <div class="kpi"><div class="lbl">Marginal (y=1 phishing)</div><div class="val" style="color:#dc2626">${{(marg.phishing_coverage_y1*100).toFixed(1)}}%</div><div class="sub">Global ${{(marg.overall_coverage*100).toFixed(1)}}%</div></div>
    <div class="kpi"><div class="lbl">Mondrian (y=1 phishing)</div><div class="val" style="color:#059669">${{(mond.phishing_coverage_y1*100).toFixed(1)}}%</div><div class="sub">Legítimo ${{(mond.legit_coverage_y0*100).toFixed(1)}}%</div></div>
    <div class="kpi"><div class="lbl">Cola HITL {{0,1}}</div><div class="val">${{mond.uncertain_hitl_count}}</div><div class="sub">${{(mond.hitl_abstention_rate*100).toFixed(1)}}% holdout</div></div>
    <div class="kpi"><div class="lbl">Prec. bloqueo auto</div><div class="val">${{(mond.single_phishing_precision*100).toFixed(1)}}%</div><div class="sub">0 conjuntos vacíos</div></div>
  `;
  function renderHitl() {{
    const rows = DATA.holdout_sample.filter(r => sf === "ALL" || r.mondrian_set === sf);
    document.getElementById("hitlBody").innerHTML = rows.map(r => {{
      const dec = overrides[r.site_id] || (r.mondrian_set === "SINGLE_LEGIT" ? "permitir" : "bloquear_revisar");
      const badge = r.mondrian_set === "SINGLE_PHISHING" ? '<span class="badge b-block">Phishing {{1}}</span>'
        : r.mondrian_set === "UNCERTAIN_HITL" ? '<span class="badge b-rev">HITL {{0,1}}</span>'
        : '<span class="badge b-pass">Legítimo {{0}}</span>';
      return `<tr><td><strong>SITE-${{r.site_id}}</strong></td><td>${{r.ssl_final_state}}</td>
        <td><strong>${{(r.prob_phishing*100).toFixed(1)}}%</strong></td><td>${{badge}}</td>
        <td>${{r.y_phishing === 1 ? 'Phishing' : 'Legítimo'}}</td>
        <td><select data-sid="${{r.site_id}}"><option value="bloquear_revisar" ${{dec==='bloquear_revisar'?'selected':''}}>Bloquear/Revisar</option><option value="permitir" ${{dec==='permitir'?'selected':''}}>Permitir</option></select></td></tr>`;
    }}).join("");
    document.querySelectorAll("#hitlBody select").forEach(sel => sel.addEventListener("change", () => {{ overrides[sel.dataset.sid] = sel.value; }}));
  }}
  document.querySelectorAll("[data-sf]").forEach(btn => btn.addEventListener("click", () => {{
    sf = btn.dataset.sf;
    document.querySelectorAll("[data-sf]").forEach(b => b.classList.remove("active"));
    btn.classList.add("active");
    renderHitl();
  }}));
  document.getElementById("exportHitlBtn").addEventListener("click", () => {{
    const lines = ["site_id,ssl_final_state,prob_phishing,mondrian_set,analyst_action"];
    DATA.holdout_sample.forEach(r => {{
      const dec = overrides[r.site_id] || (r.mondrian_set === "SINGLE_LEGIT" ? "permitir" : "bloquear_revisar");
      lines.push(`SITE-${{r.site_id}},${{r.ssl_final_state}},${{r.prob_phishing}},${{r.mondrian_set}},${{dec}}`);
    }});
    const blob = new Blob([lines.join("\\n")], {{ type:"text/csv;charset=utf-8;" }});
    const a = document.createElement("a"); a.href = URL.createObjectURL(blob); a.download = "cola_soc_mondrian_uci327.csv"; a.click();
  }});

  // Tab 3: Cost
  const rt = M.soc_cost.routing;
  const casc = M.soc_cost.policies.find(p => p.policy === "tiered_cascade_cost");
  document.getElementById("costKpis").innerHTML = `
    <div class="kpi"><div class="lbl">Umbral óptimo t*</div><div class="val">${{M.soc_cost.cost_optimal_threshold.toFixed(3)}}</div><div class="sub">Calibrado en val</div></div>
    <div class="kpi"><div class="lbl">Resuelto Tier-1 (0,2 ms)</div><div class="val" style="color:#059669">${{rt.resolved_tier1_pct}}%</div><div class="sub">Solo análisis URL</div></div>
    <div class="kpi"><div class="lbl">Resuelto Tier-2 (45 ms)</div><div class="val" style="color:#2563eb">${{rt.resolved_tier2_pct}}%</div><div class="sub">URL + HTML/DOM</div></div>
    <div class="kpi"><div class="lbl">Latencia media cascada</div><div class="val">${{casc.mean_latency_ms.toFixed(1)}} ms</div><div class="sub">vs 180,0 ms fijo</div></div>
  `;
  document.getElementById("costBody").innerHTML = M.soc_cost.policies.map(p => `
    <tr><td><strong>${{p.label_es}}</strong></td><td>${{(p.recall*100).toFixed(1)}}%</td><td>${{(p.fpr*100).toFixed(1)}}%</td>
    <td>${{p.fn_missed_breaches}}</td><td>${{p.fp_false_blocks}}</td><td>${{p.hitl_reviews}}</td>
    <td><strong>€${{Math.round(p.total_cost_eur).toLocaleString("es-ES")}}</strong></td><td>${{p.mean_latency_ms.toFixed(1)}} ms</td></tr>
  `).join("");

  // Tab 4: Evasion & Shift
  document.getElementById("evasionBody").innerHTML = M.evasion_benchmarks.map(r => `
    <tr><td>${{r.label_es}}</td><td><strong>${{r.model}}</strong></td><td>${{r.roc_auc.toFixed(3)}}</td>
    <td><strong>${{(r.recall*100).toFixed(1)}}%</strong></td><td>${{r.missed_breaches}}</td>
    <td>€${{Math.round(r.breach_cost_eur).toLocaleString("es-ES")}}</td></tr>
  `).join("");
  const sh = M.ssl_regime_shift;
  document.getElementById("shiftBox").innerHTML = `<strong>Cambio de régimen SSL (sin HTTPS válido → HTTPS válido):</strong> Train n=${{sh.n_train}} (phishing ${{(sh.train_phishing_rate*100).toFixed(1)}}%) → Eval n=${{sh.n_eval_holdout}} (phishing ${{(sh.target_phishing_rate*100).toFixed(1)}}%) · ROC congelado <strong>${{sh.frozen_roc_auc.toFixed(3)}}</strong> · ECE congelado <strong>${{sh.frozen_ece.toFixed(4)}}</strong> → Platt <strong>${{sh.platt_ece.toFixed(4)}}</strong> (Δ <strong>${{(-sh.ece_reduction_pct).toFixed(1)}}%</strong>).`;

  // Tab 5: Live URL simulator
  const CONTROLS = [
    ["SSLfinal_State", "Certificado SSL", -1],
    ["URL_of_Anchor", "Anclas externas", -1],
    ["web_traffic", "Tráfico web", -1],
    ["Prefix_Suffix", "Guion '-' dominio", -1],
    ["having_Sub_Domain", "Subdominios", 0],
    ["SFH", "Form handler (SFH)", -1],
    ["Request_URL", "Recursos externos", -1],
    ["Links_in_tags", "Links meta/script", -1],
    ["Domain_registeration_length", "Registro dominio", -1],
    ["age_of_domain", "Antigüedad dominio", -1],
    ["HTTPS_token", "Token 'https'", 1],
    ["URL_Length", "Longitud URL", -1],
  ];
  const state = {{
    having_IP_Address:1, URL_Length:-1, Shortining_Service:1, having_At_Symbol:1, double_slash_redirecting:1,
    Prefix_Suffix:-1, having_Sub_Domain:0, SSLfinal_State:-1, Domain_registeration_length:-1, Favicon:1,
    port:1, HTTPS_token:1, Request_URL:-1, URL_of_Anchor:-1, Links_in_tags:-1, SFH:-1, Submitting_to_email:1,
    Abnormal_URL:1, Redirect:0, on_mouseover:1, RightClick:1, popUpWidnow:1, Iframe:1, age_of_domain:-1,
    DNSRecord:1, web_traffic:-1, Page_Rank:-1, Google_Index:1, Links_pointing_to_page:0, Statistical_report:1
  }};
  document.getElementById("calcForm").innerHTML = CONTROLS.map(([k, lbl, def]) => `
    <div class="field"><label>${{lbl}}</label><select data-f="${{k}}">
      <option value="-1" ${{def===-1?'selected':''}}>-1 (Phishing)</option>
      <option value="0" ${{def===0?'selected':''}}>0 (Sospechoso)</option>
      <option value="1" ${{def===1?'selected':''}}>+1 (Legítimo)</option>
    </select></div>
  `).join("");
  function sig(z) {{ return 1 / (1 + Math.exp(-Math.max(-35, Math.min(35, z)))); }}
  function logit(p) {{ const c = Math.max(1e-6, Math.min(1 - 1e-6, p)); return Math.log(c / (1 - c)); }}
  function renderDivBars(id, items) {{
    const span = Math.max(0.25, ...items.map(i => Math.abs(i.val)));
    document.getElementById(id).innerHTML = items.map(i => {{
      const w = Math.min(48, (Math.abs(i.val) / span) * 48);
      const st = i.val >= 0 ? `left:50%;width:${{w.toFixed(1)}}%;background:#dc2626;` : `left:${{(50-w).toFixed(1)}}%;width:${{w.toFixed(1)}}%;background:#059669;`;
      const col = i.val >= 0 ? "#991b1b" : "#065f46";
      return `<div style="margin-bottom:6px;font-size:0.79rem;">
        <div style="display:flex;justify-content:space-between;"><span>${{i.label}}</span><strong style="color:${{col}}">${{i.val >= 0 ? '+' : ''}}${{i.val.toFixed(2)}}</strong></div>
        <div class="div-track"><div class="div-mid"></div><div class="div-bar" style="${{st}}"></div></div></div>`;
    }}).join("");
  }}
  function runCalc() {{
    let z = LP.irls.intercept;
    const contribs = [];
    LP.irls.features.forEach((f, idx) => {{
      const c = LP.irls.weights[idx] * ((state[f] - LP.irls.mean[idx]) / LP.irls.std[idx]);
      z += c;
      contribs.push({{ label: f, val: c }});
    }});
    const pCal = sig(LP.platt.slope * logit(sig(z)) + LP.platt.bias);
    const in0 = pCal <= LP.mondrian.q0, in1 = (1 - pCal) <= LP.mondrian.q1;
    let cset = "UNCERTAIN_HITL {{0,1}}", act = "Escalar analista SOC", col = "#d97706";
    if (in1 && !in0) {{ cset = "SINGLE_PHISHING {{1}}"; act = "Bloqueo automático"; col = "#dc2626"; }}
    else if (in0 && !in1) {{ cset = "SINGLE_LEGIT {{0}}"; act = "Permitir + monitor"; col = "#059669"; }}
    document.getElementById("calcOut").innerHTML = `
      <div class="kpi"><div class="lbl">Prob. phishing (IRLS+Platt)</div><div class="val" style="color:${{col}}">${{(pCal*100).toFixed(1)}}%</div><div class="sub">Modelo real 30 variables</div></div>
      <div class="kpi"><div class="lbl">Conjunto Mondrian 95 %</div><div class="val" style="font-size:1.05rem;">${{cset}}</div><div class="sub">q₀=${{LP.mondrian.q0.toFixed(3)}} · q₁=${{LP.mondrian.q1.toFixed(3)}}</div></div>
      <div class="kpi"><div class="lbl">Acción SOC</div><div class="val" style="font-size:1.05rem;color:${{col}}">${{act}}</div><div class="sub">ISO 27001 A.8.23</div></div>
    `;
    renderDivBars("calcAttr", contribs.sort((a,b) => Math.abs(b.val)-Math.abs(a.val)).slice(0, 8));
  }}
  document.querySelectorAll("#calcForm select").forEach(sel => sel.addEventListener("change", () => {{
    state[sel.dataset.f] = Number(sel.value);
    runCalc();
  }}));
  document.getElementById("toggleHttpsBtn").addEventListener("click", () => {{
    state.SSLfinal_State = 1; state.HTTPS_token = 1; state.URL_Length = 1;
    ["SSLfinal_State","HTTPS_token","URL_Length"].forEach(k => {{
      const el = document.querySelector(`[data-f="${{k}}"]`); if (el) el.value = "1";
    }});
    runCalc();
  }});
  document.getElementById("dossierBtn").addEventListener("click", () => {{
    const blob = new Blob([DATA.dossier_md], {{ type:"text/markdown;charset=utf-8;" }});
    const a = document.createElement("a"); a.href = URL.createObjectURL(blob); a.download = "soc_ai_governance_dossier.md"; a.click();
  }});

  // Tab 6: Permutation Importance & Real Example
  const famCol = {{ "URL/Lexical":"#2563eb", "HTML/DOM":"#059669", "SSL/TLS":"#dc2626", "DNS/Reputation":"#d97706" }};
  const pTop = M.permutation_importance.slice(0, 10);
  const maxP = Math.max(0.01, ...pTop.map(d => d.pr_drop_mean));
  document.getElementById("permBars").innerHTML = pTop.map(d => `
    <div style="margin-bottom:6px;font-size:0.79rem;">
      <div style="display:flex;justify-content:space-between;"><span>${{d.label_es}} (<code>${{d.family}}</code>)</span><strong>+${{d.pr_drop_mean.toFixed(3)}}</strong></div>
      <div class="bar-track"><div class="bar-fill" style="width:${{Math.min(100, Math.max(0, (d.pr_drop_mean/maxP)*100)).toFixed(1)}}%;background:${{famCol[d.family]||'#64748b'}};"></div></div>
    </div>
  `).join("");
  const ex = M.example_site_explanation;
  document.getElementById("exTitle").textContent = `Ejemplo real: SITE-${{ex.site_id}} (${{(ex.explanation.prob_phishing_calibrated*100).toFixed(1)}}%, ${{ex.explanation.mondrian_prediction_set}})`;
  renderDivBars("exWaterfall", ex.explanation.contributions.slice().sort((a,b)=>Math.abs(b.contribution)-Math.abs(a.contribution)).slice(0, 8).map(c => ({{ label: `${{c.label_es}} [${{c.mitre_attack}}]`, val: c.contribution }})));

  // Tab 7: Hardening, 3-Zone SLA & 4-Slice Audit
  const HB = M.hardening_benchmark;
  if (HB) {{
    const zs = HB.sla_3zone_standard, zh = HB.sla_3zone_hardened, zdu = HB.zeroday_unconstrained_baseline;
    document.getElementById("hardenKpis").innerHTML = `
      <div class="kpi"><div class="lbl">Zero-Day sin SLA (t*=0,02)</div><div class="val" style="color:#dc2626">${{(zdu.fpr*100).toFixed(1)}}%</div><div class="sub">FPR masivo (€${{Math.round(zdu.total_cost_eur).toLocaleString("es-ES")}})</div></div>
      <div class="kpi"><div class="lbl">Umbrales SLA 5 %</div><div class="val" style="font-size:1.1rem;">${{HB.t_std_sla5.toFixed(3)}} / ${{HB.t_hard_sla5.toFixed(3)}}</div><div class="sub">Estándar / Hardened</div></div>
      <div class="kpi"><div class="lbl">3-Zonas Estándar</div><div class="val" style="color:#2563eb">${{(zs.effective_recall*100).toFixed(1)}}%</div><div class="sub">FPR auto ${{(zs.auto_fpr*100).toFixed(1)}}% · HITL ${{(zs.hitl_rate*100).toFixed(1)}}%</div></div>
      <div class="kpi"><div class="lbl">3-Zonas Hardened</div><div class="val" style="color:#059669">${{(zh.effective_recall*100).toFixed(1)}}%</div><div class="sub">FPR auto ${{(zh.auto_fpr*100).toFixed(1)}}% · HITL ${{(zh.hitl_rate*100).toFixed(1)}}%</div></div>
    `;
    document.getElementById("hardenBody").innerHTML = HB.rows.concat([zdu]).map(r => `
      <tr><td>${{r.label_es}}</td><td><strong>${{r.model_label}}</strong></td><td>${{r.roc_auc.toFixed(4)}}</td>
      <td>${{(r.recall*100).toFixed(1)}}%</td><td><strong>${{(r.fpr*100).toFixed(1)}}%</strong></td>
      <td>${{r.fn_missed_breaches}}</td><td>€${{Math.round(r.total_cost_eur).toLocaleString("es-ES")}}</td></tr>
    `).join("");
    document.getElementById("sliceBody").innerHTML = (M.slice_audit_4axis || []).map(s => `
      <tr><td><strong>${{s.label_es}}</strong></td>
      <td>${{(s.std_max_fpr_gap*100).toFixed(1)}} pp</td><td><strong>${{(s.hard_max_fpr_gap*100).toFixed(1)}} pp</strong></td>
      <td>${{(s.std_max_fnr_gap*100).toFixed(1)}} pp</td><td><strong>${{(s.hard_max_fnr_gap*100).toFixed(1)}} pp</strong></td></tr>
    `).join("");
  }}

  renderHitl();
  runCalc();
}})();
</script>
</body>
</html>
"""
    out_path.write_text(html, encoding="utf-8")


build_6tab_soc_workbench = build_7tab_soc_workbench
