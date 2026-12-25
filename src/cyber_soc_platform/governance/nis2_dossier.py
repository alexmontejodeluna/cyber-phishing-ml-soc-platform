"""Automated NIS2 / ISO 27001 A.8.23 / EU AI Act SOC Governance Dossier generator."""

from __future__ import annotations

from pathlib import Path
from typing import Any


def generate_soc_governance_dossier(metrics: dict[str, Any], ledger_status: dict[str, Any], out_path: Path) -> str:
    out_path.parent.mkdir(parents=True, exist_ok=True)
    head = str(ledger_status.get("head_hash", ""))[:24]
    marg = metrics["conformal"]["marginal"]
    mond = metrics["conformal"]["mondrian"]
    ssl_shift = metrics["ssl_regime_shift"]
    rt = metrics["soc_cost"]["routing"]

    lines = [
        "# Dossier Técnico de Defensa Phishing SOC · NIS2 · ISO/IEC 27001 A.8.23",
        "",
        "**Sistema:** Cyber Phishing ML & SOC Defense Platform (`cyber-phishing-ml-soc-platform`)  ",
        "**Marcos de referencia:** Directiva NIS2 (gestión de riesgos y notificación de incidentes), ISO/IEC 27001:2022 `A.8.23` (filtrado web) y buenas prácticas de supervisión humana (HITL)  ",
        "**Autor / Firma técnica:** Alejandro Montejo de Luna  ",
        f"**Dataset real:** UCI ML Repository #327 (`{metrics['n_total']}` sitios web reales, CC BY 4.0, **0 filas sintéticas**) · SHA-256 `{metrics['dataset_sha256'][:20]}...`",
        "",
        "> **Aviso metodológico:** Datos reales históricos (Mohammad et al., 2012/2015) combinados con costes SOC ilustrativos (`€4,500` brecha FN / `€25` falso bloqueo FP / `€12` revisión HITL). No sustituye auditoría de seguridad ni asesoramiento legal.",
        "",
        "---",
        "",
        "## 1. Integridad Medallion SQLite (8 aserciones SQL)",
        "",
        f"- **Split estratificado estricto (`seed={metrics['seed']}`):** `{metrics['n_train']}` train · `{metrics['n_cal']}` calibración · `{metrics['n_test']}` test holdout.",
        "- **Separación por coste de telemetría:** `v_gold_tier1_url_only` (11 cols, `0.2 ms`), `v_gold_tier2_url_html` (22 cols, `45 ms`), `v_gold_tier3_full_soc` (30 cols, `180 ms`).",
        "",
        "| Aserción SQL | Estado | Valor observado |",
        "| --- | --- | --- |",
    ]
    for a in metrics["sql_assertions"]:
        lines.append(f"| `{a['assertion']}` | `{'PASS' if a['passed'] else 'FAIL'}` | `{a['observed']}` |")

    lines.extend([
        "",
        "## 2. Validación cruzada estratificada 5-fold (`n = 11,055`)",
        "",
        "| Modelo | ROC-AUC (media ± DE) | PR-AUC (media ± DE) | Brier | ECE |",
        "| --- | ---: | ---: | ---: | ---: |",
    ])
    for cv in metrics["cv_5fold"]:
        lines.append(
            f"| {cv['label_es']} | `{cv['roc_mean']:.4f} ± {cv['roc_std']:.4f}` | `{cv['pr_mean']:.4f} ± {cv['pr_std']:.4f}` | `{cv['brier_mean']:.4f}` | `{cv['ece_mean']:.4f}` |"
        )

    lines.extend([
        "",
        "## 3. Economía asimétrica SOC y cascada por latencia",
        "",
        f"- **Umbral óptimo por coste en calibración:** `t* = {metrics['soc_cost']['cost_optimal_threshold']:.4f}`",
        f"- **Enrutamiento en cascada:** `{rt['resolved_tier1_pct']}%` resuelto en Tier-1 (`0.2 ms`), `{rt['resolved_tier2_pct']}%` en Tier-2 (`45 ms`), `{rt['escalated_tier3_pct']}%` escalado a Tier-3 (`180 ms`).",
        "",
        "| Política | Recall | FPR | Brechas FN | Bloqueos FP | HITL | Coste total (€) | Latencia media |",
        "| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |",
    ])
    for p in metrics["soc_cost"]["policies"]:
        lines.append(
            f"| {p['label_es']} | `{p['recall']*100:.1f}%` | `{p['fpr']*100:.1f}%` | `{p['fn_missed_breaches']}` | `{p['fp_false_blocks']}` | `{p['hitl_reviews']}` | `€{p['total_cost_eur']:,.0f}` | `{p['mean_latency_ms']:.1f} ms` |"
        )

    lines.extend([
        "",
        "## 4. Supervisión humana conformal Mondrian (`α = 0.05`, objetivo 95 %)",
        "",
        "| Método | Cobertura global | Cobertura phishing (`y=1`) | Cobertura legítimo (`y=0`) | Cola HITL `{0,1}` | Vacíos |",
        "| --- | ---: | ---: | ---: | ---: | ---: |",
        f"| Marginal | `{marg['overall_coverage']*100:.1f}%` | `{marg['phishing_coverage_y1']*100:.1f}%` | `{marg['legit_coverage_y0']*100:.1f}%` | `{marg['hitl_abstention_rate']*100:.1f}%` (`{marg['uncertain_hitl_count']}`) | `{marg['empty_count']}` |",
        f"| **Mondrian (por clase)** | **`{mond['overall_coverage']*100:.1f}%`** | **`{mond['phishing_coverage_y1']*100:.1f}%`** | **`{mond['legit_coverage_y0']*100:.1f}%`** | **`{mond['hitl_abstention_rate']*100:.1f}%`** (`{mond['uncertain_hitl_count']}`) | **`{mond['empty_count']}`** |",
        "",
        "## 5. Pruebas adversariales y cambio de régimen SSL",
        "",
        "| Escenario | Modelo | ROC-AUC | Recall | Brechas FN | Coste FN (€) |",
        "| --- | --- | ---: | ---: | ---: | ---: |",
    ])
    for r in metrics["evasion_benchmarks"]:
        lines.append(
            f"| {r['label_es']} | {r['model']} | `{r['roc_auc']:.3f}` | `{r['recall']*100:.1f}%` | `{r['missed_breaches']}` | `€{r['breach_cost_eur']:,.0f}` |"
        )

    lines.extend([
        "",
        f"- **Cambio de régimen SSL (`n_train={ssl_shift['n_train']} → n_eval={ssl_shift['n_eval_holdout']}`, phishing `{ssl_shift['train_phishing_rate']*100:.1f}% → {ssl_shift['target_phishing_rate']*100:.1f}%`):** ROC congelado `{ssl_shift['frozen_roc_auc']:.3f}`, **ECE `{ssl_shift['frozen_ece']:.4f} → {ssl_shift['platt_ece']:.4f}` (`{ssl_shift['ece_reduction_pct']:+.1f}%`)**.",
        "",
        "## 6. Trazabilidad criptográfica y limitaciones",
        "",
        f"- **Ledger SQLite SHA-256:** `valid = {ledger_status.get('valid')}` · `{ledger_status.get('rows_checked')}` eventos encadenados · `head_hash = {head}...`",
        "- **Limitaciones honestas:** UCI #327 contiene características discretizadas `{-1, 0, 1}` de una captura histórica (2012/2015), anterior al auge masivo de certificados gratuitos automatizados y phishing alojado en plataformas SaaS legítimas; por ello incluimos las simulaciones de **evasión HTTPS** y **punto ciego Zero-Day**. En producción real deben añadirse señales de contenido/DOM dinámico y reputación en tiempo real.",
        "",
    ])

    hb = metrics.get("hardening_benchmark")
    if hb:
        lines.extend([
            "## 7. Hardening adversarial, política 3 zonas SLA y auditoría operativa en 4 ejes",
            "",
            f"- **Umbrales SLA `FPR ≤ 5 %` (calibración limpia):** `t_std = {hb['t_std_sla5']:.4f}` · `t_hard = {hb['t_hard_sla5']:.4f}`",
            "",
            "| Escenario | Modelo | ROC-AUC | Recall | FPR | Brechas FN | Coste total (€) |",
            "| --- | --- | ---: | ---: | ---: | ---: | ---: |",
        ])
        for r in hb["rows"]:
            lines.append(
                f"| {r['label_es']} | {r['model_label']} | `{r['roc_auc']:.4f}` | `{r['recall']*100:.1f}%` | `{r['fpr']*100:.1f}%` | `{r['fn_missed_breaches']}` | `€{r['total_cost_eur']:,.0f}` |"
            )
        zd_u = hb["zeroday_unconstrained_baseline"]
        z_std = hb["sla_3zone_standard"]
        z_hrd = hb["sla_3zone_hardened"]
        lines.extend([
            f"| Punto ciego Zero-Day | {zd_u['model_label']} *(referencia sin SLA)* | `{zd_u['roc_auc']:.4f}` | `{zd_u['recall']*100:.1f}%` | `{zd_u['fpr']*100:.1f}%` | `{zd_u['fn_missed_breaches']}` | `€{zd_u['total_cost_eur']:,.0f}` |",
            "",
            f"- **Política SLA 3 zonas (`Auto-Block FPR ≤ 3 %`, `HITL ≤ 10 %`):** Estándar `{z_std['effective_recall']*100:.1f}%` recall ef. / `{z_std['auto_fpr']*100:.1f}%` FPR / `€{z_std['total_cost_eur']:,.0f}` · Hardened `{z_hrd['effective_recall']*100:.1f}%` recall ef. / `{z_hrd['auto_fpr']*100:.1f}%` FPR / `€{z_hrd['total_cost_eur']:,.0f}`.",
            "",
        ])

    lines.extend([
        "---",
        "*Generado automáticamente por `soc-phish run` · Código MIT © 2026 Alejandro Montejo de Luna · Datos UCI #327 CC BY 4.0*",
        "",
    ])
    content = "\n".join(lines)
    out_path.write_text(content, encoding="utf-8")
    return content
