"""Three distinct 180-dpi 4-panel Matplotlib dashboards (12 panels total)."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np


def _apply_style() -> None:
    plt.rcParams.update({
        "font.family": "DejaVu Sans",
        "axes.spines.top": False,
        "axes.spines.right": False,
        "axes.grid": True,
        "grid.alpha": 0.25,
        "grid.linestyle": "--",
    })


def render_overview_dashboard(metrics: dict[str, Any], out_path: Path) -> None:
    out_path.parent.mkdir(parents=True, exist_ok=True)
    _apply_style()

    fig, axes = plt.subplots(2, 2, figsize=(16.0, 9.9), dpi=180)
    fig.patch.set_facecolor("#ffffff")
    fig.suptitle(
        "Defensa Phishing SOC sobre 11.055 Sitios Web Reales (UCI #327 · CC BY 4.0)",
        fontsize=15.5,
        fontweight="bold",
        color="#0f172a",
        y=0.97,
    )
    fig.text(
        0.5,
        0.935,
        f"Medallion SQLite (8 aserciones) · NumPy IRLS/GBT + Platt/PAVA · Mondrian Conformal HITL 95 % · Holdout n = {metrics['n_test']} (0 filas sintéticas)",
        ha="center",
        fontsize=9.8,
        color="#475569",
    )

    # Panel A: Telemetry Tiers ROC/PR with 95% bootstrap CIs
    ax = axes[0, 0]
    models = metrics["models"]
    short_labels = ["SSL\ningenua", "Tier-1 URL\n(0,2 ms)", "Tier-2 HTML\n(45 ms)", "Tier-3 IRLS\n(180 ms)", "Tier-3 GBT\n(180 ms)"]
    x = np.arange(len(models))
    w = 0.36
    rocs = [m["roc_auc"] for m in models]
    roc_err = [[m["roc_auc"] - m["roc_ci_low"] for m in models], [m["roc_ci_high"] - m["roc_auc"] for m in models]]
    prs = [m["pr_auc"] for m in models]
    pr_err = [[m["pr_auc"] - m["pr_ci_low"] for m in models], [m["pr_ci_high"] - m["pr_auc"] for m in models]]
    b1 = ax.bar(x - w / 2, rocs, w, yerr=roc_err, capsize=3, color="#2563eb", label="ROC-AUC (IC 95 %)")
    b2 = ax.bar(x + w / 2, prs, w, yerr=pr_err, capsize=3, color="#059669", label="PR-AUC (IC 95 %)")
    for bars, highs in ((b1, [m["roc_ci_high"] for m in models]), (b2, [m["pr_ci_high"] for m in models])):
        for bar, hi in zip(bars, highs):
            h = bar.get_height()
            ax.text(bar.get_x() + bar.get_width() / 2, hi + 0.014, f"{h:.3f}", ha="center", va="bottom", fontsize=6.7, fontweight="bold")
    ax.set_xticks(x)
    ax.set_xticklabels(short_labels, fontsize=8.3)
    ax.set_ylim(0, 1.24)
    ax.set_ylabel("Puntuación (0–1)")
    ax.set_title("A. Rendimiento por nivel de telemetría (bootstrap IC 95 %)", fontsize=11.0, fontweight="bold", pad=10)
    ax.legend(loc="upper left", fontsize=8.0, frameon=True)

    # Panel B: Reliability curves
    ax = axes[0, 1]
    ax.plot([0, 1], [0, 1], "--", color="#64748b", linewidth=1.2, label="Calibración perfecta")
    rel = metrics["reliability_curves"]
    for key, label, col, marker in [
        ("gbt_raw", "GBT sin calibrar", "#dc2626", "s"),
        ("gbt_platt", "GBT + Platt", "#059669", "o"),
        ("gbt_pava", "GBT + Isotónica PAVA", "#2563eb", "^"),
    ]:
        pts = rel[key]
        ax.plot([p["mean_pred"] for p in pts], [p["emp_rate"] for p in pts], f"{marker}-", color=col, linewidth=2.0, markersize=5.2, label=label)
    m_gbt = next(m for m in metrics["models"] if m["model"] == "tier3_gbt_platt")
    ax.text(
        0.04, 0.94,
        f"GBT sin cal.: ECE {metrics['gbt_raw_ece']:.4f} · Brier {metrics['gbt_raw_brier']:.4f}\n"
        f"GBT + Platt:  ECE {m_gbt['ece']:.4f} · Brier {m_gbt['brier']:.4f}\n"
        f"GBT + PAVA:   ECE {metrics['gbt_pava_ece']:.4f} · Brier {metrics['gbt_pava_brier']:.4f}",
        transform=ax.transAxes, ha="left", va="top", fontsize=7.9, fontweight="bold",
        color="#065f46", bbox=dict(boxstyle="round,pad=0.30", facecolor="#ecfdf5", edgecolor="#10b981"),
    )
    ax.set_xlim(0, 1.02)
    ax.set_ylim(0, 1.02)
    ax.set_xlabel("Probabilidad predicha media")
    ax.set_ylabel("Tasa real de phishing")
    ax.set_title("B. Curvas de fiabilidad (holdout real n = 2.211)", fontsize=11.0, fontweight="bold", pad=10)
    ax.legend(loc="lower right", fontsize=8.0, frameon=True)

    # Panel C: Marginal vs Mondrian Conformal coverage (95% target)
    ax = axes[1, 0]
    marg = metrics["conformal"]["marginal"]
    mond = metrics["conformal"]["mondrian"]
    cats = ["Global", "Phishing\n(y = 1)", "Legítimo\n(y = 0)", "Cola HITL\n({0,1})"]
    v_marg = [marg["overall_coverage"] * 100, marg["phishing_coverage_y1"] * 100, marg["legit_coverage_y0"] * 100, marg["hitl_abstention_rate"] * 100]
    v_mond = [mond["overall_coverage"] * 100, mond["phishing_coverage_y1"] * 100, mond["legit_coverage_y0"] * 100, mond["hitl_abstention_rate"] * 100]
    xc = np.arange(len(cats))
    wc = 0.35
    cm1 = ax.bar(xc - wc / 2, v_marg, wc, label="Split Conformal Marginal", color="#dc2626")
    cm2 = ax.bar(xc + wc / 2, v_mond, wc, label="Mondrian Conformal (por clase)", color="#059669")
    ax.axhline(95.0, color="#0f172a", linestyle=":", linewidth=1.3, label="Objetivo cobertura 95 %")
    for bars in (cm1, cm2):
        for bar in bars:
            h = bar.get_height()
            if h >= 45.0:
                ax.text(bar.get_x() + bar.get_width() / 2, h - 3.5, f"{h:.1f}%", ha="center", va="top", fontsize=7.6, fontweight="bold", color="#ffffff")
            else:
                ax.text(bar.get_x() + bar.get_width() / 2, h + 1.8, f"{h:.1f}%", ha="center", va="bottom", fontsize=7.8, fontweight="bold", color="#0f172a")
    ax.set_xticks(xc)
    ax.set_xticklabels(cats, fontsize=8.8)
    ax.set_ylim(0, 128)
    ax.set_ylabel("Porcentaje (%)")
    ax.set_title("C. Cobertura conformal real por clase (α = 0,05)", fontsize=11.0, fontweight="bold", pad=10)
    ax.legend(loc="upper right", fontsize=7.8, frameon=True)

    # Panel D: Asymmetric SOC Total Cost comparison (k€)
    ax = axes[1, 1]
    pols = metrics["soc_cost"]["policies"]
    plabs = ["SSL\ningenua", "GBT\nt=0,50", "Tier-3\nCost-Opt", "Cascada\nT1→T2→T3", "Mondrian\nHITL 95%"]
    costs_k = [p["total_cost_eur"] / 1000.0 for p in pols]
    cols_d = ["#dc2626", "#d97706", "#2563eb", "#0891b2", "#059669"]
    xd = np.arange(len(pols))
    bd = ax.bar(xd, costs_k, width=0.58, color=cols_d)
    max_c = max(costs_k) if costs_k else 1.0
    for bar, ck, p in zip(bd, costs_k, pols):
        ax.text(
            bar.get_x() + bar.get_width() / 2,
            ck + max_c * 0.025,
            f"€{ck:,.1f}k\n(FN={p['fn_missed_breaches']})",
            ha="center", va="bottom", fontsize=7.5, fontweight="bold", color="#0f172a",
        )
    ax.set_xticks(xd)
    ax.set_xticklabels(plabs, fontsize=8.3)
    ax.set_ylim(0, max_c * 1.24 + 5)
    ax.set_ylabel("Coste SOC estimado en holdout (k€)")
    ax.set_title("D. Impacto económico asimétrico (€4.500 FN / €25 FP / €12 HITL)", fontsize=10.6, fontweight="bold", pad=10)

    fig.text(
        0.5, 0.015,
        "Datos reales: UCI ML Repository #327 (Mohammad et al., 2012/2015, CC BY 4.0, n = 11.055 sitios web, 0 filas sintéticas). Costes ilustrativos · Código MIT · Alejandro Montejo de Luna.",
        ha="center", fontsize=8.4, color="#475569",
    )
    fig.subplots_adjust(left=0.06, right=0.975, top=0.88, bottom=0.085, wspace=0.22, hspace=0.35)
    fig.savefig(out_path, dpi=180, facecolor="#ffffff")
    plt.close(fig)


def render_evasion_cascade_dashboard(metrics: dict[str, Any], out_path: Path) -> None:
    out_path.parent.mkdir(parents=True, exist_ok=True)
    _apply_style()

    fig, axes = plt.subplots(2, 2, figsize=(16.0, 9.7), dpi=180)
    fig.patch.set_facecolor("#ffffff")
    fig.suptitle(
        "Evasión Adversarial (HTTPS y Zero-Day), Cascada por Latencia y Cambio de Régimen SSL",
        fontsize=15.0,
        fontweight="bold",
        color="#0f172a",
        y=0.97,
    )
    fig.text(
        0.5, 0.935,
        "Pruebas de estrés sobre n = 2.211 sitios reales (UCI #327) · Enrutamiento Tier-1/2/3 · Recalibración Platt sin reentrenar árboles",
        ha="center", fontsize=9.8, color="#475569",
    )

    ev = metrics["evasion_benchmarks"]
    scenarios = ["clean", "https_evasion", "zeroday_blind"]
    sc_labels = ["Holdout real\nlimpio", "Evasión HTTPS\nválido (y=1)", "Punto ciego\nZero-Day"]
    model_names = [("Regla SSL ingenua", "#dc2626"), ("Tier-3 IRLS + Platt", "#2563eb"), ("Tier-3 GBT + Platt", "#059669")]

    # Panel A: Recall under evasion
    ax = axes[0, 0]
    x = np.arange(len(scenarios))
    w = 0.25
    for idx_m, (mname, col) in enumerate(model_names):
        vals = [next(r for r in ev if r["scenario"] == sc and r["model"] == mname)["recall"] * 100 for sc in scenarios]
        bars = ax.bar(x + (idx_m - 1) * w, vals, w, color=col, label=mname)
        for bar, v in zip(bars, vals):
            ax.text(bar.get_x() + bar.get_width() / 2, v + 1.8, f"{v:.1f}%", ha="center", va="bottom", fontsize=7.0, fontweight="bold")
    ax.set_xticks(x)
    ax.set_xticklabels(sc_labels, fontsize=8.8)
    ax.set_ylim(0, 132)
    ax.set_ylabel("Recall de phishing (%)")
    ax.set_title("A. Recall real bajo evasión adversarial", fontsize=11.0, fontweight="bold", pad=10)
    ax.legend(loc="upper center", ncol=3, fontsize=7.6, frameon=True)

    # Panel B: Missed breaches (FN) cost under evasion
    ax = axes[0, 1]
    max_fn_cost = max(r["breach_cost_eur"] / 1000.0 for r in ev)
    for idx_m, (mname, col) in enumerate(model_names):
        vals = [next(r for r in ev if r["scenario"] == sc and r["model"] == mname)["breach_cost_eur"] / 1000.0 for sc in scenarios]
        bars = ax.bar(x + (idx_m - 1) * w, vals, w, color=col, label=mname)
        for bar, v in zip(bars, vals):
            ax.text(bar.get_x() + bar.get_width() / 2, v + max_fn_cost * 0.02, f"€{v:,.0f}k", ha="center", va="bottom", fontsize=6.7, fontweight="bold")
    ax.set_xticks(x)
    ax.set_xticklabels(sc_labels, fontsize=8.8)
    ax.set_ylim(0, max_fn_cost * 1.24 + 10)
    ax.set_ylabel("Coste brechas no detectadas FN (k€)")
    ax.set_title("B. Explosión de coste por brechas FN (€4.500 / brecha)", fontsize=11.0, fontweight="bold", pad=10)
    ax.legend(loc="upper left", fontsize=7.8, frameon=True)

    # Panel C: Latency-aware 3-Tier Cascade routing shares & mean latency
    ax = axes[1, 0]
    rt = metrics["soc_cost"]["routing"]
    r_labs = ["Tier-1 URL\n(0,2 ms)", "Tier-2 URL+HTML\n(45 ms)", "Tier-3 Full SOC\n(180 ms)"]
    r_vals = [rt["resolved_tier1_pct"], rt["resolved_tier2_pct"], rt["escalated_tier3_pct"]]
    r_cols = ["#059669", "#2563eb", "#d97706"]
    xr = np.arange(len(r_labs))
    br = ax.bar(xr, r_vals, width=0.56, color=r_cols)
    for bar, v in zip(br, r_vals):
        ax.text(bar.get_x() + bar.get_width() / 2, v + 2.0, f"{v:.1f}%", ha="center", va="bottom", fontsize=9.0, fontweight="bold")
    casc_pol = next(p for p in metrics["soc_cost"]["policies"] if p["policy"] == "tiered_cascade_cost")
    ax.text(
        0.97, 0.94,
        f"Latencia media cascada: {casc_pol['mean_latency_ms']:.1f} ms\n"
        f"(vs 180,0 ms Tier-3 fijo · −{(1 - casc_pol['mean_latency_ms']/180.0)*100:.1f}%)\n"
        f"Coste cascada: €{casc_pol['total_cost_eur']:,.0f}",
        transform=ax.transAxes, ha="right", va="top", fontsize=8.0, fontweight="bold",
        color="#065f46", bbox=dict(boxstyle="round,pad=0.30", facecolor="#ecfdf5", edgecolor="#10b981"),
    )
    ax.set_xticks(xr)
    ax.set_xticklabels(r_labs, fontsize=8.8)
    ax.set_ylim(0, max(r_vals) + 26)
    ax.set_ylabel("Porcentaje de URLs resueltas (%)")
    ax.set_title("C. Enrutamiento de la cascada SOC por coste/latencia", fontsize=11.0, fontweight="bold", pad=10)

    # Panel D: Cross-Regime SSL Shift (Frozen vs Platt recalibration)
    ax = axes[1, 1]
    sh = metrics["ssl_regime_shift"]
    scats = ["ROC-AUC\n(mayor mejor)", "PR-AUC\n(mayor mejor)", "Brier\n(menor mejor)", "ECE\n(menor mejor)"]
    s_frz = [sh["frozen_roc_auc"], sh["frozen_pr_auc"], sh["frozen_brier"], sh["frozen_ece"]]
    s_cal = [sh["platt_roc_auc"], sh["platt_pr_auc"], sh["platt_brier"], sh["platt_ece"]]
    xs = np.arange(len(scats))
    ws = 0.35
    sb1 = ax.bar(xs - ws / 2, s_frz, ws, label="GBT congelado", color="#dc2626")
    sb2 = ax.bar(xs + ws / 2, s_cal, ws, label="Recalibrado Platt", color="#059669")
    for bars in (sb1, sb2):
        for bar in bars:
            h = bar.get_height()
            ax.text(bar.get_x() + bar.get_width() / 2, h + 0.02, f"{h:.3f}", ha="center", va="bottom", fontsize=7.5, fontweight="bold")
    ax.text(
        0.98, 0.94,
        f"n_eval = {sh['n_eval_holdout']} (phishing {sh['train_phishing_rate']*100:.1f}% → {sh['target_phishing_rate']*100:.1f}%)\n"
        f"ΔECE tras Platt: {-sh['ece_reduction_pct']:+.1f}%",
        transform=ax.transAxes, ha="right", va="top", fontsize=7.9, fontweight="bold",
        color="#065f46", bbox=dict(boxstyle="round,pad=0.28", facecolor="#ecfdf5", edgecolor="#10b981"),
    )
    ax.set_xticks(xs)
    ax.set_xticklabels(scats, fontsize=8.4)
    ax.set_ylim(0, 1.22)
    ax.set_ylabel("Puntuación / Error")
    ax.set_title("D. Cambio de régimen SSL (sin HTTPS → HTTPS válido)", fontsize=10.8, fontweight="bold", pad=10)
    ax.legend(loc="upper left", fontsize=7.9, frameon=True)

    fig.text(
        0.5, 0.015,
        "Datos reales: UCI ML Repository #327 (Mohammad et al., 2012/2015, CC BY 4.0, n = 11.055 sitios web, 0 filas sintéticas). Código MIT · Alejandro Montejo de Luna.",
        ha="center", fontsize=8.4, color="#475569",
    )
    fig.subplots_adjust(left=0.06, right=0.975, top=0.88, bottom=0.085, wspace=0.22, hspace=0.35)
    fig.savefig(out_path, dpi=180, facecolor="#ffffff")
    plt.close(fig)


def render_explainability_cv_dashboard(metrics: dict[str, Any], out_path: Path) -> None:
    out_path.parent.mkdir(parents=True, exist_ok=True)
    _apply_style()

    fig, axes = plt.subplots(2, 2, figsize=(16.0, 9.8), dpi=180)
    fig.patch.set_facecolor("#ffffff")
    fig.suptitle(
        "Validación Cruzada 5-Fold, Telemetría Clave y Explicación MITRE ATT&CK (UCI #327 · n = 11.055)",
        fontsize=14.8,
        fontweight="bold",
        color="#0f172a",
        y=0.97,
    )
    fig.text(
        0.5, 0.935,
        "Estabilidad 5-fold sin fuga · Top-10 importancia por permutación · Atribución exacta aditiva log-odds para analistas SOC",
        ha="center", fontsize=9.8, color="#475569",
    )

    # Panel A: 5-Fold Stratified CV
    ax = axes[0, 0]
    cvs = metrics["cv_5fold"]
    short_labels = ["SSL\ningenua", "Tier-1\nURL", "Tier-2\nHTML", "Tier-3\nIRLS", "Tier-3\nGBT d=2"]
    x = np.arange(len(cvs))
    w = 0.36
    rocs = [c["roc_mean"] for c in cvs]
    roc_sd = [c["roc_std"] for c in cvs]
    prs = [c["pr_mean"] for c in cvs]
    pr_sd = [c["pr_std"] for c in cvs]
    b1 = ax.bar(x - w / 2, rocs, w, yerr=roc_sd, capsize=3, color="#2563eb", label="ROC-AUC (media ± DE)")
    b2 = ax.bar(x + w / 2, prs, w, yerr=pr_sd, capsize=3, color="#059669", label="PR-AUC (media ± DE)")
    for bars, sds in ((b1, roc_sd), (b2, pr_sd)):
        for bar, sd in zip(bars, sds):
            h = bar.get_height()
            ax.text(bar.get_x() + bar.get_width() / 2, h + sd + 0.015, f"{h:.3f}", ha="center", va="bottom", fontsize=6.9, fontweight="bold")
    ax.set_xticks(x)
    ax.set_xticklabels(short_labels, fontsize=8.4)
    ax.set_ylim(0, 1.25)
    ax.set_ylabel("Puntuación media en 5 folds (0–1)")
    ax.set_title("A. Validación cruzada estratificada 5-fold (n = 11.055)", fontsize=10.8, fontweight="bold", pad=10)
    ax.legend(loc="upper left", fontsize=8.0, frameon=True)

    # Panel B: Top-10 Permutation Importance colored by telemetry family
    ax = axes[0, 1]
    imp_top = metrics["permutation_importance"][:10][::-1]
    fam_colors = {"URL/Lexical": "#2563eb", "HTML/DOM": "#059669", "SSL/TLS": "#dc2626", "DNS/Reputation": "#d97706"}
    yb = np.arange(len(imp_top))
    means_b = [d["pr_drop_mean"] for d in imp_top]
    stds_b = [d["pr_drop_std"] for d in imp_top]
    cols_b = [fam_colors.get(d["family"], "#64748b") for d in imp_top]
    ax.barh(yb, means_b, xerr=stds_b, capsize=3, color=cols_b, alpha=0.92)
    max_x = max(m + s for m, s in zip(means_b, stds_b))
    for yi, m, s in zip(yb, means_b, stds_b):
        ax.text(max(m, 0.0) + s + 0.004, yi, f"{m:+.3f}", va="center", ha="left", fontsize=7.5, fontweight="bold")
    ax.set_yticks(yb)
    ax.set_yticklabels([d["label_es"] for d in imp_top], fontsize=8.1)
    ax.set_xlim(min(0.0, min(means_b) - 0.01), max_x + 0.045)
    ax.set_xlabel("Caída en PR-AUC al permutar (holdout n = 2.211)")
    ax.set_title("B. Top-10 importancia por permutación (color = familia)", fontsize=10.8, fontweight="bold", pad=10)
    from matplotlib.patches import Patch
    ax.legend(handles=[Patch(facecolor=c, label=k) for k, c in fam_colors.items()], loc="lower right", fontsize=7.3, frameon=True)

    # Panel C: Exact Additive Log-Odds Waterfall for real phishing site
    ax = axes[1, 0]
    ex = metrics["example_site_explanation"]
    expl = ex["explanation"]
    top_drv = sorted(expl["contributions"], key=lambda d: abs(d["contribution"]), reverse=True)[:8][::-1]
    yc = np.arange(len(top_drv))
    vals_c = [d["contribution"] for d in top_drv]
    cols_c = ["#dc2626" if v > 0 else "#059669" for v in vals_c]
    ax.barh(yc, vals_c, color=cols_c, alpha=0.92)
    ax.axvline(0.0, color="#0f172a", linewidth=1.1)
    span = max(abs(v) for v in vals_c) if vals_c else 1.0
    for yi, v in zip(yc, vals_c):
        off = span * 0.035
        if v >= 0:
            ax.text(v + off, yi, f"{v:+.2f}", va="center", ha="left", fontsize=7.5, fontweight="bold", color="#991b1b")
        else:
            ax.text(v - off, yi, f"{v:+.2f}", va="center", ha="right", fontsize=7.5, fontweight="bold", color="#065f46")
    ax.set_yticks(yc)
    ax.set_yticklabels([d["label_es"] for d in top_drv], fontsize=8.1)
    ax.set_xlim(-span * 1.44, span * 1.44)
    ax.set_xlabel("Contribución exacta log-odds (rojo = +phishing, verde = legítimo)")
    ax.set_title(
        f"C. Explicación SOC real: SITE-{ex['site_id']} ({expl['prob_phishing_calibrated']*100:.1f}%, {expl['mondrian_prediction_set']})",
        fontsize=10.3, fontweight="bold", pad=10,
    )

    # Panel D: Share of total positive permutation importance by telemetry family
    ax = axes[1, 1]
    fam_totals: dict[str, float] = {"URL/Lexical": 0.0, "HTML/DOM": 0.0, "SSL/TLS": 0.0, "DNS/Reputation": 0.0}
    for d in metrics["permutation_importance"]:
        if d["pr_drop_mean"] > 0:
            fam_totals[d["family"]] = fam_totals.get(d["family"], 0.0) + float(d["pr_drop_mean"])
    tot_imp = max(1e-6, sum(fam_totals.values()))
    f_keys = list(fam_totals.keys())
    f_pcts = [100.0 * fam_totals[k] / tot_imp for k in f_keys]
    f_cols = [fam_colors[k] for k in f_keys]
    xf = np.arange(len(f_keys))
    bf = ax.bar(xf, f_pcts, width=0.56, color=f_cols)
    for bar, pct in zip(bf, f_pcts):
        ax.text(bar.get_x() + bar.get_width() / 2, pct + 1.8, f"{pct:.1f}%", ha="center", va="bottom", fontsize=8.8, fontweight="bold")
    ax.set_xticks(xf)
    ax.set_xticklabels(["URL /\nLéxico", "HTML /\nDOM", "SSL /\nTLS", "DNS /\nReputación"], fontsize=8.8)
    ax.set_ylim(0, max(f_pcts) + 18)
    ax.set_ylabel("Peso sobre importancia positiva total (%)")
    ax.set_title("D. Concentración de señal predictiva por capa SOC", fontsize=10.8, fontweight="bold", pad=10)

    fig.text(
        0.5, 0.015,
        "Datos reales: UCI ML Repository #327 (Mohammad et al., 2012/2015, CC BY 4.0, n = 11.055 sitios web, 0 filas sintéticas). Código MIT · Alejandro Montejo de Luna.",
        ha="center", fontsize=8.4, color="#475569",
    )
    fig.subplots_adjust(left=0.135, right=0.975, top=0.88, bottom=0.085, wspace=0.38, hspace=0.35)
    fig.savefig(out_path, dpi=180, facecolor="#ffffff")
    plt.close(fig)


def render_hardening_sla_dashboard(metrics: dict[str, Any], out_path: Path) -> None:
    """4th 180-dpi 4-panel dashboard: Adversarial Hardening, Zero-Day Alert Fatigue, 4-Slice Audit & 3-Zone SLA."""
    out_path.parent.mkdir(parents=True, exist_ok=True)
    _apply_style()

    fig, axes = plt.subplots(2, 2, figsize=(16.0, 9.8), dpi=180)
    fig.patch.set_facecolor("#ffffff")
    fig.suptitle(
        "Hardening Adversarial, Control de Alert Fatigue (SLA 5 %), 4 Slices y Triage 3 Zonas (UCI #327)",
        fontsize=14.6,
        fontweight="bold",
        color="#0f172a",
        y=0.97,
    )
    fig.text(
        0.5, 0.935,
        "v2.0 · GBT estándar vs entrenamiento aumentado (HTTPS + Zero-Day) · Presupuesto FPR ≤ 5 % · Holdout real n = 2.211",
        ha="center", fontsize=9.8, color="#475569",
    )

    hb = metrics["hardening_benchmark"]
    rows = hb["rows"]
    scenarios = ["clean", "https_evasion", "zeroday_blind"]
    sc_labels = ["Holdout real\nlimpio", "Evasión HTTPS\nválido", "Punto ciego\nZero-Day"]

    # Panel A: Recall % at FPR <= 5% SLA (annotated with FPR)
    ax = axes[0, 0]
    x = np.arange(len(scenarios))
    w = 0.35
    for idx_m, (mkey, mlabel, col) in enumerate([
        ("standard_gbt_sla5", "GBT estándar (SLA 5 %)", "#2563eb"),
        ("hardened_gbt_sla5", "GBT hardened (SLA 5 %)", "#059669"),
    ]):
        recs = [next(r for r in rows if r["scenario"] == sc and r["model"] == mkey)["recall"] * 100 for sc in scenarios]
        fprs = [next(r for r in rows if r["scenario"] == sc and r["model"] == mkey)["fpr"] * 100 for sc in scenarios]
        bars = ax.bar(x + (idx_m - 0.5) * w, recs, w, color=col, label=mlabel)
        for bar, rv, fv in zip(bars, recs, fprs):
            ax.text(bar.get_x() + bar.get_width() / 2, rv + 1.8, f"{rv:.1f}%\n(FPR {fv:.1f}%)", ha="center", va="bottom", fontsize=6.7, fontweight="bold")
    ax.set_xticks(x)
    ax.set_xticklabels(sc_labels, fontsize=8.7)
    ax.set_ylim(0, 134)
    ax.set_ylabel("Recall de phishing (%)")
    ax.set_title("A. Recall y FPR bajo evasión con presupuesto SLA 5 %", fontsize=10.8, fontweight="bold", pad=10)
    ax.legend(loc="upper center", ncol=2, fontsize=7.8, frameon=True)

    # Panel B: Zero-Day Alert Fatigue (FPR %) vs SOC Cost (k€)
    ax = axes[0, 1]
    zd_unc = hb["zeroday_unconstrained_baseline"]
    zd_std = next(r for r in rows if r["scenario"] == "zeroday_blind" and r["model"] == "standard_gbt_sla5")
    zd_hrd = next(r for r in rows if r["scenario"] == "zeroday_blind" and r["model"] == "hardened_gbt_sla5")
    b_labs = ["Estándar\n(t*=0,020 sin SLA)", "Estándar\n(SLA 5 %)", "Hardened\n(SLA 5 %)"]
    b_fprs = [zd_unc["fpr"] * 100, zd_std["fpr"] * 100, zd_hrd["fpr"] * 100]
    b_costs = [zd_unc["total_cost_eur"] / 1000.0, zd_std["total_cost_eur"] / 1000.0, zd_hrd["total_cost_eur"] / 1000.0]
    b_cols = ["#dc2626", "#d97706", "#059669"]
    xb = np.arange(len(b_labs))
    bars_b = ax.bar(xb, b_fprs, width=0.55, color=b_cols)
    for bar, fv, ck in zip(bars_b, b_fprs, b_costs):
        ax.text(bar.get_x() + bar.get_width() / 2, fv + 2.2, f"FPR {fv:.1f}%\n(€{ck:,.1f}k)", ha="center", va="bottom", fontsize=7.8, fontweight="bold")
    ax.set_xticks(xb)
    ax.set_xticklabels(b_labs, fontsize=8.4)
    ax.set_ylim(0, max(b_fprs) + 28)
    ax.set_ylabel("Falsos positivos en tráfico legítimo (%)")
    ax.set_title("B. Control de fatiga de alertas en punto ciego Zero-Day", fontsize=10.8, fontweight="bold", pad=10)

    # Panel C: 4-Slice Operational Reliability Audit (Max FPR gap pp)
    ax = axes[1, 0]
    slices = metrics["slice_audit_4axis"]
    sl_labs = ["Régimen\nSSL", "Longitud\nURL", "Tráfico\nweb", "Sub-\ndominios"]
    s_gaps = [s["std_max_fpr_gap"] * 100 for s in slices]
    h_gaps = [s["hard_max_fpr_gap"] * 100 for s in slices]
    xc = np.arange(len(slices))
    wc = 0.35
    bc1 = ax.bar(xc - wc / 2, s_gaps, wc, color="#2563eb", label="GBT estándar (ΔFPR pp)")
    bc2 = ax.bar(xc + wc / 2, h_gaps, wc, color="#059669", label="GBT hardened (ΔFPR pp)")
    for bars in (bc1, bc2):
        for bar in bars:
            h = bar.get_height()
            ax.text(bar.get_x() + bar.get_width() / 2, h + 0.5, f"{h:.1f}", ha="center", va="bottom", fontsize=7.6, fontweight="bold")
    ax.set_xticks(xc)
    ax.set_xticklabels(sl_labs, fontsize=8.7)
    ax.set_ylim(0, max(max(s_gaps + h_gaps) + 6, 18))
    ax.set_ylabel("Brecha máx. FPR entre subgrupos (pp)")
    ax.set_title("C. Auditoría operativa en 4 ejes reales (brecha FPR)", fontsize=10.8, fontweight="bold", pad=10)
    ax.legend(loc="upper right", fontsize=7.8, frameon=True)

    # Panel D: 3-Zone SLA Traffic Split (Standard vs Hardened on clean holdout)
    ax = axes[1, 1]
    z_std = hb["sla_3zone_standard"]
    z_hrd = hb["sla_3zone_hardened"]
    n_tot = max(1, z_std["auto_block_count"] + z_std["hitl_count"] + z_std["auto_allow_count"])
    z_labs = ["Auto-Block\n(FPR ≤ 3 %)", "Cola HITL\n(≤ 10 % tráfico)", "Auto-Allow\n(Bajo riesgo)"]
    v_zs = [100 * z_std["auto_block_count"] / n_tot, 100 * z_std["hitl_count"] / n_tot, 100 * z_std["auto_allow_count"] / n_tot]
    v_zh = [100 * z_hrd["auto_block_count"] / n_tot, 100 * z_hrd["hitl_count"] / n_tot, 100 * z_hrd["auto_allow_count"] / n_tot]
    xd = np.arange(len(z_labs))
    bd1 = ax.bar(xd - wc / 2, v_zs, wc, color="#2563eb", label="SLA 3 zonas · Estándar")
    bd2 = ax.bar(xd + wc / 2, v_zh, wc, color="#059669", label="SLA 3 zonas · Hardened")
    for bars in (bd1, bd2):
        for bar in bars:
            h = bar.get_height()
            ax.text(bar.get_x() + bar.get_width() / 2, h + 1.4, f"{h:.1f}%", ha="center", va="bottom", fontsize=7.8, fontweight="bold")
    ax.text(
        0.50, 0.86,
        f"Estándar: Rec. eff {z_std['effective_recall']*100:.1f}% · FPR {z_std['auto_fpr']*100:.1f}% · €{z_std['total_cost_eur']:,.0f}\n"
        f"Hardened: Rec. eff {z_hrd['effective_recall']*100:.1f}% · FPR {z_hrd['auto_fpr']*100:.1f}% · €{z_hrd['total_cost_eur']:,.0f}",
        transform=ax.transAxes, ha="center", va="top", fontsize=7.7, fontweight="bold",
        color="#0f172a", bbox=dict(boxstyle="round,pad=0.28", facecolor="#f1f5f9", edgecolor="#94a3b8"),
    )
    ax.set_xticks(xd)
    ax.set_xticklabels(z_labs, fontsize=8.6)
    ax.set_ylim(0, max(max(v_zs + v_zh) + 22, 72))
    ax.set_ylabel("Porcentaje del tráfico holdout (%)")
    ax.set_title("D. Política SLA de 3 zonas (Auto-Block / HITL / Auto-Allow)", fontsize=10.8, fontweight="bold", pad=10)
    ax.legend(loc="upper right", fontsize=7.6, frameon=True)

    fig.text(
        0.5, 0.015,
        "Datos reales: UCI ML Repository #327 (Mohammad et al., 2012/2015, CC BY 4.0, n = 11.055 sitios web, 0 filas sintéticas). Código MIT · Alejandro Montejo de Luna.",
        ha="center", fontsize=8.4, color="#475569",
    )
    fig.subplots_adjust(left=0.06, right=0.975, top=0.88, bottom=0.085, wspace=0.22, hspace=0.35)
    fig.savefig(out_path, dpi=180, facecolor="#ffffff")
    plt.close(fig)
