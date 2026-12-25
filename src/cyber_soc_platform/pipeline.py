"""Full deterministic end-to-end orchestrator for cyber-phishing-ml-soc-platform."""

from __future__ import annotations

import csv
import json
from pathlib import Path
from typing import Any

import numpy as np

from .data.ingest import (
    EXPECTED_UCI327_SHA256,
    TIER1_URL_COLS,
    TIER2_URL_HTML_COLS,
    TIER3_FULL_COLS,
    build_medallion_warehouse,
    load_view_dataset,
    stratified_3way_split,
)
from .evaluation.evasion import run_evasion_and_shift_tests
from .evaluation.explain import compute_permutation_importance, explain_url_live, run_stratified_kfold_cv
from .evaluation.hardening import (
    benchmark_standard_vs_hardened,
    run_4slice_operational_audit,
    train_adversarially_hardened_gbt,
)
from .evaluation.metrics import (
    brier_score,
    ece_score,
    reliability_curve_data,
    summarize_binary_model,
)
from .evaluation.soc_cost import (
    LATENCY_TIER1_MS,
    LATENCY_TIER2_MS,
    LATENCY_TIER3_MS,
    evaluate_soc_cost_and_cascade,
)
from .governance.ledger import append_event, init_ledger, verify_chain
from .governance.nis2_dossier import generate_soc_governance_dossier
from .models.conformal import SplitConformalGate
from .models.gbt import PureNumPyGBT
from .models.linear import IRLSL2Logistic, PAVAIsoCalibrator, PlattCalibrator, Standardizer
from .reporting.charts import (
    render_evasion_cascade_dashboard,
    render_explainability_cv_dashboard,
    render_hardening_sla_dashboard,
    render_overview_dashboard,
)
from .web.studio_builder import build_7tab_soc_workbench

SEED = 2026


def run_full_pipeline(
    csv_path: Path | None = None,
    results_dir: Path | None = None,
    assets_dir: Path | None = None,
    docs_dir: Path | None = None,
    seed: int = SEED,
) -> dict[str, Any]:
    root = Path.cwd()
    raw_csv = csv_path or (root / "data" / "raw" / "uci327_phishing.csv")
    res_dir = results_dir or (root / "results")
    a_dir = assets_dir or (root / "assets")
    d_dir = docs_dir or (root / "docs")
    res_dir.mkdir(parents=True, exist_ok=True)

    # Layer 1: Medallion SQLite warehouse & 8 SQL quality assertions
    wh_db = res_dir / "warehouse.sqlite"
    assertions = build_medallion_warehouse(raw_csv, wh_db)

    X_t1, y, meta = load_view_dataset(wh_db, "v_gold_tier1_url_only", TIER1_URL_COLS)
    X_t2, _, _ = load_view_dataset(wh_db, "v_gold_tier2_url_html", TIER2_URL_HTML_COLS)
    X_t3, _, _ = load_view_dataset(wh_db, "v_gold_tier3_full_soc", TIER3_FULL_COLS)

    tr_idx, ca_idx, te_idx = stratified_3way_split(y, seed=seed, train_frac=0.60, cal_frac=0.20)
    y_tr, y_ca, y_te = y[tr_idx], y[ca_idx], y[te_idx]
    meta_te = [meta[i] for i in te_idx]

    ssl_idx = TIER3_FULL_COLS.index("SSLfinal_State")

    def _ssl_rule(X_mat: np.ndarray) -> np.ndarray:
        return np.where(X_mat[:, ssl_idx] == -1, 0.90, np.where(X_mat[:, ssl_idx] == 0, 0.55, 0.12))

    # Model 1: Naive SSL-only rule
    p_ssl_te = _ssl_rule(X_t3[te_idx])

    # Model 2: Tier-1 URL-only IRLS + Platt (0.2 ms)
    sc_t1 = Standardizer()
    m_t1 = IRLSL2Logistic(l2=2.0).fit(sc_t1.fit_transform(X_t1[tr_idx]), y_tr)
    pl_t1 = PlattCalibrator().fit(m_t1.predict_proba(sc_t1.transform(X_t1[ca_idx])), y_ca)
    p_t1_ca = pl_t1.transform(m_t1.predict_proba(sc_t1.transform(X_t1[ca_idx])))
    p_t1_te = pl_t1.transform(m_t1.predict_proba(sc_t1.transform(X_t1[te_idx])))

    # Model 3: Tier-2 URL+HTML IRLS + Platt (45 ms)
    sc_t2 = Standardizer()
    m_t2 = IRLSL2Logistic(l2=2.0).fit(sc_t2.fit_transform(X_t2[tr_idx]), y_tr)
    pl_t2 = PlattCalibrator().fit(m_t2.predict_proba(sc_t2.transform(X_t2[ca_idx])), y_ca)
    p_t2_ca = pl_t2.transform(m_t2.predict_proba(sc_t2.transform(X_t2[ca_idx])))
    p_t2_te = pl_t2.transform(m_t2.predict_proba(sc_t2.transform(X_t2[te_idx])))

    # Model 4: Tier-3 Full IRLS + Platt (180 ms — exported for live API/JS/MITRE explanation)
    sc_t3 = Standardizer()
    m_t3_irls = IRLSL2Logistic(l2=2.0).fit(sc_t3.fit_transform(X_t3[tr_idx]), y_tr)
    pl_t3_irls = PlattCalibrator().fit(m_t3_irls.predict_proba(sc_t3.transform(X_t3[ca_idx])), y_ca)
    p_t3_irls_ca = pl_t3_irls.transform(m_t3_irls.predict_proba(sc_t3.transform(X_t3[ca_idx])))
    p_t3_irls_te = pl_t3_irls.transform(m_t3_irls.predict_proba(sc_t3.transform(X_t3[te_idx])))

    # Model 5: Tier-3 Full Pure-NumPy GBT d=2 + Platt & PAVA
    m_t3_gbt = PureNumPyGBT(n_estimators=45, learning_rate=0.14, max_depth=2, lambda_l2=5.0).fit(X_t3[tr_idx], y_tr)
    p_gbt_ca_raw = m_t3_gbt.predict_proba(X_t3[ca_idx])
    p_gbt_te_raw = m_t3_gbt.predict_proba(X_t3[te_idx])
    pl_gbt = PlattCalibrator().fit(p_gbt_ca_raw, y_ca)
    pava_gbt = PAVAIsoCalibrator().fit(p_gbt_ca_raw, y_ca)
    p_gbt_ca = pl_gbt.transform(p_gbt_ca_raw)
    p_gbt_te = pl_gbt.transform(p_gbt_te_raw)
    p_gbt_te_pava = pava_gbt.transform(p_gbt_te_raw)

    models_summary = [
        summarize_binary_model("naive_ssl_rule", "Regla SSL ingenua", "tier3_ssl", y_te, p_ssl_te, LATENCY_TIER3_MS, n_boot=400, seed=seed),
        summarize_binary_model("tier1_url_irls", "Tier-1 URL IRLS + Platt", "tier1_url", y_te, p_t1_te, LATENCY_TIER1_MS, n_boot=400, seed=seed + 10),
        summarize_binary_model("tier2_html_irls", "Tier-2 URL+HTML IRLS + Platt", "tier2_html", y_te, p_t2_te, LATENCY_TIER2_MS, n_boot=400, seed=seed + 20),
        summarize_binary_model("tier3_irls_platt", "Tier-3 Full IRLS + Platt", "tier3_full", y_te, p_t3_irls_te, LATENCY_TIER3_MS, n_boot=400, seed=seed + 30),
        summarize_binary_model("tier3_gbt_platt", "Tier-3 Full GBT d=2 + Platt", "tier3_full", y_te, p_gbt_te, LATENCY_TIER3_MS, n_boot=400, seed=seed + 40),
    ]

    # Conformal prediction (Marginal vs Mondrian at alpha = 0.05 -> 95% target security coverage)
    conf_marg = SplitConformalGate(alpha=0.05, mondrian=False).fit(p_gbt_ca, y_ca)
    conf_mond = SplitConformalGate(alpha=0.05, mondrian=True).fit(p_gbt_ca, y_ca)
    marg_eval = conf_marg.evaluate(p_gbt_te, y_te)
    mond_eval = conf_mond.evaluate(p_gbt_te, y_te)
    _, _, mond_labels_te = conf_mond.predict_sets(p_gbt_te)

    # Also fit Mondrian on Tier-3 IRLS+Platt for live FastAPI / JS scoring
    conf_mond_irls = SplitConformalGate(alpha=0.05, mondrian=True).fit(p_t3_irls_ca, y_ca)
    live_model = {
        "irls": m_t3_irls.export_params(TIER3_FULL_COLS, sc_t3),
        "platt": {"slope": round(pl_t3_irls.slope_, 6), "bias": round(pl_t3_irls.bias_, 6)},
        "mondrian": {"q0": round(conf_mond_irls.q0_, 6), "q1": round(conf_mond_irls.q1_, 6), "alpha": 0.05},
    }

    # Asymmetric SOC cost & latency-aware 3-tier cascade
    soc_cost = evaluate_soc_cost_and_cascade(
        y_ca, y_te, p_ssl_te, p_t1_ca, p_t1_te, p_t2_ca, p_t2_te, p_gbt_ca, p_gbt_te, mond_labels_te,
    )

    # Real evasion & SSL regime shift stress tests
    def _irls_fn(X_mat: np.ndarray) -> np.ndarray:
        return pl_t3_irls.transform(m_t3_irls.predict_proba(sc_t3.transform(X_mat)))

    def _gbt_fn(X_mat: np.ndarray) -> np.ndarray:
        return pl_gbt.transform(m_t3_gbt.predict_proba(X_mat))

    evasion_out = run_evasion_and_shift_tests(
        X_t3, y, te_idx, _ssl_rule, _irls_fn, _gbt_fn, cost_thr=soc_cost["cost_optimal_threshold"], seed=seed,
    )

    # v2.0: Adversarially-hardened GBT, 3-zone SLA policy & 4-slice operational reliability audit
    m_hard_gbt, pl_hard_gbt = train_adversarially_hardened_gbt(X_t3[tr_idx], y_tr, X_t3[ca_idx], y_ca, seed=seed)

    def _hard_fn(X_mat: np.ndarray) -> np.ndarray:
        return pl_hard_gbt.transform(m_hard_gbt.predict_proba(X_mat))

    p_hard_ca = _hard_fn(X_t3[ca_idx])
    p_hard_te = _hard_fn(X_t3[te_idx])
    hardening_benchmark = benchmark_standard_vs_hardened(
        X_t3[te_idx], y_te, _gbt_fn, _hard_fn, y_ca, p_gbt_ca, p_hard_ca,
        unconstrained_std_thr=soc_cost["cost_optimal_threshold"],
    )
    slice_audit_4axis = run_4slice_operational_audit(
        X_t3[te_idx], y_te, p_gbt_te, p_hard_te,
        hardening_benchmark["t_std_sla5"], hardening_benchmark["t_hard_sla5"],
    )

    # 5-Fold Stratified CV across all 11,055 real websites
    cv_5fold = run_stratified_kfold_cv(X_t1, X_t2, X_t3, y, n_splits=5, seed=seed)

    # Holdout Permutation Importance (all 30 features)
    perm_imp = compute_permutation_importance(_irls_fn, X_t3[te_idx], y_te, TIER3_FULL_COLS, n_repeats=8, seed=seed)

    # Select one real phishing example site for Art. 13 / MITRE waterfall
    example_site = None
    for i, m in enumerate(meta_te):
        if y_te[i] == 1 and 0.72 <= p_t3_irls_te[i] <= 0.96:
            vals = {c: int(X_t3[te_idx[i], j]) for j, c in enumerate(TIER3_FULL_COLS)}
            example_site = {"site_id": int(m["site_id"]), "explanation": explain_url_live(vals, live_model)}
            break
    if example_site is None:
        vals = {c: int(X_t3[te_idx[0], j]) for j, c in enumerate(TIER3_FULL_COLS)}
        example_site = {"site_id": int(meta_te[0]["site_id"]), "explanation": explain_url_live(vals, live_model)}

    # Save anonymized holdout predictions CSV
    pred_csv = res_dir / "holdout_predictions.csv"
    with pred_csv.open("w", encoding="utf-8", newline="") as fh:
        w = csv.writer(fh)
        w.writerow(["site_id", "y_phishing", "prob_phishing", "mondrian_set", "ssl_final_state"])
        for i, m in enumerate(meta_te):
            w.writerow([m["site_id"], int(y_te[i]), round(float(p_gbt_te[i]), 4), mond_labels_te[i], int(X_t3[te_idx[i], ssl_idx])])

    # Layer 4: SHA-256 tamper-evident SQLite SOC audit ledger
    ledger_db = res_dir / "audit_ledger.sqlite"
    init_ledger(ledger_db)
    append_event(ledger_db, "DATASET_VERIFIED", "UCI-327", "PASS", {"sha256": EXPECTED_UCI327_SHA256, "rows": len(y)})
    for a in assertions:
        append_event(ledger_db, "SQL_ASSERTION", a["assertion"], "PASS" if a["passed"] else "FAIL", a)
    for m in models_summary:
        append_event(ledger_db, "MODEL_EVAL", m["model"], "RECORDED", m)
    for p in soc_cost["policies"]:
        append_event(ledger_db, "SOC_COST_POLICY", p["policy"], "RECORDED", {"cost_eur": p["total_cost_eur"], "fn": p["fn_missed_breaches"]})
    append_event(ledger_db, "CV_SUMMARY", "STRATIFIED_5FOLD", "RECORDED", {"n_models": len(cv_5fold), "n_splits": 5})
    append_event(ledger_db, "EVASION_SHIFT", "CROSS_REGIME_SSL", "RECORDED", evasion_out["ssl_regime_shift"])
    append_event(ledger_db, "EXPLAINABILITY", "PERMUTATION_30F", "RECORDED", {"top_feature": perm_imp[0]["feature"], "pr_drop": perm_imp[0]["pr_drop_mean"]})
    append_event(ledger_db, "HARDENING_AUDIT", "STD_VS_HARDENED_GBT", "RECORDED", {"t_std_sla5": hardening_benchmark["t_std_sla5"], "t_hard_sla5": hardening_benchmark["t_hard_sla5"]})
    append_event(ledger_db, "SLICE_RELIABILITY_AUDIT", "FOUR_AXIS_AUDIT", "RECORDED", {"n_axes": len(slice_audit_4axis)})
    for i in range(min(50, len(meta_te))):
        append_event(
            ledger_db, "SOC_HITL_QUEUE", f"SITE-{meta_te[i]['site_id']}",
            mond_labels_te[i], {"prob": round(float(p_gbt_te[i]), 4), "y_phishing": int(y_te[i])},
        )
    ledger_status = verify_chain(ledger_db)

    metrics: dict[str, Any] = {
        "seed": seed,
        "dataset_name": "UCI ML Repository #327 (Mohammad et al., 2012/2015, CC BY 4.0)",
        "dataset_sha256": EXPECTED_UCI327_SHA256,
        "synthetic_rows": 0,
        "n_total": int(len(y)),
        "n_phishing_total": int(np.sum(y == 1)),
        "n_legit_total": int(np.sum(y == 0)),
        "n_train": int(len(y_tr)),
        "n_cal": int(len(y_ca)),
        "n_test": int(len(y_te)),
        "sql_assertions": assertions,
        "models": models_summary,
        "gbt_raw_brier": round(brier_score(y_te, p_gbt_te_raw), 4),
        "gbt_raw_ece": round(ece_score(y_te, p_gbt_te_raw, n_bins=10), 4),
        "gbt_pava_brier": round(brier_score(y_te, p_gbt_te_pava), 4),
        "gbt_pava_ece": round(ece_score(y_te, p_gbt_te_pava, n_bins=10), 4),
        "reliability_curves": {
            "gbt_raw": reliability_curve_data(y_te, p_gbt_te_raw),
            "gbt_platt": reliability_curve_data(y_te, p_gbt_te),
            "gbt_pava": reliability_curve_data(y_te, p_gbt_te_pava),
        },
        "conformal": {"marginal": marg_eval, "mondrian": mond_eval},
        "soc_cost": soc_cost,
        "evasion_benchmarks": evasion_out["evasion_benchmarks"],
        "ssl_regime_shift": evasion_out["ssl_regime_shift"],
        "cv_5fold": cv_5fold,
        "permutation_importance": perm_imp,
        "example_site_explanation": example_site,
        "hardening_benchmark": hardening_benchmark,
        "slice_audit_4axis": slice_audit_4axis,
        "sqlite_ledger_rows": int(ledger_status["rows_checked"]),
        "sqlite_ledger_valid": bool(ledger_status["valid"]),
        "sqlite_ledger_head_hash": str(ledger_status.get("head_hash", "")),
    }

    (res_dir / "metrics.json").write_text(json.dumps(metrics, indent=2, ensure_ascii=False), encoding="utf-8")
    (res_dir / "live_model.json").write_text(json.dumps(live_model, indent=2), encoding="utf-8")

    dossier_md = generate_soc_governance_dossier(metrics, ledger_status, res_dir / "soc_ai_governance_dossier.md")

    render_overview_dashboard(metrics, a_dir / "soc_platform_overview.png")
    render_evasion_cascade_dashboard(metrics, a_dir / "soc_evasion_and_cascade.png")
    render_explainability_cv_dashboard(metrics, a_dir / "soc_explainability_cv.png")
    render_hardening_sla_dashboard(metrics, a_dir / "soc_hardening_and_sla.png")

    holdout_sample = [
        {
            "site_id": int(meta_te[i]["site_id"]),
            "y_phishing": int(y_te[i]),
            "prob_phishing": round(float(p_gbt_te[i]), 4),
            "mondrian_set": mond_labels_te[i],
            "ssl_final_state": int(X_t3[te_idx[i], ssl_idx]),
        }
        for i in range(min(150, len(meta_te)))
    ]
    build_7tab_soc_workbench(
        {
            "metrics": metrics,
            "live_model": live_model,
            "holdout_sample": holdout_sample,
            "dossier_md": dossier_md,
        },
        d_dir / "index.html",
    )
    return metrics
