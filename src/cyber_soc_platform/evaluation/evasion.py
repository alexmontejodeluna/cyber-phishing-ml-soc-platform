"""Adversarial evasion & cross-regime SSL shift stress tests on real UCI #327 websites."""

from __future__ import annotations

from typing import Any, Callable

import numpy as np

from ..data.ingest import TIER3_FULL_COLS
from ..models.gbt import PureNumPyGBT
from ..models.linear import PlattCalibrator
from .metrics import brier_score, ece_score, pr_auc, roc_auc
from .soc_cost import COST_FN_BREACH


def run_evasion_and_shift_tests(
    X_full: np.ndarray,
    y: np.ndarray,
    te_idx: np.ndarray,
    ssl_fn: Callable[[np.ndarray], np.ndarray],
    irls_fn: Callable[[np.ndarray], np.ndarray],
    gbt_fn: Callable[[np.ndarray], np.ndarray],
    cost_thr: float,
    seed: int = 2026,
) -> dict[str, Any]:
    """Run HTTPS phishing evasion, Zero-Day reputation blind-spot, and cross-regime SSL shift."""
    X_te = X_full[te_idx]
    y_te = y[te_idx]
    idx_map = {name: i for i, name in enumerate(TIER3_FULL_COLS)}

    # 1. HTTPS Phishing Evasion: simulate attackers adopting valid HTTPS certs & clean URL tokens
    X_https = X_te.copy()
    phish_mask = y_te == 1
    for col in ("SSLfinal_State", "HTTPS_token", "URL_Length"):
        X_https[phish_mask, idx_map[col]] = 1.0

    # 2. Zero-Day Reputation Blind-Spot: fresh domains unseen by external threat/reputation feeds
    X_zd = X_te.copy()
    for col in ("web_traffic", "Google_Index", "Page_Rank", "age_of_domain", "DNSRecord"):
        X_zd[:, idx_map[col]] = -1.0

    def _eval_scenario(
        scenario: str,
        label_es: str,
        X_eval: np.ndarray,
        fn: Callable[[np.ndarray], np.ndarray],
        model_label: str,
        thr: float,
    ) -> dict[str, Any]:
        probs = fn(X_eval)
        preds = probs >= thr
        tp = int(np.sum((y_te == 1) & preds))
        fn_cnt = int(np.sum((y_te == 1) & (~preds)))
        fp_cnt = int(np.sum((y_te == 0) & preds))
        return {
            "scenario": scenario,
            "label_es": label_es,
            "model": model_label,
            "threshold": round(thr, 4),
            "roc_auc": round(roc_auc(y_te, probs), 4),
            "pr_auc": round(pr_auc(y_te, probs), 4),
            "recall": round(tp / max(1, tp + fn_cnt), 4),
            "fpr": round(fp_cnt / max(1, int(np.sum(y_te == 0))), 4),
            "missed_breaches": fn_cnt,
            "breach_cost_eur": round(fn_cnt * COST_FN_BREACH, 2),
        }

    evasion_rows = [
        # Baseline clean holdout
        _eval_scenario("clean", "Holdout real limpio", X_te, ssl_fn, "Regla SSL ingenua", 0.5),
        _eval_scenario("clean", "Holdout real limpio", X_te, irls_fn, "Tier-3 IRLS + Platt", cost_thr),
        _eval_scenario("clean", "Holdout real limpio", X_te, gbt_fn, "Tier-3 GBT + Platt", cost_thr),
        # HTTPS phishing evasion
        _eval_scenario("https_evasion", "Evasión HTTPS válido (y=1)", X_https, ssl_fn, "Regla SSL ingenua", 0.5),
        _eval_scenario("https_evasion", "Evasión HTTPS válido (y=1)", X_https, irls_fn, "Tier-3 IRLS + Platt", cost_thr),
        _eval_scenario("https_evasion", "Evasión HTTPS válido (y=1)", X_https, gbt_fn, "Tier-3 GBT + Platt", cost_thr),
        # Zero-Day reputation blind-spot
        _eval_scenario("zeroday_blind", "Punto ciego Zero-Day (sin rep.)", X_zd, ssl_fn, "Regla SSL ingenua", 0.5),
        _eval_scenario("zeroday_blind", "Punto ciego Zero-Day (sin rep.)", X_zd, irls_fn, "Tier-3 IRLS + Platt", cost_thr),
        _eval_scenario("zeroday_blind", "Punto ciego Zero-Day (sin rep.)", X_zd, gbt_fn, "Tier-3 GBT + Platt", cost_thr),
    ]

    # 3. Cross-Regime SSL Shift: train on non-HTTPS/suspicious (SSL != 1) -> eval on valid HTTPS (SSL == 1)
    # Wait: check prevalence in both regimes so shift test is strictly informative & real!
    ssl_col = X_full[:, idx_map["SSLfinal_State"]]
    src_idx = np.where(ssl_col != 1)[0]
    tgt_idx = np.where(ssl_col == 1)[0]
    rng = np.random.default_rng(seed)
    rng.shuffle(tgt_idx)
    n_recal = 500
    recal_idx = tgt_idx[:n_recal]
    eval_idx = tgt_idx[n_recal:]

    # Train GBT on non-valid-SSL sites (excluding SSLfinal_State would be redundant since it's constant-ish, keep all)
    gbt_shift = PureNumPyGBT(n_estimators=40, learning_rate=0.14, max_depth=2, lambda_l2=5.0).fit(
        X_full[src_idx], y[src_idx],
    )
    p_recal_raw = gbt_shift.predict_proba(X_full[recal_idx])
    p_eval_raw = gbt_shift.predict_proba(X_full[eval_idx])
    pl_shift = PlattCalibrator().fit(p_recal_raw, y[recal_idx])
    p_eval_cal = pl_shift.transform(p_eval_raw)

    frz_ece = ece_score(y[eval_idx], p_eval_raw, n_bins=10)
    cal_ece = ece_score(y[eval_idx], p_eval_cal, n_bins=10)
    ece_red = 100.0 * (frz_ece - cal_ece) / max(1e-6, frz_ece)

    ssl_shift = {
        "scenario": "cross_regime_ssl_shift",
        "label_es": "Cambio de régimen SSL (Sin HTTPS válido → Con HTTPS válido)",
        "n_train": int(len(src_idx)),
        "train_phishing_rate": round(float(np.mean(y[src_idx])), 4),
        "n_recal_window": n_recal,
        "n_eval_holdout": int(len(eval_idx)),
        "target_phishing_rate": round(float(np.mean(y[eval_idx])), 4),
        "frozen_roc_auc": round(roc_auc(y[eval_idx], p_eval_raw), 4),
        "frozen_pr_auc": round(pr_auc(y[eval_idx], p_eval_raw), 4),
        "frozen_brier": round(brier_score(y[eval_idx], p_eval_raw), 4),
        "frozen_ece": round(frz_ece, 4),
        "platt_roc_auc": round(roc_auc(y[eval_idx], p_eval_cal), 4),
        "platt_pr_auc": round(pr_auc(y[eval_idx], p_eval_cal), 4),
        "platt_brier": round(brier_score(y[eval_idx], p_eval_cal), 4),
        "platt_ece": round(cal_ece, 4),
        "ece_reduction_pct": round(ece_red, 1),
    }

    return {
        "evasion_benchmarks": evasion_rows,
        "ssl_regime_shift": ssl_shift,
    }
