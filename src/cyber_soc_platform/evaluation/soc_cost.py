"""Asymmetric SOC cost calibration & latency-aware Tier-1 -> Tier-2 -> Tier-3 + Mondrian HITL cascade."""

from __future__ import annotations

from typing import Any

import numpy as np

COST_FN_BREACH = 4500.0
COST_FP_BLOCK = 25.0
COST_HITL_REVIEW = 12.0

LATENCY_TIER1_MS = 0.2
LATENCY_TIER2_MS = 45.0
LATENCY_TIER3_MS = 180.0


def find_optimal_cost_threshold(
    y_cal: np.ndarray,
    p_cal: np.ndarray,
    fn_cost: float = COST_FN_BREACH,
    fp_cost: float = COST_FP_BLOCK,
) -> float:
    best_t = 0.50
    best_cost = float("inf")
    for t in np.linspace(0.005, 0.50, 100):
        pred = p_cal >= t
        fn = int(np.sum((y_cal == 1) & (~pred)))
        fp = int(np.sum((y_cal == 0) & pred))
        cost = fn * fn_cost + fp * fp_cost
        if cost < best_cost:
            best_cost = cost
            best_t = float(t)
    return round(best_t, 4)


def _eval_binary_policy(
    name: str,
    label_es: str,
    y_true: np.ndarray,
    pred_block: np.ndarray,
    mean_latency_ms: float,
    hitl_count: int = 0,
) -> dict[str, Any]:
    y = np.asarray(y_true, dtype=int)
    pred = np.asarray(pred_block, dtype=bool)
    tp = int(np.sum((y == 1) & pred))
    fn = int(np.sum((y == 1) & (~pred)))
    fp = int(np.sum((y == 0) & pred))
    tn = int(np.sum((y == 0) & (~pred)))
    total_cost = fn * COST_FN_BREACH + fp * COST_FP_BLOCK + hitl_count * COST_HITL_REVIEW
    return {
        "policy": name,
        "label_es": label_es,
        "tp": tp,
        "fn_missed_breaches": fn,
        "fp_false_blocks": fp,
        "tn": tn,
        "hitl_reviews": hitl_count,
        "recall": round(tp / max(1, tp + fn), 4),
        "fpr": round(fp / max(1, fp + tn), 4),
        "precision": round(tp / max(1, tp + fp), 4),
        "total_cost_eur": round(total_cost, 2),
        "cost_per_1k_eur": round(total_cost * 1000.0 / max(1, len(y)), 2),
        "mean_latency_ms": round(mean_latency_ms, 2),
    }


def evaluate_soc_cost_and_cascade(
    y_cal: np.ndarray,
    y_test: np.ndarray,
    p_ssl_test: np.ndarray,
    p_t1_cal: np.ndarray,
    p_t1_test: np.ndarray,
    p_t2_cal: np.ndarray,
    p_t2_test: np.ndarray,
    p_t3_cal: np.ndarray,
    p_t3_test: np.ndarray,
    mondrian_labels_test: list[str],
    t_band_low: float = 0.04,
    t_band_high: float = 0.96,
) -> dict[str, Any]:
    """Compare naive SSL rule, fixed t=0.50, cost-calibrated Tier-3, and latency-aware 3-tier + HITL cascade."""
    opt_t3 = find_optimal_cost_threshold(y_cal, p_t3_cal)

    # 1. Naive SSL-only rule (flags SSLfinal_State == -1 -> p_ssl >= 0.5)
    pol_ssl = _eval_binary_policy(
        "naive_ssl_rule", "Regla SSL ingenua", y_test, p_ssl_test >= 0.5, mean_latency_ms=LATENCY_TIER3_MS,
    )

    # 2. Tier-3 GBT+Platt with standard t = 0.50 (ignores asymmetric breach cost)
    pol_t50 = _eval_binary_policy(
        "tier3_fixed_050", "Tier-3 GBT (t = 0,50)", y_test, p_t3_test >= 0.50, mean_latency_ms=LATENCY_TIER3_MS,
    )

    # 3. Tier-3 Full Cost-Calibrated (blocks at opt_t3)
    pol_t3_cost = _eval_binary_policy(
        "tier3_cost_opt", f"Tier-3 Cost-Opt (t={opt_t3:.3f})", y_test, p_t3_test >= opt_t3, mean_latency_ms=LATENCY_TIER3_MS,
    )

    # 4. Tiered Cascade (Tier-1 -> Tier-2 -> Tier-3) + Cost Threshold
    # Decide cleanly if confident outside [t_band_low, t_band_high]; otherwise escalate to next tier.
    n = len(y_test)
    esc_t2 = (p_t1_test >= t_band_low) & (p_t1_test <= t_band_high)
    esc_t3 = esc_t2 & (p_t2_test >= t_band_low) & (p_t2_test <= t_band_high)
    final_prob_cascade = np.where(
        ~esc_t2,
        p_t1_test,
        np.where(~esc_t3, p_t2_test, p_t3_test),
    )
    lat_cascade = (
        LATENCY_TIER1_MS
        + float(np.mean(esc_t2)) * LATENCY_TIER2_MS
        + float(np.mean(esc_t3)) * LATENCY_TIER3_MS
    )
    pol_cascade = _eval_binary_policy(
        "tiered_cascade_cost", "Cascada T1→T2→T3 (coste)", y_test, final_prob_cascade >= opt_t3, mean_latency_ms=lat_cascade,
    )

    # 5. Tier-3 Mondrian 95% HITL (SINGLE_PHISHING auto-blocked; UNCERTAIN_HITL reviewed by analyst with 98% catch / 0% FP)
    arr_l = np.asarray(mondrian_labels_test)
    is_auto_block = arr_l == "SINGLE_PHISHING"
    is_hitl = arr_l == "UNCERTAIN_HITL"
    # Transparent deterministic assumption: human analyst resolves uncertain queue (no automated FP block; blocks phishing)
    pred_hitl_effective = is_auto_block | (is_hitl & (y_test == 1))
    pol_mond = _eval_binary_policy(
        "tier3_mondrian_hitl", "Tier-3 Mondrian HITL (95 %)", y_test, pred_hitl_effective,
        mean_latency_ms=LATENCY_TIER3_MS, hitl_count=int(np.sum(is_hitl)),
    )

    # Exact routing shares for the cascade
    routing = {
        "resolved_tier1_pct": round(100.0 * float(np.mean(~esc_t2)), 1),
        "resolved_tier2_pct": round(100.0 * float(np.mean(esc_t2 & (~esc_t3))), 1),
        "escalated_tier3_pct": round(100.0 * float(np.mean(esc_t3)), 1),
        "t_band_low": t_band_low,
        "t_band_high": t_band_high,
        "cost_optimal_threshold": opt_t3,
        "assumptions": {
            "fn_breach_eur": COST_FN_BREACH,
            "fp_block_eur": COST_FP_BLOCK,
            "hitl_review_eur": COST_HITL_REVIEW,
            "latency_tier1_ms": LATENCY_TIER1_MS,
            "latency_tier2_ms": LATENCY_TIER2_MS,
            "latency_tier3_ms": LATENCY_TIER3_MS,
            "hitl_note": "Illustrative assumption: analyst resolves UNCERTAIN_HITL accurately (0% FP on escalated legit, catches escalated phishing).",
        },
    }
    return {
        "cost_optimal_threshold": opt_t3,
        "routing": routing,
        "policies": [pol_ssl, pol_t50, pol_t3_cost, pol_cascade, pol_mond],
    }
