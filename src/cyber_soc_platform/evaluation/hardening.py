"""Adversarial telemetry-dropout GBT hardening, 3-zone SLA calibration & 4-slice operational audit."""

from __future__ import annotations

from typing import Any, Callable

import numpy as np

from ..data.ingest import TIER3_FULL_COLS
from ..models.gbt import PureNumPyGBT
from ..models.linear import PlattCalibrator
from .metrics import brier_score, ece_score, pr_auc, roc_auc
from .soc_cost import COST_FN_BREACH, COST_FP_BLOCK, COST_HITL_REVIEW


def train_adversarially_hardened_gbt(
    X_tr: np.ndarray,
    y_tr: np.ndarray,
    X_ca: np.ndarray,
    y_ca: np.ndarray,
    seed: int = 2026,
) -> tuple[PureNumPyGBT, PlattCalibrator]:
    """Train GBT on clean + 30% HTTPS-evasion + 30% Zero-Day reputation-masked data."""
    rng = np.random.default_rng(seed)
    idx_map = {c: i for i, c in enumerate(TIER3_FULL_COLS)}
    n = len(y_tr)

    # 30% HTTPS valid-cert evasion augmentation (applied to phishing rows in subsample)
    n_https = int(round(0.30 * n))
    h_idx = rng.choice(n, size=n_https, replace=False)
    X_https = X_tr[h_idx].copy()
    y_https = y_tr[h_idx].copy()
    phish_h = y_https == 1
    for col in ("SSLfinal_State", "HTTPS_token", "URL_Length"):
        X_https[phish_h, idx_map[col]] = 1.0

    # 30% Zero-Day reputation blind-spot augmentation (all rows in subsample)
    n_zd = int(round(0.30 * n))
    z_idx = rng.choice(n, size=n_zd, replace=False)
    X_zd = X_tr[z_idx].copy()
    y_zd = y_tr[z_idx].copy()
    for col in ("web_traffic", "Google_Index", "Page_Rank", "age_of_domain", "DNSRecord"):
        X_zd[:, idx_map[col]] = -1.0

    X_aug = np.vstack([X_tr, X_https, X_zd])
    y_aug = np.concatenate([y_tr, y_https, y_zd])

    model = PureNumPyGBT(n_estimators=45, learning_rate=0.14, max_depth=2, lambda_l2=5.0).fit(X_aug, y_aug)
    cal = PlattCalibrator().fit(model.predict_proba(X_ca), y_ca)
    return model, cal


def find_fpr_capped_threshold(y_cal: np.ndarray, p_cal: np.ndarray, max_fpr: float = 0.05) -> float:
    """Return lowest threshold on clean calibration split meeting FPR <= max_fpr."""
    y = np.asarray(y_cal, dtype=int)
    p = np.asarray(p_cal, dtype=float)
    neg = y == 0
    best_t = 0.99
    for t in np.linspace(0.01, 0.99, 197):
        fpr = float(np.mean(p[neg] >= t)) if np.any(neg) else 0.0
        if fpr <= max_fpr:
            best_t = float(t)
            break
    return round(best_t, 4)


def calibrate_sla_3zone_policy(
    y_cal: np.ndarray,
    p_cal: np.ndarray,
    y_eval: np.ndarray,
    p_eval: np.ndarray,
    max_auto_fpr: float = 0.03,
    max_hitl_rate: float = 0.10,
) -> dict[str, Any]:
    """3-zone SLA policy: Auto-Allow (< t_allow), HITL ([t_allow, t_block)), Auto-Block (>= t_block)."""
    t_block = find_fpr_capped_threshold(y_cal, p_cal, max_fpr=max_auto_fpr)
    below = p_cal[p_cal < t_block]
    # Pick t_allow so [t_allow, t_block) covers at most max_hitl_rate of total calibration traffic
    target_hitl_n = max(1, int(np.floor(max_hitl_rate * len(p_cal))))
    if len(below) <= target_hitl_n:
        t_allow = 0.0
    else:
        sorted_below = np.sort(below)
        t_allow = float(sorted_below[-target_hitl_n])
    t_allow = round(min(t_allow, t_block), 4)

    ye = np.asarray(y_eval, dtype=int)
    pe = np.asarray(p_eval, dtype=float)
    auto_block = pe >= t_block
    hitl = (pe >= t_allow) & (pe < t_block)
    auto_allow = pe < t_allow

    fp_auto = int(np.sum((ye == 0) & auto_block))
    fn_missed = int(np.sum((ye == 1) & auto_allow))
    tp_auto = int(np.sum((ye == 1) & auto_block))
    tp_hitl = int(np.sum((ye == 1) & hitl))
    n_hitl = int(np.sum(hitl))
    neg_total = max(1, int(np.sum(ye == 0)))
    pos_total = max(1, int(np.sum(ye == 1)))
    total_cost = fn_missed * COST_FN_BREACH + fp_auto * COST_FP_BLOCK + n_hitl * COST_HITL_REVIEW

    return {
        "t_allow": t_allow,
        "t_block": t_block,
        "max_auto_fpr_target": max_auto_fpr,
        "max_hitl_rate_target": max_hitl_rate,
        "auto_block_count": int(np.sum(auto_block)),
        "hitl_count": n_hitl,
        "auto_allow_count": int(np.sum(auto_allow)),
        "hitl_rate": round(n_hitl / max(1, len(ye)), 4),
        "auto_fpr": round(fp_auto / neg_total, 4),
        "auto_recall": round(tp_auto / pos_total, 4),
        "effective_recall": round((tp_auto + tp_hitl) / pos_total, 4),
        "fn_missed_breaches": fn_missed,
        "fp_false_blocks": fp_auto,
        "total_cost_eur": round(total_cost, 2),
    }


def benchmark_standard_vs_hardened(
    X_te: np.ndarray,
    y_te: np.ndarray,
    std_fn: Callable[[np.ndarray], np.ndarray],
    hard_fn: Callable[[np.ndarray], np.ndarray],
    y_ca: np.ndarray,
    p_std_ca: np.ndarray,
    p_hard_ca: np.ndarray,
    unconstrained_std_thr: float = 0.02,
) -> dict[str, Any]:
    """Compare Standard GBT vs Adversarially-Hardened GBT under Clean, HTTPS Evasion & Zero-Day Blind-Spot."""
    idx_map = {c: i for i, c in enumerate(TIER3_FULL_COLS)}
    t_std_sla = find_fpr_capped_threshold(y_ca, p_std_ca, max_fpr=0.05)
    t_hard_sla = find_fpr_capped_threshold(y_ca, p_hard_ca, max_fpr=0.05)

    X_https = X_te.copy()
    phish_mask = y_te == 1
    for col in ("SSLfinal_State", "HTTPS_token", "URL_Length"):
        X_https[phish_mask, idx_map[col]] = 1.0

    X_zd = X_te.copy()
    for col in ("web_traffic", "Google_Index", "Page_Rank", "age_of_domain", "DNSRecord"):
        X_zd[:, idx_map[col]] = -1.0

    def _eval_one(scenario: str, label_es: str, model_key: str, model_label: str, X_ev: np.ndarray, fn: Callable[[np.ndarray], np.ndarray], thr: float) -> dict[str, Any]:
        probs = fn(X_ev)
        pred = probs >= thr
        tp = int(np.sum((y_te == 1) & pred))
        fn_c = int(np.sum((y_te == 1) & (~pred)))
        fp_c = int(np.sum((y_te == 0) & pred))
        cost = fn_c * COST_FN_BREACH + fp_c * COST_FP_BLOCK
        return {
            "scenario": scenario,
            "label_es": label_es,
            "model": model_key,
            "model_label": model_label,
            "threshold": round(thr, 4),
            "roc_auc": round(roc_auc(y_te, probs), 4),
            "pr_auc": round(pr_auc(y_te, probs), 4),
            "brier": round(brier_score(y_te, probs), 4),
            "ece": round(ece_score(y_te, probs, n_bins=10), 4),
            "recall": round(tp / max(1, tp + fn_c), 4),
            "fpr": round(fp_c / max(1, int(np.sum(y_te == 0))), 4),
            "fn_missed_breaches": fn_c,
            "fp_false_blocks": fp_c,
            "total_cost_eur": round(cost, 2),
        }

    rows: list[dict[str, Any]] = []
    for sc, lbl, X_ev in [
        ("clean", "Holdout real limpio", X_te),
        ("https_evasion", "Evasión HTTPS válido", X_https),
        ("zeroday_blind", "Punto ciego Zero-Day", X_zd),
    ]:
        rows.append(_eval_one(sc, lbl, "standard_gbt_sla5", "GBT estándar (SLA 5 %)", X_ev, std_fn, t_std_sla))
        rows.append(_eval_one(sc, lbl, "hardened_gbt_sla5", "GBT hardened (SLA 5 %)", X_ev, hard_fn, t_hard_sla))

    zd_unconstrained = _eval_one(
        "zeroday_blind", "Punto ciego Zero-Day", "standard_gbt_t020", "GBT estándar (t*=0.020)",
        X_zd, std_fn, unconstrained_std_thr,
    )

    p_std_te = std_fn(X_te)
    p_hard_te = hard_fn(X_te)
    sla_std = calibrate_sla_3zone_policy(y_ca, p_std_ca, y_te, p_std_te, max_auto_fpr=0.03, max_hitl_rate=0.10)
    sla_hard = calibrate_sla_3zone_policy(y_ca, p_hard_ca, y_te, p_hard_te, max_auto_fpr=0.03, max_hitl_rate=0.10)

    return {
        "t_std_sla5": t_std_sla,
        "t_hard_sla5": t_hard_sla,
        "unconstrained_std_thr": unconstrained_std_thr,
        "rows": rows,
        "zeroday_unconstrained_baseline": zd_unconstrained,
        "sla_3zone_standard": sla_std,
        "sla_3zone_hardened": sla_hard,
    }


def run_4slice_operational_audit(
    X_te: np.ndarray,
    y_te: np.ndarray,
    p_std_te: np.ndarray,
    p_hard_te: np.ndarray,
    t_std_sla: float,
    t_hard_sla: float,
) -> list[dict[str, Any]]:
    """Audit Standard vs Hardened GBT reliability across 4 real operational website slices."""
    idx_map = {c: i for i, c in enumerate(TIER3_FULL_COLS)}
    specs = [
        ("ssl_regime", "Régimen SSL", "SSLfinal_State", "SSL válido (+1)", "Sin SSL válido (-1/0)"),
        ("url_length", "Longitud de URL", "URL_Length", "URL corta (+1)", "URL larga/susp. (-1/0)"),
        ("web_traffic", "Tráfico web", "web_traffic", "Tráfico alto (+1)", "Tráfico bajo/nulo (-1/0)"),
        ("subdomains", "Subdominios", "having_Sub_Domain", "Sin exceso (+1)", "Multi-subdominio (-1/0)"),
    ]
    out: list[dict[str, Any]] = []
    for axis, label_es, col, name_pos, name_neg in specs:
        col_vals = X_te[:, idx_map[col]]
        groups: list[dict[str, Any]] = []
        for mask, gname in [(col_vals == 1, name_pos), (col_vals != 1, name_neg)]:
            yg = y_te[mask]
            ps = p_std_te[mask]
            ph = p_hard_te[mask]
            pos = yg == 1
            neg = yg == 0
            std_rec = float(np.mean(ps[pos] >= t_std_sla)) if np.any(pos) else 0.0
            std_fpr = float(np.mean(ps[neg] >= t_std_sla)) if np.any(neg) else 0.0
            hard_rec = float(np.mean(ph[pos] >= t_hard_sla)) if np.any(pos) else 0.0
            hard_fpr = float(np.mean(ph[neg] >= t_hard_sla)) if np.any(neg) else 0.0
            groups.append({
                "group": gname,
                "n": int(np.sum(mask)),
                "base_rate": round(float(np.mean(yg)), 4),
                "std_recall": round(std_rec, 4),
                "std_fpr": round(std_fpr, 4),
                "std_fnr": round(1.0 - std_rec, 4),
                "std_ece": round(ece_score(yg, ps, n_bins=8), 4),
                "hard_recall": round(hard_rec, 4),
                "hard_fpr": round(hard_fpr, 4),
                "hard_fnr": round(1.0 - hard_rec, 4),
                "hard_ece": round(ece_score(yg, ph, n_bins=8), 4),
            })
        out.append({
            "axis": axis,
            "label_es": label_es,
            "std_max_fpr_gap": round(abs(groups[0]["std_fpr"] - groups[1]["std_fpr"]), 4),
            "hard_max_fpr_gap": round(abs(groups[0]["hard_fpr"] - groups[1]["hard_fpr"]), 4),
            "std_max_fnr_gap": round(abs(groups[0]["std_fnr"] - groups[1]["std_fnr"]), 4),
            "hard_max_fnr_gap": round(abs(groups[0]["hard_fnr"] - groups[1]["hard_fnr"]), 4),
            "groups": groups,
        })
    return out
