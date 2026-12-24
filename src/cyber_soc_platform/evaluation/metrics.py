"""Pure-NumPy ROC-AUC, PR-AUC, Brier, ECE, reliability curves, and bootstrap CIs."""

from __future__ import annotations

from typing import Any, Callable

import numpy as np


def roc_auc(y_true: np.ndarray, probs: np.ndarray) -> float:
    y = np.asarray(y_true, dtype=int)
    p = np.asarray(probs, dtype=float)
    pos = y == 1
    neg = y == 0
    n_pos = int(np.sum(pos))
    n_neg = int(np.sum(neg))
    if n_pos == 0 or n_neg == 0:
        return 0.5
    order = np.argsort(p, kind="mergesort")
    ranks = np.empty(len(p), dtype=float)
    i = 0
    while i < len(p):
        j = i
        while j + 1 < len(p) and p[order[j + 1]] == p[order[i]]:
            j += 1
        avg_rank = 0.5 * (i + j) + 1.0
        ranks[order[i : j + 1]] = avg_rank
        i = j + 1
    sum_pos_ranks = float(np.sum(ranks[pos]))
    return float((sum_pos_ranks - n_pos * (n_pos + 1) / 2.0) / (n_pos * n_neg))


def pr_auc(y_true: np.ndarray, probs: np.ndarray) -> float:
    y = np.asarray(y_true, dtype=int)
    p = np.asarray(probs, dtype=float)
    n_pos = int(np.sum(y == 1))
    if n_pos == 0:
        return 0.0
    order = np.argsort(-p, kind="mergesort")
    y_sorted = y[order]
    tp_cum = np.cumsum(y_sorted)
    ranks = np.arange(1, len(y_sorted) + 1, dtype=float)
    prec = tp_cum / ranks
    return float(np.sum(prec[y_sorted == 1]) / n_pos)


def brier_score(y_true: np.ndarray, probs: np.ndarray) -> float:
    y = np.asarray(y_true, dtype=float)
    p = np.asarray(probs, dtype=float)
    return float(np.mean((p - y) ** 2))


def ece_score(y_true: np.ndarray, probs: np.ndarray, n_bins: int = 10) -> float:
    y = np.asarray(y_true, dtype=float)
    p = np.clip(np.asarray(probs, dtype=float), 0.0, 1.0)
    edges = np.linspace(0.0, 1.0, n_bins + 1)
    ece = 0.0
    n = len(y)
    for b in range(n_bins):
        lo, hi = edges[b], edges[b + 1]
        mask = (p >= lo) & (p <= hi if b == n_bins - 1 else p < hi)
        if np.any(mask):
            ece += (float(np.sum(mask)) / n) * abs(float(np.mean(y[mask])) - float(np.mean(p[mask])))
    return float(ece)


def reliability_curve_data(y_true: np.ndarray, probs: np.ndarray, n_bins: int = 8) -> list[dict[str, float]]:
    y = np.asarray(y_true, dtype=float)
    p = np.clip(np.asarray(probs, dtype=float), 0.0, 1.0)
    edges = np.linspace(0.0, 1.0, n_bins + 1)
    pts: list[dict[str, float]] = []
    for b in range(n_bins):
        lo, hi = edges[b], edges[b + 1]
        mask = (p >= lo) & (p <= hi if b == n_bins - 1 else p < hi)
        if int(np.sum(mask)) >= 5:
            pts.append({
                "mean_pred": round(float(np.mean(p[mask])), 4),
                "emp_rate": round(float(np.mean(y[mask])), 4),
                "n": int(np.sum(mask)),
            })
    return pts


def bootstrap_metric_ci(
    y_true: np.ndarray,
    probs: np.ndarray,
    metric_fn: Callable[[np.ndarray, np.ndarray], float],
    n_boot: int = 400,
    seed: int = 2026,
) -> dict[str, float]:
    y = np.asarray(y_true, dtype=int)
    p = np.asarray(probs, dtype=float)
    est = float(metric_fn(y, p))
    rng = np.random.default_rng(seed)
    n = len(y)
    boots = np.empty(n_boot, dtype=float)
    for b in range(n_boot):
        idx = rng.integers(0, n, size=n)
        boots[b] = metric_fn(y[idx], p[idx])
    lo, hi = np.quantile(boots, [0.025, 0.975])
    return {"est": round(est, 4), "ci_low": round(float(lo), 4), "ci_high": round(float(hi), 4)}


def summarize_binary_model(
    name: str,
    label_es: str,
    tier: str,
    y_true: np.ndarray,
    probs: np.ndarray,
    latency_ms: float,
    n_boot: int = 400,
    seed: int = 2026,
) -> dict[str, Any]:
    roc = bootstrap_metric_ci(y_true, probs, roc_auc, n_boot=n_boot, seed=seed)
    pr = bootstrap_metric_ci(y_true, probs, pr_auc, n_boot=n_boot, seed=seed + 1)
    return {
        "model": name,
        "label_es": label_es,
        "tier": tier,
        "latency_ms": latency_ms,
        "roc_auc": roc["est"],
        "roc_ci_low": roc["ci_low"],
        "roc_ci_high": roc["ci_high"],
        "pr_auc": pr["est"],
        "pr_ci_low": pr["ci_low"],
        "pr_ci_high": pr["ci_high"],
        "brier": round(brier_score(y_true, probs), 4),
        "ece": round(ece_score(y_true, probs, n_bins=10), 4),
    }
