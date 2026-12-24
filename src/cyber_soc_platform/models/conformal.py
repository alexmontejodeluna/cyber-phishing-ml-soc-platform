"""Marginal & Class-Conditional Mondrian Split Conformal Prediction for SOC HITL routing."""

from __future__ import annotations

import math
from typing import Any

import numpy as np


def _finite_sample_quantile(scores: np.ndarray, alpha: float) -> float:
    n = len(scores)
    if n == 0:
        return 1.0
    level = min(1.0, math.ceil((n + 1) * (1.0 - alpha)) / n)
    return float(np.quantile(scores, level, method="higher"))


class SplitConformalGate:
    """Distribution-free prediction sets: SINGLE_PHISHING {1}, SINGLE_LEGIT {0}, UNCERTAIN_HITL {0,1}."""

    def __init__(self, alpha: float = 0.05, mondrian: bool = True) -> None:
        self.alpha = alpha
        self.mondrian = mondrian
        self.q0_: float = 1.0
        self.q1_: float = 1.0

    def fit(self, probs_cal: np.ndarray, y_cal: np.ndarray) -> "SplitConformalGate":
        p = np.asarray(probs_cal, dtype=float)
        y = np.asarray(y_cal, dtype=int)
        if not self.mondrian:
            scores = np.where(y == 1, 1.0 - p, p)
            q = _finite_sample_quantile(scores, self.alpha)
            self.q0_ = q
            self.q1_ = q
        else:
            s0 = p[y == 0]
            s1 = 1.0 - p[y == 1]
            self.q0_ = _finite_sample_quantile(s0, self.alpha)
            self.q1_ = _finite_sample_quantile(s1, self.alpha)
        return self

    def predict_sets(self, probs: np.ndarray) -> tuple[np.ndarray, np.ndarray, list[str]]:
        p = np.asarray(probs, dtype=float)
        in_0 = p <= self.q0_
        in_1 = (1.0 - p) <= self.q1_
        labels: list[str] = []
        for c0, c1 in zip(in_0, in_1):
            if c1 and not c0:
                labels.append("SINGLE_PHISHING")
            elif c0 and not c1:
                labels.append("SINGLE_LEGIT")
            elif c0 and c1:
                labels.append("UNCERTAIN_HITL")
            else:
                labels.append("EMPTY")
        return in_0, in_1, labels

    def evaluate(self, probs: np.ndarray, y_true: np.ndarray) -> dict[str, Any]:
        y = np.asarray(y_true, dtype=int)
        in_0, in_1, labels = self.predict_sets(probs)
        covered = np.where(y == 1, in_1, in_0)
        cov_all = float(np.mean(covered))
        cov_y1 = float(np.mean(in_1[y == 1])) if np.any(y == 1) else 0.0
        cov_y0 = float(np.mean(in_0[y == 0])) if np.any(y == 0) else 0.0

        arr_l = np.asarray(labels)
        n_phish = int(np.sum(arr_l == "SINGLE_PHISHING"))
        n_legit = int(np.sum(arr_l == "SINGLE_LEGIT"))
        n_hitl = int(np.sum(arr_l == "UNCERTAIN_HITL"))
        n_empty = int(np.sum(arr_l == "EMPTY"))

        p_prec = float(np.mean(y[arr_l == "SINGLE_PHISHING"] == 1)) if n_phish > 0 else 0.0
        l_prec = float(np.mean(y[arr_l == "SINGLE_LEGIT"] == 0)) if n_legit > 0 else 0.0

        return {
            "method": "mondrian_conformal" if self.mondrian else "marginal_conformal",
            "alpha": self.alpha,
            "target_coverage": round(1.0 - self.alpha, 3),
            "q0": round(self.q0_, 4),
            "q1": round(self.q1_, 4),
            "overall_coverage": round(cov_all, 4),
            "phishing_coverage_y1": round(cov_y1, 4),
            "legit_coverage_y0": round(cov_y0, 4),
            "hitl_abstention_rate": round(n_hitl / len(y), 4),
            "single_phishing_count": n_phish,
            "single_legit_count": n_legit,
            "uncertain_hitl_count": n_hitl,
            "empty_count": n_empty,
            "single_phishing_precision": round(p_prec, 4),
            "single_legit_precision": round(l_prec, 4),
        }
