"""Pure-NumPy Standardizer, IRLS L2 Logistic Regression, Platt Sigmoid & PAVA Isotonic."""

from __future__ import annotations

from typing import Any

import numpy as np


def _sigmoid(z: np.ndarray) -> np.ndarray:
    zc = np.clip(z, -35.0, 35.0)
    return 1.0 / (1.0 + np.exp(-zc))


def _logit(p: np.ndarray) -> np.ndarray:
    pc = np.clip(p, 1e-6, 1.0 - 1e-6)
    return np.log(pc / (1.0 - pc))


class Standardizer:
    def __init__(self) -> None:
        self.mean_: np.ndarray | None = None
        self.std_: np.ndarray | None = None

    def fit(self, X: np.ndarray) -> "Standardizer":
        arr = np.asarray(X, dtype=float)
        self.mean_ = arr.mean(axis=0)
        std = arr.std(axis=0)
        self.std_ = np.where(std < 1e-8, 1.0, std)
        return self

    def transform(self, X: np.ndarray) -> np.ndarray:
        assert self.mean_ is not None and self.std_ is not None
        return (np.asarray(X, dtype=float) - self.mean_) / self.std_

    def fit_transform(self, X: np.ndarray) -> np.ndarray:
        return self.fit(X).transform(X)


class IRLSL2Logistic:
    """L2-regularized binary logistic regression via Newton-Raphson IRLS."""

    def __init__(self, l2: float = 2.0, max_iter: int = 35, tol: float = 1e-6) -> None:
        self.l2 = l2
        self.max_iter = max_iter
        self.tol = tol
        self.weights_: np.ndarray | None = None
        self.intercept_: float = 0.0
        self.n_iter_: int = 0

    def fit(self, X: np.ndarray, y: np.ndarray) -> "IRLSL2Logistic":
        arr = np.asarray(X, dtype=float)
        yv = np.asarray(y, dtype=float)
        n, d = arr.shape
        Xb = np.hstack([np.ones((n, 1)), arr])
        beta = np.zeros(d + 1, dtype=float)
        reg = np.eye(d + 1, dtype=float) * self.l2
        reg[0, 0] = 0.0

        for it in range(1, self.max_iter + 1):
            p = _sigmoid(Xb @ beta)
            w = np.clip(p * (1.0 - p), 1e-6, 0.25)
            grad = Xb.T @ (p - yv) + reg @ beta
            H = (Xb * w[:, None]).T @ Xb + reg + np.eye(d + 1) * 1e-8
            step = np.linalg.solve(H, grad)
            beta -= step
            self.n_iter_ = it
            if float(np.max(np.abs(step))) < self.tol:
                break

        self.intercept_ = float(beta[0])
        self.weights_ = beta[1:].copy()
        return self

    def predict_proba(self, X: np.ndarray) -> np.ndarray:
        assert self.weights_ is not None
        z = np.asarray(X, dtype=float) @ self.weights_ + self.intercept_
        return _sigmoid(z)

    def export_params(self, feature_names: list[str], scaler: Standardizer) -> dict[str, Any]:
        assert self.weights_ is not None and scaler.mean_ is not None and scaler.std_ is not None
        return {
            "features": feature_names,
            "mean": [round(float(v), 6) for v in scaler.mean_],
            "std": [round(float(v), 6) for v in scaler.std_],
            "weights": [round(float(v), 6) for v in self.weights_],
            "intercept": round(float(self.intercept_), 6),
        }


class PlattCalibrator:
    """2-parameter Platt sigmoid calibration fitted on log-odds via IRLS."""

    def __init__(self, l2: float = 0.01) -> None:
        self.l2 = l2
        self.slope_: float = 1.0
        self.bias_: float = 0.0

    def fit(self, probs: np.ndarray, y: np.ndarray) -> "PlattCalibrator":
        z = _logit(np.asarray(probs, dtype=float)).reshape(-1, 1)
        mdl = IRLSL2Logistic(l2=self.l2, max_iter=30, tol=1e-7).fit(z, y)
        self.slope_ = float(mdl.weights_[0]) if mdl.weights_ is not None else 1.0
        self.bias_ = float(mdl.intercept_)
        return self

    def transform(self, probs: np.ndarray) -> np.ndarray:
        z = _logit(np.asarray(probs, dtype=float))
        return _sigmoid(self.slope_ * z + self.bias_)


class PAVAIsoCalibrator:
    """Pure-NumPy Pool Adjacent Violators Algorithm (isotonic probability calibration)."""

    def __init__(self) -> None:
        self.x_knots_: np.ndarray | None = None
        self.y_knots_: np.ndarray | None = None

    def fit(self, probs: np.ndarray, y: np.ndarray) -> "PAVAIsoCalibrator":
        p = np.asarray(probs, dtype=float)
        yv = np.asarray(y, dtype=float)
        order = np.argsort(p, kind="mergesort")
        xs = p[order]
        ys = yv[order]

        blocks: list[list[float]] = []
        for xi, yi in zip(xs, ys):
            blocks.append([float(yi), 1.0, float(xi), float(xi)])
            while len(blocks) >= 2:
                prev_mean = blocks[-2][0] / blocks[-2][1]
                cur_mean = blocks[-1][0] / blocks[-1][1]
                if prev_mean <= cur_mean:
                    break
                last = blocks.pop()
                blocks[-1][0] += last[0]
                blocks[-1][1] += last[1]
                blocks[-1][3] = last[3]

        knots_x: list[float] = []
        knots_y: list[float] = []
        for sum_y, cnt, x_lo, x_hi in blocks:
            val = float(np.clip(sum_y / cnt, 1e-4, 1.0 - 1e-4))
            knots_x.append(0.5 * (x_lo + x_hi))
            knots_y.append(val)
        self.x_knots_ = np.asarray(knots_x, dtype=float)
        self.y_knots_ = np.asarray(knots_y, dtype=float)
        return self

    def transform(self, probs: np.ndarray) -> np.ndarray:
        assert self.x_knots_ is not None and self.y_knots_ is not None
        p = np.asarray(probs, dtype=float)
        return np.interp(p, self.x_knots_, self.y_knots_)
