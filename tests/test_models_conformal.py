"""Tests for pure-NumPy IRLS, GBT, Platt/PAVA calibration & 95% Mondrian Conformal gate."""

from __future__ import annotations

import numpy as np

from cyber_soc_platform.evaluation.metrics import bootstrap_metric_ci, roc_auc
from cyber_soc_platform.models.conformal import SplitConformalGate
from cyber_soc_platform.models.gbt import PureNumPyGBT
from cyber_soc_platform.models.linear import IRLSL2Logistic, PAVAIsoCalibrator, PlattCalibrator, Standardizer


def test_irls_gbt_and_calibration_monotonicity() -> None:
    rng = np.random.default_rng(7)
    X = rng.choice([-1.0, 0.0, 1.0], size=(400, 6))
    y = ((X[:, 0] - 0.8 * X[:, 1] + 0.3 * X[:, 2]) < 0.0).astype(int)

    sc = Standardizer()
    m = IRLSL2Logistic(l2=1.0).fit(sc.fit_transform(X[:260]), y[:260])
    p_cal = m.predict_proba(sc.transform(X[260:330]))
    p_te = m.predict_proba(sc.transform(X[330:]))
    assert roc_auc(y[330:], p_te) > 0.80

    pl = PlattCalibrator().fit(p_cal, y[260:330])
    pv = PAVAIsoCalibrator().fit(p_cal, y[260:330])
    grid = np.linspace(0.05, 0.95, 20)
    assert np.all(np.diff(pl.transform(grid)) >= -1e-6)
    assert np.all(np.diff(pv.transform(grid)) >= -1e-6)

    gbt = PureNumPyGBT(n_estimators=20, max_depth=2).fit(X[:260], y[:260])
    assert roc_auc(y[330:], gbt.predict_proba(X[330:])) > 0.80


def test_mondrian_conformal_95_coverage() -> None:
    rng = np.random.default_rng(11)
    y = np.concatenate([np.zeros(1000, dtype=int), np.ones(1000, dtype=int)])
    p = np.where(y == 1, rng.uniform(0.45, 0.99, 2000), rng.uniform(0.01, 0.55, 2000))
    idx = rng.permutation(2000)
    y, p = y[idx], p[idx]

    gate = SplitConformalGate(alpha=0.05, mondrian=True).fit(p[:1000], y[:1000])
    ev = gate.evaluate(p[1000:], y[1000:])
    assert ev["phishing_coverage_y1"] >= 0.92
    assert ev["legit_coverage_y0"] >= 0.92
    assert ev["empty_count"] == 0


def test_bootstrap_ci_bounds() -> None:
    y = np.asarray([0, 0, 0, 1, 1, 1] * 20)
    p = np.where(y == 1, 0.8, 0.2)
    ci = bootstrap_metric_ci(y, p, roc_auc, n_boot=100, seed=42)
    assert ci["ci_low"] <= ci["est"] <= ci["ci_high"]
    assert ci["est"] == 1.0
