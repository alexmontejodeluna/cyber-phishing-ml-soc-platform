"""Tests for 5-fold stratified CV (n=11,055), 30-feature permutation importance & exact log-odds invariant."""

from __future__ import annotations

import json
from pathlib import Path

from cyber_soc_platform.api.app import WebsiteFeaturesRequest
from cyber_soc_platform.evaluation.explain import explain_url_live


def test_5fold_cv_saved_and_stable() -> None:
    m = json.loads(Path("results/metrics.json").read_text(encoding="utf-8"))
    cvs = m["cv_5fold"]
    assert len(cvs) == 5
    for c in cvs:
        assert c["n_splits"] == 5
        assert len(c["fold_rocs"]) == 5
        assert c["roc_mean"] > 0.70
        assert 0.0 <= c["roc_std"] < 0.08


def test_permutation_importance_30_features() -> None:
    m = json.loads(Path("results/metrics.json").read_text(encoding="utf-8"))
    imp = m["permutation_importance"]
    assert len(imp) == 30
    assert imp[0]["pr_drop_mean"] > 0.02
    assert imp[0]["pr_drop_mean"] >= imp[-1]["pr_drop_mean"]


def test_exact_additive_logit_attribution_invariant() -> None:
    live = json.loads(Path("results/live_model.json").read_text(encoding="utf-8"))
    sample = json.loads(Path("examples/sample_phishing_url.json").read_text(encoding="utf-8"))
    req = WebsiteFeaturesRequest(**sample)
    expl = explain_url_live(req.model_dump(), live)
    reconstructed = expl["base_intercept"] + sum(c["contribution"] for c in expl["contributions"])
    assert abs(reconstructed - expl["raw_logit"]) < 1e-4
    assert len(expl["contributions"]) == 30
    assert len(expl["top_risk_drivers"]) > 0
