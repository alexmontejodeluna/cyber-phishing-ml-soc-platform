"""Tests for SOC asymmetric cost cascade, adversarial evasion & cross-regime SSL shift."""

from __future__ import annotations

import json
from pathlib import Path


def test_saved_soc_cost_and_cascade_policies() -> None:
    m = json.loads(Path("results/metrics.json").read_text(encoding="utf-8"))
    sc = m["soc_cost"]
    assert 0.005 <= sc["cost_optimal_threshold"] <= 0.50
    assert len(sc["policies"]) == 5
    rt = sc["routing"]
    total_pct = rt["resolved_tier1_pct"] + rt["resolved_tier2_pct"] + rt["escalated_tier3_pct"]
    assert abs(total_pct - 100.0) <= 0.3

    casc = next(p for p in sc["policies"] if p["policy"] == "tiered_cascade_cost")
    assert casc["mean_latency_ms"] <= 180.0


def test_evasion_and_ssl_regime_shift_saved() -> None:
    m = json.loads(Path("results/metrics.json").read_text(encoding="utf-8"))
    ev = m["evasion_benchmarks"]
    assert len(ev) == 9
    assert {r["scenario"] for r in ev} == {"clean", "https_evasion", "zeroday_blind"}

    # Naive SSL rule MUST collapse under valid HTTPS phishing evasion!
    ssl_https = next(r for r in ev if r["scenario"] == "https_evasion" and r["model"] == "Regla SSL ingenua")
    assert ssl_https["recall"] == 0.0

    sh = m["ssl_regime_shift"]
    assert sh["n_eval_holdout"] > 1000
    assert 0.50 <= sh["frozen_roc_auc"] <= 1.0


def test_cost_calibrated_beats_fixed_050_threshold_on_soc_cost() -> None:
    m = json.loads(Path("results/metrics.json").read_text(encoding="utf-8"))
    pols = {p["policy"]: p for p in m["soc_cost"]["policies"]}
    assert pols["tier3_cost_opt"]["total_cost_eur"] <= pols["tier3_fixed_050"]["total_cost_eur"]
    assert pols["tier3_cost_opt"]["fn_missed_breaches"] <= pols["naive_ssl_rule"]["fn_missed_breaches"]
