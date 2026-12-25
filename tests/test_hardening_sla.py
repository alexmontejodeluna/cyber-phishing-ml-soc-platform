"""Tests for v2.0 adversarial hardening, 3-zone SLA policy & 4-slice operational reliability audit."""

from __future__ import annotations

import json
from pathlib import Path


def test_hardened_benchmark_saved_all_three_regimes() -> None:
    m = json.loads(Path("results/metrics.json").read_text(encoding="utf-8"))
    hb = m["hardening_benchmark"]
    rows = hb["rows"]
    assert len(rows) == 6
    assert {r["scenario"] for r in rows} == {"clean", "https_evasion", "zeroday_blind"}
    assert {r["model"] for r in rows} == {"standard_gbt_sla5", "hardened_gbt_sla5"}


def test_sla_3zone_bounds_respected_on_clean_holdout() -> None:
    m = json.loads(Path("results/metrics.json").read_text(encoding="utf-8"))
    hb = m["hardening_benchmark"]
    for key in ("sla_3zone_standard", "sla_3zone_hardened"):
        z = hb[key]
        assert z["auto_block_count"] + z["hitl_count"] + z["auto_allow_count"] == 2211
        assert z["auto_fpr"] <= 0.06  # close to 3% cal target on holdout
        assert z["hitl_rate"] <= 0.14  # close to 10% cal target on holdout
        assert 0.80 <= z["effective_recall"] <= 1.0


def test_4slice_operational_audit_completeness() -> None:
    m = json.loads(Path("results/metrics.json").read_text(encoding="utf-8"))
    axes = m["slice_audit_4axis"]
    assert len(axes) == 4
    assert {a["axis"] for a in axes} == {"ssl_regime", "url_length", "web_traffic", "subdomains"}
    for ax in axes:
        assert len(ax["groups"]) == 2
        assert ax["groups"][0]["n"] + ax["groups"][1]["n"] == 2211


def test_hardened_model_preserves_strong_clean_roc() -> None:
    m = json.loads(Path("results/metrics.json").read_text(encoding="utf-8"))
    rows = m["hardening_benchmark"]["rows"]
    hard_clean = next(r for r in rows if r["scenario"] == "clean" and r["model"] == "hardened_gbt_sla5")
    assert hard_clean["roc_auc"] > 0.94


def test_zero_day_hardening_controls_fpr_vs_unconstrained() -> None:
    m = json.loads(Path("results/metrics.json").read_text(encoding="utf-8"))
    hb = m["hardening_benchmark"]
    zd_unc = hb["zeroday_unconstrained_baseline"]
    zd_hard = next(r for r in hb["rows"] if r["scenario"] == "zeroday_blind" and r["model"] == "hardened_gbt_sla5")
    assert zd_hard["fpr"] < zd_unc["fpr"]
