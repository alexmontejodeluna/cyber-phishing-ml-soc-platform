"""Tests for SHA-256 tamper detection, all 13 FastAPI endpoints, 7 CLI commands & 6-tab Studio."""

from __future__ import annotations

import shutil
import sqlite3
from pathlib import Path

from fastapi.testclient import TestClient

from cyber_soc_platform.api.app import app
from cyber_soc_platform.cli.main import main as cli_main
from cyber_soc_platform.governance.ledger import verify_chain


def test_sha256_ledger_integrity_and_tamper_detection(tmp_path: Path) -> None:
    src_db = Path("results/audit_ledger.sqlite")
    assert verify_chain(src_db)["valid"] is True

    copy_db = tmp_path / "tampered.sqlite"
    shutil.copy2(src_db, copy_db)
    with sqlite3.connect(copy_db) as conn:
        conn.execute("UPDATE soc_governance_events SET verdict = 'TAMPERED' WHERE seq_id = 1")
        conn.commit()
    res = verify_chain(copy_db)
    assert res["valid"] is False
    assert res["broken_seq_id"] == 1


def test_all_sixteen_fastapi_endpoints() -> None:
    client = TestClient(app)
    health = client.get("/health")
    assert health.status_code == 200 and health.json()["version"] == "2.0.0"
    assert client.get("/api/v1/benchmark/summary").json()["n_total"] == 11055
    assert len(client.get("/api/v1/cv/summary").json()["cv_5fold"]) == 5
    assert len(client.get("/api/v1/cost/summary").json()["policies"]) == 5
    assert len(client.get("/api/v1/evasion/summary").json()["evasion_benchmarks"]) == 9
    assert len(client.get("/api/v1/explain/importance").json()["permutation_importance"]) == 30
    assert len(client.get("/api/v1/hardening/summary").json()["rows"]) == 6
    assert len(client.get("/api/v1/slices/audit").json()["slice_audit_4axis"]) == 4
    assert client.get("/api/v1/ledger/verify").json()["valid"] is True

    dos = client.get("/api/v1/dossier.md")
    assert dos.status_code == 200 and "NIS2" in dos.text

    for path in (
        "/api/v1/charts/overview.png",
        "/api/v1/charts/evasion.png",
        "/api/v1/charts/explainability.png",
        "/api/v1/charts/hardening.png",
    ):
        r = client.get(path)
        assert r.status_code == 200 and r.headers["content-type"] == "image/png"

    payload = {"site_id": "API-01", "SSLfinal_State": -1, "URL_of_Anchor": -1, "web_traffic": -1}
    sc = client.post("/api/v1/score", json=payload)
    assert sc.status_code == 200
    assert sc.json()["mondrian_prediction_set"] in {"SINGLE_PHISHING", "UNCERTAIN_HITL", "SINGLE_LEGIT"}

    ex = client.post("/api/v1/explain", json=payload)
    assert ex.status_code == 200
    assert len(ex.json()["explanation"]["contributions"]) == 30


def test_cli_subcommands_and_offline_7tab_studio() -> None:
    assert cli_main(["verify-saved"]) == 0
    assert cli_main(["verify-ledger"]) == 0
    assert cli_main(["compare-hardening"]) == 0
    assert cli_main(["score-json", "--file", "examples/sample_phishing_url.json"]) == 0
    assert cli_main(["explain-json", "--file", "examples/sample_phishing_url.json"]) == 0
    assert cli_main(["audit-csv", "--csv", "results/holdout_predictions.csv", "--threshold", "0.05"]) == 0

    html = Path("docs/index.html").read_text(encoding="utf-8")
    for tab in ("tab-bench", "tab-hitl", "tab-cost", "tab-evasion", "tab-calc", "tab-explain", "tab-harden"):
        assert tab in html
    assert "https://cdn" not in html and "unpkg.com" not in html and "jsdelivr.net" not in html
