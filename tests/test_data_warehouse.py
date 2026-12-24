"""Tests for raw UCI #327 SHA-256 integrity, Medallion SQLite, 8 SQL assertions & tier isolation."""

from __future__ import annotations

import sqlite3
from pathlib import Path

from cyber_soc_platform.data.ingest import (
    EXPECTED_UCI327_SHA256,
    TIER1_URL_COLS,
    TIER2_URL_HTML_COLS,
    TIER3_REPUTATION_COLS,
    build_medallion_warehouse,
    load_view_dataset,
    verify_raw_sha256,
)


def test_raw_uci327_sha256_and_row_count() -> None:
    csv_path = Path("data/raw/uci327_phishing.csv")
    assert verify_raw_sha256(csv_path) == EXPECTED_UCI327_SHA256
    lines = csv_path.read_text(encoding="utf-8").splitlines()
    assert len(lines) == 11056  # header + 11,055 real sites


def test_medallion_warehouse_and_8_sql_assertions(tmp_path: Path) -> None:
    db_path = tmp_path / "wh.sqlite"
    assertions = build_medallion_warehouse(Path("data/raw/uci327_phishing.csv"), db_path)
    assert len(assertions) == 8
    assert all(a["passed"] for a in assertions)

    X1, y, meta = load_view_dataset(db_path, "v_gold_tier1_url_only", TIER1_URL_COLS)
    X2, _, _ = load_view_dataset(db_path, "v_gold_tier2_url_html", TIER2_URL_HTML_COLS)
    assert X1.shape == (11055, 11)
    assert X2.shape == (11055, 22)
    assert len(meta) == 11055
    assert int(y.sum()) == 4898  # verified Result==-1 phishing count


def test_tier_isolation_zero_reputation_leakage(tmp_path: Path) -> None:
    db_path = tmp_path / "wh.sqlite"
    build_medallion_warehouse(Path("data/raw/uci327_phishing.csv"), db_path)
    with sqlite3.connect(db_path) as conn:
        t1_cols = {r[1] for r in conn.execute("PRAGMA table_info(v_gold_tier1_url_only)").fetchall()}
        t2_cols = {r[1] for r in conn.execute("PRAGMA table_info(v_gold_tier2_url_html)").fetchall()}
    assert not (t1_cols & set(TIER3_REPUTATION_COLS))
    assert not (t2_cols & set(TIER3_REPUTATION_COLS))


def test_label_polarity_matches_ssl_signal(tmp_path: Path) -> None:
    db_path = tmp_path / "wh.sqlite"
    build_medallion_warehouse(Path("data/raw/uci327_phishing.csv"), db_path)
    with sqlite3.connect(db_path) as conn:
        phish_ssl = float(conn.execute("SELECT AVG(SSLfinal_State) FROM silver_websites WHERE y_phishing = 1").fetchone()[0])
        legit_ssl = float(conn.execute("SELECT AVG(SSLfinal_State) FROM silver_websites WHERE y_phishing = 0").fetchone()[0])
    assert phish_ssl < 0.0 < legit_ssl
