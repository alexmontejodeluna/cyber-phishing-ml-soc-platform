"""Medallion SQLite warehouse (Bronze -> Silver -> 3 Telemetry-Cost Gold Views) with 8 SQL assertions."""

from __future__ import annotations

import csv
import hashlib
import sqlite3
from pathlib import Path
from typing import Any

import numpy as np

EXPECTED_UCI327_SHA256 = "685e9fbdbe08c8b23fdb82e06cf5e154a8516e93f7b07f8a67328f17f86d0d72"

TIER1_URL_COLS = [
    "having_IP_Address",
    "URL_Length",
    "Shortining_Service",
    "having_At_Symbol",
    "double_slash_redirecting",
    "Prefix_Suffix",
    "having_Sub_Domain",
    "port",
    "HTTPS_token",
    "Abnormal_URL",
    "Redirect",
]

TIER2_HTML_COLS = [
    "Favicon",
    "Request_URL",
    "URL_of_Anchor",
    "Links_in_tags",
    "SFH",
    "Submitting_to_email",
    "on_mouseover",
    "RightClick",
    "popUpWidnow",
    "Iframe",
    "Links_pointing_to_page",
]

TIER3_REPUTATION_COLS = [
    "SSLfinal_State",
    "Domain_registeration_length",
    "age_of_domain",
    "DNSRecord",
    "web_traffic",
    "Page_Rank",
    "Google_Index",
    "Statistical_report",
]

TIER2_URL_HTML_COLS = TIER1_URL_COLS + TIER2_HTML_COLS
TIER3_FULL_COLS = TIER2_URL_HTML_COLS + TIER3_REPUTATION_COLS

FEATURE_FAMILY: dict[str, str] = {}
for _c in TIER1_URL_COLS:
    FEATURE_FAMILY[_c] = "URL/Lexical"
for _c in TIER2_HTML_COLS:
    FEATURE_FAMILY[_c] = "HTML/DOM"
for _c in ("SSLfinal_State",):
    FEATURE_FAMILY[_c] = "SSL/TLS"
for _c in TIER3_REPUTATION_COLS:
    if _c != "SSLfinal_State":
        FEATURE_FAMILY[_c] = "DNS/Reputation"


def verify_raw_sha256(csv_path: Path, expected: str = EXPECTED_UCI327_SHA256) -> str:
    digest = hashlib.sha256(csv_path.read_bytes()).hexdigest()
    if digest != expected:
        raise ValueError(f"SHA-256 mismatch for {csv_path}: got {digest}, expected {expected}")
    return digest


def build_medallion_warehouse(csv_path: Path, db_path: Path) -> list[dict[str, Any]]:
    """Build Bronze, Silver, and 3 Telemetry-Cost Gold Views from UCI #327 and run 8 SQL assertions."""
    verify_raw_sha256(csv_path)
    db_path.parent.mkdir(parents=True, exist_ok=True)
    if db_path.exists():
        db_path.unlink()

    with csv_path.open("r", encoding="utf-8", newline="") as fh:
        reader = csv.DictReader(fh)
        rows = list(reader)

    col_defs = ",\n                ".join(f"{c} INTEGER NOT NULL" for c in TIER3_FULL_COLS)
    t1_sql = ", ".join(TIER1_URL_COLS)
    t2_sql = ", ".join(TIER2_URL_HTML_COLS)
    t3_sql = ", ".join(TIER3_FULL_COLS)

    with sqlite3.connect(db_path) as conn:
        conn.execute("PRAGMA foreign_keys = ON;")
        conn.executescript(
            f"""
            CREATE TABLE bronze_uci327_raw (
                site_id INTEGER PRIMARY KEY,
                result_raw INTEGER NOT NULL,
                ssl_final_state INTEGER NOT NULL,
                url_of_anchor INTEGER NOT NULL
            );

            CREATE TABLE silver_websites (
                site_id INTEGER PRIMARY KEY,
                result_raw INTEGER NOT NULL,
                y_phishing INTEGER NOT NULL,
                {col_defs},
                FOREIGN KEY (site_id) REFERENCES bronze_uci327_raw(site_id)
            );

            CREATE VIEW v_gold_tier1_url_only AS
            SELECT site_id, y_phishing, {t1_sql}
            FROM silver_websites;

            CREATE VIEW v_gold_tier2_url_html AS
            SELECT site_id, y_phishing, {t2_sql}
            FROM silver_websites;

            CREATE VIEW v_gold_tier3_full_soc AS
            SELECT site_id, y_phishing, {t3_sql}
            FROM silver_websites;
            """
        )

        bronze_batch = []
        silver_batch = []
        placeholders = ",".join(["?"] * (3 + len(TIER3_FULL_COLS)))
        for idx, r in enumerate(rows, start=1):
            raw_res = int(r["Result"])
            # Verified polarity: Result == -1 is Phishing (y_phishing = 1); +1 is Legitimate (0)
            y_phish = 1 if raw_res == -1 else 0
            vals = [int(r[c]) for c in TIER3_FULL_COLS]
            bronze_batch.append((idx, raw_res, int(r["SSLfinal_State"]), int(r["URL_of_Anchor"])))
            silver_batch.append((idx, raw_res, y_phish, *vals))

        conn.executemany(
            "INSERT INTO bronze_uci327_raw (site_id, result_raw, ssl_final_state, url_of_anchor) VALUES (?,?,?,?)",
            bronze_batch,
        )
        conn.executemany(
            f"INSERT INTO silver_websites (site_id, result_raw, y_phishing, {t3_sql}) VALUES ({placeholders})",
            silver_batch,
        )
        conn.commit()

        # Run 8 SQL data-quality & isolation assertions
        n_rows = int(conn.execute("SELECT COUNT(*) FROM silver_websites").fetchone()[0])
        n_distinct = int(conn.execute("SELECT COUNT(DISTINCT site_id) FROM silver_websites").fetchone()[0])
        n_nulls = int(conn.execute("SELECT COUNT(*) FROM silver_websites WHERE y_phishing IS NULL OR result_raw IS NULL").fetchone()[0])
        n_bad_target = int(conn.execute("SELECT COUNT(*) FROM silver_websites WHERE y_phishing NOT IN (0, 1)").fetchone()[0])
        domain_expr = " OR ".join(f"{c} NOT IN (-1, 0, 1)" for c in TIER3_FULL_COLS)
        n_bad_domain = int(conn.execute(f"SELECT COUNT(*) FROM silver_websites WHERE {domain_expr}").fetchone()[0])
        prev = float(conn.execute("SELECT AVG(y_phishing) FROM silver_websites").fetchone()[0])

        t1_cols = {row[1] for row in conn.execute("PRAGMA table_info(v_gold_tier1_url_only)").fetchall()}
        t2_cols = {row[1] for row in conn.execute("PRAGMA table_info(v_gold_tier2_url_html)").fetchall()}
        leak_t1 = sorted(t1_cols & set(TIER3_REPUTATION_COLS))
        leak_t2 = sorted(t2_cols & set(TIER3_REPUTATION_COLS))

        assertions = [
            {"assertion": "row_count_11055", "passed": n_rows == 11055, "observed": n_rows},
            {"assertion": "pk_unique", "passed": n_distinct == 11055, "observed": n_distinct},
            {"assertion": "no_nulls", "passed": n_nulls == 0, "observed": n_nulls},
            {"assertion": "trinary_domain_check", "passed": n_bad_domain == 0, "observed": n_bad_domain},
            {"assertion": "binary_target_domain", "passed": n_bad_target == 0, "observed": n_bad_target},
            {"assertion": "zero_tier3_in_tier1_view", "passed": len(leak_t1) == 0, "observed": leak_t1},
            {"assertion": "zero_tier3_in_tier2_view", "passed": len(leak_t2) == 0, "observed": leak_t2},
            {"assertion": "phishing_prevalence_sanity", "passed": 0.40 <= prev <= 0.48, "observed": round(prev, 4)},
        ]
        failed = [a for a in assertions if not a["passed"]]
        if failed:
            raise RuntimeError(f"SQL assertions failed: {failed}")
        return assertions


def load_view_dataset(
    db_path: Path,
    view_name: str,
    feature_cols: list[str],
) -> tuple[np.ndarray, np.ndarray, list[dict[str, int]]]:
    cols_sql = ", ".join(feature_cols)
    with sqlite3.connect(db_path) as conn:
        rows = conn.execute(
            f"SELECT site_id, y_phishing, {cols_sql} FROM {view_name} ORDER BY site_id"
        ).fetchall()
    site_ids = [int(r[0]) for r in rows]
    y = np.asarray([int(r[1]) for r in rows], dtype=int)
    X = np.asarray([r[2:] for r in rows], dtype=float)
    meta = [{"site_id": sid} for sid in site_ids]
    return X, y, meta


def stratified_3way_split(
    y: np.ndarray,
    seed: int = 2026,
    train_frac: float = 0.60,
    cal_frac: float = 0.20,
) -> tuple[np.ndarray, np.ndarray, np.ndarray]:
    rng = np.random.default_rng(seed)
    pos = np.where(y == 1)[0].copy()
    neg = np.where(y == 0)[0].copy()
    rng.shuffle(pos)
    rng.shuffle(neg)

    def _split(arr: np.ndarray) -> tuple[np.ndarray, np.ndarray, np.ndarray]:
        n = len(arr)
        n_tr = int(round(n * train_frac))
        n_ca = int(round(n * cal_frac))
        return arr[:n_tr], arr[n_tr : n_tr + n_ca], arr[n_tr + n_ca :]

    p_tr, p_ca, p_te = _split(pos)
    n_tr, n_ca, n_te = _split(neg)
    tr = np.sort(np.concatenate([p_tr, n_tr]))
    ca = np.sort(np.concatenate([p_ca, n_ca]))
    te = np.sort(np.concatenate([p_te, n_te]))
    return tr, ca, te
