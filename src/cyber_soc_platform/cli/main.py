"""soc-phish CLI: run, verify-saved, score-json, explain-json, compare-hardening, audit-csv, verify-ledger, serve."""

from __future__ import annotations

import argparse
import csv
import json
import sys
from pathlib import Path

from ..api.app import WebsiteFeaturesRequest
from ..data.ingest import verify_raw_sha256
from ..evaluation.explain import explain_url_live
from ..governance.ledger import verify_chain
from ..pipeline import run_full_pipeline


def _audit_predictions_csv(csv_path: Path, threshold: float) -> dict[str, object]:
    n = tp = fn = fp = tn = 0
    with csv_path.open("r", encoding="utf-8", newline="") as fh:
        for row in csv.DictReader(fh):
            y = int(row["y_phishing"])
            p = float(row["prob_phishing"]) >= threshold
            n += 1
            if y == 1 and p:
                tp += 1
            elif y == 1 and not p:
                fn += 1
            elif y == 0 and p:
                fp += 1
            else:
                tn += 1
    return {
        "n_rows": n,
        "threshold": threshold,
        "tp": tp,
        "fn_missed_breaches": fn,
        "fp_false_blocks": fp,
        "tn": tn,
        "recall": round(tp / max(1, tp + fn), 4),
        "fpr": round(fp / max(1, fp + tn), 4),
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="soc-phish", description="Real-Data SOC Phishing Defense CLI")
    sub = parser.add_subparsers(dest="command", required=True)

    sub.add_parser("run", help="Run full UCI #327 pipeline, 3 dashboards, dossier, ledger & 6-tab Studio.")
    sub.add_parser("verify-saved", help="Verify raw SHA-256, metrics, 3 PNGs, dossier & ledger chain.")

    p_sc = sub.add_parser("score-json", help="Score a website JSON payload with Mondrian 95% HITL.")
    p_sc.add_argument("--file", required=True)

    p_ex = sub.add_parser("explain-json", help="Explain a website JSON payload with exact log-odds & MITRE ATT&CK.")
    p_ex.add_argument("--file", required=True)

    sub.add_parser("compare-hardening", help="Print Standard vs Adversarially-Hardened GBT & 3-zone SLA summary.")

    p_aud = sub.add_parser("audit-csv", help="Audit predictions CSV at a chosen threshold.")
    p_aud.add_argument("--csv", required=True)
    p_aud.add_argument("--threshold", type=float, default=0.05)

    p_led = sub.add_parser("verify-ledger", help="Verify SHA-256 SOC audit ledger chain.")
    p_led.add_argument("--db", default="results/audit_ledger.sqlite")

    p_srv = sub.add_parser("serve", help="Run FastAPI server locally.")
    p_srv.add_argument("--host", default="127.0.0.1")
    p_srv.add_argument("--port", type=int, default=8000)

    args = parser.parse_args(argv)

    if args.command == "run":
        m = run_full_pipeline()
        gbt = next(x for x in m["models"] if x["model"] == "tier3_gbt_platt")
        print(
            f"OK | n={m['n_total']} | GBT_ROC={gbt['roc_auc']} | GBT_PR={gbt['pr_auc']} | "
            f"Mondrian_y1={m['conformal']['mondrian']['phishing_coverage_y1']} | "
            f"ledger={m['sqlite_ledger_rows']} (valid={m['sqlite_ledger_valid']})"
        )
        return 0

    if args.command == "verify-saved":
        required = [
            Path("data/raw/uci327_phishing.csv"),
            Path("results/metrics.json"),
            Path("results/audit_ledger.sqlite"),
            Path("results/soc_ai_governance_dossier.md"),
            Path("assets/soc_platform_overview.png"),
            Path("assets/soc_evasion_and_cascade.png"),
            Path("assets/soc_explainability_cv.png"),
            Path("assets/soc_hardening_and_sla.png"),
        ]
        for p in required:
            if not p.exists():
                print(f"ERROR: missing {p}", file=sys.stderr)
                return 2
        digest = verify_raw_sha256(required[0])
        chain = verify_chain(required[2])
        if not chain["valid"]:
            print(f"ERROR: ledger invalid: {chain}", file=sys.stderr)
            return 2
        m = json.loads(required[1].read_text(encoding="utf-8"))
        print(
            f"VERIFIED | sha256={digest[:16]}... | n={m['n_total']} | "
            f"ledger_rows={chain['rows_checked']} | head={chain['head_hash'][:16]}..."
        )
        return 0

    if args.command in {"score-json", "explain-json"}:
        req = WebsiteFeaturesRequest(**json.loads(Path(args.file).read_text(encoding="utf-8")))
        live = json.loads(Path("results/live_model.json").read_text(encoding="utf-8"))
        expl = explain_url_live(req.model_dump(), live)
        if args.command == "score-json":
            out = {
                "site_id": req.site_id,
                "prob_phishing_calibrated": expl["prob_phishing_calibrated"],
                "mondrian_prediction_set": expl["mondrian_prediction_set"],
                "recommended_action": expl["recommended_action"],
            }
        else:
            out = {"site_id": req.site_id, "explanation": expl}
        print(json.dumps(out, indent=2, ensure_ascii=False))
        return 0

    if args.command == "compare-hardening":
        m = json.loads(Path("results/metrics.json").read_text(encoding="utf-8"))
        print(json.dumps(m["hardening_benchmark"], indent=2, ensure_ascii=False))
        return 0

    if args.command == "audit-csv":
        print(json.dumps(_audit_predictions_csv(Path(args.csv), threshold=args.threshold), indent=2))
        return 0

    if args.command == "verify-ledger":
        res = verify_chain(Path(args.db))
        print(json.dumps(res, indent=2))
        return 0 if res["valid"] else 2

    if args.command == "serve":
        import uvicorn

        uvicorn.run("cyber_soc_platform.api.app:app", host=args.host, port=args.port, reload=False)
        return 0

    return 1


if __name__ == "__main__":
    raise SystemExit(main())
