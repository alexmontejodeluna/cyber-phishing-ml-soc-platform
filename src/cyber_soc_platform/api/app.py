"""16-endpoint FastAPI service for real-data SOC phishing defense & NIS2/ISO 27001 governance."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from fastapi import FastAPI, HTTPException
from fastapi.responses import FileResponse, PlainTextResponse
from pydantic import BaseModel, Field

from ..evaluation.explain import explain_url_live
from ..governance.ledger import verify_chain

app = FastAPI(
    title="Cyber Phishing ML & SOC Defense Platform API",
    version="2.0.0",
    description="Real UCI #327 (11,055 websites) phishing defense with adversarial hardening, 3-zone SLA, 4-slice audit, Mondrian 95% Conformal HITL, asymmetric SOC cost cascade, MITRE ATT&CK attribution, and SHA-256 governance ledger.",
)


class WebsiteFeaturesRequest(BaseModel):
    site_id: str = "SOC-DEMO-01"
    having_IP_Address: int = Field(1, ge=-1, le=1)
    URL_Length: int = Field(-1, ge=-1, le=1)
    Shortining_Service: int = Field(1, ge=-1, le=1)
    having_At_Symbol: int = Field(1, ge=-1, le=1)
    double_slash_redirecting: int = Field(1, ge=-1, le=1)
    Prefix_Suffix: int = Field(-1, ge=-1, le=1)
    having_Sub_Domain: int = Field(0, ge=-1, le=1)
    SSLfinal_State: int = Field(-1, ge=-1, le=1)
    Domain_registeration_length: int = Field(-1, ge=-1, le=1)
    Favicon: int = Field(1, ge=-1, le=1)
    port: int = Field(1, ge=-1, le=1)
    HTTPS_token: int = Field(1, ge=-1, le=1)
    Request_URL: int = Field(-1, ge=-1, le=1)
    URL_of_Anchor: int = Field(-1, ge=-1, le=1)
    Links_in_tags: int = Field(-1, ge=-1, le=1)
    SFH: int = Field(-1, ge=-1, le=1)
    Submitting_to_email: int = Field(1, ge=-1, le=1)
    Abnormal_URL: int = Field(1, ge=-1, le=1)
    Redirect: int = Field(0, ge=-1, le=1)
    on_mouseover: int = Field(1, ge=-1, le=1)
    RightClick: int = Field(1, ge=-1, le=1)
    popUpWidnow: int = Field(1, ge=-1, le=1)
    Iframe: int = Field(1, ge=-1, le=1)
    age_of_domain: int = Field(-1, ge=-1, le=1)
    DNSRecord: int = Field(1, ge=-1, le=1)
    web_traffic: int = Field(-1, ge=-1, le=1)
    Page_Rank: int = Field(-1, ge=-1, le=1)
    Google_Index: int = Field(1, ge=-1, le=1)
    Links_pointing_to_page: int = Field(0, ge=-1, le=1)
    Statistical_report: int = Field(1, ge=-1, le=1)


def _repo_root() -> Path:
    return Path(__file__).resolve().parents[3]


def _load_metrics() -> dict[str, Any]:
    p = _repo_root() / "results" / "metrics.json"
    if not p.exists():
        raise HTTPException(status_code=404, detail="results/metrics.json missing; run soc-phish run")
    return json.loads(p.read_text(encoding="utf-8"))


def _load_live_model() -> dict[str, Any]:
    p = _repo_root() / "results" / "live_model.json"
    if not p.exists():
        raise HTTPException(status_code=404, detail="results/live_model.json missing; run soc-phish run")
    return json.loads(p.read_text(encoding="utf-8"))


@app.get("/health")
def health() -> dict[str, str]:
    return {"status": "ok", "service": "cyber-phishing-ml-soc-platform", "version": "2.0.0"}


@app.post("/api/v1/score")
def score(req: WebsiteFeaturesRequest) -> dict[str, Any]:
    expl = explain_url_live(req.model_dump(), _load_live_model())
    return {
        "site_id": req.site_id,
        "prob_phishing_raw": expl["prob_phishing_raw"],
        "prob_phishing_calibrated": expl["prob_phishing_calibrated"],
        "mondrian_prediction_set": expl["mondrian_prediction_set"],
        "recommended_action": expl["recommended_action"],
        "human_oversight_required": expl["human_oversight_required"],
        "top_risk_drivers": expl["top_risk_drivers"],
    }


@app.post("/api/v1/explain")
def explain(req: WebsiteFeaturesRequest) -> dict[str, Any]:
    return {"site_id": req.site_id, "explanation": explain_url_live(req.model_dump(), _load_live_model())}


@app.get("/api/v1/benchmark/summary")
def benchmark_summary() -> dict[str, Any]:
    return _load_metrics()


@app.get("/api/v1/cv/summary")
def cv_summary() -> dict[str, Any]:
    return {"cv_5fold": _load_metrics()["cv_5fold"]}


@app.get("/api/v1/cost/summary")
def cost_summary() -> dict[str, Any]:
    return _load_metrics()["soc_cost"]


@app.get("/api/v1/evasion/summary")
def evasion_summary() -> dict[str, Any]:
    m = _load_metrics()
    return {"evasion_benchmarks": m["evasion_benchmarks"], "ssl_regime_shift": m["ssl_regime_shift"]}


@app.get("/api/v1/explain/importance")
def explain_importance() -> dict[str, Any]:
    m = _load_metrics()
    return {"permutation_importance": m["permutation_importance"], "example_site_explanation": m["example_site_explanation"]}


@app.get("/api/v1/ledger/verify")
def ledger_verify() -> dict[str, Any]:
    return verify_chain(_repo_root() / "results" / "audit_ledger.sqlite")


@app.get("/api/v1/dossier.md")
def dossier_md() -> PlainTextResponse:
    p = _repo_root() / "results" / "soc_ai_governance_dossier.md"
    if not p.exists():
        raise HTTPException(status_code=404, detail="Governance dossier missing")
    return PlainTextResponse(p.read_text(encoding="utf-8"), media_type="text/markdown; charset=utf-8")


@app.get("/api/v1/charts/overview.png")
def chart_overview() -> FileResponse:
    p = _repo_root() / "assets" / "soc_platform_overview.png"
    if not p.exists():
        raise HTTPException(status_code=404, detail="Overview chart missing")
    return FileResponse(p, media_type="image/png")


@app.get("/api/v1/charts/evasion.png")
def chart_evasion() -> FileResponse:
    p = _repo_root() / "assets" / "soc_evasion_and_cascade.png"
    if not p.exists():
        raise HTTPException(status_code=404, detail="Evasion chart missing")
    return FileResponse(p, media_type="image/png")


@app.get("/api/v1/charts/explainability.png")
def chart_explainability() -> FileResponse:
    p = _repo_root() / "assets" / "soc_explainability_cv.png"
    if not p.exists():
        raise HTTPException(status_code=404, detail="Explainability chart missing")
    return FileResponse(p, media_type="image/png")


@app.get("/api/v1/hardening/summary")
def hardening_summary() -> dict[str, Any]:
    return _load_metrics()["hardening_benchmark"]


@app.get("/api/v1/slices/audit")
def slices_audit() -> dict[str, Any]:
    return {"slice_audit_4axis": _load_metrics()["slice_audit_4axis"]}


@app.get("/api/v1/charts/hardening.png")
def chart_hardening() -> FileResponse:
    p = _repo_root() / "assets" / "soc_hardening_and_sla.png"
    if not p.exists():
        raise HTTPException(status_code=404, detail="Hardening chart missing")
    return FileResponse(p, media_type="image/png")
