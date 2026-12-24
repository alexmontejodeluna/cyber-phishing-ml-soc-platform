"""5-fold stratified CV (n=11,055), permutation importance, exact log-odds attribution & MITRE/NIS2 mapping."""

from __future__ import annotations

import math
from typing import Any, Callable

import numpy as np

from ..data.ingest import FEATURE_FAMILY, TIER1_URL_COLS, TIER2_URL_HTML_COLS, TIER3_FULL_COLS
from ..models.gbt import PureNumPyGBT
from ..models.linear import IRLSL2Logistic, PlattCalibrator, Standardizer
from .metrics import brier_score, ece_score, pr_auc, roc_auc

FEATURE_LABELS_ES: dict[str, str] = {
    "having_IP_Address": "IP literal en URL",
    "URL_Length": "Longitud de URL",
    "Shortining_Service": "Acortador de URL",
    "having_At_Symbol": "Símbolo '@' en URL",
    "double_slash_redirecting": "Doble '//' redirección",
    "Prefix_Suffix": "Guion '-' en dominio",
    "having_Sub_Domain": "Exceso subdominios",
    "SSLfinal_State": "Estado certificado SSL",
    "Domain_registeration_length": "Duración registro dom.",
    "Favicon": "Favicon externo",
    "port": "Puerto no estándar",
    "HTTPS_token": "Token 'https' engañoso",
    "Request_URL": "Recursos externos",
    "URL_of_Anchor": "Anclas externas sospech.",
    "Links_in_tags": "Enlaces en meta/script",
    "SFH": "Form handler (SFH)",
    "Submitting_to_email": "Envío a email",
    "Abnormal_URL": "URL anómala WHOIS",
    "Redirect": "Cadena redirecciones",
    "on_mouseover": "Ocultación barra estado",
    "RightClick": "Bloqueo clic derecho",
    "popUpWidnow": "Ventanas emergentes",
    "Iframe": "Iframe oculto",
    "age_of_domain": "Antigüedad del dominio",
    "DNSRecord": "Registro DNS válido",
    "web_traffic": "Tráfico web (ranking)",
    "Page_Rank": "PageRank del dominio",
    "Google_Index": "Indexación en buscador",
    "Links_pointing_to_page": "Enlaces entrantes",
    "Statistical_report": "Listas negras/reporte",
}

MITRE_MAP: dict[str, tuple[str, str]] = {
    "SSLfinal_State": ("T1588.004", "Verificar cadena CA, fecha emisión y CT logs (ISO A.8.23)"),
    "URL_of_Anchor": ("T1566.002", "Aislar enlace y analizar destino en sandbox DOM"),
    "Prefix_Suffix": ("T1583.001", "Comprobar typosquatting / marca suplantada en DNS"),
    "having_Sub_Domain": ("T1583.001", "Revisar subdominio anidado contra inventario corporativo"),
    "web_traffic": ("T1583.001", "Tratar dominio recién registrado con cuarentena de navegación"),
    "SFH": ("T1566.002", "Bloquear envío de formularios a dominios externos"),
    "Request_URL": ("T1566.002", "Inspeccionar carga de scripts/imágenes desde terceros"),
    "Links_in_tags": ("T1566.002", "Validar integridad de recursos embebidos HTML"),
    "Domain_registeration_length": ("T1583.001", "Alerta WHOIS: registro corto típico de campaña efímera"),
    "age_of_domain": ("T1583.001", "Evaluar política proxy para dominios < 6 meses"),
    "DNSRecord": ("T1583.001", "Contrastación DNS pasivo y SPF/DKIM/DMARC"),
    "Statistical_report": ("T1566.002", "Correlacionar IOC en feeds MISP / SIEM"),
}


def _sigmoid_scalar(z: float) -> float:
    zc = max(-35.0, min(35.0, float(z)))
    return 1.0 / (1.0 + math.exp(-zc))


def _logit_scalar(p: float) -> float:
    pc = max(1e-6, min(1.0 - 1e-6, float(p)))
    return math.log(pc / (1.0 - pc))


def _stratified_kfold_indices(y: np.ndarray, n_splits: int = 5, seed: int = 2026) -> list[np.ndarray]:
    rng = np.random.default_rng(seed)
    pos = np.where(y == 1)[0].copy()
    neg = np.where(y == 0)[0].copy()
    rng.shuffle(pos)
    rng.shuffle(neg)
    folds: list[list[int]] = [[] for _ in range(n_splits)]
    for i, idx in enumerate(pos):
        folds[i % n_splits].append(int(idx))
    for i, idx in enumerate(neg):
        folds[i % n_splits].append(int(idx))
    return [np.asarray(sorted(f), dtype=int) for f in folds]


def _stratified_inner_split(idxs: np.ndarray, y: np.ndarray, cal_frac: float = 0.20, seed: int = 2026) -> tuple[np.ndarray, np.ndarray]:
    rng = np.random.default_rng(seed)
    pos = idxs[y[idxs] == 1].copy()
    neg = idxs[y[idxs] == 0].copy()
    rng.shuffle(pos)
    rng.shuffle(neg)
    n_pos_cal = max(1, int(round(len(pos) * cal_frac)))
    n_neg_cal = max(1, int(round(len(neg) * cal_frac)))
    cal_idx = np.concatenate([pos[:n_pos_cal], neg[:n_neg_cal]])
    tr_idx = np.concatenate([pos[n_pos_cal:], neg[n_neg_cal:]])
    return tr_idx, cal_idx


def run_stratified_kfold_cv(
    X_t1: np.ndarray,
    X_t2: np.ndarray,
    X_t3: np.ndarray,
    y: np.ndarray,
    n_splits: int = 5,
    seed: int = 2026,
) -> list[dict[str, Any]]:
    """5-fold stratified CV on all 11,055 real websites with zero-leakage inner Platt calibration."""
    folds = _stratified_kfold_indices(y, n_splits=n_splits, seed=seed)
    ssl_idx = TIER3_FULL_COLS.index("SSLfinal_State")

    specs = [
        ("naive_ssl_rule", "Regla SSL ingenua"),
        ("tier1_url_irls", "Tier-1 URL IRLS+Platt"),
        ("tier2_html_irls", "Tier-2 URL+HTML IRLS"),
        ("tier3_full_irls", "Tier-3 Full IRLS+Platt"),
        ("tier3_full_gbt_d2", "Tier-3 Full GBT d=2"),
    ]
    buckets: dict[str, dict[str, list[float]]] = {
        k: {"roc": [], "pr": [], "brier": [], "ece": []} for k, _ in specs
    }

    for k in range(n_splits):
        va_idx = folds[k]
        pool_idx = np.concatenate([folds[j] for j in range(n_splits) if j != k])
        tr_idx, ca_idx = _stratified_inner_split(pool_idx, y, cal_frac=0.20, seed=seed + k * 29)
        y_tr, y_ca, y_va = y[tr_idx], y[ca_idx], y[va_idx]

        # 1. Naive SSL rule
        p_ssl = np.where(X_t3[va_idx, ssl_idx] == -1, 0.90, np.where(X_t3[va_idx, ssl_idx] == 0, 0.55, 0.12))

        # 2. Tier-1 URL IRLS+Platt
        sc1 = Standardizer()
        m1 = IRLSL2Logistic(l2=2.0).fit(sc1.fit_transform(X_t1[tr_idx]), y_tr)
        pl1 = PlattCalibrator().fit(m1.predict_proba(sc1.transform(X_t1[ca_idx])), y_ca)
        p1 = pl1.transform(m1.predict_proba(sc1.transform(X_t1[va_idx])))

        # 3. Tier-2 URL+HTML IRLS+Platt
        sc2 = Standardizer()
        m2 = IRLSL2Logistic(l2=2.0).fit(sc2.fit_transform(X_t2[tr_idx]), y_tr)
        pl2 = PlattCalibrator().fit(m2.predict_proba(sc2.transform(X_t2[ca_idx])), y_ca)
        p2 = pl2.transform(m2.predict_proba(sc2.transform(X_t2[va_idx])))

        # 4. Tier-3 Full IRLS+Platt
        sc3 = Standardizer()
        m3 = IRLSL2Logistic(l2=2.0).fit(sc3.fit_transform(X_t3[tr_idx]), y_tr)
        pl3 = PlattCalibrator().fit(m3.predict_proba(sc3.transform(X_t3[ca_idx])), y_ca)
        p3 = pl3.transform(m3.predict_proba(sc3.transform(X_t3[va_idx])))

        # 5. Tier-3 Full GBT depth-2 + Platt (fast discrete splits)
        mg = PureNumPyGBT(n_estimators=40, learning_rate=0.14, max_depth=2, lambda_l2=5.0).fit(X_t3[tr_idx], y_tr)
        plg = PlattCalibrator().fit(mg.predict_proba(X_t3[ca_idx]), y_ca)
        pg = plg.transform(mg.predict_proba(X_t3[va_idx]))

        for key, preds in [
            ("naive_ssl_rule", p_ssl),
            ("tier1_url_irls", p1),
            ("tier2_html_irls", p2),
            ("tier3_full_irls", p3),
            ("tier3_full_gbt_d2", pg),
        ]:
            buckets[key]["roc"].append(roc_auc(y_va, preds))
            buckets[key]["pr"].append(pr_auc(y_va, preds))
            buckets[key]["brier"].append(brier_score(y_va, preds))
            buckets[key]["ece"].append(ece_score(y_va, preds, n_bins=10))

    summary: list[dict[str, Any]] = []
    for key, label in specs:
        b = buckets[key]
        summary.append({
            "model": key,
            "label_es": label,
            "n_splits": n_splits,
            "roc_mean": round(float(np.mean(b["roc"])), 4),
            "roc_std": round(float(np.std(b["roc"], ddof=1)), 4),
            "pr_mean": round(float(np.mean(b["pr"])), 4),
            "pr_std": round(float(np.std(b["pr"], ddof=1)), 4),
            "brier_mean": round(float(np.mean(b["brier"])), 4),
            "brier_std": round(float(np.std(b["brier"], ddof=1)), 4),
            "ece_mean": round(float(np.mean(b["ece"])), 4),
            "ece_std": round(float(np.std(b["ece"], ddof=1)), 4),
            "fold_rocs": [round(float(v), 4) for v in b["roc"]],
        })
    return summary


def compute_permutation_importance(
    predict_fn: Callable[[np.ndarray], np.ndarray],
    X_test: np.ndarray,
    y_test: np.ndarray,
    feature_names: list[str],
    n_repeats: int = 8,
    seed: int = 2026,
) -> list[dict[str, Any]]:
    rng = np.random.default_rng(seed)
    base_probs = predict_fn(X_test)
    base_pr = pr_auc(y_test, base_probs)
    base_roc = roc_auc(y_test, base_probs)

    results: list[dict[str, Any]] = []
    X_work = X_test.copy()
    n_rows = X_test.shape[0]
    for j, fname in enumerate(feature_names):
        orig_col = X_test[:, j].copy()
        pr_drops = np.empty(n_repeats, dtype=float)
        roc_drops = np.empty(n_repeats, dtype=float)
        for r in range(n_repeats):
            perm = rng.permutation(n_rows)
            X_work[:, j] = orig_col[perm]
            pp = predict_fn(X_work)
            pr_drops[r] = base_pr - pr_auc(y_test, pp)
            roc_drops[r] = base_roc - roc_auc(y_test, pp)
        X_work[:, j] = orig_col
        results.append({
            "feature": fname,
            "label_es": FEATURE_LABELS_ES.get(fname, fname),
            "family": FEATURE_FAMILY.get(fname, "Other"),
            "pr_drop_mean": round(float(np.mean(pr_drops)), 4),
            "pr_drop_std": round(float(np.std(pr_drops, ddof=1)), 4),
            "roc_drop_mean": round(float(np.mean(roc_drops)), 4),
            "roc_drop_std": round(float(np.std(roc_drops, ddof=1)), 4),
        })
    results.sort(key=lambda d: d["pr_drop_mean"], reverse=True)
    return results


def explain_url_live(vals: dict[str, int | float], live_model: dict[str, Any]) -> dict[str, Any]:
    """Exact additive log-odds explanation + MITRE ATT&CK / NIS2 triage guidance."""
    irls = live_model["irls"]
    raw_logit = float(irls["intercept"])
    contribs: list[dict[str, Any]] = []
    for fname, mean, std, w in zip(irls["features"], irls["mean"], irls["std"], irls["weights"]):
        x_val = float(vals.get(fname, mean))
        c = float(w) * ((x_val - float(mean)) / float(std))
        raw_logit += c
        mitre_id, playbook = MITRE_MAP.get(fname, ("T1566.002", "Revisar telemetría del proxy/navegador (ISO A.8.23)"))
        contribs.append({
            "feature": fname,
            "label_es": FEATURE_LABELS_ES.get(fname, fname),
            "family": FEATURE_FAMILY.get(fname, "Other"),
            "value": int(round(x_val)),
            "contribution": round(c, 6),
            "mitre_attack": mitre_id,
            "analyst_action": playbook,
        })

    p_raw = _sigmoid_scalar(raw_logit)
    p_cal = _sigmoid_scalar(float(live_model["platt"]["slope"]) * _logit_scalar(p_raw) + float(live_model["platt"]["bias"]))
    q0 = float(live_model["mondrian"]["q0"])
    q1 = float(live_model["mondrian"]["q1"])
    in_0 = p_cal <= q0
    in_1 = (1.0 - p_cal) <= q1
    if in_1 and not in_0:
        cset, action = "SINGLE_PHISHING", "AUTO_BLOCK_AND_LOG_SIEM"
    elif in_0 and not in_1:
        cset, action = "SINGLE_LEGIT", "ALLOW_STANDARD_MONITOR"
    else:
        cset, action = "UNCERTAIN_HITL", "ESCALATE_SOC_ANALYST_HITL"

    pos = sorted([c for c in contribs if c["contribution"] > 0], key=lambda x: x["contribution"], reverse=True)
    neg = sorted([c for c in contribs if c["contribution"] < 0], key=lambda x: x["contribution"])
    return {
        "base_intercept": round(float(irls["intercept"]), 6),
        "raw_logit": round(float(raw_logit), 6),
        "prob_phishing_raw": round(float(p_raw), 4),
        "prob_phishing_calibrated": round(float(p_cal), 4),
        "mondrian_prediction_set": cset,
        "recommended_action": action,
        "human_oversight_required": cset != "SINGLE_LEGIT",
        "contributions": contribs,
        "top_risk_drivers": pos[:5],
        "top_safe_drivers": neg[:5],
    }
