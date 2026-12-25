# Dossier Técnico de Defensa Phishing SOC · NIS2 · ISO/IEC 27001 A.8.23

**Sistema:** Cyber Phishing ML & SOC Defense Platform (`cyber-phishing-ml-soc-platform`)  
**Marcos de referencia:** Directiva NIS2 (gestión de riesgos y notificación de incidentes), ISO/IEC 27001:2022 `A.8.23` (filtrado web) y buenas prácticas de supervisión humana (HITL)  
**Autor / Firma técnica:** Alejandro Montejo de Luna  
**Dataset real:** UCI ML Repository #327 (`11055` sitios web reales, CC BY 4.0, **0 filas sintéticas**) · SHA-256 `685e9fbdbe08c8b23fdb...`

> **Aviso metodológico:** Datos reales históricos (Mohammad et al., 2012/2015) combinados con costes SOC ilustrativos (`€4,500` brecha FN / `€25` falso bloqueo FP / `€12` revisión HITL). No sustituye auditoría de seguridad ni asesoramiento legal.

---

## 1. Integridad Medallion SQLite (8 aserciones SQL)

- **Split estratificado estricto (`seed=2026`):** `6633` train · `2211` calibración · `2211` test holdout.
- **Separación por coste de telemetría:** `v_gold_tier1_url_only` (11 cols, `0.2 ms`), `v_gold_tier2_url_html` (22 cols, `45 ms`), `v_gold_tier3_full_soc` (30 cols, `180 ms`).

| Aserción SQL | Estado | Valor observado |
| --- | --- | --- |
| `row_count_11055` | `PASS` | `11055` |
| `pk_unique` | `PASS` | `11055` |
| `no_nulls` | `PASS` | `0` |
| `trinary_domain_check` | `PASS` | `0` |
| `binary_target_domain` | `PASS` | `0` |
| `zero_tier3_in_tier1_view` | `PASS` | `[]` |
| `zero_tier3_in_tier2_view` | `PASS` | `[]` |
| `phishing_prevalence_sanity` | `PASS` | `0.4431` |

## 2. Validación cruzada estratificada 5-fold (`n = 11,055`)

| Modelo | ROC-AUC (media ± DE) | PR-AUC (media ± DE) | Brier | ECE |
| --- | ---: | ---: | ---: | ---: |
| Regla SSL ingenua | `0.8771 ± 0.0077` | `0.8299 ± 0.0128` | `0.1178` | `0.0645` |
| Tier-1 URL IRLS+Platt | `0.7772 ± 0.0090` | `0.6676 ± 0.0148` | `0.1878` | `0.0477` |
| Tier-2 URL+HTML IRLS | `0.9528 ± 0.0049` | `0.9517 ± 0.0040` | `0.0846` | `0.0374` |
| Tier-3 Full IRLS+Platt | `0.9785 ± 0.0028` | `0.9763 ± 0.0033` | `0.0548` | `0.0154` |
| Tier-3 Full GBT d=2 | `0.9822 ± 0.0028` | `0.9800 ± 0.0028` | `0.0523` | `0.0236` |

## 3. Economía asimétrica SOC y cascada por latencia

- **Umbral óptimo por coste en calibración:** `t* = 0.0200`
- **Enrutamiento en cascada:** `12.9%` resuelto en Tier-1 (`0.2 ms`), `33.1%` en Tier-2 (`45 ms`), `54.0%` escalado a Tier-3 (`180 ms`).

| Política | Recall | FPR | Brechas FN | Bloqueos FP | HITL | Coste total (€) | Latencia media |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Regla SSL ingenua | `83.9%` | `8.1%` | `158` | `100` | `0` | `€713,500` | `180.0 ms` |
| Tier-3 GBT (t = 0,50) | `90.9%` | `5.7%` | `89` | `70` | `0` | `€402,250` | `180.0 ms` |
| Tier-3 Cost-Opt (t=0.020) | `100.0%` | `61.6%` | `0` | `759` | `0` | `€18,975` | `180.0 ms` |
| Cascada T1→T2→T3 (coste) | `99.8%` | `53.9%` | `2` | `664` | `0` | `€25,600` | `136.6 ms` |
| Tier-3 Mondrian HITL (95 %) | `96.6%` | `4.7%` | `33` | `58` | `181` | `€152,122` | `180.0 ms` |

## 4. Supervisión humana conformal Mondrian (`α = 0.05`, objetivo 95 %)

| Método | Cobertura global | Cobertura phishing (`y=1`) | Cobertura legítimo (`y=0`) | Cola HITL `{0,1}` | Vacíos |
| --- | ---: | ---: | ---: | ---: | ---: |
| Marginal | `95.5%` | `93.0%` | `97.5%` | `6.7%` (`149`) | `0` |
| **Mondrian (por clase)** | **`95.9%`** | **`96.6%`** | **`95.3%`** | **`8.2%`** (`181`) | **`0`** |

## 5. Pruebas adversariales y cambio de régimen SSL

| Escenario | Modelo | ROC-AUC | Recall | Brechas FN | Coste FN (€) |
| --- | --- | ---: | ---: | ---: | ---: |
| Holdout real limpio | Regla SSL ingenua | `0.871` | `83.9%` | `158` | `€711,000` |
| Holdout real limpio | Tier-3 IRLS + Platt | `0.978` | `99.8%` | `2` | `€9,000` |
| Holdout real limpio | Tier-3 GBT + Platt | `0.982` | `100.0%` | `0` | `€0` |
| Evasión HTTPS válido (y=1) | Regla SSL ingenua | `0.459` | `0.0%` | `979` | `€4,405,500` |
| Evasión HTTPS válido (y=1) | Tier-3 IRLS + Platt | `0.957` | `99.7%` | `3` | `€13,500` |
| Evasión HTTPS válido (y=1) | Tier-3 GBT + Platt | `0.946` | `99.9%` | `1` | `€4,500` |
| Punto ciego Zero-Day (sin rep.) | Regla SSL ingenua | `0.871` | `83.9%` | `158` | `€711,000` |
| Punto ciego Zero-Day (sin rep.) | Tier-3 IRLS + Platt | `0.972` | `100.0%` | `0` | `€0` |
| Punto ciego Zero-Day (sin rep.) | Tier-3 GBT + Platt | `0.974` | `100.0%` | `0` | `€0` |

- **Cambio de régimen SSL (`n_train=4724 → n_eval=5831`, phishing `88.8% → 11.1%`):** ROC congelado `0.893`, **ECE `0.4617 → 0.0165` (`+96.4%`)**.

## 6. Trazabilidad criptográfica y limitaciones

- **Ledger SQLite SHA-256:** `valid = True` · `74` eventos encadenados · `head_hash = f84431799124b1064d8b7744...`
- **Limitaciones honestas:** UCI #327 contiene características discretizadas `{-1, 0, 1}` de una captura histórica (2012/2015), anterior al auge masivo de certificados gratuitos automatizados y phishing alojado en plataformas SaaS legítimas; por ello incluimos las simulaciones de **evasión HTTPS** y **punto ciego Zero-Day**. En producción real deben añadirse señales de contenido/DOM dinámico y reputación en tiempo real.

## 7. Hardening adversarial, política 3 zonas SLA y auditoría operativa en 4 ejes

- **Umbrales SLA `FPR ≤ 5 %` (calibración limpia):** `t_std = 0.5400` · `t_hard = 0.5300`

| Escenario | Modelo | ROC-AUC | Recall | FPR | Brechas FN | Coste total (€) |
| --- | --- | ---: | ---: | ---: | ---: | ---: |
| Holdout real limpio | GBT estándar (SLA 5 %) | `0.9824` | `89.8%` | `4.6%` | `100` | `€451,425` |
| Holdout real limpio | GBT hardened (SLA 5 %) | `0.9775` | `88.2%` | `5.4%` | `115` | `€519,150` |
| Evasión HTTPS válido | GBT estándar (SLA 5 %) | `0.9460` | `69.5%` | `4.6%` | `299` | `€1,346,925` |
| Evasión HTTPS válido | GBT hardened (SLA 5 %) | `0.9762` | `83.5%` | `5.4%` | `162` | `€730,650` |
| Punto ciego Zero-Day | GBT estándar (SLA 5 %) | `0.9736` | `93.5%` | `10.1%` | `64` | `€291,100` |
| Punto ciego Zero-Day | GBT hardened (SLA 5 %) | `0.9726` | `89.2%` | `6.4%` | `106` | `€478,975` |
| Punto ciego Zero-Day | GBT estándar (t*=0.020) *(referencia sin SLA)* | `0.9736` | `100.0%` | `86.0%` | `0` | `€26,475` |

- **Política SLA 3 zonas (`Auto-Block FPR ≤ 3 %`, `HITL ≤ 10 %`):** Estándar `96.1%` recall ef. / `2.5%` FPR / `€174,307` · Hardened `94.4%` recall ef. / `2.8%` FPR / `€250,870`.

---
*Generado automáticamente por `soc-phish run` · Código MIT © 2026 Alejandro Montejo de Luna · Datos UCI #327 CC BY 4.0*
