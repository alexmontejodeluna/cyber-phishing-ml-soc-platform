# `cyber-phishing-ml-soc-platform`

**Plataforma real de defensa phishing SOC conforme a NIS2 e ISO/IEC 27001 `A.8.23` sobre 11.055 sitios web reales (UCI #327 · CC BY 4.0 · 0 filas sintéticas)**

[![Tests CI](https://github.com/alexmontejodeluna/cyber-phishing-ml-soc-platform/actions/workflows/tests.yml/badge.svg)](https://github.com/alexmontejodeluna/cyber-phishing-ml-soc-platform/actions/workflows/tests.yml)
![Python 3.11 | 3.12](https://img.shields.io/badge/Python-3.11%20%7C%203.12-blue)
![License MIT](https://img.shields.io/badge/Code-MIT-green)
![Dataset CC BY 4.0](https://img.shields.io/badge/Data-UCI%20%23327%20CC%20BY%204.0-orange)

**[Abrir el Studio SOC interactivo de 6 pestañas (ES · offline)](https://alexmontejodeluna.github.io/cyber-phishing-ml-soc-platform/)** · **[Guía docente 16 h](docs/guia_docente_16h.md)** · **[Arquitectura Medallion](docs/arquitectura_medallion_soc.md)** · **[Rúbrica NIS2](docs/rubrica_soc_nis2.md)** · **[Dossier NIS2 generado](results/soc_ai_governance_dossier.md)**

---

> **English executive summary** — A full-stack, real-data SOC phishing defense platform built on **11,055 real websites** (UCI ML Repository #327, Mohammad et al. 2012/2015, CC BY 4.0; **0 synthetic rows**, SHA-256 verified). It integrates a **telemetry-cost Medallion SQLite warehouse** (`Tier-1 URL 0.2 ms → Tier-2 HTML 45 ms → Tier-3 Full 180 ms`, 8 SQL assertions), **pure-NumPy** models (`IRLS L2`, depth-2 `GBT`, `Platt` & `PAVA`), **95% Mondrian Split Conformal HITL routing**, **asymmetric SOC cost optimization & latency-aware cascading** (`€4,500 FN / €25 FP / €12 HITL`), **HTTPS valid-cert & Zero-Day evasion stress tests**, **cross-regime SSL shift recalibration** (`ECE 0.4617 → 0.0165`, `−96.4%`), **5-fold stratified CV**, **30-feature permutation importance**, **exact MITRE ATT&CK additive log-odds attribution**, a **SHA-256 SQLite audit ledger** (`72` rows), a **13-endpoint Dockerized FastAPI service**, a **7-command CLI (`soc-phish`)**, **16 pytest checks** (`Python 3.11/3.12` CI), **3 × 4-panel dashboards (12 panels)**, and an **offline 6-tab HTML5 Studio**.

---

## Hallazgos clave verificados (y lecciones honestas de ciberseguridad)

![Resumen general del benchmark SOC en 11.055 sitios web reales UCI #327](assets/soc_platform_overview.png)

1. **Confiar en SSL colapsa bajo evasión HTTPS:** en el holdout real (`n = 2.211`), una regla SSL ingenua obtiene `83,9 %` de recall (`158` brechas FN, **`€713.500`**). Cuando los atacantes adoptan HTTPS válido (`SSLfinal_State = 1`, `HTTPS_token = 1`, `URL_Length = 1`), la regla SSL cae al **`0,0 %` (`979` brechas = `€4,41M`)**, mientras que `Tier-3 GBT + Platt` retiene **`99,9 %` (`1` FN = `€4.500`)** y `Tier-3 IRLS + Platt` **`99,7 %` (`3` FN)**.
2. **Trade-off honesto de *alert fatigue*:** con coste asimétrico (`€4.500 FN / €25 FP`), el umbral óptimo `t* = 0,020` reduce el coste total **`€713.500 → €18.975`** (`0` FN), **pero eleva los falsos bloqueos (`FPR 61,6 %`, y hasta `86,0 %` si se ciegan los feeds de reputación Zero-Day)**. En contraste, **Mondrian Conformal HITL (`95 %`)** equilibra `96,6 %` de cobertura en phishing (`+3,6 pp` sobre marginal `93,0 %`), `95,3 %` en legítimos, **`FPR 4,7 %` (`58` FP)** y `181` revisiones humanas (`8,2 %`).
3. **Cascada por latencia y coste de telemetría:** enrutar `12,9 %` en Tier-1 (`0,2 ms`), `33,1 %` en Tier-2 (`45 ms`) y escalar solo `54,0 %` a Tier-3 (`180 ms`) baja la latencia media a **`136,6 ms` (`−24,1 %`)** manteniendo `99,8 %` de recall (`2` FN, `€25.600`).
4. **Cambio extremo de régimen SSL (`88,8 % → 11,1 %` phishing):** sin reentrenar árboles, el modelo congelado mantiene **`ROC 0,8929`** pero queda gravemente descalibrado (**`ECE 0,4617`, `Brier 0,3143`**). Recalibrar Platt sobre `500` registros reduce el **ECE un `−96,4 %` (`0,4617 → 0,0165`)** y el Brier a **`0,0612`**.
5. **El contenido DOM pesa más que las listas de reputación:** `HTML/DOM` aporta el **`55,6 %`** de la importancia positiva total (`#1 URL_of_Anchor`, caída PR **`+0,1210`**), `SSL/TLS` el `20,6 %` (`#2 SSLfinal_State`, `+0,0525`), `URL/Lexical` el `18,5 %` (`#3 Prefix_Suffix`, `+0,0268`) y `DNS/Reputation` el **`5,4 %`**.

![Evasión adversarial HTTPS/Zero-Day, cascada por latencia y cambio de régimen SSL](assets/soc_evasion_and_cascade.png)

![Validación cruzada 5-fold, importancia por permutación y explicación MITRE ATT&CK](assets/soc_explainability_cv.png)

---

## Resultados exactos verificados (`results/metrics.json`)

Dataset real: **UCI ML Repository #327** (Mohammad et al., 2012/2015, CC BY 4.0) · SHA-256 `685e9fbdbe08c8b23fdb82e06cf5e154a8516e93f7b07f8a67328f17f86d0d72` · Polaridad verificada: `Result == -1` es phishing (`4.898`, `44,31 %`), `Result == +1` es legítimo (`6.157`, `55,69 %`). Split estratificado `60/20/20` (`seed = 2026`): `n_train = 6.633`, `n_cal = 2.211`, `n_test = 2.211` (**`0` filas sintéticas**).

### 1. Validación cruzada estratificada 5-fold (`n = 11.055`, Platt interno sin fuga)

| Modelo | Latencia ref. | ROC-AUC (media ± DE) | PR-AUC (media ± DE) | Brier | ECE |
| --- | :---: | :---: | :---: | :---: | :---: |
| `Regla SSL ingenua` | `180,0 ms` | `0.8771 ± 0.0077` | `0.8299 ± 0.0128` | `0.1178` | `0.0645` |
| `Tier-1 URL IRLS+Platt` | `0,2 ms` | `0.7772 ± 0.0090` | `0.6676 ± 0.0148` | `0.1878` | `0.0477` |
| `Tier-2 URL+HTML IRLS` | `45,0 ms` | `0.9528 ± 0.0049` | `0.9517 ± 0.0040` | `0.0846` | `0.0374` |
| `Tier-3 Full IRLS+Platt` | `180,0 ms` | `0.9785 ± 0.0028` | `0.9763 ± 0.0033` | `0.0548` | **`0.0154`** |
| **`Tier-3 Full GBT d=2`** | `180,0 ms` | **`0.9822 ± 0.0028`** | **`0.9800 ± 0.0028`** | **`0.0523`** | `0.0236` |

### 2. Holdout (`n = 2.211`) · Calibración y Conformal `95 %` (`α = 0,05`)

- `Tier-3 GBT` sin calibrar: `Brier 0.0530`, `ECE 0.0344` · `+ Platt`: `Brier 0.0521`, `ECE 0.0184` · `+ Isotónica PAVA`: `Brier 0.0520`, `ECE 0.0159`.
- **Conformal Marginal:** global `95.5 %`, **`y=1` phishing `93.0 %`**, `y=0` legítimo `97.5 %`, cola HITL `6.7 %` (`149`), vacíos `0`.
- **Mondrian Conformal (por clase):** global `95.9 %`, **`y=1` phishing `96.6 %`**, **`y=0` legítimo `95.3 %`**, cola HITL `8.2 %` (`181`), precisión auto-bloqueo `93.8 %`, vacíos `0`.

### 3. Economía asimétrica SOC y evasión (`€4.500` FN / `€25` FP / `€12` HITL)

| Política | Recall | FPR | Brechas FN | Bloqueos FP | HITL | Coste total | Latencia |
| --- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| `Regla SSL ingenua` | `83.9 %` | `8.1 %` | `158` | `100` | `0` | `€713.500` | `180.0 ms` |
| `Tier-3 GBT (t = 0,50)` | `90.9 %` | `5.7 %` | `89` | `70` | `0` | `€402.250` | `180.0 ms` |
| **`Tier-3 Cost-Opt (t=0.020)`** | **`100.0 %`** | `61.6 %` | **`0`** | `759` | `0` | **`€18.975`** | `180.0 ms` |
| **`Cascada T1→T2→T3 (coste)`** | **`99.8 %`** | `53.9 %` | **`2`** | `664` | `0` | **`€25.600`** | **`136.6 ms`** |
| **`Tier-3 Mondrian HITL (95 %)`** | **`96.6 %`** | **`4.7 %`** | `33` | **`58`** | `181` | `€152.122` | `180.0 ms` |

- **Ledger SQLite SHA-256:** `72` filas encadenadas, `valid = True`.

---

## Instalación rápida, CLI (`7` comandos) y FastAPI (`13` rutas)

```bash
python -m venv .venv
.venv\Scripts\python.exe -m pip install -e ".[dev]"

# Ejecutar pipeline completo (warehouse Medallion, 5-fold CV, 3 PNGs, dossier, ledger SHA-256 y Studio)
.venv\Scripts\python.exe -m cyber_soc_platform.cli.main run

# Verificar SHA-256 raw, artefactos, 3 PNGs y cadena criptográfica SQLite
.venv\Scripts\python.exe -m cyber_soc_platform.cli.main verify-saved

# Puntuar o explicar un sitio JSON con atribución exacta MITRE ATT&CK
.venv\Scripts\python.exe -m cyber_soc_platform.cli.main score-json --file examples/sample_phishing_url.json
.venv\Scripts\python.exe -m cyber_soc_platform.cli.main explain-json --file examples/sample_phishing_url.json

# Levantar API FastAPI (o: docker compose up --build)
.venv\Scripts\python.exe -m cyber_soc_platform.cli.main serve --host 127.0.0.1 --port 8000

# Suite automatizada (16/16 tests)
.venv\Scripts\python.exe -m pytest -v --basetemp=.tmp_pytest
```

Endpoints principales: `GET /health`, `POST /api/v1/score`, `POST /api/v1/explain`, `GET /api/v1/benchmark/summary`, `GET /api/v1/cv/summary`, `GET /api/v1/cost/summary`, `GET /api/v1/evasion/summary`, `GET /api/v1/explain/importance`, `GET /api/v1/ledger/verify`, `GET /api/v1/dossier.md`, `GET /api/v1/charts/{overview,evasion,explainability}.png`.

---

## Limitaciones honestas y uso responsable

- **Antigüedad y discretización:** UCI #327 (2012/2015) discretiza 30 variables en `{-1, 0, 1}`. Aunque refleja bien la importancia estructural de HTML/DOM frente a SSL aislado, los ataques actuales usan certificados HTTPS automáticos gratuitos y abuso de plataformas SaaS legítimas.
- **Costes e hipótesis HITL ilustrativas:** los costes (`€4.500 / €25 / €12`) y la resolución idealizada de la cola `UNCERTAIN_HITL` sirven para comparar arquitecturas; un SOC real debe medir su propio coste de alerta y tasa de error humano.
- **Licencias:** código **MIT © 2026 Alejandro Montejo de Luna**; dataset **UCI #327 CC BY 4.0** (ver [`data/README.md`](data/README.md)).

---

## Autoría

Desarrollado por **Alejandro Montejo de Luna** · [GitHub](https://github.com/alexmontejodeluna) · [LinkedIn](https://www.linkedin.com/in/alexmdl/)
