# Guía Docente y de Laboratorio (16 horas) · IA Aplicada a Ciberseguridad SOC

**Nivel:** FP Superior en IA y Big Data / Especialización en Ciberseguridad / Máster Ejecutivo en IA Aplicada.  
**Requisitos:** Python 3.11+, Git, navegador moderno (el Studio `docs/index.html` funciona 100 % offline).  
**Datos:** 100 % reales (**UCI ML Repository #327**, `11.055` sitios web, CC BY 4.0, `0` filas sintéticas).

## Distribución temporal sugerida (4 bloques × 4 h)

1. **Bloque 1 (4 h) · Ingeniería de datos y verificación de polaridad:** descargar/verificar `SHA-256`, construir el almacén Medallion SQLite (`bronze → silver → 3 gold views`) y auditar por qué es obligatorio comprobar empíricamente la polaridad de `Result` (`-1 = phishing`).
2. **Bloque 2 (4 h) · Modelado escalonado, calibración y Conformal Mondrian:** entrenar `IRLS L2` y `GBT` puros en NumPy, comparar calibración `Platt` vs `PAVA`, y demostrar por qué el nivel de cobertura conformal del `95 %` exige garantías por clase (`Mondrian`) en ciberseguridad.
3. **Bloque 3 (4 h) · Economía asimétrica SOC, cascada y evasión adversarial:** calibrar el umbral óptimo con costes (`€4.500` FN / `€25` FP / `€12` HITL), analizar la cascada `T1→T2→T3` y ejecutar las pruebas de **evasión HTTPS válido** y **punto ciego Zero-Day**.
4. **Bloque 4 (4 h) · Explicabilidad MITRE ATT&CK, API FastAPI y defensa oral NIS2:** exponer los 13 endpoints en Docker, verificar la cadena `SHA-256` del ledger SQLite (`soc-phish verify-ledger`) y defender en 5 minutos las limitaciones reales del dataset frente a phishing moderno SaaS.
