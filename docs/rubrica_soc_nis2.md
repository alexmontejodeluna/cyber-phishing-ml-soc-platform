# Rúbrica de Evaluación · SOC Phishing ML, NIS2 e ISO/IEC 27001 A.8.23

| Dimensión | Peso | Insuficiente (0–4) | Adecuado (5–7) | Excelente (8–10) |
| --- | :---: | --- | --- | --- |
| **1. Integridad Medallion y polaridad** | 20 % | Sin verificación `SHA-256` ni control de vistas | Aserciones básicas ejecutadas sin explicar `Result=-1` | 8/8 aserciones SQL, polaridad demostrada empíricamente y cero fuga entre tiers |
| **2. Coste asimétrico y cascada** | 20 % | Evalúa solo *accuracy* o `t=0,50` | Usa matriz de costes FN/FP en un único modelo | Optimiza `t*` en calibración, despliega cascada `T1→T2→T3` y cuantifica latencia/ahorro |
| **3. Mondrian HITL y evasión** | 20 % | Asume que HTTPS = legítimo | Prueba conformal marginal sin analizar `y=1` | Compara Marginal vs Mondrian 95 % y documenta degradación bajo evasión HTTPS y Zero-Day |
| **4. Trazabilidad y explicabilidad** | 20 % | Caja negra sin logs verificables | Incluye importancia global | Atribución exacta aditiva log-odds mapeada a MITRE ATT&CK + ledger `SHA-256` validado |
| **5. Honestidad y limitaciones** | 20 % | Presenta UCI #327 como tráfico actual | Menciona antigüedad sin proponer mitigación | Explicita límites (2012/2015, discreto `{-1,0,1}`) y justifica telemetría adicional en producción |
