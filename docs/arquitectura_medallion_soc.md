# Arquitectura Medallion SQLite por coste de telemetría SOC

La capa de datos de `cyber-phishing-ml-soc-platform` organiza los **11.055 sitios web reales de UCI #327** en tres capas estrictas dentro de SQLite:

1. **Bronze (`bronze_uci327_raw`):** ingesta verificada por `SHA-256` (`685e9fbdbe08c8b2...`) con clave primaria `site_id`, etiqueta cruda `result_raw` (`-1` phishing / `+1` legítimo) y señales de control (`ssl_final_state`, `url_of_anchor`).
2. **Silver (`silver_websites`):** integridad referencial (`PRAGMA foreign_keys = ON`), normalización de etiqueta a `y_phishing` (`1` = phishing, `0` = legítimo) y validación del dominio `{-1, 0, 1}` en las 30 columnas.
3. **Gold (3 vistas por presupuesto de latencia y coste operativo):**
   - `v_gold_tier1_url_only` (**11 columnas**, `0,2 ms`): solo parsing léxico de URL (cero red).
   - `v_gold_tier2_url_html` (**22 columnas**, `45 ms`): URL + análisis HTML/DOM.
   - `v_gold_tier3_full_soc` (**30 columnas**, `180 ms`): URL + HTML/DOM + SSL/WHOIS/DNS/Reputación.

## 8 aserciones SQL automatizadas
- `row_count_11055`, `pk_unique`, `no_nulls`, `trinary_domain_check`, `binary_target_domain`
- `zero_tier3_in_tier1_view`, `zero_tier3_in_tier2_view` (garantía estructural contra fuga de telemetría cara hacia niveles rápidos)
- `phishing_prevalence_sanity` (`0,40 <= prevalence <= 0,48`)
