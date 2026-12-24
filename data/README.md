# Dataset real · UCI ML Repository #327 (Phishing Websites)

- **Fuente oficial:** [UCI Machine Learning Repository #327 — Phishing Websites](https://archive.ics.uci.edu/dataset/327/phishing+websites)
- **Autores:** Rami M. Mohammad, Fadi Thabtah y Lee McCluskey (2012/2015)
- **Licencia de los datos:** **Creative Commons Attribution 4.0 International (CC BY 4.0)**
- **Archivo local canónico:** `data/raw/uci327_phishing.csv` (UTF-8 LF, `789,147` bytes, **11.055 sitios web reales**, **0 filas sintéticas**)
- **SHA-256 verificado:** `685e9fbdbe08c8b23fdb82e06cf5e154a8516e93f7b07f8a67328f17f86d0d72`

## Codificación y peculiaridades verificadas

- **Etiqueta original `Result`:**
  - `-1` → **Phishing** (`n = 4.898`, `44,31 %`; `mean_SSL = -0,480`, `62,3 %` con `SSLfinal_State = -1`, `mean_URL_of_Anchor = -0,632`). En la capa Silver se normaliza a `y_phishing = 1`.
  - `+1` → **Legítimo** (`n = 6.157`, `55,69 %`; `mean_SSL = +0,832`, `8,2 %` con `SSLfinal_State = -1`, `mean_URL_of_Anchor = +0,365`). En la capa Silver se normaliza a `y_phishing = 0`.
- **Dominio de las 30 características:** estrictamente `{-1, 0, 1}` (donde `-1` indica señal de phishing, `0` sospechosa y `+1` legítima según la especificación original del dataset).
- **Nombres originales preservados (erratas históricas de UCI #327):** `Shortining_Service`, `Domain_registeration_length`, `popUpWidnow`. Se conservan literalmente para garantizar trazabilidad 1:1 con la fuente oficial.
- **Integridad multiplataforma:** `.gitattributes` fija `data/raw/*.csv -text` para evitar conversiones CRLF/LF que alteren el `SHA-256` entre Windows, Linux y macOS.
