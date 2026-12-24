FROM python:3.12-slim

WORKDIR /app
COPY pyproject.toml requirements.txt LICENSE README.md ./
COPY src ./src
COPY data ./data
COPY results ./results
COPY assets ./assets
COPY docs ./docs
COPY examples ./examples

RUN pip install --no-cache-dir .

EXPOSE 8000
CMD ["soc-phish", "serve", "--host", "0.0.0.0", "--port", "8000"]
