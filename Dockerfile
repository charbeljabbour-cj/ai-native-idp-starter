FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    IDP_DB_PATH=/data/control-plane.db \
    IDP_HOST=0.0.0.0 \
    IDP_PORT=8000

WORKDIR /app

COPY --from=ghcr.io/astral-sh/uv:0.6.14 /uv /usr/local/bin/uv

COPY pyproject.toml README.md LICENSE ./
COPY src ./src

RUN uv pip install --system --no-cache . \
    && useradd --create-home --uid 10001 idpuser \
    && mkdir -p /data \
    && chown -R idpuser:idpuser /app /data

USER idpuser

EXPOSE 8000

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/health', timeout=3)"

CMD ["uvicorn", "idp_starter.api:create_app", "--factory", "--host", "0.0.0.0", "--port", "8000"]
