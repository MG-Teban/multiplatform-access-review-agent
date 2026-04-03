FROM python:3.12-slim AS base

LABEL description="MultiPlatform Access Review Agent"
LABEL version="1.0.0"

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1

FROM base AS dependencies
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

FROM dependencies AS production
WORKDIR /app

RUN groupadd -r reviewagent && useradd -r -g reviewagent -s /sbin/nologin reviewagent

COPY --chown=reviewagent:reviewagent . .
RUN mkdir -p /app/reports && chown reviewagent:reviewagent /app/reports

USER reviewagent
EXPOSE 8000

HEALTHCHECK --interval=30s --timeout=10s --retries=3 \
    CMD python -c "import httpx; httpx.get('http://localhost:8000/health').raise_for_status()"

CMD ["uvicorn", "main:app", "--host", "0.0.0.0", "--port", "8000", "--workers", "2", "--log-config", "/dev/null"]
