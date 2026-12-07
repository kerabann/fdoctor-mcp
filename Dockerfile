FROM python:3.13-slim

ENV PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    FDATA_DIR=/data \
    HOST=0.0.0.0 \
    PORT=8000

WORKDIR /app

COPY pyproject.toml README.md ./
COPY fdoctor_mcp ./fdoctor_mcp
RUN pip install .

RUN chmod -R a+rX /app \
    && mkdir -p /data && useradd --system --uid 10001 --no-create-home mcp \
    && chown -R mcp:mcp /data
USER mcp

VOLUME ["/data"]
EXPOSE 8000

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD python -c "import os,urllib.request; urllib.request.urlopen(f'http://127.0.0.1:{os.environ.get(\"PORT\",\"8000\")}/healthz', timeout=3)"

CMD ["python", "-m", "fdoctor_mcp.server"]
