# Praxis in two ways:
#   default   the single-operator API with the FakeExecutor (no host code execution), port 8000
#   host      `python -m praxis.host serve --config FILE`: clients, roles, mutual TLS (docs/operations/host.md)
# Ships bubblewrap (bwrap) and util-linux (prlimit) so containerized `praxis.host` can run
# LocalProcessExecutor safely under a non-root user, read-only rootfs, and oikos-bwrap.json.
FROM python:3.12-slim@sha256:d348349087e79cfc52b4a3eda389c62ff9cee8f71f01cafb9e0f4e3e7eb70c14

ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    PRAXIS_DATA=/data

RUN apt-get update \
    && apt-get install -y --no-install-recommends bubblewrap ca-certificates curl util-linux \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app

# Install the stdlib-only package plus the ASGI server (host dependency).
COPY pyproject.toml README.md ./
COPY src/ ./src/
COPY deploy/oci/requirements.txt /tmp/requirements.txt
RUN pip install --no-cache-dir . -r /tmp/requirements.txt

# The single-operator API factory (bearer token, FakeExecutor). See examples/server.py.
COPY examples/server.py /app/praxis_server.py

RUN groupadd --gid 10002 praxis \
    && useradd --uid 10002 --gid 10002 --home-dir /app --no-create-home praxis \
    && mkdir -p /data && chown -R praxis:praxis /app /data
USER praxis

# 8443: the host's TLS port in examples/host.toml.
EXPOSE 8000 8443

HEALTHCHECK --interval=30s --timeout=10s --start-period=20s --retries=5 \
  CMD curl -fsS -H "Authorization: Bearer ${PRAXIS_API_TOKEN}" http://localhost:8000/v1/health || exit 1

CMD ["sh", "-c", "exec uvicorn praxis_server:create_app --factory --host 0.0.0.0 --port 8000 --workers 1 --timeout-keep-alive 30"]
