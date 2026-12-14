# syntax=docker/dockerfile:1.7
# Guardrail sidecar: enforces a policy in front of any MCP or A2A server.
#
#   docker run -p 8080:8080 -v $PWD/guardrails.yaml:/etc/agent-guardrails/policy.yaml:ro \
#     ghcr.io/lavanm/agent-guardrails:latest --upstream http://mcp-server:8000

ARG PYTHON_VERSION=3.12

FROM python:${PYTHON_VERSION}-slim AS build
ENV PIP_NO_CACHE_DIR=1 PIP_DISABLE_PIP_VERSION_CHECK=1
WORKDIR /src
COPY pyproject.toml README.md LICENSE ./
COPY src ./src
RUN python -m venv /opt/venv \
 && /opt/venv/bin/pip install ".[proxy,redis,otel]"

FROM python:${PYTHON_VERSION}-slim AS runtime
LABEL org.opencontainers.image.title="gateway-guardrails" \
      org.opencontainers.image.description="Policy-guided guardrails for MCP and A2A" \
      org.opencontainers.image.source="https://github.com/lavanm/agent-guardrails" \
      org.opencontainers.image.licenses="Apache-2.0"
ENV PATH="/opt/venv/bin:$PATH" PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1
RUN groupadd --system --gid 10001 guardrails \
 && useradd --system --uid 10001 --gid guardrails --no-create-home --shell /usr/sbin/nologin guardrails
COPY --from=build /opt/venv /opt/venv
USER 10001:10001
EXPOSE 8080
HEALTHCHECK --interval=15s --timeout=3s --start-period=5s --retries=3 \
  CMD ["python", "-c", "import urllib.request,sys; sys.exit(0 if urllib.request.urlopen('http://127.0.0.1:8080/healthz', timeout=2).status == 200 else 1)"]
ENTRYPOINT ["gateway-guardrails", "serve", "--policy", "/etc/agent-guardrails/policy.yaml", "--port", "8080"]
