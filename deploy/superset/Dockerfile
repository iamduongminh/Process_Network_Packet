ARG SUPERSET_BASE_IMAGE=apache/superset:6.1.0@sha256:16b50bbef6648912a79e3293d418fefa743ce555d36c5af6b85d859119ed7f88
FROM ${SUPERSET_BASE_IMAGE}

USER root
RUN uv pip install --python /app/.venv/bin/python --no-cache trino==0.330.0
USER superset