# Always-on headless SOCLens background scanner & Postgres cluster worker
FROM python:3.12-slim@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016

LABEL org.opencontainers.image.title="SOCLens" \
      org.opencontainers.image.description="SOCLens headless background scanner & multi-source threat intelligence workbench" \
      org.opencontainers.image.source="https://github.com/justsean9/soclens" \
      org.opencontainers.image.licenses="AGPL-3.0-only"

ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    SOCLENS_HEADLESS_BACKEND=1 \
    SOCLENS_HOME=/data/workspace \
    XDG_CONFIG_HOME=/data/config \
    XDG_DATA_HOME=/data/share \
    SOCLENS_SETTINGS_FILE=/data/config/soclens/settings.json

RUN groupadd --system --gid 10001 soclens \
    && useradd --system --uid 10001 --gid soclens --home-dir /data --shell /usr/sbin/nologin soclens \
    && mkdir -p /app /data/workspace /data/config /data/share \
    && chown -R 10001:10001 /app /data

WORKDIR /app

COPY pyproject.toml requirements.txt LICENSE NOTICE README.md CHANGELOG.md /app/
COPY docs/ /app/docs/
COPY soclens/ /app/soclens/
COPY wheelhouse/ /tmp/wheelhouse/

RUN if ls /tmp/wheelhouse/*.whl >/dev/null 2>&1; then \
        python -m pip install --no-cache-dir --no-index --find-links=/tmp/wheelhouse --require-hashes -r /tmp/wheelhouse/requirements-hashes.txt \
        && python -m pip wheel --no-cache-dir --no-index --find-links=/tmp/wheelhouse --no-deps --wheel-dir=/tmp/soclens-whl . \
        && python -m pip install --no-cache-dir --no-index --no-deps /tmp/soclens-whl/*.whl; \
    else \
        python -m pip install --no-cache-dir --require-hashes -r /tmp/wheelhouse/requirements-hashes.txt \
        && python -m pip wheel --no-cache-dir --no-deps --wheel-dir=/tmp/soclens-whl . \
        && python -m pip install --no-cache-dir --no-deps /tmp/soclens-whl/*.whl; \
    fi \
    && rm -rf /tmp/wheelhouse /tmp/soclens-whl

USER 10001:10001
WORKDIR /data/workspace
VOLUME ["/data"]

HEALTHCHECK --interval=30s --timeout=5s --start-period=15s --retries=3 \
    CMD ["python", "-c", "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8080/', timeout=3)"]

ENTRYPOINT ["soclens"]
CMD ["web", "--headless-backend", "--no-browser", "--port", "8080", "--workspace", "/data/workspace"]
