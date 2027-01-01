# CROSSWITNESS web application (backend + frontend). It holds no cloud credentials. Besides
# synthetic and imported results, it can perform read-only identity checks on the host's configured
# AWS profiles (STS GetCallerIdentity); Azure checks need the az CLI on the host, not in the image.
FROM python:3.12-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 CW_DATA_DIR=/data CW_REPO_ROOT=/app
WORKDIR /app
COPY pyproject.toml README.md requirements.lock ./
COPY src ./src
COPY scripts ./scripts
COPY docs/runbooks ./docs/runbooks
# requirements.lock pins every package by version and SHA-256; its first lines hold the command that renews it.
RUN pip install --no-cache-dir --require-hashes -r requirements.lock \
 && pip install --no-cache-dir --no-deps . \
 && useradd --create-home --uid 10001 cw && mkdir -p /data && chown cw /data
USER cw
VOLUME ["/data"]
EXPOSE 8000
HEALTHCHECK --interval=30s --timeout=5s CMD python -c "import urllib.request,sys;sys.exit(0 if urllib.request.urlopen('http://127.0.0.1:8000/api/health').status==200 else 1)"
CMD ["python", "-m", "crosswitness_app", "--host", "0.0.0.0", "--port", "8000"]
