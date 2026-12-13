# syntax=docker/dockerfile:1
#
# Phishing Guard API: Flask served by Gunicorn, as an unprivileged user.
#
#   docker build -t phishguard-api .
#
# The image holds no secrets and no .env file: every setting comes from the
# environment at run time (docs/ENVIRONMENT.md). It runs `gunicorn wsgi:app`
# with gunicorn.conf.py; operator commands use the same image, e.g.
#   docker run --rm --env-file … phishguard-api flask --app wsgi db upgrade
#
# Base images are pinned by digest as well as tag, so a rebuild is
# reproducible; Dependabot (.github/dependabot.yml) proposes updates.

ARG PYTHON_IMAGE=python:3.14-slim-trixie@sha256:03d49e06b761277805c529646a538515c22d7b1e2240fc62b704b0e027a2ae2e

# --- build: install the hash-locked dependencies into a virtualenv ----------
FROM ${PYTHON_IMAGE} AS build

ENV PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

COPY requirements.lock /tmp/requirements.lock
# --require-hashes: every package, transitive ones included, must match the
# lock byte for byte. --only-binary: wheels only, so no compiler is needed
# and nothing is built from source at install time.
RUN python -m venv /opt/venv \
 && /opt/venv/bin/pip install --no-cache-dir --require-hashes --no-deps --only-binary=:all: -r /tmp/requirements.lock

# --- runtime ----------------------------------------------------------------
FROM ${PYTHON_IMAGE} AS runtime

ENV PATH="/opt/venv/bin:${PATH}" \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    APP_ENV=production \
    FLASK_SKIP_DOTENV=1 \
    PORT=8000 \
    PROMETHEUS_MULTIPROC_DIR=/tmp/metrics

RUN groupadd --system --gid 10001 phishguard \
 && useradd --system --uid 10001 --gid phishguard --no-create-home \
        --home-dir /nonexistent --shell /usr/sbin/nologin phishguard

WORKDIR /app

COPY --from=build /opt/venv /opt/venv
# Application code stays owned by root: the service user can read it, not change it.
COPY app ./app
COPY migrations ./migrations
COPY config.py wsgi.py gunicorn.conf.py alembic.ini VERSION ./
# Compile once at build time: the container's filesystem can then be read-only.
RUN python -m compileall -q /app /opt/venv

USER 10001:10001
EXPOSE 8000

# Liveness only (never touches the database); readiness is /health/ready.
HEALTHCHECK --interval=15s --timeout=5s --start-period=20s --retries=3 \
    CMD ["python", "-c", "import os, urllib.request; urllib.request.urlopen('http://127.0.0.1:' + os.environ.get('PORT', '8000') + '/health', timeout=4)"]

# SIGTERM makes Gunicorn's master stop accepting connections and give
# in-flight requests graceful_timeout seconds (gunicorn.conf.py). Run with an
# init process (compose: init: true) so signals are forwarded and orphaned
# processes reaped, as on a normal host.
STOPSIGNAL SIGTERM
CMD ["gunicorn", "wsgi:app"]
