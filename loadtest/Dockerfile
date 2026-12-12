# syntax=docker/dockerfile:1
#
# Load generator for loadtest/run.sh: Locust (hash-locked) and the scenarios.
# Never part of the application image; it runs only beside a local stack on
# an isolated network (loadtest/docker-compose.loadtest.yml).

# Same base as the API image (Dockerfile), pinned by digest.
ARG PYTHON_IMAGE=python:3.14-slim-trixie@sha256:03d49e06b761277805c529646a538515c22d7b1e2240fc62b704b0e027a2ae2e
FROM ${PYTHON_IMAGE}

ENV PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

COPY requirements.lock /tmp/requirements.lock
# Every package must match the lock byte for byte; wheels only.
RUN pip install --no-cache-dir --require-hashes --no-deps --only-binary=:all: -r /tmp/requirements.lock \
 && groupadd --system --gid 10001 loadtest \
 && useradd --system --uid 10001 --gid loadtest --no-create-home \
        --home-dir /nonexistent --shell /usr/sbin/nologin loadtest

WORKDIR /loadtest
COPY locustfile.py ./

USER 10001:10001
ENTRYPOINT ["locust", "-f", "/loadtest/locustfile.py"]
