# syntax=docker/dockerfile:1
#
# Phishing Guard console: the Vite production build served by unprivileged
# nginx, which also proxies /api and /health to the Flask API so that the
# console and the API share one origin (sign-in cookies are same-origin only).
#
#   docker build -t phishguard-web ./frontend
#
# The Vite development server is never used here. Base images are pinned by
# digest as well as tag; Dependabot proposes updates.

ARG NODE_IMAGE=node:24-trixie-slim@sha256:dba4ec110a0d6a2f5c030319586a231e634325e344b80577e25f9cbf303aa6f7
ARG NGINX_IMAGE=nginxinc/nginx-unprivileged:1.30.6-alpine@sha256:f5116ed4606f3eb015dd4a8e28cb9b351476dc0ad4bc6e9f93b19cec130cdf03

# --- build ------------------------------------------------------------------
FROM ${NODE_IMAGE} AS build
WORKDIR /src
ENV NPM_CONFIG_AUDIT=false \
    NPM_CONFIG_FUND=false \
    NPM_CONFIG_UPDATE_NOTIFIER=false
# Exactly the lockfile's packages (integrity hashes checked by npm ci).
COPY package.json package-lock.json ./
RUN npm ci
COPY . .
# Empty (the default) = same origin, which is what the bundled nginx provides.
# Every VITE_* value is public: never pass a secret here.
ARG VITE_API_BASE_URL=
ENV VITE_API_BASE_URL=${VITE_API_BASE_URL}
RUN npm run build

# --- runtime ----------------------------------------------------------------
FROM ${NGINX_IMAGE} AS runtime
# Static configuration (no templates), so the root filesystem can be read-only.
COPY nginx/default.conf /etc/nginx/conf.d/default.conf
COPY nginx/snippets/ /etc/nginx/snippets/
COPY --from=build /src/dist /usr/share/nginx/html
# nginx-unprivileged runs as uid 101 and listens on 8080.
EXPOSE 8080
HEALTHCHECK --interval=15s --timeout=5s --start-period=10s --retries=3 \
    CMD ["wget", "-q", "-O", "/dev/null", "http://127.0.0.1:8080/healthz"]
