# syntax=docker/dockerfile:1.7

# reconctl with every engine and the latest nuclei templates. The entrypoint is
# reconctl and the default command is `serve`; pass another subcommand to run it
# instead (`docker run --rm recon engine list`).
#
#   docker build -t recon .
#   docker run --rm -p 8280:8280 -v recon-data:/data recon
#
# Templates and engine releases are resolved when the layer is built, so pass a
# changing value to refresh them past the layer cache:
#   docker build --build-arg REFRESH=$(date +%s) -t recon .
# Pass a token to avoid GitHub release API rate limits while engines install:
#   docker build --secret id=github_token,env=GITHUB_TOKEN -t recon .
#
# By default the database is an embedded Postgres under /data. Set RECON_DB_URL
# to use an external one instead. Report export runs the bundled facet CLI; set
# FACET_URL to a facet server (`facet serve`) so it renders there, because the
# image carries no Chromium of its own.

ARG GO_VERSION=1.27.5
ARG NODE_VERSION=24
ARG PYTHON_VERSION=3.12
ARG PNPM_VERSION=11.22.0
ARG FACET_VERSION=0.1.95
ARG ZIZMOR_VERSION=1.24.1

FROM node:${NODE_VERSION}-bookworm-slim AS ui
ARG PNPM_VERSION
RUN npm install --global pnpm@${PNPM_VERSION}
WORKDIR /src/app
COPY app/package.json app/pnpm-lock.yaml app/pnpm-workspace.yaml ./
RUN --mount=type=cache,target=/root/.local/share/pnpm/store \
    pnpm install --frozen-lockfile
COPY app/ ./
RUN pnpm build

FROM golang:${GO_VERSION}-bookworm AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN --mount=type=cache,target=/go/pkg/mod go mod download
COPY . .
COPY --from=ui /src/app/dist ./app/dist
RUN --mount=type=cache,target=/go/pkg/mod --mount=type=cache,target=/root/.cache/go-build \
    go generate ./internal/engines/scan/prowler/catalog \
    && go build -trimpath -o /out/reconctl ./cmd/reconctl

# Prowler is a Python tool recon only locates on PATH, so it is installed from the
# commit the embedded catalogue and argument schema were generated against.
FROM python:${PYTHON_VERSION}-slim-bookworm AS prowler
RUN apt-get update \
    && apt-get install -y --no-install-recommends git \
    && rm -rf /var/lib/apt/lists/*
COPY internal/engines/scan/prowler/catalog/types.go /tmp/types.go
RUN python -m venv /opt/prowler \
    && commit="$(sed -n 's/.*PinnedCommit *= *"\([0-9a-f]\{40\}\)".*/\1/p' /tmp/types.go)" \
    && test -n "$commit" \
    && /opt/prowler/bin/pip install --no-cache-dir "git+https://github.com/prowler-cloud/prowler.git@${commit}" \
    && /opt/prowler/bin/pip check

# The facet release binary is a glibc Node SEA, so it runs on this bookworm base
# where the musl build inside ghcr.io/flanksource/facet would not. Digests are the
# ones GitHub records for the v${FACET_VERSION} release assets; bump them with it.
FROM debian:bookworm-slim AS facet
ARG FACET_VERSION
ARG TARGETARCH
ARG FACET_SHA256_AMD64=29705a80cb27f3d1b47ca9f5fd6f0a039817b533e3522a47f88d9c5542b1ac96
ARG FACET_SHA256_ARM64=87e6820899f55e7a3debf7a0041bb57a84dda6bd9a9d88de6aefc06c44e5ecd4
RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates curl \
    && rm -rf /var/lib/apt/lists/*
RUN case "${TARGETARCH}" in \
        amd64) asset=facet-linux-x64; digest="${FACET_SHA256_AMD64}" ;; \
        arm64) asset=facet-linux-arm64; digest="${FACET_SHA256_ARM64}" ;; \
        *) echo "unsupported TARGETARCH ${TARGETARCH}" >&2; exit 1 ;; \
    esac \
    && curl -fsSL -o /usr/local/bin/facet "https://github.com/flanksource/facet/releases/download/v${FACET_VERSION}/${asset}" \
    && echo "${digest}  /usr/local/bin/facet" | sha256sum -c - \
    && chmod 0755 /usr/local/bin/facet \
    && facet --version

# Prowler shells out to zizmor to scan GitHub Actions workflows, and skips that
# check when it is missing. The version and digests are the ones Prowler's own
# Dockerfile pins at PinnedCommit; move them with it.
FROM debian:bookworm-slim AS zizmor
ARG ZIZMOR_VERSION
ARG TARGETARCH
ARG ZIZMOR_SHA256_AMD64=a8000f3c683319a523d3b20df0e75457ba591f049cfcbfa98966631b56733c03
ARG ZIZMOR_SHA256_ARM64=d66e37ef8a375fb07939c630ebf9709a6e0f20242bdc3faf672a7ed97e0b768d
RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates curl \
    && rm -rf /var/lib/apt/lists/*
RUN case "${TARGETARCH}" in \
        amd64) target=x86_64-unknown-linux-gnu; digest="${ZIZMOR_SHA256_AMD64}" ;; \
        arm64) target=aarch64-unknown-linux-gnu; digest="${ZIZMOR_SHA256_ARM64}" ;; \
        *) echo "unsupported TARGETARCH ${TARGETARCH}" >&2; exit 1 ;; \
    esac \
    && curl -fsSL -o /tmp/zizmor.tar.gz "https://github.com/zizmorcore/zizmor/releases/download/v${ZIZMOR_VERSION}/zizmor-${target}.tar.gz" \
    && echo "${digest}  /tmp/zizmor.tar.gz" | sha256sum -c - \
    && tar -xzf /tmp/zizmor.tar.gz -C /tmp \
    && install -m 0755 /tmp/zizmor /usr/local/bin/zizmor \
    && zizmor --version

FROM python:${PYTHON_VERSION}-slim-bookworm
ARG REFRESH=0

RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates curl git libpcap0.8 \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --uid 10001 --create-home --home-dir /home/recon --shell /usr/sbin/nologin recon \
    && mkdir -p /opt/recon/bin /data \
    && chown -R recon:recon /opt/recon /data

COPY --from=prowler /opt/prowler /opt/prowler
COPY --from=build /out/reconctl /usr/local/bin/reconctl
COPY --from=facet /usr/local/bin/facet /usr/local/bin/facet
COPY --from=zizmor /usr/local/bin/zizmor /usr/local/bin/zizmor

# Expose Prowler without adding its Python dependencies' commands to PATH.
RUN ln -s /opt/prowler/bin/prowler /usr/local/bin/prowler

ENV HOME=/home/recon \
    PATH=/opt/recon/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin

# Managed engines (trivy, cinc-auditor, the ProjectDiscovery tools) are installed
# as root because cinc-auditor resolves to an operating-system package; the
# binaries it drops into /opt/recon/bin are world-executable. Prowler has to
# already be on PATH, which makes this step also prove the venv works.
RUN --mount=type=secret,id=github_token,required=false \
    echo "engines refresh: ${REFRESH}" \
    && if [ -s /run/secrets/github_token ]; then export GITHUB_TOKEN="$(cat /run/secrets/github_token)"; fi \
    && reconctl engine install --yes --bin-dir /opt/recon/bin \
    && chown -R recon:recon /home/recon

# Run as the service user so the nuclei corpus and the embedded Postgres
# distribution land in the home directory that will own them at runtime. Postgres
# refuses to start as root.
USER recon
RUN --mount=type=secret,id=github_token,required=false \
    echo "templates refresh: ${REFRESH}" \
    && if [ -s /run/secrets/github_token ]; then export GITHUB_TOKEN="$(cat /run/secrets/github_token)"; fi \
    && reconctl engine templates update \
    && reconctl db url --data-dir /tmp/warm-postgres >/dev/null \
    && rm -rf /tmp/warm-postgres

# Fails the build when an engine is missing, or older than recon supports.
RUN reconctl doctor --bin-dir /opt/recon/bin

WORKDIR /data
VOLUME /data
EXPOSE 8280
ENTRYPOINT ["reconctl"]
CMD ["serve", "--host", "0.0.0.0", "--port", "8280", "--bin-dir", "/opt/recon/bin", "--data-dir", "/data/postgres", "--root", "/data"]
