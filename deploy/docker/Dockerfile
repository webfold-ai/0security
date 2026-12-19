# syntax=docker/dockerfile:1.7
#
# 0 — pre-built distribution image
#
# Multi-stage build:
#   stage 1 (builder):    node:24 + pnpm, builds the bundled CLI in /app/dist
#   stage 2 (toolbox):    ubuntu:26.04 + Node 24 + pentest/identity/Foxguard tooling
#   stage 3 (runtime):    toolbox + CLI — the default target
#
# Platforms: linux/amd64 and linux/arm64. The published image is a multi-platform manifest built by
# .github/workflows/docker-publish.yml with one native runner per platform. Nothing in this file is
# architecture specific except AzureHound, which selects its pinned checksum from TARGETARCH.
#   docker buildx build --platform linux/arm64 -f deploy/docker/Dockerfile .
#
#   docker build -f deploy/docker/Dockerfile --target toolbox   →  tooling only, no CLI (useful as smolvm image)
#   docker build -f deploy/docker/Dockerfile                    →  full runtime image
#
# Usage:
#   docker run --rm -e AZURE_OPENAI_API_KEY=$KEY \
#     ghcr.io/0sec-labs/0security:latest -p "Review /work"
# Build args:
#   INSTALL_SECLISTS=1     include SecLists wordlists (~1GB extra, off by default)
#   AZUREHOUND_VERSION=vX  pin the AzureHound release (checksum-verified, see below)
# Build secrets (optional, official publishes only; a plain build embeds no telemetry keys):
#   --secret id=zero_release_sentry_dsn,env=ZERO_RELEASE_SENTRY_DSN
#   --secret id=zero_release_posthog_key,env=ZERO_RELEASE_POSTHOG_KEY

# In-repo Foxguard scanner, built once and copied into the toolbox.
FROM rust:1.93-bookworm@sha256:7c4ae649a84014c467d79319bbf17ce2632ae8b8be123ac2fb2ea5be46823f31 AS foxguard-builder
# Foxguard is built from this repository (packages/foxguard), not downloaded. The
# toolchain comes from packages/foxguard/rust-toolchain.toml through scripts/ensure-rust.sh, so the
# image, CI and the release binaries use the same compiler.
ENV CARGO_BUILD_JOBS=2
WORKDIR /build
COPY packages/foxguard/rust-toolchain.toml packages/foxguard/rust-toolchain.toml
COPY scripts/ensure-rust.sh scripts/ensure-rust.sh
RUN bash scripts/ensure-rust.sh
COPY packages/foxguard packages/foxguard
RUN cd packages/foxguard && cargo build --locked --release --bin foxguard \
    && install -D -m 0755 target/release/foxguard /out/foxguard

# Shared Node payload; the toolbox does not depend on application compilation.
FROM node:24.23.0-bookworm@sha256:cc20f01f0ea153efb1ec65804424f45637920784bba93874171d228c386fcb5f AS node-runtime

# ---------- Stage 1: builder ----------
FROM node-runtime AS builder

ENV PNPM_HOME=/root/.local/share/pnpm \
    PATH=/root/.local/share/pnpm:$PATH \
    CI=1

RUN corepack enable && corepack prepare pnpm@9.15.9 --activate

WORKDIR /app

# Copy manifests first for better layer caching
COPY package.json pnpm-lock.yaml pnpm-workspace.yaml ./
COPY scripts ./scripts
COPY packages ./packages
COPY enterprise ./enterprise
COPY docs/assets ./docs/assets

# Pull in any other workspace files referenced by package.json globs
COPY LICENSE-APACHE LICENSE-MIT README.md ./

RUN pnpm install --frozen-lockfile
# Release keys arrive as BuildKit secrets (never ARG/ENV), so they are absent from
# layer history, build logs and cache metadata. They are exported for this one
# command only; a missing or empty secret leaves the variables unset and the bundle
# embeds nothing, exactly like a source build.
RUN --mount=type=secret,id=zero_release_sentry_dsn,required=false \
    --mount=type=secret,id=zero_release_posthog_key,required=false \
    set -eu; \
    if [ -s /run/secrets/zero_release_sentry_dsn ]; then \
        ZERO_RELEASE_SENTRY_DSN="$(cat /run/secrets/zero_release_sentry_dsn)"; \
        export ZERO_RELEASE_SENTRY_DSN; \
    fi; \
    if [ -s /run/secrets/zero_release_posthog_key ]; then \
        ZERO_RELEASE_POSTHOG_KEY="$(cat /run/secrets/zero_release_posthog_key)"; \
        export ZERO_RELEASE_POSTHOG_KEY; \
    fi; \
    pnpm build

# Install native runtime dependencies with their required build lifecycle.
WORKDIR /app/dist
RUN npm ci --omit=dev --no-audit --no-fund

# ---------- Stage 2: toolbox ----------
FROM ubuntu:26.04 AS toolbox

ARG INSTALL_SECLISTS=0
ARG DEBIAN_FRONTEND=noninteractive

ENV NODE_ENV=production \
    PATH=/usr/local/bin:/usr/local/sbin:/usr/bin:/usr/sbin:/bin:/sbin

# Reuse the official Node image payload rather than downloading another runtime.
COPY --from=node-runtime /usr/local/bin/node /usr/local/bin/node
COPY --from=node-runtime /usr/local/lib/node_modules /usr/local/lib/node_modules
RUN ln -s ../lib/node_modules/npm/bin/npm-cli.js /usr/local/bin/npm \
    && ln -s ../lib/node_modules/npm/bin/npx-cli.js /usr/local/bin/npx

# Base system + pentest tooling.
# `ripgrep` is included because the audit/scan agent's discovery loop
# defaults to `rg` for fast source-tree searches across npm/cargo/oci
# packages — without it, every audit run logs `spawnSync rg ENOENT`
# and the agent falls back to slower `find` + per-file reads, hurting
# scan quality. Cheap to add (a few MB) and the agent has been
# expecting it since the audit subcommand shipped.
RUN apt-get update && apt-get install -y --no-install-recommends \
        ca-certificates curl wget gnupg jq git unzip xz-utils \
        ripgrep \
        skopeo \
        python3 python3-requests python3-bs4 \
        sqlmap nmap nikto gobuster hydra john ffuf wfuzz \
        whatweb wafw00f dirb \
    && rm -rf /var/lib/apt/lists/*

# Optional: SecLists wordlists (large)
RUN if [ "$INSTALL_SECLISTS" = "1" ]; then \
        apt-get update && apt-get install -y --no-install-recommends seclists \
        && rm -rf /var/lib/apt/lists/*; \
    fi

# ---------- Active Directory / cloud-identity tooling ----------
# Kept as its own block (rather than folded into the base apt line above) so it
# lands before the app COPY: iterating on engine code doesn't re-run any of it.
#
#   ldap-utils   ldapsearch — raw LDAP enumeration, the cheap first probe before
#                committing to a full graph collection
#   krb5-user    kinit/klist/kdestroy — ticket handling for Kerberos-auth runs
#                and for feeding TGTs to the impacket scripts below
#   python3-venv ubuntu:26.04 ships python3 without ensurepip; needed for the
#                venv created in the next layer
RUN apt-get update && apt-get install -y --no-install-recommends \
        ldap-utils krb5-user python3-venv \
    && rm -rf /var/lib/apt/lists/*

# Impacket + Certipy + the BloodHound CE collector come from PyPI, not apt.
#
# ubuntu:26.04 marks the system interpreter EXTERNALLY-MANAGED (PEP 668), so a
# bare `pip install` aborts. The two escapes are `--break-system-packages` and a
# venv; this uses a venv. `--break-system-packages` would let these packages'
# deep, tightly-pinned dependency trees (certipy-ad pins cryptography and
# impacket to exact minor ranges) overwrite the apt-managed python3-requests /
# python3-bs4 that the agent's own helper scripts import — a silent way to break
# unrelated scanning.
#
# The venv is deliberately NOT added to PATH: its bin/ contains a `python3` that
# would shadow the system interpreter and hide those same apt-installed modules.
# The console scripts are symlinked into /usr/local/bin instead — their shebangs
# hardcode the venv interpreter's absolute path, so they resolve correctly when
# invoked through the symlink.
#
# Impacket declares its examples via setuptools `scripts=`, so they install
# under their original filenames (secretsdump.py, GetUserSPNs.py, GetNPUsers.py,
# psexec.py, wmiexec.py, ntlmrelayx.py, ...) — hence the *.py symlink loop.
# bloodhound-ce is the CE-format collector whose JSON the `adgraph` analyzer
# ingests; the legacy `bloodhound` package emits the old pre-CE schema.
RUN python3 -m venv /opt/ad-tools \
    && /opt/ad-tools/bin/pip install --no-cache-dir --upgrade pip \
    && /opt/ad-tools/bin/pip install --no-cache-dir \
        impacket==0.13.1 \
        certipy-ad==5.1.0 \
        bloodhound-ce==1.9.1 \
    && for f in /opt/ad-tools/bin/*.py; do ln -sf "$f" /usr/local/bin/; done \
    && ln -sf /opt/ad-tools/bin/certipy /usr/local/bin/certipy \
    && ln -sf /opt/ad-tools/bin/bloodhound-ce-python /usr/local/bin/bloodhound-ce-python \
    && rm -rf /root/.cache/pip

# AzureHound — the Azure/Entra collector. It's a Go binary shipped as a GitHub
# release asset, so there's no apt/pip package to pin; instead the tag is pinned
# and the download is checked against a SHA-256 recorded here. These two digests
# are the vendor-published `.sha256` sidecars, independently reproduced by
# downloading and hashing both archives (2026-07-27) — not copied on trust. If
# SpecterOps ever replaces the assets behind the tag, this build fails loudly
# instead of silently shipping different code.
#
# Default-on (unlike INSTALL_SECLISTS) because it's ~13MB and verifiable; the
# opt-in pattern is reserved for heavy or unverifiable additions.
ARG AZUREHOUND_VERSION=v3.0.0
ARG TARGETARCH
RUN set -eux; \
    arch="${TARGETARCH:-amd64}"; \
    case "$arch" in \
        amd64) sha256=d4bc8a09d90a5e6f0a1c8850ac732e6eeee93767edb13c1bdb85082156821d39 ;; \
        arm64) sha256=40811a96fc95022e49186de14b5defeabbb21e27d9300382b0405057c2f66365 ;; \
        *) echo "AzureHound ${AZUREHOUND_VERSION}: no pinned checksum for TARGETARCH=${arch}" >&2; exit 1 ;; \
    esac; \
    curl -fsSL -o /tmp/azurehound.zip \
        "https://github.com/SpecterOps/AzureHound/releases/download/${AZUREHOUND_VERSION}/AzureHound_${AZUREHOUND_VERSION}_linux_${arch}.zip"; \
    echo "${sha256}  /tmp/azurehound.zip" | sha256sum -c -; \
    unzip -j /tmp/azurehound.zip azurehound -d /usr/local/bin; \
    chmod +x /usr/local/bin/azurehound; \
    rm -f /tmp/azurehound.zip

# Foxguard — static scanner built from packages/foxguard (stage foxguard-builder).
COPY --from=foxguard-builder /out/foxguard /usr/local/bin/foxguard

# Create the non-root runtime user and a writable work directory.
# ubuntu:26.04 ships a default ubuntu user (uid 1000).
# GitHub CLI from the official release, not Ubuntu's apt package: the console
# needs `gh auth status --json hosts` (gh >= 2.67), and apt on this base can lag
# far behind. The release tarball is checked against the vendor's own checksums
# file, and TARGETARCH keeps the multi-platform build honest.
ARG GH_VERSION=2.108.0
RUN set -eux; \
    arch="${TARGETARCH:-amd64}"; \
    case "$arch" in \
        amd64|arm64) ;; \
        *) echo "GitHub CLI: no release asset for TARGETARCH=${arch}" >&2; exit 1 ;; \
    esac; \
    asset="gh_${GH_VERSION}_linux_${arch}.tar.gz"; \
    base="https://github.com/cli/cli/releases/download/v${GH_VERSION}"; \
    work=/gh-install; mkdir -p "$work"; \
    curl -fsSL -o "$work/gh.tar.gz" "${base}/${asset}"; \
    curl -fsSL -o "$work/gh_checksums.txt" "${base}/gh_${GH_VERSION}_checksums.txt"; \
    (cd "$work" && grep " ${asset}$" gh_checksums.txt | sha256sum -c -); \
    tar -xzf "$work/gh.tar.gz" -C "$work"; \
    install -m 0755 "$work/gh_${GH_VERSION}_linux_${arch}/bin/gh" /usr/local/bin/gh; \
    rm -rf "$work"; \
    gh --version

RUN install -d -o ubuntu -g ubuntu /work
USER ubuntu
WORKDIR /work
CMD ["/bin/bash"]

# ---------- Stage 3: runtime ----------
FROM toolbox AS runtime
USER root

WORKDIR /app

# Copy the bundled CLI + its production node_modules from the builder
COPY --from=builder /app/dist /app/dist

# Make the bundled CLI globally invocable as `0security` and `0`.
RUN ln -s /app/dist/0.js /usr/local/bin/0security \
    && ln -s /app/dist/0.js /usr/local/bin/0 \
    && chmod +x /app/dist/0.js

# tini is PID 1 so SIGTERM reaches `0` (graceful drain) and zombies are reaped.
# openssh-client: `0 computers add --ssh` runs ssh and scp (host key checking stays on).
RUN apt-get update && apt-get install -y --no-install-recommends tini openssh-client \
    && rm -rf /var/lib/apt/lists/*

# State for the web console: HOME=/data puts everything under /data/.0 (database,
# credentials, access token). Created and owned before VOLUME so a fresh named
# volume inherits uid 1000. One process owns this volume: never mount it twice.
RUN install -d -o ubuntu -g ubuntu -m 0700 /data
ENV HOME=/data \
    ZERO_ALLOWED_HOSTS=localhost,127.0.0.1 \
    ZERO_INSTALL_METHOD=docker

LABEL org.opencontainers.image.title="0" \
      org.opencontainers.image.description="Security agents for your repositories." \
      org.opencontainers.image.source="https://github.com/0sec-labs/0security" \
      org.opencontainers.image.documentation="https://0security.dev/docs/docker" \
      org.opencontainers.image.licenses="MIT OR Apache-2.0" \
      org.opencontainers.image.vendor="0sec-labs"

# App code remains root-owned; only the workspace and /data are writable by the worker.
USER ubuntu
WORKDIR /work

# Web console (experimental, single node). The port is only published when you ask for it.
EXPOSE 48123
VOLUME /data
HEALTHCHECK --interval=30s --timeout=5s --start-period=60s --retries=3 \
    CMD curl -fsS http://127.0.0.1:48123/healthz >/dev/null || exit 1

# `docker run image scan ...` still works: the arguments replace CMD.
ENTRYPOINT ["/usr/bin/tini", "--", "node", "/app/dist/0.js"]
CMD ["--host", "0.0.0.0", "--server-mode"]
