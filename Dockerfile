# Multi-arch by design: no platform is pinned.
#   dev  (Apple Silicon): docker build .            -> native arm64
#   prod (x64 linux):     built on the server       -> native amd64
#   amd64 image from Mac: docker buildx build --platform linux/amd64 .

# Base images are pinned by manifest-list digest (M7): reproducible
# builds, no silent toolchain drift. Bump deliberately, e.g.:
#   https://hub.docker.com/_/node?tab=tags -> 22-bookworm-slim -> digest

# ── Complete rebuild flow: backend -> OpenAPI spec -> frontend ─────
#   1. deps     (Rust):  dependency-only build (shared layer cache)
#   2. spec     (Rust):  generate a FRESH openapi spec from the compiled
#                        router (`cargo run --bin openapi`)
#   3. frontend (Node):  regenerate the client from the spec, then build dist
#   4. builder  (Rust):  embed the freshly built dist, release build janux
# The embedded frontend is built from a spec generated from the shipped backend,
# so it always matches the binary even if frontend/openapi.json or frontend/src/api
# drift in the repo. `spec` and `builder` both build FROM `deps` (NOT each other):
# the real crate must compile fresh against the REAL dist — reusing `spec`'s cache
# would embed the empty placeholder `spec` compiled against, because cargo does not
# recompile a crate whose sources are unchanged when only the embed folder changes.

# ── 1. Dependency-only build (shared layer cache) ──────────────────
# Dummy targets + empty rust-embed folders: rust-embed (v8) checks folder
# existence at compile time, so frontend/dist must exist.
FROM rust:bookworm@sha256:82150a52ec202c1b14d7817e14516c392bb7f5cfebd88f1ed531cb37ebd39922 AS deps
WORKDIR /build

# pkg-config + libssl-dev: OpenSSL headers for the native-tls-based crates
# (janux's direct reqwest 0.13, salvo/tokio-openssl, the webauthn
# attestation CA, lettre). The oauth2/openidconnect path builds on reqwest
# 0.12 with rustls (bundled Mozilla roots plus the platform store via
# rustls-native-certs, which honors SSL_CERT_FILE) and links no OpenSSL.
RUN apt-get update \
    && apt-get install -y --no-install-recommends pkg-config libssl-dev \
    && rm -rf /var/lib/apt/lists/*

COPY Cargo.toml Cargo.lock ./
RUN mkdir -p src/bin frontend/dist \
    && echo 'fn main() {}' > src/main.rs \
    && echo 'fn main() {}' > src/bin/openapi.rs \
    && cargo build --release

# ── 2. Spec: backend -> fresh OpenAPI spec ─────────────────────────
# The openapi binary re-includes the whole module tree; it never reads the
# embedded assets, so the empty frontend/dist from the deps layer is enough.
FROM deps AS spec
COPY build.rs ./
COPY src/ ./src/
RUN cargo run --release --bin openapi > frontend/openapi.json

# ── 3. Frontend: fresh spec + generated client -> dist ─────────────
# node_modules/ and dist/ are excluded by .dockerignore; the fresh spec from
# the backend overwrites the committed frontend/openapi.json before client gen.
FROM node:22-bookworm-slim@sha256:83f487e0a63425e5b4d146fb5e5be574bcbe1b7b843d3ebafdd95eaf7767a7e5 AS frontend
WORKDIR /build/frontend
COPY frontend/package.json frontend/package-lock.json ./
RUN npm ci
COPY frontend/ ./
COPY --from=spec /build/frontend/openapi.json ./openapi.json
RUN npm run openapi \
    && npm run build

# ── 4. Janux: release build embedding the freshly built dist ───────
FROM deps AS builder
COPY build.rs ./
COPY src/ ./src/
COPY --from=frontend /build/frontend/dist ./frontend/dist
# `touch` forces main.rs (and thus the rust-embed of dist) to recompile against
# the real dist copied above.
RUN touch src/main.rs && cargo build --release

# ── 4b. Export: the bare release binary, for CI ─────────────────────
# `docker buildx build --target export --output type=local,dest=binary-out .`
# extracts JUST the binary: the test tiers spawn it and the image-assembly
# jobs (Dockerfile.release) wrap it — one compile per arch instead of a
# separate debug build plus an in-container release build. `scratch` keeps
# the export to the one file instead of the builder stage's whole
# filesystem. Never the default target: plain `docker build .` still ends
# at the runtime stage below.
FROM scratch AS export
COPY --from=builder /build/target/release/janux /janux

# ── 5. Runtime ────────────────────────────────────────────────────
FROM debian:bookworm-slim@sha256:88200866dfff7ea7f5cbcb6ec7c8a701889efe6fe859fe64d6990e4b07ea4171
# curl: HTTP health probes (image HEALTHCHECK + compose healthcheck hit
# /api/v1/health/ready)
RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates libssl3 curl \
    && rm -rf /var/lib/apt/lists/* \
    # M7: an IdP must not run as root. Fixed UID/GID (no login shell, no
    # home) so volume ownership is portable across hosts.
    && groupadd --gid 10001 janux \
    && useradd --uid 10001 --gid janux --shell /usr/sbin/nologin --no-create-home janux \
    && mkdir -p /app/data \
    && chown -R janux:janux /app
WORKDIR /app
COPY --from=builder /build/target/release/janux /usr/local/bin/janux

# Tenant DBs, signing keys and the revocation store live here. An EMPTY
# named volume mounted at this path inherits the image ownership (UID
# 10001) on first use; a volume written by an old root-running image needs
# a one-off chown:
#   docker run --rm -v <volume>:/data debian:bookworm-slim chown -R 10001:10001 /data
VOLUME /app/data

EXPOSE 8080

# M7: image-level healthcheck so plain `docker run` gets the same
# broken-volume detection as compose (readiness is 503 unless the server
# state is injected and the backing database file is present — src/ops.rs).
HEALTHCHECK --interval=30s --timeout=5s --start-period=15s --retries=3 \
    CMD curl -fsS http://127.0.0.1:8080/api/v1/health/ready || exit 1

USER janux

# Config is bind-mounted at /app/config (a directory, not a single file) and
# selected explicitly: `janux --config /app/config/janux.toml` (the image CMD
# is plain `janux`, which loads ./janux.toml from the working dir). Mounted
# config files must be readable by UID 10001.
# A local-file `database_url` (e.g. `turso:./data/janux.db`) must live in a
# volume.
CMD ["janux"]
