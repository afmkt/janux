# Janux

[![CI](https://github.com/afmkt/janux/actions/workflows/ci.yml/badge.svg)](https://github.com/afmkt/janux/actions/workflows/ci.yml)

**A self-hosted, passwordless auth server and OIDC/OAuth2 provider.** One Rust
binary with an embedded web UI: give it a config file and it becomes the
identity provider for your apps and services — users sign in with a magic
link, an SMS code, a passkey, or an existing account (Google, Microsoft,
Apple, Keycloak, …). There are no passwords anywhere in the system.

Janux is for teams that want to **own** their identity infrastructure instead
of renting it:

- **You operate it.** A Docker image or a bare binary, your database (a local
  Turso file or PostgreSQL), your keys, your traffic. No SaaS dependency, no
  per-user pricing, no data leaving your infrastructure.
- **It is a server, not a library.** Your apps integrate through standard
  OIDC/OAuth2 — plus SCIM 2.0 for provisioning — so nothing locks you in.
- **Multi-tenant from day one.** One janux process serves many products and
  domains as isolated tenants, each with its own signing keys, policies, and
  provider config.
- **Pre-1.0 and actively developed.** Expect changes between versions;
  evaluate accordingly before depending on it critically.

Stack: Rust · Salvo · Toasty (Turso / PostgreSQL) · webauthn-rs · RSA-signed
JWTs · React/Vite UI embedded in the binary.

## Features

### Passwordless sign-in

- **Magic-link email** — SMTP relay, Resend, or Zonemail (self-hosted
  DNS+SMTP) backends.
- **SMS one-time codes** — Aliyun SMS.
- **Passkeys (WebAuthn)**, and **TOTP** as step-up MFA demanded by policy.
- **Social sign-in** through any OIDC or OAuth2 issuer — operator-configured
  presets (Google, Microsoft, Apple, GitHub, Auth0, Okta, Keycloak,
  Authentik, Zitadel, …); nothing is hardcoded.
- **One unified request/verify ceremony** — sign-in and sign-up are the same
  flow. The credential *is* the identity: there are no usernames, and every
  human-facing name is derived from verified credentials
  ([design record](docs/credential-first-identity.md)).
- Abuse resistance by default: ALTCHA proof-of-work captcha on the request
  ceremonies, rate limiting, and an audit log of protected-endpoint activity.

### OIDC / OAuth2 provider

- Authorization code + PKCE; refresh-token rotation with reuse detection.
- `/.well-known` discovery, JWKS, `/userinfo`.
- Token introspection (RFC 7662) and revocation (RFC 7009).
- Device flow; dynamic client registration (RFC 7591 — per-tenant opt-in,
  `dcr`-role gated).
- RP-initiated logout and durable back-channel logout (queued deliveries
  survive restarts and RP outages).

### Multi-tenancy, RBAC, provisioning

- Tenants resolve from the request `Host`; added domains are gated behind a
  DNS TXT ownership challenge, and subdomains of a verified domain join
  freely.
- Bounded role hierarchy (`root`, `admin`, `scim`, `dcr`, `user`, `guest`)
  with level gates that close privilege escalation by construction;
  **default-deny on every endpoint**.
- API keys for machine access — a key never outlives its owner: deleting or
  deactivating a user poisons its tokens in the revocation store.
- SCIM 2.0 (`/scim/v2/*`) driven by `client_credentials` machine principals.

### Hosted UI and branding

- Embedded React SPA — unified login, admin console, consent, and device
  pages — served from the binary; no static hosting to manage.
- Theming, branding, and i18n overrides are **files only** (`pages_dir`):
  edit a file, refresh the browser — no rebuild, no restart
  ([guide](docs/frontend-customization.md)).
- Every frontend API call goes through a TypeScript client generated from the
  server's own OpenAPI spec, so contract drift fails CI.

### Operations

- Single binary; multi-arch (amd64/arm64) Docker images on GHCR, published
  automatically when CI is green on `main` and on version tags.
- TLS via built-in ACME (automatic certificates, set `acme_dir`) or any
  reverse proxy; session cookies are `Secure` and host-only.
- Forward-auth gating of existing apps (`/api/v1/auth/verify` behind Caddy
  or nginx — see [`examples/`](examples/)).
- Prometheus metrics endpoint and health/readiness probes.
- Cold CLI operations — `janux rotate-key` (encryption-key rotation) and
  `janux dump-frontend` (UI override scaffold) — [docs/cli.md](docs/cli.md).

## Quickstart

### A. Try the demo stack (Docker Compose)

The most hands-on way to see janux work: a self-contained compose stack
(janux + Caddy + a forward-auth-gated static app + a second janux signing in
*through* the first via OIDC + a local Mailpit inbox — no SaaS, no mail
credentials).

```sh
# Add to the Docker host's /etc/hosts (harmless to add up front):
#   127.0.0.1  auth.local
#   127.0.0.1  app.local
cd examples/oauth2-provider-client
docker compose up -d --build
```

Open <https://localhost> and sign in with the magic link delivered to the
local inbox at <http://localhost:8025>. On macOS, trust Caddy's local CA once
— the [example README](examples/oauth2-provider-client/README.md) walks
through it.

### B. Run your own instance (Docker)

Start from the annotated template and make it yours:

```sh
mkdir -p config && cp examples/janux.example.toml config/janux.toml
```

Edit `config/janux.toml`:

- `encryption_key` — generate your own with `openssl rand -hex 32`. The
  template ships the well-known dev key WITH `debug = true`, so the server
  warns loudly and boots; a production config (`debug = false`, the default)
  refuses to boot entirely on that key.
- `[seed.smtp]` / `[seed.resend]` — your mail backend. The template's
  `mailpit` host only exists inside the demo stack.
- `[[seed]]` — your tenant `name`, `domains`, and the bootstrap admin's
  `email` (that inbox receives the first magic link).
- Drop `pages_dir` unless you are mounting frontend overrides.

Then run it (image `ghcr.io/afmkt/janux`, multi-arch):

```sh
docker run -d --name janux -p 8080:8080 \
  -v "$PWD/config:/app/config:ro" \
  -v janux-data:/app/data \
  ghcr.io/afmkt/janux:latest \
  janux --config /app/config/janux.toml
```

Open <http://localhost:8080> and sign in with the magic link.

### C. From source

Prerequisites: Rust (stable — the crate uses edition 2024), Node 22,
[`just`](https://github.com/casey/just).

```sh
cd frontend && npm ci && cd ..
cp examples/janux.example.toml janux.toml   # edit as in B; ./janux.toml is the default --config path
just run        # builds the frontend, then starts the server on :8080
```

For frontend work with hot reload: `just dev` (Vite dev server + backend).

## Configuration

One file, passed explicitly: `janux --config <file>` (default
`./janux.toml`). There is **no layering, no search path, and no auto-loaded
`.env`** — a missing or malformed file is a clean boot failure, never a
half-boot.

- **Required:** `database_url` (the *only* database locator janux has —
  `turso:<path>` or `postgresql://…`) and `encryption_key` (64 hex chars).
- **Overrides:** `JANUX__*` env vars beat every file value
  (`JANUX__encryption_key`, `JANUX__database_url`, …).
  [`.env.example`](.env.example) documents them — it is documentation only;
  janux never reads `.env` files.
- **Bootstrap:** `[[seed]]` sections create or repair tenant state on boot
  (domains, roles, users, policies, providers, OAuth2 clients) under an
  `on_conflict` policy (`warning` keeps existing rows and logs drift;
  `update` makes the file authoritative).
- Everything else — every field, recipe, and gotcha:
  **[docs/config.md](docs/config.md)**.

## CLI

| Command | Does |
|---|---|
| `janux [--config <file>]` | Start the auth server |
| `janux dump-frontend <dir>` | Extract the embedded frontend as an override scaffold, then exit (no config or DB needed) |
| `janux rotate-key <new-key>` | Re-encrypt every at-rest secret under a new encryption key, then exit (cold — stop the server first) |

Full usage — Docker invocation, exit codes, when to use which:
**[docs/cli.md](docs/cli.md)**.

## Security

### Built-in properties

- No passwords exist. Every at-rest secret (signing-key privates, provider
  secrets, TOTP/API-key/SCIM secrets, mail/SMS credentials) is encrypted with
  AES-256-GCM under `encryption_key`; rotation is `janux rotate-key`.
- RSA-signed JWTs; refresh rotation with reuse detection; durable revocation
  store; API keys die with their owner.
- RBAC is default-deny with a bounded role hierarchy; redirects and verify
  paths fail closed; comparisons are constant-time.
- The Docker image runs non-root (UID 10001, no login shell).
- CI gates every push: `clippy -D warnings`, `cargo-audit` against
  `Cargo.lock`, the OpenAPI contract drift check, and all test tiers.

### Operator checklist

- Generate your own `encryption_key`; prefer `JANUX__encryption_key` in the
  environment over the file, and keep `debug = false` (the production
  posture) in the same reviewable place.
- Keep `debug = true` off reachable hosts — it puts the full failure reason
  (which check failed, which role is missing) into 401/403 responses.
- `trust_forwarded_headers` only when *every* request passes a reverse proxy
  that overwrites `X-Forwarded-*` and janux's port is not directly reachable.
- Serve over TLS (built-in ACME or a proxy); session cookies require `Secure`.
- Keep config files readable only by the janux user — they can carry a
  `database_url` with embedded credentials.

### Reporting vulnerabilities

Please do **not** open a public issue for a security hole. Report privately
through GitHub: the repository's **Security** tab →
[Report a vulnerability](https://github.com/afmkt/janux/security/advisories/new).
If private reporting is not enabled on the repo, contact the maintainer
([@afmkt](https://github.com/afmkt)) directly.

## Contributing

### One branch: `main`

janux is trunk-based: **all work lands directly on `main`** — no feature
branches, no PR ceremony, no long-lived branches. That only works with
discipline:

- **Keep `main` green.** CI runs on every push (lint, contract drift, all
  test tiers, dependency audit). If you break it, fix forward immediately.
- **Announce big changes before starting them.** Open an issue describing
  what you plan to do so parallel work doesn't collide — in a single-branch
  repo, coordination *is* the process.
- **Small, focused commits** with short imperative messages (`fix …`,
  `docs: …`, `config: …` — prefixes when they help).
- **Regenerate the API contract when you change the surface.** If routes or
  handlers change, run `just openapi` and commit the regenerated
  `frontend/openapi.json` + `frontend/src/api` — CI fails on drift.
- **Never commit local config or secrets.** `janux.toml` is gitignored; the
  tracked template is `examples/janux.example.toml`.
- AI coding agents working in this repo follow [AGENTS.md](AGENTS.md) — the
  same trunk rules, plus: leave changes uncommitted for human review.

### Setup and daily commands

```sh
cd frontend && npm ci && cd ..   # once
just dev        # Vite dev server + backend (hot reload)
just run        # build frontend, then run the server
just build      # debug build (embeds frontend/dist)
just release    # optimized release build
just openapi    # regenerate the OpenAPI spec + TS client after API changes
```

### Tests

| Command | Tier |
|---|---|
| `just unit` | In-module + unit tests — no DB, no network |
| `just integration` | Real server subprocess, API-level flows |
| `just e2e` | HTTP-level end-to-end against one shared server |
| `just ui` | Browser-driven Playwright suite (run `just ui-deps` once) |
| `just compliant` | Black-box OIDC/OAuth2/SCIM conformance (Python + uv) |
| `just test` | unit + integration + e2e |

The Rust tiers share process-wide singletons (revocation store, throttle
caches) and run single-threaded by design. Details:
[tests/README.md](tests/README.md).

### Style

`cargo fmt` (config in `rustfmt.toml`: max width 100) and a clean
`cargo clippy --all-targets -- -D warnings` are enforced; the frontend has
ESLint and vitest (`npm run lint` / `npm run test` in `frontend/`).

## Code of conduct

janux is a small project built by people who want to keep it that way:
constructive, respectful, low-drama. In all project spaces (issues, commits,
discussions, chat):

- Assume good intent; criticize ideas, not people.
- Harassment, insults, personal or political attacks, and bad-faith
  disruption are not tolerated, in any form.
- Disagreements are technical and get settled with evidence — tests, specs,
  docs — not volume.
- Maintainers may moderate (edit, close, remove, block) to protect the
  project's tone.

This code is modeled on the
[Contributor Covenant](https://www.contributor-covenant.org). Report conduct
issues to the maintainer privately via GitHub.

## Repository layout

| Path | Contents |
|---|---|
| `src/` | Server: `router.rs`, factors (`email`, `otp`, `totp`, `passkey`, `social`), OIDC IdP (`oidc.rs`, `oidc_ext.rs`), RBAC (`role.rs`, `policy.rs`), tenancy (`db.rs`, `domain.rs`, `seed.rs`) |
| `src/bin/` | Dev-only tools: `openapi` (spec generation), `toasty` (DB shell) — not shipped in the Docker image |
| `frontend/` | Vite + React multi-entry app (`login`, `admin`, `consent`, `device`, `editor`) with the generated OpenAPI client (`src/api/`) |
| `tests/` | Rust test tiers + `compliant/` Python conformance suite |
| `examples/` | Runnable `docker compose` scenarios ([README](examples/README.md)) |
| `docs/` | [`config.md`](docs/config.md) · [`cli.md`](docs/cli.md) · [`frontend-customization.md`](docs/frontend-customization.md) · design records ([`credential-first-identity.md`](docs/credential-first-identity.md), [`ceremony-policy-layer.md`](docs/ceremony-policy-layer.md), [`ext.md`](docs/ext.md)) |
| `scripts/` | Helper scripts |

## License

[Apache-2.0](LICENSE)
