# Janux

A self-hosted, passwordless **auth server and OIDC provider** you run as a single binary. Give it a config, point a browser at it, and your users sign in with a magic link, SMS code, social login, or passkey — no passwords to manage.

Stack: Rust · Salvo · Toasty (shared DB, tenant-scoped) · webauthn-rs · RSA-signed JWT · Vite/React UI.




## What it does

### Core

- **Passwordless authentication** — magic-link email, SMS OTP, social/OIDC federation, passkeys (WebAuthn), and TOTP as step-up MFA. One unified `request`/`verify` flow: sign-in and sign-up are the same ceremony.
- **OIDC / OAuth 2.0 provider** — authorization code + PKCE, refresh rotation with reuse detection, `/userinfo`, JWKS, introspection & revocation (RFC 7662/7009), device flow, dynamic client registration (RFC 7591, per-tenant opt-in, `dcr`-role gated), RP-initiated logout, and back-channel logout.
- **Hosted UI** — one unified login page (username → factor picker → verify), plus admin, consent, and device-login pages; every API call goes through a TypeScript client generated from the server's OpenAPI spec.

### Advanced

- **Multi-tenancy** — tenants are resolved from the request `Host`; each has its own signing keys, policies, and provider config, isolated by a `tenant_id` discriminator in a single shared database. Runtime-added domains are gated behind a DNS TXT ownership challenge (subdomains of a verified domain join freely); pending domains are never routed.
- **RBAC** — bounded role hierarchy with a level gate that closes privilege escalation by construction; default-deny on every endpoint.
- **SCIM 2.0** — `/scim/v2/*` provisioning driven by a `client_credentials` machine principal.
- **Forward-auth demo** — `examples/` is a self-contained `docker compose` stack (janux + Caddy + a gated `/app` page + a second janux instance signing in through the first via OIDC, with a local Mailpit inbox) that puts Janux behind Caddy to gate a protected path.


## Configuration

Layered TOML: `janux.toml` is the default config name; `janux -c <file>` (repeatable) layers
additional files on top (later files override earlier; `JANUX__*` env vars override everything).

| File | Purpose | Tracked? |
|---|---|---|
| `janux.example.toml` / `janux.toml` | platform config (bind, data dir, encryption key, proxy trust) + bootstrap tenant (roles, users, policies, provider config) | example tracked, local gitignored |
| `.env.example` | documents the env vars the server reads (not auto-loaded) | example tracked |
| `tests/test_config.toml` | test config with dummy values | tracked |

The seed shape is pinned by the `seed_toml_bootstraps_builtin_roles` test, so a typo fails at `cargo test` time instead of as a lockout on first boot.

The seed's runtime semantics — the per-tenant `on_conflict` flag (`warning` /
`update`, a SQL-style ON CONFLICT knob) governing the seed-data rows janux
writes into its tables, while file-based configuration (mail/SMS backends,
picker presets, per-domain session settings, `pages_dir`) is read from
janux.toml at boot and never stored — are documented in
[`docs/config.md`](docs/config.md); the task-oriented operator guide (recipes,
env overrides, boot behavior, gotchas) is
[`docs/config-guide.md`](docs/config-guide.md).

---

## CLI operations

Cold subcommands operate on the data dir directly and exit without starting
the server. Stop janux first — the database is locked while it runs. Their
logs go to stderr so stdout stays machine-readable.

| Command | Purpose |
|---|---|
| `janux mint <domain> <username> [roles...] [--issuer <url>] [--lifetime <secs>] [--label <name>]` | Sign a long-lived API key for an existing user and print the token to stdout (the ONLY line, so `janux mint … 2>/dev/null` pipes straight into a secret store; metadata goes to stderr). The key is recorded in the API-key registry (`list`/`revoke` as usual) and carries the user's roles, or the requested subset — no escalation. Out-of-band bootstrap for the session-gated `POST /api/v1/auth/api-key` endpoint: there is no session to stamp, so the operator's shell IS the proof (same trust model as `rekey`); the key's `mfa` is empty. `--issuer` must be the client-visible origin the key will be presented at (`http://<domain>` by default) — `iss` is compared byte-for-byte at verification, so a key only verifies at the exact URL clients reach janux at. |
| `janux jwks [domain]` | Print the JWKS (public keys) for a PostgREST-style verifier. |
| `janux rekey <new-key>` | Re-encrypt every at-rest secret under a new encryption key. |
| `janux dump [--domain d] [--secrets --yes] [--output f]` | Export a `janux-dump/1` migration bundle. |
| `janux dump-frontend <dir>` | Extract the embedded frontend as an override scaffold. Branding/theming workflow: [`docs/customization-guide.md`](docs/customization-guide.md). |

Deleting a user revokes their API keys: the tokens are poisoned in the
revocation store and the registry rows removed, so a key never outlives its
owner (an API key is a stateless JWT — the revocation store is its only kill
switch, and validation never consults the user row). Deactivating a user
retires their keys the same way (tokens poisoned, rows marked revoked and
kept for history) — reactivation does not resurrect them; the owner mints
fresh. Boot-time seeding of keys is documented in
[`docs/config.md`](docs/config.md#seed-data--on_conflict) (`[[seed.api_keys]]`).

---


## Repository layout

| Path | Contents |
|---|---|
| `src/` | Server: `router.rs`, factors (`email`, `otp`, `totp`, `passkey`, `social`), OIDC IdP (`oidc.rs`, `oidc_ext.rs`), RBAC (`role.rs`, `policy.rs`), tenancy (`db.rs`, `domain.rs`, `seed.rs`) |
| `frontend/` | Vite + React multi-entry app (`login`, `admin`, `consent`, `device`, `editor`) with a generated OpenAPI client (`src/api/`) |
| `examples/` | Per-scenario `docker compose` demos (see `examples/README.md`) — e.g. `oauth2-provider-client/`: Caddy + nginx forward-auth with a second janux signing in via OIDC and a local Mailpit inbox |
| `tests/` | lib + `unit_tests`, `z_integration_tests`, HTTP-level e2e (`all_tests`), Python conformance suite (`compliant/`) |




