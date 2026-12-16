# Changelog

All notable changes to Janux. The format follows [Keep a Changelog](https://keepachangelog.com/).

## [Unreleased]

### Added
- **Seed `[[seed.oauth2_clients]]`** (`src/config.rs`, `src/seed.rs`,
  `src/idp.rs`, `examples/janux.example.toml`): downstream OAuth2 clients — RP
  credentials for apps that *call* janux, managed on the admin "OAuth2
  clients" tab — can now be provisioned from `janux.toml` at first boot.
  Mirrors the social-provider seed semantics: idempotent upsert by
  `client_id`, so an existing client (including one an admin deactivated) is
  left untouched and admin-side edits, secret rotations, and deletions always
  win over the file. The plaintext secret is hashed at write through the
  admin create path (never stored plaintext); `redirect_uris` are the RP's
  own callbacks and are unconstrained, unlike the social `redirect_uri`;
  field defaults mirror the admin create form. Each entry registers on its
  own `domain`, defaulting to the tenant's first seeded domain.
- **Seed snippet on the OAuth2 clients create form** (`src/idp.rs`,
  `src/config.rs`, `src/router.rs`,
  `frontend/src/admin/tabs/ClientForm.tsx`): while filling the client create
  form, a live `oauth2_clients = [...]` janux.toml snippet appears with a Copy
  button — rendered server-side from the seeder's own row type (now with
  default-valued fields omitted), so it cannot drift from the
  `[[seed.oauth2_clients]]` schema. The snippet carries the freshly generated
  plaintext secret: that is the only moment one can be captured, since stored
  secrets are Argon2id hashes and unrecoverable. Mirrors the social providers
  tab's snippet box.
- **Social providers** (`src/config.rs`, `src/social.rs`): the admin "Social
  providers" Issuer-URL picker is now driven entirely by `[seed.social]
  presets` in `janux.toml` — no issuers ship hardcoded in janux. The example
  configs seed the well-known OIDC issuers (Google, Microsoft, Apple) plus
  OAuth2-only social platforms (GitHub, Facebook, X, TikTok) as presets. A
  tenant with no presets gets free-text issuer input.
- **OAuth2-only social providers** (`src/social.rs`, `src/config.rs`): a
  `[seed.social] providers` entry that sets the `oauth2` block
  (`auth_uri` / `token_uri` / `user_uri` / `subject`, optional `email_uri` /
  `email`) is built with **no** `/.well-known/openid-configuration` discovery
  hop — its authorize/token/user endpoints come from the config and its
  identity from the `user_uri` response (subject via a dotted JSON path, e.g.
  GitHub's numeric `id`; email via `email_uri`'s primary+verified address).
  An operator can now add an OAuth2-only IdP such as GitHub via `janux.toml`
  with no code change. When `oauth2` is set, `issuer_url` is a display / dedup
  key only.
- **Mailer abstraction** (`src/mailer.rs`): email delivery is now behind a
  `Mailer` trait with three backends, so a self-hosted Janux no longer depends
  on the Resend SaaS.
  - `Resend` — the existing `resend-rs` path (unchanged behaviour).
  - `Zonemail` — a self-hosted DNS+SMTP stack
    ([`github.com/afmkt/zonemail`](https://github.com/afmkt/zonemail)); Janux
    calls its `POST /mail` (a janux-style `{ ok, data }` envelope).
  - `SmtpRelay` — a built-in `lettre` relay client (STARTTLS by default; the
    lightest self-hosted option, no second process).
- **Config** (`src/config.rs`): per-backend DTOs — `[seed.zonemail]`
  (`base_url`, `from`, `api_token`) and `[seed.smtp]` (`host`, `port`, `from`,
  `user`, `password`, `tls`, `insecure`) — plus an optional `mail.backend`
  selector. Send-capable secrets (`zonemail.api_token`, `smtp.password`) are
  encrypted at rest like `resend_key`.
- **Selection**: the email factor turns on with *any* configured backend.
  Without an explicit `mail.backend`, the first configured backend wins by
  fixed priority `resend → zonemail → smtp`. An existing tenant with only
  `[seed.resend]` keeps using Resend — migration-free.
- **Dump** (`src/dump.rs`): `[[tenants.mail]]` now reports the active backend
  and redacts the new secrets unless `--secrets`.
- **Docs**: `docs/mailer.md` (design, now implemented); `janux-agent/REF.md`
  seed reference; `examples/janux.example.toml` shows the Zonemail / SMTP
  alternatives.
- **Debug diagnostics** (`debug` config / `JANUX__debug`): when on, 401/403
  failure responses carry the full reason in their `detail` field (which token
  check failed, which role is missing) so a developer sees *why* a request was
  refused. Off by default in production — the reason stays server-side so a
  client learns only *that* it was refused, never *why* (the secure,
  fail-closed behavior). Resolves to `true` under `RUN_ENV=development` (the
  default) and `false` under `RUN_ENV=production`; set `debug`/`JANUX__debug`
  to override. A loud boot warning flags a reachable host running with it on.

### Changed
- **Config** (`src/main.rs`): the default config is now a single `janux.toml`
  (platform config + the `[[seed]]` bootstrap section, formerly `base.toml` +
  `seed.toml`). `--config <file>` (repeatable) layers additional files on top;
  `JANUX_CONFIG_FILE` overrides the default name. `examples/` ships one
  `janux.example.toml`; `render-deploy.py` writes `janux.toml`.
- **Examples** (`examples/`): the tree is now a single flat, dogfood-style
  deployment — Caddy + nginx + Mailpit + the per-domain frontend override —
  replacing the `single-host`/`split-hosts` subfolders and the `up.py`
  lifecycle harness. `render-deploy.py` is single-host-only and copies this
  flat example; its mailpit + frontend-override defaults match the dogfood
  harness. `seed_toml_bootstraps_builtin_roles`' G-133 magic-link guard is now
  backend-agnostic (any configured `resend` / `zonemail` / `smtp`, ≥1 required,
  not Resend-only) so the SMTP-relay example satisfies it.
- **User detail page** (`frontend/src/admin/tabs/UserDetailTab.tsx`, hash
  `#users/<name>`): Users is now a directory. Opening a row lands on a dedicated
  surface with grouped sections — Roles (chips + grant/revoke), Credentials
  (drop passkeys / remove email / remove mobile), API keys (self only), and a
  Danger zone (delete). The old six-button action row is gone.
- **Users list** (`UsersTab.tsx`): thin rows (name · optional role badges ·
  Open). Create jumps into the new user's detail page.
- **API key mint UI** on Account and on the self user-detail page: lifetime
  preset, optional role subset (session roles only), one-time reveal modal with
  copy. Wires the existing `POST /api/v1/auth/api-key` endpoint.
- **API key management** (`frontend/src/admin/tabs/ApiKeySection.tsx`,
  `src/apikey.rs`, `src/db.rs`): the minted keys are now listed and revocable. A
  server-side registry (the `api_keys` table, token stored encrypted at rest)
  records every mint; `GET /api/v1/auth/api-key` returns the caller's keys as a
  non-secret projection (id · label · roles · created · expiry · revoked) and
  `POST /api/v1/auth/api-key/revoke` revokes a key by registry id through the
  existing token-revocation store. The list/revoke block mounts on Account and on
  the self user-detail page; an API key may not manage keys (`reject_if_apikey`
  guards the whole subtree).

- `Resend` is now **one optional backend**, not a hard dependency. The email
  magic-link factor is available via Resend **or** Zonemail **or** a built-in
  SMTP relay.
- **Login terminal** (`frontend/src/login/App.tsx`): a magic-link login with
  no parked return target (no `client_id`/`state`/`redirect_uri`) routes
  straight to `/admin` — the admin console — instead of parking on an
  intermediate "Signed in — click continue" screen, so a user who reaches
  `/login` without a redirect lands on the console.
- **Social sign-in / sign-up unified** (`src/social.rs`, `src/router.rs`,
  `src/oidc.rs`, `frontend/src/login/App.tsx`): the login page now offers a
  single "Continue with `{provider}`" button instead of separate "Sign in" /
  "Sign up" buttons. The callback decides the mode from the typed username — a
  username that already exists is *signed in* through a credential it already
  holds (refused, never provisioned, when the account has no matching
  `(provider, subject)` binding; a subject already bound to another account is
  refused as a takeover attempt), and a new username is *signed up* (the account
  is provisioned at the `guest` floor and the `(provider, subject)` binding
  attached). The `onboard` social entry point, its `onboard` discovery key, and
  the `onboard` session flag are removed; `resolve_or_onboard_social` supersedes
  `login_user_from_social` / `onboard_user_from_social`.
- **Admin console shell** (`frontend/src/admin/App.tsx`,
  `frontend/src/admin/index.css`): the flat 12-item tab strip is now a
  **collapsible accordion sidebar** — one control per intent group
  (Identity · Directory · Authentication · Security · Insights) that expands its
  panel of sections, so an operator collapses the groups they are not in and the
  group holding the active section stays open as navigation (and back/forward)
  happens. A header carries the Janux brand, a light/dark theme toggle, and a
  user menu (roles, MFA status, self-service *Account*, sign out). Navigation is
  hash-routed (`#users`, `#roles`, …) so deep-links and back/forward work with no
  new server route; user detail deep-links use `#users/<name>`. The frame is a
  hand-rolled flex layout shipped in the hashed CSS bundle rather than Mantine's
  `<AppShell>`: AppShell injects its fixed-panel offsets as a runtime `<style>`
  tag, which the server's `style-src 'self'` CSP blocks — leaving the main
  content un-offset and the sidebar overlapping it. The static layout reproduces
  the same frame (and the mobile slide-in overlay) with no runtime-injected
  style, so the console renders correctly under the CSP.
- **Unified theme** (`frontend/src/shared/theme.ts`,
  `frontend/src/shared/providers.tsx`): all four SPAs (admin, login, consent,
  device) now mount one shared `ThemeProvider` with a brand accent (`grape`) and
  a persisted light/dark color scheme, so the console and the auth ceremony read
  as a single product.
- **Hosted page caching** (`src/pages.rs`): HTML entry pages (`login`, `consent`,
  `device`, `admin`) now carry `Cache-Control: no-cache` on both the 200 body and
  the 304 revalidation, so a plain browser reload revalidates via the response
  ETag instead of serving a stale entry that points at an already-replaced,
  content-hashed bundle — the trap that made a freshly built frontend appear
  unchanged. Hashed static assets get no `Cache-Control`, so the browser keeps
  caching them by their content-hash name.
- **OAuth2 clients page** (`frontend/src/admin/tabs/ClientsTab.tsx`): the
  standalone "Dynamic" page (`OidcConfigTab`, hash `#oidc`) is removed — its
  single control, the tenant Dynamic Client Registration (RFC 7591) switch,
  now lives on the OAuth2 clients page, which is where client registration is
  managed.

### Security
- **Social login `redirect_uri` is now stored and pinned** (`src/social.rs`,
  `src/db.rs`): the provider's callback was previously **omitted** from the
  upstream authorize request — every real IdP (GitHub/Google/…) rejects an
  authorize request without `redirect_uri`, so social login could not complete.
  The callback is now a required, operator-pinned field on the provider row
  (`SocialProvider.redirect_uri`, surfaced on the secret-redacted
  `ProviderEntry` and required by `POST /api/v1/admin/provider/create`).
  `request`/`link` send that stored value instead of deriving one per request
  — a request-derived value would be exfiltrable through a trusted
  `X-Forwarded-Host` and could not match the URI registered upstream.
  `provider_create` fails closed: the callback must be an absolute http(s) URL
  whose host is one of the tenant's own domains. A legacy row without the column
  is backfilled to empty and fails closed ("misconfigured") until re-pinned;
  `migrate_social_redirect_uri` adds the column on every tenant boot.
