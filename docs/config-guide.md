# `janux.toml` — operator guide

What you can do with janux's configuration file, how to do it, and the
gotchas that bite. [`config.md`](config.md) is the semantics reference (the
bucket model, the `on_conflict` contract, per-item details); this guide is the
task-oriented companion — the same material organized as "I want to do X".

The example template `janux.example.toml` is the annotated starting
template; this guide explains the decisions around it.

**The one-sentence model:** janux resolves everything from `janux.toml` at
boot — there is no database copy of configuration, no admin API for it, and no
hot reload. Edit the file, restart janux. The only exception is the
`pages_dir` override *tree* (live file edits, see the
[customization guide](customization-guide.md)).

## Minimal viable config

```toml
data_dir = "./data"
encryption_key = "<64 hex chars — openssl rand -hex 32>"

[bind]
address = "0.0.0.0"
port = 8080

[[seed]]
name = "localhost"                          # tenant name: [a-z0-9-], 1–64 chars, no dots
domains = [{ id = "localhost", cors = [] }]
roles = ["root", "admin", "scim", "dcr", "user", "guest"]
users = [
  { external_id = "admin", roles = ["admin", "dcr"], active = true, email = "you@example.com" },
]
```

`data_dir` and `[bind]` are required (janux will not deserialize without
them); `encryption_key` is optional at parse time but **fatal at boot** if
absent. An empty or absent `[[seed]]` is allowed — the server seeds nothing
and runs with an empty tenant table (then create tenants via the admin API).

## How janux loads config

The config FILE is always passed on the command line:

```console
janux --config ./janux.toml        # default when --config is omitted
```

One file, no layering — a typo'd path is a hard error, not a skip. The only
env vars janux reads are `JANUX__*` field overrides, which beat every value
from the file:

| Source | Required? | Notes |
|---|---|---|
| `--config <file>` (default `./janux.toml`) | required | the one config file; a missing file is a boot FATAL |
| `JANUX__*` env vars | — | override **individual** file values (highest precedence) |

Env overrides nest with `__`:

```console
JANUX__bind__port=8443
JANUX__encryption_key=<64 hex>
JANUX__data_dir=/var/lib/janux
```

janux does **not** auto-load any `.env` file — `.env.example` is
documentation only. Set variables in the real process environment (systemd
`Environment=`, docker `environment:`/`env_file`, your shell).

**Gotchas:**

- A config *parse* error (or a missing file) is a clean
  `FATAL: failed to load configuration` exit with guidance — fix the TOML,
  janux never half-boots.
- A `JANUX__*` variable left over in a service unit silently beats whatever
  the file says — stale env overrides are the classic "why is it doing that"
  surprise.
- The deployment mode is declared IN the config file (`run_env = "production"`),
  not as an env var — there is no `config/<mode>` overlay layer to forget
  about anymore.

## Platform settings (top level)

| Key | Type / default | What it does |
|---|---|---|
| `data_dir` | string, **required** | data home: the turso DB (`<data_dir>/janux.db`) and the ACME cert cache (`<data_dir>/acme`) |
| `database_url` | string, optional | run against one external DB instead (`postgresql://user:pass@host:5432/janux`, `turso:`…). Every table — tenant data *and* the JWT revocation table — lives in that one instance |
| `encryption_key` | 64 hex chars, **fatal if absent** | AES-256-GCM key for everything at rest: signing-key privates, social provider secrets, TOTP secrets, mail/SMS keys, API-key tokens, SCIM target secrets |
| `run_env` | string, optional | deployment environment name. `"production"` (any case) turns the well-known example `encryption_key` into a boot FATAL (loud WARN otherwise) — config, not an env var, so the gate is explicit and reviewable |
| `bind.address` / `bind.port` | string / u16, **required** | the single listener |
| `trust_forwarded_headers` | bool, default `false` | trust `X-Forwarded-Host/Uri/Method` for tenant + path resolution |
| `forward_auth_redirect` | bool, default `false` | unauthenticated forward-auth probes get `303 → /login` instead of `401` |
| `on_conflict` | `"warning"` (default) / `"update"` | platform-wide default for the seed contract (below) |
| `debug` | bool, default `false` (opt-in) | verbose 401/403 `detail` reasons in error responses |
| `disable_rate_limits` | bool, default `false` | **test harness only** — widens every per-IP quota to absurdity |
| `captcha_default_enabled` | bool, default `true` | the ALTCHA captcha posture for NEW tenants: the dispatch ceremonies (`email/request`, `otp/request`, `totp/onboard`) demand a solved proof-of-work by default (toll fraud is the #1 cost attack on self-hosters). Tenants created earlier keep their stored per-tenant switch; flip per tenant via `POST /api/v1/admin/captcha/config` or the admin console. Test harnesses opt out explicitly. |
| `seed` | list of `[[seed]]`, optional | one entry per tenant (below) |

Notes that matter:

- **`encryption_key`**: generate your own (`openssl rand -hex 32`). The
  example key from `janux.example.toml` boots with a loud `WARN` — it is
  public knowledge, so at-rest encryption would protect nothing. A config
  declaring `run_env = "production"` makes that key a boot **FATAL**. Prefer
  `JANUX__encryption_key` in production over the file. The key must be stable
  across restarts or the data dir stops decrypting; rotating it is
  `janux rekey <new-key>` (cold command — stop the server first, then put the
  NEW value in the config; the old one no longer decrypts).
- **`trust_forwarded_headers`**: set ONLY when every request reaches janux
  through a reverse proxy that overwrites the `X-Forwarded-*` headers (Caddy
  `forward_auth` with `header_up X-Forwarded-Host {host}`, etc.) and janux's
  port is not directly reachable. Enabling it on an exposed port lets anyone
  forge the headers — spoofed tenant, spoofed path. Off by default is safe
  even when exposed. With this off, forward-auth gating of `/app` cannot work
  at all (verify would evaluate its own endpoint, not the proxied path).
- **`forward_auth_redirect`**: opt-in browser-convenience for proxy gates —
  a 303 to `/login` lets a browser sign in and retry; a proxy's
  `handle_response` cannot inject a `Location` into a copied 3xx, so janux
  does it. Harmless to leave on: only the forwarded, unauthenticated path
  changes; direct callers always see the 401.
- **`debug`**: never leave on a reachable host — it tells a client exactly
  which check failed and how to defeat a gate. Opt-in (P2-15): OFF unless set
  explicitly (`debug = true` or `JANUX__debug=true`).
- **`disable_rate_limits`**: quotas (auth 6/min, OIDC public 12/min, admin
  12/min, SCIM 60/min per IP) are otherwise NOT configurable. This flag
  exists for the conformance suite; never enable it on a reachable host.
- **`database_url` may embed credentials** — same privacy rule as the rest of
  the file: keep it out of version control.

## Tenants: `[[seed]]`

One `[[seed]]` entry = one tenant. Seeding runs **every boot** (not just the
first) before the server binds, and is idempotent against an unchanged file.
A seed error is **fatal** — the boot aborts with the panic
`Can not seed data from configuraion file` (verbatim, typos included); the
useful cause is the error line above it.

Entry order within one tenant (matters for what can reference what):
domains → signing keys (one per domain, `seed-<domain-id>`) → roles → users →
policies → social providers → OAuth2 clients → API keys.

### `name` — the tenant id

`[a-z0-9-]`, 1–64 chars, **no dots** — unlike domain ids, which are hostnames.
At most one tenant across the whole platform may hold a `root` user (enforced
at boot).

### `domains` — hostnames + per-domain settings

```toml
domains = [
  { id = "auth.example.com", cors = ["tenant"], cookie_scope = "example.com" },
  { id = "app.example.com",  cors = [] },
]
```

| Field | Meaning |
|---|---|
| `id` | the hostname clients reach the tenant at (resolved from `Host` / `X-Forwarded-Host`) |
| `cors` | `[]` = forbid cross-origin; `["tenant"]` = share among the tenant's own domains; or an explicit allow list |
| `cookie_scope` | registrable domain for sub-domain SSO: the session cookie carries `Domain=<scope>`, so sibling domains share one login. **Validated fail-closed at boot** |
| `redirect_url` | absolute origin an unauthenticated forward-auth probe is bounced to (+ `/login`); unset = bare relative `/login` |
| `acme_email` | contact email for ACME automatic TLS (see the note below) |
| `cert` / `key` | **file paths** to a PEM cert and key for static TLS on this domain (both required together; loaded from disk at boot — a missing file panics the boot) |

`cookie_scope` gotchas (all boot-fatal when violated): no leading/trailing
dot, no `..`, at least two labels, valid DNS labels, and it **must cover the
domain it is declared on**. A scope equal to the host is rejected — leave the
field unset for host-only cookies (the default).

TLS acceptor selection is per-process, not per-domain: ACME domains → ACME
acceptor; otherwise any `cert`+`key` domain → rustls (one keycert per domain);
otherwise plain TCP on the one bind address.

**Note on `acme_email`:** today the seed path only collects the contact
addresses — the ACME acceptor needs an explicit ACME *domain* set that seeding
never populates, so `acme_email` alone does not turn on automatic TLS. The
working in-process TLS route is static `cert`/`key` paths (or terminate TLS at
a reverse proxy, the usual deployment shape — bind janux to plain HTTP behind
it).

### Domain ownership verification (runtime-added domains)

Domains listed in `janux.toml` are trusted: the config file IS the ownership
proof and they seed as `verified`. Domains added at runtime through
`admin/domain/create` go through a **DNS TXT challenge** instead — domain ids
are global routing keys, and an unproven claim would serve that hostname's
login page and OIDC issuer to everyone who reaches it:

- A candidate that is a **label-aligned subdomain of one of the tenant's
  VERIFIED domains** (`app.example.com` under a verified `example.com`) joins
  immediately — state `verified`, routed, no challenge. Substring traps
  (`notexample.com`, `example.com.evil.com`) never qualify, and a *pending*
  domain never parents anything: only proven ownership does.
- **Everything else** is created `pending`: the row exists but is never routed
  and serves nothing, and the response (plus `admin/domain/challenge`, and the
  console's Domains tab) hands over the record to publish:

  ```text
  _janux-challenge.example-new.com.  TXT  "janux-verify=<token>"
  ```

- `admin/domain/verify` (or the console's **Verify** button) resolves that
  name; a matching value flips the domain to `verified` and seats the router.
  The token is spent at verification; `domain/challenge` with `rotate: true`
  re-issues one.

Guards: shape validation before any row exists (valid DNS labels only —
underscores are impossible, so no domain can shadow a challenge name);
case/trailing-dot normalization (the router matches exactly, so `Example.COM`
would be a second, squattable name otherwise); a pending cap of 10 per
tenant; `domain/verify` rides a tighter per-IP limiter than the rest of the
admin subtree (every call is a real DNS lookup); and a seed entry whose domain
id is already registered to ANOTHER tenant now fails the boot loudly instead
of drifting over the foreign row (`Domain.id` is a global primary key).

### `roles` — the tenant's role catalog

```toml
roles = ["root", "admin", "scim", "dcr", "user", "guest"]
```

Roles are seeded **before** users and policies, which resolve roles by name —
referencing a role you did not seed fails the boot. Built-in meanings: `root`
(cross-tenant platform operator — seed-only, never granted to runtime
tenants), `admin` (per-tenant operator), `scim` (machine provisioning),
`user` (regular account), `guest` (authenticated placeholder), `dcr` (Dynamic
Client Registration gate).

### `users` — bootstrap accounts

```toml
users = [
  { external_id = "admin", roles = ["admin", "dcr"], active = true, email = "you@example.com" },
]
```

- `email` is **optional but usually decisive**: a seeded user without it has
  no credential and can never sign in — strict signup refuses a pre-existing
  username, so the magic-link bootstrap only works if the seed vouches for an
  address (attached VERIFIED). Point it at an inbox you control.
- Under the default `on_conflict = "warning"`, adding an email to an
  already-booted user is *drift* — warned about, not applied. The repair is
  `on_conflict = "update"` + restart (or a first boot with the email present).
- `roles` diffs apply both ways under `update` — dropping a role from the
  config strips it from the user.

### `policies` — access grants for tenant-defined resources

```toml
policies = [
  { domain = "auth.example.com", resource = "/app", role = "user" },
  { domain = "auth.example.com", resource = "/app", role = "admin" },
]
```

RBAC is **default-deny**: every `(domain, resource, method)` is denied unless
a row permits it. `domain` and `role` are required; everything else defaults
(`resource = ""` matches any path in the domain, `action` omitted = all
methods, `allowed = true` — a row is a grant; `allowed = false` is an explicit
deny, `mfa = true` demands TOTP step-up). Paths match **exactly — no
wildcards**. The built-in admin/scim/tenant endpoints are code-tier (role
membership, no policy rows); policies gate *your* resources — the forward-auth
`/app` pattern above is the workhorse. The `source`/`target` self-scoping
resolvers are the advanced tier; see the policy notes in
the example template `janux.example.toml` and the field
docs in `src/policy.rs`.

## Login factors: mail and SMS

Mail/SMS config is **tenant-level and database-backed (D2)**: each tenant
holds at most one `EmailDriver` row and one `SMSDriver` row, and the
ceremony-time lookup resolves domain → tenant → row. The janux.toml seed
entry **bootstraps** those rows (under `on_conflict` semantics), top-level
config sections are the **instance-level defaults** for tenants with no row
of their own (Q5), and the admin `*-driver/*` endpoints **mutate** rows at
runtime. No backend configured = that factor is unavailable (email requests
fail with "No mail backend configured"; discovery omits `otp` and the login
page hides it).

### Driver rows: bootstrap, defaults, runtime edits (D2/Q5)

- **Bootstrap.** A seed entry's mail/SMS sections write the selected backend
  as the tenant's driver row; later boots follow `on_conflict` — `warning`
  (default) leaves the row untouched and logs drift, `update` makes the file
  authoritative. Edit janux.toml + restart still converges the config.
- **Instance defaults (Q5).** Top-level `mail_backend` / `[resend]` /
  `[zonemail]` / `[smtp]` / `[alisms]` sections — the same shapes as the
  per-tenant seed sections — apply to ANY tenant without a row of its own.
  This is how a runtime tenant (no seed entry) gets email/SMS capability
  config-only, no restart. A tenant's own row always wins.
- **Runtime edits.** `POST /api/v1/admin/email-driver/set` takes the full
  backend config (a `driver` discriminator — `"resend"` / `"zonemail"` /
  `"smtp"` — plus that backend's fields); the typed DTO is validated
  **before** persisting, and the zonemail `api_token`/`api_key_label`
  contradiction is rejected. `.../get` returns the full config including
  secrets (admin trust level — it is the operator's own credential), and
  `.../delete` removes the row: the factor goes dark until a new row is set
  or a restart re-bootstraps it from the file. The same trio exists for
  `admin/sms-driver/*` (body: the Aliyun OTP fields).
- **Dump.** `janux dump` reads the driver rows (the source of truth), falling
  back to the seed file for tenants that never bootstrapped a row;
  `--secrets` gating is unchanged.

### Mail backends

Three backends, each a self-contained table on the `[[seed]]` entry. Every
backend shares the same three render fields — `from`, `template` (the body
template name, resolved through the `pages_dir` chain — see the
[customization guide](customization-guide.md#email)), `verify_url`.

```toml
[seed.smtp]                                # built-in relay (lettre)
host = "smtp.example.com"
port = 587                                 # default 587
from = "noreply@example.com"
template = "email-template.html"
verify_url = "https://auth.example.com/login"
user = "relay-user"                        # optional auth
password = "app-password"
tls = "required"                           # plain | opportunistic | required (default) | implicit (SMTPS :465)
insecure = false                           # dev only: accept unverified certs

# [seed.resend]                            # SaaS
# from = "noreply@example.com"
# resend_key = "re_xxx"
# template = "email-template.html"
# verify_url = "https://auth.example.com/login"
# base_url = "https://proxy.internal"      # optional API endpoint override

# [seed.zonemail]                          # self-hosted DNS+SMTP stack
# base_url = "http://zonemail:8081"        # the Zonemail HTTP API (default port 8081)
# from = "noreply@example.com"
# template = "email-template.html"
# verify_url = "https://auth.example.com/login"
# api_token = "..."                        # only when Zonemail API auth is on
# api_key_label = "mailer"                 # OR: a labelled janux API key (see [[seed.api_keys]])
```

Zonemail's send surface requires the `from` address to be a **provisioned
mailbox** in a **verified domain** — but janux no longer repairs that
client-side. Its mailer is a thin client: one `POST /mail`, the rejection
surfaced as-is (the old D5 lazy-provisioning ladder is retired). Provisioning
lives server-side, in Zonemail's `auto_provision` flag: on a first send from
an unprovisioned sender, Zonemail provisions the whole chain itself when the
domain's NS records delegate to it (mail-record bundle into its own zone,
mailbox, DKIM key, self-verify, deliver), or — for external DNS — provisions
unverified and queues the send pending until the domain owner publishes a
consent challenge at their DNS provider. Zonemail then detects the consent on
a later send and delivers. Nothing is silently sent from an unverified domain
unless the operator sets `require_verified_domain = false` (the documented
trusted-deployment opt-out).

The credential janux uses must carry `mail-write` (to send) plus
`domain-write` — the privilege gate Zonemail's auto-provisioning checks on
unbound/service tokens, since provisioning grants domain-creation rights —
plus the reserved marker role (e.g. `service`) when Zonemail's `service_role`
service lane is configured. A `mail-write`-only key passes warm sends but
gets a loud refusal from auto-provisioning on a cold start; a quota wall
surfaces as-is — janux never repairs or retries.

`api_token` and `api_key_label` are **mutually exclusive** — setting both fails
the boot. `api_key_label` references a janux-minted API key by label: janux
resolves the label at send time (liveness check, in-place rotation on expiry)
and injects the JWT as the Bearer credential — no token ever lives in
janux.toml. The labelled key must carry the `mail-write` role; boot validation
fails loudly when the label names no key, a revoked key, or one lacking the role.
Expiry is NOT a boot failure — rotation happens lazily, at the first send.

Selection: `mail_backend = "smtp"` — tenant-level, inside the `[[seed]]`
entry; values `"resend"` / `"zonemail"` / `"smtp"` — forces one backend;
without it the **first configured backend wins in priority order resend →
zonemail → smtp**. The selected backend becomes the tenant's ONE driver row
(v1: one backend per tenant, no row-per-backend). The SMTP relay hands the
message to your `host:port` — never to a recipient's MX; MX resolution and
delivery reputation belong to the relay or to Zonemail.

`from` may also be a **sender template** (Q1): `{domain}` is replaced with
the requesting domain at send time — `from = "noreply@{domain}"` is the
zero-config per-tenant sender. The derived address must still be a provisioned
mailbox on the backend side — Zonemail provisions it on the first send when
`auto_provision` is on (see the Zonemail note above).

`verify_url` gotcha: only its **PATH** is honored. The origin
(scheme/host/port) is replaced with the requesting domain's issuer at send
time — the ceremony is domain-bound — so one `verify_url` serves every
registered domain of the instance.

`tls` values: `plain` (dev relays only), `opportunistic` (STARTTLS if offered,
MITM-risky), `required` (default — STARTTLS mandatory, fails without it),
`implicit` (SMTPS from connect, conventionally :465).

### SMS (Aliyun OTP)

```toml
[seed.alisms]
api_key = "..."
api_secret = "..."
template_code = "SMS_123456"
sign_name = "Example"
region_id = "cn-shanghai"
endpoint = "dysmsapi.aliyuncs.com"
```

All six fields required. Absent section = no SMS factor at all.

Numbers attach as **E.164 with country code** (`+8613800138000`): new
sign-ups and mobile adds are validated structurally (known country code,
plan-consistent length, assigned area code) and refused before any SMS is
spent. Numbers already on file without a `+` keep resolving for sign-in —
legacy rows are never re-spelled.

## Social login

Two different things live under `[seed.social]`:

- **`presets`** — file-based picker content for the admin "Social providers"
  tab's Issuer-URL dropdown (nothing ships hardcoded; a tenant with no
  presets gets free-text issuer input). Never stored.
- **`providers`** — seed DATA: real provider rows, each becoming a
  `Continue with {id}` button on the login page. Governed by `on_conflict`
  like every seed row.

```toml
[seed.social]
presets = [
  { name = "Google", issuer_url = "https://accounts.google.com", docs = "https://developers.google.com/identity/protocols/oauth2" },
]
providers = [
  { id = "google", client_id = "...", client_secret = "...",
    issuer_url = "https://accounts.google.com",
    redirect_uri = "https://auth.example.com/api/v1/auth/social/google/verify" },
]
```

Provider gotchas:

- The dedup key is `(tenant, client_id, issuer_url)` — **not** the seed `id`.
  Changing `client_id` or `issuer_url` creates a *second* row (two buttons on
  the login page); the old one survives (seeding never deletes).
- The seed `id` is stored as the row's display `name` — it is the button label
  and what OIDC discovery advertises.
- `redirect_uri` is validated fail-closed: absolute http(s), host must be one
  of the tenant's own domains — re-validated at every `update`-mode
  convergence. Register it once at the IdP and pin it here.
- `client_secret` is encrypted at rest under the `encryption_key`.
- `scopes` defaults to `openid email profile`; OAuth2-only IdPs (no
  `/.well-known/openid-configuration` — GitHub) set their own scopes and carry
  endpoints in an `oauth2 = { auth_uri, token_uri, user_uri, subject,
  email_uri, email, email_verified }` block, in presets and/or providers.
  `subject` must be a stable id (GitHub's numeric `id`, not the renameable
  `login`). Emails are attached ONLY when verified: `email_uri` picks the
  primary+verified (else first verified) address from the provider's emails
  array; a bare `email` field requires `email_verified` — a dotted path to
  the provider's boolean verification flag (Google's `verified_email`) — and
  is dropped unless it reads `true`. An unverified address never leaves janux
  as an `email_verified: true` claim.
- A provider with placeholder credentials lists a button that fails at login —
  the examples ship none active for this reason.

## Downstream credentials

### `[[seed.oauth2_clients]]` — apps that CALL janux

```toml
[[seed.oauth2_clients]]
client_id = "my-app"
client_secret = "long-random-secret"
owner = "admin"                                  # REQUIRED: a seeded user's external_id
redirect_uris = ["https://my-app.example.com/cb"]
# domain = "auth.example.com"                    # default: first seeded domain
```

Field defaults mirror the admin "Create OAuth2 client" form:
`grant_types = ["authorization_code", "refresh_token"]`,
`response_types = ["code"]`,
`token_endpoint_auth_method = "client_secret_post"`,
`scope = ["openid", "email", "profile"]`,
`aud_is_domain = true`.

Gotchas:

- **`owner` is required** — the responsible human's external id, resolved at seed
  time (users seed before clients). Missing owner = loud boot failure. The
  file can never reassign an existing row's owner. Owner-everywhere: deleting
  the owner user hard-deletes their clients (machine tokens poisoned first).
- `client_secret` is stored one-way (Argon2id), so drift is detected by
  *verifying* the config's plaintext against the hash; `update` re-applies by
  replacing the hash (the previous secret stops verifying). Empty is allowed
  only for `token_endpoint_auth_method = "none"`.
- Idempotent by `client_id`. Under `warning`, admin-side edits, rotations, and
  deactivations win; under `update`, a deactivated client is **resurrected**
  with the config's credential (fresh uuid — tokens leaked before deactivation
  stay revoked). To keep a client dead, remove the entry.
- `redirect_uris` are the RP's own callbacks — exact-matched at authorize, not
  constrained to the tenant's domains (unlike social `redirect_uri`).

### `[[seed.api_keys]]` — long-lived machine tokens

```toml
[[seed.api_keys]]
user = "admin"                    # a seeded, ACTIVE user
issuer = "https://auth.example.com"   # client-visible origin — exact match at verify
label = "bootstrap"               # REQUIRED; unique per (label, tenant) — what `list` shows and what a mail config references via `api_key_label`
# domain = "auth.example.com"     # default: first seeded domain
# lifetime_seconds = 86400        # clamped to [1 hour, 1 year]; default: the minimum
# roles = ["admin"]               # must be a subset of the user's roles — no escalation
```

Gotchas:

- **One row per label, forever**: `label` is REQUIRED and unique per
  `(label, tenant)`. The token is printed to stdout ONCE — at the boot that
  mints it, on a grep-able `seeded api key:` line (an expired label rotating
  prints `rotated seeded api key:`). Capture it then; it is stored encrypted
  and never re-displayed. `on_conflict` deliberately does not apply (rotating
  every boot would invalidate live keys). Re-seeding the same label:
  **live** → skip; **revoked** → warn and skip — revocation is never undone;
  **expired** → rotate IN PLACE (same row, fresh token). A seed entry that
  changes the `user` of an existing label fails the boot loudly; changing the
  `domain` warns (the key stays on its seeded domain).
- `issuer` is compared **byte-for-byte** at verification (after
  canonicalization): it must be the origin clients actually reach janux at, or
  the key never verifies.
- Every violation (unknown/inactive user, role escalation, bad issuer shape,
  unresolvable domain) fails the boot loudly and leaves no row.
- The normal paths for keys are the session-gated mint endpoint and
  `janux mint` — seeding is the bootstrap/automation exception.

## The `on_conflict` contract (short version)

Full contract: [`config.md`](config.md#seed-data--on_conflict). The parts you
touch day to day:

```toml
on_conflict = "warning"   # platform default, top of the file

[[seed]]
name = "localhost"
on_conflict = "update"    # this tenant's override (optional)
```

- Applies to **seed data only** (users, domains, policies, social providers,
  OAuth2 clients) — the rows janux writes into its own tables. File-based
  config (mail/SMS backends, presets, session settings, `pages_dir`) and
  runtime state (admin-API writes) are outside it entirely.
- `warning` (default): missing rows created; existing rows untouched, drift
  logged as boot `WARN`s naming every differing field (secret values never
  logged). `update`: existing rows overwritten from the file.
- **Seeding never deletes**, and never touches fields the config does not
  declare — in either mode. Removing an entry from the config does NOT remove
  the row: that is the admin UI or DB surgery.
- A changed **key field** is a different row: a policy whose `resource`/`role`
  changes, a provider whose `client_id` changes — the seed creates the new row
  and the old one survives.

**The placement gotcha:** a bare `on_conflict` line belongs to whichever table
header it sits under. Top of file = platform default; inside `[[seed]]` =
that tenant's override; after a sub-table header (e.g. under `[seed.smtp]`) =
it belongs to that sub-table and is **ignored**.

## What happens at boot

Order of operations, and what can stop it:

1. **Parse config** → `FATAL: failed to load configuration` on any TOML/type
   error.
2. **`encryption_key`** → `FATAL` if absent; `WARN` if it is the well-known
   example key.
3. **Open storage** (`data_dir` or `database_url`).
4. **Seed** every `[[seed]]` entry → any seed error aborts the boot (fatal
   panic). This is where missing owners, unseeded roles, invalid tenant names,
   bad `redirect_uri`s, API-key violations, and driver-config DTO violations
   surface. Mail/SMS config becomes the tenant's driver rows HERE (D2).
5. **Resolve file-based config** (`ServerState::create_with`): `pages_dir`
   boot map (drift/orphan `WARN`s), `cookie_scope` validation (**fail-closed**),
   email template validation (**Tera syntax error = fail-closed**; a configured
   template is parsed through each domain's chain), presets map. Mail/SMS are
   no longer mapped here — the lookups read the driver rows (D2).
6. **Bind and serve.** Seeding happens before the bind — a bad config never
   takes a port.

Warnings you will see that are *not* failures: seed drift lines
(`'<stored>' -> '<config>' (config)`), the example-key warning, and the
`pages_dir` family (missing root, version drift, orphan subdirs — all covered
in the [customization guide](customization-guide.md#troubleshooting)).

## Day-2 operations

- **Edit + restart is the lifecycle — with one runtime exception:** the
  mail/SMS driver rows (D2), mutable at runtime through the admin
  `*-driver/*` endpoints. Everything else in the config is file-based (the
  other exception is files *inside* a declared `pages_dir` tree — live
  per-request reads; see the
  [customization guide](customization-guide.md#mental-model)).
- **Drift is normal under `warning`.** Boot `WARN`s naming differing fields are
  the system telling you the file and the DB disagree. Decide per situation:
  set `on_conflict = "update"` to let the file win, delete the row and restart
  to let the seed recreate it, or accept the drift (runtime edits win by
  design).
- **The file cannot delete anything.** Turn a seeded value off = DB operation
  or admin UI; wiping the data volume reseeds from the file but drops all
  runtime state.
- **Runtime-created tenants** (`admin/tenant/create`) have no file entry:
  host-only cookies, bare `/login` bounce, embedded UI, no `root` role.
  Mail/SMS come from the instance-level defaults (Q5) when configured, or an
  admin-set driver row — a runtime tenant CAN send its first admin's magic
  link with no restart (the G-131 hole is closed). Their first admin proves
  ownership of their email/mobile at first login (created UNVERIFIED, unlike
  seeded `email` fields).
- **Keep the file private.** It is the home of every secret janux stores
  plaintext-at-rest-in-file: mail keys, provider secrets, `database_url`
  credentials, the encryption key itself (or prefer the env var).
- **Version-control it** — the seed file is the platform's declarative state;
  the merge/audit workflow only works with history. (`cargo test` pins the
  seed shape — `seed_toml_bootstraps_builtin_roles` — so a typo fails tests
  before it fails a boot.)

## Top gotchas, consolidated

1. **One config file, no layering** — `--config` REPLACES the default
   `./janux.toml`; there is no overlay file to merge against.
2. **`JANUX__*` env vars beat the file**; a stale env var silently wins.
3. **No `.env` autoload** — set variables in the real environment.
4. **Seeding never deletes**; removing an entry leaves the row alive.
5. **Changed key fields create new rows** (old survives) — policies,
   providers, anything keyed on a mutable identity field.
6. **A seeded user without `email` cannot sign in** — and under `warning`
   mode, adding one later is drift, not applied.
7. **`encryption_key` is fatal-if-absent, warn-if-example, stable-forever**;
   rotation is `janux rekey` (cold) + config update.
8. **`on_conflict` placement**: bare key = the table it sits under; under a
   sub-table it is ignored.
9. **Roles seed first**: users and policies referencing unseeded roles fail
   the boot.
10. **`api_keys` tokens print once; labels are unique per tenant** — capture
    the `seeded api key:` boot line; `issuer` must be the exact
    client-visible origin.
11. **`oauth2_clients` need `owner`**; deleting the owner deletes the clients.
12. **Mail/SMS config lives in the database (D2)**: the seed file bootstraps
    the tenant's driver row (`on_conflict` applies), top-level sections are
    the no-row instance defaults (Q5), admin `*-driver/*` endpoints mutate
    rows at runtime. Bootstrap selection is resend → zonemail → smtp unless
    `mail_backend` forces one; `verify_url`'s origin is ignored (path only);
    `from` may carry the `{domain}` sender template (Q1).
13. **Tenant names have no dots** (`[a-z0-9-]`); domain ids do.
14. **One `root` user platform-wide** — a second tenant defining one fails the
    boot.
15. **`debug` and `disable_rate_limits` are never production knobs** — the
    first leaks gate internals, the second removes every abuse brake.
16. **Runtime-added domains are `pending` until their DNS TXT challenge
    verifies** — pending means never routed, not "slower". Subdomains of a
    verified domain skip the challenge entirely.

## Troubleshooting

| Symptom | Cause | Fix |
|---|---|---|
| `FATAL: failed to load configuration` | TOML syntax/type error | The message names the failing source; validate against the example template `janux.example.toml` |
| `FATAL: encryption_key is not configured` | key absent | set it in the file or `JANUX__encryption_key` |
| `WARN … well-known example key` | example key in use | `openssl rand -hex 32`; `janux rekey` if the data dir already exists |
| panic `Can not seed data from configuraion file` | any seed error | read the error line above it: missing owner, unseeded role, bad tenant name, invalid `redirect_uri`, API-key violation |
| Boot dies on `invalid cookie_scope at domain …` | malformed/too-broad/non-covering scope | rules: ≥2 valid DNS labels, no edge dots, must cover the domain, must not equal the host — or leave it unset |
| Boot dies on `invalid email template at domain …` | Tera syntax error in the configured template | fix the template (see [customization guide](customization-guide.md#email)) |
| `WARN … '<stored>' -> '<config>' (config)` lines | seed drift under `warning` | intended behavior; choose `update`, delete the row, or accept |
| `No mail backend configured` at login | no `[seed.*]` mail table (or `mail_backend` names an unconfigured one) | configure one backend; check priority vs `mail_backend` |
| Seeded admin can't receive magic links | user seeded without `email`, or drift-not-applied | add `email`, restart under `on_conflict = "update"` |
| API key never verifies | `issuer` mismatch (byte-for-byte) | use the exact client-visible origin, canonicalized |
| `/app` forward-auth never gates | `trust_forwarded_headers = false`, or no policy rows | enable behind a header-overwriting proxy; seed `{ resource = "/app", role = … }` grants |
| Second "Continue with X" button appeared | provider re-seeded with changed `client_id`/`issuer_url` | new row = new button; remove the old provider via the admin UI |
| Deactivated client came back after restart | `on_conflict = "update"` resurrects from the file | remove the `[[seed.oauth2_clients]]` entry to keep it dead |
| Runtime-added domain never serves traffic | it is `pending` — the DNS TXT challenge was not published/verified | console Domains tab → Record → publish → Verify (or `admin/domain/verify`); `pending` domains are intentionally unrouted |
| Boot dies on `domain '…' is already registered to tenant '…'` | two seed entries claim one domain id (global PK) | make the tenants' domain lists disjoint, or remove the owning tenant's domain first |

## Reference

| Thing | Where |
|---|---|
| Semantics: buckets, `on_conflict` contract, per-item rules | [`config.md`](config.md) |
| Theming/branding/languages/email customization | [`customization-guide.md`](customization-guide.md) |
| Annotated starting template | example template `janux.example.toml` |
| Env vars | [`.env.example`](../.env.example) (documentation — not autoloaded) |
| Config loading & merge | `src/server.rs` (`JanuxConfig::load_from`) |
| Top-level fields | `src/server.rs` (`JanuxConfig`) |
| Seed tables | `src/seed.rs`, `src/domain.rs`, `src/user.rs`, `src/policy.rs`, `src/config.rs` |
| Mail backend selection | `src/mailer.rs` (`build_mailer`) |
| Boot sequence | `src/main.rs` |
| Domain ownership challenge (pending → verified) | `src/dns.rs`, `src/domain.rs`, `src/admin.rs` |
| RBAC field docs + policy notes | `src/policy.rs` (`PolicyDTO`), example template `janux.example.toml` |