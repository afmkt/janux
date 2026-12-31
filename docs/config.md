# `janux.toml` — configuration reference & operator guide

Everything janux reads comes from ONE file, passed with `--config`. This is
the single reference for it: the semantics (the bucket model, the
`on_conflict` contract, per-item rules) and the operations (loading, recipes,
boot behavior, gotchas, troubleshooting) in one place. The annotated starting
template is `janux.example.toml`.

## The model: configuration vs seed data vs runtime state

**The one-sentence model:** janux resolves everything from `janux.toml` at
boot — edit the file, restart janux. There is no hot reload and no admin API
for configuration. Two things ARE mutable while janux runs, and both are
exceptions: the mail/SMS **driver rows** (they are seed data — mutable through
the admin API; see [Mail & SMS](#mail--sms-d2q5)) and files *inside* a
declared `pages_dir` tree (live per-request reads; see the
[customization guide](frontend-customization.md)).

The defining question for every setting is: **can it change while janux is
running?** That splits everything in `janux.toml` into exactly two buckets,
plus a third bucket for state that never appears in the file at all:

- **Configuration** — file-only. Resolved into memory at boot, never stored,
  and no admin API touches it. There is no database state to disagree with,
  so there is no drift and `on_conflict` does not apply. Edit the file,
  restart.
- **Seed data** — declared in janux.toml AND stored as rows in janux's own
  tables. Those same rows are mutable at runtime (admin API/console, SCIM),
  so after a runtime edit the file and the row can disagree — that
  disagreement is **drift**, and the tenant's `on_conflict` flag decides what
  the next boot does about it. Drift exists ONLY here.
- **Runtime state** — database-only: the DCR switch, the CAPTCHA switch,
  extended OAuth2 client metadata. Never in janux.toml, never seeded; the
  admin API/console is the sole writer.

| Bucket | What's in it | Where it lives | Editable at runtime? |
|---|---|---|---|
| **Configuration** | top-level platform settings (`database_url`, `acme_dir`, `bind`, `encryption_key`, `on_conflict`, …); the top-level mail/SMS sections as instance defaults ([Q5](#mail--sms-d2q5)); per-domain `cookie_scope` / `redirect_url`; social `presets`; `pages_dir`; email template & brand slots | janux.toml only — resolved into memory at boot, never stored | **No** — edit + restart; no admin API, no drift |
| **Seed data** | the rows janux writes into its own tables: the tenant row itself, `domains` rows (`cors` / `acme_email` / `cert` / `key`), mail/SMS **driver rows** bootstrapped from the seed entry ([D2](#mail--sms-d2q5)), `users`, `policies`, social `providers`, `[[seed.oauth2_clients]]`, `[[seed.api_keys]]` (roles are create-if-absent, never drifted) | their tables | **Yes** — the admin API/console can edit them; the file governs the next boot via `on_conflict`. Exception: a domain row's `cors` / `acme_email` / `cert` / `key` have no admin surface today — they are config-file only (the admin UI manages domain presence/verification only) |
| **Runtime state** | what the admin API writes after boot: the DCR switch, the CAPTCHA switch, extended OAuth2 client metadata (`client_name`, back-channel/logout URIs, `dynamic`), domain verification state | columns on the owning rows | **Yes** — the admin API/console is the writer; never in the file |

Two clarifications the table cannot carry:

- **"No hybrids" applies per setting, not per row.** One database row can
  carry columns from several buckets: a seeded OAuth2 client row is
  seed-governed for its file-declared fields while `client_name` and the
  logout URIs on the same row are runtime state; a domain row's `cors` is
  seed data while its `verified` flag belongs to the DNS-challenge flow; a
  tenant row carries `dcr_enabled` / `captcha_enabled` as runtime state. The
  file governs the columns it declares; the admin API governs the rest.
- **There is no configuration key-value store.** Janux used to keep one (a
  `configs` table holding mail backends, presets, session settings and the
  OIDC state); it is gone. Configuration is file-based, runtime state got
  real columns, mail/SMS moved to dedicated driver tables (seed-bootstrapped,
  admin-mutable), and upgrading migrates all of it automatically at boot (see
  [Upgrading](#upgrading-from-the-config-store-build)).

## Minimal viable config

```toml
database_url = "turso:./data/janux.db"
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

`database_url` and `[bind]` are required (janux will not deserialize without
them — there is no fallback database location); `encryption_key` is optional at parse time but **fatal at boot** if
absent. An empty or absent `[[seed]]` is allowed — the server seeds nothing
and runs with an empty tenant table (then create tenants via the admin API).

## Loading the file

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
JANUX__database_url=turso:/var/lib/janux/janux.db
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
- The deployment mode is declared IN the config file (`debug`: unset/`false`
  IS production), not as an env var — there is no `config/<mode>` overlay
  layer to forget about anymore.

## Platform settings (top level)

| Key | Type / default | What it does |
|---|---|---|
| `database_url` | string, **required** | THE database locator — the only one janux has; no fallback, nothing derived from other fields. The scheme selects the driver: `turso:<path>` is a LOCAL turso file (MVCC concurrent writes + lock retry); `postgresql://`/`postgres://` (and anything else toasty's dispatch knows) go through its native dispatch. Every table — tenant data *and* the JWT revocation table — lives in that one instance. Missing or empty is a boot FATAL |
| `acme_dir` | string, optional — **required iff ACME is used** | directory for the ACME certificate cache (account key + issued certificates). Boot FATAL — before any bind — when ACME domains are configured and this is not set; janux never invents a location (an unpersisted ACME cache re-orders certificates every restart until the CA rate-limits) |
| `encryption_key` | 64 hex chars, **fatal if absent** | AES-256-GCM key for everything at rest: signing-key privates, social provider secrets, TOTP secrets, mail/SMS driver secrets, API-key tokens, SCIM target secrets |
| `bind.address` / `bind.port` | string / u16, **required** | the single listener |
| `trust_forwarded_headers` | bool, default `false` | trust `X-Forwarded-Host/Uri/Method` for tenant + path resolution |
| `forward_auth_redirect` | bool, default `false` | unauthenticated forward-auth probes get `303 → /login` instead of `401` |
| `on_conflict` | `"warning"` (default) / `"update"` | platform-wide default for the seed contract (below) |
| `debug` | bool, default `false` | THE environment switch: `false` (unset included) IS the production posture — the example `encryption_key` is a boot FATAL and `on_conflict = "update"` / `disable_rate_limits` are coerced to their safe values with a boot WARN. `true` is development: the example key only WARNs, both flags work as written, and 401/403 responses carry the full failure reason in `detail`. Never leave `true` on a reachable host. |
| `disable_rate_limits` | bool, default `false` | **test harness only** — widens every per-IP quota to absurdity |
| `captcha_default_enabled` | bool, default `true` | the ALTCHA captcha posture for NEW tenants: the dispatch ceremonies (`email/request`, `otp/request`, `totp/onboard`) demand a solved proof-of-work by default (toll fraud is the #1 cost attack on self-hosters). Tenants created earlier keep their stored per-tenant switch; flip per tenant via `POST /api/v1/admin/captcha/config` or the admin console. Test harnesses opt out explicitly. |
| `mail_backend` / `[resend]` / `[zonemail]` / `[smtp]` / `[alisms]` | optional | instance-level DEFAULT mail/SMS config (Q5) for tenants with no driver row of their own — see [Mail & SMS](#mail--sms-d2q5) |
| `seed` | list of `[[seed]]`, optional | one entry per tenant (below) |

Notes that matter:

- **`encryption_key`**: generate your own (`openssl rand -hex 32`). The
  example key from `janux.example.toml` boots with a loud `WARN` — it is
  public knowledge, so at-rest encryption would protect nothing. A config
  in production mode (`debug = false`, the default) makes that key a boot
  **FATAL**; `debug = true` keeps the WARN. The cold `janux rotate-key`
  command still runs under the FATAL condition (with a WARN) — it is the
  remedy. Prefer `JANUX__encryption_key` in production over the file. The
  key must be stable across restarts or the database stops decrypting;
  rotating it is `janux rotate-key <new-key>` (cold command — stop the
  server first, then put the NEW value in the config; the old one no
  longer decrypts). Rotation re-encrypts every at-rest secret, including
  the mail/SMS driver rows.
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
  which check failed and how to defeat a gate. It is also THE environment
  switch: `false` (the default) IS production, `true` is development (see
  the platform-settings table above). Opt-in (P2-15): OFF unless set
  explicitly (`debug = true` or `JANUX__debug=true`).
- **`disable_rate_limits`**: quotas (auth 6/min, OIDC public 12/min, admin
  12/min, SCIM 60/min per IP) are otherwise NOT configurable. This flag
  exists for the conformance suite; never enable it on a reachable host.
  Coerced to `false` with a boot WARN when `debug = false` — the conformance
  harness declares `debug = true`.
- **`database_url` is the ONLY database locator** — required, no fallback
  location, nothing derived from other fields: `turso:<path>` opens a local
  file, every other scheme goes through toasty's native dispatch. It may
  embed credentials — same privacy rule as the rest of the file: keep it out
  of version control.
- **`acme_dir`** is optional at parse time and mandatory exactly when ACME is
  used: an ACME-configured boot without it is FATAL before the bind. It names
  the certificate cache directory (account key + issued certificates) — the
  state that keeps restarts from re-ordering certificates into the CA's rate
  limits.

## Tenants: `[[seed]]`

One `[[seed]]` entry = one tenant. Seeding runs **every boot** (not just the
first) before the server binds, and is idempotent against an unchanged file:

- **A seed error is fatal** — the boot aborts with the panic
  `Can not seed data from configuraion file` (verbatim, typos included); the
  useful cause is the error line above it.
- **Idempotency contract:** rebooting against an *unchanged* file is a
  complete no-op in both conflict modes — no duplicate rows, no errors, no
  warnings.
- Each entry creates its tenant if absent (tenant names match `[a-z0-9-]`,
  1–64 chars — no dots, unlike domain ids). Before any entry runs, the
  single-root invariant is enforced: two tenants both defining a `root` user
  fail the boot.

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

| Field | Bucket | Meaning |
|---|---|---|
| `id` | key | the hostname clients reach the tenant at (resolved from `Host` / `X-Forwarded-Host`) |
| `cors` | seed | `[]` = forbid cross-origin; `["tenant"]` = share among the tenant's own domains; or an explicit allow list |
| `cookie_scope` | configuration | registrable domain for sub-domain SSO: the session cookie carries `Domain=<scope>`, so sibling domains share one login. **Validated fail-closed at boot**; never stored |
| `redirect_url` | configuration | absolute origin an unauthenticated forward-auth probe is bounced to (+ `/login`); unset = bare relative `/login`; never stored |
| `acme_email` | seed | contact email for ACME automatic TLS (see the note below) |
| `cert` / `key` | seed | **file paths** to a PEM cert and key for static TLS on this domain (both required together; loaded from disk at boot — a missing file panics the boot) |

The `domains` row itself is seed data — `cors` / `acme_email` / `cert` /
`key` follow `on_conflict` — while `cookie_scope` / `redirect_url` are
file-based session settings read at boot into memory and never stored, so
`on_conflict` does not apply to them (see
[Configuration (file-based)](#configuration-file-based)).

`cookie_scope` gotchas (all boot-fatal when violated): no leading/trailing
dot, no `..`, at least two labels, valid DNS labels, and it **must cover the
domain it is declared on**. A scope equal to the host is rejected — leave the
field unset for host-only cookies (the default).

TLS acceptor selection is per-process, not per-domain: ACME domains → ACME
acceptor; otherwise any `cert`+`key` domain → rustls (one keycert per domain);
otherwise plain TCP on the one bind address.

**Note on `acme_email`:** a domain row carrying `acme_email` is an ACME
domain: it joins the explicit ACME domain set the acceptor orders
certificates for, and the email is its ACME contact address. Its certificate
is then obtained via ACME (salvo-acme, Let's Encrypt production directory,
**TLS-ALPN-01** challenge by default — the CA must reach the bind port on
port 443 of that domain), and the process-wide acceptor becomes the ACME
listener (TLS + plain HTTP on the one bind port). `acme_dir` is mandatory
as soon as any domain has `acme_email`. The ACME listener is built once at
boot: a domain added or edited at runtime takes effect on the next restart.
The alternative in-process TLS route is static `cert`/`key` paths (or
terminate TLS at a reverse proxy, the usual deployment shape — bind janux to
plain HTTP behind it).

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
referencing a role you did not seed fails the boot. Seeding is
create-if-absent: an existing role is returned unchanged in both conflict
modes (there is nothing to drift). Built-in meanings: `root` (cross-tenant
platform operator — seed-only, never granted to runtime tenants), `admin`
(per-tenant operator), `scim` (machine provisioning), `user` (regular
account), `guest` (authenticated placeholder), `dcr` (Dynamic Client
Registration gate).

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
resolvers are the advanced tier; see the policy notes in the example template
`janux.example.toml` and the field docs in `src/policy.rs`.

## Seed data & `on_conflict`

```toml
on_conflict = "warning"   # platform-wide default; "update" makes the file authoritative

[[seed]]
name = "localhost"
on_conflict = "warning"   # this tenant's flag — overrides the platform default when set
```

Precedence: a tenant's explicit `on_conflict` wins; an entry that omits it
inherits the platform-level key; neither set means `warning`. The platform key
answers `JANUX__on_conflict` like every other config value. Note the TOML
placement: a bare `on_conflict` line belongs to whichever table header it sits
under — at the top of the file it is the platform default, inside `[[seed]]`
it is that tenant's override, and after a sub-table header (e.g.
`[seed.smtp]`) it belongs to that sub-table and is ignored.

Production clamp: when `debug = false`, `update` is coerced to `warning` —
platform-level and per-tenant alike — with a boot WARN naming the flag (and
the tenant for per-tenant entries).

One contract, every seed-data item:

1. A **missing** row is **created** — in both modes.
2. An **existing** row that differs from the config: `warning` (default)
   leaves it **untouched** and logs the differing fields as a boot `WARN`
   (`'<stored>' -> '<config>' (config)`); `update` **overwrites** it from the
   config. Identical state is a silent no-op in both modes.
3. Seeding **never deletes**, and fields the config does not declare are
   never touched — in either mode. Turning a previously seeded value off is
   a DB operation, not an edit.

| Item | Dedup key | `warning` | `update` |
|---|---|---|---|
| `users` | tenant + external_id | skip; `active`/`roles`/missing-`email` drift warned | converge: `active` flips, `roles` diff both ways, email attaches |
| `domains` | tenant + domain id | skip; `cors`/`acme_email`/`cert`/`key` drift warned (values never logged) | converge those fields |
| mail/SMS driver rows | tenant (one row each) | skip; drift warned, admin-edited row wins | converge the row from the config |
| `policies` | `(tenant, resource, domain, role, action)` | skip; `source`/`target`/`mfa`/`allowed` drift warned | converge the non-key fields |
| social `providers` | `(tenant, client_id, issuer_url)` | skip; drift warned | converge — `redirect_uri` re-validated fail-closed, secret re-encrypted |
| `[[seed.oauth2_clients]]` | `client_id` (+ tenant-domain guard) | skip; drift warned; deactivated stays dead | converge every field **including `client_secret`**; resurrect a deactivated client |
| `[[seed.api_keys]]` | `(user, domain, label)` | mint-once; a live row skips (token was printed at its minting boot) | same — `on_conflict` does **not** apply (see below) |

Uniform rules that fall out of the contract (not per-item behavior):

- **A changed key field is a different row.** A policy whose
  `resource`/`role`/`action` changed, or a provider whose `client_id`/
  `issuer_url` changed, matches no key: the seed creates the new row and the
  old one survives (seeding never deletes). Remove the old row via the admin
  API (or the DB) if that is not what you want.
- **The OAuth2 client secret is a normal field.** It is stored one-way
  (Argon2), so drift is detected by *verifying* the config's plaintext
  against the stored hash; `update` re-applies it by replacing the hash (the
  previous secret stops verifying). An unchanged file verifies clean and
  stays a no-op.
- **The OAuth2 client `owner` is required.** It names a seeded user,
  resolved to its surrogate key at seed time (users seed before clients); a
  missing owner is a loud boot failure, never an owner-less row. Ownership
  is stamped at creation only — an existing row keeps its owner (the file
  cannot reassign it). Owner-everywhere: deleting the owner user cascades —
  their owned clients are hard-deleted with their children (machine tokens
  poisoned first).
- **Resurrection.** A deactivated (soft-deleted) client is an existing row
  whose state differs from the file's intent: `warning` leaves it dead;
  `update` re-registers it with the config's credential — the fresh uuid
  keeps tokens leaked before the deactivation revoked (G-123/G-143). To keep
  a client dead, remove the entry from the config.
- **Users' vouched email (G-131).** The `email` credential attaches at first
  boot in both modes (a missing row is an INSERT, never a conflict). For an
  already-booted credential-less account, the repair is: add the email and
  set `on_conflict = "update"` — under the `warning` default the drift is
  logged, not applied. An address owned by another user always fails the
  boot loudly.

Per-item details worth knowing:

- **Policies**: the lookup filters the four non-NULL key columns and matches
  `action` in Rust (SQLite's UNIQUE index treats NULLs as distinct). Roles
  are seeded before policies, so a policy referencing an unseeded role fails
  the boot. Historical note: builds older than `policy_seed` may hold
  duplicate policy rows (the old blind re-INSERT); clean up with
  `DELETE FROM policies WHERE id NOT IN (SELECT MIN(id) FROM policies GROUP
  BY tenant_id, resource, domain_id, role_id, action);`
- **Social providers**: the seed `id` is not the dedup key — it is stored as
  the row's display `name` (the login button's label). `redirect_uri` is
  sent to the upstream IdP verbatim and validated against the tenant's own
  domains at creation *and* at every `update`-mode convergence. Changing
  `client_id`/`issuer_url` creates a second row (the login page then lists
  both buttons).
- **OAuth2 clients**: the tenant-domain guard means another tenant's client
  with the same `client_id` is *not* treated as "already seeded" — the
  collision surfaces loudly. A moved client's `aud` claim follows its new
  domain (issuance requires the request domain to BE the client's
  registered domain), so RPs validating `aud` see the change.
- **API keys** (`[[seed.api_keys]]`): boot-time minting for bootstrap and
  automation; the normal path is the session-gated mint endpoint, with
  `[[seed.api_keys]]` as the bootstrap/automation path. An entry declares `user`
  (a seeded, ACTIVE external id
  — resolved owner-everywhere like an OAuth2 client's `owner`), `issuer`
  (canonicalized via `<scheme>://<host>[:<port>]`; verification compares `iss`
  byte-for-byte, so it must be the client-visible origin) and `label`;
  `domain` defaults to the first seeded domain, `lifetime_seconds` and
  `roles` follow the mint endpoint's rules (clamped lifetime; roles must be a
  subset of the user's — no escalation). Mint-once: the token is printed to
  stdout ONCE — at the boot that mints it, on a grep-able `seeded api key:`
  line — stored encrypted in the registry, and never re-exposed; later boots
  skip while the row is live, and an expired or revoked identity re-mints (a
  revoked one mints a NEW key, the old token staying blacklisted). Every
  violation (unknown/inactive user, escalation, bad issuer, unresolvable
  domain) fails the boot loudly and leaves no row. `on_conflict` does not
  apply — the config holds no token to converge onto, and rotating on every
  boot would invalidate live keys. Owner lifecycle applies like any key's:
  deleting the user revokes and removes the row, deactivating retires it.

## Mail & SMS (D2/Q5)

Mail/SMS config is **tenant-level and database-backed (D2)**, with three
writers and one lookup. Each tenant holds at most one `EmailDriver` row and
one `SMSDriver` row, and the ceremony-time lookup resolves domain → tenant →
row:

1. **The seed entry bootstraps the row** — the janux.toml mail/SMS sections
   (`[seed.resend]` / `[seed.zonemail]` / `[seed.smtp]` / `[seed.alisms]`,
   plus `mail_backend`) write the selected backend as the tenant's driver row
   **under `on_conflict` semantics**: `warning` (default) leaves an existing
   row untouched and logs drift, `update` makes the file authoritative. This
   is seed data like any other — the admin endpoints below can change the row
   at runtime, and the next boot reconciles per the flag. A seed config that
   fails the typed DTO validation (including the zonemail
   `api_token`/`api_key_label` mutual exclusion) fails the boot loudly.
2. **The top-level sections are instance defaults (Q5)** — `mail_backend` /
   `[resend]` / `[zonemail]` / `[smtp]` / `[alisms]` at the top of the file
   (same shapes as the per-tenant sections) are file-based *configuration*
   applied to ANY tenant without a row of their own. This is how a runtime
   tenant (no seed entry) gets email/SMS capability config-only, no restart.
   A tenant's own row always wins over these defaults.
3. **The admin endpoints mutate the row at runtime** — `POST
   /api/v1/admin/email-driver/set` takes the full backend config (a `driver`
   discriminator — `"resend"` / `"zonemail"` / `"smtp"` — plus that backend's
   fields); the typed DTO is validated **before** persisting, and the
   zonemail `api_token`/`api_key_label` contradiction is rejected. `.../get`
   returns the full config including secrets (admin trust level — it is the
   operator's own credential), and `.../delete` removes the row: the factor
   goes dark until a new row is set or a restart re-bootstraps it from the
   file. The same trio exists for `admin/sms-driver/*` (body: the Aliyun OTP
   fields).

Driver-row secrets are encrypted at rest under the `encryption_key` and are
re-encrypted by `janux rotate-key` like every other secret. No backend configured
anywhere = that factor is unavailable (email requests fail with "No mail
backend configured"; discovery omits `otp` and the login page hides it).

### Mail backends

Three backends, each a self-contained table on the `[[seed]]` entry. Every
backend shares the same three render fields — `from`, `template` (the body
template name, resolved through the `pages_dir` chain — see the
[customization guide](frontend-customization.md#email)), `verify_url`.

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
janux.toml. The labelled key must carry `mail-write` role; boot validation
fails loudly when the label names no key, a revoked key, or one lacking the
role. Expiry is NOT a boot failure — rotation happens lazily, at the first
send.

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

- **`presets`** — **configuration**: file-based picker content for the admin
  "Social providers" tab's Issuer-URL dropdown (nothing ships hardcoded; a
  tenant with no presets gets free-text issuer input). Never stored,
  `on_conflict` does not apply.
- **`providers`** — **seed data**: real provider rows, each becoming a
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
- The normal path for keys is the session-gated mint endpoint — seeding is
  the bootstrap/automation exception.

## Configuration (file-based)

The configuration bucket — everything here is resolved from janux.toml once
at boot, never stored, and invisible to `on_conflict`:

- **Instance-default mail/SMS backends** — the top-level `mail_backend` /
  `[resend]` / `[zonemail]` / `[smtp]` / `[alisms]` sections (Q5). Provider
  secrets live in janux.toml like the rest of the file. See
  [Mail & SMS](#mail--sms-d2q5) for how they interact with the tenant's
  driver row.
- **Picker presets** — `[seed.social] presets` feeds the admin "Social
  providers" Issuer-URL picker (read-only from the UI; a tenant with none
  gets free-text issuer input).
- **Session settings** — per-domain `cookie_scope` (sub-domain SSO: the
  session cookie carries `Domain=<cookie_scope>`, sharing one login across
  sibling domains) and `redirect_url` (the origin an unauthenticated
  forward-auth probe is bounced to, + `/login`; unset = bare relative
  `/login`). `cookie_scope` is validated at boot — a malformed or too-broad
  scope fails the boot, fail-closed, exactly as it always did.
- **`pages_dir`** — the tenant's frontend override ROOT (scaffold:
  `janux dump-frontend <dir>`; operations guide + design:
  `docs/frontend-customization.md`, Part I / Part II). The per-file
  chain per request: `{root}/{domain-id}/{file}` → `{root}/{file}` → embedded
  frontend. Root-level files are inherited by every domain; per-domain subdirs
  must equal domain ids exactly (case-sensitive) — an unmatched subdir warns at
  boot, never fails. Serving reads the tree per request; the path itself is
  never stored.
- **Email template & brand slots** — `[seed.resend]`/`[seed.zonemail]`/
  `[seed.smtp]` `template` names the body template. Resolution per send: the
  same `pages_dir` chain as the pages (`{root}/{domain-id}/{template}` →
  `{root}/{template}` → embedded under the configured name), then embedded
  `email-template.html` as the last-resort default. At render time the
  domain-resolved `brand.css` (`--janux-*` literal tokens, scanned generically)
  and `brand.json` (name; logo → absolute `logo_url`) are injected as the Tera
  `brand` object, so email and pages re-brand from one place. Operations
  guide + design: `docs/frontend-customization.md`, Part I / Part II.

The lifecycle for all of it is the same: **edit janux.toml, restart janux.**
A tenant created at runtime (`admin/tenant/create`) has no file entry and
therefore no configuration — it gets the documented defaults: no mail/SMS
factor (unless the Q5 instance defaults apply), host-only cookies, the bare
`/login` bounce, the embedded frontend.

## Runtime state

Not in janux.toml, not seeded — written only through the admin API:

- **DCR switch** — `tenant_records.dcr_enabled` (per tenant, `POST
  oidc/config`). Default off: open registration is an abuse vector. When
  on, `POST /register` additionally requires the `dcr` builtin role on the
  bearer token (a session or a minted API key); the `/register/{client_id}`
  management routes stay `registration_access_token`-authenticated (RFC
  7592). Registered clients are stamped with the credential's principal as
  `owner_user_id` (owner-everywhere — every client row names its human).
- **Extended client metadata** — columns on the client row: `client_name`
  (RFC 7591 §2), `backchannel_logout_uri`, `post_logout_redirect_uris`,
  `dynamic` (created via DCR vs the admin API). Written by `POST
  oauth2client/meta`, the DCR registration flow, and client updates. These
  sit on the SAME row as a seeded client's seed-governed fields — the file
  governs the fields it declares, the admin API governs these.
- **CAPTCHA switch** — `tenant_records.captcha_enabled` (per tenant, `POST
  captcha/config` or the admin console's Security section). Default follows
  the platform's `captcha_default_enabled`. When on, the sign-in/sign-up
  request ceremonies — `email/request` (magic link), `otp/request` (SMS
  one-time code) and `totp/onboard` (account creation) — require a solved
  ALTCHA proof-of-work payload (`captcha` field, challenges from
  `GET /api/v1/auth/captcha/challenge`): sign-up always proves a human, and
  the message-dispatching sign-in paths can no longer be used as an email/SMS
  flooding tool. Passkey and social sign-in stay ungated (authenticator / IdP
  vouching). Discovery advertises the state as `janux_captcha_enabled` so the
  login page renders the widget.
- **Domain verification state** — the `verified` flag and challenge token on
  domain rows, owned by the DNS-challenge flow (see
  [Domain ownership verification](#domain-ownership-verification-runtime-added-domains)),
  not by the file.

## What happens at boot

Order of operations, and what can stop it:

1. **Parse config** → `FATAL: failed to load configuration` on any TOML/type
   error.
2. **`encryption_key`** → `FATAL` if absent; the well-known example key is
   `FATAL` when `debug = false` (production posture) and `WARN` when
   `debug = true`.
3. **Open storage** at the configured `database_url` (missing/empty is a
   FATAL — there is no fallback location).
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
   takes a port. ACME domains without `acme_dir` are refused here too —
   before the bind, like every other config error.

Warnings you will see that are *not* failures: seed drift lines
(`'<stored>' -> '<config>' (config)`), the example-key warning, and the
`pages_dir` family (missing root, version drift, orphan subdirs — all covered
in the [customization guide](frontend-customization.md#troubleshooting)).

## Day-2 operations

- **Edit + restart is the lifecycle — with two runtime exceptions:** the
  mail/SMS driver rows (D2), mutable at runtime through the admin
  `*-driver/*` endpoints, and files *inside* a declared `pages_dir` tree
  (live per-request reads; see the
  [customization guide](frontend-customization.md#mental-model)). Everything
  else in the config is file-based; seed data is reconciled at the next boot
  per `on_conflict`.
- **Drift is normal under `warning`.** Boot `WARN`s naming differing fields are
  the system telling you the file and the DB disagree — this happens exactly
  where seed data was edited at runtime. Decide per situation: set
  `on_conflict = "update"` to let the file win, delete the row and restart
  to let the seed recreate it, or accept the drift (runtime edits win by
  design).
- **The file cannot delete anything.** Seeding never deletes: removing an
  entry from the config and rebooting leaves the row alive — in both modes.
  This is deliberate: runtime-created rows (admin UI, SCIM) are
  indistinguishable from seeded ones, so reconciling by absence would destroy
  operator state. To remove something: the admin UI where one exists
  (providers, OAuth2 clients), otherwise DB surgery — or wipe the data
  volume, which reseeds everything from the current file on next boot (and
  drops all runtime state). Turning a seeded value *off* is the same story:
  a DB operation, not an edit.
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

## Upgrading from the Config-store build

Two one-time migrations run at boot on an existing database (raw SQL, in
`open_shared_db`, before the ORM opens):

1. `migrate_oidc_state` — adds the DCR/metadata columns where missing and
   lifts the old `oidc.dcr` and `oidc.client.<id>` rows out of `configs`
   onto them (`json_extract` in SQL; idempotent).
2. `drop_config_store` — drops the `configs` table. Everything it held is
   rebuilt elsewhere: mail/SMS backends live in the dedicated driver rows
   (re-bootstrapped from the seed file on the next boot), and presets /
   session settings / `pages_dir` are file-based — the file is re-read from
   janux.toml on the next boot, so stale stored copies need no migration —
   they simply disappear with the table.

A fresh database never has the table at all.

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
7. **`encryption_key` is fatal-if-absent, example-key FATAL in production
   mode (`debug = false`, the default), WARN with `debug = true`,
   stable-forever**; rotation is `janux rotate-key` (cold) + config update
   — the cold command proceeds under the FATAL condition (with a WARN)
   because it is the remedy.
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

Drift warnings exist only where seed data can be edited at runtime —
configuration has none (the file is the truth, read at boot):

- Warnings are `WARN`-level log lines at boot. In the examples stack:
  `docker compose logs auth | grep -i drift`.
- Each names every differing field as `'<stored>' -> '<config>' (config)`.
  Secret *values* never appear — only the fact of a difference.
- Remedy (also in the warning text): set `on_conflict = "update"` and restart
  to let the file win, or delete the matching row and restart — the seed
  recreates it from the config — or wipe the data volume.

| Symptom | Cause | Fix |
|---|---|---|
| `FATAL: failed to load configuration` | TOML syntax/type error | The message names the failing source; validate against the example template `janux.example.toml` |
| `FATAL: encryption_key is not configured` | key absent | set it in the file or `JANUX__encryption_key` |
| `FATAL: encryption_key is the well-known example key … production mode …` | example key with `debug = false` | generate a real key (`openssl rand -hex 32`) and set it — or `debug = true` for local development; the cold `janux rotate-key` command still runs as the remedy |
| `WARN … well-known example key` | example key in use | `openssl rand -hex 32`; `janux rotate-key` if the database already exists |
| panic `Can not seed data from configuraion file` | any seed error | read the error line above it: missing owner, unseeded role, bad tenant name, invalid `redirect_uri`, API-key violation |
| Boot dies on `invalid cookie_scope at domain …` | malformed/too-broad/non-covering scope | rules: ≥2 valid DNS labels, no edge dots, must cover the domain, must not equal the host — or leave it unset |
| Boot dies on `invalid email template at domain …` | Tera syntax error in the configured template | fix the template (see [customization guide](frontend-customization.md#email)) |
| `WARN … '<stored>' -> '<config>' (config)` lines | seed drift under `warning` | intended behavior; choose `update`, delete the row, or accept |
| `No mail backend configured` at login | no `[seed.*]` mail table (or `mail_backend` names an unconfigured one) | configure one backend; check priority vs `mail_backend` |
| Seeded admin can't receive magic links | user seeded without `email`, or drift-not-applied | add `email`, restart under `on_conflict = "update"` |
| API key never verifies | `issuer` mismatch (byte-for-byte) | use the exact client-visible origin, canonicalized |
| `/app` forward-auth never gates | `trust_forwarded_headers = false`, or no policy rows | enable behind a header-overwriting proxy; seed `{ resource = "/app", role = … }` grants |
| Second "Continue with X" button appeared | provider re-seeded with changed `client_id`/`issuer_url` | new row = new button; remove the old provider via the admin UI |
| Deactivated client came back after restart | `on_conflict = "update"` resurrects from the file | remove the `[[seed.oauth2_clients]]` entry to keep it dead |
| Runtime-added domain never serves traffic | it is `pending` — the DNS TXT challenge was not published/verified | console Domains tab → Record → publish → Verify (or `admin/domain/verify`); `pending` domains are intentionally unrouted |
| Boot dies on `domain '…' is already registered to tenant '…'` | two seed entries claim one domain id (global PK) | make the tenants' domain lists disjoint, or remove the owning tenant's domain first |

## Pinned by tests

- `seed::tests::on_conflict_parses_defaults_to_warning_and_rejects_unknown_values`
- `seed::tests::seed_user_warning_mode_skips_all_drift`
- `seed::tests::seed_user_update_mode_applies_drift`
- `seed::tests::seed_user_email_attaches_verified_credential`
- `seed::tests::seed_domain_warning_mode_skips_drift`
- `seed::tests::seed_domain_update_mode_applies_drift`
- `seed::tests::seed_tenant_without_alisms_parses_with_no_sms_config`
- `seed::tests::seed_toml_bootstraps_builtin_roles`
- `seed::tests::seed_policies_do_not_duplicate_on_reboot`
- `seed::tests::seed_policy_does_not_apply_config_drift`
- `seed::tests::seed_policy_update_mode_applies_config`
- `seed::tests::seed_oauth2_clients_upserts_idempotently`
- `seed::tests::seed_oauth2_clients_update_mode_converges_active_client`
- `social::tests::provider_seed_is_idempotent`
- `social::tests::provider_seed_does_not_apply_config_drift_to_existing_row`
- `social::tests::provider_seed_update_mode_applies_config`
- `server::tests::load_pages_dirs_reads_the_seed_config`
- `server::tests::create_with_resolves_the_file_based_boot_maps`
- `server::tests::create_with_rejects_a_malformed_cookie_scope`
- `db::tests::migrate_oidc_state_lifts_config_store_rows`

## Reference

| Thing | Where |
|---|---|
| Theming/branding/languages/email customization | [`frontend-customization.md`](frontend-customization.md) — Part I operator guide, Part II design |
| Annotated starting template | example template `janux.example.toml` |
| Env vars | [`.env.example`](../.env.example) (documentation — not autoloaded) |
| Config loading & merge | `src/server.rs` (`JanuxConfig::load_from`) |
| Top-level fields | `src/server.rs` (`JanuxConfig`) |
| Seed tables | `src/seed.rs`, `src/domain.rs`, `src/user.rs`, `src/policy.rs`, `src/config.rs` |
| Mail/SMS driver rows (D2) | `src/driver.rs` |
| Mail backend selection | `src/mailer.rs` (`build_mailer`) |
| Boot sequence | `src/main.rs` |
| Domain ownership challenge (pending → verified) | `src/dns.rs`, `src/domain.rs`, `src/admin.rs` |
| RBAC field docs + policy notes | `src/policy.rs` (`PolicyDTO`), example template `janux.example.toml` |