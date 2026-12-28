# Experimenting with Janux — OAuth2 provider + OAuth2 client

A self-contained `docker compose` playground for janux. Everything runs on one
host with **no SaaS and no mail credentials**: magic-link emails land in a local
[Mailpit](https://github.com/axllent/mailpit) inbox instead of a real mailbox.

The stack demos three things you can experiment with hands-on:

1. **Forward-auth gating** — janux sits in front of a static "app" and rejects
   unauthenticated requests at the proxy (Caddy `forward_auth`).
2. **Social / OIDC login between two janux instances** — a second janux
   (`auth-b`) signs in through the first ("Continue with janux-a"), across two
   hostnames.
3. **RBAC policy authoring** — default-deny grants over tenant-defined
   resources, incl. conditional `source`/`target` rules.

## The stack

| service   | image             | hostname      | role |
| --------- | ----------------- | ------------- | ---- |
| `caddy`   | `caddy:latest`    | —             | public front (`:80`/`:443`); routes the three sites below, runs the `forward_auth` probe |
| `auth`    | janux (**A**)     | `localhost`, `auth.local` | the auth server / forward-auth probe; holds the `root` user |
| `auth-b`  | janux (**B**)     | `app.local`   | a second janux instance; signs in *through* A as an OIDC provider |
| `app`     | `nginx:alpine`    | —             | the "simple service" — one static file at `/app`, gated by forward-auth |
| `mailpit` | `axllent/mailpit` | —             | SMTP sink + web inbox at <http://localhost:8025> |

```mermaid
flowchart LR
  Browser -->|https://localhost| Caddy
  Browser -->|https://auth.local| Caddy
  Browser -->|https://app.local| Caddy
  Caddy -->|"localhost: everything"| A["auth (A) :8080"]
  Caddy -->|"localhost: /app probe"| A
  Caddy -->|"localhost: /app content"| App["app (nginx) :80"]
  Caddy -->|auth.local| A
  Caddy -->|app.local| B["auth-b (B) :8080"]
  B -->|"OIDC discovery/token: https://auth.local (via host-gateway)"| Caddy
  A -->|SMTP magic links| Mail["mailpit :1025"]
  B -->|SMTP magic links| Mail
```

```
examples/oauth2-provider-client/
  compose.yml          # the stack (name: janux)
  Caddyfile            # three TLS sites: localhost, auth.local, app.local
  app-nginx.conf       # nginx `location /app/` -> aliased static file
  site/index.html      # the protected static file
  config/janux.toml    # A's config + seed (committed; local-only secrets)
  config-b/janux.toml  # B's config + seed (committed; local-only secrets)
```

Request routing on `localhost` (the workhorse site):

```
/api/v1/auth/verify -> A (public — Caddy POSTs the forward_auth probe here)
/app                -> forward_auth A verify -> nginx (gated)
/ (everything else) -> A (hosted UI, OIDC, admin, SCIM, health, /login)
```

On an unauthenticated probe A answers `303 -> /login` (`forward_auth_redirect
= true`); Caddy propagates that to the browser, which authenticates at
`/login`, gets its host-only cookie, and retries `/app`.

## Quickstart

Prerequisites: Docker with Compose. For experiment 2 only, add two hostnames to
the **Docker host's** `/etc/hosts` (harmless to add up front):

```
127.0.0.1  auth.local
127.0.0.1  app.local
```

Then:

```sh
cd examples/oauth2-provider-client
docker compose up -d --build
```

Both configs are committed and seed a working tenant on first boot — nothing to
edit. (`config/janux.toml` and `config-b/janux.toml` hold real-looking secrets;
they're fine for local experimentation, but regenerate with `openssl rand
-hex 32` before using this anywhere real. `janux.example.toml` documents every
field if you want a per-run copy instead.)

### Trust Caddy's CA (macOS, once)

Caddy signs all three hostnames with its **local CA** (`tls internal`), so the
browser shows a certificate warning on first load. Two options:

- **Quick:** click through the warning once; the `Secure` session cookie still
  works over untrusted HTTPS.
- **Clean:** extract and trust Caddy's root CA:
  ```sh
  docker compose exec caddy caddy trust extract --output caddy-root.crt 2>/dev/null \
    || docker cp caddy:/data/caddy/pki/authorities/local/root.crt caddy-root.crt
  security add-trusted-cert -r trustRoot \
    -k ~/Library/Keychains/login.keychain-db caddy-root.crt
  ```

On Linux, `localhost` is a secure context already — just open
`https://localhost/app`.

> On a **fresh** volume, two things must happen before B's first social login:
>
> 1. Open `https://localhost` once — Caddy provisions its internal CA lazily
>    on the first handshake, and B's container trusts that CA via
>    `SSL_CERT_FILE` (see `compose.yml`) when it calls `https://auth.local`.
> 2. Let janux READ the CA root — Caddy writes its PKI tree `root:root` with
>    `0600`/`0700`, but the janux image runs as a non-root user (uid 10001),
>    so `SSL_CERT_FILE` points B at a file it cannot read: B silently falls
>    back to the system trust store, discovery of `https://auth.local` fails
>    with `UnknownIssuer`, and the login page answers the 422 "Provider … not
>    found or misconfigured" (the real reason is logged in
>    `docker logs auth-b`). Relax just the public root cert — the private
>    keys stay `0600`:
>
>    ```sh
>    docker compose exec caddy sh -c \
>      'chmod a+rx /data/caddy/pki /data/caddy/pki/authorities /data/caddy/pki/authorities/local && \
>       chmod a+r /data/caddy/pki/authorities/local/root.crt'
>    ```
>
> Neither step needs a restart — janux rebuilds its discovery client (and
> re-reads the CA) on every login attempt. `docker compose down -v` provisions
> a fresh CA with fresh `0600` permissions, so redo both before the next first
> login.

## Experiment 1 — magic-link sign-in + gated `/app`

1. Open the Mailpit inbox at <http://localhost:8025> in one tab and
   <https://localhost/app> in another.
2. `/app` won't load — it bounces you to `https://localhost/login`.
3. On the login page, enter `tester@example.com` (a seeded `user`) and request
   the link. `admin@example.com` and `root@example.com` work too.
4. In the Mailpit tab, a **"Janux login"** email appears; click the link.
5. The link auto-completes sign-in and sets your session. Back to the `/app`
   tab, reload — you'll see **"Protected content ✓"**.

What to poke at: sign out and watch `/app` bounce again; hit
`https://localhost/api/v1/health/ready` (public health probe); browse
`https://auth.local/.well-known/openid-configuration` (A's OIDC discovery
document — the same URL B consumes in experiment 2).

## Experiment 2 — "Continue with janux-a" (social login across hostnames)

`auth-b` is a full janux instance of its own — own login UI, own DB, own
`encryption_key`, own `admin` user — but its headline sign-in is through A.
The wiring is two halves that must agree:

- A seeds an OAuth2 client `janux-b` (`config/janux.toml`, bottom) registered
  on the `auth.local` domain with redirect
  `https://app.local/api/v1/auth/social/janux-a/verify`.
- B seeds a social provider `janux-a` (`config-b/janux.toml`, bottom) pointing
  at issuer `https://auth.local` with the same `client_id`/`client_secret`.

Both seeds are idempotent by id/`client_id`, so the values only take effect on
each side's **first boot**.

Try it:

1. `docker compose up -d` (with the `/etc/hosts` entries from Quickstart).
   Caddy now serves three sites: `localhost` (A + gated `/app`),
   `auth.local` (A's issuer surface), `app.local` (B).
2. If the volumes are fresh, finish the Quickstart's CA note first: open
   `https://localhost` once AND run its `chmod` — without a readable CA root,
   "Continue with janux-a" 422s with "not found or misconfigured".
3. On `https://app.local`, type the username you want your **B account** to
   have (say `demo`) — **Continue with janux-a** stays disabled until you do.
   janux's login rule is "sign in or create an account — same flow": the name
   you type decides which B account the dance lands on, and the IdP supplies
   the credential.
4. Click **Continue with janux-a** → you land on A's login page → enter A's
   username (`admin`) and `admin@example.com` → magic link from
   <http://localhost:8025> → you're returned to `app.local`, signed in to B
   as `demo`: B created that account and bound your janux-a identity to it.
   Repeat the dance with the same name and you're signed straight in through
   the binding; a different name is refused (`social_linked_elsewhere`) — one
   A identity binds to exactly one B account.
5. B's own magic-link sign-in works too (`admin@example.com`), landing on
   `https://app.local/login`.

> **Typing `admin` on app.local is refused — by design.** The name you type
> picks a B account, and `admin` already exists there (B's seeded operator).
> An existing account is only reachable through a credential it already
> holds, so a stranger who owns an "admin" account on A cannot take over B's
> admin — the dance ends back on `app.local/login` with `social_no_binding`
> ("This account is not linked to this social login…"). To sign in to B's
> `admin` through janux-a instead: sign in to B directly first (magic link,
> step 5), then open the admin console → Credentials → **Social accounts** →
> **Connect janux-a**. The binding now exists, and the dance signs you in as
> `admin`.

Why two hostnames: janux's session cookie is **host-only**, so one hostname
can't hold two janux sessions. `auth.local` and `app.local` give A and B
separate cookie jars; the server-to-server OIDC leg (discovery, token
exchange) never touches the browser. Inside B's container, `auth.local`
resolves via `extra_hosts` (`host-gateway`) and TLS validates against Caddy's
internal CA mounted at `/caddy-ca` — that's the whole trick of this example.

To rotate the shared secret later, use the two admin UIs (or A's OAuth2 client
management) — editing the config files after first boot has no effect.

## Experiment 3 — writing RBAC policies

RBAC is **default-deny**: anything not granted is rejected. Built-in
admin/scim/tenant/user endpoints are guarded in code (role membership) and need
no policy rows; only tenant-defined resources — like the `/app` forward-auth
path here — use the policy engine. Paths match **exactly** (no wildcards).

Policies are seeded from `[[seed]] policies = [...]` in `config/janux.toml`.
Seeding is idempotent, so to re-seed after editing, wipe the volumes
(`docker compose down -v`) or manage policies through the admin UI instead.

#### Scenario 1 (simplest) — domain + role

Omit `resource`: it defaults to `""`, which matches **any** path in the domain,
so a single row full-grants one role the whole tenant.

```toml
{ domain = "localhost", role = "user" },
{ domain = "localhost", role = "admin" },
{ domain = "localhost", role = "root" },
```

#### Scenario 2 (the workhorse — what gates `/app`) — domain + resource + role

Gate **one exact path per role**. Grant the real path the forward-auth proxy
hits — `/app`, no trailing slash. Every other field defaults: all methods;
`source`/`target` = `Nothing`; `mfa` = `false`; `allowed` = `true`.

```toml
{ domain = "localhost", resource = "/app", role = "user" },
{ domain = "localhost", resource = "/app", role = "admin" },
{ domain = "localhost", resource = "/app", role = "root" },
```

#### Scenario 3 (advanced) — domain + resource + role + source + target

`source`/`target` make a grant **conditional** on *who* the caller is and *what*
they ask for:

- `source` is an identity read from **the caller** (JWT/session): `Nothing`,
  `User` (`jwt.user`), `Domain` (`jwt.domain`), or `Role`.
- `target` is an identity read from **the request**: `Nothing`,
  `FromPath{n}`, `FromQuery{n}`, or `FromHeader{n}`.

The engine grants **iff the two agree** (both absent, or both present and equal)
— *not* "missing is fine". `source = User` + `target = FromPath /app/{owner}`
collapses access to "you may only reach **your own** thing": `alice` reaches
`/app/alice`, but `/app/bob` is denied. `mfa = true` adds a TOTP step-up gate.

```toml
{ domain = "localhost", resource = "/app/{owner}", role = "user",
  source = "User", target = { FromPath = { pname = "owner" } }, mfa = true, allowed = true },
```

## Frontend hot-reload (no image rebuild)

The tenant's UI (every domain of the `localhost` seed entry) is served from a
**bind-mounted** copy of the built frontend instead of the image-baked one
(`../../frontend/dist` → `/app/pages-override`, mounted in `compose.yml` and
declared as the tenant-level `pages_dir` root in `config/janux.toml`). janux
reads that tree **per request**, so after editing `../../frontend/src/*`:

```sh
cd ../../frontend && npm run build   # regenerates ../../frontend/dist
```

…the running stack serves the new build with **no image rebuild and no
restart**. (HTML entry pages carry `Cache-Control: no-cache` so a plain reload
picks up the new content-hashed bundles.) Remove the `../../frontend/dist` volume
in `compose.yml` and the `pages_dir` in `config/janux.toml` to revert to the
embedded UI.

## Tearing down

```sh
docker compose down            # stop, keep named volumes (CA + data persist)
docker compose down -v         # also wipe the named volumes (fresh start —
                               # note: seeds are idempotent, this is how you
                               # re-apply edited config values)
```