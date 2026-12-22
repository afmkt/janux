# Manual testing of the OAuth2 / OIDC flows

A step-by-step companion to the automated conformance suite (`tests/compliant/`,
run with `just compliant`). Everything here is done by hand — browser + curl —
which is exactly how the flow-level bugs that unit tests miss get found.

Janux's `/token` endpoint implements exactly four grants
(`SUPPORTED_GRANT_TYPES` in `src/oidc.rs`):

| Grant | Spec | Covered in |
|---|---|---|
| `authorization_code` (+ PKCE S256) | RFC 6749 §4.1 / OIDC Core §3.3 | [§3](#3-authorization-code-flow) |
| `refresh_token` | RFC 6749 §6 | [§4](#4-refresh_token-grant) |
| `client_credentials` | RFC 6749 §4.4 | [§5](#5-client_credentials) |
| `urn:ietf:params:oauth:grant-type:device_code` | RFC 8628 | [§6](#6-device-flow-rfc-8628) |

Implicit and password (ROPC) are deliberately **not** implemented — probing
them must yield `unsupported_grant_type` ([§3.4](#34-negative-probes), probe N1).

Protocol surface (all under the tenant host):

| Endpoint | Purpose |
|---|---|
| `/.well-known/openid-configuration` | discovery ([§2](#2-discovery--jwks)) |
| `/.well-known/jwks.json` | signing keys |
| `/authorize`, `/authorize/resume`, `/consent` | code flow + consent (SPA API) |
| `/token` | all four grants |
| `/userinfo` | OIDC Core §5.3 |
| `/introspect`, `/revoke` | RFC 7662 / RFC 7009 |
| `/device_authorization`, `/device-login`, `/device-login/info`, `/device-login/approve` | RFC 8628 |
| `/register`, `/register/{client_id}` | DCR (RFC 7591/7592), optional |
| `/end_session` | RP-Initiated Logout, optional |

---

## 0. Prerequisites and conventions

- **A running janux** with a seeded tenant. The example stack
  (`examples/oauth2-provider-client/`, `docker compose up -d`) binds janux on `http://localhost:8080`
  and seeds tenant `localhost` with domains `localhost` / `0.0.0.0`, users
  `admin` (`admin@example.com`, roles admin+dcr), `tester`
  (`tester@example.com`, role user), `root`.
- **Host routing**: janux resolves the tenant from the `Host` header (port
  stripped). Plain curls to `localhost:8080` resolve to the seeded `localhost`
  domain — no extra header needed. If your tenant lives on another domain, add
  `-H 'Host: <domain>'` to every curl below.
- **Mail**: sign-in is a magic-link email ceremony. The compose stack ships
  Mailpit — open the web inbox at `http://localhost:8025` and read the
  "Janux login" message. (Any SMTP inbox works; any `[seed.resend]` capture
  works.)
- **Rate limits**: per-IP quotas are auth 6/min, OIDC public endpoints
  (authorize/token/userinfo/device-login/…) 12/min, admin 12/min, SCIM
  60/min. A `429` means: wait ~60 s. Device polling at the advertised 5 s
  interval sits right at the 12/min line — poll at ~10 s while testing, or run
  a test-only instance with `disable_rate_limits = true` (never on a reachable
  host).
- Shell convention for everything below:

```sh
export BASE=http://localhost:8080
export CB='http://127.0.0.1:8000/callback'          # web client's callback
export CB_ENC='http%3A%2F%2F127.0.0.1%3A8000%2Fcallback'
```

Copy values (tokens, codes, states) out of responses by hand — that is the
point. `curl -si` shows status + headers, `curl -s` shows the body. A small
`jq` or the python one-liner in §3.3 helps decode JWTs.

---

## 1. Bootstrap — admin session and test clients

### 1.1 Get an admin session JWT (magic link)

```sh
curl -s -X POST "$BASE/api/v1/auth/email/request" \
  -H 'Content-Type: application/json' \
  -d '{"name":"admin","email":"admin@example.com"}'
```

Read the magic link from the mailbox (Mailpit). Its query string carries
`token`, `username`, `email`:

```sh
curl -s -X POST "$BASE/api/v1/auth/email/verify" \
  -H 'Content-Type: application/json' \
  -d '{"token":"<TOKEN>","name":"admin","email":"admin@example.com"}'
# → {"ok":true,"jwt":"eyJ...", ...}
export ADMIN_JWT='<jwt>'
```

`expect:` 200 with `ok: true` and a `jwt`. The admin JWT is a session — it
expires; redo this step if admin calls start failing.

### 1.2 Register the web client (code + refresh)

`POST /api/v1/admin/oauth2client/create`. Note the API takes
`redirect_uris` / `grant_types` / `response_types` / `default_scopes` as
**space-separated strings**, not arrays:

```sh
curl -s -X POST "$BASE/api/v1/admin/oauth2client/create" \
  -H "Authorization: Bearer $ADMIN_JWT" -H 'Content-Type: application/json' \
  -d '{
    "client_id": "web-app",
    "secret": "web-app-secret",
    "redirect_uris": "http://127.0.0.1:8000/callback",
    "grant_types": "authorization_code refresh_token",
    "response_types": "code",
    "token_endpoint_auth_method": "client_secret_post",
    "default_scopes": "openid email profile offline_access"
  }'
```

`expect:` 200 `{"ok":true}`. Two things matter for what follows:

- **`offline_access` in the scopes** is what makes `/token` mint a
  `refresh_token` (it gates refresh issuance — §4).
- `token_endpoint_auth_method` may be `client_secret_post` (secret in the form
  body), `client_secret_basic` (HTTP Basic header), or `none` (public client —
  only meaningful for the code flow with PKCE).

### 1.3 Register the machine client (client_credentials)

The only machine scope janux knows is `scim` (`MACHINE_SCOPES`); a
client_credentials token without one is refused fail-closed.

```sh
curl -s -X POST "$BASE/api/v1/admin/oauth2client/create" \
  -H "Authorization: Bearer $ADMIN_JWT" -H 'Content-Type: application/json' \
  -d '{
    "client_id": "machine-app",
    "secret": "machine-app-secret",
    "redirect_uris": "",
    "grant_types": "client_credentials",
    "response_types": "code",
    "token_endpoint_auth_method": "client_secret_post",
    "default_scopes": "scim"
  }'
```

### 1.4 Register the device client (RFC 8628)

```sh
curl -s -X POST "$BASE/api/v1/admin/oauth2client/create" \
  -H "Authorization: Bearer $ADMIN_JWT" -H 'Content-Type: application/json' \
  -d '{
    "client_id": "device-app",
    "secret": "device-app-secret",
    "redirect_uris": "",
    "grant_types": "urn:ietf:params:oauth:grant-type:device_code",
    "response_types": "code",
    "token_endpoint_auth_method": "client_secret_post",
    "default_scopes": "openid profile offline_access"
  }'
```

### 1.5 Sanity check

```sh
curl -s "$BASE/api/v1/admin/oauth2client/list" -H "Authorization: Bearer $ADMIN_JWT"
```

`expect:` all three clients listed with their grant types. (There is also
`oauth2client/rotate`, `delete`, `reactivate`, and a `snippet` endpoint that
renders the same client as a `[[seed.oauth2_clients]]` TOML block — worth
trying once.)

---

## 2. Discovery + JWKS

```sh
curl -s "$BASE/.well-known/openid-configuration"
curl -s "$BASE/.well-known/jwks.json"
```

Check by eye:

- `issuer` is the tenant's origin (`http://localhost:8080`), and every
  endpoint URL is built on it.
- `grant_types_supported` lists all four grants;
  `response_types_supported` is `["code"]` only;
  `code_challenge_methods_supported` is `["S256"]` only (no `plain`);
  `token_endpoint_auth_methods_supported` lists `client_secret_post`,
  `client_secret_basic`, `none`;
  `registration_endpoint` appears **only** when the tenant's DCR switch is on.
- JWKS has at least one RSA key with a `kid` — the `kid` an issued `id_token`
  must carry (note it for §3.3).

---

## 3. Authorization code flow

Two variants. The browser one is what you already did between two instances;
the curl one drives the same state machine through the SPA's JSON API
(`/authorize/resume`, `/consent`) — no browser, fully reproducible.

### 3.1 Browser variant

1. Open in a browser:

   ```
   http://localhost:8080/authorize?response_type=code&client_id=web-app&redirect_uri=http%3A%2F%2F127.0.0.1%3A8000%2Fcallback&scope=openid%20email%20profile%20offline_access&state=rp-state-1&nonce=nonce-1&code_challenge=E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM&code_challenge_method=S256
   ```

   (That `code_challenge` is the RFC 7636 appendix example — fine for a
   browser walk-through as long as you skip the PKCE-mismatch probe, or
   generate a real pair with §3.2's one-liner.)

2. `expect:` a 302 to the hosted `/login` page (janux serves the SPA;
   unauthenticated authorize always parks here).
3. Sign in as `tester@example.com` → magic link → the SPA verifies it and
   resumes the parked flow.
4. `expect:` the consent page (first time for this user+client+scope). Accept.
5. `expect:` a redirect to your callback with `?code=...&state=rp-state-1`.
   Nothing listens on `127.0.0.1:8000`, so the page will fail to load — the
   code is still in the address bar. (Or run `python3 -m http.server 8000` to
   get a visible 404 page with the full URL.)
6. Take the code to §3.2 step 5, or to the token exchange below.

### 3.2 curl variant (fully scripted)

```sh
# PKCE pair (macOS/Linux openssl)
VERIFIER=$(openssl rand -base64 48 | tr '+/' '-_' | tr -d '=')
CHALLENGE=$(printf %s "$VERIFIER" | openssl dgst -sha256 -binary | base64 | tr '+/' '-_' | tr -d '=')
```

**Step 1 — start the flow** (note: the CSRF `state` janux parks with is *not*
your `rp-state-1`; it is server-random and rides the redirect):

```sh
curl -si "$BASE/authorize?response_type=code&client_id=web-app&redirect_uri=$CB_ENC&scope=openid%20email%20profile%20offline_access&state=rp-state-1&nonce=nonce-1&code_challenge=$CHALLENGE&code_challenge_method=S256"
```

`expect:` `302` with
`Location: /login?client_id=web-app&state=<CSRF>&redirect_uri=<callback>`.
Export it:

```sh
export CSRF='<the state value from Location>'
```

**Step 2 — get a user session.** Same magic-link ceremony as §1.1 but for
`tester` (`{"name":"tester","email":"tester@example.com"}` → verify →
`export USER_JWT='<jwt>'`). The session user is the identity that will
consent.

**Step 3 — resume:**

```sh
curl -s "$BASE/authorize/resume?state=$CSRF" -H "Authorization: Bearer $USER_JWT"
```

`expect:` `200 {"redirect": ...}`. First time for this user+client+scope the
redirect is `/consent?state=<CSRF2>`. (If a prior consent grant already covers
the scope, the redirect is the callback **with the code already** — skip
steps 4–5. To force the consent screen again, use `prompt=consent` in step 1,
or a different user.)

```sh
export CSRF2='<state from /consent?...>'
```

**Step 4 — consent** (`decision` is `accept`; anything else denies):

```sh
curl -s -X POST "$BASE/consent" \
  -H "Authorization: Bearer $USER_JWT" -H 'Content-Type: application/json' \
  -d "{\"state\":\"$CSRF2\",\"decision\":\"accept\"}"
```

`expect:` `{"redirect":"http://127.0.0.1:8000/callback?code=<CODE>&state=rp-state-1"}`
— the RP `state` echoed back verbatim.

**Step 5 — exchange the code** (with PKCE verifier; `redirect_uri` must be
present and byte-equal to the registered one):

```sh
curl -s -X POST "$BASE/token" \
  -d "grant_type=authorization_code&code=<CODE>&redirect_uri=$CB&client_id=web-app&client_secret=web-app-secret&code_verifier=$VERIFIER"
```

`expect:` 200 with `access_token`, `token_type: Bearer`, `expires_in`
(≤ 3600), `scope`, `id_token`, and — because `offline_access` was in scope —
`refresh_token`. Save `id_token` and `refresh_token`; §4 onward needs them.

Optional knob: add `&lifetime=120` to the token request — access-token
lifetime in seconds, clamped into `[60, grant ceiling]` (a client may shorten,
never lengthen). `expires_in` should come back 120.

**Step 6 — userinfo:**

```sh
curl -s "$BASE/userinfo" -H "Authorization: Bearer <ACCESS_TOKEN>"
```

`expect:` claims per granted scope (`sub`, and `email`/`profile` claims only
if those scopes were granted). A **refresh** token presented here must be
refused — try it (§4, probe R4).

### 3.3 Decode the id_token

```sh
python3 -c 'import base64,json,sys;p=sys.argv[1].split(".")[1];p+="="*(-len(p)%4);print(json.dumps(json.loads(base64.urlsafe_b64decode(p)),indent=2))' '<ID_TOKEN>'
```

Check: `iss` = issuer, `aud` = the tenant domain (`aud_is_domain` default),
`sub` = the consenting user's id, `nonce` = `nonce-1` (must equal what you
sent), `auth_time` present, `amr`/`acr` reflect the login factor (email magic
link), `at_hash` present, header `kid` matches a JWKS key, `exp - iat` ≈ 15
min (ID tokens are fixed short; `lifetime` does not touch them).

### 3.4 Negative probes

Each of these should fail **without** consuming anything. Redo the flow
between probes if a code gets burned.

| # | Probe | Expect |
|---|---|---|
| N1 | `POST /token` `grant_type=password` | `unsupported_grant_type` |
| N2 | Exchange the same code twice | second: `invalid_grant` — **and** janux treats it as replay: the tokens already minted from that code are revoked and the refresh family poisoned (by design, RFC 6749 §4.1.2). After this probe, re-run the flow for §4. |
| N3 | Token exchange with a different `redirect_uri` | `invalid_grant: redirect_uri does not match` |
| N4 | Token exchange with the wrong `code_verifier` | `invalid_grant` |
| N5 | Token exchange presenting `client_id=web-app` but `client_secret=machine-app-secret` | `401 invalid_client` |
| N6 | `/authorize` without a session, `prompt=none` | 302 back to the callback with `error=login_required` |
| N7 | `/authorize` with a session but consent required, `prompt=none` | 302 callback `error=consent_required` |
| N8 | Consent with `decision: "deny"` | callback gets `error=access_denied`, no code |
| N9 | `/authorize/resume` or `/consent` with a stolen `state` from another session | `invalid_state` (pending entries are one-shot and user-bound) |
| N10 | `response_type=token` on `/authorize` (the implicit grant) | `unsupported_response_type` |

---

## 4. refresh_token grant

Prereq: a `refresh_token` from §3.2 step 5 (registered with `offline_access`).

**R1 — happy path + rotation:**

```sh
curl -s -X POST "$BASE/token" \
  -d "grant_type=refresh_token&refresh_token=<RT>&client_id=web-app&client_secret=web-app-secret"
```

`expect:` 200 with a **new** `access_token` and a **new** `refresh_token`
(rotation — the old RT is now dead). The new id_token keeps the **original**
`auth_time` (a refresh is not a re-authentication). Use the new AT at
`/userinfo` to confirm it works.

**R2 — replay detection (the big one):** present the *old* (rotated) RT again:

```sh
curl -s -X POST "$BASE/token" \
  -d "grant_type=refresh_token&refresh_token=<OLD_RT>&client_id=web-app&client_secret=web-app-secret"
```

`expect:` `invalid_grant: Refresh token reuse detected; the token family has
been revoked` — and **the entire family dies**: the newest RT from R1 is now
unusable too (steal-theft containment, OAuth 2.0 Security BCP). Re-run §3.2
afterwards; this is expected janux behavior, not a bug — but verify it *is*
what happens, because it's easy to get wrong.

**R3 — client binding:** take an RT issued to `web-app` and present it to
`device-app` (or vice versa) at `/token`: `invalid_grant` ("issued to a
different client").

**R4 — type confusion:** present the RT as a bearer at `/userinfo`:
must be refused (a refresh token never passes as an access token).

**R5 — scope narrowing:** refresh with `&scope=openid%20profile` (a strict
subset of the original): allowed; the response's `scope` reflects the
narrowed set. A superset or unregistered scope: `invalid_scope`, and the RT is
**not** consumed (validation happens before mutation).

**R6 — deactivation:** while holding a family, deactivate the tester user
(admin API), then refresh: `invalid_grant` — a deactivated user's family can
never rotate again (existing tokens run out their lifetime). Reactivate
afterwards.

The family also has a hard 30-day ceiling (periodic re-auth) — not manually
testable without clock tricks; the conformance suite pins it.

---

## 5. client_credentials

**C1 — mint:**

```sh
curl -s -X POST "$BASE/token" \
  -d 'grant_type=client_credentials&client_id=machine-app&client_secret=machine-app-secret&scope=scim'
```

`expect:` 200 with `access_token` + `expires_in` (ceiling 90 days =
7776000; `lifetime` clamps into `[60, 7776000]` here), **no** `id_token`,
**no** `refresh_token`. These are stateless 90-day JWTs keyed by the tenant —
different revocation semantics from session tokens, which is exactly why the
revoke check below matters.

Omitting `scope=` works too: it falls back to the registered machine scopes.

**C2 — use it:** the `scim` machine scope grants the SCIM role:

```sh
curl -s "$BASE/scim/v2/Users" -H "Authorization: Bearer <CC_ACCESS_TOKEN>"
curl -s "$BASE/scim/v2/ServiceProviderConfig" -H "Authorization: Bearer <CC_ACCESS_TOKEN>"
```

`expect:` 200 user list / service config. A token **without** the scim scope
(or an AT from the code flow) must get 401/403 here.

**C3 — negatives:**

| # | Probe | Expect |
|---|---|---|
| C3a | `scope=openid` | `invalid_scope` (not valid for this grant) |
| C3b | `scope=` a scope not registered for the client | `invalid_scope` |
| C3c | client registered with **no** machine scope, no scope param | `invalid_scope: requires a machine scope` (fail closed, no inert token) |
| C3d | public client (`token_endpoint_auth_method: none`) attempts this grant | `401 invalid_client` — cc requires a confidential client |
| C3e | wrong secret / Basic-auth client presented as form-auth | `401 invalid_client` |

**C3f — Basic auth variant:** register a second cc client with
`token_endpoint_auth_method: "client_secret_basic"` and mint with the secret
in the Basic header instead of the form. `client_id` must **still** be in the
form body (the lookup requires it; the header's id must not contradict it):

```sh
curl -s -X POST "$BASE/token" \
  -u machine-app-basic:machine-app-basic-secret \
  -d 'grant_type=client_credentials&client_id=machine-app-basic&scope=scim'
```

Both auth methods must work on every grant.

---

## 6. Device flow (RFC 8628)

No browser required for any step — the hosted `/device-login` page is just a
frontend over the same JSON APIs you can call with curl.

**D1 — start:**

```sh
curl -s -X POST "$BASE/device_authorization" \
  -d 'client_id=device-app&client_secret=device-app-secret&scope=openid%20profile%20offline_access'
```

`expect:` 200 JSON:

```json
{"device_code":"...","user_code":"XXXX-XXXX",
 "verification_uri":"http://localhost:8080/device-login",
 "verification_uri_complete":"http://localhost:8080/device-login?user_code=XXXX-XXXX",
 "expires_in":1800,"interval":5}
```

Save `device_code` and `user_code`. (Omitting `scope=` falls back to the
client's registered scopes.)

**D2 — preview (what the user is about to approve):**

```sh
curl -s "$BASE/device-login/info?user_code=<USER_CODE>"
```

`expect:` the client_id + human-readable scope list. Unknown/expired
user_code: 400.

**D3 — approve.** Two equivalent ways:

- *Browser:* open `verification_uri_complete`, sign in as `tester`, approve.
- *curl:* (needs a user session — §1.1/§3.2 step 2 style; the approving
  identity always comes from the session, never the request body)

```sh
curl -s -X POST "$BASE/device-login/approve" \
  -H "Authorization: Bearer $USER_JWT" -H 'Content-Type: application/json' \
  -d '{"user_code":"<USER_CODE>","action":"approve"}'
```

Unauthenticated approve: 401 JSON pointing back at `/login`. `action` accepts
`approve` or `deny`.

**D4 — poll** (at ≥ `interval`; use ~10 s by hand to stay under the rate
limit):

```sh
curl -s -X POST "$BASE/token" \
  -d 'grant_type=urn:ietf:params:oauth:grant-type:device_code&device_code=<DEVICE_CODE>&client_id=device-app&client_secret=device-app-secret'
```

- before D3 → `400 {"error":"authorization_pending"}`
- after approval → `200` token response (id_token carries the **approver's**
  `amr`/`acr`/`auth_time` — decode and check; RPs doing step-up depend on it)

**D5 — negatives:**

| # | Probe | Expect |
|---|---|---|
| D5a | poll again immediately (faster than `interval`) | `slow_down`, and the stored interval bumps by 5 s (RFC 8628 §3.5) |
| D5b | approve with `action: "deny"`, then poll | `access_denied` |
| D5c | poll with a **different** `client_id` (e.g. `web-app`) | `invalid_grant: device_code was issued to another client` — and no status leakage |
| D5d | redeem the same approved device_code twice | second: `invalid_grant` (one-shot exchange) |
| D5e | send `code=<device_code>` instead of `device_code=` | `invalid_request` (the auth-code param must not carry a device grant) |
| D5f | start a flow with a client **not** registered for the device grant (e.g. `web-app`) | `unauthorized_client` at `/device_authorization` |
| D5g | approve an unknown/garbage user_code | 400 "not found or expired" |

Expiry is 1800 s (`expired_token` after) — not practically testable by hand;
the conformance suite pins it.

---

## 7. Introspection and revocation (cross-cutting)

With any AT/RT from §3–§6 (client auth required, form or Basic):

```sh
curl -s -X POST "$BASE/introspect" \
  -d 'token=<TOKEN>&client_id=web-app&client_secret=web-app-secret'
# → {"active":true, ...claims}
curl -s -X POST "$BASE/revoke" \
  -d 'token=<TOKEN>&client_id=web-app&client_secret=web-app-secret'
# → 200, empty body (RFC 7009)
curl -s -X POST "$BASE/introspect" -d 'token=<TOKEN>&client_id=web-app&client_secret=web-app-secret'
# → {"active":false}
```

Checks worth doing by hand:

- introspect a **refresh** token and an **access** token — both report, and
  the distinction matters at `/userinfo` (R4).
- revoke an AT, then confirm the AT is dead at `/userinfo` **and** `/scim/v2`
  (for cc tokens — the stateless kind — this is the interesting case).
- revoke a **refresh** token, then confirm its family is dead at `/token`
  (R2-style refusal).
- introspect/revoke with **another client's** credentials: must not leak
  active/inactive for a foreign token (and must not revoke it).
- introspect with a **public client** (`token_endpoint_auth_method: none`):
  refused `401 invalid_client` — anonymous callers must not probe tokens.
- introspect with **no** client credentials at all: also `401` (RFC 7662
  §2.1 requires authentication).
- unknown/garbage token: `{"active":false}`, never an error body.

---

## 8. Optional surfaces

**RP-Initiated Logout (`/end_session`).** First register a post-logout URI:

```sh
curl -s -X POST "$BASE/api/v1/admin/oauth2client/meta" \
  -H "Authorization: Bearer $ADMIN_JWT" -H 'Content-Type: application/json' \
  -d '{"client_id":"web-app","post_logout_redirect_uris":["http://127.0.0.1:8000/logged-out"]}'
```

Then:

```sh
curl -si "$BASE/end_session?id_token_hint=<ID_TOKEN>&post_logout_redirect_uri=http%3A%2F%2F127.0.0.1%3A8000%2Flogged-out"
```

`expect:` 302 to the registered URI. Unregistered `post_logout_redirect_uri`:
refused. `id_token_hint` may be omitted in favor of `client_id=`.

**Dynamic Client Registration (`/register`).** Off by default. Turn it on:

```sh
curl -s "$BASE/api/v1/admin/oidc/config" -H "Authorization: Bearer $ADMIN_JWT"   # read both switches
curl -s -X POST "$BASE/api/v1/admin/oidc/config" -H "Authorization: Bearer $ADMIN_JWT" \
  -H 'Content-Type: application/json' \
  -d '{"dcr_enabled":true,"self_service_clients_enabled":<current value>}'
```

(the endpoint requires BOTH switches in the body — read-modify-write). Then
`POST /register` with a bearer token whose principal holds the `dcr` role
(the seeded `admin` has it). DCR only accepts `authorization_code`
(+`refresh_token`) registrations — `client_credentials`-only registrations are
refused. The response carries a `registration_access_token` for
`/register/{client_id}` management (read/update/delete).

---

## 9. Gotchas and troubleshooting

- **Everything ephemeral has a TTL**: auth codes 10 min, parked authorize/consent
  entries 30 min, device codes 30 min. A stale state/code gives
  `invalid_state` / `invalid_grant` — just restart the flow.
- **Consent is sticky**: once `tester` accepted `web-app` for a scope set, the
  next authorize skips consent (that's a persistent grant, not a bug). Use
  `prompt=consent` or another user to see the screen again.
- **Code replay is destructive on purpose** (N2): the minted tokens and the
  whole refresh family get revoked. Don't panic; re-run §3.2.
- **`429`** = the per-IP rate limit (§0). Wait 60 s. Polling loops are the
  usual suspect.
- **`401 invalid_client` everywhere**: check the client was created on the
  *same domain* you're hitting (clients are domain-scoped) and that the auth
  method matches what you registered (`client_secret_post` vs
  `client_secret_basic` vs `none`).
- **`debug = true`** in janux.toml makes 401/403 bodies carry the full reason
  (which token check failed, which role is missing) — very helpful while
  testing, never on a reachable host.
- **Admin JWT expiry**: if admin calls suddenly 401, redo §1.1.
- The automated counterpart of this whole document lives in
  `tests/compliant/` (`just compliant`) — including the OIDF suite drivers
  under `tests/compliant/oidf/` for external certification. When a manual
  probe here exposes a deviation, the conformance suite is where the
  regression test belongs.