# Janux roadmap — security review findings & feature directions

Recorded: 2026-12-28. Source: full-codebase review (five parallel deep audits —
OIDC provider, social/IdP federation, auth factors, passkeys/API-keys/JWT,
tenancy/RBAC — plus a cross-cutting pass over server, CORS, crypto, static
serving, config, ops/audit/cache, admin, and frontend token handling).

Method: static verification against code for every finding; the tenancy
findings (C-1, H-2) were additionally confirmed with a live two-tenant probe
in one shared database. Findings should still be re-verified before a fix
lands — IDs below are stable references for commits/issues.

Summary: **1 Critical, 7 High, 19 Medium, ~30 Low.** The core token flows
(exact-match redirects, one-shot codes, family poisoning, tenant-scoped key
material) held up well under scrutiny; the problems cluster in the
*management* surfaces (mint gates, RATs, SCIM writes) and the *cross-tenant
seams* of the shared database.

---

## 0. Shipped during this review cycle

| Item | What landed |
|---|---|
| Domain ownership verification | `admin/domain/create` now issues a DNS TXT challenge (`_janux-challenge.<domain> TXT janux-verify=<token>`) for any domain that is not a label-aligned subdomain of a VERIFIED tenant domain. Pending domains are never routed (`src/dns.rs`, `src/domain.rs`, `src/db.rs`, `src/admin.rs`, `src/router.rs`); `domain/challenge` + `domain/verify` endpoints; 10-pending cap per tenant; verify rides a dedicated 6/min per-IP limiter; admin console Domains tab shows state + record + Verify. Closes the domain-squatting / hostname-hijack vector. |
| Cross-tenant seed collision | `DomainDTO::save` hard-fails the boot when a seeded domain id is already registered to another tenant (`Domain.id` is a global PK; previously `on_conflict = "update"` silently overwrote the foreign tenant's CORS/cert config). |
| Cross-tenant user resolution (C-1 family) | One contained change set closing **C-1, H-1, H-2, H-3, M-15, M-17**: `user_by_external_id` is tenant-scoped (the old global resolver + global duplicate check also ended the cross-tenant identifier-squatting DoS); ownership assertions (`user_by_id_in_tenant`) in every lifecycle mutator (`user_activate/deactivate/delete_by_id`), the role grant/revoke pair, the provision funnel (`funnel_update_user`/`funnel_delete_user`), and `apikey::gate_target_user`; role membership resolves through tenant-scoped `UserRole`→`Role` queries instead of the tenant-blind relation join (H-2); SCIM `externalId` replace checks tenant-scoped uniqueness and 409s `uniqueness` (H-1); the SCIM `{id}` UUID path and `resolve()`'s UUID branch 404/not-found on foreign UUIDs (H-3); `UserDTO::save` asserts ownership before converging (M-15); `(tenant_id, external_id)` unique index (model `#[unique]` + post-push migration; legacy duplicates tolerated with a WARN, boot continues). Permanent regression suite: `src/tenancy_isolation.rs` (two tenants, one shared DB, same-named roles, colliding external_ids — 7 tests), two SCIM endpoint-level tests, and an upgrade-path migration test. Negative-controlled: reverting the resolver fails 4 suite tests. |
| Unified step-up framework | **H-4, H-5, M-12 + the M-13 near-term slice** as one primitive plus a declarative hoop. (1) `session_is_fresh` refuses `typ == api_key+jwt` — machine identities never satisfy the human-freshness gate (M-12: keys are stamped `auth_time = now` at mint and accepted as sessions for ordinary API calls, so a leaked key previously passed every sudo gate on credential surfaces for 15 min after mint — the attach-a-own-factor takeover chain). (2) New `verify::require_fresh_auth` hoop (403 + `X-Reauth-Required`, the G-132 shape, mounted after `audit` so gated refusals land in the trail) on the destructive/lateral admin routes: `user/delete`, `user/activate`, `user/add_role`, `user/remove_role`, `key/retire`, `key/delete`, and admin + self-service `api-key` mint/revoke — closing H-4 (a stale stolen session could mint a 1-year full-role key that survived logout and factor rotation; minting/retiring now requires a fresh ceremony). (3) `gate_target_user` is operation-shaped (H-5): reads stay `require_self_or_admin`; mint/revoke use `require_above_user` with an identity-checked self branch — an admin can no longer mint or retire a key carrying a ROOT user's roles, and the role-intersection hardening is subsumed (a key's roles ⊆ target's ⊆ below the minter's level). The admin console's global 403 interceptor already routes the signal to SignalPanel — no frontend change. Tests: primitive typ refusal, the hoop's four answers (fresh/stale/machine/no-session), and the H-5 gate shape. |
| `janux rekey` coverage + loud revocation | **H-6** (the crypto half of P1-7 that H-6 scopes). `rekey_data_dir` skipped `ApiKey.token` and the driver `settings` blobs (mail/SMS credentials) despite the doc claiming them — after a key rotation `revoke_api_key` blacklisted `SHA256(ciphertext)` while the real JWT verified until `exp` (up to a year) with the registry reporting `revoked: true`; user delete/deactivation left keys live under a deleted identity; `resolve_labelled_token` handed the mailer ciphertext. Landed: two new rekey passes (API keys; driver settings — `RekeyReport.api_keys`/`driver_settings` counters, legacy-plaintext upgrade, CLI doc + report print corrected), and `decrypt_secret_strict` — the loud-failure primitive for every revocation/serve/rotation path: ciphertext-shaped-but-undecryptable input is a hard Err (wrong key / tampered row), only non-ciphertext-shaped values fall back as legacy plaintext (a JWT/JSON secret never shapes as base64 ciphertext). M-8's versioned-ciphertext/AAD rework stays open. Tests: the rekey sweep extended (token + settings survive byte-for-byte under the new key, the old key fails), and a loud-revocation test (foreign-key row → Err with no store poisoning and no false `revoked: true`; a legacy plaintext row revokes as before and blacklists the REAL value). |
| Parked-`/authorize` binding + no silent resume codes | **H-7** (all four prescribed fixes). The magic link carried `client_id`/`state`/`redirect_uri` verbatim from `email/request`, and a login-stage parked entry (`park_user: None`) resumed under ANY session — so an attacker parked their own `/authorize`, embedded its `state` in a magic link requested for a victim, and the victim's fresh session resumed the attacker's flow (consent for an attacker-named client → code to the attacker's `redirect_uri`; a prior grant made the NEXT run silent — a persistent takeover pipeline). Landed: **(a)** `email/request` now validates a carried context against the live parked-entry cache (unknown/mismatched `client_id`/`state`, or a partial context → 400, no mail); **(b)** login-stage entries park a bind secret AND an `AUTH_BIND_COOKIE` (HttpOnly, `Path=/authorize`, Lax; `Secure` is scheme-aware — on under https, off under http so dev/harness clients can send it back), and `authorize_resume` requires the cookie to match (constant-time) before ANY session consumes the entry — the resume twin of the social link dance's bind cookie, and the hard stop: a victim's browser never carries the attacker's cookie; **(c)/(d)** `authorize_resume` no longer issues a code silently even when a covering grant exists — every resume re-parks at consent, severing the pipeline (the `/authorize`-with-session silent SSO path is untouched). Tests: 3 oidc resume tests (no-cookie refused / with-cookie→consent / existing-grant→still-consent — the bind check negative-controlled by disabling it), an `email/request` context-validation test (unknown / mismatched / partial → 400; valid clears), and the conformance code-flow suite updated (`test_consent_not_repeated_for_existing_grant` → `test_resume_requires_consent_even_with_existing_grant`, the pre-H-7 skip-consent-on-resume behavior this fix removes). Trade-off: cookie binding makes the magic-link authorize resume same-browser — a cross-device round-trip (initiate on desktop, click on phone) now restarts the flow; this matches OIDC's user-agent model and the roadmap's prescribed fix. |
| Abuse-economics clear wins | **M-9 / M-10 (partial — the self-contained wins; the deferred halves are noted below).** Landed: **(M-9a)** the per-recipient dispatch throttle is now a SLIDING window (a timestamp log over the past 60s) instead of a fixed bucket — the old fixed window let a sender burst `limit` at the end of one bucket and `limit` more at the start of the next (2× across every boundary); counting real removes it. **(M-9b)** ALTCHA challenges are now SINGLE-USE — `captcha::verify` is async and consumes the solved payload's digest on first success, so a replay of the same payload during the 600s TTL is refused (was: one solve verified on every request). **(M-10a)** the unauthenticated verify gates (`totp/verify`, `otp/verify`) answer a locked account with the SAME uniform 401 as a wrong-code/no-factor failure — the 429-vs-401 split was an MFA-presence oracle (probe a target with wrong codes; 429 ⇒ has TOTP); the gate still runs before the one-shot code is consumed. Tests: sliding-window budget (recent sends block, aged sends reset), single-use replay refusal, and the lockout tests updated to the uniform 401. **Deferred (decisions, not clean wins):** the per-day/global dispatch budget (toll-fraud ceiling) needs persistent counters; captcha-default-on changes deployment + harness behavior; cache-eviction hardening overlaps the budget infra. **M-10b (per-IP verify budget) is NOT a clean win and is deferred:** a budget counting RECORDED failures reintroduces an oracle (an IP throttles probing a TOTP account but not a no-TOTP one), and one counting all attempts duplicates the router's existing per-IP request limiter; the single-victim lockout DoS (5 failures lock an account) is inherent to per-account lockout and only fully mitigated by captcha-on-verify (a UX trade-off). |
| OIDC management hardening | **M-1, M-2, M-3** (the P1-8 slice that is judgment-free; the Low-row remainders — consistent `aud`, cache-hygiene headers, PKCE-for-all — stay open). **(M-1)** a rotated RAT stayed valid to its 10-year `exp` — a leaked credential survived client rotation, and `oauth2client_update` replaces `redirect_uris` wholesale, so the attacker redirects every future auth code to themselves. Every issuance now records its `jti` on the client row (`registration_token_jti` + ALTER migration; field-level writes elsewhere never clobber it) and `verify_registration_token` enforces the one-live-credential allow-list (superseded RATs die at the next rotation) PLUS a revocation-store check on every management call. Legacy rows (no recorded jti) keep signature-only verification until their first rotation enrolls them — no upgrade breakage; a failed jti recording reports the rotation failed and keeps the current credential valid (never hands out an untracked token). **(M-2)** `end_session`'s `id_token_hint` decoded with `validate_exp=false`, no revocation/typ/aud check — ANY tenant-signed JWT with `sub=victim` (expired refresh, revoked session, API key, logout token, RAT) worked forever, unauthenticated, driving back-channel logout fan-out (indefinite forced-logout DoS). A hint now must be shape-valid (ID-token `at_hash` present + no foreign-family marker claims), carry an enforced `exp` (bounded grace), pass the revocation store, and name via `aud` an ACTIVE client of the REQUEST domain (`oauth2client_get`'s §7 guard + domain equality); a revoked presented session no longer identifies the user for fan-out either (`revoke_token`'s Ok(false)-is-`.is_ok()` hole). **(M-3)** back-channel logout delivery uses `redirect(Policy::none())` — a registered (or compromised) `backchannel_logout_uri` can no longer 302 the logout token to an internal/plaintext host (blind SSRF; the https-only check was registration-time only). Tests: rotation invalidation + revoked-RAT refusal + legacy-row enrollment (3 M-1 tests), the hint gate across every token family janux mints + expired + revoked + custom-claim future-proofing (1 M-2 gate test), end_session fan-out gating (valid→task queued / expired / sibling-domain→none) and revoked-session no-fan-out (2 M-2 integration tests). |
| Cross-cutting mediums | **M-4, M-5, M-6, M-7, M-11, M-14, M-16** (M-5/M-16 landed with the abuse-economics batch; M-4/M-6/M-7/M-11/M-14 with the OIDC-management batch). **(M-4)** OAuth2-only providers persisted UNVERIFIED upstream emails as `email_verified=true` claims (userinfo/ID tokens/outbound SCIM → downstream email-claim impersonation): the `email_uri` picker fell back to the first unverified address (`.or(first)`) and the bare-`email`-field branch had no verification check at all. Both branches now mirror the OIDC gate — verified-ONLY: the picker returns primary+verified, else first verified, else NOTHING; the bare field requires the new operator-declared `email_verified` dotted path reading boolean `true` (Google's `verified_email` shape), else the email is dropped — the `(provider, subject)` binding, the actual credential, is unaffected — and config validation WARNs on `email` without `email_verified`. Tests: the fallback assertion flipped to verified-only (+ first-verified case), and a bare-field matrix (true / false / non-boolean / undeclared / missing flag / missing address). **(M-5)** the link-flow landing's `same_origin_path` now rejects backslashes — WHATWG URL parsing resolves `/\evil.com` and `/\/evil.com` to the FOREIGN origin `//evil.com`, so the `/`+`//`+`://` checks alone still open-redirected the just-authenticated user off site carrying post-authentication trust. **(M-6)** OTP `verify` gated/compared the RAW mobile string while `request` canonicalized: a user typing `+86 138-0000-0000` got a ceremony whose `sub` is the canonical `+8613800000000`, but the SPA replays the raw string → sub mismatch → verify could NEVER succeed, every attempt consumed the one-shot code (`get_one_shot` runs before the check), and lockout accounting split per spelling. `verify` now canonicalizes at the top with the SAME `+`→E.164 / bare→lenient logic as `request` and uses the canonical form for the gate key, the sub check, the `data.mobile` compare and the row lookup; an uncanonicalizable mobile gets the uniform 401 WITHOUT consuming a code or recording a lockout entry. Tests: a formatted variant completes the ceremony (negative control: pre-fix a permanent 401), and a garbage mobile is a uniform 401 that leaves the one-shot code alive for the legitimate user. **(M-7 — premise re-verified, defense-in-depth landed)** the audit's check-then-act race (two concurrent verifies of one code both pass the in-memory `code_is_fresh` and both mint sessions) is UNREACHABLE through the server's actual shape: every TOTP ceremony handler runs under the PER-TENANT dashmap write guard (`Storage::tenant_by_domain` hands out a `RefMut` held for the whole request — `ops::record_guard_wait` exists precisely because this contention is real), so a second concurrent verify cannot load the row until the first handler completes and drops the guard; the loser always re-reads the committed `last_used` and fails the freshness check. Demonstrated empirically while fixing: the first concurrent-test attempt deadlocked at guard acquisition (the loser's SYNCHRONOUS `get_mut` parked the only runtime thread while the winner awaited DB I/O) — the serialization is structural. Landed: the mark's UPDATE now carries the finding's conditional predicate (`WHERE last_used < step_start()`) — a stale step can never roll the recorded consumed step BACKWARD — as defense-in-depth should the guard architecture ever be refactored into true concurrency (at which point the one-shot winner semantics need a real claim primitive; the typed update reports no affected-row count). A per-(user, domain) claim lock was built and then REMOVED as redundant under the guard. Tests: `concurrent_signin_of_one_code_mints_exactly_one_session` — multi-thread runtime with SPAWNED racers (`join!` alone polls both branches on one thread and deadlocks on the guard; the test pins the invariant so a refactor that removes the serialization fails loudly) — plus `totp_mark_used_never_regresses_the_consumed_step` for the predicate backstop. **(M-11)** the six ceremony verify cookie sites (email/OTP/TOTP×2/passkey helper/social redeem) accepted a CLIENT-CHOSEN session-cookie NAME from the request body: Set-Cookie is not blocked by SameSite, so an attacker-chosen name plants cookies in the victim's jar (login CSRF — the victim operates inside the attacker's account), clobbers sibling-app cookies under a shared scope, and — the per-ceremony cookies carrying NO `Domain` attribute while `refresh`/`logout` set the scoped canonical one — host-only vs scoped `janux.session` entries coexist with first-match-wins → post-refresh 401s. All six sites now IGNORE the supplied name and set the canonical `SESSION_COOKIE` via `verify::set_session_cookie` with the operator-declared scope — the same cookie `refresh`/`logout` manipulate. The `cookie` request field stays as a presence-only signal (a cookie is set only when one was requested), so API/schema/frontend need no change — the SPA already passes the canonical name (G-139). Tests: otp verify with an adversarial name → canonical `janux.session` set (HttpOnly, SameSite=Strict) and the custom name never. **(M-14)** `/api/v1/auth/verify` was the ONLY auth route without a per-IP limiter — every proxied request hits it (the hottest endpoint in a deployment) and each unknown token paid the revocation-store read-through (cache miss → TWO DB point queries) plus full RSA verify: an anonymous flood = CPU burn + DB amplification at line rate. Landed: (a) a generous per-IP limiter (6000/min on the existing FixedGuard/MokaStore tier — with `trust_forwarded_headers` it keys per END-USER IP, beyond legitimate reach; an untrusted single-proxy deployment reads it as a global cap, still orders of magnitude below line-rate); (b) `validate_token` short-circuits STRUCTURALLY MALFORMED tokens (bad base64/JSON, missing `kid`) BEFORE the revocation read-through — garbage never reaches the store or a key lookup; structurally valid tokens continue through the identical checks in the identical order. Test note: outcomes are unchanged for every existing path (malformed already → Invalid, revoked still → Revoked before decode), so the endpoint suites pin the behavior; the amplification fix is an ordering guard and the quota is not unit-testable without a test-only knob. **(M-16)** `policy_delete`'s candidate query is tenant-scoped like `role_delete`/`policy_seed` — a row with a foreign `tenant_id` but the caller's domain (seed misassignment, migration artifact, future bug) is no longer deletable by the domain's owner. Tests: backslash redirect cases (legitimate paths pass; absolute/protocol-relative/backslash variants refused); M-16 is a structural one-line scoping fix. |
| Low-tier hygiene batch (III) | P2-15 continued. **(email autoescape)** the template registers as `email.html` — Tera's autoescape keys off the template name, so EVERY interpolation (recipient address, brand tokens, links) is now HTML-escaped; the old bare `email` name rendered RAW (a hostile/typo'd address could inject markup into the email). Every interpolation in the shipped template sits in a text/attribute context, where escaping is the correct encoding. Test: an address carrying `<b>&"` is escaped, never injected. The finding's second half — "no email syntax validation at the boundary" — is deliberately scoped OUT: unauthenticated request paths are already gated by the user lookup (a garbage address sends no mail) and the mailer is the final authority; a hand-rolled syntax validator would add false confidence. **(magic-link history strip)** the login SPA strips the consumed one-shot `token` param via `history.replaceState` once verify settles — in BOTH the magic-link-login and the email-add branches, mirroring the social-code path's strip; other params (the OIDC resume context) stay. tsc clean. **(OAuth2-only scheme restriction)** `validate_oauth2_config` now requires HTTPS for `auth_uri`/`token_uri`/`user_uri`/`email_uri` — they carry the client secret and bearer tokens, and cleartext http leaked them — with a loopback-http exception (local dev + the mock harnesses; the same posture as `validate_client_uri`'s RFC 8252 exception), and non-http schemes are refused at CONFIG time instead of passing until request time. Tests: cleartext/ftp refused, loopback accepted, `email_uri` held to the same rule. |
| Low-tier hygiene batch (I) | First slice of **P2-15**, each verified against the code. **(redirect_to)** the social link-flow's 303 helper no longer `.unwrap()`s the `Location` header: a value `HeaderValue::from_str` rejects — the live vector is a CONTROL character in the link-flow `redirect_uri` (CRLF = response-splitting attempt; obs-text like `é` is actually ACCEPTED by the http crate, so the audit's "non-ASCII" label was off — the fix covers every rejected value) — now fails closed with a 400 like the OIDC equivalent instead of panicking the request task. Test: CRLF-laden location → 400; plain → 303. **(constant-time code compares)** every one-shot code comparison now runs through `oidc::constant_time_eq` (otp verify / add_verify / attach_verify, totp `code_is_fresh`) — `String ==` leaked by timing. **(request-side audit hoops)** `email/request`, `otp/request`, `totp/onboard` ride the `audit` hoop like their verify counterparts — a dispatch-only trail was half a story. **(CORS `"tenant"` expansion)** `load_domain_cors` normalizes the sentinel to FULL origins (`https://host` + `http://host` per tenant domain — the deployment scheme is not knowable at expansion time, and the tenant's own hosts are the trust boundary, not the scheme), so the feature can match an `Origin` header instead of failing closed; custom entries keep exact-string matching. Test: expansion yields matchable origins, never bare hostnames. **(dead code)** `admin::set_cors` + `SetCors` removed (never routed; never in the OpenAPI spec either); `Storage::domain_cors` kept as the CORS feature's write path (fixture posture, documented). REMAINING in P2-15: the protocol-endpoint CORS decision. |
| Low-tier hygiene batch (II) | P2-15 continued. **(debug opt-in)** `load_from` no longer derives `debug` from `RUN_ENV` — the old "development" default meant a deployment that forgot `RUN_ENV=production` served full 401/403 reasons; rich diagnostics now require an explicit `debug = true` / `JANUX__debug` (local dev opts in). Test: default → `Some(false)`, explicit → `Some(true)`. **(example-key hard-fail)** the well-known example encryption key is a boot FATAL under `RUN_ENV=production` — G-150's loud WARN remains for dev; a production deployment can no longer silently run with effectively-plaintext secrets at rest. **(RSA-3072)** `key_create` generates RSA-3072 for NEW keys (2048 is below the current recommendation for long-lived IdP signing keys); existing rows keep their size until rotation (verification is per-kid, so a mixed-size set verifies unchanged). `rcgen`'s `aws_lc_rs` feature is now declared EXPLICITLY in Cargo.toml — ring cannot generate RSA, and the build had been riding salvo-acme's feature unification. Note: the internal suite runs ~70s longer from 3072 keygen. |
| Fail-closed secret read path | **M-8.** `decrypt_secret_or_legacy` (fail-open on ANY decrypt failure — wrong-key ciphertext, tampered rows and legacy plaintext all indistinguishable) is RETIRED; every read runs through the classified `decrypt_stored`/`decrypt_secret_strict`: new writes carry a `v1:` version marker (`:` is outside the base64 alphabet, so marked values can never collide with a legacy form — "legacy" is now a format fact), marked/v0 ciphertext that fails to decrypt is a HARD error (never the stored value as fallback — the H-6 revocation-poisoning and PEM-planting shapes), and the one surviving fallback — non-ciphertext-shaped legacy plaintext — fires `janux_secret_legacy_fallback_total` + a WARN on EVERY occurrence. The shape floor is the true minimal ciphertext size (nonce 12 + GCM tag 16 = 28 bytes), so the whole legacy plaintext corpus stays on the fallback (JWTs carry `.`, JSON `{`, TOTP base32 ≤ 32 chars = ≤ 24 decoded bytes) while every real ciphertext hard-fails; the residual (a ≥ 38-char base64-shaped PLAINTEXT is indistinguishable from v0 ciphertext) is refused loudly and dies with the v0 rows at rekey. Every `or_legacy` call site migrated to the strict primitive (signing-key `private_pem`, TOTP reads, driver config reconstruction + admin get/set, `dump --secrets`, seed tests); driver reads that can no longer decrypt are loud 500s, never ciphertext-as-config. `janux rekey` classifies BEFORE re-encrypting: an undecryptable row is SKIPPED and counted (`RekeyReport.skipped_undecryptable`, CLI WARNING) instead of double-encrypted as "plaintext"; TOTP `ensure_secret_encrypted` upgrades only genuine plaintext rows. Tests: 7 crypto unit tests (marked roundtrip, foreign-key marked/v0 hard-error negative controls, v0 backward compat, plaintext fallback + metric, 28-byte-floor refusal), a rekey skip regression (a third-key row is never double-encrypted — the new key cannot decrypt it afterwards), and the loud-revocation / legacy-signing-key / legacy-TOTP suites green unchanged. Remaining (P1-7 endgame): retire the plaintext fallback once rekey has marked every row, then AAD binding (tenant, row). |

---

## 1. Critical

### C-1 · Cross-tenant user resolution → full tenant takeover **(FIXED — §0)**

`src/user.rs:399-406` (`user_by_external_id` — no `tenant_id` filter, last
inserted row wins), consumers `src/user.rs:682-691` (`resolve_admin`),
`src/user.rs:745-784` (role grant/revoke), `src/user.rs:451-482`
(activate/deactivate/delete), `src/provision.rs:315-371` (SCIM funnels).

`user_by_external_id` resolves across ALL tenants, and every lifecycle
mutation that follows never checks `target.tenant_id == caller's tenant`. The
level gate compares caller vs. ROLE level only — it has no concept of the
target's tenant.

Attack (probe-verified): tenant A's admin calls `admin/user/add_role` with a
tenant-B user's `external_id` (their own dual-hatted account needs zero
guessing; employee IDs are the canonical SCIM join key) → the level gate
passes → `UserRole(tenantA, victimB, "scim")` is inserted → via H-2's
tenant-blind role join the victim's next JWT on tenant B carries `scim` →
`protect_scim` passes on B → SCIM `apply_attrs` attaches `attacker@evil.com`
to B's admin account (no level gate on email attach) → magic-link login **as
B's admin**. Same primitive without the SCIM leg: cross-tenant
delete/deactivate/role-strip/credential-list/API-key mint.

Fix:
1. `user_by_external_id`: add `.and(User::fields().tenant_id().eq(&self.name))`.
2. Defense in depth: assert `target.tenant_id == self.name` in
   `user_add_role_by_id`, `user_del_role_by_id`, `user_activate/deactivate/
   delete_by_id`, `funnel_update_user`, `funnel_delete_user`,
   `apikey::gate_target_user`.
3. DB-level guard: unique index on `(tenant_id, external_id)` (see H-1 — the
   creation path's global duplicate check is itself a cross-tenant DoS on the
   identifier space).

---

## 2. High

### H-1 · SCIM `externalId` replace bypasses uniqueness entirely **(FIXED — §0)**

`src/scim.rs:471-483`. `user_create_external` refuses duplicates, but the
SCIM replace path writes `external_id` through `funnel_update_user` with NO
check — despite the schema advertising `"uniqueness": "server"`. A `scim`
actor can squat any identifier (`root`, `admin`, an employee ID) onto their
account, making C-1 deterministic and reproducible, and breaking C-2's seed
idempotency. Fix: resolve the candidate tenant-scoped before writing; SCIM
409 `uniqueness` on conflict; add the `(tenant_id, external_id)` index.

### H-2 · `user_roles()` relation join is tenant-blind **(FIXED — §0)**

`src/user.rs:581-588`. `UserRole.role` is `belongs_to(key = role_id,
references = id)` while `Role`'s PK is `(tenant_id, id)` — the generated join
matches `roles.id = user_roles.role_id` WITHOUT `tenant_id`. Role ids are
names and every tenant seeds the same builtin names, so the join is ambiguous
by construction. Probe-verified: tenant A's `user_effective_level` inflated
to 90 by tenant B's same-named custom role. Consequences: (a) every lifecycle
decision (`require_above_user`) reads contaminated levels; (b) it is the
propagation mechanism for C-1 — an injected `UserRole` puts the foreign role
NAME into the victim's JWT, and code-tier guards check pure string membership
(`verify.rs:237`). Fix: stop resolving roles through the relation chain —
query `UserRole` by `(tenant_id, user_id)`, then `Role` by
`(tenant_id, role_id)`; audit every `.userroles().role()` traversal.

### H-3 · SCIM `{id}` UUID path is a cross-tenant IDOR **(FIXED — §0)**

`src/scim.rs:217-225` (`resolve_path_user` → `user_by_id` = global PK),
`src/user.rs:661-670` (`resolve()` UUID branch). `GET/PUT/PATCH/DELETE
/scim/v2/Users/{id}` act on ANY tenant's user when the UUID is known: read
profile, deactivate, squat `externalId`, attach emails (→ magic-link session
as the victim on the ATTACKER's tenant). Gated only by UUID secrecy
(UUIDv7s unguessable, nothing enumerates foreign UUIDs) — becomes Critical the
moment any foreign-UUID leak exists. Fix: assert `user.tenant_id ==
tenant.name` after `user_by_id` (foreign → 404, matching the
`oauth2client_get` §7-guard discipline at `idp.rs:1082-1093`).

### H-4 · API-key minting has no step-up (sudo) gate **(FIXED — §0)**

`src/apikey.rs:840-968` (`mint`), `src/apikey.rs:1283-1405` (`admin_mint`).
Every other credential-mutating surface gates on `verify::session_is_fresh`
(15-min sudo window); `apikey.rs` contains no call to it at all. A stolen
session JWT — even one refreshed for months (chain valid up to 30 days per
`INTERNAL_SESSION_MAX_AGE_SEC`) — mints a **1-year bearer key with the
session's full role set**. The key survives logout (logout revokes the session
JWT, not the key), survives factor rotation, and if the session held `admin`
it passes `protect_admin` on every built-in admin route. Fix: gate
`mint`/`admin_mint` on `session_is_fresh` (403 + `X-Reauth-Required`), as
passkey register/remove do; consider requiring a second factor for
long-lifetime or elevated-role keys.

### H-5 · `admin_mint` gate lets an admin mint a key with a ROOT user's roles **(FIXED — §0)**

`src/apikey.rs:1168` (`gate_target_user` → `require_self_or_admin`,
`role.rs:234-250` — a READ-oriented gate: any admin-level caller, any
target). `admin_mint` then builds the key from the TARGET's roles
(`apikey.rs:1319-1341`; omitted request → full set). A key carrying `root`
passes `protect_root` (tenant lifecycle). Compare the symmetric operations —
passkey removal (`passkey.rs:905`), user activate/deactivate/delete
(`user.rs:456,468,482`), OTP mobile attach — which all use the strict
`require_above_user` gate. An admin CANNOT strip a root account's factors but
CAN mint a root-role key for it. Fix: `gate_target_user` uses
`require_above_user` for minting at minimum (keep `require_self_or_admin` for
`admin_list`); intersect minted roles with the CALLER's levels if keys may
carry roles above the minter.

### H-6 · `janux rekey` skips API-key tokens and driver settings **(FIXED — §0)**

`src/db.rs:1705-1769` (`rekey_data_dir` re-encrypts signing privates, social
provider secrets, TOTP secrets — despite the doc comment claiming mail/SMS
credentials). `ApiKey.token` (`apikey.rs:198`) and driver `settings`
(`driver.rs:337,395`) are never visited. Every consumer goes through
`decrypt_secret_or_legacy`, which returns the STORED value on decrypt failure
— post-rekey that is the old-key CIPHERTEXT. So after an operator rotates the
key following a suspected leak: `revoke_api_key` blacklists
`SHA256(ciphertext)` while the real JWT verifies until `exp` (up to 1 year)
with the registry showing `revoked: true`; user delete/deactivation leaves
keys live under the deleted identity; `resolve_labelled_token` hands the
mailer ciphertext (silent mail degradation). Fix: add an `ApiKey` pass (and
driver settings pass) to `rekey_data_dir`; make revocation paths fail LOUDLY
on decrypt errors instead of poisoning a fallback string.

### H-7 · Magic link embeds unvalidated `client_id`/`state` → resume-by-any-session ATO chain **(FIXED — §0)**

`src/email.rs:851-856` (copied verbatim into the emailed link),
`src/oidc.rs:215-220` (`pending_user_matches`: login-stage entries carry
`park_user: None` → ANY session may resume), `src/oidc.rs:1535-1548` (silent
code issue on existing grant), `src/oidc.rs:265-274` (grant created on EVERY
code issue).

Attack: attacker parks their own `/authorize` (controlled client +
redirect_uri), reads the `state`, then calls `email/request` for the VICTIM's
address with that `client_id`/`state` embedded → victim clicks a legitimate
janux magic link → SPA auto-verifies → `routeAfterAuth` resumes the
attacker's parked authorize with the victim's fresh session → consent screen
for an attacker-chosen client name → code delivered to the attacker's
redirect_uri (they hold the PKCE verifier) = **full ATO**. Because every code
issue writes a persisted grant, the NEXT attack with the same client issues
**silently — no consent**: one social-engineered approval turns this into a
persistent takeover pipeline. Conditionality: ATO-grade impact needs the
attacker to control a client's redirect_uri (self-service/DCR clients, or an
`http://localhost`/open-redirect registration); without it the mechanism is
lower-impact login CSRF. Fix: (a) validate `client_id`/`state` at
`email/request` time against the parked-entry cache; (b) bind login-stage
parked entries to the initiating browser (cookie), mirroring the link flow's
`LINK_BIND_COOKIE`; (c) require fresh user confirmation on resume rather than
silently completing a flow the resuming session never initiated; (d) don't let
silent-resume issue codes for grants created by a resumed (non-consent) flow.

---

## 3. Medium

### OIDC management surface

| ID | Finding | Location | Fix |
|---|---|---|---|
| M-1 (FIXED — §0) | Rotated `registration_access_token`s never invalidated: `verify_registration_token` checks iss/sub/aud/typ only — no jti allow-list, no revocation check. A leaked RAT stays valid for its **10-year** exp after rotation, and `oauth2client_update` replaces `redirect_uris` wholesale → authorization-code theft for every future user of that client. | `oidc_ext.rs:743-759`, `:317-336`, `:286` | Persist accepted jtis per client (or write the old RAT into `InvalidJwt` on rotation); check `InvalidJwt::is_valid` in `verify_registration_token`; short RAT lifetime with renewal. |
| M-2 (FIXED — §0) | `end_session` `id_token_hint` decoded with `validate_exp=false`, no revocation check, no typ/claims-shape check — ANY genuine tenant-signed JWT with `sub=victim` (ID/access/refresh/session/API-key/machine token) works, forever, unauthenticated. `sub` drives back-channel logout fan-out to every RP the user has a grant with → indefinite forced-logout DoS. | `oidc_ext.rs:1121-1140`, `:1176-1183`, `:1244-1247` | Require an ID token shape, enforce `exp` (bounded grace), check the revocation store, require `aud` to name a real client of the request domain. |
| M-3 (FIXED — §0) | Back-channel logout delivery uses reqwest's default redirect policy (Limited(10)) with no scheme pinning — a registered `backchannel_logout_uri` can 302 to `http://169.254.169.254/…` or any internal plaintext endpoint and janux POSTs the logout token there (https-only check is registration-time only). Blind SSRF, reachable by any DCR-role holder. | `oidc_ext.rs:1038-1050` | `.redirect(reqwest::Policy::none())`; optionally block private/loopback targets. |

### Social federation

| ID | Finding | Location | Fix |
|---|---|---|---|
| M-4 (FIXED — §0) | OAuth2-only providers trust UNVERIFIED upstream emails and persist them as `verified=true`: the `email_uri` branch falls back to the first unverified address (`.or(first)`), and the bare `email`-field branch has no verification check at all. The OIDC path gates correctly (`email_verified == Some(true)`). Result: attacker-controlled addresses leave janux as `email_verified: true` claims (userinfo/ID tokens/outbound SCIM) → downstream email-claim impersonation. Not direct janux ATO — linking is `(provider, subject)`-keyed and the email funnel refuses foreign ownership. | `social.rs:1307-1324`, `:1376-1396`, consumed `:937-943` | Mirror the OIDC gate: only accept `verified == true` entries (drop `.or(first)`); require an operator-declared verification field for the bare-email path, or attach as unverified. |
| M-5 (FIXED — §0) | Open redirect in the link-flow landing: `same_origin_path` passes `/\evil.com` and `/\/evil.com` (WHATWG URL parsing resolves them to a foreign origin) — after the IdP round-trip the callback 303s the victim to `evil.com` carrying post-authentication trust. | `social.rs:1473-1476`, `:1482-1496`, `:1500-1506` | Reject any `\` in the target (or require second char after `/` ∉ `{/, \}`); better: resolve against the request origin with a URL parser and compare origins — the logic the frontend already applies. |

### Factors / brute force

| ID | Finding | Location | Fix |
|---|---|---|---|
| M-6 (FIXED — §0) | OTP verify gates/compares the RAW mobile string while `request` canonicalizes: a user typing `+86 138-0000-0000` gets a ceremony whose `sub` is canonical, but the SPA replays the raw string → sub mismatch → verify can NEVER succeed, the one-shot code is consumed on every attempt (`get_one_shot` runs before the check), and lockout accounting splits per spelling. | `otp.rs:642` vs `:492`, `:663-675` | Canonicalize `verify_reqest.mobile` at the top of `verify` with the same `canonical_mobile`/E.164 logic; use it for the gate key, the sub check, and the `data.mobile` compare. |
| M-7 (FIXED — §0) | TOTP one-shot enforcement is non-atomic check-then-act: row loaded, `code_is_fresh` checked in memory, `last_used` written back with an unconditional UPDATE. Two concurrent verifies with the same valid code both pass → both mint sessions. A real-time phishing proxy relaying a victim's TOTP keeps a session per response. | `totp.rs:98-100`, `:994`, `:1002-1008`, `:388-406` | Conditional update (`WHERE last_used < step_start()`), `rows_affected == 0` → reject; or serialize per-(user,name,domain). |
| M-8 (FIXED — §0) | `decrypt_secret_or_legacy` fails OPEN on any decryption failure (flagged by three independent audits): indistinguishable from legacy plaintext, attacker-planted plaintext, and wrong-key ciphertext. DB-write-only attacker (no key) can REPLACE a `Key.private` ciphertext with their own PEM → server signs with the attacker key and JWKS publishes it → forge any token; same for TOTP (plant a known secret → compute codes). After key loss/rotation WITHOUT rekey, every TOTP row's ciphertext IS the live secret with read-only DB access. | `crypto.rs:104-106`, `totp.rs:79`, `key.rs:62-65`, `driver.rs:135,188,467` | Versioned/marked ciphertext so "legacy" is a format fact, not a decrypt-failure guess; hard-error on decrypt failure when a key is configured; log+metric whenever the fallback fires. |
| M-9 (PARTIAL — §0) | No global/per-day dispatch budget for SMS/email; captcha default-OFF (`captcha_enabled` defaults false) and ALTCHA solutions are stateless/replayable — one solve verifies on every request for 600s from any IP. Per-recipient throttle is a fixed 60s window (2× boundary bursts); throttle/code caches (10k entries) are evictable by flooding unique keys. Botnet-driven SMS pumping (toll fraud) and mail flooding have no ceiling. | `otp.rs:472-475`, `email.rs:815-818`, `captcha.rs:58-60,80-85,109-131`, `utils.rs:1290-1310`, `cache.rs:21` | Global + per-tenant + per-destination-day budgets; captcha default-on (or loudly recommended); persist consumed challenge hashes (single-use) and/or bind to issuing IP/session; sliding-window throttle. |
| M-10 (PARTIAL — §0) | `totp/verify` is an unauthenticated MFA-status oracle AND a persistent lockout DoS: users WITH active TOTP return 429 after 5 recorded failures; users without (or nonexistent) always 401 with nothing recorded → enumerate "does this account have MFA"; cycle the 5-failure windows to lock any TOTP user indefinitely (backoff caps at 24h but re-arms forever). No captcha on the verify path. | `totp.rs:981-988`, `:931-938`, `:1064-1066`, `utils.rs:1334-1402` | Gate behind captcha or a composite per-IP+per-account budget; uniform response for locked-vs-not; IP-scoped soft-throttling before hard account lockout. |

### Sessions / cookies / auth architecture

| ID | Finding | Location | Fix |
|---|---|---|---|
| M-11 (FIXED — §0) | Ceremony verify endpoints let the CLIENT choose the session cookie NAME (body `cookie` field; the value is always server-minted). Set-Cookie is not blocked by SameSite → cookie planting (login CSRF: victim operates inside the attacker's account); any other cookie on the janux domain can be clobbered (sibling-app sessions under a shared scope); and these per-ceremony cookies carry NO `Domain` attribute while `refresh`/`logout` set the scoped canonical one → host-only vs scoped `janux.session` coexist, first-match wins → post-refresh 401s. | `passkey.rs:433-441`, `email.rs:1008-1016`, `otp.rs:712-718`, `totp.rs:901-907,1041-1047`, `social.rs:2134-2140` | Ignore the client-supplied name; always set the canonical `SESSION_COOKIE` via `verify::set_session_cookie` (keeps `cookie_scope` consistent). |
| M-12 (FIXED — §0) | API keys are accepted as sessions (`validate_session_diag` sets no `reject_typ`), and mint stamps `auth_time = now` — `session_is_fresh` only compares `auth_time`, never `typ`. For 15 minutes after mint, a leaked key passes the sudo gate on `passkey/request` (register branch), `email/add`, `otp/add`, `totp/enroll`, `social/link` → attacker attaches THEIR OWN passkey/email to the victim account; persists after key revocation. | `utils.rs:1149-1176`, `verify.rs:470-481`, `db.rs:421-430` | Reject `typ == api_key+jwt` on credential-mutating surfaces — a machine identity must never satisfy a human-freshness gate. |
| M-13 (NEAR-TERM FIXED — §0; engine-`mfa` integration open) | No MFA/step-up on ANY built-in admin route (architectural). The policy engine's `mfa = true` step-up applies only to tenant-defined resources via forward-auth; `protect_*` is role membership only. A stolen admin session (valid up to 30 days via the refresh chain) deletes users, grants roles, rewrites policies, rotates signing keys, mints API keys — immediately. Amplifies H-4/H-5. | `verify.rs:168-252`, `policy.rs:378-390`, `router.rs:398-894` | Extend the sudo gate to destructive/lateral-movement admin ops (user delete/deactivate, role grant, key retire, API-key mint); longer term let engine `mfa` rows cover built-in routes or add a per-route "require fresh auth" hoop. |
| M-14 (FIXED — §0) | `/api/v1/auth/verify` (forward-auth) is the only auth route with NO rate limiter: every request runs the revocation read-through (cache miss → 2 DB point queries per unknown token) and, for well-formed tokens, a full RSA verify. Anonymous flood = CPU burn + DB amplification at line rate — and behind a real proxy this is the hottest endpoint in the deployment. | `router.rs:161-168`, `utils.rs:798-806`, `jwt.rs:483-510` | Generous per-IP limiter; short-circuit malformed tokens (missing kid / bad base64) before the revocation read-through. |

### Tenancy

| ID | Finding | Location | Fix |
|---|---|---|---|
| M-15 (FIXED — §0) | Boot seeding can converge config roles + a VERIFIED email onto ANOTHER tenant's user: seed idempotency keys on C-1's unscoped resolver; with a collision (trivially created via H-1) and `on_conflict = "update"`, `UserDTO::save` converges the foreign user as `Caller::Bootstrap` — the unrestricted trust anchor. The victim then carries the seed tenant's role names (e.g. `admin`) via H-2's join, and the seed email becomes a magic-link credential resolving to them on the seed tenant's domain. Default `warning` mode only logs (a minor cross-tenant oracle in boot logs). | `user.rs:59-163`, `seed.rs:283,359` | Subsumed by C-1's scoped resolver + an ownership assertion in `UserDTO::save` before converging. |
| M-16 (FIXED — §0) | `policy_delete` candidate query lacks `tenant_id` — `role_delete` (`role.rs:346-351`) and `policy_seed` (`policy.rs:566-573`) both scope; this one doesn't. Any row with a foreign `tenant_id` + the caller's domain (seed misassignment, migration artifact, future bug) is deletable by the domain's owner. | `policy.rs:649-657` | Add `.and(Policy::fields().tenant_id().eq(&self.name))` to both candidate queries. |
| M-17 (FIXED — §0) | Admin `email/attach` & `otp/attach` inject credentials into foreign-tenant users through the C-1 resolver family: tenant A's admin attaches `attacker@evil.com` to a tenant-B user (→ magic-link session as victimB ON TENANT A, with victimB's H-2-contaminated roles), or attaches a mobile (possession-proven → OTP login as victimB on A). | `email.rs:1287,1302`, `otp.rs:1513+` | Subsumed by C-1's ownership assertions. |

---

## 4. Low (condensed)

| Area | Finding | Location |
|---|---|---|
| OIDC | PKCE not enforced for confidential clients (OAuth 2.1 / RFC 9700 §2.1.2 require it for all auth-code clients) | `oidc.rs:1152-1161` |
| OIDC | Token/userinfo SUCCESS responses lack `Cache-Control: no-store` / `Pragma` (error paths set it; RFC 6749 §5.1 says all token responses) | `oidc.rs:2876,3204,562,2254,3470` |
| OIDC | Admin/seed client creation skips `validate_client_uri` (protocol-relative/http URIs accepted; DCR + self-service validate) | `idp.rs:1499-1514` |
| OIDC | `client.domain_id == domain` guard missing on `/device_authorization`, `/revoke`, `/introspect` (mitigated: iss + client_id binding) | `oidc.rs:4083,3585,3809` |
| OIDC | `/device-login/info` is a process-global cross-tenant user_code oracle (leaks client_id + scopes for any valid code; bounded by ~34.6-bit entropy + 12/min limiter) | `oidc.rs:4205-4258` |
| OIDC | Auth code consumed (one-shot) BEFORE the client-binding check → stolen/guessed code with wrong client_id destroys it (DoS amplifier on code theft) | `oidc.rs:2576-2627` |
| OIDC | Parked flows issue codes to the `/authorize`-time `callback_uri` without re-validating against the client's CURRENT registered URIs at resume/consent/exchange | `oidc.rs:1479,1751,2549-2574` |
| OIDC | Device grant `aud` (`aud_from_client` = tenant domain) differs from auth-code/refresh `aud` (= client_id) — RPs validating `aud` see different values per grant | `oidc.rs:623` vs `:2757` |
| Social | Login callback not bound to the browser that STARTED the dance (bind cookie is minted by the callback itself; the LINK flow does this correctly) → login CSRF: victim operates inside the attacker's account | `social.rs:1582-1605`, `:2053-2059` |
| Social | `redirect_to` `.unwrap()` panics the request task on non-ASCII `Location` from the link-flow `redirect_uri` (oidc's equivalent fails closed with 400) — **FIXED (§0 hygiene batch)**: fails closed on anything `HeaderValue` rejects (the live vector was control chars/CRLF; obs-text is accepted, so the label was off) | `social.rs:1500-1506` |
| Social | OAuth2-only `user_uri`/`email_uri` validated for parseability only — `http://` accepted (bearer token in cleartext), non-http schemes pass until request time. Operator/admin-configured only. — **FIXED (§0 hygiene batch III)**: https required (loopback-http exception), non-http refused at config time | `social.rs:271-291` |
| Factors | Code comparisons not constant-time (`String ==`); `oidc.rs:106 constant_time_eq` exists and is used elsewhere — **FIXED (§0 hygiene batch)**: all compares (otp verify/add/attach, totp `code_is_fresh`) run through `constant_time_eq` | `otp.rs:675,1398,1729`, `totp.rs:99,849` |
| Factors | Legacy `+`-less vs E.164 mobile canonicalization → two identities for one physical number; splits throttle/lockout budgets | `otp.rs:1108-1146`, `user.rs:634-647` |
| Factors | Legacy-mobile enumeration oracle: bare-national-number sign-up gate returns 400 (pre-dispatch, timing-distinct) only for non-existent numbers | `otp.rs:520-536` |
| Factors | `generate_otp_code` lacks the rejection sampling the login flow uses (biased digits, ~0.005 bits — inconsistency, not breakage) | `otp.rs:1155-1165` |
| Factors | Ceremony JWT returned to the client in `otp/add`/`otp/attach` (login flow deliberately returns an opaque handle — H1 invariant) | `otp.rs:1319,1620` |
| Factors | `add_verify`/`attach_verify` lack the `session_is_fresh` gate their `add` counterparts enforce | `otp.rs:1360` vs `:1186`, `email.rs:1754` |
| Factors | Email template renders `{{ to }}` WITHOUT autoescape (Tera autoescapes only `.html`-suffixed names; template is named `"email"`) + no email syntax validation at the boundary — autoescape **FIXED (§0 hygiene batch III)** (template registers as `email.html`); boundary address validation deliberately scoped out (lookup gate + mailer authority) | `email.rs:545-546,843`, `email-template.html:70` |
| Factors | Magic-link `?token=` left in browser history after verify (the social-code path strips it via `history.replaceState`) — **FIXED (§0 hygiene batch III)**: both ceremony branches strip the consumed token; resume params stay | `frontend/src/login/App.tsx:162-178` |
| Factors | Mailer backend errors surfaced verbatim to unauthenticated callers (raw Resend status/body leaks operator mail-config state) | `email.rs:905-907`, `mailer.rs:416-463` |
| Factors | Request-side ceremonies (`email/request`, `otp/request`, `totp/onboard`) carry no audit hoop (verify endpoints do) — **FIXED (§0 hygiene batch)**: all three ride the `audit` hoop | `router.rs:229,248,339` |
| Factors | RSA-2048 signing keys (rcgen default) — below current recommendation for long-lived IdP keys — **FIXED (§0 hygiene batch II)**: new keys are RSA-3072; existing rows keep their size until rotation | `key.rs:101-102` |
| Factors | Rate-limit identity is XFF-controlled when `trust_forwarded_headers` is on (deployment must not expose janux directly); `/auth/refresh` + `/auth/logout` carry no limiter | `utils.rs:1233-1255`, `router.rs:169-178` |
| Passkeys | MFA policy gate hardcodes `totp && len > 1` — passkey-only or passkey+email MFA fails it; TOTP-only also fails (empty mfa denies — fails closed) | `policy.rs:384` |
| Passkeys | Labelled-key rotation doesn't revoke the outgoing token — up to 2 min (verification leeway) both old and new verify | `apikey.rs:472-512` |
| Passkeys | Cloned-asset detection: counter regression caught by webauthn-rs default, but zero-counter credentials (common for synced authenticators) are never checked; no alerting/risk scoring on compromise signals | `passkey.rs:803-812` |
| Passkeys | `passkey/request` enumeration oracle: three distinguishable unauthenticated responses (has-passkey / no-passkey / unknown) | `passkey.rs:570-608` |
| Platform | Unauthenticated OpenAPI/Scalar docs; process-global metrics readable by ANY tenant admin (fleet-wide counters) | `router.rs:1020-1021,889-893`, `ops.rs` |
| Platform | `/api/v1/jwt/decode` unauthenticated oracle: `reason` distinguishes `unknown_kid` vs `invalid_signature` (kid enumeration) + a process-wide `revoked` flag | `jwt_decode.rs:94-174` |
| Platform | Audit chain is in-memory only (genesis every restart); `verify_chain` unwired (`#[allow(dead_code)]`); target/detail strings unsanitized (line-oriented sink poisoning); secret-returning driver reads unaudited | `audit.rs:131-229,264-303`, `router.rs:792-813` |
| Platform | JWKS publishes every key of the tenant across ALL its domains (same tenant, public material — low sensitivity) | `key.rs:175-186` |
| Platform | CORS `"tenant"` expansion returns bare hostnames that can never match an `Origin` header (feature broken, fails closed); CORS middleware only on `/api/v1`, not the OIDC protocol endpoints; `admin::set_cors` is dead code (never routed) — expansion + dead `set_cors` **FIXED (§0 hygiene batch)** (sentinel normalizes to `https://`+`http://` origins); the protocol-endpoint CORS decision stays open | `db.rs:1316-1333`, `cors.rs:38-39`, `admin.rs:148` |
| Platform | Well-known example encryption key accepted with a WARN only; `RUN_ENV` defaults to `development` → `debug = true` (verbose 401/403 reasons) unless explicitly set to production — **FIXED (§0 hygiene batch II)**: example key = boot FATAL under `RUN_ENV=production`; `debug` is now opt-in | `main.rs:234-243`, `server.rs:406` |
| Platform | No AAD in AES-GCM: ciphertexts not bound to tenant/row (DB-write attacker can swap secrets between rows); the legacy-plaintext fallback (loud+counted since M-8) still accepts planted non-ciphertext-shaped values — retiring it after a full rekey pass closes that half | `crypto.rs:66-95` |

---

## 5. Verified strong (no action — do not re-audit without cause)

- **Token flows**: exact-string `redirect_uri` match at authorize AND exchange; S256-only PKCE with constant-time verifier compare; 600s one-shot auth codes (atomic moka `remove`); replay poisons the refresh family via the persistent `AuthGrant` code-hash→jti map; refresh rotation sign-before-consume with insert-wins commit point + 30-day absolute family cap; scope narrowing subset-checked; `require_active_user` at every issuance point.
- **Token types/alg**: RS256 pinned in `jwt_decode` (no `none`/HS256 path); `typ` markers discriminate refresh/API-key/session; OIDC payloads fail `JwtData` deserialization (no OIDC token can act as an internal session); `iss` byte-compared; revocation checked before decode everywhere via the single `validate_token` primitive.
- **Cross-tenant seams that ARE scoped**: domain→tenant router (exact match, no default tenant, XFH only under `trust_forwarded_headers`); signing keys per tenant with tenant-scoped `kid` lookup; keys/policies/roles/emails/mobiles/passkey listings tenant-scoped; OAuth2Client §7 domain guard on every mutation; magic-link cache `{domain}:{token}`-scoped; send-throttle keys domain-scoped (G-152).
- **Social core**: `(provider, subject)` binding IS the credential — no email-based auto-link anywhere (the classic ATO vector is structurally absent); 128-bit CSRF state + nonce server-side, one-shot, validated before code exchange; upstream `redirect_uri` operator-pinned and host-validated against the tenant's own domains; upstream tokens never persisted/logged; provider secrets Argon2id-encrypted at rest, write-only on the wire.
- **Session hygiene**: HttpOnly + Secure + SameSite=Strict + Path=/ canonical cookie; fresh JWT per login (no fixation); rotation revokes + poisons family on reuse; 30-day chain cap; logout expires the cookie explicitly; `cookie_scope` operator-declared, boot-validated, label-aligned.
- **Factors core**: magic-link tokens are RS256 JWTs (one-shot, domain-bound, 15-min); OTP 6-digit OsRng with rejection sampling; per-identifier lockout (5 fails/15 min, exponential to 24h) keyed canonically on the request side; gate checked BEFORE code consumption (a locked-out attacker can't burn a victim's fresh code); codes/tokens never logged; audit redacts sensitive query params.
- **Hygiene**: zero `unsafe`, zero string-formatted SQL (toasty ORM; raw SQL is static migration DDL); no config/user-derived table/column names; CSP + full security-header set on all hosted pages (strict, no unsafe-inline); path-confined static serving; tenant names validated; single-root invariant; builtin roles immutable/undeletable; strict level ladder (R1–R6) with regression tests; deny-always-wins in the policy engine; ~730 passing tests across four suites.

---

## 6. Feature / direction roadmap

### P0 — make multi-tenancy trustworthy (prerequisite for hosted/self-service deployments)

1. **Fix the C-1 family**: tenant-scoped `user_by_external_id`, ownership assertions in every lifecycle mutator, tenant-scoped role join (H-2), SCIM `externalId` uniqueness (H-1), SCIM UUID path assertion (H-3), `(tenant_id, external_id)` unique index. One contained change set closes C-1, H-1, H-2, H-3, M-15, M-17 simultaneously.
2. **Permanent two-tenant isolation regression suite**: every existing role/lifecycle test is single-tenant — exactly why C-1/H-2/H-3 survived review. The audit's live probe (two tenants, one shared DB, same-named roles, colliding external_ids) becomes a test file; extend it per fix.

### P1 — table stakes for an auth product

3. **Unified step-up framework**: extend the existing `session_is_fresh` sudo gate to API-key minting (H-4) and destructive admin ops; let policy `mfa` rows cover built-in routes or add a per-route "require fresh auth" hoop (M-13); reject `typ=api_key` on human-freshness surfaces (M-12).
4. **Bind parked `/authorize` to the initiating browser** + validate `client_id`/`state` at magic-link request time + no silent codes from resumed flows (H-7).
5. **Abuse economics**: global/per-tenant/per-day SMS+email dispatch budgets, per-destination caps, captcha default-on with single-use IP-bound challenges, sliding-window throttles (M-9, M-10). Toll fraud is the #1 cost attack on self-hosters paying for SMS.
6. **TOTP backup/recovery codes** (entropy, single-use, hashed, shown once) — losing a phone is currently an admin-only lockout story.
7. **Fail-closed secret crypto** (M-8 ✓, H-6 ✓ — §0): versioned/marked ciphertext, classified loud read path, complete rekey coverage (ApiKey.token, driver settings), loud failures on revocation paths, rekey skip-don't-double-encrypt — **landed**. Remaining: retire the legacy-plaintext fallback once `janux rekey` has marked every row (the `janux_secret_legacy_fallback_total` metric is the drain gauge), then AAD binding (tenant, row) → the path to per-tenant DEKs and bounded blast radius.
8. **OIDC management hardening**: invalidate rotated RATs (M-1), strict `id_token_hint` validation (M-2), `Policy::none()` on back-channel delivery (M-3), consistent `aud` across grants, cache-hygiene headers, PKCE-for-all.

### P2 — platform maturity & differentiation

9. **Audit trail externalization**: wire `verify_chain`, append-only file/OTLP sink, sanitize control chars in recorded strings, audit hoops on request-side ceremonies and secret-returning reads.
10. **Social discovery/JWKS caching**: discovery currently re-runs for EVERY provider on EVERY login request (latency + DoS amplification); cache keyed by issuer with ETag revalidation.
11. **Multi-replica readiness** (or an explicit single-process contract): in-memory rate limiters, ceremony caches, and the back-channel worker all fail closed across instances — Redis-backed limiter/store option, or loud documentation.
12. **Risk signals**: surface passkey clone/counter-regression into audit + admin alerts (and close the zero-counter gap); uniform `totp/verify` responses; velocity-based anomaly checks (new-device/impossible-travel lite).
13. **Crypto upgrades**: ES256 option (smaller/faster tokens), per-tenant key-size policy; consider attestation policy (AAGUID allow-list / hardware-backed requirement) for high-assurance tenants.
14. **Domain verification v2**: periodic re-verification (DNS drift after cutover), domain transfer flow, and **actually wiring ACME** — `acme_email` is currently a dead path (seeding never populates the ACME domain set); auto-TLS is what self-hosters want most.
15. **Hygiene batch**: `RUN_ENV` production-safe default (debug off unless opted in), example-key hard-fail when `RUN_ENV=production`, CORS `"tenant"` scheme normalization (+ decide whether protocol endpoints need CORS), delete dead `set_cors`, constant-time code compares, audit hoops on request ceremonies, email-template autoescape + address validation, strip magic-link token from browser history, `redirect_to` fail-closed (no unwrap panic), scheme-restrict OAuth2-only endpoints, RSA-3072/ES256 bump.

### Suggested sequencing

- **Week 1**: P0 items 1–2 (isolation fixes + test suite) — they gate everything downstream.
- **Week 2**: P1 items 3–5 (step-up, parked-flow binding, abuse budgets) — closes the High row.
- **Week 3+**: P1 items 6–8, then P2 in dependency order (crypto before key-size, audit sink before risk signals).

---

## 7. Audit coverage map

| Audit | Files | Outcome |
|---|---|---|
| OIDC provider | `oidc.rs`, `oidc_ext.rs` + primitives | C: 0 · H: 0 · M: 3 · L: 8 — core flows held; mediums cluster in management surface (RATs, logout hints, outbound delivery) |
| Social / IdP federation | `social.rs`, `idp.rs` | C: 0 · H: 0 · M: 2 · L: 4 — credential-first design genuinely well-defended; gaps in the OAuth2-only email path and the backslash redirect filter |
| Factors (email/OTP/TOTP/captcha) | `otp.rs`, `email.rs`, `totp.rs`, `captcha.rs`, `aliclient.rs`, `mailer.rs` | C: 0 · H: 1 · M: 6 · L: 13 — one-shot discipline strong; H-7 (parked-flow resume) is the standout |
| Passkeys / API keys / JWT | `passkey.rs`, `apikey.rs`, `jwt.rs`, `jwt_decode.rs`, `verify.rs`, `crypto.rs`, vendored webauthn-rs | C: 0 · H: 3 · M: 4 · L: 6 — ceremony state handling exemplary; mint gates and rekey coverage are the gaps |
| Tenancy / RBAC | `db.rs`, `tenant.rs`, `domain.rs`, `role.rs`, `policy.rs`, `user.rs`, `provision.rs`, `seed.rs` + live two-tenant probe | C: 1 · H: 3 · M: 3 · L: 4 — the shared-DB discriminator discipline is consistent EVERYWHERE except the `user_by_external_id`/role-join seam |
| Cross-cutting (manual) | `server.rs`, `main.rs`, `router.rs`, `cors.rs`, `pages.rs`, `key.rs`, `config.rs`, `ops.rs`, `audit.rs`, `cache.rs`, `admin.rs`, frontend token handling, repo hygiene | domain-claim hijack + seed collision (both FIXED, §0), example-key/debug defaults, CORS tenant-expansion bug, dead `set_cors`, no-AAD AES-GCM |