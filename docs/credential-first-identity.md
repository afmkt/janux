# Credential-first identity: optional username, credential-resolved login

> **Status: IDEA — captured from discussion 2026-12-21. NOT settled.**
> This document records the proposal, a grounded inventory of what depends on
> `User.name` today, the hard problems it surfaces, recommendations, and the
> open issues awaiting an owner decision. No code changes are implied yet.
> Read it slowly; the open issues at the end are the decisions to digest.

## The idea in one sentence

**The credential is the identity; the name is a note.**

Today login is: type username → pick factor → verify. The username is the
account anchor — required, unique per tenant, and the thing every wire
boundary resolves the user from. The proposal:

1. `User.name` becomes **optional** — a mnemonic for the human, not an
   identifier for the machine.
2. Authentication **resolves the user from the credential**: if the credential
   exists, resolve its owner and sign in; if it does not exist, sign up a new
   user (with the optional username, if one was given) and attach the
   credential.
3. The frontend still asks for a username, but it is no longer mandatory and
   the server no longer resolves users from it.

The payoff: Janux becomes **keyboard-free**, not just passwordless. A returning
passkey user taps the authenticator and gets a session — no username step, no
password, nothing typed. (Precise framing: this is literally true for passkeys
and social login; email/OTP users still type their identifier — that is inherent
to the factor — but they skip the name step entirely.)

This is the natural completion of G-99: if a completed ceremony is already
"sufficient proof-of-personhood for an IDENTITY," the identity does not need to
carry a name to exist.

## Current state (grounded inventory)

### What already supports credential-first resolution

The foundation is more in place than the current UX suggests:

- **Authorization already ignores the username.** `JwtData` (src/db.rs) keys
  everything off `user` (the UUIDv7 surrogate): *"The login name at mint time
  (SCIM `userName`); informational — all authorization decisions key off
  `user`."* The username in the session JWT is a breadcrumb, not a security
  input.
- **Every credential table already carries `user_id`, and the primary keys are
  already the credential itself** — so `credential → user` is a walk of an
  existing index, not a new data model:

  | Factor | Table | Primary key | Unique within | Existing resolver |
  |---|---|---|---|---|
  | Email magic link | `Email` | `(tenant_id, email)` | tenant | `user_by_email` |
  | SMS OTP | `OTP` | `(mobile, tenant_id)` | tenant | `user_by_mobile` |
  | Passkey | `Passkey` | `cred_id` | global | (by credential id) |
  | Social login | `OAuth2` | `(provider_id, provider_user_id)` | per provider | (by provider claim) |
  | TOTP | `Totp` | `(user_id, domain_id, name)` | — | **not a first factor** — step-up MFA bound to an authenticated user; a code alone identifies nobody |

- **Credential uniqueness is already enforced.** `email_create_inner` refuses
  to attach an address whose row belongs to another user; the `Email` PK makes
  one address one account per tenant. Same shape for mobile (`OTP.id` is the
  canonical mobile) and passkey (`cred_id` is the PK).
- **OIDC already tolerates a missing username.** `preferred_username` is emitted
  only `if has_profile` (src/oidc.rs) — unnamed identities are already a
  representable case at the RP boundary.

### What depends on the username today

The work is not in resolution — it is in everything that speaks name:

- **Wire-boundary lookup**: `Tenant::user(name)` resolves name → user for every
  admin endpoint, SCIM operation, and credential mutation.
- **Ceremony payloads**: `email/request` carries `name` + `email`; the magic-link
  URL is `?token=…&username=…&email=…` (username in proxy access logs);
  `passkey/request|verify` carry `username`; same for OTP/TOTP requests.
- **Ceremony binding**: the magic-link token binds `(name, email, signup)`;
  `verify` checks `data.email == req.email` and binds the result to the name.
  The passkey ceremony is bound to `rqst.username` so "a ceremony started for
  one identity can never be cashed in under another."
- **Strict-signup collision guard**: signup refuses a pre-existing username,
  which is also the all-or-nothing race guard — *"The unique `name` constraint
  makes this all-or-nothing even under a race"* (src/passkey.rs).
- **Audit attribution**: `record_target_detail(res, "auth", &name, …)` on every
  ceremony attempt, plus the `actor` field of audit lines.
- **SCIM**: `userName` is `required: true, uniqueness: server` (RFC 7644).
  SCIM PUT/PATCH, `externalId` binding, and location paths all key off name.
- **Seed / admin creation**: seeded operators and admin-created users are named;
  G-131 exists to repair credential-less named accounts.
- **Canonicalization machinery**: G-105 charset gate (`valid_username`) and G-145
  case-folding exist because the username is *"the one identifier never verified
  out-of-band"* and travels through URLs, claims, paths, and logs.

### A leak class this proposal deletes

- **H1** (src/otp.rs): a ceremony JWT's `sub` once carried the resolved
  username, leaking a phone→username mapping through the unauthenticated
  `request` endpoint; fixed by handing out an opaque handle instead.
- Today's magic-link URL carries the username in the query string — and lands in
  every proxy log between user and server.

In a credential-first world the anonymous phase carries **no username at all**,
so both of these classes of leak simply cease to exist. The G-105 surface
shrinks: the unverified, attacker-controlled string stops traveling through the
authentication path. This is a security *improvement*, not merely a UX change.

## Why the direction is right

1. **Passkeys already work this way.** WebAuthn discoverable credentials resolve
   the user from the authenticator; requiring a username first is scaffolding
   from the password era. And the data model already supports it: `Passkey.id`
   *is* the `cred_id`, so an assertion resolves `cred_id → row → user_id` with
   zero user input. Only the ceremony starts from a username today.
2. **It fixes a real lockout.** Today, a user named X holding a *second* email
   address B cannot use B: the magic link for B is an unknown credential →
   signup ceremony → refuses because X exists. Forgetting the username while
   holding a new address is a dead end. Credential-first signup has no such
   dead end: any verified credential can start an account.
3. **It is additive.** Name-based lookup survives for admin/SCIM/audit paths;
   the auth ceremonies gain a resolution path. This is a superset, not a
   rewrite — which argues for default-on rather than a feature flag (see #7).

## Hard problems

### 1. SCIM forces the hand: "optional" ≠ "gone"

`userName` is required by RFC 7644 and by Janux's own SCIM schema. Admin
creation, seed users, and SCIM provisioning all key off name. The honest model
is therefore **two populations**:

- **Provisioned identities** (seed, admin, SCIM): name stays required.
- **Self-signup identities**: name optional.

`user(name)`, `user_rename`, SCIM PATCH-by-userName, and audit attribution all
stay. The promise to make is not "username is gone" but **"username is no
longer an authentication input."**

### 2. The account merge key disappears — a product decision, not a bug

Today the username is also an account-integrity guard: one name = one account,
all credentials hang off it, and a second credential for an existing name can
only be added through the sudo-gated add-credential flow (G-162). Credential-
anchored, each credential resolves independently: someone signs up with email
A, later magic-links email B, and one person owns two accounts. There is no
merge key left at login time.

Mitigations:

- **Accept it as the model**: an account is a credential bundle; each verified
  credential can start one; consolidation is an explicit, sudo-gated operation
  (the existing add-credential flow today; a merge ceremony, if ever, later).
- **Never merge on a name hint.** If a supplied username could trigger linking
  to an existing account, that is an account-takeover vector (attacker signs up
  holding the victim's name). The invariant below exists because of this.

**The security invariant, stated once:** *a name must never influence user
resolution or account linking.* It is decoration. Everything in this document
follows from violating or honoring that sentence.

### 3. The unique-name constraint was the race guard — the credential PK must replace it

The strict-signup "refuse pre-existing username" is load-bearing twice: it
prevents credential-stealing at signup, and it makes concurrent signups
all-or-nothing (passkey.rs relies on the 409 from the unique constraint under
race). With optional names:

- The **credential PK becomes the only duplicate guard** (e.g. `Email`
  `(tenant_id, email)`). The per-tenant write guard (G-122; single-instance-per-
  data-dir contract, G-87) serializes this in practice, but the all-or-nothing
  rollback in `signup_user_email` (create user → attach → roll back user on
  attach failure) goes from defensive to **load-bearing** and must be airtight
  for every factor.
- **Migration cautions:**
  - Use `NULL`, never `""`, for "no name". SQLite's UNIQUE index treats NULLs as
    distinct (noted in src/seed.rs), so `#[unique(tenant_id, name)]` with NULL
    gives *unique-when-present* for free — many unnamed users, no collisions.
  - But verify what toasty actually emits for a NULL name under `#[unique]`
    before trusting it: src/policy.rs documents a past bug where a NULL `action`
    slipped past a UNIQUE index. A test must pin: two unnamed users coexist;
    two users with the same name do not.

### 4. Every human-facing surface needs a fallback identity

Audit lines (`target=user:<name>`), the admin console, magic-link emails, SCIM
listings — all speak name. An unnamed user needs a **display chain**, e.g.:

```
name → first verified credential (email, then mobile) → short id prefix
```

Not hard, but it touches more surfaces than it looks. This is also where the
mnemonic idea pays off: a name, when given, makes admin life better — the
argument for keeping it unique-when-present rather than dropping uniqueness.

## Recommended shape (phased)

No phase is committed; the order is the suggested digestion order.

- **Phase 0 — this document.** Digest; decide the open issues.
- **Phase 1 — schema.** `User.name: Option<String>`, NULL = absent, keep
  `#[unique(tenant_id, name)]` pending the toasty NULL verification (#2/#3).
  Existing names are untouched; migration is a column nullability change.
- **Phase 2 — resolution helpers.** One function per first factor:
  identifier → `user_id` (email: `user_by_email` already exists; mobile:
  `user_by_mobile`; passkey: cred_id/handle → row; social: provider claim).
  Ceremony rewiring: resolve → found = signin (converge verified as today),
  not found = `signup_provision(name_or_none)` + attach, all-or-nothing.
  Email first (the resolver exists), then OTP, then social, then passkey.
- **Phase 3 — frontend.** Username field becomes optional; the login page
  becomes factor-first (factor picker leads, name is a trailing optional
  input). The magic-link URL drops `username` (see #6).
- **Phase 4 — display fallback chain** across admin UI, audit, emails, SCIM
  listing (#4, #8).
- **Phase 5 — the literal keyboard-free milestone (separate, bigger):
  usernameless passkeys.** Discoverable-credential flow: registration stores a
  resident key with a user handle; login runs `userVerification: required` with
  **no `allowCredentials`**, the authenticator picks a resident key, and the
  server maps the returned handle → `cred_id` (already the PK) → `user_id`.
  The data model supports it today; only the ceremony (`passkey/request`
  scoping by username) changes. Note the enumeration semantics shift: the
  browser itself surfaces available passkeys — inherent to discoverable
  credentials, standard, but worth writing down.

**Rollout:** additive — name-based lookup survives for admin paths, so no flag
is required unless staged rollout is wanted (#7).

## Non-goals

- Removing the username from SCIM, admin creation, or seed (RFC 7644 requires
  `userName`; provisioning needs it).
- Auto-merging accounts by name or any other hint (see invariant, hard problem 2).
- Making TOTP a login factor — it is step-up MFA; a code alone identifies nobody.
- Removing `username` from the JWT entirely — the informational claim can stay
  (empty/absent for unnamed users); `sub` remains the only security input.

## Rejected alternatives

- **Keep username required, add a passkey-only exception path.** Two account
  models, two ceremony shapes, more surface area forever. The exception *is*
  the future.
- **Resolve-or-merge by name hint at signup.** Account-takeover vector; breaks
  the invariant. Linking is explicit and sudo-gated, never inferred.
- **Drop uniqueness entirely once the name is optional.** Loses the admin
  disambiguation handle; SQLite NULL-distinct gives unique-when-present for
  free, so there is nothing to gain by dropping it.
- **Empty string `""` as the absent-name sentinel.** The second anonymous
  signup collides on `""`. NULL is the correct sentinel.
- **A per-tenant feature flag from day one.** The change is additive; a flag
  doubles the ceremony code paths for a rollout that does not need staging
  (#7 keeps the option open).

## Open issues (awaiting owner decision)

1. **Account-fragmentation stance.** Confirm the product model: an account is a
   credential bundle; each verified credential can start one; consolidation is
   explicit and sudo-gated. *Recommendation: accept and document for RPs
   (account linking is the RP's job via stable `sub`, exactly as OIDC intends).*
2. **Uniqueness when present.** Keep `#[unique(tenant_id, name)]` with NULL
   semantics? *Recommendation: yes — pending a test that pins toasty's NULL
   behavior (two unnamed users coexist; duplicate names refused).*
3. **Frontend semantics of the optional field.** Username typed at signup is
   stored as the mnemonic; typed at login it is ignored for resolution (and
   must not error if it does not match anything — or should it warn?).
   *Recommendation: store at signup; at login, silently ignore — any behavior
   that reveals whether a name exists is an enumeration leak.*
4. **Audit attribution before resolution.** Today's audit lines name the
   claimed identity at ceremony start. Unnamed ceremonies have none until the
   credential resolves. *Recommendation: record factor + identifier pre-
   resolution, user id post-resolution; keep the two halves in one audit event.*
5. **RP compatibility.** `preferred_username` will be absent for unnamed users
   (already possible via `has_profile = false`). *Recommendation: document;
   audit existing RPs in the wild for name-keying before Phase 3 ships.*
6. **Magic-link URL.** Drop `username` from `?token=…&username=…&email=…`
   (privacy + log-leak win) and carry any display name inside the signed token
   / email body instead? *Recommendation: drop it from the URL.*
7. **Rollout mechanism.** Default-on vs per-tenant policy toggle.
   *Recommendation: default-on (additive); revisit only if fragmentation
   complaints materialize.*
8. **Labeling unnamed users.** Admin console, audit, SCIM listing: what does an
   unnamed user display as? *Recommendation: the display chain from hard
   problem 4, applied consistently; decide the short-id prefix format.*

## Reference index

| Anchor | What it pins |
|---|---|
| src/user.rs `User` | `#[unique(tenant_id, name)]`, `name: String` required, `id` UUIDv7 surrogate |
| src/user.rs `valid_username` | G-105 charset gate; "the one identifier never verified out-of-band" |
| src/user.rs `user_create` / `user_rename` | G-145 case-fold choke points |
| src/user.rs `signup_provision` | G-99: ceremony = proof-of-personhood for an identity; `guest` floor |
| src/user.rs `user` / `user_by_email` / `user_by_mobile` | wire-boundary name lookup; existing credential resolvers |
| src/db.rs `JwtData` | authorization keys off `user` UUID; `username` informational |
| src/email.rs `request` / `verify` | signin-vs-signup ceremony split; magic-link URL params |
| src/email.rs `signup_user_email` / `signin_user_email` | strict signup (refuse pre-existing name) / strict signin |
| src/email.rs `email_create_inner` | `Email` PK = `(tenant_id, email)`; cross-user attach refused |
| src/otp.rs `OTP` / `OTP_FLOW_CACHE` | PK = `(mobile, tenant_id)`; H1 phone→username leak fix |
| src/passkey.rs `Passkey` / `request` / `verify` | PK = `cred_id`; username-scoped ceremony; unique-name race guard |
| src/social.rs `OAuth2` | PK = `(provider_id, provider_user_id)` |
| src/totp.rs `Totp` | step-up MFA, keyed to an authenticated user |
| src/scim.rs schema | `userName` required + server-unique (RFC 7644) |
| src/seed.rs / src/policy.rs | SQLite UNIQUE treats NULLs distinct; the NULL-slipped-past-UNIQUE bug |
| src/oidc.rs | `preferred_username` emitted only `if has_profile` |
| frontend/src/login/App.tsx | username → factor picker → verify; magic-link landing params |
