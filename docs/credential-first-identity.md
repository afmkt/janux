# Credential-first identity: username removal, derived names

> **Status: DECIDED — settled with the owner 2026-12-21. Supersedes the
> 2026-12-21 IDEA draft ("optional username"), which this document replaces.**
> This document records the settled design: the username is **removed**, not
> made optional; names are **derived** from credentials, never stored; and a
> decision log captures each call with its rationale. The phased plan at the
> end is the implementation order. This document itself changes no code.
> Janux is in-dev with no production environment: there is nothing to migrate
> and no existing RP/IdP deployment to stay compatible with, so this design
> optimizes for the clean model rather than backward compatibility.
>
> Read the decision log first; it is the short form of everything settled.

## The idea in one sentence

**The credential is the identity; the name is a derived view, not a stored
column.**

Login resolves the user from the credential: if the credential exists, resolve
its owner and sign in; if it does not, sign up a new account and attach the
credential. There is no username to type, no name to resolve, and no name
stored anywhere. Every human-facing "name" — audit labels, admin console,
SCIM `userName`, OIDC `preferred_username` — is a **read-only projection** of
the account's verified credentials, derived on demand:

```
display name = first email → first mobile → UUID prefix
```

The payoff is unchanged from the draft and now fully realized: Janux becomes
**keyboard-free**, not just passwordless. A returning passkey user taps the
authenticator and gets a session. An email user types their address — the
credential — and nothing else. No name step exists to skip, because no name
exists to ask for.

## What changed from the draft

The 2026-12-21 draft proposed making `User.name` **optional**: a mnemonic that
survives for provisioned identities (seed/admin/SCIM) while self-signup users
could go without. That produced a **two-population model** and kept the whole
name machinery alive (uniqueness-when-present, rename, charset gate, case-fold
choke points). After digesting it, the owner chose the stronger move:

> **Remove the username entirely.** Derive names from credentials. Do not keep
> a stored name for anyone.

The thought test that settled it: *imagine Janux with no username, then add it
back — does the re-added username earn its place?* Walking each historical
motivation:

| Motivation for a stored name | Satisfied by derivation? |
|---|---|
| Auth anchor | No — the credential is the anchor. The name was never a security input (`JwtData` keys off the `user` UUID). |
| Human mnemonic | Better — an email/mobile is *more* memorable than a chosen handle, and it cannot be *forgotten* the way a username can. |
| Admin disambiguation | Yes — derived label + UUID prefix; search-by-email works. |
| Protocol (SCIM `userName`) | Yes — derived view on the wire, resolved through the credential chain. |
| Public handle / profile (hypothetical future) | Different feature, additive, never resolvable — not a reason to keep an *identifier* name now. |

Nothing earns a stored name back. Removal is the **reversible** choice (a
public handle can be added later as a new, non-identifying concept); optional
username is the **irreversible** one (it keeps every machine alive forever).

## Current state (grounded inventory)

### What already supports credential-first resolution

The foundation is more in place than the current UX suggests:

- **Authorization already ignores the username.** `JwtData` (src/db.rs) keys
  everything off `user` (the UUIDv7 surrogate): all authorization decisions
  key off `user`; the `username` claim is a breadcrumb, not a security input.
- **The wire is already UUID-first.** SCIM emits `meta.location` as
  `/scim/v2/Users/{uuid}` and `resolve_path_user` (src/scim.rs:209-219) tries
  the UUID *first*, name only as human fallback. OIDC userinfo resolves via
  `user_by_id` and falls back to `sub` (src/oidc.rs:3415-3421). The name is
  already secondary everywhere it matters.
- **Every credential table already carries `user_id`, and the primary keys are
  already the credential itself** — so `credential → user` is a walk of an
  existing index, not a new data model:

  | Factor | Table | Primary key | Unique within | Existing resolver |
  |---|---|---|---|---|
  | Email magic link | `Email` | `(tenant_id, email)` | tenant | `user_by_email` |
  | SMS OTP | `OTP` | `(mobile, tenant_id)` | tenant | `user_by_mobile` |
  | Passkey | `Passkey` | `cred_id` | global | (by credential id) |
  | Social login | `OAuth2` | `(provider_id, provider_user_id)` | per provider | (by provider claim) |
  | TOTP | `Totp` | `(user_id, domain_id, name)` | — | `totp_of` (see TOTP section) |

- **Credential uniqueness is already enforced.** `email_create_inner` refuses
  to attach an address whose row belongs to another user; the `Email` PK makes
  one address one account per tenant. Same shape for mobile (`OTP.id` is the
  canonical mobile) and passkey (`cred_id` is the PK).
- **OIDC already tolerates a missing username.** `preferred_username` is emitted
  only `if has_profile` (src/oidc.rs:3422-3448) — nameless identities are
  already representable at the RP boundary.

### What depends on the username today (the work of removal)

- **Wire-boundary lookup**: `Tenant::user(name)` (src/user.rs:375) resolves
  name → user for every admin endpoint, SCIM operation, and credential
  mutation — including `totp_of`, which calls it (src/totp.rs:164).
- **Ceremony payloads**: `email/request` carries `name` + `email`; the
  magic-link URL is `?token=…&username=…&email=…`; `passkey/request|verify`
  carry `username`; same for OTP/TOTP requests (`VerifyTotpRequest.user`).
- **Ceremony binding**: the magic-link token binds `(name, email, signup)`;
  the passkey ceremony is bound to `rqst.username`.
- **Strict-signup collision guard**: signup refuses a pre-existing username,
  which is also the all-or-nothing race guard (src/passkey.rs).
- **Audit attribution**: `record_target_detail(res, "auth", &name, …)` and the
  `actor` field of audit lines.
- **SCIM**: `userName` is `required: true, uniqueness: server` (RFC 7644);
  `userName eq` filters, PATCH-by-userName, and the emitted resource all key
  off name (src/scim.rs).
- **Seed / admin creation**: `user_create(name)` then attach (src/seed.rs:441);
  `signup_provision(user_name)` (src/user.rs:327).
- **Canonicalization machinery**: `valid_username` charset gate (src/user.rs:306)
  and the G-145 case-fold choke points (`user_create`/`user_rename`).

### A leak class this removes

- **H1** (src/otp.rs): a ceremony JWT's `sub` once carried the resolved
  username, leaking a phone→username mapping through the unauthenticated
  `request` endpoint.
- Today's magic-link URL carries the username in the query string — and lands
  in every proxy log between user and server.

In a credential-first world the anonymous phase carries **no name at all**, so
both classes cease to exist, and the magic-link URL becomes token-only (D10).
The G-105 surface shrinks to nothing: `valid_username` existed because the
username was *"the one identifier never verified out-of-band."* After removal,
**every surviving identifier (email, mobile, passkey `cred_id`, OAuth claim)
is verified out-of-band.** That class of problem is deleted, not mitigated.

## The settled design

### Identity: credential-anchored, single population

One population. Every account is anchored by its verified credentials; there is
no provisioned-vs-self-signup split, because no account carries a stored name.
An account is created by a completed ceremony (G-99: the ceremony is
proof-of-personhood for an identity) and lands on the tenant's configured
default role set — the `tenant_records.default_roles` column, defaulted to the
builtin `guest` floor, retargetable per tenant by an admin without touching
individual accounts.
Account consolidation remains explicit and sudo-gated (the G-162 add-credential
flow today; a merge ceremony, if ever, later) — see hard problem 1.

### The derived name: `get_username`

A read-only derivation over the account's credentials, in order:

```
get_username(user) = first email  →  first mobile  →  user.id (UUID)
```

- **Deterministic tie-breaks.** Multiple emails/mobiles resolve to the oldest
  by `created_at` — the precedent already exists in src/oidc.rs:3426-3431,
  which sorts emails by `created_at` and takes the first.
- **Collision-free for free.** Email and mobile are unique per tenant
  (credential PKs), UUIDs are unique globally, and the three charsets are
  disjoint — so a derived name maps to at most one account, with no uniqueness
  index to build.
- **Stable enough to live with.** The canonical label shifts only if the
  oldest credential is removed; because resolution (below) accepts *any*
  credential, a shifted label never locks anyone out.
- **For display only.** It is never an input to resolution or linking (the
  invariant, below). Audit `actor` uses the UUID, with the derived label as an
  adjunct for humans (D11) — a UUID is immutable, strictly better than today's
  renameable name.

### Display vs. resolution — two functions, one invariant

These are deliberately distinct and must not be conflated:

- **`display_name(user)`** — the derivation above. Output-only. Used by the
  admin console, audit labels, emails, SCIM resource rendering.
- **`resolve(identifier)`** — the credential chain: try email → mobile → UUID
  (`user_by_email` / `user_by_mobile` / `user_by_id`). Input path. Used by
  SCIM `userName eq` filters, `resolve_path_user`, and every ceremony that
  starts from a typed identifier. It matches *any* credential the account
  holds, so a multi-email account resolves from any of its addresses — strictly
  more capable than today's single-name lookup.

**The security invariant, stated once:** *a derived name must never influence
user resolution or account linking.* It is decoration. Resolution runs through
credentials or UUIDs only. Everything in this document follows from honoring
that sentence. (The draft's invariant — "a name must never influence
resolution" — survives verbatim; the name is simply no longer stored to
influence anything.)

### Masking: a property of the surface, not of the name

There is no global mask. Each surface applies its own policy to the derived
label:

| Surface | Policy |
|---|---|
| Unauthenticated / pre-resolution (audit before resolution, error paths, logs) | masked or absent |
| Magic-link URL | token-only — drop `username` **and** `email`; the signed token resolves both (D10) |
| Tenant-admin console | full value — admins own the tenant's data; masking there is theater that breaks support search |
| RP / OIDC claims | scope-gated as today (`profile` → `preferred_username`, `email` → `email`) |

### SCIM

`userName` is RFC 7644-required on the wire, so it cannot disappear — it
becomes a **derived view** (D5):

- **Emission**: `userName` in the SCIM resource = `get_username(user)`.
- **Resolution**: `userName eq "x"` and `resolve_path_user` run through the
  credential chain (`resolve`), not a stored-name lookup. An IdP whose
  `userName` is the user's email resolves via `user_by_email`; a non-email
  `userName` resolves via UUID. This is *more* permissive than today: any
  credential of the account matches, where today only the one stored name does.
- **Join key**: `externalId` (src/user.rs:235-240) remains the stable join
  key. A derived `userName` can change when credentials change, so `externalId`
  is the identifier to link on.
- **Creation** (D6): an email-shaped `userName` on SCIM create attaches a
  **verified `Email` credential** for the new user (the SCIM machine token is
  already admin-trusted, and this lets a provisioned user magic-link into their
  UPN). A non-email-shaped `userName` yields a UUID-only account until a real
  credential attaches. (SCIM already attaches `emails[e].value` from the body,
  src/scim.rs:504 — this is about the `userName` itself.)
- **Case-insensitivity** (RFC 7644 §7.8) survives for free: email lookup already
  folds case (`email_create_inner`, G-105); mobile is digits; UUID is canonical.
  The name-specific G-145 choke points go away with the column.

### TOTP

TOTP is the one factor whose code carries **no subject** — a bare HMAC output
is a proof without an identity, structurally like a password. It is made
first-class not by carrying a subject but by **deriving** one from the account
(D8):

- **Subject = derived handle.** TOTP sign-in resolves the typed subject through
  the credential chain (`resolve`), exactly as SCIM does. `totp_of`
  (src/totp.rs:163) stops calling `self.user(name)` and resolves
  `user_by_email` / `user_by_mobile` / `user_by_id` instead. The subject is
  read off the account's existing credentials — never chosen by the user, so no
  squatting, no charset gate, no G-105/G-145 machinery returns.
- **Any credential works.** Because the chain tries every credential, a user
  can sign in with any identifier they hold, not just the canonical derived
  one. Dropping an email later does not lock them out.
- **Step-up** (session-gated `totp/enroll` + `verify`): the subject is already
  in the session; resolve by the session's UUID (`user_by_id`). No email, no
  typed subject.
- **TOTP-only accounts exist** (settled). With no email/mobile, the derived
  subject is the UUID — the account works (type UUID + code), and the UUID
  rides in the authenticator's entry label. `totp/onboard` is reworked to be
  **UUID-anchored**: it provisions a nameless account, mints the secret, and
  the account's subject is its UUID until a credential attaches.
- **Subject storage is optional.** The subject is fully derivable at sign-in;
  storing it is a denormalization. If stored, it goes in a **separate `subject`
  column, not the PK's `name` field** — `name` distinguishes *multiple* TOTP
  entries per user (PK `(user_id, domain_id, name)`), so two secrets on one
  account would collide if both carried the same derived subject.

### Audit & JWT

- Audit `actor` = the user UUID (immutable), derived label as adjunct (D11).
- Pre-resolution audit records factor + identifier; post-resolution records the
  user id; both halves in one event (resolves draft issue #4).
- The JWT `username` claim becomes derived-or-empty; `sub` (UUID) remains the
  only security input. Nothing keys off `username`.

### The two-factor nudge (anti-lockout, deferred)

Single-factor lockout is an **account** problem, not a TOTP problem: a
passkey-only user who loses a phone, an email-only user who loses an inbox, a
TOTP-only user who loses an app — same failure, different factor. The full
recovery kit (one-time codes, exportable secret, rate limiting) is **deferred**
(D9). The simplest mitigation that applies to *all* factors:

- An **account-level** check (not in `totp.rs`): "how many active factors does
  this user hold?" When the count is one, surface a **non-blocking reminder** to
  add a second factor, with a dismiss.
- It fires for passkey-only, email-only, and TOTP-only accounts alike.
- It reduces lockout-by-accident; it does not prevent lockout-by-choice. That
  is the accepted trade-off for deferring the recovery kit.
- **Future refinement (noted, not built):** the *kind* of second factor matters
  — two passkeys on one phone do not survive losing the phone; a passkey + an
  email does. A smart nudge should prefer a *different kind* of factor.

## Hard problems (remaining)

### 1. The account merge key disappears — a product decision, not a bug

Credential-anchored, each credential resolves independently: someone signs up
with email A, later magic-links email B, and one person owns two accounts.
There is no merge key at login time. **Accepted model:** an account is a
credential bundle; each verified credential can start one; consolidation is
explicit and sudo-gated (G-162), never inferred. Never merge on a name hint or
any other hint — that is an account-takeover vector. (Unchanged from the draft;
removal neither helps nor hurts it.)

### 2. The unique-name constraint was the race guard — the credential PK replaces it

Strict-signup "refuse pre-existing username" made concurrent signups
all-or-nothing (src/passkey.rs relies on the 409). With the name gone, the
**credential PK becomes the only duplicate guard** (e.g. `Email`
`(tenant_id, email)`). The per-tenant write guard (G-122/G-87) serializes this
in practice, but the all-or-nothing rollback in `signup_user_email` (create user
→ attach → roll back user on attach failure) goes from defensive to
**load-bearing** for every factor and must be airtight.

### 3. TOTP subject wiring

The design is settled (derived subject via the credential chain), but the
implementation must rewire `totp_of` off `self.user(name)` and rework
`totp/onboard` to be UUID-anchored. There is no existing data to migrate —
Janux is in-dev.

## Decision log (owner decisions, 2026-12-21)

| # | Decision | Rationale |
|---|---|---|
| **D1** | **Remove the username entirely** (not optional). Drop `User.name`, `#[unique(tenant_id, name)]`, `valid_username`, `user_rename`. | Optionality keeps every machine alive (uniqueness-when-present, rename, charset gate, two-population model) while only simplifying the auth path. Removal deletes them. The wire is already UUID-first. Reversible: a public handle can be added later as a new, non-identifying concept. |
| **D2** | **Derive names** via `get_username`: email → mobile → UUID, oldest-by-`created_at` tie-breaks. | Every historical motivation for a stored name is satisfied by derivation; an email/mobile is more memorable than a handle and cannot be forgotten. Collision-free via credential PKs. |
| **D3** | **Separate display from resolution.** `display_name` (output) vs `resolve` (credential chain). Invariant: a derived name never influences resolution or linking. | A multi-email account must resolve from any credential; display must stay decoration. Conflating them re-imports name-as-identifier. |
| **D4** | **Masking is per-surface**, not global. Admin sees full values; unauthenticated surfaces masked/absent; RPs scope-gated. | Masking the tenant-admin console is theater that breaks support search. Privacy wins live on unauthenticated surfaces and in the URL. |
| **D5** | **SCIM `userName` = derived view**, resolved through the credential chain; `externalId` stays the join key. | RFC 7644 requires `userName` on the wire; derivation satisfies it with no stored column, and chain resolution is more permissive than a single stored name. |
| **D6** | **SCIM create** with email-shaped `userName` attaches a verified `Email` credential; non-email-shaped → UUID-only account. | The SCIM machine token is admin-trusted; this lets provisioned users magic-link into their UPN. |
| **D7** | **Drop existing names outright.** Display falls back to derivation. | Janux is in-dev with no production data — the column is simply dropped, no migration. Keeps the model clean: one population, no legacy label column. |
| **D8** | **TOTP keeps a derived subject**; TOTP-only accounts exist; `totp/onboard` reworked UUID-anchored; subject resolved via the credential chain, stored only in a separate column if at all. | TOTP is structurally a password-like proof, but the subject is derived from the account, not asserted — no username by another name. TOTP-only accounts work (UUID subject) with lockout deferred to D9. |
| **D9** | **Anti-lockout deferred.** Ship a cross-cutting, non-blocking "add a second factor" reminder when factor count < 2; diversity-aware nudge is a future refinement. | Lockout is an account problem across all factors, not TOTP-specific. The reminder is the simplest thing that helps; the full recovery kit is out of scope for now. |
| **D10** | **Magic-link URL is token-only** — drop `username` and `email`. | Completes the log-leak cleanup; the signed token resolves user and credential. |
| **D11** | **Audit `actor` = UUID**, derived label as adjunct; record factor+identifier pre-resolution and user id post-resolution in one event. | UUID is immutable (better than a renameable name); two-half event keeps attribution continuous across the resolve boundary. |

## Phased plan

Phases 1-6 are **additive** — `User.name` still exists while every consumer is
migrated off it. Phase 7 is the **destructive** drop, last, once nothing reads
the column. This is the safe strangler order, not a big-bang.

- **Phase 0 — this document.** Decisions digested (done: D1-D11).
- **Phase 1 — resolvers & derivation.** Add `resolve(identifier)` (credential
  chain) and `get_username` (derivation + masking helpers). Nothing breaks;
  both are new, unused until wired.
- **Phase 2 — auth ceremonies.** Rewire email/OTP/passkey/social ceremonies to
  resolve from the credential (found = signin, not-found = `signup_provision`
  + attach, all-or-nothing). Name stops being an auth input. Email first
  (resolver exists), then OTP, then social, then passkey.
- **Phase 3 — display & audit.** Migrate admin console, emails, audit, SCIM
  listing to `display_name` + per-surface masking; audit `actor` = UUID (D11).
- **Phase 4 — SCIM.** `userName` = derived view; chain-resolved filters and
  path resolution; creation mapping (D6); document `externalId` as join key.
- **Phase 5 — TOTP.** Rewire `totp_of` to credential-chain resolution; rework
  `totp/onboard` UUID-anchored; optional separate `subject` column.
- **Phase 6 — frontend.** Factor-first login (no name field at all);
  magic-link URL token-only (D10).
- **Phase 7 — drop the column.** Remove `User.name`, the unique constraint,
  `valid_username`, `user_rename`, and name from ceremony payloads/JWT claims.
  No migration — Janux is in-dev (D7). Verify nothing reads `name` first.
- **Phase 8 — two-factor nudge** (independent; can ship any time after Phase 3
  makes a factor inventory visible).
- **Phase 9 — discoverable/usernameless passkeys** (separate, bigger): the
  literal keyboard-free milestone. Login runs `userVerification: required`
  with no `allowCredentials`; the server maps the returned handle → `cred_id`
  (already the PK) → `user_id`. The data model supports it today; only the
  ceremony scoping changes.

### Phase 9 assessment — discoverable passkeys (2026-12-22)

Assessed against the code as it stands after Phases 1–8. Verdict: the data
model and the security boundary are ready; **two wire-level gaps in the
ceremony and one library limitation** stand between here and keyboard-free
login. None of them is architectural; all three are enumerable.

**What is already in place**

- `Passkey`'s PK **is** the `cred_id`, with `user_id` + `domain_id` + `active`
  on the row — the handle → cred_id → user_id mapping the plan describes needs
  no schema change.
- Both ceremony shapes already run `UserVerificationPolicy::Required` (hardcoded
  in webauthn-rs 0.5.5's passkey APIs), and the RP id / origin scoping is
  exact (`WebauthnBuilder::new(domain, origin)`).
- The login-flow cache (`LOGIN_CACHE`) binds the resolved account UUID and
  `verify` cross-checks the returned `cred_id` against the account's realm rows
  — the security boundary a discoverable flow keeps verbatim.
- webauthn-rs itself anticipates the flow: `AuthenticationState::
  set_allowed_credentials` exists for "resident key authentication flows where
  we need to inject the set of viable credentials **after** the client has sent
  us their public key credential and we identify the user" — exactly the
  discoverable shape.

**Gap 1 — the login challenge cannot express "no allow-list" today.**
`PublicKeyCredentialRequestOptions.allow_credentials` serializes unconditionally
(a plain `Vec`, no skip attribute), so `start_passkey_authentication(&[])` puts
`"allowCredentials": []` on the wire — which the WebAuthn spec reads as "no
credential acceptable", i.e. a rejection. Discoverable login needs the key
**absent**. Mitigation is small: janux already converts the challenge options to
JSON for the response, so dropping the key in a discoverable flow is surgery on
our own serialization, not the library's state machine (verification is driven
by the injected credential set, never by the wire list). The frontend's
`runLoginChallenge` must likewise omit the field instead of sending `[]`.

**Gap 2 — today's registrations are NOT discoverable.**
`start_passkey_registration` hardcodes `require_resident_key(false)`. Three
paths out: (a) the `resident-key-support` feature's
`start_attested_resident_key_registration` (upstream labels it "still in
development"); (b) driving the core builder directly with
`require_resident_key(true)` (the crate's Google-passkey variant does exactly
this, behind a feature gate); (c) **measure first** — the registration already
sets `cred_protect: UserVerificationRequired`, and some platform authenticators
create syncable/resident passkeys regardless of the policy. Step zero of any
implementation is an empirical spike: register through today's flow on macOS /
Windows / iOS / Android and inspect what the device stores.

**Gap 3 — the user handle.** Registration derives the RP user handle as
UUIDv5(identifier). A nameless, identifier-free signup needs a random UUIDv4
handle instead; the account remains anchored by the `cred_id` PK at `verify`
(the duplicate guard is unchanged).

**Migration & UX decisions (product, not code)**

- Existing credentials are server-scoped, so a discoverable-only login cannot
  find them: affected users must re-register, or both modes ship side by side
  (identifier-scoped login stays available — it is the secure, working default
  today).
- Discoverable credentials are bounded by authenticator storage (upstream's own
  docs warn about resident-key storage limits), and a device that lists the
  passkey learns an account exists for the RP — inherent to the UX, worth
  stating.

**Effort & recommendation.** Backend ~150–250 lines (request: optional
identifier + option-stripping discoverable challenge; verify: cred_id → row →
inject → finish; registration: resident-key path + UUIDv4 handle), frontend
~30 lines (optional subject, omitted allow-list), plus e2e coverage. The real
costs are the registration-side library decision and cross-platform empirical
validation — not the ceremony rewrite. Recommend splitting: **9a** = the
measurement spike (what do today's registrations produce? what does a stripped
challenge do in each browser?), **9b** = implementation + the migration call.
No earlier phase is blocked on any of it: the credential-first redesign is
complete and secure without discoverable login.

## Non-goals

- Auto-merging accounts by name or any other hint (invariant; hard problem 1).
- Building the full anti-lockout recovery kit now (deferred, D9).
- Diversity-aware second-factor selection (future refinement of D9).
- Making TOTP step-up-only — superseded: TOTP can found accounts (D8).

## Rejected alternatives

- **Optional username (the draft's stance).** Two populations, and every name
  machine (uniqueness-when-present, rename, charset gate, case-fold) stays
  alive. Rejected for full removal (D1).
- **Keep username required, add a passkey-only exception path.** Two account
  models, two ceremony shapes. The exception *is* the future.
- **Resolve-or-merge by name hint at signup.** Account-takeover vector; breaks
  the invariant. Linking is explicit and sudo-gated, never inferred.
- **Empty string `""` as an absent-name sentinel.** The second anonymous signup
  collides on `""`. (Moot after removal, but it is why NULL was never right.)
- **A per-tenant feature flag.** The rollout is additive-then-drop, not staged;
  a flag doubles ceremony code paths for no benefit.
- **TOTP subject = user-chosen handle.** Self-asserted; reintroduces the
  G-105/G-145 machinery and a username by another name. Rejected for a derived
  subject (D8).
- **TOTP subject = UUID for everyone.** Works but discards the more memorable
  email/mobile labels; the derived chain is strictly better. Rejected.
- **Email as the universal TOTP subject.** Janux treats email as one factor
  among many; email cannot be assumed to exist. Rejected.
- **Step-up-only TOTP (no TOTP-only accounts).** Rejected: the owner wants
  TOTP as a first-class factor and TOTP-only accounts to exist (D8, D9).

## Remaining open items

1. **Seed / admin creation without a name** — `user_create` + attach email
   (src/seed.rs:441-446 already attaches); confirm the seed config's `name`
   becomes a transient locator only, and decide the day-0 admin display (its
   seeded email covers it).
2. **Short-id prefix format** — for UUID-only display, pick the prefix length
   (UUIDv7's first 48 bits are a timestamp, so a prefix sorts chronologically).

## Reference index

| Anchor | What it pins |
|---|---|
| src/user.rs `User` | `#[unique(tenant_id, name)]`, `name: String` required, `id` UUIDv7 surrogate — column dropped in Phase 7 |
| src/user.rs `valid_username` | G-105 charset gate; deleted with the column |
| src/user.rs `user_create` / `user_rename` / `user` | G-145 case-fold choke points; name lookup replaced by `resolve` |
| src/user.rs `user_by_email` / `user_by_mobile` / `user_by_id` | the credential-chain resolvers `resolve` is built from |
| src/user.rs `signup_provision` | G-99: ceremony = proof-of-personhood for an identity; tenant `default_roles` set (default: `guest` floor) |
| src/db.rs `JwtData` | authorization keys off `user` UUID; `username` informational |
| src/email.rs `request` / `verify` | signin-vs-signup ceremony split; magic-link URL → token-only (D10) |
| src/email.rs `email_create_inner` | `Email` PK = `(tenant_id, email)`; cross-user attach refused; case-fold |
| src/otp.rs `OTP` / `OTP_FLOW_CACHE` | PK = `(mobile, tenant_id)`; H1 phone→username leak |
| src/passkey.rs `Passkey` / `request` / `verify` | PK = `cred_id`; unique-name race guard → credential PK (hard problem 2) |
| src/social.rs `OAuth2` | PK = `(provider_id, provider_user_id)` |
| src/totp.rs `Totp` | PK = `(user_id, domain_id, name)`; multiple entries per user → subject not stored in `name` |
| src/totp.rs `totp_of` | resolves via `self.user(name)` (src/totp.rs:164) → credential chain (D8) |
| src/totp.rs `onboard` / `VerifyTotpRequest` | username-keyed create-or-refuse → UUID-anchored (D8) |
| src/scim.rs `meta.location` / `resolve_path_user` | UUID-first path resolution (src/scim.rs:204-219); `userName eq` → chain-resolved (D5) |
| src/scim.rs create | attaches `emails[e].value` (src/scim.rs:504); email-shaped `userName` → verified Email (D6) |
| src/user.rs `external_id` | join key; stable as derived names shift (D5) |
| src/seed.rs | `user_create(admin)` + `email_create` (src/seed.rs:441-446); day-0 admin display |
| src/oidc.rs userinfo | resolves via `user_by_id`, `preferred_username` gated by `has_profile`, `sub` fallback; email oldest-by-`created_at` precedent (src/oidc.rs:3426-3431) |
| frontend/src/login/App.tsx | username → factor picker → verify; becomes factor-first, no name field (Phase 6) |