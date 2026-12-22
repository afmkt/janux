# Ceremony policy layer: cross-cutting gates without per-factor iteration

> **Status: PROPOSED — recorded 2026-12-22 from a design discussion. No code
> written; nothing here is settled.** The owner will revisit after a round of
> manual testing of the current codebase — testing may surface new gates or
> new factors that change the shape below. The open items at the end are what
> the revisit must settle. This document records a proposal, not decisions.
>
> It is the policy-side sibling of [`credential-first-identity.md`](credential-first-identity.md):
> that document gave the *data model* a home (credentials as identity, names
> as derived views); this one proposes a home for *policy* (gates that apply
> across factors).

## The problem in one sentence

**A requirement that crosses factors — captcha, name removal, throttle
ordering, audit — must be implemented once per factor, because the code is
organized by mechanism (factor modules) while requirements are organized by
lifecycle and policy.**


## The evidence: the two features that motivated this

### Name removal (phases 1–7, culminating in 57ec8a6) — and why it went well

The deep parts of the ceremony already had chokepoints, so the *data-model*
change was absorbed and the per-factor work was payload plumbing:

- `signup_provision_nameless` (src/user.rs:343) — one signup path, every
  factor's "not found" branch calls it.
- `resolve` (src/user.rs:677) — one credential-chain identifier lookup.
- `authenticate_jwt_by_id` (src/db.rs:334) — one session-minting point; the
  deactivated-user boundary lives there ("cannot start a NEW session through
  any factor").

### Captcha (8b2bc5d) — the first *policy* change, and where it landed badly

- `captcha: Option<String>` added to **three separate request structs**
  (src/email.rs:342-348, src/otp.rs:248-254, src/totp.rs:673-678).
- A near-identical ~20-line gate block pasted into **three handlers**
  (src/email.rs:842-862, src/otp.rs:436-455, src/totp.rs:714-726), each
  commented *"same two-step discipline as email/request"* — copy-paste with a
  reference to the original.
- The same constraints re-derived three times: gate-before-throttle, read-flag-
  under-guard then verify-without-guard (the H6 discipline), tenant-optional
  handling.
- The decision of *which* factors are gated lives in **prose** — the
  `captcha.rs` module doc (src/captcha.rs:1-19) enumerates gated vs ungated
  endpoints. Prose is not enforcement: a new factor gets added, nobody reads
  that paragraph, and the gate silently does not apply. Nothing structural
  catches the omission.

## The diagnosis

Two axes are in play:

- **The code's axis** is mechanism: `email.rs`, `otp.rs`, `passkey.rs`,
  `totp.rs`, `social.rs`. Each module owns its whole handler — ceremony
  lifecycle included.
- **The requirement's axis** is lifecycle and policy: "the request ceremony
  must gate on captcha", "no flow takes a name", "captcha runs before the
  dispatch budget".

When the code's axis is perpendicular to the change's axis, every cross-cutting
requirement is shotgun surgery.

Sharper still: **"ceremony" is a first-class concept in the vocabulary — it
appears throughout the docs and comments — but there is no `Ceremony` construct
in the type system.** It lives in prose, so every change to it is a manual sweep
across N files.

And the asymmetry the two features exposed:

| Evolution kind | Home in the codebase? | Example | Outcome |
|---|---|---|---|
| Data-model | Yes — chokepoints (`signup_provision_nameless`, `resolve`, `authenticate_jwt_by_id`) | Drop `User.name` | Mostly absorbed; per-factor work was plumbing |
| Policy | **No** | Add captcha gate | Copy-paste ×3, prose enumeration, no enforcement that a new factor is covered |

The codebase anticipates data-model evolution and not policy evolution. This
document proposes giving policy evolution a home.

## The design

### Principle

**Organize the lifecycle once; let factors be strategies. Let policies key on
factor properties, not factor names.**

A cross-cutting requirement states a property; factors declare properties; the
gate applies where the property holds. A new factor inherits every applicable
policy by declaring itself — zero iteration over existing factors. This is the
direct answer to "requirements cross factors": the requirement stops naming
factors at all.

### 1. Property vocabulary — `FactorSpec`

```rust
/// What a request-side ceremony factor IS, in the terms policy speaks.
/// Neither side names the other: factors declare properties, policies match
/// on them. This is the `ceremony` concept finally living in the type system.
#[derive(Debug, Clone, Copy)]
pub struct FactorSpec {
    /// Stable route label — the conformance key ("email/request", ...).
    pub route: &'static str,
    /// Dispatches a message an attacker could flood (email, SMS).
    pub dispatches_message: bool,
    /// Can provision a new account (sign-up rides this same endpoint).
    pub creates_account: bool,
    /// An external party already vouched for the human — the passkey
    /// authenticator, the social IdP. No flood surface, nothing to gate.
    pub externally_vouched: bool,
}
```

The registry is central (`FactorSpec::ALL`) on purpose: conformance walks the
registry, so a factor missing from it is a test failure, not a silent gap.

| Factor | route | dispatches_message | creates_account | externally_vouched |
|---|---|---|---|---|
| Email magic link | `email/request` | ✓ | ✓ | — |
| SMS OTP | `otp/request` | ✓ | ✓ | — |
| TOTP onboard | `totp/onboard` | — | ✓ | — |
| Passkey | `passkey/request` | — | — | ✓ |
| Social | `social/request` | — | — | ✓ |

### 2. Policy as predicate

The captcha decision — currently prose in the `captcha.rs` module doc — becomes
one predicate over declared properties:

```rust
fn requires_captcha(spec: FactorSpec) -> bool {
    !spec.externally_vouched && (spec.dispatches_message || spec.creates_account)
}
```

Run against the table: email gated, otp gated, totp-onboard gated, passkey and
social exempt — reproducing the current per-factor decision **exactly**, but now
a new factor that declares `dispatches_message: true` inherits the gate for
free.

### 3. Gate layer — `src/ceremony/gates.rs`

Where the H6 discipline and the ordering rule live *once*, instead of being
re-derived in every handler with a "same as email/request" comment:

```rust
/// The captcha gate, in one place: read the tenant flag under a short guard,
/// verify the PoW with NO guard held (H6), and skip factors with no flood
/// surface or account-creation path (policy above).
pub async fn captcha(
    state: &ServerState,
    spec: FactorSpec,
    domain: &str,
    payload: Option<&str>,
) -> Result<(), String>;

/// The canonical pre-flight ORDER, encoded once so no handler can get it
/// wrong: human proof BEFORE the dispatch budget (a rejected captcha spends
/// no throttle). Each factor still builds its own throttle key (email address
/// vs mobile vs digits) — only the sequencing is shared.
pub async fn preflight(
    state: &ServerState,
    spec: FactorSpec,
    domain: &str,
    captcha_payload: Option<&str>,
    throttle_key: &str,
) -> Result<(), GateRejection>;
```

The verify/lockout gate stays per-factor for now: its key semantics differ
(mobile-keyed vs token-keyed). If manual testing surfaces ordering bugs there,
that is the signal to absorb it into `preflight` (open item 2).

### 4. Handler shrinkage

`otp/request`'s ~20-line block becomes a call. The response render stays the
factor's own for now, because `MobileResponse` and `EmailResponse` are still
distinct types:

```rust
if let Err(rejection) = crate::ceremony::gates::preflight(
    &state,
    FactorSpec::OTP_REQUEST,
    &domain,
    req_request.captcha.as_deref(),
    &format!("{domain}|mobile:{}", throttle_digits(&mobile)),
).await {
    let (status, msg) = rejection.split();   // 400 "captcha required" | 429
    res.status_code(status);
    res.render(Json(MobileResponse { ok: false, code: status.as_u16(), msg, jwt: None }));
    return;
}
```

The cross-factor change for captcha, end to end: **three struct fields → zero,
three copy-pasted blocks → three one-line calls, one prose decision → one
predicate.** The heterogeneity that remains — each factor's response type
(`MobileResponse` vs `EmailResponse` vs `ApiProblem`), each factor's throttle
key — is genuine and stays in the factor.

### 5. Conformance — the part that makes it hold

Structure alone does not close the "forgot a factor" hole; tests do. Two
invariants:

1. **Policy coverage** (behavioral; extends `tests/e2e/captcha_flow.rs`). For
   every spec in `FactorSpec::ALL`: POST the real endpoint with the tenant's
   captcha ENABLED and no payload. Gated factors must answer 400 "captcha
   required"; exempt factors must get past the gate. The prose list in
   `captcha.rs` becomes this loop — a new gated factor that forgets the call
   fails here and cannot ship as a silent gap.
2. **Registry completeness** (cheap). Every route mounted under the ceremony
   `limiter` in `router.rs` must appear in `FactorSpec::ALL` — a factor cannot
   exist in the router but be invisible to the registry (and therefore to the
   gate and the conformance walk).

## What this does NOT do (deliberately, for now)

- **No request envelope.** One wire shape for all ceremonies would let the gate
  run as a salvo *hoop* (framework-native enforcement) and unify the response
  types. But it is a wire change — a separate decision, and it changes the
  OpenAPI/SDK surface the SPA consumes. The gate layer above is envelope-ready:
  `preflight` takes `captcha_payload` and a throttle key, so when an envelope
  lands, a hoop extracts those two and calls the same function.
- **No full ceremony pipeline / `Factor` trait.** The factor heterogeneity
  (dispatch vs challenge vs redirect) is real; this shape captures the shared
  part without forcing a lowest-common-denominator trait. Revisit only if gates
  keep accreting.
- **No change to session issuance, resolve, or signup.** Those chokepoints are
  already right and stay untouched.

## Migration (strangler, in the house idiom)

Additive-then-delete, like credential-first phases 1–7:

1. Add `src/ceremony/` (`FactorSpec` + registry + `gates.rs`). Nothing breaks;
   unused until wired.
2. Move email's gate first (the reference ceremony); prove the conformance test
   passes against it.
3. Migrate otp → totp-onboard, deleting each copy-pasted block as its call site
   lands.
4. Passkey/social get registry rows (exempt) but no gate call — the registry and
   conformance test are what document *why* they are exempt, replacing the
   prose.
5. Only then trim the prose enumeration in `captcha.rs` to a pointer at the
   registry.

No wire change, no behavior change, no data migration. The whole thing is
additive until step 3's deletions, which are pure dedup.

## Open items (for the post-manual-testing revisit)

1. **Is `externally_vouched` the right exemption property?** Or will a tenant
   ever want passkey/social gated too (e.g. distrust of their own IdP)? The
   shape allows it — `requires_captcha` reads flags, it does not hardcode the
   factor list — but if exemption becomes tenant-configurable, the property may
   need to move from factor-declared to policy-computed.
2. **Should `preflight` absorb the verify/lockout gate?** Today it stays
   per-factor because the key semantics differ. Manual testing is the evidence
   source for whether to unify.
3. **Envelope / hoop enforcement** — wire decision, deferred. Cheap in-dev (no
   production), but it changes the OpenAPI/SDK surface; decide on its own merits.
4. **Which gates come next?** The design is only worth its cost if gates accrete
   (IP reputation, device binding, step-up policy are candidates). Manual
   testing may name the next gate; if it does not, keep the gate layer minimal
   (captcha + throttle only).
5. **Naming.** `FactorSpec` vs `Ceremony` vs something else — the type system
   finally needs the word the prose has been using. Pick deliberately; it will
   be load-bearing in every gate and test.


## A typical use case
Think about what happs when we add a new auth factor to Janux. Besides the factor specific logic, we also need to weave all the policy logic in.
This hard given the current structure. Ideally, we should have a clean protocol(trait + types + static data) for an auth factor. If the new auth
factor meet the protocol, everything else applis automatically. If the factor doesn't meet the protocol, a build error inform what and where goes
wrong.



## Reference index

| Anchor | What it pins |
|---|---|
| src/captcha.rs:1-19 | The prose enumeration of gated/ungated factors this design replaces with a predicate |
| src/captcha.rs:97-109 | `required` / `verify` — the two-step gate the gate layer wraps |
| src/email.rs:342-348, src/otp.rs:248-254, src/totp.rs:673-678 | The three `captcha` payload fields a uniform envelope would collapse |
| src/email.rs:842-862, src/otp.rs:436-455, src/totp.rs:714-726 | The three copy-pasted gate blocks `preflight` replaces |
| src/router.rs:228-234 | The ceremony `limiter` group — the route set the completeness test walks |
| src/user.rs:343, src/user.rs:677, src/db.rs:334 | The deep chokepoints that already exist (signup, resolve, session issuance) — untouched by this design |
| src/utils.rs:27 | `ApiProblem` — the response type a future envelope would unify with `EmailResponse`/`MobileResponse` |
| 8b2bc5d | The captcha commit — the motivating evidence |
| 57ec8a6 | Phase 7 name removal — the counter-example where chokepoints absorbed the change |
| tests/e2e/captcha_flow.rs | The conformance test's seed |


