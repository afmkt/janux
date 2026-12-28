//! ALTCHA proof-of-work captcha for the sign-in/sign-up request ceremonies.
//!
//! Janux has ONE request endpoint per factor that serves BOTH sign-in and
//! sign-up — the database decides from the credential (an existing email /
//! mobile signs in, an unknown one provisions a nameless account). When a
//! tenant flips its `captcha_enabled` opt-in, those shared endpoints grow a
//! human-proof requirement:
//!
//! - `email/request` and `otp/request` — the message-dispatching factors.
//!   Sign-IN through them is gated so Janux cannot be used as an email/SMS
//!   flooding tool; sign-UP rides the same check, so every account created
//!   through email or SMS proves a human first.
//! - `totp/onboard` — the remaining account-creation path (a TOTP secret is
//!   minted server-side); gated for the same "sign-up always proves a human"
//!   rule.
//!
//! Passkey and social sign-in stay ungated: the authenticator / upstream IdP
//! already vouch for the human, and neither dispatches a message an attacker
//! could flood.
//!
//! # Protocol
//!
//! The `altcha` crate implements the ALTCHA PoW v2 wire protocol spoken by
//! the `altcha` web widget on the login page:
//!
//! 1. The widget fetches [`challenge`] (`GET /api/v1/auth/captcha/challenge`)
//!    and solves it in a Web Worker (PBKDF2/SHA-256, key-prefix search).
//! 2. The solved payload — base64 of `{challenge, solution}` — rides back in
//!    the request body's `captcha` field.
//! 3. [`verify`] re-derives the key from the submitted counter and checks the
//!    challenge's HMAC signature, so a client cannot tamper with the issued
//!    parameters (cost, key prefix) or forge a challenge.
//!
//! Challenges are signed with a per-process random secret and carry a short
//! expiry; nothing is stored server-side (stateless by design). A multi-replica
//! deployment must keep the secret stable across instances (or the ceremony
//! endpoints will reject challenges issued by a sibling) — single-instance is
//! the documented Janux topology.

use crate::db::Tenant;
use crate::server::ServerState;
use crate::tenant::TenantRecord;
use crate::utils::{ApiProblem, ApiResponse};
use altcha::{
    CreateChallengeOptions, Payload, VerifySolutionOptions, create_challenge, verify_solution,
};
use base64::Engine as _;
use salvo::prelude::*;
use serde::{Deserialize, Serialize};
use sha2::Digest as _;
use std::sync::LazyLock;

/// PBKDF2 iterations per derivation. The widget tries counters until the
/// derived key starts with the challenge's `key_prefix` (default `"00"` —
/// one byte, so ~256 attempts on average); 5k iterations per attempt keeps a
/// browser solve around a second while making bulk automation expensive.
const CHALLENGE_COST: u32 = 5_000;

/// Challenge lifetime in seconds. Long enough for a solve + the request that
/// carries it; short enough that a leaked payload cannot be replayed forever.
const CHALLENGE_TTL_SECS: i64 = 600;

/// The HMAC secret challenges are signed with. Per-process random: a restart
/// invalidates in-flight challenges (the widget simply refetches), which is
/// the intended failure mode. See the module docs for the multi-replica note.
static HMAC_SECRET: LazyLock<String> = LazyLock::new(|| {
    let mut bytes = [0u8; 32];
    rand::fill(&mut bytes);
    hex::encode(bytes)
});

fn hmac_secret() -> &'static str {
    &HMAC_SECRET
}

/// M-9: digests of solved challenges already consumed. ALTCHA verification
/// is stateless (an HMAC re-derivation), so without this a solved payload
/// replays on EVERY request for the challenge's TTL — one solve buys
/// unlimited captcha-free ceremonies. The TTL equals `CHALLENGE_TTL_SECS`:
/// a record is inserted while its challenge is still live, so it always
/// outlives the challenge it guards. Capacity is sized well above a
/// legitimate solve rate so flooding junk digests cannot evict a live one.
static CAPTCHA_CONSUMED: LazyLock<crate::cache::EphemCache<String, i64>> =
    LazyLock::new(|| {
        crate::cache::EphemCache::with_capacity(
            "captcha_consumed",
            Some(CHALLENGE_TTL_SECS as u64),
            100_000,
        )
    });

/// M-9: the deployment-level default for NEW tenants' `captcha_enabled`
/// column — set from config at startup (`captcha_default_enabled`, default
/// TRUE: dispatch ceremonies prove a human by default; toll fraud is the #1
/// cost attack on self-hosters). UNSET reads false: cold tooling and the
/// in-process test suites (which never load config) keep their explicit
/// opt-out posture. Existing rows keep their stored value — flipping the
/// default never surprises a running deployment.
static DEFAULT_ENABLED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

pub fn set_default_enabled(on: bool) {
    DEFAULT_ENABLED.store(on, std::sync::atomic::Ordering::Relaxed);
}

pub fn default_enabled() -> bool {
    DEFAULT_ENABLED.load(std::sync::atomic::Ordering::Relaxed)
}

impl Tenant {
    /// Whether the ALTCHA captcha is required for this tenant's sign-in/sign-up
    /// request ceremonies — the `captcha_enabled` column on its
    /// [`TenantRecord`] row. Default false: captcha is an operator opt-in,
    /// flipped via the admin API / console.
    pub async fn captcha_enabled(&mut self) -> bool {
        TenantRecord::get_by_id(&mut self.database, &self.name)
            .await
            .map(|r| r.captcha_enabled)
            .unwrap_or(false)
    }

    /// Flip the captcha switch for this tenant.
    pub async fn captcha_set_enabled(&mut self, enabled: bool) -> anyhow::Result<()> {
        TenantRecord::update_by_id(&self.name)
            .captcha_enabled(enabled)
            .exec(&mut self.database)
            .await?;
        Ok(())
    }
}

/// Read the tenant's captcha opt-in — step 1 of the two-step gate the request
/// handlers run. Callers hold a tenant guard here; the returned bool is owned,
/// so the guard can be dropped BEFORE [`verify`] runs (the PoW re-derivation
/// is CPU work and must not pin the tenant's write guard — the H6 discipline).
pub async fn required(tenant: &mut Tenant) -> bool {
    tenant.captcha_enabled().await
}

/// Verify a submitted ALTCHA payload — step 2 of the gate. `Err` carries the
/// reason to surface to the client ("captcha required" when the field is
/// absent, verification detail otherwise). Call this with NO tenant guard
/// held.
///
/// M-9: single-use. A payload that verifies is consumed (its digest recorded
/// in [`CAPTCHA_CONSUMED`]); replaying the SAME solved payload is refused.
/// Because verification is stateless, this is the only thing stopping one
/// solve from covering unlimited requests during the challenge TTL.
pub async fn verify(payload: Option<&str>) -> Result<(), String> {
    let Some(payload) = payload.map(str::trim).filter(|p| !p.is_empty()) else {
        return Err("captcha required".to_string());
    };
    // The widget posts base64 (btoa — standard alphabet, padded) of the JSON
    // `{challenge, solution}` pair.
    let bytes = base64::engine::general_purpose::STANDARD
        .decode(payload)
        .map_err(|_| "captcha payload is not valid base64".to_string())?;
    let parsed: Payload = serde_json::from_slice(&bytes)
        .map_err(|_| "captcha payload is not valid ALTCHA JSON".to_string())?;
    let result = verify_solution(VerifySolutionOptions::new(
        &parsed.challenge,
        &parsed.solution,
        hmac_secret().to_string(),
    ))
    .map_err(|e| format!("captcha verification failed: {e}"))?;
    if !result.verified {
        return Err("captcha verification failed".to_string());
    }
    // Consume: the first verify records the digest, a replay finds it already
    // recorded and is refused. `insert` is Err on a duplicate key — exactly
    // the replay case. The digest is over the decoded `{challenge, solution}`;
    // a replay posts the identical payload, so the digest matches.
    let key = format!("captcha:{}", hex::encode(sha2::Sha256::digest(&bytes)));
    match CAPTCHA_CONSUMED
        .insert(key, jiff::Timestamp::now().as_second())
        .await
    {
        Ok(()) => Ok(()),
        Err(_) => Err("captcha challenge already used".to_string()),
    }
}

#[endpoint(
    summary = "Issue an ALTCHA proof-of-work challenge",
    description = "Unauthenticated challenge dispenser for the login page's captcha \
        widget: returns a signed PBKDF2/SHA-256 PoW challenge the widget solves in a \
        Web Worker. Stateless — the solution rides back in the sign-in/sign-up \
        request's `captcha` field, where it is verified against the challenge's \
        HMAC signature. Rides its own per-IP rate limiter.",
    responses(
        (status_code = 200, description = "Signed PoW challenge (JSON) for the widget"),
        (status_code = 429, description = "Per-IP challenge budget exhausted", body = ApiProblem),
        (status_code = 500, description = "Challenge generation failed", body = ApiProblem),
    )
)]
pub async fn challenge(_req: &mut Request, _depot: &mut Depot, res: &mut Response) {
    let now = jiff::Timestamp::now().as_second();
    match create_challenge(CreateChallengeOptions {
        algorithm: "PBKDF2/SHA-256".to_string(),
        cost: CHALLENGE_COST,
        expires_at: Some(now + CHALLENGE_TTL_SECS),
        hmac_signature_secret: Some(hmac_secret().to_string()),
        ..Default::default()
    }) {
        Ok(issued) => {
            res.status_code(StatusCode::OK);
            res.render(Json(issued));
        }
        Err(e) => {
            res.status_code(StatusCode::INTERNAL_SERVER_ERROR);
            res.render(Json(ApiProblem::server_error(&format!(
                "captcha challenge generation failed: {e}"
            ))));
        }
    }
}

// ── Admin surface ───────────────────────────────────────────────────────────

#[derive(Debug, Serialize, Deserialize, ToSchema)]
pub struct CaptchaTenantConfig {
    /// Whether the tenant's sign-in/sign-up request ceremonies require a
    /// solved ALTCHA captcha. Required on update: the admin console
    /// read-modify-writes the whole document.
    pub captcha_enabled: bool,
}

#[endpoint(
    summary = "Read tenant captcha configuration",
    responses(
        (status_code = 200, description = "Current configuration", body = ApiResponse<CaptchaTenantConfig>),
        (status_code = 400, description = "Bad request", body = ApiProblem),
    )
)]
pub async fn config(req: &mut Request, depot: &mut Depot, res: &mut Response) {
    let state = depot
        .get_typed_mut::<ServerState>()
        .expect("ServerState not found");
    let domain = crate::utils::get_domain(req, state).unwrap_or("");
    let Some(mut tenant) = state.storage.tenant_by_domain(domain) else {
        res.status_code(StatusCode::BAD_REQUEST);
        res.render(Json(ApiProblem::not_found("Unknown domain")));
        return;
    };
    let cfg = CaptchaTenantConfig {
        captcha_enabled: tenant.captcha_enabled().await,
    };
    res.status_code(StatusCode::OK);
    res.render(Json(ApiResponse::ok(cfg)));
}

#[endpoint(
    summary = "Update tenant captcha configuration",
    request_body = CaptchaTenantConfig,
    responses(
        (status_code = 200, description = "Configuration updated", body = ApiResponse<()>),
        (status_code = 400, description = "Bad request", body = ApiProblem),
    )
)]
pub async fn set_config(req: &mut Request, depot: &mut Depot, res: &mut Response) {
    let Some(body) = crate::utils::extract::<CaptchaTenantConfig>(req, None).await else {
        res.status_code(StatusCode::BAD_REQUEST);
        res.render(Json(ApiProblem::validation_error(
            "Failed to parse request body",
        )));
        return;
    };
    let state = depot
        .get_typed_mut::<ServerState>()
        .expect("ServerState not found");
    let domain = crate::utils::get_domain(req, state).unwrap_or("");
    let Some(mut tenant) = state.storage.tenant_by_domain(domain) else {
        res.status_code(StatusCode::BAD_REQUEST);
        res.render(Json(ApiProblem::not_found("Unknown domain")));
        return;
    };
    if let Err(e) = tenant.captcha_set_enabled(body.captcha_enabled).await {
        res.status_code(StatusCode::BAD_REQUEST);
        res.render(Json(ApiProblem::validation_error(&e.to_string())));
        return;
    }
    res.status_code(StatusCode::OK);
    res.render(Json(ApiResponse::ok(())));
}

#[cfg(all(test, janux_internal_tests))]
mod tests {
    use super::*;
    use altcha::{SolveChallengeOptions, solve_challenge};

    /// Create a challenge with the module's secret, solve it, and return the
    /// base64 payload exactly as the widget would post it.
    ///
    /// (The local is `issued`, not `challenge`: the `#[endpoint]` macro leaves
    /// a unit struct named `challenge` in the parent module, and `use super::*`
    /// would turn `let challenge = …` into a path pattern against it.)
    fn solved_payload(cost: u32, expires_at: Option<i64>) -> String {
        let issued = create_challenge(CreateChallengeOptions {
            algorithm: "PBKDF2/SHA-256".to_string(),
            cost,
            expires_at,
            hmac_signature_secret: Some(hmac_secret().to_string()),
            ..Default::default()
        })
        .expect("challenge");
        let solution = solve_challenge(SolveChallengeOptions::new(&issued))
            .expect("solve ok")
            .expect("solution found");
        let payload = serde_json::json!({ "challenge": issued, "solution": solution });
        base64::engine::general_purpose::STANDARD.encode(serde_json::to_string(&payload).unwrap())
    }

    #[tokio::test]
    async fn a_solved_payload_verifies() {
        // cost 1 keeps the PoW search (≈256 derivations at the default
        // "00" key prefix) trivially fast while exercising the real path.
        let payload = solved_payload(1, None);
        assert!(verify(Some(&payload)).await.is_ok());
    }

    /// M-9: a solved payload is SINGLE-USE — the first verify consumes it, a
    /// replay of the identical payload is refused (the stateless ALTCHA check
    /// alone would let one solve cover unlimited requests for the TTL).
    #[tokio::test]
    async fn a_solved_payload_is_single_use() {
        let payload = solved_payload(1, None);
        assert!(verify(Some(&payload)).await.is_ok(), "first use verifies");
        assert_eq!(
            verify(Some(&payload)).await.unwrap_err(),
            "captcha challenge already used",
            "a replay of the same solved payload must be refused"
        );
    }

    #[tokio::test]
    async fn a_missing_or_empty_payload_is_rejected() {
        assert_eq!(verify(None).await.unwrap_err(), "captcha required");
        assert_eq!(verify(Some("")).await.unwrap_err(), "captcha required");
        assert_eq!(verify(Some("   ")).await.unwrap_err(), "captcha required");
    }

    #[tokio::test]
    async fn garbage_is_rejected() {
        assert!(verify(Some("not-base64!!")).await.is_err());
        assert!(
            verify(Some(
                &base64::engine::general_purpose::STANDARD.encode(b"{}")
            ))
            .await
            .is_err()
        );
        assert!(
            verify(Some(
                &base64::engine::general_purpose::STANDARD.encode(b"null")
            ))
            .await
            .is_err()
        );
    }

    #[tokio::test]
    async fn a_tampered_solution_is_rejected() {
        let payload = solved_payload(1, None);
        let bytes = base64::engine::general_purpose::STANDARD
            .decode(&payload)
            .unwrap();
        let mut parsed: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        // Bump the submitted counter while keeping the original derivedKey:
        // verification re-derives the key from the counter and requires the
        // submitted key to match, so the mismatch rejects the solution.
        parsed["solution"]["counter"] =
            serde_json::json!(parsed["solution"]["counter"].as_u64().unwrap() + 1);
        let tampered = base64::engine::general_purpose::STANDARD
            .encode(serde_json::to_string(&parsed).unwrap());
        assert!(verify(Some(&tampered)).await.is_err());
    }

    #[tokio::test]
    async fn a_tampered_challenge_is_rejected() {
        let payload = solved_payload(1, None);
        let bytes = base64::engine::general_purpose::STANDARD
            .decode(&payload)
            .unwrap();
        let mut parsed: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        // Weaken the issued cost / prefix: the HMAC signature no longer
        // matches the canonical parameters, so verification must fail.
        parsed["challenge"]["parameters"]["cost"] = serde_json::json!(1_000_000);
        let tampered = base64::engine::general_purpose::STANDARD
            .encode(serde_json::to_string(&parsed).unwrap());
        assert!(verify(Some(&tampered)).await.is_err());
    }

    #[tokio::test]
    async fn an_expired_challenge_is_rejected() {
        let past = jiff::Timestamp::now().as_second() - 60;
        let payload = solved_payload(1, Some(past));
        assert!(verify(Some(&payload)).await.is_err());
    }

    /// The tenant opt-in defaults CLOSED and round-trips through its setter
    /// (same posture as the DCR / self-service switches).
    #[tokio::test]
    async fn captcha_flag_defaults_closed_and_toggles() {
        let _ = crate::crypto::setup_encryption_key(&"0".repeat(64));
        let tmp = tempfile::tempdir().expect("tempdir");
        let storage = crate::db::Storage::init(tmp.path())
            .await
            .expect("storage init");
        storage.new_tenant("captcha-test").await.expect("tenant");
        let mut t = storage.tenant_by_id("captcha-test").unwrap();
        assert!(
            !t.captcha_enabled().await,
            "captcha must default closed — it is an operator opt-in"
        );
        t.captcha_set_enabled(true).await.expect("enable");
        assert!(t.captcha_enabled().await);
        t.captcha_set_enabled(false).await.expect("disable");
        assert!(!t.captcha_enabled().await);
    }
}
