//! E2E tests: the ALTCHA captcha surface over HTTP.
//!
//! The captcha is a tenant opt-in (the `captcha_enabled` column on the tenant
//! record, flipped via the admin config API). These tests pin the contracts
//! WITHOUT solving any proof-of-work — the client-side solve lives in the
//! browser widget, and the verification itself is unit-tested in
//! `src/captcha.rs`:
//!
//! - the challenge dispenser issues a signed PoW challenge (the widget's
//!   `isChallengeValid` requires `parameters.{algorithm,nonce,salt,keyPrefix}`
//!   plus a `signature`),
//! - flipping the switch gates the shared sign-in/sign-up request ceremonies
//!   (email link, SMS OTP, TOTP onboarding) with a clean captcha error before
//!   any message dispatch,
//! - discovery advertises the tenant's state so the login page can render the
//!   widget.
//!
//! Leak safety: the tests run serially against the one shared server. The
//! switch is restored to OFF right after the gating assertions; a panic
//! mid-test could leave it ON, but no other e2e test submits a body to a gated
//! endpoint (the only `email/request` test there posts no body and never
//! reaches the gate), so nothing else can observe the leak.

use crate::fixtures::TestApiClient;

/// The challenge dispenser issues a signed PBKDF2 PoW challenge: the widget
/// validates `parameters.{algorithm,nonce,salt,keyPrefix}` and the server's
/// HMAC `signature` is what makes the issued parameters untamperable.
#[tokio::test]
async fn test_captcha_challenge_endpoint_issues_signed_challenge() {
    let base_url = super::shared_server().await;

    let resp = reqwest::Client::new()
        .get(format!(
            "{}/api/v1/auth/captcha/challenge",
            base_url.trim_end_matches('/')
        ))
        .header("Host", "localhost")
        .send()
        .await
        .expect("challenge request");

    assert_eq!(
        resp.status(),
        reqwest::StatusCode::OK,
        "the challenge dispenser is unauthenticated by design"
    );
    let body: serde_json::Value = resp.json().await.expect("json body");
    let params = &body["parameters"];
    assert_eq!(
        params["algorithm"],
        serde_json::json!("PBKDF2/SHA-256"),
        "challenge body: {body}"
    );
    assert!(
        params["nonce"].as_str().is_some_and(|s| !s.is_empty()),
        "challenge must carry a nonce: {body}"
    );
    assert!(
        params["salt"].as_str().is_some_and(|s| !s.is_empty()),
        "challenge must carry a salt: {body}"
    );
    assert!(
        params["keyPrefix"].as_str().is_some(),
        "challenge must carry the key prefix: {body}"
    );
    assert!(
        body["signature"].as_str().is_some_and(|s| !s.is_empty()),
        "challenge must be HMAC-signed: {body}"
    );
}

/// The opt-in round-trip: default OFF → admin flips it ON → discovery and the
/// gated ceremonies agree → admin flips it back OFF.
#[tokio::test]
async fn test_captcha_flag_roundtrip_and_request_gating() {
    let base_url = super::shared_server().await;
    let token = TestApiClient::admin_bearer_token().await;
    let client = reqwest::Client::new();
    let config_url = format!(
        "{}/api/v1/admin/captcha/config",
        base_url.trim_end_matches('/')
    );

    // Default state: OFF (captcha is an operator opt-in).
    let resp = client
        .get(&config_url)
        .header("Host", "localhost")
        .header("Authorization", format!("Bearer {token}"))
        .send()
        .await
        .expect("config get");
    assert_eq!(resp.status(), reqwest::StatusCode::OK);
    let body: serde_json::Value = resp.json().await.expect("json body");
    assert_eq!(
        body["data"]["captcha_enabled"],
        serde_json::json!(false),
        "captcha must default OFF: {body}"
    );

    // Flip ON.
    let resp = client
        .post(&config_url)
        .header("Host", "localhost")
        .header("Authorization", format!("Bearer {token}"))
        .json(&serde_json::json!({ "captcha_enabled": true }))
        .send()
        .await
        .expect("config set true");
    assert_eq!(
        resp.status(),
        reqwest::StatusCode::OK,
        "flip ON must succeed"
    );

    // Discovery advertises the state (the login page renders the widget from it).
    let resp = client
        .get(format!(
            "{}/.well-known/openid-configuration",
            base_url.trim_end_matches('/')
        ))
        .header("Host", "localhost")
        .send()
        .await
        .expect("discovery");
    let doc: serde_json::Value = resp.json().await.expect("json");
    assert_eq!(
        doc["janux_captcha_enabled"],
        serde_json::json!(true),
        "discovery must advertise the captcha opt-in: {doc}"
    );

    // The three gated ceremonies refuse a body-carrying request without a
    // captcha payload — BEFORE any message dispatch (email/OTP) or secret
    // minting (TOTP onboarding).
    let gated: [(&str, serde_json::Value, reqwest::StatusCode); 3] = [
        (
            "/api/v1/auth/email/request",
            serde_json::json!({ "email": "captcha-e2e@test.local" }),
            reqwest::StatusCode::BAD_REQUEST,
        ),
        (
            "/api/v1/auth/otp/request",
            serde_json::json!({ "name": "u", "mobile": "+8613800009999" }),
            reqwest::StatusCode::BAD_REQUEST,
        ),
        (
            "/api/v1/auth/totp/onboard",
            serde_json::json!({ "username": "captcha-e2e" }),
            reqwest::StatusCode::BAD_REQUEST,
        ),
    ];
    for (path, body, expected) in gated {
        let resp = client
            .post(format!("{}/{}", base_url.trim_end_matches('/'), path))
            .header("Host", "localhost")
            .json(&body)
            .send()
            .await
            .unwrap_or_else(|e| panic!("{path} request: {e}"));
        assert_eq!(
            resp.status(),
            expected,
            "{path} without a captcha must be refused: {body}"
        );
        let err: serde_json::Value = resp.json().await.expect("json body");
        let text = format!("{err}");
        assert!(
            text.contains("captcha"),
            "{path} refusal must name the captcha: {err}"
        );
    }

    // Restore OFF (see the module docs for why this is leak-safe).
    let resp = client
        .post(&config_url)
        .header("Host", "localhost")
        .header("Authorization", format!("Bearer {token}"))
        .json(&serde_json::json!({ "captcha_enabled": false }))
        .send()
        .await
        .expect("config set false");
    assert_eq!(resp.status(), reqwest::StatusCode::OK);

    let resp = client
        .get(&config_url)
        .header("Host", "localhost")
        .header("Authorization", format!("Bearer {token}"))
        .send()
        .await
        .expect("config get after restore");
    let body: serde_json::Value = resp.json().await.expect("json body");
    assert_eq!(
        body["data"]["captcha_enabled"],
        serde_json::json!(false),
        "the switch must be back OFF: {body}"
    );
}

/// The admin config surface is session-gated like every other `/admin/*`
/// route — an unauthenticated caller gets no read and no write.
#[tokio::test]
async fn test_captcha_admin_config_requires_session() {
    let base_url = super::shared_server().await;
    let client = reqwest::Client::new();
    let config_url = format!(
        "{}/api/v1/admin/captcha/config",
        base_url.trim_end_matches('/')
    );

    let resp = client
        .get(&config_url)
        .header("Host", "localhost")
        .send()
        .await
        .expect("config get anon");
    assert_eq!(
        resp.status(),
        reqwest::StatusCode::UNAUTHORIZED,
        "the captcha config read must fail closed without a session"
    );

    let resp = client
        .post(&config_url)
        .header("Host", "localhost")
        .json(&serde_json::json!({ "captcha_enabled": true }))
        .send()
        .await
        .expect("config set anon");
    assert_eq!(
        resp.status(),
        reqwest::StatusCode::UNAUTHORIZED,
        "the captcha config write must fail closed without a session"
    );
}
