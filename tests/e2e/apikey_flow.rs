//! E2E: an API key is a full session everywhere, *except* it may not mint
//! another API key.
//!
//! The policy decision: a long-lived API key is accepted
//! wherever a session is — including credential add/remove — because it is the
//! same principal with the same roles. The one refusal is **self-mint**: a key
//! that could mint a successor before its `exp` would escape its own lifetime
//! bound via an unbounded rotation chain, so `reject_if_apikey` blocks the
//! `api-key` endpoint when the presenter is itself an API key.

use crate::fixtures::TestApiClient;

/// A session may mint an API key, and the minted token carries the
/// `api_key+jwt` marker and an `access_token` to use as a Bearer credential.
#[tokio::test]
async fn session_mints_an_api_key() {
    let base_url = super::shared_server().await;
    let session = TestApiClient::admin_bearer_token().await;

    let url = format!("{}/api/v1/auth/api-key", base_url.trim_end_matches('/'));
    let resp = reqwest::Client::new()
        .post(&url)
        .header("Host", "localhost")
        .header("Authorization", format!("Bearer {session}"))
        .json(&serde_json::json!({ "lifetime_seconds": 3600, "label": "e2e-session-mint" }))
        .send()
        .await
        .expect("mint request");

    assert_eq!(
        resp.status(),
        reqwest::StatusCode::OK,
        "a session must be able to mint an API key"
    );
    let body: serde_json::Value = resp.json().await.expect("mint json body");
    assert_eq!(body["ok"], true, "mint body: {body}");
    assert_eq!(
        body["data"]["typ"].as_str(),
        Some("api_key+jwt"),
        "the minted key must carry the api_key+jwt marker"
    );
    assert!(
        body["data"]["access_token"].as_str().is_some(),
        "the minted key must include an access_token, got {body}"
    );
}

/// An API key presented to the mint endpoint is refused (403): a key that could
/// self-mint would escape its `exp` and live forever.
#[tokio::test]
async fn api_key_cannot_self_mint() {
    let base_url = super::shared_server().await;
    let session = TestApiClient::admin_bearer_token().await;
    let client = reqwest::Client::new();

    // 1. Mint an API key from the session.
    let url = format!("{}/api/v1/auth/api-key", base_url.trim_end_matches('/'));
    let resp = client
        .post(&url)
        .header("Host", "localhost")
        .header("Authorization", format!("Bearer {session}"))
        .json(&serde_json::json!({ "lifetime_seconds": 3600, "label": "e2e-self-mint-guard" }))
        .send()
        .await
        .expect("mint request");
    let body: serde_json::Value = resp.json().await.expect("mint json body");
    let api_key = body["data"]["access_token"]
        .as_str()
        .expect("a minted access_token");

    // 2. Present that API key to the mint endpoint → must be refused.
    let resp2 = client
        .post(&url)
        .header("Host", "localhost")
        .header("Authorization", format!("Bearer {api_key}"))
        .json(&serde_json::json!({ "lifetime_seconds": 3600 }))
        .send()
        .await
        .expect("self-mint request");

    assert_eq!(
        resp2.status(),
        reqwest::StatusCode::FORBIDDEN,
        "an API key must not be able to mint another API key"
    );
}

/// A minted key is listed through the registry as a non-secret projection and
/// can be revoked by its registry id; after revocation the list marks it
/// revoked, and revoking an unknown id is a clean 404 (not a 500).
#[tokio::test]
async fn list_and_revoke_a_minted_key() {
    let base_url = super::shared_server().await;
    let session = TestApiClient::admin_bearer_token().await;
    let client = reqwest::Client::new();
    let url = format!("{}/api/v1/auth/api-key", base_url.trim_end_matches('/'));
    let revoke_url = format!("{}/revoke", url);

    // 1. Mint a labelled key; the response carries its registry id.
    let mint = client
        .post(&url)
        .header("Host", "localhost")
        .header("Authorization", format!("Bearer {session}"))
        .json(&serde_json::json!({ "lifetime_seconds": 3600, "label": "e2e-key" }))
        .send()
        .await
        .expect("mint request");
    assert_eq!(mint.status(), reqwest::StatusCode::OK, "mint the key");
    let mint_body: serde_json::Value = mint.json().await.expect("mint json body");
    let key_id = mint_body["data"]["id"]
        .as_str()
        .expect("mint returns a registry id");

    // 2. List: the key appears, non-secret (no token field), active.
    let list = client
        .get(&url)
        .header("Host", "localhost")
        .header("Authorization", format!("Bearer {session}"))
        .send()
        .await
        .expect("list request");
    assert_eq!(
        list.status(),
        reqwest::StatusCode::OK,
        "a session may list its own keys"
    );
    let list_body: serde_json::Value = list.json().await.expect("list json body");
    let items = list_body["data"]["items"].as_array().expect("items array");
    let mine = items
        .iter()
        .find(|k| k["id"].as_str() == Some(key_id))
        .expect("the minted key is in the list");
    assert_eq!(mine["label"].as_str(), Some("e2e-key"));
    assert_eq!(mine["revoked"], false, "a fresh key is active");
    assert!(
        mine.get("access_token").is_none(),
        "the list never exposes the token itself"
    );

    // 3. Revoke by registry id.
    let revoke = client
        .post(&revoke_url)
        .header("Host", "localhost")
        .header("Authorization", format!("Bearer {session}"))
        .json(&serde_json::json!({ "id": key_id }))
        .send()
        .await
        .expect("revoke request");
    assert_eq!(
        revoke.status(),
        reqwest::StatusCode::OK,
        "revoking an owned key succeeds"
    );

    // 4. The key stays listed but is now marked revoked.
    let list2 = client
        .get(&url)
        .header("Host", "localhost")
        .header("Authorization", format!("Bearer {session}"))
        .send()
        .await
        .expect("list request");
    let list2_body: serde_json::Value = list2.json().await.expect("list json body");
    let items2 = list2_body["data"]["items"].as_array().expect("items array");
    let mine2 = items2
        .iter()
        .find(|k| k["id"].as_str() == Some(key_id))
        .expect("the key stays listed after revocation");
    assert_eq!(mine2["revoked"], true, "the list marks a revoked key");

    // 5. Revoking an unknown id is a clean 404, not a 500.
    let unknown = client
        .post(&revoke_url)
        .header("Host", "localhost")
        .header("Authorization", format!("Bearer {session}"))
        .json(&serde_json::json!({ "id": "00000000-0000-0000-0000-000000000000" }))
        .send()
        .await
        .expect("unknown-revoke request");
    assert_eq!(
        unknown.status(),
        reqwest::StatusCode::NOT_FOUND,
        "revoking an unknown id is a 404"
    );
}

/// An API key presented to the management endpoints (list / revoke) is refused,
/// just like self-mint: `reject_if_apikey` guards the whole `api-key` subtree.
#[tokio::test]
async fn api_key_cannot_manage_keys() {
    let base_url = super::shared_server().await;
    let session = TestApiClient::admin_bearer_token().await;
    let client = reqwest::Client::new();
    let url = format!("{}/api/v1/auth/api-key", base_url.trim_end_matches('/'));
    let revoke_url = format!("{}/revoke", url);

    // Mint a key to use as the (untrusted) presenter.
    let mint = client
        .post(&url)
        .header("Host", "localhost")
        .header("Authorization", format!("Bearer {session}"))
        .json(&serde_json::json!({ "lifetime_seconds": 3600, "label": "e2e-manage-guard" }))
        .send()
        .await
        .expect("mint request");
    let mint_body: serde_json::Value = mint.json().await.expect("mint json body");
    let api_key = mint_body["data"]["access_token"]
        .as_str()
        .expect("a minted token");

    // Both management verbs refuse an API-key presenter.
    let list = client
        .get(&url)
        .header("Host", "localhost")
        .header("Authorization", format!("Bearer {api_key}"))
        .send()
        .await
        .expect("list-as-key request");
    assert_eq!(
        list.status(),
        reqwest::StatusCode::FORBIDDEN,
        "an API key must not list keys"
    );
    let revoke = client
        .post(&revoke_url)
        .header("Host", "localhost")
        .header("Authorization", format!("Bearer {api_key}"))
        .json(&serde_json::json!({ "id": "00000000-0000-0000-0000-000000000000" }))
        .send()
        .await
        .expect("revoke-as-key request");
    assert_eq!(
        revoke.status(),
        reqwest::StatusCode::FORBIDDEN,
        "an API key must not revoke keys"
    );
}

/// An admin may list, mint, and revoke *another user's* API keys through the
/// `name`-targeted admin endpoints (the self-service `/auth/api-key` verbs are
/// session-scoped). A key minted for a target carries that user's identity and
/// is revocable by its registry id.
#[tokio::test]
async fn admin_manages_a_target_users_api_keys() {
    let base_url = super::shared_server().await;
    let session = TestApiClient::admin_bearer_token().await;
    let client = reqwest::Client::new();
    let base = base_url.trim_end_matches('/');
    let target = "e2e-target-user";

    // 1. Ensure a target user exists (a fresh create; ignored if the shared
    //    server already has it from a prior run in this process).
    let _ = client
        .post(format!("{base}/api/v1/admin/user/create"))
        .header("Host", "localhost")
        .header("Authorization", format!("Bearer {session}"))
        .json(&serde_json::json!({ "external_id": target }))
        .send()
        .await;

    // 2. Mint a key for the target through the admin endpoint.
    let mint = client
        .post(format!("{base}/api/v1/admin/api-key/mint"))
        .header("Host", "localhost")
        .header("Authorization", format!("Bearer {session}"))
        .json(&serde_json::json!({ "identifier": target, "lifetime_seconds": 3600, "label": "e2e-admin-mint" }))
        .send()
        .await
        .expect("admin mint request");
    assert_eq!(
        mint.status(),
        reqwest::StatusCode::OK,
        "an admin may mint a key for a target user"
    );
    let mint_body: serde_json::Value = mint.json().await.expect("admin mint body");
    assert_eq!(
        mint_body["data"]["typ"].as_str(),
        Some("api_key+jwt"),
        "the target key carries the api_key+jwt marker"
    );
    let key_id = mint_body["data"]["id"]
        .as_str()
        .expect("admin mint returns a registry id");

    // 3. List the target's keys through the admin endpoint (name-targeted).
    let list = client
        .post(format!("{base}/api/v1/admin/api-key/list"))
        .header("Host", "localhost")
        .header("Authorization", format!("Bearer {session}"))
        .json(&serde_json::json!({ "identifier": target }))
        .send()
        .await
        .expect("admin list request");
    assert_eq!(
        list.status(),
        reqwest::StatusCode::OK,
        "an admin may list a target user's keys"
    );
    let list_body: serde_json::Value = list.json().await.expect("admin list body");
    let items = list_body["data"]["items"].as_array().expect("items array");
    let mine = items
        .iter()
        .find(|k| k["id"].as_str() == Some(key_id))
        .expect("the target's minted key is listed");
    assert_eq!(mine["label"].as_str(), Some("e2e-admin-mint"));
    assert_eq!(mine["revoked"], false, "a fresh key is active");
    assert!(
        mine.get("access_token").is_none(),
        "the admin list never exposes the token itself"
    );

    // 4. Revoke the target's key through the admin endpoint.
    let revoke = client
        .post(format!("{base}/api/v1/admin/api-key/revoke"))
        .header("Host", "localhost")
        .header("Authorization", format!("Bearer {session}"))
        .json(&serde_json::json!({ "identifier": target, "id": key_id }))
        .send()
        .await
        .expect("admin revoke request");
    assert_eq!(
        revoke.status(),
        reqwest::StatusCode::OK,
        "an admin may revoke a target user's key"
    );

    // 5. After revocation the key stays listed but is now marked revoked.
    let list2 = client
        .post(format!("{base}/api/v1/admin/api-key/list"))
        .header("Host", "localhost")
        .header("Authorization", format!("Bearer {session}"))
        .json(&serde_json::json!({ "identifier": target }))
        .send()
        .await
        .expect("admin list request");
    let list2_body: serde_json::Value = list2.json().await.expect("admin list body");
    let items2 = list2_body["data"]["items"].as_array().expect("items array");
    let mine2 = items2
        .iter()
        .find(|k| k["id"].as_str() == Some(key_id))
        .expect("the key stays listed after revocation");
    assert_eq!(mine2["revoked"], true, "the admin list marks a revoked key");
}
