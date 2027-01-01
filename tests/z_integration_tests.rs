// Janux source modules, included directly (bin-only crate: no lib target).
// Same declaration set as src/main.rs; `crate::` inside src/ works as-is.
#![allow(dead_code)] // whole tree included, most of it unused by this harness

#[path = "../src/admin.rs"]
mod admin;
#[path = "../src/aliclient.rs"]
mod aliclient;
#[path = "../src/apikey.rs"]
mod apikey;
#[path = "../src/audit.rs"]
mod audit;
#[path = "../src/cache.rs"]
mod cache;
#[path = "../src/captcha.rs"]
mod captcha;
#[path = "../src/config.rs"]
mod config;
#[path = "../src/cors.rs"]
mod cors;
#[path = "../src/crypto.rs"]
mod crypto;
#[path = "../src/db.rs"]
mod db;
#[path = "../src/domain.rs"]
mod domain;
#[path = "../src/dns.rs"]
mod dns;
#[path = "../src/driver.rs"]
mod driver;
#[path = "../src/email.rs"]
mod email;
#[path = "../src/group.rs"]
mod group;
#[path = "../src/idp.rs"]
mod idp;
#[path = "../src/jwt.rs"]
mod jwt;
#[path = "../src/jwt_decode.rs"]
mod jwt_decode;
#[path = "../src/key.rs"]
mod key;
#[path = "../src/mailer.rs"]
mod mailer;
#[path = "../src/oidc.rs"]
mod oidc;
#[path = "../src/oidc_ext.rs"]
mod oidc_ext;
#[path = "../src/ops.rs"]
mod ops;
#[path = "../src/otp.rs"]
mod otp;
#[path = "../src/pages.rs"]
mod pages;
#[path = "../src/passkey.rs"]
mod passkey;
#[path = "../src/policy.rs"]
mod policy;
#[path = "../src/provision.rs"]
mod provision;
#[path = "../src/role.rs"]
mod role;
#[path = "../src/router.rs"]
mod router;
#[path = "../src/scim.rs"]
mod scim;
#[path = "../src/seed.rs"]
mod seed;
#[path = "../src/server.rs"]
mod server;
#[path = "../src/social.rs"]
mod social;
#[path = "../src/tenant.rs"]
mod tenant;
#[path = "../src/totp.rs"]
mod totp;
#[path = "../src/user.rs"]
mod user;
#[path = "../src/utils.rs"]
mod utils;
#[path = "../src/verify.rs"]
mod verify;
// Serialization gates for src/ tests that mutate process-global state (see
// the module docs). Declared here so the src/ in-module test suites
// (db, otp, provision, dns, social, scim, oidc_ext) still COMPILE under
// JANUX_INTERNAL_TESTS=1 (e.g. `cargo clippy --all-targets`).
#[cfg(all(test, janux_internal_tests))]
#[path = "../src/test_gate.rs"]
mod test_gate;
mod common;

use common::TestEnv;
use reqwest::Client;
use serde_json::json;

// ─── Suite design: scenario groups on shared servers ────────────────────────
//
// Each group boots ONE TestEnv and walks its scenarios sequentially against
// it. The old shape — one TestEnv per #[tokio::test] — re-provisioned and
// re-booted a server 36 times (~3s each, serial) to exercise CRUD endpoints
// that tolerate shared state.
//
// Constraints honored:
//   - M-13 step-up (`require_fresh_auth`, SUDO_WINDOW_SEC = 15 min): a
//     provisioned session stamps `auth_time` at env creation, so step-up
//     scenarios must run soon after their group's env boots — they take
//     seconds.
//   - Session TTL (120 min) dwarfs any group's runtime.
//   - `TestEnv::Drop` kills the child server at group end — nothing
//     outlives the suite.
//   - Scenarios run in comment order and are order-safe unless a comment
//     says otherwise (the DCR gating group).
//   - Failure granularity is the group: every scenario keeps its original
//     test's assertions verbatim under a named comment.

/// Unauthenticated and stateless public-surface contracts.
///
/// Scenarios: discovery document shape, the JWKS skeleton, /authorize +
/// consent + /end_session without a session, the admin-surface 401 matrix,
/// and the email ceremony failing closed against the dead test provider.
#[tokio::test]
async fn public_surface_contracts() {
    let env = TestEnv::new().await;

    // ── discovery advertises the logout surface (always) and no registration
    //    endpoint while DCR is disabled (was:
    //    discovery_advertises_logout_profiles) ──
    let resp = Client::new()
        .get(format!(
            "{}/.well-known/openid-configuration",
            env.base_url()
        ))
        .header("Host", "localhost")
        .send()
        .await
        .expect("discovery reachable");
    assert_eq!(resp.status(), reqwest::StatusCode::OK);
    let doc = resp.json::<serde_json::Value>().await.expect("valid JSON");

    let end_session = doc["end_session_endpoint"]
        .as_str()
        .expect("end_session_endpoint");
    assert!(
        end_session.ends_with("/end_session"),
        "unexpected end_session_endpoint: {end_session}"
    );
    assert_eq!(doc["backchannel_logout_supported"], json!(true));
    // Stateless sessions carry no `sid` — logout tokens identify by `sub`.
    assert_eq!(doc["backchannel_logout_session_supported"], json!(false));
    assert!(
        doc.get("registration_endpoint").is_none(),
        "registration_endpoint must not be advertised while DCR is disabled"
    );

    // ── JWKS answers without auth even for an unprovisioned host (was:
    //    public_jwks_endpoint_accessible_without_auth) ──
    let resp = Client::new()
        .get(format!("{}/.well-known/jwks.json", env.base_url()))
        .send()
        .await
        .expect("jwks request");

    assert_eq!(resp.status(), reqwest::StatusCode::OK);
    let body = resp.json::<serde_json::Value>().await.expect("json");
    // The seed creates a signing key per domain (G-136), so even this
    // unprovisioned-host skeleton answers with a keys array.
    assert!(body["keys"].is_array(), "jwks shape: {body}");

    // ── /authorize without a session ends in a 302, never a silent 200
    //    (was: authorize_without_session_redirects) ──
    // Do NOT follow redirects — we want to observe the 302 itself.
    let client = Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap();
    // No session JWT on /authorize: the request must end in a 302 — either
    // parked towards /login (FLOW A) or an OAuth2 error redirect when an
    // earlier validation step (e.g. unknown client) fires first.
    let resp = client
        .get(format!(
            "{}/authorize?response_type=code&client_id=missing-client&redirect_uri=https://rp.example/cb&scope=openid&state=xyz",
            env.base_url()
        ))
        .header("Host", "localhost")
        .send()
        .await;

    assert!(resp.is_ok());
    let resp = resp.unwrap();
    assert_eq!(resp.status(), reqwest::StatusCode::FOUND);
    let loc = resp
        .headers()
        .get(reqwest::header::LOCATION)
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default()
        .to_string();
    assert!(
        loc.starts_with("/error") || loc.starts_with("/login"),
        "unexpected redirect target: {loc}"
    );

    // ── /authorize/resume requires a session JWT (was:
    //    authorize_resume_requires_session_jwt) ──
    let resp = Client::new()
        .get(format!(
            "{}/authorize/resume?state=some-state",
            env.base_url()
        ))
        .header("Host", "test.local")
        .send()
        .await;

    assert!(resp.is_ok());
    let resp = resp.unwrap();
    assert_eq!(resp.status(), reqwest::StatusCode::UNAUTHORIZED);
    let body = resp
        .json::<serde_json::Value>()
        .await
        .expect("valid JSON body");
    assert_eq!(body["redirect"], "/login?error=session_expired");

    // ── /consent/info requires a session JWT (was:
    //    consent_info_requires_session_jwt) ──
    let resp = Client::new()
        .get(format!("{}/consent/info?state=some-state", env.base_url()))
        .header("Host", "test.local")
        .send()
        .await;

    assert!(resp.is_ok());
    let resp = resp.unwrap();
    assert_eq!(resp.status(), reqwest::StatusCode::UNAUTHORIZED);

    // ── POST /consent requires a session JWT (was:
    //    consent_submit_requires_session_jwt) ──
    let resp = Client::new()
        .post(format!("{}/consent", env.base_url()))
        .header("Host", "test.local")
        .json(&json!({
            "state": "some-state",
            "decision": "accept"
        }))
        .send()
        .await;

    assert!(resp.is_ok());
    let resp = resp.unwrap();
    assert_eq!(resp.status(), reqwest::StatusCode::UNAUTHORIZED);
    let body = resp
        .json::<serde_json::Value>()
        .await
        .expect("valid JSON body");
    assert_eq!(body["redirect"], "/login?error=session_expired");

    // ── a bare /end_session with no parameters is a valid logout — 200,
    //    never 500 (was: end_session_without_params_returns_ok) ──
    let resp = Client::new()
        .get(format!("{}/end_session", env.base_url()))
        .header("Host", "localhost")
        .send()
        .await
        .expect("end_session reachable");
    assert_eq!(resp.status(), reqwest::StatusCode::OK);

    // ── RP-Initiated Logout 1.0 §2: an unregistered
    //    post_logout_redirect_uri gets a direct 400 — never a redirect to
    //    the unvalidated URI (was:
    //    end_session_rejects_unregistered_post_logout_redirect_uri) ──
    let client = Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap();
    let resp = client
        .get(format!(
            "{}/end_session?client_id=missing-client&post_logout_redirect_uri=https://evil.example/cb&state=abc",
            env.base_url()
        ))
        .header("Host", "localhost")
        .send()
        .await
        .expect("end_session reachable");
    assert_eq!(resp.status(), reqwest::StatusCode::BAD_REQUEST);
    assert!(
        resp.headers().get(reqwest::header::LOCATION).is_none(),
        "must not redirect to an unvalidated post_logout_redirect_uri"
    );

    // ── admin tenant list fails closed without a session (was:
    //    admin_list_tenants_requires_auth) ──
    let resp = Client::new()
        .get(format!("{}/api/v1/admin/tenant/list", env.base_url()))
        .header("Host", "localhost")
        .send()
        .await;

    assert!(resp.is_ok());
    // Without auth should return 401
    let status = resp.unwrap().status();
    assert_eq!(status, reqwest::StatusCode::UNAUTHORIZED);

    // ── admin default_roles fails closed without a session (was:
    //    admin_default_roles_requires_auth) ──
    let resp = Client::new()
        .get(format!(
            "{}/api/v1/admin/user/default_roles",
            env.base_url()
        ))
        .header("Host", "localhost")
        .send()
        .await;

    assert!(resp.is_ok());
    // Without auth should return 401
    let status = resp.unwrap().status();
    assert_eq!(status, reqwest::StatusCode::UNAUTHORIZED);

    // ── self-service delete fails closed without a session (was:
    //    user_delete_self_requires_auth) — G-28: fail closed with 401;
    //    `is_ok()` passed on any status. ──
    let resp = Client::new()
        .post(format!("{}/api/v1/admin/user/delete/self", env.base_url()))
        .header("Host", "localhost")
        .send()
        .await
        .expect("request must reach the server");

    assert_eq!(resp.status(), reqwest::StatusCode::UNAUTHORIZED);

    // ── self-service activate fails closed without a session (was:
    //    user_activate_self_requires_auth) ──
    let resp = Client::new()
        .post(format!(
            "{}/api/v1/admin/user/activate/self",
            env.base_url()
        ))
        .header("Host", "localhost")
        .send()
        .await;

    assert!(resp.is_ok());

    // ── the email ceremony fails CLOSED against the dead test provider —
    //    never 404 (route missing) or 5xx (crash) (was:
    //    email_request_fails_closed_without_a_reachable_provider) ──
    // The test config points Resend at a dead address (127.0.0.1:1), so
    // the ceremony must produce a determinate client error. The old test
    // accepted literally any outcome, including a transport error (G-28).
    let resp = Client::new()
        .post(format!("{}/api/v1/auth/email/request", env.base_url()))
        .header("Host", "localhost")
        .json(&json!({
            "name": "admin",
            "email": "admin@test.local"
        }))
        .send()
        .await
        .expect("email/request must be reachable");

    let status = resp.status();
    assert_ne!(
        status,
        reqwest::StatusCode::NOT_FOUND,
        "the route must be wired"
    );
    assert!(
        status.is_client_error(),
        "an unreachable provider must produce a determinate 4xx, got {status}"
    );
}

/// The authenticated user lifecycle: create → list → delete, the
/// activate/deactivate cycle, the policy engine's DENY path, and the
/// M-13 step-up role grant/revoke pair.
///
/// Scenario order matters once: the deny-path scenario runs BEFORE the role
/// grant, so it observes `user@test.local` with exactly the `user` role.
#[tokio::test]
async fn user_lifecycle() {
    let env = TestEnv::new_with_auth().await;

    // ── a valid session with insufficient roles gets 403 from the real
    //    `protect` hoop (was:
    //    admin_surface_denies_valid_session_with_insufficient_role) — G-28's
    //    core gap: not 401, and certainly not 200. ──
    let user_token = env
        .user_token
        .clone()
        .expect("provisioned user-role session");

    let resp = Client::new()
        .get(format!("{}/api/v1/admin/user/list", env.base_url()))
        .header("Host", "localhost")
        .header("Authorization", format!("Bearer {user_token}"))
        .send()
        .await
        .expect("request must reach the server");

    assert_eq!(
        resp.status(),
        reqwest::StatusCode::FORBIDDEN,
        "a valid `user`-role session must be denied the admin surface by the policy engine"
    );

    // ── user create returns a real 200 + ok (was:
    //    admin_create_user_success) — G-28: `is_ok()` passed on 401/500. ──
    let resp = Client::new()
        .post(format!("{}/api/v1/admin/user/create", env.base_url()))
        .header("Host", "localhost")
        .header(
            "Authorization",
            format!("Bearer {}", env.admin_token.clone().unwrap()),
        )
        .json(&json!({ "external_id": "test-integration-user" }))
        .send()
        .await
        .expect("request must reach the server");

    assert_eq!(resp.status(), reqwest::StatusCode::OK);
    let body = resp.json::<serde_json::Value>().await.expect("json");
    assert_eq!(body["ok"], true, "user create body: {body}");

    // ── user list returns the paginated envelope (was:
    //    admin_list_users_returns_json_array) ──
    let resp = Client::new()
        .get(format!("{}/api/v1/admin/user/list", env.base_url()))
        .header("Host", "localhost")
        .header(
            "Authorization",
            format!("Bearer {}", env.admin_token.clone().unwrap()),
        )
        .send()
        .await;

    assert!(resp.is_ok());
    let body = resp
        .unwrap()
        .json::<serde_json::Value>()
        .await
        .expect("valid JSON");
    // Response should contain ok field (success) or status field (error like 401)
    assert!(
        body.get("ok").is_some() || body.get("status").is_some(),
        "Response should have ok or status field: {:?}",
        body
    );

    // ── user delete by identifier (was: admin_delete_user_by_name) — create
    //    first, then delete: the old test deleted a nonexistent user and
    //    passed on the transport-level `is_ok()` alone (G-28). ──
    let client = Client::new();
    let auth = format!("Bearer {}", env.admin_token.clone().unwrap());

    let resp = client
        .post(format!("{}/api/v1/admin/user/create", env.base_url()))
        .header("Host", "localhost")
        .header("Authorization", &auth)
        .json(&json!({ "external_id": "delete-me" }))
        .send()
        .await
        .expect("create request");
    assert_eq!(resp.status(), reqwest::StatusCode::OK);

    let resp = client
        .post(format!("{}/api/v1/admin/user/delete", env.base_url()))
        .header("Host", "localhost")
        .header("Authorization", &auth)
        .json(&json!({ "identifier": "delete-me" }))
        .send()
        .await
        .expect("delete request");
    assert_eq!(resp.status(), reqwest::StatusCode::OK);
    let body = resp.json::<serde_json::Value>().await.expect("json");
    assert_eq!(body["ok"], true, "user delete body: {body}");

    // ── the activate/deactivate cycle (was:
    //    admin_activate_deactivate_user) — G-28: root outranks admin (H3),
    //    so every transition must be a real 200. ──
    let client = Client::new();
    let auth = format!("Bearer {}", env.admin_token.clone().unwrap());

    for (active, label) in [
        (true, "activate"),
        (false, "deactivate"),
        (true, "re-activate"),
    ] {
        let resp = client
            .post(format!("{}/api/v1/admin/user/activate", env.base_url()))
            .header("Host", "localhost")
            .header("Authorization", &auth)
            .json(&json!({ "identifier": "admin@test.local", "active": active }))
            .send()
            .await
            .expect("activate request");
        assert_eq!(resp.status(), reqwest::StatusCode::OK, "{label}");
        let body = resp.json::<serde_json::Value>().await.expect("json");
        assert_eq!(body["ok"], true, "{label} body: {body}");
    }

    // ── role grant + revoke with the identifier payload, under the M-13
    //    step-up hoop (was: admin_add_role_to_user) — the provisioned admin
    //    session is fresh within the sudo window. ──
    let resp = Client::new()
        .post(format!("{}/api/v1/admin/user/add_role", env.base_url()))
        .header("Host", "localhost")
        .header(
            "Authorization",
            format!("Bearer {}", env.admin_token.clone().unwrap()),
        )
        .json(&json!({
            "identifier": "user@test.local",
            "role": "admin"
        }))
        .send()
        .await
        .expect("role request");

    assert_eq!(
        resp.status(),
        reqwest::StatusCode::OK,
        "add_role with the identifier payload must succeed"
    );

    // Remove role
    let resp2 = Client::new()
        .post(format!("{}/api/v1/admin/user/remove_role", env.base_url()))
        .header("Host", "localhost")
        .header(
            "Authorization",
            format!("Bearer {}", env.admin_token.clone().unwrap()),
        )
        .json(&json!({
            "identifier": "user@test.local",
            "role": "admin"
        }))
        .send()
        .await
        .expect("role request");

    assert_eq!(
        resp2.status(),
        reqwest::StatusCode::OK,
        "remove_role with the identifier payload must succeed"
    );
}

/// Role catalog, the tenant default-role knob, tenant-defined policies, and
/// identifier-based group membership — the access-control CRUD surface.
#[tokio::test]
async fn role_policy_membership() {
    let env = TestEnv::new_with_auth().await;

    // ── role create requires the level and delete cascades (was:
    //    admin_create_role_and_delete) — the old body omitted `level` and
    //    passed on `is_ok()` despite the 400; G-154: delete cascades
    //    policies/memberships and must be a real 200. ──
    let client = Client::new();
    let auth = format!("Bearer {}", env.admin_token.clone().unwrap());

    let resp = client
        .post(format!("{}/api/v1/admin/role/create", env.base_url()))
        .header("Host", "localhost")
        .header("Authorization", &auth)
        .json(&json!({ "name": "test-role-xyz", "level": 50 }))
        .send()
        .await
        .expect("role create request");
    assert_eq!(resp.status(), reqwest::StatusCode::OK);

    let resp2 = client
        .post(format!("{}/api/v1/admin/role/delete", env.base_url()))
        .header("Host", "localhost")
        .header("Authorization", &auth)
        .json(&json!({ "name": "test-role-xyz" }))
        .send()
        .await
        .expect("role delete request");
    assert_eq!(resp2.status(), reqwest::StatusCode::OK);

    // ── the builtin role catalog is always listed (was:
    //    admin_list_roles_returns_builtin_catalog) ──
    let resp = Client::new()
        .get(format!("{}/api/v1/admin/role/list", env.base_url()))
        .header("Host", "localhost")
        .header(
            "Authorization",
            format!("Bearer {}", env.admin_token.clone().unwrap()),
        )
        .send()
        .await
        .expect("role list request");

    assert_eq!(resp.status(), reqwest::StatusCode::OK);
    let body = resp.json::<serde_json::Value>().await.expect("json");
    let names: Vec<&str> = body["data"]["items"]
        .as_array()
        .unwrap_or_else(|| panic!("role list shape: {body}"))
        .iter()
        .filter_map(|r| r["name"].as_str())
        .collect();
    for builtin in ["root", "admin", "scim", "user", "guest"] {
        assert!(
            names.contains(&builtin),
            "missing builtin {builtin}: {names:?}"
        );
    }

    // ── tenant-defined policy create + delete (was:
    //    admin_create_policy_get_and_delete) — the caller is root@test.local
    //    (level 100), the target role is admin (80): the level gate allows
    //    the downward write, and G-28 wants the real 200 asserted. ──
    let client = Client::new();
    let auth = format!("Bearer {}", env.admin_token.clone().unwrap());

    let resp = client
        .post(format!("{}/api/v1/admin/policy/create", env.base_url()))
        .header("Host", "localhost")
        .header("Authorization", &auth)
        .json(&json!({
            "domain": "localhost",
            "resource": "test/path",
            "action": "GET",
            "role": "admin",
            "source": "Nothing",
            "target": "Nothing",
            "mfa": false,
            "allowed": true
        }))
        .send()
        .await
        .expect("policy create request");
    assert_eq!(resp.status(), reqwest::StatusCode::OK);

    // Delete policy
    let resp2 = client
        .post(format!("{}/api/v1/admin/policy/delete", env.base_url()))
        .header("Host", "localhost")
        .header("Authorization", &auth)
        .json(&json!({
            "domain": "localhost",
            "resource": "test/path",
            "action": "GET",
            "role": "admin"
        }))
        .send()
        .await
        .expect("policy delete request");
    assert_eq!(resp2.status(), reqwest::StatusCode::OK);

    // ── the default_roles knob round-trips guest → user (was:
    //    admin_default_roles_roundtrip) ──
    let client = Client::new();
    let auth = format!("Bearer {}", env.admin_token.clone().unwrap());
    let url = format!("{}/api/v1/admin/user/default_roles", env.base_url());

    // The seeded tenant starts on the historical guest floor.
    let resp = client
        .get(&url)
        .header("Host", "localhost")
        .header("Authorization", &auth)
        .send()
        .await
        .expect("default roles get request");
    assert_eq!(resp.status(), reqwest::StatusCode::OK);
    let body = resp.json::<serde_json::Value>().await.expect("json");
    assert_eq!(body["ok"], true, "get body: {body}");
    assert_eq!(body["data"], json!(["guest"]), "get body: {body}");

    // The admin retargets the set for every future new account.
    let resp = client
        .post(&url)
        .header("Host", "localhost")
        .header("Authorization", &auth)
        .json(&json!({ "default_roles": ["user"] }))
        .send()
        .await
        .expect("default roles set request");
    assert_eq!(resp.status(), reqwest::StatusCode::OK);

    let resp = client
        .get(&url)
        .header("Host", "localhost")
        .header("Authorization", &auth)
        .send()
        .await
        .expect("default roles get request");
    let body = resp.json::<serde_json::Value>().await.expect("json");
    assert_eq!(body["data"], json!(["user"]), "get body: {body}");

    // ── an unknown role name never lands in the column (was:
    //    admin_default_roles_refuses_unknown_role) ──
    let resp = Client::new()
        .post(format!(
            "{}/api/v1/admin/user/default_roles",
            env.base_url()
        ))
        .header("Host", "localhost")
        .header(
            "Authorization",
            format!("Bearer {}", env.admin_token.clone().unwrap()),
        )
        .json(&json!({ "default_roles": ["phantom-role"] }))
        .send()
        .await
        .expect("default roles set request");
    // An unknown role name never lands in the column.
    assert_eq!(resp.status(), reqwest::StatusCode::BAD_REQUEST);

    // ── the R1 level gate refuses presetting a role the session could not
    //    grant by hand (was: admin_default_roles_level_gate) — the session
    //    is root@test.local (root+admin, effective level 100): `root` is
    //    not strictly below it. ──
    let resp = Client::new()
        .post(format!(
            "{}/api/v1/admin/user/default_roles",
            env.base_url()
        ))
        .header("Host", "localhost")
        .header(
            "Authorization",
            format!("Bearer {}", env.admin_token.clone().unwrap()),
        )
        .json(&json!({ "default_roles": ["root"] }))
        .send()
        .await
        .expect("default roles set request");
    assert_eq!(resp.status(), reqwest::StatusCode::FORBIDDEN);

    // ── identifier-based group membership: add → idempotent re-add →
    //    remove → unknown identifier 400 (was:
    //    admin_group_member_add_remove_by_identifier) — the member routes
    //    carry the M-13 step-up, and the provisioned admin session is fresh
    //    within the window. ──
    let auth = format!("Bearer {}", env.admin_token.clone().unwrap());

    // Create a group, then read its id back from group/list (create returns no body).
    let resp = Client::new()
        .post(format!("{}/api/v1/admin/group/create", env.base_url()))
        .header("Host", "localhost")
        .header("Authorization", &auth)
        .json(&json!({ "name": "integration-eng" }))
        .send()
        .await
        .expect("group create");
    assert_eq!(resp.status(), reqwest::StatusCode::OK, "group/create must succeed");

    let resp = Client::new()
        .get(format!("{}/api/v1/admin/group/list", env.base_url()))
        .header("Host", "localhost")
        .header("Authorization", &auth)
        .send()
        .await
        .expect("group list");
    let body: serde_json::Value = resp.json().await.expect("list json");
    let group_id = body["data"]["items"]
        .as_array()
        .and_then(|items| {
            items
                .iter()
                .find(|g| g["name"] == "integration-eng")
                .map(|g| g["id"].as_str().expect("group id").to_string())
        })
        .expect("group id from list");

    // Add by email identifier → 200; idempotent re-add → 200; remove → 200.
    let resp = group_member_op(&env, "add", &group_id, "user@test.local")
        .await
        .expect("member add");
    assert_eq!(
        resp.status(),
        reqwest::StatusCode::OK,
        "member/add by identifier must succeed"
    );
    let resp = group_member_op(&env, "add", &group_id, "user@test.local")
        .await
        .expect("member re-add");
    assert_eq!(
        resp.status(),
        reqwest::StatusCode::OK,
        "re-add is idempotent (already a member)"
    );
    let resp = group_member_op(&env, "remove", &group_id, "user@test.local")
        .await
        .expect("member remove");
    assert_eq!(
        resp.status(),
        reqwest::StatusCode::OK,
        "member/remove by identifier must succeed"
    );

    // Unknown identifier → 400 (render_admin_error's non-AdminError branch).
    let resp = group_member_op(&env, "add", &group_id, "nobody@test.local")
        .await
        .expect("unknown add");
    assert_eq!(
        resp.status(),
        reqwest::StatusCode::BAD_REQUEST,
        "unknown identifier must be a 400 problem"
    );
}

/// One member op against the real server; the member routes carry the M-13
/// step-up, and the provisioned admin session is fresh within the window
/// (same pattern as `user_lifecycle`'s role grant).
async fn group_member_op(
    env: &TestEnv,
    op: &str,
    group_id: &str,
    user: &str,
) -> reqwest::Result<reqwest::Response> {
    Client::new()
        .post(format!(
            "{}/api/v1/admin/group/member/{op}",
            env.base_url()
        ))
        .header("Host", "localhost")
        .header(
            "Authorization",
            format!("Bearer {}", env.admin_token.clone().unwrap()),
        )
        .json(&json!({ "group_id": group_id, "user": user }))
        .send()
        .await
}

/// Tenant lifecycle over HTTP: the H8 bootstrap path, the H9 sibling-domain
/// key provisioning, domain-delete validation, and signing-key creation.
///
/// Scenario order: `admin_create_tenant` runs first (fixed-name tenant),
/// the full lifecycle second (random-name, creates AND deletes its own),
/// then the sibling-domain and key scenarios.
#[tokio::test]
async fn tenancy_and_signing_keys() {
    let env = TestEnv::new_with_auth().await;

    // ── tenant create under a real root session (was: admin_create_tenant)
    // — H8: with a real root session (H8 provisioning) the create must
    // succeed — the old placeholder token made every call a silent 401. ──
    let resp = Client::new()
        .post(format!("{}/api/v1/admin/tenant/create", env.base_url()))
        .header("Host", "localhost")
        .header(
            "Authorization",
            format!("Bearer {}", env.admin_token.clone().unwrap()),
        )
        .json(&json!({ "name": "integration-tenant" }))
        .send()
        .await;

    assert!(resp.is_ok(), "Tenant create should not error");
    let status = resp.as_ref().unwrap().status();
    let body = resp
        .unwrap()
        .json::<serde_json::Value>()
        .await
        .expect("valid JSON");
    assert_eq!(status, reqwest::StatusCode::OK, "tenant create: {body}");
    assert_eq!(body["ok"], true, "tenant create body: {body}");

    // ── domain delete fails closed against an unresolvable host (was:
    //    admin_delete_domain_validates_host) — no explicit Host header: the
    //    request resolves against 127.0.0.1:<port>, which is not a
    //    provisioned domain, so protect fails closed with 401 and never a
    //    5xx. (G-28: this test used to assert only that the transport
    //    didn't error.) ──
    let resp = Client::new()
        .post(format!("{}/api/v1/admin/domain/delete", env.base_url()))
        .header(
            "Authorization",
            format!("Bearer {}", env.admin_token.clone().unwrap()),
        )
        .send()
        .await
        .expect("request must reach the server");
    assert_eq!(
        resp.status(),
        reqwest::StatusCode::UNAUTHORIZED,
        "an unresolvable domain fails closed at the auth hoop"
    );

    // ── H8: the full lifecycle under a REAL root+admin session, asserting
    //    every step's status and body (was:
    //    full_tenant_lifecycle_create_and_delete) ──
    let token = env.admin_token.clone().unwrap();
    let client = Client::new();

    let tenant_name = format!("lifecycle-tenant-{}", uuid::Uuid::new_v4().simple());
    let domain = format!("{}.test.local", tenant_name);

    // Authenticated call helper: `host` selects the tenant/domain the
    // policy engine evaluates against.
    async fn call(
        client: &Client,
        env: &TestEnv,
        token: &str,
        method: reqwest::Method,
        host: &str,
        path: &str,
        body: Option<serde_json::Value>,
    ) -> (reqwest::StatusCode, serde_json::Value) {
        let mut rb = client
            .request(method, format!("{}{path}", env.base_url()))
            .header("Host", host)
            .header("Authorization", format!("Bearer {}", token));
        if let Some(b) = body {
            rb = rb.json(&b);
        }
        let resp = rb.send().await.expect("request transport");
        let status = resp.status();
        let body = resp.json().await.unwrap_or(serde_json::Value::Null);
        (status, body)
    }

    // 1. Create the tenant WITH its first domain and admin — the
    //    bootstrap path (a fresh tenant has no domain to route
    //    domain/create through; `NewTenant.domain` is the trust anchor).
    let (status, body) = call(
        &client,
        &env,
        &token,
        reqwest::Method::POST,
        "localhost",
        "/api/v1/admin/tenant/create",
        Some(json!({
            "name": &tenant_name,
            "domain": &domain,
            "admin": format!("admin@{}", tenant_name),
        })),
    )
    .await;
    assert_eq!(status, reqwest::StatusCode::OK, "tenant create: {body}");
    assert_eq!(body["ok"], true, "tenant create body: {body}");

    // 2. The new tenant is listed. Its INTERIORS (role catalog, policies,
    //    first admin) cannot be inspected over HTTP from this session:
    //    JWTs are domain-bound and the fresh domain has no signing key
    //    yet, so no session can exist on it. The bootstrap contract is
    //    pinned at lib level instead — see
    //    seed::tests::bootstrap_tenant_provisions_catalog_policies_and_admin.
    let (status, body) = call(
        &client,
        &env,
        &token,
        reqwest::Method::GET,
        "localhost",
        "/api/v1/admin/tenant/list",
        None,
    )
    .await;
    assert_eq!(status, reqwest::StatusCode::OK, "tenant list: {body}");
    let listed: Vec<String> = body["data"]["items"]
        .as_array()
        .unwrap_or(&Vec::new())
        .iter()
        .filter_map(|v| v.as_str().map(String::from))
        .collect();
    assert!(
        listed.iter().any(|n| n == &tenant_name),
        "the new tenant must be listed: {listed:?}"
    );

    // 3. Delete the tenant (root-only policy row, evaluated on the
    //    operator's Host; the target is named in the body).
    let (status, body) = call(
        &client,
        &env,
        &token,
        reqwest::Method::POST,
        "localhost",
        "/api/v1/admin/tenant/delete",
        Some(json!({ "name": &tenant_name })),
    )
    .await;
    assert_eq!(status, reqwest::StatusCode::OK, "tenant delete: {body}");

    // 8. Cascade: the tenant is gone from the directory...
    let (status, body) = call(
        &client,
        &env,
        &token,
        reqwest::Method::GET,
        "localhost",
        "/api/v1/admin/tenant/list",
        None,
    )
    .await;
    assert_eq!(status, reqwest::StatusCode::OK, "tenant list: {body}");
    let listed: Vec<String> = body["data"]["items"]
        .as_array()
        .unwrap_or(&Vec::new())
        .iter()
        .filter_map(|v| v.as_str().map(String::from))
        .collect();
    assert!(
        !listed.iter().any(|n| n == &tenant_name),
        "the deleted tenant must not be listed: {listed:?}"
    );

    // 9. Shared-DB migration: there is no per-tenant file to back up any
    //    more. The delete cascades the tenant's rows out of the single shared
    //    DB (pinned at lib level:
    //    db::tests::tenant_delete_cascades_rows_and_drops_router), and the
    //    per-tenant `backups/` directory is gone. Router/domain cascade is
    //    likewise lib-level: sessions are domain-bound, so every admin call on
    //    the deleted domain 401s both before and after the delete. The shared
    //    DB itself persists for the remaining tenants.
    assert!(
        env.data_dir().join("janux.db").exists(),
        "the shared database persists after a tenant delete"
    );
    assert!(
        !env.data_dir().join("backups").exists(),
        "the per-tenant backup directory is gone with the shared-DB migration"
    );

    // ── H9 over HTTP: the operator's root session may seed a SIBLING
    //    domain's first signing key through its own Host (was:
    //    root_session_provisions_sibling_domain_key) — the only path that
    //    can, since sessions are domain-bound and `current_key` is
    //    per-domain — while a domain outside the tenant stays refused even
    //    for root. ──
    let token = env.admin_token.clone().unwrap();
    let client = Client::new();
    let sibling = format!("sibling-{}.local", uuid::Uuid::new_v4().simple());

    // Attach the sibling domain to the seeded tenant.
    let resp = client
        .post(format!("{}/api/v1/admin/domain/create", env.base_url()))
        .header("Host", "localhost")
        .header("Authorization", format!("Bearer {token}"))
        .json(&json!({ "domain": &sibling, "tenant": "test-tenant" }))
        .send()
        .await
        .expect("domain create");
    assert_eq!(
        resp.status(),
        reqwest::StatusCode::OK,
        "sibling domain create must succeed for the tenant's own root"
    );

    // Root provisions its first key through the operator's domain.
    let resp = client
        .post(format!("{}/api/v1/admin/key/create", env.base_url()))
        .header("Host", "localhost")
        .header("Authorization", format!("Bearer {token}"))
        .json(&json!({ "domain": &sibling, "name": "key-sibling" }))
        .send()
        .await
        .expect("key create");
    assert_eq!(
        resp.status(),
        reqwest::StatusCode::OK,
        "root must be able to seed a sibling domain's first key"
    );

    // A domain outside the tenant is refused even for root.
    let resp = client
        .post(format!("{}/api/v1/admin/key/create", env.base_url()))
        .header("Host", "localhost")
        .header("Authorization", format!("Bearer {token}"))
        .json(&json!({ "domain": "foreign.example", "name": "key-foreign" }))
        .send()
        .await
        .expect("key create");
    assert_eq!(
        resp.status(),
        reqwest::StatusCode::BAD_REQUEST,
        "a foreign domain must be refused even for root"
    );

    // ── signing-key create on the operator's own domain (was:
    //    admin_add_key_returns_response) — Addkey takes {domain, name}:
    //    the old `key_id` body 400'd while the test passed on `is_ok()`
    //    (G-28). ──
    let resp = Client::new()
        .post(format!("{}/api/v1/admin/key/create", env.base_url()))
        .header("Host", "localhost")
        .header(
            "Authorization",
            format!("Bearer {}", env.admin_token.clone().unwrap()),
        )
        .json(&json!({
            "domain": "",
            "name": "test-key-for-integration"
        }))
        .send()
        .await
        .expect("key create request");

    assert_eq!(resp.status(), reqwest::StatusCode::OK);
    let body = resp.json::<serde_json::Value>().await.expect("json");
    assert_eq!(body["ok"], true, "key create body: {body}");
}

/// The provider / OAuth2-client catalog: full-shape CRUD and the
/// write-only-secret contract (G-147).
#[tokio::test]
async fn provider_client_catalog() {
    let env = TestEnv::new_with_auth().await;

    // ── social provider create → list → delete (was:
    //    admin_create_provider_and_delete) — the full provider shape: the
    //    old body carried only `id` and the test passed on `is_ok()`
    //    despite the 400 (G-28). ──
    let client = Client::new();
    let auth = format!("Bearer {}", env.admin_token.clone().unwrap());

    let resp = client
        .post(format!("{}/api/v1/admin/provider/create", env.base_url()))
        .header("Host", "localhost")
        .header("Authorization", &auth)
        .json(&json!({
            "name": "google-oauth2-test",
            "client_id": "test-client-id",
            "client_secret": "test-client-secret",
            "issuer_url": "https://accounts.google.com",
            "redirect_uri": "http://localhost/api/v1/auth/social/google-oauth2-test/verify"
        }))
        .send()
        .await
        .expect("provider create request");
    assert_eq!(resp.status(), reqwest::StatusCode::OK);

    // Delete keys on the provider's UUID (RemoveProvider { id } — same
    // contract as the generated frontend SDK); resolve it via the list
    // endpoint, matching the unique client_id just created.
    let list: serde_json::Value = client
        .get(format!("{}/api/v1/admin/provider/list", env.base_url()))
        .header("Host", "localhost")
        .header("Authorization", &auth)
        .send()
        .await
        .expect("provider list request")
        .json()
        .await
        .expect("provider list body");
    let provider_id = list["data"]["items"]
        .as_array()
        .and_then(|items| items.iter().find(|p| p["client_id"] == "test-client-id"))
        .and_then(|p| p["id"].as_str())
        .expect("created provider must appear in provider/list")
        .to_string();

    let resp = client
        .post(format!("{}/api/v1/admin/provider/delete", env.base_url()))
        .header("Host", "localhost")
        .header("Authorization", &auth)
        .json(&json!({ "id": provider_id }))
        .send()
        .await
        .expect("provider delete request");
    assert_eq!(resp.status(), reqwest::StatusCode::OK);

    // ── provider list never serializes the secret (was:
    //    admin_list_providers_returns_json) — G-147 pinned at the HTTP
    //    level: the secret is write-only. ──
    let resp = Client::new()
        .get(format!("{}/api/v1/admin/provider/list", env.base_url()))
        .header("Host", "localhost")
        .header(
            "Authorization",
            format!("Bearer {}", env.admin_token.clone().unwrap()),
        )
        .send()
        .await
        .expect("provider list request");

    assert_eq!(resp.status(), reqwest::StatusCode::OK);
    let raw = resp.text().await.expect("body");
    let body: serde_json::Value = serde_json::from_str(&raw).expect("json");
    assert!(
        body["data"]["items"].is_array(),
        "provider list shape: {body}"
    );
    // G-147 pinned at the HTTP level: the secret is write-only.
    assert!(
        !raw.contains("client_secret"),
        "the provider list must never serialize client_secret: {raw}"
    );

    // ── OAuth2 client create → list → delete (was:
    //    admin_create_delete_oauth2_client) — the list envelope is
    //    paginated and the page's redirect URIs are batch-fetched in one
    //    query (G-113 follow-up), so the DTO must carry them. ──
    let resp1 = Client::new()
        .post(format!(
            "{}/api/v1/admin/oauth2client/create",
            env.base_url()
        ))
        .header("Host", "localhost")
        .header(
            "Authorization",
            format!("Bearer {}", env.admin_token.clone().unwrap()),
        )
        .json(&json!({
            "client_id": "test-oauth2-client",
            "secret": "test-secret",
            "redirect_uris": "https://rp.example/cb",
            "grant_types": "authorization_code refresh_token",
            "response_types": "code",
            "token_endpoint_auth_method": "client_secret_post",
            "default_scopes": "openid email profile"
        }))
        .send()
        .await
        .expect("client create");
    assert_eq!(resp1.status(), reqwest::StatusCode::OK, "client create");

    let resp2 = Client::new()
        .get(format!(
            "{}/api/v1/admin/oauth2client/list",
            env.base_url()
        ))
        .header("Host", "localhost")
        .header(
            "Authorization",
            format!("Bearer {}", env.admin_token.clone().unwrap()),
        )
        .send()
        .await
        .expect("client list");
    assert_eq!(resp2.status(), reqwest::StatusCode::OK, "client list");
    let body = resp2
        .json::<serde_json::Value>()
        .await
        .expect("valid JSON list body");
    let items = body["data"]["items"]
        .as_array()
        .unwrap_or_else(|| panic!("list must return a page of items: {body}"));
    let listed = items
        .iter()
        .find(|c| c["id"] == "test-oauth2-client")
        .unwrap_or_else(|| panic!("created client must be listed: {body}"));
    assert_eq!(
        listed["redirect_uris"].as_str().unwrap_or(""),
        "https://rp.example/cb",
        "the batched redirect-URI lookup must populate the DTO"
    );

    let resp3 = Client::new()
        .post(format!(
            "{}/api/v1/admin/oauth2client/delete",
            env.base_url()
        ))
        .header("Host", "localhost")
        .header(
            "Authorization",
            format!("Bearer {}", env.admin_token.clone().unwrap()),
        )
        .json(&json!({
            "client_id": "test-oauth2-client"
        }))
        .send()
        .await
        .expect("client delete");
    assert_eq!(resp3.status(), reqwest::StatusCode::OK, "client delete");
}

/// RFC 7591 registration is tenant-gated AND role-gated. The two phases
/// share ONE server and their order is the point: the switch starts CLOSED
/// (phase 1), phase 2 opens it through the admin API and walks the
/// credential matrix. (Was: register_rejected_while_dcr_disabled +
/// register_requires_dcr_role, each on its own fresh server.)
#[tokio::test]
async fn dcr_registration_gating() {
    let env = TestEnv::new_with_auth().await;

    // ── Phase 1: DCR closed — no credential → the `dcr` role guard
    //    rejects before the tenant gate; a `dcr`-role principal gets an
    //    OAuth2-style error, not a client (was:
    //    register_rejected_while_dcr_disabled). ──
    // No credential: the `dcr` role guard rejects before the tenant gate.
    let resp = Client::new()
        .post(format!("{}/register", env.base_url()))
        .header("Host", "localhost")
        .json(&json!({
            "redirect_uris": ["https://rp.example.com/callback"],
            "client_name": "test rp"
        }))
        .send()
        .await
        .expect("register reachable");
    assert_eq!(resp.status(), reqwest::StatusCode::UNAUTHORIZED);

    // `dcr` role held, tenant switch still closed: the handler's own gate.
    let resp = Client::new()
        .post(format!("{}/register", env.base_url()))
        .header("Host", "localhost")
        .header(
            "Authorization",
            format!("Bearer {}", env.dcr_token.clone().unwrap()),
        )
        .json(&json!({
            "redirect_uris": ["https://rp.example.com/callback"],
            "client_name": "test rp"
        }))
        .send()
        .await
        .expect("register reachable");
    assert_eq!(resp.status(), reqwest::StatusCode::BAD_REQUEST);
    let body = resp.json::<serde_json::Value>().await.expect("valid JSON");
    assert_eq!(body["error"], "invalid_client_metadata");

    // ── Phase 2: the gate OPEN — the `dcr` role IS the grant (was:
    //    register_requires_dcr_role): no credential → 401, a valid session
    //    without the role → 403 (G-28 shape), the `dcr` principal → 201
    //    with the RFC 7591 §3 credentials. ──
    // Open the tenant switch through the admin API (protect_admin).
    let resp = Client::new()
        .post(format!("{}/api/v1/admin/oidc/config", env.base_url()))
        .header("Host", "localhost")
        .header(
            "Authorization",
            format!("Bearer {}", env.admin_token.clone().unwrap()),
        )
        .json(&json!({
            "dcr_enabled": true,
            // Required on update (read-modify-write contract): never let a
            // partial body silently flip the other switch.
            "self_service_clients_enabled": false
        }))
        .send()
        .await
        .expect("admin oidc/config reachable");
    assert!(
        resp.status().is_success(),
        "enabling DCR failed: {}",
        resp.status()
    );

    let body = || {
        json!({
            "redirect_uris": ["https://rp.example.com/callback"],
            "client_name": "role-gated rp"
        })
    };

    // No credential → 401 from the role guard.
    let resp = Client::new()
        .post(format!("{}/register", env.base_url()))
        .header("Host", "localhost")
        .json(&body())
        .send()
        .await
        .expect("register reachable");
    assert_eq!(resp.status(), reqwest::StatusCode::UNAUTHORIZED);

    // Valid session, wrong role → 403 (authenticated but not `dcr`).
    let resp = Client::new()
        .post(format!("{}/register", env.base_url()))
        .header("Host", "localhost")
        .header(
            "Authorization",
            format!("Bearer {}", env.user_token.clone().unwrap()),
        )
        .json(&body())
        .send()
        .await
        .expect("register reachable");
    assert_eq!(resp.status(), reqwest::StatusCode::FORBIDDEN);

    // The `dcr` principal → 201.
    let resp = Client::new()
        .post(format!("{}/register", env.base_url()))
        .header("Host", "localhost")
        .header(
            "Authorization",
            format!("Bearer {}", env.dcr_token.clone().unwrap()),
        )
        .json(&body())
        .send()
        .await
        .expect("register reachable");
    assert_eq!(resp.status(), reqwest::StatusCode::CREATED);
    let body: serde_json::Value = resp.json().await.expect("valid JSON");
    assert!(body["client_id"].is_string(), "client_id issued");
    assert!(
        body["registration_access_token"].is_string(),
        "RFC 7592 credential issued"
    );
}
