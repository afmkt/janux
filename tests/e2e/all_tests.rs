// Janux source modules, included directly (bin-only crate: no lib target).
// Same declaration set as src/main.rs; `crate::` inside src/ works as-is.
#![allow(dead_code)] // whole tree included, most of it unused by this harness

#[path = "../../src/admin.rs"]
mod admin;
#[path = "../../src/aliclient.rs"]
mod aliclient;
#[path = "../../src/apikey.rs"]
mod apikey;
#[path = "../../src/audit.rs"]
mod audit;
#[path = "../../src/cache.rs"]
mod cache;
#[path = "../../src/captcha.rs"]
mod captcha;
#[path = "../../src/config.rs"]
mod config;
#[path = "../../src/cors.rs"]
mod cors;
#[path = "../../src/crypto.rs"]
mod crypto;
#[path = "../../src/db.rs"]
mod db;
#[path = "../../src/domain.rs"]
mod domain;
#[path = "../../src/dns.rs"]
mod dns;
#[path = "../../src/driver.rs"]
mod driver;
#[path = "../../src/email.rs"]
mod email;
#[path = "../../src/group.rs"]
mod group;
#[path = "../../src/idp.rs"]
mod idp;
#[path = "../../src/jwt.rs"]
mod jwt;
#[path = "../../src/jwt_decode.rs"]
mod jwt_decode;
#[path = "../../src/key.rs"]
mod key;
#[path = "../../src/mailer.rs"]
mod mailer;
#[path = "../../src/oidc.rs"]
mod oidc;
#[path = "../../src/oidc_ext.rs"]
mod oidc_ext;
#[path = "../../src/ops.rs"]
mod ops;
#[path = "../../src/otp.rs"]
mod otp;
#[path = "../../src/pages.rs"]
mod pages;
#[path = "../../src/passkey.rs"]
mod passkey;
#[path = "../../src/policy.rs"]
mod policy;
#[path = "../../src/provision.rs"]
mod provision;
#[path = "../../src/role.rs"]
mod role;
#[path = "../../src/router.rs"]
mod router;
#[path = "../../src/scim.rs"]
mod scim;
#[path = "../../src/seed.rs"]
mod seed;
#[path = "../../src/server.rs"]
mod server;
#[path = "../../src/social.rs"]
mod social;
#[path = "../../src/tenant.rs"]
mod tenant;
#[path = "../../src/totp.rs"]
mod totp;
#[path = "../../src/user.rs"]
mod user;
#[path = "../../src/utils.rs"]
mod utils;
#[path = "../../src/verify.rs"]
mod verify;
// Serialization gates for src/ tests that mutate process-global state (see
// the module docs). Declared here so the src/ in-module test suites
// (db, otp, provision, dns, social, scim, oidc_ext) still COMPILE under
// JANUX_INTERNAL_TESTS=1 (e.g. `cargo clippy --all-targets`).
#[cfg(all(test, janux_internal_tests))]
#[path = "../../src/test_gate.rs"]
mod test_gate;

// E2E test entry point for Janux auth.
//
// HTTP-level end-to-end: a single REAL Janux server binary is
// automatically started once (on first access) against a provisioned
// data dir, and the tests drive its public surfaces over reqwest —
// discovery, JWKS, factor ceremonies, the admin API under a real root
// session, and the hosted SPA pages. There is no browser automation in
// this tier (G-158: the old "Playwright-driven" claims described tests
// that never existed); browser-driven UI coverage lives in the Playwright
// suite (frontend/e2e/).
//
// The server stays alive until the test run ends, regardless of which
// individual test borrows it — so tests **must** be run serially
// (`--test-threads=1`).

use std::sync::Mutex;

#[path = "../common.rs"]
mod common;

mod apikey_flow;
pub mod auth_config;
mod captcha_flow;
mod config_gate_flow;
pub mod fixtures;
mod host_resolution;
mod oidc_flow;
mod passkey_flow;
mod rekey_flow;
mod signin_flow;
mod signup_flow;
mod tenant_lifecycle;

/// Shared environment — the only running Janux server for all E2E tests.
/// Provisioned WITH a real admin session (H8): `new_with_auth` seeds the
/// tenant, creates its signing key and mints a root+admin token before
/// the server starts, so authenticated tests exercise the real RBAC
/// stack instead of asserting nothing behind `Option::None`.
static SHARED_ENV: Mutex<Option<common::TestEnv>> = Mutex::new(None);

/// Lazily start (or reuse) the shared Janux server and return its base URL string.
#[allow(clippy::await_holding_lock)] // one-shot lazy init; e2e runs single-threaded
async fn shared_server() -> String {
    let mut guard = SHARED_ENV.lock().unwrap();
    if guard.is_none() {
        println!("janux-test: starting single shared test server for all E2E tests…");
        *guard = Some(common::TestEnv::new_with_auth().await);
    }
    guard.as_ref().unwrap().base_url().to_string()
}

/// The shared server's real root+admin bearer token (panics if the
/// provisioning failed — authenticated e2e tests cannot run without it).
#[allow(clippy::await_holding_lock)] // one-shot lazy init; e2e runs single-threaded
async fn shared_admin_token() -> String {
    let mut guard = SHARED_ENV.lock().unwrap();
    if guard.is_none() {
        *guard = Some(common::TestEnv::new_with_auth().await);
    }
    guard
        .as_ref()
        .unwrap()
        .admin_token
        .clone()
        .expect("shared e2e server must be provisioned with an admin session")
}
