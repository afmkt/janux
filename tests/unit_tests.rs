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
// Same gating as main.rs: test-only regression suite, compiled into the
// in-module suite when JANUX_INTERNAL_TESTS=1 is set.
#[cfg(all(test, janux_internal_tests))]
#[path = "../src/tenancy_isolation.rs"]
mod tenancy_isolation;
#[cfg(all(test, janux_internal_tests))]
#[path = "../src/test_gate.rs"]
mod test_gate;
#[path = "../src/totp.rs"]
mod totp;
#[path = "../src/user.rs"]
mod user;
#[path = "../src/utils.rs"]
mod utils;
#[path = "../src/verify.rs"]
mod verify;

// Entry point for all unit tests.
// Source modules are loaded via #[path] from the unit/ subdirectory.

#[path = "unit/amr_unit.rs"]
mod amr_unit;
#[path = "unit/cache_unit.rs"]
mod cache_unit;
#[path = "unit/crypto_unit.rs"]
mod crypto_unit;
#[path = "unit/key_unit.rs"]
mod key_unit;
#[path = "unit/policy_unit.rs"]
mod policy_unit;
#[path = "unit/utils_unit.rs"]
mod utils_unit;
