// src/lib.rs
//
// Library target for janux. Declares all modules as public so external
// test crates (tests/unit/, tests/e2e/) can import the internals.
//
// The binary targets (src/main.rs, src/bin/) do NOT import this library —
// they declare the same module files directly and compile them into the
// binary crate.
#[path = "cache.rs"]
pub mod cache;
#[path = "captcha.rs"]
pub mod captcha;
#[path = "crypto.rs"]
pub mod crypto;
#[path = "db.rs"]
pub mod db;
#[path = "domain.rs"]
pub mod domain;
#[path = "dump.rs"]
pub mod dump;
#[path = "email.rs"]
pub mod email;
#[path = "idp.rs"]
pub mod idp;
#[path = "jwt.rs"]
pub mod jwt;
#[path = "jwt_decode.rs"]
pub mod jwt_decode;
#[path = "key.rs"]
pub mod key;
#[path = "mailer.rs"]
pub mod mailer;
#[path = "oidc.rs"]
pub mod oidc;
#[path = "oidc_ext.rs"]
pub mod oidc_ext;
#[path = "policy.rs"]
pub mod policy;
#[path = "role.rs"]
pub mod role;
#[path = "seed.rs"]
pub mod seed;
#[path = "social.rs"]
pub mod social;
#[path = "tenant.rs"]
pub mod tenant;
#[path = "utils.rs"]
pub mod utils;

// These are server-bound (salvo/http) — declared for completeness but not needed
// by the current unit test harness. We declare them so they're available for
// e2e / integration tests that may need to inspect types.
#[path = "admin.rs"]
pub mod admin;
#[path = "aliclient.rs"]
pub mod aliclient;
#[path = "apikey.rs"]
pub mod apikey;
#[path = "audit.rs"]
pub mod audit;
#[path = "config.rs"]
pub mod config;
#[path = "cors.rs"]
pub mod cors;
#[path = "ops.rs"]
pub mod ops;
#[path = "otp.rs"]
pub mod otp;
#[path = "pages.rs"]
pub mod pages;
#[path = "passkey.rs"]
pub mod passkey;
#[path = "router.rs"]
pub mod router;
#[path = "scim.rs"]
pub mod scim;
#[path = "server.rs"]
pub mod server;
#[path = "totp.rs"]
pub mod totp;
#[path = "user.rs"]
pub mod user;
#[path = "verify.rs"]
pub mod verify;

// Convenience re-exports for downstream consumers; the in-repo test
// harness imports via module paths (janux::cache::EphemCache, etc.).
pub use crate::cache::EphemCache;
pub use crate::crypto::{decrypt_secret, encrypt_secret, setup_encryption_key};
pub use crate::db::HttpMethod;
pub use crate::db::JwtData;
pub use crate::policy::{CanAccess, Policy, PolicyDTO, SourceResolver, TargetResolver};
