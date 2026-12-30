//! Serialization gates for tests that mutate process-global state.
//!
//! The unit suite historically ran fully single-threaded
//! (`RUST_TEST_THREADS=1` in `.cargo/config.toml` plus `--test-threads=1`
//! in CI): a handful of subsystems are process-global BY DESIGN — the SCIM
//! provisioning mock, the DNS TXT-lookup override, the DCR mock-IdP
//! replies, the OTP verify-failure gate, and the one shared revocation
//! store — and the tests that exercise them raced each other under
//! parallel execution (each run interleaved their state: reset mocks,
//! overwritten resolvers, wiped lockout counters, and write-transaction
//! contention on the single store database).
//!
//! Serializing the WHOLE suite for ~60 tests cost minutes per CI run.
//! Instead, each contending family takes its own gate at test start:
//! within a family the tests still serialize (the global state genuinely
//! is shared, so there is nothing to gain), while the ~650 isolated
//! tests run fully parallel. Gates are per test BINARY, not per module:
//! both compilation units (the in-module suite via `main.rs` and the
//! `#[path]` harness in `tests/unit_tests.rs`) declare this module, and
//! each binary gets its own copy of the statics — matching libtest's
//! per-binary thread pool.
//!
//! Usage — first line of a gated test:
//! `let _gate = crate::test_gate::provision().await;`

#![allow(dead_code)] // fixtures: not every target exercises every gate

use std::sync::OnceLock;

// `tokio::sync::Mutex::new` is not const in this workspace's tokio
// version, so each gate is a OnceLock initialized on first lock.

/// Provisioning-worker tests share `MOCK_SCIM` — the process-global call
/// recorder each test `reset_mock()`s before driving `provision_pass`.
static PROVISION_GATE: OnceLock<tokio::sync::Mutex<()>> = OnceLock::new();

/// DNS tests overwrite the process-global `TXT_LOOKUP` resolver via the
/// `mock()` fixture; two concurrent tests clobber each other's records.
static DNS_GATE: OnceLock<tokio::sync::Mutex<()>> = OnceLock::new();

/// DCR tests share the `DCR_REGISTER_REPLY` / `DCR_LAST_REQUEST` mock-IdP
/// statics in `social.rs`.
static DCR_GATE: OnceLock<tokio::sync::Mutex<()>> = OnceLock::new();

/// Revocation-store tests write to the ONE process-wide store database
/// concurrently: refresh rotation is a read-modify-write transaction plus
/// a revocation insert, and concurrent writers on the shared turso file
/// produce serialization failures ("database is locked") and connection
/// churn (toasty `RecvError`) under load.
static STORE_GATE: OnceLock<tokio::sync::Mutex<()>> = OnceLock::new();

/// OTP tests all run against ONE fixture credential (`DOMAIN` + `MOBILE`),
/// so they all share the process-wide verify-failure gate key — and every
/// `otp_test_env` clears that key on creation. Under parallel execution the
/// clears race the failure-counting tests (a lockout gets wiped mid-test,
/// or a stranger's lockout breaks an expected-200 test). A per-env unique
/// mobile would need the key threaded through ~29 references and the
/// canonicalization tests kept on fixed shapes; serializing the module is
/// the minimal safe fix (its tail overlaps the ungated majority).
static OTP_GATE: OnceLock<tokio::sync::Mutex<()>> = OnceLock::new();

/// Take the provisioning-mock gate; hold for the whole test.
pub async fn provision() -> tokio::sync::MutexGuard<'static, ()> {
    let gate = PROVISION_GATE.get_or_init(|| tokio::sync::Mutex::new(()));
    gate.lock().await
}

/// Take the DNS TXT-lookup gate; hold for the whole test.
pub async fn dns() -> tokio::sync::MutexGuard<'static, ()> {
    let gate = DNS_GATE.get_or_init(|| tokio::sync::Mutex::new(()));
    gate.lock().await
}

/// Take the DCR mock-IdP gate; hold for the whole test.
pub async fn dcr() -> tokio::sync::MutexGuard<'static, ()> {
    let gate = DCR_GATE.get_or_init(|| tokio::sync::Mutex::new(()));
    gate.lock().await
}

/// Take the revocation-store gate; hold for the whole test.
pub async fn store() -> tokio::sync::MutexGuard<'static, ()> {
    let gate = STORE_GATE.get_or_init(|| tokio::sync::Mutex::new(()));
    gate.lock().await
}

/// Take the OTP verify-gate gate; hold for the whole test.
pub async fn otp() -> tokio::sync::MutexGuard<'static, ()> {
    let gate = OTP_GATE.get_or_init(|| tokio::sync::Mutex::new(()));
    gate.lock().await
}
