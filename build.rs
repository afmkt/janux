//! Build script.
//!
//! G-158: this script used to probe for Playwright browser installs (via
//! a glob string passed to `fs::metadata`, which can never match) and
//! warn on every build — for a test tier that never drove a browser.
//! The e2e suite is HTTP-level (reqwest against a real server process);
//! nothing to install, nothing to detect.

fn main() {
    println!("cargo:rerun-if-changed=tests/");
    println!("cargo:rerun-if-env-changed=JANUX_TEST_BASE_URL");
    // In-module `#[cfg(test)]` fixtures/tests are gated on
    // `janux_internal_tests` (see src/*) so they only run in the
    // `--bin janux` suite. Test harnesses that include src/ via #[path]
    // (tests/unit_tests.rs, z_integration_tests.rs, e2e/all_tests.rs)
    // must NOT compile them: several fixtures set process-wide
    // first-call-wins state (e.g. the all-zero encryption key) that would
    // poison the shared provisioning in tests/common.rs. Set
    // JANUX_INTERNAL_TESTS=1 only for the in-module suite.
    println!("cargo:rustc-check-cfg=cfg(janux_internal_tests)");
    println!("cargo:rerun-if-env-changed=JANUX_INTERNAL_TESTS");
    if std::env::var_os("JANUX_INTERNAL_TESTS").is_some() {
        println!("cargo:rustc-cfg=janux_internal_tests");
    }
}
