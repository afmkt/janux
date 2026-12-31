//! E2E: the example-key gate keys off `debug` (the environment switch).
//! Serving with the well-known example key and `debug = false` (the
//! production posture) must FATAL before anything else happens; the cold
//! `rotate-key` command — the remedy the gate prescribes — must NOT be
//! FATALed (the approved carve-out).

use std::process::Stdio;
use std::time::Duration;

use crate::common;

const EXAMPLE_KEY: &str =
    "1234567812345678123456781234567812345678123456781234567812345678";

/// Write a minimal production-mode config (example key, debug = false).
fn write_production_config(dir: &std::path::Path, port: u16) -> std::path::PathBuf {
    let path = dir.join("gate.toml");
    std::fs::write(
        &path,
        format!(
            "database_url = \"turso:{}/janux.db\"\nencryption_key = \"{EXAMPLE_KEY}\"\ndebug = false\n\n[bind]\naddress = \"127.0.0.1\"\nport = {port}\n",
            dir.display()
        ),
    )
    .expect("write config");
    path
}

/// The serving path FATALs (exit 1, FATAL on stderr) — and must NOT hang:
/// the gate runs before the bind, so a regression that lets it boot would
/// trip the wait timeout below instead of hanging the suite forever.
#[tokio::test]
async fn example_key_serving_fatals_in_production_mode() {
    let tmp = tempfile::tempdir().unwrap();
    let cfg = write_production_config(tmp.path(), common::pick_free_port());
    // tokio does NOT pipe by default — without this the child inherits the
    // test's stdio and `wait_with_output` captures nothing. kill_on_drop
    // means a regression that lets the server boot kills it when the timeout
    // drops the future, so the suite fails fast instead of hanging.
    let child = tokio::process::Command::new(common::janux_binary())
        .args(["--config", cfg.to_str().unwrap()])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .expect("spawn janux");
    let out = match tokio::time::timeout(Duration::from_secs(20), child.wait_with_output()).await {
        Ok(Ok(out)) => out,
        _ => panic!("janux did not exit — expected the example-key FATAL before the bind"),
    };
    assert_eq!(out.status.code(), Some(1), "the FATAL must exit 1");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("FATAL") && stderr.contains("example key"),
        "FATAL must name the example key, got:\n{stderr}"
    );
}

/// The carve-out: the SAME config under `rotate-key` proceeds (exit 0) with
/// the WARN — FATALing the remedy would deadlock the repair path.
#[tokio::test]
async fn rotate_key_proceeds_with_example_key_in_production_mode() {
    let tmp = tempfile::tempdir().unwrap();
    let cfg = write_production_config(tmp.path(), common::pick_free_port());
    let new_key = "ab".repeat(32);
    let out = std::process::Command::new(common::janux_binary())
        .args(["--config", cfg.to_str().unwrap(), "rotate-key", new_key.as_str()])
        .output()
        .expect("run janux");
    assert!(
        out.status.success(),
        "rotate-key must not FATAL on the example key (carve-out); stderr:\n{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains("Rekeyed 0 tenant"),
        "expected the empty-DB rotation report, got:\n{stdout}"
    );
}
