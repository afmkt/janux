//! E2E: `janux rotate-key` must cover EVERY table that carries an
//! encryption-at-rest secret — exercised through the REAL CLI binary on a
//! real data dir, not just the library function.
//!
//! The canonical inventory of at-rest-encrypted surfaces (columns written
//! by `crypto::encrypt_secret` / `encrypt_secret_with`):
//!
//! | Model (table)         | Column          | Written via                  |
//! |------------------------|-----------------|------------------------------|
//! | `Key` (signing keys)  | `private`       | `Tenant::key_create`         |
//! | `SocialProvider`      | `client_secret` | `Tenant::provider_create`    |
//! | `Totp`                | `secret`        | `Tenant::add_totp_for_user`  |
//! | `ApiKey`              | `token`         | `Tenant::record_api_key`     |
//! | `ScimTarget`          | `auth_secret`   | SCIM target admin API        |
//! | `EmailDriver`         | `settings`      | `Tenant::set_email_driver`   |
//! | `SMSDriver`           | `settings`      | `Tenant::set_sms_driver`     |
//!
//! ADDING A NEW `encrypt_secret` CALL SITE MEANS EXTENDING BOTH
//! `db::rekey` AND THIS TEST — a table rekey misses keeps
//! decrypting only under the OLD key, and after rotation every downstream
//! consumer (revocation blacklists, driver credentials, SCIM fan-out)
//! fails loudly — or worse, silently blacklists the ciphertext.
//!
//! What this test pins (the full `janux rotate-key` contract):
//! 1. Every surface above is re-encrypted under the new key by the real
//!    `janux rotate-key` subcommand (report counters + byte-level roundtrip).
//! 2. The old key no longer decrypts ANY rekeyed row.
//! 3. Legacy-plaintext rows are upgraded to marked (`v1:`) ciphertext.
//! 4. Rows undecryptable under the old key are skipped and reported loudly,
//!    never double-encrypted.
//! 5. The data dir still boots after rotation (server healthy under the
//!    new key), and a re-run of `janux rotate-key` under the OLD key proves
//!    through the real binary that no row decrypts anymore (every row is
//!    skipped and warned about, never double-encrypted).

use std::collections::HashSet;
use std::path::{Path, PathBuf};

use crate::common;

/// The full `janux rotate-key` contract, end to end.
#[tokio::test]
async fn rekey_covers_every_encrypted_table_end_to_end() {
    use crate::apikey::ApiKey;
    use crate::provision::ScimTarget;

    let old_key = common::test_encryption_key();
    let new_key = "ab".repeat(32);
    let foreign_key = "1".repeat(64);

    // The process-wide key is first-call-wins; the shared suite provisions
    // with the tests/test_config.toml key — the same key this test treats
    // as "the old key".
    let _ = crate::crypto::setup_encryption_key(&old_key);

    // Claim the revocation-store singleton with the scratch dir BEFORE
    // Storage::init: the singleton holds a clone of the db handle for the
    // process lifetime, and an unclaimed store would be set to THIS test's
    // data-dir handle, pinning its file lock against the rekey subprocess
    // (same race provision_sessions handles in the shared suite).
    common::init_revocation_store_scratch().await;

    let tmp = tempfile::tempdir().expect("tempdir");
    let data_dir = tmp.path().join("data");

    // ── 1. Provision one row per encrypted surface, in-process ──────────
    {
        let storage = crate::db::Storage::init(&data_dir).await.expect("init");
        storage
            .new_tenant("rekey-e2e")
            .await
            .expect("tenant");
        storage
            .add_domain("rekey.local", "rekey-e2e")
            .await
            .expect("domain");
        let mut tenant = storage
            .tenant_by_id("rekey-e2e")
            .expect("tenant handle");

        // (1) signing-key private — Key.private
        tenant
            .key_create("rekey.local", "key1")
            .await
            .expect("signing key");

        // (2) social provider secret — SocialProvider.client_secret
        tenant
            .provider_create(
                "prov",
                "cid",
                "e2e-provider-secret",
                "https://issuer.example",
                "http://rekey.local/api/v1/auth/social/prov/verify",
                crate::social::default_scopes(),
                "".to_string(),
            )
            .await
            .expect("provider");

        // Production provisioning API (the `user_create` fixture is
        // internal-suite-only and does not exist in e2e targets).
        let user = tenant
            .user_create_external(Some("rekey-user"), true)
            .await
            .expect("user");

        // (3) TOTP secret — Totp.secret
        tenant
            .add_totp_for_user(user.id, "totp1", "rekey.local", "JBSWY3DPEHPK3PXP")
            .await
            .expect("totp");

        // (4) API-key token — ApiKey.token
        let expires = jiff::Timestamp::now() + jiff::Span::new().hours(24);
        tenant
            .record_api_key(
                user.id,
                "rekey.local",
                "e2e.jwt.token",
                &HashSet::from(["user".to_string()]),
                "e2e-label",
                expires,
            )
            .await
            .expect("api key");

        // (5+6) driver settings blobs — EmailDriver.settings / SMSDriver.settings
        tenant
            .set_email_driver(&crate::driver::EmailDriverParts {
                driver: crate::driver::DRIVER_RESEND.to_string(),
                from: "noreply@rekey.local".to_string(),
                template: "default".to_string(),
                verify_url: "https://rekey.local/login".to_string(),
                settings: r#"{"resend_key":"e2e-mail-token"}"#.to_string(),
            })
            .await
            .expect("mail driver");
        tenant
            .set_sms_driver(
                crate::driver::DRIVER_ALISMS,
                // A FULL OTPDTO-shaped blob: the runtime SMS driver parses
                // the settings per backend (`otp_config_from_row`; rekey
                // itself treats the blob as opaque ciphertext), so the
                // fixture must be valid.
                r#"{"api_key":"e2e-sms-key","api_secret":"e2e-sms-token","template_code":"E2E_TPL","sign_name":"E2E","region_id":"cn-shanghai","endpoint":"dysmsapi.aliyuncs.com"}"#,
            )
            .await
            .expect("sms driver");

        // (7) SCIM target secret — ScimTarget.auth_secret: the normal row
        toasty::create!(ScimTarget {
            tenant_id: "rekey-e2e".to_string(),
            name: "e2e-scim".to_string(),
            base_url: "https://scim.example.com".to_string(),
            auth_secret: crate::crypto::encrypt_secret("e2e-scim-token").expect("encrypt"),
            enabled: false,
            paused: false,
            consecutive_failures: 0,
            last_error: None,
            last_sync_at: None,
        })
        .exec(&mut tenant.database)
        .await
        .expect("scim target");

        // A LEGACY-PLAINTEXT SCIM row (the pre-encryption-at-rest corpus):
        // rekey must upgrade it to marked ciphertext, not skip it.
        toasty::create!(ScimTarget {
            tenant_id: "rekey-e2e".to_string(),
            name: "e2e-scim-legacy".to_string(),
            base_url: "https://scim-legacy.example.com".to_string(),
            auth_secret: "legacy-plain-scim-secret".to_string(),
            enabled: false,
            paused: false,
            consecutive_failures: 0,
            last_error: None,
            last_sync_at: None,
        })
        .exec(&mut tenant.database)
        .await
        .expect("legacy scim target");

        // A row under a THIRD key: undecryptable under the old key — rekey
        // must skip and report it, never double-encrypt it.
        let foreign = crate::crypto::parse_key_hex(&foreign_key).expect("foreign cipher");
        let foreign_ct =
            crate::crypto::encrypt_secret_with(&foreign, "foreign.jwt.token").expect("encrypt");
        toasty::create!(ApiKey {
            id: uuid::Uuid::new_v4(),
            tenant_id: "rekey-e2e".to_string(),
            user_id: user.id,
            domain_id: "rekey.local".to_string(),
            token: foreign_ct,
            roles: "[]".to_string(),
            label: "e2e-foreign".to_string(),
            expires_at: expires,
            revoked_at: None,
        })
        .exec(&mut tenant.database)
        .await
        .expect("foreign api key");
        // `storage`/`tenant` drop here — the subprocesses below open the
        // data dir exclusively.
    }
    // Let the toasty pool release the file lock before the CLI runs
    // (same race the shared-env provisioning handles in common.rs).
    tokio::time::sleep(std::time::Duration::from_millis(150)).await;

    // ── 2. The REAL CLI: `janux rotate-key <new-key>` ───────────────────
    let port = common::pick_free_port();
    let cfg_old = write_config(tmp.path(), &data_dir, &old_key, port, "old.toml");
    let cfg_new = write_config(tmp.path(), &data_dir, &new_key, port, "new.toml");

    let out = run_janux(&cfg_old, &["rotate-key", &new_key]);
    assert!(
        out.status.success(),
        "rekey failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout).to_string();
    let stderr = String::from_utf8_lossy(&out.stderr).to_string();
    assert!(
        stdout.contains("Rekeyed 1 tenant(s): 1 signing key(s), 1 provider secret(s), \
                          1 TOTP secret(s), 1 API key(s), 2 SCIM target(s), \
                          2 driver setting(s); 1 legacy plaintext row(s) upgraded."),
        "unexpected rekey report: {stdout}"
    );
    assert!(
        stderr.contains("WARNING: 1 row(s) were NOT decryptable"),
        "the undecryptable row must be reported loudly: {stderr}"
    );

    // ── 3. Byte-level verification: new key decrypts, old key does not ──
    let cipher = crate::crypto::parse_key_hex(&new_key).expect("new cipher");
    {
        let storage = crate::db::Storage::init(&data_dir).await.expect("reload");
        let mut tenant = storage
            .tenant_by_id("rekey-e2e")
            .expect("tenant handle");

        // (1) signing-key private
        let keys = tenant.all_keys().await.expect("keys");
        assert_eq!(keys.len(), 1);
        let stored_priv = String::from_utf8_lossy(&keys[0].private).to_string();
        assert!(
            crate::crypto::decrypt_secret(&stored_priv).is_err(),
            "the OLD key must not decrypt the rekeyed signing private"
        );
        let pem = crate::crypto::decrypt_secret_with(&cipher, &stored_priv)
            .expect("new key decrypts the signing private");
        assert!(pem.contains("PRIVATE KEY"), "the PEM survives the rekey");

        // (2) provider secret
        let providers = tenant.all_providers().await;
        assert_eq!(providers.len(), 1);
        assert!(crate::crypto::decrypt_secret(&providers[0].client_secret).is_err());
        assert_eq!(
            crate::crypto::decrypt_secret_with(&cipher, &providers[0].client_secret)
                .expect("provider secret"),
            "e2e-provider-secret"
        );

        // (3) TOTP secret
        let user = tenant
            .user_by_external_id("rekey-user")
            .await
            .expect("user");
        let page = tenant
            .totps_page_for_user(Some(user.id), None, 1024, 0)
            .await
            .expect("totp page");
        assert_eq!(page.items.len(), 1);
        let stored_totp = page.items[0].secret.clone();
        assert!(crate::crypto::decrypt_secret(&stored_totp).is_err());
        assert_eq!(
            crate::crypto::decrypt_secret_with(&cipher, &stored_totp).expect("totp secret"),
            "JBSWY3DPEHPK3PXP"
        );

        // (4) API-key tokens — the good row rekeyed, the foreign row skipped
        let api_keys: Vec<ApiKey> = ApiKey::filter(ApiKey::fields().tenant_id().eq("rekey-e2e"))
            .exec(&mut tenant.database)
            .await
            .expect("api keys");
        assert_eq!(api_keys.len(), 2);
        let good = api_keys
            .iter()
            .find(|k| k.label == "e2e-label")
            .expect("good key");
        assert!(crate::crypto::decrypt_secret(&good.token).is_err());
        assert_eq!(
            crate::crypto::decrypt_secret_with(&cipher, &good.token).expect("token"),
            "e2e.jwt.token",
            "the token survives the rekey byte-for-byte"
        );
        let foreign_row = api_keys
            .iter()
            .find(|k| k.label == "e2e-foreign")
            .expect("foreign key");
        assert!(
            crate::crypto::decrypt_secret(&foreign_row.token).is_err(),
            "the foreign row was never decryptable under the old key"
        );
        assert!(
            crate::crypto::decrypt_secret_with(&cipher, &foreign_row.token).is_err(),
            "the foreign row was never re-encrypted (no double-encryption)"
        );

        // (5+6) driver settings blobs
        let mail = tenant
            .email_driver_row()
            .await
            .expect("mail row")
            .expect("mail row present");
        assert!(crate::crypto::decrypt_secret(&mail.settings).is_err());
        assert_eq!(
            crate::crypto::decrypt_secret_with(&cipher, &mail.settings)
                .expect("mail settings"),
            r#"{"resend_key":"e2e-mail-token"}"#
        );
        let sms = tenant
            .sms_driver_row()
            .await
            .expect("sms row")
            .expect("sms row present");
        assert!(crate::crypto::decrypt_secret(&sms.settings).is_err());
        assert_eq!(
            crate::crypto::decrypt_secret_with(&cipher, &sms.settings).expect("sms settings"),
            r#"{"api_key":"e2e-sms-key","api_secret":"e2e-sms-token","template_code":"E2E_TPL","sign_name":"E2E","region_id":"cn-shanghai","endpoint":"dysmsapi.aliyuncs.com"}"#
        );

        // (7) SCIM targets — the normal row rekeyed, the legacy row upgraded
        let scim: Vec<ScimTarget> =
            ScimTarget::filter(ScimTarget::fields().tenant_id().eq("rekey-e2e"))
                .exec(&mut tenant.database)
                .await
                .expect("scim rows");
        assert_eq!(scim.len(), 2);
        let good_scim = scim.iter().find(|t| t.name == "e2e-scim").expect("scim target");
        assert!(crate::crypto::decrypt_secret(&good_scim.auth_secret).is_err());
        assert_eq!(
            crate::crypto::decrypt_secret_with(&cipher, &good_scim.auth_secret)
                .expect("scim secret"),
            "e2e-scim-token"
        );
        let legacy = scim
            .iter()
            .find(|t| t.name == "e2e-scim-legacy")
            .expect("legacy scim target");
        assert!(
            legacy
                .auth_secret
                .starts_with(crate::crypto::CIPHERTEXT_PREFIX),
            "the legacy plaintext row must be upgraded to marked ciphertext"
        );
        assert_eq!(
            crate::crypto::decrypt_secret_with(&cipher, &legacy.auth_secret)
                .expect("legacy upgraded"),
            "legacy-plain-scim-secret"
        );
        // Storage drops here — the data dir lock is released for the
        // subprocesses below.
    }
    tokio::time::sleep(std::time::Duration::from_millis(150)).await;

    // ── 4. Functional proof through the real binary ─────────────────────
    // Re-running `janux rotate-key` with the OLD config proves the rotation took
    // effect end-to-end: every row is now under the NEW key, so the old key
    // decrypts NOTHING — rekey skips every row and warns loudly instead of
    // re-encrypting ciphertext as if it were plaintext. (The rows stay
    // untouched, so step 5's boot under the new key still proves the data
    // survived.)
    let third_key = "cd".repeat(32);
    let rekey_old = run_janux(&cfg_old, &["rotate-key", &third_key]);
    assert!(
        rekey_old.status.success(),
        "rekey with the old key failed unexpectedly: {}",
        String::from_utf8_lossy(&rekey_old.stderr)
    );
    let rekey_old_err = String::from_utf8_lossy(&rekey_old.stderr).to_string();
    assert!(
        rekey_old_err.contains("NOT decryptable under the old key"),
        "the old key must skip every rekeyed row loudly, got: {rekey_old_err}"
    );

    // ── 5. The rotated data dir still boots ─────────────────────────────
    let mut child = common::spawn_server(&cfg_new).expect("spawn server with the new key");
    let healthy = common::wait_for_health(port).await;
    let _ = child.kill();
    let _ = child.wait();
    assert!(
        healthy,
        "the server must boot healthy on the rotated database"
    );
}

/// Write a minimal server config (cold commands and the boot check need
/// one that parses; only `database_url`, `encryption_key` and `[bind]` matter).
fn write_config(dir: &Path, data_dir: &Path, key: &str, port: u16, name: &str) -> PathBuf {
    let path = dir.join(name);
    let data_dir = data_dir.display().to_string();
    std::fs::write(
        &path,
        format!(
            "database_url = \"turso:{data_dir}/janux.db\"\nencryption_key = \"{key}\"\n\n[bind]\naddress = \"127.0.0.1\"\nport = {port}\n"
        ),
    )
    .expect("write config");
    path
}

/// Run the real janux binary: `janux --config <cfg> <args…>`.
fn run_janux(config: &Path, args: &[&str]) -> std::process::Output {
    std::process::Command::new(common::janux_binary())
        .arg("--config")
        .arg(config)
        .args(args)
        .output()
        .expect("run janux binary")
}