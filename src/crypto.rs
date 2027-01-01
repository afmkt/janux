use aes_gcm::{
    Aes256Gcm, Key, Nonce,
    aead::{Aead, KeyInit},
};
use anyhow::{Result, anyhow};
use base64::{Engine, engine::general_purpose::STANDARD as BASE64};
use std::sync::OnceLock;

const KEY_BYTES: usize = 32;

/// M-8: the version marker on every ciphertext written by
/// [`encrypt_secret`] / [`encrypt_secret_with`]. "This row is ciphertext"
/// becomes a FACT of the format instead of a guess from a decrypt failure:
/// a marked value MUST decrypt, and a decrypt failure on one is a hard
/// error — never a fallback to the stored value.
///
/// The marker cannot collide with either legacy form: `:` is not in the
/// base64 alphabet, so marked values never decode as base64 and unmarked
/// ciphertext never starts with the prefix. Legacy plaintext secrets
/// (JWTs, JSON documents) never start with `v1:` in practice either — a
/// legacy row that somehow did is refused as corrupt marked ciphertext,
/// failing loudly instead of silently degrading.
pub const CIPHERTEXT_PREFIX: &str = "v1:";

static ENCRYPTION_KEY: OnceLock<Key<Aes256Gcm>> = OnceLock::new();

pub fn setup_encryption_key(hex_key: &str) -> Result<()> {
    let bytes =
        hex::decode(hex_key).map_err(|e| anyhow!("encryption_key must be hex-encoded: {e}"))?;
    if bytes.len() != KEY_BYTES {
        anyhow::bail!(
            "encryption_key must be exactly {} bytes ({} hex chars), got {}",
            KEY_BYTES,
            KEY_BYTES * 2,
            bytes.len()
        );
    }
    ENCRYPTION_KEY
        .set(*Key::<Aes256Gcm>::from_slice(&bytes))
        .map_err(|_| anyhow!("encryption key already initialized"))?;
    Ok(())
}

fn get_encryption_key() -> Result<&'static Key<Aes256Gcm>> {
    ENCRYPTION_KEY
        .get()
        .ok_or_else(|| anyhow!("encryption key is not set; secrets at rest cannot be protected"))
}

pub fn encrypt_secret(plaintext: &str) -> Result<String> {
    encrypt_secret_with(get_encryption_key()?, plaintext)
}

pub fn decrypt_secret(encrypted: &str) -> Result<String> {
    decrypt_secret_with(get_encryption_key()?, encrypted)
}

/// An explicit AES-256-GCM cipher — the explicit-key variant used by the
/// rekey tool (G-150). The process-wide key is a first-call-wins
/// `OnceLock` and cannot be swapped in place, so rekey decrypts with the
/// global OLD key and encrypts with an explicit NEW cipher.
pub type SecretCipher = Key<Aes256Gcm>;

/// Parse and validate a 64-hex-char (32-byte) key — the same rules
/// `setup_encryption_key` enforces.
pub fn parse_key_hex(hex_key: &str) -> Result<SecretCipher> {
    let bytes =
        hex::decode(hex_key).map_err(|e| anyhow!("encryption key must be hex-encoded: {e}"))?;
    if bytes.len() != KEY_BYTES {
        anyhow::bail!(
            "encryption key must be exactly {} bytes ({} hex chars), got {}",
            KEY_BYTES,
            KEY_BYTES * 2,
            bytes.len()
        );
    }
    Ok(*SecretCipher::from_slice(&bytes))
}

pub fn encrypt_secret_with(cipher: &SecretCipher, plaintext: &str) -> Result<String> {
    let cipher = Aes256Gcm::new(cipher);
    let nonce: [u8; 12] = rand::random();
    let ciphertext = cipher
        .encrypt(Nonce::from_slice(&nonce), plaintext.as_bytes())
        .map_err(|e| anyhow!("AES-GCM encryption failed: {e}"))?;

    let mut out = nonce.to_vec();
    out.extend(ciphertext);
    // M-8: every NEW write is version-marked — legacy becomes a format
    // fact, not a decrypt-failure guess.
    Ok(format!("{CIPHERTEXT_PREFIX}{}", BASE64.encode(out)))
}

pub fn decrypt_secret_with(cipher: &SecretCipher, encrypted: &str) -> Result<String> {
    // M-8: accepts BOTH marked (v1) and unmarked (v0 — rows written
    // before the marker existed) ciphertext; stripping an absent prefix
    // is a no-op, so v0 rows keep loading until `janux rotate-key` marks them.
    let payload = encrypted
        .strip_prefix(CIPHERTEXT_PREFIX)
        .unwrap_or(encrypted);
    let cipher = Aes256Gcm::new(cipher);
    let data = BASE64
        .decode(payload)
        .map_err(|e| anyhow!("invalid ciphertext: {e}"))?;

    if data.len() < 12 {
        return Err(anyhow!("ciphertext too short"));
    }

    let (nonce_bytes, ciphertext) = data.split_at(12);
    let nonce_array: [u8; 12] = nonce_bytes.try_into().expect("slice with incorrect length");
    let plaintext = cipher
        .decrypt(Nonce::from_slice(&nonce_array), ciphertext.as_ref())
        .map_err(|e| anyhow!("decryption failed: {e}"))?;

    String::from_utf8(plaintext).map_err(|e| anyhow!("UTF-8 decode failed: {e}"))
}

/// The SMALLEST size this module's ciphertext can have: nonce (12) +
/// GCM tag (16), empty plaintext. A value that base64-decodes to fewer
/// bytes than this CANNOT be our ciphertext, so it can never be mistaken
/// for one — the shape floor for M-8's classification.
const MIN_CIPHERTEXT_BYTES: usize = 12 + 16;

/// Whether `stored` is shaped like this module's own UNMARKED (v0)
/// ciphertext: valid base64 of at least [`MIN_CIPHERTEXT_BYTES`] (28)
/// bytes. `encrypt_secret` always writes base64 of nonce+ciphertext+tag,
/// so real ciphertext always clears the floor — while every legacy
/// plaintext secret in the tree stays UNDER it or out of the alphabet
/// entirely: JWTs carry `.` and JSON `{` (not base64 at all), and TOTP
/// base32 secrets are ≤ 32 chars = ≤ 24 decoded bytes (totp-rs's 20-byte
/// default encodes to 32 base32 chars). Marked (v1) values are classified
/// by their prefix BEFORE this shape check runs, so the `:` in the marker
/// never reaches here.
///
/// Residual ambiguity (documented, M-8): a legacy PLAINTEXT value of ≥ 38
/// base64-alphabet chars is indistinguishable from v0 ciphertext and is
/// refused loudly on decrypt failure — no shipped corpus reaches that
/// size; `janux rotate-key` marks rows so the ambiguity dies with the v0 rows.
fn looks_like_ciphertext(stored: &str) -> bool {
    BASE64.decode(stored).is_ok_and(|b| b.len() >= MIN_CIPHERTEXT_BYTES)
}

/// The form of a stored secret — the M-8 "fact of the format"
/// classification that replaces the old decrypt-failure guess.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum StoredForm {
    /// `v1:`-marked ciphertext: MUST decrypt; no fallback of any kind.
    Marked,
    /// Unmarked base64-shaped value: v0 ciphertext written before the
    /// marker existed. MUST decrypt — a failure here means the wrong key
    /// or a tampered row, never plaintext.
    LegacyCipher,
    /// Unmarked value not shaped like ciphertext: legacy plaintext written
    /// before encryption at rest. The stored value IS the secret (the
    /// `janux rotate-key` tool upgrades these rows to marked ciphertext).
    LegacyPlain,
}

fn classify_stored(stored: &str) -> StoredForm {
    if stored.starts_with(CIPHERTEXT_PREFIX) {
        StoredForm::Marked
    } else if looks_like_ciphertext(stored) {
        StoredForm::LegacyCipher
    } else {
        StoredForm::LegacyPlain
    }
}

/// Decrypt a stored secret under the process-wide key, classifying the row
/// FIRST (M-8 — the fail-closed read path):
///
/// - [`StoredForm::Marked`] / [`StoredForm::LegacyCipher`]: the value IS
///   ciphertext, so a decrypt failure is a HARD error — the key was
///   rotated without `janux rotate-key`, or the row was tampered with. Never a
///   fallback to the stored value: that hands the consumer the ciphertext
///   as if it were the secret, and poisons revocation blacklists with
///   `SHA256(ciphertext)` while the real token keeps verifying (H-6).
/// - [`StoredForm::LegacyPlain`]: not ciphertext-shaped at all, so the
///   stored value IS the secret — the one tolerated fallback, and it fires
///   LOUDLY (metric counter + WARN) on every occurrence so the legacy
///   corpus stays visible until `janux rotate-key` marks every row.
///
/// Returns `(plaintext, was_legacy_plaintext)`.
pub fn decrypt_stored(stored: &str) -> Result<(String, bool)> {
    match classify_stored(stored) {
        StoredForm::Marked => decrypt_secret_with(get_encryption_key()?, stored)
            .map(|plain| (plain, false))
            .map_err(|e| {
                anyhow!(
                    "marked (v1) secret decrypt failed under the current key \
                     (encryption key rotated without `janux rotate-key`? tampered row?): {e}"
                )
            }),
        StoredForm::LegacyCipher => {
            decrypt_secret_with(get_encryption_key()?, stored)
                .map(|plain| (plain, false))
                .map_err(|e| {
                    anyhow!(
                        "unmarked ciphertext-shaped secret decrypt failed under the current key \
                         (pre-marker row under a rotated key? tampered row?): {e} — \
                         run `janux rotate-key` with the OLD key to repair it"
                    )
                })
        }
        StoredForm::LegacyPlain => {
            // G-150 upgrade path owns these rows; until rekey marks them,
            // every read is counted and logged (M-8) — never silent.
            crate::ops::record_secret_legacy_fallback();
            tracing::warn!(
                target: "auth::crypto",
                "secret read fell back to legacy plaintext (stored value used as-is; value NOT logged) — run `janux rotate-key` to upgrade the row to marked ciphertext"
            );
            Ok((stored.to_string(), true))
        }
    }
}

/// Decrypt a stored secret for a path where the plaintext must be EXACT —
/// the H-6 loud-failure primitive, hardened by M-8's format classification
/// (see [`decrypt_stored`]). A decrypt failure on marked or
/// ciphertext-shaped input is a LOUD error, never a fallback string: the
/// revocation paths blacklist `SHA256(plaintext)`, so falling back would
/// blacklist the CIPHERTEXT while the real JWT keeps verifying until `exp`
/// (up to a year) with the registry reporting `revoked: true`.
///
/// The one value the fallback still accepts is one that is not
/// ciphertext-shaped at all — the legacy-plaintext case (rows written
/// before encryption at rest, where the stored value IS the secret; the
/// `janux rotate-key` tool upgrades those to ciphertext on its way through).
/// That fallback fires the `janux_secret_legacy_fallback_total` metric and
/// a WARN on every occurrence.
pub fn decrypt_secret_strict(stored: &str) -> Result<String> {
    decrypt_stored(stored).map(|(plain, _)| plain)
}

#[cfg(all(test, janux_internal_tests))]
mod tests {
    use super::*;

    /// The process-wide key is first-call-wins; every fixture in the tree
    /// sets the all-zero key, and "foreign" tests use all-ones (the same
    /// convention as the db.rs loud-revocation test).
    fn global_cipher() -> SecretCipher {
        let _ = setup_encryption_key(&"0".repeat(64));
        *ENCRYPTION_KEY.get().expect("encryption key set")
    }

    fn foreign_cipher() -> SecretCipher {
        parse_key_hex(&"1".repeat(64)).expect("foreign cipher")
    }

    /// Build a v0 (unmarked, pre-M-8) ciphertext under `cipher` exactly the
    /// way `encrypt_secret_with` wrote before the version marker existed:
    /// bare base64 of nonce || ciphertext || tag.
    fn v0_ciphertext(cipher: &SecretCipher, plaintext: &str) -> String {
        let gcm = Aes256Gcm::new(cipher);
        let nonce: [u8; 12] = rand::random();
        let ct = gcm
            .encrypt(Nonce::from_slice(&nonce), plaintext.as_bytes())
            .expect("v0 encrypt");
        let mut out = nonce.to_vec();
        out.extend(ct);
        BASE64.encode(out)
    }

    #[test]
    fn encrypt_writes_v1_marked_ciphertext() {
        let _ = setup_encryption_key(&"0".repeat(64));
        let ct = encrypt_secret("some.jwt.token").expect("encrypt");
        assert!(
            ct.starts_with(CIPHERTEXT_PREFIX),
            "new writes are version-marked: {ct}"
        );
        assert_eq!(
            decrypt_secret_strict(&ct).expect("roundtrip"),
            "some.jwt.token"
        );
    }

    #[test]
    fn marked_row_under_a_foreign_key_is_a_hard_error() {
        // Negative control for M-8: the old `decrypt_secret_or_legacy`
        // returned the CIPHERTEXT here as if it were the secret (and the
        // revocation path would blacklist SHA256(ciphertext)).
        let foreign = foreign_cipher();
        let ct = encrypt_secret_with(&foreign, "real.jwt.token").expect("encrypt");
        assert!(ct.starts_with(CIPHERTEXT_PREFIX));
        let err = decrypt_secret_strict(&ct).expect_err("wrong-key marked row fails loudly");
        assert!(err.to_string().contains("decrypt failed"), "{err}");
    }

    #[test]
    fn unmarked_v0_ciphertext_still_decrypts() {
        // Backward compatibility: rows written before the marker existed
        // keep loading through the strict read path.
        let cipher = global_cipher();
        let v0 = v0_ciphertext(&cipher, "legacy.cipher.jwt");
        assert!(!v0.starts_with(CIPHERTEXT_PREFIX));
        assert_eq!(
            decrypt_secret_strict(&v0).expect("v0 row decrypts"),
            "legacy.cipher.jwt"
        );
    }

    #[test]
    fn unmarked_v0_ciphertext_under_a_foreign_key_is_a_hard_error() {
        // The M-8 behavior change: undecryptable ciphertext-shaped input is
        // a hard error, never a silent fallback to the ciphertext string.
        let v0 = v0_ciphertext(&foreign_cipher(), "real.jwt.token");
        let err = decrypt_secret_strict(&v0).expect_err("wrong-key v0 row fails loudly");
        assert!(err.to_string().contains("decrypt failed"), "{err}");
        assert!(err.to_string().contains("janux rotate-key"), "{err}");
    }

    #[test]
    fn legacy_plaintext_falls_back_loudly_and_counts() {
        let _ = setup_encryption_key(&"0".repeat(64));
        // JWT/JSON-shaped legacy plaintext: never ciphertext-shaped.
        let stored = "eyJlegacy.plaintext.jwt";
        assert_eq!(
            decrypt_secret_strict(stored).expect("plaintext fallback"),
            stored
        );
        // The suite runs tests in parallel (other legacy-tolerant fixtures
        // may fire the fallback too), so assert monotonic growth, not an
        // exact delta.
        assert!(
            crate::ops::secret_legacy_fallback_count() >= 1,
            "every fallback fires the M-8 metric"
        );
    }

    #[test]
    fn cipher_shaped_plaintext_is_refused_not_guessed() {
        // Documented M-8 residual: an unmarked value that clears the
        // 28-byte ciphertext floor but is undecryptable is indistinguishable
        // from v0 ciphertext — refuse it loudly (rekey the row) instead of
        // guessing plaintext. No shipped legacy corpus reaches this size
        // (JWT/JSON are not base64; TOTP base32 is ≤ 32 chars = ≤ 24 bytes).
        let _ = setup_encryption_key(&"0".repeat(64));
        let shaped_plaintext = "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXPJBSWY3DPEHPK"; // 44 chars → 33 bytes
        assert_eq!(shaped_plaintext.len(), 44);
        assert!(looks_like_ciphertext(shaped_plaintext));
        let err = decrypt_secret_strict(shaped_plaintext)
            .expect_err("cipher-shaped undecryptable input is refused");
        assert!(err.to_string().contains("janux rotate-key"), "{err}");

        // And the floor itself: a value below MIN_CIPHERTEXT_BYTES is never
        // shaped like ciphertext — this is what keeps legacy base32 TOTP
        // secrets (32 chars = 24 decoded bytes) on the plaintext fallback.
        assert!(!looks_like_ciphertext("JBSWY3DPEHPK3PXP"));
    }

    #[test]
    fn decrypt_stored_reports_the_row_form() {
        let _ = setup_encryption_key(&"0".repeat(64));
        let ct = encrypt_secret("marked.jwt").expect("encrypt");
        let (plain, legacy) = decrypt_stored(&ct).expect("marked decrypts");
        assert_eq!(plain, "marked.jwt");
        assert!(!legacy, "a marked row is never legacy plaintext");

        let (plain, legacy) = decrypt_stored("legacy.plain.json").expect("plaintext fallback");
        assert_eq!(plain, "legacy.plain.json");
        assert!(legacy);
    }

    // ── Consolidated from tests/unit/crypto_unit.rs (G-137 suite): the
    // same product functions, now living with the module they test. The
    // process key is first-call-wins across the binary, so every test sets
    // the all-zero convention key like the fixtures above. (The old file's
    // `m8_strict_reads_...` test dissolved: marked-roundtrip and legacy
    // fallback are covered above, and its tampered-ciphertext case hits the
    // same GCM failure path as `marked_row_under_a_foreign_key_...`.)

    #[test]
    fn setup_rejects_invalid_keys_without_consuming_the_lock() {
        // Validation runs BEFORE the OnceLock set, so these failures leave
        // the process key unset and a later valid setup still succeeds.
        assert!(
            setup_encryption_key("not hex!!").is_err(),
            "non-hex must be rejected"
        );
        assert!(setup_encryption_key("abcd").is_err(), "too short must fail");
        assert!(
            setup_encryption_key(&"0".repeat(62)).is_err(),
            "31-byte key must be rejected (AES-256 needs exactly 32 bytes)"
        );
        assert!(
            setup_encryption_key(&"0".repeat(66)).is_err(),
            "33-byte key must be rejected"
        );
        // A valid setup afterwards proves the failures consumed nothing —
        // harmless no-op if an earlier test already won the OnceLock.
        let _ = setup_encryption_key(&"0".repeat(64));
    }

    #[test]
    fn secrets_roundtrip_through_aes_gcm() {
        let _ = setup_encryption_key(&"0".repeat(64));
        let long = "x".repeat(4096);
        for secret in ["s3cret", "", "unicode: 密钥 🔑", long.as_str()] {
            let ct = encrypt_secret(secret).expect("encrypt");
            assert_ne!(ct, secret, "ciphertext must not be the plaintext");
            assert_eq!(decrypt_secret(&ct).expect("decrypt"), secret);
        }
    }

    #[test]
    fn encryption_is_probabilistic_unique_nonces() {
        let _ = setup_encryption_key(&"0".repeat(64));
        let cts: Vec<String> = (0..64)
            .map(|_| encrypt_secret("same-secret").expect("encrypt"))
            .collect();
        let unique: std::collections::HashSet<&String> = cts.iter().collect();
        assert_eq!(
            unique.len(),
            cts.len(),
            "random nonce per encryption — identical ciphertexts would leak equality of secrets"
        );
    }

    #[test]
    fn tampered_or_malformed_ciphertext_is_rejected() {
        let _ = setup_encryption_key(&"0".repeat(64));
        let ct = encrypt_secret("payload").expect("encrypt");

        // Flip one character of the base64 body (the auth tag covers it).
        let mut chars: Vec<char> = ct.chars().collect();
        let last = chars.len() - 1;
        chars[last] = if chars[last] == 'A' { 'B' } else { 'A' };
        let tampered: String = chars.into_iter().collect();
        assert_ne!(tampered, ct);
        assert!(
            decrypt_secret(&tampered).is_err(),
            "the AES-GCM auth tag must reject tampering"
        );

        assert!(
            decrypt_secret("!!!not base64!!!").is_err(),
            "non-base64 input must be rejected"
        );
        assert!(decrypt_secret("").is_err(), "empty input must be rejected");
        // Valid base64, but shorter than the 12-byte nonce prefix.
        let short = BASE64.encode(b"tiny");
        assert!(
            decrypt_secret(&short).is_err(),
            "sub-nonce input must be rejected"
        );
    }
}
