//! DNS TXT challenge for domain-ownership verification.
//!
//! A domain added through the admin API (`admin/domain/create`) is only
//! routed to its tenant once the tenant proves control of the name by
//! publishing a TXT record:
//!
//! ```text
//! _janux-challenge.example.com.  TXT  "janux-verify=<token>"
//! ```
//!
//! `admin/domain/verify` resolves that name and compares the value against
//! the token issued with the challenge. Pending domains are NEVER in the
//! router (`Storage::load_tenant` skips them), so an unproven name serves
//! nothing — the challenge closes the domain-squatting window at creation
//! time, not at verification time.
//!
//! Domains created through the trusted paths (seed config, `tenant/create`
//! bootstrap, tests) are verified at creation and never see this flow: the
//! challenge gates the semi-trusted admin-API surface only. A domain that is
//! a label-aligned subdomain of one of the tenant's VERIFIED domains joins
//! for free — [`crate::utils::domain_matches`] is the same RFC 6265 matcher
//! the cookie scope uses, so `example.com.evil.com` never parents off
//! `example.com`.
//!
//! The resolver is swappable ([`set_txt_lookup_for_tests`]) so the whole
//! comparison logic is unit-testable without the network; production uses
//! hickory over the system configuration with a hard [`LOOKUP_TIMEOUT`].

use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, LazyLock, RwLock};

/// The label the challenge TXT record lives under. Domains cannot contain
/// underscores ([`crate::utils::valid_dns_label`]), so no domain can ever
/// shadow a challenge name.
pub const CHALLENGE_PREFIX: &str = "_janux-challenge";

/// The prefix of the TXT value that must match the issued token.
pub const CHALLENGE_VALUE_PREFIX: &str = "janux-verify=";

/// Hard deadline on a single DNS lookup — a hung resolver must not pin the
/// request task (the verify endpoint is rate-limited, but the deadline keeps
/// one slow nameserver from stacking requests).
pub const LOOKUP_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5);

/// Result of one challenge check. The admin UI maps each variant to an
/// actionable message ("publish the record" vs "it does not match yet").
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ChallengeOutcome {
    /// A TXT record matched the expected value.
    Matched,
    /// The name resolved with no TXT records at all.
    NoRecords,
    /// TXT records exist but none matches.
    NoMatch,
}

/// A TXT lookup: name -> one `String` per TXT record (the character-strings
/// of a single record joined, records kept separate).
pub type TxtFuture = Pin<Box<dyn Future<Output = anyhow::Result<Vec<String>>> + Send>>;
pub type TxtLookupFn = Arc<dyn Fn(&str) -> TxtFuture + Send + Sync>;

/// The process-wide TXT lookup. Built once on first use from the system
/// configuration; a configuration that cannot be read degrades to a loud
/// per-call error rather than a panic at boot (the rest of janux is
/// unaffected — only domain verification needs DNS).
static TXT_LOOKUP: LazyLock<RwLock<TxtLookupFn>> = LazyLock::new(|| {
    let resolver = hickory_resolver::TokioResolver::builder_tokio()
        .ok()
        .and_then(|builder| builder.build().ok());
    RwLock::new(Arc::new(move |name: &str| {
        let resolver = resolver.clone();
        // Own the name: the future is `'static` and the error messages below
        // interpolate it.
        let name = name.to_string();
        // Explicit coercion: `Box::pin` alone yields `Pin<Box<{async block}>>`,
        // which does not coerce inside the `as TxtLookupFn` cast on the Arc.
        let fut: TxtFuture = Box::pin(async move {
            let Some(resolver) = resolver else {
                return Err(anyhow::anyhow!(
                    "no DNS resolver available (system configuration unreadable)"
                ));
            };
            let lookup = tokio::time::timeout(LOOKUP_TIMEOUT, resolver.txt_lookup(name.as_str()))
                .await
                .map_err(|_| {
                    anyhow::anyhow!(
                        "DNS lookup for {name} timed out after {}s",
                        LOOKUP_TIMEOUT.as_secs()
                    )
                })?
                .map_err(|e| anyhow::anyhow!("DNS lookup for {name} failed: {e}"))?;
            use hickory_resolver::proto::rr::RData;
            let mut out = Vec::new();
            for record in lookup.answers() {
                // `data` is a public field on hickory-proto 0.26's `Record`.
                if let RData::TXT(txt) = &record.data {
                    // One TXT record may carry several character-strings
                    // (RFC 1035 §3.3.14); challenge values are single-string,
                    // but joining keeps multi-string records comparable.
                    let mut joined = String::new();
                    for chunk in txt.txt_data.iter() {
                        joined.push_str(&String::from_utf8_lossy(chunk));
                    }
                    out.push(joined);
                }
            }
            Ok(out)
        });
        fut
    }) as TxtLookupFn)
});

/// Swap the TXT lookup — tests only (suites run `--test-threads=1`).
#[cfg(all(test, janux_internal_tests))]
pub fn set_txt_lookup_for_tests(f: TxtLookupFn) {
    *TXT_LOOKUP.write().expect("txt lookup lock") = f;
}

async fn lookup_txt(name: &str) -> anyhow::Result<Vec<String>> {
    // Clone the Arc out from under the read lock: never await while holding it.
    let f = TXT_LOOKUP.read().expect("txt lookup lock").clone();
    f(name).await
}

/// Normalize a candidate domain: trim, strip AT MOST one trailing dot (the
/// FQDN spelling `example.com.`), lowercase (hostnames are case-insensitive
/// and the router matches exactly — storing a case variant would create a
/// second, squattable name). `None` only for an empty result; a malformed
/// spelling like `trailing..` survives normalization as `trailing.` and is
/// then refused by [`valid_domain`] rather than silently accepted.
pub fn normalize_domain(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    let stripped = trimmed.strip_suffix('.').unwrap_or(trimmed);
    let normalized = stripped.to_ascii_lowercase();
    (!normalized.is_empty()).then_some(normalized)
}

/// Shape validation for a domain name: 1–253 chars, dot-separated labels
/// that each satisfy [`crate::utils::valid_dns_label`] (which rejects
/// underscores, empty labels, and leading/trailing hyphens), no empty or
/// trailing label.
pub fn valid_domain(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 253
        && !name.starts_with('.')
        && !name.ends_with('.')
        && !name.contains("..")
        && name.split('.').all(crate::utils::valid_dns_label)
}

/// The challenge name for a domain: `_janux-challenge.<domain>`. `None` when
/// the domain is not well-formed — callers refuse before issuing.
pub fn challenge_name(domain: &str) -> Option<String> {
    let normalized = normalize_domain(domain)?;
    if !valid_domain(&normalized) {
        return None;
    }
    Some(format!("{CHALLENGE_PREFIX}.{normalized}"))
}

/// A fresh challenge token: 256 bits from the CSPRNG, hex-encoded. Public
/// material by design — it is published as a DNS TXT value — but single-use
/// in spirit: [`crate::Storage::complete_verification`] clears it on success.
pub fn new_challenge_token() -> String {
    hex::encode(rand::random::<[u8; 32]>())
}

/// The TXT value a token must appear as.
pub fn challenge_value(token: &str) -> String {
    format!("{CHALLENGE_VALUE_PREFIX}{token}")
}

/// Check the published TXT record against the token. Lookup errors (timeout,
/// NXDOMAIN handling is hickory's, SERVFAIL) surface as `Err` — the handler
/// renders them generically and logs the detail server-side.
pub async fn verify_challenge(domain: &str, token: &str) -> anyhow::Result<ChallengeOutcome> {
    let Some(name) = challenge_name(domain) else {
        // Unformable name: never matches. The admin path validates shape
        // before issuing, so this is defense in depth.
        return Ok(ChallengeOutcome::NoMatch);
    };
    let expected = challenge_value(token);
    let records = lookup_txt(&name).await?;
    if records.is_empty() {
        return Ok(ChallengeOutcome::NoRecords);
    }
    // Tokens are hex and the prefix is fixed-case: case-insensitive compare
    // is safe and forgives DNS-tooling casing quirks.
    if records
        .iter()
        .any(|r| r.trim().eq_ignore_ascii_case(&expected))
    {
        return Ok(ChallengeOutcome::Matched);
    }
    Ok(ChallengeOutcome::NoMatch)
}

#[cfg(all(test, janux_internal_tests))]
mod tests {
    use super::*;

    /// Install a mock lookup returning `records` for every name (or an error).
    fn mock(result: Result<Vec<String>, &'static str>) {
        let owned: Vec<String> = result.as_ref().ok().cloned().unwrap_or_default();
        let err: Option<String> = result.as_ref().err().map(|e| e.to_string());
        set_txt_lookup_for_tests(Arc::new(move |_name: &str| {
            let owned = owned.clone();
            let err = err.clone();
            Box::pin(async move {
                if let Some(e) = err {
                    return Err(anyhow::anyhow!("{e}"));
                }
                Ok(owned)
            })
        }));
    }

    fn token() -> String {
        // Fixed token so expectations are readable; the real path generates.
        "a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90".to_string()
    }

    // ── name construction & shape validation ─────────────────────────────

    #[test]
    fn challenge_name_prepends_and_normalizes() {
        assert_eq!(
            challenge_name("example.com").as_deref(),
            Some("_janux-challenge.example.com")
        );
        // Case + trailing dot normalize (the router matches exactly, so the
        // name must be canonical too).
        assert_eq!(
            challenge_name("Example.COM.").as_deref(),
            Some("_janux-challenge.example.com")
        );
        // Subdomains nest.
        assert_eq!(
            challenge_name("app.example.com").as_deref(),
            Some("_janux-challenge.app.example.com")
        );
    }

    #[test]
    fn challenge_name_refuses_malformed_domains() {
        assert_eq!(challenge_name(""), None);
        assert_eq!(challenge_name("   "), None);
        assert_eq!(challenge_name("exa mple.com"), None);
        assert_eq!(challenge_name("ex_ample.com"), None); // underscore: would collide with challenge names
        assert_eq!(challenge_name("-bad.com"), None);
        assert_eq!(challenge_name("bad-.com"), None);
        assert_eq!(challenge_name("a..b"), None);
        assert_eq!(challenge_name(".leading.com"), None);
        assert_eq!(challenge_name("trailing.."), None);
    }

    #[test]
    fn valid_domain_accepts_real_shapes() {
        assert!(valid_domain("example.com"));
        assert!(valid_domain("a.b.c.example.co.uk"));
        assert!(valid_domain("localhost"));
        assert!(valid_domain("x--y.test"));
        assert!(!valid_domain(""));
        assert!(!valid_domain(&"a".repeat(254)));
    }

    #[test]
    fn normalize_lowercases_and_trims() {
        assert_eq!(
            normalize_domain("  Example.COM.  ").as_deref(),
            Some("example.com")
        );
        assert_eq!(normalize_domain(""), None);
    }

    #[test]
    fn token_is_256_bit_hex_and_fresh() {
        let a = new_challenge_token();
        let b = new_challenge_token();
        assert_eq!(a.len(), 64);
        assert!(a.chars().all(|c| c.is_ascii_hexdigit()));
        assert_ne!(a, b, "tokens must not repeat");
    }

    // ── challenge verification ────────────────────────────────────────────

    #[tokio::test]
    async fn matching_record_verifies() {
        let _gate = crate::test_gate::dns().await;
        let t = token();
        mock(Ok(vec![challenge_value(&t)]));
        assert_eq!(
            verify_challenge("example.com", &t).await.unwrap(),
            ChallengeOutcome::Matched
        );
    }

    #[tokio::test]
    async fn comparison_is_case_and_whitespace_tolerant() {
        let _gate = crate::test_gate::dns().await;
        let t = token();
        mock(Ok(vec![format!("  JANUX-VERIFY={t}  ")]));
        assert_eq!(
            verify_challenge("example.com", &t).await.unwrap(),
            ChallengeOutcome::Matched
        );
    }

    #[tokio::test]
    async fn missing_records_and_wrong_value_are_distinct_outcomes() {
        let _gate = crate::test_gate::dns().await;
        let t = token();
        mock(Ok(vec![]));
        assert_eq!(
            verify_challenge("example.com", &t).await.unwrap(),
            ChallengeOutcome::NoRecords
        );
        mock(Ok(vec![
            "janux-verify=deadbeef".to_string(),
            "v=spf1 -all".to_string(),
        ]));
        assert_eq!(
            verify_challenge("example.com", &t).await.unwrap(),
            ChallengeOutcome::NoMatch
        );
    }

    #[tokio::test]
    async fn lookup_errors_propagate() {
        let _gate = crate::test_gate::dns().await;
        let t = token();
        mock(Err("SERVFAIL"));
        assert!(verify_challenge("example.com", &t).await.is_err());
    }

    #[tokio::test]
    async fn malformed_domain_never_matches_without_looking_up() {
        let _gate = crate::test_gate::dns().await;
        // A poisoned lookup would still not turn an unformable name into a match.
        mock(Ok(vec!["janux-verify=anything".to_string()]));
        assert_eq!(
            verify_challenge("ex_ample.com", &token()).await.unwrap(),
            ChallengeOutcome::NoMatch
        );
    }
}
