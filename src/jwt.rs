use crate::cache::EphemCache;
use crate::key::Key;
use anyhow::Result;
use base64::Engine;
use jiff::ToSpan;
use jsonwebtoken::Algorithm;
use jsonwebtoken::DecodingKey;
use jsonwebtoken::EncodingKey;
use jsonwebtoken::Header;
use jsonwebtoken::Validation;
// use rsa::RsaPublicKey;
// use rsa::pkcs8::DecodePublicKey;
// use rsa::traits::PublicKeyParts;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use sha2::Digest;
use std::path::Path;
use std::sync::LazyLock;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Claim<T> {
    pub iss: String,
    pub sub: String,
    pub aud: String,
    pub exp: usize,
    pub iat: usize,
    pub nbf: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub nonce: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub auth_time: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub acr: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub amr: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub at_hash: Option<String>,
    #[serde(flatten)]
    pub data: T,
}

// ──────────────────────────────────────────
// Internal vs. OIDC token generation
// ──────────────────────────────────────────

/// Parameters for the OIDC `/token` path.
#[derive(Debug, Clone)]
pub struct JwtOidcParams {
    /// client_id of the registered OAuth2 client (-> JWT aud)
    pub client_id: String,
    /// nonce from the original AuthorizeRequest / authorization code session
    pub nonce: Option<String>,
    /// MFA factors used for this authentication, e.g. ["pwd", "otp"]
    pub amr: Option<Vec<String>>,
    /// Auth Context Class Reference -- strongest factor achieved (e.g. "1", "2")
    pub acr: Option<String>,
    /// Access token value used to derive at_hash; None for flows without an access token
    pub access_token: Option<String>,
    /// Original authentication time (unix seconds). None stamps `now` (a fresh
    /// authentication just occurred); refresh flows MUST pass the original
    /// auth_time through so RPs can rely on max_age (OIDC Core §2).
    pub auth_time: Option<usize>,
}

/// OIDC Core §3.1.3.6/§3.3.2 `at_hash`: the left half of the SHA-256 over
/// the access token's octets, base64url-no-pad. Extracted from the three
/// token-mint sites in `oidc.rs` so the contract is one named function
/// tests can pin (G-137 — the old unit test re-implemented the hash
/// locally and asserted tautologies instead of exercising product code).
pub fn compute_at_hash(access_token: &str) -> String {
    base64::engine::general_purpose::URL_SAFE_NO_PAD
        .encode(&sha2::Sha256::digest(access_token.as_bytes())[..16])
}

/// Generate a JWT for the **OIDC `/token` endpoint**.
/// Populates all claims with correct semantic values expected by external relying parties
/// (per OpenID Connect Core 1.0 sections 2 and 5.1).
pub fn jwt_authenticate<T>(
    issuer: &str,
    subject: &str,
    data: &T,
    key: &Key,
    minutes: i32,
    params: JwtOidcParams,
) -> anyhow::Result<String>
where
    T: Serialize + Clone,
{
    // Per OIDC Core section 5.1 -- aud MUST be the client_id for IdP tokens.
    let now = jiff::Timestamp::now();
    let exp_time = now
        .checked_add(minutes.minutes())
        .map_err(|_e| anyhow::anyhow!("failed to calculate the expiration time"))?;

    // Compute at_hash per OIDC Core section 3.3.2.10.
    let at_hash = params.access_token.as_ref().map(|at| compute_at_hash(at));

    let claim = Claim {
        iss: issuer.to_string(),
        sub: subject.to_string(),
        aud: params.client_id, // client_id -- not the issuer!
        exp: exp_time.as_second() as usize,
        iat: now.as_second() as usize,
        nbf: now.as_second() as usize,
        nonce: params.nonce, // from authorization code session (not random)
        // Original authentication time when supplied (refresh flows); a fresh
        // authentication stamps `now`. OIDC Core §2.
        auth_time: Some(params.auth_time.unwrap_or(now.as_second() as usize)),
        acr: params.acr.clone(), // strongest authentication factor achieved
        amr: params.amr.clone(), // list of auth methods used
        at_hash,
        data: data.clone(),
    };

    encode_jwt(&claim, key)
}

/// Mint an OIDC Back-Channel Logout token (OpenID Connect Back-Channel
/// Logout 1.0 §2.4). Unlike ID tokens it carries no `nonce` (the spec
/// forbids it) and no `auth_time`/`acr`/`amr`/`at_hash` — only the
/// envelope claims plus the caller-supplied payload, which MUST contain
/// the `jti` and the `events` claim marking it as a logout token.
/// `aud` is the client_id of the RP the token is issued for.
pub fn jwt_logout<T>(
    issuer: &str,
    subject: &str,
    client_id: &str,
    key: &Key,
    seconds: i64,
    data: &T,
) -> anyhow::Result<String>
where
    T: Serialize + Clone,
{
    let now = jiff::Timestamp::now();
    let exp_time = now
        .checked_add(seconds.seconds())
        .map_err(|_e| anyhow::anyhow!("failed to calculate the expiration time"))?;

    let claim = Claim {
        iss: issuer.to_string(),
        sub: subject.to_string(),
        aud: client_id.to_string(),
        exp: exp_time.as_second() as usize,
        iat: now.as_second() as usize,
        nbf: now.as_second() as usize,
        nonce: None,
        auth_time: None,
        acr: None,
        amr: None,
        at_hash: None,
        data: data.clone(),
    };

    encode_jwt(&claim, key)
}

/// Encode a Claim into a JWT with the given RSA signing key.
fn encode_jwt<T: Serialize>(claim: &Claim<T>, key: &Key) -> anyhow::Result<String> {
    let mut header = Header::new(Algorithm::RS256);
    header.kid = Some(key.id.clone());

    // H2: `private` is ciphertext at rest — `private_pem` decrypts it
    // (with the legacy-plaintext fallback for pre-encryption rows).
    jsonwebtoken::encode(
        &header,
        claim,
        &EncodingKey::from_rsa_pem(key.private_pem()?.as_bytes())?,
    )
    .map_err(Into::into)
}

/// The clock-skew leeway, in minutes, that every token verification path
/// accepts (callers of `jwt_decode` pass it as `grace`). Revocation records
/// must outlive this window past a token's expiry: verification accepts the
/// token until `exp + leeway`, so a record dropped at `exp` would let a
/// revoked or already-rotated token verify — or rotate — again during the
/// window tail after a gc tick or a restart.
pub const VERIFICATION_GRACE_MINUTES: i32 = 2;

pub async fn jwt_decode<T>(
    token: &str,
    grace: i32,
    tenant: &mut crate::db::Tenant,
) -> anyhow::Result<jsonwebtoken::TokenData<Claim<T>>>
where
    T: DeserializeOwned,
{
    let header = jsonwebtoken::decode_header(token)?;
    let kid = header
        .kid
        .ok_or_else(|| anyhow::anyhow!("Token header is broken, missing kid"))?;
    let key = tenant.key(&kid).await?;
    let mut validation = Validation::new(Algorithm::RS256);
    validation.leeway = (grace * 60) as u64;
    // Every token this server issues carries an aud claim (aud = client_id
    // for OIDC tokens per OIDC Core §5.1, aud = domain for internal ones),
    // but the audience is the relying party, not this IdP — and the expected
    // value differs per token kind and caller. jsonwebtoken's default would
    // reject ANY token carrying aud when no expected audience is configured
    // (RFC 7519 §4.1.3), so audience checks are left to the callers, which
    // already validate iss/sub/client_id for their context.
    validation.validate_aud = false;
    let data = jsonwebtoken::decode::<Claim<T>>(
        token,
        &DecodingKey::from_rsa_pem(&key.public)?,
        &validation,
    )?;
    Ok(data)
}

#[derive(Debug, toasty::Model, Clone)]
pub struct InvalidJWT {
    #[key]
    id: String,
    #[index]
    expire_at: jiff::Timestamp,
}

pub struct InvalidJwt {
    db: toasty::Db,
    cache: LazyLock<EphemCache<String, jiff::Timestamp>>,
}

/// The single process-wide revocation store. The `invalid_jwts` table lives
/// in the ONE shared database (alongside every other table) and the store
/// shares that database's handle, so there is exactly one instance — a
/// module-level singleton (same pattern as the OIDC_* caches): every writer
/// (/revoke, refresh rotation, logout) and every revocation check (userinfo,
/// the API middleware) must see the SAME instance, or revocations silently
/// don't propagate between them.
static INVALID_JWT: tokio::sync::OnceCell<InvalidJwt> = tokio::sync::OnceCell::const_new();

/// Under `janux_internal_tests` the revocation store's toasty connection task is
/// forked on THIS process-lifetime runtime instead of the caller's. A per-
/// test `#[tokio::test]` runtime dies at end-of-test, so when a test first
/// touches the store (many `db`/`oidc`/`scim` cases call `Storage::init`
/// without the module's outliving `TEST_STORE_RT`) the shared connection was
/// reaped with that runtime and every later test panicked on a dead `recv()`
/// (toasty connection.rs:57). This runtime lives as long as the static (the
/// whole test binary); blocking it from within any short-lived caller runtime
/// is unnecessary here because we spawn on it and await the join elsewhere.
#[cfg(all(test, janux_internal_tests))]
static TEST_STORE_RT: std::sync::OnceLock<tokio::runtime::Runtime> = std::sync::OnceLock::new();

/// Process-lifetime scratch dir for the revocation store under internal
/// tests: `init_global_with_db` binds the store HERE instead of to the
/// first caller's test database (see that function's test branch), so the
/// store's toasty worker never dies with a per-`#[tokio::test]` runtime.
#[cfg(all(test, janux_internal_tests))]
static TEST_SCRATCH_DIR: std::sync::LazyLock<tempfile::TempDir> =
    std::sync::LazyLock::new(|| tempfile::tempdir().expect("scratch store tempdir"));

#[cfg(all(test, janux_internal_tests))]
#[allow(dead_code)] // fixture: not exercised by every target's tests
fn test_store_runtime() -> &'static tokio::runtime::Runtime {
    TEST_STORE_RT.get_or_init(|| {
        tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .expect("revocation-store test runtime")
    })
}

impl InvalidJwt {
    /// Initialize the process-wide revocation store, SHARING an already-open
    /// database handle.
    ///
    /// `invalid_jwts` is a normal table in the ONE shared database — the
    /// tenant DB's `push_schema` (`models!(crate::*)` includes `InvalidJWT`)
    /// creates it alongside every other table — so the revocation store opens
    /// no database of its own. It borrows a handle to the shared DB and
    /// hydrates the in-memory cache. The first call wins.
    ///
    /// Concurrency: `toasty::Db` is a cheap `Arc`-backed handle to a connection
    /// pool; every query (here and in every method below) clones the handle and
    /// checks a connection out of the shared pool for the duration of the call.
    /// That is the same pattern the tenant DB already uses, so readers and
    /// writers on different threads share the one pool safely.
    ///
    /// This is the production path: `Storage::init_with_database` opens the one
    /// database and hands its handle here, so tenant data and revocations live
    /// in a single instance/file and share a single pool.
    ///
    /// Under `janux_internal_tests` the sharing is deliberately NOT done: the
    /// first test to open a `Storage` would otherwise bind the process-wide
    /// store to ITS temp-dir database and its short-lived `#[tokio::test]`
    /// runtime — toasty's connection worker dies with that runtime, and every
    /// later store reader fails with `RecvError` (connection.rs:65). Tests
    /// instead always bind the store to [`TEST_SCRATCH_DIR`] on the
    /// process-lifetime runtime (same first-call-wins as [`init_global`]);
    /// the caller's handle is unused. Tests assert store BEHAVIOR through the
    /// API — none reads `invalid_jwts` rows in its own tenant database.
    pub async fn init_global_with_db(db: toasty::Db) -> Result<()> {
        #[cfg(all(test, janux_internal_tests))]
        {
            let _ = db;
            InvalidJwt::init_global(TEST_SCRATCH_DIR.path()).await
        }
        #[cfg(not(all(test, janux_internal_tests)))]
        {
            INVALID_JWT
                .get_or_try_init(|| async { InvalidJwt::build(db).await })
                .await
                .map(|_| ())
        }
    }

    /// Standalone / test initialization: opens the shared `janux.db` under
    /// `dir` as the store's handle and shares it.
    ///
    /// Production uses [`init_global_with_db`] to reuse `Storage`'s handle;
    /// this exists for tests that bind the process-wide singleton on the
    /// process-lifetime runtime before any `Storage` exists (G-127). The first
    /// call wins.
    #[allow(dead_code)] // test/standalone path; the server uses init_global_with_db
    pub async fn init_global(dir: &Path) -> Result<()> {
        let dir = dir.to_path_buf();
        INVALID_JWT
            .get_or_try_init(|| async {
                #[cfg(all(test, janux_internal_tests))]
                {
                    // Spawn on the process-lifetime runtime so the toasty
                    // connections the open + cache hydration fork outlive every
                    // per-test runtime (G-127); we await the join on the
                    // caller's runtime, so no `block_on` (it would hit tokio's
                    // enter-a-runtime guard when a task already owns a runtime).
                    test_store_runtime()
                        .spawn(async move {
                            let db = InvalidJwt::open(&dir).await?;
                            InvalidJwt::build(db).await
                        })
                        .await
                        .map_err(|e| anyhow::anyhow!("revocation store init: {e}"))?
                        .map_err(|e| anyhow::anyhow!("revocation store init: {e}"))
                }
                #[cfg(not(all(test, janux_internal_tests)))]
                {
                    let db = InvalidJwt::open(&dir).await?;
                    InvalidJwt::build(db).await
                }
            })
            .await
            .map(|_| ())
    }

    /// The process-wide revocation store. Panics only if accessed before
    /// `init_global` — a startup-ordering bug, since `Storage::init` runs
    /// before any request is served.
    pub fn global() -> &'static InvalidJwt {
        INVALID_JWT
            .get()
            .expect("InvalidJwt store not initialized — Storage::init must run first")
    }

    /// The process-wide store if initialized, without panicking. For
    /// observability paths (ops::metrics) where a missing store should
    /// degrade gracefully instead of crashing the scrape.
    pub fn try_global() -> Option<&'static InvalidJwt> {
        INVALID_JWT.get()
    }

    /// Open a database handle for the standalone/test revocation store: the
    /// shared `janux.db` under `dir`. `invalid_jwts` is part of the shared
    /// schema, so `push_schema` is a no-op when the table is already there.
    /// Production does NOT use this — `Storage` opens the one database and
    /// shares its handle via [`init_global_with_db`].
    async fn open(dir: &Path) -> toasty::Result<toasty::Db> {
        crate::db::open_toasty_db(
            toasty::models!(crate::jwt::InvalidJWT),
            &crate::db::local_database_url(dir),
        )
        .await
    }

    /// Build a store instance on an existing database handle: hydrate the
    /// in-memory revocation cache from `invalid_jwts`. The handle IS the one
    /// shared database; every query (here and in the methods below) clones it
    /// per call and checks a connection out of the shared pool, so concurrent
    /// access on different threads is safe.
    async fn build(db: toasty::Db) -> Result<Self> {
        let mut db = db;
        // TTL and capacity are backstops only: every revocation expires on
        // its own within the 30-day refresh-family window and gc() prunes
        // the rest, so the cache normally tracks exactly the live set.
        let cache: LazyLock<EphemCache<String, jiff::Timestamp>> = LazyLock::new(|| {
            EphemCache::with_capacity("invalid_cache", Some(30 * 24 * 3600), 100_000)
        });
        // Expired records are skipped on hydration — they can never reject a
        // token again and would only crowd live revocations out of the cache.
        let now = jiff::Timestamp::now();
        let records = InvalidJWT::filter(InvalidJWT::fields().expire_at().ge(now))
            .exec(&mut db)
            .await?;
        for r in records {
            cache
                .insert(r.id, r.expire_at)
                .await
                .map_err(|e| anyhow::anyhow!(e))?;
        }
        Ok(InvalidJwt { db, cache })
    }

    /// Create a standalone store instance backed by `janux.db` under `dir`.
    /// Test/standalone helper — production shares `Storage`'s handle via
    /// [`init_global_with_db`].
    #[allow(dead_code)]
    pub async fn create(dir: &Path) -> Result<Self> {
        let db = InvalidJwt::open(dir).await?;
        InvalidJwt::build(db).await
    }

    /// Revocation entries are keyed by the SHA-256 of the identifier rather
    /// than the identifier itself: refresh tokens are ~1KB JWT strings and
    /// the store persists one row per rotation, so hashing keeps the DB and
    /// the cache small. Lookups hash the same way and additionally check the
    /// raw identifier, so records written before hashing was introduced stay
    /// effective until they expire.
    fn revocation_id(id: &str) -> String {
        let digest = sha2::Sha256::digest(id.as_bytes());
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(digest)
    }

    /// Takes `&self` so the shared ServerState (injected per request) can
    /// revoke tokens without exclusive access; `toasty::Db` is a cheap
    /// Arc-backed handle, so we clone it for the mutable exec calls.
    ///
    /// Returns `true` when this call revoked the token and `false` when it
    /// was already revoked. The cache insert is the atomic winner point, so
    /// exactly one of several concurrent callers racing on the same token
    /// (e.g. competing refresh-token rotations) observes `true`.
    pub async fn invalid(&self, token: &str, tenant: &mut crate::db::Tenant) -> Result<bool> {
        let tkn =
            jwt_decode::<serde_json::Value>(token, VERIFICATION_GRACE_MINUTES, tenant).await?;
        let exp_ts = jiff::Timestamp::from_second(tkn.claims.exp as i64)?;
        self.invalid_raw(token, exp_ts).await
    }

    /// Invalidate an opaque identifier without decoding a JWT — used for
    /// revocation markers such as the one covering a whole refresh-token
    /// family. Returns `true` when the identifier was newly invalidated.
    ///
    /// G-121: the PERSISTENT store is the atomic winner point — the `id`
    /// primary key orders concurrent revocations of the same token/marker
    /// (the cache's entry API is look-then-insert under moka, so a
    /// cache-first winner point could let both racers proceed, and the
    /// DB-failure rollback could evict the winner's entry). The cache is
    /// populated after the DB verdict and serves purely as the read
    /// accelerator for `is_valid`. A persistence failure returns Err
    /// WITHOUT touching the cache — a memory-only revocation would consume
    /// the token until restart, and a retry at the refresh-rotation commit
    /// point would then trip replay detection and revoke the whole family
    /// over a transient error.
    pub async fn invalid_raw(&self, id: &str, expire_at: jiff::Timestamp) -> Result<bool> {
        let key = Self::revocation_id(id);
        // Retain the record for the token's full verification window: the
        // token is accepted until `expire_at + leeway`, and every prune path
        // (gc, restart hydration, read-through) drops records at their
        // `expire_at`, so storing the extended deadline keeps a revoked or
        // rotated token rejected for as long as it can still verify. The
        // extra second covers the JWT clock's whole-second truncation:
        // verification accepts through the entire boundary second
        // `[exp + leeway, exp + leeway + 1s)`, which a sub-second prune
        // comparison would otherwise cut short.
        let extended = expire_at
            .checked_add(VERIFICATION_GRACE_MINUTES.minutes())
            .unwrap_or(expire_at);
        let expire_at = extended.checked_add(1.second()).unwrap_or(extended);
        let mut db = self.db.clone();
        match toasty::create!(InvalidJWT {
            id: key.clone(),
            expire_at
        })
        .exec(&mut db)
        .await
        {
            Ok(_) => {
                self.cache.insert(key, expire_at).await.ok();
                crate::ops::record_revocation();
                Ok(true)
            }
            Err(e) => {
                let msg = e.to_string();
                if msg.contains("UNIQUE constraint failed") || msg.contains("already exists") {
                    // A concurrent (or earlier) caller already revoked this
                    // identifier: populate the cache so later reads skip the
                    // DB, and report the clean loss.
                    self.cache.insert(key, expire_at).await.ok();
                    Ok(false)
                } else {
                    Err(anyhow::anyhow!(e))
                }
            }
        }
    }
    /// Number of revocation records currently stored. Observability only
    /// (the `janux_revocation_records_stored` gauge) — the verification
    /// path never consults this.
    pub async fn len(&self) -> Result<u64> {
        let mut db = self.db.clone();
        Ok(InvalidJWT::all().count().exec(&mut db).await?)
    }
    /// Whether `token` has been revoked. Cache-first, with a read-through
    /// to the persistent store on miss: a cache eviction, a restart
    /// between revocation and check, or a revocation recorded by another
    /// instance sharing the data dir must not resurrect a revoked token.
    /// Persistent hits are backfilled into the cache.
    pub async fn is_valid(&self, token: &str) -> bool {
        let key = Self::revocation_id(token);
        if self.cache.contains_key(&key).await {
            return true;
        }
        // Records written before revocation ids were hashed keyed the raw
        // identifier; keep honoring them until they expire.
        if self.cache.contains_key(token).await {
            return true;
        }
        // read-through: consult the persistent store before accepting
        // the token. Expired records are skipped — they can no longer
        // reject anything (gc prunes them on its own schedule).
        let mut db = self.db.clone();
        let now = jiff::Timestamp::now();
        for id in [&key, token] {
            if let Ok(record) = InvalidJWT::get_by_id(&mut db, id).await
                && record.expire_at > now
            {
                self.cache
                    .insert(id.to_string(), record.expire_at)
                    .await
                    .ok();
                return true;
            }
        }
        false
    }
    pub async fn gc(&self) -> Result<()> {
        let mut db = self.db.clone();
        let now = jiff::Timestamp::now();
        let expired = InvalidJWT::filter(InvalidJWT::fields().expire_at().lt(now))
            .exec(&mut db)
            .await?;
        for entry in &expired {
            self.cache.remove(&entry.id).await;
            InvalidJWT::delete_by_id(&mut db, &entry.id).await?;
        }
        Ok(())
    }
}

#[cfg(all(test, janux_internal_tests))]
mod tests {
    use super::*;

    /// regression: a revocation recorded by ANOTHER instance sharing
    /// the data dir — present in the shared database but absent from this
    /// instance's cache — must still reject the token. The read-through finds
    /// it. An unknown identifier must stay accepted.
    #[tokio::test]
    async fn read_through_finds_revocations_missed_by_the_cache() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let a = InvalidJwt::create(tmp.path()).await.expect("instance A");
        let b = InvalidJwt::create(tmp.path()).await.expect("instance B");

        let token = "g71-revoked-token";
        let exp = jiff::Timestamp::now()
            .checked_add(1.hours())
            .expect("future expiry");
        assert!(b.invalid_raw(token, exp).await.expect("revoke"));

        // A's cache never saw the write — only the shared persistent
        // store has it, so this exercises the read-through.
        assert!(
            a.is_valid(token).await,
            "read-through must find the revocation in the shared store"
        );
        assert!(
            !a.is_valid("g71-never-revoked").await,
            "an unknown identifier must stay accepted"
        );
    }

    /// G-121: concurrent revocations of the same identifier have exactly
    /// one winner — the persistent primary key is the commit point (the
    /// cache's entry API is look-then-insert under moka, so a cache-first
    /// winner point could let both racers proceed).
    #[tokio::test]
    async fn concurrent_revocation_has_a_single_winner() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let store = InvalidJwt::create(tmp.path()).await.expect("store");
        let id = format!("g121-race-{}", uuid::Uuid::new_v4());
        let exp = jiff::Timestamp::now()
            .checked_add(1.hours())
            .expect("future expiry");

        let (a, b) = tokio::join!(store.invalid_raw(&id, exp), store.invalid_raw(&id, exp));
        let wins = [a.expect("racer a"), b.expect("racer b")]
            .iter()
            .filter(|won| **won)
            .count();
        assert_eq!(wins, 1, "exactly one racer may win the revocation");
        assert!(
            store.is_valid(&id).await,
            "the identifier stays revoked for readers"
        );

        // A sequential second attempt is a clean loss, not an error.
        assert!(!store.invalid_raw(&id, exp).await.expect("second call"));
    }

    /// regression: verification accepts tokens until `exp + leeway`, so a
    /// revocation record must survive gc ticks and restart hydration for
    /// that whole window — a record pruned at bare `exp` would let a
    /// revoked token verify (or rotate) again during the leeway tail.
    /// Records whose retention deadline (`exp + leeway`) has fully passed
    /// must still be pruned.
    #[tokio::test]
    async fn revocation_survives_gc_and_restart_through_the_leeway_window() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let store = InvalidJwt::create(tmp.path()).await.expect("store");

        let token = "g120-expired-within-leeway";
        let exp = jiff::Timestamp::now()
            .checked_sub(1.minutes())
            .expect("past expiry");
        assert!(store.invalid_raw(token, exp).await.expect("revoke"));

        store.gc().await.expect("gc");
        assert!(
            store.is_valid(token).await,
            "gc must retain the record while the token can still verify (exp + leeway)"
        );

        // A fresh instance on the same directory is the restart path:
        // hydration skips records at `expire_at < now`, so the extended
        // deadline is what keeps this revocation alive.
        let restarted = InvalidJwt::create(tmp.path())
            .await
            .expect("restarted store");
        assert!(
            restarted.is_valid(token).await,
            "restart hydration must retain the record through the leeway window"
        );

        let old = "g120-expired-beyond-leeway";
        let old_exp = jiff::Timestamp::now()
            .checked_sub((VERIFICATION_GRACE_MINUTES + 1).minutes())
            .expect("past expiry");
        assert!(store.invalid_raw(old, old_exp).await.expect("revoke"));
        store.gc().await.expect("gc");
        assert!(
            !store.is_valid(old).await,
            "a record past exp + leeway must be pruned by gc"
        );
    }
}
