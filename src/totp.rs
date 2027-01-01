use crate::db::AuthType;
use crate::db::JwtVerify;
use crate::db::Tenant;
use crate::domain::Domain;
use crate::server::ServerState;
use crate::user::User;
use crate::utils::{ApiProblem, ApiResponse, Page, extract};
use anyhow::Result;

use salvo::prelude::*;
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::sync::LazyLock;

use toasty::*;
use totp_rs::{Algorithm, Secret, TOTP};

/// Issued enrollment tokens, keyed `domain:token`. `verify`
/// consumes them one-shot so a captured token cannot mint sessions after
/// the first successful ceremony. TTL matches the token's 15-minute
/// validity.
pub static TOTP_ENROLL_CACHE: LazyLock<crate::cache::EphemCache<String, String>> =
    LazyLock::new(|| crate::cache::EphemCache::new("totp_enroll_tokens", Some(900)));

/// Onboarding secrets for users that do not exist yet, keyed `domain:token`.
/// A brand-new user has no row to persist the secret into, so `onboard` caches
/// it one-shot and `verify` consumes it (confirming the code) before
/// provisioning the user. TTL matches the enrollment token's 15-minute window.
pub static TOTP_ONBOARD_CACHE: LazyLock<crate::cache::EphemCache<String, String>> =
    LazyLock::new(|| crate::cache::EphemCache::new("totp_onboard_tokens", Some(900)));

/// The start of the current TOTP time step. The 30 s period MUST match the
/// one passed to `TOTP::new` in `Totp::totp`.
fn step_start() -> jiff::Timestamp {
    let now = jiff::Timestamp::now().as_second();
    jiff::Timestamp::from_second(now - now.rem_euclid(30)).expect("valid step timestamp")
}

#[derive(Debug, toasty::Model, Clone)]

pub struct Totp {
    #[key]
    #[index]
    pub user_id: uuid::Uuid,
    #[key]
    #[index]
    domain_id: String,

    #[index]
    #[key]
    pub name: String,

    #[index]
    #[default(false)]
    pub active: bool,

    pub secret: String,

    pub last_used: jiff::Timestamp,

    #[auto]
    pub created_at: jiff::Timestamp,
    #[auto]
    pub updated_at: jiff::Timestamp,

    #[belongs_to(key = user_id, references = id)]
    pub user: Deferred<User>,

    #[belongs_to(key = domain_id, references = id)]
    pub domain: Deferred<Domain>,
}

impl Totp {
    fn totp(&self) -> Result<TOTP> {
        // The secret is bearer-equivalent (it generates valid codes), so
        // the row stores ciphertext. M-8: marked/v0 rows that fail to
        // decrypt are hard errors; rows written before encryption at rest
        // hold plaintext and load through the legacy fallback — loudly
        // (metric + WARN) until `janux rotate-key` upgrades them.
        let secret = crate::crypto::decrypt_secret_strict(&self.secret)?;
        TOTP::new(
            Algorithm::SHA1,
            6,
            1,
            30,
            Secret::Raw(secret.as_bytes().to_vec()).to_bytes().unwrap(),
            Some(self.domain_id.clone()),
            self.user_id.to_string(),
        )
        .map_err(Into::into)
    }
    pub fn code(&self) -> Result<String> {
        let totp = self.totp()?;
        totp.generate_current().map_err(Into::into)
    }
    /// whether `code` can still be accepted — it must match the
    /// current step, and that step must not have been consumed already
    /// (TOTP codes are one-shot).
    pub fn code_is_fresh(&self, code: &str) -> bool {
        // Low (P2-15): constant-time compare of the generated code against
        // the presented one (the `==` on a String leaked by timing).
        self.last_used < step_start()
            && self.code().ok().is_some_and(|generated| {
                crate::oidc::constant_time_eq(generated.as_bytes(), code.as_bytes())
            })
    }
    pub fn uri(&self) -> Result<String> {
        let totp = self.totp()?;
        Ok(totp.get_url())
    }
    pub fn qr(&self) -> Result<String> {
        let totp = self.totp()?;
        totp.get_qr_base64().map_err(|s| anyhow::anyhow!(s))
    }
}

impl Tenant {
    /// One DB-level page of TOTP entries, ordered by the full composite
    /// primary key so pages are stable and disjoint. The `limit + 1` probe
    /// row (see [`crate::utils::Page`]) is fetched and folded into
    /// `next_offset` internally.
    #[cfg(all(test, janux_internal_tests))]
    #[allow(dead_code)] // fixture: not exercised by every target's tests
    pub async fn totps_page(
        &mut self,
        user: Option<&str>,
        domain: Option<&str>,
        limit: usize,
        offset: usize,
    ) -> Result<Page<Totp>> {
        // Test fixture: resolve by external join key, then page by id. Session-scoped
        // handlers hold the session's UUID and call the `_for_user` core.
        match user {
            Some(name) => {
                let uid = self.user(name).await?.id;
                self.totps_page_for_user(Some(uid), domain, limit, offset)
                    .await
            }
            None => self.totps_page_for_user(None, domain, limit, offset).await,
        }
    }

    /// UUID-keyed core (credential-first): pages TOTP entries by user id —
    /// no name resolution, so nameless accounts work.
    pub async fn totps_page_for_user(
        &mut self,
        user: Option<uuid::Uuid>,
        domain: Option<&str>,
        limit: usize,
        offset: usize,
    ) -> Result<Page<Totp>> {
        let (fetch, offset) = crate::utils::page_bounds(limit, offset);
        let uid = user;
        let query = if let Some(user_id) = uid {
            if let Some(domain_name) = domain {
                Totp::filter(
                    Totp::fields()
                        .user_id()
                        .eq(user_id)
                        .and(Totp::fields().domain_id().eq(domain_name)),
                )
            } else {
                Totp::filter(Totp::fields().user_id().eq(user_id))
            }
        } else if let Some(domain_name) = domain {
            Totp::filter(Totp::fields().domain_id().eq(domain_name))
        } else {
            // Shared-DB scoping: Totp carries no tenant_id column, so an
            // unfiltered listing would span every tenant. A user or domain
            // filter is always available on the real call paths, so refuse
            // the unscoped case rather than leak (mirrors Passkey).
            return Err(anyhow::anyhow!(
                "TOTP listing requires a user or domain filter"
            ));
        };
        let rows = query
            .order_by((
                Totp::fields().user_id().asc(),
                Totp::fields().domain_id().asc(),
                Totp::fields().name().asc(),
            ))
            .limit(fetch)
            .offset(offset)
            .exec(&mut self.database)
            .await
            .map_err::<anyhow::Error, _>(Into::into)?;
        Ok(Page::from_rows(rows, limit, offset))
    }

    #[cfg(all(test, janux_internal_tests))]
    #[allow(dead_code)] // fixture: not exercised by every target's tests
    pub async fn totp_of(&mut self, user: &str, domain: &str, name: Option<&str>) -> Result<Totp> {
        // Test fixture: resolve by external join key, then look up by id. Credential-first
        // callers (the verify ceremony resolves the claimed subject through the
        // chain, D8) hold the user already and call the `_for_user` core.
        let user_id = self.user(user).await?.id;
        self.totp_of_for_user(user_id, domain, name).await
    }

    /// UUID-keyed core (credential-first): the TOTP lookup by user id.
    pub async fn totp_of_for_user(
        &mut self,
        user_id: uuid::Uuid,
        domain: &str,
        name: Option<&str>,
    ) -> Result<Totp> {
        if let Some(sname) = name {
            let ts = Totp::filter_by_user_id(user_id)
                .filter(
                    Totp::fields()
                        .name()
                        .eq(sname)
                        .and(Totp::fields().domain_id().eq(domain)),
                )
                .exec(&mut self.database)
                .await?;
            if !ts.is_empty() {
                let mut totp = ts[0].clone();
                self.ensure_secret_encrypted(&mut totp).await;
                Ok(totp)
            } else {
                Err(anyhow::anyhow!("User doesn't have TOTP"))
            }
        } else {
            let ts = Totp::filter_by_user_id(user_id)
                .filter(
                    Totp::fields()
                        .active()
                        .eq(true)
                        .and(Totp::fields().domain_id().eq(domain)),
                )
                .exec(&mut self.database)
                .await?;
            if !ts.is_empty() {
                let mut totp = ts[0].clone();
                self.ensure_secret_encrypted(&mut totp).await;
                Ok(totp)
            } else {
                Err(anyhow::anyhow!("User doesn't have TOTP"))
            }
        }
    }

    /// Rows written before encryption at rest hold the plaintext secret;
    /// the first read through `totp_of` (the verify/enroll choke point)
    /// re-encrypts them in place, so the database converges to ciphertext
    /// without a migration script. Best effort: without a configured key
    /// or on a write failure the row is left untouched — reads keep
    /// working through the legacy fallback in `Totp::totp`.
    /// Re-encrypt every TOTP secret under an explicit cipher (the
    /// `janux rotate-key` tool, G-150). Legacy plaintext rows are upgraded to
    /// ciphertext under the new key; rows that cannot be decrypted under
    /// the old key are SKIPPED and counted (M-8 — re-encrypting them would
    /// double-encrypt). Returns `(rekeyed, legacy_upgraded, skipped)`.
    pub async fn rekey_totp_secrets(
        &mut self,
        new_cipher: &crate::crypto::SecretCipher,
    ) -> anyhow::Result<(usize, usize, usize)> {
        // Shared-DB scoping: Totp carries no tenant_id column, so THIS
        // tenant's rows are the ones on the tenant's OWN domains (every Totp
        // is created on a domain the tenant owns). Without this filter the
        // loop would re-encrypt EVERY tenant's secrets under this pass — and
        // a second tenant's pass would then double-encrypt the already-rekeyed
        // rows (decrypting the new ciphertext with the old key fails, so it
        // would be mistaken for legacy plaintext and encrypted again).
        let domain_ids: Vec<String> = self.all_domains().await.into_iter().map(|d| d.id).collect();
        let mut rows: Vec<Totp> = Vec::new();
        if !domain_ids.is_empty() {
            rows = Totp::filter(toasty::stmt::Expr::in_list(
                Totp::fields().domain_id(),
                domain_ids,
            ))
            .exec(&mut self.database)
            .await?;
        }
        let mut count = 0;
        let mut legacy = 0;
        let mut skipped = 0;
        for t in rows {
            // M-8: classify first — an undecryptable marked/v0 row is
            // skipped loudly; re-encrypting the ciphertext itself as if it
            // were plaintext would double-encrypt the row.
            let (plain, was_legacy) = match crate::crypto::decrypt_stored(&t.secret) {
                Ok(v) => v,
                Err(e) => {
                    skipped += 1;
                    tracing::warn!(
                        target: "auth::totp",
                        error = %e,
                        user_id = %t.user_id,
                        name = %t.name,
                        domain = %t.domain_id,
                        "TOTP secret not decryptable under the old key — skipping (is the configured old key correct?)"
                    );
                    continue;
                }
            };
            let ct = crate::crypto::encrypt_secret_with(new_cipher, &plain)?;
            toasty::update!(Totp::filter(
                Totp::fields()
                    .user_id()
                    .eq(t.user_id)
                    .and(Totp::fields().name().eq(t.name.clone()))
                    .and(Totp::fields().domain_id().eq(t.domain_id.clone()))
            ) { secret: ct })
            .exec(&mut self.database)
            .await?;
            count += 1;
            if was_legacy {
                legacy += 1;
            }
        }
        Ok((count, legacy, skipped))
    }

    async fn ensure_secret_encrypted(&mut self, totp: &mut Totp) {
        // M-8: classify first — only a genuine legacy-plaintext row is
        // upgraded. A marked/v0 row that fails to decrypt is a wrong-key or
        // tampered row: re-encrypting the ciphertext string itself would
        // double-encrypt it, so leave it for `janux rotate-key` (or re-enrollment)
        // and let the loud read-path error surface it.
        let (plain, was_legacy) = match crate::crypto::decrypt_stored(&totp.secret) {
            Ok(v) => v,
            Err(e) => {
                tracing::warn!(
                    target: "auth::totp",
                    error = %e,
                    "TOTP secret not decryptable; skipping at-rest upgrade"
                );
                return;
            }
        };
        if !was_legacy {
            return; // already ciphertext
        }
        let Ok(encrypted) = crate::crypto::encrypt_secret(&plain) else {
            return;
        };
        let updated = toasty::update!(Totp::filter(
            Totp::fields()
                .user_id()
                .eq(totp.user_id)
                .and(Totp::fields().name().eq(totp.name.clone()))
                .and(Totp::fields().domain_id().eq(totp.domain_id.clone()))
        ) { secret: encrypted.clone() })
        .exec(&mut self.database)
        .await;
        if updated.is_ok() {
            totp.secret = encrypted;
        }
    }
    #[cfg(all(test, janux_internal_tests))]
    #[allow(dead_code)] // fixture: not exercised by every target's tests
    pub async fn new_totp(&mut self, user: &str, name: &str, domain: &str) -> Result<Totp> {
        let secret = Secret::generate_secret().to_string();
        self.add_totp(user, name, domain, secret.as_str()).await
    }

    /// UUID-keyed core (credential-first): mint + attach in one step, by id.
    pub async fn new_totp_for_user(
        &mut self,
        user_id: uuid::Uuid,
        name: &str,
        domain: &str,
    ) -> Result<Totp> {
        let secret = Secret::generate_secret().to_string();
        self.add_totp_for_user(user_id, name, domain, secret.as_str())
            .await
    }

    #[cfg(all(test, janux_internal_tests))]
    #[allow(dead_code)] // fixture: not exercised by every target's tests
    pub async fn add_totp(
        &mut self,
        user: &str,
        name: &str,
        domain: &str,
        secret: &str,
    ) -> Result<Totp> {
        // Test fixture: resolve by external join key, then attach by id.
        let user = self.user(user).await?;
        self.add_totp_for_user(user.id, name, domain, secret).await
    }

    /// UUID-keyed core (credential-first): attaches the entry by id — works
    /// for nameless accounts.
    pub async fn add_totp_for_user(
        &mut self,
        user_id: uuid::Uuid,
        name: &str,
        domain: &str,
        secret: &str,
    ) -> Result<Totp> {
        toasty::create!(Totp {
            name: name.to_string(),
            user_id,
            domain_id: domain.to_string(),
            active: false,
            secret: crate::crypto::encrypt_secret(secret)?,
            // epoch = "never used"; the first accepted code records
            // its step here.
            last_used: jiff::Timestamp::from_second(0).expect("epoch")
        })
        .exec(&mut self.database)
        .await
        .map_err(Into::into)
    }

    /// Test fixture: UNCONDITIONALLY sets `last_used` — the REWIND
    /// direction. The production claim path only ever moves the step
    /// FORWARD (conditionally), so tests that simulate the next time step
    /// without sleeping 30 s need this escape hatch.
    #[cfg(all(test, janux_internal_tests))]
    #[allow(dead_code)] // fixture: not exercised by every target's tests
    pub async fn totp_set_last_used(
        &mut self,
        user: &str,
        name: &str,
        domain: &str,
        step: jiff::Timestamp,
    ) -> Result<()> {
        // Test fixture: resolve by external join key, then update by id.
        let user = self.user(user).await?;
        self.totp_set_last_used_for_user(user.id, name, domain, step)
            .await
    }

    #[cfg(all(test, janux_internal_tests))]
    #[allow(dead_code)] // fixture: not exercised by every target's tests
    pub async fn totp_set_last_used_for_user(
        &mut self,
        user_id: uuid::Uuid,
        name: &str,
        domain: &str,
        step: jiff::Timestamp,
    ) -> Result<()> {
        toasty::update!(Totp::filter(
            Totp::fields()
                .user_id()
                .eq(user_id)
                .and(Totp::fields().name().eq(name))
                .and(Totp::fields().domain_id().eq(domain)))
        { last_used: step })
        .exec(&mut self.database)
        .await
        .map(|_| ())
        .map_err(Into::into)
    }

    /// UUID-keyed core (credential-first): records the step by id.
    ///
    /// M-7: the UPDATE carries the freshness predicate (`last_used <
    /// step`), so a late or stale step can never roll the recorded
    /// consumed step BACKWARD.
    ///
    /// Why the audit's concurrent-verify race is unreachable here: the
    /// finding described check-then-act (in-memory `code_is_fresh` on the
    /// loaded row, then this update) letting two concurrent verifies of
    /// one code both mint sessions. In practice every TOTP ceremony
    /// handler runs under the PER-TENANT dashmap write guard that
    /// `Storage::tenant_by_domain` hands out for the whole request — a
    /// second concurrent verify for the same tenant cannot load the row
    /// until the first handler has completed and dropped the guard
    /// (demonstrated: concurrent same-tenant requests block each other
    /// at guard acquisition — `ops::record_guard_wait` exists precisely
    /// because this contention is real). The second verifier therefore
    /// always re-reads the committed `last_used` and fails
    /// `code_is_fresh`. The predicate is defense-in-depth: should the
    /// guard architecture ever be refactored into true concurrency, the
    /// recorded step stays monotonic — though at that point the one-shot
    /// winner semantics need a real claim primitive (the typed update
    /// reports no affected-row count), not just this predicate. The
    /// invariant is pinned by
    /// `concurrent_signin_of_one_code_mints_exactly_one_session`.
    pub async fn totp_mark_used_for_user(
        &mut self,
        user_id: uuid::Uuid,
        name: &str,
        domain: &str,
        step: jiff::Timestamp,
    ) -> Result<()> {
        toasty::update!(
            Totp::filter(
                Totp::fields()
                    .user_id()
                    .eq(user_id)
                    .and(Totp::fields().name().eq(name))
                    .and(Totp::fields().domain_id().eq(domain))
                    .and(Totp::fields().last_used().lt(step))
            ) { last_used: step }
        )
        .exec(&mut self.database)
        .await
        .map(|_| ())
        .map_err(Into::into)
    }

    #[cfg(all(test, janux_internal_tests))]
    #[allow(dead_code)] // fixture: not exercised by every target's tests
    pub async fn delete_totp(&mut self, user: &str, name: &str, domain: &str) -> Result<()> {
        // Test fixture: resolve by external join key, then delete by id.
        let user = self.user(user).await?;
        self.delete_totp_for_user(user.id, name, domain).await
    }

    /// UUID-keyed core (credential-first): deletes the entry by id.
    pub async fn delete_totp_for_user(
        &mut self,
        user_id: uuid::Uuid,
        name: &str,
        domain: &str,
    ) -> Result<()> {
        Totp::filter(
            Totp::fields()
                .user_id()
                .eq(user_id)
                .and(Totp::fields().name().eq(name))
                .and(Totp::fields().domain_id().eq(domain)),
        )
        .delete()
        .exec(&mut self.database)
        .await
        .map_err(Into::into)
    }

    #[cfg(all(test, janux_internal_tests))]
    #[allow(dead_code)] // fixture: not exercised by every target's tests
    pub async fn active_totp(&mut self, user: &str, name: &str, domain: &str) -> Result<Totp> {
        // Test fixture: resolve by external join key, then activate by id.
        let user = self.user(user).await?;
        self.active_totp_for_user(user.id, name, domain).await
    }

    /// UUID-keyed core (credential-first): deactivates the user's other
    /// entries in the realm and activates the named one, by id.
    pub async fn active_totp_for_user(
        &mut self,
        user_id: uuid::Uuid,
        name: &str,
        domain: &str,
    ) -> Result<Totp> {
        toasty::update!(Totp::filter(Totp::fields().user_id().eq(user_id).and(Totp::fields().domain_id().eq(domain))) {
            active: false
        })
        .exec(&mut self.database)
        .await?;

        toasty::update!(Totp::filter(Totp::fields().user_id().eq(user_id).and(Totp::fields().name().eq(name)).and(Totp::fields().domain_id().eq(domain))) {
            active: true
        }).exec(&mut self.database).await?;

        let ret = Totp::filter(
            Totp::fields()
                .user_id()
                .eq(user_id)
                .and(Totp::fields().name().eq(name))
                .and(Totp::fields().domain_id().eq(domain)),
        )
        .exec(&mut self.database)
        .await?;
        Ok(ret[0].clone())
    }
}

#[derive(Deserialize, Serialize, Debug, ToSchema)]
struct EnrollTotpRequest {
    #[serde(default)]
    pub user: Option<String>,
    pub name: String,
    /// Required when a TOTP with this name is already ACTIVE: a valid
    /// current code proving possession before the active secret is
    /// re-exposed. The code is consumed.
    #[serde(default)]
    pub code: Option<String>,
}

/// Payload of the 15-minute enrollment JWT. A struct (not a `Vec<String>`)
/// because the claim's `data` field is `#[serde(flatten)]`, which can only
/// serialize maps. Binds the token to one (domain, user, name) enrollment.
#[derive(Serialize, Deserialize, Clone, Debug)]
struct TotpEnrollData {
    pub domain: String,
    pub user: String,
    pub name: String,
}

#[derive(Deserialize, Serialize, Debug, ToSchema)]
struct EnrollTotpResponse {
    pub user: String,
    pub name: String,
    pub qr: String,
    pub uri: String,
    pub domain: String,
    pub token: String,
}

#[endpoint(
    summary = "Enroll TOTP",
    request_body = EnrollTotpRequest,
    responses(
        (status_code = 200, description = "Success", body = EnrollTotpResponse),
        (status_code = 401, description = "Failed", body = ApiProblem),
        (status_code = 429, description = "Account locked after repeated verify failures", body = ApiProblem)
    )
)]
pub async fn enroll(req: &mut Request, depot: &mut Depot, res: &mut Response) {
    // Credential-first: the session's own UUID is the actor — the
    // transitional username claim is empty for nameless accounts.
    let user = match depot.get_typed_mut::<JwtVerify>() {
        // G-132 sudo mode: enrolling a step-up credential requires a
        // freshly AUTHENTICATED session, not a merely rotated one.
        Ok(v) if !crate::verify::session_is_fresh(v) => {
            crate::verify::mark_reauth_required(res);
            res.render(Json(ApiProblem::forbidden_reason(
                "session too old; re-authenticate and retry",
            )));
            return;
        }
        Ok(v) => match uuid::Uuid::parse_str(&v.jwt_data.user) {
            Ok(id) => id,
            Err(_) => {
                res.status_code(StatusCode::UNAUTHORIZED);
                res.render(Json(ApiProblem::unauthorized()));
                return;
            }
        },
        Err(_) => {
            res.status_code(StatusCode::UNAUTHORIZED);
            res.render(Json(ApiProblem::unauthorized()));
            return;
        }
    };
    let uid = user.to_string();
    let state = depot.get_typed_mut::<ServerState>().unwrap();
    let domain = crate::utils::get_domain(req, state)
        .unwrap_or("")
        .to_string();
    let issuer = crate::utils::get_issuer(req, state).unwrap_or_default();
    if let Some(req_request) = extract::<EnrollTotpRequest>(req, None).await {
        crate::audit::record_target_detail(
            res,
            "credential",
            &format!("totp:{}", req_request.name),
            &format!("user={uid},flow=enroll"),
        );
        // the name can not be empty string ""
        if !req_request.name.is_empty()
            && let Some(mut tenant) = state.storage.tenant_by_domain(domain.as_ref())
        {
            let mut totp = tenant
                .totp_of_for_user(user, &domain, Some(&req_request.name))
                .await;
            if totp.is_err() {
                totp = tenant
                    .new_totp_for_user(user, &req_request.name, &domain)
                    .await;
            } else if let Ok(existing) = &totp {
                // re-enrolling an ACTIVE record re-exposes the
                // live secret — require (and consume) a valid current
                // code as proof of possession first. An inactive record
                // holds no working credential, so re-issuing its QR is
                // harmless.
                if existing.active {
                    // The possession check on an active record is a
                    // 6-digit code-guessing surface that re-exposes the
                    // live secret on a hit — it sits behind the same
                    // per-account gate as `verify`, and a locked-out
                    // account gets 429 before any code is checked. The
                    // gate is keyed by the RESOLVED account id.
                    let gate_key = crate::utils::verify_gate_key(&domain, &uid);
                    if !crate::utils::verify_gate_allows(&gate_key).await {
                        res.status_code(StatusCode::TOO_MANY_REQUESTS);
                        res.render(Json(ApiProblem::too_many_requests(
                            "Too many failed attempts; try again later",
                        )));
                        return;
                    }
                    let possessed = req_request
                        .code
                        .as_deref()
                        .is_some_and(|c| existing.code_is_fresh(c));
                    if !possessed {
                        crate::utils::record_verify_failure(&gate_key).await;
                        res.status_code(StatusCode::UNAUTHORIZED);
                        res.render(Json(ApiProblem::unauthorized()));
                        return;
                    }
                    // M-7: the step claim — the conditional UPDATE predicate
                    // keeps the recorded step monotonic, and the per-tenant
                    // guard serializes this handler against any concurrent
                    // ceremony (see `totp_mark_used_for_user`'s doc). An Err
                    // is a server-side fault: not charged to the account.
                    if tenant
                        .totp_mark_used_for_user(user, &req_request.name, &domain, step_start())
                        .await
                        .is_err()
                    {
                        res.status_code(StatusCode::UNAUTHORIZED);
                        res.render(Json(ApiProblem::unauthorized()));
                        return;
                    }
                    crate::utils::clear_verify_failures(&gate_key).await;
                }
            }
            if let Ok(tp) = totp {
                // The new TOTP stays inactive until `verify` proves possession
                // of the secret with a valid code — enrolling must never
                // deactivate the user's existing, working TOTP.
                // Both QR and otpauth URL must build; a failure falls
                // through to the 401 below instead of panicking.
                if let (Ok(qr), Ok(uri)) = (tp.qr(), tp.uri()) {
                    // The enrollment token binds the session user's UUID
                    // (sub AND payload) — `verify` checks it against the
                    // credential-chain-resolved subject, never a name.
                    let jdata = TotpEnrollData {
                        domain: domain.clone(),
                        user: uid.clone(),
                        name: req_request.name.clone(),
                    };
                    if let Ok(token) = tenant
                        .jwt_authenticate(&issuer, &domain, &uid, &jdata, 15)
                        .await
                    {
                        // register the token for one-shot
                        // consumption at `verify`.
                        TOTP_ENROLL_CACHE
                            .insert(format!("{}:{}", domain, token), uid.clone())
                            .await
                            .ok();
                        let data = EnrollTotpResponse {
                            user: uid,
                            name: req_request.name,
                            qr,
                            uri,
                            domain,
                            token: token.clone(),
                        };
                        res.status_code(StatusCode::OK);
                        res.render(Json(ApiResponse::ok(data)));
                        return;
                    }
                }
            }
        }
    }

    res.status_code(StatusCode::UNAUTHORIZED);
    res.render(Json(ApiProblem::unauthorized()))
}

// ─── Onboard: provision a NEW user with TOTP (rule 1) ───────────────────────
//
// A TOTP secret is minted server-side (the user cannot prove ownership of it
// before it exists), so onboarding is a create-or-refuse on the username: the
// START (`onboard`) refuses a username that already exists and caches the
// freshly generated secret one-shot; `verify` (presenting the onboard token)
// confirms the code, provisions the new user, and activates the TOTP. `enroll`
// stays session-gated for attaching a TOTP to an existing user.

/// Body for `totp/onboard`: the optional `username` is a DECORATIVE QR
/// label only (D8) — never stored, never resolved, never required. The
/// account it provisions is UUID-anchored.
#[derive(Deserialize, Serialize, Debug, ToSchema)]
pub struct OnboardTotpRequest {
    #[serde(default)]
    pub username: String,
    /// ALTCHA proof-of-work payload (base64 `{challenge, solution}` JSON),
    /// required when the tenant has `captcha_enabled`. Onboarding is an
    /// account-creation path, and sign-up always proves a human — see
    /// `crate::captcha`.
    #[serde(default)]
    pub captcha: Option<String>,
}

#[endpoint(
    summary = "Onboard a new user with TOTP",
    description = "UUID-anchored onboarding (D8): starts a TOTP enrollment for a \
        NEW nameless account — there is no name to claim and no create-or-refuse \
        (the account is provisioned by `totp/verify`, which confirms the code). \
        An existing user with a secret enrolls via the session-gated \
        `totp/enroll` instead. The client scans the returned QR and completes \
        via `totp/verify` with the returned token.",
    request_body = OnboardTotpRequest,
    responses(
        (status_code = 200, description = "Enrollment started", body = EnrollTotpResponse),
        (status_code = 401, description = "Failed", body = ApiProblem),
    )
)]
pub async fn onboard(req: &mut Request, depot: &mut Depot, res: &mut Response) {
    let state = depot.get_typed_mut::<ServerState>().unwrap();
    let domain = crate::utils::get_domain(req, state)
        .unwrap_or("")
        .to_string();
    if let Some(body) = extract::<OnboardTotpRequest>(req, None).await {
        // D11 pre-resolution half: the claimed label (if any) is attributed;
        // the account does not exist yet, so there is no id to record.
        let label = body.username.trim().to_string();
        crate::audit::record_target_detail(
            res,
            "auth",
            if label.is_empty() {
                "totp-onboard"
            } else {
                &label
            },
            "factor=totp",
        );
        // CAPTCHA gate (tenant opt-in): onboarding is an account-creation
        // path, and sign-up always proves a human. Same two-step discipline
        // as email/otp request: flag read under a short tenant guard, PoW
        // verification with NO guard held (H6).
        let captcha_required = match state.storage.tenant_by_domain(domain.as_ref()) {
            Some(mut tenant) => crate::captcha::required(&mut tenant).await,
            None => false,
        };
        if captcha_required && let Err(e) = crate::captcha::verify(body.captcha.as_deref()).await {
            res.status_code(StatusCode::BAD_REQUEST);
            res.render(Json(ApiProblem::bad_request(&e)));
            return;
        }
        if let Some(_tenant) = state.storage.tenant_by_domain(domain.as_ref()) {
            // The user does not exist yet, so the secret is cached one-shot
            // (not persisted) until `verify` provisions the nameless account.
            let secret = Secret::generate_secret().to_string();
            let token = uuid::Uuid::new_v4().to_string();
            if let Ok(totp_obj) = TOTP::new(
                Algorithm::SHA1,
                6,
                1,
                30,
                Secret::Raw(secret.as_bytes().to_vec()).to_bytes().unwrap(),
                Some(domain.clone()),
                // Decorative label only: the QR shows what the client typed
                // (if anything); the stored entry is named after the
                // account's UUID at provisioning time (D8).
                label.clone(),
            ) && let (Ok(qr), uri) = (totp_obj.get_qr_base64(), totp_obj.get_url())
            {
                TOTP_ONBOARD_CACHE
                    .insert(format!("{}:{}", domain, token), secret)
                    .await
                    .ok();
                let data = EnrollTotpResponse {
                    // No account exists yet — the session's subject (the new
                    // account's UUID) is minted at `verify`.
                    user: String::new(),
                    name: label,
                    qr,
                    uri,
                    domain,
                    token,
                };
                res.status_code(StatusCode::OK);
                res.render(Json(ApiResponse::ok(data)));
                return;
            }
        }
    }
    res.status_code(StatusCode::UNAUTHORIZED);
    res.render(Json(ApiProblem::unauthorized()))
}

#[derive(Deserialize, Serialize, Debug, ToSchema)]
pub struct VerifyTotpRequest {
    /// The claimed subject (D8): ANY credential the account holds — an
    /// email, a mobile, or the account's UUID (a TOTP-only account's
    /// subject). Resolved through the chain, never a bare name. Required
    /// for sign-in/enroll-activation; the onboard ceremony is identified
    /// by its one-shot token alone.
    #[serde(default)]
    user: String,
    /// Vestigial for sign-in: the ACTIVE entry is the login factor
    /// (activation deactivates the others, so it is unique). An enroll
    /// token's entry name comes from the token itself.
    name: Option<String>,
    code: String,
    token: Option<String>,
    cookie: Option<String>,
    /// Requested session lifetime in seconds (G-90), clamped to the
    /// 15-minute ceiling — a caller may shorten its session, never
    /// lengthen it. Omitted → 15 minutes.
    #[serde(default)]
    lifetime: Option<i64>,
}

async fn verify_totp(
    state: &mut ServerState,
    session: Option<&(String, HashSet<String>)>,
    domain: &str,
    req: &mut Request,
    res: &mut Response,
) {
    let issuer = crate::utils::get_issuer(req, state).unwrap_or_default();
    // Set once the claimed identity resolves to an account; the failure
    // fall-through at the bottom records against it — but only when the
    // ceremony was VALID for the resolved account (`ceremony_valid`), so
    // junk bodies cannot create lockout entries and server-side failures
    // are not charged to the account.
    let mut gate_key: Option<String> = None;
    let mut ceremony_valid = false;
    if let Some(verify_reqest) = extract::<VerifyTotpRequest>(req, None).await {
        // G-89/D11 pre-resolution half: attribute the step-up attempt to
        // the claimed subject — a credential or a UUID, never a bare name.
        crate::audit::record_target_detail(res, "auth", &verify_reqest.user, "factor=totp");
        if let Some(mut tenant) = state.storage.tenant_by_domain(domain.as_ref()) {
            // Three ceremony shapes, told apart by the one-shot token:
            //   * an ONBOARD token (from `totp/onboard`, a UUID) completes a
            //     SIGN-UP — the secret is ephemeral and the account does not
            //     yet exist; it is provisioned NAMELESS and anchored by its
            //     UUID (D8). No gate: there is no account to lock out, and
            //     the one-shot token bounds guessing per ceremony;
            //   * an ENROLL token (from `totp/enroll`, a JWT) ACTIVATES an
            //     enrollment bound to the session's UUID;
            //   * no token is a plain SIGN-IN: the claimed subject resolves
            //     through the credential chain to the account whose ACTIVE
            //     secret is presented.
            // Onboard tokens are UUIDs and enroll tokens are JWTs, so the two
            // caches can never collide.
            if let Some(token) = verify_reqest.token.as_deref()
                && let Some(secret) = TOTP_ONBOARD_CACHE
                    .get_one_shot(&format!("{}:{}", domain, token))
                    .await
            {
                // ── sign-up completion ──
                // Confirm the code against the cached secret BEFORE provisioning.
                let totp_obj = match TOTP::new(
                    Algorithm::SHA1,
                    6,
                    1,
                    30,
                    Secret::Raw(secret.as_bytes().to_vec()).to_bytes().unwrap(),
                    Some(domain.to_string()),
                    // Decorative label only — codes are secret-derived.
                    verify_reqest.user.clone(),
                ) {
                    Ok(t) => t,
                    Err(_) => {
                        res.status_code(StatusCode::UNAUTHORIZED);
                        res.render(Json(ApiProblem::unauthorized()));
                        return;
                    }
                };
                if totp_obj.generate_current().unwrap_or_default() != verify_reqest.code {
                    res.status_code(StatusCode::UNAUTHORIZED);
                    res.render(Json(ApiProblem::unauthorized()));
                    return;
                }
                // Provision the NAMELESS account (D8): the subject is the
                // account's UUID until a credential attaches, and the entry
                // is named after it. All-or-nothing: a persist failure rolls
                // the fresh identity back.
                let new_user = match tenant.signup_provision_nameless().await {
                    Ok(u) => u,
                    Err(_) => {
                        res.status_code(StatusCode::INTERNAL_SERVER_ERROR);
                        res.render(Json(ApiProblem::server_error(
                            "Failed to provision account",
                        )));
                        return;
                    }
                };
                let new_uid = new_user.id.to_string();
                if tenant
                    .add_totp_for_user(new_user.id, &new_uid, domain, &secret)
                    .await
                    .is_err()
                    || tenant
                        .active_totp_for_user(new_user.id, &new_uid, domain)
                        .await
                        .is_err()
                {
                    tenant
                        .user_delete_by_id(&crate::role::Caller::Bootstrap, new_user.id)
                        .await
                        .ok();
                    res.status_code(StatusCode::INTERNAL_SERVER_ERROR);
                    res.render(Json(ApiProblem::server_error("Failed to persist TOTP")));
                    return;
                }
                // A new account has no prior factors; the session carries
                // TOTP. Minted BY ID (credential-first).
                let mut fa = HashSet::new();
                fa.insert(AuthType::TOTP.as_str().to_string());
                if let Ok(jwt) = tenant
                    .authenticate_jwt_by_id(
                        &fa,
                        &issuer,
                        domain,
                        new_user.id,
                        crate::utils::clamped_token_lifetime_minutes(verify_reqest.lifetime, 15),
                    )
                    .await
                {
                    // M-11: the client-chosen cookie NAME is ignored — the
                    // canonical SESSION_COOKIE with the operator scope is
                    // always set; see otp.rs's verify for the rationale.
                    if verify_reqest.cookie.is_some() {
                        let scope = state.session_config(domain).cookie_scope;
                        crate::verify::set_session_cookie(res, Some(&jwt), scope.as_deref());
                    }
                    res.status_code(StatusCode::OK);
                    res.render(Json(ApiResponse::ok(jwt)));
                    return;
                }
                res.status_code(StatusCode::UNAUTHORIZED);
                res.render(Json(ApiProblem::unauthorized()));
                return;
            }

            // ── enroll-token / sign-in: resolve the claimed subject FIRST ──
            // D8: the subject is a credential (email, mobile) or the
            // account's UUID — resolved through the chain, never a bare
            // name. An unresolvable subject has no active secret to
            // brute-force: fall through to the 401 WITHOUT touching the
            // gate (junk traffic must not flood the lockout cache).
            if let Ok(resolved) = tenant.resolve(&verify_reqest.user).await {
                let uid = resolved.id.to_string();
                // The gate is keyed by the RESOLVED account (D8): rotating
                // claimed subject strings no longer rotates the lockout key.
                // It is checked BEFORE the one-shot enrollment token is
                // consumed: a locked-out attacker must not be able to burn
                // the token just issued to the legitimate user.
                let key = crate::utils::verify_gate_key(domain, &uid);
                if !crate::utils::verify_gate_allows(&key).await {
                    // M-10: UNIFORM response — a locked account must be
                    // indistinguishable from a wrong-code or no-TOTP failure
                    // (same 401 + same body as the failure tail below), so the
                    // 429/401 split can no longer be used as an MFA-presence
                    // oracle. The gate still runs BEFORE the code is checked,
                    // so a locked-out attacker cannot burn a one-shot code.
                    res.status_code(StatusCode::UNAUTHORIZED);
                    res.render(Json(ApiProblem::unauthorized()));
                    return;
                }
                gate_key = Some(key);

                // Ceremony validation: an enroll token (activation) or the
                // account's ACTIVE entry (sign-in).
                let (valid, entry_name): (bool, Option<String>) =
                    match verify_reqest.token.as_deref() {
                        Some(token) => {
                            // enrollment tokens are one-shot — consume
                            // before validation so a captured token cannot
                            // mint a second session with a later code.
                            if TOTP_ENROLL_CACHE
                                .get_one_shot(&format!("{}:{}", domain, token))
                                .await
                                .is_none()
                            {
                                (false, None)
                            } else {
                                match tenant
                                    .jwt_verify::<TotpEnrollData>(&issuer, &uid, token)
                                    .await
                                {
                                    // The token binds (domain, user-id,
                                    // name): the id must match the resolved
                                    // subject, and the name is enforced when
                                    // the request supplies one.
                                    Ok(data) if data.domain == domain && data.user == uid => {
                                        let name_ok = match verify_reqest.name.as_deref() {
                                            Some(n) => data.name == n,
                                            None => true,
                                        };
                                        (name_ok, Some(data.name))
                                    }
                                    _ => (false, None),
                                }
                            }
                        }
                        // Sign-in: no token. Valid iff the account holds an
                        // ACTIVE TOTP — a wrong code there is a real guess;
                        // no active secret means nothing to brute-force, and
                        // recording it would let junk traffic flood the
                        // lockout cache. The wire `name` is vestigial here:
                        // the ACTIVE entry is the login factor.
                        None => (
                            matches!(
                                tenant.totp_of_for_user(resolved.id, domain, None).await,
                                Ok(totp) if totp.active
                            ),
                            None,
                        ),
                    };
                ceremony_valid = valid;
                if valid
                    && let Ok(totp) = tenant
                        .totp_of_for_user(resolved.id, domain, entry_name.as_deref())
                        .await
                    && totp.code_is_fresh(&verify_reqest.code)
                    && (totp.active
                        || (verify_reqest.token.is_some()
                            && tenant
                                .active_totp_for_user(resolved.id, &totp.name, &totp.domain_id)
                                .await
                                .is_ok()))
                {
                    // M-7: the step claim — the conditional UPDATE predicate
                    // (`last_used < step`) keeps the recorded step
                    // monotonic; the audit's concurrent-verify race is
                    // unreachable here (per-tenant guard serialization — see
                    // `totp_mark_used_for_user`'s doc). An Err is a
                    // server-side fault: fail closed, no session, not charged
                    // to the account.
                    if tenant
                        .totp_mark_used_for_user(
                            resolved.id,
                            &totp.name,
                            &totp.domain_id,
                            step_start(),
                        )
                        .await
                        .is_err()
                    {
                        res.status_code(StatusCode::UNAUTHORIZED);
                        res.render(Json(ApiProblem::unauthorized()));
                        return;
                    }
                    // inherit only if the injected session belongs to the
                    // user being authenticated (BY ID).
                    let mut tmp = session
                        .filter(|(user, _)| *user == uid)
                        .map(|(_, mfa)| mfa.clone())
                        .unwrap_or_default();
                    tmp.insert(AuthType::TOTP.as_str().to_string());

                    if let Ok(jwt) = tenant
                        .authenticate_jwt_by_id(
                            &tmp,
                            &issuer,
                            domain,
                            resolved.id,
                            crate::utils::clamped_token_lifetime_minutes(
                                verify_reqest.lifetime,
                                15,
                            ),
                        )
                        .await
                    {
                        if let Some(key) = &gate_key {
                            crate::utils::clear_verify_failures(key).await;
                        }
                        // M-11: the client-chosen cookie NAME is ignored —
                        // the canonical SESSION_COOKIE with the operator
                        // scope is always set; see otp.rs's verify for the
                        // rationale.
                        if verify_reqest.cookie.is_some() {
                            let scope = state.session_config(domain).cookie_scope;
                            crate::verify::set_session_cookie(
                                res,
                                Some(&jwt),
                                scope.as_deref(),
                            );
                        }
                        res.status_code(StatusCode::OK);
                        res.render(Json(ApiResponse::ok(jwt)));
                        return;
                    }
                }
            }
        }
    }

    // Every failed verify of a VALID ceremony counts against the account,
    // across ceremonies: the one-shot enrollment token bounds guesses per
    // ceremony, this bounds the enroll→verify loop itself. Attempts
    // without a token valid for the resolved account are not recorded —
    // they guess nothing, and recording them would let junk traffic flood
    // the lockout cache.
    if ceremony_valid && let Some(key) = &gate_key {
        crate::utils::record_verify_failure(key).await;
    }
    res.status_code(StatusCode::UNAUTHORIZED);
    res.render(Json(ApiProblem::unauthorized()))
}

#[endpoint(
    summary = "Request Magic Link",
    request_body = VerifyTotpRequest,
    responses(
        (status_code = 200, description = "Success", body = ApiResponse<String>),
        (status_code = 401, description = "Failed", body = ApiProblem),
        (status_code = 429, description = "Account locked after repeated verify failures", body = ApiProblem)
    )
)]

pub async fn verify(req: &mut Request, depot: &mut Depot, res: &mut Response) {
    let _err_msg = String::from("");
    let jwt_verify_wrap = { depot.get_typed::<JwtVerify>().ok().cloned() };
    if let Some(jwt_verify) = jwt_verify_wrap {
        let state = depot.get_typed_mut::<ServerState>().unwrap();
        // the (user-id, factors) pair is passed through so `verify_totp`
        // can filter inheritance once the authenticated identity is known
        // (BY ID — credential-first).
        let session = (jwt_verify.jwt_data.user, jwt_verify.jwt_data.mfa);
        verify_totp(state, Some(&session), &jwt_verify.domain, req, res).await;
    } else {
        let state = depot.get_typed_mut::<ServerState>().unwrap();
        let domain = match crate::utils::get_domain(req, state) {
            Some(d) => d.to_string(),
            None => {
                res.status_code(StatusCode::UNAUTHORIZED);
                res.render(Json(ApiProblem::unauthorized()));
                return;
            }
        };
        verify_totp(state, None, &domain, req, res).await;
    }
}

// ── Admin TOTP management endpoints ────────────────────────────────────────

#[derive(Deserialize, Serialize, Debug, ToSchema)]
struct AllTotpRequest {
    /// Optional target identifier: UUID, email, mobile, or external id.
    /// Omitted → the caller's own user.
    pub identifier: Option<String>,
}

#[derive(Deserialize, Serialize, Debug, ToSchema)]
struct TotpEntry {
    pub name: String,
    pub active: bool,
}

#[endpoint(
    summary = "List a target user's TOTP entries: self for any session, any user for admin",
    request_body = AllTotpRequest,
    parameters(
        ("limit" = Option<usize>, Query, description = "Max items per page (server-enforced default and cap)"),
        ("offset" = Option<usize>, Query, description = "Number of items to skip"),
    ),
    responses(
        (status_code = 200, description = "Success", body = ApiResponse<Page<TotpEntry>>),
        (status_code = 400, description = "Failed", body = ApiProblem),
        (status_code = 401, description = "No verified session", body = ApiProblem),
        (status_code = 403, description = "Caller may not read this user's credentials", body = ApiProblem)
    )
)]
pub async fn list_totp(req: &mut Request, depot: &mut Depot, res: &mut Response) {
    // G-140: credential *listing* is self-scoped by default. Any authenticated
    // caller reads its own records; only an admin-tier caller may name a
    // different user. `name` omitted → the caller's own user. Fail closed
    // without a session. Mirrors `email::list_emails` — the per-target gate
    // keeps a non-admin from enumerating others.
    let caller = match crate::utils::caller_from_depot(depot) {
        Some(c) => c,
        None => {
            res.status_code(StatusCode::UNAUTHORIZED);
            res.render(Json(ApiProblem::unauthorized()));
            return;
        }
    };
    let state = depot.get_typed_mut::<ServerState>().unwrap();
    let domain = crate::utils::get_domain(req, state)
        .unwrap_or("")
        .to_string();
    let (limit, offset) = crate::utils::page_params(req);
    if let Some(req_request) = crate::utils::extract::<AllTotpRequest>(req, None).await
        && let Some(mut tenant) = state.storage.tenant_by_domain(domain.as_ref())
    {
        // Resolve the target: an explicit `identifier` (admin naming a
        // target), else the caller's OWN user via the session UUID
        // (credential-first — the session's UUID is the identity).
        let explicit = req_request
            .identifier
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let target = match (&caller, explicit) {
            (crate::role::Caller::Jwt(d), None) => match uuid::Uuid::parse_str(&d.user) {
                Ok(id) => tenant.user_by_id(id).await.ok(),
                Err(_) => None,
            },
            // Credential-first: an explicit target is an IDENTIFIER
            // (`resolve_admin`) — UUID, email, mobile, or external id.
            (_, Some(n)) => tenant.resolve_admin(n).await.ok(),
            _ => None,
        };
        if let Some(target) = target {
            crate::audit::record_target_detail(
                res,
                "credential",
                "list",
                &format!("user={},flow=list", target.id),
            );
            // Gate: a non-admin may name only its own user; an admin any
            // user. The target is always resolved, so the page is
            // single-owner.
            if let Err(e) = tenant.require_self_or_admin(&caller, &target).await {
                crate::utils::render_admin_error(res, e);
                return;
            }
            if let Ok(page) = tenant
                .totps_page_for_user(Some(target.id), None, limit, offset)
                .await
            {
                let page = page.map(|a| TotpEntry {
                    name: a.name,
                    active: a.active,
                });
                res.status_code(StatusCode::OK);
                res.render(Json(ApiResponse::ok(page)));
                return;
            }
        }
    }

    let err = ApiProblem::validation_error("Failed to parse request body");
    res.status_code(StatusCode::BAD_REQUEST);
    res.render(Json(err))
}

#[derive(Deserialize, Serialize, Debug, ToSchema)]
struct RemoveTotpRequest {
    /// Target identifier: UUID, email, mobile, or external id.
    pub identifier: String,
    /// The TOTP ENTRY name to remove.
    pub totp: String,
}

#[endpoint(
    summary = "Remove a TOTP entry",
    request_body = RemoveTotpRequest,
    responses(
        (status_code = 200, description = "Success", body = ApiResponse<()>),
        (status_code = 400, description = "Failed", body = ApiProblem),
        (status_code = 401, description = "No verified session", body = ApiProblem),
        (status_code = 403, description = "Level gate refused the target user", body = ApiProblem)
    )
)]
pub async fn remove_totp(req: &mut Request, depot: &mut Depot, res: &mut Response) {
    // H3: MFA removal is a user-lifecycle mutation — the caller must
    // outrank the target on the role ladder (the same gate `user_delete`
    // enforces), or a lower admin could strip root's second factor.
    // Fail closed without a verified session.
    let caller = match crate::utils::caller_from_depot(depot) {
        Some(c) => c,
        None => {
            res.status_code(StatusCode::UNAUTHORIZED);
            res.render(Json(ApiProblem::unauthorized()));
            return;
        }
    };
    let state = depot.get_typed_mut::<ServerState>().unwrap();
    let domain = crate::utils::get_domain(req, state)
        .unwrap_or("")
        .to_string();
    if let Some(req_request) = crate::utils::extract::<RemoveTotpRequest>(req, None).await
        && !req_request.identifier.is_empty()
        && !req_request.totp.is_empty()
        && let Some(mut tenant) = state.storage.tenant_by_domain(domain.as_ref())
    {
        crate::audit::record_target_detail(
            res,
            "credential",
            &format!("totp:{}", req_request.totp),
            &format!("user={},flow=remove", req_request.identifier),
        );
        // Credential-first: `name` is an IDENTIFIER (UUID, email, mobile, or
        // external id — `resolve_admin`); removal acts BY ID.
        let target = match tenant.resolve_admin(&req_request.identifier).await {
            Ok(t) => t,
            Err(_) => {
                let err = ApiProblem::validation_error("Failure");
                res.status_code(StatusCode::BAD_REQUEST);
                res.render(Json(err));
                return;
            }
        };
        if let Err(e) = tenant.require_above_user(&caller, target.id).await {
            crate::utils::render_admin_error(res, e);
            return;
        }
        if tenant
            .delete_totp_for_user(target.id, &req_request.totp, &domain)
            .await
            .is_ok()
        {
            res.status_code(StatusCode::OK);
            res.render(Json(ApiResponse::ok(())));
            return;
        }
    }

    let err = ApiProblem::validation_error("Failure");
    res.status_code(StatusCode::BAD_REQUEST);
    res.render(Json(err))
}

#[derive(Deserialize, Serialize, Debug, ToSchema)]
struct RemoveSelfRequest {
    pub totp: String,
}

#[endpoint(
    summary = "Remove a TOTP credential from the authenticated user's own account",
    description = "Self-service removal, sudo-gated like every credential mutation: a freshly authenticated session is required, and a removal that would leave the account with no login factor is refused (the G-101 self-lockout). Removing a TOTP while other factors remain is an MFA downgrade, not a lockout.",
    request_body = RemoveSelfRequest,
    responses(
        (status_code = 200, description = "Success", body = ApiResponse<()>),
        (status_code = 400, description = "Refused — last login factor, or the credential is not yours", body = ApiProblem),
        (status_code = 401, description = "No verified session", body = ApiProblem),
        (status_code = 403, description = "Sudo window expired — re-authenticate", body = ApiProblem)
    )
)]
pub async fn remove_self(req: &mut Request, depot: &mut Depot, res: &mut Response) {
    // Sudo gate (G-132): stripping a login factor needs a freshly
    // authenticated session — a stolen-and-rotated session must not be able
    // to lock the victim out.
    // Credential-first: the session's own UUID is the actor — the
    // transitional username claim is empty for nameless accounts.
    let user = match depot.get_typed_mut::<JwtVerify>() {
        Ok(v) if !crate::verify::session_is_fresh(v) => {
            crate::verify::mark_reauth_required(res);
            res.render(Json(ApiProblem::forbidden()));
            return;
        }
        Ok(v) => match uuid::Uuid::parse_str(&v.jwt_data.user) {
            Ok(id) => id,
            Err(_) => {
                res.status_code(StatusCode::UNAUTHORIZED);
                res.render(Json(ApiProblem::unauthorized()));
                return;
            }
        },
        Err(_) => {
            res.status_code(StatusCode::UNAUTHORIZED);
            res.render(Json(ApiProblem::unauthorized()));
            return;
        }
    };
    let uid = user.to_string();
    let state = depot.get_typed_mut::<ServerState>().unwrap();
    let domain = crate::utils::get_domain(req, state)
        .unwrap_or("")
        .to_string();
    let Some(req_request) = crate::utils::extract::<RemoveSelfRequest>(req, None).await else {
        res.status_code(StatusCode::BAD_REQUEST);
        res.render(Json(ApiProblem::validation_error("Invalid request")));
        return;
    };
    let totp = req_request.totp.trim().to_string();
    if totp.is_empty() {
        res.status_code(StatusCode::BAD_REQUEST);
        res.render(Json(ApiProblem::validation_error("TOTP name is required")));
        return;
    }
    let Some(mut tenant) = state.storage.tenant_by_domain(domain.as_ref()) else {
        res.status_code(StatusCode::BAD_REQUEST);
        res.render(Json(ApiProblem::validation_error("Failed to find tenant")));
        return;
    };
    // Last-factor guard: refuse a removal that would leave no login factor.
    // Fail closed — an uncomputable count refuses rather than risk a lockout.
    if tenant
        .login_factor_count_for_user(user, &domain)
        .await
        .unwrap_or(0)
        <= 1
    {
        crate::audit::record_target_detail(
            res,
            "credential",
            &format!("totp:{totp}"),
            &format!("user={uid},flow=remove-self,refused=last-factor"),
        );
        res.status_code(StatusCode::BAD_REQUEST);
        res.render(Json(ApiProblem::validation_error(
            "This is your only login factor — removing it would lock you out. Add another credential first.",
        )));
        return;
    }
    crate::audit::record_target_detail(
        res,
        "credential",
        &format!("totp:{totp}"),
        &format!("user={uid},flow=remove-self"),
    );
    match tenant.delete_totp_for_user(user, &totp, &domain).await {
        Ok(()) => {
            res.status_code(StatusCode::OK);
            res.render(Json(ApiResponse::ok(())));
        }
        Err(_) => {
            res.status_code(StatusCode::BAD_REQUEST);
            res.render(Json(ApiProblem::validation_error(
                "Failed to remove TOTP credential",
            )));
        }
    }
}

#[cfg(all(test, janux_internal_tests))]
mod tests {
    use super::*;
    use crate::db::{JwtData, JwtVerify};
    use salvo::test::ResponseExt;
    use std::sync::LazyLock;

    const DOMAIN: &str = "localhost";
    const TEST_ISSUER: &str = "http://localhost";

    /// The revocation store is a process-wide singleton, so all tests share one
    /// backing directory that must outlive every individual test's TempDir
    /// (same pattern as the oidc.rs endpoint tests).
    static TEST_STORE_DIR: LazyLock<tempfile::TempDir> =
        LazyLock::new(|| tempfile::tempdir().expect("tempdir"));

    /// toasty spawns the store's connection task on whichever runtime is
    /// current during `init_global`; a `#[tokio::test]` runtime dies with its
    /// test. Initialize once on a dedicated multi-thread runtime whose
    /// workers outlive every individual test.
    static TEST_STORE_RT: LazyLock<tokio::runtime::Runtime> = LazyLock::new(|| {
        tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .expect("store runtime")
    });
    static TEST_STORE_INIT: tokio::sync::OnceCell<()> = tokio::sync::OnceCell::const_new();

    async fn init_revocation_store() {
        TEST_STORE_RT
            .spawn(TEST_STORE_INIT.get_or_init(|| async {
                crate::jwt::InvalidJwt::init_global(TEST_STORE_DIR.path())
                    .await
                    .expect("init revocation store");
            }))
            .await
            .expect("store init task");
    }

    /// In-process tenant with a signing key and one user.
    async fn totp_test_env() -> (crate::server::ServerState, tempfile::TempDir) {
        init_revocation_store().await;
        // TOTP secrets are encrypted at rest; the key is process-wide and
        // first-call-wins, matching the social test envs.
        let _ = crate::crypto::setup_encryption_key(&"0".repeat(64));
        // The verify-failure gate is process-wide and keyed by the resolved
        // account id (D8) — alice's key is cleared inside the fixture block
        // below, once her id exists.
        let tmp = tempfile::tempdir().expect("tempdir");
        let storage = crate::db::Storage::init(tmp.path())
            .await
            .expect("storage init");
        storage.new_tenant("test-tenant").await.expect("tenant");
        storage
            .add_domain(DOMAIN, "test-tenant")
            .await
            .expect("domain");
        {
            let mut tenant = storage.tenant_by_id("test-tenant").expect("tenant");
            tenant
                .key_create(DOMAIN, "key1")
                .await
                .expect("signing key");
            let alice = tenant.user_create("alice").await.expect("user");
            // The verify-failure gate is process-wide and keyed by the
            // RESOLVED account id (D8) — clear alice's key so each env starts
            // independent of the wrong-code tests that record against it.
            crate::utils::clear_verify_failures(&crate::utils::verify_gate_key(
                DOMAIN,
                &alice.id.to_string(),
            ))
            .await;
        }
        let state = crate::server::ServerState::create_with(
            storage,
            false,
            false,
            &crate::server::JanuxConfig::default(),
        )
        .await
        .expect("server state");
        (state, tmp)
    }

    /// alice's UUID — the credential-first TOTP subject (D8): a TOTP-only
    /// account's subject IS its UUID, and the ceremony tests claim it.
    async fn alice_subject(state: &crate::server::ServerState) -> String {
        let mut tenant = state.storage.tenant_by_domain(DOMAIN).expect("tenant");
        tenant.user("alice").await.expect("alice").id.to_string()
    }

    /// Stands in for the `protect` hoop's outcome: an authenticated session
    /// for `alice` already injected into the depot. The policy engine is not
    /// part of these tests. Credential-first: the session carries alice's
    /// REAL surrogate id — the handlers parse `jwt_data.user` by id.
    #[handler]
    async fn inject_alice_session(
        req: &mut Request,
        depot: &mut Depot,
        res: &mut Response,
        ctrl: &mut FlowCtrl,
    ) {
        let state = depot
            .get_typed::<crate::server::ServerState>()
            .expect("state");
        let uid = alice_subject(state).await;
        depot.insert_typed(JwtVerify {
            can_access: true,
            jwt_data: JwtData {
                user: uid,
                username: "alice".to_string(),
                domain: DOMAIN.to_string(),
                mfa: HashSet::new(),
                roles: HashSet::new(),
                groups: Vec::new(),
                typ: None,
                scope: None,
                jti: None,
                client_id: None,
            },
            expect_mfa: false,
            domain: DOMAIN.to_string(),
            auth_time: Some(jiff::Timestamp::now().as_second().max(0) as usize),
        });
        ctrl.call_next(req, depot, res).await;
    }

    fn totp_service(state: crate::server::ServerState) -> Service {
        Service::new(
            Router::new()
                .hoop(salvo::affix_state::inject(state))
                .push(
                    Router::with_path("enroll")
                        .hoop(inject_alice_session)
                        .post(enroll),
                )
                .push(Router::with_path("verify").post(verify)),
        )
    }

    /// Same as `totp_service`, but the verify route runs inside an injected
    /// session (probes).
    fn totp_service_with_verify_session(
        state: crate::server::ServerState,
        session: impl salvo::Handler,
    ) -> Service {
        Service::new(
            Router::new()
                .hoop(salvo::affix_state::inject(state))
                .push(
                    Router::with_path("enroll")
                        .hoop(inject_alice_session)
                        .post(enroll),
                )
                .push(Router::with_path("verify").hoop(session).post(verify)),
        )
    }

    /// Stands in for a session whose authentication is OLDER than the sudo
    /// window (G-132) — the shape a stolen-and-rotated chain presents
    /// (`refresh_jwt` preserves the original `auth_time`).
    #[handler]
    async fn inject_stale_alice_session(
        req: &mut Request,
        depot: &mut Depot,
        res: &mut Response,
        ctrl: &mut FlowCtrl,
    ) {
        let state = depot
            .get_typed::<crate::server::ServerState>()
            .expect("state");
        let uid = alice_subject(state).await;
        depot.insert_typed(JwtVerify {
            can_access: true,
            jwt_data: JwtData {
                user: uid,
                username: "alice".to_string(),
                domain: DOMAIN.to_string(),
                mfa: HashSet::new(),
                roles: HashSet::new(),
                groups: Vec::new(),
                typ: None,
                scope: None,
                jti: None,
                client_id: None,
            },
            expect_mfa: false,
            domain: DOMAIN.to_string(),
            auth_time: Some(
                (jiff::Timestamp::now().as_second() - crate::verify::SUDO_WINDOW_SEC as i64 - 60)
                    .max(0) as usize,
            ),
        });
        ctrl.call_next(req, depot, res).await;
    }

    /// G-132: enrolling a step-up credential requires a freshly
    /// AUTHENTICATED session — a stale one gets 403 and no secret is
    /// generated or re-exposed.
    #[tokio::test]
    async fn enroll_refuses_stale_session() {
        let (state, _tmp) = totp_test_env().await;
        let service = Service::new(
            Router::new()
                .hoop(salvo::affix_state::inject(state.clone()))
                .push(
                    Router::with_path("enroll")
                        .hoop(inject_stale_alice_session)
                        .post(enroll),
                ),
        );
        let (status, _body) =
            post_enroll(&service, &serde_json::json!({ "name": "device1" })).await;
        assert_eq!(status, StatusCode::FORBIDDEN);
    }

    /// Stands in for a session belonging to a DIFFERENT user (mallory)
    /// carrying an OTP factor — the laundering probe.
    #[handler]
    async fn inject_mallory_otp_session(
        req: &mut Request,
        depot: &mut Depot,
        res: &mut Response,
        ctrl: &mut FlowCtrl,
    ) {
        depot.insert_typed(JwtVerify {
            can_access: true,
            jwt_data: JwtData {
                user: "mallory".to_string(),
                username: "mallory".to_string(),
                domain: DOMAIN.to_string(),
                mfa: HashSet::from([AuthType::OTP.as_str().to_string()]),
                roles: HashSet::new(),
                groups: Vec::new(),
                typ: None,
                scope: None,
                jti: None,
                client_id: None,
            },
            expect_mfa: false,
            domain: DOMAIN.to_string(),
            auth_time: Some(jiff::Timestamp::now().as_second().max(0) as usize),
        });
        ctrl.call_next(req, depot, res).await;
    }

    async fn post_enroll(
        service: &Service,
        body: &serde_json::Value,
    ) -> (StatusCode, serde_json::Value) {
        let mut res = salvo::test::TestClient::post("http://localhost/enroll")
            .add_header("Host", DOMAIN, true)
            .json(body)
            .send(service)
            .await;
        let status = res.status_code.expect("status code");
        let body = res.take_string().await.unwrap_or_default();
        (
            status,
            serde_json::from_str(&body).unwrap_or(serde_json::Value::Null),
        )
    }

    async fn post_verify(
        service: &Service,
        body: &serde_json::Value,
    ) -> (StatusCode, serde_json::Value) {
        let mut res = salvo::test::TestClient::post("http://localhost/verify")
            .add_header("Host", DOMAIN, true)
            .json(body)
            .send(service)
            .await;
        let status = res.status_code.expect("status code");
        let body = res.take_string().await.unwrap_or_default();
        (
            status,
            serde_json::from_str(&body).unwrap_or(serde_json::Value::Null),
        )
    }

    async fn totp_record(state: &crate::server::ServerState, name: &str) -> Option<Totp> {
        let mut tenant = state.storage.tenant_by_domain(DOMAIN).expect("tenant");
        tenant.totp_of("alice", DOMAIN, Some(name)).await.ok()
    }

    fn current_code(totp: &Totp) -> String {
        totp.code().expect("totp code")
    }

    // ── regression tests ─────────────────────────────────────────────────

    #[tokio::test]
    async fn enroll_creates_inactive_totp_and_ignores_body_user() {
        let (state, _tmp) = totp_test_env().await;
        let service = totp_service(state.clone());

        // The body `user` field must be ignored; the session identity wins.
        let (status, body) = post_enroll(
            &service,
            &serde_json::json!({ "user": "mallory", "name": "device1" }),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        // Credential-first: the response carries the session user's UUID.
        assert_eq!(body["data"]["user"], alice_subject(&state).await);
        assert!(!body["data"]["token"].as_str().unwrap_or("").is_empty());

        let totp = totp_record(&state, "device1")
            .await
            .expect("totp persisted");
        assert!(!totp.active, "enrollment must not auto-activate");
        assert!(
            totp_record(&state, "mallory-device").await.is_none()
                && state
                    .storage
                    .tenant_by_domain(DOMAIN)
                    .expect("tenant")
                    .user("mallory")
                    .await
                    .is_err(),
            "body-supplied user must not be acted upon"
        );
    }

    #[tokio::test]
    async fn verify_with_token_and_code_activates_and_issues_session() {
        let (state, _tmp) = totp_test_env().await;
        // D8: the credential-first subject — alice's UUID resolves through the chain.
        let subject = alice_subject(&state).await;
        let service = totp_service(state.clone());

        let (_status, body) =
            post_enroll(&service, &serde_json::json!({ "name": "device1" })).await;
        let token = body["data"]["token"].as_str().expect("token").to_string();
        let code = current_code(&totp_record(&state, "device1").await.expect("totp"));

        let (status, body) = post_verify(
            &service,
            &serde_json::json!({ "user": subject.clone(), "name": "device1", "code": code, "token": token }),
        )
        .await;
        assert_eq!(status, StatusCode::OK);

        let jwt = body["data"].as_str().expect("session jwt");
        assert!(!jwt.is_empty());

        let totp = totp_record(&state, "device1").await.expect("totp");
        assert!(totp.active, "first confirmed code activates the TOTP");

        // The issued session carries the TOTP factor.
        let mut tenant = state.storage.tenant_by_domain(DOMAIN).expect("tenant");
        let alice = tenant.user("alice").await.expect("alice");
        let data: JwtData = tenant
            .jwt_verify(TEST_ISSUER, &alice.id.to_string(), jwt)
            .await
            .expect("session jwt verifies");
        assert!(data.mfa.contains(crate::db::AuthType::TOTP.as_str()));
    }

    // ── onboarding: UUID-anchored sign-up (D8, no session) ───────────────

    fn onboard_service(state: crate::server::ServerState) -> Service {
        Service::new(
            Router::new()
                .hoop(salvo::affix_state::inject(state))
                .push(Router::with_path("onboard").post(onboard))
                .push(Router::with_path("verify").post(verify)),
        )
    }

    async fn post_onboard(
        service: &Service,
        body: &serde_json::Value,
    ) -> (StatusCode, serde_json::Value) {
        let mut res = salvo::test::TestClient::post("http://localhost/onboard")
            .add_header("Host", DOMAIN, true)
            .json(body)
            .send(service)
            .await;
        let status = res.status_code.expect("status code");
        let body = res.take_string().await.unwrap_or_default();
        (
            status,
            serde_json::from_str(&body).unwrap_or(serde_json::Value::Null),
        )
    }

    async fn post_onboard_verify(
        service: &Service,
        body: &serde_json::Value,
    ) -> (StatusCode, serde_json::Value) {
        let mut res = salvo::test::TestClient::post("http://localhost/verify")
            .add_header("Host", DOMAIN, true)
            .json(body)
            .send(service)
            .await;
        let status = res.status_code.expect("status code");
        let body = res.take_string().await.unwrap_or_default();
        (
            status,
            serde_json::from_str(&body).unwrap_or(serde_json::Value::Null),
        )
    }

    /// D8: onboarding is UUID-anchored — there is no name to claim and no
    /// create-or-refuse. `verify` (presenting the onboard token) provisions a
    /// NAMELESS account whose subject is its UUID, activates the TOTP (the
    /// entry is named after the UUID), and mints the session BY ID. The
    /// optional wire `username` is a decorative QR label only.
    #[tokio::test]
    async fn onboard_provisions_nameless_uuid_anchored_account() {
        let (state, _tmp) = totp_test_env().await;
        let service = onboard_service(state.clone());

        // START: mint the TOTP secret, cached one-shot. The account does
        // not exist yet — nothing is provisioned or refused here.
        let (status, body) =
            post_onboard(&service, &serde_json::json!({ "username": "newbie" })).await;
        assert_eq!(status, StatusCode::OK);
        let token = body["data"]["token"].as_str().expect("token").to_string();

        // Peek (do not consume) the cached secret so the finish still finds it;
        // confirm the current step the same way the handler does.
        let secret = TOTP_ONBOARD_CACHE
            .get(&format!("{DOMAIN}:{token}"))
            .await
            .expect("cached secret");
        let totp = TOTP::new(
            Algorithm::SHA1,
            6,
            1,
            30,
            Secret::Raw(secret.as_bytes().to_vec()).to_bytes().unwrap(),
            Some(DOMAIN.to_string()),
            "newbie".to_string(),
        )
        .expect("build totp");
        let code = totp.generate_current().unwrap_or_default();

        // FINISH: confirm the code -> nameless account + active TOTP + session.
        let (status, body) = post_onboard_verify(
            &service,
            &serde_json::json!({ "token": token, "code": code }),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        let jwt = body["data"].as_str().expect("session jwt");
        assert!(!jwt.is_empty());

        // The session's subject is the new account's UUID (D8).
        use base64::Engine as _;
        let payload = jwt.split('.').nth(1).expect("jwt payload segment");
        let claims: serde_json::Value = serde_json::from_slice(
            &base64::engine::general_purpose::URL_SAFE_NO_PAD
                .decode(payload)
                .expect("payload b64"),
        )
        .expect("claims json");
        let sub = uuid::Uuid::parse_str(claims["sub"].as_str().expect("sub")).expect("sub uuid");

        let mut tenant = state.storage.tenant_by_domain(DOMAIN).expect("tenant");
        let user = tenant.user_by_id(sub).await.expect("user");
        assert!(
            user.external_id.is_none(),
            "the onboarded account carries no external id — the wire name was decorative"
        );
        assert!(
            tenant
                .active_totp_for_user(sub, &sub.to_string(), DOMAIN)
                .await
                .is_ok(),
            "verify activates the new account's TOTP, named after its UUID"
        );
    }

    /// D8: sign-in resolves ANY credential the account holds — the email and
    /// the UUID subject both reach the same active TOTP. A TOTP-only account
    /// (no email, no mobile) signs in with its UUID alone.
    #[tokio::test]
    async fn signin_resolves_any_credential_subject() {
        let (state, _tmp) = totp_test_env().await;
        // Give the fixture account an email credential so BOTH chain branches
        // (email, UUID) are exercisable.
        {
            let mut tenant = state.storage.tenant_by_domain(DOMAIN).expect("tenant");
            tenant
                .email_create("alice", "alice@example.com")
                .await
                .expect("email");
        }
        // Activate a TOTP through the normal enroll ceremony (enroll alone
        // leaves the record inactive until a code proves possession).
        let service = totp_service(state.clone());
        let (status, body) = post_enroll(&service, &serde_json::json!({ "name": "device1" })).await;
        assert_eq!(status, StatusCode::OK);
        let token = body["data"]["token"].as_str().expect("token").to_string();
        let code = current_code(&totp_record(&state, "device1").await.expect("totp"));
        let (status, _) = post_verify(
            &service,
            &serde_json::json!({
                "user": alice_subject(&state).await,
                "name": "device1",
                "code": code,
                "token": token,
            }),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "the enroll ceremony activates");

        for subject in ["alice@example.com".to_string(), alice_subject(&state).await] {
            // Rewind last_used so the current code is fresh again (the
            // consumed-step guard is per time step; each sign-in consumes it).
            // The UNCONDITIONAL setter — the production claim only moves
            // the step forward (M-7).
            {
                let mut tenant = state.storage.tenant_by_domain(DOMAIN).expect("tenant");
                let alice = tenant.user("alice").await.expect("alice");
                tenant
                    .totp_set_last_used_for_user(
                        alice.id,
                        "device1",
                        DOMAIN,
                        jiff::Timestamp::from_second(0).expect("epoch"),
                    )
                    .await
                    .expect("rewind");
            }
            let code = current_code(&totp_record(&state, "device1").await.expect("totp"));
            let (status, body) = post_onboard_verify(
                &service,
                &serde_json::json!({ "user": subject, "code": code }),
            )
            .await;
            assert_eq!(status, StatusCode::OK, "subject {subject} must sign in");
            let jwt = body["data"].as_str().expect("session jwt");
            let mut tenant = state.storage.tenant_by_domain(DOMAIN).expect("tenant");
            let alice = tenant.user("alice").await.expect("alice");
            let data: JwtData = tenant
                .jwt_verify(TEST_ISSUER, &alice.id.to_string(), jwt)
                .await
                .expect("session jwt verifies");
            assert!(data.mfa.contains(crate::db::AuthType::TOTP.as_str()));
        }
    }

    #[tokio::test]
    async fn enrolling_second_totp_does_not_deactivate_first() {
        let (state, _tmp) = totp_test_env().await;
        // D8: the credential-first subject — alice's UUID resolves through the chain.
        let subject = alice_subject(&state).await;
        let service = totp_service(state.clone());

        let (_status, body) =
            post_enroll(&service, &serde_json::json!({ "name": "device1" })).await;
        let token1 = body["data"]["token"].as_str().expect("token").to_string();
        let code1 = current_code(&totp_record(&state, "device1").await.expect("totp"));
        let (status, _body) = post_verify(
            &service,
            &serde_json::json!({ "user": subject.clone(), "name": "device1", "code": code1, "token": token1 }),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert!(totp_record(&state, "device1").await.expect("totp").active);

        // Enrolling a second device must not touch the working first one.
        let (status, _body) =
            post_enroll(&service, &serde_json::json!({ "name": "device2" })).await;
        assert_eq!(status, StatusCode::OK);
        assert!(
            totp_record(&state, "device1").await.expect("totp").active,
            "existing active TOTP must survive a new enrollment"
        );
        assert!(!totp_record(&state, "device2").await.expect("totp").active);
    }

    #[tokio::test]
    async fn confirming_second_totp_replaces_first() {
        let (state, _tmp) = totp_test_env().await;
        // D8: the credential-first subject — alice's UUID resolves through the chain.
        let subject = alice_subject(&state).await;
        let service = totp_service(state.clone());

        let (_status, body) =
            post_enroll(&service, &serde_json::json!({ "name": "device1" })).await;
        let token1 = body["data"]["token"].as_str().expect("token").to_string();
        let code1 = current_code(&totp_record(&state, "device1").await.expect("totp"));
        let (status, _body) = post_verify(
            &service,
            &serde_json::json!({ "user": subject.clone(), "name": "device1", "code": code1, "token": token1 }),
        )
        .await;
        assert_eq!(status, StatusCode::OK);

        let (_status, body) =
            post_enroll(&service, &serde_json::json!({ "name": "device2" })).await;
        let token2 = body["data"]["token"].as_str().expect("token").to_string();
        let code2 = current_code(&totp_record(&state, "device2").await.expect("totp"));
        let (status, _body) = post_verify(
            &service,
            &serde_json::json!({ "user": subject.clone(), "name": "device2", "code": code2, "token": token2 }),
        )
        .await;
        assert_eq!(status, StatusCode::OK);

        // Replacement happens only after possession of device2 was proven.
        assert!(totp_record(&state, "device2").await.expect("totp").active);
        assert!(
            !totp_record(&state, "device1").await.expect("totp").active,
            "old TOTP is deactivated only when the new one is confirmed"
        );
    }

    #[tokio::test]
    async fn verify_without_token_is_rejected_and_totp_stays_inactive() {
        let (state, _tmp) = totp_test_env().await;
        // D8: the credential-first subject — alice's UUID resolves through the chain.
        let subject = alice_subject(&state).await;
        let service = totp_service(state.clone());

        let (_status, _body) =
            post_enroll(&service, &serde_json::json!({ "name": "device1" })).await;
        let code = current_code(&totp_record(&state, "device1").await.expect("totp"));

        let (status, _body) = post_verify(
            &service,
            &serde_json::json!({ "user": subject.clone(), "name": "device1", "code": code }),
        )
        .await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
        assert!(!totp_record(&state, "device1").await.expect("totp").active);
    }

    #[tokio::test]
    async fn verify_with_wrong_code_is_rejected_and_totp_stays_inactive() {
        let (state, _tmp) = totp_test_env().await;
        // D8: the credential-first subject — alice's UUID resolves through the chain.
        let subject = alice_subject(&state).await;
        let service = totp_service(state.clone());

        let (_status, body) =
            post_enroll(&service, &serde_json::json!({ "name": "device1" })).await;
        let token = body["data"]["token"].as_str().expect("token").to_string();

        let (status, _body) = post_verify(
            &service,
            &serde_json::json!({ "user": subject.clone(), "name": "device1", "code": "000000", "token": token }),
        )
        .await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
        assert!(!totp_record(&state, "device1").await.expect("totp").active);
    }

    /// regression: verify failures count against the account ACROSS
    /// ceremonies — after the budget (5) is exhausted even a valid
    /// enrollment token + correct code gets 429, and the gated attempt
    /// must not consume the one-shot enrollment token. Only failures of
    /// VALID ceremonies count (junk bodies must not flood the lockout
    /// cache), so each attempt carries a fresh enrollment token.
    #[tokio::test]
    async fn verify_locks_after_repeated_wrong_codes() {
        let (state, _tmp) = totp_test_env().await;
        // D8: the credential-first subject — alice's UUID resolves through the chain.
        let subject = alice_subject(&state).await;
        let service = totp_service(state.clone());

        for _ in 0..5 {
            let (_status, body) =
                post_enroll(&service, &serde_json::json!({ "name": "device1" })).await;
            let token = body["data"]["token"].as_str().expect("token").to_string();
            let (status, _body) = post_verify(
                &service,
                &serde_json::json!({ "user": subject.clone(), "name": "device1", "code": "000000", "token": token }),
            )
            .await;
            assert_eq!(status, StatusCode::UNAUTHORIZED);
        }

        // Tokenless junk verifies guess nothing and must not extend the
        // lockout accounting either way.
        let (status, _body) = post_verify(
            &service,
            &serde_json::json!({ "user": subject.clone(), "code": "000000" }),
        )
        .await;
        assert_eq!(
            status,
            StatusCode::UNAUTHORIZED,
            "M-10: the locked gate answers uniformly (401), and still runs first"
        );

        let (_status, body) =
            post_enroll(&service, &serde_json::json!({ "name": "device1" })).await;
        let token = body["data"]["token"].as_str().expect("token").to_string();
        let code = current_code(&totp_record(&state, "device1").await.expect("totp"));

        let (status, _body) = post_verify(
            &service,
            &serde_json::json!({ "user": subject.clone(), "name": "device1", "code": code, "token": token }),
        )
        .await;
        assert_eq!(
            status,
            StatusCode::UNAUTHORIZED,
            "a locked-out account must be refused (uniform 401) before the token is consumed"
        );

        // The gated attempt must not have consumed the enrollment token:
        // after the lock clears, the same ceremony completes.
        crate::utils::clear_verify_failures(&crate::utils::verify_gate_key(DOMAIN, &subject)).await;
        let (status, _body) = post_verify(
            &service,
            &serde_json::json!({ "user": subject.clone(), "name": "device1", "code": code, "token": token }),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
    }

    /// regression: the re-enrollment possession check on an ACTIVE record
    /// re-exposes the live TOTP secret on a hit, so it is a code-guessing
    /// surface that must sit behind the same per-account gate as verify.
    #[tokio::test]
    async fn enroll_reenrollment_code_checks_are_gated() {
        let (state, _tmp) = totp_test_env().await;
        // D8: the credential-first subject — alice's UUID resolves through the chain.
        let subject = alice_subject(&state).await;
        let service = totp_service(state.clone());

        // Activate a TOTP through the normal enroll → verify ceremony.
        let (_status, body) =
            post_enroll(&service, &serde_json::json!({ "name": "device1" })).await;
        let token = body["data"]["token"].as_str().expect("token").to_string();
        let code = current_code(&totp_record(&state, "device1").await.expect("totp"));
        let (status, _body) = post_verify(
            &service,
            &serde_json::json!({ "user": subject.clone(), "name": "device1", "code": code, "token": token }),
        )
        .await;
        assert_eq!(status, StatusCode::OK);

        // Failed possession checks on the now-ACTIVE record count against
        // the same account budget as verify failures.
        for _ in 0..5 {
            let (status, _body) = post_enroll(
                &service,
                &serde_json::json!({ "name": "device1", "code": "000000" }),
            )
            .await;
            assert_eq!(status, StatusCode::UNAUTHORIZED);
        }

        // While locked, even the CORRECT code must not re-expose the secret.
        let code = current_code(&totp_record(&state, "device1").await.expect("totp"));
        let (status, _body) = post_enroll(
            &service,
            &serde_json::json!({ "name": "device1", "code": code }),
        )
        .await;
        assert_eq!(
            status,
            StatusCode::TOO_MANY_REQUESTS,
            "a locked-out account must not re-expose the live TOTP secret"
        );

        crate::utils::clear_verify_failures(&crate::utils::verify_gate_key(DOMAIN, &subject)).await;
    }

    #[tokio::test]
    async fn verify_rejects_token_bound_to_a_different_totp_name() {
        let (state, _tmp) = totp_test_env().await;
        // D8: the credential-first subject — alice's UUID resolves through the chain.
        let subject = alice_subject(&state).await;
        let service = totp_service(state.clone());

        let (_status, body) =
            post_enroll(&service, &serde_json::json!({ "name": "device1" })).await;
        let token1 = body["data"]["token"].as_str().expect("token").to_string();

        let (_status, _body) =
            post_enroll(&service, &serde_json::json!({ "name": "device2" })).await;
        let code2 = current_code(&totp_record(&state, "device2").await.expect("totp"));

        // Token issued for device1 must not authorize device2.
        let (status, _body) = post_verify(
            &service,
            &serde_json::json!({ "user": subject.clone(), "name": "device2", "code": code2, "token": token1 }),
        )
        .await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
        assert!(!totp_record(&state, "device2").await.expect("totp").active);
    }

    // ── regression tests ──────────────────────────────────────────────

    /// Factor laundering: completing TOTP verify inside a session belonging
    /// to mallory must not inherit mallory's factors into alice's new JWT.
    #[tokio::test]
    async fn verify_does_not_inherit_factors_from_another_users_session() {
        let (state, _tmp) = totp_test_env().await;
        // D8: the credential-first subject — alice's UUID resolves through the chain.
        let subject = alice_subject(&state).await;
        let service = totp_service_with_verify_session(state.clone(), inject_mallory_otp_session);

        let (_status, body) =
            post_enroll(&service, &serde_json::json!({ "name": "device1" })).await;
        let token = body["data"]["token"].as_str().expect("token").to_string();
        let code = current_code(&totp_record(&state, "device1").await.expect("totp"));

        let (status, body) = post_verify(
            &service,
            &serde_json::json!({ "user": subject.clone(), "name": "device1", "code": code, "token": token }),
        )
        .await;
        assert_eq!(status, StatusCode::OK);

        let jwt = body["data"].as_str().expect("jwt").to_string();
        let mut tenant = state.storage.tenant_by_domain(DOMAIN).expect("tenant");
        let alice = tenant.user("alice").await.expect("alice");
        let data: JwtData = tenant
            .jwt_verify(TEST_ISSUER, &alice.id.to_string(), &jwt)
            .await
            .expect("decode session jwt");
        assert!(
            data.mfa.contains(AuthType::TOTP.as_str()),
            "this ceremony's own factor must be present"
        );
        assert!(
            !data.mfa.contains(AuthType::OTP.as_str()),
            "mallory's factor must not be inherited by alice"
        );
    }

    // ── regression tests ──────────────────────────────────────────────

    /// A (token, code) pair is one-shot: replaying it must not mint a
    /// second session.
    #[tokio::test]
    async fn verify_rejects_replayed_token_code_pair() {
        let (state, _tmp) = totp_test_env().await;
        // D8: the credential-first subject — alice's UUID resolves through the chain.
        let subject = alice_subject(&state).await;
        let service = totp_service(state.clone());

        let (_status, body) =
            post_enroll(&service, &serde_json::json!({ "name": "device1" })).await;
        let token = body["data"]["token"].as_str().expect("token").to_string();
        let code = current_code(&totp_record(&state, "device1").await.expect("totp"));
        let body = serde_json::json!({ "user": subject.clone(), "name": "device1", "code": code, "token": token });

        let (status, _) = post_verify(&service, &body).await;
        assert_eq!(status, StatusCode::OK);

        let (status, _body) = post_verify(&service, &body).await;
        assert_eq!(
            status,
            StatusCode::UNAUTHORIZED,
            "replayed (token, code) must be refused"
        );
    }

    /// The consumed-step guard is independent of the token: a FRESH token
    /// cannot reuse a code whose step was already accepted.
    #[tokio::test]
    async fn verify_rejects_consumed_code_with_fresh_token() {
        let (state, _tmp) = totp_test_env().await;
        // D8: the credential-first subject — alice's UUID resolves through the chain.
        let subject = alice_subject(&state).await;
        let service = totp_service(state.clone());

        // Two tokens for the same still-inactive enrollment (re-enrolling
        // an inactive record needs no code — it holds no live credential).
        let (_status, body) =
            post_enroll(&service, &serde_json::json!({ "name": "device1" })).await;
        let token1 = body["data"]["token"].as_str().expect("token").to_string();
        let (_status, body) =
            post_enroll(&service, &serde_json::json!({ "name": "device1" })).await;
        let token2 = body["data"]["token"].as_str().expect("token").to_string();
        let code = current_code(&totp_record(&state, "device1").await.expect("totp"));

        let (status, _) = post_verify(
            &service,
            &serde_json::json!({ "user": subject.clone(), "name": "device1", "code": code, "token": token1 }),
        )
        .await;
        assert_eq!(status, StatusCode::OK);

        let (status, _body) = post_verify(
            &service,
            &serde_json::json!({ "user": subject.clone(), "name": "device1", "code": code, "token": token2 }),
        )
        .await;
        assert_eq!(
            status,
            StatusCode::UNAUTHORIZED,
            "a consumed step must stay consumed across tokens"
        );
    }

    /// M-7: concurrent sign-in verifies of ONE code mint exactly ONE
    /// session. The guarantee is structural: `tenant_by_domain` holds the
    /// per-tenant dashmap write guard for the whole handler, so the second
    /// racer cannot load the row until the first has completed and dropped
    /// the guard — it then re-reads the committed `last_used` and fails
    /// `code_is_fresh`. (Pre-M-7 the mark was also an UNCONDITIONAL update;
    /// the conditional predicate keeps the step monotonic underneath — see
    /// `totp_mark_used_for_user`'s doc.) MULTI-THREAD runtime on purpose:
    /// on the default current-thread runtime the second racer's synchronous
    /// guard wait parks the only worker while the first still awaits DB
    /// I/O — the test would deadlock on the guard, which is itself the
    /// serialization it pins.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn concurrent_signin_of_one_code_mints_exactly_one_session() {
        let (state, _tmp) = totp_test_env().await;
        let subject = alice_subject(&state).await;
        let service = totp_service(state.clone());

        // Enroll + activate device1 (the enrollment token is consumed by
        // the activating verify, which also consumes the current step).
        let (_status, body) =
            post_enroll(&service, &serde_json::json!({ "name": "device1" })).await;
        let token = body["data"]["token"].as_str().expect("token").to_string();
        let code = current_code(&totp_record(&state, "device1").await.expect("totp"));
        let (status, _) = post_verify(
            &service,
            &serde_json::json!({ "user": subject.clone(), "name": "device1", "code": code, "token": token }),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "activation must succeed");

        // Rewind last_used so both racers face a FRESH code (simulates the
        // next time step without sleeping 30 s). UNCONDITIONAL setter —
        // the production claim only moves the step forward.
        {
            let mut tenant = state.storage.tenant_by_domain(DOMAIN).expect("tenant");
            let alice = tenant.user("alice").await.expect("alice");
            tenant
                .totp_set_last_used_for_user(
                    alice.id,
                    "device1",
                    DOMAIN,
                    jiff::Timestamp::from_second(0).expect("epoch"),
                )
                .await
                .expect("rewind");
        }

        // Two concurrent SIGN-IN verifies (no token — the sign-in path is
        // where the audit's unsynchronized race lived: no enroll-token
        // one-shot to serialize on). SPAWNED on the multi-thread runtime,
        // NOT join!-ed inline: join! polls both branches on ONE thread, and
        // the loser's SYNCHRONOUS dashmap guard wait (tenant_by_domain's
        // get_mut parks the calling thread) would park that very thread
        // while the winner still awaits DB I/O — a harness deadlock, not
        // the product's. Spawned, each racer owns a worker: the loser parks
        // its worker at the guard, the winner completes, drops the guard,
        // and the loser then re-reads the consumed step.
        let body = serde_json::json!({ "user": subject, "name": "device1", "code": code });
        let service_a = totp_service(state.clone());
        let service_b = totp_service(state.clone());
        let body_a = body.clone();
        let body_b = body.clone();
        let ta = tokio::spawn(async move { post_verify(&service_a, &body_a).await });
        let tb = tokio::spawn(async move { post_verify(&service_b, &body_b).await });
        let a = ta.await.expect("racer A completed");
        let b = tb.await.expect("racer B completed");
        let oks = [a.0, b.0].iter().filter(|s| **s == StatusCode::OK).count();
        assert_eq!(
            oks, 1,
            "exactly one of the two concurrent verifies may mint a session — got {:?}",
            [a.0, b.0]
        );
    }

    /// M-7 backstop: the conditional UPDATE predicate
    /// (`last_used < step`) never rolls the recorded consumed step
    /// BACKWARD — a stale/older step's mark is a silent no-op, so an
    /// out-of-order write can never re-open a consumed step. (The
    /// winner semantics come from the claim lock; this keeps the record
    /// monotonic underneath.)
    #[tokio::test]
    async fn totp_mark_used_never_regresses_the_consumed_step() {
        let (state, _tmp) = totp_test_env().await;
        let service = totp_service(state.clone());
        // Create the row — enroll leaves it inactive, and the mark works
        // on any row.
        let (_status, _body) =
            post_enroll(&service, &serde_json::json!({ "name": "device1" })).await;

        let current = step_start();
        let newer = current
            .checked_add(jiff::Span::new().seconds(30))
            .expect("newer step");
        {
            let mut tenant = state.storage.tenant_by_domain(DOMAIN).expect("tenant");
            let alice = tenant.user("alice").await.expect("alice");
            // Claim the newer step …
            tenant
                .totp_mark_used_for_user(alice.id, "device1", DOMAIN, newer)
                .await
                .expect("claim newer step");
            // … then an OLDER one: the predicate refuses the write.
            tenant
                .totp_mark_used_for_user(alice.id, "device1", DOMAIN, current)
                .await
                .expect("stale claim is a no-op, not an error");
        }
        let row = totp_record(&state, "device1").await.expect("totp");
        assert_eq!(
            row.last_used, newer,
            "the recorded consumed step must not regress"
        );
    }

    /// Re-enrolling an ACTIVE record re-exposes the live secret — it must
    /// require (and consume) a valid current code as proof of possession.
    #[tokio::test]
    async fn reenroll_active_totp_requires_possession_code() {
        let (state, _tmp) = totp_test_env().await;
        // D8: the credential-first subject — alice's UUID resolves through the chain.
        let subject = alice_subject(&state).await;
        let service = totp_service(state.clone());

        // Bring device1 to ACTIVE.
        let (_status, body) =
            post_enroll(&service, &serde_json::json!({ "name": "device1" })).await;
        let token = body["data"]["token"].as_str().expect("token").to_string();
        let code = current_code(&totp_record(&state, "device1").await.expect("totp"));
        let (status, _) = post_verify(
            &service,
            &serde_json::json!({ "user": subject.clone(), "name": "device1", "code": code, "token": token }),
        )
        .await;
        assert_eq!(status, StatusCode::OK);

        // The verify consumed the current step — rewind last_used so the
        // current code is fresh again (simulates the next time step
        // without sleeping 30 s). UNCONDITIONAL setter: the production
        // claim only moves the step forward (M-7).
        {
            let mut tenant = state.storage.tenant_by_domain(DOMAIN).expect("tenant");
            tenant
                .totp_set_last_used(
                    "alice",
                    "device1",
                    DOMAIN,
                    jiff::Timestamp::from_second(0).expect("epoch"),
                )
                .await
                .expect("rewind last_used");
        }

        // No code → refused.
        let (status, _body) =
            post_enroll(&service, &serde_json::json!({ "name": "device1" })).await;
        assert_eq!(
            status,
            StatusCode::UNAUTHORIZED,
            "active re-enroll without a code must be refused"
        );

        // Wrong code → refused.
        let (status, _body) = post_enroll(
            &service,
            &serde_json::json!({ "name": "device1", "code": "000000" }),
        )
        .await;
        assert_eq!(
            status,
            StatusCode::UNAUTHORIZED,
            "active re-enroll with a wrong code must be refused"
        );

        // Valid code → the secret is re-exposed...
        let code = current_code(&totp_record(&state, "device1").await.expect("totp"));
        let (status, body) = post_enroll(
            &service,
            &serde_json::json!({ "name": "device1", "code": code }),
        )
        .await;
        assert_eq!(
            status,
            StatusCode::OK,
            "active re-enroll with a valid code must succeed"
        );
        let token = body["data"]["token"].as_str().expect("token").to_string();

        // ...and the code was consumed: it cannot authorize the new token.
        let (status, _body) = post_verify(
            &service,
            &serde_json::json!({ "user": subject.clone(), "name": "device1", "code": code, "token": token }),
        )
        .await;
        assert_eq!(
            status,
            StatusCode::UNAUTHORIZED,
            "the re-enroll possession code must be consumed"
        );
    }

    /// regression: TOTP secrets are bearer-equivalent (they generate
    /// valid second-factor codes), so the DB row must hold ciphertext —
    /// the plaintext only ever leaves through the enrollment URI/QR, and
    /// codes must still verify from the encrypted row.
    #[tokio::test]
    async fn totp_secret_is_encrypted_at_rest() {
        let (state, _tmp) = totp_test_env().await;
        let service = totp_service(state.clone());

        let (status, body) = post_enroll(&service, &serde_json::json!({ "name": "device1" })).await;
        assert_eq!(status, StatusCode::OK);
        let uri = body["data"]["uri"].as_str().expect("uri").to_string();

        let record = totp_record(&state, "device1").await.expect("totp");
        let plaintext = crate::crypto::decrypt_secret(&record.secret)
            .expect("the stored secret must be ciphertext");
        assert_ne!(
            record.secret, plaintext,
            "the row must not store the plaintext secret"
        );
        assert!(
            !uri.contains(&record.secret),
            "the enrollment URI must not carry the ciphertext"
        );

        // The decrypted secret is the RIGHT plaintext: an independent
        // TOTP built from it generates the same current code as the row.
        let independent = TOTP::new(
            Algorithm::SHA1,
            6,
            1,
            30,
            Secret::Raw(plaintext.as_bytes().to_vec())
                .to_bytes()
                .expect("raw"),
            Some(DOMAIN.to_string()),
            "alice".to_string(),
        )
        .expect("totp");
        assert_eq!(
            record.code().expect("code"),
            independent.generate_current().expect("code"),
            "decrypt(encrypt(secret)) must round-trip to the original secret"
        );
    }

    /// regression: rows written before encryption at rest hold the
    /// plaintext secret; they must keep verifying (legacy fallback) and
    /// be re-encrypted in place on the first read through `totp_of`, so
    /// the database converges to ciphertext without a migration script.
    #[tokio::test]
    async fn legacy_plaintext_totp_secret_still_verifies_and_upgrades() {
        let (state, _tmp) = totp_test_env().await;
        let plaintext = "JBSWY3DPEHPK3PXP";
        {
            let mut tenant = state.storage.tenant_by_domain(DOMAIN).expect("tenant");
            let alice = tenant.user("alice").await.expect("alice");
            toasty::create!(Totp {
                name: "legacy".to_string(),
                user_id: alice.id,
                domain_id: DOMAIN.to_string(),
                active: true,
                secret: plaintext.to_string(),
                last_used: jiff::Timestamp::from_second(0).expect("epoch")
            })
            .exec(&mut tenant.database)
            .await
            .expect("legacy row");
        }

        // The code an authenticator would show, computed independently
        // from the plaintext secret.
        let expected = TOTP::new(
            Algorithm::SHA1,
            6,
            1,
            30,
            Secret::Raw(plaintext.as_bytes().to_vec())
                .to_bytes()
                .expect("raw"),
            Some(DOMAIN.to_string()),
            "alice".to_string(),
        )
        .expect("totp")
        .generate_current()
        .expect("code");

        let mut tenant = state.storage.tenant_by_domain(DOMAIN).expect("tenant");
        let record = tenant
            .totp_of("alice", DOMAIN, Some("legacy"))
            .await
            .expect("legacy row reads");
        assert!(
            record.code_is_fresh(&expected),
            "a legacy plaintext secret must still verify"
        );
        assert_eq!(
            crate::crypto::decrypt_secret(&record.secret).expect("ciphertext"),
            plaintext,
            "totp_of must re-encrypt the legacy row in place"
        );

        // The upgrade persisted to the database.
        let reread = tenant
            .totp_of("alice", DOMAIN, Some("legacy"))
            .await
            .expect("reread");
        assert_eq!(
            crate::crypto::decrypt_secret(&reread.secret).expect("ciphertext"),
            plaintext,
            "the upgrade must be visible to the next reader"
        );
    }

    // ── self-service removal: MFA downgrade + last-factor guard ───────

    fn remove_self_service(
        state: crate::server::ServerState,
        session: impl salvo::Handler,
    ) -> Service {
        Service::new(
            Router::new().hoop(salvo::affix_state::inject(state)).push(
                Router::with_path("totp/remove")
                    .hoop(session)
                    .post(remove_self),
            ),
        )
    }

    /// Seeds alice with one active TOTP record.
    async fn seed_totp(state: &crate::server::ServerState, name: &str) {
        let mut tenant = state.storage.tenant_by_domain(DOMAIN).expect("tenant");
        let alice = tenant.user("alice").await.expect("alice");
        toasty::create!(Totp {
            name: name.to_string(),
            user_id: alice.id,
            domain_id: DOMAIN.to_string(),
            active: true,
            secret: "JBSWY3DPEHPK3PXP".to_string(),
            last_used: jiff::Timestamp::from_second(0).expect("epoch"),
        })
        .exec(&mut tenant.database)
        .await
        .expect("totp row");
    }

    /// Removing a TOTP while another login factor stands is an MFA downgrade,
    /// not a lockout — the guard allows it.
    #[tokio::test]
    async fn remove_self_allows_mfa_downgrade() {
        let (state, _tmp) = totp_test_env().await;
        {
            let mut tenant = state.storage.tenant_by_domain(DOMAIN).expect("tenant");
            tenant
                .email_create("alice", "alice@example.com")
                .await
                .expect("email");
        }
        seed_totp(&state, "default").await;
        let service = remove_self_service(state.clone(), inject_alice_session);
        let res = salvo::test::TestClient::post("http://localhost/totp/remove")
            .add_header("Host", DOMAIN, true)
            .json(&serde_json::json!({ "totp": "default" }))
            .send(&service)
            .await;
        assert_eq!(res.status_code, Some(StatusCode::OK));
    }

    /// A TOTP-only account's last login factor is refused — removing it would
    /// lock the holder out.
    #[tokio::test]
    async fn remove_self_refuses_last_factor() {
        let (state, _tmp) = totp_test_env().await;
        seed_totp(&state, "default").await;
        let service = remove_self_service(state.clone(), inject_alice_session);
        let res = salvo::test::TestClient::post("http://localhost/totp/remove")
            .add_header("Host", DOMAIN, true)
            .json(&serde_json::json!({ "totp": "default" }))
            .send(&service)
            .await;
        assert_eq!(res.status_code, Some(StatusCode::BAD_REQUEST));
    }

    // ── self-scoped listing gate (G-140) ─────────────────────────────

    /// A session carrying alice's REAL surrogate id, so the listing gate's
    /// self-check (`d.user == target.id`) resolves the way it does in
    /// production — where `user` is the UUID, not a placeholder.
    #[handler]
    async fn inject_alice_id_session(
        req: &mut Request,
        depot: &mut Depot,
        res: &mut Response,
        ctrl: &mut FlowCtrl,
    ) {
        let user = {
            let state = depot.get_typed_mut::<ServerState>().unwrap();
            let mut user = "alice".to_string();
            if let Some(mut tenant) = state.storage.tenant_by_domain(DOMAIN)
                && let Ok(u) = tenant.user("alice").await
            {
                user = u.id.to_string();
            }
            user
        };
        depot.insert_typed(JwtVerify {
            can_access: true,
            jwt_data: JwtData {
                user,
                username: "alice".to_string(),
                domain: DOMAIN.to_string(),
                mfa: HashSet::new(),
                roles: HashSet::new(),
                groups: Vec::new(),
                typ: None,
                scope: None,
                jti: None,
                client_id: None,
            },
            expect_mfa: false,
            domain: DOMAIN.to_string(),
            auth_time: Some(jiff::Timestamp::now().as_second().max(0) as usize),
        });
        ctrl.call_next(req, depot, res).await;
    }

    /// `name` omitted → the caller lists its OWN records (self-scoped).
    #[tokio::test]
    async fn list_totp_self_scopes_to_caller() {
        let (state, _tmp) = totp_test_env().await;
        seed_totp(&state, "default").await;
        let service = Service::new(
            Router::new()
                .hoop(salvo::affix_state::inject(state.clone()))
                .push(
                    Router::with_path("totp/list")
                        .hoop(inject_alice_id_session)
                        .post(list_totp),
                ),
        );
        let res = salvo::test::TestClient::post("http://localhost/totp/list")
            .add_header("Host", DOMAIN, true)
            .json(&serde_json::json!({}))
            .send(&service)
            .await;
        assert_eq!(res.status_code, Some(StatusCode::OK));
    }

    /// A non-admin naming another user is refused — the gate that keeps one
    /// account from enumerating another's TOTP records.
    #[tokio::test]
    async fn list_totp_non_admin_cannot_name_other() {
        let (state, _tmp) = totp_test_env().await;
        {
            let mut tenant = state.storage.tenant_by_domain(DOMAIN).expect("tenant");
            tenant.user_create("bob").await.expect("bob");
        }
        let service = Service::new(
            Router::new()
                .hoop(salvo::affix_state::inject(state.clone()))
                .push(
                    Router::with_path("totp/list")
                        .hoop(inject_alice_session)
                        .post(list_totp),
                ),
        );
        let res = salvo::test::TestClient::post("http://localhost/totp/list")
            .add_header("Host", DOMAIN, true)
            .json(&serde_json::json!({ "identifier": "bob" }))
            .send(&service)
            .await;
        assert_eq!(res.status_code, Some(StatusCode::FORBIDDEN));
    }
}
