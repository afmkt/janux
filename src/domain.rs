use crate::config::OnConflict;
use crate::db::Tenant;
use crate::idp::OAuth2Client;
use crate::key::Key;
use crate::passkey::Passkey;
use crate::policy::Policy;

use crate::tenant::TenantRecord;

use crate::totp::Totp;
use crate::utils::Page;
use anyhow::Result;
use serde::Deserialize;
use toasty::*;

#[derive(Debug, Clone, Deserialize)]
pub struct DomainDTO {
    pub id: String,
    pub cors: Vec<String>,
    pub acme_email: Option<String>,
    pub cert: Option<String>,
    pub key: Option<String>,
    /// Tenant-scoped redirect target for an UNAUTHENTICATED forward-auth
    /// probe (the `JanuxConfig::forward_auth_redirect` 303). An absolute
    /// origin, e.g. `https://auth.example.com`; janux appends `/login`.
    /// File-based: read from janux.toml at boot into the `ServerState`
    /// session map — never stored, `on_conflict` does not apply.
    #[serde(default)]
    pub redirect_url: Option<String>,
    /// The registrable domain to scope this domain's session cookie to
    /// (sub-domain SSO). When set the session cookie carries
    /// `Domain=<cookie_scope>`, sharing one login across the sibling
    /// domains janux serves under it. File-based: read from janux.toml at
    /// boot (validated fail-closed) — never stored.
    #[serde(default)]
    pub cookie_scope: Option<String>,
}
impl DomainDTO {
    /// Seed one `domains` row, honoring the tenant's `on_conflict` policy
    /// via [`OnConflict`](crate::config::OnConflict) — the same contract as
    /// every other seed item: the mutable row fields (`cors`, `acme_email`,
    /// `cert`, `key`) follow the flag (`warning` (default) leaves an existing
    /// value untouched and logs drift — secret values are never logged;
    /// `update` overwrites them from the config), and a missing domain is
    /// created in both modes.
    ///
    /// `redirect_url` and `cookie_scope` are NOT seeded: they are file-based
    /// configuration, read from janux.toml at boot into the `ServerState`
    /// maps and never stored — there is nothing here to conflict with, and
    /// `on_conflict` does not apply to them. (`pages_dir` used to sit on
    /// this DTO; it is TENANT-level now — `crate::pages`,
    /// docs/frontend-customization.md.)
    pub async fn save(&self, tenant: &mut Tenant, on_conflict: OnConflict) -> Result<()> {
        if let Ok(existing) = tenant.domain(&self.id).await {
            // `Domain.id` is a GLOBAL primary key: an existing row under a
            // DIFFERENT tenant is a seed collision, not this tenant's row to
            // drift over. Fail the seed loudly instead of letting
            // `on_conflict = "update"` rewrite another tenant's CORS/cert
            // config (the row's `tenant_id` — and thus the routing — would
            // stay with the squatter either way).
            if existing.tenant_id != tenant.name {
                anyhow::bail!(
                    "domain '{}' is already registered to tenant '{}' — domain ids \
                     are globally unique in the shared database; make the seed's \
                     domain lists disjoint (or remove the owning tenant's domain first)",
                    self.id,
                    existing.tenant_id
                );
            }
            let drift = self.seed_drift(&existing);
            if !drift.is_empty() {
                match on_conflict {
                    OnConflict::Warning => warn_domain_seed_drift(&existing, &drift),
                    OnConflict::Update => {
                        tenant
                            .domain_update(
                                &self.id,
                                self.cors.clone(),
                                self.acme_email.clone(),
                                self.cert.clone(),
                                self.key.clone(),
                            )
                            .await?;
                        tracing::info!(
                            domain = %self.id,
                            tenant = %tenant.name,
                            drifted = %drift.join("; "),
                            "domain seed: on_conflict = \"update\" — applied \
                             the config to the existing domain"
                        );
                    }
                }
            }
        } else {
            tenant
                .domain_create(
                    &self.id,
                    self.cors.clone(),
                    self.acme_email.clone(),
                    self.cert.clone(),
                    self.key.clone(),
                )
                .await?;
        }
        Ok(())
    }

    /// The fields in which a seed entry differs from the existing domain row —
    /// neutral phrasing so both conflict modes can log it. `cors` compares as
    /// a SET: order and duplicates are not drift. `acme_email`/`cert`/`key`
    /// are credentials — only the FACT of a difference is logged, never the
    /// value.
    fn seed_drift(&self, existing: &Domain) -> Vec<String> {
        let mut drift: Vec<String> = Vec::new();
        let mut stored: Vec<&str> = existing.cors.iter().map(String::as_str).collect();
        stored.sort_unstable();
        let mut seed: Vec<&str> = self.cors.iter().map(String::as_str).collect();
        seed.sort_unstable();
        if stored != seed {
            drift.push(format!("cors {:?} -> {:?} (config)", stored, seed));
        }
        if existing.acme_email != self.acme_email {
            drift.push("acme_email differs (config)".to_string());
        }
        if existing.cert != self.cert {
            drift.push("cert differs (config)".to_string());
        }
        if existing.key != self.key {
            drift.push("key differs (config)".to_string());
        }
        drift
    }
}

/// `on_conflict = "warning"` (the default): the existing domain wins — log
/// what the config wanted to change and the ways to apply it.
fn warn_domain_seed_drift(existing: &Domain, drift: &[String]) {
    if drift.is_empty() {
        return;
    }
    tracing::warn!(
        domain = %existing.id,
        tenant = %existing.tenant_id,
        drifted = %drift.join("; "),
        "domain seed entry matches an existing domain but the config has \
         drifted — on_conflict = \"warning\" (the default) does NOT apply \
         config edits; set on_conflict = \"update\", remove the domain via \
         the admin API (or the DB) and restart, or wipe the data volume, to \
         apply"
    );
}
#[derive(Debug, toasty::Model, Clone)]
pub struct Domain {
    #[key]
    pub id: String,

    #[index]
    pub tenant_id: String,

    // vec@([]) -> Forbid CORS
    // vec!(["tenant"]) -> Allow domains within the same tenant
    // vec!([...]) -> Explicit allow list
    #[default(Vec::<String>::new())]
    pub cors: Vec<String>,

    pub acme_email: Option<String>,
    pub cert: Option<String>,
    pub key: Option<String>,

    /// Domain-ownership verification (DNS TXT challenge, `crate::dns`).
    /// `true` = verified: the domain is routed to this tenant and may parent
    /// free subdomain additions ([`Tenant::may_add_without_challenge`]);
    /// `false` = pending: the row exists but is NEVER routed and serves
    /// nothing until `admin/domain/verify` matches the challenge published at
    /// `_janux-challenge.<domain>`. Defaults to `true` so seeded and legacy
    /// rows are grandfathered (`migrate_domain_verification` backfills
    /// `DEFAULT TRUE`) — the challenge gates NEW admin-API additions only.
    #[default(true)]
    pub verified: bool,

    /// The current challenge token while the domain is pending (`None` once
    /// verified, or before first issuance). Public material by design: it is
    /// published as a DNS TXT value, never a secret.
    pub verification_token: Option<String>,

    #[has_many]
    pub policies: Deferred<Vec<Policy>>,

    #[has_many]
    pub keys: Deferred<Vec<Key>>,

    #[has_many]
    pub totps: Deferred<Vec<Totp>>,

    #[has_many]
    pub oauth2_clients: Deferred<Vec<OAuth2Client>>,

    // Passkey.domain is a `#[belongs_to(key = domain_id)]`; without this
    // parent-side relation, `domain_delete` would orphan (or block on) the
    // child rows instead of cascading.
    #[has_many]
    pub passkeys: Deferred<Vec<Passkey>>,

    #[belongs_to(key = tenant_id, references = id)]
    pub tenant_record: Deferred<TenantRecord>,
}

impl Tenant {
    // domain CRUD

    pub async fn domain_create(
        &mut self,
        name: &str,
        cors: Vec<String>,
        acme_email: Option<String>,
        cert: Option<String>,
        key: Option<String>,
    ) -> Result<Domain> {
        toasty::create!(Domain {
            id: name,
            tenant_id: self.name.clone(),
            cors,
            acme_email,
            key,
            cert,
            // The trusted creation paths (seed config, `tenant/create`
            // bootstrap) produce VERIFIED domains: the operator's config file
            // is the ownership proof, and every pre-challenge row is
            // grandfathered. The admin-API pending flow goes through
            // `domain_create_pending` instead.
            verified: true,
            verification_token: None,
        })
        .exec(&mut self.database)
        .await
        .map_err(Into::into)
    }

    /// Create a PENDING domain (admin-API path): the row exists but is never
    /// routed — [`crate::db::Storage::complete_verification`] seats it once
    /// the DNS TXT challenge matches. Carries a fresh challenge token.
    pub async fn domain_create_pending(&mut self, name: &str, token: &str) -> Result<()> {
        toasty::create!(Domain {
            id: name,
            tenant_id: self.name.clone(),
            cors: Vec::<String>::new(),
            acme_email: None,
            cert: None,
            key: None,
            verified: false,
            verification_token: Some(token.to_string()),
        })
        .exec(&mut self.database)
        .await
        .map(|_| ())
        .map_err(Into::into)
    }

    /// Tenant-scoped fetch: the domain row only if it belongs to THIS tenant.
    /// `Domain.id` is a global primary key, but an admin surface must never
    /// act on a row it does not own — same discipline as [`crate::key::Key`]'s
    /// full-PK match.
    pub async fn domain_of_tenant(&mut self, name: &str) -> Result<Domain> {
        let rows = Domain::filter(
            Domain::fields()
                .id()
                .eq(name)
                .and(Domain::fields().tenant_id().eq(self.name.clone())),
        )
        .exec(&mut self.database)
        .await
        .map_err(Into::<anyhow::Error>::into)?;
        rows.into_iter()
            .next()
            .ok_or_else(|| anyhow::anyhow!("Domain '{name}' not found in tenant '{}'", self.name))
    }

    /// Rotate the challenge token of a pending domain. Scoped by
    /// `(id, tenant_id)` like every other mutation here.
    pub async fn rotate_challenge_token(&mut self, name: &str, token: &str) -> Result<()> {
        toasty::update!(Domain::filter(
            Domain::fields()
                .id()
                .eq(name)
                .and(Domain::fields().tenant_id().eq(self.name.clone()))
        ) { verification_token: Some(token.to_string()) })
        .exec(&mut self.database)
        .await
        .map(|_| ())
        .map_err(Into::into)
    }

    /// Flip a pending domain to verified and clear its (now spent) token.
    pub async fn mark_verified(&mut self, name: &str) -> Result<()> {
        toasty::update!(Domain::filter(
            Domain::fields()
                .id()
                .eq(name)
                .and(Domain::fields().tenant_id().eq(self.name.clone()))
        ) { verified: true, verification_token: Option::<String>::None })
        .exec(&mut self.database)
        .await
        .map(|_| ())
        .map_err(Into::into)
    }

    /// May `candidate` join this tenant WITHOUT a DNS challenge? True only
    /// when it is a label-aligned subdomain of one of the tenant's VERIFIED
    /// domains — [`crate::utils::domain_matches`] is the RFC 6265 matcher the
    /// cookie scope uses, so `example.com.evil.com` never parents off
    /// `example.com`. A PENDING domain never parents anything: only proven
    /// ownership does.
    pub async fn may_add_without_challenge(&mut self, candidate: &str) -> bool {
        self.all_domains()
            .await
            .iter()
            .any(|d| d.verified && crate::utils::domain_matches(candidate, &d.id))
    }
    pub async fn domain_update(
        &mut self,
        name: &str,
        cors: Vec<String>,
        acme_email: Option<String>,
        cert: Option<String>,
        key: Option<String>,
    ) -> Result<()> {
        toasty::update!(Domain::filter(Domain::fields().id().eq(name)) {
            cors,
            acme_email,
            key,
            cert,
        })
        .exec(&mut self.database)
        .await
        .map_err(Into::into)
    }
    pub async fn domain_cors(&mut self, name: &str, cors: Vec<String>) -> Result<()> {
        if cors.len() > 1 {
            for c in &cors {
                if c.as_str() == "tenant" {
                    return Err(anyhow::anyhow!(
                        "Invalid cors setting, 'tenant' can not be mixed with other domains"
                    ));
                }
            }
        }
        Domain::update_by_id(name)
            .cors(cors)
            .exec(&mut self.database)
            .await
            .map_err(Into::into)
    }
    pub async fn domain_delete(&mut self, name: &str) -> Result<()> {
        Domain::delete_by_id(&mut self.database, name)
            .await
            .map(|_| ())
            .map_err(Into::<anyhow::Error>::into)
    }
    pub async fn domain(&mut self, domain: &str) -> Result<Domain> {
        Domain::get_by_id(&mut self.database, domain)
            .await
            .map_err(Into::into)
    }
    pub async fn all_domains(&mut self) -> Vec<Domain> {
        // Shared-DB scoping: `Domain::all()` would return EVERY tenant's
        // domains from the one shared database.
        let ret = Domain::filter(Domain::fields().tenant_id().eq(self.name.clone()))
            .exec(&mut self.database)
            .await
            .unwrap_or_default();
        ret.into_iter().collect()
    }

    /// One DB-level page of domains, ordered by id so pages are stable and
    /// disjoint. The `limit + 1` probe row (see [`crate::utils::Page`]) is
    /// fetched and folded into `next_offset` internally.
    pub async fn domains_page(&mut self, limit: usize, offset: usize) -> Page<Domain> {
        let (fetch, offset) = crate::utils::page_bounds(limit, offset);
        let rows: Vec<Domain> = Domain::filter(Domain::fields().tenant_id().eq(self.name.clone()))
            .order_by(Domain::fields().id().asc())
            .limit(fetch)
            .offset(offset)
            .exec(&mut self.database)
            .await
            .unwrap_or_default()
            .into_iter()
            .collect();
        Page::from_rows(rows, limit, offset)
    }
}

#[cfg(all(test, janux_internal_tests))]
mod tests {
    async fn env() -> (crate::db::Storage, tempfile::TempDir) {
        let _ = crate::crypto::setup_encryption_key(&"0".repeat(64));
        let tmp = tempfile::tempdir().expect("tempdir");
        let storage = crate::db::Storage::init(tmp.path())
            .await
            .expect("storage init");
        (storage, tmp)
    }

    /// The subdomain rule: only label-aligned subdomains of the tenant's
    /// VERIFIED domains join without a challenge. Substring traps, foreign
    /// tenants' domains, and PENDING parents are all refused.
    #[tokio::test]
    async fn subdomain_rule_parents_off_verified_domains_only() {
        let (storage, _tmp) = env().await;
        storage.new_tenant("t1").await.expect("tenant");
        storage.new_tenant("t2").await.expect("tenant2");
        {
            let mut t = storage.tenant_by_id("t1").expect("t1");
            t.domain_create("example.com", vec![], None, None, None)
                .await
                .expect("verified parent");
            t.domain_create_pending("pendingroot.com", "tok")
                .await
                .expect("pending");
        }
        {
            let mut t2 = storage.tenant_by_id("t2").expect("t2");
            t2.domain_create("example.org", vec![], None, None, None)
                .await
                .expect("t2 parent");
        }

        // Guard scoping matters here: `t` and `t2` are DashMap `RefMut`s
        // (shard WRITE guards), and the tenants hasher is randomly seeded
        // per process — should "t1" and "t2" land on the SAME shard, holding
        // `t` across `tenant_by_id("t2")` deadlocks the test forever (it did,
        // ~1 run in N, until this block was scoped). Drop `t` before taking
        // any other tenant guard.
        {
            let mut t = storage.tenant_by_id("t1").expect("t1");
            // True subdomains of the verified parent join for free.
            assert!(t.may_add_without_challenge("app.example.com").await);
            assert!(t.may_add_without_challenge("a.b.example.com").await);
            // Substring / suffix traps (RFC 6265 label-aligned matching).
            assert!(!t.may_add_without_challenge("notexample.com").await);
            assert!(!t.may_add_without_challenge("example.com.evil.com").await);
            assert!(!t.may_add_without_challenge("example.org").await);
            // Unrelated names need the challenge.
            assert!(!t.may_add_without_challenge("evil.com").await);
            // A PENDING parent lends nothing: only proven ownership does.
            assert!(!t.may_add_without_challenge("sub.pendingroot.com").await);
        }

        // Another tenant's verified domain is not THIS tenant's parent
        // (all_domains is tenant-scoped).
        let mut t2 = storage.tenant_by_id("t2").expect("t2");
        assert!(!t2.may_add_without_challenge("x.example.com").await);
    }

    /// The pending state machine at row level: token lifecycle, scoped fetch,
    /// token consumption on verification.
    #[tokio::test]
    async fn pending_rows_carry_tokens_and_scoped_fetch_refuses_foreign() {
        let (storage, _tmp) = env().await;
        storage.new_tenant("pm").await.expect("tenant");
        storage.new_tenant("outsider").await.expect("tenant2");
        {
            let mut t = storage.tenant_by_id("pm").expect("t");
            t.domain_create_pending("hold.test", "tok-1")
                .await
                .expect("pending");
            let row = t.domain_of_tenant("hold.test").await.expect("row");
            assert!(!row.verified, "a fresh pending row is not verified");
            assert_eq!(row.verification_token.as_deref(), Some("tok-1"));

            t.rotate_challenge_token("hold.test", "tok-2")
                .await
                .expect("rotate");
            let row = t.domain_of_tenant("hold.test").await.expect("row");
            assert_eq!(row.verification_token.as_deref(), Some("tok-2"));

            t.mark_verified("hold.test").await.expect("verify");
            let row = t.domain_of_tenant("hold.test").await.expect("row");
            assert!(row.verified);
            assert!(
                row.verification_token.is_none(),
                "the token is spent at verification"
            );
        }
        // A foreign tenant cannot see the row at all.
        let mut o = storage.tenant_by_id("outsider").expect("t2");
        assert!(o.domain_of_tenant("hold.test").await.is_err());
    }

    /// A seed entry whose domain id is already registered to ANOTHER tenant
    /// hard-fails the boot instead of silently drifting over the foreign row
    /// (the global-PK collision the old drift check mishandled).
    #[tokio::test]
    async fn seed_refuses_cross_tenant_domain_collision() {
        let (mut storage, _tmp) = env().await;
        let a: crate::seed::TenantDTO = toml::from_str(
            r#"
name = "col-a"
domains = [{ id = "clash.test", cors = [] }]
"#,
        )
        .expect("dto a");
        a.save(&mut storage, crate::config::OnConflict::Warning, true)
            .await
            .expect("seed A");

        let b: crate::seed::TenantDTO = toml::from_str(
            r#"
name = "col-b"
domains = [{ id = "clash.test", cors = [] }]
"#,
        )
        .expect("dto b");
        let err = b
            .save(&mut storage, crate::config::OnConflict::Update, true)
            .await
            .expect_err("the collision must fail loudly");
        assert!(
            err.to_string().contains("already registered to tenant"),
            "unexpected error: {err}"
        );

        // The original row survives untouched: still tenant A's, verified.
        let mut a_t = storage.tenant_by_id("col-a").expect("col-a");
        let row = a_t.domain_of_tenant("clash.test").await.expect("row");
        assert!(row.verified);
    }
}
