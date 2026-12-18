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
    /// Filesystem root of the per-domain frontend page overrides (scaffold
    /// dumped by `janux dump-frontend`). NOT seeded: janux reads it from this
    /// config file at boot and serves overrides straight from disk — the
    /// directory is never stored in the database (see `crate::pages`).
    pub pages_dir: Option<String>,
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
    /// `pages_dir`, `redirect_url` and `cookie_scope` are NOT seeded: they
    /// are file-based configuration, read from janux.toml at boot into the
    /// `ServerState` maps and never stored — there is nothing here to
    /// conflict with, and `on_conflict` does not apply to them.
    pub async fn save(&self, tenant: &mut Tenant, on_conflict: OnConflict) -> Result<()> {
        if let Ok(existing) = tenant.domain(&self.id).await {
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
        })
        .exec(&mut self.database)
        .await
        .map_err(Into::into)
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
