use crate::config::OnConflict;
use crate::utils::{ApiProblem, ApiResponse, Page};

use crate::db::HttpMethod;
use crate::db::JwtData;
use crate::db::PolicyCache;
use crate::db::Tenant;
use crate::domain::Domain;
use crate::role::Role;
use crate::tenant::TenantRecord;
use anyhow::Result;
use dashmap::DashMap;
use dashmap::mapref::entry::Entry;
use salvo::prelude::*;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use toasty::*;

/// The identity-resolution enums.
///
/// They live in an inner module because `toasty::Embed` emits one `&self`
/// accessor per variant, named after the variant (`from_path`, `from_query`,
/// `from_header`). clippy's `wrong_self_convention` reads a `from_*` name as a
/// constructor and complains that it takes `self` — but the method is
/// generated inside the derive expansion, so an `#[allow]` on the enum itself
/// does not reach it; the allow has to sit on the enclosing module. The
/// variant names are also the on-disk discriminants of the `Policy` columns
/// they are embedded in, so they must not be renamed to dodge the lint.
#[allow(clippy::wrong_self_convention)]
mod resolver {
    use super::*;

    #[derive(Debug, Default, PartialEq, toasty::Embed, Serialize, Deserialize, ToSchema, Clone)]
    pub enum SourceResolver {
        #[default]
        Nothing,
        User,
        Domain,
        Role,
    }

    #[derive(Debug, Default, PartialEq, toasty::Embed, Serialize, Deserialize, ToSchema, Clone)]
    pub enum TargetResolver {
        #[default]
        Nothing,
        FromPath {
            pname: String,
        },
        FromQuery {
            qname: String,
        },
        FromHeader {
            hname: String,
        },
    }
}

pub use resolver::{SourceResolver, TargetResolver};

pub enum Source {
    User(String),
    Domain(String),
    Role(String),
}

/// A config/seed policy row. The minimal useful form is just `resource` +
/// `role`; every other field defaults, so a grant reads as
///
/// ```toml
/// [[policies]]
///   resource = "/app"
///   role = "user"
/// ```
///
/// Defaults: `resource = ""` (empty = match ANY path in this domain — see
/// [`Policy::can_access`]); `action = None` (all HTTP methods); `source`/`target
/// = Nothing` (no identity resolution — the grant is purely "this role may reach
/// this resource"); `mfa = false` (no TOTP step-up); `allowed = true` (a row is
/// a *grant* over the default-deny baseline — write `allowed = false` for an
/// explicit deny). `domain` and `role` stay required: they name the tenant and
/// the grantee, so they have no safe default.
#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, ToSchema)]
pub struct PolicyDTO {
    pub domain: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub resource: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub action: Option<HttpMethod>,
    pub role: String,
    #[serde(default, skip_serializing_if = "is_nothing_source")]
    pub source: SourceResolver,
    #[serde(default, skip_serializing_if = "is_nothing_target")]
    pub target: TargetResolver,
    #[serde(default, skip_serializing_if = "is_false")]
    pub mfa: bool,
    #[serde(default = "policy_default_allow", skip_serializing_if = "is_true")]
    pub allowed: bool,
}

/// `allowed` defaults to `true`: a policy row is an intent to *grant* access over
/// the default-deny baseline.
fn policy_default_allow() -> bool {
    true
}

/// `skip_serializing_if` predicates for [`PolicyDTO`]: a seeded snippet shows
/// only fields that deviate from the documented defaults, keeping generated
/// `policies = [...]` rows as compact as the example template `janux.example.toml`.
fn is_false(v: &bool) -> bool {
    !*v
}
fn is_true(v: &bool) -> bool {
    *v
}
fn is_nothing_source(v: &SourceResolver) -> bool {
    *v == SourceResolver::Nothing
}
fn is_nothing_target(v: &TargetResolver) -> bool {
    *v == TargetResolver::Nothing
}
impl PolicyDTO {
    /// Seed one `[[policies]]` row, honoring the entry's
    /// [`OnConflict`](crate::config::OnConflict) policy via [`Tenant::policy_seed`]:
    /// `warning` (default) leaves an existing row matching the UNIQUE key
    /// `(tenant_id, resource, domain_id, role_id, action)` untouched (with a
    /// boot warning when the config's non-key fields drifted); `update`
    /// overwrites those fields from the config. Only a brand-new row is
    /// created. NOT the blind re-INSERT this used to do through
    /// `policy_create`: a NULL `action` slipped past the UNIQUE index (SQLite
    /// treats NULLs as distinct) and DUPLICATED the row on every boot, while a
    /// non-NULL `action` failed the boot on the constraint violation.
    pub async fn save(&self, tenant: &mut Tenant, on_conflict: OnConflict) -> Result<()> {
        tenant
            .policy_seed(
                &self.domain,
                self.action.clone(),
                &self.resource,
                &self.role,
                &self.source,
                &self.target,
                self.mfa,
                self.allowed,
                on_conflict,
            )
            .await
    }
}

/// The fields in which a seed entry differs from the existing policy row it
/// matched — neutral phrasing so both conflict modes can log it. The UNIQUE
/// key fields cannot drift here — a changed `resource`/`role`/`action` is a
/// different row, so the seed creates it and the OLD row survives; remove it
/// via the admin API if that is not what you want.
fn policy_seed_drift(
    existing: &Policy,
    seed_source: &SourceResolver,
    seed_target: &TargetResolver,
    seed_mfa: bool,
    seed_allowed: bool,
) -> Vec<String> {
    let mut drift: Vec<String> = Vec::new();
    if existing.source != *seed_source {
        drift.push(format!(
            "source {:?} -> {:?} (config)",
            existing.source, seed_source
        ));
    }
    if existing.target != *seed_target {
        drift.push(format!(
            "target {:?} -> {:?} (config)",
            existing.target, seed_target
        ));
    }
    if existing.mfa != seed_mfa {
        drift.push(format!("mfa {} -> {} (config)", existing.mfa, seed_mfa));
    }
    if existing.allowed != seed_allowed {
        drift.push(format!(
            "allowed {} -> {} (config)",
            existing.allowed, seed_allowed
        ));
    }
    drift
}

/// `on_conflict = "warning"` (the default): the existing row wins — log what
/// the config wanted to change and the ways to apply it.
fn warn_policy_seed_drift(existing: &Policy, drift: &[String]) {
    if drift.is_empty() {
        return;
    }
    tracing::warn!(
        domain = %existing.domain_id,
        resource = %existing.resource,
        role = %existing.role_id,
        drifted = %drift.join("; "),
        "policy seed entry matches an existing row but the config has \
         drifted — on_conflict = \"warning\" (the default) does NOT apply \
         config edits; set on_conflict = \"update\", remove the row via \
         the admin API (or the DB) and restart, or wipe the data volume, \
         to apply"
    );
}
/// A policy rule that binds a role, domain, HTTP action, and resource path to
/// an allow/deny verdict, optionally gated on source/target identity matching
/// and MFA.
///
/// # Typical policy shapes
///
/// | Source | Target | Use case |
/// |--------|--------|----------|
/// | `Nothing` | `Nothing` | Broad, identity-independent rules (e.g. "any user can list `/posts`") |
/// | `Nothing` | `Nothing` | `resource = ""` — a **full-domain grant**: the role may reach ANY path in this domain |
/// | `User` | `FromPath { pname }` | Self-scoped access (e.g. "a user can read `/users/{username}` only for themselves") |
/// | `User` | `FromQuery { qname }` | Self-scoped via query param (e.g. `?owner=alice`) |
/// | `User` | `FromHeader { hname }` | Self-scoped via custom header (e.g. `X-User-Id`) |
/// | `Domain` | `FromHeader` | Domain-scoped access where the target is a header like `X-Tenant-Id` |
///
/// # Empty resource = match any path
///
/// A `resource` of `""` (or only whitespace) is stored as an empty segment list
/// and matches **ANY path** in the policy's domain. This is the escape hatch
/// behind the simplified [`PolicyDTO`] defaults: the common grant collapses to
/// three fields, and the advanced shape stays available opt-in:
///
/// ```toml
/// # minimal grant — domain, resource, role. Allowed=true, Nothing/Nothing resolver,
/// # no MFA, action=all (everything defaults).
/// [[policies]]
///   domain = "api.example.com"
///   resource = "/app"      # or omit for any path in the domain
///   role = "user"
///
/// # advanced — self-scope + MFA step-up, only when you opt in
/// [[policies]]
///   domain = "api.example.com"
///   resource = "/app"
///   role = "operator"
///   source = User
///   target = "FromHeader"   # e.g. X-Tenant-Id
///   mfa = true
/// ```
///
///
/// # Unique constraint
///
/// The unique key `(resource, domain_id, role_id, action)` ensures there is at
/// most one policy per role/domain/resource/method combination, so evaluation
/// results are deterministic and order-independent (denies always win).
///
/// See [`Policy::can_access`] for concrete evaluation examples.
#[derive(Debug, toasty::Model, Clone)]
#[unique(tenant_id, resource, domain_id, role_id, action)]
pub struct Policy {
    #[key]
    #[auto]
    pub id: uuid::Uuid,

    #[index]
    pub tenant_id: String,
    /// Tenant-scoped domain this policy applies to. Must equal the request's
    /// `Host` header (and the JWT issuer domain) for the policy to match.
    #[index]
    pub domain_id: String,
    /// HTTP method the policy governs. `None` means the rule applies to all
    /// methods for the given resource.
    pub action: Option<HttpMethod>,
    /// Resource path template as a slash-joined string, e.g. `/users/{id}`.
    /// An empty string matches ANY path in the domain. Split into segments at
    /// match time and compared against the request path (or a captured
    /// parameter) by [`Policy::can_access`].
    pub resource: String,
    /// Role this policy grants/denies access to.
    #[index]
    pub role_id: String,
    /// Where the *source* identity is read from (JWT user, domain, roles, or
    /// nothing).
    pub source: SourceResolver,
    /// Where the *target* resource identity is read from (path param, query,
    /// header, or nothing).
    pub target: TargetResolver,
    /// When `true`, the caller must have authenticated with MFA for this
    /// policy to permit access. See [`Policy::can_access`].
    pub mfa: bool,
    /// The verdict: `true` to allow, `false` to deny. A matching deny always
    /// overrides any allow across all of the caller's roles.
    pub allowed: bool,

    #[auto]
    pub created_at: jiff::Timestamp,
    #[auto]
    pub updated_at: jiff::Timestamp,

    #[belongs_to(key = domain_id, references = id)]
    pub domain: Deferred<Domain>,

    #[belongs_to(key = role_id, references = id)]
    pub role: Deferred<Role>,

    #[belongs_to(key = tenant_id, references = id)]
    pub tenant_record: Deferred<TenantRecord>,
}

/// Outcome of evaluating a single applicable policy via [`Policy::can_access`].
///
/// `can_access` is the allow/deny verdict for *this* policy. `expect_mfa` is
/// `true` when the policy requires MFA but the caller has not yet satisfied
/// that requirement — the caller is asked to re-authenticate with MFA rather
/// than being outright denied.
pub struct CanAccess {
    pub can_access: bool,
    pub expect_mfa: bool,
}

/// Template match of a stored resource against a request path: an *empty* resource
/// matches ANY path; otherwise equal segment counts, and every resource segment
/// either equals the path segment or is a `{param}` placeholder covering any value
/// — the same matching `TargetResolver::FromPath` applies for capture.
fn resource_matches_path(resource: &str, path: &[&str]) -> bool {
    // Empty resource = "match any path in this domain".
    if resource.is_empty() {
        return true;
    }
    let segs: Vec<&str> = resource.split('/').collect();
    segs.len() == path.len()
        && segs
            .iter()
            .zip(path.iter())
            .all(|(r, p)| (r.starts_with('{') && r.ends_with('}')) || r == p)
}

impl Policy {
    pub fn can_access(
        &self,
        act: &HttpMethod,
        domain: &str,
        jwt: &JwtData,
        path: &Vec<&str>,
        query: &HashMap<String, String>,
        header: &HashMap<String, String>,
    ) -> Option<CanAccess> {
        let matched: bool = if domain == jwt.domain
            && domain == self.domain_id
            && (Some(act.clone()) == self.action || self.action.is_none())
        {
            if self.source == SourceResolver::Nothing && self.target == TargetResolver::Nothing {
                // Empty resource = match ANY path; otherwise match the path
                // segments exactly. (resource_matches_path also short-circuits to
                // `true` on an empty resource, covering the resolver branches below.)
                if self.resource.is_empty() {
                    true
                } else {
                    path.join("/") == self.resource
                }
            } else if !resource_matches_path(&self.resource, path) {
                // The resource constrains the path in EVERY branch. FromQuery/
                // FromHeader targets must NOT skip the path check, or an innocent
                // resource would apply to every path in the domain (a wildcard grant).
                false
            } else {
                let s = self.resolve_source(jwt);
                let t = self.resolve_target(path, query, header);
                match s {
                    None => t.is_none(),
                    Some(Source::User(name)) => t.is_some_and(|target_name| target_name == name),
                    Some(Source::Domain(name)) => {
                        t.is_some_and(|target_domain| target_domain == name)
                    }
                    Some(Source::Role(name)) => t.is_some_and(|target_role| target_role == name),
                }
            }
        } else {
            false
        };
        if !matched {
            None
        } else {
            if !self.mfa {
                Some(CanAccess {
                    can_access: self.allowed,
                    expect_mfa: self.mfa,
                })
            } else {
                let mfa = jwt.mfa.contains("totp") && jwt.mfa.len() > 1;
                Some(CanAccess {
                    can_access: mfa && self.allowed,
                    expect_mfa: !mfa,
                })
            }
        }
    }

    pub fn resolve_source(&self, jwt: &JwtData) -> Option<Source> {
        match self.source {
            SourceResolver::Nothing => None,
            SourceResolver::Domain => Some(Source::Domain(jwt.domain.clone())),
            SourceResolver::User => Some(Source::User(jwt.user.clone())),
            SourceResolver::Role => Some(Source::Role(self.role_id.clone())),
        }
    }

    pub fn resolve_target(
        &self,
        path: &Vec<&str>,
        query: &HashMap<String, String>,
        header: &HashMap<String, String>,
    ) -> Option<String> {
        match &self.target {
            TargetResolver::Nothing => None,
            TargetResolver::FromPath { pname } => {
                let res_segs: Vec<&str> = self.resource.split('/').collect();
                let mut mapping = HashMap::new();
                if res_segs.len() == path.len() {
                    for (pat_seg, act_seg) in res_segs.iter().zip(path.iter()) {
                        if pat_seg.starts_with('{') && pat_seg.ends_with('}') {
                            // This segment is a named param — capture it
                            let name = &pat_seg[1..pat_seg.len() - 1];
                            mapping.insert(name.to_string(), (*act_seg).to_string());
                        } else if pat_seg != act_seg {
                            return None; // No match                                                                                                                                                
                        }
                    }
                    return mapping.get(pname).cloned();
                }
                None
            }
            TargetResolver::FromQuery { qname } => query.get(qname).cloned(),
            TargetResolver::FromHeader { hname } => header.get(&hname.to_lowercase()).cloned(),
        }
    }
}

impl Tenant {
    /// Load *all* policies from the database into a fresh [`PolicyCache`].
    ///
    /// The cache is organized as `domain → role → Vec<Policy>` so that
    /// [`validate_token`](crate::utils::validate_token) can look up
    /// candidate policies with at most two hash-map probes and no DB query.
    /// Called once when a tenant is first loaded.
    pub async fn all_policy_entries(&mut self) -> Result<PolicyCache> {
        // Shared-DB scoping: an unscoped `Policy::all()` would load every
        // tenant's policies into THIS tenant's cache.
        let policies = Policy::filter(Policy::fields().tenant_id().eq(self.name.clone()))
            .exec(&mut self.database)
            .await
            .map_err(Into::<anyhow::Error>::into)?;

        let ret = DashMap::new();
        for p in policies {
            ret.entry(p.domain_id.clone())
                .or_insert_with(DashMap::<std::string::String, Vec<Policy>>::new)
                .entry(p.role_id.clone())
                .or_default()
                .push(p.clone());
        }
        Ok(ret)
    }
    /// One DB-level page of policies, ordered by id so pages are stable and
    /// disjoint. The `limit + 1` probe row (see [`crate::utils::Page`]) is
    /// fetched and folded into `next_offset` internally.
    pub async fn policies_page(&mut self, limit: usize, offset: usize) -> Result<Page<Policy>> {
        let (fetch, offset) = crate::utils::page_bounds(limit, offset);
        let rows = Policy::filter(Policy::fields().tenant_id().eq(self.name.clone()))
            .order_by(Policy::fields().id().asc())
            .limit(fetch)
            .offset(offset)
            .exec(&mut self.database)
            .await
            .map_err(Into::<anyhow::Error>::into)?;
        Ok(Page::from_rows(rows, limit, offset))
    }

    /// Create a new policy record and insert it into the in-memory
    /// [`PolicyCache`], mirroring the DB row.
    ///
    /// `resource` is a slash-separated path template (e.g. `"users/{id}"`).
    ///
    /// gate (rule R5): API callers may only attach policies to roles
    /// strictly below their own effective level — a role can never expand
    /// its own permission set (or a peer's / superior's).
    #[allow(clippy::too_many_arguments)]
    pub async fn policy_create(
        &mut self,
        caller: &crate::role::Caller,
        domain: &str,
        action: Option<HttpMethod>,
        resource: &str,
        role_name: &str,
        source: &SourceResolver,
        target: &TargetResolver,
        mfa: bool,
        allowed: bool,
    ) -> Result<Policy> {
        // An empty/blank resource matches ANY path in the domain, stored as an
        // empty string so `can_access` / `resource_matches_path` treat it as a
        // full-domain grant.
        let resource_str = if resource.trim().is_empty() {
            String::new()
        } else {
            resource.to_string()
        };
        let role = self.role(role_name).await?;
        self.require_below(caller, &role).await?;
        let ret = toasty::create!(Policy {
            domain_id: domain.to_string(),
            tenant_id: self.name.clone(),
            action,
            mfa,
            resource: resource_str,
            role_id: role.id,
            source,
            target,
            allowed,
        })
        .exec(&mut self.database)
        .await
        .map_err(Into::<anyhow::Error>::into)?;

        self.policies
            .entry(domain.to_string())
            .or_default()
            .entry(ret.role_id.clone())
            .or_default()
            .push(ret.clone());

        Ok(ret)
    }

    /// Boot-time seeding for one `[[policies]]` row, honoring the entry's
    /// [`OnConflict`](crate::config::OnConflict) policy — mirrors
    /// [`SocialProvider::provider_seed`](crate::social::SocialProvider::provider_seed):
    /// the dedup key is the UNIQUE
    /// `(tenant_id, resource, domain_id, role_id, action)` constraint.
    /// `Warning` (default): a matching row is left untouched — when the
    /// config's non-key fields have drifted, [`warn_policy_seed_drift`] logs
    /// the difference and the config edit is still NOT applied. `Update`: the
    /// config is authoritative — the non-key fields (`source`/`target`/`mfa`/
    /// `allowed`) are overwritten from the config. Either mode is a silent
    /// no-op when nothing differs. Only a brand-new row is created, delegating
    /// to [`policy_create`] (in-memory cache push included). The lookup filters
    /// the four non-NULL key columns and matches `action` in Rust: a NULL
    /// `action` never collides in SQLite's UNIQUE index, so a DB-level
    /// equality match on the full key would miss it — the very hole the old
    /// blind re-INSERT fell through.
    #[allow(clippy::too_many_arguments)]
    pub async fn policy_seed(
        &mut self,
        domain: &str,
        action: Option<HttpMethod>,
        resource: &str,
        role_name: &str,
        source: &SourceResolver,
        target: &TargetResolver,
        mfa: bool,
        allowed: bool,
        on_conflict: OnConflict,
    ) -> Result<()> {
        // policy_create's storage rule: a blank resource matches ANY path and
        // is stored as the empty string — the lookup must use the same value.
        let resource_str = if resource.trim().is_empty() {
            String::new()
        } else {
            resource.to_string()
        };
        let role = self.role(role_name).await?;
        let candidates = Policy::filter(
            Policy::fields()
                .tenant_id()
                .eq(self.name.clone())
                .and(Policy::fields().domain_id().eq(domain))
                .and(Policy::fields().resource().eq(resource_str))
                .and(Policy::fields().role_id().eq(&role.id)),
        )
        .exec(&mut self.database)
        .await
        .unwrap_or_default();
        if let Some(existing) = candidates.into_iter().find(|p| p.action == action) {
            let drift = policy_seed_drift(&existing, source, target, mfa, allowed);
            if drift.is_empty() {
                return Ok(());
            }
            match on_conflict {
                OnConflict::Warning => {
                    warn_policy_seed_drift(&existing, &drift);
                    return Ok(());
                }
                OnConflict::Update => {
                    let (source, target) = (source.clone(), target.clone());
                    Policy::update_by_id(existing.id)
                        .source(source)
                        .target(target)
                        .mfa(mfa)
                        .allowed(allowed)
                        .exec(&mut self.database)
                        .await?;
                    tracing::info!(
                        domain = %existing.domain_id,
                        resource = %existing.resource,
                        role = %existing.role_id,
                        drifted = %drift.join("; "),
                        "policy seed: on_conflict = \"update\" — applied the \
                         config to the existing row"
                    );
                    return Ok(());
                }
            }
        }
        self.policy_create(
            &crate::role::Caller::Bootstrap,
            domain,
            action,
            resource,
            role_name,
            source,
            target,
            mfa,
            allowed,
        )
        .await?;
        Ok(())
    }

    /// Delete the policy matching `(domain, resource, action, role)` from the
    /// database and remove it from the in-memory [`PolicyCache`], keeping the
    /// cache consistent with the DB.
    ///
    /// gate (rule R6): symmetric to [`Tenant::policy_create`] — detaching
    /// policies is bounded by the same level test, so a role cannot
    /// strip the constraints of a peer's or superior's permission set either.
    pub async fn policy_delete(
        &mut self,
        caller: &crate::role::Caller,
        domain: &str,
        resource: &str,
        action: Option<HttpMethod>,
        role_name: &str,
    ) -> Result<()> {
        let resource_str = if resource.trim().is_empty() {
            String::new()
        } else {
            resource.to_string()
        };
        let role = self.role(role_name).await?;
        self.require_below(caller, &role).await?;

        // toasty cannot filter on the list-typed `resource` column, so
        // select the (domain, role) candidates and match in Rust, deleting
        // by primary key.
        // M-16: scope the candidate query by tenant_id too — a row with a
        // FOREIGN tenant_id but the caller's domain (seed misassignment,
        // migration artifact, future bug) must not be deletable by this
        // domain's owner. `role_delete` and `policy_seed` already scope.
        let candidates = Policy::filter(
            Policy::fields()
                .tenant_id()
                .eq(&self.name)
                .and(Policy::fields().domain_id().eq(domain))
                .and(Policy::fields().role_id().eq(&role.id)),
        )
        .exec(&mut self.database)
        .await
        .map_err(Into::<anyhow::Error>::into)?;
        for p in candidates {
            if p.resource == resource_str && p.action == action {
                Policy::delete_by_id(&mut self.database, p.id)
                    .await
                    .map_err(Into::<anyhow::Error>::into)?;
            }
        }

        if let Entry::Occupied(mut domain_entry) = self.policies.entry(domain.to_string()) {
            let role_map = domain_entry.get_mut();
            if let Entry::Occupied(mut ps) = role_map.entry(role.id) {
                // Evict exactly the deleted policy. (The former retain matched
                // `action` only and silently evicted unrelated policies of
                // the same role/action with different resources.)
                ps.get_mut()
                    .retain(|p| !(p.action == action && p.resource == resource_str));

                // Optional: Clean up empty maps to save memory
                if ps.get().is_empty() {
                    ps.remove();
                }
            }
        }
        Ok(())
    }
}

/// Wire-format representation of a [`Policy`] for HTTP responses and request
/// bodies. `resource` is a slash-joined path template (e.g. `"users/{id}"`);
/// the model stores it as the same string.
#[derive(Debug, Serialize, Deserialize, ToSchema, Clone)]
struct PolicyEntry {
    #[serde(default)]
    pub id: Option<uuid::Uuid>,
    #[serde(default)]
    pub resource: String,
    pub domain: String,
    pub role: String,
    #[serde(default)]
    pub action: Option<HttpMethod>,
    #[serde(default)]
    pub source: SourceResolver,
    #[serde(default)]
    pub target: TargetResolver,
    #[serde(default)]
    pub mfa: bool,
    #[serde(default = "policy_default_allow")]
    pub allowed: bool,
}

/// List all policies belonging to the tenant identified by the request `Host`.
///
/// Policies are read directly from the DB (not the cache) so the caller sees
/// the latest configuration; `resource` is the same string the model stores.
#[endpoint(
    summary = "List all policies in a tenant",
    parameters(
        ("limit" = Option<usize>, Query, description = "Max items per page (server-enforced default and cap)"),
        ("offset" = Option<usize>, Query, description = "Number of items to skip"),
    ),
    responses(
        (status_code = 200, description = "Success", body = ApiResponse<Page<PolicyEntry>>),
        (status_code = 400, description = "Bad request", body = ApiProblem),
    )
)]
pub async fn all_policies(req: &mut Request, depot: &mut Depot, res: &mut Response) {
    let state = depot
        .get_typed_mut::<crate::server::ServerState>()
        .expect("ServerState not found");
    let domain = crate::utils::get_domain(req, state).unwrap_or("");
    let (limit, offset) = crate::utils::page_params(req);
    if let Some(mut tenant) = state.storage.tenant_by_domain(domain)
        && let Ok(page) = tenant.policies_page(limit, offset).await
    {
        let page = page.map(|p| PolicyEntry {
            id: Some(p.id),
            resource: p.resource,
            domain: p.domain_id,
            role: p.role_id,
            action: p.action,
            source: p.source,
            target: p.target,
            mfa: p.mfa,
            allowed: p.allowed,
        });
        res.status_code(StatusCode::OK);
        res.render(Json(ApiResponse::ok(page)));
        return;
    }

    let err = ApiProblem::validation_error("Failed to parse request body");
    res.status_code(StatusCode::BAD_REQUEST);
    res.render(Json(err))
}

/// Add a new policy to the tenant identified by the request `Host`.
///
/// The policy's domain is always the domain resolved from the request
/// `Host` — any `domain` supplied in the body is ignored, so a
/// policy-admin of one domain cannot write policies naming another domain
/// served by the same tenant.
///
/// The created policy is inserted into both the database and the tenant's
/// in-memory [`PolicyCache`] so it takes effect immediately for subsequent
/// JWT verification.
#[endpoint(
    summary = "Add policy to tenant",
    request_body = PolicyEntry,
    responses(
        (status_code = 200, description = "Policy created successfully", body = ApiResponse<()>),
        (status_code = 400, description = "Bad request", body = ApiProblem),
        (status_code = 403, description = "Level gate refused", body = ApiProblem)
    )
)]
pub async fn add_policy(req: &mut Request, depot: &mut Depot, res: &mut Response) {
    if let Some(body) = crate::utils::extract::<PolicyEntry>(req, None).await {
        crate::audit::record_target_detail(
            res,
            "policy",
            &body.resource,
            &format!(
                "role={},allowed={},mfa={},domain={}",
                body.role, body.allowed, body.mfa, body.domain
            ),
        );
        let caller = match crate::utils::caller_from_depot(depot) {
            Some(c) => c,
            None => {
                res.status_code(StatusCode::UNAUTHORIZED);
                res.render(Json(ApiProblem::unauthorized()));
                return;
            }
        };
        let state = depot.get_typed_mut::<crate::server::ServerState>().unwrap();
        let domain = crate::utils::get_domain(req, state).unwrap_or("");
        if let Some(mut tenant) = state.storage.tenant_by_domain(domain) {
            match tenant
                .policy_create(
                    &caller,
                    domain,
                    body.action,
                    &body.resource,
                    &body.role,
                    &body.source,
                    &body.target,
                    body.mfa,
                    body.allowed,
                )
                .await
            {
                Ok(_) => {
                    res.status_code(StatusCode::OK);
                    res.render(Json(ApiResponse::ok(())));
                }
                Err(e) => crate::utils::render_admin_error(res, e),
            }
            return;
        }
    };
    let err = ApiProblem::validation_error("Failed to parse request body");
    res.status_code(StatusCode::BAD_REQUEST);
    res.render(Json(err))
}

/// Request body for [`delete_policy`] — identifies a policy by its
/// resource template, HTTP method, and role. The domain is always the one
/// resolved from the request `Host`; a `domain` field present in
/// the body is ignored.
#[derive(Deserialize, ToSchema)]
pub struct DeletePolicy {
    pub resource: String,
    pub action: Option<HttpMethod>,
    pub role: String,
}

/// Remove the policy matching the request body from the tenant identified by
/// the request `Host`.
///
/// The policy is matched within the domain resolved from the request
/// `Host`, never a client-supplied domain string.
///
/// Deletes from the DB and evicts from the in-memory cache, keeping both
/// in sync.
#[endpoint(
    summary = "Remove a policy from tenant",
    request_body = DeletePolicy,
    responses(
        (status_code = 200, description = "Success", body = ApiResponse<()>),
        (status_code = 400, description = "Bad request", body = ApiProblem),
        (status_code = 403, description = "Level gate refused", body = ApiProblem)
    )
)]
pub async fn delete_policy(req: &mut Request, depot: &mut Depot, res: &mut Response) {
    if let Some(body) = crate::utils::extract::<DeletePolicy>(req, None).await {
        crate::audit::record_target_detail(
            res,
            "policy",
            &body.resource,
            &format!("role={}", body.role),
        );
        let caller = match crate::utils::caller_from_depot(depot) {
            Some(c) => c,
            None => {
                res.status_code(StatusCode::UNAUTHORIZED);
                res.render(Json(ApiProblem::unauthorized()));
                return;
            }
        };
        let state = depot.get_typed_mut::<crate::server::ServerState>().unwrap();
        let domain = crate::utils::get_domain(req, state).unwrap_or("");
        if let Some(mut tenant) = state.storage.tenant_by_domain(domain) {
            match tenant
                .policy_delete(&caller, domain, &body.resource, body.action, &body.role)
                .await
            {
                Ok(_) => {
                    res.status_code(StatusCode::OK);
                    res.render(Json(ApiResponse::ok(())));
                }
                Err(e) => crate::utils::render_admin_error(res, e),
            }
            return;
        }
    }
    let err = ApiProblem::validation_error("Failed to parse request body");
    res.status_code(StatusCode::BAD_REQUEST);
    res.render(Json(err))
}

/// Render a seed-ready `policies = [...]` TOML snippet from the same request
/// shape [`add_policy`] accepts — no DB write, no cache touch. The admin form
/// shows the exact `[seed]` row that would recreate the typed policy, built
/// from [`PolicyDTO`] itself so the snippet can never drift from the seeder's
/// schema.
///
/// The `domain` is the request's tenant domain (same `Host` resolution as
/// [`add_policy`]); an unresolvable `Host` falls back to the body's `domain`,
/// then to a `<domain>` placeholder for the operator to replace.
///
/// No target detail is recorded: the route is hit live while typing, and the
/// router's `audit` hoop already logs method/path/status/actor without ever
/// touching request or response bodies.
#[endpoint(
    summary = "Render a janux.toml policies snippet for a policy form (no DB write)",
    request_body = PolicyEntry,
    responses(
        (status_code = 200, description = "Success — `policies = [...]` TOML snippet", body = ApiResponse<String>),
        (status_code = 400, description = "Bad request", body = ApiProblem),
    )
)]
pub async fn snippet(req: &mut Request, depot: &mut Depot, res: &mut Response) {
    let Some(body) = crate::utils::extract::<PolicyEntry>(req, None).await else {
        let err = ApiProblem::validation_error("Failed to parse request body");
        res.status_code(StatusCode::BAD_REQUEST);
        res.render(Json(err));
        return;
    };
    let state = depot.get_typed_mut::<crate::server::ServerState>().unwrap();
    let host_domain = crate::utils::get_domain(req, state).unwrap_or("");
    let domain = if !host_domain.is_empty() {
        host_domain.to_string()
    } else if !body.domain.is_empty() {
        body.domain.clone()
    } else {
        "<domain>".to_string()
    };
    let dto = PolicyDTO {
        domain,
        resource: body.resource,
        action: body.action,
        role: body.role,
        source: body.source,
        target: body.target,
        mfa: body.mfa,
        allowed: body.allowed,
    };
    match crate::utils::toml_snippet("policies", &[dto]) {
        Ok(text) => {
            res.status_code(StatusCode::OK);
            res.render(Json(ApiResponse::ok(text)));
        }
        Err(e) => {
            res.status_code(StatusCode::INTERNAL_SERVER_ERROR);
            res.render(Json(ApiProblem::server_error(&e.to_string())));
        }
    }
}

#[cfg(all(test, janux_internal_tests))]
mod snippet_tests {
    use super::*;

    /// The snippet's wrapper key must stay `policies` — that is the `[seed]`
    /// section the seeder reads.
    #[derive(Deserialize)]
    struct PoliciesDoc {
        policies: Vec<PolicyDTO>,
    }

    fn minimal() -> PolicyDTO {
        PolicyDTO {
            domain: "tenant.test".to_string(),
            resource: String::new(),
            action: None,
            role: "user".to_string(),
            source: SourceResolver::Nothing,
            target: TargetResolver::Nothing,
            mfa: false,
            allowed: true,
        }
    }

    #[test]
    fn minimal_policy_omits_defaulted_fields() {
        let dto = minimal();
        let text = crate::utils::toml_snippet("policies", std::slice::from_ref(&dto)).unwrap();
        assert!(text.starts_with("policies = [\n"), "got:\n{text}");
        assert!(text.ends_with(']'), "got:\n{text}");
        // Defaulted fields stay out — compact house style, as in the example file.
        for absent in ["resource", "action", "source", "target", "mfa", "allowed"] {
            assert!(!text.contains(absent), "unexpected {absent} in:\n{text}");
        }
        assert!(text.contains(r#"domain = "tenant.test""#));
        assert!(text.contains(r#"role = "user""#));
        // …and it still parses back to the very same DTO.
        let doc: PoliciesDoc = toml::from_str(&text).unwrap();
        assert_eq!(doc.policies, vec![dto]);
    }

    #[test]
    fn rich_policy_round_trips() {
        let dto = PolicyDTO {
            domain: "tenant.test".to_string(),
            resource: "users/{username}".to_string(),
            action: Some(HttpMethod::GET),
            role: "user".to_string(),
            source: SourceResolver::User,
            target: TargetResolver::FromPath {
                pname: "username".to_string(),
            },
            mfa: true,
            allowed: false,
        };
        let text = crate::utils::toml_snippet("policies", std::slice::from_ref(&dto)).unwrap();
        assert!(text.contains(r#"action = "GET""#), "got:\n{text}");
        assert!(text.contains("mfa = true"), "got:\n{text}");
        assert!(text.contains("allowed = false"), "got:\n{text}");
        assert!(text.contains(r#"source = "User""#), "got:\n{text}");
        assert!(
            text.contains(r#"target = { FromPath = { pname = "username" } }"#),
            "got:\n{text}"
        );
        let doc: PoliciesDoc = toml::from_str(&text).unwrap();
        assert_eq!(doc.policies, vec![dto]);
    }

    #[test]
    fn deny_policy_keeps_explicit_denial() {
        let dto = PolicyDTO {
            allowed: false,
            ..minimal()
        };
        let text = crate::utils::toml_snippet("policies", std::slice::from_ref(&dto)).unwrap();
        assert!(text.contains("allowed = false"), "got:\n{text}");
        let doc: PoliciesDoc = toml::from_str(&text).unwrap();
        assert_eq!(doc.policies, vec![dto]);
    }
}
