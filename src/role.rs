use crate::db::JwtData;
use crate::db::Tenant;
use crate::policy::Policy;
use crate::tenant::TenantRecord;
use crate::user::User;
use crate::utils::{ApiProblem, ApiResponse, Page};
use salvo::prelude::*;
use serde::{Deserialize, Serialize};
use toasty::*;

/// The built-in role catalog.
///
/// Levels are the privilege ladder of the system: higher = more privileged.
/// They are fixed in code rather than config because the role-administration
/// gate (rules R1–R6) compares against them — they are the constitution, not
/// a tunable. Membership in the topmost role (`root`) can therefore never
/// be altered through the API.
///
/// `scim` (60) is the machine-provisioning principal (SCIM 2.0): strictly
/// above `user` so the gate lets it deactivate/rename/delete regular
/// synced accounts, strictly below `admin` so a provisioning token can never
/// administer administrators or the admin surface itself.
///
/// `dcr` (60) is the Dynamic-Client-Registration principal (RFC 7591): the
/// same machine tier as `scim`, scoped to a single act — minting OAuth2
/// client rows via `POST /register`. It gates no other surface, and managing
/// a registered client afterwards stays with its `registration_access_token`
/// (RFC 7592), not this role.
pub const BUILTIN_ROLES: &[(&str, i64)] = &[
    ("root", 100),
    ("admin", 80),
    ("scim", 60),
    ("dcr", 60),
    ("user", 40),
    ("guest", 20),
];

/// The builtin catalog restricted to runtime-created tenants
/// (admin/tenant/create → `bootstrap_tenant`). `root` is
/// excluded: it is a platform-level, seed-only role — a
/// runtime tenant has no cross-tenant authority, so the
/// apex role has no meaning there. The platform tenant
/// (janux.toml) creates the full `BUILTIN_ROLES` catalog
/// via `TenantDTO::save`; `bootstrap_tenant` uses this
/// subset.
pub const BUILTIN_ROLES_TENANT: &[(&str, i64)] = &[
    ("admin", 80),
    ("scim", 60),
    ("dcr", 60),
    ("user", 40),
    ("guest", 20),
];

/// The level of a built-in role name, if `name` is a catalog member.
pub fn builtin_level(name: &str) -> Option<i64> {
    BUILTIN_ROLES
        .iter()
        .find(|(n, _)| *n == name)
        .map(|(_, l)| *l)
}
/// The principal performing a role-administration operation (gate).
#[derive(Debug, Clone)]
#[allow(
    clippy::large_enum_variant // Inherent asymmetry: Bootstrap is the unit trust
                               // anchor; Jwt carries the full claims payload.
)]
pub enum Caller {
    /// The seed / tenant-bootstrap path — the trust anchor, unrestricted.
    Bootstrap,
    /// An authenticated API caller; the role names come from the verified
    /// JWT and are resolved against the live Role table at decision time.
    Jwt(JwtData),
}

/// A role-administration failure the handlers render with a distinct HTTP
/// status (403/409) instead of the generic 400.
#[derive(Debug)]
pub enum AdminError {
    /// The level gate (rules R1–R6) rejected the operation, or a builtin
    /// role was targeted.
    Forbidden,
    /// `role_create` via the API named a role that already exists.
    Conflict(String),
}

impl std::fmt::Display for AdminError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            AdminError::Forbidden => {
                write!(f, "role level is not below the caller's effective level")
            }
            AdminError::Conflict(msg) => write!(f, "{msg}"),
        }
    }
}

impl std::error::Error for AdminError {}

#[derive(Debug, toasty::Model, Clone)]
pub struct Role {
    #[key]
    #[index]
    pub tenant_id: String,
    #[key]
    pub id: String,

    /// Privilege rank used by the gate: a caller may only administer
    /// roles whose level is strictly below its own effective level.
    pub level: i64,

    /// Catalog member (seeded): name and level are immutable and the role
    /// cannot be deleted through the API.
    pub builtin: bool,

    #[auto]
    pub created_at: jiff::Timestamp,
    #[auto]
    pub updated_at: jiff::Timestamp,

    #[has_many]
    pub userroles: Deferred<Vec<UserRole>>,

    #[has_many]
    pub policies: Deferred<Vec<Policy>>,

    #[belongs_to(key = tenant_id, references = id)]
    pub tenant_record: Deferred<TenantRecord>,
}

#[derive(Debug, toasty::Model, Clone)]
pub struct UserRole {
    #[key]
    #[index]
    pub tenant_id: String,
    #[key]
    #[index]
    pub user_id: uuid::Uuid,
    #[key]
    #[index]
    pub role_id: String,
    #[auto]
    pub created_at: jiff::Timestamp,
    #[auto]
    pub updated_at: jiff::Timestamp,

    #[belongs_to(key = user_id, references = id)]
    pub user: Deferred<User>,

    #[belongs_to(key = role_id, references = id)]
    pub role: Deferred<Role>,

    #[belongs_to(key = tenant_id, references = id)]
    pub tenant_record: Deferred<TenantRecord>,
}

impl Tenant {
    /// The highest level among the caller's resolvable roles.
    /// `Bootstrap` is unrestricted;
    /// role names that do not resolve contribute nothing, and a caller whose
    /// roles resolve to nothing has no level at all — default-deny, so it
    /// may administer nothing.
    pub async fn effective_level(&mut self, caller: &Caller) -> Option<i64> {
        match caller {
            Caller::Bootstrap => Some(i64::MAX),
            Caller::Jwt(data) => {
                let mut max: Option<i64> = None;
                for name in &data.roles {
                    if let Ok(role) = self.role(name).await {
                        max = Some(max.map_or(role.level, |m| m.max(role.level)));
                    }
                }
                max
            }
        }
    }

    /// The single gate for rules R1/R2/R4/R5/R6: `Ok` iff the caller is
    /// `Bootstrap` or strictly outranks `role`. Every role mutation funnels
    /// through this one function.
    pub async fn require_below(&mut self, caller: &Caller, role: &Role) -> anyhow::Result<()> {
        self.require_level(caller, role.level).await
    }

    /// The gate expressed against a bare level (rule R3, role creation,
    /// where the role does not exist yet).
    pub async fn require_level(&mut self, caller: &Caller, level: i64) -> anyhow::Result<()> {
        match self.effective_level(caller).await {
            Some(l) if l > level => Ok(()),
            _ => Err(AdminError::Forbidden.into()),
        }
    }

    /// The effective level of a stored user: the highest level among
    /// their role assignments, resolved against the live Role table (not a
    /// JWT snapshot). A user with no resolvable roles has no level.
    pub async fn user_effective_level(&mut self, user_id: uuid::Uuid) -> Option<i64> {
        // D-G2 reroute: the lifecycle gate must see GROUP-derived roles —
        // reading only direct UserRole rows would let a peer act on a user
        // whose authority arrives through a group.
        match self.effective_roles(user_id).await {
            Ok(roles) => roles.into_iter().map(|r| r.level).max(),
            Err(_) => None,
        }
    }

    /// The gate for user lifecycle mutations (delete / activate /
    /// deactivate): `Ok` iff the caller is `Bootstrap` or strictly outranks
    /// the target user's effective level. A target with no level is
    /// outranked by any ranked caller; a caller with no level may
    /// administer no one (default-deny). Peers are refused — the comparison
    /// is strict, mirroring `require_level`, so an admin cannot neutralize
    /// a peer or a superior (e.g. tenant admin vs. `root`).
    pub async fn require_above_user(
        &mut self,
        caller: &Caller,
        user_id: uuid::Uuid,
    ) -> anyhow::Result<()> {
        if matches!(caller, Caller::Bootstrap) {
            return Ok(());
        }
        let caller_level = self.effective_level(caller).await;
        let target_level = self.user_effective_level(user_id).await;
        match (caller_level, target_level) {
            (Some(l), Some(t)) if l > t => Ok(()),
            (Some(_), None) => Ok(()),
            _ => Err(AdminError::Forbidden.into()),
        }
    }

    /// The gate for credential *listing* (email/mobile enumeration): a
    /// read-only operation, so — unlike the strict lifecycle gate
    /// [`require_above_user`], which must never let a peer or a superior be
    /// acted upon — an admin-tier caller may enumerate *any* target, while a
    /// sub-admin caller is confined to its own user.
    ///
    /// `Ok` iff the target IS the caller (a caller may always read its own
    /// credentials at any level) OR the caller is `Bootstrap` / sits at or
    /// above the `admin` level. A caller below `admin` naming a *different*
    /// user is refused. The self-check keys off the stable surrogate id, so a
    /// rename in flight cannot smuggle another user through the self path.
    pub async fn require_self_or_admin(
        &mut self,
        caller: &Caller,
        target: &User,
    ) -> anyhow::Result<()> {
        if matches!(caller, Caller::Jwt(d) if d.user == target.id.to_string()) {
            return Ok(());
        }
        if matches!(caller, Caller::Bootstrap) {
            return Ok(());
        }
        let admin_level = builtin_level("admin").expect("admin is a builtin role");
        match self.effective_level(caller).await {
            Some(l) if l >= admin_level => Ok(()),
            _ => Err(AdminError::Forbidden.into()),
        }
    }

    // role CRUD
    /// One DB-level page of roles, ordered by id so pages are stable and
    /// disjoint. The `limit + 1` probe row (see [`crate::utils::Page`]) is
    /// fetched and folded into `next_offset` internally.
    pub async fn roles_page(&mut self, limit: usize, offset: usize) -> Result<Page<Role>> {
        let (fetch, offset) = crate::utils::page_bounds(limit, offset);
        // Shared-DB scoping: an unscoped `Role::all()` lists every tenant.
        let rows = Role::filter(Role::fields().tenant_id().eq(&self.name))
            .order_by(Role::fields().id().asc())
            .limit(fetch)
            .offset(offset)
            .exec(&mut self.database)
            .await?;
        Ok(Page::from_rows(rows, limit, offset))
    }

    /// Create a role.
    ///
    /// `Bootstrap` keeps the idempotent seed semantics: catalog names are
    /// created with their fixed level and `builtin = true`; an existing role
    /// is returned unchanged. API callers are bounded by rule R3 — builtin
    /// names are reserved, existing names conflict, and the level must lie
    /// in `[0, eff(caller))`, so every API-created role is born strictly
    /// below its creator.
    pub async fn role_create(
        &mut self,
        caller: &Caller,
        name: &str,
        level: i64,
    ) -> anyhow::Result<Role> {
        if let Some(catalog_level) = builtin_level(name) {
            if !matches!(caller, Caller::Bootstrap) {
                return Err(AdminError::Forbidden.into());
            }
            if let Ok(existing) = self.role(name).await {
                return Ok(existing);
            }
            return toasty::create!(Role {
                id: name,
                tenant_id: self.name.clone(),
                level: catalog_level,
                builtin: true,
            })
            .exec(&mut self.database)
            .await
            .map_err(Into::into);
        }
        if let Ok(existing) = self.role(name).await {
            return match caller {
                Caller::Bootstrap => Ok(existing),
                Caller::Jwt(_) => {
                    Err(AdminError::Conflict(format!("role '{name}' already exists")).into())
                }
            };
        }
        if !matches!(caller, Caller::Bootstrap) {
            anyhow::ensure!(level >= 0, "role level must be >= 0");
            self.require_level(caller, level).await?;
        }
        toasty::create!(Role {
            id: name,
            tenant_id: self.name.clone(),
            level,
            builtin: false,
        })
        .exec(&mut self.database)
        .await
        .map_err(Into::into)
    }

    /// Delete a role. Builtin roles are undeletable regardless of caller;
    /// custom roles require the caller to strictly outrank them (rule R4).
    /// Delete a custom role. Builtin roles are immutable.
    ///
    /// gate: the caller's effective level must be strictly above the role's.
    ///
    /// G-154: the delete cascades over the role's whole footprint — its
    /// `Policy` rows (DB **and** the in-memory `PolicyCache`) and its
    /// `UserRole` memberships. Deleting only the `Role` row used to leave
    /// dangling policies that kept evaluating for tokens still naming the
    /// role, and re-creating a same-named role silently resurrected every
    /// stale policy without passing `policy_create`'s gates again.
    pub async fn role_delete(&mut self, caller: &Caller, name: &str) -> anyhow::Result<()> {
        let role = self.role(name).await?;
        if role.builtin {
            return Err(AdminError::Forbidden.into());
        }
        self.require_below(caller, &role).await?;

        // Policies: DB rows first, then the per-domain cache entries.
        // Shared-DB scoping: a role id is only unique WITHIN a tenant (the
        // Role PK is (tenant_id, id)), so filtering policies by `role_id`
        // alone would also catch (and delete) another tenant's policies that
        // reference a same-named role. Scope by tenant_id too.
        let policies = crate::policy::Policy::filter(
            crate::policy::Policy::fields()
                .role_id()
                .eq(name.to_string())
                .and(crate::policy::Policy::fields().tenant_id().eq(&self.name)),
        )
        .exec(&mut self.database)
        .await?;
        for p in &policies {
            crate::policy::Policy::delete_by_id(&mut self.database, p.id).await?;
        }
        for domain_map in self.policies.iter() {
            domain_map.value().remove(name);
        }

        // Memberships: tokens minted before the delete keep naming the
        // role until they expire, but the name now resolves to no level,
        // no policies, and no grant. (tenant_id-scoped for the same reason
        // as the policies above.)
        let memberships = UserRole::filter(
            UserRole::fields()
                .role_id()
                .eq(name.to_string())
                .and(UserRole::fields().tenant_id().eq(&self.name)),
        )
        .exec(&mut self.database)
        .await?;
        for m in &memberships {
            UserRole::delete_by_tenant_id_and_user_id_and_role_id(
                &mut self.database,
                &self.name,
                m.user_id,
                m.role_id.clone(),
            )
            .await?;
        }

        // D-G7: group bindings ride the same G-154 discipline — a dangling
        // GroupRole resurrects at a NEW level when a same-named role is
        // re-created (a silent mass role-delta). Bindings die with the role.
        // This is the ONLY group concept role.rs ever sees.
        let group_bindings: Vec<crate::group::GroupRole> = crate::group::GroupRole::filter(
            crate::group::GroupRole::fields()
                .role_id()
                .eq(name.to_string())
                .and(crate::group::GroupRole::fields().tenant_id().eq(&self.name)),
        )
        .exec(&mut self.database)
        .await?;
        for b in group_bindings {
            crate::group::GroupRole::delete_by_tenant_id_and_group_id_and_role_id(
                &mut self.database,
                &self.name,
                &b.group_id,
                &b.role_id,
            )
            .await?;
        }

        Role::delete_by_tenant_id_and_id(&mut self.database, &self.name, name)
            .await
            .map(|_| ())
            .map_err(Into::into)
    }

    pub async fn role(&mut self, name: &str) -> Result<Role> {
        Role::get_by_tenant_id_and_id(&mut self.database, &self.name, name).await
    }
}

#[derive(Serialize, ToSchema)]
struct RoleEntry {
    pub name: String,
    pub level: i64,
    pub builtin: bool,
}

#[endpoint(
    summary = "List all roles in a tenant",
    parameters(
        ("limit" = Option<usize>, Query, description = "Max items per page (server-enforced default and cap)"),
        ("offset" = Option<usize>, Query, description = "Number of items to skip"),
    ),
    responses(
        (status_code = 200, description = "Success", body = ApiResponse<Page<RoleEntry>>),
        (status_code = 400, description = "Bad request", body = ApiProblem),
    )
)]
pub async fn all_roles(req: &mut Request, depot: &mut Depot, res: &mut Response) {
    let state = depot
        .get_typed_mut::<crate::server::ServerState>()
        .expect("ServerState not found");
    let domain = crate::utils::get_domain(req, state).unwrap_or("");
    let (limit, offset) = crate::utils::page_params(req);
    if let Some(mut tenant) = state.storage.tenant_by_domain(domain)
        && let Ok(page) = tenant.roles_page(limit, offset).await
    {
        let page = page.map(|r| RoleEntry {
            name: r.id,
            level: r.level,
            builtin: r.builtin,
        });
        res.status_code(StatusCode::OK);
        res.render(Json(ApiResponse::ok(page)));
        return;
    }

    let err = ApiProblem::validation_error("Failed to parse request body");
    res.status_code(StatusCode::BAD_REQUEST);
    res.render(Json(err))
}

#[derive(Serialize, Deserialize, ToSchema)]
struct AddRole {
    pub name: String,
    /// Privilege level of the new role; must lie in `[0, caller level)`.
    pub level: i64,
}

#[endpoint(
    summary = "Add role to tenant",
    request_body = AddRole,
    responses(
        (status_code = 200, description = "Role created successfully", body = ApiResponse<()>),
        (status_code = 400, description = "Bad request", body = ApiProblem),
        (status_code = 403, description = "Level gate refused the role", body = ApiProblem),
        (status_code = 409, description = "Role name already exists", body = ApiProblem)
    )
)]
pub async fn add_role(req: &mut Request, depot: &mut Depot, res: &mut Response) {
    if let Some(body) = crate::utils::extract::<AddRole>(req, None).await {
        crate::audit::record_target_detail(
            res,
            "role",
            &body.name,
            &format!("level={}", body.level),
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
            match tenant.role_create(&caller, &body.name, body.level).await {
                Ok(_) => {
                    let resp = ApiResponse::ok(());
                    res.status_code(StatusCode::OK);
                    res.render(Json(resp));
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

#[derive(Deserialize, ToSchema)]
pub struct DeleteRole {
    pub name: String,
}

#[endpoint(
    summary = "Remove a role from tenant",
    request_body = DeleteRole,
    responses(
        (status_code = 200, description = "Success", body = ApiResponse<()>),
        (status_code = 400, description = "Bad request", body = ApiProblem),
        (status_code = 403, description = "Level gate refused the role", body = ApiProblem)
    )
)]
pub async fn delete_role(req: &mut Request, depot: &mut Depot, res: &mut Response) {
    if let Some(body) = crate::utils::extract::<DeleteRole>(req, None).await {
        crate::audit::record_target(res, "role", &body.name);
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
            match tenant.role_delete(&caller, &body.name).await {
                Ok(_) => {
                    let resp = ApiResponse::ok(());
                    res.status_code(StatusCode::OK);
                    res.render(Json(resp));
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
