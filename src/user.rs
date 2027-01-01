use crate::apikey::ApiKey;
use crate::config::OnConflict;
use crate::db::Tenant;
use crate::email::Email;
use crate::idp::OAuth2Client;
use crate::otp::OTP;
use crate::tenant::TenantRecord;

use crate::passkey::Passkey;

use crate::role::Role;
use crate::role::UserRole;

use crate::social::OAuth2;
use crate::totp::Totp;
use anyhow::Result;

use crate::utils::{ApiProblem, ApiResponse, Page, extract};

use salvo::prelude::*;
use serde::{Deserialize, Serialize};
use toasty::Deferred;

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct UserDTO {
    /// The seed entry's locator: stored as the account's EXTERNAL JOIN KEY
    /// (`User.external_id`, D1). Config-file vocabulary — not a login name,
    /// and not the dropped `User.name` column.
    pub external_id: String,
    pub active: bool,
    pub roles: Vec<String>,
    /// Optional email credential attached (VERIFIED) at seed time — the
    /// G-131 bootstrap path. Seeded users are credential-less and strict
    /// signup refuses a pre-existing username, so the first admin can never
    /// sign in unless the seed vouches for an address. The credential is
    /// attached at first boot, and on every later boot that the tenant's
    /// `on_conflict` policy allows a write (`update`; under the `warning`
    /// default a missing credential is drift — warned about, not applied).
    /// Set it to an inbox the deployment operator controls.
    #[serde(default)]
    pub email: Option<String>,
}

impl UserDTO {
    /// Seed one `users` row, honoring the tenant's `on_conflict` policy via
    /// [`OnConflict`](crate::config::OnConflict) — the SAME contract as every
    /// other seed item, no exceptions:
    /// - a missing user is created and converged freely (an INSERT is never
    ///   a conflict) — including the vouched email credential;
    /// - an existing user: `warning` (default) leaves it untouched — `active`,
    ///   `roles`, and a missing `email` are drift like any other field,
    ///   logged as a boot WARN and NOT applied; `update` overwrites them
    ///   from the config (the `roles` diff applies both ways — dropping a
    ///   role from the config strips it from the user).
    ///
    /// Consequence: the G-131 "add the email, restart" repair applies under
    /// `on_conflict = "update"` (or at first boot); under the `warning`
    /// default the drift warning names it instead.
    pub async fn save(&self, tenant: &mut Tenant, on_conflict: OnConflict) -> Result<()> {
        // Credential-first (D1): the seed entry's `external_id` IS the
        // account's EXTERNAL JOIN KEY (`User.external_id`), never a stored
        // login name. Idempotency across restarts keys on it — the same role
        // the SCIM `externalId` plays for provisioning systems.
        let existing = tenant.user_by_external_id(&self.external_id).await.ok();
        // M-15: the seed must NEVER converge another tenant's user — the C-1
        // scoped resolver makes this structurally impossible, but assert it
        // so a future resolver regression fails the boot loudly instead of
        // silently handing a foreign account to Bootstrap convergence (the
        // probe-verified seed-collision path).
        if let Some(u) = &existing {
            anyhow::ensure!(
                u.tenant_id == tenant.name,
                "seed external_id '{}' resolves to a user of foreign tenant \
                 '{}' — refusing to converge",
                self.external_id,
                u.tenant_id
            );
        }
        let existed = existing.is_some();
        let user = match existing {
            Some(u) => Ok(u),
            None => tenant.user_create_external(Some(&self.external_id), false).await,
        };
        if let Ok(user) = user {
            // Seeding must be idempotent across restarts: query the roles
            // that actually exist instead of trusting the deferred relation,
            // which is unloaded during the seed phase and would read empty
            // for a pre-existing user, re-inserting duplicates against the
            // (user_id, role_id) UNIQUE constraint.
            let current_roles: Vec<String> = tenant
                .user_roles(user.id)
                .await?
                .into_iter()
                .map(|r| r.id)
                .collect();
            if !existed {
                // A brand-new row is an INSERT — converge it freely, email
                // included.
                self.converge(tenant, &user, &current_roles).await?;
                self.attach_email(tenant, &user).await?;
            } else {
                let drift = self.seed_drift(&user, &current_roles, tenant).await?;
                if !drift.is_empty() {
                    match on_conflict {
                        OnConflict::Warning => warn_user_seed_drift(&user, &drift),
                        OnConflict::Update => {
                            self.converge(tenant, &user, &current_roles).await?;
                            self.attach_email(tenant, &user).await?;
                            tracing::info!(
                                user = %user.id,
                                tenant = %user.tenant_id,
                                drifted = %drift.join("; "),
                                "user seed: on_conflict = \"update\" — applied \
                                 the config to the existing user"
                            );
                        }
                    }
                }
            }
        }
        Ok(())
    }

    /// Apply the config's `active`/`roles` state to the user row — the
    /// convergence both modes share (a fresh user runs it unconditionally; an
    /// existing one runs it under `on_conflict = "update"`).
    async fn converge(
        &self,
        tenant: &mut Tenant,
        user: &User,
        current_roles: &[String],
    ) -> Result<()> {
        if user.active != self.active {
            if self.active {
                tenant
                    .user_activate_by_id(&crate::role::Caller::Bootstrap, user.id)
                    .await?;
            } else {
                tenant
                    .user_deactivate_by_id(&crate::role::Caller::Bootstrap, user.id)
                    .await?;
            }
        }
        // Role diff: add what the config has, strip what it dropped.
        if !same_role_set(current_roles, &self.roles) {
            for role in &self.roles {
                if !current_roles.contains(role) {
                    tenant
                        .user_add_role_by_id(&crate::role::Caller::Bootstrap, user.id, role)
                        .await?;
                }
            }
            for role in current_roles {
                if !self.roles.contains(role) {
                    tenant
                        .user_del_role_by_id(&crate::role::Caller::Bootstrap, user.id, role)
                        .await?;
                }
            }
        }
        Ok(())
    }

    /// Attach the vouched email as a VERIFIED credential (G-131). Idempotent
    /// across restarts (re-attaching the same user's address is a no-op); an
    /// address owned by ANOTHER user fails the boot loudly instead of
    /// silently stealing it. Runs only where the flag allows a write: a
    /// fresh user, or an existing one under `on_conflict = "update"`.
    async fn attach_email(&self, tenant: &mut Tenant, user: &User) -> Result<()> {
        if let Some(email) = &self.email {
            // Credential-first (D1): the vouched address is attached BY ID —
            // the seed row is nameless, anchored by its external id and this
            // verified credential (G-131).
            tenant.email_create_for_user(user.id, email, true).await?;
        }
        Ok(())
    }

    /// The fields in which a seed entry differs from the existing user row —
    /// neutral phrasing so both conflict modes can log it. Roles compare as
    /// SETS: order is not drift. The declared email participates too: a
    /// credential the user does not have yet is drift like any other field.
    async fn seed_drift(
        &self,
        user: &User,
        current_roles: &[String],
        tenant: &mut Tenant,
    ) -> Result<Vec<String>> {
        let mut drift: Vec<String> = Vec::new();
        if user.active != self.active {
            drift.push(format!(
                "active {} -> {} (config)",
                user.active, self.active
            ));
        }
        let mut stored: Vec<&str> = current_roles.iter().map(String::as_str).collect();
        stored.sort_unstable();
        let mut wanted: Vec<&str> = self.roles.iter().map(String::as_str).collect();
        wanted.sort_unstable();
        if stored != wanted {
            drift.push(format!("roles {:?} -> {:?} (config)", stored, wanted));
        }
        if let Some(email) = &self.email
            && tenant.user_by_email(email).await.is_err()
        {
            drift.push(format!("email {} missing (config)", email.to_lowercase()));
        }
        Ok(drift)
    }
}

/// Role lists compare order-insensitively (the diff in [`UserDTO::converge`]
/// is set-shaped either way).
fn same_role_set(a: &[String], b: &[String]) -> bool {
    let mut x: Vec<&str> = a.iter().map(String::as_str).collect();
    let mut y: Vec<&str> = b.iter().map(String::as_str).collect();
    x.sort_unstable();
    y.sort_unstable();
    x == y
}

/// `on_conflict = "warning"` (the default): the existing user wins — log what
/// the config wanted to change and the ways to apply it.
fn warn_user_seed_drift(user: &User, drift: &[String]) {
    if drift.is_empty() {
        return;
    }
    tracing::warn!(
        user = %user.id,
        tenant = %user.tenant_id,
        drifted = %drift.join("; "),
        "user seed entry matches an existing user but the config has drifted \
         — on_conflict = \"warning\" (the default) does NOT apply config \
         edits; set on_conflict = \"update\", remove the user via the admin \
         API (or the DB) and restart, or wipe the data volume, to apply"
    );
}

#[derive(Debug, toasty::Model, Clone)]
// C-1/H-1: the external join key is unique WITHIN a tenant, never across the
// shared database — the old creation-path duplicate check was GLOBAL, which
// doubled as a cross-tenant identifier-squatting DoS, and the SCIM replace
// path checked nothing at all. The index is the storage-level guard; NULL
// external ids (unprovisioned accounts) stay distinct per SQLite/Postgres
// unique-index semantics.
#[unique(name = "uniq_users_tenant_external_id", tenant_id, external_id)]
pub struct User {
    /// Opaque surrogate key (UUIDv7, auto-assigned). SCIM `id`, JWT `sub`,
    /// and every FK reference this — the account has no login name any
    /// more (credential-first D1): display names are DERIVED from the
    /// credential chain (`get_username`).
    #[key]
    #[auto]
    pub id: uuid::Uuid,

    #[index]
    pub tenant_id: String,

    /// IdP-side join key (SCIM `externalId`): the identifier the
    /// provisioning system uses for this account. Unique so a sync source
    /// cannot bind two accounts to the same external identity; NULL for
    /// accounts not provisioned externally. Admin/lifecycle surfaces may
    /// target an account by it (`resolve_admin`) — it is a join key, never
    /// a login credential (ceremonies resolve through the chain only).
    #[default(None)]
    pub external_id: Option<String>,

    pub active: bool,

    #[auto]
    pub created_at: jiff::Timestamp,
    #[auto]
    pub updated_at: jiff::Timestamp,

    #[has_many]
    pub userroles: Deferred<Vec<UserRole>>,

    #[has_many]
    pub passkey: Deferred<Vec<Passkey>>,
    #[has_many]
    pub oauth2: Deferred<Vec<OAuth2>>,
    #[has_many]
    pub email: Deferred<Vec<Email>>,
    #[has_many]
    pub otp: Deferred<Vec<OTP>>,

    #[has_many]
    pub totp: Deferred<Vec<Totp>>,

    /// Self-service OAuth2 clients this user owns (`owner_user_id`).
    /// Completes the pair with `OAuth2Client::user`. The FK is optional, so
    /// `user_delete`/`user_delete_self` deactivate the user's owned clients
    /// before deleting the row (toasty's engine then nulls the reference).
    #[has_many]
    pub owned_oauth2_clients: Deferred<Vec<OAuth2Client>>,

    /// Long-lived API keys this user holds (`user_id` — the key's subject).
    /// Completes the pair with `ApiKey::user`. Consistency is application-
    /// level (no DB FK constraints): `user_delete*` poisons and removes the
    /// keys before the row goes, `user_deactivate*` retires them — the
    /// relation exists for schema completeness (D1) and relation queries,
    /// never as a deletion cascade (see `revoke_user_api_keys`).
    #[has_many]
    pub api_keys: Deferred<Vec<ApiKey>>,

    #[belongs_to(key = tenant_id, references = id)]
    pub tenant_record: Deferred<TenantRecord>,
}

impl User {
    pub fn roles(&self) -> Vec<String> {
        self.userroles
            .clone()
            .into_inner()
            .iter()
            .map(|ur| ur.role_id.clone())
            .collect::<Vec<_>>()
    }
}

/// Partially mask an email for low-trust display surfaces (D4): keep the
/// first local-part character and the full domain — `alice@corp.com` becomes
/// `a***@corp.com`. Tenant-admin surfaces show the full address; masking is
/// for unauthenticated / pre-resolution surfaces and logs where the full
/// identifier is not needed. Masking is a property of the surface, never of
/// the stored credential.
#[allow(dead_code)] // wired into display surfaces in a later phase
pub fn mask_email(email: &str) -> String {
    match email.split_once('@') {
        Some((local, domain)) => {
            let first = local.chars().next().unwrap_or(' ');
            format!("{first}***@{domain}")
        }
        // No '@' — not email-shaped; mask conservatively rather than echo it.
        None => "***".to_string(),
    }
}

/// Partially mask a mobile number for low-trust display surfaces (D4): keep
/// the last four digits — `+15551234567` becomes `********4567`. A number too
/// short to keep four digits without revealing it is masked entirely.
#[allow(dead_code)] // wired into display surfaces in a later phase
pub fn mask_mobile(mobile: &str) -> String {
    let chars: Vec<char> = mobile.chars().collect();
    if chars.len() <= 4 {
        return "*".repeat(chars.len());
    }
    let keep: String = chars[chars.len() - 4..].iter().collect();
    format!("{}{}", "*".repeat(chars.len() - 4), keep)
}

impl Tenant {
    // user CRUD
    /// Provision a NAMELESS self-signup user (G-99 + credential-first D1):
    /// creates the identity with `name = NULL`, grants the tenant's
    /// configured default role set — the `default_roles` column, defaulted
    /// to the builtin `guest` floor — by id, and returns the created user so
    /// the caller can mint a session (`authenticate_jwt_by_id`) and attach
    /// credentials to it.
    /// All-or-nothing: a role-grant failure rolls the user back (delete by
    /// id) so no half-provisioned identity is left behind.
    ///
    /// Unlike [`signup_provision`](Self::signup_provision) this takes no login
    /// name — the account is anchored by the credentials attached after
    /// provisioning, never by a stored name.
    pub async fn signup_provision_nameless(&mut self) -> Result<User> {
        // Funnel (provision.rs): dynamic signup — always emits. The rollback
        // below deletes through the funnel too; a pending create+delete pair
        // for an unbound user cancels out in the worker (no HTTP at all).
        let user = self.funnel_insert_user(None, true).await?;
        // The tenant's default-role set (default: the builtin `guest` floor).
        // Builtins are immutable (`role_delete` refuses them), so `guest`
        // exists on every bootstrapped tenant; a configured role that is
        // somehow missing is skipped — the signup stands as a roleless
        // identity rather than failing — while a genuine grant failure rolls
        // the user back.
        for name in self.default_roles().await {
            if self.role(&name).await.is_ok()
                && let Err(e) = self
                    .user_add_role_by_id(&crate::role::Caller::Bootstrap, user.id, &name)
                    .await
            {
                // All-or-nothing like the factor signup helpers: don't leave a
                // half-provisioned user behind.
                self.user_delete_by_id(&crate::role::Caller::Bootstrap, user.id)
                    .await
                    .ok();
                return Err(e);
            }
        }
        Ok(user)
    }

    /// Provision a NAMELESS account, optionally carrying the external join
    /// key (seed entries and the admin `user/add` surface key idempotency
    /// and binding on it — D1: there is no stored login name). A present
    /// `external_id` must be unclaimed: the duplicate is refused so a sync
    /// source or a repeated admin call cannot bind two accounts to one
    /// external identity. Roles are NOT granted here — callers that need
    /// the guest floor use [`signup_provision_nameless`](Self::signup_provision_nameless).
    /// `emit = false` is the SEED path — seeded users are static and outbound
    /// provisioning carries dynamic changes only. The admin `user/add`,
    /// inbound-SCIM, and social-provisioning paths pass `true`.
    pub async fn user_create_external(
        &mut self,
        external_id: Option<&str>,
        emit: bool,
    ) -> Result<User> {
        if let Some(eid) = external_id
            && self.user_by_external_id(eid).await.is_ok()
        {
            return Err(anyhow::anyhow!("external id '{eid}' already exists"));
        }
        // Funnel (provision.rs): the only writer of User rows.
        self.funnel_insert_user(external_id, emit).await
    }

    /// Join-key lookup (seed idempotency, SCIM `externalId`, admin target
    /// resolution via [`resolve_admin`](Self::resolve_admin)).
    ///
    /// C-1: the join key is only unique WITHIN a tenant — an unscoped filter
    /// resolved another tenant's account (last inserted row wins), and every
    /// lifecycle mutation that followed it never checked the target's tenant:
    /// a tenant-A admin could grant roles to / deactivate / delete a tenant-B
    /// user (probe-verified full takeover chain). The `(tenant_id,
    /// external_id)` unique index mirrors this scoping at the storage level.
    pub async fn user_by_external_id(&mut self, external_id: &str) -> Result<User> {
        let mut rows: Vec<User> = User::filter(
            User::fields()
                .tenant_id()
                .eq(&self.name)
                .and(User::fields().external_id().eq(external_id)),
        )
        .exec(&mut self.database)
        .await
        .map_err(anyhow::Error::from)?;
        rows.pop()
            .ok_or_else(|| anyhow::anyhow!("user with external id '{external_id}' not found"))
    }

    /// Tenant-scoped surrogate-key lookup (C-1/H-3 defense in depth): fetch
    /// by the GLOBAL `User.id` PK, then assert ownership — a foreign-tenant
    /// user is a not-found here, never a cross-tenant read or mutation.
    /// UUIDs are unguessable but never SECRET (logs, SCIM listings, an IdP
    /// can leak one), so a leaked id must not become authority over another
    /// tenant's account.
    pub async fn user_by_id_in_tenant(&mut self, id: uuid::Uuid) -> Result<User> {
        let user = self.user_by_id(id).await?;
        if user.tenant_id != self.name {
            return Err(anyhow::anyhow!("user with id '{id}' not found"));
        }
        Ok(user)
    }

    /// Test fixture: provision an account carrying `name` as its external
    /// join key (case-folded, mirroring the old canonical-name contract so
    /// fixture lookups stay case-insensitive). Production code provisions
    /// through [`user_create_external`](Self::user_create_external) /
    /// [`signup_provision_nameless`](Self::signup_provision_nameless) —
    /// there is no login name to pass any more.
    #[cfg(all(test, janux_internal_tests))]
    #[allow(dead_code)] // fixture: not exercised by every target's tests
    pub async fn user_create(&mut self, name: &str) -> Result<User> {
        self.user_create_external(Some(&name.to_lowercase()), true)
            .await
    }

    /// Test fixture: lookup by external join key (see [`user_create`]).
    #[cfg(all(test, janux_internal_tests))]
    #[allow(dead_code)] // fixture: not exercised by every target's tests
    pub async fn user(&mut self, name: &str) -> Result<User> {
        self.user_by_external_id(&name.to_lowercase()).await
    }

    /// Surrogate-key lookup (JWT `sub` / SCIM `id` / FK traversal).
    pub async fn user_by_id(&mut self, id: uuid::Uuid) -> Result<User> {
        User::get_by_id(&mut self.database, id)
            .await
            .map_err(Into::into)
    }

    /// gate: the caller must be `Bootstrap` or strictly outrank the
    /// target user (see `require_above_user`). Seed/system paths pass
    /// `Caller::Bootstrap`.
    /// gate: caller must outrank the target (H3); self-reactivation of a
    /// deactivated account is refused by `user_activate_self`'s own path.
    ///
    /// G-122 resolution: the check-then-update below is safe WITHOUT a
    /// compare-and-swap because it runs under the tenant write guard
    /// (`&mut self` — every caller holds the DashMap RefMut from tenant
    /// resolution through the update), which serializes all transitions
    /// for the tenant, and the single-instance-per-data-dir deployment
    /// contract (DESIGN §6, G-87) means the guard is the only writer.
    /// Actor-level audit of who flipped whom now exists at the HTTP layer
    /// (G-89: `target=user:<name>`, `detail=active=<bool>`, `actor=<who>`).
    /// UUID-keyed core (credential-first): activates by id with the same
    /// H3 gate — works for nameless accounts (SCIM-provisioned identities).
    pub async fn user_activate_by_id(
        &mut self,
        caller: &crate::role::Caller,
        user_id: uuid::Uuid,
    ) -> Result<()> {
        // C-1: ownership BEFORE the level gate — the gate compares caller vs.
        // ROLE level only and has no concept of the target's tenant, so a
        // foreign-tenant target must be refused here (as a not-found, never
        // confirmed as existing).
        self.user_by_id_in_tenant(user_id).await?;
        self.require_above_user(caller, user_id).await?;
        // Funnel (provision.rs): the only writer of User field changes.
        self.funnel_update_user(user_id, Some(true), None).await
    }

    /// UUID-keyed core (credential-first): deactivates by id. The API-key
    /// cascade is unchanged (a key must never outlive its owner).
    pub async fn user_deactivate_by_id(
        &mut self,
        caller: &crate::role::Caller,
        user_id: uuid::Uuid,
    ) -> Result<()> {
        // C-1: ownership before the level gate (see `user_activate_by_id`).
        self.user_by_id_in_tenant(user_id).await?;
        self.require_above_user(caller, user_id).await?;
        self.retire_user_api_keys(user_id).await?;
        // Funnel (provision.rs): the only writer of User field changes.
        self.funnel_update_user(user_id, Some(false), None).await
    }

    /// UUID-keyed core (credential-first): deletes the user by id with all
    /// cascades, without name resolution — so a nameless account (name = NULL)
    /// can be deleted or rolled back too.
    pub async fn user_delete_by_id(
        &mut self,
        caller: &crate::role::Caller,
        user_id: uuid::Uuid,
    ) -> Result<()> {
        // C-1: ownership before the level gate (see `user_activate_by_id`).
        self.user_by_id_in_tenant(user_id).await?;
        self.require_above_user(caller, user_id).await?;
        // Owner-everywhere cascade: `owner_user_id` is a required reference,
        // so the user's owned clients are hard-deleted with the row — row +
        // children, machine tokens poisoned first (G-123). No dangling
        // references, no owner-less residue.
        self.oauth2client_cascade_delete_owned(user_id).await?;
        // API-key cascade: a deleted user's long-lived keys die with the row.
        // The tokens are stateless JWTs — validation never consults the user
        // row — so they are poisoned in the revocation store (and the registry
        // rows removed) BEFORE the user goes; a revocation failure aborts the
        // deletion, same posture as G-123.
        self.revoke_user_api_keys(user_id).await?;
        // Group cascade (D-G5): the explicit member removals must land BEFORE
        // the user row goes — snapshots need the user + group rows, and a
        // failure aborts the deletion (same posture as the key cascade).
        self.group_detach_user_cascade(user_id).await?;
        // Funnel (provision.rs): the only writer of User row removal.
        self.funnel_delete_user(user_id).await
    }

    /// Self-service lifecycle: the session identity IS the
    /// authorization — a caller may act on exactly themselves, no level
    /// comparison (the strict gate would always refuse self-targeting).
    fn require_self(caller: &crate::role::Caller, user: &User) -> Result<()> {
        match caller {
            crate::role::Caller::Jwt(data) if data.user == user.id.to_string() => Ok(()),
            _ => Err(crate::role::AdminError::Forbidden.into()),
        }
    }

    /// UUID-keyed core (credential-first): self-activation by id, so a
    /// nameless account can manage its own state. Identity is checked BY ID
    /// (`require_self`), never by name.
    pub async fn user_activate_self_by_id(
        &mut self,
        caller: &crate::role::Caller,
        user_id: uuid::Uuid,
    ) -> Result<()> {
        let user = self.user_by_id(user_id).await?;
        Self::require_self(caller, &user)?;
        self.funnel_update_user(user.id, Some(true), None).await
    }

    /// UUID-keyed core (credential-first): self-deactivation by id. The
    /// API-key cascade is unchanged (a key must never outlive its owner).
    pub async fn user_deactivate_self_by_id(
        &mut self,
        caller: &crate::role::Caller,
        user_id: uuid::Uuid,
    ) -> Result<()> {
        let user = self.user_by_id(user_id).await?;
        Self::require_self(caller, &user)?;
        self.retire_user_api_keys(user_id).await?;
        self.funnel_update_user(user.id, Some(false), None).await
    }

    /// UUID-keyed core (credential-first): self-deletion by id. Same owned-
    /// client and API-key cascades as the name-based entry — required
    /// references must never dangle, and a key must never outlive its owner.
    pub async fn user_delete_self_by_id(
        &mut self,
        caller: &crate::role::Caller,
        user_id: uuid::Uuid,
    ) -> Result<()> {
        let user = self.user_by_id(user_id).await?;
        Self::require_self(caller, &user)?;
        self.oauth2client_cascade_delete_owned(user.id).await?;
        self.revoke_user_api_keys(user.id).await?;
        // Group cascade (D-G5) — same posture as the admin delete path.
        self.group_detach_user_cascade(user.id).await?;
        self.funnel_delete_user(user.id).await
    }

    #[allow(dead_code)] // data-layer primitive; production paths use the
    // DB-paginated `users_page` (G-144), tests use this.
    pub async fn all_users(&mut self) -> Result<Vec<User>> {
        // Shared-DB scoping: an unscoped `User::all()` lists every tenant.
        User::filter(User::fields().tenant_id().eq(&self.name))
            .exec(&mut self.database)
            .await
            .map_err(Into::into)
    }
    /// Total number of users (G-144: SCIM `totalResults` needs the count
    /// without materializing the table).
    pub async fn users_count(&mut self) -> Result<u64> {
        User::filter(User::fields().tenant_id().eq(&self.name))
            .count()
            .exec(&mut self.database)
            .await
            .map_err(Into::into)
    }
    /// One DB-level page of users, ordered by id so pages are stable and
    /// disjoint. The `limit + 1` probe row (see [`crate::utils::Page`]) is
    /// fetched and folded into `next_offset` internally.
    pub async fn users_page(&mut self, limit: usize, offset: usize) -> Result<Page<User>> {
        let (fetch, offset) = crate::utils::page_bounds(limit, offset);
        let rows = User::filter(User::fields().tenant_id().eq(&self.name))
            .order_by(User::fields().id().asc())
            .limit(fetch)
            .offset(offset)
            .exec(&mut self.database)
            .await
            .map_err::<anyhow::Error, _>(Into::into)?;
        Ok(Page::from_rows(rows, limit, offset))
    }
    /// The user's roles, resolved WITHOUT the relation chain (H-2): the
    /// generated `userroles().role()` join matches `roles.id =
    /// user_roles.role_id` WITHOUT `tenant_id`, and role ids are NAMES —
    /// every tenant seeds the same builtin names, so the join is ambiguous by
    /// construction and matched foreign tenants' same-named roles (probe-
    /// verified: `user_effective_level` inflated by another tenant's custom
    /// role, contaminating every `require_above_user` decision). Query the
    /// membership rows by `(tenant_id, user_id)`, then each `Role` by its
    /// full `(tenant_id, id)` PK. A membership whose role row no longer
    /// exists contributes nothing — the same posture as
    /// [`effective_level`](Self::effective_level)'s unresolvable-name rule.
    pub async fn user_roles(&mut self, id: uuid::Uuid) -> Result<Vec<Role>> {
        let memberships: Vec<UserRole> = UserRole::filter(
            UserRole::fields()
                .tenant_id()
                .eq(&self.name)
                .and(UserRole::fields().user_id().eq(id)),
        )
        .exec(&mut self.database)
        .await
        .map_err(anyhow::Error::from)?;
        let mut roles = Vec::with_capacity(memberships.len());
        for m in memberships {
            if let Ok(role) =
                Role::get_by_tenant_id_and_id(&mut self.database, &self.name, &m.role_id).await
            {
                roles.push(role);
            }
        }
        Ok(roles)
    }
    #[allow(dead_code)] // symmetric API surface; consumed by future admin endpoints
    pub async fn user_passkey(&mut self, id: uuid::Uuid) -> Result<Vec<Passkey>> {
        User::filter_by_id(id)
            .passkey()
            .exec(&mut self.database)
            .await
            .map_err(Into::into)
    }
    pub async fn user_by_email(&mut self, email: &str) -> Result<User> {
        // G-105: lookups fold case/whitespace — the same canonical form
        // the attach paths store — so "Alice@X.com" resolves the
        // credential registered as "alice@x.com" and vice versa.
        let key = email.trim().to_lowercase();
        let email = Email::get_by_tenant_id_and_id(&mut self.database, &self.name, &key).await?;
        email
            .user()
            .exec(&mut self.database)
            .await
            .map_err(Into::into)
    }
    pub async fn user_email(&mut self, id: uuid::Uuid) -> Result<Vec<Email>> {
        User::filter_by_id(id)
            .email()
            .exec(&mut self.database)
            .await
            .map_err(Into::into)
    }

    #[allow(dead_code)] // symmetric API surface; consumed by future admin endpoints
    pub async fn user_oauth2(&mut self, id: uuid::Uuid) -> Result<Vec<OAuth2>> {
        User::filter_by_id(id)
            .oauth2()
            .exec(&mut self.database)
            .await
            .map_err(Into::into)
    }

    #[allow(dead_code)] // symmetric API surface; consumed by future admin endpoints
    pub async fn user_otp(&mut self, id: uuid::Uuid) -> Result<Vec<OTP>> {
        User::filter_by_id(id)
            .otp()
            .exec(&mut self.database)
            .await
            .map_err(Into::into)
    }
    pub async fn user_by_mobile(&mut self, mobile: &str) -> Result<User> {
        // G-105: fold to the canonical spelling stored by `mobile_create`.
        let key = crate::otp::canonical_mobile(mobile)
            .ok_or_else(|| anyhow::anyhow!("invalid mobile number"))?;
        // Shared-DB scoping: match the full (id, tenant_id) PK — a bare
        // `get_by_id(mobile)` would resolve the same mobile in another tenant
        // to that tenant's user.
        let mobile = OTP::get_by_id_and_tenant_id(&mut self.database, &key, &self.name).await?;
        mobile
            .user()
            .exec(&mut self.database)
            .await
            .map_err(Into::into)
    }

    /// Resolve any user identifier to a user through the credential chain
    /// (D3). The identifier's shape picks the credential table: a UUID is the
    /// surrogate key, a string containing `@` is an email, anything else is a
    /// mobile. The three charsets are disjoint, so dispatch is unambiguous and
    /// this is a single indexed lookup, not a probe chain. `Err` when no
    /// credential matches.
    ///
    /// This is the resolution primitive for credential-first login and SCIM
    /// `userName eq` filters. It resolves on credentials or the UUID only —
    /// never on a derived display name (invariant D3: a name must not
    /// influence resolution or linking).
    #[allow(dead_code)] // wired into ceremonies in a later phase
    pub async fn resolve(&mut self, identifier: &str) -> Result<User> {
        let id = identifier.trim();
        if let Ok(uuid) = uuid::Uuid::parse_str(id) {
            // C-1/H-3: tenant-scoped — a foreign-tenant UUID is a not-found
            // here (the email/mobile branches are tenant-scoped by PK).
            return self.user_by_id_in_tenant(uuid).await;
        }
        if id.contains('@') {
            return self.user_by_email(id).await;
        }
        self.user_by_mobile(id).await
    }

    /// Admin/lifecycle target resolution: the credential chain first
    /// (UUID → email → mobile), then the EXTERNAL JOIN KEY as a fallback.
    ///
    /// Distinct from [`resolve`](Self::resolve) on purpose: auth ceremonies
    /// must NEVER accept an IdP join key as a login identifier (it is not
    /// a secret the user proves), while admin/lifecycle surfaces — seeded
    /// admins, provisioning systems, the apikey admin trio, integration
    /// tests — legitimately target accounts by their external id. The
    /// derived-name invariant (D3) is untouched: `external_id` is stored
    /// join-key data, never a derived display label.
    pub async fn resolve_admin(&mut self, identifier: &str) -> Result<User> {
        let id = identifier.trim();
        match self.resolve(id).await {
            Ok(user) => Ok(user),
            Err(chain_err) => match self.user_by_external_id(id).await {
                Ok(user) => Ok(user),
                Err(_) => Err(chain_err),
            },
        }
    }

    /// Derive a human-readable display label from a user's credentials (D2):
    /// oldest email, else oldest mobile, else the UUID. Read-only decoration
    /// for admin/audit/OIDC/SCIM surfaces — it must never feed resolution or
    /// account linking (invariant D3).
    ///
    /// Oldest-first tie-breaks match the email-ordering precedent in the OIDC
    /// userinfo handler. Because credential PKs are unique per tenant and the
    /// email/mobile/UUID charsets are disjoint, the derived label is
    /// collision-free without any uniqueness index. A query failure degrades
    /// gracefully to the UUID rather than failing the surface.
    pub async fn get_username(&mut self, user: &User) -> String {
        let mut emails = self.user_email(user.id).await.unwrap_or_default();
        emails.sort_by_key(|e| e.created_at);
        if let Some(first) = emails.first() {
            return first.id.clone();
        }
        let mut mobiles = self.user_otp(user.id).await.unwrap_or_default();
        mobiles.sort_by_key(|m| m.created_at);
        if let Some(first) = mobiles.first() {
            return first.id.clone();
        }
        user.id.to_string()
    }

    // user role CRUD

    /// Assign an existing role to a user.
    ///
    /// Roles are created only via the seed `roles` list or `admin/role/create`
    /// (prerequisite): naming an unknown role
    /// fails instead of silently inventing an empty one.
    ///
    /// gate (rule R1): API callers may only assign roles strictly below
    /// their own effective level — self-escalation is impossible because the
    /// level test applies to the caller as well.
    /// Test fixture: grant by external join key (see [`user_create`]).
    #[cfg(all(test, janux_internal_tests))]
    #[allow(dead_code)] // fixture: not exercised by every target's tests
    pub async fn user_add_role(
        &mut self,
        caller: &crate::role::Caller,
        user_name: &str,
        role_name: &str,
    ) -> Result<()> {
        let user = self.user(user_name).await?;
        self.user_add_role_by_id(caller, user.id, role_name).await
    }

    /// UUID-keyed core (credential-first): grants a role to the user by id
    /// without name resolution — so a nameless account can hold the `guest`
    /// floor. gate (rule R1) unchanged: the caller may only grant roles
    /// strictly below its own effective level.
    pub async fn user_add_role_by_id(
        &mut self,
        caller: &crate::role::Caller,
        user_id: uuid::Uuid,
        role_name: &str,
    ) -> Result<()> {
        // C-1: the target must be this tenant's user. The R1 gate below
        // compares caller vs. ROLE level only — without this assertion a
        // tenant-A admin could grant a role to a tenant-B account (the
        // probe-verified takeover chain started exactly here).
        self.user_by_id_in_tenant(user_id).await?;
        let role = self.role(role_name).await?;
        self.require_below(caller, &role).await?;
        toasty::create!(UserRole {
            user_id,
            tenant_id: self.name.clone(),
            role_id: role.id,
        })
        .exec(&mut self.database)
        .await
        .map(|_| ())
        .map_err(Into::into)
    }

    /// UUID-keyed core (credential-first): revokes a role from the user by
    /// id. gate (rule R2): symmetric to grant — a caller may only revoke
    /// roles it could have granted, so peers cannot strip each other's roles.
    pub async fn user_del_role_by_id(
        &mut self,
        caller: &crate::role::Caller,
        user_id: uuid::Uuid,
        role_name: &str,
    ) -> Result<()> {
        // C-1: the target must be this tenant's user (see `user_add_role_by_id`).
        self.user_by_id_in_tenant(user_id).await?;
        let role = self.role(role_name).await?;
        self.require_below(caller, &role).await?;
        UserRole::delete_by_tenant_id_and_user_id_and_role_id(
            &mut self.database,
            &self.name,
            user_id,
            role.id,
        )
        .await
        .map(|_| ())
        .map_err(Into::into)
    }

    /// Test fixture: revoke by external join key (see [`user_create`]).
    #[cfg(all(test, janux_internal_tests))]
    #[allow(dead_code)] // fixture: not exercised by every target's tests
    pub async fn user_del_role(
        &mut self,
        caller: &crate::role::Caller,
        user_name: &str,
        role_name: &str,
    ) -> Result<()> {
        let user = self.user(user_name).await?;
        self.user_del_role_by_id(caller, user.id, role_name).await
    }
}

#[endpoint(
    summary = "List all users in a tenant",
    parameters(
        ("limit" = Option<usize>, Query, description = "Max items per page (server-enforced default and cap)"),
        ("offset" = Option<usize>, Query, description = "Number of items to skip"),
    ),
    responses(
        (status_code = 200, description = "Success", body = ApiResponse<Page<String>>),
        (status_code = 400, description = "Bad request", body = ApiProblem)
    )
)]
pub async fn all_users(req: &mut Request, depot: &mut Depot, res: &mut Response) {
    crate::audit::record_target(res, "read", "user");
    let state = depot
        .get_typed_mut::<crate::server::ServerState>()
        .expect("ServerState not found");
    let domain = crate::utils::get_domain(req, state).unwrap_or("");
    let (limit, offset) = crate::utils::page_params(req);
    if let Some(mut tenant) = state.storage.tenant_by_domain(domain)
        && let Ok(page) = tenant.users_page(limit, offset).await
    {
        // D2: the admin console lists DERIVED labels (email → mobile →
        // UUID), never the going-away stored name. One derivation per row;
        // pages are small and every query is indexed.
        let mut items = Vec::with_capacity(page.items.len());
        for u in &page.items {
            items.push(tenant.get_username(u).await);
        }
        let out = Page {
            items,
            limit: page.limit,
            offset: page.offset,
            next_offset: page.next_offset,
        };
        res.status_code(StatusCode::OK);
        res.render(Json(ApiResponse::ok(out)));
        return;
    }

    let err = ApiProblem::validation_error("Failed to parse request body");
    res.status_code(StatusCode::BAD_REQUEST);
    res.render(Json(err))
}

#[derive(Serialize, Deserialize, ToSchema)]
struct AddUser {
    /// The account's EXTERNAL JOIN KEY (D1): stored as `external_id`, never
    /// as a login name. Duplicate keys are refused (the join key binds one
    /// account).
    pub external_id: String,
}

#[endpoint(
    summary = "Add user to tenant",
    request_body = AddUser,
    responses(
        (status_code = 200, description = "User created successfully", body = ApiResponse<()>),
        (status_code = 400, description = "Bad request", body = ApiProblem)
    )
)]
pub async fn add_user(req: &mut Request, depot: &mut Depot, res: &mut Response) {
    if let Some(body) = extract::<AddUser>(req, None).await {
        crate::audit::record_target(res, "user", &body.external_id);
        let state = depot.get_typed_mut::<crate::server::ServerState>().unwrap();
        let domain = crate::utils::get_domain(req, state).unwrap_or("");
        if let Some(mut tenant) = state.storage.tenant_by_domain(domain)
            && tenant
                .user_create_external(Some(&body.external_id), true)
                .await
                .is_ok()
        {
            let resp = ApiResponse::ok(());
            res.status_code(StatusCode::OK);
            res.render(Json(resp));
            return;
        }
    };
    let err = ApiProblem::validation_error("Failed to parse request body");
    res.status_code(StatusCode::BAD_REQUEST);
    res.render(Json(err))
}

#[derive(Deserialize, ToSchema)]
pub struct DeleteUser {
    /// Target identifier: UUID, email, mobile, or external id.
    pub identifier: String,
}

#[endpoint(
    summary = "Remove a user from tenant",
    request_body = DeleteUser,
    responses(
        (status_code = 200, description = "Success", body = ApiResponse<()>),
        (status_code = 400, description = "Bad request", body = ApiProblem),
        (status_code = 401, description = "No verified session", body = ApiProblem),
        (status_code = 403, description = "Level gate refused the target user", body = ApiProblem)
    )
)]
pub async fn delete_user(req: &mut Request, depot: &mut Depot, res: &mut Response) {
    if let Some(body) = extract::<DeleteUser>(req, None).await {
        crate::audit::record_target(res, "user", &body.identifier);
        // fail closed without a session, then enforce the level gate
        // against the target user inside `user_delete_by_id`.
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
            // Credential-first: `user` is an IDENTIFIER (UUID, email,
            // mobile, or external id — `resolve_admin`), resolved here and
            // the lifecycle acted on BY ID.
            let outcome = match tenant.resolve_admin(&body.identifier).await {
                Ok(target) => tenant.user_delete_by_id(&caller, target.id).await,
                Err(e) => Err(e),
            };
            match outcome {
                Ok(_) => {
                    let resp = ApiResponse::ok(());
                    res.status_code(StatusCode::OK);
                    res.render(Json(resp));
                    return;
                }
                Err(e) => {
                    crate::utils::render_admin_error(res, e);
                    return;
                }
            }
        }
    };
    let err = ApiProblem::validation_error("Failed to parse request body");
    res.status_code(StatusCode::BAD_REQUEST);
    res.render(Json(err))
}

#[endpoint(
    summary = "Remove the user specified in JWT",
    responses(
        (status_code = 200, description = "Success", body = ApiResponse<()>),
        (status_code = 400, description = "Bad request", body = ApiProblem)
    )
)]
pub async fn delete_self(req: &mut Request, depot: &mut Depot, res: &mut Response) {
    let caller = match crate::utils::caller_from_depot(depot) {
        Some(c) => c,
        None => {
            res.status_code(StatusCode::UNAUTHORIZED);
            res.render(Json(ApiProblem::unauthorized()));
            return;
        }
    };
    // Credential-first: the session's own UUID identifies the caller — the
    // transitional username claim is empty for nameless accounts.
    let user_id = match &caller {
        crate::role::Caller::Jwt(data) => match uuid::Uuid::parse_str(&data.user) {
            Ok(id) => id,
            Err(_) => {
                res.status_code(StatusCode::UNAUTHORIZED);
                res.render(Json(ApiProblem::unauthorized()));
                return;
            }
        },
        _ => {
            res.status_code(StatusCode::UNAUTHORIZED);
            res.render(Json(ApiProblem::unauthorized()));
            return;
        }
    };
    crate::audit::record_target_detail(res, "user", &user_id.to_string(), "self delete");
    let state = depot.get_typed_mut::<crate::server::ServerState>().unwrap();
    let domain = crate::utils::get_domain(req, state).unwrap_or("");
    if let Some(mut tenant) = state.storage.tenant_by_domain(domain) {
        // self-deletion is identity-checked, not level-gated.
        match tenant.user_delete_self_by_id(&caller, user_id).await {
            Ok(_) => {
                let resp = ApiResponse::ok(());
                res.status_code(StatusCode::OK);
                res.render(Json(resp));
                return;
            }
            Err(e) => {
                crate::utils::render_admin_error(res, e);
                return;
            }
        }
    }

    let err = ApiProblem::validation_error("Failed to parse request body");
    res.status_code(StatusCode::BAD_REQUEST);
    res.render(Json(err))
}

#[derive(Deserialize, ToSchema)]
pub struct ActivateUser {
    /// Target identifier: UUID, email, mobile, or external id.
    pub identifier: String,
    pub active: bool,
}

#[endpoint(
    summary = "Activate/deactivate a user",
    request_body = ActivateUser,
    responses(
        (status_code = 200, description = "Success", body = ApiResponse<()>),
        (status_code = 400, description = "Bad request", body = ApiProblem),
        (status_code = 401, description = "No verified session", body = ApiProblem),
        (status_code = 403, description = "Level gate refused the target user", body = ApiProblem)
    )
)]
pub async fn activate_user(req: &mut Request, depot: &mut Depot, res: &mut Response) {
    if let Some(body) = extract::<ActivateUser>(req, None).await {
        // fail closed without a session, then enforce the level gate
        // against the target user inside `user_activate_by_id`/`user_deactivate_by_id`.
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
            // Credential-first: the target is an IDENTIFIER (`resolve_admin`)
            // — resolved ONCE, for the audit diff and the by-id lifecycle.
            // G-166: read the prior active flag so the trail captures the
            // full active=true->false (or reverse) transition, not just the
            // requested value; an absent target user records no diff.
            let target = tenant.resolve_admin(&body.identifier).await.ok();
            let before = target.as_ref().map(|u| u.active).unwrap_or(body.active);
            crate::audit::record_target_full(
                res,
                "user",
                &body.identifier,
                &format!("active={}", body.active),
                &format!("active={before}"),
                &format!("active={}", body.active),
            );
            let outcome = match target {
                Some(t) => {
                    if body.active {
                        tenant.user_activate_by_id(&caller, t.id).await
                    } else {
                        tenant.user_deactivate_by_id(&caller, t.id).await
                    }
                }
                None => Err(anyhow::anyhow!("user '{}' not found", body.identifier)),
            };
            match outcome {
                Ok(_) => {
                    let resp = ApiResponse::ok(());
                    res.status_code(StatusCode::OK);
                    res.render(Json(resp));
                    return;
                }
                Err(e) => {
                    crate::utils::render_admin_error(res, e);
                    return;
                }
            }
        }
    };
    let err = ApiProblem::validation_error("Failed to parse request body");
    res.status_code(StatusCode::BAD_REQUEST);
    res.render(Json(err))
}

#[derive(Deserialize, ToSchema)]
pub struct ActivateSelf {
    pub active: bool,
}

#[endpoint(
    summary = "Activate/deactivate the user specified in JWT",
    request_body = ActivateSelf,
    responses(
        (status_code = 200, description = "Success", body = ApiResponse<()>),
        (status_code = 400, description = "Bad request", body = ApiProblem)
    )
)]
pub async fn activate_self(req: &mut Request, depot: &mut Depot, res: &mut Response) {
    let caller = match crate::utils::caller_from_depot(depot) {
        Some(c) => c,
        None => {
            res.status_code(StatusCode::UNAUTHORIZED);
            res.render(Json(ApiProblem::unauthorized()));
            return;
        }
    };
    // Credential-first: the session's own UUID identifies the caller — the
    // transitional username claim is empty for nameless accounts.
    let user_id = match &caller {
        crate::role::Caller::Jwt(data) => match uuid::Uuid::parse_str(&data.user) {
            Ok(id) => id,
            Err(_) => {
                res.status_code(StatusCode::UNAUTHORIZED);
                res.render(Json(ApiProblem::unauthorized()));
                return;
            }
        },
        _ => {
            res.status_code(StatusCode::UNAUTHORIZED);
            res.render(Json(ApiProblem::unauthorized()));
            return;
        }
    };

    {
        if let Some(body) = extract::<ActivateSelf>(req, None).await {
            crate::audit::record_target_detail(
                res,
                "user",
                &user_id.to_string(),
                &format!("self active={}", body.active),
            );
            let state = depot.get_typed_mut::<crate::server::ServerState>().unwrap();
            let domain = crate::utils::get_domain(req, state).unwrap_or("");
            if let Some(mut tenant) = state.storage.tenant_by_domain(domain) {
                if body.active {
                    // token verification is stateless by design, so a
                    // deactivated user's session stays valid until the token
                    // naturally expires. During that window they must not be
                    // able to undo an admin deactivation — re-activation is
                    // admin-only (`user/activate`). Self-DEactivation below
                    // stays allowed. Reading the user record here is fine:
                    // this endpoint is the central authority, unlike the
                    // distributed token-verification path.
                    if let Ok(user) = tenant.user_by_id(user_id).await
                        && !user.active
                    {
                        let err = ApiProblem::validation_error("Account is deactivated");
                        res.status_code(StatusCode::BAD_REQUEST);
                        res.render(Json(err));
                        return;
                    }
                    // self-activation is identity-checked, not
                    // level-gated.
                    if tenant
                        .user_activate_self_by_id(&caller, user_id)
                        .await
                        .is_ok()
                    {
                        let resp = ApiResponse::ok(());
                        res.status_code(StatusCode::OK);
                        res.render(Json(resp));
                        return;
                    }
                } else {
                    if tenant
                        .user_deactivate_self_by_id(&caller, user_id)
                        .await
                        .is_ok()
                    {
                        let resp = ApiResponse::ok(());
                        res.status_code(StatusCode::OK);
                        res.render(Json(resp));
                        return;
                    }
                }
            }
        }
    }
    let err = ApiProblem::validation_error("Failed to parse request body");
    res.status_code(StatusCode::BAD_REQUEST);
    res.render(Json(err))
}

#[derive(Deserialize, ToSchema)]
pub struct AddRole {
    /// Target identifier: UUID, email, mobile, or external id.
    pub identifier: String,
    pub role: String,
}

#[endpoint(
    summary = "Add role to the user",
    request_body = AddRole,
    responses(
        (status_code = 200, description = "Success", body = ApiResponse<()>),
        (status_code = 400, description = "Bad request", body = ApiProblem),
        (status_code = 403, description = "Level gate refused the role", body = ApiProblem)
    )
)]
pub async fn add_role(req: &mut Request, depot: &mut Depot, res: &mut Response) {
    if let Some(body) = extract::<AddRole>(req, None).await {
        crate::audit::record_target_detail(
            res,
            "user",
            &body.identifier,
            &format!("grant role={}", body.role),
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
            // Credential-first: identifier target (`resolve_admin`), granted BY ID.
            let outcome = match tenant.resolve_admin(&body.identifier).await {
                Ok(target) => {
                    tenant
                        .user_add_role_by_id(&caller, target.id, &body.role)
                        .await
                }
                Err(e) => Err(e),
            };
            match outcome {
                Ok(_) => {
                    let resp = ApiResponse::ok(());
                    res.status_code(StatusCode::OK);
                    res.render(Json(resp));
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

#[derive(Deserialize, ToSchema)]
pub struct RemoveRole {
    /// Target identifier: UUID, email, mobile, or external id.
    pub identifier: String,
    pub role: String,
}

#[endpoint(
    summary = "Remove role from the user",
    request_body = RemoveRole,
    responses(
        (status_code = 200, description = "Success", body = ApiResponse<()>),
        (status_code = 400, description = "Bad request", body = ApiProblem),
        (status_code = 403, description = "Level gate refused the role", body = ApiProblem)
    )
)]
pub async fn remove_role(req: &mut Request, depot: &mut Depot, res: &mut Response) {
    if let Some(body) = extract::<RemoveRole>(req, None).await {
        crate::audit::record_target_detail(
            res,
            "user",
            &body.identifier,
            &format!("revoke role={}", body.role),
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
            // Credential-first: identifier target (`resolve_admin`), revoked BY ID.
            let outcome = match tenant.resolve_admin(&body.identifier).await {
                Ok(target) => {
                    tenant
                        .user_del_role_by_id(&caller, target.id, &body.role)
                        .await
                }
                Err(e) => Err(e),
            };
            match outcome {
                Ok(_) => {
                    let resp = ApiResponse::ok(());
                    res.status_code(StatusCode::OK);
                    res.render(Json(resp));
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

#[derive(Deserialize, ToSchema)]
pub struct UserRoleRequest {
    /// Target identifier: UUID, email, mobile, or external id.
    pub identifier: String,
}

#[endpoint(
    summary = "List all roles of the user",
    // Declared as a QUERY parameter, not request_body: this is a GET
    // route, and a GET-with-body spec generates SDK functions that throw
    // in browsers (fetch forbids GET bodies). `extract` merges the query,
    // so the handler is unchanged.
    parameters(
        ("identifier" = String, Query, description = "Target identifier: UUID, email, mobile, or external id"),
    ),
    responses(
        (status_code = 200, description = "Success", body = ApiResponse<Vec<String>>),
        (status_code = 400, description = "Bad request", body = ApiProblem)
    )
)]
pub async fn user_roles(req: &mut Request, depot: &mut Depot, res: &mut Response) {
    if let Some(body) = extract::<UserRoleRequest>(req, None).await {
        let state = depot.get_typed_mut::<crate::server::ServerState>().unwrap();
        let domain = crate::utils::get_domain(req, state).unwrap_or("");
        if let Some(mut tenant) = state.storage.tenant_by_domain(domain)
            && let Ok(user) = tenant.resolve_admin(&body.identifier).await
            && let Ok(data) = tenant.user_roles(user.id).await
        {
            let resp = ApiResponse::ok(data.iter().map(|r| r.id.clone()).collect::<Vec<_>>());
            res.status_code(StatusCode::OK);
            res.render(Json(resp));
            return;
        }
    }
    let err = ApiProblem::validation_error("Failed to parse request body");
    res.status_code(StatusCode::BAD_REQUEST);
    res.render(Json(err))
}

// ── Tenant default-role set for new users ────────────────────────────────────
// The `tenant_records.default_roles` column: the role set every newly
// provisioned account (self-signup via any factor, SCIM user provisioning)
// lands on. Replaces the historical hardcoded `guest` floor, so an admin no
// longer has to edit each fresh account by hand. Admin-gated like the rest of
// the in-tenant surface; the setter validates names and the R1 level gate.

#[derive(Debug, Serialize, Deserialize, ToSchema)]
pub struct DefaultRolesConfig {
    /// Role names granted to every newly provisioned account. An empty list
    /// provisions role-less accounts. Names must exist on the tenant and each
    /// must be strictly below the caller's role level (R1 gate) — the same
    /// rules as `user/add_role`. Duplicates are collapsed on save.
    pub default_roles: Vec<String>,
}

#[endpoint(
    summary = "Read the tenant default-role set for new users",
    responses(
        (status_code = 200, description = "Current default-role set", body = ApiResponse<Vec<String>>),
        (status_code = 400, description = "Bad request", body = ApiProblem)
    )
)]
pub async fn default_roles(req: &mut Request, depot: &mut Depot, res: &mut Response) {
    let state = depot
        .get_typed_mut::<crate::server::ServerState>()
        .expect("ServerState not found");
    let domain = crate::utils::get_domain(req, state).unwrap_or("");
    let Some(mut tenant) = state.storage.tenant_by_domain(domain) else {
        res.status_code(StatusCode::BAD_REQUEST);
        res.render(Json(ApiProblem::not_found("Unknown domain")));
        return;
    };
    let cfg = tenant.default_roles().await;
    res.status_code(StatusCode::OK);
    res.render(Json(ApiResponse::ok(cfg)));
}

#[endpoint(
    summary = "Update the tenant default-role set for new users",
    request_body = DefaultRolesConfig,
    responses(
        (status_code = 200, description = "Default-role set updated", body = ApiResponse<()>),
        (status_code = 400, description = "Bad request", body = ApiProblem),
        (status_code = 403, description = "Level gate refused a role", body = ApiProblem)
    )
)]
pub async fn set_default_roles(req: &mut Request, depot: &mut Depot, res: &mut Response) {
    let Some(body) = extract::<DefaultRolesConfig>(req, None).await else {
        res.status_code(StatusCode::BAD_REQUEST);
        res.render(Json(ApiProblem::validation_error(
            "Failed to parse request body",
        )));
        return;
    };
    let caller = match crate::utils::caller_from_depot(depot) {
        Some(c) => c,
        None => {
            res.status_code(StatusCode::UNAUTHORIZED);
            res.render(Json(ApiProblem::unauthorized()));
            return;
        }
    };
    let state = depot
        .get_typed_mut::<crate::server::ServerState>()
        .expect("ServerState not found");
    let domain = crate::utils::get_domain(req, state).unwrap_or("");
    let Some(mut tenant) = state.storage.tenant_by_domain(domain) else {
        res.status_code(StatusCode::BAD_REQUEST);
        res.render(Json(ApiProblem::not_found("Unknown domain")));
        return;
    };
    if let Err(e) = tenant.set_default_roles(&caller, &body.default_roles).await {
        crate::utils::render_admin_error(res, e);
        return;
    }
    res.status_code(StatusCode::OK);
    res.render(Json(ApiResponse::ok(())));
}

#[cfg(all(test, janux_internal_tests))]
mod tests {
    use super::*;
    use crate::db::{JwtData, JwtVerify};
    use salvo::test::ResponseExt;
    use std::collections::HashSet;
    use std::sync::LazyLock;

    const DOMAIN: &str = "localhost";

    /// The revocation store is a process-wide singleton, so all tests share
    /// one backing directory that must outlive every individual test's
    /// TempDir (same pattern as the totp.rs/oidc.rs endpoint tests).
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

    /// In-process tenant with one active user.
    async fn user_test_env() -> (crate::server::ServerState, tempfile::TempDir) {
        init_revocation_store().await;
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
            tenant.user_create("alice").await.expect("user");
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

    /// Stands in for the `protect` hoop's outcome: an authenticated session
    /// for `alice` already injected into the depot. Because verification is
    /// stateless, this session stays "valid" even after alice is deactivated
    /// — exactly the window the handler guard must close.
    #[handler]
    async fn inject_alice_session(
        req: &mut Request,
        depot: &mut Depot,
        res: &mut Response,
        ctrl: &mut FlowCtrl,
    ) {
        let user_id = {
            let state = depot
                .get_typed_mut::<crate::server::ServerState>()
                .expect("ServerState");
            let mut tenant = state.storage.tenant_by_domain(DOMAIN).expect("tenant");
            tenant.user("alice").await.expect("alice").id.to_string()
        };
        depot.insert_typed(JwtVerify {
            can_access: true,
            jwt_data: JwtData {
                user: user_id,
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
            auth_time: None,
        });
        ctrl.call_next(req, depot, res).await;
    }

    fn activate_self_service(state: crate::server::ServerState) -> Service {
        Service::new(
            Router::new().hoop(salvo::affix_state::inject(state)).push(
                Router::with_path("user/activate/self")
                    .hoop(inject_alice_session)
                    .post(activate_self),
            ),
        )
    }

    async fn post_activate_self(service: &Service, active: bool) -> StatusCode {
        let res = salvo::test::TestClient::post("http://localhost/user/activate/self")
            .add_header("Host", DOMAIN, true)
            .json(&serde_json::json!({ "active": active }))
            .send(service)
            .await;
        res.status_code.expect("status code")
    }

    async fn alice_active(state: &crate::server::ServerState) -> bool {
        state
            .storage
            .tenant_by_domain(DOMAIN)
            .expect("tenant")
            .user("alice")
            .await
            .expect("user")
            .active
    }

    /// verification is stateless, so a deactivated user's session stays
    /// valid until expiry; during that window they must not be able to undo
    /// an admin deactivation. Re-activation is admin-only (`user/activate`).
    #[tokio::test]
    async fn deactivated_user_cannot_reactivate_themselves() {
        let (state, _tmp) = user_test_env().await;
        {
            let mut tenant = state.storage.tenant_by_domain(DOMAIN).expect("tenant");
            let target = tenant.user("alice").await.expect("alice");
            tenant
                .user_deactivate_by_id(&crate::role::Caller::Bootstrap, target.id)
                .await
                .expect("deactivate");
        }
        let service = activate_self_service(state.clone());

        let status = post_activate_self(&service, true).await;
        assert_eq!(
            status,
            StatusCode::BAD_REQUEST,
            "self-reactivation of a deactivated account must be refused"
        );
        assert!(
            !alice_active(&state).await,
            "the account must remain deactivated"
        );
    }

    /// Self-DEactivation stays allowed for an active user.
    #[tokio::test]
    async fn active_user_can_still_self_deactivate() {
        let (state, _tmp) = user_test_env().await;
        let service = activate_self_service(state.clone());

        let status = post_activate_self(&service, false).await;
        assert_eq!(status, StatusCode::OK);
        assert!(!alice_active(&state).await);
    }

    /// An already-active user's no-op activation still succeeds.
    #[tokio::test]
    async fn active_user_self_activation_is_a_noop_success() {
        let (state, _tmp) = user_test_env().await;
        let service = activate_self_service(state.clone());

        let status = post_activate_self(&service, true).await;
        assert_eq!(status, StatusCode::OK);
        assert!(alice_active(&state).await);
    }

    // ── handler-level level gate ──────────────────────────────────────
    //
    // The `protect` hoop is stood in for by injecting the session directly
    // (same pattern as the tests above); full HTTP assertions through
    // `protect` remain blocked on the placeholder token.

    /// Tenant with the builtin catalog, `alice` (no role) and `bob` holding
    /// `admin` — pre-granted via Bootstrap so revocation tests have a target.
    async fn role_admin_env() -> (crate::server::ServerState, tempfile::TempDir) {
        init_revocation_store().await;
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
            let bootstrap = crate::role::Caller::Bootstrap;
            for (name, _) in crate::role::BUILTIN_ROLES {
                tenant
                    .role_create(&bootstrap, name, 0)
                    .await
                    .expect("builtin role");
            }
            tenant.user_create("alice").await.expect("user");
            tenant.user_create("bob").await.expect("user");
            tenant.user_create("dave").await.expect("user");
            tenant
                .user_add_role(&bootstrap, "alice", "admin")
                .await
                .expect("grant");
            tenant
                .user_add_role(&bootstrap, "bob", "admin")
                .await
                .expect("grant");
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

    macro_rules! session_injector {
        ($name:ident, $user:expr, [$($role:expr),+]) => {
            #[handler]
            async fn $name(
                req: &mut Request,
                depot: &mut Depot,
                res: &mut Response,
                ctrl: &mut FlowCtrl,
            ) {
                let user_id = {
                    let state = depot
                        .get_typed_mut::<crate::server::ServerState>()
                        .expect("ServerState");
                    let mut tenant = state.storage.tenant_by_domain(DOMAIN).expect("tenant");
 // Level-gate tests inject sessions for users that were
 // never created; fall back to a nil id there — only the
 // self-service tests rely on a real uuid match.
                    tenant
                        .user($user)
                        .await
                        .map(|u| u.id.to_string())
                        .unwrap_or_else(|_| uuid::Uuid::nil().to_string())
                };
                depot.insert_typed(JwtVerify {
                    can_access: true,
                    jwt_data: JwtData {
                        user: user_id,
                        username: $user.to_string(),
                        domain: DOMAIN.to_string(),
                        mfa: HashSet::new(),
                        roles: HashSet::from([$($role.to_string()),+]),
                        groups: Vec::new(),
                        typ: None,
                        scope: None,
                        jti: None,
                        client_id: None,
                    },
                    expect_mfa: false,
                    domain: DOMAIN.to_string(),
                    auth_time: None,
                });
                ctrl.call_next(req, depot, res).await;
            }
        };
    }

    session_injector!(inject_admin_session, "alice", ["admin"]);
    session_injector!(inject_root_session, "carol", ["root", "admin", "user"]);

    /// The six role-administration endpoints behind one injected session
    /// (the parent hoop applies to every pushed child route).
    fn role_admin_service<H: salvo::Handler + 'static>(
        state: crate::server::ServerState,
        injector: H,
    ) -> Service {
        Service::new(
            Router::new()
                .hoop(salvo::affix_state::inject(state))
                .hoop(injector)
                .push(Router::with_path("user/add_role").post(add_role))
                .push(Router::with_path("user/remove_role").post(remove_role))
                .push(Router::with_path("role/create").post(crate::role::add_role))
                .push(Router::with_path("role/delete").post(crate::role::delete_role))
                .push(Router::with_path("policy/create").post(crate::policy::add_policy))
                .push(Router::with_path("policy/delete").post(crate::policy::delete_policy)),
        )
    }

    async fn post_json(service: &Service, path: &str, body: serde_json::Value) -> StatusCode {
        let res = salvo::test::TestClient::post(format!("http://localhost/{path}"))
            .add_header("Host", DOMAIN, true)
            .json(&body)
            .send(service)
            .await;
        res.status_code.expect("status code")
    }

    /// E1/E2: an admin cannot grant `admin` or `root` — not to others, not
    /// to itself. This is the original attack at the endpoint level.
    #[tokio::test]
    async fn add_role_denies_escalation() {
        let (state, _tmp) = role_admin_env().await;
        let service = role_admin_service(state, inject_admin_session);

        let status = post_json(
            &service,
            "user/add_role",
            serde_json::json!({ "identifier": "alice", "role": "root" }),
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN, "admin cannot grant root");

        let status = post_json(
            &service,
            "user/add_role",
            serde_json::json!({ "identifier": "alice", "role": "admin" }),
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN, "admin cannot grant admin");
    }

    /// Downward grants succeed (200) and land in the DB.
    #[tokio::test]
    async fn add_role_allows_downward_grant() {
        let (state, _tmp) = role_admin_env().await;
        let service = role_admin_service(state.clone(), inject_admin_session);

        let status = post_json(
            &service,
            "user/add_role",
            serde_json::json!({ "identifier": "bob", "role": "guest" }),
        )
        .await;
        assert_eq!(status, StatusCode::OK);

        let mut tenant = state.storage.tenant_by_domain(DOMAIN).expect("tenant");
        let bob = tenant.user("bob").await.expect("bob");
        let roles: Vec<String> = tenant
            .user_roles(bob.id)
            .await
            .expect("roles")
            .into_iter()
            .map(|r| r.id)
            .collect();
        assert!(roles.contains(&"guest".to_string()), "grant must persist");
    }

    /// E7: root delegates tenant admins.
    #[tokio::test]
    async fn add_role_root_grants_admin() {
        let (state, _tmp) = role_admin_env().await;
        let service = role_admin_service(state.clone(), inject_root_session);

        let status = post_json(
            &service,
            "user/add_role",
            serde_json::json!({ "identifier": "dave", "role": "admin" }),
        )
        .await;
        assert_eq!(status, StatusCode::OK);

        let mut tenant = state.storage.tenant_by_domain(DOMAIN).expect("tenant");
        let dave = tenant.user("dave").await.expect("dave");
        let roles: Vec<String> = tenant
            .user_roles(dave.id)
            .await
            .expect("roles")
            .into_iter()
            .map(|r| r.id)
            .collect();
        assert!(roles.contains(&"admin".to_string()), "grant must persist");
    }

    /// R2 at the endpoint level: admin cannot strip a peer's admin role.
    #[tokio::test]
    async fn remove_role_denies_peer_revocation() {
        let (state, _tmp) = role_admin_env().await;
        let service = role_admin_service(state, inject_admin_session);

        let status = post_json(
            &service,
            "user/remove_role",
            serde_json::json!({ "identifier": "bob", "role": "admin" }),
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN, "peer revocation refused");
    }

    /// R3 at the endpoint level: level bounds, reserved names, conflicts.
    #[tokio::test]
    async fn role_create_enforces_the_level_gate() {
        let (state, _tmp) = role_admin_env().await;
        let service = role_admin_service(state, inject_admin_session);

        let status = post_json(
            &service,
            "role/create",
            serde_json::json!({ "name": "support", "level": 30 }),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "30 < 80");

        let status = post_json(
            &service,
            "role/create",
            serde_json::json!({ "name": "ops", "level": 80 }),
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN, "not at own level");

        let status = post_json(
            &service,
            "role/create",
            serde_json::json!({ "name": "admin", "level": 1 }),
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN, "builtin names reserved");

        let status = post_json(
            &service,
            "role/create",
            serde_json::json!({ "name": "support", "level": 30 }),
        )
        .await;
        assert_eq!(status, StatusCode::CONFLICT, "duplicate name conflicts");
    }

    /// R4 at the endpoint level: builtin roles are undeletable.
    #[tokio::test]
    async fn role_delete_refuses_builtin_roles() {
        let (state, _tmp) = role_admin_env().await;
        let service = role_admin_service(state, inject_admin_session);

        let status = post_json(
            &service,
            "role/delete",
            serde_json::json!({ "name": "user" }),
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN);
    }

    /// R5 at the endpoint level: policy writes for own/superior roles refused.
    #[tokio::test]
    async fn policy_create_denies_own_and_superior_roles() {
        let (state, _tmp) = role_admin_env().await;
        let service = role_admin_service(state, inject_admin_session);
        let policy = |resource: &str, role: &str| {
            serde_json::json!({
                "domain": DOMAIN,
                "resource": resource,
                "action": null,
                "role": role,
                "source": "Nothing",
                "target": "Nothing",
                "mfa": false,
                "allowed": true
            })
        };

        let status = post_json(
            &service,
            "policy/create",
            policy("/api/v1/admin/tenant/delete", "admin"),
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN, "own role refused");

        let status = post_json(
            &service,
            "policy/create",
            policy("/api/v1/admin/tenant/delete", "root"),
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN, "superior role refused");

        let status = post_json(
            &service,
            "policy/create",
            policy("/api/v1/admin/user/list", "user"),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "downward policy write succeeds");
    }

    /// R6 at the endpoint level: policy deletion is bounded the same way.
    #[tokio::test]
    async fn policy_delete_denies_own_role() {
        let (state, _tmp) = role_admin_env().await;
        let service = role_admin_service(state, inject_admin_session);

        let status = post_json(
            &service,
            "policy/delete",
            serde_json::json!({
                "domain": DOMAIN,
                "resource": "/api/v1/admin/user/add_role",
                "action": null,
                "role": "admin"
            }),
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN);
    }

    /// the policy domain is the one resolved from the request `Host`,
    /// never the client-supplied body field — a forged `domain` cannot write
    /// or delete policies for another domain served by the same tenant.
    #[tokio::test]
    async fn policy_write_uses_resolved_domain_not_body() {
        let (state, _tmp) = role_admin_env().await;
        const OTHER: &str = "other.localhost";
        const SIBLING_RESOURCE: &str = "/api/v1/app/sibling";
        const RESOURCE: &str = "/api/v1/app/g56";

        state
            .storage
            .add_domain(OTHER, "test-tenant")
            .await
            .expect("second domain");
        {
            let mut tenant = state.storage.tenant_by_domain(OTHER).expect("tenant");
            tenant
                .policy_create(
                    &crate::role::Caller::Bootstrap,
                    OTHER,
                    None,
                    SIBLING_RESOURCE,
                    "user",
                    &crate::policy::SourceResolver::Nothing,
                    &crate::policy::TargetResolver::Nothing,
                    false,
                    true,
                )
                .await
                .expect("seed sibling policy");
        }

        let service = role_admin_service(state.clone(), inject_admin_session);

        let status = post_json(
            &service,
            "policy/create",
            serde_json::json!({
                "domain": OTHER,
                "resource": RESOURCE,
                "action": null,
                "role": "user",
                "source": "Nothing",
                "target": "Nothing",
                "mfa": false,
                "allowed": true
            }),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "downward write succeeds");

        // `tenant_by_domain` returns a DashMap guard — drop it before the
        // next request so the handler can take it.
        {
            let mut tenant = state.storage.tenant_by_domain(DOMAIN).expect("tenant");
            let stored: Vec<_> = tenant
                .policies_page(crate::utils::MAX_PAGE_LIMIT, 0)
                .await
                .expect("policies")
                .items
                .into_iter()
                .filter(|p| p.resource == RESOURCE)
                .collect();
            assert_eq!(stored.len(), 1, "policy lands in the resolved domain");
            assert_eq!(
                stored[0].domain_id, DOMAIN,
                "domain must come from the resolved host, not the body"
            );
        }

        let status = post_json(
            &service,
            "policy/delete",
            serde_json::json!({
                "domain": OTHER,
                "resource": SIBLING_RESOURCE,
                "action": null,
                "role": "user"
            }),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        {
            let mut tenant = state.storage.tenant_by_domain(OTHER).expect("tenant");
            assert!(
                tenant
                    .policies_page(crate::utils::MAX_PAGE_LIMIT, 0)
                    .await
                    .expect("policies")
                    .items
                    .iter()
                    .any(|p| p.resource == SIBLING_RESOURCE),
                "forged-domain delete must not reach the sibling domain's policy"
            );
        }

        let status = post_json(
            &service,
            "policy/delete",
            serde_json::json!({
                "domain": OTHER,
                "resource": RESOURCE,
                "action": null,
                "role": "user"
            }),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        {
            let mut tenant = state.storage.tenant_by_domain(DOMAIN).expect("tenant");
            assert!(
                !tenant
                    .policies_page(crate::utils::MAX_PAGE_LIMIT, 0)
                    .await
                    .expect("policies")
                    .items
                    .iter()
                    .any(|p| p.resource == RESOURCE),
                "delete is confined to the resolved domain and removes it"
            );
        }
    }

    /// Fail-closed: without an injected session the handlers return 401.
    #[tokio::test]
    async fn role_admin_handlers_fail_closed_without_session() {
        let (state, _tmp) = role_admin_env().await;
        let service = Service::new(
            Router::new()
                .hoop(salvo::affix_state::inject(state))
                .push(Router::with_path("user/add_role").post(add_role)),
        );
        let status = post_json(
            &service,
            "user/add_role",
            serde_json::json!({ "identifier": "alice", "role": "guest" }),
        )
        .await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
    }

    // ── user lifecycle level gate ────────────────────────────────────

    session_injector!(inject_dave_session, "dave", ["user"]);

    /// The user-lifecycle endpoints behind one injected session.
    fn user_lifecycle_service<H: salvo::Handler + 'static>(
        state: crate::server::ServerState,
        injector: H,
    ) -> Service {
        Service::new(
            Router::new()
                .hoop(salvo::affix_state::inject(state))
                .hoop(injector)
                .push(Router::with_path("user/delete").post(delete_user))
                .push(Router::with_path("user/delete/self").post(delete_self))
                .push(Router::with_path("user/activate").post(activate_user)),
        )
    }

    /// Grant dave `root` via Bootstrap so an admin-ranked caller has a
    /// superior target to attack.
    async fn make_dave_root(state: &crate::server::ServerState) {
        let mut tenant = state.storage.tenant_by_domain(DOMAIN).expect("tenant");
        tenant
            .user_add_role(&crate::role::Caller::Bootstrap, "dave", "root")
            .await
            .expect("grant root");
    }

    async fn user_exists(state: &crate::server::ServerState, name: &str) -> bool {
        state
            .storage
            .tenant_by_domain(DOMAIN)
            .expect("tenant")
            .user(name)
            .await
            .is_ok()
    }

    /// The attack: a tenant admin deletes a user holding `root`,
    /// neutralizing the apex account. Must be refused, and the target must
    /// survive.
    #[tokio::test]
    async fn delete_user_denies_lower_ranked_caller() {
        let (state, _tmp) = role_admin_env().await;
        make_dave_root(&state).await;
        let service = user_lifecycle_service(state.clone(), inject_admin_session);

        let status = post_json(
            &service,
            "user/delete",
            serde_json::json!({ "identifier": "dave" }),
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        assert!(user_exists(&state, "dave").await, "target must survive");
    }

    /// Same attack via deactivation.
    #[tokio::test]
    async fn activate_user_denies_lower_ranked_caller() {
        let (state, _tmp) = role_admin_env().await;
        make_dave_root(&state).await;
        let service = user_lifecycle_service(state.clone(), inject_admin_session);

        let status = post_json(
            &service,
            "user/activate",
            serde_json::json!({ "identifier": "dave", "active": false }),
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        assert!(
            state
                .storage
                .tenant_by_domain(DOMAIN)
                .expect("tenant")
                .user("dave")
                .await
                .expect("dave")
                .active,
            "target must stay active"
        );
    }

    /// Peers are refused too — the comparison is strict.
    #[tokio::test]
    async fn lifecycle_denies_peer_caller() {
        let (state, _tmp) = role_admin_env().await;
        let service = user_lifecycle_service(state.clone(), inject_admin_session);

        // alice (admin) targets bob (admin).
        let status = post_json(
            &service,
            "user/activate",
            serde_json::json!({ "identifier": "bob", "active": false }),
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN);

        let status = post_json(
            &service,
            "user/delete",
            serde_json::json!({ "identifier": "bob" }),
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        assert!(user_exists(&state, "bob").await);
    }

    /// Downward lifecycle administration succeeds.
    #[tokio::test]
    async fn lifecycle_allows_higher_ranked_caller() {
        let (state, _tmp) = role_admin_env().await;
        let service = user_lifecycle_service(state.clone(), inject_root_session);

        // carol holds root; alice holds admin.
        let status = post_json(
            &service,
            "user/activate",
            serde_json::json!({ "identifier": "alice", "active": false }),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert!(
            !state
                .storage
                .tenant_by_domain(DOMAIN)
                .expect("tenant")
                .user("alice")
                .await
                .expect("alice")
                .active,
            "deactivation must persist"
        );

        let status = post_json(
            &service,
            "user/delete",
            serde_json::json!({ "identifier": "alice" }),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert!(!user_exists(&state, "alice").await, "delete must persist");
    }

    /// A target with no roles has no level — any ranked caller outranks it.
    #[tokio::test]
    async fn lifecycle_allows_unranked_target() {
        let (state, _tmp) = role_admin_env().await;
        let service = user_lifecycle_service(state.clone(), inject_admin_session);

        let status = post_json(
            &service,
            "user/delete",
            serde_json::json!({ "identifier": "dave" }),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert!(!user_exists(&state, "dave").await);
    }

    /// Self-deletion stays available to any ranked user — the identity
    /// path, not the level gate.
    #[tokio::test]
    async fn delete_self_still_works_for_ranked_user() {
        let (state, _tmp) = role_admin_env().await;
        let service = user_lifecycle_service(state.clone(), inject_dave_session);

        let status = post_json(
            &service,
            "user/delete/self",
            serde_json::json!({ "identifier": "dave" }),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert!(!user_exists(&state, "dave").await);
    }

    /// Fail-closed: the lifecycle endpoints return 401 without a session.
    #[tokio::test]
    async fn lifecycle_handlers_fail_closed_without_session() {
        let (state, _tmp) = role_admin_env().await;
        let service = Service::new(
            Router::new()
                .hoop(salvo::affix_state::inject(state.clone()))
                .push(Router::with_path("user/delete").post(delete_user))
                .push(Router::with_path("user/activate").post(activate_user)),
        );

        let status = post_json(
            &service,
            "user/delete",
            serde_json::json!({ "identifier": "dave" }),
        )
        .await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);

        let status = post_json(
            &service,
            "user/activate",
            serde_json::json!({ "identifier": "dave", "active": false }),
        )
        .await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
        assert!(user_exists(&state, "dave").await);
    }

    // ── regression H3: credential-removal endpoints join the ladder ────
    //
    // `email/remove`, `otp/remove`, `social/remove` and `totp/remove` took
    // a client-supplied `name` with no level gate, so any admin could strip
    // root's login factors/MFA. They must enforce `require_above_user`
    // exactly like `user_delete`.

    /// Tenant with the builtin catalog: alice+bob (admin), carol (root),
    /// dave (no role) — every ladder relation the gate must decide.
    async fn cred_remove_env() -> (crate::server::ServerState, tempfile::TempDir) {
        init_revocation_store().await;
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
            let bootstrap = crate::role::Caller::Bootstrap;
            for (name, _) in crate::role::BUILTIN_ROLES {
                tenant
                    .role_create(&bootstrap, name, 0)
                    .await
                    .expect("builtin role");
            }
            for user in ["alice", "bob", "carol", "dave"] {
                tenant.user_create(user).await.expect("user");
            }
            tenant
                .user_add_role(&bootstrap, "alice", "admin")
                .await
                .expect("grant");
            tenant
                .user_add_role(&bootstrap, "bob", "admin")
                .await
                .expect("grant");
            tenant
                .user_add_role(&bootstrap, "carol", "root")
                .await
                .expect("grant");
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

    /// The four credential-removal endpoints behind one injected session.
    fn cred_remove_service<H: salvo::Handler + 'static>(
        state: crate::server::ServerState,
        injector: H,
    ) -> Service {
        Service::new(
            Router::new()
                .hoop(salvo::affix_state::inject(state))
                .hoop(injector)
                .push(Router::with_path("email/remove").post(crate::email::remove))
                .push(Router::with_path("otp/remove").post(crate::otp::remove))
                .push(Router::with_path("social/remove").post(crate::social::remove))
                .push(Router::with_path("totp/remove").post(crate::totp::remove_totp)),
        )
    }

    /// The same four endpoints with no session hoop (fail-closed probe).
    fn cred_remove_service_anon(state: crate::server::ServerState) -> Service {
        Service::new(
            Router::new()
                .hoop(salvo::affix_state::inject(state))
                .push(Router::with_path("email/remove").post(crate::email::remove))
                .push(Router::with_path("otp/remove").post(crate::otp::remove))
                .push(Router::with_path("social/remove").post(crate::social::remove))
                .push(Router::with_path("totp/remove").post(crate::totp::remove_totp)),
        )
    }

    /// One removal call per endpoint against `target`; returns the four
    /// statuses (email, otp, social, totp) in order.
    async fn remove_all_four(service: &Service, target: &str) -> [(StatusCode, &'static str); 4] {
        [
            (
                post_json(service, "email/remove", serde_json::json!({ "identifier": target, "email": "x@example.com" })).await,
                "email/remove",
            ),
            (
                post_json(service, "otp/remove", serde_json::json!({ "identifier": target, "mobile": "13800000000" })).await,
                "otp/remove",
            ),
            (
                post_json(service, "social/remove", serde_json::json!({ "identifier": target, "provider": uuid::Uuid::new_v4().to_string(), "provider_user_id": "1" })).await,
                "social/remove",
            ),
            (
                post_json(service, "totp/remove", serde_json::json!({ "identifier": target, "totp": "work" })).await,
                "totp/remove",
            ),
        ]
    }

    /// The H3 attack: an admin strips ROOT's credentials/MFA — every
    /// endpoint must refuse with 403.
    #[tokio::test]
    async fn credential_removal_denies_admin_stripping_root() {
        let (state, _tmp) = cred_remove_env().await;
        let service = cred_remove_service(state, inject_admin_session);

        for (status, endpoint) in remove_all_four(&service, "carol").await {
            assert_eq!(
                status,
                StatusCode::FORBIDDEN,
                "admin must not strip root via {endpoint}"
            );
        }
    }

    /// Peers are refused (strict comparison, mirroring user_delete): an
    /// admin cannot neutralize a fellow admin.
    #[tokio::test]
    async fn credential_removal_denies_peer_admin() {
        let (state, _tmp) = cred_remove_env().await;
        let service = cred_remove_service(state, inject_admin_session);

        for (status, endpoint) in remove_all_four(&service, "bob").await {
            assert_eq!(
                status,
                StatusCode::FORBIDDEN,
                "admin must not strip a peer admin via {endpoint}"
            );
        }
    }

    /// Downward removals pass the gate (200 — the filtered delete of a
    /// nonexistent credential row is a no-op success, as before the fix).
    #[tokio::test]
    async fn credential_removal_allows_downward_target() {
        let (state, _tmp) = cred_remove_env().await;
        let service = cred_remove_service(state, inject_admin_session);

        for (status, endpoint) in remove_all_four(&service, "dave").await {
            assert_eq!(
                status,
                StatusCode::OK,
                "admin must be able to strip a roleless user via {endpoint}"
            );
        }
    }

    /// Root outranks admin: the ladder still allows upward management by
    /// the apex (guards against over-tightening the gate).
    #[tokio::test]
    async fn credential_removal_allows_root_over_admin() {
        let (state, _tmp) = cred_remove_env().await;
        let service = cred_remove_service(state, inject_root_session);

        for (status, endpoint) in remove_all_four(&service, "alice").await {
            assert_eq!(
                status,
                StatusCode::OK,
                "root must be able to strip an admin via {endpoint}"
            );
        }
    }

    /// No verified session → 401 on every endpoint (fail closed).
    #[tokio::test]
    async fn credential_removal_without_session_is_unauthorized() {
        let (state, _tmp) = cred_remove_env().await;
        let service = cred_remove_service_anon(state);

        for (status, endpoint) in remove_all_four(&service, "dave").await {
            assert_eq!(
                status,
                StatusCode::UNAUTHORIZED,
                "{endpoint} must fail closed without a session"
            );
        }
    }

    // ── G-140: credential *listing* is self-scoped; admin reaches any user ──
    //
    // `email/list` and `mobile/list` must let any authenticated
    // caller read its own credentials and an admin-tier caller read any
    // user's, while refusing a sub-admin caller that names a *different* user,
    // and fail closed with no session. The gate is `require_self_or_admin`,
    // the read-only sibling of `require_above_user` (which must never let a
    // peer act on a peer, so it cannot serve a read). `inject_dave_session`
    // (a `user`-role caller) is defined above in the user-lifecycle section.

    /// The two list endpoints behind one injected session.
    fn list_service<H: salvo::Handler + 'static>(
        state: crate::server::ServerState,
        injector: H,
    ) -> Service {
        Service::new(
            Router::new()
                .hoop(salvo::affix_state::inject(state))
                .hoop(injector)
                .push(Router::with_path("email/list").post(crate::email::list_emails))
                .push(Router::with_path("mobile/list").post(crate::otp::list_mobiles)),
        )
    }

    /// The same two endpoints with no session hoop (fail-closed probe).
    fn list_service_anon(state: crate::server::ServerState) -> Service {
        Service::new(
            Router::new()
                .hoop(salvo::affix_state::inject(state))
                .push(Router::with_path("email/list").post(crate::email::list_emails))
                .push(Router::with_path("mobile/list").post(crate::otp::list_mobiles)),
        )
    }

    /// POST a list request and return `(status, parsed JSON body)`.
    async fn post_list(
        service: &Service,
        path: &str,
        body: serde_json::Value,
    ) -> (StatusCode, serde_json::Value) {
        let mut res = salvo::test::TestClient::post(format!("http://localhost/{path}"))
            .add_header("Host", DOMAIN, true)
            .json(&body)
            .send(service)
            .await;
        let status = res.status_code.expect("status code");
        let s = res.take_string().await.unwrap_or_default();
        (status, serde_json::from_str(&s).unwrap_or_default())
    }

    /// A caller without the admin role reads its OWN credentials: omitted
    /// `name` resolves to the caller, and the read returns its address.
    #[tokio::test]
    async fn credential_listing_self_is_allowed_for_subadmin() {
        let (state, _tmp) = cred_remove_env().await;
        {
            let mut t = state.storage.tenant_by_domain(DOMAIN).expect("tenant");
            t.email_create("dave", "dave@example.com")
                .await
                .expect("email");
        }
        let service = list_service(state, inject_dave_session);
        let (status, body) = post_list(&service, "email/list", serde_json::json!({})).await;
        assert_eq!(status, StatusCode::OK, "a user must read its own list");
        let data = body["data"]["items"].as_array().expect("data array");
        let emails: Vec<&str> = data.iter().filter_map(|e| e["email"].as_str()).collect();
        assert!(
            emails.contains(&"dave@example.com"),
            "self list must contain the user's own address: {body}"
        );
    }

    /// A sub-admin naming a DIFFERENT user is refused on both endpoints.
    #[tokio::test]
    async fn credential_listing_denies_other_for_subadmin() {
        let (state, _tmp) = cred_remove_env().await;
        let service = list_service(state, inject_dave_session);
        for (status, endpoint) in [
            (
                post_json(
                    &service,
                    "email/list",
                    serde_json::json!({ "identifier": "alice" }),
                )
                .await,
                "email/list",
            ),
            (
                post_json(
                    &service,
                    "mobile/list",
                    serde_json::json!({ "identifier": "alice" }),
                )
                .await,
                "mobile/list",
            ),
        ] {
            assert_eq!(
                status,
                StatusCode::FORBIDDEN,
                "{endpoint} must refuse a sub-admin reading another user"
            );
        }
    }

    /// An admin-tier caller reaches another user's credentials (and the read
    /// returns that user's address, not the caller's).
    #[tokio::test]
    async fn credential_listing_admin_reaches_other() {
        let (state, _tmp) = cred_remove_env().await;
        {
            let mut t = state.storage.tenant_by_domain(DOMAIN).expect("tenant");
            t.email_create("bob", "bob@example.com")
                .await
                .expect("email");
        }
        let service = list_service(state, inject_admin_session);
        let (status, body) = post_list(
            &service,
            "email/list",
            serde_json::json!({ "identifier": "bob" }),
        )
        .await;
        assert_eq!(
            status,
            StatusCode::OK,
            "admin must read another user's list"
        );
        let data = body["data"]["items"].as_array().expect("data array");
        let emails: Vec<&str> = data.iter().filter_map(|e| e["email"].as_str()).collect();
        assert!(
            emails.contains(&"bob@example.com"),
            "admin list must contain the target's address: {body}"
        );
    }

    /// The apex role (root) reaches an admin's credentials too.
    #[tokio::test]
    async fn credential_listing_root_reaches_admin() {
        let (state, _tmp) = cred_remove_env().await;
        let service = list_service(state, inject_root_session);
        let status = post_json(
            &service,
            "email/list",
            serde_json::json!({ "identifier": "alice" }),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "root must read an admin's list");
    }

    /// No verified session → 401 on both endpoints (fail closed).
    #[tokio::test]
    async fn credential_listing_without_session_is_unauthorized() {
        let (state, _tmp) = cred_remove_env().await;
        let service = list_service_anon(state);
        for (status, endpoint) in [
            (
                post_json(&service, "email/list", serde_json::json!({})).await,
                "email/list",
            ),
            (
                post_json(&service, "mobile/list", serde_json::json!({})).await,
                "mobile/list",
            ),
        ] {
            assert_eq!(
                status,
                StatusCode::UNAUTHORIZED,
                "{endpoint} must fail closed without a session"
            );
        }
    }

    // ── pagination (G-113) ──────────────────────────────────────────────────

    /// `users_page` must apply limit/offset in the DB with a stable order,
    /// encapsulate the `limit + 1` probe, and tile the table into disjoint
    /// pages that follow `next_offset`.
    #[tokio::test]
    async fn users_page_walks_the_table_in_disjoint_pages() {
        let (state, _tmp) = user_test_env().await;
        {
            let mut tenant = state.storage.tenant_by_domain(DOMAIN).expect("tenant");
            for name in ["bob", "carol", "dave", "erin"] {
                tenant.user_create(name).await.expect("user created");
            }
            // 5 users total (alice + 4).
            let all = tenant.all_users().await.expect("all users");
            assert_eq!(all.len(), 5);

            // Walk pages of 2 by following next_offset; the probe row must
            // never leak into items.
            let p1 = tenant.users_page(2, 0).await.expect("p1");
            assert_eq!(p1.items.len(), 2);
            assert_eq!(p1.next_offset, Some(2));

            let p2 = tenant
                .users_page(2, p1.next_offset.unwrap())
                .await
                .expect("p2");
            assert_eq!(p2.items.len(), 2);
            assert_eq!(p2.next_offset, Some(4));

            let p3 = tenant
                .users_page(2, p2.next_offset.unwrap())
                .await
                .expect("p3");
            assert_eq!(p3.items.len(), 1, "last page is short");
            assert_eq!(p3.next_offset, None, "last page advertises no successor");

            // Ordered by id, so pages are disjoint and tile the table in a
            // deterministic sequence (no sort-both-sides masking).
            let tiled: Vec<String> = p1
                .items
                .into_iter()
                .chain(p2.items)
                .chain(p3.items)
                .map(|u| u.id.to_string())
                .collect();
            let mut expected: Vec<String> = all.into_iter().map(|u| u.id.to_string()).collect();
            let mut tiled_sorted = tiled.clone();
            tiled_sorted.sort();
            expected.sort();
            assert_eq!(tiled_sorted, expected, "pages must tile the whole table");
            assert_eq!(
                tiled.iter().collect::<std::collections::HashSet<_>>().len(),
                5,
                "no user may appear on two pages"
            );

            // Offset past the end yields an empty page, not an error.
            let empty = tenant.users_page(2, 100).await.expect("empty page");
            assert!(empty.items.is_empty());
            assert_eq!(empty.next_offset, None);
        }
    }

    // ── Credential-first resolution & derivation (credential-first-identity D2/D3) ──

    /// `resolve` dispatches on identifier shape — email, mobile and UUID all
    /// land on the same user; an unknown identifier resolves to nothing. The
    /// three charsets are disjoint, so this is one indexed lookup per call.
    #[tokio::test]
    async fn resolve_dispatches_on_identifier_shape() {
        let (state, _tmp) = user_test_env().await;
        let mut tenant = state.storage.tenant_by_domain(DOMAIN).expect("tenant");
        let alice = tenant.user("alice").await.expect("alice");
        tenant
            .email_create("alice", "alice@example.com")
            .await
            .expect("email attach");
        tenant
            .mobile_create("alice", "+12025551234")
            .await
            .expect("mobile attach");

        let by_email = tenant.resolve("alice@example.com").await.expect("by email");
        let by_mobile = tenant.resolve("+12025551234").await.expect("by mobile");
        let by_uuid = tenant
            .resolve(&alice.id.to_string())
            .await
            .expect("by uuid");
        assert_eq!(by_email.id, alice.id);
        assert_eq!(by_mobile.id, alice.id);
        assert_eq!(by_uuid.id, alice.id);

        // Unknown identifier resolves to nothing (fail-closed).
        assert!(tenant.resolve("nobody@example.com").await.is_err());
        assert!(
            tenant
                .resolve("00000000-0000-0000-0000-000000000000")
                .await
                .is_err()
        );
        assert!(tenant.resolve("+10000000000").await.is_err());
    }

    /// `get_username` derives the label from credentials: email beats mobile,
    /// mobile beats UUID; a credential-less user falls back to the UUID.
    /// Among several emails the oldest-by-`created_at` wins (asserted against
    /// the same ordering, tolerant of timestamp ties).
    #[tokio::test]
    async fn get_username_derives_from_credentials() {
        let (state, _tmp) = user_test_env().await;
        let mut tenant = state.storage.tenant_by_domain(DOMAIN).expect("tenant");

        // Email present → the email.
        let alice = tenant.user("alice").await.expect("alice");
        tenant
            .email_create("alice", "alice@example.com")
            .await
            .expect("email attach");
        assert_eq!(
            tenant.get_username(&alice).await,
            "alice@example.com",
            "email is the preferred label"
        );

        // Mobile only → the mobile.
        let bob = tenant.user_create("bob").await.expect("bob");
        tenant
            .mobile_create("bob", "+12025559876")
            .await
            .expect("mobile attach");
        assert_eq!(
            tenant.get_username(&bob).await,
            "+12025559876",
            "mobile is the label when there is no email"
        );

        // No credentials → the UUID.
        let carol = tenant.user_create("carol").await.expect("carol");
        assert_eq!(
            tenant.get_username(&carol).await,
            carol.id.to_string(),
            "UUID is the fallback label"
        );

        // Email beats mobile once an email exists.
        tenant
            .email_create("bob", "bob@example.com")
            .await
            .expect("email attach");
        assert_eq!(
            tenant.get_username(&bob).await,
            "bob@example.com",
            "email outranks mobile"
        );

        // Oldest email wins among several.
        let dave = tenant.user_create("dave").await.expect("dave");
        tenant
            .email_create("dave", "dave1@example.com")
            .await
            .expect("email1");
        tenant
            .email_create("dave", "dave2@example.com")
            .await
            .expect("email2");
        let mut emails = tenant.user_email(dave.id).await.expect("dave emails");
        emails.sort_by_key(|e| e.created_at);
        let min_ts = emails.first().expect("has emails").created_at;
        let oldest: std::collections::HashSet<String> = emails
            .iter()
            .filter(|e| e.created_at == min_ts)
            .map(|e| e.id.clone())
            .collect();
        let label = tenant.get_username(&dave).await;
        assert!(
            oldest.contains(&label),
            "label must be an oldest-by-created_at email, got {label}"
        );
    }

    /// Masking helpers (D4): keep just enough to recognize the credential
    /// without exposing it; short / malformed inputs degrade safely.
    #[test]
    fn mask_helpers_partial() {
        assert_eq!(mask_email("alice@corp.com"), "a***@corp.com");
        assert_eq!(mask_mobile("+15551234567"), "********4567");
        assert_eq!(mask_mobile("1234"), "****");
        assert_eq!(mask_email("no-at-sign"), "***");
    }

    // ── Step 2a: nameless signup + UUID-keyed primitives ──────────────────

    /// A nameless signup provisions an identity with `name = NULL` and lands
    /// it on the builtin `guest` floor — granted by id, no name involved.
    #[tokio::test]
    async fn signup_provision_nameless_creates_guest_identity() {
        let (state, _tmp) = user_test_env().await;
        let mut tenant = state.storage.tenant_by_domain(DOMAIN).expect("tenant");
        let bootstrap = crate::role::Caller::Bootstrap;
        for (name, _) in crate::role::BUILTIN_ROLES {
            tenant
                .role_create(&bootstrap, name, 0)
                .await
                .expect("builtin role");
        }
        let user = tenant
            .signup_provision_nameless()
            .await
            .expect("nameless signup");
        assert!(
            user.external_id.is_none(),
            "the account carries no external id"
        );
        let roles = tenant.user_roles(user.id).await.expect("roles");
        let names: Vec<&str> = roles.iter().map(|r| r.id.as_str()).collect();
        assert_eq!(names, vec!["guest"], "nameless signup lands on guest");
    }

    /// The `default_roles` column replaces the hardcoded floor: a tenant
    /// whose admin retargets the set provisions signups onto exactly those
    /// roles — no per-account editing needed.
    #[tokio::test]
    async fn signup_lands_on_configured_default_roles() {
        let (state, _tmp) = user_test_env().await;
        let mut tenant = state.storage.tenant_by_domain(DOMAIN).expect("tenant");
        let bootstrap = crate::role::Caller::Bootstrap;
        for (name, _) in crate::role::BUILTIN_ROLES {
            tenant
                .role_create(&bootstrap, name, 0)
                .await
                .expect("builtin role");
        }
        tenant
            .set_default_roles(&bootstrap, &["user".to_string()])
            .await
            .expect("set default roles");
        let user = tenant
            .signup_provision_nameless()
            .await
            .expect("nameless signup");
        let roles = tenant.user_roles(user.id).await.expect("roles");
        let names: Vec<&str> = roles.iter().map(|r| r.id.as_str()).collect();
        assert_eq!(
            names,
            vec!["user"],
            "signup lands on the configured default set"
        );
    }

    /// The setter is the column's guard: unknown names never land, duplicates
    /// collapse order-preserving, and a non-Bootstrap caller may only store
    /// roles strictly below its own level (R1 — the same funnel
    /// `user_add_role_by_id` applies), so an admin cannot preset a role it
    /// could not grant by hand. A refused call leaves the stored set intact.
    #[tokio::test]
    async fn set_default_roles_validates_names_dedupes_and_gates() {
        let (state, _tmp) = user_test_env().await;
        let mut tenant = state.storage.tenant_by_domain(DOMAIN).expect("tenant");
        let bootstrap = crate::role::Caller::Bootstrap;
        for (name, _) in crate::role::BUILTIN_ROLES {
            tenant
                .role_create(&bootstrap, name, 0)
                .await
                .expect("builtin role");
        }
        // Bootstrap is unrestricted; duplicates collapse, order preserved.
        tenant
            .set_default_roles(
                &bootstrap,
                &["guest".to_string(), "user".to_string(), "guest".to_string()],
            )
            .await
            .expect("bootstrap stores any builtin");
        assert_eq!(
            tenant.default_roles().await,
            vec!["guest".to_string(), "user".to_string()],
            "deduped, order-preserving"
        );
        // An unknown name is refused — no phantom roles in the column.
        assert!(
            tenant
                .set_default_roles(&bootstrap, &["phantom".to_string()])
                .await
                .is_err(),
            "unknown role names must be refused"
        );
        // The refused call left the stored set untouched.
        assert_eq!(
            tenant.default_roles().await,
            vec!["guest".to_string(), "user".to_string()],
            "a refused update must not half-apply"
        );
        // R1 gate: an admin (level 80) may preset roles strictly below
        // itself, but not `admin` (80) or `root` (100).
        let admin = crate::role::Caller::Jwt(crate::db::JwtData {
            roles: ["admin".to_string()].into_iter().collect(),
            ..Default::default()
        });
        assert!(
            tenant
                .set_default_roles(&admin, &["guest".to_string()])
                .await
                .is_ok(),
            "guest (20) is below admin (80)"
        );
        assert!(
            tenant
                .set_default_roles(&admin, &["root".to_string()])
                .await
                .is_err(),
            "root (100) is not below admin (80)"
        );
    }

    /// Pins the external-join-key contract (D1): many unkeyed accounts
    /// coexist (there is no name column to collide on), while a PRESENT
    /// external id is unique — the creation choke point refuses a duplicate.
    #[tokio::test]
    async fn external_id_unique_when_present_unkeyed_coexist() {
        let (state, _tmp) = user_test_env().await;
        let mut tenant = state.storage.tenant_by_domain(DOMAIN).expect("tenant");
        let a = tenant
            .signup_provision_nameless()
            .await
            .expect("first nameless");
        let b = tenant
            .signup_provision_nameless()
            .await
            .expect("second nameless");
        assert!(a.external_id.is_none());
        assert!(b.external_id.is_none());
        assert_ne!(a.id, b.id, "distinct surrogate keys");
        // A present external id is still unique: the duplicate is refused.
        tenant.user_create("dup").await.expect("first keyed");
        assert!(
            tenant.user_create("dup").await.is_err(),
            "duplicate external id must be refused"
        );
    }
}
