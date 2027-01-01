use crate::config::ApiKeySeedDTO;
use crate::config::OAuth2ClientSeedDTO;
use crate::config::OTPDTO;
use crate::config::OnConflict;
use crate::config::ResendDTO;
use crate::config::SmtpRelayDTO;
use crate::config::SocialDTO;
use crate::config::ZonemailDTO;
use crate::db::Storage;
use crate::domain::DomainDTO;
use crate::policy::PolicyDTO;
use crate::role::Caller;
use crate::user::UserDTO;
use anyhow::Result;

use serde::Deserialize;

#[derive(Debug, Clone, Deserialize)]
pub struct TenantDTO {
    name: String,
    domains: Vec<DomainDTO>,
    /// TENANT-level frontend override ROOT (docs/frontend-customization.md): the
    /// per-file chain `{root}/{domain-id}/{file}` → `{root}/{file}` →
    /// embedded is resolved per request. File-based config: read at boot
    /// into `ServerState::pages_dirs`, never stored, `on_conflict` does not
    /// apply. Root-level files are inherited by every domain; per-domain
    /// subdirs must equal domain ids exactly (case-sensitive) — an unmatched
    /// subdir warns at boot, never fails.
    #[serde(default)]
    pages_dir: Option<String>,
    #[serde(default)]
    roles: Vec<String>,
    /// Policy rows to seed (optional — a tenant may gate nothing, or manage
    /// policies through the admin UI instead of the file).
    #[serde(default)]
    policies: Vec<PolicyDTO>,
    /// Bootstrap users (optional — e.g. an API-only tenant, or a consumer
    /// instance whose operator signs in through a social provider).
    #[serde(default)]
    users: Vec<UserDTO>,
    /// Resend SaaS backend (optional — a tenant may use Zonemail or the SMTP
    /// relay instead, or no mail backend at all).
    #[serde(default)]
    resend: Option<ResendDTO>,
    /// Zonemail self-hosted DNS+SMTP backend (optional).
    #[serde(default)]
    zonemail: Option<ZonemailDTO>,
    /// Built-in SMTP relay backend (optional).
    #[serde(default)]
    smtp: Option<SmtpRelayDTO>,
    /// Forces one mail backend ("resend"/"zonemail"/"smtp"); absent lets the
    /// priority order pick the first configured.
    #[serde(default)]
    mail_backend: Option<String>,
    /// Aliyun SMS OTP backend (optional — a tenant without it simply has no
    /// mobile factor: the boot map carries no SMS entry for its domains and
    /// discovery omits `otp`).
    #[serde(default)]
    alisms: Option<OTPDTO>,
    /// `ON CONFLICT` policy for this seed entry — ONE contract, every
    /// seeded item (users, domains, policies, social providers, OAuth2
    /// clients, mail/SMS backends, presets, per-domain session settings):
    /// `warning` leaves an existing row untouched and logs config drift as
    /// a boot WARN; `update` makes the config file authoritative and
    /// overwrites existing rows from it. Missing rows are created in both
    /// modes; nothing is ever deleted; fields the config does not declare
    /// are never touched. `pages_dir` is not seeded at all — it is read
    /// from the file at boot. See `docs/config.md`.
    ///
    /// ABSENT (`None`) inherits the platform-level default
    /// ([`crate::server::JanuxConfig::on_conflict`], itself defaulting to
    /// `warning`): a tenant's explicit flag always wins, the platform key
    /// is the fleet-wide fallback.
    #[serde(default)]
    on_conflict: Option<OnConflict>,
    /// Preset IdPs for the admin "Social providers" Issuer-URL picker.
    #[serde(default)]
    social: Option<SocialDTO>,
    /// Downstream OAuth2 clients provisioned at boot (RP credentials for apps
    /// that *call* janux). Idempotent by `client_id`: an existing client
    /// follows the tenant's `on_conflict` flag — `warning` (default) leaves it
    /// untouched (including one an admin deactivated), `update` converges it
    /// and resurrects a deactivated client.
    #[serde(default)]
    oauth2_clients: Vec<OAuth2ClientSeedDTO>,
    /// Long-lived API keys minted at boot (optional — the session-gated mint
    /// endpoint is the normal path). Mint-once
    /// by `(user, domain, label)`: the token is printed to stdout at the boot
    /// that mints it and skipped thereafter while the row stays live; an
    /// expired or revoked identity re-mints. `on_conflict` does NOT apply —
    /// see [`ApiKeySeedDTO`] for the full contract.
    #[serde(default)]
    pub api_keys: Vec<ApiKeySeedDTO>,
}

impl TenantDTO {
    /// Does this tenant define any user holding the `root` role?
    pub fn has_root_user(&self) -> bool {
        self.users
            .iter()
            .any(|u| u.roles.contains(&"root".to_string()))
    }
    /// The tenant's name (for error messages in the single-root check).
    pub fn tenant_name(&self) -> &str {
        &self.name
    }
    /// The tenant's seeded domains — read by boot-time consumers of
    /// file-based per-domain config (the pages map, the session
    /// settings, and the mail/SMS/preset maps in `ServerState`).
    pub fn domains(&self) -> &[DomainDTO] {
        &self.domains
    }
    /// The tenant's frontend override root, if declared (file-based config —
    /// read at boot by `ServerState`'s pages map, never stored).
    pub fn pages_dir(&self) -> Option<&str> {
        self.pages_dir.as_deref()
    }
    /// The tenant's resolved mail-backend config, assembled at boot from
    /// this seed entry — file-based configuration, never stored, so
    /// `on_conflict` does not apply. `None` when the entry configures no
    /// backend at all.
    pub fn mail_config(&self) -> Option<crate::mailer::TenantMailConfig> {
        let cfg = crate::mailer::TenantMailConfig {
            forced: self.mail_backend.clone(),
            resend: self.resend.clone(),
            zonemail: self.zonemail.clone(),
            smtp: self.smtp.clone(),
        };
        if cfg.forced.is_some()
            || cfg.resend.is_some()
            || cfg.zonemail.is_some()
            || cfg.smtp.is_some()
        {
            Some(cfg)
        } else {
            None
        }
    }
    /// The tenant's SMS (Aliyun OTP) config, if the seed entry carries one.
    /// File-based — never stored.
    pub fn sms_config(&self) -> Option<OTPDTO> {
        self.alisms.clone()
    }
    /// The social-provider presets for the admin picker, if seeded.
    /// File-based — never stored.
    pub fn presets(&self) -> Vec<crate::config::ProviderPreset> {
        self.social
            .as_ref()
            .map(|s| s.presets.clone())
            .unwrap_or_default()
    }

    /// Seed this tenant. `platform` is the fleet-wide default
    /// ([`crate::server::JanuxConfig::on_conflict`]); this entry's explicit
    /// `on_conflict` overrides it, absent inherits it. `debug` gates the
    /// production clamp: a declared `update` degrades to `warning` when
    /// `debug = false` (the tenant-named WARN is the operator's signal).
    pub async fn save(
        &self,
        storage: &mut Storage,
        platform: OnConflict,
        debug: bool,
    ) -> Result<()> {
        // Production clamp: `debug = false` IS production, where the file
        // never overwrites admin-edited rows — `update` degrades to
        // `warning` with a tenant-named WARN (the platform-level clamp in
        // Storage::seed already WARNed for the fleet-wide key).
        let declared = self.on_conflict.unwrap_or(platform);
        let (on_conflict, coerced) = crate::config::clamp_on_conflict(declared, debug);
        if coerced {
            tracing::warn!(
                tenant = %self.name,
                "on_conflict = \"update\" ignored — production mode (debug = false) \
                 always seeds as \"warning\"; existing rows win over the config file"
            );
        }
        let mut tenant = {
            if let Some(existing) = storage.tenant_by_id(&self.name) {
                existing
            } else {
                storage.new_tenant(&self.name).await?
            }
        };
        for d in self.domains.iter() {
            d.save(&mut tenant, on_conflict).await?;
        }
        // G-136 enabler: a seeded tenant must be able to mint tokens from
        // first boot — without a signing key every ceremony dies with
        // "Fail to issue JWT" and the JWKS stays empty until an admin acts
        // (which itself needs a session). Create one key per seeded domain;
        // idempotent across restarts (stable key id, skipped when the row
        // exists). Requires the process encryption key, which main.rs sets
        // up before seeding. Fully qualified `Tenant::key`: the RefMut
        // guard's 0-arg `key()` would shadow the lookup.
        for d in self.domains.iter() {
            let key_name = format!("seed-{}", d.id);
            if crate::db::Tenant::key(&mut tenant, &key_name)
                .await
                .is_err()
            {
                tenant.key_create(&d.id, &key_name).await?;
            }
        }
        // Roles first: policy_create resolves the role by name and fails
        // when it does not exist yet. Seeding is the trust anchor, so
        // it runs as the unrestricted Bootstrap caller.
        for r in self.roles.iter() {
            tenant.role_create(&Caller::Bootstrap, r, 0).await?;
        }
        for u in self.users.iter() {
            u.save(&mut tenant, on_conflict).await?;
        }
        for p in self.policies.iter() {
            p.save(&mut tenant, on_conflict).await?;
        }
        // D2: mail/SMS backend config is DATABASE-backed — this seed entry
        // BOOTSTRAPS the tenant's driver rows under the usual on_conflict
        // semantics (warning: an existing row wins and config drift is a
        // WARN; update: the config file is authoritative). v1 stores the
        // ONE backend the config selects (`mail_backend`, else the
        // resend → zonemail → smtp priority) as the tenant's single row;
        // runtime mutation is the admin driver endpoints. Editing the file
        // and restarting re-bootstraps. A seed config that fails the typed
        // DTO validation (including the zonemail api_token/api_key_label
        // mutual exclusion) fails the boot loudly — the same fail-closed
        // rule the admin endpoints enforce.
        if let Some(m) = self.mail_config() {
            let parts = crate::driver::row_parts_from_mail_config(&m)
                .map_err(|e| anyhow::anyhow!("seed mail config: {e}"))?;
            let existing = tenant.email_driver_row().await?;
            match (existing.is_some(), on_conflict) {
                (true, OnConflict::Warning) => {
                    tracing::warn!(
                        target: "auth::seed",
                        tenant = %self.name,
                        driver = %parts.driver,
                        "seeded mail driver config drift — the existing row \
                         wins (on_conflict = warning); override it via the \
                         admin email-driver endpoint"
                    );
                }
                _ => {
                    tenant
                        .set_email_driver(&parts)
                        .await
                        .map_err(|e| anyhow::anyhow!("seed mail driver: {e}"))?;
                }
            }
        }
        if let Some(o) = self.sms_config() {
            // OTPDTO is fully typed — serialization cannot fail shape-wise,
            // but the admin path's validator normalizes defaults, so seed
            // through the same boundary.
            let body = serde_json::to_value(&o).map_err(|e| {
                anyhow::anyhow!("seed SMS config does not serialize: {e}")
            })?;
            let settings = crate::driver::validate_sms_driver_body(&body)
                .map_err(|e| anyhow::anyhow!("seed SMS config: {e}"))?;
            let existing = tenant.sms_driver_row().await?;
            match (existing.is_some(), on_conflict) {
                (true, OnConflict::Warning) => {
                    tracing::warn!(
                        target: "auth::seed",
                        tenant = %self.name,
                        "seeded SMS driver config drift — the existing row \
                         wins (on_conflict = warning); override it via the \
                         admin sms-driver endpoint"
                    );
                }
                _ => {
                    tenant
                        .set_sms_driver(crate::driver::DRIVER_ALISMS, &settings)
                        .await
                        .map_err(|e| anyhow::anyhow!("seed SMS driver: {e}"))?;
                }
            }
        }
        if let Some(social) = &self.social {
            social.save(&mut tenant, on_conflict).await?;
        }
        // Downstream OAuth2 clients: idempotent per `client_id`. Registered on
        // the row's own `domain`, defaulting to the tenant's first seeded
        // domain. An existing client follows `on_conflict`: `warning` leaves
        // admin-side edits, rotations, and deactivations untouched (drift
        // warns); `update` converges the row onto the config and resurrects a
        // deactivated client.
        let default_domain = self.domains.first().map(|d| d.id.as_str());
        for c in self.oauth2_clients.iter() {
            let domain = c.domain.as_deref().or(default_domain).ok_or_else(|| {
                anyhow::anyhow!(
                    "oauth2 client '{}' needs a domain, but none is seeded for tenant '{}'",
                    c.client_id,
                    self.name
                )
            })?;
            let redirects: Vec<&str> = c.redirect_uris.iter().map(|s| s.as_str()).collect();
            // Owner-everywhere: the entry's `owner` resolves to a user id
            // here via the EXTERNAL JOIN KEY (users are seeded before
            // clients above; a seeded user's key IS its seed name). A
            // missing owner is a loud boot failure, never an owner-less row.
            let owner = tenant
                .user_by_external_id(&c.owner)
                .await
                .map(|u| u.id)
                .map_err(|_| {
                    anyhow::anyhow!(
                        "oauth2 client '{}' names owner '{}', but no such user is \
                     seeded for tenant '{}'",
                        c.client_id,
                        c.owner,
                        self.name
                    )
                })?;
            for origin in &c.cors_origins {
                crate::cors::validate_cors_origin(origin).map_err(|e| {
                    anyhow::anyhow!("oauth2 client '{}': cors_origins: {e}", c.client_id)
                })?;
            }
            tenant
                .oauth2client_seed(
                    domain,
                    &c.client_id,
                    &c.client_secret,
                    &redirects,
                    &c.grant_types.join(" "),
                    &c.response_types.join(" "),
                    &c.token_endpoint_auth_method,
                    &c.scope.join(" "),
                    c.aud_is_domain,
                    c.cors_derive_from_redirect_uris,
                    &c.cors_origins,
                    owner,
                    on_conflict,
                )
                .await
                .map_err(|e| anyhow::anyhow!("oauth2 client '{}': {e}", c.client_id))?;
        }
        // Seeded API keys: boot-time minting for bootstrap/automation. Each
        // entry is identified by (tenant, label) — minted once, token printed
        // to stdout once, skipped on later boots while the row stays live.
        // Runs LAST: it needs the users above and the per-domain signing keys
        // created at the top of this method.
        for k in self.api_keys.iter() {
            k.save(&mut tenant, &self.name, default_domain)
                .await
                .map_err(|e| anyhow::anyhow!("seed api key '{}': {e}", k.label))?;
        }
        Ok(())
    }
}

impl ApiKeySeedDTO {
    /// Seed one API key on `tenant`: domain resolution (the entry's own
    /// `domain` or the tenant's first seeded domain), the owner-everywhere
    /// user lookup, the role-subset rule, then the D3 (tenant, label) state
    /// machine — missing mints, live skips, revoked warns+skips (never
    /// revived, Q3), expired rotates in place. Every violation (bad issuer,
    /// unknown/inactive user, role escalation, unresolvable domain, no
    /// signing key, owner drift) is a loud boot failure — a tenant that boots
    /// with a silently missing credential is exactly what seeding exists to
    /// prevent.
    ///
    /// Show-once handoff: the minted token is printed to stdout,
    /// GREP-prefixed for capture at the minting boot; the registry stores it
    /// encrypted and never re-exposes it.
    pub async fn save(
        &self,
        tenant: &mut crate::db::Tenant,
        tenant_name: &str,
        default_domain: Option<&str>,
    ) -> Result<()> {
        let issuer = crate::utils::canonical_issuer_url(&self.issuer).ok_or_else(|| {
            anyhow::anyhow!(
                "issuer '{}' is not a canonical origin — expected \
                 <http|https>://<host>[:<port>] with no path, query, or userinfo",
                self.issuer
            )
        })?;
        let domain = self.domain.as_deref().or(default_domain).ok_or_else(|| {
            anyhow::anyhow!("needs a domain, but none is seeded for tenant '{tenant_name}'")
        })?;
        // Owner-everywhere: the entry's `user` resolves to a user id here
        // via the EXTERNAL JOIN KEY (users are seeded before keys). A missing
        // owner is a loud boot failure, never an owner-less key.
        let user = tenant.user_by_external_id(&self.user).await.map_err(|_| {
            anyhow::anyhow!(
                "names user '{}', but no such user is seeded for tenant '{tenant_name}'",
                self.user
            )
        })?;
        if !user.active {
            anyhow::bail!(
                "names user '{}', who is deactivated — seeding refuses to mint \
                 a key for an inactive account",
                self.user
            );
        }
        // Roles: the same subset rule as the mint endpoint / CLI — omitted or
        // empty copies the user's full role set; a role they do not hold is a
        // boot failure (no escalation).
        let held: std::collections::HashSet<String> = tenant
            .effective_roles(user.id)
            .await?
            .into_iter()
            .map(|r| r.id)
            .collect();
        let roles = crate::apikey::resolve_api_key_roles(
            if self.roles.is_empty() {
                None
            } else {
                Some(self.roles.clone())
            },
            &held,
        )
        .ok_or_else(|| {
            anyhow::anyhow!(
                "requests roles {:?}, which must be a subset of the user's roles",
                self.roles
            )
        })?;
        // D3 state machine for the (tenant, label) handle — one row per
        // label forever:
        //   missing  → mint + INSERT, token printed to stdout once;
        //   live     → skip (info): the token was printed at the boot that
        //              minted it and is never re-shown;
        //   revoked  → skip (WARN): revocation is a kill switch, never
        //              revived (Q3) — re-seed under a NEW label to rotate;
        //   expired  → rotate IN PLACE (same row, recovered claims), the
        //              fresh token re-prints here (the boot stdout handoff).
        // Identity drift on an existing row (N3): a USER change is a loud
        // boot failure (a labelled key never changes owner); a DOMAIN change
        // is a WARN (the key stays on its seeded domain).
        let mut rotated = false;
        if let Some(row) = tenant.api_key_row(&self.label).await? {
            if row.user_id != user.id {
                anyhow::bail!(
                    "label '{}' is already seeded for a DIFFERENT user, but the \
                     entry now names '{}' — a labelled key never changes owner; \
                     re-seed under a new label",
                    self.label, self.user
                );
            }
            if row.domain_id != domain {
                tracing::warn!(
                    target: "auth::seed",
                    tenant = tenant_name,
                    user = %self.user,
                    label = %self.label,
                    seeded_domain = %row.domain_id,
                    config_domain = domain,
                    "seeded API key domain drift — the key stays on its \
                     seeded domain"
                );
            }
            if row.revoked_at.is_some() {
                tracing::warn!(
                    target: "auth::seed",
                    tenant = tenant_name,
                    user = %self.user,
                    domain,
                    label = %self.label,
                    "seeded API key label is REVOKED — skipping; a revoked key \
                     is never revived (Q3). Re-seed under a new label to rotate."
                );
                return Ok(());
            }
            if row.expires_at > jiff::Timestamp::now() {
                tracing::info!(
                    target: "auth::seed",
                    tenant = tenant_name,
                    user = %self.user,
                    domain,
                    label = %self.label,
                    "seeded API key already exists — skipping; the token was \
                     printed at the boot that minted it"
                );
                return Ok(());
            }
            rotated = true;
        }
        // Synthesize the mint identity: the user row IS the subject. `mfa` is
        // empty — no factor ceremony happened, the config file is the proof;
        // `mint_api_key` stamps the `typ` marker itself. D2: the `username`
        // claim is the DERIVED label (email → mobile → UUID).
        let username = tenant.get_username(&user).await;
        let identity = crate::db::JwtData {
            user: user.id.to_string(),
            username,
            domain: domain.to_string(),
            mfa: std::collections::HashSet::new(),
            roles: roles.clone(),
            groups: Vec::new(),
            typ: None,
            scope: None,
            jti: None,
            client_id: None,
        };
        // Fresh labels mint; expired own-labels rotate in place from the
        // stored token's own claims (D3). The pre-checked state above means
        // no conflict can occur here.
        let minted = tenant
            .mint_or_rotate_labelled(
                user.id,
                &issuer,
                domain,
                &identity,
                self.lifetime_seconds,
                &roles,
                &self.label,
            )
            .await
            .map_err(|e| {
                anyhow::anyhow!(
                    "failed to mint or rotate seed API key '{}' on domain \
                     '{domain}' (does the domain have an active signing key?): {e}",
                    self.label
                )
            })?;
        // Show-once handoff — stdout, prefixed for grep-ability (the serving
        // process's stdout also carries operational logs). Rotations print
        // too: the fresh token exists ONLY here and in the encrypted row.
        if rotated {
            println!(
                "rotated seeded api key: tenant={tenant_name} user={} domain={domain} label={} issuer={issuer} expires_in={} token={}",
                self.user, self.label, minted.secs, minted.token
            );
        } else {
            println!(
                "seeded api key: tenant={tenant_name} user={} domain={domain} label={} issuer={issuer} expires_in={} token={}",
                self.user, self.label, minted.secs, minted.token
            );
        }
        Ok(())
    }
}

/// Bootstrap a runtime-created tenant (`admin/tenant/create`): the builtin
/// role catalog, the first domain, and an optional first admin user. Built-in
/// admin/scim endpoints are guarded in code (the CODE TIER — see router.rs /
/// scim.rs), so no standard policy rows are provisioned. Runs as
/// [`Caller::Bootstrap`] — the one path allowed to establish the apex — so the
/// level gate never applies to it; every later mutation inside the tenant goes
/// through R1–R6.
pub async fn bootstrap_tenant(
    storage: &Storage,
    tenant_name: &str,
    domain: Option<&str>,
    admin: Option<&str>,
    admin_email: Option<&str>,
    admin_mobile: Option<&str>,
) -> Result<()> {
    // Mutual exclusivity: the provisioning operator must choose exactly
    // one out-of-band credential for the first admin.
    if let (Some(_), Some(_)) = (admin_email, admin_mobile) {
        return Err(anyhow::anyhow!(
            "admin_email and admin_mobile are mutually exclusive"
        ));
    }

    // Role catalog for runtime tenants excludes root: it is the
    // platform-level, cross-tenant authority established by janux.toml.
    {
        let mut tenant = storage
            .tenant_by_id(tenant_name)
            .ok_or_else(|| anyhow::anyhow!("Tenant '{}' not found", tenant_name))?;
        for (name, _) in crate::role::BUILTIN_ROLES_TENANT {
            tenant.role_create(&Caller::Bootstrap, name, 0).await?;
        }
    }

    // Built-in endpoints are the CODE TIER: the guards in router.rs /
    // scim.rs admit the caller by role membership, so we provision only
    // the domain — no policy rows. The admin's `admin` role (added below)
    // is what the `protect_admin` guard checks.
    if let Some(domain) = domain {
        storage.add_domain(domain, tenant_name).await?;
    }

    // G-131: the first admin must be able to SIGN IN. Seeded accounts are
    // credential-less, so the vouched credential is attached here at the
    // trust anchor. It lands UNVERIFIED — the admin proves ownership at
    // first login via the normal ceremony (magic-link for email, OTP for
    // mobile). Mobile needs no verified flag: possession IS the proof.
    // Credential-first (D1): the seed `name` is the external join key and
    // the credential is attached BY ID — there is no login name involved.
    if let Some(admin) = admin {
        let mut tenant = storage
            .tenant_by_id(tenant_name)
            .ok_or_else(|| anyhow::anyhow!("Tenant '{}' not found", tenant_name))?;
        let user = tenant.user_create_external(Some(admin), false).await?;
        tenant
            .user_add_role_by_id(&Caller::Bootstrap, user.id, "admin")
            .await?;
        if let Some(email) = admin_email {
            tenant
                .email_create_for_user(user.id, &email.to_lowercase(), false)
                .await?;
        } else if let Some(mobile) = admin_mobile {
            tenant.mobile_create_for_user(user.id, mobile).await?;
        }
    }
    Ok(())
}

#[cfg(all(test, janux_internal_tests))]
mod tests {

    use crate::config::OnConflict;
    use crate::server::JanuxConfig;
    use std::sync::LazyLock;

    /// Recursively collect the committed example templates (`*.example.toml`)
    /// under `dir`. Discovering them by naming convention — rather than
    /// pinning a path — keeps the seed fixture test working when the
    /// examples/ tree is reorganized or the template moves.
    fn find_example_templates(dir: &std::path::Path, out: &mut Vec<std::path::PathBuf>) {
        let Ok(entries) = std::fs::read_dir(dir) else {
            return;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_dir() {
                find_example_templates(&path, out);
            } else if path
                .file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n.ends_with(".example.toml"))
            {
                out.push(path);
            }
        }
    }

    /// The `[[seed]]` shape in janux.toml is the RBAC bootstrap source of
    /// truth: guard it so a typo surfaces at `cargo test` time instead of as
    /// a lockout on first boot. janux.toml is gitignored (local
    /// credentials); on CI or a fresh clone the committed example file
    /// (identical shape, dummy secrets) is validated instead.
    #[test]
    fn seed_toml_bootstraps_builtin_roles() {
        let files: Vec<String> = if std::path::Path::new("janux.toml").exists() {
            vec!["janux".into()]
        } else {
            // On a fresh clone / CI the committed example config is the
            // fixture. Find it by the `*.example.toml` convention under
            // examples/ instead of hardcoding its path, so relocating the
            // template never breaks this test. Sorted for determinism should
            // more than one template ever be committed.
            let mut templates = Vec::new();
            find_example_templates(std::path::Path::new("examples"), &mut templates);
            templates.sort();
            let fixture = templates
                .into_iter()
                .next()
                .expect("no *.example.toml template committed under examples/");
            let name = fixture.to_str().expect("template path is utf-8");
            // Strip `.toml` so config-rs resolves it exactly like the `janux`
            // branch above (File::with_name appends the extension).
            vec![name.strip_suffix(".toml").unwrap_or(name).to_string()]
        };
        let cfg = JanuxConfig::load_from(files.first().expect("a config template to load"))
            .expect("janux.toml must load through the production config path");
        let tenants = cfg.seed.expect("janux.toml must define [[seed]] tenants");
        let tenant = tenants
            .iter()
            .find(|t| t.name == "localhost")
            .expect("localhost tenant seeded");

        assert_eq!(
            tenant.roles,
            vec!["root", "admin", "scim", "dcr", "user", "guest"]
        );

        // The builtin catalog is the constitution of the level gate —
        // pin it here so a change is a deliberate, reviewed act.
        assert_eq!(
            crate::role::BUILTIN_ROLES,
            &[
                ("root", 100),
                ("admin", 80),
                ("scim", 60),
                ("dcr", 60),
                ("user", 40),
                ("guest", 20)
            ]
        );
        for r in &tenant.roles {
            assert!(
                crate::role::builtin_level(r).is_some(),
                "seeded role {r} is not a builtin catalog member"
            );
        }

        let root = tenant
            .users
            .iter()
            .find(|u| u.external_id == "root")
            .expect("bootstrap root seeded");
        assert!(root.active);
        assert!(
            root.roles.contains(&"root".to_string()),
            "root user must hold the root role"
        );
        let admin = tenant
            .users
            .iter()
            .find(|u| u.external_id == "admin")
            .expect("bootstrap admin seeded");
        assert!(admin.active);
        // The role model is SPLIT across users: `root` (cross-tenant platform
        // operator) and `admin` (per-tenant operator) are distinct accounts.
        // A per-tenant admin must NOT hold root — root is platform-only
        // (janux.toml) and is never provisioned by a runtime tenant
        // (bootstrap_tenant_excludes_root_role).
        assert!(
            admin.roles.contains(&"admin".to_string()),
            "admin user must hold the admin role"
        );
        assert!(
            !admin.roles.contains(&"root".to_string()),
            "the per-tenant admin must NOT hold the platform root role"
        );

        // G-131: each seeded operator must vouch an email credential —
        // without it the account can never sign in (strict signup refuses the
        // pre-existing username and no self-service attach path exists for a
        // credential-less account).
        for op in [&root, &admin] {
            assert!(
                op.email.as_deref().is_some_and(|e| e.contains('@')),
                "seeded operator {} must vouch an email credential (G-131)",
                op.external_id
            );
        }

        // G-133: magic links must land on a route that EXISTS — the hosted
        // /login SPA consumes token/username/email from the query. The old
        // /api/v1/auth/email/landing value 404'd out of the box. The guard is
        // backend-agnostic: check whatever backend(s) the example seeds
        // (resend / zonemail / smtp), so it holds whether the example uses the
        // Resend SaaS or the self-hosted SMTP relay + Mailpit.
        let check = |verify_url: &str| {
            assert_eq!(
                url::Url::parse(verify_url)
                    .expect("verify_url must parse")
                    .path(),
                "/login",
                "seeded verify_url must point at the hosted login SPA"
            );
        };
        let mut checked = 0;
        if let Some(b) = tenant.resend.as_ref() {
            check(b.verify_url.as_str());
            checked += 1;
        }
        if let Some(b) = tenant.zonemail.as_ref() {
            check(b.verify_url.as_str());
            checked += 1;
        }
        if let Some(b) = tenant.smtp.as_ref() {
            check(b.verify_url.as_str());
            checked += 1;
        }
        assert!(
            checked > 0,
            "the example seed must configure at least one mail backend for magic links"
        );

        // user_add_role no longer creates unknown roles (Step 4), so every
        // role a seeded user carries must be declared above.
        for u in &tenant.users {
            for role in &u.roles {
                assert!(
                    tenant.roles.contains(role),
                    "user {} references undeclared role {}",
                    u.external_id,
                    role
                );
            }
        }

        // Engine tier: the seed's policies are the tenant-defined /app
        // forward-auth rows the engine gates. Each must reference a
        // seeded role and an app path; the built-in admin/scim routes are
        // guarded in code (CODE TIER), so they are NOT seeded rows.
        assert!(!tenant.policies.is_empty());
        for p in &tenant.policies {
            assert!(
                tenant.roles.contains(&p.role),
                "policy role {} not seeded",
                p.role
            );
            assert!(
                p.resource.starts_with("/api/v1/admin/")
                    || p.resource.starts_with("/scim/v2/")
                    || p.resource.starts_with("/app"),
                "policy resource {} is not an admin, SCIM, or demo app path",
                p.resource
            );
        }
        // Built-in endpoints are the CODE TIER: the admin/scim/tenant/user
        // surface is guarded in code (router.rs / scim.rs guards by role
        // membership), so this seed carries NO built-in policy rows — only
        // the /app forward-auth rows the engine tier validates below.
    }

    /// Revocation-store harness, mirroring the other modules: the toasty store
    /// binds its connection task to a dedicated outliving multi-thread runtime
    /// (a per-test `#[tokio::test]` runtime would die and panic the shared
    /// store — G-127), while each test's tenant storage is a throwaway tempdir.
    static TEST_STORE_DIR: LazyLock<tempfile::TempDir> =
        LazyLock::new(|| tempfile::tempdir().expect("tempdir"));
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

    /// `[[policies]]` seeding is first-boot-wins by default (`on_conflict =
    /// "warning"`) on the UNIQUE key `(tenant_id, resource, domain_id,
    /// role_id, action)`: a re-seed against the same file must NOT duplicate
    /// the row — the old blind re-INSERT did exactly that for a NULL `action`
    /// (SQLite's UNIQUE index treats NULLs as distinct) and hard-failed the
    /// boot for a non-NULL `action` (constraint violation). Both shapes are
    /// pinned here.
    #[tokio::test]
    async fn seed_policies_do_not_duplicate_on_reboot() {
        init_revocation_store().await;
        let tmp = tempfile::tempdir().expect("tempdir");
        let storage = crate::db::Storage::init(tmp.path())
            .await
            .expect("storage init");
        storage.new_tenant("pol-reboot").await.expect("tenant");
        storage
            .add_domain("pol-reboot.test", "pol-reboot")
            .await
            .expect("domain");
        let mut tenant = storage.tenant_by_id("pol-reboot").expect("tenant");
        tenant
            .role_create(&crate::role::Caller::Bootstrap, "user", 0)
            .await
            .expect("role");

        let mut dto = crate::policy::PolicyDTO {
            domain: "pol-reboot.test".to_string(),
            resource: "/app".to_string(),
            action: None,
            role: "user".to_string(),
            source: Default::default(),
            target: Default::default(),
            mfa: false,
            allowed: true,
        };
        dto.save(&mut tenant, OnConflict::Warning)
            .await
            .expect("seed 1");
        dto.save(&mut tenant, OnConflict::Warning)
            .await
            .expect("re-seed with NULL action");
        // The non-NULL-action shape: the old path failed the boot here.
        dto.action = Some(crate::db::HttpMethod::GET);
        dto.resource = "/app2".to_string();
        dto.save(&mut tenant, OnConflict::Warning)
            .await
            .expect("seed 2");
        dto.save(&mut tenant, OnConflict::Warning)
            .await
            .expect("re-seed with non-NULL action");

        let rows = crate::policy::Policy::filter(
            crate::policy::Policy::fields().tenant_id().eq("pol-reboot"),
        )
        .exec(&mut tenant.database)
        .await
        .expect("policy query");
        assert_eq!(
            rows.len(),
            2,
            "each policy must survive reboots exactly once (NULL and non-NULL action)"
        );
    }

    /// Default conflict mode (`on_conflict = "warning"`) for policies: a
    /// re-seed whose NON-KEY fields drifted (`allowed` here) leaves the stored
    /// row untouched — the config edit is NOT applied (same contract as social
    /// providers / oauth2 clients).
    #[tokio::test]
    async fn seed_policy_does_not_apply_config_drift() {
        init_revocation_store().await;
        let tmp = tempfile::tempdir().expect("tempdir");
        let storage = crate::db::Storage::init(tmp.path())
            .await
            .expect("storage init");
        storage.new_tenant("pol-drift").await.expect("tenant");
        storage
            .add_domain("pol-drift.test", "pol-drift")
            .await
            .expect("domain");
        let mut tenant = storage.tenant_by_id("pol-drift").expect("tenant");
        tenant
            .role_create(&crate::role::Caller::Bootstrap, "user", 0)
            .await
            .expect("role");
        let dto = crate::policy::PolicyDTO {
            domain: "pol-drift.test".to_string(),
            resource: "/app".to_string(),
            action: None,
            role: "user".to_string(),
            source: Default::default(),
            target: Default::default(),
            mfa: false,
            allowed: true,
        };
        dto.save(&mut tenant, OnConflict::Warning)
            .await
            .expect("seed");
        // A later config flips the verdict on the SAME key (domain/resource/
        // role/action unchanged). The default warning mode must NOT rewrite
        // the row.
        let drifted = crate::policy::PolicyDTO {
            allowed: false,
            ..dto.clone()
        };
        drifted
            .save(&mut tenant, OnConflict::Warning)
            .await
            .expect("re-seed");
        let rows = crate::policy::Policy::filter(
            crate::policy::Policy::fields().tenant_id().eq("pol-drift"),
        )
        .exec(&mut tenant.database)
        .await
        .expect("policy query");
        assert_eq!(
            rows.len(),
            1,
            "the drifted re-seed must not duplicate the row"
        );
        assert!(
            rows[0].allowed,
            "the stored verdict must survive the drifted re-seed"
        );
    }

    /// `on_conflict = "update"` for policies: a re-seed matching the UNIQUE
    /// key but flipping a non-key field (`allowed`) REWRITES the row from the
    /// config — the file is authoritative — without duplicating it.
    #[tokio::test]
    async fn seed_policy_update_mode_applies_config() {
        init_revocation_store().await;
        let tmp = tempfile::tempdir().expect("tempdir");
        let storage = crate::db::Storage::init(tmp.path())
            .await
            .expect("storage init");
        storage.new_tenant("pol-upd").await.expect("tenant");
        storage
            .add_domain("pol-upd.test", "pol-upd")
            .await
            .expect("domain");
        let mut tenant = storage.tenant_by_id("pol-upd").expect("tenant");
        tenant
            .role_create(&crate::role::Caller::Bootstrap, "user", 0)
            .await
            .expect("role");
        let dto = crate::policy::PolicyDTO {
            domain: "pol-upd.test".to_string(),
            resource: "/app".to_string(),
            action: None,
            role: "user".to_string(),
            source: Default::default(),
            target: Default::default(),
            mfa: false,
            allowed: true,
        };
        dto.save(&mut tenant, OnConflict::Warning)
            .await
            .expect("seed");
        let flipped = crate::policy::PolicyDTO {
            allowed: false,
            ..dto.clone()
        };
        flipped
            .save(&mut tenant, OnConflict::Update)
            .await
            .expect("update re-seed");
        let rows = crate::policy::Policy::filter(
            crate::policy::Policy::fields().tenant_id().eq("pol-upd"),
        )
        .exec(&mut tenant.database)
        .await
        .expect("policy query");
        assert_eq!(rows.len(), 1, "update mode must rewrite, never duplicate");
        assert!(
            !rows[0].allowed,
            "on_conflict = update must apply the config's verdict"
        );
    }

    /// `on_conflict = "update"`: an ACTIVE client's mutable fields converge
    /// onto the changed file — `client_secret` included, like every other
    /// field (the file's secret replaces the stored hash) — and a DEACTIVATED
    /// client IS resurrected from the config (the file wins fully).
    #[tokio::test]
    async fn seed_oauth2_clients_update_mode_converges_active_client() {
        let _ = crate::crypto::setup_encryption_key(&"0".repeat(64));
        let tmp = tempfile::tempdir().expect("tempdir");
        let mut storage = crate::db::Storage::init(tmp.path())
            .await
            .expect("storage init");
        let raw = r#"
name = "oc-upd"
domains = [{ id = "seed.local", cors = [] }]
policies = []
users = [{ external_id = "oc-owner", active = true, roles = [] }]
on_conflict = "update"

[[oauth2_clients]]
client_id = "my-app"
client_secret = "s3cret"
owner = "oc-owner"
redirect_uris = ["https://rp.example.com/cb"]
"#;
        let dto: super::TenantDTO = toml::from_str(raw).expect("dto parses");
        dto.save(&mut storage, OnConflict::Warning, true)
            .await
            .expect("first seed");

        // A changed file: new callback + a "rotated" secret. Update mode
        // replaces BOTH: the URI set and the secret (the stored hash is
        // overwritten with the config's).
        let changed = raw
            .replace("/cb\"", "/other-cb\"")
            .replace("\"s3cret\"", "\"rotated-secret\"");
        let dto2: super::TenantDTO = toml::from_str(&changed).expect("changed dto parses");
        dto2.save(&mut storage, OnConflict::Warning, true)
            .await
            .expect("update re-seed");
        {
            let mut tenant = storage.tenant_by_id("oc-upd").expect("tenant");
            let c = tenant.oauth2client_get("my-app").await.expect("client");
            let uris = tenant
                .oauth2client_redirect_uris("my-app")
                .await
                .expect("uris");
            let uris: Vec<&str> = uris.iter().map(|u| u.uri.as_str()).collect();
            assert_eq!(
                uris,
                vec!["https://rp.example.com/other-cb"],
                "update mode must replace the redirect URIs"
            );
            assert!(
                c.verify_password("rotated-secret").expect("verify"),
                "update mode must re-apply the file's secret"
            );
            assert!(
                !c.verify_password("s3cret").unwrap_or(false),
                "the replaced secret must stop verifying"
            );
        }

        // A deactivated client IS resurrected under update mode: the re-seed
        // re-registers it from the config (the original dto's URIs and secret
        // win again — the file is authoritative).
        {
            let mut tenant = storage.tenant_by_id("oc-upd").expect("tenant");
            tenant
                .oauth2client_delete("seed.local", "my-app")
                .await
                .expect("deactivate");
        }
        dto.save(&mut storage, OnConflict::Warning, true)
            .await
            .expect("re-seed over a deactivated client");
        let mut tenant = storage.tenant_by_id("oc-upd").expect("tenant");
        let c = tenant
            .oauth2client_get("my-app")
            .await
            .expect("on_conflict = update must resurrect a deactivated client");
        assert!(c.active);
        assert!(
            c.verify_secret_with_grace("s3cret").expect("verify"),
            "the resurrection re-registers with the config's secret"
        );
        let uris = tenant
            .oauth2client_redirect_uris("my-app")
            .await
            .expect("uris");
        let uris: Vec<&str> = uris.iter().map(|u| u.uri.as_str()).collect();
        assert_eq!(
            uris,
            vec!["https://rp.example.com/cb"],
            "the resurrection registers the config's redirect URIs"
        );
    }

    /// `on_conflict` is an optional per-tenant enum: absent (`None`) inherits
    /// the platform-level default, `"update"` parses to `Some(Update)`, and
    /// an unknown value fails the config parse rather than silently
    /// degrading.
    #[test]
    fn on_conflict_parses_to_an_option_and_rejects_unknown_values() {
        let raw = r#"
name = "t"
domains = []
"#;
        let dto: super::TenantDTO = toml::from_str(raw).expect("dto parses");
        assert_eq!(
            dto.on_conflict, None,
            "absent = inherit the platform default"
        );
        let raw = r#"
name = "t"
domains = []
on_conflict = "update"
"#;
        let dto: super::TenantDTO = toml::from_str(raw).expect("dto parses");
        assert_eq!(dto.on_conflict, Some(OnConflict::Update));
        let raw = r#"
name = "t"
domains = []
on_conflict = "upsert"
"#;
        let err = toml::from_str::<super::TenantDTO>(raw).expect_err("an unknown value must fail");
        assert!(err.to_string().contains("unknown variant"), "{err}");
    }

    /// The platform-level `on_conflict` (`JanuxConfig`) is the default for
    /// every silent seed entry, and a tenant's explicit flag overrides it —
    /// the precedence `TenantDTO::save`'s `platform` parameter implements.
    #[tokio::test]
    async fn platform_on_conflict_defaults_silent_tenants_and_tenants_can_override() {
        init_revocation_store().await;
        let _ = crate::crypto::setup_encryption_key(&"0".repeat(64));
        let tmp = tempfile::tempdir().expect("tempdir");
        let mut storage = crate::db::Storage::init(tmp.path())
            .await
            .expect("storage init");
        let base = r#"
name = "pol-platform"
domains = [{ id = "pol-platform.test", cors = [] }]
roles = ["user"]

[[policies]]
domain = "pol-platform.test"
resource = "/app"
role = "user"
allowed = true
"#;
        let flipped = base.replace("allowed = true", "allowed = false");

        // Phase 1 — platform "update", silent tenant: the drifted re-seed
        // converges the row (the platform default applied).
        let dto: super::TenantDTO = toml::from_str(base).expect("dto parses");
        dto.save(&mut storage, OnConflict::Update, true)
            .await
            .expect("seed under platform update");
        let dto2: super::TenantDTO = toml::from_str(&flipped).expect("flipped dto parses");
        dto2.save(&mut storage, OnConflict::Update, true)
            .await
            .expect("re-seed under platform update");
        {
            let mut tenant = storage.tenant_by_id("pol-platform").expect("tenant");
            let rows = crate::policy::Policy::filter(
                crate::policy::Policy::fields()
                    .tenant_id()
                    .eq("pol-platform"),
            )
            .exec(&mut tenant.database)
            .await
            .expect("policy query");
            assert_eq!(rows.len(), 1, "the re-seed must rewrite, never duplicate");
            assert!(
                !rows[0].allowed,
                "platform on_conflict = update must apply to a silent tenant"
            );
        }

        // Phase 2 — the tenant declares its own "warning": it overrides the
        // platform "update", so the drifted re-seed leaves the row alone.
        // The key goes in the TOP-LEVEL table area (before [[policies]]) —
        // a bare key after a table header belongs to THAT table, not the
        // tenant.
        let overriding = base.replace(
            "roles = [\"user\"]",
            "roles = [\"user\"]\non_conflict = \"warning\"",
        );
        let dto3: super::TenantDTO = toml::from_str(&overriding).expect("overriding dto parses");
        assert_eq!(
            dto3.on_conflict,
            Some(OnConflict::Warning),
            "the override must land on the tenant, not the policies table"
        );
        dto3.save(&mut storage, OnConflict::Update, true)
            .await
            .expect("re-seed with a tenant override");
        {
            let mut tenant = storage.tenant_by_id("pol-platform").expect("tenant");
            let rows = crate::policy::Policy::filter(
                crate::policy::Policy::fields()
                    .tenant_id()
                    .eq("pol-platform"),
            )
            .exec(&mut tenant.database)
            .await
            .expect("policy query");
            assert!(
                !rows[0].allowed,
                "a tenant's explicit \"warning\" must override the platform \"update\": \
                 the stored verdict survives the drifted re-seed"
            );
        }
    }

    /// Production clamp: a tenant declaring `on_conflict = "update"` under
    /// `debug = false` seeds as "warning" — the drifted re-seed leaves the
    /// existing row untouched (the WARN is the operator's signal).
    #[tokio::test]
    async fn production_clamps_tenant_on_conflict_update_to_warning() {
        init_revocation_store().await;
        let _ = crate::crypto::setup_encryption_key(&"0".repeat(64));
        let tmp = tempfile::tempdir().expect("tempdir");
        let mut storage = crate::db::Storage::init(tmp.path())
            .await
            .expect("storage init");
        let base = r#"
name = "clamp-tenant"
domains = [{ id = "clamp.test", cors = [] }]
roles = ["user"]
on_conflict = "update"

[[policies]]
domain = "clamp.test"
resource = "/app"
role = "user"
allowed = true
"#;
        let flipped = base.replace("allowed = true", "allowed = false");

        // First seed creates the policy row.
        let dto: super::TenantDTO = toml::from_str(base).expect("dto parses");
        dto.save(&mut storage, OnConflict::Warning, true)
            .await
            .expect("first seed");

        // Drifted re-seed in PRODUCTION (debug = false): the tenant's
        // explicit "update" is clamped to "warning" — the row must survive.
        let dto2: super::TenantDTO = toml::from_str(&flipped).expect("flipped dto parses");
        dto2.save(&mut storage, OnConflict::Warning, false)
            .await
            .expect("clamped re-seed");

        let mut tenant = storage.tenant_by_id("clamp-tenant").expect("tenant");
        let rows = crate::policy::Policy::filter(
            crate::policy::Policy::fields()
                .tenant_id()
                .eq("clamp-tenant"),
        )
        .exec(&mut tenant.database)
        .await
        .expect("policy rows");
        assert_eq!(rows.len(), 1, "seeding never deletes");
        assert!(
            rows[0].allowed,
            "production clamp: on_conflict = \"update\" must NOT converge the \
             drifted row — warning semantics keep the existing row"
        );
    }

    /// regression H8: `bootstrap_tenant` — the path `admin/tenant/create`
    /// walks — must produce an immediately operable tenant: the full
    /// builtin catalog including `scim`, and the first admin user holding
    /// the role. Built-in endpoints are guarded in code, so the bootstrap
    /// provisions no policy rows.
    /// The HTTP-level lifecycle test cannot look inside a fresh tenant
    /// (sessions are domain-bound and the new domain has no signing key
    /// yet), so the bootstrap contract is pinned here.
    #[tokio::test]
    async fn bootstrap_tenant_provisions_catalog_and_admin() {
        init_revocation_store().await;
        let _ = crate::crypto::setup_encryption_key(&"0".repeat(64));
        let tmp = tempfile::tempdir().expect("tempdir");
        let storage = crate::db::Storage::init(tmp.path())
            .await
            .expect("storage init");
        storage.new_tenant("fresh").await.expect("tenant");
        super::bootstrap_tenant(
            &storage,
            "fresh",
            Some("fresh.local"),
            Some("admin@fresh"),
            Some("First-Admin@fresh.example"),
            None,
        )
        .await
        .expect("bootstrap");

        let mut tenant = storage.tenant_by_id("fresh").expect("tenant");

        // Full builtin catalog at the pinned levels (the role NAME is the
        // model's `id`).
        let roles = tenant
            .roles_page(crate::utils::MAX_PAGE_LIMIT, 0)
            .await
            .expect("roles")
            .items;
        for (name, level) in crate::role::BUILTIN_ROLES_TENANT {
            let role = roles
                .iter()
                .find(|r| r.id == *name)
                .unwrap_or_else(|| panic!("bootstrap must create the '{name}' role"));
            assert_eq!(role.level, *level, "'{name}' keeps its builtin level");
        }

        // Built-in endpoints are guarded in code (CODE TIER), so the bootstrap
        // provisions only the role catalog + domain; the engine tier
        // (validate_jwt_for via /api/v1/verify) still owns tenant-defined
        // resources.
        //
        // The first admin exists and holds the admin role.
        let admin = tenant.user("admin@fresh").await.expect("first admin");
        let granted = tenant.user_roles(admin.id).await.expect("user roles");
        assert!(
            granted.iter().any(|r| r.id == "admin"),
            "the bootstrap admin must hold the admin role"
        );

        // G-131: the vouched email lands as an UNVERIFIED credential
        // (lowercased), so the first admin can immediately run a
        // magic-link signin instead of being locked out of a
        // (lowercased); first magic-link login proves ownership.
        let by_email = tenant
            .user_by_email("first-admin@fresh.example")
            .await
            .expect("the bootstrap admin email must be attached");
        assert_eq!(by_email.id, admin.id);
        let emails = tenant
            .all_emails(Some("admin@fresh"))
            .await
            .expect("emails");
        assert!(
            emails.iter().all(|e| !e.verified),
            "the bootstrap credential must land UNVERIFIED",
        );
    }

    /// G-131: a seeded user's vouched email lands as a VERIFIED credential
    /// (lowercased) at FIRST boot — the bootstrap path — and re-seeding is
    /// idempotent. Repairing an already-booted credential-less account:
    /// add the email and switch the tenant to `on_conflict = "update"`
    /// (pinned by `seed_user_update_mode_applies_drift`); under the
    /// `warning` default the drift is logged, not applied.
    #[tokio::test]
    async fn seed_user_email_attaches_verified_credential() {
        init_revocation_store().await;
        let _ = crate::crypto::setup_encryption_key(&"0".repeat(64));
        let tmp = tempfile::tempdir().expect("tempdir");
        let storage = crate::db::Storage::init(tmp.path())
            .await
            .expect("storage init");
        storage.new_tenant("email-seed").await.expect("tenant");
        let dto = crate::user::UserDTO {
            external_id: "seeded".into(),
            active: true,
            roles: vec!["user".into()],
            email: Some("Seeded@Example.com".into()),
        };
        let mut tenant = storage.tenant_by_id("email-seed").expect("tenant");
        // user_add_role never creates unknown roles — declare it first.
        tenant
            .role_create(&crate::role::Caller::Bootstrap, "user", 0)
            .await
            .expect("role");
        dto.save(&mut tenant, OnConflict::Warning)
            .await
            .expect("seed user");
        // Seeding runs on every boot — the attach must be idempotent.
        dto.save(&mut tenant, OnConflict::Warning)
            .await
            .expect("re-seed");

        let owner = tenant
            .user_by_email("seeded@example.com")
            .await
            .expect("vouched email attached lowercase");
        assert_eq!(owner.external_id.as_deref().unwrap_or(""), "seeded");
        let emails = tenant.all_emails(Some("seeded")).await.expect("emails");
        assert!(
            emails.iter().any(|e| e.verified),
            "the vouched credential must be verified — signin, not signup"
        );
    }

    /// `on_conflict = "warning"` gates the EXISTING user completely —
    /// `active`, `roles`, AND the vouched email: a credential-less user stays
    /// credential-less until the operator switches the tenant to `update`
    /// (the G-131 repair path) or attaches the credential out-of-band.
    #[tokio::test]
    async fn seed_user_warning_mode_skips_all_drift() {
        init_revocation_store().await;
        let _ = crate::crypto::setup_encryption_key(&"0".repeat(64));
        let tmp = tempfile::tempdir().expect("tempdir");
        let storage = crate::db::Storage::init(tmp.path())
            .await
            .expect("storage init");
        storage.new_tenant("uc-drift").await.expect("tenant");
        let mut tenant = storage.tenant_by_id("uc-drift").expect("tenant");
        for r in ["user", "admin"] {
            tenant
                .role_create(&crate::role::Caller::Bootstrap, r, 0)
                .await
                .expect("role");
        }
        let dto = crate::user::UserDTO {
            external_id: "u".into(),
            active: true,
            roles: vec!["user".into()],
            email: None,
        };
        dto.save(&mut tenant, OnConflict::Warning)
            .await
            .expect("seed user");
        // A later config flips `active`, adds a role, AND vouches an email.
        // Warning mode applies NONE of it — the user row is left untouched.
        let drifted = crate::user::UserDTO {
            active: false,
            roles: vec!["admin".into(), "user".into()],
            email: Some("U@Example.com".into()),
            ..dto.clone()
        };
        drifted
            .save(&mut tenant, OnConflict::Warning)
            .await
            .expect("re-seed");
        let u = tenant.user("u").await.expect("user");
        assert!(
            u.active,
            "warning mode must not apply the config's active flip"
        );
        let roles = tenant.user_roles(u.id).await.expect("roles");
        let mut ids: Vec<&str> = roles.iter().map(|r| r.id.as_str()).collect();
        ids.sort_unstable();
        assert_eq!(
            ids,
            vec!["user"],
            "warning mode must not sync roles from the config"
        );
        assert!(
            tenant.user_by_email("u@example.com").await.is_err(),
            "warning mode must not attach the config's email — the repair \
             path is on_conflict = \"update\""
        );
    }

    /// `on_conflict = "update"`: a re-seed CONVERGES the existing user onto
    /// the config — the role diff applies both ways (adding and stripping),
    /// the `active` flip lands, and the vouched email attaches.
    #[tokio::test]
    async fn seed_user_update_mode_applies_drift() {
        init_revocation_store().await;
        let _ = crate::crypto::setup_encryption_key(&"0".repeat(64));
        let tmp = tempfile::tempdir().expect("tempdir");
        let storage = crate::db::Storage::init(tmp.path())
            .await
            .expect("storage init");
        storage.new_tenant("uc-upd").await.expect("tenant");
        let mut tenant = storage.tenant_by_id("uc-upd").expect("tenant");
        for r in ["user", "admin"] {
            tenant
                .role_create(&crate::role::Caller::Bootstrap, r, 0)
                .await
                .expect("role");
        }
        let dto = crate::user::UserDTO {
            external_id: "u".into(),
            active: true,
            roles: vec!["user".into()],
            email: None,
        };
        dto.save(&mut tenant, OnConflict::Update)
            .await
            .expect("seed user");
        let grew = crate::user::UserDTO {
            active: false,
            roles: vec!["admin".into(), "user".into()],
            email: Some("U@Example.com".into()),
            ..dto.clone()
        };
        grew.save(&mut tenant, OnConflict::Update)
            .await
            .expect("update re-seed");
        let u = tenant.user("u").await.expect("user");
        assert!(!u.active, "update mode must apply the active flip");
        let roles = tenant.user_roles(u.id).await.expect("roles");
        let mut ids: Vec<&str> = roles.iter().map(|r| r.id.as_str()).collect();
        ids.sort_unstable();
        assert_eq!(ids, vec!["admin", "user"], "update mode must add the role");
        // The vouched email attaches too — this IS the G-131 repair path
        // under `update`: add the email, switch the tenant to update, restart.
        let owner = tenant
            .user_by_email("u@example.com")
            .await
            .expect("update mode must attach the vouched email");
        assert_eq!(owner.id, u.id);
        // Stripping works too: dropping a role from the config removes it.
        let shrank = crate::user::UserDTO {
            roles: vec!["user".into()],
            ..grew.clone()
        };
        shrank
            .save(&mut tenant, OnConflict::Update)
            .await
            .expect("re-seed");
        let roles = tenant.user_roles(u.id).await.expect("roles");
        let mut ids: Vec<&str> = roles.iter().map(|r| r.id.as_str()).collect();
        ids.sort_unstable();
        assert_eq!(ids, vec!["user"], "update mode must strip the dropped role");
    }

    /// `on_conflict = "warning"` for domains: an existing domain wins —
    /// `cors` drift is NOT applied. `pages_dir` is TENANT-level file-based
    /// config: seeding never writes it anywhere (the boot reads it from the
    /// config file instead), so there is nothing here to conflict with.
    #[tokio::test]
    async fn seed_domain_warning_mode_skips_drift() {
        init_revocation_store().await;
        let tmp = tempfile::tempdir().expect("tempdir");
        let storage = crate::db::Storage::init(tmp.path())
            .await
            .expect("storage init");
        storage.new_tenant("dom-drift").await.expect("tenant");
        let d1 = crate::domain::DomainDTO {
            id: "drift.test".into(),
            cors: vec!["https://a.test".into()],
            acme_email: None,
            cert: None,
            key: None,
            redirect_url: None,
            cookie_scope: None,
        };
        let mut tenant = storage.tenant_by_id("dom-drift").expect("tenant");
        d1.save(&mut tenant, OnConflict::Warning)
            .await
            .expect("seed domain");
        // Config edit: different cors.
        let d2 = crate::domain::DomainDTO {
            cors: vec!["https://b.test".into()],
            ..d1.clone()
        };
        d2.save(&mut tenant, OnConflict::Warning)
            .await
            .expect("re-seed");
        let dom = tenant.domain("drift.test").await.expect("domain");
        assert_eq!(
            dom.cors,
            vec!["https://a.test".to_string()],
            "warning mode must not apply the cors drift"
        );
    }

    /// `on_conflict = "update"` for domains: an existing domain's mutable
    /// fields converge onto the config — cors AND the acme_email credential
    /// field are applied on restart.
    #[tokio::test]
    async fn seed_domain_update_mode_applies_drift() {
        init_revocation_store().await;
        let tmp = tempfile::tempdir().expect("tempdir");
        let storage = crate::db::Storage::init(tmp.path())
            .await
            .expect("storage init");
        storage.new_tenant("dom-upd").await.expect("tenant");
        let d1 = crate::domain::DomainDTO {
            id: "upd.test".into(),
            cors: vec!["https://a.test".into()],
            acme_email: None,
            cert: None,
            key: None,
            redirect_url: None,
            cookie_scope: None,
        };
        let mut tenant = storage.tenant_by_id("dom-upd").expect("tenant");
        d1.save(&mut tenant, OnConflict::Update)
            .await
            .expect("seed domain");
        let d2 = crate::domain::DomainDTO {
            cors: vec!["https://b.test".into()],
            acme_email: Some("acme@upd.test".into()),
            ..d1.clone()
        };
        d2.save(&mut tenant, OnConflict::Update)
            .await
            .expect("update re-seed");
        let dom = tenant.domain("upd.test").await.expect("domain");
        assert_eq!(
            dom.cors,
            vec!["https://b.test".to_string()],
            "update mode must apply the cors edit"
        );
        assert_eq!(
            dom.acme_email.as_deref(),
            Some("acme@upd.test"),
            "update mode must apply the acme_email edit"
        );
    }

    /// G-131 (extended): `bootstrap_tenant` must NOT create the `root`
    /// role. The apex role is platform-only (janux.toml); a runtime
    /// tenant has no cross-tenant authority.
    #[tokio::test]
    async fn bootstrap_tenant_excludes_root_role() {
        init_revocation_store().await;
        let _ = crate::crypto::setup_encryption_key(&"0".repeat(64));
        let tmp = tempfile::tempdir().expect("tempdir");
        let storage = crate::db::Storage::init(tmp.path())
            .await
            .expect("storage init");
        storage.new_tenant("no-root").await.expect("tenant");
        super::bootstrap_tenant(
            &storage,
            "no-root",
            Some("no-root.local"),
            Some("admin@no-root"),
            Some("admin@no-root.example"),
            None,
        )
        .await
        .expect("bootstrap");

        let mut tenant = storage.tenant_by_id("no-root").expect("tenant");
        let roles = tenant
            .roles_page(crate::utils::MAX_PAGE_LIMIT, 0)
            .await
            .expect("roles")
            .items;
        assert!(
            !roles.iter().any(|r| r.id == "root"),
            "runtime tenant must NOT have a root role"
        );
        // admin role does exist
        assert!(
            roles.iter().any(|r| r.id == "admin"),
            "the admin role must still be created"
        );
        // No root-bound policies leaked through
        let policies = tenant
            .policies_page(crate::utils::MAX_PAGE_LIMIT, 0)
            .await
            .expect("policies")
            .items;
        assert!(
            !policies.iter().any(|p| p.role_id == "root"),
            "runtime tenant must NOT have root-bound policies"
        );
    }

    /// G-131 (extended): first admin can be provisioned with a mobile
    /// number (OTP) instead of an email.
    #[tokio::test]
    async fn bootstrap_tenant_admin_mobile() {
        init_revocation_store().await;
        let _ = crate::crypto::setup_encryption_key(&"0".repeat(64));
        let tmp = tempfile::tempdir().expect("tempdir");
        let storage = crate::db::Storage::init(tmp.path())
            .await
            .expect("storage init");
        storage.new_tenant("mobile").await.expect("tenant");
        super::bootstrap_tenant(
            &storage,
            "mobile",
            Some("mobile.local"),
            Some("admin@mobile"),
            None,
            Some("+1-202-555-0100"),
        )
        .await
        .expect("bootstrap");

        let mut tenant = storage.tenant_by_id("mobile").expect("tenant");
        let admin = tenant.user("admin@mobile").await.expect("admin");
        let roles = tenant.user_roles(admin.id).await.expect("roles");
        assert!(
            roles.iter().any(|r| r.id == "admin"),
            "the bootstrap admin must hold the admin role"
        );
        let mobiles = tenant
            .all_mobiles(Some("admin@mobile"))
            .await
            .expect("mobiles");
        assert!(
            mobiles.iter().any(|m| m.id == "+12025550100"),
            "the bootstrap admin mobile must be attached"
        );
        assert_eq!(mobiles.len(), 1);
    }

    /// G-131 (extended): passing both admin_email and admin_mobile to
    /// bootstrap_tenant must fail with a mutual-exclusivity error.
    #[tokio::test]
    async fn bootstrap_tenant_email_mobile_mutual_exclusion() {
        init_revocation_store().await;
        let _ = crate::crypto::setup_encryption_key(&"0".repeat(64));
        let tmp = tempfile::tempdir().expect("tempdir");
        let storage = crate::db::Storage::init(tmp.path())
            .await
            .expect("storage init");
        storage.new_tenant("excl").await.expect("tenant");
        let result = super::bootstrap_tenant(
            &storage,
            "excl",
            None,
            Some("adm"),
            Some("adm@x.example"),
            Some("+1-202-555-0100"),
        )
        .await;
        assert!(result.is_err());
        assert!(
            result
                .unwrap_err()
                .to_string()
                .contains("mutually exclusive")
        );
    }

    /// `[[seed.oauth2_clients]]` under the default `on_conflict = "warning"`:
    /// first-boot-wins by `client_id` (drift is logged at boot, never applied)
    /// — an existing client (including a deactivated one) is left untouched,
    /// so admin-side edits win over the file — and the first boot provisions
    /// the client on the tenant's first seeded domain with the admin form's
    /// defaults. The `update` half is pinned by
    /// `seed_oauth2_clients_update_mode_converges_active_client`.
    #[tokio::test]
    async fn seed_oauth2_clients_upserts_idempotently() {
        let _ = crate::crypto::setup_encryption_key(&"0".repeat(64));
        let tmp = tempfile::tempdir().expect("tempdir");
        let mut storage = crate::db::Storage::init(tmp.path())
            .await
            .expect("storage init");
        let raw = r#"
name = "oc-seed"
domains = [{ id = "seed.local", cors = [] }]
policies = []
users = [{ external_id = "oc-owner", active = true, roles = [] }]
alisms = { api_key = "unused", api_secret = "unused", template_code = "unused", sign_name = "Example", region_id = "cn-shanghai", endpoint = "dysmsapi.aliyuncs.com" }

[[oauth2_clients]]
client_id = "my-app"
client_secret = "s3cret"
owner = "oc-owner"
redirect_uris = ["https://rp.example.com/cb"]
"#;
        let dto: super::TenantDTO = toml::from_str(raw).expect("dto parses");
        dto.save(&mut storage, OnConflict::Warning, true)
            .await
            .expect("first seed");

        // First boot provisions the client on the first seeded domain with the
        // admin form's defaults; the secret verifies.
        {
            let mut tenant = storage.tenant_by_id("oc-seed").expect("tenant");
            let c = tenant
                .oauth2client_get("my-app")
                .await
                .expect("client seeded");
            assert!(c.active);
            assert_eq!(c.domain_id, "seed.local");
            assert_eq!(c.grant_types, "authorization_code refresh_token");
            assert_eq!(c.response_types, "code");
            assert_eq!(c.token_endpoint_auth_method, "client_secret_post");
            assert_eq!(c.scope, "openid email profile");
            assert!(
                c.verify_secret_with_grace("s3cret").expect("verify"),
                "the seeded secret must verify"
            );
        }

        // A restart against a CHANGED file leaves the live client untouched:
        // the stored secret wins over the new file value.
        let changed = raw
            .replace("\"s3cret\"", "\"rotated-secret\"")
            .replace("/cb\"", "/other-cb\"");
        let dto2: super::TenantDTO = toml::from_str(&changed).expect("changed dto parses");
        dto2.save(&mut storage, OnConflict::Warning, true)
            .await
            .expect("re-seed");
        {
            let mut tenant = storage.tenant_by_id("oc-seed").expect("tenant");
            let c = tenant.oauth2client_get("my-app").await.expect("client");
            assert!(
                c.verify_secret_with_grace("s3cret")
                    .expect("verify old secret"),
                "the seeded secret still verifies — the re-seed left the client untouched"
            );
            assert!(
                !c.verify_secret_with_grace("rotated-secret")
                    .unwrap_or(false),
                "the new file secret must NOT replace the live one"
            );
            // Non-secret drift is equally inert: the stored redirect URIs
            // survive the changed file (the boot log warns about the drift).
            let uris = tenant
                .oauth2client_redirect_uris("my-app")
                .await
                .expect("redirect uris");
            let uris: Vec<&str> = uris.iter().map(|u| u.uri.as_str()).collect();
            assert_eq!(
                uris,
                vec!["https://rp.example.com/cb"],
                "the stored redirect URIs must survive the drifted re-seed"
            );
        }

        // An admin-side deactivation is never resurrected by a re-seed.
        {
            let mut tenant = storage.tenant_by_id("oc-seed").expect("tenant");
            tenant
                .oauth2client_delete("seed.local", "my-app")
                .await
                .expect("deactivate");
        }
        dto.save(&mut storage, OnConflict::Warning, true)
            .await
            .expect("re-seed over a deactivated client");
        let mut tenant = storage.tenant_by_id("oc-seed").expect("tenant");
        assert!(
            tenant.oauth2client_get("my-app").await.is_err(),
            "a deactivated client stays deactivated across re-seeds"
        );
    }

    /// A seed entry WITHOUT `[seed.alisms]` must parse and save: SMS is
    /// optional, and the missing backend is what makes discovery omit the
    /// mobile `otp` factor (the login page then hides it).
    #[tokio::test]
    async fn seed_tenant_without_alisms_parses_with_no_sms_config() {
        let _ = crate::crypto::setup_encryption_key(&"0".repeat(64));
        let tmp = tempfile::tempdir().expect("tempdir");
        let mut storage = crate::db::Storage::init(tmp.path())
            .await
            .expect("storage init");
        let raw = r#"
name = "no-sms"
domains = [{ id = "nosms.local", cors = [] }]
policies = []
users = []
"#;
        let dto: super::TenantDTO = toml::from_str(raw).expect("dto parses without alisms");
        dto.save(&mut storage, OnConflict::Warning, true)
            .await
            .expect("seed without alisms");
        // SMS config is file-based: no `[alisms]` block means the boot map
        // simply has no SMS entry for this tenant's domain.
        assert!(
            dto.sms_config().is_none(),
            "no SMS backend means no mobile factor"
        );
    }

    /// A seed entry with only `name` + `domains` must parse and save:
    /// `policies` and `users` are optional, so a minimal tenant (e.g. a
    /// consumer instance with no forward-auth gate and no bootstrap user)
    /// boots without a "missing configuration field" fatal.
    #[tokio::test]
    async fn seed_tenant_minimal_parses_without_policies_or_users() {
        let _ = crate::crypto::setup_encryption_key(&"0".repeat(64));
        let tmp = tempfile::tempdir().expect("tempdir");
        let mut storage = crate::db::Storage::init(tmp.path())
            .await
            .expect("storage init");
        let raw = r#"
name = "minimal"
domains = [{ id = "minimal.local", cors = [] }]
"#;
        let dto: super::TenantDTO = toml::from_str(raw).expect("dto parses without policies/users");
        dto.save(&mut storage, OnConflict::Warning, true)
            .await
            .expect("seed minimal tenant");
        let mut tenant = storage.tenant_by_id("minimal").expect("tenant");
        assert!(
            tenant
                .users_page(crate::utils::MAX_PAGE_LIMIT, 0)
                .await
                .expect("users")
                .items
                .is_empty(),
            "no bootstrap users were seeded"
        );
    }

    // ── [[seed.api_keys]] ────────────────────────────────────────────────────

    /// The first boot mints the key (registry row + a token that verifies at
    /// the CANONICALIZED issuer — the `:80` + trailing slash normalize away);
    /// a later boot against the same file SKIPS it: the token was shown once
    /// (stdout at the minting boot) and is never re-minted while the row
    /// stays live.
    #[tokio::test]
    async fn seed_api_keys_mint_once_and_skip_on_reboot() {
        init_revocation_store().await;
        let _ = crate::crypto::setup_encryption_key(&"0".repeat(64));
        let tmp = tempfile::tempdir().expect("tempdir");
        let mut storage = crate::db::Storage::init(tmp.path())
            .await
            .expect("storage init");
        let raw = r#"
name = "ak-seed"
domains = [{ id = "ak.local", cors = [] }]
roles = ["root"]
policies = []
users = [{ external_id = "root", active = true, roles = ["root"] }]

[[api_keys]]
user = "root"
issuer = "http://ak.local:80/"
label = "bootstrap"
lifetime_seconds = 86400
"#;
        let dto: super::TenantDTO = toml::from_str(raw).expect("dto parses");
        dto.save(&mut storage, OnConflict::Warning, true)
            .await
            .expect("first seed");

        // The key exists, labelled and live; its stored token decrypts to a
        // JWT that verifies like a session at the canonical issuer.
        let token = {
            let mut tenant = storage.tenant_by_id("ak-seed").expect("tenant");
            let root = tenant.user("root").await.expect("root");
            let page = tenant
                .api_keys_page(root.id, "ak.local", 10, 0)
                .await
                .expect("page");
            assert_eq!(page.items.len(), 1);
            assert_eq!(page.items[0].label, "bootstrap");
            assert!(page.items[0].revoked_at.is_none());
            assert!(page.items[0].expires_at > jiff::Timestamp::now());
            let stored = page.items[0].token.clone();
            crate::crypto::decrypt_secret_strict(&stored).expect("seeded api key token decrypts")
        };
        {
            let mut tenant = storage.tenant_by_id("ak-seed").expect("tenant");
            let decision = crate::utils::validate_token::<crate::db::JwtData>(
                &mut tenant,
                "http://ak.local",
                "ak.local",
                &token,
                crate::utils::ValidateOpts::default(),
            )
            .await
            .expect("a seeded key verifies at its canonical issuer");
            assert_eq!(
                decision.claims.data.typ.as_deref(),
                Some(crate::db::API_KEY_TYP)
            );
            assert_eq!(
                decision.claims.data.roles,
                std::collections::HashSet::from(["root".to_string()])
            );
        }

        // A restart against the same file skips: still exactly one row, and
        // the ORIGINAL token still verifies (nothing was re-minted).
        let dto2: super::TenantDTO = toml::from_str(raw).expect("dto parses");
        dto2.save(&mut storage, OnConflict::Warning, true)
            .await
            .expect("re-seed");
        let mut tenant = storage.tenant_by_id("ak-seed").expect("tenant");
        let root = tenant.user("root").await.expect("root");
        let page = tenant
            .api_keys_page(root.id, "ak.local", 10, 0)
            .await
            .expect("page");
        assert_eq!(
            page.items.len(),
            1,
            "the re-seed must NOT mint a duplicate while the row is live"
        );
        crate::utils::validate_token::<crate::db::JwtData>(
            &mut tenant,
            "http://ak.local",
            "ak.local",
            &token,
            crate::utils::ValidateOpts::default(),
        )
        .await
        .expect("the original token still verifies after the skip");
    }

    /// Q3: a REVOKED seeded label is NEVER revived — re-seeding over a
    /// revoked row warns and skips: still exactly one row, still revoked,
    /// old token blacklisted. Rotating a retired label means seeding a NEW
    /// label (the operator's kill switch is honored, not worked around).
    #[tokio::test]
    async fn seed_api_key_revoked_row_skips_never_revives() {
        init_revocation_store().await;
        let _ = crate::crypto::setup_encryption_key(&"0".repeat(64));
        let tmp = tempfile::tempdir().expect("tempdir");
        let mut storage = crate::db::Storage::init(tmp.path())
            .await
            .expect("storage init");
        let raw = r#"
name = "ak-revoke"
domains = [{ id = "akr.local", cors = [] }]
roles = ["root"]
policies = []
users = [{ external_id = "root", active = true, roles = ["root"] }]

[[api_keys]]
user = "root"
issuer = "http://akr.local"
label = "ci"
"#;
        let dto: super::TenantDTO = toml::from_str(raw).expect("dto parses");
        dto.save(&mut storage, OnConflict::Warning, true)
            .await
            .expect("first seed");
        let first_token = {
            let mut tenant = storage.tenant_by_id("ak-revoke").expect("tenant");
            let root = tenant.user("root").await.expect("root");
            let page = tenant
                .api_keys_page(root.id, "akr.local", 10, 0)
                .await
                .expect("page");
            assert_eq!(page.items.len(), 1);
            let row = &page.items[0];
            let stored = row.token.clone();
            let token =
                crate::crypto::decrypt_secret_strict(&stored).expect("seeded api key token decrypts");
            // The operator retires the seeded key through the registry path.
            assert!(
                tenant
                    .revoke_api_key(root.id, row.id)
                    .await
                    .expect("revoke"),
                "revoking the seeded key must succeed"
            );
            token
        };
        // Re-seed: the revoked label is skipped (WARN), never re-minted.
        dto.save(&mut storage, OnConflict::Warning, true)
            .await
            .expect("re-seed over a revoked label must not fail the boot");
        let mut tenant = storage.tenant_by_id("ak-revoke").expect("tenant");
        let root = tenant.user("root").await.expect("root");
        let page = tenant
            .api_keys_page(root.id, "akr.local", 10, 0)
            .await
            .expect("page");
        assert_eq!(
            page.items.len(),
            1,
            "a revoked label is never re-minted — still exactly one row (Q3)"
        );
        assert!(
            page.items[0].revoked_at.is_some(),
            "the row stays revoked — revocation is a kill switch"
        );
        // The OLD token stays blacklisted.
        assert!(matches!(
            crate::utils::validate_token::<crate::db::JwtData>(
                &mut tenant,
                "http://akr.local",
                "akr.local",
                &first_token,
                crate::utils::ValidateOpts::default(),
            )
            .await,
            Err(crate::utils::TokenReject::Revoked)
        ));
    }

    /// D3: an EXPIRED seeded label rotates IN PLACE on re-seed — still
    /// exactly one row (same id), live again, and the fresh token verifies.
    /// The re-seeding boot prints the fresh token (the stdout handoff); the
    /// registry itself never re-exposes it.
    #[tokio::test]
    async fn seed_api_key_expired_row_rotates_in_place() {
        init_revocation_store().await;
        let _ = crate::crypto::setup_encryption_key(&"0".repeat(64));
        let tmp = tempfile::tempdir().expect("tempdir");
        let mut storage = crate::db::Storage::init(tmp.path())
            .await
            .expect("storage init");
        let raw = r#"
name = "ak-rotate"
domains = [{ id = "akrot.local", cors = [] }]
roles = ["root"]
policies = []
users = [{ external_id = "root", active = true, roles = ["root"] }]

[[api_keys]]
user = "root"
issuer = "http://akrot.local"
label = "ci"
lifetime_seconds = 86400
"#;
        let dto: super::TenantDTO = toml::from_str(raw).expect("dto parses");
        dto.save(&mut storage, OnConflict::Warning, true)
            .await
            .expect("first seed");
        let (row_id, first_token) = {
            let mut tenant = storage.tenant_by_id("ak-rotate").expect("tenant");
            let root = tenant.user("root").await.expect("root");
            let page = tenant
                .api_keys_page(root.id, "akrot.local", 10, 0)
                .await
                .expect("page");
            assert_eq!(page.items.len(), 1);
            (
                page.items[0].id,
                crate::crypto::decrypt_secret_strict(&page.items[0].token)
                    .expect("seeded api key token decrypts"),
            )
        };
        // Age the row into the past — the state machine keys off the
        // REGISTRY row's `expires_at`.
        {
            let mut tenant = storage.tenant_by_id("ak-rotate").expect("tenant");
            let past =
                jiff::Timestamp::from_second(jiff::Timestamp::now().as_second() - 60).unwrap();
            toasty::update!(
                crate::apikey::ApiKey::filter(crate::apikey::ApiKey::fields().label().eq("ci")) {
                    expires_at: past
                }
            )
            .exec(&mut tenant.database)
            .await
            .expect("expire the row");
        }
        // Re-seed: rotate in place, print the fresh token.
        dto.save(&mut storage, OnConflict::Warning, true)
            .await
            .expect("re-seed over an expired label");
        let mut tenant = storage.tenant_by_id("ak-rotate").expect("tenant");
        let root = tenant.user("root").await.expect("root");
        let page = tenant
            .api_keys_page(root.id, "akrot.local", 10, 0)
            .await
            .expect("page");
        assert_eq!(page.items.len(), 1, "rotation never appends a twin row");
        assert_eq!(page.items[0].id, row_id, "the SAME row rotated");
        assert!(page.items[0].revoked_at.is_none());
        assert!(
            page.items[0].expires_at > jiff::Timestamp::now(),
            "the row is live again after rotation"
        );
        let fresh =
            crate::crypto::decrypt_secret_strict(&page.items[0].token).expect("token decrypts");
        assert_ne!(fresh, first_token, "rotation mints a fresh token");
        crate::utils::validate_token::<crate::db::JwtData>(
            &mut tenant,
            "http://akrot.local",
            "akrot.local",
            &fresh,
            crate::utils::ValidateOpts::default(),
        )
        .await
        .expect("the rotated token verifies");
    }

    /// N3: a label whose seed entry now names a DIFFERENT user is a loud boot
    /// failure — a labelled key never changes owner. The original row
    /// survives untouched.
    #[tokio::test]
    async fn seed_api_key_user_drift_fails_loudly() {
        init_revocation_store().await;
        let _ = crate::crypto::setup_encryption_key(&"0".repeat(64));
        let tmp = tempfile::tempdir().expect("tempdir");
        let mut storage = crate::db::Storage::init(tmp.path())
            .await
            .expect("storage init");
        let raw = r#"
name = "ak-drift"
domains = [{ id = "akdrift.local", cors = [] }]
roles = ["root"]
policies = []
users = [{ external_id = "root", active = true, roles = ["root"] }]

[[api_keys]]
user = "root"
issuer = "http://akdrift.local"
label = "shared"
"#;
        let dto: super::TenantDTO = toml::from_str(raw).expect("dto parses");
        dto.save(&mut storage, OnConflict::Warning, true)
            .await
            .expect("first seed");
        // The same label, now pointing at a different user.
        let drifted = r#"
name = "ak-drift"
domains = [{ id = "akdrift.local", cors = [] }]
roles = ["root", "user"]
policies = []
users = [
  { external_id = "root", active = true, roles = ["root"] },
  { external_id = "second", active = true, roles = ["user"] },
]

[[api_keys]]
user = "second"
issuer = "http://akdrift.local"
label = "shared"
"#;
        let dto2: super::TenantDTO = toml::from_str(drifted).expect("dto parses");
        let err = dto2
            .save(&mut storage, OnConflict::Warning, true)
            .await
            .expect_err("user drift must fail the boot loudly");
        assert!(
            err.to_string().contains("DIFFERENT user"),
            "unexpected error: {err}"
        );
        // The original row survives: one row, root-owned, live.
        let mut tenant = storage.tenant_by_id("ak-drift").expect("tenant");
        let root = tenant.user("root").await.expect("root");
        let page = tenant
            .api_keys_page(root.id, "akdrift.local", 10, 0)
            .await
            .expect("page");
        assert_eq!(page.items.len(), 1);
        assert!(page.items[0].revoked_at.is_none());
        assert!(page.items[0].expires_at > jiff::Timestamp::now());
    }

    /// Every seeded-key violation is a loud boot failure that leaves NO row:
    /// unknown user, inactive user, role escalation, non-canonical issuer.
    #[tokio::test]
    async fn seed_api_key_refusals_leave_no_row() {
        init_revocation_store().await;
        let _ = crate::crypto::setup_encryption_key(&"0".repeat(64));
        let tmp = tempfile::tempdir().expect("tempdir");
        let mut storage = crate::db::Storage::init(tmp.path())
            .await
            .expect("storage init");
        let base = r#"
name = "ak-refuse"
domains = [{ id = "akr2.local", cors = [] }]
roles = ["root", "user"]
policies = []
users = [
  { external_id = "root", active = true, roles = ["root"] },
  { external_id = "ghost", active = false, roles = ["user"] },
]
"#;

        async fn must_fail(storage: &mut crate::db::Storage, raw: String, want: &str) {
            let dto: super::TenantDTO = toml::from_str(&raw).expect("dto parses");
            let err = dto
                .save(storage, OnConflict::Warning, true)
                .await
                .expect_err("the seed must fail loudly");
            assert!(
                err.to_string().contains(want),
                "expected '{want}' in: {err}"
            );
        }

        let keys = |body: &str| format!("{base}\n[[api_keys]]\n{body}\n");
        must_fail(
            &mut storage,
            keys("user = \"nobody\"\nissuer = \"http://akr2.local\"\nlabel = \"k\"\n"),
            "no such user",
        )
        .await;
        must_fail(
            &mut storage,
            keys("user = \"ghost\"\nissuer = \"http://akr2.local\"\nlabel = \"k\"\n"),
            "deactivated",
        )
        .await;
        must_fail(
            &mut storage,
            keys("user = \"root\"\nissuer = \"http://akr2.local\"\nlabel = \"k\"\nroles = [\"user\"]\n"),
            "subset",
        )
        .await;
        must_fail(
            &mut storage,
            keys("user = \"root\"\nissuer = \"akr2.local/login\"\nlabel = \"k\"\n"),
            "canonical origin",
        )
        .await;

        // No row survived any refused attempt.
        let mut tenant = storage.tenant_by_id("ak-refuse").expect("tenant");
        let root = tenant.user("root").await.expect("root");
        let page = tenant
            .api_keys_page(root.id, "akr2.local", 10, 0)
            .await
            .expect("page");
        assert!(page.items.is_empty(), "a refused seed leaves no key row");
    }
}
