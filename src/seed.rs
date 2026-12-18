use crate::config::OAuth2ClientSeedDTO;
use crate::config::OTPDTO;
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
    /// mobile factor: `OTPDTO::load` returns None and discovery omits `otp`).
    #[serde(default)]
    alisms: Option<OTPDTO>,
    /// Preset IdPs for the admin "Social providers" Issuer-URL picker.
    #[serde(default)]
    social: Option<SocialDTO>,
    /// Downstream OAuth2 clients provisioned at boot (RP credentials for apps
    /// that *call* janux). Idempotent by `client_id`: an existing client —
    /// including one an admin deactivated — is left untouched.
    #[serde(default)]
    oauth2_clients: Vec<OAuth2ClientSeedDTO>,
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

    pub async fn save(&self, storage: &mut Storage) -> Result<()> {
        let mut tenant = {
            if let Some(existing) = storage.tenant_by_id(&self.name) {
                existing
            } else {
                storage.new_tenant(&self.name).await?
            }
        };
        for d in self.domains.iter() {
            d.save(&mut tenant).await?;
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
            u.save(&mut tenant).await?;
        }
        for p in self.policies.iter() {
            p.save(&mut tenant).await?;
        }
        if let Some(resend) = &self.resend {
            resend.save(&mut tenant).await?;
        }
        if let Some(zonemail) = &self.zonemail {
            zonemail.save(&mut tenant).await?;
        }
        if let Some(smtp) = &self.smtp {
            smtp.save(&mut tenant).await?;
        }
        if let Some(backend) = &self.mail_backend {
            tenant
                .config_set(crate::config::MAIL_BACKEND, serde_json::json!(backend))
                .await?;
        }
        if let Some(alisms) = &self.alisms {
            alisms.save(&mut tenant).await?;
        }
        if let Some(social) = &self.social {
            social.save(&mut tenant).await?;
        }
        // Downstream OAuth2 clients: idempotent per `client_id` (admin-side
        // edits, rotations, and deactivations win over the file). Registered on
        // the row's own `domain`, defaulting to the tenant's first seeded
        // domain.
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
                )
                .await
                .map_err(|e| anyhow::anyhow!("oauth2 client '{}': {e}", c.client_id))?;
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

    // G-131: the first admin must be able to SIGN IN. Created users are
    // credential-less and strict signup refuses the pre-existing
    // username, so the vouched credential is attached here at the trust
    // anchor. It lands UNVERIFIED — the admin proves ownership at first
    // login via the normal ceremony (magic-link for email, OTP for
    // mobile). Mobile needs no verified flag: possession IS the proof.
    if let Some(admin) = admin {
        let mut tenant = storage
            .tenant_by_id(tenant_name)
            .ok_or_else(|| anyhow::anyhow!("Tenant '{}' not found", tenant_name))?;
        tenant.user_create(admin).await?;
        tenant
            .user_add_role(&Caller::Bootstrap, admin, "admin")
            .await?;
        if let Some(email) = admin_email {
            tenant.email_create(admin, &email.to_lowercase()).await?;
        } else if let Some(mobile) = admin_mobile {
            tenant.mobile_create(admin, mobile).await?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {

    use crate::server::JanuxConfig;
    use std::sync::LazyLock;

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
            // fixture; the canonical one lives in examples/.
            vec!["examples/janux.example".into()]
        };
        let cfg = JanuxConfig::load_from(None, &files)
            .expect("janux.toml must load through the production config path");
        let tenants = cfg.seed.expect("janux.toml must define [[seed]] tenants");
        let tenant = tenants
            .iter()
            .find(|t| t.name == "localhost")
            .expect("localhost tenant seeded");

        assert_eq!(tenant.roles, vec!["root", "admin", "scim", "user", "guest"]);

        // The builtin catalog is the constitution of the level gate —
        // pin it here so a change is a deliberate, reviewed act.
        assert_eq!(
            crate::role::BUILTIN_ROLES,
            &[
                ("root", 100),
                ("admin", 80),
                ("scim", 60),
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
            .find(|u| u.name == "root")
            .expect("bootstrap root seeded");
        assert!(root.active);
        assert!(
            root.roles.contains(&"root".to_string()),
            "root user must hold the root role"
        );
        let admin = tenant
            .users
            .iter()
            .find(|u| u.name == "admin")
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
                op.name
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
                    u.name,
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

    /// `[[policies]]` seeding is first-boot-wins on the UNIQUE key
    /// `(tenant_id, resource, domain_id, role_id, action)`: a re-seed against
    /// the same file must NOT duplicate the row — the old blind re-INSERT did
    /// exactly that for a NULL `action` (SQLite's UNIQUE index treats NULLs as
    /// distinct) and hard-failed the boot for a non-NULL `action` (constraint
    /// violation). Both shapes are pinned here.
    #[tokio::test]
    async fn seed_policies_do_not_duplicate_on_reboot() {
        init_revocation_store().await;
        let tmp = tempfile::tempdir().expect("tempdir");
        let storage = crate::db::Storage::init(tmp.path())
            .await
            .expect("storage init");
        storage
            .new_tenant("pol-reboot")
            .await
            .expect("tenant");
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
        dto.save(&mut tenant).await.expect("seed 1");
        dto.save(&mut tenant)
            .await
            .expect("re-seed with NULL action");
        // The non-NULL-action shape: the old path failed the boot here.
        dto.action = Some(crate::db::HttpMethod::GET);
        dto.resource = "/app2".to_string();
        dto.save(&mut tenant).await.expect("seed 2");
        dto.save(&mut tenant)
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

    /// First-boot-wins for policies: a re-seed whose NON-KEY fields drifted
    /// (`allowed` here) leaves the stored row untouched — the config edit is
    /// NOT applied (same contract as social providers / oauth2 clients).
    #[tokio::test]
    async fn seed_policy_does_not_apply_config_drift() {
        init_revocation_store().await;
        let tmp = tempfile::tempdir().expect("tempdir");
        let storage = crate::db::Storage::init(tmp.path())
            .await
            .expect("storage init");
        storage
            .new_tenant("pol-drift")
            .await
            .expect("tenant");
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
        dto.save(&mut tenant).await.expect("seed");
        // A later config flips the verdict on the SAME key (domain/resource/
        // role/action unchanged). First-boot-wins must NOT rewrite the row.
        let drifted = crate::policy::PolicyDTO {
            allowed: false,
            ..dto.clone()
        };
        drifted.save(&mut tenant).await.expect("re-seed");
        let rows = crate::policy::Policy::filter(
            crate::policy::Policy::fields().tenant_id().eq("pol-drift"),
        )
        .exec(&mut tenant.database)
        .await
        .expect("policy query");
        assert_eq!(rows.len(), 1, "the drifted re-seed must not duplicate the row");
        assert!(
            rows[0].allowed,
            "the stored verdict must survive the drifted re-seed"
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
    /// (lowercased), idempotently across re-seeds — which also makes
    /// "add the email, restart" the repair path for an already-booted
    /// credential-less account.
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
            name: "seeded".into(),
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
        dto.save(&mut tenant).await.expect("seed user");
        // Seeding runs on every boot — the attach must be idempotent.
        dto.save(&mut tenant).await.expect("re-seed");

        let owner = tenant
            .user_by_email("seeded@example.com")
            .await
            .expect("vouched email attached lowercase");
        assert_eq!(owner.name, "seeded");
        let emails = tenant.all_emails(Some("seeded")).await.expect("emails");
        assert!(
            emails.iter().any(|e| e.verified),
            "the vouched credential must be verified — signin, not signup"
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
            Some("+1-555-0100"),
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
            mobiles.iter().any(|m| m.id == "+15550100"),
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
            Some("+1-555-0100"),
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

    /// `[[seed.oauth2_clients]]` mirrors the provider seed: first-boot-wins
    /// by `client_id` (drift is logged at boot, never applied) — an existing
    /// client (including a deactivated one) is left untouched, so admin-side
    /// edits win over the file — and the first boot provisions the client on
    /// the tenant's first seeded domain with the admin form's defaults.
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
users = []
alisms = { api_key = "unused", api_secret = "unused", template_code = "unused", sign_name = "Example", region_id = "cn-shanghai", endpoint = "dysmsapi.aliyuncs.com" }

[[oauth2_clients]]
client_id = "my-app"
client_secret = "s3cret"
redirect_uris = ["https://rp.example.com/cb"]
"#;
        let dto: super::TenantDTO = toml::from_str(raw).expect("dto parses");
        dto.save(&mut storage).await.expect("first seed");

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
        dto2.save(&mut storage).await.expect("re-seed");
        {
            let mut tenant = storage.tenant_by_id("oc-seed").expect("tenant");
            let c = tenant
                .oauth2client_get("my-app")
                .await
                .expect("client");
            assert!(
                c.verify_secret_with_grace("s3cret")
                    .expect("verify old secret"),
                "the seeded secret still verifies — the re-seed left the client untouched"
            );
            assert!(
                !c.verify_secret_with_grace("rotated-secret").unwrap_or(false),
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
        dto.save(&mut storage)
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
    async fn seed_tenant_without_alisms_parses_and_loads_none() {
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
        let dto: super::TenantDTO =
            toml::from_str(raw).expect("dto parses without alisms");
        dto.save(&mut storage).await.expect("seed without alisms");
        let mut tenant = storage.tenant_by_id("no-sms").expect("tenant");
        assert!(
            crate::config::OTPDTO::load(&mut tenant).await.is_none(),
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
        dto.save(&mut storage).await.expect("seed minimal tenant");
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
}
