//! Two-tenant isolation regression suite — roadmap P0-2.
//!
//! Every role/lifecycle test in the tree was single-tenant — exactly why
//! C-1, H-1, H-2, H-3 and M-15 survived the security review. This file is
//! the audit's live probe made permanent: **two tenants, ONE shared
//! database, the same role names on both, colliding external_ids.** Extend
//! it with every future isolation fix.
//!
//! Coverage (docs/roadmap.md IDs):
//! - **C-1** — `user_by_external_id` / `resolve_admin` cannot resolve across
//!   tenants; the lifecycle mutators (`user_*_by_id`) and the provision
//!   funnel refuse foreign targets; role grant/revoke refuse foreign targets.
//! - **H-1** — `(tenant_id, external_id)` is unique WITHIN a tenant at the
//!   storage level, while the same id may exist in two tenants (the old
//!   global duplicate check was a cross-tenant identifier-squatting DoS).
//! - **H-2** — role-membership resolution is tenant-scoped: a same-named
//!   role in another tenant cannot contaminate `user_roles` /
//!   `user_effective_level` (the probe: A's level inflated to 90 by B's
//!   custom role).
//! - **H-3** — UUID resolution (`resolve`, `user_by_id_in_tenant`) is
//!   tenant-scoped; a foreign UUID is a not-found. (The SCIM `{id}`
//!   endpoint 404 rides the same primitive; endpoint-level coverage lives
//!   in the scim.rs suite.)
//! - **M-15** — seed convergence never touches a foreign tenant's user: a
//!   colliding seed external_id creates the seeding tenant's OWN account.
//! - **M-17** — subsumed: `email/attach` / `otp/attach` resolve through
//!   `resolve_admin`, which can no longer reach a foreign account (C-1 test
//!   1 pins the resolver).

use crate::config::OnConflict;
use crate::db::{JwtData, Storage};
use crate::role::{BUILTIN_ROLES, Caller, UserRole};
use crate::user::UserDTO;
use std::collections::HashSet;
use std::sync::LazyLock;
use tempfile::TempDir;

const TENANT_A: &str = "tenant-a";
const TENANT_B: &str = "tenant-b";
const DOMAIN_A: &str = "a.localhost";
const DOMAIN_B: &str = "b.localhost";

/// The revocation store is a process-wide singleton, so all tests share one
/// backing directory that must outlive every individual test's TempDir
/// (same pattern as the user.rs/scim.rs test modules — G-127).
static TEST_STORE_DIR: LazyLock<tempfile::TempDir> =
    LazyLock::new(|| tempfile::tempdir().expect("tempdir"));

/// toasty spawns the store's connection task on whichever runtime is current
/// during `init_global`; a `#[tokio::test]` runtime dies with its test.
/// Initialize once on a dedicated multi-thread runtime whose workers outlive
/// every individual test.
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

/// Two tenants on ONE shared database, each with the full builtin role
/// catalog — the same role NAMES on both, the ambiguity that made H-2's
/// relation join dangerous — and one domain each.
async fn two_tenant_env() -> (Storage, TempDir) {
    init_revocation_store().await;
    let tmp = tempfile::tempdir().expect("tempdir");
    let storage = Storage::init(tmp.path()).await.expect("storage init");
    for (tenant, domain) in [(TENANT_A, DOMAIN_A), (TENANT_B, DOMAIN_B)] {
        storage.new_tenant(tenant).await.expect("tenant");
        storage.add_domain(domain, tenant).await.expect("domain");
        let mut t = storage.tenant_by_id(tenant).expect("tenant handle");
        for (name, _) in BUILTIN_ROLES {
            t.role_create(&Caller::Bootstrap, name, 0)
                .await
                .expect("builtin role");
        }
    }
    (storage, tmp)
}

/// A tenant-A `admin`-level session caller — the C-1 attack's principal:
/// the R1 level gate lets it grant any role below `admin`.
fn admin_caller_a(user_id: uuid::Uuid) -> Caller {
    Caller::Jwt(JwtData {
        user: user_id.to_string(),
        username: "admin-a".to_string(),
        domain: DOMAIN_A.to_string(),
        mfa: HashSet::new(),
        roles: HashSet::from(["admin".to_string()]),
        groups: Vec::new(),
        typ: None,
        scope: None,
        jti: None,
        client_id: None,
    })
}

/// C-1 (root cause): the external join key resolves only WITHIN its own
/// tenant. The pre-fix global resolver made every tenant's accounts
/// addressable from any other tenant — the first link of the probe-verified
/// takeover chain — and this also subsumes M-17 (`email/attach`,
/// `otp/attach` and friends resolve through `resolve_admin`).
#[tokio::test]
async fn external_id_resolution_is_tenant_scoped() {
    let (storage, _tmp) = two_tenant_env().await;
    // Tenant B owns the account carrying external_id "emp-001".
    let victim_b = {
        let mut b = storage.tenant_by_id(TENANT_B).expect("b");
        b.user_create_external(Some("emp-001"), true)
            .await
            .expect("create B user")
    };
    {
        let mut a = storage.tenant_by_id(TENANT_A).expect("a");
        assert!(
            a.user_by_external_id("emp-001").await.is_err(),
            "tenant A must not resolve tenant B's external id"
        );
        assert!(
            a.resolve_admin("emp-001").await.is_err(),
            "resolve_admin must not reach across tenants (M-17 surface)"
        );
        assert!(
            a.resolve(&victim_b.id.to_string()).await.is_err(),
            "the UUID chain must not reach across tenants either"
        );
    }
    // Tenant B still resolves its own.
    {
        let mut b = storage.tenant_by_id(TENANT_B).expect("b");
        assert!(b.user_by_external_id("emp-001").await.is_ok());
        assert!(b.resolve_admin("emp-001").await.is_ok());
    }
}

/// C-1 (the attack): a tenant-A `admin` grants a role to a tenant-B account
/// by its external_id. The R1 level gate PASSES (caller vs ROLE level only —
/// it has no concept of the target's tenant), so only the ownership
/// assertion stands between the caller and the takeover chain. The same
/// external_id is created in BOTH tenants here — the pre-fix global
/// duplicate check refused the second creation outright.
#[tokio::test]
async fn cross_tenant_role_grant_refused() {
    let (storage, _tmp) = two_tenant_env().await;
    let (victim_b, attacker_a) = {
        let mut b = storage.tenant_by_id(TENANT_B).expect("b");
        let victim = b
            .user_create_external(Some("emp-001"), true)
            .await
            .expect("victim");
        drop(b);
        let mut a = storage.tenant_by_id(TENANT_A).expect("a");
        let attacker = a
            .user_create_external(Some("emp-001"), true)
            .await
            .expect("attacker");
        (victim, attacker)
    };
    let caller = admin_caller_a(attacker_a.id);
    {
        let mut a = storage.tenant_by_id(TENANT_A).expect("a");
        let err = a
            .user_add_role_by_id(&caller, victim_b.id, "scim")
            .await
            .expect_err("cross-tenant grant must be refused");
        // Refused as not-found — the target's existence is never confirmed.
        assert!(err.to_string().contains("not found"), "{err}");
        // The symmetric revocation path is refused too.
        assert!(a
            .user_del_role_by_id(&caller, victim_b.id, "scim")
            .await
            .is_err());
    }
    // The victim holds no roles, and no foreign membership was injected.
    {
        let mut b = storage.tenant_by_id(TENANT_B).expect("b");
        assert!(b
            .user_roles(victim_b.id)
            .await
            .expect("roles")
            .is_empty());
        assert!(
            b.user_by_external_id("emp-001").await.is_ok(),
            "tenant B's own account is untouched"
        );
    }
}

/// H-2: role-membership resolution is tenant-scoped. The pre-fix relation
/// join matched `roles.id = user_roles.role_id` WITHOUT `tenant_id`, and
/// role ids are names every tenant seeds identically — the join matched a
/// foreign tenant's same-named role and contaminated every
/// `require_above_user` decision (probe-verified: A's level inflated to 90
/// by B's custom "support"). Here the contaminated state is planted
/// DIRECTLY (a `UserRole` row on A pointing at the name "support"), so the
/// test pins the JOIN scoping, not just the resolver.
#[tokio::test]
async fn role_membership_join_is_tenant_scoped() {
    let (storage, _tmp) = two_tenant_env().await;
    // Tenant B defines a HIGH-LEVEL custom role "support" (90) and grants
    // it to one of its users.
    let user_b = {
        let mut b = storage.tenant_by_id(TENANT_B).expect("b");
        b.role_create(&Caller::Bootstrap, "support", 90)
            .await
            .expect("role");
        let u = b
            .user_create_external(Some("u-b"), true)
            .await
            .expect("user");
        b.user_add_role_by_id(&Caller::Bootstrap, u.id, "support")
            .await
            .expect("grant");
        u
    };
    // Tenant A's user carries a membership row naming "support" — no such
    // role exists on A. (No Role row on A ⇒ the join must NOT resolve B's.)
    let user_a = {
        let mut a = storage.tenant_by_id(TENANT_A).expect("a");
        let u = a
            .user_create_external(Some("u-a"), true)
            .await
            .expect("user");
        toasty::create!(UserRole {
            tenant_id: TENANT_A.to_string(),
            user_id: u.id,
            role_id: "support".to_string(),
        })
        .exec(&mut a.database)
        .await
        .expect("plant membership");
        u
    };
    {
        let mut a = storage.tenant_by_id(TENANT_A).expect("a");
        assert_eq!(
            a.user_effective_level(user_a.id).await,
            None,
            "a foreign tenant's same-named role must not inflate the level"
        );
        assert!(a
            .user_roles(user_a.id)
            .await
            .expect("roles")
            .is_empty());
    }
    {
        let mut b = storage.tenant_by_id(TENANT_B).expect("b");
        // The legitimate path still resolves.
        assert_eq!(b.user_effective_level(user_b.id).await, Some(90));
        let roles: Vec<String> = b
            .user_roles(user_b.id)
            .await
            .expect("roles")
            .into_iter()
            .map(|r| r.id)
            .collect();
        assert_eq!(roles, vec!["support".to_string()]);
    }
}

/// C-1 (defense in depth): every lifecycle mutator — the by-id wrappers AND
/// the provision funnel behind them — refuses a foreign-tenant target, and
/// the target survives untouched (still active, external_id unchanged, no
/// squatted id landed).
#[tokio::test]
async fn cross_tenant_lifecycle_refused() {
    let (storage, _tmp) = two_tenant_env().await;
    let victim_b = {
        let mut b = storage.tenant_by_id(TENANT_B).expect("b");
        b.user_create_external(Some("emp-002"), true)
            .await
            .expect("victim")
    };
    let caller = admin_caller_a(uuid::Uuid::now_v7());
    {
        let mut a = storage.tenant_by_id(TENANT_A).expect("a");
        let outcomes = [
            a.user_activate_by_id(&caller, victim_b.id).await,
            a.user_deactivate_by_id(&caller, victim_b.id).await,
            a.user_delete_by_id(&caller, victim_b.id).await,
            a.user_add_role_by_id(&caller, victim_b.id, "guest").await,
            a.user_del_role_by_id(&caller, victim_b.id, "guest").await,
            a.funnel_update_user(victim_b.id, Some(false), None).await,
            a.funnel_update_user(victim_b.id, None, Some(Some("squat".to_string())))
                .await,
            a.funnel_delete_user(victim_b.id).await,
        ];
        for (i, outcome) in outcomes.into_iter().enumerate() {
            assert!(
                outcome.is_err(),
                "cross-tenant mutation #{i} must be refused"
            );
        }
    }
    {
        let mut b = storage.tenant_by_id(TENANT_B).expect("b");
        let v = b.user_by_id(victim_b.id).await.expect("victim survives");
        assert!(v.active, "victim must stay active");
        assert_eq!(v.external_id.as_deref(), Some("emp-002"));
        assert!(
            b.user_by_external_id("squat").await.is_err(),
            "no squatted external_id may land"
        );
    }
}

/// H-3 (resolution side): the credential-chain resolver's UUID branch is
/// tenant-scoped — a foreign UUID is a not-found, never a cross-tenant
/// resolution. The SCIM `{id}` path (`resolve_path_user`) rides the same
/// primitive and 404s on foreign UUIDs.
#[tokio::test]
async fn foreign_uuid_resolve_refused() {
    let (storage, _tmp) = two_tenant_env().await;
    let victim_b = {
        let mut b = storage.tenant_by_id(TENANT_B).expect("b");
        b.user_create_external(Some("emp-003"), true)
            .await
            .expect("victim")
    };
    {
        let mut a = storage.tenant_by_id(TENANT_A).expect("a");
        assert!(
            a.resolve(&victim_b.id.to_string()).await.is_err(),
            "foreign UUID must not resolve on tenant A"
        );
        assert!(a.user_by_id_in_tenant(victim_b.id).await.is_err());
    }
    {
        let mut b = storage.tenant_by_id(TENANT_B).expect("b");
        assert!(b.resolve(&victim_b.id.to_string()).await.is_ok());
        assert!(b.user_by_id_in_tenant(victim_b.id).await.is_ok());
    }
}

/// H-1 + C-1 (storage guard): `(tenant_id, external_id)` is unique WITHIN a
/// tenant — a duplicate write through the funnel is refused by the index —
/// while the SAME external_id may exist in two tenants (the old global
/// check made every tenant's identifier space a shared, squat-able resource:
/// a cross-tenant DoS on `admin`, `root`, employee IDs, …).
#[tokio::test]
async fn external_id_unique_per_tenant_not_globally() {
    let (storage, _tmp) = two_tenant_env().await;
    // The same external_id in BOTH tenants: creation succeeds twice.
    {
        let mut a = storage.tenant_by_id(TENANT_A).expect("a");
        a.user_create_external(Some("admin"), true)
            .await
            .expect("A claims 'admin'");
    }
    {
        let mut b = storage.tenant_by_id(TENANT_B).expect("b");
        b.user_create_external(Some("admin"), true)
            .await
            .expect("B claims 'admin' too");
    }
    // WITHIN a tenant the id is unique: a second creation claim is refused,
    // and the funnel cannot converge an account onto a taken id.
    let (x, y) = {
        let mut a = storage.tenant_by_id(TENANT_A).expect("a");
        let x = a
            .user_create_external(Some("emp-x"), true)
            .await
            .expect("x");
        let y = a.user_create_external(None, true).await.expect("y");
        assert!(
            a.user_create_external(Some("emp-x"), true).await.is_err(),
            "a second claim of a taken id must be refused"
        );
        (x, y)
    };
    {
        let mut a = storage.tenant_by_id(TENANT_A).expect("a");
        let err = a
            .funnel_update_user(y.id, None, Some(Some("emp-x".to_string())))
            .await
            .expect_err("duplicate external_id write must fail");
        // The storage-level guard fired (the unique index), not just the
        // check-then-write path.
        assert!(
            err.to_string().to_lowercase().contains("unique"),
            "expected a uniqueness failure, got: {err}"
        );
        assert_eq!(
            a.user_by_external_id("emp-x")
                .await
                .expect("x resolves")
                .id,
            x.id,
            "the original claimant is untouched"
        );
    }
}

/// M-15: seed convergence keys on the external join key. With the C-1
/// resolver scoped, a seed entry whose external_id matches ANOTHER tenant's
/// user creates the seeding tenant's OWN account instead of converging the
/// foreign one (the probe: the foreign user picked up the seed tenant's
/// roles and a magic-link email credential, then signed in as it).
#[tokio::test]
async fn seed_never_converges_foreign_user() {
    let (storage, _tmp) = two_tenant_env().await;
    // Tenant B's user holds the external_id the seed will target.
    let victim_b = {
        let mut b = storage.tenant_by_id(TENANT_B).expect("b");
        b.user_create_external(Some("seeded-admin"), true)
            .await
            .expect("victim")
    };
    // Tenant A seeds the SAME external_id — with a role and a vouched email.
    {
        let mut a = storage.tenant_by_id(TENANT_A).expect("a");
        let dto = UserDTO {
            external_id: "seeded-admin".to_string(),
            active: true,
            roles: vec!["admin".to_string()],
            email: Some("seed@a.local".to_string()),
        };
        dto.save(&mut a, OnConflict::Update)
            .await
            .expect("seed save");
    }
    // Tenant A got its OWN account — created, converged, and emailed.
    {
        let mut a = storage.tenant_by_id(TENANT_A).expect("a");
        let own = a
            .user_by_external_id("seeded-admin")
            .await
            .expect("A's own seed user");
        let roles: Vec<String> = a
            .user_roles(own.id)
            .await
            .expect("roles")
            .into_iter()
            .map(|r| r.id)
            .collect();
        assert_eq!(roles, vec!["admin".to_string()]);
        assert!(a.user_by_email("seed@a.local").await.is_ok());
    }
    // Tenant B's user is untouched: no foreign roles, no seed email.
    {
        let mut b = storage.tenant_by_id(TENANT_B).expect("b");
        let v = b.user_by_id(victim_b.id).await.expect("victim");
        assert!(
            b.user_roles(v.id).await.expect("roles").is_empty(),
            "the foreign user must not pick up the seed's roles"
        );
        assert!(b.user_by_email("seed@a.local").await.is_err());
    }
}