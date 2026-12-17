# Shared-Database Migration Runbook

Manual refactor: move janux from **one SQLite file per tenant** (`<data>/tenants/<name>/janux.db`) to a **single shared database** with a `tenant_id` discriminator on every tenant-scoped table.

All anchors below were re-verified against the current tree. Line numbers drift — when one is off, search for the quoted symbol.

## Progress

Status as of 2026-12-17, verified against `7448ff0`. Symbols are authoritative; line anchors may drift.

**Done — D1 cascade graph (`7448ff0`, tests green).** All six relation gaps filled, plus extra direct edges: `TenantRecord has_many` {roles, user_roles, emails, otps, api_keys, configs, backchannel_tasks, keys, providers}; `Domain has_many passkeys`; `OAuth2Client has_many auth_grants` (+ `AuthGrant belongs_to`); `SocialProvider belongs_to tenant_record` + `has_many oauth2s`. `cargo test --lib cascades` → 5/5 pass: `tenant_delete_cascades_all_children`, `domain_delete_cascades_passkeys`, `provider_delete_cascades_oauth2_bindings`, `role_delete_cascades_policies_and_memberships`, `user_delete_cascades_credentials`.

**Not done — everything else.** Production code still opens one `janux.db` per tenant: `Storage::init` still dir-scans `tenants/` (db.rs:1224), `connect_tenant` still opens `<dir>/janux.db` with per-file micro-migrations (db.rs:830-877), `delete_tenant` still snapshots files and never calls `TenantRecord::delete()` (db.rs:1030). The cascade graph has no production consumer yet.

| Area | Status | Evidence |
|---|---|---|
| §5 `Storage::init` → one shared `Db` + `TenantRecord` discovery | not started | dir-scan + `load_tenant` per directory intact |
| §5 `connect_tenant` → clone of shared `Db`; fold `ensure_api_keys_table` | not started | per-tenant file open, four micro-migrations, `push_schema` fallback all intact |
| §5 `delete_tenant` → `TenantRecord::delete()` | not started | backup/sidecar/prune machinery intact (D1 open item 1) |
| §5 `new_tenant` / `load_tenant` / `Tenant::new` caches / `directory()` / `rekey_data_dir` | not started | `path.exists()` guard, `tenant_path()` routing, unscoped cache builders intact |
| §6 query scoping (`all_domains`, `domains_page`, `all_keys`, `keys_page`, `all_emails`, `emails_page`, `all_mobiles`, `mobiles_page`, passkey, `BackchannelTask::all`, dump.rs, cache builders) | not started | zero tenant-scoped list queries in `src/` — `.filter()` is used elsewhere, but no query filters on `tenant_id`; only pre-existing composite-PK getters like `get_by_tenant_id_and_id` |
| §6 tenant-blind getters `OTP::get_by_id(mobile)`, `Key::get_by_id(name)` | not started | still single-arg |
| §7 cross-tenant client auth | not started | `authenticate_client_by_id_secret` → `tenant.oauth2client_get(client_id)` single-arg; no domain/tenant assertion — **highest risk, unfixed** |
| §8 test updates | not started | db.rs tests still assert `janux.db` files (backup retention, path traversal, duplicate check) |
| §9 stale comments/docs | not started | idp.rs:43, README.md, examples untouched |
| §10 verification | not run | full suite not run; only the five cascade tests above |

**Suggested order:** §5 first (`Storage::init` + `connect_tenant` → single shared `Db`) — §6/§7 scoping only becomes meaningful once the shared file exists — with §7's client-auth guard and D1 open items (1) wire `delete_tenant` to the ORM cascade and (2) scope `dump.rs` in the same pass, so no leaky intermediate state ships.

## 0. Non-goals / invariants

- Public API unchanged: signatures of `Storage::init` (db.rs:1224), `new_tenant` (db.rs:997), `delete_tenant` (db.rs:1030), `load_tenant` (db.rs:1125), `connect_tenant` (db.rs:830) stay as-is.
- `Storage.router` (host → tenant name DashMap) and `Storage.tenants` stay in-memory; only persistence changes.
- `jwt.db` is already a single shared store (`InvalidJwt::init_global`, db.rs:1227, own `toasty::Db`) — untouched by this refactor.

## 1. Current architecture (baseline)

- `Storage::init` (db.rs:1224) scans `<data>/tenants/`, calls `load_tenant` per directory.
- `connect_tenant` (db.rs:830-877) opens `<dir>/janux.db` with `Turso::file(&path).concurrent_writes()` (:842) behind a 10×75 ms lock-retry loop (:841-857), runs four file-level micro-migrations (`migrate_email_verified`, `migrate_key_retired`, `migrate_social_redirect_uri`, `migrate_social_oauth2`, :833-836), then `push_schema` (:861) with a legacy "table already exists" fallback to `ensure_api_keys_table` (:864-873; driver at :783-784, MVCC rationale comment :773).
- `new_tenant` (db.rs:997-1028): topology lock, `path.exists()` duplicate guard (:1009-1014), `connect_tenant`, `Tenant::new` (db.rs:600-611), insert into `tenants` map.
- `Tenant::new` (db.rs:600-611) primes two in-memory caches: `all_policy_entries` (db.rs:607) and `active_key_cache` (db.rs:608).
- `load_tenant` (db.rs:1125-1169) reconnects, then rebuilds the router from `tenant.all_domains()` (:1135) with a domain-collision error that references stale tenant directories (:1144-1160).
- `delete_tenant` (db.rs:1030-1123) snapshots `janux.db` + `-wal`/`-shm` sidecars into a backup dir (:1060-1088), prunes to `TENANT_BACKUP_RETENTION = 5` (:26, prune at :1106).
- Because each tenant lives in its own file, **no query in the codebase carries a `tenant_id` filter** — the file is the scope. That assumption is what this refactor must replace everywhere (Section 6).

## 2. Toasty ground rules (verified against toasty 0.11.0 source)

1. **`toasty::Db` is `Clone` and cloning is cheap** — `Db { shared: Arc<Shared> }`; clones share the connection pool (toasty-0.11.0 `src/db.rs:44-54`). One shared pool suffices; each `Tenant.database` holds a clone. No `Arc<Mutex<Db>>` needed.
2. **Toasty cascade delete is application-level, not database-level.** No `FOREIGN KEY` DDL exists (official guide: consistency "is applied at the application level in toasty's query engine, not at the database-level foreign key constraint layer") — but the engine **does plan cascades during lowering**:
   - Every `Delete` runs `plan_stmt_delete_relations` (toasty-0.11.0 `src/engine/lower.rs:1181` → `lower/relation.rs:82-96`), walking the relation fields declared **on the deleted model** and emitting `Mutation::DisassociateAll { delete: true }`.
   - Non-nullable FK children are **deleted**; nullable-FK children get their FK set to NULL (`lower/relation.rs:481-492`). All janux tenant FKs are non-null → deleted.
   - Cascades are **transitive**: synthesized child deletes re-enter the same lowering pipeline (`new_dependency` → `state.lower_stmt`, `lower.rs:588-604`), so each child delete is itself relation-planned — Tenant → Domain → OAuth2Client → RedirectURI works.
   - Cascades are **atomic** on SQL backends: `use_transactions = capability().sql()` (`engine/plan.rs:51`); a plan with >1 DB op is wrapped in BEGIN/COMMIT with rollback on error (`engine/plan/execution.rs:63-70`, `engine/exec.rs:101-127`). Turso is SQL → one transaction.
   - The driver op itself (`exec_delete_by_key`, `engine/exec/delete_by_key.rs:8-40`) stays single-table — the cascade rides as separate lowered statements, not one driver op.
   - **Consequences:** cascade fires only through the ORM's `Model::delete()`; raw SQL DELETE bypasses it entirely, and the DB itself enforces nothing — cross-tenant FK references are still never rejected by the database.
3. **Getters are generated per indexed field-prefix** (toasty-macros `src/model/expand/filters.rs:286-303`, ordered prefix match; composite PK counts as an index). A model with composite PK `(id, tenant_id)` gets **both** `get_by_id` (matches on `id` alone — tenant-blind!) and `get_by_id_and_tenant_id`. Single-arg getters on composite-PK models are cross-tenant hazards.

## 3. Schema inventory

20 models. Columns marked ⚠ need query-path work (Section 6); those without `tenant_id` need indirect scoping.

| Model | Struct | tenant_id | PK | Shared-DB action |
|---|---|---|---|---|
| TenantRecord | tenant.rs:10 | — (is tenant) | `id` :11-12 | Row per tenant; discovery source |
| Domain | domain.rs:96 | ✓ :101 (index) | `id` = hostname :97-98 | PK global; `Domain::get_by_id(host)` :192-196 stays global (router). `Domain::new` sets `tenant_id: self.name` :142 |
| User | user.rs:99 | ✓ :107 | auto UUID :102-104 | `#[unique(tenant_id, name)]` :98 already safe |
| Email | email.rs:27 | ✓ :29 (PK first) | `(tenant_id, id)` :28-31 | Use `get_by_tenant_id_and_id`; scope `all()` |
| OTP | otp.rs:20 | ✓ :24 (PK second) | `(id, tenant_id)` :21-24; `id` = normalized mobile | ⚠ `get_by_id(mobile)` otp.rs:131 tenant-blind |
| Totp | totp.rs:42 | ✗ | 3-part key :43,:46,:51 | Scope transitively via user/domain |
| Passkey | passkey.rs:21 | ✗ none | `id` :22-23 | ⚠ Structural: add column or reject unscoped listing |
| Role | role.rs:84 | ✓ :86 (PK first) | `(tenant_id, id)` :85-88 | App-level cascade documented role.rs:313 |
| UserRole | role.rs:114 | ✓ :116 (PK first) | `(tenant_id, user_id, role_id)` :115-120 | |
| Policy | policy.rs:188 | ✓ :194 (index) | auto UUID :189-191 | `#[unique(tenant_id, resource, domain_id, role_id, action)]` :187 safe |
| Key | key.rs:22 | ✓ :26 (PK second) | `(id, tenant_id)` :23-26; `id` = arbitrary name | ⚠ `get_by_id(name)` key.rs:126 tenant-blind; `#[unique(public, private)]` :21 becomes global |
| OAuth2Client | idp.rs:13 | ✗ none | `id` :15-16 | ⚠ No tenant column; seed fail-fast idp.rs:372 becomes global; scope via `domain_id` |
| RedirectURI | idp.rs:85 | ✗ | `(client_id, uri)` :97,:102 | Transitive via client |
| AuthGrant | idp.rs:121 | ✗ | `jti` :123 | Transitive via client_id/user_id |
| Config | config.rs:10 | ✓ :12 (PK first) | `(tenant_id, id)` :11-14 | ⚠ `Config::all()` config.rs:81 unscoped |
| ApiKey | apikey.rs:78 | ✓ :85 `#[index]` | `id` UUID :81-82 **alone** | UUID PK globally unique; `all()` + table creation move; token stored encrypted (module doc :70-76) |
| BackchannelTask | oidc_ext.rs:886 | ✓ :889 (PK first) | `(tenant_id, id)` :888-891 | ⚠ `all()` oidc_ext.rs:971 inside per-tenant sweep loop |
| OAuth2 (social) | social.rs:126 | ✗ | `(provider_id, provider_user_id)` :127,:129 | Transitive via provider/user |
| SocialProvider | social.rs:149 | ✓ | auto UUID :150-151 | `#[unique(tenant_id, client_id, issuer_url)]` :148 safe |
| InvalidJWT | jwt.rs | ✗ | `id` | Separate `jwt.db`, own Db — **no change** |

## 4. Decisions to make

### D1 — Tenant-delete semantics
File backup+prune (db.rs:1060-1106) is obsolete: there is no per-tenant file to snapshot.
**Resolved (mechanism):** `TenantRecord::delete()` + toasty's app-level cascade (ground rule 2) deletes the tenant graph in one transaction — no manual child-first ordering. Cascade follows declared relations; janux's graph had six gaps — rows that would survive `TenantRecord::delete()` as silent orphans. **All six filled in `7448ff0` (tests green — see Progress); the table below records what was missing:**

| Unreachable table | Child side has | Missing |
|---|---|---|
| Role | `belongs_to tenant_record` role.rs:109 | `TenantRecord has_many roles` |
| ApiKey | `belongs_to tenant_record` apikey.rs:118 | `TenantRecord has_many api_keys` |
| Config | `belongs_to tenant_record` config.rs:23 | `TenantRecord has_many configs` |
| BackchannelTask | `belongs_to tenant_record` oidc_ext.rs:906-907 | `TenantRecord has_many backchannel_tasks` |
| SocialProvider | nothing (bare `tenant_id`) | both sides: `belongs_to` + `has_many providers` |
| AuthGrant | nothing (bare `client_id` idp.rs:127-128) | `OAuth2Client has_many auth_grants` + child `belongs_to` |

Already covered today: Domain, User, Policy (TenantRecord `has_many`, tenant.rs:17-25); Key, Totp, OAuth2Client (Domain `has_many`, domain.rs:113-123); UserRole, Passkey, OAuth2-social, Email, OTP, Totp (User `has_many`, user.rs:126-139); RedirectURI (OAuth2Client `has_many redirect_uris` idp.rs:77 ↔ RedirectURI `belongs_to` idp.rs:110-111). Child `belongs_to` sides pair by model type; adding the missing parent-side fields completes the graph.

**Still open (re-verified 2026-12-17):** (1) deletion must go through the ORM — `delete_tenant` today only removes files and never calls `TenantRecord::delete()`; raw SQL bypasses cascade and the DB enforces nothing. (2) Recovery: dump-before-delete via `dump.rs` (fix its scoping first — dump.rs:598, :637) or accept permanent loss; the `backups/` + retention machinery (db.rs:1060-1106) has no shared-DB equivalent.

### D2 — Db sharing mechanics
**Resolved by ground rule 1:** open one `toasty::Db` in `Storage::init`; `connect_tenant` returns a clone. Each `Tenant.database` stays a plain `toasty::Db` — public shape unchanged.

### D3 — Existing-data migration
**Not applicable.** Janux is in development — no deployed tenant DBs to merge; the shared schema starts clean. (If data ever accumulates first, any merge tool must abort on `Domain.id` / seeded `OAuth2Client.id` collisions: hostname and operator-chosen client ids are global PKs.)

### D4 — Concurrency
`connect_tenant` already uses `.concurrent_writes()` (:842) and `ensure_api_keys_table` does too (:783-784, MVCC comment :773) — the shared DB keeps the same driver setting. Contention moves from N files to 1 file; turso MVCC handles it, and per-tenant write guards already serialize writes per tenant at app level. No new primitive needed.

## 5. Change map — src/db.rs

| Function | Anchor | Change |
|---|---|---|
| `Storage::init` | :1224-1281 | Open **one** shared `Db` (all models, `.concurrent_writes()`); run `push_schema` once; run the four micro-migrations once against the shared file; keep `InvalidJwt::init_global` (:1227); replace `tenants/` dir scan with a `TenantRecord` query (no migration fallback needed — nothing deployed, D3) |
| `connect_tenant` | :830-877 | Stop opening per-tenant files; return clone of shared `Db`. Micro-migrations (:833-836) and `push_schema`/legacy fallback (:861-873) move to one-time init |
| `ensure_api_keys_table` | :783-784 | Fold into main-DB `push_schema`; delete the bespoke driver |
| `new_tenant` | :997-1028 | Drop `path.exists()` guard (:1009-1014); insert `TenantRecord` row + `Tenant::new` with cloned Db; tenants-map insert unchanged |
| `delete_tenant` | :1030-1123 | After fixing the D1 relation gaps, replace backup/sidecar/prune (:1060-1106) with a single `TenantRecord::delete()` — the cascade (ground rule 2) deletes the whole graph in one transaction; no manual ordering. Raw SQL or file removal never triggers it |
| `load_tenant` | :1125-1169 | Router rebuild from `all_domains()` (:1135) **requires tenant-scoped `all_domains` first** (else other tenants' domains enter this router). Rewrite collision error (:1144-1160): no more stale-directory advice |
| `directory()` / `tenant_path()` | :1197 / :1209 | Retire or repurpose to the single DB path |
| `rekey_data_dir` | :1311 | Rekey the single file |
| `export_jwks` | :1402 | Semantics unchanged; queries gain tenant filter |
| `Tenant::new` caches | :607-608 | `all_policy_entries` (policy.rs:374-389, `Policy::all()` :375) and `active_key_cache` (key.rs:74-83, via `all_keys` key.rs:132) must filter `tenant_id == self.name`, else every tenant's cache holds all tenants' policies and **key material** |

## 6. Query-scoping audit checklist

**Cross-tenant leaks (must fix):**
- config.rs:81 `Config::all()` (caller `config_list("")` config.rs:772) → filter `tenant_id`
- domain.rs:197-203 `all_domains`, :208-219 `domains_page` → filter `tenant_id` (**prerequisite for `load_tenant`**)
- key.rs:132 `all_keys`, :143 `keys_page` → key material; filter
- email.rs:93 `all_emails` (unscoped `Email::all()` at :101), :111 `emails_page` (None branch :124) → filter
- otp.rs:91 `all_mobiles(None)`, :114 `mobiles_page(None)` → mobile PII; prod callers pass `Some(user)` (db.rs:589, dump.rs:866, otp.rs:856, seed.rs:613) but `None` branch is admin-API reachable
- passkey.rs:120 `(None, None)` → no tenant column; decide: add column, reject unfiltered listing, or subquery via user/domain
- oidc_ext.rs:971 `BackchannelTask::all()` inside per-tenant sweep `backchannel_pass` (:963-978) → each tenant processes **all** tenants' tasks under the wrong write guard; also :1765, :1798, :1815, :1839 → `filter(tenant_id == tenant.name)`
- dump.rs:598 `OAuth2Client::all()` (comment :591-594: "tenant is implicit"), :637 `Policy::all()` → exporter would dump every tenant; scope clients via `domain_id ∈ tenant's domains`, policies directly
- policy.rs:375 / key.rs:76 cache builders (see Section 5)

**Tenant-blind single-arg getters (must fix):**
- otp.rs:131 `OTP::get_by_id(mobile)` + user.rs:479 filter on `id` only → same mobile in two tenants = wrong-user resolution / false "Mobile already exist". Use `(id, tenant_id)` filter
- key.rs:126 `Key::get_by_id(name)` → `id` is arbitrary name (key.rs:92 `key_create`, `id: name` :106); two tenants seeding name "jwt" → signing path loads **wrong tenant's key material**. Use `(id, tenant_id)` get

**Intended-global (leave alone):** `Domain::get_by_id(host)` domain.rs:192-196; `tenant_by_domain` db.rs:975; UUID-based lookups (User/Policy/ApiKey/SocialProvider/OAuth2Client-by-UUIDv7).

## 7. Cross-tenant client auth (highest risk)

`/token` resolves tenant from request host (`tenant_by_domain`; oidc.rs:772, 987, 1215, 1396, 1957, 3311, 3536, 3760, 4046, 4323), then authenticates clients via `authenticate_client_by_id_secret` (oidc.rs:352) → `tenant.oauth2client_get(client_id)` (oidc.rs:362; also :1001, :1496, :1790) → single-arg `OAuth2Client::get_by_id` → **finds other tenants' clients**. In a shared DB this is a cross-tenant credential acceptance path.

Fix pattern: after load, assert the client's `domain_id` belongs to this tenant (load Domain → `domain.tenant_id == tenant.name`), or add a `tenant_id` column to OAuth2Client.

Also: `oauth2client_seed` fail-fast (idp.rs:360-373, `get_by_id` check at :372) becomes global — tenant B seeding operator-chosen id `"app"` silently no-ops if tenant A seeded `"app"`. Namespace seed ids per tenant, or scope the check via domain. DCR-minted UUIDv7 clients (oidc_ext.rs:417) cannot collide.

Regression tests that must catch this: `clients_are_scoped_to_their_registration_domain` (oidc.rs:6038, uses `other.local` :6042-6072), `introspect_cached_token_from_another_tenant_is_inactive` (oidc.rs:5572).

## 8. Tests to update

- db.rs: `tenant_delete_backups_are_pruned_to_retention` :1778 (+ snapshot assertions :1810-1818); `router_is_rebuilt_from_disk_on_restart` :1842; `new_tenant_rejects_path_traversal_names` :2934; `new_tenant_duplicate_check_uses_the_tenant_map` :3438; apikey probe :3821 (test driver `concurrent_writes`)
- tests/z_integration_tests.rs:756 `root_session_provisions_sibling_domain_key`
- tests/common.rs harness (`start` :160 provisions tenants)
- oidc.rs:5572 + `clients_are_scoped_to_their_registration_domain` + `authorize_resume_refuses_sibling_domain_session` (:7229)

## 9. Stale comments/docs

- idp.rs:43 "every tenant lives in its own database file"; idp.rs:155-162 (Config-store workaround references `connect_tenant` push_schema tolerance — re-evaluate once schema is shared)
- db.rs:22-25 backup-retention comment ("raw database files next to the data dir"); db.rs:773 MVCC comment context
- dump.rs:591-594 ("tenant lives in its own DB file, so the tenant is implicit"); oidc_ext.rs:880-884 ("task rows live in the tenant database")
- README.md:5 ("per-tenant schemas"), :20 ("each has its own database schema"), :63 (exclusive-lock backup instructions)
- examples/config-b/janux.toml:63; examples/config/janux.toml:56-64; examples/janux.example.toml (~:69, :77)

## 10. Verification

1. `cargo check`
2. `cargo test` — full suite; then targeted: `clients_are_scoped_to_their_registration_domain`, `introspect_cached_token_from_another_tenant_is_inactive`, `root_session_provisions_sibling_domain_key`, db.rs retention/rebuild tests
3. Manual: start server with two tenants → confirm one DB file; delete one tenant → confirm the other's logins/tokens/keys still work; attempt cross-tenant client auth at `/token` → expect rejection.