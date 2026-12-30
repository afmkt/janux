//! Outbound SCIM 2.0 provisioning — the source half of janux's SCIM story.
//!
//! [`crate::scim`] makes janux a SCIM **server**: external IdPs drive the user
//! lifecycle through `/scim/v2/Users`. This module is the mirror image — janux
//! as SCIM **client/provisioner**: user lifecycle changes made here are pushed
//! OUT to external SCIM targets.
//!
//! # Architecture: mutation funnel + transactional outbox
//!
//! Two invariants carry the whole design:
//!
//! 1. **The funnel.** Every write to a `User` or `Email` row goes through one
//!    of the six funnel helpers below (three operations — insert/update/delete
//!    — × two tables; User and Email have different row shapes). The rest of
//!    the system calls through them and never touches toasty mutation syntax
//!    for these tables directly. `tests::funnel_invariant_mutations_live_only_in_provision`
//!    pins this by scanning the source tree.
//! 2. **The outbox.** A funnel helper writes the row change AND the
//!    `ScimOutboxEvent` rows (one per enabled target — write-time fan-out) in
//!    ONE toasty transaction: "a change landed in the table ⇔ its events
//!    exist" is enforced by the commit, not by hope. Events are the resumable
//!    unit — each row is independently retryable with backoff
//!    (`next_attempt_at`), and applied events are deleted on success (the
//!    [`crate::oidc_ext`] backchannel pattern).
//!
//! Provisioning is **intent-driven, not state-driven**: reconciliation cannot
//! tell "deleted in janux" from "created on the target by hand", events can.
//! A small repair path remains for target-side drift (a 404 on PATCH re-looks
//! the resource up by `externalId` and rebinds).
//!
//! # v1 scope (settled in design discussion)
//!
//! - Tenant-WIDE: every active user of a tenant is provisioned to every
//!   enabled target of that tenant. Per-user assignment rules are phase 2.
//! - Seeded users are static: the seed path calls
//!   [`Tenant::funnel_insert_user`] with `emit = false` — dynamic changes
//!   only. Deletes ALWAYS emit: suppressing one would leak a user to the
//!   target when a failed-signup rollback races a fast worker; instead a
//!   pending create+delete pair for an unbound user cancels out in the
//!   worker (no HTTP at all).
//! - `userName` is FROZEN at create time (`externalId` when present, else the
//!   derived-username uuid fallback) and never sent on updates — most targets
//!   treat it as immutable.
//! - Deactivate → `PATCH active=false`; hard delete → `DELETE`; a delete with
//!   no binding is a no-op (the account never reached the target).
//! - Bearer-token auth only; the secret is encrypted at rest and write-only
//!   on the wire (G-147 discipline).
//! - The worker drops the tenant write guard before every network hop
//!   (G-153/H6): a hung target must not stall requests for the tenant.

use anyhow::{Result, anyhow};
use jiff::ToSpan;
use oauth2::reqwest::Client as HttpClient;
use salvo::prelude::*;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value as JsonValue};
use toasty::*;
use uuid::Uuid;

use crate::crypto::{decrypt_secret, encrypt_secret};
use crate::db::{Storage, Tenant};
use crate::email::Email;
use crate::server::ServerState;
use crate::tenant::TenantRecord;
use crate::user::User;
use crate::utils::{ApiProblem, ApiResponse};

// ── Models ───────────────────────────────────────────────────────────────────

/// An external SCIM 2.0 server janux provisions users TO (outbound).
///
/// Tenant-scoped runtime data — the twin of [`crate::social::SocialProvider`]
/// (inbound federation): own DB rows, admin CRUD beside `provider/*`, secret
/// encrypted at rest, never returned on the wire.
#[derive(Debug, Clone, toasty::Model)]
pub struct ScimTarget {
    #[key]
    #[auto]
    pub id: Uuid,

    #[index]
    pub tenant_id: String,

    /// Display label (admin console + status output).
    pub name: String,

    /// SCIM base URL, e.g. `https://api.example.com` — janux appends
    /// `/Users` and `/Users/{id}` (RFC 7644 §2). Trailing slash trimmed at
    /// write time.
    pub base_url: String,

    /// Bearer token for the target, encrypted at rest
    /// ([`encrypt_secret`], the `SocialProvider.client_secret` discipline).
    pub auth_secret: String,

    /// Disabled targets are skipped by the worker and receive no fan-out.
    pub enabled: bool,

    /// Circuit breaker: set after [`MAX_CONSECUTIVE_FAILURES`] consecutive
    /// event failures; cleared by an admin enable-toggle or `scim/outbound/sync`.
    pub paused: bool,

    pub consecutive_failures: i32,

    /// Last failure detail (truncated), for the status surface.
    #[default(None)]
    pub last_error: Option<String>,

    /// Last successful event application for this target.
    #[default(None)]
    pub last_sync_at: Option<jiff::Timestamp>,

    #[auto]
    pub created_at: jiff::Timestamp,
    #[auto]
    pub updated_at: jiff::Timestamp,

    /// Tenant-delete cascade (the `SocialProvider.tenant_record` pattern —
    /// schema completeness; tenant deletion is file-level today).
    #[belongs_to(key = tenant_id, references = id)]
    pub tenant_record: Deferred<TenantRecord>,

    /// Target-delete cascade: bindings and events die with the target.
    /// `pair = target` names the children's belongs_to field (the
    /// `SocialProvider.oauth2s`/`OAuth2.provider` convention); without it
    /// toasty defaults the pair name to the PARENT model's snake_case.
    #[has_many(pair = target)]
    pub bindings: Deferred<Vec<ScimBinding>>,
    #[has_many(pair = target)]
    pub outbox_events: Deferred<Vec<ScimOutboxEvent>>,
}

/// The outbound join key: janux user ↔ target-side SCIM resource id.
///
/// `externalId` (the janux uuid) is what the target stores; this row is what
/// janux remembers — PATCH/DELETE route through `target_resource_id`, and a
/// lost binding is repaired by looking the resource up via `externalId`.
#[derive(Debug, Clone, toasty::Model)]
pub struct ScimBinding {
    /// Composite key = the natural join, mirroring `OAuth2`'s
    /// `(provider_id, provider_user_id)` key: exactly one binding per
    /// (target, user), no surrogate id — and the generated
    /// `*_by_target_id_and_user_id` accessors cover every operation.
    /// `#[index]` alongside `#[key]` is the OAuth2 pattern for an FK that
    /// backs a `belongs_to` (the schema validator demands the index).
    #[key]
    #[index]
    pub target_id: Uuid,
    #[key]
    pub user_id: Uuid,

    #[index]
    pub tenant_id: String,

    /// The `id` the target assigned on create (the create response's `id` /
    /// the lookup result after a conflict repair).
    pub target_resource_id: String,

    #[auto]
    pub created_at: jiff::Timestamp,
    #[auto]
    pub updated_at: jiff::Timestamp,

    #[belongs_to(key = target_id, references = id)]
    pub target: Deferred<ScimTarget>,
}

/// One pending provision operation: (target, user, op, snapshot).
///
/// The snapshot is captured at WRITE time (the funnel helper's transaction) —
/// a delete event must carry what it needs because the user row is already
/// gone by apply time. Applied events are DELETED (backchannel pattern);
/// failures stay pending with [`Self::next_attempt_at`] backoff.
#[derive(Debug, Clone, toasty::Model)]
pub struct ScimOutboxEvent {
    #[key]
    #[auto]
    pub id: Uuid,

    #[index]
    pub tenant_id: String,

    #[index]
    pub target_id: Uuid,

    pub user_id: Uuid,

    /// "create" | "update" | "delete"
    pub op: String,

    /// JSON [`ProvisionSnapshot`].
    pub snapshot: String,

    /// Retry bookkeeping: attempts since creation, next eligible time
    /// (exponential backoff), last error detail (truncated).
    pub attempts: i32,
    #[default(None)]
    pub next_attempt_at: Option<jiff::Timestamp>,
    #[default(None)]
    pub last_error: Option<String>,

    #[auto]
    pub created_at: jiff::Timestamp,
    #[auto]
    pub updated_at: jiff::Timestamp,

    #[belongs_to(key = target_id, references = id)]
    pub target: Deferred<ScimTarget>,
}

/// The provision-relevant user state captured at event-write time.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct ProvisionSnapshot {
    /// Frozen at create: `externalId` when present, else the uuid the derived
    /// label falls back to anyway. `None` on update events — `userName` is
    /// immutable on most targets and is never re-sent.
    #[serde(default)]
    user_name: Option<String>,
    active: bool,
    #[serde(default)]
    external_id: Option<String>,
    #[serde(default)]
    emails: Vec<EmailValue>,
}

/// One `emails[]` entry — the SCIM wire shape.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct EmailValue {
    value: String,
    #[serde(default)]
    primary: Option<bool>,
}

// ── Tunables ──────────────────────────────────────────────────────────────────

/// Consecutive event failures before the circuit breaker pauses the target.
const MAX_CONSECUTIVE_FAILURES: i32 = 8;

/// Events applied per target per worker pass (politeness + pass-length bound).
const EVENTS_PER_PASS: usize = 200;

/// Worker tick. Manual `scim/outbound/sync` wakes the loop immediately via
/// [`PROVISION_NOTIFY`], so this is the latency floor for un-woken targets.
const WORKER_INTERVAL_SECS: u64 = 30;

/// Wake channel for the worker (manual sync / unpause), mirroring
/// `oidc_ext::BACKCHANNEL_NOTIFY`.
pub static PROVISION_NOTIFY: std::sync::LazyLock<tokio::sync::Notify> =
    std::sync::LazyLock::new(tokio::sync::Notify::new);

// ── The funnel: the ONLY writers of User/Email rows ───────────────────────────
//
// Grep-pinned by `funnel_invariant_*` tests below: mutation syntax for these
// two tables (`create!(User`, `create!(Email`, `User::update_by*`,
// `User::delete_by*`, `Email::update_by*`, `Email::delete_by*`) appears
// NOWHERE else in the crate. Everything else in the system calls through
// these six helpers — three operations × two tables.

impl Tenant {
    /// Funnel INSERT (User): the only writer of `User` rows.
    ///
    /// `emit = false` is the SEED path — seeded users are static and outbound
    /// provisioning carries dynamic changes only. Every other create (admin
    /// add, inbound SCIM, social/factor signup) emits.
    ///
    /// The row write and the outbox fan-out commit together: a created user
    /// without its events is impossible (and vice versa).
    pub async fn funnel_insert_user(
        &mut self,
        external_id: Option<&str>,
        emit: bool,
    ) -> Result<User> {
        let external = external_id.map(|s| s.to_string());
        if !emit {
            // Seed path: single write, no transaction, no fan-out.
            return toasty::create!(User {
                tenant_id: self.name.clone(),
                external_id: external,
                active: true,
            })
            .exec(&mut self.database)
            .await
            .map_err(Into::into);
        }
        let mut txn = self.database.transaction_builder().begin().await?;
        let user = toasty::create!(User {
            tenant_id: self.name.clone(),
            external_id: external.clone(),
            active: true,
        })
        .exec(&mut txn)
        .await?;
        // userName freezes HERE: externalId when present, else the uuid the
        // derived label falls back to anyway (a fresh nameless account has no
        // credentials yet). Never re-sent on updates.
        let snapshot = ProvisionSnapshot {
            user_name: Some(external.clone().unwrap_or_else(|| user.id.to_string())),
            active: true,
            external_id: external,
            emails: Vec::new(),
        };
        provision_fanout(&self.name, user.id, "create", &snapshot, &mut txn).await?;
        txn.commit().await?;
        Ok(user)
    }

    /// Funnel UPDATE (User): the only writer of `User` field changes. Both
    /// provisioned fields are covered — `active` (the activate/deactivate
    /// wrappers) and `external_id` (the inbound-SCIM replace path). Emits an
    /// UPDATE event carrying the post-change snapshot; a call that changes
    /// nothing emits nothing.
    ///
    /// `external_id`'s outer `Option` is "touch the field at all": `None`
    /// leaves it, `Some(v)` sets it (to `v`, or clears it when `v = None`).
    pub async fn funnel_update_user(
        &mut self,
        user_id: Uuid,
        active: Option<bool>,
        external_id: Option<Option<String>>,
    ) -> Result<()> {
        if active.is_none() && external_id.is_none() {
            return Ok(()); // no-op: no write, no event
        }
        // C-1: the funnel is the sole writer of User field changes — assert
        // ownership here too (defense in depth): a foreign-tenant target is
        // refused before any write or event, whatever path got here.
        let user = self.user_by_id_in_tenant(user_id).await?;
        let new_external = match &external_id {
            Some(v) => v.clone(),
            None => user.external_id.clone(),
        };
        let snapshot = ProvisionSnapshot {
            user_name: None, // frozen at create; userName is never re-sent
            active: active.unwrap_or(user.active),
            external_id: new_external,
            emails: self.provision_emails(user_id).await,
        };
        let mut txn = self.database.transaction_builder().begin().await?;
        let mut query = User::update_by_id(user_id);
        if let Some(a) = active {
            query = query.active(a);
        }
        if let Some(e) = external_id {
            query = query.external_id(e);
        }
        query.exec(&mut txn).await?;
        provision_fanout(&self.name, user_id, "update", &snapshot, &mut txn).await?;
        txn.commit().await?;
        Ok(())
    }

    /// Funnel DELETE (User): the only writer of `User` row removal. Callers
    /// keep their gates and cascades (H3, API-key poisoning, owned-client
    /// cleanup) — this owns the row delete plus the DELETE event, whose
    /// snapshot is captured FIRST because the row will be gone.
    ///
    /// Deletes ALWAYS emit: a suppressed delete would leak the account to
    /// targets when a failed-signup rollback races a fast worker. The churn
    /// alternative is handled in the worker — a pending create+delete pair
    /// for a user with no binding cancels out with no HTTP at all.
    pub async fn funnel_delete_user(&mut self, user_id: Uuid) -> Result<()> {
        // C-1: ownership assertion (defense in depth, as in
        // `funnel_update_user`) — a foreign-tenant row is never deleted.
        let user = self.user_by_id_in_tenant(user_id).await?;
        let snapshot = ProvisionSnapshot {
            user_name: None,
            active: user.active,
            external_id: user.external_id.clone(),
            emails: Vec::new(),
        };
        let mut txn = self.database.transaction_builder().begin().await?;
        User::delete_by_id(&mut txn, user_id).await?;
        provision_fanout(&self.name, user_id, "delete", &snapshot, &mut txn).await?;
        txn.commit().await?;
        Ok(())
    }

    /// Funnel INSERT/UPSERT (Email): attaches an address, or upgrades an
    /// address the SAME user already owns to verified (the G-105 canonical
    /// single choke point, moved here with the funnel). Emits UPDATE — the
    /// target's `emails[]` changed. The snapshot reflects the POST-change
    /// state even though the row is not committed yet (the txn's own writes
    /// are invisible to the pre-read, so the change is applied by hand).
    pub async fn funnel_upsert_email(
        &mut self,
        user_id: Uuid,
        email: &str,
        verified: bool,
    ) -> Result<()> {
        let email = email.trim().to_lowercase();
        if let Ok(e) = Email::get_by_tenant_id_and_id(&mut self.database, &self.name, &email).await
        {
            if e.user_id != user_id {
                return Err(anyhow!("Email already exist"));
            }
            if verified && !e.verified {
                // Same-user upgrade: flip + one event (the flip is part of
                // this attach, not a separate change).
                return self.funnel_update_email_verified_for(user_id, &email).await;
            }
            return Ok(());
        }
        let snapshot = self
            .email_snapshot(user_id, Some((email.clone(), EmailChange::Attached)))
            .await;
        let mut txn = self.database.transaction_builder().begin().await?;
        toasty::create!(Email {
            id: email,
            tenant_id: self.name.clone(),
            user_id,
            verified,
        })
        .exec(&mut txn)
        .await?;
        provision_fanout(&self.name, user_id, "update", &snapshot, &mut txn).await?;
        txn.commit().await?;
        Ok(())
    }

    /// Funnel UPDATE (Email): flips an unverified row to verified — the only
    /// writer of `Email.verified`. Emits UPDATE only when the row exists and
    /// is currently unverified (a no-op flip changes no provisioned state;
    /// the emitted payload is identical to the previous one, which targets
    /// absorb as a no-op PATCH).
    #[allow(dead_code)] // production paths use the owner-scoped variant
                        // (M3); the unscoped primitive stays for tests and
                        // caller-less surfaces.
    pub async fn funnel_update_email_verified(&mut self, email: &str) -> Result<()> {
        let email = email.trim().to_lowercase();
        match Email::get_by_tenant_id_and_id(&mut self.database, &self.name, &email).await {
            Ok(e) if !e.verified => {
                self.funnel_update_email_verified_for(e.user_id, &email)
                    .await
            }
            _ => Ok(()),
        }
    }

    /// Owner-scoped verified flip (the M3 attestation path): flips only when
    /// `user_id` owns the row.
    pub async fn funnel_update_email_verified_for(&mut self, user_id: Uuid, email: &str) -> Result<()> {
        let email = email.trim().to_lowercase();
        match Email::get_by_tenant_id_and_id(&mut self.database, &self.name, &email).await {
            Ok(e) if e.user_id == user_id && !e.verified => {
                // `verified` is not part of the SCIM payload — the emails[]
                // set is unchanged, so the pre-state IS the post-state.
                let snapshot = self.email_snapshot(user_id, None).await;
                let mut txn = self.database.transaction_builder().begin().await?;
                Email::update_by_tenant_id_and_id(&self.name, &email)
                    .verified(true)
                    .exec(&mut txn)
                    .await?;
                provision_fanout(&self.name, user_id, "update", &snapshot, &mut txn).await?;
                txn.commit().await?;
                Ok(())
            }
            _ => Ok(()),
        }
    }

    /// Funnel DELETE (Email): removes an owned row — the only writer of
    /// `Email` row removal. Emits UPDATE with the POST-change emails (the
    /// removed address excluded by hand — the pre-read predates the commit).
    pub async fn funnel_delete_email(&mut self, user_id: Uuid, email: &str) -> Result<()> {
        let email = email.trim().to_lowercase();
        // Owner check first: a delete must never touch another user's row
        // (the failed-social-provisioning rollback contract).
        match Email::get_by_tenant_id_and_id(&mut self.database, &self.name, &email).await {
            Ok(e) if e.user_id == user_id => {}
            _ => return Ok(()),
        }
        let snapshot = self
            .email_snapshot(user_id, Some((email.clone(), EmailChange::Detached)))
            .await;
        let mut txn = self.database.transaction_builder().begin().await?;
        Email::delete_by_tenant_id_and_id(&mut txn, &self.name, &email).await?;
        provision_fanout(&self.name, user_id, "update", &snapshot, &mut txn).await?;
        txn.commit().await?;
        Ok(())
    }

    // ── funnel internals ────────────────────────────────────────────────

    /// Current emails as SCIM values (oldest first = primary). Reads go
    /// through the plain pool — callers invoke snapshots BEFORE opening the
    /// write transaction, so the pre-state is the committed state.
    async fn provision_emails(&mut self, user_id: Uuid) -> Vec<EmailValue> {
        let mut rows: Vec<Email> = Email::filter(Email::fields().user_id().eq(user_id))
            .exec(&mut self.database)
            .await
            .unwrap_or_default();
        rows.sort_by_key(|e| e.created_at);
        rows.into_iter()
            .enumerate()
            .map(|(i, e)| EmailValue {
                value: e.id.clone(),
                primary: Some(i == 0),
            })
            .collect()
    }

    /// Snapshot for an email change: the committed state adjusted by `change`
    /// (the row mutation is not committed yet, so the pre-state cannot show
    /// it). `None` = the change does not alter `emails[]` (a verified flip).
    async fn email_snapshot(
        &mut self,
        user_id: Uuid,
        change: Option<(String, EmailChange)>,
    ) -> ProvisionSnapshot {
        let mut emails = self.provision_emails(user_id).await;
        if let Some((address, kind)) = change {
            match kind {
                EmailChange::Attached => {
                    if !emails.iter().any(|e| e.value == address) {
                        // Newest address sorts to the END — it is never the
                        // oldest, hence never the primary (normalize below).
                        emails.push(EmailValue {
                            value: address,
                            primary: Some(false),
                        });
                    }
                }
                EmailChange::Detached => emails.retain(|e| e.value != address),
            }
            // Re-normalize: primary = oldest (index 0), the same rule
            // `provision_emails` applies on read — a detach that removes the
            // primary must promote the next address.
            for (i, e) in emails.iter_mut().enumerate() {
                e.primary = Some(i == 0);
            }
        }
        let user = User::get_by_id(&mut self.database, user_id).await.ok();
        ProvisionSnapshot {
            user_name: None,
            active: user.as_ref().map(|u| u.active).unwrap_or(true),
            external_id: user.and_then(|u| u.external_id),
            emails,
        }
    }
}

/// Which way an email mutation moves `emails[]`.
#[derive(Debug, Clone, Copy)]
enum EmailChange {
    Attached,
    Detached,
}

/// Write-time fan-out: one event row per ENABLED, un-paused target of the
/// tenant, inside the caller's transaction. Zero targets is the fast path —
/// the common case for tenants without provisioning.
async fn provision_fanout(
    tenant_name: &str,
    user_id: Uuid,
    op: &str,
    snapshot: &ProvisionSnapshot,
    txn: &mut toasty::Transaction<'_>,
) -> Result<()> {
    let targets: Vec<ScimTarget> = ScimTarget::filter(
        ScimTarget::fields()
            .tenant_id()
            .eq(tenant_name.to_string()),
    )
    .exec(txn)
    .await
    .unwrap_or_default()
    .into_iter()
    .filter(|t| t.enabled && !t.paused)
    .collect();
    if targets.is_empty() {
        return Ok(());
    }
    let snapshot_json = serde_json::to_string(snapshot)?;
    for target in targets {
        toasty::create!(ScimOutboxEvent {
            tenant_id: tenant_name.to_string(),
            target_id: target.id,
            user_id,
            op: op.to_string(),
            snapshot: snapshot_json.clone(),
            attempts: 0,
            next_attempt_at: None,
            last_error: None,
        })
        .exec(txn)
        .await?;
    }
    Ok(())
}
// ── Outbound SCIM client ─────────────────────────────────────────────────────

fn is_2xx(status: u16) -> bool {
    (200..300).contains(&status)
}

/// Error-body snippet for `last_error` — a verbose target error page must not
/// bloat the row (same truncation discipline as the DCR client).
fn snippet(s: &str) -> String {
    if s.chars().count() <= 200 {
        s.to_string()
    } else {
        let cut: String = s.chars().take(200).collect();
        format!("{cut}…")
    }
}

/// The drift-repair lookup: find the target's resource by the outbound join
/// key (`externalId` = the janux user uuid) and return its resource id.
async fn filter_lookup(
    http: &HttpClient,
    users: &str,
    secret: &str,
    external: &str,
) -> Result<String, String> {
    let filter = format!("externalId eq \"{external}\"");
    let url = format!("{users}?filter={}", urlencoding::encode(&filter));
    let resp = http
        .get(url)
        .header("authorization", format!("Bearer {secret}"))
        .header("accept", crate::scim::SCIM_CONTENT_TYPE)
        .send()
        .await
        .map_err(|e| format!("filter lookup failed: {e}"))?;
    let status = resp.status().as_u16();
    let text = resp.text().await.unwrap_or_default();
    if !is_2xx(status) {
        return Err(format!("filter lookup -> {status}: {}", snippet(&text)));
    }
    serde_json::from_str::<JsonValue>(&text)
        .ok()
        .and_then(|v| {
            v.get("Resources")
                .and_then(|r| r.as_array())
                .and_then(|a| a.first())
                .and_then(|r| r.get("id"))
                .and_then(|i| i.as_str())
                .map(String::from)
        })
        .ok_or_else(|| format!("filter lookup found no resource for {external}"))
}

async fn patch_call(
    http: &HttpClient,
    url: &str,
    secret: &str,
    ops: &JsonValue,
) -> Result<(u16, String), String> {
    let resp = http
        .patch(url.to_string())
        .header("authorization", format!("Bearer {secret}"))
        .header("content-type", crate::scim::SCIM_CONTENT_TYPE)
        .header("accept", crate::scim::SCIM_CONTENT_TYPE)
        .body(ops.to_string())
        .send()
        .await
        .map_err(|e| format!("PATCH failed: {e}"))?;
    Ok((resp.status().as_u16(), resp.text().await.unwrap_or_default()))
}

fn patch_ops(snap: &ProvisionSnapshot) -> JsonValue {
    json!({
        "schemas": [crate::scim::PATCH_OP_SCHEMA],
        "Operations": [
            { "op": "replace", "path": "active", "value": snap.active },
            { "op": "replace", "path": "emails", "value": snap.emails },
        ],
    })
}

#[allow(clippy::too_many_arguments)]
async fn create_call(
    http: &HttpClient,
    storage: &Storage,
    tenant_name: &str,
    target: &ScimTarget,
    secret: &str,
    snap: &ProvisionSnapshot,
    users: &str,
    external: &str,
    user_id: Uuid,
) -> Result<(), String> {
    let mut body = json!({
        "schemas": [crate::scim::USER_SCHEMA],
        // userName is frozen at the funnel's create event; an update falling
        // through to re-provisioning has none parked, so the uuid stands in.
        "userName": snap.user_name.clone().unwrap_or_else(|| user_id.to_string()),
        "active": snap.active,
        // The OUTBOUND join key is the janux uuid — not the user's inbound
        // `external_id` (that describes how upstream systems know them).
        "externalId": external,
    });
    if !snap.emails.is_empty() {
        body["emails"] = serde_json::to_value(&snap.emails).map_err(|e| e.to_string())?;
    }
    let resp = http
        .post(users.to_string())
        .header("authorization", format!("Bearer {secret}"))
        .header("content-type", crate::scim::SCIM_CONTENT_TYPE)
        .header("accept", crate::scim::SCIM_CONTENT_TYPE)
        .body(body.to_string())
        .send()
        .await
        .map_err(|e| format!("POST failed: {e}"))?;
    let status = resp.status().as_u16();
    let text = resp.text().await.unwrap_or_default();
    if is_2xx(status) {
        let rid = serde_json::from_str::<JsonValue>(&text)
            .ok()
            .and_then(|v| {
                v.get("id")
                    .and_then(|i| i.as_str())
                    .map(String::from)
            })
            .ok_or_else(|| format!("create response has no id: {}", snippet(&text)))?;
        binding_put(storage, tenant_name, target.id, user_id, rid).await;
        Ok(())
    } else if status == 409 {
        // Conflict: the resource already exists on the target (partial prior
        // run, server-side merge) — bind to it instead of failing forever.
        let rid = filter_lookup(http, users, secret, external).await?;
        binding_put(storage, tenant_name, target.id, user_id, rid).await;
        Ok(())
    } else {
        Err(format!("POST -> {status}: {}", snippet(&text)))
    }
}

/// Apply ONE event. `Ok(())` = applied (caller deletes the row and clears the
/// breaker); `Err(msg)` = failed (caller backs off and counts toward the
/// circuit breaker). No tenant write guard is held across the HTTP calls —
/// binding reads/writes re-acquire it per operation (G-153/H6).
async fn apply_event(
    http: &HttpClient,
    storage: &Storage,
    tenant_name: &str,
    target: &ScimTarget,
    secret: &str,
    event: &ScimOutboxEvent,
) -> Result<(), String> {
    let snap: ProvisionSnapshot =
        serde_json::from_str(&event.snapshot).map_err(|e| format!("snapshot parse: {e}"))?;
    let base = target.base_url.trim_end_matches('/');
    let users = format!("{base}/Users");
    let external = event.user_id.to_string();
    let binding = binding_get(storage, tenant_name, target.id, event.user_id).await;

    match event.op.as_str() {
        "delete" => {
            let Some(rid) = binding else {
                // Never provisioned (the cancelled-pair case): nothing to do.
                return Ok(());
            };
            let resp = http
                .delete(format!("{users}/{rid}"))
                .header("authorization", format!("Bearer {secret}"))
                .send()
                .await
                .map_err(|e| format!("DELETE failed: {e}"))?;
            let status = resp.status().as_u16();
            if is_2xx(status) || status == 404 {
                // 404 = already gone: the intent (no resource) is satisfied.
                binding_del(storage, tenant_name, target.id, event.user_id).await;
                Ok(())
            } else {
                Err(format!(
                    "DELETE -> {status}: {}",
                    snippet(&resp.text().await.unwrap_or_default())
                ))
            }
        }
        "update" => {
            if let Some(rid) = binding {
                let ops = patch_ops(&snap);
                let url = format!("{users}/{rid}");
                let (status, text) = patch_call(http, &url, secret, &ops).await?;
                if is_2xx(status) {
                    return Ok(());
                }
                if status == 404 {
                    // Drift repair: the target lost the resource. Re-find it
                    // by the join key, rebind, retry once; if that fails too,
                    // fall through to re-provisioning.
                    if let Ok(new_rid) = filter_lookup(http, &users, secret, &external).await {
                        binding_put(
                            storage, tenant_name, target.id, event.user_id, new_rid.clone(),
                        )
                        .await;
                        let (s2, t2) =
                            patch_call(http, &format!("{users}/{new_rid}"), secret, &ops).await?;
                        if is_2xx(s2) {
                            return Ok(());
                        }
                        let _ = t2; // fall through to create
                    }
                } else {
                    return Err(format!("PATCH -> {status}: {}", snippet(&text)));
                }
            }
            // No binding, or the repair failed: (re-)provision.
            create_call(
                http, storage, tenant_name, target, secret, &snap, &users, &external, event.user_id,
            )
            .await
        }
        "create" => {
            create_call(
                http, storage, tenant_name, target, secret, &snap, &users, &external, event.user_id,
            )
            .await
        }
        other => Err(format!("unknown op '{other}'")),
    }
}

// ── Bindings (join-key state; guard re-acquired per operation) ───────────────

async fn binding_get(
    storage: &Storage,
    tenant_name: &str,
    target_id: Uuid,
    user_id: Uuid,
) -> Option<String> {
    let mut t = storage.tenant_by_id(tenant_name)?;
    ScimBinding::get_by_target_id_and_user_id(&mut t.database, &target_id, &user_id)
        .await
        .ok()
        .map(|b| b.target_resource_id)
}

async fn binding_put(
    storage: &Storage,
    tenant_name: &str,
    target_id: Uuid,
    user_id: Uuid,
    rid: String,
) {
    let Some(mut t) = storage.tenant_by_id(tenant_name) else {
        return;
    };
    if ScimBinding::get_by_target_id_and_user_id(&mut t.database, &target_id, &user_id)
        .await
        .is_ok()
    {
        let _ = ScimBinding::update_by_target_id_and_user_id(target_id, user_id)
            .target_resource_id(rid)
            .exec(&mut t.database)
            .await;
    } else {
        let _ = toasty::create!(ScimBinding {
            target_id,
            user_id,
            tenant_id: tenant_name.to_string(),
            target_resource_id: rid,
        })
        .exec(&mut t.database)
        .await;
    }
}

async fn binding_del(storage: &Storage, tenant_name: &str, target_id: Uuid, user_id: Uuid) {
    let Some(mut t) = storage.tenant_by_id(tenant_name) else {
        return;
    };
    let _ =
        ScimBinding::delete_by_target_id_and_user_id(&mut t.database, &target_id, &user_id).await;
}

// ── Outcome recording ────────────────────────────────────────────────────────

async fn record_success(
    storage: &Storage,
    tenant_name: &str,
    target_id: Uuid,
    event: &ScimOutboxEvent,
) {
    let Some(mut t) = storage.tenant_by_id(tenant_name) else {
        return;
    };
    // Applied events are DELETED (the backchannel pattern) — the row state
    // machine is: pending → gone, with backoff fields only on the failure
    // side.
    let _ = ScimOutboxEvent::delete_by_id(&mut t.database, event.id).await;
    let now = jiff::Timestamp::now();
    let _ = ScimTarget::update_by_id(target_id)
        .consecutive_failures(0)
        .last_error(None::<String>)
        .last_sync_at(Some(now))
        .exec(&mut t.database)
        .await;
}

#[allow(clippy::too_many_arguments)]
async fn record_failure(
    storage: &Storage,
    tenant_name: &str,
    target_id: Uuid,
    event: Option<&ScimOutboxEvent>,
    msg: &str,
    pause_now: bool,
) {
    let Some(mut t) = storage.tenant_by_id(tenant_name) else {
        return;
    };
    let now = jiff::Timestamp::now();
    if let Some(event) = event {
        let attempts = event.attempts + 1;
        // 30s, 60s, 120s … capped at 30 min.
        let backoff = 30u64
            .saturating_mul(1u64 << attempts.saturating_sub(1).min(6))
            .min(1800);
        let next = now
            .checked_add((backoff as i64).seconds())
            .unwrap_or(now);
        let _ = ScimOutboxEvent::update_by_id(event.id)
            .attempts(attempts)
            .next_attempt_at(Some(next))
            .last_error(Some(snippet(msg)))
            .exec(&mut t.database)
            .await;
    }
    let current = ScimTarget::get_by_id(&mut t.database, target_id)
        .await
        .ok()
        .map(|row| row.consecutive_failures)
        .unwrap_or(0);
    // A decrypt failure is permanent until an admin acts: pause immediately.
    let fails = if pause_now {
        MAX_CONSECUTIVE_FAILURES
    } else {
        current + 1
    };
    let paused = pause_now || fails >= MAX_CONSECUTIVE_FAILURES;
    let _ = ScimTarget::update_by_id(target_id)
        .consecutive_failures(fails)
        .last_error(Some(snippet(msg)))
        .paused(paused)
        .exec(&mut t.database)
        .await;
}

// ── Coalescing ───────────────────────────────────────────────────────────────

/// Per user (events arrive id-sorted = apply order):
/// - a trailing DELETE **cancels the whole group** when the account never
///   reached the target (no binding — the failed-signup rollback churn), or
///   **supersedes everything** when it did (only the DELETE matters);
/// - otherwise the first CREATE and the LAST UPDATE survive; superseded
///   UPDATEs are dropped. CREATE/DELETE are never reordered or dropped.
///
/// Returns (keep, dropped_ids).
fn coalesce(
    events: Vec<ScimOutboxEvent>,
    bindings: &std::collections::HashSet<Uuid>,
) -> (Vec<ScimOutboxEvent>, Vec<Uuid>) {
    let mut groups: Vec<(Uuid, Vec<ScimOutboxEvent>)> = Vec::new();
    for e in events {
        match groups.iter_mut().find(|(u, _)| *u == e.user_id) {
            Some((_, g)) => g.push(e),
            None => groups.push((e.user_id, vec![e])),
        }
    }
    let mut keep: Vec<ScimOutboxEvent> = Vec::new();
    let mut dropped: Vec<Uuid> = Vec::new();
    for (user_id, group) in groups {
        let last = group.last().expect("group non-empty");
        if last.op == "delete" {
            if bindings.contains(&user_id) {
                dropped.extend(group.iter().take(group.len() - 1).map(|e| e.id));
                keep.push(last.clone());
            } else {
                dropped.extend(group.into_iter().map(|e| e.id));
            }
        } else {
            let mut keep_ids: Vec<Uuid> = Vec::new();
            if let Some(c) = group.iter().find(|e| e.op == "create") {
                keep_ids.push(c.id);
            }
            if let Some(u) = group.iter().rev().find(|e| e.op == "update")
                && !keep_ids.contains(&u.id)
            {
                keep_ids.push(u.id);
            }
            for e in group {
                if keep_ids.contains(&e.id) {
                    keep.push(e);
                } else {
                    dropped.push(e.id);
                }
            }
        }
    }
    (keep, dropped)
}

// ── The drain worker ─────────────────────────────────────────────────────────

/// Interval wrapper around [`provision_pass`] — the backchannel pattern.
/// `scim/outbound/sync` wakes the loop immediately via [`PROVISION_NOTIFY`].
pub async fn run_scim_provision_worker(state: crate::server::ServerState) {
    let mut ticker =
        tokio::time::interval(std::time::Duration::from_secs(WORKER_INTERVAL_SECS));
    loop {
        tokio::select! {
            _ = ticker.tick() => {}
            _ = PROVISION_NOTIFY.notified() => {}
        }
        provision_pass(&state.storage).await;
    }
}

/// One drain pass across every loaded tenant. PHASE 1 (guard held) plans:
/// due events per enabled, un-paused target, bindings, coalescing. PHASE 2
/// (guard DROPPED) applies over HTTP — a hung target must not stall requests
/// for the tenant (G-153/H6). PHASE 3 records outcomes under a re-acquired
/// guard. Directly testable; the ticker loop is a wrapper.
pub async fn provision_pass(storage: &Storage) {
    let now = jiff::Timestamp::now();
    for tenant_id in storage.tenant_ids() {
        let plan: Vec<(ScimTarget, Vec<ScimOutboxEvent>)> = {
            let Some(mut tenant) = storage.tenant_by_id(&tenant_id) else {
                continue;
            };
            let targets: Vec<ScimTarget> = ScimTarget::filter(
                ScimTarget::fields().tenant_id().eq(tenant.name.clone()),
            )
            .exec(&mut tenant.database)
            .await
            .unwrap_or_default()
            .into_iter()
            .filter(|t| t.enabled && !t.paused)
            .collect();
            let mut plan = Vec::new();
            for target in targets {
                let mut pending: Vec<ScimOutboxEvent> = ScimOutboxEvent::filter(
                    ScimOutboxEvent::fields().target_id().eq(target.id),
                )
                .exec(&mut tenant.database)
                .await
                .unwrap_or_default()
                .into_iter()
                .filter(|e| e.next_attempt_at.is_none_or(|at| at <= now))
                .collect();
                pending.sort_by_key(|e| e.id);
                if pending.is_empty() {
                    continue;
                }
                let bindings: std::collections::HashSet<Uuid> = ScimBinding::filter(
                    ScimBinding::fields().target_id().eq(target.id),
                )
                .exec(&mut tenant.database)
                .await
                .unwrap_or_default()
                .into_iter()
                .map(|b| b.user_id)
                .collect();
                let (keep, dropped) = coalesce(pending, &bindings);
                for id in dropped {
                    let _ = ScimOutboxEvent::delete_by_id(&mut tenant.database, id).await;
                }
                // Pass-length bound: overflow stays pending for the next
                // pass (nothing is deleted, so nothing is lost).
                let mut keep = keep;
                keep.truncate(EVENTS_PER_PASS);
                if !keep.is_empty() {
                    plan.push((target, keep));
                }
            }
            plan
        }; // guard released here — no network under it

        for (target, events) in plan {
            let secret = match decrypt_secret(&target.auth_secret) {
                Ok(s) => s,
                Err(e) => {
                    record_failure(
                        storage,
                        &tenant_id,
                        target.id,
                        None,
                        &format!("secret decrypt failed: {e}"),
                        true,
                    )
                    .await;
                    continue;
                }
            };
            let http = crate::social::social_http_client();
            for event in &events {
                let outcome =
                    apply_event(&http, storage, &tenant_id, &target, &secret, event).await;
                match outcome {
                    Ok(()) => record_success(storage, &tenant_id, target.id, event).await,
                    Err(msg) => {
                        record_failure(storage, &tenant_id, target.id, Some(event), &msg, false)
                            .await
                    }
                }
            }
        }
    }
}

// ── Admin surface ────────────────────────────────────────────────────────────
//
// Runtime CRUD beside `provider/*` (the SocialProvider family): RBAC-gated
// (`protect_admin`), audited, secret encrypted at rest and write-only on the
// wire (G-147). Targets are tenant-scoped: every id-addressed operation
// filters by BOTH id and the requesting tenant's id.

/// Wire entry for a target — `auth_secret` NEVER appears (G-147). Timestamps
/// render as RFC 9555 strings (no jiff in the OpenAPI schema).
#[derive(Serialize, ToSchema)]
pub struct ScimTargetEntry {
    pub id: Uuid,
    pub name: String,
    pub base_url: String,
    pub enabled: bool,
    pub paused: bool,
    pub consecutive_failures: i32,
    pub last_error: Option<String>,
    pub last_sync_at: Option<String>,
    pub created_at: String,
}

impl ScimTargetEntry {
    fn from_row(t: &ScimTarget) -> Self {
        Self {
            id: t.id,
            name: t.name.clone(),
            base_url: t.base_url.clone(),
            enabled: t.enabled,
            paused: t.paused,
            consecutive_failures: t.consecutive_failures,
            last_error: t.last_error.clone(),
            last_sync_at: t.last_sync_at.map(|ts| ts.to_string()),
            created_at: t.created_at.to_string(),
        }
    }
}

/// Status row: the entry plus the queue/join-key counts the console shows.
#[derive(Serialize, ToSchema)]
pub struct ScimTargetStatus {
    pub id: Uuid,
    pub name: String,
    pub base_url: String,
    pub enabled: bool,
    pub paused: bool,
    pub consecutive_failures: i32,
    pub last_error: Option<String>,
    pub last_sync_at: Option<String>,
    pub created_at: String,
    /// Pending outbox events (applied events are deleted — every row is
    /// pending by construction).
    pub pending_events: usize,
    /// Pending events with at least one failed attempt (backing off).
    pub failed_events: usize,
    /// Join-key rows: users provisioned to this target.
    pub bindings: usize,
}

#[derive(Deserialize, ToSchema)]
pub struct CreateScimTarget {
    pub name: String,
    /// SCIM base URL (e.g. `https://api.example.com/scim/v2`); janux appends
    /// `/Users`. A path is allowed — unlike an issuer, a SCIM base routinely
    /// carries one.
    pub base_url: String,
    /// Bearer token for the target. Encrypted at rest, write-only on the wire.
    pub auth_secret: String,
    /// Default false: create → test → enable is the deliberate order (enabling
    /// triggers the backfill of every user to the target).
    #[serde(default)]
    pub enabled: Option<bool>,
}

#[derive(Deserialize, ToSchema)]
pub struct TargetId {
    pub id: Uuid,
}

#[derive(Deserialize, ToSchema)]
pub struct UpdateTargetSecret {
    pub id: Uuid,
    /// The NEW bearer token for the target. Encrypted at rest, write-only on
    /// the wire (G-147) — like creation, the value is never echoed back.
    pub auth_secret: String,
}

#[derive(Deserialize, ToSchema)]
pub struct SetTargetEnabled {
    pub id: Uuid,
    pub enabled: bool,
}

#[derive(Deserialize, ToSchema)]
pub struct SyncProvisioning {
    /// Scope the wake to one target (also clears its breaker and un-blocks
    /// its backoffs); omit to just wake the worker for everyone.
    #[serde(default)]
    pub id: Option<Uuid>,
}

/// Validate + normalize a SCIM base URL: absolute http(s), no userinfo /
/// query / fragment, trailing slash trimmed. A PATH is kept — SCIM bases
/// routinely carry one (`/scim/v2`).
fn normalize_base_url(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("base_url is required".to_string());
    }
    let parsed = url::Url::parse(trimmed)
        .map_err(|e| format!("base_url is not a valid absolute URL: {e}"))?;
    if !matches!(parsed.scheme(), "http" | "https") {
        return Err(format!(
            "base_url must use http or https (got '{}')",
            parsed.scheme()
        ));
    }
    if !parsed.username().is_empty() {
        return Err("base_url must not carry userinfo".to_string());
    }
    if parsed.query().is_some() || parsed.fragment().is_some() {
        return Err("base_url must not carry a query or fragment".to_string());
    }
    Ok(parsed.as_str().trim_end_matches('/').to_string())
}

/// Id-addressed target load, scoped to the tenant (an id from another tenant
/// is a not-found, never a cross-tenant read).
async fn tenant_target(
    tenant: &mut Tenant,
    id: Uuid,
) -> Result<ScimTarget, anyhow::Error> {
    let rows: Vec<ScimTarget> = ScimTarget::filter(
        ScimTarget::fields()
            .id()
            .eq(id)
            .and(ScimTarget::fields().tenant_id().eq(tenant.name.clone())),
    )
    .exec(&mut tenant.database)
    .await
    .map_err(anyhow::Error::from)?;
    rows.into_iter()
        .next()
        .ok_or_else(|| anyhow!("target not found"))
}

/// Backfill (tenant-wide v1): one CREATE event per user WITHOUT a binding on
/// this target — the snapshot follows the funnel's create rule (userName
/// frozen: `externalId` when present, else the uuid). Idempotent: enabled-
/// toggling never re-provisions bound users.
async fn provision_backfill(tenant: &mut Tenant, target: &ScimTarget) -> Result<usize> {
    let users: Vec<User> = User::filter(User::fields().tenant_id().eq(tenant.name.clone()))
        .exec(&mut tenant.database)
        .await
        .unwrap_or_default();
    let bound: std::collections::HashSet<Uuid> = ScimBinding::filter(
        ScimBinding::fields().target_id().eq(target.id),
    )
    .exec(&mut tenant.database)
    .await
    .unwrap_or_default()
    .into_iter()
    .map(|b| b.user_id)
    .collect();
    let mut queued = 0;
    for user in users {
        if bound.contains(&user.id) {
            continue;
        }
        let snapshot = ProvisionSnapshot {
            user_name: Some(
                user.external_id
                    .clone()
                    .unwrap_or_else(|| user.id.to_string()),
            ),
            active: user.active,
            external_id: user.external_id.clone(),
            emails: tenant.provision_emails(user.id).await,
        };
        toasty::create!(ScimOutboxEvent {
            tenant_id: tenant.name.clone(),
            target_id: target.id,
            user_id: user.id,
            op: "create".to_string(),
            snapshot: serde_json::to_string(&snapshot)?,
            attempts: 0,
            next_attempt_at: None,
            last_error: None,
        })
        .exec(&mut tenant.database)
        .await?;
        queued += 1;
    }
    Ok(queued)
}

#[endpoint(
    summary = "List SCIM provisioning targets",
    responses(
        (status_code = 200, description = "Success", body = ApiResponse<Vec<ScimTargetEntry>>),
        (status_code = 400, description = "Bad request", body = ApiProblem),
    )
)]
pub async fn list_targets(req: &mut Request, depot: &mut Depot, res: &mut Response) {
    let state = depot.get_typed_mut::<ServerState>().unwrap();
    let domain = crate::utils::get_domain(req, state).unwrap_or("").to_string();
    if let Some(mut tenant) = state.storage.tenant_by_domain(domain.as_ref()) {
        let rows: Vec<ScimTarget> = ScimTarget::filter(
            ScimTarget::fields().tenant_id().eq(tenant.name.clone()),
        )
        .exec(&mut tenant.database)
        .await
        .unwrap_or_default();
        let mut entries: Vec<ScimTargetEntry> =
            rows.iter().map(ScimTargetEntry::from_row).collect();
        entries.sort_by(|a, b| a.created_at.cmp(&b.created_at));
        res.status_code(StatusCode::OK);
        res.render(Json(ApiResponse::ok(entries)));
        return;
    }
    res.status_code(StatusCode::BAD_REQUEST);
    res.render(Json(ApiProblem::validation_error(
        "Failed to parse request body",
    )));
}

/// Render a validation failure in the family shape (HTTP 400 + problem
/// detail). Standalone `fn`, not a closure: the handler family's `res`
/// borrow pattern doesn't survive a capturing closure.
fn fail_bad_request(res: &mut Response, msg: &str) {
    res.status_code(StatusCode::BAD_REQUEST);
    res.render(Json(ApiProblem::validation_error(msg)));
}

#[endpoint(
    summary = "Create a SCIM provisioning target",
    description = "Creates the target (enabled defaults to false: create → test → \
        enable is the deliberate order). Enabling at create time triggers the \
        tenant-wide backfill — one CREATE event per user without a binding.",
    request_body = CreateScimTarget,
    responses(
        (status_code = 200, description = "Success — target created", body = ApiResponse<ScimTargetEntry>),
        (status_code = 400, description = "Validation failure", body = ApiProblem),
    )
)]
pub async fn create_target(req: &mut Request, depot: &mut Depot, res: &mut Response) {
    let state = depot.get_typed_mut::<ServerState>().unwrap();
    let domain = crate::utils::get_domain(req, state).unwrap_or("").to_string();
    let body = match crate::utils::extract::<CreateScimTarget>(req, None).await {
        Some(b) => b,
        None => {
            fail_bad_request(res, "Failed to parse request body");
            return;
        }
    };
    let name = body.name.trim().to_string();
    if name.is_empty() {
        fail_bad_request(res, "name is required");
        return;
    }
    let base_url = match normalize_base_url(&body.base_url) {
        Ok(u) => u,
        Err(e) => {
            fail_bad_request(res, &e);
            return;
        }
    };
    if body.auth_secret.trim().is_empty() {
        fail_bad_request(res, "auth_secret is required");
        return;
    }
    let Some(mut tenant) = state.storage.tenant_by_domain(domain.as_ref()) else {
        fail_bad_request(res, "tenant not found");
        return;
    };
    let secret_encrypted = match encrypt_secret(body.auth_secret.trim()) {
        Ok(s) => s,
        Err(e) => {
            fail_bad_request(res, &format!("secret encryption failed: {e}"));
            return;
        }
    };
    let enabled = body.enabled.unwrap_or(false);
    let target = match toasty::create!(ScimTarget {
        tenant_id: tenant.name.clone(),
        name,
        base_url,
        auth_secret: secret_encrypted,
        enabled,
        paused: false,
        consecutive_failures: 0,
        last_error: None,
        last_sync_at: None,
    })
    .exec(&mut tenant.database)
    .await
    {
        Ok(t) => t,
        Err(e) => {
            fail_bad_request(res, &format!("target create failed: {e}"));
            return;
        }
    };
    if enabled {
        let _ = provision_backfill(&mut tenant, &target).await;
        PROVISION_NOTIFY.notify_waiters();
    }
    crate::audit::record_target_detail(res, "scim_target", &target.name, "create");
    res.status_code(StatusCode::OK);
    res.render(Json(ApiResponse::ok(ScimTargetEntry::from_row(&target))));
}

#[endpoint(
    summary = "Enable or disable a SCIM provisioning target",
    description = "Disabling stops fan-out and drains the worker's attention. \
        Enabling clears the circuit breaker, backfills every user without a \
        binding, and wakes the worker immediately.",
    request_body = SetTargetEnabled,
    responses(
        (status_code = 200, description = "Success", body = ApiResponse<()>),
        (status_code = 400, description = "Validation failure", body = ApiProblem),
    )
)]
pub async fn set_target_enabled(req: &mut Request, depot: &mut Depot, res: &mut Response) {
    let state = depot.get_typed_mut::<ServerState>().unwrap();
    let domain = crate::utils::get_domain(req, state).unwrap_or("").to_string();
    let body = match crate::utils::extract::<SetTargetEnabled>(req, None).await {
        Some(b) => b,
        None => {
            res.status_code(StatusCode::BAD_REQUEST);
            res.render(Json(ApiProblem::validation_error(
                "Failed to parse request body",
            )));
            return;
        }
    };
    let Some(mut tenant) = state.storage.tenant_by_domain(domain.as_ref()) else {
        res.status_code(StatusCode::BAD_REQUEST);
        res.render(Json(ApiProblem::validation_error("tenant not found")));
        return;
    };
    let Ok(target) = tenant_target(&mut tenant, body.id).await else {
        res.status_code(StatusCode::NOT_FOUND);
        res.render(Json(ApiProblem::not_found("target not found")));
        return;
    };
    let mut query = ScimTarget::update_by_id(body.id).enabled(body.enabled);
    if body.enabled {
        // Enabling clears the breaker; disabling leaves it as-is.
        query = query.paused(false).consecutive_failures(0);
    }
    let _ = query.exec(&mut tenant.database).await;
    if body.enabled {
        let _ = provision_backfill(&mut tenant, &target).await;
        PROVISION_NOTIFY.notify_waiters();
    }
    crate::audit::record_target_detail(
        res,
        "scim_target",
        &target.name,
        &format!("enabled={}", body.enabled),
    );
    res.status_code(StatusCode::OK);
    res.render(Json(ApiResponse::ok(())));
}

#[endpoint(
    summary = "Delete a SCIM provisioning target",
    description = "Removes the target with its bindings and outbox events. \
        Users already provisioned on the target side are NOT deleted there — \
        removal stops future sync, it does not reconcile the remote directory.",
    request_body = TargetId,
    responses(
        (status_code = 200, description = "Success", body = ApiResponse<()>),
        (status_code = 404, description = "Target not found", body = ApiProblem),
    )
)]
pub async fn delete_target(req: &mut Request, depot: &mut Depot, res: &mut Response) {
    let state = depot.get_typed_mut::<ServerState>().unwrap();
    let domain = crate::utils::get_domain(req, state).unwrap_or("").to_string();
    let body = match crate::utils::extract::<TargetId>(req, None).await {
        Some(b) => b,
        None => {
            res.status_code(StatusCode::BAD_REQUEST);
            res.render(Json(ApiProblem::validation_error(
                "Failed to parse request body",
            )));
            return;
        }
    };
    let Some(mut tenant) = state.storage.tenant_by_domain(domain.as_ref()) else {
        res.status_code(StatusCode::BAD_REQUEST);
        res.render(Json(ApiProblem::validation_error("tenant not found")));
        return;
    };
    let Ok(target) = tenant_target(&mut tenant, body.id).await else {
        res.status_code(StatusCode::NOT_FOUND);
        res.render(Json(ApiProblem::not_found("target not found")));
        return;
    };
    // Explicit teardown (belt-and-braces over the relation cascade): events
    // and bindings first, then the target row.
    let _ = ScimOutboxEvent::filter(ScimOutboxEvent::fields().target_id().eq(body.id))
        .delete()
        .exec(&mut tenant.database)
        .await;
    let _ = ScimBinding::filter(ScimBinding::fields().target_id().eq(body.id))
        .delete()
        .exec(&mut tenant.database)
        .await;
    let _ = ScimTarget::delete_by_id(&mut tenant.database, body.id).await;
    crate::audit::record_target_detail(res, "scim_target", &target.name, "delete");
    res.status_code(StatusCode::OK);
    res.render(Json(ApiResponse::ok(())));
}

#[endpoint(
    summary = "Rotate a SCIM provisioning target's bearer token",
    description = "Replaces the stored secret (encrypted at rest, never \
        returned). Rotation is an explicit operator fix: it clears the \
        circuit breaker and last error so the next pass retries with the new \
        credentials. Backoff timers on queued events are NOT cleared — \
        `scim/outbound/sync` does that.",
    request_body = UpdateTargetSecret,
    responses(
        (status_code = 200, description = "Success", body = ApiResponse<()>),
        (status_code = 400, description = "Validation failure", body = ApiProblem),
        (status_code = 404, description = "Target not found", body = ApiProblem),
    )
)]
pub async fn update_target_secret(req: &mut Request, depot: &mut Depot, res: &mut Response) {
    let state = depot.get_typed_mut::<ServerState>().unwrap();
    let domain = crate::utils::get_domain(req, state).unwrap_or("").to_string();
    let body = match crate::utils::extract::<UpdateTargetSecret>(req, None).await {
        Some(b) => b,
        None => {
            fail_bad_request(res, "Failed to parse request body");
            return;
        }
    };
    if body.auth_secret.trim().is_empty() {
        fail_bad_request(res, "auth_secret is required");
        return;
    }
    let Some(mut tenant) = state.storage.tenant_by_domain(domain.as_ref()) else {
        fail_bad_request(res, "tenant not found");
        return;
    };
    let target = match tenant_target(&mut tenant, body.id).await {
        Ok(t) => t,
        Err(_) => {
            res.status_code(StatusCode::NOT_FOUND);
            res.render(Json(ApiProblem::not_found("target not found")));
            return;
        }
    };
    let encrypted = match encrypt_secret(body.auth_secret.trim()) {
        Ok(s) => s,
        Err(e) => {
            fail_bad_request(res, &format!("secret encryption failed: {e}"));
            return;
        }
    };
    // The new credential IS the fix: clear the breaker so the next pass
    // retries instead of staying paused on a secret that no longer exists.
    let _ = ScimTarget::update_by_id(body.id)
        .auth_secret(encrypted)
        .paused(false)
        .consecutive_failures(0)
        .last_error(None::<String>)
        .exec(&mut tenant.database)
        .await;
    // The secret itself is never an audit detail — identity + action only.
    crate::audit::record_target_detail(res, "scim_target", &target.name, "rotate-secret");
    res.status_code(StatusCode::OK);
    res.render(Json(ApiResponse::ok(())));
}

#[endpoint(
    summary = "Test a SCIM provisioning target's connectivity",
    description = "GETs the target's ServiceProviderConfig with the stored \
        bearer token — the RFC 7644 §2 discovery probe. The secret is never \
        returned or logged.",
    request_body = TargetId,
    responses(
        (status_code = 200, description = "Success — reachable", body = ApiResponse<()>),
        (status_code = 400, description = "Unreachable or rejected", body = ApiProblem),
    )
)]
pub async fn test_target(req: &mut Request, depot: &mut Depot, res: &mut Response) {
    let state = depot.get_typed_mut::<ServerState>().unwrap();
    let domain = crate::utils::get_domain(req, state).unwrap_or("").to_string();
    let body = match crate::utils::extract::<TargetId>(req, None).await {
        Some(b) => b,
        None => {
            res.status_code(StatusCode::BAD_REQUEST);
            res.render(Json(ApiProblem::validation_error(
                "Failed to parse request body",
            )));
            return;
        }
    };
    let Some(mut tenant) = state.storage.tenant_by_domain(domain.as_ref()) else {
        res.status_code(StatusCode::BAD_REQUEST);
        res.render(Json(ApiProblem::validation_error("tenant not found")));
        return;
    };
    let target = match tenant_target(&mut tenant, body.id).await {
        Ok(t) => t,
        Err(_) => {
            res.status_code(StatusCode::NOT_FOUND);
            res.render(Json(ApiProblem::not_found("target not found")));
            return;
        }
    };
    // Guard dropped before the network hop (G-153).
    drop(tenant);
    let secret = match decrypt_secret(&target.auth_secret) {
        Ok(s) => s,
        Err(e) => {
            res.status_code(StatusCode::BAD_REQUEST);
            res.render(Json(ApiProblem::validation_error(&format!(
                "stored secret is unusable: {e}"
            ))));
            return;
        }
    };
    let url = format!(
        "{}/ServiceProviderConfig",
        target.base_url.trim_end_matches('/')
    );
    let http = crate::social::social_http_client();
    match http
        .get(url)
        .header("authorization", format!("Bearer {secret}"))
        .header("accept", crate::scim::SCIM_CONTENT_TYPE)
        .send()
        .await
    {
        Ok(resp) if resp.status().is_success() => {
            crate::audit::record_target_detail(res, "scim_target", &target.name, "test=ok");
            res.status_code(StatusCode::OK);
            res.render(Json(ApiResponse::ok(())));
        }
        Ok(resp) => {
            let status = resp.status().as_u16();
            let text = resp.text().await.unwrap_or_default();
            res.status_code(StatusCode::BAD_REQUEST);
            res.render(Json(ApiProblem::validation_error(&format!(
                "target answered HTTP {status}: {}",
                snippet(&text)
            ))));
        }
        Err(e) => {
            res.status_code(StatusCode::BAD_REQUEST);
            res.render(Json(ApiProblem::validation_error(&format!(
                "target unreachable: {e}"
            ))));
        }
    }
}

#[endpoint(
    summary = "Provisioning status per target",
    description = "Queue depth (pending events), backing-off events (attempts \
        > 0), binding count, and breaker state — everything the console's \
        status column needs.",
    responses(
        (status_code = 200, description = "Success", body = ApiResponse<Vec<ScimTargetStatus>>),
        (status_code = 400, description = "Bad request", body = ApiProblem),
    )
)]
pub async fn provisioning_status(req: &mut Request, depot: &mut Depot, res: &mut Response) {
    let state = depot.get_typed_mut::<ServerState>().unwrap();
    let domain = crate::utils::get_domain(req, state).unwrap_or("").to_string();
    if let Some(mut tenant) = state.storage.tenant_by_domain(domain.as_ref()) {
        let rows: Vec<ScimTarget> = ScimTarget::filter(
            ScimTarget::fields().tenant_id().eq(tenant.name.clone()),
        )
        .exec(&mut tenant.database)
        .await
        .unwrap_or_default();
        let mut statuses = Vec::new();
        for target in &rows {
            let evs: Vec<ScimOutboxEvent> = ScimOutboxEvent::filter(
                ScimOutboxEvent::fields().target_id().eq(target.id),
            )
            .exec(&mut tenant.database)
            .await
            .unwrap_or_default();
            let bindings: Vec<ScimBinding> = ScimBinding::filter(
                ScimBinding::fields().target_id().eq(target.id),
            )
            .exec(&mut tenant.database)
            .await
            .unwrap_or_default();
            let entry = ScimTargetEntry::from_row(target);
            statuses.push(ScimTargetStatus {
                id: entry.id,
                name: entry.name.clone(),
                base_url: entry.base_url.clone(),
                enabled: entry.enabled,
                paused: entry.paused,
                consecutive_failures: entry.consecutive_failures,
                last_error: entry.last_error.clone(),
                last_sync_at: entry.last_sync_at.clone(),
                created_at: entry.created_at.clone(),
                pending_events: evs.len(),
                failed_events: evs.iter().filter(|e| e.attempts > 0).count(),
                bindings: bindings.len(),
            });
        }
        res.status_code(StatusCode::OK);
        res.render(Json(ApiResponse::ok(statuses)));
        return;
    }
    res.status_code(StatusCode::BAD_REQUEST);
    res.render(Json(ApiProblem::validation_error(
        "Failed to parse request body",
    )));
}

#[endpoint(
    summary = "Wake the provisioning worker (optionally per target)",
    description = "Notify-triggered drain instead of waiting for the interval \
        tick. With an id: clears that target's breaker and un-blocks its \
        backoffs first (immediate retry of everything queued).",
    request_body = SyncProvisioning,
    responses(
        (status_code = 200, description = "Success", body = ApiResponse<()>),
        (status_code = 400, description = "Bad request", body = ApiProblem),
    )
)]
pub async fn sync_provisioning(req: &mut Request, depot: &mut Depot, res: &mut Response) {
    let state = depot.get_typed_mut::<ServerState>().unwrap();
    let domain = crate::utils::get_domain(req, state).unwrap_or("").to_string();
    let body: SyncProvisioning = crate::utils::extract(req, None)
        .await
        .unwrap_or(SyncProvisioning { id: None });
    if let Some(id) = body.id
        && let Some(mut tenant) = state.storage.tenant_by_domain(domain.as_ref())
        && let Ok(target) = tenant_target(&mut tenant, id).await
    {
        let _ = ScimTarget::update_by_id(id)
            .paused(false)
            .consecutive_failures(0)
            .last_error(None::<String>)
            .exec(&mut tenant.database)
            .await;
        // Un-block every backoff on this target: due NOW.
        let evs: Vec<ScimOutboxEvent> = ScimOutboxEvent::filter(
            ScimOutboxEvent::fields().target_id().eq(id),
        )
        .exec(&mut tenant.database)
        .await
        .unwrap_or_default();
        for e in evs {
            let _ = ScimOutboxEvent::update_by_id(e.id)
                .next_attempt_at(None::<jiff::Timestamp>)
                .exec(&mut tenant.database)
                .await;
        }
        crate::audit::record_target_detail(res, "scim_target", &target.name, "sync");
    }
    PROVISION_NOTIFY.notify_waiters();
    res.status_code(StatusCode::OK);
    res.render(Json(ApiResponse::ok(())));
}

// ── Tests ───────────────────────────────────────────────────────────────────

#[cfg(all(test, janux_internal_tests))]
mod tests {
    use super::*;
    use salvo::conn::{Listener, TcpListener};
    use std::sync::LazyLock;

    const DOMAIN: &str = "provision.test";

    /// Minimal tenant + domain. The encryption key is process-wide ("first
    /// test wins", the `social_test_env_for` contract) and the worker
    /// decrypts target secrets, so every env sets it up front.
    async fn provision_env() -> (Storage, tempfile::TempDir) {
        let _ = crate::crypto::setup_encryption_key(&"0".repeat(64));
        let tmp = tempfile::tempdir().expect("tempdir");
        let storage = Storage::init(tmp.path()).await.expect("storage init");
        storage.new_tenant("test-tenant").await.expect("tenant");
        storage
            .add_domain(DOMAIN, "test-tenant")
            .await
            .expect("domain");
        (storage, tmp)
    }

    /// One target row at an explicit base URL (test fixture — ScimTarget is
    /// not a funnel table, so direct creation here is fine). The secret is
    /// stored encrypted, exactly as the admin handlers will store it.
    async fn seed_target_at(tenant: &mut Tenant, name: &str, base_url: &str, enabled: bool) -> Uuid {
        seed_target_with_secret(tenant, name, base_url, enabled, "secret").await
    }

    /// Like `seed_target_at`, with an explicit plaintext secret — the
    /// rotation test seeds an "old" secret and swaps it like the handler does.
    async fn seed_target_with_secret(
        tenant: &mut Tenant,
        name: &str,
        base_url: &str,
        enabled: bool,
        secret: &str,
    ) -> Uuid {
        let target = toasty::create!(ScimTarget {
            tenant_id: tenant.name.clone(),
            name: name.to_string(),
            base_url: base_url.to_string(),
            auth_secret: crate::crypto::encrypt_secret(secret).expect("encrypt"),
            enabled,
            paused: false,
            consecutive_failures: 0,
            last_error: None,
            last_sync_at: None,
        })
        .exec(&mut tenant.database)
        .await
        .expect("target");
        target.id
    }

    async fn seed_target(tenant: &mut Tenant, name: &str, enabled: bool) -> Uuid {
        seed_target_at(tenant, name, &format!("https://{name}.test"), enabled).await
    }

    async fn events(tenant: &mut Tenant) -> Vec<ScimOutboxEvent> {
        let mut rows: Vec<ScimOutboxEvent> = ScimOutboxEvent::filter(
            ScimOutboxEvent::fields()
                .tenant_id()
                .eq(tenant.name.clone()),
        )
        .exec(&mut tenant.database)
        .await
        .unwrap_or_default();
        // UUIDv7 ids are time-ordered — insertion order.
        rows.sort_by_key(|e| e.id);
        rows
    }

    fn snapshot_of(event: &ScimOutboxEvent) -> ProvisionSnapshot {
        serde_json::from_str(&event.snapshot).expect("snapshot parses")
    }

    // ── the invariant ───────────────────────────────────────────────────

    /// The grep the design discussion promised: toasty mutation syntax for
    /// the User/Email tables appears ONLY in provision.rs (the funnel). A
    /// new write path outside the funnel fails this test instead of silently
    /// skipping provisioning.
    #[test]
    fn funnel_invariant_mutations_live_only_in_provision() {
        const ALLOWED_FILE: &str = "provision.rs";
        // Generated-updater tokens: no sibling model shares these prefixes
        // (`UserRole::update_by…` does not contain `User::update_by`).
        const METHOD_TOKENS: &[&str] = &[
            "User::update_by",
            "User::delete_by",
            "Email::update_by",
            "Email::delete_by",
        ];
        let src = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
        let mut violations: Vec<String> = Vec::new();
        let mut stack = vec![src];
        while let Some(dir) = stack.pop() {
            for entry in std::fs::read_dir(&dir).expect("read src dir") {
                let path = entry.expect("dir entry").path();
                if path.is_dir() {
                    stack.push(path);
                    continue;
                }
                if path.extension().and_then(|e| e.to_str()) != Some("rs") {
                    continue;
                }
                let fname = path
                    .file_name()
                    .expect("file name")
                    .to_string_lossy()
                    .to_string();
                if fname == ALLOWED_FILE {
                    continue; // the funnel itself
                }
                let text = std::fs::read_to_string(&path).expect("read rs file");
                for (i, line) in text.lines().enumerate() {
                    for token in METHOD_TOKENS {
                        if line.contains(token) {
                            violations.push(format!(
                                "{}:{}: {} — route through the provision.rs funnel",
                                fname,
                                i + 1,
                                line.trim()
                            ));
                        }
                    }
                    // `create!(User` / `create!(Email` with an identifier
                    // boundary after the model name, so `create!(UserRole {`
                    // (role grants — NOT a funnel table) does not match.
                    for model in ["User", "Email"] {
                        let needle = format!("create!({model}");
                        if let Some(pos) = line.find(&needle) {
                            let after = line[pos + needle.len()..].chars().next();
                            if after.is_none_or(|c| !(c.is_alphanumeric() || c == '_')) {
                                violations.push(format!(
                                    "{}:{}: {} — route through the provision.rs funnel",
                                    fname,
                                    i + 1,
                                    line.trim()
                                ));
                            }
                        }
                    }
                }
                // Filter-chained deletes have no single-line token: a file
                // holding both `Email::filter` and `.delete()` is flagged.
                // (Conservative at file level; no current file trips it.)
                if text.contains("Email::filter") && text.contains(".delete()") {
                    violations.push(format!(
                        "{}: Email::filter combined with .delete() — Email removal belongs to funnel_delete_email",
                        fname
                    ));
                }
            }
        }
        assert!(
            violations.is_empty(),
            "funnel invariant violated:\n{}",
            violations.join("\n")
        );
    }

    // ── fan-out ──────────────────────────────────────────────────────────

    #[tokio::test]
    async fn funnel_insert_fans_out_to_enabled_targets_only() {
        let (storage, _tmp) = provision_env().await;
        let mut tenant = storage.tenant_by_id("test-tenant").expect("tenant");
        let on = seed_target(&mut tenant, "on", true).await;
        let off = seed_target(&mut tenant, "off", false).await;

        let user = tenant
            .funnel_insert_user(Some("ext-1"), true)
            .await
            .expect("insert");

        let evs = events(&mut tenant).await;
        assert_eq!(evs.len(), 1, "only the enabled target gets an event");
        assert_eq!(evs[0].target_id, on);
        assert_ne!(evs[0].target_id, off);
        assert_eq!(evs[0].op, "create");
        assert_eq!(evs[0].user_id, user.id);
        let snap = snapshot_of(&evs[0]);
        assert_eq!(snap.user_name.as_deref(), Some("ext-1"));
        assert_eq!(snap.external_id.as_deref(), Some("ext-1"));
        assert!(snap.active);
        assert!(snap.emails.is_empty());
    }

    #[tokio::test]
    async fn funnel_insert_seed_path_emits_nothing() {
        let (storage, _tmp) = provision_env().await;
        let mut tenant = storage.tenant_by_id("test-tenant").expect("tenant");
        seed_target(&mut tenant, "on", true).await;

        let user = tenant
            .funnel_insert_user(Some("seeded"), false)
            .await
            .expect("seed insert");

        assert!(user.active);
        assert!(events(&mut tenant).await.is_empty(), "seed = static");
    }

    #[tokio::test]
    async fn funnel_zero_targets_is_a_clean_fast_path() {
        let (storage, _tmp) = provision_env().await;
        let mut tenant = storage.tenant_by_id("test-tenant").expect("tenant");

        let user = tenant
            .funnel_insert_user(None, true)
            .await
            .expect("insert without targets");
        tenant
            .funnel_update_user(user.id, Some(false), None)
            .await
            .expect("update without targets");
        tenant.funnel_delete_user(user.id).await.expect("delete");

        assert!(events(&mut tenant).await.is_empty());
    }

    // ── update semantics ─────────────────────────────────────────────────

    #[tokio::test]
    async fn funnel_update_carries_post_change_state() {
        let (storage, _tmp) = provision_env().await;
        let mut tenant = storage.tenant_by_id("test-tenant").expect("tenant");
        seed_target(&mut tenant, "on", true).await;
        let user = tenant
            .funnel_insert_user(Some("ext-1"), true)
            .await
            .expect("insert");

        tenant
            .funnel_update_user(user.id, Some(false), None)
            .await
            .expect("deactivate");

        let evs = events(&mut tenant).await;
        assert_eq!(evs.len(), 2);
        let snap = snapshot_of(&evs[1]);
        assert_eq!(evs[1].op, "update");
        assert!(!snap.active, "the event carries the POST-change state");
        // userName stays frozen: update events never re-send it.
        assert_eq!(snap.user_name, None);

        // The row really flipped.
        let after = tenant.user_by_id(user.id).await.expect("row");
        assert!(!after.active);
    }

    #[tokio::test]
    async fn funnel_update_noop_emits_nothing() {
        let (storage, _tmp) = provision_env().await;
        let mut tenant = storage.tenant_by_id("test-tenant").expect("tenant");
        seed_target(&mut tenant, "on", true).await;
        let user = tenant
            .funnel_insert_user(Some("ext-1"), true)
            .await
            .expect("insert");
        let before = events(&mut tenant).await.len();

        tenant
            .funnel_update_user(user.id, None, None)
            .await
            .expect("noop");

        assert_eq!(events(&mut tenant).await.len(), before);
    }

    #[tokio::test]
    async fn funnel_update_external_id_is_provisioned() {
        let (storage, _tmp) = provision_env().await;
        let mut tenant = storage.tenant_by_id("test-tenant").expect("tenant");
        seed_target(&mut tenant, "on", true).await;
        let user = tenant
            .funnel_insert_user(None, true)
            .await
            .expect("insert");

        // The inbound-SCIM replace path: set, then clear.
        tenant
            .funnel_update_user(user.id, None, Some(Some("idp-key".to_string())))
            .await
            .expect("set external_id");
        tenant
            .funnel_update_user(user.id, None, Some(None))
            .await
            .expect("clear external_id");

        let evs = events(&mut tenant).await;
        assert_eq!(snapshot_of(&evs[1]).external_id.as_deref(), Some("idp-key"));
        assert_eq!(snapshot_of(&evs[2]).external_id, None);
        let row = tenant.user_by_id(user.id).await.expect("row");
        assert_eq!(row.external_id, None);
    }

    // ── delete semantics ─────────────────────────────────────────────────

    #[tokio::test]
    async fn funnel_delete_carries_snapshot_and_removes_row() {
        let (storage, _tmp) = provision_env().await;
        let mut tenant = storage.tenant_by_id("test-tenant").expect("tenant");
        seed_target(&mut tenant, "on", true).await;
        let user = tenant
            .funnel_insert_user(Some("ext-1"), true)
            .await
            .expect("insert");

        tenant.funnel_delete_user(user.id).await.expect("delete");

        let evs = events(&mut tenant).await;
        assert_eq!(evs.len(), 2);
        assert_eq!(evs[1].op, "delete");
        let snap = snapshot_of(&evs[1]);
        assert_eq!(
            snap.external_id.as_deref(),
            Some("ext-1"),
            "the snapshot survives the row it describes"
        );
        assert!(tenant.user_by_id(user.id).await.is_err(), "row is gone");
    }

    // ── email snapshots (the post-change adjustment) ─────────────────────

    #[tokio::test]
    async fn funnel_email_events_carry_post_change_address_lists() {
        let (storage, _tmp) = provision_env().await;
        let mut tenant = storage.tenant_by_id("test-tenant").expect("tenant");
        seed_target(&mut tenant, "on", true).await;
        let user = tenant
            .funnel_insert_user(Some("ext-1"), true)
            .await
            .expect("insert");

        tenant
            .funnel_upsert_email(user.id, "  A@x.com ", false)
            .await
            .expect("attach a");
        tenant
            .funnel_upsert_email(user.id, "b@x.com", false)
            .await
            .expect("attach b");
        tenant
            .funnel_delete_email(user.id, "a@x.com")
            .await
            .expect("detach a");

        let evs = events(&mut tenant).await;
        assert_eq!(evs.len(), 4); // create + 3 email updates

        // Attach 1: G-105 fold applied, single address = primary.
        let snap = snapshot_of(&evs[1]);
        assert_eq!(snap.emails.len(), 1);
        assert_eq!(snap.emails[0].value, "a@x.com");
        assert_eq!(snap.emails[0].primary, Some(true));

        // Attach 2: POST-state — b present, oldest stays primary.
        let snap = snapshot_of(&evs[2]);
        assert_eq!(snap.emails.len(), 2);
        assert_eq!(snap.emails[0].value, "a@x.com");
        assert_eq!(snap.emails[0].primary, Some(true));
        assert_eq!(snap.emails[1].value, "b@x.com");
        assert_eq!(snap.emails[1].primary, Some(false));

        // Detach a: POST-state excludes the removed address even though the
        // pre-read still contained it.
        let snap = snapshot_of(&evs[3]);
        assert_eq!(evs[3].op, "update");
        assert_eq!(snap.emails.len(), 1);
        assert_eq!(snap.emails[0].value, "b@x.com");
    }

    #[tokio::test]
    async fn funnel_email_verified_flip_emits_but_changes_no_payload() {
        let (storage, _tmp) = provision_env().await;
        let mut tenant = storage.tenant_by_id("test-tenant").expect("tenant");
        seed_target(&mut tenant, "on", true).await;
        let user = tenant
            .funnel_insert_user(Some("ext-1"), true)
            .await
            .expect("insert");
        tenant
            .funnel_upsert_email(user.id, "a@x.com", false)
            .await
            .expect("attach unverified");

        // The verified flip is provision-invisible (verified is not part of
        // the SCIM payload) but still emits — the invariant is literal.
        tenant
            .funnel_update_email_verified("A@X.COM")
            .await
            .expect("flip");

        let evs = events(&mut tenant).await;
        assert_eq!(evs.len(), 3);
        let snap = snapshot_of(&evs[2]);
        assert_eq!(snap.emails.len(), 1);
        assert_eq!(snap.emails[0].value, "a@x.com");

        // Idempotent: flipping again is a no-op with no event.
        tenant
            .funnel_update_email_verified("a@x.com")
            .await
            .expect("re-flip");
        assert_eq!(events(&mut tenant).await.len(), 3);
    }

    #[tokio::test]
    async fn funnel_email_delete_never_touches_another_users_row() {
        let (storage, _tmp) = provision_env().await;
        let mut tenant = storage.tenant_by_id("test-tenant").expect("tenant");
        seed_target(&mut tenant, "on", true).await;
        let u1 = tenant
            .funnel_insert_user(Some("u1"), true)
            .await
            .expect("u1");
        let u2 = tenant
            .funnel_insert_user(Some("u2"), true)
            .await
            .expect("u2");
        tenant
            .funnel_upsert_email(u1.id, "shared@x.com", false)
            .await
            .expect("u1 owns the address");

        // u2 does not own it: the delete is a silent no-op (the rollback
        // contract), and ownership claims by u2 are refused.
        tenant
            .funnel_delete_email(u2.id, "shared@x.com")
            .await
            .expect("no-op delete");
        assert!(
            tenant
                .funnel_upsert_email(u2.id, "shared@x.com", false)
                .await
                .is_err(),
            "another user's address cannot be claimed"
        );
        let rows: Vec<Email> = Email::filter(Email::fields().id().eq("shared@x.com"))
            .exec(&mut tenant.database)
            .await
            .unwrap_or_default();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].user_id, u1.id);
    }

    // ── worker tests: the mock SCIM target ───────────────────────────────

    /// Configurable mock SCIM server state. The suite runs single-threaded
    /// (`--test-threads=1`), so the process-wide static is safe under the
    /// same contract as the other test singletons.
    #[derive(Default)]
    struct MockScim {
        calls: Vec<String>,
        users: Vec<JsonValue>,
        next_rid: usize,
        /// POST /Users reply (default 201).
        post_status: u16,
        /// Resource ids whose PATCH replies 404 (default: none).
        patch_fail: Vec<String>,
        /// Resources a `GET /Users?filter=…` replies with.
        filter_resources: Vec<JsonValue>,
        /// The Authorization header of the most recent request — rotation
        /// tests assert the worker presents the CURRENT secret.
        last_auth: Option<String>,
    }

    static MOCK_SCIM: LazyLock<std::sync::Mutex<MockScim>> =
        LazyLock::new(|| std::sync::Mutex::new(MockScim::default()));

    fn reset_mock(post_status: u16) {
        *MOCK_SCIM.lock().expect("mock lock") = MockScim {
            calls: Vec::new(),
            users: Vec::new(),
            next_rid: 1,
            post_status,
            patch_fail: Vec::new(),
            filter_resources: Vec::new(),
            last_auth: None,
        };
    }

    fn mock_calls() -> Vec<String> {
        MOCK_SCIM.lock().expect("mock lock").calls.clone()
    }

    fn mock_users() -> Vec<JsonValue> {
        MOCK_SCIM.lock().expect("mock lock").users.clone()
    }

    fn mock_last_auth() -> Option<String> {
        MOCK_SCIM.lock().expect("mock lock").last_auth.clone()
    }

    /// Record the Authorization header of one request (called at the top of
    /// every mock handler).
    fn mock_capture_auth(req: &Request) {
        if let Some(v) = req.headers().get("authorization").and_then(|v| v.to_str().ok()) {
            MOCK_SCIM.lock().expect("mock lock").last_auth = Some(v.to_string());
        }
    }

    fn mock_mut(f: impl FnOnce(&mut MockScim)) {
        f(&mut MOCK_SCIM.lock().expect("mock lock"));
    }

    #[handler]
    async fn mock_scim_list(req: &mut Request, _depot: &mut Depot, res: &mut Response) {
        mock_capture_auth(req);
        let query = req.uri().query().unwrap_or("").to_string();
        let resources = {
            let mut m = MOCK_SCIM.lock().expect("mock lock");
            m.calls.push(format!("GET /Users?{query}"));
            m.filter_resources.clone()
        };
        let n = resources.len();
        res.render(Json(json!({
            "totalResults": n,
            "startIndex": 1,
            "itemsPerPage": n,
            "Resources": resources,
        })));
    }

    #[handler]
    async fn mock_scim_create(req: &mut Request, _depot: &mut Depot, res: &mut Response) {
        mock_capture_auth(req);
        // salvo's parse_json only accepts `application/json`; real SCIM
        // clients send `application/scim+json` — same workaround as the
        // inbound `extract_scim` (which also proves the worker's content
        // type is spec-correct).
        let body: JsonValue = req
            .payload()
            .await
            .ok()
            .and_then(|p| serde_json::from_slice::<JsonValue>(p.as_ref()).ok())
            .unwrap_or(JsonValue::Null);
        let mut m = MOCK_SCIM.lock().expect("mock lock");
        m.calls.push("POST /Users".to_string());
        if m.post_status != 201 {
            let status = StatusCode::from_u16(m.post_status).unwrap_or(StatusCode::CONFLICT);
            drop(m);
            res.status_code(status);
            res.render(Json(json!({ "scimType": "uniqueness", "detail": "mock" })));
            return;
        }
        let rid = format!("rid-{}", m.next_rid);
        m.next_rid += 1;
        let mut resource = body;
        if let Some(obj) = resource.as_object_mut() {
            obj.insert("id".to_string(), json!(rid));
        }
        m.users.push(resource.clone());
        drop(m);
        res.status_code(StatusCode::CREATED);
        res.render(Json(resource));
    }

    #[handler]
    async fn mock_scim_patch(req: &mut Request, _depot: &mut Depot, res: &mut Response) {
        mock_capture_auth(req);
        let id = req.param::<String>("id").unwrap_or_default();
        let body: JsonValue = req
            .payload()
            .await
            .ok()
            .and_then(|p| serde_json::from_slice::<JsonValue>(p.as_ref()).ok())
            .unwrap_or(JsonValue::Null);
        let mut m = MOCK_SCIM.lock().expect("mock lock");
        m.calls.push(format!("PATCH /Users/{id}"));
        if m.patch_fail.contains(&id) {
            drop(m);
            res.status_code(StatusCode::NOT_FOUND);
            res.render(Json(json!({ "scimType": "notFound", "detail": "mock" })));
            return;
        }
        if let Some(user) = m
            .users
            .iter_mut()
            .find(|u| u.get("id").and_then(|i| i.as_str()) == Some(id.as_str()))
            && let Some(ops) = body.get("Operations").and_then(|o| o.as_array())
        {
            for op in ops {
                match op.get("path").and_then(|p| p.as_str()).unwrap_or("") {
                    "active" => {
                        user["active"] = op.get("value").cloned().unwrap_or(json!(false))
                    }
                    "emails" => {
                        user["emails"] = op.get("value").cloned().unwrap_or(json!([]))
                    }
                    _ => {}
                }
            }
        }
        drop(m);
        res.status_code(StatusCode::OK);
        res.render(Json(json!({ "id": id })));
    }

    #[handler]
    async fn mock_scim_delete(req: &mut Request, _depot: &mut Depot, res: &mut Response) {
        mock_capture_auth(req);
        let id = req.param::<String>("id").unwrap_or_default();
        let mut m = MOCK_SCIM.lock().expect("mock lock");
        m.calls.push(format!("DELETE /Users/{id}"));
        m.users
            .retain(|u| u.get("id").and_then(|i| i.as_str()) != Some(id.as_str()));
        drop(m);
        res.status_code(StatusCode::NO_CONTENT);
    }

    /// Spawn the mock target and return its base URL.
    async fn spawn_mock_scim(post_status: u16) -> String {
        reset_mock(post_status);
        let router = Router::new()
            .push(Router::with_path("Users").get(mock_scim_list).post(mock_scim_create))
            .push(
                Router::with_path("Users/{id}")
                    .patch(mock_scim_patch)
                    .delete(mock_scim_delete),
            );
        let acceptor = TcpListener::new("127.0.0.1:0").bind().await;
        let addr = acceptor.local_addr().expect("bound addr");
        tokio::spawn(async move {
            Server::new(acceptor).serve(router).await;
        });
        format!("http://{addr}")
    }

    /// Unblock every pending event of a target (simulates the backoff window
    /// elapsing) — worker tests iterate failures deterministically this way.
    async fn unblock_events(storage: &Storage, tenant_name: &str, target_id: Uuid) {
        let Some(mut t) = storage.tenant_by_id(tenant_name) else {
            return;
        };
        let pending: Vec<ScimOutboxEvent> = ScimOutboxEvent::filter(
            ScimOutboxEvent::fields().target_id().eq(target_id),
        )
        .exec(&mut t.database)
        .await
        .unwrap_or_default();
        for e in pending {
            let _ = ScimOutboxEvent::update_by_id(e.id)
                .next_attempt_at(None)
                .exec(&mut t.database)
                .await;
        }
    }

    async fn target_row(storage: &Storage, target_id: Uuid) -> Option<ScimTarget> {
        let mut t = storage.tenant_by_id("test-tenant")?;
        ScimTarget::get_by_id(&mut t.database, target_id).await.ok()
    }

    #[tokio::test]
    async fn worker_runs_full_lifecycle_create_update_delete() {
        let _gate = crate::test_gate::provision().await;
        let base = spawn_mock_scim(201).await;
        let (storage, _tmp) = provision_env().await;
        let (user_id, target_id) = {
            let mut t = storage.tenant_by_id("test-tenant").expect("tenant");
            let tid = seed_target_at(&mut t, "t", &base, true).await;
            let u = t
                .funnel_insert_user(Some("ext-1"), true)
                .await
                .expect("insert");
            (u.id, tid)
        }; // guard dropped — provision_pass needs it

        // ── create → POST, binding recorded, event consumed ──
        provision_pass(&storage).await;
        assert_eq!(mock_calls(), vec!["POST /Users".to_string()]);
        let created = &mock_users()[0];
        assert_eq!(created["userName"], json!("ext-1"));
        assert_eq!(
            created["externalId"],
            json!(user_id.to_string()),
            "the outbound join key is the janux uuid"
        );
        assert_eq!(created["active"], json!(true));
        assert!(binding_get(&storage, "test-tenant", target_id, user_id)
            .await
            .is_some());
        {
            let mut t = storage.tenant_by_id("test-tenant").expect("tenant");
            assert!(events(&mut t).await.is_empty(), "applied event is deleted");
        }

        // ── update → PATCH flips active ──
        {
            let mut t = storage.tenant_by_id("test-tenant").expect("tenant");
            t.funnel_update_user(user_id, Some(false), None)
                .await
                .expect("deactivate");
        }
        provision_pass(&storage).await;
        assert_eq!(mock_calls()[1], "PATCH /Users/rid-1".to_string());
        assert_eq!(mock_users()[0]["active"], json!(false));

        // ── delete → DELETE removes resource + binding ──
        {
            let mut t = storage.tenant_by_id("test-tenant").expect("tenant");
            t.funnel_delete_user(user_id).await.expect("delete");
        }
        provision_pass(&storage).await;
        assert_eq!(mock_calls()[2], "DELETE /Users/rid-1".to_string());
        assert!(mock_users().is_empty());
        assert!(binding_get(&storage, "test-tenant", target_id, user_id)
            .await
            .is_none());
        let row = target_row(&storage, target_id).await.expect("target row");
        assert!(row.last_sync_at.is_some());
        assert_eq!(row.consecutive_failures, 0);
    }

    #[tokio::test]
    async fn worker_create_conflict_binds_via_filter_lookup() {
        let _gate = crate::test_gate::provision().await;
        let base = spawn_mock_scim(201).await;
        let (storage, _tmp) = provision_env().await;
        let (user_id, target_id) = {
            let mut t = storage.tenant_by_id("test-tenant").expect("tenant");
            let tid = seed_target_at(&mut t, "t", &base, true).await;
            let u = t.funnel_insert_user(Some("ext"), true).await.expect("insert");
            (u.id, tid)
        };
        // The target already holds this user: POST conflicts, the filter
        // lookup finds it, and the worker binds instead of failing forever.
        mock_mut(|m| {
            m.post_status = 409;
            m.filter_resources = vec![json!({ "id": "rid-pre" })];
        });

        provision_pass(&storage).await;

        let calls = mock_calls();
        assert_eq!(calls[0], "POST /Users".to_string());
        assert!(
            calls[1].starts_with("GET /Users?filter="),
            "conflict repair looks the resource up: {calls:?}"
        );
        assert_eq!(
            binding_get(&storage, "test-tenant", target_id, user_id)
                .await
                .as_deref(),
            Some("rid-pre")
        );
    }

    #[tokio::test]
    async fn worker_patch_404_repairs_by_rebinding() {
        let _gate = crate::test_gate::provision().await;
        let base = spawn_mock_scim(201).await;
        let (storage, _tmp) = provision_env().await;
        let (user_id, target_id) = {
            let mut t = storage.tenant_by_id("test-tenant").expect("tenant");
            let tid = seed_target_at(&mut t, "t", &base, true).await;
            let u = t.funnel_insert_user(Some("ext"), true).await.expect("insert");
            (u.id, tid)
        };
        provision_pass(&storage).await; // create → rid-1

        // Target lost rid-1 (drift): PATCH 404s, the filter finds rid-2,
        // the worker rebinds and the retry succeeds.
        mock_mut(|m| {
            m.patch_fail = vec!["rid-1".to_string()];
            m.filter_resources = vec![json!({ "id": "rid-2" })];
        });
        {
            let mut t = storage.tenant_by_id("test-tenant").expect("tenant");
            t.funnel_update_user(user_id, Some(false), None)
                .await
                .expect("deactivate");
        }
        provision_pass(&storage).await;

        let calls = mock_calls();
        assert_eq!(calls[1], "PATCH /Users/rid-1".to_string());
        assert!(calls[2].starts_with("GET /Users?filter="));
        assert_eq!(calls[3], "PATCH /Users/rid-2".to_string());
        assert_eq!(
            binding_get(&storage, "test-tenant", target_id, user_id)
                .await
                .as_deref(),
            Some("rid-2")
        );
        {
            let mut t = storage.tenant_by_id("test-tenant").expect("tenant");
            assert!(events(&mut t).await.is_empty());
        }
    }

    #[tokio::test]
    async fn worker_cancelled_pair_makes_no_http() {
        let _gate = crate::test_gate::provision().await;
        let base = spawn_mock_scim(201).await;
        let (storage, _tmp) = provision_env().await;
        {
            let mut t = storage.tenant_by_id("test-tenant").expect("tenant");
            seed_target_at(&mut t, "t", &base, true).await;
            let u = t.funnel_insert_user(Some("ext"), true).await.expect("insert");
            // The failed-signup rollback shape: create + delete, never bound.
            t.funnel_delete_user(u.id).await.expect("delete");
        }

        provision_pass(&storage).await;

        assert!(
            mock_calls().is_empty(),
            "an unbound create+delete pair cancels with zero HTTP: {:?}",
            mock_calls()
        );
        {
            let mut t = storage.tenant_by_id("test-tenant").expect("tenant");
            assert!(events(&mut t).await.is_empty(), "both events consumed");
        }
    }

    #[tokio::test]
    async fn worker_coalesces_superseded_updates() {
        let _gate = crate::test_gate::provision().await;
        let base = spawn_mock_scim(201).await;
        let (storage, _tmp) = provision_env().await;
        let user_id = {
            let mut t = storage.tenant_by_id("test-tenant").expect("tenant");
            seed_target_at(&mut t, "t", &base, true).await;
            let u = t.funnel_insert_user(Some("ext"), true).await.expect("insert");
            u.id
        };
        provision_pass(&storage).await; // create applied

        // Two queued updates: only the LAST may reach the target.
        {
            let mut t = storage.tenant_by_id("test-tenant").expect("tenant");
            t.funnel_update_user(user_id, Some(false), None)
                .await
                .expect("deactivate");
            t.funnel_update_user(user_id, Some(true), None)
                .await
                .expect("reactivate");
        }
        let before = mock_calls().len();
        provision_pass(&storage).await;

        assert_eq!(
            mock_calls().len() - before,
            1,
            "superseded update coalesced: {:?}",
            &mock_calls()[before..]
        );
        assert_eq!(mock_users()[0]["active"], json!(true), "last state wins");
        {
            let mut t = storage.tenant_by_id("test-tenant").expect("tenant");
            assert!(events(&mut t).await.is_empty());
        }
    }

    #[tokio::test]
    async fn worker_backs_off_then_pauses_after_repeated_failures() {
        let _gate = crate::test_gate::provision().await;
        let base = spawn_mock_scim(500).await; // every POST fails
        let (storage, _tmp) = provision_env().await;
        let (user_id, target_id) = {
            let mut t = storage.tenant_by_id("test-tenant").expect("tenant");
            let tid = seed_target_at(&mut t, "t", &base, true).await;
            let u = t.funnel_insert_user(Some("ext"), true).await.expect("insert");
            (u.id, tid)
        };

        // Eight failing passes (backoff cleared between them, simulating time):
        // failures climb 1..8, and the breaker pauses the target at the cap.
        for expected in 1..=MAX_CONSECUTIVE_FAILURES {
            unblock_events(&storage, "test-tenant", target_id).await;
            provision_pass(&storage).await;
            let row = target_row(&storage, target_id).await.expect("target");
            assert_eq!(row.consecutive_failures, expected, "pass {expected}");
            assert_eq!(row.paused, expected >= MAX_CONSECUTIVE_FAILURES);
        }
        {
            let mut t = storage.tenant_by_id("test-tenant").expect("tenant");
            let evs = events(&mut t).await;
            assert_eq!(evs.len(), 1, "the event is still pending");
            assert_eq!(evs[0].attempts, MAX_CONSECUTIVE_FAILURES);
            assert!(evs[0].last_error.is_some(), "failure detail recorded");
            assert_eq!(evs[0].user_id, user_id);
        }

        // A paused target receives no more HTTP even with the event unblocked.
        unblock_events(&storage, "test-tenant", target_id).await;
        let before = mock_calls().len();
        provision_pass(&storage).await;
        assert_eq!(mock_calls().len(), before, "paused target is skipped");
    }

    #[tokio::test]
    async fn worker_fans_out_one_event_per_enabled_target() {
        let _gate = crate::test_gate::provision().await;
        let base = spawn_mock_scim(201).await;
        let (storage, _tmp) = provision_env().await;
        let (user_id, t1, t2, t_off) = {
            let mut t = storage.tenant_by_id("test-tenant").expect("tenant");
            let a = seed_target_at(&mut t, "a", &base, true).await;
            let b = seed_target_at(&mut t, "b", &base, true).await;
            let off = seed_target_at(&mut t, "off", &base, false).await;
            let u = t.funnel_insert_user(Some("ext"), true).await.expect("insert");
            (u.id, a, b, off)
        };

        provision_pass(&storage).await;

        assert_eq!(
            mock_calls().iter().filter(|c| *c == "POST /Users").count(),
            2,
            "one POST per ENABLED target"
        );
        for tid in [t1, t2] {
            assert!(binding_get(&storage, "test-tenant", tid, user_id)
                .await
                .is_some());
        }
        assert!(binding_get(&storage, "test-tenant", t_off, user_id)
            .await
            .is_none());
        {
            let mut t = storage.tenant_by_id("test-tenant").expect("tenant");
            assert!(events(&mut t).await.is_empty());
        }
    }

    /// Upgrade path: a database that predates the feature (no scim tables)
    /// gains them from `migrate_provision_tables` on re-init — on an existing
    /// DB `push_schema`'s atomic batch rolls back wholesale, so the migration
    /// is the ONLY creator there. Regression guard for the ordering: the
    /// migration runs AFTER the push, because pre-creating on a FRESH db
    /// would fail the batch and roll back every table with it.
    #[tokio::test]
    async fn upgrade_db_gains_scim_tables_on_reinit() {
        let tmp = tempfile::tempdir().expect("tempdir");
        // Fresh init: the full schema (push_schema creates the scim tables).
        {
            let storage = Storage::init(tmp.path()).await.expect("init");
            storage.new_tenant("test-tenant").await.expect("tenant");
        }
        // Simulate a pre-feature DB: drop the three tables (their indexes go
        // with them, and the migration's IF NOT EXISTS recreates both).
        {
            let db = turso::Builder::new_local(
                tmp.path().join("janux.db").display().to_string().as_str(),
            )
            .build()
            .await
            .expect("open");
            let conn = db.connect().expect("connect");
            for table in ["scim_targets", "scim_bindings", "scim_outbox_events"] {
                conn.execute(&format!("DROP TABLE IF EXISTS {table}"), ())
                    .await
                    .expect("drop");
            }
        }
        // Re-init on the "old" DB: push_schema fails wholesale (tolerated),
        // the migration creates the scim tables — and they WORK.
        let storage = Storage::init(tmp.path()).await.expect("re-init");
        let mut tenant = storage.tenant_by_id("test-tenant").expect("tenant");
        let _ = toasty::create!(ScimTarget {
            tenant_id: tenant.name.clone(),
            name: "upgraded".to_string(),
            base_url: "https://upgraded.test".to_string(),
            auth_secret: crate::crypto::encrypt_secret("s").expect("encrypt"),
            enabled: true,
            paused: false,
            consecutive_failures: 0,
            last_error: None,
            last_sync_at: None,
        })
        .exec(&mut tenant.database)
        .await
        .expect("target insert on migrated db");
        let user = tenant
            .funnel_insert_user(Some("up-1"), true)
            .await
            .expect("funnel on migrated db");
        let evs = events(&mut tenant).await;
        assert_eq!(evs.len(), 1, "the fan-out writes to the migrated tables");
        assert_eq!(evs[0].op, "create");
        assert_eq!(evs[0].user_id, user.id);
    }

    /// Token rotation, end to end at the worker level: the first pass fails
    /// with the OLD secret (breaker counts), the rotation swaps the stored
    /// secret and clears the breaker (exactly what `update_target_secret`
    /// does), and the next pass presents the NEW bearer token and resets the
    /// failure state on success.
    #[tokio::test]
    async fn worker_uses_rotated_secret_and_clears_breaker() {
        let _gate = crate::test_gate::provision().await;
        let base = spawn_mock_scim(500).await; // every POST fails at first
        let (storage, _tmp) = provision_env().await;
        let (user_id, target_id) = {
            let mut t = storage.tenant_by_id("test-tenant").expect("tenant");
            let tid =
                seed_target_with_secret(&mut t, "t", &base, true, "old-secret").await;
            let u = t.funnel_insert_user(Some("ext"), true).await.expect("insert");
            (u.id, tid)
        };

        // Pass 1: fails under the old secret → attempts + breaker counter.
        provision_pass(&storage).await;
        assert_eq!(mock_last_auth().as_deref(), Some("Bearer old-secret"));
        let row = target_row(&storage, target_id).await.expect("target");
        assert_eq!(row.consecutive_failures, 1);
        assert!(row.last_error.is_some());

        // Rotate: new secret + cleared breaker (the handler's exact writes).
        {
            let mut t = storage.tenant_by_id("test-tenant").expect("tenant");
            let _ = ScimTarget::update_by_id(target_id)
                .auth_secret(
                    crate::crypto::encrypt_secret("new-secret").expect("encrypt"),
                )
                .paused(false)
                .consecutive_failures(0)
                .last_error(None::<String>)
                .exec(&mut t.database)
                .await;
        }
        // The failed pass backed the event off; rotation does NOT un-block
        // backoffs (sync does) — simulate the window elapsing, and the target
        // coming back healthy.
        unblock_events(&storage, "test-tenant", target_id).await;
        mock_mut(|m| m.post_status = 201);

        // Pass 2: the NEW bearer token goes out, the event applies, and the
        // failure state resets.
        provision_pass(&storage).await;
        assert_eq!(mock_last_auth().as_deref(), Some("Bearer new-secret"));
        let row = target_row(&storage, target_id).await.expect("target");
        assert_eq!(row.consecutive_failures, 0, "success resets the breaker");
        assert!(row.last_sync_at.is_some());
        {
            let mut t = storage.tenant_by_id("test-tenant").expect("tenant");
            assert!(events(&mut t).await.is_empty(), "event applied");
        }
        assert!(binding_get(&storage, "test-tenant", target_id, user_id)
            .await
            .is_some());
    }
}
