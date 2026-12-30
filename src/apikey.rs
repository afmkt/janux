// ─── Long-lived API keys ────────────────────────────────────────────────────
//
// An API key is a session-shaped JWT stamped with `typ = "api_key+jwt"` in its
// payload. It carries the minting session's identity (with `mfa` frozen at mint
// time) and an optional role subset, is signed with the tenant's current key
// (so it verifies like every other Janux token), and lives until its `exp` or
// explicit revocation. It must not drive session-only flows (credential
// add/remove, sudo/reauth).
//
// D3 (zonemail integration): `label` is REQUIRED and unique per
// `(label, tenant_id)` — the key's handle within the tenant, and what a mail
// config references via `api_key_label`. One row per label forever: an expired
// labelled key ROTATES IN PLACE (new token, same row — never an appended
// twin), a revoked label is never revived (Q3), and the send-time resolver
// (`resolve_labelled_token`) serves live → token, expired → rotate,
// revoked/missing/owner-gone → loud failure.

use crate::db::{API_KEY_TYP, JwtData, JwtVerify, Tenant};
use crate::role::Caller;
use crate::server::ServerState;
use crate::tenant::TenantRecord;
use crate::user::User;
use crate::utils::{
    ApiProblem, ApiResponse, Page, caller_from_depot, extract, get_domain, get_issuer, page_bounds,
    page_params,
};
use anyhow::Result;
use base64::Engine;
use salvo::oapi::ToSchema;
use salvo::prelude::*;
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::sync::LazyLock;
use toasty::*;

/// Request body for `POST /api/v1/auth/api-key`.
#[derive(Deserialize, Debug, ToSchema)]
pub struct ApiKeyRequest {
    /// Requested lifetime in seconds. Clamped into
    /// `[API_KEY_MIN_LIFETIME_SECS, API_KEY_MAX_LIFETIME_SECS]`; the effective
    /// value is echoed back as `expires_in`. Omitted / non-positive → the
    /// minimum.
    #[serde(default)]
    pub lifetime_seconds: Option<i64>,
    /// Roles the key should carry. Omitted / null / empty → the full session
    /// role set. Non-empty → must be a subset of the session's roles (no
    /// escalation); any role the session does not hold is a 400.
    #[serde(default)]
    pub roles: Option<Vec<String>>,
    /// The human-readable label — REQUIRED (D3): the key's handle within the
    /// tenant, unique per `(label, tenant_id)`. One row per label forever; an
    /// expired label owned by the session user rotates in place. The token
    /// itself is shown only once, at mint time.
    pub label: String,
}

/// `data` of the mint response.
#[derive(Serialize, Debug, ToSchema)]
pub struct ApiKeyData {
    /// The registry identity (a UUID string) of the minted key — the handle
    /// the `list`/`revoke` endpoints key off, NOT the token.
    pub id: String,
    /// The minted API-key JWT.
    pub access_token: String,
    /// Always `"Bearer"`.
    pub token_type: String,
    /// Effective lifetime in seconds, after clamping.
    pub expires_in: i64,
    /// The payload `typ` marker, `"api_key+jwt"`.
    pub typ: String,
}

// ─── Key registry ────────────────────────────────────────────────────────────
//
// The token is shown ONCE, at mint time, so by the time an operator wants to
// retire a key they no longer hold it. The registry keeps one row per mint —
// a durable handle for listing and revoking — WITHOUT ever re-exposing the
// token. `revoke` blacklists the exact JWT string in the process-wide
// revocation store (the same record the RFC 7009 / logout path writes), so
// every validation path rejects the key from that instant on.

/// The durable registry of minted API keys.
///
/// `token` is the full API-key JWT, stored ENCRYPTED at rest — it is
/// bearer-equivalent (a holder can authenticate), so it is treated like a
/// TOTP secret or a signing key. Only the revocation path decrypts it; every
/// other read returns [`ApiKeyEntry`], which omits it.

#[derive(Debug, toasty::Model, Clone)]
#[unique(name = "uniq_api_keys_label_tenant", label, tenant_id)]
pub struct ApiKey {
    /// Registry identity (UUID), returned to the caller and used to select a
    /// key for revocation. Never the token itself.
    #[key]
    pub id: uuid::Uuid,

    #[index]
    pub tenant_id: String,
    /// The owner's `User.id`. The `list`/`revoke` handlers scope every query
    /// by this, so a caller manages only its own keys.
    #[index]
    pub user_id: uuid::Uuid,

    /// The tenant domain the key was minted on.
    #[index]
    pub domain_id: String,

    /// The full API-key JWT, encrypted at rest (see the module doc).
    pub token: String,

    /// Roles frozen at mint time, JSON-encoded (e.g. `["user","admin"]`).
    pub roles: String,

    /// The operator-chosen handle for this key within the tenant (D3):
    /// REQUIRED, unique per `(label, tenant_id)` — one row per label forever,
    /// rotation UPDATEs this row in place. What `list` shows and what a mail
    /// config references via `api_key_label`.
    pub label: String,

    /// When the token stops verifying.
    #[index]
    pub expires_at: jiff::Timestamp,

    /// Set when the key has been revoked; `None` = still valid.
    #[default(None)]
    pub revoked_at: Option<jiff::Timestamp>,

    #[auto]
    pub created_at: jiff::Timestamp,
    #[auto]
    pub updated_at: jiff::Timestamp,

    #[belongs_to(key = tenant_id, references = id)]
    pub tenant_record: Deferred<TenantRecord>,

    /// The key's owner AND subject — column `user_id` (required), the same
    /// UUID the JWT `sub`/`user` claims carry. Completes the pair with
    /// `User::api_keys`: schema-level completeness (D1) like every other
    /// `User` child, and the column the `list`/`revoke` handlers scope by.
    /// Deletion consistency stays APPLICATION-level (toasty relations carry
    /// no DB FK constraints): `user_delete`/`user_delete_self` poison and
    /// remove the keys before the user row goes, `user_deactivate*` retires
    /// them — a row-level cascade alone would never blacklist the token
    /// string, which is the security-critical half (`revoke_user_api_keys`).
    /// Named `user_id`, not OAuth2Client's `owner_user_id`: the client's
    /// owner is a RESPONSIBILITY (a human), this user IS the subject.
    #[belongs_to(key = user_id, references = id)]
    pub user: Deferred<User>,
}

/// The non-secret projection of an [`ApiKey`] returned by `list`. The token
/// itself is never exposed — it is a bearer credential, shown only at mint.
#[derive(Serialize, Debug, ToSchema)]
pub struct ApiKeyEntry {
    pub id: String,
    pub label: String,
    pub roles: Vec<String>,
    #[salvo(schema(value_type = String))]
    pub created_at: jiff::Timestamp,
    #[salvo(schema(value_type = String))]
    pub expires_at: jiff::Timestamp,
    /// True once revoked: a revoked key is rejected by every validation path
    /// but stays listed so the operator can see it was retired.
    pub revoked: bool,
    #[salvo(schema(value_type = Option<String>))]
    pub revoked_at: Option<jiff::Timestamp>,
}

impl ApiKeyEntry {
    /// Project a stored row to its list-safe form, decrypting nothing.
    fn from_row(k: ApiKey) -> Self {
        let roles = serde_json::from_str::<Vec<String>>(&k.roles).unwrap_or_default();
        Self {
            id: k.id.to_string(),
            label: k.label,
            roles,
            created_at: k.created_at,
            expires_at: k.expires_at,
            revoked: k.revoked_at.is_some(),
            revoked_at: k.revoked_at,
        }
    }
}

impl Tenant {
    /// Record a freshly minted API key so it can later be listed and revoked.
    /// The full token is encrypted at rest; `roles` is JSON-encoded.
    pub async fn record_api_key(
        &mut self,
        user_id: uuid::Uuid,
        domain: &str,
        token: &str,
        roles: &HashSet<String>,
        label: &str,
        expires_at: jiff::Timestamp,
    ) -> Result<ApiKey> {
        let roles_json = serde_json::to_string(&roles.iter().cloned().collect::<Vec<String>>())?;
        let token = crate::crypto::encrypt_secret(token)?;
        toasty::create!(ApiKey {
            id: uuid::Uuid::new_v4(),
            tenant_id: self.name.clone(),
            user_id,
            domain_id: domain.to_string(),
            token,
            roles: roles_json,
            label: label.to_string(),
            expires_at,
            revoked_at: None,
        })
        .exec(&mut self.database)
        .await
        .map_err::<anyhow::Error, _>(Into::into)
    }

    /// One DB-level page of the owner's API keys, newest first.
    pub async fn api_keys_page(
        &mut self,
        user_id: uuid::Uuid,
        domain: &str,
        limit: usize,
        offset: usize,
    ) -> Result<Page<ApiKey>> {
        let (fetch, offset) = page_bounds(limit, offset);
        let rows = ApiKey::filter(
            ApiKey::fields()
                .user_id()
                .eq(user_id)
                .and(ApiKey::fields().domain_id().eq(domain)),
        )
        .order_by(ApiKey::fields().created_at().desc())
        .limit(fetch)
        .offset(offset)
        .exec(&mut self.database)
        .await
        .map_err::<anyhow::Error, _>(Into::into)?;
        Ok(Page::from_rows(rows, limit, offset))
    }

    /// Revoke one of the caller's API keys. The lookup is scoped by
    /// `caller_user_id`, so a caller can only reach its own keys; a key that is
    /// not found or belongs to another user yields `Ok(false)` (rendered as an
    /// "unknown key" 404, with no cross-owner leak). `Ok(true)` = this call
    /// revoked it or it was already revoked (idempotent). A real failure (DB or
    /// revocation-store error) is `Err`.
    pub async fn revoke_api_key(
        &mut self,
        caller_user_id: uuid::Uuid,
        key_id: uuid::Uuid,
    ) -> Result<bool> {
        let row = match ApiKey::get_by_id(&mut self.database, key_id).await {
            Ok(row) => row,
            Err(_) => return Ok(false),
        };
        // Ownership: the registry row belongs to the session owner. A forged or
        // mismatched id can never reach another user's key.
        if row.user_id != caller_user_id {
            return Ok(false);
        }
        if row.revoked_at.is_some() {
            return Ok(true); // idempotent
        }
        // Blacklist the exact token string in the process-wide store so every
        // validation path rejects it from now on — the same record the RFC 7009
        // / logout path writes.
        // H-6: LOUD failure — the blacklist must carry SHA256 of the REAL
        // token. Falling back to the stored value (the old
        // `decrypt_secret_or_legacy`) would blacklist SHA256(ciphertext)
        // after a key rotation while the real JWT keeps verifying until
        // `exp`, with the registry reporting `revoked: true`.
        let token = crate::crypto::decrypt_secret_strict(&row.token)?;
        crate::utils::revoke_token(self, &token, Some(row.expires_at), "api-key revoke").await?;
        toasty::update!(ApiKey::filter(ApiKey::fields().id().eq(key_id)) {
            revoked_at: Some(jiff::Timestamp::now()),
        })
        .exec(&mut self.database)
        .await?;
        Ok(true)
    }

    /// User-delete cascade: revoke every API key the user holds and remove its
    /// registry rows. An API key is a stateless JWT — `validate_token` never
    /// consults the user row, so the revocation store is the ONLY kill switch —
    /// which means a deleted user's keys must be poisoned here or they outlive
    /// the row until `exp` (up to a year), still carrying the roles frozen at
    /// mint time.
    ///
    /// Poison FIRST, delete after: a revocation-store failure aborts the
    /// deletion with the rows intact, mirroring the G-123 client cascade — a
    /// principal is never removed while its tokens still verify. Owner-scoped
    /// by the globally-unique `user_id` UUID, so the shared-table filter can
    /// never reach another tenant's rows. Already-revoked rows need no poison
    /// (their tokens are blacklisted) and are removed like the rest: no
    /// owner-less zombies.
    pub async fn revoke_user_api_keys(&mut self, user_id: uuid::Uuid) -> Result<()> {
        let rows: Vec<ApiKey> = ApiKey::filter(ApiKey::fields().user_id().eq(user_id))
            .exec(&mut self.database)
            .await
            .map_err::<anyhow::Error, _>(Into::into)?;
        for row in rows {
            if row.revoked_at.is_none() {
                // H-6: loud failure — a poison that blacklists the
                // ciphertext instead of the real token would delete the
                // owner while the key still verifies.
                let token = crate::crypto::decrypt_secret_strict(&row.token)?;
                crate::utils::revoke_token(self, &token, Some(row.expires_at), "user deleted")
                    .await?;
            }
            ApiKey::delete_by_id(&mut self.database, row.id).await?;
        }
        Ok(())
    }

    /// Deactivation cascade: poison every LIVE API key of the user in the
    /// revocation store and mark its registry row revoked — but KEEP the row.
    /// Unlike [`Self::revoke_user_api_keys`] (delete: the owner is gone, so the
    /// rows go too), a deactivated user persists, and `list` should still show
    /// the retired keys with their history.
    ///
    /// Reactivation does NOT resurrect the keys: the blacklist is permanent by
    /// design (a revoked token never verifies again), so a reactivated owner
    /// mints fresh keys. Runs BEFORE the `active` flip — a poisoning failure
    /// aborts the deactivation with the keys still live, rather than leaving a
    /// deactivated account with working bearer credentials (G-123 posture).
    /// Sessions need no cascade here: refresh already refuses a deactivated
    /// user, so they drain within one token lifetime; an API key never
    /// refreshes, which is why it needs this.
    pub async fn retire_user_api_keys(&mut self, user_id: uuid::Uuid) -> Result<()> {
        let rows: Vec<ApiKey> = ApiKey::filter(ApiKey::fields().user_id().eq(user_id))
            .exec(&mut self.database)
            .await
            .map_err::<anyhow::Error, _>(Into::into)?;
        for row in rows {
            if row.revoked_at.is_some() {
                continue;
            }
            // H-6: loud failure — see `revoke_api_key`.
            let token = crate::crypto::decrypt_secret_strict(&row.token)?;
            crate::utils::revoke_token(self, &token, Some(row.expires_at), "user deactivated")
                .await?;
            toasty::update!(ApiKey::filter(ApiKey::fields().id().eq(row.id)) {
                revoked_at: Some(jiff::Timestamp::now()),
            })
            .exec(&mut self.database)
            .await?;
        }
        Ok(())
    }

    /// The registry row for a `(tenant, label)` handle (D3) — at most one
    /// under the unique index. Tenant-scoped by `tenant_id`, so the shared
    /// table can never reach another tenant's rows. A legacy database
    /// predating the unique index could hold duplicates; newest-first
    /// ordering makes the pick deterministic until the migration converges
    /// them.
    pub async fn api_key_row(&mut self, label: &str) -> Result<Option<ApiKey>> {
        let rows: Vec<ApiKey> = ApiKey::filter(
            ApiKey::fields()
                .tenant_id()
                .eq(self.name.as_str())
                .and(ApiKey::fields().label().eq(label)),
        )
        .order_by(ApiKey::fields().created_at().desc())
        .exec(&mut self.database)
        .await
        .map_err::<anyhow::Error, _>(Into::into)?;
        Ok(rows.into_iter().next())
    }

    /// D3 boot validation for a mail config's `api_key_label`: the label must
    /// name an existing, unrevoked key carrying `required_role`. An EXPIRED
    /// row passes — rotation is lazy, at first send (D3: expiry-only
    /// auto-refresh belongs to the mailer path, not the boot).
    pub async fn validate_labelled_key(
        &mut self,
        label: &str,
        required_role: Option<&str>,
    ) -> std::result::Result<(), String> {
        let row = self
            .api_key_row(label)
            .await
            .map_err(|e| format!("api key lookup failed for label '{label}': {e}"))?
            .ok_or_else(|| {
                format!(
                    "no API key row for label '{label}' — seed it via \
                     [[seed.api_keys]] or mint it before referencing it"
                )
            })?;
        if row.revoked_at.is_some() {
            return Err(format!(
                "API key label '{label}' is REVOKED — a revoked key is never revived \
                 (Q3); re-seed under a new label and update the mail config"
            ));
        }
        if let Some(role) = required_role {
            let roles: Vec<String> = serde_json::from_str(&row.roles).unwrap_or_default();
            if !roles.iter().any(|r| r == role) {
                return Err(format!(
                    "API key label '{label}' lacks the required role '{role}' (has: \
                     {roles:?}) — the backend cannot authorize sends with it"
                ));
            }
        }
        Ok(())
    }

    /// D3 send-time resolver for a mail config's `api_key_label`:
    /// live → the stored token; expired → in-place rotation (re-minted from
    /// the stored token's own claims, UPDATEing the same row); revoked /
    /// missing / owner-gone → loud `Err` (the ceremony fails — a mailer with
    /// a dead credential must not silently degrade).
    ///
    /// Owner-gone needs no special path: user deletion removes the row
    /// (`Missing`) and deactivation retires it (`Revoked`) — both loud here.
    pub async fn resolve_labelled_token(
        &mut self,
        label: &str,
    ) -> std::result::Result<String, String> {
        let row = self
            .api_key_row(label)
            .await
            .map_err(|e| format!("api key lookup failed for label '{label}': {e}"))?
            .ok_or_else(|| {
                format!("no API key row for label '{label}' — seed or mint it before use")
            })?;
        if row.revoked_at.is_some() {
            return Err(format!(
                "API key label '{label}' is REVOKED — revocation is a kill switch; \
                 re-seed under a new label"
            ));
        }
        match self.user_by_id(row.user_id).await {
            Ok(owner) if owner.active => {}
            Ok(_) => {
                return Err(format!(
                    "owner of API key label '{label}' is deactivated — refresh refused"
                ))
            }
            Err(_) => {
                return Err(format!(
                    "owner of API key label '{label}' no longer exists — refresh refused"
                ))
            }
        }
        let now = jiff::Timestamp::now();
        if row.expires_at > now {
            // H-6: the mailer must never receive the ciphertext — a failed
            // decrypt is a loud Err (silent mail degradation was the old
            // `decrypt_secret_or_legacy` behaviour).
            return crate::crypto::decrypt_secret_strict(&row.token).map_err(|e| {
                format!("API key label '{label}': stored token unreadable — {e}")
            });
        }
        // Expired → rotate with parameters recovered from the stored token's
        // own claims (issuer, frozen username/mfa, original lifetime) and the
        // row's canonical roles/domain. `rotate_labelled_row` re-checks state
        // under the rotation lock.
        let stored = crate::crypto::decrypt_secret_strict(&row.token)
            .map_err(|e| format!("API key label '{label}': stored token unreadable — {e}"))?;
        let (issuer, claims, lifetime) = recover_rotation_params(&stored).ok_or_else(|| {
            format!(
                "stored token for label '{label}' is unreadable — cannot rotate; \
                 revoke it and re-seed under a new label"
            )
        })?;
        let roles: HashSet<String> = serde_json::from_str(&row.roles)
            .map_err(|e| format!("label '{label}' has unreadable roles: {e}"))?;
        let identity = JwtData {
            user: row.user_id.to_string(),
            username: claims.username,
            domain: row.domain_id.clone(),
            mfa: claims.mfa,
            roles: roles.clone(),
            typ: None,
        };
        let (token, _secs, _row_id) = self
            .rotate_labelled_row(label, &issuer, &row.domain_id, &identity, Some(lifetime), &roles)
            .await
            .map_err(|e| format!("rotation failed for label '{label}': {e}"))?;
        Ok(token)
    }

    /// D3 in-place rotation: mint a fresh token and UPDATE the labelled row —
    /// never INSERT (one row per (tenant, label) forever). Serialized by the
    /// v1 process mutex; re-checks state under the lock (retry-SELECT) so a
    /// concurrent rotator or revoker wins cleanly. Logs the rotation WITHOUT
    /// the token (D3: a rotation's token is never logged or stdout'd).
    pub async fn rotate_labelled_row(
        &mut self,
        label: &str,
        issuer: &str,
        domain: &str,
        identity: &JwtData,
        lifetime_seconds: Option<i64>,
        roles: &HashSet<String>,
    ) -> Result<(String, i64, uuid::Uuid)> {
        let _guard = LABEL_ROTATE_LOCK.lock().await;
        let row = self
            .api_key_row(label)
            .await?
            .ok_or_else(|| anyhow::anyhow!("labelled API key '{label}' vanished mid-rotation"))?;
        if row.revoked_at.is_some() {
            anyhow::bail!("labelled API key '{label}' is revoked — rotation refused");
        }
        if row.expires_at > jiff::Timestamp::now() {
            anyhow::bail!(
                "labelled API key '{label}' is live again (rotated concurrently) — refused"
            );
        }
        let (token, secs) = self
            .mint_api_key(issuer, domain, identity, lifetime_seconds, roles.clone())
            .await?;
        let encrypted = crate::crypto::encrypt_secret(&token)?;
        let expires_at = expiry_from_secs(secs);
        toasty::update!(ApiKey::filter(ApiKey::fields().id().eq(row.id)) {
            token: encrypted,
            expires_at,
        })
        .exec(&mut self.database)
        .await
        .map_err::<anyhow::Error, _>(Into::into)?;
        tracing::info!(
            target: "auth::apikey",
            label,
            "rotated labelled API key in place"
        );
        Ok((token, secs, row.id))
    }

    /// D3 mint-or-rotate — the single entry point the mint endpoints and the
    /// cold CLI share, enforcing `(label, tenant)` uniqueness:
    ///
    /// - No row → mint fresh, record, hand back the token (shown ONCE).
    /// - Live row (any owner) → `Conflict(Live)`: labels are unique forever.
    /// - Revoked row → `Conflict(Revoked)`: never revived (Q3).
    /// - Expired row owned by SOMEONE ELSE → `Conflict(ExpiredOtherOwner)`.
    /// - Expired row owned by the CALLER → rotate IN PLACE from the stored
    ///   token's own claims (issuer, frozen username/mfa, original lifetime);
    ///   the caller's identity/roles/lifetime arguments are ignored here —
    ///   one row per label keeps its original shape forever.
    #[allow(clippy::too_many_arguments)]
    pub async fn mint_or_rotate_labelled(
        &mut self,
        caller_user_id: uuid::Uuid,
        issuer: &str,
        domain: &str,
        identity: &JwtData,
        lifetime_seconds: Option<i64>,
        roles: &HashSet<String>,
        label: &str,
    ) -> std::result::Result<LabelledMint, MintError> {
        let row = self
            .api_key_row(label)
            .await
            .map_err(MintError::Store)?;
        let Some(row) = row else {
            let (token, secs) = self
                .mint_api_key(issuer, domain, identity, lifetime_seconds, roles.clone())
                .await
                .map_err(MintError::Signing)?;
            let expires_at = expiry_from_secs(secs);
            let key = self
                .record_api_key(caller_user_id, domain, &token, roles, label, expires_at)
                .await
                .map_err(MintError::Store)?;
            return Ok(LabelledMint {
                token,
                secs,
                row_id: key.id,
            });
        };
        if row.revoked_at.is_some() {
            return Err(MintError::Conflict(LabelConflict::Revoked));
        }
        if row.expires_at > jiff::Timestamp::now() {
            return Err(MintError::Conflict(LabelConflict::Live));
        }
        if row.user_id != caller_user_id {
            return Err(MintError::Conflict(LabelConflict::ExpiredOtherOwner));
        }
        // Expired, same owner → rotate in place from the stored token's own
        // claims; the row's canonical roles/domain ride along.
        // H-6: loud failure on an unreadable stored token — rotating from
        // the ciphertext's bytes would mint from garbage claims.
        let stored = crate::crypto::decrypt_secret_strict(&row.token).map_err(|e| {
            MintError::Other(anyhow::anyhow!(
                "stored token for label '{label}' is unreadable — cannot rotate; \
                 revoke it and mint under a new label ({e})"
            ))
        })?;
        let (rot_issuer, claims, lifetime) =
            recover_rotation_params(&stored).ok_or_else(|| {
                MintError::Other(anyhow::anyhow!(
                    "stored token for label '{label}' is unreadable — cannot rotate; \
                     revoke it and mint under a new label"
                ))
            })?;
        let stored_roles: HashSet<String> = serde_json::from_str(&row.roles).map_err(|e| {
            MintError::Other(anyhow::anyhow!(
                "label '{label}' has unreadable roles: {e}"
            ))
        })?;
        let rot_identity = JwtData {
            user: row.user_id.to_string(),
            username: claims.username,
            domain: row.domain_id.clone(),
            mfa: claims.mfa,
            roles: stored_roles.clone(),
            typ: None,
        };
        let (token, secs, row_id) = self
            .rotate_labelled_row(
                label,
                &rot_issuer,
                &row.domain_id,
                &rot_identity,
                Some(lifetime),
                &stored_roles,
            )
            .await
            .map_err(MintError::Other)?;
        Ok(LabelledMint {
            token,
            secs,
            row_id,
        })
    }
}

// ─── D3 label machinery: process mutex, rotation-claim recovery, expiry math ───

/// Serializes in-place rotations of labelled keys within this process. v1 is
/// single-process; the retry-SELECT inside `rotate_labelled_row` keeps a
/// concurrent rotator or revoker from corrupting the row even under
/// contention (a second rotator finds the row live again and bails).
static LABEL_ROTATE_LOCK: LazyLock<tokio::sync::Mutex<()>> =
    LazyLock::new(|| tokio::sync::Mutex::new(()));

/// Claims recovered from a stored (expired) labelled token for in-place
/// rotation: the key keeps the frozen identity (username, mfa) and original
/// lifetime it was born with — rotation refreshes the signature window, not
/// the key's shape.
struct RotationClaims {
    username: String,
    mfa: HashSet<String>,
}

/// Recover (issuer, claims, lifetime) from a stored JWT by base64-decoding
/// its payload segment WITHOUT verifying the signature — the row is our own
/// record, and verification happens at use time. `None` when the token is
/// malformed or lacks any claim rotation needs (the caller fails loudly).
fn recover_rotation_params(token: &str) -> Option<(String, RotationClaims, i64)> {
    let payload = token.split('.').nth(1)?;
    let bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(payload)
        .ok()
        .or_else(|| base64::engine::general_purpose::URL_SAFE.decode(payload).ok())?;
    let json: serde_json::Value = serde_json::from_slice(&bytes).ok()?;
    let issuer = json.get("iss")?.as_str()?.to_string();
    let username = json.get("username")?.as_str()?.to_string();
    let mfa: HashSet<String> = serde_json::from_value(json.get("mfa")?.clone()).ok()?;
    let exp = json.get("exp")?.as_u64()? as i64;
    let iat = json.get("iat")?.as_u64()? as i64;
    Some((issuer, RotationClaims { username, mfa }, exp - iat))
}

/// The stored `expires_at` for a freshly minted key — matches the token's own
/// `exp` (minute-granularity, as `mint_api_key` computes it) so the registry
/// row and the revocation window agree with what actually verifies.
fn expiry_from_secs(secs: i64) -> jiff::Timestamp {
    let now = jiff::Timestamp::now();
    jiff::Timestamp::from_second(now.as_second() + (secs / 60) * 60).unwrap_or(now)
}

/// Why a mint could not claim its label (D3/N2) — the endpoints render a
/// state-specific 409 from this.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LabelConflict {
    /// The label names a LIVE key — labels are unique per tenant forever.
    Live,
    /// The label names a REVOKED key — revocation is permanent (Q3).
    Revoked,
    /// The label names an EXPIRED key owned by a DIFFERENT user — in-place
    /// rotation is only offered to the key's own owner.
    ExpiredOtherOwner,
}

impl std::fmt::Display for LabelConflict {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            LabelConflict::Live => {
                write!(f, "an API key with this label already exists")
            }
            LabelConflict::Revoked => {
                write!(f, "this label was revoked — revocation is permanent")
            }
            LabelConflict::ExpiredOtherOwner => write!(
                f,
                "this label's key has expired and belongs to another user"
            ),
        }
    }
}

/// A successful labelled mint: the fresh token (shown ONCE at mint — never
/// logged, never re-readable), its clamped lifetime, and the registry row it
/// lives in (the `list`/`revoke` handle).
pub struct LabelledMint {
    pub token: String,
    pub secs: i64,
    pub row_id: uuid::Uuid,
}

/// Failure modes of [`Tenant::mint_or_rotate_labelled`].
#[derive(Debug)]
pub enum MintError {
    /// The label is taken — the mint endpoints render a state-specific 409.
    Conflict(LabelConflict),
    /// Signing the fresh token failed.
    Signing(anyhow::Error),
    /// Reading/writing the registry row failed.
    Store(anyhow::Error),
    /// Rotation could not proceed (unreadable stored token/roles, lost row).
    Other(anyhow::Error),
}

impl std::fmt::Display for MintError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            MintError::Conflict(c) => write!(f, "{c}"),
            MintError::Signing(e) => write!(f, "signing failed: {e}"),
            MintError::Store(e) => write!(f, "registry failure: {e}"),
            MintError::Other(e) => write!(f, "{e}"),
        }
    }
}

/// The state-specific 409 detail for a label collision (N2): live, revoked,
/// and expired-other-owner each say what happened and what to do.
pub fn conflict_message(c: LabelConflict) -> String {
    match c {
        LabelConflict::Live => {
            "an API key with this label already exists — labels are unique per tenant".to_string()
        }
        LabelConflict::Revoked => {
            "this label was revoked — revocation is permanent; choose a new label".to_string()
        }
        LabelConflict::ExpiredOtherOwner => {
            "this label's key has expired and belongs to another user — choose a new label"
                .to_string()
        }
    }
}

/// The session owner's `User.id`, or `None` when there is no verified session
/// or the subject is not a user id. The `list`/`revoke` handlers fail closed
/// on `None`.
fn owner_user_id(depot: &Depot) -> Option<uuid::Uuid> {
    let Caller::Jwt(caller) = caller_from_depot(depot)? else {
        return None;
    };
    uuid::Uuid::try_parse(&caller.user).ok()
}

/// Decide which roles an API key carries from a requested subset and the
/// minting session's roles.
///
/// `None` or an empty request copies the full session role set; a non-empty
/// request is accepted only when every entry is held by the session (the key
/// may NARROW, never escalate). A requested role the session does not hold
/// yields `None` — the caller renders a 400 — so privilege escalation is
/// impossible.
pub fn resolve_api_key_roles(
    requested: Option<Vec<String>>,
    session_roles: &HashSet<String>,
) -> Option<HashSet<String>> {
    match requested {
        None => Some(session_roles.clone()),
        Some(r) if r.is_empty() => Some(session_roles.clone()),
        Some(r) => {
            if r.iter().all(|role| session_roles.contains(role)) {
                Some(r.into_iter().collect())
            } else {
                None
            }
        }
    }
}

/// Shared core of the API-key rejection hoops: refuse an API key presented
/// as the session with a surface-specific reason; otherwise proceed. When no
/// session is injected (a first-time login) there is nothing to reject and
/// the request proceeds.
async fn reject_if_apikey_reason(
    req: &mut Request,
    depot: &mut Depot,
    res: &mut Response,
    ctrl: &mut FlowCtrl,
    reason: &str,
) {
    let is_apikey = match depot.get_typed_mut::<JwtVerify>() {
        Ok(v) => v.jwt_data.typ.as_deref() == Some(API_KEY_TYP),
        Err(_) => false,
    };
    if is_apikey {
        res.status_code(StatusCode::FORBIDDEN);
        res.render(Json(ApiProblem::forbidden_reason(reason)));
        return;
    }
    ctrl.call_next(req, depot, res).await;
}

/// Refuse an API key presented as the session. Mounted (after the `session`
/// hoop) on the mint endpoint, so an API key cannot mint another API key: a
/// key that could self-mint before its `exp` would escape its own lifetime
/// bound — an unbounded rotation chain. API keys are otherwise accepted
/// wherever a session is (including credential add/remove); only self-mint is
/// refused.
#[handler]
pub async fn reject_if_apikey(
    req: &mut Request,
    depot: &mut Depot,
    res: &mut Response,
    ctrl: &mut FlowCtrl,
) {
    reject_if_apikey_reason(req, depot, res, ctrl, "API keys cannot mint other API keys").await;
}

/// The same brake on the self-service account surface
/// (`/account/oauth2client/*`): a machine identity must not register or
/// manage OAuth2 clients — self-service registration is the human surface,
/// and clients minted from an API key would be an unattributable delegation
/// chain.
#[handler]
pub async fn reject_if_apikey_clients(
    req: &mut Request,
    depot: &mut Depot,
    res: &mut Response,
    ctrl: &mut FlowCtrl,
) {
    reject_if_apikey_reason(
        req,
        depot,
        res,
        ctrl,
        "API keys cannot manage OAuth2 clients",
    )
    .await;
}

#[endpoint(
    summary = "Mint a long-lived API key for the current session",
    request_body = ApiKeyRequest,
    responses(
        (status_code = 200, description = "API key minted", body = ApiResponse<ApiKeyData>),
        (status_code = 400, description = "Bad request / role escalation / empty label", body = ApiProblem),
        (status_code = 401, description = "No valid session", body = ApiProblem),
        (status_code = 403, description = "API keys cannot mint other API keys", body = ApiProblem),
        (status_code = 409, description = "Label conflict: live / revoked / expired-other-owner", body = ApiProblem),
        (status_code = 500, description = "Signing failure", body = ApiProblem),
    )
)]
pub async fn mint(req: &mut Request, depot: &mut Depot, res: &mut Response) {
    // 1. The minting session, injected by the `session` hoop. Absent → 401.
    //    Snapshot the identity out of the depot borrow before touching state.
    let identity: Option<JwtData> = match depot.get_typed_mut::<JwtVerify>() {
        Ok(v) => Some(JwtData {
            user: v.jwt_data.user.clone(),
            username: v.jwt_data.username.clone(),
            domain: v.jwt_data.domain.clone(),
            mfa: v.jwt_data.mfa.clone(),
            roles: v.jwt_data.roles.clone(),
            typ: None,
        }),
        Err(_) => None,
    };
    let Some(identity) = identity else {
        res.status_code(StatusCode::UNAUTHORIZED);
        res.render(Json(ApiProblem::unauthorized()));
        return;
    };

    // 2. Request body.
    let body = match extract::<ApiKeyRequest>(req, None).await {
        Some(b) => b,
        None => {
            res.status_code(StatusCode::BAD_REQUEST);
            res.render(Json(ApiProblem::bad_request("invalid request body")));
            return;
        }
    };

    // 3. Role subset — no privilege escalation.
    let roles = match resolve_api_key_roles(body.roles, &identity.roles) {
        Some(roles) => roles,
        None => {
            res.status_code(StatusCode::BAD_REQUEST);
            res.render(Json(ApiProblem::bad_request(
                "requested roles must be a subset of the session's roles",
            )));
            return;
        }
    };

    // 4. Domain / issuer / tenant (mirrors the session-gated handlers).
    let state = match depot.get_typed::<ServerState>() {
        Ok(s) => s,
        Err(_) => return,
    };
    let domain = match get_domain(req, state) {
        Some(d) => d.to_string(),
        None => return,
    };
    let issuer = match get_issuer(req, state) {
        Some(i) => i,
        None => return,
    };
    let mut tenant = match state.storage.tenant_by_domain(domain.as_str()) {
        Some(t) => t,
        None => {
            res.status_code(StatusCode::INTERNAL_SERVER_ERROR);
            res.render(Json(ApiProblem::server_error("no tenant for domain")));
            return;
        }
    };

    // 5. Label (D3): REQUIRED, trimmed — the key's handle within the tenant,
    //    unique per (label, tenant) forever.
    let label = body.label.trim();
    if label.is_empty() {
        res.status_code(StatusCode::BAD_REQUEST);
        res.render(Json(ApiProblem::bad_request(
            "label is required and must not be empty",
        )));
        return;
    }
    // 6. Mint-or-rotate (D3/N2): one row per (label, tenant) forever — a
    //    fresh label mints, an expired label owned by this session's user
    //    rotates IN PLACE, and every other state collides into a
    //    state-specific 409. A registry failure fails the mint: handing back
    //    a token with no durable handle would reopen exactly the gap this
    //    registry closes (the token is shown once, so it could never be
    //    retired).
    let user_id = match uuid::Uuid::try_parse(&identity.user) {
        Ok(id) => id,
        Err(_) => {
            res.status_code(StatusCode::INTERNAL_SERVER_ERROR);
            res.render(Json(ApiProblem::server_error(
                "session subject is not a user id",
            )));
            return;
        }
    };
    let minted = match tenant
        .mint_or_rotate_labelled(
            user_id,
            &issuer,
            &domain,
            &identity,
            body.lifetime_seconds,
            &roles,
            label,
        )
        .await
    {
        Ok(m) => m,
        Err(MintError::Conflict(c)) => {
            res.status_code(StatusCode::CONFLICT);
            res.render(Json(ApiProblem::conflict(&conflict_message(c))));
            return;
        }
        Err(e) => {
            tracing::warn!(
                target: "auth::apikey",
                error = %e,
                "failed to mint or rotate API key"
            );
            res.status_code(StatusCode::INTERNAL_SERVER_ERROR);
            res.render(Json(ApiProblem::server_error("failed to mint API key")));
            return;
        }
    };
    res.status_code(StatusCode::OK);
    res.render(Json(ApiResponse::ok(ApiKeyData {
        id: minted.row_id.to_string(),
        access_token: minted.token,
        token_type: "Bearer".to_string(),
        expires_in: minted.secs,
        typ: API_KEY_TYP.to_string(),
    })));
}

#[derive(Deserialize, Debug, ToSchema)]
pub struct RevokeApiKeyRequest {
    /// The registry id returned by `list`/`mint` (a UUID string) — the token
    /// itself is never the handle, since it is shown only once.
    pub id: String,
}

/// Resolve the session owner's `User.id`, rendering a 401 into `res` and
/// returning `None` when there is no verified session / the subject is not a
/// user id; `Some(id)` to proceed.
fn require_owner(depot: &Depot, res: &mut Response) -> Option<uuid::Uuid> {
    match owner_user_id(depot) {
        Some(id) => Some(id),
        None => {
            res.status_code(StatusCode::UNAUTHORIZED);
            res.render(Json(ApiProblem::unauthorized()));
            None
        }
    }
}

#[endpoint(
    summary = "List the current session's API keys",
    parameters(
        ("limit" = Option<usize>, Query, description = "Max items per page (server-enforced default and cap)"),
        ("offset" = Option<usize>, Query, description = "Number of items to skip"),
    ),
    responses(
        (status_code = 200, description = "The session owner's API keys", body = ApiResponse<Page<ApiKeyEntry>>),
        (status_code = 401, description = "No valid session", body = ApiProblem),
        (status_code = 500, description = "Lookup failure", body = ApiProblem),
    )
)]
pub async fn list(req: &mut Request, depot: &mut Depot, res: &mut Response) {
    let Some(user_id) = require_owner(depot, res) else {
        return;
    };
    let state = match depot.get_typed::<ServerState>() {
        Ok(s) => s,
        Err(_) => return,
    };
    let domain = match get_domain(req, state) {
        Some(d) => d.to_string(),
        None => return,
    };
    let (limit, offset) = page_params(req);
    let mut tenant = match state.storage.tenant_by_domain(domain.as_str()) {
        Some(t) => t,
        None => {
            res.status_code(StatusCode::INTERNAL_SERVER_ERROR);
            res.render(Json(ApiProblem::server_error("no tenant for domain")));
            return;
        }
    };
    match tenant.api_keys_page(user_id, &domain, limit, offset).await {
        Ok(page) => {
            res.status_code(StatusCode::OK);
            res.render(Json(ApiResponse::ok(page.map(ApiKeyEntry::from_row))));
        }
        Err(e) => {
            tracing::warn!(
                target: "auth::apikey",
                error = %e,
                "failed to list API keys"
            );
            res.status_code(StatusCode::INTERNAL_SERVER_ERROR);
            res.render(Json(ApiProblem::server_error("failed to list API keys")));
        }
    }
}

#[endpoint(
    summary = "Revoke one of the current session's API keys",
    request_body = RevokeApiKeyRequest,
    responses(
        (status_code = 200, description = "API key revoked", body = ApiResponse<()>),
        (status_code = 400, description = "Invalid request body", body = ApiProblem),
        (status_code = 401, description = "No valid session", body = ApiProblem),
        (status_code = 403, description = "API keys cannot revoke", body = ApiProblem),
        (status_code = 404, description = "Unknown API key", body = ApiProblem),
        (status_code = 500, description = "Revocation failure", body = ApiProblem),
    )
)]
pub async fn revoke(req: &mut Request, depot: &mut Depot, res: &mut Response) {
    let Some(user_id) = require_owner(depot, res) else {
        return;
    };
    let body = match extract::<RevokeApiKeyRequest>(req, None).await {
        Some(b) => b,
        None => {
            res.status_code(StatusCode::BAD_REQUEST);
            res.render(Json(ApiProblem::bad_request("invalid request body")));
            return;
        }
    };
    let key_id = match uuid::Uuid::try_parse(&body.id) {
        Ok(id) => id,
        Err(_) => {
            res.status_code(StatusCode::NOT_FOUND);
            res.render(Json(ApiProblem::not_found("unknown API key")));
            return;
        }
    };
    let state = match depot.get_typed::<ServerState>() {
        Ok(s) => s,
        Err(_) => return,
    };
    let domain = match get_domain(req, state) {
        Some(d) => d.to_string(),
        None => return,
    };
    // Record which key was retired in the audit trail (the `audit` hoop on the
    // parent router captures the route; this names the target).
    crate::audit::record_target_detail(res, "credential", &format!("api-key:{}", key_id), "revoke");
    let mut tenant = match state.storage.tenant_by_domain(domain.as_str()) {
        Some(t) => t,
        None => {
            res.status_code(StatusCode::INTERNAL_SERVER_ERROR);
            res.render(Json(ApiProblem::server_error("no tenant for domain")));
            return;
        }
    };
    match tenant.revoke_api_key(user_id, key_id).await {
        Ok(true) => {
            res.status_code(StatusCode::OK);
            res.render(Json(ApiResponse::ok(())));
        }
        Ok(false) => {
            // Not found or not this caller's: a 404 that leaks nothing about
            // other owners' keys.
            res.status_code(StatusCode::NOT_FOUND);
            res.render(Json(ApiProblem::not_found("unknown API key")));
        }
        Err(e) => {
            tracing::warn!(
                target: "auth::apikey",
                error = %e,
                "failed to revoke API key"
            );
            res.status_code(StatusCode::INTERNAL_SERVER_ERROR);
            res.render(Json(ApiProblem::server_error("failed to revoke API key")));
        }
    }
}

// ─── Admin per-user API-key management ───────────────────────────────────────
//
// The self-service `list`/`mint`/`revoke` above are session-scoped: a caller
// reaches only its own keys. These admin routes let an `admin`-role caller act
// on a *named* target user, mirroring the `email/list`/`totp/list` precedent —
// each is `protect_admin`-gated on the route, re-checks the target through
// [`gate_target_user`]'s operation-shaped gate (reads: `require_self_or_admin`;
// mutations — mint/revoke: `require_above_user`, H-5), and rides the
// `require_fresh_auth` step-up hoop (M-13: minting or retiring a long-lived
// bearer credential needs a freshly authenticated session — a stale or stolen
// one gets 403 + `X-Reauth-Required`).
// `reject_if_apikey` rides the subtree so a leaked key can never drive this
// surface (a key could not otherwise mint or retire a sibling).
//
// `name` omitted → the caller's own user, so an admin's own keys stay reachable
// the same way. The minted key carries a role subset of the *target* user's
// roles (never the caller's), so it acts no wider than the target itself.

/// Which level gate applies to a resolved target (H-5) — the operation's
/// symmetry with the credential surfaces.
#[derive(Debug, Clone, Copy)]
enum TargetGate {
    /// Read-only enumeration (`admin_list`): self at any level, or ANY
    /// target at admin tier — [`require_self_or_admin`](crate::role::Tenant::require_self_or_admin).
    List,
    /// Credential mutation (`admin_mint`, `admin_revoke`): self at any
    /// level (identity IS the authorization), otherwise strictly outrank
    /// the target — [`require_above_user`](crate::role::Tenant::require_above_user),
    /// mirroring passkey removal and user deletion. An admin can neither
    /// mint NOR retire a key FOR a root account, exactly as it cannot strip
    /// a root account's factors.
    Mutate,
}

/// Resolve and gate the target user for an admin API-key operation.
///
/// `body_identifier` omitted → the caller's own user (the self-scoped default, like
/// `list_emails`); a present name names the target. Renders the failure and
/// returns `None` on a missing session (401), an unresolvable name (404), or a
/// gate refusal (403 — via the operation's [`TargetGate`]); `Some(user)` to
/// proceed.
async fn gate_target_user(
    tenant: &mut Tenant,
    depot: &Depot,
    res: &mut Response,
    body_identifier: Option<String>,
    gate: TargetGate,
) -> Option<crate::user::User> {
    let caller = match caller_from_depot(depot) {
        Some(c) => c,
        None => {
            res.status_code(StatusCode::UNAUTHORIZED);
            res.render(Json(ApiProblem::unauthorized()));
            return None;
        }
    };
    // A named target must be non-blank; absent that, fall back to the
    // caller's OWN user — resolved BY ID (credential-first; the session's
    // UUID IS the identity). `Bootstrap` (the seed path, never an HTTP
    // caller) has no self, so it requires an explicit target.
    // Credential-first: a named target is an IDENTIFIER (UUID, email,
    // mobile, or external id — `resolve_admin`).
    let target = match (&caller, &body_identifier) {
        (_, Some(n)) if !n.trim().is_empty() => tenant.resolve_admin(n.trim()).await.ok(),
        (Caller::Jwt(d), _) => match uuid::Uuid::parse_str(&d.user) {
            Ok(id) => tenant.user_by_id(id).await.ok(),
            Err(_) => None,
        },
        _ => None,
    };
    let Some(target) = target else {
        res.status_code(StatusCode::NOT_FOUND);
        res.render(Json(ApiProblem::not_found("unknown user")));
        return None;
    };
    // C-1: ownership — an admin key operation must never reach across
    // tenants. The resolver is tenant-scoped, so this is defense in depth;
    // a foreign target is indistinguishable from an unknown user (404).
    if target.tenant_id != tenant.name {
        res.status_code(StatusCode::NOT_FOUND);
        res.render(Json(ApiProblem::not_found("unknown user")));
        return None;
    }
    // H-5: the gate is operation-shaped. Self-targeting is identity-checked
    // (the session's own UUID IS the authorization — a level gate would
    // always refuse the self-comparison); a NAMED target is gated by the
    // operation: reads at admin tier, mutations by strict level.
    let is_self = matches!(
        &caller,
        crate::role::Caller::Jwt(d) if d.user == target.id.to_string()
    );
    let outcome = if is_self {
        Ok(())
    } else {
        match gate {
            TargetGate::List => tenant.require_self_or_admin(&caller, &target).await,
            TargetGate::Mutate => tenant.require_above_user(&caller, target.id).await,
        }
    };
    if let Err(e) = outcome {
        crate::utils::render_admin_error(res, e);
        return None;
    }
    Some(target)
}

#[derive(Deserialize, Debug, ToSchema)]
pub struct AdminApiKeyListRequest {
    /// The target user's identifier (UUID, email, mobile, or external
    /// id). Omitted → the caller's own user.
    #[serde(default)]
    pub identifier: Option<String>,
}

#[endpoint(
    summary = "List a target user's API keys (self for any session, any user for admin)",
    request_body = AdminApiKeyListRequest,
    parameters(
        ("limit" = Option<usize>, Query, description = "Max items per page (server-enforced default and cap)"),
        ("offset" = Option<usize>, Query, description = "Number of items to skip"),
    ),
    responses(
        (status_code = 200, description = "The target user's API keys", body = ApiResponse<Page<ApiKeyEntry>>),
        (status_code = 400, description = "No target named", body = ApiProblem),
        (status_code = 401, description = "No valid session", body = ApiProblem),
        (status_code = 403, description = "Caller may not manage this user's keys", body = ApiProblem),
        (status_code = 404, description = "Unknown user", body = ApiProblem),
        (status_code = 500, description = "Lookup failure", body = ApiProblem),
    )
)]
pub async fn admin_list(req: &mut Request, depot: &mut Depot, res: &mut Response) {
    let state = match depot.get_typed::<ServerState>() {
        Ok(s) => s,
        Err(_) => return,
    };
    let domain = match get_domain(req, state) {
        Some(d) => d.to_string(),
        None => return,
    };
    let (limit, offset) = page_params(req);
    let mut tenant = match state.storage.tenant_by_domain(domain.as_str()) {
        Some(t) => t,
        None => {
            res.status_code(StatusCode::INTERNAL_SERVER_ERROR);
            res.render(Json(ApiProblem::server_error("no tenant for domain")));
            return;
        }
    };
    let body = match extract::<AdminApiKeyListRequest>(req, None).await {
        Some(b) => b,
        None => {
            res.status_code(StatusCode::BAD_REQUEST);
            res.render(Json(ApiProblem::bad_request("invalid request body")));
            return;
        }
    };
    let target = match gate_target_user(
        &mut tenant,
        depot,
        res,
        body.identifier,
        TargetGate::List,
    )
    .await
    {
        Some(t) => t,
        None => return,
    };
    // D2/D11: the audit label is DERIVED (email → mobile → UUID).
    let label = tenant.get_username(&target).await;
    crate::audit::record_target_detail(res, "credential", "list", &format!("user={label}"));
    match tenant
        .api_keys_page(target.id, &domain, limit, offset)
        .await
    {
        Ok(page) => {
            res.status_code(StatusCode::OK);
            res.render(Json(ApiResponse::ok(page.map(ApiKeyEntry::from_row))));
        }
        Err(e) => {
            tracing::warn!(
                target: "auth::apikey",
                error = %e,
                "failed to list target API keys"
            );
            res.status_code(StatusCode::INTERNAL_SERVER_ERROR);
            res.render(Json(ApiProblem::server_error("failed to list API keys")));
        }
    }
}

#[derive(Deserialize, Debug, ToSchema)]
pub struct AdminApiKeyMintRequest {
    /// The target user's identifier (UUID, email, mobile, or external
    /// id). Omitted → the caller's own user.
    #[serde(default)]
    pub identifier: Option<String>,
    /// Requested lifetime in seconds; clamped like the self mint. Omitted →
    /// the minimum.
    #[serde(default)]
    pub lifetime_seconds: Option<i64>,
    /// Roles the key should carry. Omitted / empty → the target's full role
    /// set; non-empty → must be a subset of the target's roles (no escalation).
    #[serde(default)]
    pub roles: Option<Vec<String>>,
    /// The human-readable label, as the self mint — REQUIRED (D3).
    pub label: String,
}

#[endpoint(
    summary = "Mint a long-lived API key for a target user (admin; self by default)",
    request_body = AdminApiKeyMintRequest,
    responses(
        (status_code = 200, description = "API key minted", body = ApiResponse<ApiKeyData>),
        (status_code = 400, description = "Bad request / role escalation / empty label", body = ApiProblem),
        (status_code = 401, description = "No valid session", body = ApiProblem),
        (status_code = 403, description = "Caller may not mint for this user", body = ApiProblem),
        (status_code = 404, description = "Unknown user", body = ApiProblem),
        (status_code = 409, description = "Label conflict: live / revoked / expired-other-owner", body = ApiProblem),
        (status_code = 500, description = "Signing failure", body = ApiProblem),
    )
)]
pub async fn admin_mint(req: &mut Request, depot: &mut Depot, res: &mut Response) {
    let state = match depot.get_typed::<ServerState>() {
        Ok(s) => s,
        Err(_) => return,
    };
    let domain = match get_domain(req, state) {
        Some(d) => d.to_string(),
        None => return,
    };
    let issuer = match get_issuer(req, state) {
        Some(i) => i,
        None => return,
    };
    let mut tenant = match state.storage.tenant_by_domain(domain.as_str()) {
        Some(t) => t,
        None => {
            res.status_code(StatusCode::INTERNAL_SERVER_ERROR);
            res.render(Json(ApiProblem::server_error("no tenant for domain")));
            return;
        }
    };
    let body = match extract::<AdminApiKeyMintRequest>(req, None).await {
        Some(b) => b,
        None => {
            res.status_code(StatusCode::BAD_REQUEST);
            res.render(Json(ApiProblem::bad_request("invalid request body")));
            return;
        }
    };
    let target = match gate_target_user(
        &mut tenant,
        depot,
        res,
        body.identifier.clone(),
        TargetGate::Mutate,
    )
    .await
    {
        Some(t) => t,
        None => return,
    };
    // The key acts AS the target user, so it may carry only a subset of the
    // TARGET's roles — never the caller's. This is what keeps an admin from
    // widening a lower user's privilege through a minted key.
    // H-5 note: the `TargetGate::Mutate` level gate above (caller must
    // strictly outrank the target) SUBSUMES the "intersect minted roles with
    // the caller's levels" hardening — every role here has level ≤ the
    // target's, which is < the caller's, so a minted key can never carry a
    // role at or above the minter's.
    let target_roles = match tenant.user_roles(target.id).await {
        Ok(rows) => rows.into_iter().map(|r| r.id).collect(),
        Err(e) => {
            tracing::warn!(
                target: "auth::apikey",
                error = %e,
                "failed to load target user roles"
            );
            res.status_code(StatusCode::INTERNAL_SERVER_ERROR);
            res.render(Json(ApiProblem::server_error("failed to load user roles")));
            return;
        }
    };
    let roles = match resolve_api_key_roles(body.roles, &target_roles) {
        Some(r) => r,
        None => {
            res.status_code(StatusCode::BAD_REQUEST);
            res.render(Json(ApiProblem::bad_request(
                "requested roles must be a subset of the target user's roles",
            )));
            return;
        }
    };
    // D2: the `username` claim is the DERIVED label (email → mobile →
    // UUID), minted from the credential chain — never a stored name.
    let label = tenant.get_username(&target).await;
    let identity = JwtData {
        user: target.id.to_string(),
        username: label.clone(),
        domain: domain.clone(),
        mfa: HashSet::new(),
        roles: roles.clone(),
        typ: None,
    };
    crate::audit::record_target_detail(res, "credential", "mint", &format!("user={label}"));
    // 5. Label (D3): REQUIRED, trimmed — as the self mint.
    let registry_label = body.label.trim();
    if registry_label.is_empty() {
        res.status_code(StatusCode::BAD_REQUEST);
        res.render(Json(ApiProblem::bad_request(
            "label is required and must not be empty",
        )));
        return;
    }
    // 6. Mint-or-rotate (D3/N2), owned by the TARGET: an expired target row
    //    rotates in place only when this mint is for the same user; every
    //    other state collides into a state-specific 409. A registry failure
    //    fails the mint, since a token with no durable handle could never be
    //    retired and the key is shown only once.
    let minted = match tenant
        .mint_or_rotate_labelled(
            target.id,
            &issuer,
            &domain,
            &identity,
            body.lifetime_seconds,
            &roles,
            registry_label,
        )
        .await
    {
        Ok(m) => m,
        Err(MintError::Conflict(c)) => {
            res.status_code(StatusCode::CONFLICT);
            res.render(Json(ApiProblem::conflict(&conflict_message(c))));
            return;
        }
        Err(e) => {
            tracing::warn!(
                target: "auth::apikey",
                error = %e,
                "failed to mint or rotate API key"
            );
            res.status_code(StatusCode::INTERNAL_SERVER_ERROR);
            res.render(Json(ApiProblem::server_error("failed to mint API key")));
            return;
        }
    };
    res.status_code(StatusCode::OK);
    res.render(Json(ApiResponse::ok(ApiKeyData {
        id: minted.row_id.to_string(),
        access_token: minted.token,
        token_type: "Bearer".to_string(),
        expires_in: minted.secs,
        typ: API_KEY_TYP.to_string(),
    })));
}

#[derive(Deserialize, Debug, ToSchema)]
pub struct AdminApiKeyRevokeRequest {
    /// The target user's identifier (UUID, email, mobile, or external
    /// id). Omitted → the caller's own user.
    #[serde(default)]
    pub identifier: Option<String>,
    /// The registry id returned by `list`/`mint` — the token is never the
    /// handle, since it is shown only once.
    pub id: String,
}

#[endpoint(
    summary = "Revoke one of a target user's API keys (admin; self by default)",
    request_body = AdminApiKeyRevokeRequest,
    responses(
        (status_code = 200, description = "API key revoked", body = ApiResponse<()>),
        (status_code = 400, description = "Invalid request body", body = ApiProblem),
        (status_code = 401, description = "No valid session", body = ApiProblem),
        (status_code = 403, description = "Caller may not manage this user's keys", body = ApiProblem),
        (status_code = 404, description = "Unknown API key", body = ApiProblem),
        (status_code = 500, description = "Revocation failure", body = ApiProblem),
    )
)]
pub async fn admin_revoke(req: &mut Request, depot: &mut Depot, res: &mut Response) {
    let state = match depot.get_typed::<ServerState>() {
        Ok(s) => s,
        Err(_) => return,
    };
    let domain = match get_domain(req, state) {
        Some(d) => d.to_string(),
        None => return,
    };
    let mut tenant = match state.storage.tenant_by_domain(domain.as_str()) {
        Some(t) => t,
        None => {
            res.status_code(StatusCode::INTERNAL_SERVER_ERROR);
            res.render(Json(ApiProblem::server_error("no tenant for domain")));
            return;
        }
    };
    let body = match extract::<AdminApiKeyRevokeRequest>(req, None).await {
        Some(b) => b,
        None => {
            res.status_code(StatusCode::BAD_REQUEST);
            res.render(Json(ApiProblem::bad_request("invalid request body")));
            return;
        }
    };
    let key_id = match uuid::Uuid::try_parse(&body.id) {
        Ok(id) => id,
        Err(_) => {
            res.status_code(StatusCode::NOT_FOUND);
            res.render(Json(ApiProblem::not_found("unknown API key")));
            return;
        }
    };
    let target = match gate_target_user(
        &mut tenant,
        depot,
        res,
        body.identifier,
        TargetGate::Mutate,
    )
    .await
    {
        Some(t) => t,
        None => return,
    };
    // Record which key was retired in the audit trail (the `audit` hoop on the
    // parent router captures the route; this names the target).
    crate::audit::record_target_detail(res, "credential", &format!("api-key:{}", key_id), "revoke");
    match tenant.revoke_api_key(target.id, key_id).await {
        Ok(true) => {
            res.status_code(StatusCode::OK);
            res.render(Json(ApiResponse::ok(())));
        }
        Ok(false) => {
            // Not found or not this target's: a 404 that leaks nothing about
            // other owners' keys.
            res.status_code(StatusCode::NOT_FOUND);
            res.render(Json(ApiProblem::not_found("unknown API key")));
        }
        Err(e) => {
            tracing::warn!(
                target: "auth::apikey",
                error = %e,
                "failed to revoke API key"
            );
            res.status_code(StatusCode::INTERNAL_SERVER_ERROR);
            res.render(Json(ApiProblem::server_error("failed to revoke API key")));
        }
    }
}

// ─── Cold CLI mint (`janux mint`) ────────────────────────────────────────────

/// Result of a successful `janux mint` run — everything the operator (or a
/// wrapping script) needs besides the token itself.
#[derive(Debug, Clone)]
pub struct CliMintReport {
    /// The minted API-key JWT — the bearer credential. The CLI prints it as
    /// the ONLY line on stdout.
    pub token: String,
    /// Registry id of the recorded key (the `list`/`revoke` handle).
    pub id: String,
    /// The canonicalized issuer URL stamped into the token.
    pub issuer: String,
    /// Effective lifetime in seconds, after clamping.
    pub expires_in: i64,
    pub username: String,
    pub domain: String,
    pub tenant: String,
    /// The registry label (required, tenant-unique — D3).
    pub label: String,
}

/// `janux mint <domain> <username> [roles...]`: sign a long-lived API key for
/// an existing user, record the registry row, and hand the token back for the
/// CLI to print.
///
/// A COLD operation — like `rekey`/`dump`, the server must be stopped (the
/// database file is locked while janux runs). This is the out-of-band bootstrap
/// path for the session-gated mint endpoint: there is no session to stamp, so
/// the CLI synthesizes the key's identity from the user row — `mfa` stays
/// EMPTY (no factor ceremony happened; the operator's shell IS the proof, the
/// same trust model as `rekey`).
///
/// Requested roles must be a subset of the user's current roles (no escalation
/// — the same rule as the endpoint); omitted, the key carries all of them.
/// `issuer` is canonicalized via [`crate::utils::canonical_issuer_url`]:
/// verification compares `iss` byte-for-byte against the request-derived
/// issuer, so a declared issuer that is not the URL clients actually reach
/// janux at yields a key that never verifies — canonicalization catches the
/// typos (default ports, trailing slashes, non-origin shapes) at mint time.
#[allow(clippy::too_many_arguments)] // one knob per CLI flag; a request struct would just move the same fields
pub async fn cli_mint(
    database_url: &str,
    domain: &str,
    username: &str,
    requested_roles: &[String],
    lifetime_seconds: Option<i64>,
    label: &str,
    issuer: &str,
) -> Result<CliMintReport> {
    let issuer = crate::utils::canonical_issuer_url(issuer).ok_or_else(|| {
        anyhow::anyhow!(
            "issuer '{issuer}' is not a canonical origin — expected \
             <http|https>://<host>[:<port>] with no path, query, or userinfo"
        )
    })?;
    let storage = crate::db::Storage::init_with_database(database_url).await?;
    let mut tenant = storage
        .tenant_by_domain(domain)
        .ok_or_else(|| anyhow::anyhow!("domain '{domain}' does not resolve to a tenant"))?;
    // Credential-first: `username` is an IDENTIFIER (UUID, email, mobile,
    // or external id — `resolve_admin`).
    let user = tenant
        .resolve_admin(username)
        .await
        .map_err(|_| anyhow::anyhow!("no user '{username}' in the tenant owning '{domain}'"))?;
    if !user.active {
        anyhow::bail!("user '{username}' is deactivated — reactivate before minting a key");
    }
    let held: HashSet<String> = tenant
        .user_roles(user.id)
        .await?
        .into_iter()
        .map(|r| r.id)
        .collect();
    let roles = resolve_api_key_roles(
        if requested_roles.is_empty() {
            None
        } else {
            Some(requested_roles.to_vec())
        },
        &held,
    )
    .ok_or_else(|| {
        anyhow::anyhow!(
            "requested roles must be a subset of the user's roles (held: {:?})",
            held
        )
    })?;

    // Synthesize the mint identity: the user row IS the subject. `mfa` is
    // empty (no ceremony); `mint_api_key` stamps the `typ` marker itself.
    // D2: the reported `username` is the DERIVED label.
    let cli_label = tenant.get_username(&user).await;
    let identity = JwtData {
        user: user.id.to_string(),
        username: cli_label.clone(),
        domain: domain.to_string(),
        mfa: HashSet::new(),
        roles: roles.clone(),
        typ: None,
    };
    // D3: the same mint-or-rotate machinery as the endpoints — a fresh label
    // mints, an expired own-label rotates in place, anything else fails
    // loudly (the CLI has no 409, just a nonzero exit).
    let minted = tenant
        .mint_or_rotate_labelled(
            user.id,
            &issuer,
            domain,
            &identity,
            lifetime_seconds,
            &roles,
            label,
        )
        .await
        .map_err(|e| match e {
            MintError::Conflict(c) => {
                anyhow::anyhow!("label '{label}' unavailable: {c}")
            }
            other => anyhow::anyhow!(
                "failed to mint or rotate for domain '{domain}' \
                 (does it have an active signing key?): {other}"
            ),
        })?;
    Ok(CliMintReport {
        id: minted.row_id.to_string(),
        token: minted.token,
        issuer,
        expires_in: minted.secs,
        username: cli_label.clone(),
        domain: domain.to_string(),
        tenant: tenant.name.clone(),
        label: label.to_string(),
    })
}

#[cfg(all(test, janux_internal_tests))]
mod tests {
    use super::*;

    fn roles(name: &str, more: &[&str]) -> HashSet<String> {
        let mut set = HashSet::new();
        set.insert(name.to_string());
        for m in more {
            set.insert((*m).to_string());
        }
        set
    }

    #[test]
    fn omitted_roles_copy_the_full_session_set() {
        let session = roles("user", &["admin"]);
        assert_eq!(resolve_api_key_roles(None, &session), Some(session.clone()));
        assert_eq!(
            resolve_api_key_roles(Some(vec![]), &session),
            Some(session.clone()),
            "an empty request is the same as omitting it"
        );
    }

    #[test]
    fn legal_subset_is_kept() {
        let session = roles("user", &["admin", "scim"]);
        assert_eq!(
            resolve_api_key_roles(Some(vec!["user".into()]), &session),
            Some(roles("user", &[]))
        );
    }

    #[test]
    fn escalation_is_refused() {
        let session = roles("user", &[]);
        // A role the session does not hold must never appear on the key.
        assert_eq!(
            resolve_api_key_roles(Some(vec!["admin".into()]), &session),
            None,
            "a requested role absent from the session is rejected"
        );
        // A mix of held + unheld roles fails closed (the whole request, not a
        // partial grant).
        assert_eq!(
            resolve_api_key_roles(Some(vec!["user".into(), "admin".into()]), &session),
            None,
            "a partial escalation fails the entire request"
        );
    }

    // ── CLI mint (`janux mint`) + the user-delete cascade ────────────────────
    //
    // Revocation-store harness, mirroring the other modules: the toasty store
    // binds its connection task to a dedicated outliving multi-thread runtime
    // (a per-test `#[tokio::test]` runtime would die and panic the shared
    // store — G-127), while each test's data dir is a throwaway tempdir.

    use std::sync::LazyLock;

    static CLI_STORE_DIR: LazyLock<tempfile::TempDir> =
        LazyLock::new(|| tempfile::tempdir().expect("tempdir"));
    static CLI_STORE_RT: LazyLock<tokio::runtime::Runtime> = LazyLock::new(|| {
        tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .expect("store runtime")
    });
    static CLI_STORE_INIT: tokio::sync::OnceCell<()> = tokio::sync::OnceCell::const_new();

    async fn init_revocation_store() {
        CLI_STORE_RT
            .spawn(CLI_STORE_INIT.get_or_init(|| async {
                crate::jwt::InvalidJwt::init_global(CLI_STORE_DIR.path())
                    .await
                    .expect("init revocation store");
            }))
            .await
            .expect("store init task");
    }

    /// Provision a data dir with one tenant/domain/signing key/role/user
    /// through the library, then DROP the storage handle so the cold CLI can
    /// open the same file exclusively (turso file lock).
    async fn provision_data_dir() -> tempfile::TempDir {
        init_revocation_store().await;
        // Signing keys and registry tokens are encrypted at rest; the
        // process-wide key is first-call-wins across test envs.
        let _ = crate::crypto::setup_encryption_key(&"0".repeat(64));
        let tmp = tempfile::tempdir().expect("tempdir");
        let storage = crate::db::Storage::init(tmp.path())
            .await
            .expect("storage init");
        storage.new_tenant("cli-tenant").await.expect("tenant");
        storage
            .add_domain("localhost", "cli-tenant")
            .await
            .expect("domain");
        {
            let mut tenant = storage.tenant_by_id("cli-tenant").expect("tenant");
            tenant
                .key_create("localhost", "key1")
                .await
                .expect("signing key");
            tenant
                .role_create(&crate::role::Caller::Bootstrap, "user", 0)
                .await
                .expect("role");
            tenant.user_create("alice").await.expect("user");
            tenant
                .user_add_role(&crate::role::Caller::Bootstrap, "alice", "user")
                .await
                .expect("role grant");
        }
        tmp
    }

    #[tokio::test]
    async fn cli_mint_signs_a_verifying_key_and_records_the_registry_row() {
        let tmp = provision_data_dir().await;
        let report = cli_mint(
            &crate::db::local_database_url(tmp.path()),
            "localhost",
            "alice",
            &[],
            None,
            "ci-bootstrap",
            // Deliberately non-canonical: default port + trailing slash.
            "http://localhost:80/",
        )
        .await
        .expect("mint");
        assert_eq!(report.issuer, "http://localhost");
        assert_eq!(
            report.expires_in,
            crate::utils::API_KEY_MIN_LIFETIME_SECS,
            "an omitted lifetime takes the 1-hour minimum"
        );
        assert_eq!(report.label, "ci-bootstrap");
        // D2: the report's `username` is the DERIVED label — alice holds
        // no credential in this fixture, so the label IS her UUID.
        assert!(
            uuid::Uuid::parse_str(&report.username).is_ok(),
            "credential-less account: the derived label is the UUID, got {:?}",
            report.username
        );
        assert_eq!(report.tenant, "cli-tenant");

        // The token verifies like a session at its declared issuer and
        // carries the marker + the user's full role set.
        let storage = crate::db::Storage::init_with_database(&crate::db::local_database_url(
            tmp.path(),
        ))
            .await
            .expect("reopen");
        let mut tenant = storage.tenant_by_domain("localhost").expect("tenant");
        let decision = crate::utils::validate_token::<JwtData>(
            &mut tenant,
            "http://localhost",
            "localhost",
            &report.token,
            crate::utils::ValidateOpts::default(),
        )
        .await
        .expect("a CLI-minted key verifies at its declared issuer");
        assert_eq!(decision.claims.data.typ.as_deref(), Some(API_KEY_TYP));
        assert_eq!(decision.claims.data.roles, roles("user", &[]));
        // The claim carries the derived label too — for a credential-less
        // account that is the `sub` UUID itself.
        assert_eq!(decision.claims.data.username, decision.claims.data.user);
        assert!(
            decision.claims.data.mfa.is_empty(),
            "a CLI-minted key proves no factor ceremony"
        );

        // A different origin never matches — `iss` is compared byte-for-byte.
        assert!(matches!(
            crate::utils::validate_token::<JwtData>(
                &mut tenant,
                "https://auth.example.com",
                "localhost",
                &report.token,
                crate::utils::ValidateOpts::default(),
            )
            .await,
            Err(crate::utils::TokenReject::IssuerMismatch)
        ));

        // The registry row exists (the list/revoke handle), non-secret.
        let alice = tenant.user("alice").await.expect("alice");
        let page = tenant
            .api_keys_page(alice.id, "localhost", 10, 0)
            .await
            .expect("page");
        assert_eq!(page.items.len(), 1);
        assert_eq!(page.items[0].label, "ci-bootstrap");
        assert!(page.items[0].revoked_at.is_none());
    }

    #[tokio::test]
    async fn cli_mint_refuses_unknown_user_and_bad_issuer() {
        let tmp = provision_data_dir().await;
        let err = cli_mint(
            &crate::db::local_database_url(tmp.path()),
            "localhost",
            "nobody",
            &[],
            None,
            "cli-label",
            "http://localhost",
        )
        .await
        .expect_err("an unknown user must fail loudly");
        assert!(
            err.to_string().contains("no user 'nobody'"),
            "unexpected error: {err}"
        );

        let err = cli_mint(
            &crate::db::local_database_url(tmp.path()),
            "localhost",
            "alice",
            &[],
            None,
            "cli-label",
            "ftp://localhost",
        )
        .await
        .expect_err("a non-http issuer must be refused");
        assert!(
            err.to_string().contains("canonical origin"),
            "unexpected error: {err}"
        );

        let err = cli_mint(
            &crate::db::local_database_url(tmp.path()),
            "nonexistent.example",
            "alice",
            &[],
            None,
            "cli-label",
            "http://localhost",
        )
        .await
        .expect_err("an unresolvable domain must fail");
        assert!(
            err.to_string().contains("does not resolve"),
            "unexpected error: {err}"
        );
    }

    #[tokio::test]
    async fn cli_mint_refuses_role_escalation() {
        let tmp = provision_data_dir().await;
        let err = cli_mint(
            &crate::db::local_database_url(tmp.path()),
            "localhost",
            "alice",
            &["admin".to_string()],
            None,
            "escalation-label",
            "http://localhost",
        )
        .await
        .expect_err("a role the user does not hold must be refused");
        assert!(
            err.to_string().contains("subset"),
            "unexpected error: {err}"
        );
        // A held role passes the same gate.
        let report = cli_mint(
            &crate::db::local_database_url(tmp.path()),
            "localhost",
            "alice",
            &["user".to_string()],
            None,
            "held-role-label",
            "http://localhost",
        )
        .await
        .expect("a held role is not escalation");
        assert_eq!(report.expires_in, crate::utils::API_KEY_MIN_LIFETIME_SECS);
    }

    #[tokio::test]
    async fn user_delete_revokes_the_users_api_keys() {
        init_revocation_store().await;
        let _ = crate::crypto::setup_encryption_key(&"0".repeat(64));
        let tmp = tempfile::tempdir().expect("tempdir");
        let storage = crate::db::Storage::init(tmp.path())
            .await
            .expect("storage init");
        storage.new_tenant("del-tenant").await.expect("tenant");
        storage
            .add_domain("localhost", "del-tenant")
            .await
            .expect("domain");
        {
            let mut tenant = storage.tenant_by_id("del-tenant").expect("tenant");
            tenant
                .key_create("localhost", "key1")
                .await
                .expect("signing key");
            tenant.user_create("alice").await.expect("user");
        }

        // Mint + record a key for alice, exactly as the endpoint would.
        let token = {
            let mut tenant = storage.tenant_by_domain("localhost").expect("tenant");
            let alice = tenant.user("alice").await.expect("alice");
            let api_roles = roles("user", &[]);
            let identity = JwtData {
                user: alice.id.to_string(),
                username: "alice".into(),
                domain: "localhost".into(),
                mfa: HashSet::new(),
                roles: api_roles.clone(),
                typ: None,
            };
            let (jwt, secs) = tenant
                .mint_api_key(
                    "http://localhost",
                    "localhost",
                    &identity,
                    None,
                    api_roles.clone(),
                )
                .await
                .expect("mint");
            let now = jiff::Timestamp::now();
            let expires_at =
                jiff::Timestamp::from_second(now.as_second() + (secs / 60) * 60).unwrap_or(now);
            tenant
                .record_api_key(
                    alice.id,
                    "localhost",
                    &jwt,
                    &api_roles,
                    "doomed",
                    expires_at,
                )
                .await
                .expect("record");
            jwt
        };

        // It verifies while the user lives…
        {
            let mut tenant = storage.tenant_by_domain("localhost").expect("tenant");
            crate::utils::validate_token::<JwtData>(
                &mut tenant,
                "http://localhost",
                "localhost",
                &token,
                crate::utils::ValidateOpts::default(),
            )
            .await
            .expect("a live user's key verifies");
        }

        // …and dies WITH the user: the token is revoked on every path that
        // consults the store, and the registry row leaves no zombie.
        {
            let mut tenant = storage.tenant_by_domain("localhost").expect("tenant");
            let alice = tenant.user("alice").await.expect("alice");
            let alice_id = alice.id;
            tenant
                .user_delete_by_id(&crate::role::Caller::Bootstrap, alice_id)
                .await
                .expect("delete");
            assert!(
                matches!(
                    crate::utils::validate_token::<JwtData>(
                        &mut tenant,
                        "http://localhost",
                        "localhost",
                        &token,
                        crate::utils::ValidateOpts::default(),
                    )
                    .await,
                    Err(crate::utils::TokenReject::Revoked)
                ),
                "a deleted user's API key must be revoked, not left to run to `exp`"
            );
            let page = tenant
                .api_keys_page(alice_id, "localhost", 10, 0)
                .await
                .expect("page");
            assert!(page.items.is_empty(), "the registry row must be removed");
        }
    }

    /// Deactivation retires the user's keys: tokens poisoned (a key never
    /// refreshes, so it cannot drain on its own like a session), rows marked
    /// revoked and KEPT — the owner persists, and `list` should still show
    /// the history. Reactivation does NOT resurrect a retired key: the
    /// blacklist is permanent; the owner mints fresh.
    #[tokio::test]
    async fn user_deactivate_retires_keys_and_keeps_the_rows() {
        init_revocation_store().await;
        let _ = crate::crypto::setup_encryption_key(&"0".repeat(64));
        let tmp = tempfile::tempdir().expect("tempdir");
        let storage = crate::db::Storage::init(tmp.path())
            .await
            .expect("storage init");
        storage.new_tenant("deact-tenant").await.expect("tenant");
        storage
            .add_domain("localhost", "deact-tenant")
            .await
            .expect("domain");
        {
            let mut tenant = storage.tenant_by_id("deact-tenant").expect("tenant");
            tenant
                .key_create("localhost", "key1")
                .await
                .expect("signing key");
            tenant.user_create("alice").await.expect("user");
        }
        let token = {
            let mut tenant = storage.tenant_by_domain("localhost").expect("tenant");
            let alice = tenant.user("alice").await.expect("alice");
            let api_roles = roles("user", &[]);
            let identity = JwtData {
                user: alice.id.to_string(),
                username: "alice".into(),
                domain: "localhost".into(),
                mfa: HashSet::new(),
                roles: api_roles.clone(),
                typ: None,
            };
            let (jwt, secs) = tenant
                .mint_api_key(
                    "http://localhost",
                    "localhost",
                    &identity,
                    None,
                    api_roles.clone(),
                )
                .await
                .expect("mint");
            let now = jiff::Timestamp::now();
            let expires_at =
                jiff::Timestamp::from_second(now.as_second() + (secs / 60) * 60).unwrap_or(now);
            tenant
                .record_api_key(
                    alice.id,
                    "localhost",
                    &jwt,
                    &api_roles,
                    "doomed",
                    expires_at,
                )
                .await
                .expect("record");
            jwt
        };
        let mut tenant = storage.tenant_by_domain("localhost").expect("tenant");
        let alice = tenant.user("alice").await.expect("alice");
        let alice_id = alice.id;
        tenant
            .user_deactivate_by_id(&crate::role::Caller::Bootstrap, alice_id)
            .await
            .expect("deactivate");
        assert!(
            matches!(
                crate::utils::validate_token::<JwtData>(
                    &mut tenant,
                    "http://localhost",
                    "localhost",
                    &token,
                    crate::utils::ValidateOpts::default(),
                )
                .await,
                Err(crate::utils::TokenReject::Revoked)
            ),
            "deactivation must poison the user's live API keys"
        );
        {
            let page = tenant
                .api_keys_page(alice_id, "localhost", 10, 0)
                .await
                .expect("page");
            assert_eq!(
                page.items.len(),
                1,
                "the registry row stays (the owner persists)"
            );
            assert!(page.items[0].revoked_at.is_some(), "marked revoked");
        }
        // Reactivation does not resurrect the retired key.
        tenant
            .user_activate_by_id(&crate::role::Caller::Bootstrap, alice_id)
            .await
            .expect("activate");
        assert!(
            matches!(
                crate::utils::validate_token::<JwtData>(
                    &mut tenant,
                    "http://localhost",
                    "localhost",
                    &token,
                    crate::utils::ValidateOpts::default(),
                )
                .await,
                Err(crate::utils::TokenReject::Revoked)
            ),
            "reactivation must NOT resurrect a retired key — the owner mints fresh"
        );
    }

    // ── D3 label machinery: mint-or-rotate, the send-time resolver, uniqueness ──

    /// `recover_rotation_params` reads the stored token's payload WITHOUT
    /// verifying the signature — issuer, frozen username/mfa, and the
    /// original lifetime (`exp − iat`) — and refuses garbage.
    #[test]
    fn rotation_params_recover_from_the_payload_without_verification() {
        let header = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .encode(r#"{"alg":"HS256","typ":"JWT"}"#);
        let payload_json = serde_json::json!({
            "iss": "http://localhost",
            "sub": "11111111-1111-1111-1111-111111111111",
            "aud": "localhost",
            "exp": 2000u64,
            "iat": 1000u64,
            "nbf": 1000u64,
            "username": "alice",
            "domain": "localhost",
            "mfa": ["otp"],
            "roles": ["user"],
            "typ": "api_key+jwt",
        });
        let payload = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .encode(serde_json::to_vec(&payload_json).expect("payload json"));
        let token = format!("{header}.{payload}.not-a-real-signature");
        let (issuer, claims, lifetime) =
            recover_rotation_params(&token).expect("a well-formed payload recovers");
        assert_eq!(issuer, "http://localhost");
        assert_eq!(claims.username, "alice");
        assert_eq!(claims.mfa, HashSet::from(["otp".to_string()]));
        assert_eq!(lifetime, 1000, "lifetime = exp − iat");
        // Garbage never rotates: not a JWT, empty payload, missing claims.
        assert!(recover_rotation_params("not-a-jwt").is_none());
        assert!(recover_rotation_params("a..c").is_none());
        let no_claims = serde_json::json!({ "iss": "http://localhost", "exp": 2u64, "iat": 1u64 });
        let no_claims_tok = format!(
            "{header}.{}.",
            base64::engine::general_purpose::URL_SAFE_NO_PAD
                .encode(serde_json::to_vec(&no_claims).unwrap())
        );
        assert!(
            recover_rotation_params(&no_claims_tok).is_none(),
            "missing username/mfa claims refuse rotation"
        );
    }

    /// The shared D3-test setup: one tenant, one domain, a signing key, two
    /// users (alice + bob) — no roles plumbed (the mint paths take roles
    /// directly, like the endpoints do after subset resolution).
    async fn labelled_setup() -> (
        crate::db::Storage,
        tempfile::TempDir,
        uuid::Uuid,
        uuid::Uuid,
    ) {
        init_revocation_store().await;
        let _ = crate::crypto::setup_encryption_key(&"0".repeat(64));
        let tmp = tempfile::tempdir().expect("tempdir");
        let storage = crate::db::Storage::init(tmp.path())
            .await
            .expect("storage init");
        storage.new_tenant("lbl-tenant").await.expect("tenant");
        storage
            .add_domain("localhost", "lbl-tenant")
            .await
            .expect("domain");
        let (alice_id, bob_id) = {
            let mut tenant = storage.tenant_by_id("lbl-tenant").expect("tenant");
            tenant
                .key_create("localhost", "key1")
                .await
                .expect("signing key");
            let alice = tenant.user_create("alice").await.expect("alice");
            let bob = tenant.user_create("bob").await.expect("bob");
            (alice.id, bob.id)
        };
        (storage, tmp, alice_id, bob_id)
    }

    fn labelled_identity(user: uuid::Uuid) -> JwtData {
        JwtData {
            user: user.to_string(),
            username: "alice".to_string(),
            domain: "localhost".to_string(),
            mfa: HashSet::new(),
            roles: roles("user", &[]),
            typ: None,
        }
    }

    /// Age a labelled row into the past — the state machine keys off the
    /// REGISTRY row's `expires_at` (the token's own `exp` claim is signed and
    /// stays; production rows age together).
    async fn expire_labelled_row(tenant: &mut Tenant, label: &str) {
        let past =
            jiff::Timestamp::from_second(jiff::Timestamp::now().as_second() - 60).unwrap();
        toasty::update!(ApiKey::filter(ApiKey::fields().label().eq(label)) {
            expires_at: past,
        })
        .exec(&mut tenant.database)
        .await
        .expect("expire the row");
    }

    /// D3/N2 state machine: a fresh label mints; a LIVE label conflicts (any
    /// owner — labels belong to the TENANT, not the owner); a REVOKED label
    /// never returns; an expired label of ANOTHER owner conflicts; an expired
    /// label of the OWNER rotates IN PLACE — same row id, fresh token, live
    /// again, still exactly one row.
    #[tokio::test]
    async fn mint_or_rotate_labelled_enforces_the_label_state_machine() {
        let (storage, _tmp, alice_id, bob_id) = labelled_setup().await;
        let mut tenant = storage.tenant_by_id("lbl-tenant").expect("tenant");
        let key_roles = roles("user", &[]);

        // Fresh label → minted + recorded.
        let minted = tenant
            .mint_or_rotate_labelled(
                alice_id,
                "http://localhost",
                "localhost",
                &labelled_identity(alice_id),
                None,
                &key_roles,
                "mailer",
            )
            .await
            .expect("fresh label mints");
        assert!(
            minted.secs >= 3600,
            "an omitted lifetime takes the 1-hour minimum"
        );

        // Live → Live conflict, same owner or not.
        for caller in [alice_id, bob_id] {
            assert!(
                matches!(
                    tenant
                        .mint_or_rotate_labelled(
                            caller,
                            "http://localhost",
                            "localhost",
                            &labelled_identity(caller),
                            None,
                            &key_roles,
                            "mailer",
                        )
                        .await,
                    Err(MintError::Conflict(LabelConflict::Live))
                ),
                "a live label is never re-minted"
            );
        }

        // Expired, owned by SOMEONE ELSE → ExpiredOtherOwner.
        expire_labelled_row(&mut tenant, "mailer").await;
        assert!(matches!(
            tenant
                .mint_or_rotate_labelled(
                    bob_id,
                    "http://localhost",
                    "localhost",
                    &labelled_identity(bob_id),
                    None,
                    &key_roles,
                    "mailer",
                )
                .await,
            Err(MintError::Conflict(LabelConflict::ExpiredOtherOwner))
        ));

        // Expired, owned by the OWNER → rotate in place.
        let rotated = tenant
            .mint_or_rotate_labelled(
                alice_id,
                "http://localhost",
                "localhost",
                &labelled_identity(alice_id),
                None,
                &key_roles,
                "mailer",
            )
            .await
            .expect("the owner rotates their expired label in place");
        assert_eq!(
            rotated.row_id, minted.row_id,
            "rotation UPDATEs the same row — never appends a twin"
        );
        assert_ne!(rotated.token, minted.token, "rotation mints a fresh token");
        let rows = ApiKey::filter(ApiKey::fields().label().eq("mailer"))
            .exec(&mut tenant.database)
            .await
            .expect("select");
        assert_eq!(rows.len(), 1, "one row per (tenant, label) forever");

        // The rotated token verifies with the owner's identity + the marker.
        let decision = crate::utils::validate_token::<JwtData>(
            &mut tenant,
            "http://localhost",
            "localhost",
            &rotated.token,
            crate::utils::ValidateOpts::default(),
        )
        .await
        .expect("the rotated key verifies");
        assert_eq!(decision.claims.data.user, alice_id.to_string());
        assert_eq!(
            decision.claims.data.typ.as_deref(),
            Some(API_KEY_TYP),
            "rotation re-stamps the API-key marker"
        );

        // Revoked → never revived, not even for the owner.
        assert!(
            tenant
                .revoke_api_key(alice_id, minted.row_id)
                .await
                .expect("revoke"),
            "revoking the rotated row must succeed"
        );
        assert!(matches!(
            tenant
                .mint_or_rotate_labelled(
                    alice_id,
                    "http://localhost",
                    "localhost",
                    &labelled_identity(alice_id),
                    None,
                    &key_roles,
                    "mailer",
                )
                .await,
            Err(MintError::Conflict(LabelConflict::Revoked))
        ));
    }

    // ── H-5: the operation-shaped target gate ─────────────────────────

    /// H-5 fixture: a tenant with the builtin catalog and three ranked users
    /// — `root_u` (root, 100), `admin_u` (admin, 80), `plain_u` (user, 40).
    async fn gate_env() -> (
        crate::db::Storage,
        tempfile::TempDir,
        uuid::Uuid,
        uuid::Uuid,
        uuid::Uuid,
    ) {
        init_revocation_store().await;
        let _ = crate::crypto::setup_encryption_key(&"0".repeat(64));
        let tmp = tempfile::tempdir().expect("tempdir");
        let storage = crate::db::Storage::init(tmp.path())
            .await
            .expect("storage init");
        storage.new_tenant("gate-tenant").await.expect("tenant");
        storage
            .add_domain("localhost", "gate-tenant")
            .await
            .expect("domain");
        let (root_u, admin_u, plain_u) = {
            let mut tenant = storage.tenant_by_id("gate-tenant").expect("tenant");
            let bootstrap = crate::role::Caller::Bootstrap;
            for (name, _) in crate::role::BUILTIN_ROLES {
                tenant
                    .role_create(&bootstrap, name, 0)
                    .await
                    .expect("builtin role");
            }
            let root_u = tenant.user_create("root-u").await.expect("root user");
            let admin_u = tenant.user_create("admin-u").await.expect("admin user");
            let plain_u = tenant.user_create("plain-u").await.expect("plain user");
            tenant
                .user_add_role_by_id(&bootstrap, root_u.id, "root")
                .await
                .expect("grant root");
            tenant
                .user_add_role_by_id(&bootstrap, admin_u.id, "admin")
                .await
                .expect("grant admin");
            tenant
                .user_add_role_by_id(&bootstrap, plain_u.id, "user")
                .await
                .expect("grant user");
            (root_u.id, admin_u.id, plain_u.id)
        };
        (storage, tmp, root_u, admin_u, plain_u)
    }

    /// An `admin`-level session caller, injected like `protect_admin` would.
    fn admin_depot(admin_u: uuid::Uuid) -> Depot {
        let mut depot = Depot::new();
        depot.insert_typed(JwtVerify {
            can_access: true,
            jwt_data: JwtData {
                user: admin_u.to_string(),
                username: "admin-u".to_string(),
                domain: "localhost".to_string(),
                mfa: HashSet::new(),
                roles: roles("admin", &[]),
                typ: None,
            },
            expect_mfa: false,
            domain: "localhost".to_string(),
            auth_time: None,
        });
        depot
    }

    /// H-5: the target gate is operation-shaped. `List` (admin_list) reads
    /// ANY target at admin tier — unchanged. `Mutate` (admin_mint /
    /// admin_revoke) must strictly OUTRANK the target: an admin can neither
    /// mint nor retire a key FOR a root account — the same refusal the
    /// symmetric credential surfaces (passkey removal, user deletion) give.
    /// Self-targeting passes both gates (identity IS the authorization).
    #[tokio::test]
    async fn gate_target_user_is_operation_shaped() {
        let (storage, _tmp, root_u, admin_u, plain_u) = gate_env().await;
        let mut tenant = storage.tenant_by_id("gate-tenant").expect("tenant");
        let depot = admin_depot(admin_u);

        // LIST: an admin reads any target — the read gate is unchanged.
        let mut res = Response::new();
        assert!(
            gate_target_user(
                &mut tenant,
                &depot,
                &mut res,
                Some(root_u.to_string()),
                TargetGate::List
            )
            .await
            .is_some(),
            "admin tier reads any target"
        );

        // MUTATE on a lower-ranked target: allowed.
        let mut res = Response::new();
        assert!(
            gate_target_user(
                &mut tenant,
                &depot,
                &mut res,
                Some(plain_u.to_string()),
                TargetGate::Mutate
            )
            .await
            .is_some(),
            "an admin mints for a lower user"
        );

        // MUTATE on a SUPERIOR (root: 100 > admin 80): refused 403 — the
        // pre-fix `require_self_or_admin` let any admin mint a root-role key.
        let mut res = Response::new();
        assert!(
            gate_target_user(
                &mut tenant,
                &depot,
                &mut res,
                Some(root_u.to_string()),
                TargetGate::Mutate
            )
            .await
            .is_none(),
            "an admin cannot mint for a root account"
        );
        assert_eq!(res.status_code, Some(StatusCode::FORBIDDEN));

        // MUTATE on SELF: identity is the authorization — the level gate
        // would always refuse the self-comparison, so the self branch must
        // carry it (the admin console's self-default mints the admin's OWN
        // keys this way).
        let mut res = Response::new();
        assert!(
            gate_target_user(
                &mut tenant,
                &depot,
                &mut res,
                Some(admin_u.to_string()),
                TargetGate::Mutate
            )
            .await
            .is_some(),
            "self-targeting passes the mutate gate"
        );
    }

    /// D3 send-time resolver: missing → loud Err; live → the stored token;
    /// expired → IN-PLACE rotation serving the fresh token (same row);
    /// revoked → loud Err. The resolver never serves a dead credential.
    #[tokio::test]
    async fn resolve_labelled_token_serves_live_rotates_expired_refuses_dead() {
        let (storage, _tmp, alice_id, _bob) = labelled_setup().await;
        let mut tenant = storage.tenant_by_id("lbl-tenant").expect("tenant");
        let key_roles = roles("user", &[]);

        // Missing label → loud Err.
        let err = tenant
            .resolve_labelled_token("absent")
            .await
            .expect_err("a missing label is loud");
        assert!(err.contains("no API key row"), "{err}");

        // Mint, then resolve: the stored token, verifiable.
        let minted = tenant
            .mint_or_rotate_labelled(
                alice_id,
                "http://localhost",
                "localhost",
                &labelled_identity(alice_id),
                None,
                &key_roles,
                "mailer",
            )
            .await
            .expect("mint");
        let live = tenant
            .resolve_labelled_token("mailer")
            .await
            .expect("a live label resolves");
        assert_eq!(live, minted.token, "a live label serves the stored token");
        crate::utils::validate_token::<JwtData>(
            &mut tenant,
            "http://localhost",
            "localhost",
            &live,
            crate::utils::ValidateOpts::default(),
        )
        .await
        .expect("the resolved token verifies");

        // Expired → rotate in place, serve the FRESH token.
        expire_labelled_row(&mut tenant, "mailer").await;
        let fresh = tenant
            .resolve_labelled_token("mailer")
            .await
            .expect("an expired label rotates at resolve time");
        assert_ne!(fresh, minted.token);
        crate::utils::validate_token::<JwtData>(
            &mut tenant,
            "http://localhost",
            "localhost",
            &fresh,
            crate::utils::ValidateOpts::default(),
        )
        .await
        .expect("the rotated token verifies");
        let row = ApiKey::filter(ApiKey::fields().label().eq("mailer"))
            .exec(&mut tenant.database)
            .await
            .expect("select")
            .remove(0);
        assert_eq!(row.id, minted.row_id, "the SAME row rotated");
        assert!(row.revoked_at.is_none());
        assert!(
            row.expires_at > jiff::Timestamp::now(),
            "the row is live again after the lazy rotation"
        );

        // Revoked → loud Err, never served.
        assert!(
            tenant
                .revoke_api_key(alice_id, minted.row_id)
                .await
                .expect("revoke")
        );
        let err = tenant
            .resolve_labelled_token("mailer")
            .await
            .expect_err("a revoked label is loud");
        assert!(err.contains("REVOKED"), "{err}");
    }

    /// The unique index is PER TENANT: the same label in two tenants is
    /// fine; twice within one tenant the DATABASE rejects the twin.
    #[tokio::test]
    async fn labels_are_unique_per_tenant() {
        let (storage, _tmp, alice_id, _bob) = labelled_setup().await;
        let expires =
            jiff::Timestamp::from_second(jiff::Timestamp::now().as_second() + 3600).unwrap();
        let key_roles = roles("user", &[]);
        {
            let mut tenant = storage.tenant_by_id("lbl-tenant").expect("tenant");
            tenant
                .record_api_key(alice_id, "localhost", "token-a", &key_roles, "mailer", expires)
                .await
                .expect("first tenant's label");
        }
        // The same label in ANOTHER tenant: allowed. (Domains are globally
        // unique — tenant two gets its own; the label uniqueness is keyed on
        // `(label, tenant_id)` regardless of domain.)
        storage.new_tenant("lbl-two").await.expect("tenant two");
        storage
            .add_domain("two.local", "lbl-two")
            .await
            .expect("domain two");
        let carol_id = {
            let mut tenant = storage.tenant_by_id("lbl-two").expect("tenant");
            // External IDs are owner-everywhere (globally unique) — a
            // different name than tenant one's users.
            let carol = tenant.user_create("carol").await.expect("carol");
            carol.id
        };
        {
            let mut tenant = storage.tenant_by_id("lbl-two").expect("tenant");
            tenant
                .record_api_key(carol_id, "two.local", "token-b", &key_roles, "mailer", expires)
                .await
                .expect("the same label in another tenant");
        }
        // Within one tenant: the unique index rejects the twin, loudly.
        let mut tenant = storage.tenant_by_id("lbl-tenant").expect("tenant");
        let err = tenant
            .record_api_key(
                alice_id,
                "localhost",
                "token-c",
                &key_roles,
                "mailer",
                expires,
            )
            .await
            .expect_err("a duplicate (label, tenant) is rejected");
        let msg = format!("{err:?}");
        assert!(
            msg.contains("UNIQUE") || msg.contains("uniq_api_keys_label_tenant"),
            "unexpected error: {msg}"
        );
    }
}
