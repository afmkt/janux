// ─── Long-lived API keys ────────────────────────────────────────────────────
//
// An API key is a session-shaped JWT stamped with `typ = "api_key+jwt"` in its
// payload. It carries the minting session's identity (with `mfa` frozen at mint
// time) and an optional role subset, is signed with the tenant's current key
// (so it verifies like every other Janux token), and lives until its `exp` or
// explicit revocation — it is NOT refreshed and must not drive session-only
// flows (credential add/remove, sudo/reauth).

use crate::db::{API_KEY_TYP, JwtData, JwtVerify, Tenant};
use crate::role::Caller;
use crate::server::ServerState;
use crate::tenant::TenantRecord;
use crate::utils::{
    ApiProblem, ApiResponse, Page, caller_from_depot, extract, get_domain, get_issuer, page_bounds,
    page_params,
};
use anyhow::Result;
use salvo::oapi::ToSchema;
use salvo::prelude::*;
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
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
    /// An optional human-readable label so the key is identifiable in the
    /// `list` view later (the token itself is shown only once, at mint time).
    #[serde(default)]
    pub label: Option<String>,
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

    /// Optional operator-assigned label; empty when the mint omitted one.
    #[default("".to_string())]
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
        label: Option<&str>,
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
            label: label.unwrap_or("").to_string(),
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
        let token = crate::crypto::decrypt_secret_or_legacy(&row.token);
        crate::utils::revoke_token(self, &token, Some(row.expires_at), "api-key revoke").await?;
        toasty::update!(ApiKey::filter(ApiKey::fields().id().eq(key_id)) {
            revoked_at: Some(jiff::Timestamp::now()),
        })
        .exec(&mut self.database)
        .await?;
        Ok(true)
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
    reject_if_apikey_reason(req, depot, res, ctrl, "API keys cannot manage OAuth2 clients").await;
}

#[endpoint(
    summary = "Mint a long-lived API key for the current session",
    request_body = ApiKeyRequest,
    responses(
        (status_code = 200, description = "API key minted", body = ApiResponse<ApiKeyData>),
        (status_code = 400, description = "Bad request / role escalation", body = ApiProblem),
        (status_code = 401, description = "No valid session", body = ApiProblem),
        (status_code = 403, description = "API keys cannot mint other API keys", body = ApiProblem),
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

    // 5. Mint: copy identity, freeze mfa, stamp the marker, clamp the
    //    lifetime. Then persist a registry row so the key can later be listed
    //    and revoked. A registry failure fails the mint: handing back a token
    //    with no durable handle would reopen exactly the gap this registry
    //    closes (the token is shown once, so it could never be retired).
    let (jwt, secs) = match tenant
        .mint_api_key(
            &issuer,
            &domain,
            &identity,
            body.lifetime_seconds,
            roles.clone(),
        )
        .await
    {
        Ok(ok) => ok,
        Err(e) => {
            tracing::warn!(
                target: "auth::apikey",
                error = %e,
                "failed to mint API key"
            );
            res.status_code(StatusCode::INTERNAL_SERVER_ERROR);
            res.render(Json(ApiProblem::server_error("failed to mint API key")));
            return;
        }
    };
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
    // Match the token's own `exp` (minute-granularity, as `mint_api_key`
    // computes it) so the stored `expires_at` and the revocation window agree
    // with what actually verifies.
    let now = jiff::Timestamp::now();
    let expires_at =
        jiff::Timestamp::from_second(now.as_second() + (secs / 60) * 60).unwrap_or(now);
    let key = match tenant
        .record_api_key(
            user_id,
            &domain,
            &jwt,
            &roles,
            body.label.as_deref(),
            expires_at,
        )
        .await
    {
        Ok(key) => key,
        Err(e) => {
            tracing::warn!(
                target: "auth::apikey",
                error = %e,
                "failed to record API key"
            );
            res.status_code(StatusCode::INTERNAL_SERVER_ERROR);
            res.render(Json(ApiProblem::server_error("failed to record API key")));
            return;
        }
    };
    res.status_code(StatusCode::OK);
    res.render(Json(ApiResponse::ok(ApiKeyData {
        id: key.id.to_string(),
        access_token: jwt,
        token_type: "Bearer".to_string(),
        expires_in: secs,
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
// each is `protect_admin`-gated on the route and re-checks the target through
// `require_self_or_admin` (self at any level, or any user an admin may reach).
// `reject_if_apikey` rides the subtree so a leaked key can never drive this
// surface (a key could not otherwise mint or retire a sibling).
//
// `name` omitted → the caller's own user, so an admin's own keys stay reachable
// the same way. The minted key carries a role subset of the *target* user's
// roles (never the caller's), so it acts no wider than the target itself.

/// Resolve and gate the target user for an admin API-key operation.
///
/// `body_name` omitted → the caller's own user (the self-scoped default, like
/// `list_emails`); a present name names the target. Renders the failure and
/// returns `None` on a missing session (401), an unresolvable name (404), or a
/// gate refusal (403 via `require_self_or_admin`); `Some(user)` to proceed.
async fn gate_target_user(
    tenant: &mut Tenant,
    depot: &Depot,
    res: &mut Response,
    body_name: Option<String>,
) -> Option<crate::user::User> {
    let caller = match caller_from_depot(depot) {
        Some(c) => c,
        None => {
            res.status_code(StatusCode::UNAUTHORIZED);
            res.render(Json(ApiProblem::unauthorized()));
            return None;
        }
    };
    // A named target must be non-blank; absent that, fall back to the caller's
    // own user. `Bootstrap` (the seed path, never an HTTP caller) has no self,
    // so it requires an explicit name.
    let target_name = match (&caller, &body_name) {
        (_, Some(n)) if !n.trim().is_empty() => n.trim().to_string(),
        (Caller::Jwt(d), _) => d.username.clone(),
        _ => {
            res.status_code(StatusCode::BAD_REQUEST);
            res.render(Json(ApiProblem::bad_request("no target user named")));
            return None;
        }
    };
    let target = match tenant.user(&target_name).await {
        Ok(u) => u,
        Err(_) => {
            res.status_code(StatusCode::NOT_FOUND);
            res.render(Json(ApiProblem::not_found("unknown user")));
            return None;
        }
    };
    if let Err(e) = tenant.require_self_or_admin(&caller, &target).await {
        crate::utils::render_admin_error(res, e);
        return None;
    }
    Some(target)
}

#[derive(Deserialize, Debug, ToSchema)]
pub struct AdminApiKeyListRequest {
    /// The target user's login name. Omitted → the caller's own user.
    #[serde(default)]
    pub name: Option<String>,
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
    let target = match gate_target_user(&mut tenant, depot, res, body.name).await {
        Some(t) => t,
        None => return,
    };
    crate::audit::record_target_detail(res, "credential", "list", &format!("user={}", target.name));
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
    /// The target user's login name. Omitted → the caller's own user.
    #[serde(default)]
    pub name: Option<String>,
    /// Requested lifetime in seconds; clamped like the self mint. Omitted →
    /// the minimum.
    #[serde(default)]
    pub lifetime_seconds: Option<i64>,
    /// Roles the key should carry. Omitted / empty → the target's full role
    /// set; non-empty → must be a subset of the target's roles (no escalation).
    #[serde(default)]
    pub roles: Option<Vec<String>>,
    /// An optional human-readable label, as the self mint.
    #[serde(default)]
    pub label: Option<String>,
}

#[endpoint(
    summary = "Mint a long-lived API key for a target user (admin; self by default)",
    request_body = AdminApiKeyMintRequest,
    responses(
        (status_code = 200, description = "API key minted", body = ApiResponse<ApiKeyData>),
        (status_code = 400, description = "Bad request / role escalation", body = ApiProblem),
        (status_code = 401, description = "No valid session", body = ApiProblem),
        (status_code = 403, description = "Caller may not mint for this user", body = ApiProblem),
        (status_code = 404, description = "Unknown user", body = ApiProblem),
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
    let target = match gate_target_user(&mut tenant, depot, res, body.name.clone()).await {
        Some(t) => t,
        None => return,
    };
    // The key acts AS the target user, so it may carry only a subset of the
    // TARGET's roles — never the caller's. This is what keeps an admin from
    // widening a lower user's privilege through a minted key.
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
    let identity = JwtData {
        user: target.id.to_string(),
        username: target.name.clone(),
        domain: domain.clone(),
        mfa: HashSet::new(),
        roles: roles.clone(),
        typ: None,
    };
    crate::audit::record_target_detail(res, "credential", "mint", &format!("user={}", target.name));
    // 5. Mint + persist (mirrors the self `mint` epilogue): a registry failure
    //    fails the mint, since a token with no durable handle could never be
    //    retired and the key is shown only once.
    let (jwt, secs) = match tenant
        .mint_api_key(
            &issuer,
            &domain,
            &identity,
            body.lifetime_seconds,
            roles.clone(),
        )
        .await
    {
        Ok(ok) => ok,
        Err(e) => {
            tracing::warn!(
                target: "auth::apikey",
                error = %e,
                "failed to mint API key"
            );
            res.status_code(StatusCode::INTERNAL_SERVER_ERROR);
            res.render(Json(ApiProblem::server_error("failed to mint API key")));
            return;
        }
    };
    // Match the token's own `exp` so the stored `expires_at` and the
    // revocation window agree with what actually verifies.
    let now = jiff::Timestamp::now();
    let expires_at =
        jiff::Timestamp::from_second(now.as_second() + (secs / 60) * 60).unwrap_or(now);
    let key = match tenant
        .record_api_key(
            target.id,
            &domain,
            &jwt,
            &roles,
            body.label.as_deref(),
            expires_at,
        )
        .await
    {
        Ok(key) => key,
        Err(e) => {
            tracing::warn!(
                target: "auth::apikey",
                error = %e,
                "failed to record API key"
            );
            res.status_code(StatusCode::INTERNAL_SERVER_ERROR);
            res.render(Json(ApiProblem::server_error("failed to record API key")));
            return;
        }
    };
    res.status_code(StatusCode::OK);
    res.render(Json(ApiResponse::ok(ApiKeyData {
        id: key.id.to_string(),
        access_token: jwt,
        token_type: "Bearer".to_string(),
        expires_in: secs,
        typ: API_KEY_TYP.to_string(),
    })));
}

#[derive(Deserialize, Debug, ToSchema)]
pub struct AdminApiKeyRevokeRequest {
    /// The target user's login name. Omitted → the caller's own user.
    #[serde(default)]
    pub name: Option<String>,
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
    let target = match gate_target_user(&mut tenant, depot, res, body.name).await {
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

#[cfg(test)]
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
}
