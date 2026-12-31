//! SCIM 2.0 provisioning surface (RFC 7643 schema, RFC 7644 protocol).
//!
//! The preferred API for user management (README §7): IdPs drive the user
//! lifecycle through `/scim/v2/Users` under a machine principal minted by
//! the `client_credentials` grant. The token carries the builtin `scim`
//! role only when the `scim` scope was requested (or defaults from the
//! registration) AND an admin registered that scope for the client. The
//! surrogate `User.id` is the SCIM resource id; `userName` is a DERIVED
//! view (D5: email → mobile → UUID — no stored column); `User.external_id`
//! persists the IdP join key.

use crate::db::Tenant;
use crate::role::Caller;
use crate::user::User;
use salvo::http::header;
use salvo::prelude::*;
use serde::{Deserialize, Serialize};

pub(crate) const SCIM_CONTENT_TYPE: &str = "application/scim+json";

pub(crate) const USER_SCHEMA: &str = "urn:ietf:params:scim:schemas:core:2.0:User";
pub(crate) const GROUP_SCHEMA: &str = "urn:ietf:params:scim:schemas:core:2.0:Group";
const LIST_RESPONSE_SCHEMA: &str = "urn:ietf:params:scim:api:messages:2.0:ListResponse";
const ERROR_SCHEMA: &str = "urn:ietf:params:scim:api:messages:2.0:Error";
pub(crate) const PATCH_OP_SCHEMA: &str = "urn:ietf:params:scim:api:messages:2.0:PatchOp";
const SPC_SCHEMA: &str = "urn:ietf:params:scim:schemas:core:2.0:ServiceProviderConfig";

/// SCIM bulk syncs and IdP retry storms must not share the tight admin
/// quota.
const RATE_LIMIT_PER_MINUTE: usize = 60;

/// Default page cap for list responses (`filter.maxResults` in
/// ServiceProviderConfig). Tied to the shared admin-list cap so the two
/// surfaces advertise one page-size ceiling.
const MAX_RESULTS: usize = crate::utils::MAX_PAGE_LIMIT;

// ─── Wire types ──────────────────────────────────────────────────────────────

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ScimUserRequest {
    // Accepted for SCIM wire compatibility; not needed server-side.
    #[serde(default)]
    #[allow(dead_code)]
    pub schemas: Vec<String>,
    pub user_name: Option<String>,
    #[serde(default)]
    pub active: Option<bool>,
    pub external_id: Option<String>,
    #[serde(default)]
    pub emails: Vec<ScimEmailValue>,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ScimEmailValue {
    pub value: String,
    #[serde(default)]
    pub primary: Option<bool>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct ScimUser {
    schemas: Vec<String>,
    id: String,
    user_name: String,
    active: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    external_id: Option<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    emails: Vec<ScimEmailValue>,
    meta: ScimMeta,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct ScimMeta {
    resource_type: String,
    created: String,
    last_modified: String,
    location: String,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct ScimListResponse {
    schemas: Vec<String>,
    total_results: usize,
    start_index: usize,
    items_per_page: usize,
    #[serde(rename = "Resources")]
    resources: Vec<ScimUser>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct ScimError {
    schemas: Vec<String>,
    status: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    scim_type: Option<String>,
    detail: String,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct PatchOp {
    #[serde(default)]
    schemas: Vec<String>,
    // RFC 7644 §3.5.2 spells the attribute "Operations" (and §2.1 makes
    // attribute names case-insensitive) — accept the spec casing alongside
    // the camelCase one real IdPs vary between.
    #[serde(alias = "Operations")]
    operations: Vec<PatchOperation>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct PatchOperation {
    op: String,
    path: Option<String>,
    value: Option<serde_json::Value>,
}

// ─── Rendering ───────────────────────────────────────────────────────────────

fn render_scim<T: Serialize + Send>(res: &mut Response, status: StatusCode, body: T) {
    res.status_code(status);
    res.headers_mut().insert(
        header::CONTENT_TYPE,
        header::HeaderValue::from_static(SCIM_CONTENT_TYPE),
    );
    res.render(Json(body));
}

fn scim_error(res: &mut Response, status: StatusCode, scim_type: Option<&str>, detail: &str) {
    render_scim(
        res,
        status,
        ScimError {
            schemas: vec![ERROR_SCHEMA.to_string()],
            status: status.as_u16().to_string(),
            scim_type: scim_type.map(|s| s.to_string()),
            detail: detail.to_string(),
        },
    );
}

/// Map a Tenant-layer failure onto the SCIM error shape. level-gate
/// refusals become 403; name/externalId conflicts become 409 `uniqueness`.
fn render_tenant_error(res: &mut Response, err: &anyhow::Error) {
    if let Some(admin_err) = err.downcast_ref::<crate::role::AdminError>() {
        match admin_err {
            crate::role::AdminError::Forbidden => {
                scim_error(res, StatusCode::FORBIDDEN, None, &admin_err.to_string());
                return;
            }
            crate::role::AdminError::Conflict(msg) => {
                scim_error(res, StatusCode::CONFLICT, Some("uniqueness"), msg);
                return;
            }
        }
    }
    let msg = err.to_string();
    if msg.contains("already exists") || msg.contains("UNIQUE") {
        scim_error(res, StatusCode::CONFLICT, Some("uniqueness"), &msg);
    } else if msg.contains("not found") {
        scim_error(res, StatusCode::NOT_FOUND, None, &msg);
    } else {
        scim_error(res, StatusCode::BAD_REQUEST, None, &msg);
    }
}

fn rfc3339(ts: jiff::Timestamp) -> String {
    ts.strftime("%Y-%m-%dT%H:%M:%SZ").to_string()
}

// ─── Attribute mapping ───────────────────────────────────────────────────────

async fn to_scim_user(tenant: &mut Tenant, user: &User) -> ScimUser {
    let mut emails: Vec<ScimEmailValue> = tenant
        .user_email(user.id)
        .await
        .unwrap_or_default()
        .into_iter()
        .map(|e| ScimEmailValue {
            value: e.id,
            primary: None,
        })
        .collect();
    if let Some(first) = emails.first_mut() {
        first.primary = Some(true);
    }
    ScimUser {
        schemas: vec![USER_SCHEMA.to_string()],
        id: user.id.to_string(),
        // D5: `userName` is a DERIVED view (email → mobile → UUID) — the
        // RFC-required wire attribute is satisfied by the derivation, with
        // no stored column behind it. `externalId` remains the join key.
        user_name: tenant.get_username(user).await,
        active: user.active,
        external_id: user.external_id.clone(),
        emails,
        meta: ScimMeta {
            resource_type: "User".to_string(),
            created: rfc3339(user.created_at),
            last_modified: rfc3339(user.updated_at),
            location: format!("/scim/v2/Users/{}", user.id),
        },
    }
}

/// Resolve the `{id}` path segment: surrogate key first, then the
/// credential chain as a fallback — IdPs send the id they received; a
/// human (or an IdP whose `userName` is an address) may send any
/// credential the account holds.
///
/// H-3: the UUID branch is TENANT-SCOPED — a foreign-tenant UUID is a 404
/// here, never authority over another tenant's account. The global `User.id`
/// PK is not a cross-tenant address (UUIDs are unguessable but not secret).
async fn resolve_path_user(tenant: &mut Tenant, id: &str) -> Option<User> {
    if let Ok(uuid) = uuid::Uuid::try_parse(id)
        && let Ok(user) = tenant.user_by_id_in_tenant(uuid).await
    {
        return Some(user);
    }

    resolve_user_ci(tenant, id).await
}

fn caller_or_401(depot: &Depot, res: &mut Response) -> Option<Caller> {
    match crate::utils::caller_from_depot(depot) {
        Some(c) => Some(c),
        None => {
            scim_error(res, StatusCode::UNAUTHORIZED, None, "no verified session");
            None
        }
    }
}

/// Body extraction for the SCIM surface: salvo's `parse_json` only accepts
/// the `application/json` mime subtype, but RFC 7644 clients send
/// `application/scim+json` — parse the payload as JSON regardless of which
/// of the two content types arrived.
async fn extract_scim<T: serde::de::DeserializeOwned>(req: &mut Request) -> Option<T> {
    let payload = req.payload().await.ok()?;
    serde_json::from_slice(payload.as_ref()).ok()
}

// ─── RBAC (code tier) ────────────────────────────────────────
//
// The SCIM surface is a built-in API, so it is the CODE tier of the
// two-tier authorization: `protect_scim` is hooped onto every /Users
// route and the `scim` role's membership in the machine token IS the
// grant — no tenant policy row needed (unlike the old engine hoop, no
// canonicalized resource path, no per-path `scim` policy).

// ─── Discovery endpoints (public, static) ────────────────────────────────────

#[handler]
pub async fn service_provider_config(res: &mut Response) {
    render_scim(
        res,
        StatusCode::OK,
        serde_json::json!({
            "schemas": [SPC_SCHEMA],
            "patch": { "supported": true },
            "bulk": { "supported": false, "maxOperations": 0, "maxPayloadSize": 0 },
            "filter": { "supported": true, "maxResults": MAX_RESULTS },
            "changePassword": { "supported": false },
            "sort": { "supported": false },
            "etag": { "supported": false },
            "authenticationSchemes": [{
                "type": "oauthbearertoken",
                "name": "OAuth Bearer Token",
                "description": "Authentication via an OAuth2 bearer token (client_credentials grant).",
                "specUri": "http://tools.ietf.org/html/rfc6750"
            }],
            "meta": {
                "resourceType": "ServiceProviderConfig",
                "location": "/scim/v2/ServiceProviderConfig"
            }
        }),
    );
}

#[handler]
pub async fn schemas(res: &mut Response) {
    render_scim(
        res,
        StatusCode::OK,
        serde_json::json!({
            "schemas": ["urn:ietf:params:scim:api:messages:2.0:ListResponse"],
            "totalResults": 1,
            "Resources": [{
                "schemas": ["urn:ietf:params:scim:schemas:core:2.0:Schema"],
                "id": USER_SCHEMA,
                "name": "User",
                "attributes": [
                    { "name": "userName", "type": "string", "mutability": "readOnly", "required": true, "uniqueness": "server" },
                    { "name": "active", "type": "boolean", "mutability": "readWrite", "required": false },
                    { "name": "externalId", "type": "string", "mutability": "readWrite", "required": false, "uniqueness": "server" },
                    { "name": "emails", "type": "complex", "multiValued": true, "mutability": "readWrite", "required": false }
                ],
                "meta": { "resourceType": "Schema", "location": format!("/scim/v2/Schemas/{USER_SCHEMA}") }
            }]
        }),
    );
}

#[handler]
pub async fn resource_types(res: &mut Response) {
    render_scim(
        res,
        StatusCode::OK,
        serde_json::json!({
            "schemas": ["urn:ietf:params:scim:api:messages:2.0:ListResponse"],
            "totalResults": 1,
            "Resources": [{
                "schemas": ["urn:ietf:params:scim:schemas:core:2.0:ResourceType"],
                "id": "User",
                "name": "User",
                "endpoint": "/Users",
                "schema": USER_SCHEMA,
                "meta": { "resourceType": "ResourceType", "location": "/scim/v2/ResourceTypes/User" }
            }]
        }),
    );
}

// ─── /Users ──────────────────────────────────────────────────────────────────

/// Parse the only supported filter (RFC 7644 §3.4.2.2): `userName eq "x"`.
fn parse_user_name_filter(filter: &str) -> Result<Option<String>, ()> {
    let filter = filter.trim();
    if filter.is_empty() {
        return Ok(None);
    }
    // G-145 (RFC 7644 §3.4.2.2): the attribute and operator match
    // case-insensitively, but the quoted VALUE keeps its case — the old
    // parser lowercased the whole filter, so `eq "Admin"` searched for
    // `admin` and missed a stored `Admin`.
    if filter.len() < "username".len()
        || !filter[.."username".len()].eq_ignore_ascii_case("username")
    {
        return Err(());
    }
    let rest = filter["username".len()..].trim_start();
    if rest.len() < 2 || !rest[..2].eq_ignore_ascii_case("eq") {
        return Err(());
    }
    let value = rest[2..].trim();
    if value.len() >= 2 && value.starts_with('"') && value.ends_with('"') {
        Ok(Some(value[1..value.len() - 1].to_string()))
    } else {
        Err(())
    }
}

/// RFC 7644 §7.8: `userName` matching is case-insensitive — and now also
/// CREDENTIAL-permissive (D5): the value resolves through the chain
/// (email → mobile → UUID), so ANY credential the account holds matches,
/// where the old single-stored-name lookup matched only one. Email
/// lookup folds case (G-105); mobile is digits; UUID is canonical — the
/// three charsets are disjoint, so one indexed lookup resolves.
async fn resolve_user_ci(tenant: &mut Tenant, name: &str) -> Option<User> {
    tenant.resolve(name).await.ok()
}

#[handler]
pub async fn list_users(req: &mut Request, depot: &mut Depot, res: &mut Response) {
    let state = depot
        .get_typed_mut::<crate::server::ServerState>()
        .expect("ServerState not found");
    let domain = crate::utils::get_domain(req, state).unwrap_or("");
    let Some(mut tenant) = state.storage.tenant_by_domain(domain) else {
        scim_error(res, StatusCode::NOT_FOUND, None, "unknown tenant");
        return;
    };

    let filter = req.query::<String>("filter").unwrap_or_default();
    let names = match parse_user_name_filter(&filter) {
        Ok(n) => n,
        Err(_) => {
            scim_error(
                res,
                StatusCode::BAD_REQUEST,
                Some("invalidFilter"),
                "only `userName eq \"value\"` is supported",
            );
            return;
        }
    };

    let start_index = req.query::<usize>("startIndex").unwrap_or(1).max(1);
    let count = req
        .query::<usize>("count")
        .unwrap_or(MAX_RESULTS)
        .min(MAX_RESULTS);

    // G-144: neither branch materializes the user table any more. A
    // `userName eq` filter resolves to at most one row (userName is
    // unique), and the unfiltered list paginates at the DB level with
    // `totalResults` from a COUNT — the old code loaded every row into
    // memory to slice one page out of it.
    let (total, page_users): (usize, Vec<User>) = match &names {
        Some(name) => match resolve_user_ci(&mut tenant, name).await {
            Some(user) => (1, vec![user]),
            None => (0, vec![]),
        },
        None => {
            let total = tenant.users_count().await.unwrap_or(0) as usize;
            let items = match tenant.users_page(count, start_index - 1).await {
                Ok(page) => page.items,
                Err(_) => vec![],
            };
            (total, items)
        }
    };

    let mut page: Vec<ScimUser> = Vec::with_capacity(page_users.len());
    for user in &page_users {
        page.push(to_scim_user(&mut tenant, user).await);
    }
    render_scim(
        res,
        StatusCode::OK,
        ScimListResponse {
            schemas: vec![LIST_RESPONSE_SCHEMA.to_string()],
            total_results: total,
            start_index,
            items_per_page: page.len(),
            resources: page,
        },
    );
}

#[handler]
pub async fn get_user(req: &mut Request, depot: &mut Depot, res: &mut Response) {
    let id = req.param::<String>("id").unwrap_or_default();
    let state = depot
        .get_typed_mut::<crate::server::ServerState>()
        .expect("ServerState not found");
    let domain = crate::utils::get_domain(req, state).unwrap_or("");
    let Some(mut tenant) = state.storage.tenant_by_domain(domain) else {
        scim_error(res, StatusCode::NOT_FOUND, None, "unknown tenant");
        return;
    };
    match resolve_path_user(&mut tenant, &id).await {
        Some(user) => {
            let body = to_scim_user(&mut tenant, &user).await;
            render_scim(res, StatusCode::OK, body);
        }
        None => scim_error(res, StatusCode::NOT_FOUND, None, "Resource not found"),
    }
}

/// Apply the shared create/update attribute set. Returns the (possibly
/// re-fetched) user; email attaches are best-effort — an email already
/// claimed by another account is skipped, matching the social-provisioning
/// rule. `userName` is a derived view (D5): replaces are no-ops.
async fn apply_attrs(
    tenant: &mut Tenant,
    caller: &Caller,
    mut user: User,
    body: &ScimUserRequest,
) -> anyhow::Result<User> {
    // D5: `userName` is a DERIVED view (email → mobile → UUID), never a
    // stored attribute — a PUT/PATCH replace is accepted as a NO-OP so IdP
    // syncs stay green; the emitted value tracks the credential chain. The
    // schema declares it readOnly for the same reason. (The old rename path
    // stored a name and split the wire from the store; there is no column
    // to rename any more.)

    if let Some(external_id) = &body.external_id {
        let value = if external_id.is_empty() {
            None
        } else {
            Some(external_id.clone())
        };
        if user.external_id != value {
            // H-1: externalId is server-unique within the tenant (the schema
            // advertises `"uniqueness": "server"`). A replace squatting an id
            // another account of THIS tenant already holds is refused —
            // `render_tenant_error` maps it to 409 `uniqueness` — instead of
            // writing through the funnel unchecked. The resolver is tenant-
            // scoped (C-1), so a foreign tenant's id is never visible here;
            // the `(tenant_id, external_id)` unique index enforces the same
            // rule at the storage level against check-then-write races.
            if let Some(v) = &value
                && let Ok(other) = tenant.user_by_external_id(v).await
                && other.id != user.id
            {
                anyhow::bail!("external id '{v}' already exists");
            }
            // Funnel (provision.rs): the only writer of User field changes —
            // an externalId replace is a provisioned change (UPDATE event).
            tenant.funnel_update_user(user.id, None, Some(value)).await?;
            user = tenant.user_by_id(user.id).await?;
        }
    }
    match body.active {
        // Id-keyed (credential-first): SCIM-provisioned accounts are
        // nameless, so the name-based entries cannot address them.
        Some(true) if !user.active => {
            tenant.user_activate_by_id(caller, user.id).await?;
            user.active = true;
        }
        Some(false) if user.active => {
            tenant.user_deactivate_by_id(caller, user.id).await?;
            user.active = false;
        }
        _ => {}
    }
    for email in &body.emails {
        if !email.value.is_empty() {
            // Deliberately `email_create_for_user(..., false)` (unverified):
            // SCIM-provisioned addresses are admin-asserted, never proven by
            // a ceremony here, so `/userinfo` must report `email_verified:
            // false` for them (M3). Ownership converges to verified on the
            // user's next magic-link signin or email-add ceremony. UUID-keyed:
            // works for nameless accounts, and a re-attach of an address the
            // user already owns never downgrades a verified row.
            tenant
                .email_create_for_user(user.id, &email.value, false)
                .await
                .ok();
        }
    }
    Ok(user)
}

#[handler]
pub async fn create_user(req: &mut Request, depot: &mut Depot, res: &mut Response) {
    let Some(caller) = caller_or_401(depot, res) else {
        return;
    };
    let Some(body) = extract_scim::<ScimUserRequest>(req).await else {
        scim_error(
            res,
            StatusCode::BAD_REQUEST,
            Some("invalidValue"),
            "malformed body",
        );
        return;
    };
    let Some(name) = body.user_name.as_deref().filter(|n| !n.is_empty()) else {
        scim_error(
            res,
            StatusCode::BAD_REQUEST,
            Some("invalidValue"),
            "userName is required",
        );
        return;
    };
    crate::audit::record_target(res, "scim-user", name);
    let state = depot
        .get_typed_mut::<crate::server::ServerState>()
        .expect("ServerState not found");
    let domain = crate::utils::get_domain(req, state).unwrap_or("");
    let Some(mut tenant) = state.storage.tenant_by_domain(domain) else {
        scim_error(res, StatusCode::NOT_FOUND, None, "unknown tenant");
        return;
    };

    // D6: `userName` is REQUIRED on the wire but never stored — the account
    // is provisioned NAMELESS, and an email-shaped userName attaches a
    // VERIFIED email credential (the SCIM machine token is admin-trusted, so
    // a provisioned user can immediately magic-link into their UPN). A
    // non-email-shaped userName yields a UUID-only account until a real
    // credential attaches. The credential PK — not a name-uniqueness
    // constraint — is the duplicate guard.
    let new_user = match tenant.signup_provision_nameless().await {
        Ok(u) => u,
        Err(e) => {
            render_tenant_error(res, &e);
            return;
        }
    };
    // Captured BEFORE the move into `apply_attrs`: the rollback paths below
    // need the fresh identity's id even when the attribute pass fails.
    let new_uid = new_user.id;
    if name.contains('@')
        && let Err(e) = tenant.email_create_for_user(new_uid, name, true).await
    {
        // The address belongs to another account: roll the fresh identity
        // back and surface the uniqueness conflict.
        tenant
            .user_delete_by_id(&Caller::Bootstrap, new_uid)
            .await
            .ok();
        scim_error(
            res,
            StatusCode::CONFLICT,
            Some("uniqueness"),
            &format!("userName is already in use: {e}"),
        );
        return;
    }
    let user = match apply_attrs(&mut tenant, &caller, new_user, &body).await {
        Ok(u) => u,
        Err(e) => {
            // Roll back the just-created account so a conflicting attribute
            // (e.g. a taken externalId) does not burn the credential.
            tenant
                .user_delete_by_id(&Caller::Bootstrap, new_uid)
                .await
                .ok();
            render_tenant_error(res, &e);
            return;
        }
    };
    let body = to_scim_user(&mut tenant, &user).await;
    res.headers_mut().insert(
        header::LOCATION,
        header::HeaderValue::from_str(&format!("/scim/v2/Users/{}", user.id))
            .expect("valid location header"),
    );
    render_scim(res, StatusCode::CREATED, body);
}

#[handler]
pub async fn put_user(req: &mut Request, depot: &mut Depot, res: &mut Response) {
    let Some(caller) = caller_or_401(depot, res) else {
        return;
    };
    let id = req.param::<String>("id").unwrap_or_default();
    crate::audit::record_target(res, "scim-user", &id);
    let Some(body) = extract_scim::<ScimUserRequest>(req).await else {
        scim_error(
            res,
            StatusCode::BAD_REQUEST,
            Some("invalidValue"),
            "malformed body",
        );
        return;
    };
    let state = depot
        .get_typed_mut::<crate::server::ServerState>()
        .expect("ServerState not found");
    let domain = crate::utils::get_domain(req, state).unwrap_or("");
    let Some(mut tenant) = state.storage.tenant_by_domain(domain) else {
        scim_error(res, StatusCode::NOT_FOUND, None, "unknown tenant");
        return;
    };
    let Some(user) = resolve_path_user(&mut tenant, &id).await else {
        scim_error(res, StatusCode::NOT_FOUND, None, "Resource not found");
        return;
    };

    // PUT is full replace: drop emails absent from the payload first.
    let keep: std::collections::HashSet<&str> =
        body.emails.iter().map(|e| e.value.as_str()).collect();
    let current = tenant.user_email(user.id).await.unwrap_or_default();
    for email in current {
        if !keep.contains(email.id.as_str()) {
            tenant.email_delete_for_user(user.id, &email.id).await.ok();
        }
    }

    match apply_attrs(&mut tenant, &caller, user, &body).await {
        Ok(user) => {
            let body = to_scim_user(&mut tenant, &user).await;
            render_scim(res, StatusCode::OK, body);
        }
        Err(e) => render_tenant_error(res, &e),
    }
}

#[handler]
pub async fn patch_user(req: &mut Request, depot: &mut Depot, res: &mut Response) {
    let Some(caller) = caller_or_401(depot, res) else {
        return;
    };
    let id = req.param::<String>("id").unwrap_or_default();
    crate::audit::record_target(res, "scim-user", &id);
    let Some(patch) = extract_scim::<PatchOp>(req).await else {
        scim_error(
            res,
            StatusCode::BAD_REQUEST,
            Some("invalidValue"),
            "malformed body",
        );
        return;
    };
    if !patch.schemas.iter().any(|s| s == PATCH_OP_SCHEMA) {
        scim_error(
            res,
            StatusCode::BAD_REQUEST,
            Some("invalidSyntax"),
            "expected a PatchOp payload",
        );
        return;
    }
    let state = depot
        .get_typed_mut::<crate::server::ServerState>()
        .expect("ServerState not found");
    let domain = crate::utils::get_domain(req, state).unwrap_or("");
    let Some(mut tenant) = state.storage.tenant_by_domain(domain) else {
        scim_error(res, StatusCode::NOT_FOUND, None, "unknown tenant");
        return;
    };
    let Some(mut user) = resolve_path_user(&mut tenant, &id).await else {
        scim_error(res, StatusCode::NOT_FOUND, None, "Resource not found");
        return;
    };

    for op in &patch.operations {
        // G-146: `remove` is implemented (it used to be rejected despite
        // `ServiceProviderConfig` advertising patch support), and `add`
        // on a multi-valued attribute now APPENDS per RFC 7644 §3.5.2.1
        // instead of applying replace semantics.
        let op_name = op.op.to_lowercase();
        if op_name != "replace" && op_name != "add" && op_name != "remove" {
            scim_error(
                res,
                StatusCode::BAD_REQUEST,
                Some("invalidValue"),
                &format!("unsupported op '{}'", op.op),
            );
            return;
        }
        // Attribute map form: no path, value carries the attributes.
        // `remove` may omit the value entirely (drop the whole attribute
        // / every value of a multi-valued one, RFC 7644 §3.5.2.3).
        let null_value = serde_json::Value::Null;
        let attrs: Vec<(String, &serde_json::Value)> = match (&op.path, &op.value) {
            (None, Some(serde_json::Value::Object(map))) if op_name != "remove" => {
                map.iter().map(|(k, v)| (k.to_lowercase(), v)).collect()
            }
            (Some(path), Some(value)) => vec![(path.to_lowercase(), value)],
            (Some(path), None) if op_name == "remove" => {
                vec![(path.to_lowercase(), &null_value)]
            }
            _ => {
                scim_error(
                    res,
                    StatusCode::BAD_REQUEST,
                    Some("noTarget"),
                    "operation needs a path or a value object",
                );
                return;
            }
        };

        let mut single = ScimUserRequest {
            schemas: vec![],
            user_name: None,
            active: None,
            external_id: None,
            emails: vec![],
        };
        for (attr, value) in attrs {
            match attr.as_str() {
                "active" => {
                    if op_name == "remove" {
                        // Removing a singular attribute resets it to its
                        // default — accounts are active by default.
                        single.active = Some(true);
                        continue;
                    }
                    let Some(b) = value.as_bool() else {
                        scim_error(
                            res,
                            StatusCode::BAD_REQUEST,
                            Some("invalidValue"),
                            "active must be a boolean",
                        );
                        return;
                    };
                    single.active = Some(b);
                }
                "username" => {
                    if op_name == "remove" {
                        scim_error(
                            res,
                            StatusCode::BAD_REQUEST,
                            Some("invalidValue"),
                            "userName is REQUIRED and cannot be removed",
                        );
                        return;
                    }
                    let Some(s) = value.as_str() else {
                        scim_error(
                            res,
                            StatusCode::BAD_REQUEST,
                            Some("invalidValue"),
                            "userName must be a string",
                        );
                        return;
                    };
                    single.user_name = Some(s.to_string());
                }
                "externalid" => {
                    if op_name == "remove" {
                        // apply_attrs maps the empty string to a cleared
                        // externalId.
                        single.external_id = Some(String::new());
                        continue;
                    }
                    let Some(s) = value.as_str() else {
                        scim_error(
                            res,
                            StatusCode::BAD_REQUEST,
                            Some("invalidValue"),
                            "externalId must be a string",
                        );
                        return;
                    };
                    single.external_id = Some(s.to_string());
                }
                "emails" => {
                    let parsed: Vec<ScimEmailValue> = match value {
                        serde_json::Value::Null => vec![],
                        other => match serde_json::from_value(other.clone()) {
                            Ok(v) => v,
                            Err(_) => {
                                scim_error(
                                    res,
                                    StatusCode::BAD_REQUEST,
                                    Some("invalidValue"),
                                    "emails must be an array of {value}",
                                );
                                return;
                            }
                        },
                    };
                    match op_name.as_str() {
                        // §3.5.2.1: `add` to a multi-valued attribute
                        // appends — apply_attrs is attach-only, so passing
                        // the new values through merges them with the
                        // existing set instead of wiping it.
                        "add" => {
                            single.emails.extend(parsed);
                        }
                        // §3.5.2.2: `replace` swaps the whole set.
                        "replace" => {
                            let keep: std::collections::HashSet<&str> =
                                parsed.iter().map(|e| e.value.as_str()).collect();
                            let current = tenant.user_email(user.id).await.unwrap_or_default();
                            for email in current {
                                if !keep.contains(email.id.as_str()) {
                                    tenant.email_delete_for_user(user.id, &email.id).await.ok();
                                }
                            }
                            single.emails = parsed;
                        }
                        // §3.5.2.3: `remove` with a value filter drops the
                        // matching values; without one, every value.
                        _ => {
                            let current = tenant.user_email(user.id).await.unwrap_or_default();
                            if parsed.is_empty() {
                                for email in current {
                                    tenant.email_delete_for_user(user.id, &email.id).await.ok();
                                }
                            } else {
                                let drop: std::collections::HashSet<&str> =
                                    parsed.iter().map(|e| e.value.as_str()).collect();
                                for email in current {
                                    if drop.contains(email.id.as_str()) {
                                        tenant.email_delete_for_user(user.id, &email.id).await.ok();
                                    }
                                }
                            }
                        }
                    }
                }
                other => {
                    scim_error(
                        res,
                        StatusCode::BAD_REQUEST,
                        Some("invalidPath"),
                        &format!("unsupported attribute '{other}'"),
                    );
                    return;
                }
            }
        }
        user = match apply_attrs(&mut tenant, &caller, user, &single).await {
            Ok(u) => u,
            Err(e) => {
                render_tenant_error(res, &e);
                return;
            }
        };
    }

    let body = to_scim_user(&mut tenant, &user).await;
    render_scim(res, StatusCode::OK, body);
}

#[handler]
pub async fn delete_user(req: &mut Request, depot: &mut Depot, res: &mut Response) {
    let Some(caller) = caller_or_401(depot, res) else {
        return;
    };
    let id = req.param::<String>("id").unwrap_or_default();
    crate::audit::record_target_detail(res, "scim-user", &id, "delete");
    let state = depot
        .get_typed_mut::<crate::server::ServerState>()
        .expect("ServerState not found");
    let domain = crate::utils::get_domain(req, state).unwrap_or("");
    let Some(mut tenant) = state.storage.tenant_by_domain(domain) else {
        scim_error(res, StatusCode::NOT_FOUND, None, "unknown tenant");
        return;
    };
    let Some(user) = resolve_path_user(&mut tenant, &id).await else {
        scim_error(res, StatusCode::NOT_FOUND, None, "Resource not found");
        return;
    };
    // Id-keyed (credential-first): SCIM-provisioned accounts are nameless.
    match tenant.user_delete_by_id(&caller, user.id).await {
        Ok(()) => {
            res.status_code(StatusCode::NO_CONTENT);
        }
        Err(e) => render_tenant_error(res, &e),
    }
}

// ─── Router ──────────────────────────────────────────────────────────────────

pub fn router(disable_rate_limits: bool) -> Router {
    use salvo::rate_limiter::{BasicQuota, FixedGuard, MokaStore, RateLimiter};

    let limiter = || {
        RateLimiter::new(
            FixedGuard::new(),
            MokaStore::new(),
            crate::utils::JanuxIssuer,
            // G-136 enabler: see `router::quota` — test configs widen the
            // quota instead of removing the hoop.
            BasicQuota::per_minute(crate::router::quota(
                disable_rate_limits,
                RATE_LIMIT_PER_MINUTE,
            )),
        )
    };

    // Discovery documents are static and tenant-free — public per RFC 7644.
    // Everything under /Users is guarded by `protect_scim` (code tier): the
    // `scim` role's membership in the machine token is the grant.
    Router::with_path("scim/v2")
        .push(Router::with_path("ServiceProviderConfig").get(service_provider_config))
        .push(Router::with_path("Schemas").get(schemas))
        .push(Router::with_path("ResourceTypes").get(resource_types))
        .push(
            Router::with_path("Users")
                .hoop(limiter())
                .hoop(crate::verify::protect_scim)
                .get(list_users),
        )
        .push(
            Router::with_path("Users")
                .hoop(limiter())
                .hoop(crate::verify::protect_scim)
                .hoop(crate::audit::audit)
                .post(create_user),
        )
        .push(
            Router::with_path("Users/{id}")
                .hoop(limiter())
                .hoop(crate::verify::protect_scim)
                .get(get_user),
        )
        .push(
            Router::with_path("Users/{id}")
                .hoop(limiter())
                .hoop(crate::verify::protect_scim)
                .hoop(crate::audit::audit)
                .put(put_user)
                .patch(patch_user)
                .delete(delete_user),
        )
}

// ─── Tests ───────────────────────────────────────────────────────────────────

#[cfg(all(test, janux_internal_tests))]
mod tests {
    use super::*;
    use salvo::test::ResponseExt;
    use salvo::test::TestClient;
    use std::sync::LazyLock;

    const DOMAIN: &str = "localhost";

    // Revocation-store infrastructure: same pattern as oidc::tests — the
    // store's connection task must outlive every individual test runtime.
    static TEST_STORE_DIR: LazyLock<tempfile::TempDir> =
        LazyLock::new(|| tempfile::tempdir().expect("store tempdir"));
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

    /// Tenant with a signing key and a client_credentials client — the
    /// machine principal the SCIM surface runs under.
    async fn scim_test_env() -> (crate::server::ServerState, tempfile::TempDir) {
        init_revocation_store().await;
        // Signing keys are encrypted at rest (H2); the process-wide
        // encryption key is first-call-wins across test envs.
        let _ = crate::crypto::setup_encryption_key(&"0".repeat(64));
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
            tenant
                .key_create(DOMAIN, "key1")
                .await
                .expect("signing key");
            tenant
                .oauth2client_create(
                    DOMAIN,
                    "scim-client",
                    "scim-secret",
                    &[],
                    "client_credentials",
                    "",
                    "client_secret_post",
                    // The registered scope is the admin-consent step: the
                    // grant only embeds the `scim` role for clients that
                    // carry it here.
                    "scim",
                    true,
                    uuid::Uuid::now_v7(),
                )
                .await
                .expect("machine client");
            // Code tier: just the scim role is needed — the guard on the
            // route is the grant, so no policy rows are created.
            tenant
                .role_create(&bootstrap, "scim", 0)
                .await
                .expect("scim role");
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

    /// Token endpoint + SCIM surface behind one service.
    fn scim_service(state: crate::server::ServerState) -> Service {
        Service::new(
            Router::new()
                .hoop(salvo::affix_state::inject(state))
                .push(Router::with_path("token").post(crate::oidc::token))
                .push(router(false)),
        )
    }

    /// Two tenants on ONE shared database, each with a signing key and a
    /// client_credentials machine client — the H-3 probe surface (tenant
    /// resolution is by Host, so one service serves both domains).
    async fn two_tenant_scim_env() -> (crate::server::ServerState, tempfile::TempDir) {
        init_revocation_store().await;
        let _ = crate::crypto::setup_encryption_key(&"0".repeat(64));
        let tmp = tempfile::tempdir().expect("tempdir");
        let storage = crate::db::Storage::init(tmp.path())
            .await
            .expect("storage init");
        for (tenant, domain, client_id) in [
            ("tenant-a", "a.localhost", "scim-client-a"),
            ("tenant-b", "b.localhost", "scim-client-b"),
        ] {
            storage.new_tenant(tenant).await.expect("tenant");
            storage.add_domain(domain, tenant).await.expect("domain");
            let mut t = storage.tenant_by_id(tenant).expect("tenant handle");
            t.key_create(domain, "key1").await.expect("signing key");
            t.oauth2client_create(
                domain,
                client_id,
                "scim-secret",
                &[],
                "client_credentials",
                "",
                "client_secret_post",
                "scim",
                true,
                uuid::Uuid::now_v7(),
            )
            .await
            .expect("machine client");
            t.role_create(&crate::role::Caller::Bootstrap, "scim", 0)
                .await
                .expect("scim role");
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

    /// Mint the machine principal on a SPECIFIC domain's tenant.
    async fn machine_token_for(service: &Service, host: &str, client_id: &str) -> String {
        let mut res = TestClient::post("http://localhost/token")
            .add_header("Host", host, true)
            .raw_form(format!(
                "grant_type=client_credentials&client_id={client_id}&client_secret=scim-secret"
            ))
            .send(service)
            .await;
        assert_eq!(
            res.status_code,
            Some(StatusCode::OK),
            "the machine principal must mint on {host}"
        );
        let body: serde_json::Value =
            serde_json::from_str(&res.take_string().await.unwrap_or_default()).unwrap();
        body["access_token"]
            .as_str()
            .expect("access_token")
            .to_string()
    }

    /// Mint the machine principal end-to-end through the grant itself.
    async fn machine_token(service: &Service) -> String {
        let mut res = TestClient::post("http://localhost/token")
            .add_header("Host", DOMAIN, true)
            .raw_form(
                "grant_type=client_credentials&client_id=scim-client&client_secret=scim-secret",
            )
            .send(service)
            .await;
        assert_eq!(
            res.status_code,
            Some(StatusCode::OK),
            "the machine principal must mint"
        );
        let body: serde_json::Value =
            serde_json::from_str(&res.take_string().await.unwrap_or_default()).unwrap();
        body["access_token"]
            .as_str()
            .expect("access_token")
            .to_string()
    }

    /// validate_jwt reads `local_addr`, which TestClient leaves empty —
    /// build SCIM requests by hand with socket addresses (same workaround
    /// as the oidc consent tests).
    fn build(
        method: salvo::http::Method,
        uri: &str,
        bearer: Option<&str>,
        body: Option<serde_json::Value>,
    ) -> Request {
        build_with_host(DOMAIN, method, uri, bearer, body)
    }

    /// `build` with a configurable `Host` — the two-tenant probe addresses
    /// different domains through one service (tenant resolution is by Host).
    fn build_with_host(
        host: &str,
        method: salvo::http::Method,
        uri: &str,
        bearer: Option<&str>,
        body: Option<serde_json::Value>,
    ) -> Request {
        let mut req = Request::new();
        *req.method_mut() = method;
        req.set_uri(uri.parse().unwrap());
        req.headers_mut()
            .insert(salvo::http::header::HOST, host.parse().unwrap());
        if let Some(token) = bearer {
            req.headers_mut().insert(
                salvo::http::header::AUTHORIZATION,
                format!("Bearer {token}").parse().unwrap(),
            );
        }
        *req.remote_addr_mut() = "127.0.0.1:9999"
            .parse::<std::net::SocketAddr>()
            .unwrap()
            .into();
        *req.local_addr_mut() = "127.0.0.1:8080"
            .parse::<std::net::SocketAddr>()
            .unwrap()
            .into();
        if let Some(body) = body {
            req.headers_mut().insert(
                salvo::http::header::CONTENT_TYPE,
                "application/scim+json".parse().unwrap(),
            );
            *req.body_mut() = salvo::http::ReqBody::from(serde_json::to_string(&body).unwrap());
        }
        req
    }

    async fn scim_json(res: &mut salvo::Response) -> serde_json::Value {
        serde_json::from_str(&res.take_string().await.unwrap_or_default()).unwrap()
    }

    /// G-145 + D5/D6: `userName` is case-insensitive end-to-end (RFC 7644
    /// §5, §7.8). The email-shaped userName attaches as the folded anchor
    /// credential (G-105 case-fold), the emitted label is the derivation, and
    /// the filter resolves through the chain — so `eq "Admin"` finds the
    /// `admin` user in any case (historic bug: the old parser lowercased the
    /// filter VALUE and matched case-sensitively, which never found anything).
    #[tokio::test]
    async fn scim_user_name_is_case_insensitive() {
        let (state, _tmp) = scim_test_env().await;
        let service = scim_service(state);
        let token = machine_token(&service).await;
        let bearer = Some(token.as_str());

        let mut res = service
            .handle(build(
                salvo::http::Method::POST,
                "http://localhost/scim/v2/Users",
                bearer,
                Some(serde_json::json!({
                    "schemas": [USER_SCHEMA],
                    "userName": "MixedCase@Example.COM",
                    "active": true
                })),
            ))
            .await;
        assert_eq!(res.status_code, Some(StatusCode::CREATED));
        let created = scim_json(&mut res).await;
        assert_eq!(
            created["userName"], "mixedcase@example.com",
            "create attaches the folded userName as the verified anchor (D6) — the derived label is the folded form"
        );

        for queried in [
            "MixedCase@Example.COM",
            "mixedcase@example.com",
            "MIXEDCASE@EXAMPLE.COM",
        ] {
            let raw_filter = format!("userName eq \"{queried}\"");
            let filter = urlencoding::encode(&raw_filter);
            let mut res = service
                .handle(build(
                    salvo::http::Method::GET,
                    &format!("http://localhost/scim/v2/Users?filter={filter}"),
                    bearer,
                    None,
                ))
                .await;
            assert_eq!(res.status_code, Some(StatusCode::OK), "{queried}");
            let page = scim_json(&mut res).await;
            assert_eq!(
                page["totalResults"], 1,
                "filter {queried} must resolve the folded user: {page}"
            );
        }
    }
    #[tokio::test]
    async fn g145_case_fold_is_cross_surface() {
        // Canonicalization lives at the store, not at a boundary. The admin
        // console creates through `Tenant::user_create` -- the same choke point
        // SCIM uses -- so it folds case identically, and `Tenant::user` then
        // resolves the identity regardless of the presented case.
        let (state, _tmp) = scim_test_env().await;
        let mut tenant = state.storage.tenant_by_domain(DOMAIN).expect("tenant");
        let created = tenant.user_create("MixedCase@Example.com").await;
        let user = match created {
            Ok(u) => u,
            Err(e) => panic!("{e}"),
        };
        assert_eq!(
            user.external_id.as_deref().unwrap_or(""),
            "mixedcase@example.com",
            "fixture user_create folds case like the old canonical-name path"
        );
        for queried in [
            "MixedCase@Example.com",
            "MIXEDCASE@EXAMPLE.COM",
            "miXeDCase@EXaMpLe.CoM",
        ] {
            match tenant.user(queried).await {
                Ok(found) => assert_eq!(
                    found.external_id.as_deref().unwrap_or(""),
                    "mixedcase@example.com",
                    "case-insensitive lookup {queried} resolves the folded user"
                ),
                Err(_) => panic!("lookup {queried} failed"),
            }
        }
    }

    /// G-146: PATCH `add` APPENDS to a multi-valued attribute and
    /// `remove` is implemented (RFC 7644 §3.5.2) — the old replace-only
    /// behavior silently wiped addresses a compliant IdP added
    /// incrementally, and rejected `remove` despite
    /// ServiceProviderConfig advertising patch support.
    #[tokio::test]
    async fn scim_patch_add_appends_and_remove_drops() {
        let (state, _tmp) = scim_test_env().await;
        let service = scim_service(state);
        let token = machine_token(&service).await;
        let bearer = Some(token.as_str());

        let mut res = service
            .handle(build(
                salvo::http::Method::POST,
                "http://localhost/scim/v2/Users",
                bearer,
                Some(serde_json::json!({
                    "schemas": [USER_SCHEMA],
                    "userName": "patchy",
                    "active": true,
                    "emails": [{"value": "a@x.com"}]
                })),
            ))
            .await;
        assert_eq!(res.status_code, Some(StatusCode::CREATED));
        let id = scim_json(&mut res).await["id"]
            .as_str()
            .expect("id")
            .to_string();

        async fn get_emails(service: &Service, bearer: Option<&str>, id: &str) -> Vec<String> {
            let mut res = service
                .handle(build(
                    salvo::http::Method::GET,
                    &format!("http://localhost/scim/v2/Users/{id}"),
                    bearer,
                    None,
                ))
                .await;
            assert_eq!(res.status_code, Some(StatusCode::OK));
            let user = scim_json(&mut res).await;
            user["emails"]
                .as_array()
                .map(|es| {
                    es.iter()
                        .filter_map(|e| e["value"].as_str().map(str::to_string))
                        .collect::<Vec<_>>()
                })
                .unwrap_or_default()
        }

        // add APPENDS: both addresses present.
        let res = service
            .handle(build(
                salvo::http::Method::PATCH,
                &format!("http://localhost/scim/v2/Users/{id}"),
                bearer,
                Some(serde_json::json!({
                    "schemas": [PATCH_OP_SCHEMA],
                    "Operations": [{"op": "add", "path": "emails", "value": [{"value": "b@x.com"}]}]
                })),
            ))
            .await;
        assert_eq!(
            res.status_code,
            Some(StatusCode::OK),
            "add must be accepted"
        );
        let emails = get_emails(&service, bearer, &id).await;
        assert!(
            emails.contains(&"a@x.com".to_string()) && emails.contains(&"b@x.com".to_string()),
            "add appends without wiping: {emails:?}"
        );

        // remove with a value filter drops just that value.
        let res = service
            .handle(build(
                salvo::http::Method::PATCH,
                &format!("http://localhost/scim/v2/Users/{id}"),
                bearer,
                Some(serde_json::json!({
                    "schemas": [PATCH_OP_SCHEMA],
                    "Operations": [{"op": "remove", "path": "emails", "value": [{"value": "b@x.com"}]}]
                })),
            ))
            .await;
        assert_eq!(
            res.status_code,
            Some(StatusCode::OK),
            "remove must be accepted"
        );
        let emails = get_emails(&service, bearer, &id).await;
        assert_eq!(emails, vec!["a@x.com".to_string()], "{emails:?}");

        // remove without a value drops every value.
        let res = service
            .handle(build(
                salvo::http::Method::PATCH,
                &format!("http://localhost/scim/v2/Users/{id}"),
                bearer,
                Some(serde_json::json!({
                    "schemas": [PATCH_OP_SCHEMA],
                    "Operations": [{"op": "remove", "path": "emails"}]
                })),
            ))
            .await;
        assert_eq!(res.status_code, Some(StatusCode::OK));
        let emails = get_emails(&service, bearer, &id).await;
        assert!(emails.is_empty(), "remove-all: {emails:?}");
    }

    /// G-144: the unfiltered list is DB-paginated with `totalResults`
    /// from a COUNT — pages are disjoint slices of a stable order and the
    /// table is never materialized whole.
    #[tokio::test]
    async fn scim_list_paginates_with_total_results() {
        let (state, _tmp) = scim_test_env().await;
        let service = scim_service(state);
        let token = machine_token(&service).await;
        let bearer = Some(token.as_str());

        for name in ["page-u1", "page-u2", "page-u3"] {
            let res = service
                .handle(build(
                    salvo::http::Method::POST,
                    "http://localhost/scim/v2/Users",
                    bearer,
                    Some(serde_json::json!({
                        "schemas": [USER_SCHEMA],
                        "userName": name,
                        "active": true
                    })),
                ))
                .await;
            assert_eq!(res.status_code, Some(StatusCode::CREATED), "{name}");
        }

        async fn list(service: &Service, bearer: Option<&str>, query: &str) -> serde_json::Value {
            let mut res = service
                .handle(build(
                    salvo::http::Method::GET,
                    &format!("http://localhost/scim/v2/Users?{query}"),
                    bearer,
                    None,
                ))
                .await;
            assert_eq!(res.status_code, Some(StatusCode::OK));
            scim_json(&mut res).await
        }

        let page1 = list(&service, bearer, "count=2&startIndex=1").await;
        assert!(
            page1["totalResults"].as_u64().expect("count") >= 3,
            "totalResults comes from a COUNT: {page1}"
        );
        assert_eq!(page1["itemsPerPage"], 2);
        assert_eq!(page1["startIndex"], 1);
        let ids1: Vec<String> = page1["Resources"]
            .as_array()
            .expect("page items")
            .iter()
            .map(|u| u["id"].as_str().unwrap_or_default().to_string())
            .collect();

        let page2 = list(&service, bearer, "count=2&startIndex=3").await;
        let ids2: Vec<String> = page2["Resources"]
            .as_array()
            .expect("page items")
            .iter()
            .map(|u| u["id"].as_str().unwrap_or_default().to_string())
            .collect();
        assert!(
            ids1.iter().all(|id| !ids2.contains(id)),
            "pages are disjoint: {ids1:?} vs {ids2:?}"
        );
    }

    #[tokio::test]
    async fn discovery_is_public_and_speaks_scim() {
        let (state, _tmp) = scim_test_env().await;
        let service = scim_service(state);

        let mut res = TestClient::get("http://localhost/scim/v2/ServiceProviderConfig")
            .add_header("Host", DOMAIN, true)
            .send(&service)
            .await;
        assert_eq!(res.status_code, Some(StatusCode::OK));
        let body = scim_json(&mut res).await;
        assert_eq!(body["patch"]["supported"], true);
        assert_eq!(body["filter"]["supported"], true);
        assert_eq!(body["bulk"]["supported"], false);
    }

    #[tokio::test]
    async fn users_surface_requires_a_token() {
        let (state, _tmp) = scim_test_env().await;
        let service = scim_service(state);

        let res = service
            .handle(build(
                salvo::http::Method::GET,
                "http://localhost/scim/v2/Users",
                None,
                None,
            ))
            .await;
        assert_eq!(res.status_code, Some(StatusCode::UNAUTHORIZED));
    }

    /// End-to-end lifecycle against the DERIVED identity (D5/D6): the wire
    /// `userName` is required and emitted as a derived view — an email-shaped
    /// userName attaches a VERIFIED anchor credential (the label the oldest-
    /// credential derivation picks), the credential PK (not a name constraint)
    /// is the duplicate guard, filters resolve through the chain in any case,
    /// and a userName replace is a no-op.
    #[tokio::test]
    async fn scim_user_lifecycle_end_to_end() {
        let _gate = crate::test_gate::store().await;
        let (state, _tmp) = scim_test_env().await;
        let probe = state.clone();
        let service = scim_service(state);
        let token = machine_token(&service).await;
        let bearer = Some(token.as_str());

        // Create: an email-shaped userName attaches a VERIFIED anchor
        // credential (D6); the body's extra address stays unverified (M3).
        let mut res = service
            .handle(build(
                salvo::http::Method::POST,
                "http://localhost/scim/v2/Users",
                bearer,
                Some(serde_json::json!({
                    "schemas": [USER_SCHEMA],
                    "userName": "jdoe@example.com",
                    "active": true,
                    "externalId": "ext-1",
                    "emails": [{"value": "jdoe-work@example.com", "primary": true}]
                })),
            ))
            .await;
        assert_eq!(res.status_code, Some(StatusCode::CREATED));
        let created = scim_json(&mut res).await;
        let id = created["id"].as_str().expect("id").to_string();
        assert!(uuid::Uuid::try_parse(&id).is_ok(), "SCIM id is the uuid");
        // D5: the emitted userName is the DERIVED label — the anchor (the
        // oldest credential) equals the requested userName.
        assert_eq!(created["userName"], "jdoe@example.com");
        assert_eq!(created["externalId"], "ext-1");
        let emitted: Vec<&str> = created["emails"]
            .as_array()
            .expect("emails")
            .iter()
            .filter_map(|e| e["value"].as_str())
            .collect();
        assert!(
            emitted.contains(&"jdoe@example.com") && emitted.contains(&"jdoe-work@example.com"),
            "both the anchor and the listed address are present: {emitted:?}"
        );

        // Provenance (D6 + M3): the anchor is VERIFIED — the admin-trusted
        // machine token vouches for it — while the list-supplied address is
        // admin-asserted and stays unverified until a ceremony converges it.
        // The account itself is NAMELESS: userName lives only in the derivation.
        {
            let mut tenant = probe.storage.tenant_by_domain(DOMAIN).expect("tenant");
            let user = tenant
                .user_by_id(uuid::Uuid::parse_str(&id).expect("id uuid"))
                .await
                .expect("user");
            let emails = tenant.all_emails_for_user(user.id).await.expect("emails");
            let anchor = emails
                .iter()
                .find(|e| e.id == "jdoe@example.com")
                .expect("anchor email");
            assert!(
                anchor.verified,
                "the D6 anchor is proven by the admin-trusted machine token"
            );
            let work = emails
                .iter()
                .find(|e| e.id == "jdoe-work@example.com")
                .expect("listed email");
            assert!(
                !work.verified,
                "SCIM-listed emails must not assert verification"
            );
        }

        // Duplicate userName -> 409 uniqueness: the credential PK is the
        // duplicate guard, and the fresh identity is rolled back with it.
        let mut res = service
            .handle(build(
                salvo::http::Method::POST,
                "http://localhost/scim/v2/Users",
                bearer,
                Some(serde_json::json!({ "userName": "jdoe@example.com" })),
            ))
            .await;
        assert_eq!(res.status_code, Some(StatusCode::CONFLICT));
        assert_eq!(scim_json(&mut res).await["scimType"], "uniqueness");

        // Get by id.
        let mut res = service
            .handle(build(
                salvo::http::Method::GET,
                &format!("http://localhost/scim/v2/Users/{id}"),
                bearer,
                None,
            ))
            .await;
        assert_eq!(res.status_code, Some(StatusCode::OK));
        assert_eq!(scim_json(&mut res).await["userName"], "jdoe@example.com");

        // Filter resolves through the credential chain (D5) — in ANY case.
        for queried in ["jdoe@example.com", "JDOE@EXAMPLE.COM"] {
            let raw_filter = format!("userName eq \"{queried}\"");
            let filter = urlencoding::encode(&raw_filter);
            let mut res = service
                .handle(build(
                    salvo::http::Method::GET,
                    &format!("http://localhost/scim/v2/Users?filter={filter}"),
                    bearer,
                    None,
                ))
                .await;
            assert_eq!(res.status_code, Some(StatusCode::OK), "{queried}");
            let list = scim_json(&mut res).await;
            assert_eq!(list["totalResults"], 1, "filter {queried}: {list}");
            assert_eq!(list["Resources"][0]["userName"], "jdoe@example.com");
        }

        // Unsupported filter -> 400 invalidFilter.
        let mut res = service
            .handle(build(
                salvo::http::Method::GET,
                "http://localhost/scim/v2/Users?filter=emails%20eq%20%22x%22",
                bearer,
                None,
            ))
            .await;
        assert_eq!(res.status_code, Some(StatusCode::BAD_REQUEST));
        assert_eq!(scim_json(&mut res).await["scimType"], "invalidFilter");

        // PATCH deactivate — id-keyed: the account is nameless.
        let mut res = service
            .handle(build(
                salvo::http::Method::PATCH,
                &format!("http://localhost/scim/v2/Users/{id}"),
                bearer,
                Some(serde_json::json!({
                    "schemas": [PATCH_OP_SCHEMA],
                    "operations": [{"op": "replace", "path": "active", "value": false}]
                })),
            ))
            .await;
        assert_eq!(res.status_code, Some(StatusCode::OK));
        assert_eq!(scim_json(&mut res).await["active"], false);

        // PATCH userName replace is a NO-OP (D5: derived view, readOnly on
        // the wire) — the emitted label tracks the credential chain, and the
        // resource id survives untouched.
        let mut res = service
            .handle(build(
                salvo::http::Method::PATCH,
                &format!("http://localhost/scim/v2/Users/{id}"),
                bearer,
                Some(serde_json::json!({
                    "schemas": [PATCH_OP_SCHEMA],
                    "operations": [{"op": "replace", "path": "userName", "value": "jdorian"}]
                })),
            ))
            .await;
        assert_eq!(res.status_code, Some(StatusCode::OK));
        let renamed = scim_json(&mut res).await;
        assert_eq!(
            renamed["userName"], "jdoe@example.com",
            "userName is derived — a replace cannot rename it"
        );
        assert_eq!(renamed["id"], id);

        // Delete -> 204, then 404.
        let res = service
            .handle(build(
                salvo::http::Method::DELETE,
                &format!("http://localhost/scim/v2/Users/{id}"),
                bearer,
                None,
            ))
            .await;
        assert_eq!(res.status_code, Some(StatusCode::NO_CONTENT));
        let res = service
            .handle(build(
                salvo::http::Method::GET,
                &format!("http://localhost/scim/v2/Users/{id}"),
                bearer,
                None,
            ))
            .await;
        assert_eq!(res.status_code, Some(StatusCode::NOT_FOUND));
    }

    /// D6: a NON-email-shaped userName yields a UUID-only account — the
    /// emitted label is the UUID until a real credential attaches; attaching
    /// one through the emails list moves the derived label to it. There is
    /// no name-uniqueness guard any more: the credential PK is the guard.
    #[tokio::test]
    async fn scim_non_email_user_name_is_uuid_anchored() {
        let (state, _tmp) = scim_test_env().await;
        let service = scim_service(state);
        let token = machine_token(&service).await;
        let bearer = Some(token.as_str());

        let mut res = service
            .handle(build(
                salvo::http::Method::POST,
                "http://localhost/scim/v2/Users",
                bearer,
                Some(serde_json::json!({
                    "schemas": [USER_SCHEMA],
                    "userName": "jdoe",
                    "active": true
                })),
            ))
            .await;
        assert_eq!(res.status_code, Some(StatusCode::CREATED));
        let created = scim_json(&mut res).await;
        let id = created["id"].as_str().expect("id").to_string();
        let label = created["userName"].as_str().expect("userName").to_string();
        assert_ne!(label, "jdoe", "the wire name is never stored");
        assert!(
            uuid::Uuid::parse_str(&label).is_ok(),
            "a credential-less account is UUID-anchored: {label}"
        );

        // Attach a real credential: the derived label follows the chain.
        let res = service
            .handle(build(
                salvo::http::Method::PATCH,
                &format!("http://localhost/scim/v2/Users/{id}"),
                bearer,
                Some(serde_json::json!({
                    "schemas": [PATCH_OP_SCHEMA],
                    "Operations": [{"op": "add", "path": "emails", "value": [{"value": "jdoe2@example.com"}]}]
                })),
            ))
            .await;
        assert_eq!(res.status_code, Some(StatusCode::OK));
        let mut res = service
            .handle(build(
                salvo::http::Method::GET,
                &format!("http://localhost/scim/v2/Users/{id}"),
                bearer,
                None,
            ))
            .await;
        assert_eq!(res.status_code, Some(StatusCode::OK));
        assert_eq!(
            scim_json(&mut res).await["userName"],
            "jdoe2@example.com",
            "the derived label tracks the attached credential"
        );
    }

    /// RBAC: a session without the `scim` role gets default-deny, even on
    /// a path the scim policies cover.
    #[tokio::test]
    async fn non_scim_sessions_are_denied() {
        let (state, _tmp) = scim_test_env().await;
        {
            let mut tenant = state.storage.tenant_by_domain(DOMAIN).expect("tenant");
            let bootstrap = crate::role::Caller::Bootstrap;
            tenant.user_create("mallory").await.expect("user");
            tenant
                .role_create(&bootstrap, "user", 0)
                .await
                .expect("role");
            tenant
                .user_add_role(&bootstrap, "mallory", "user")
                .await
                .expect("grant");
        }
        let service = scim_service(state.clone());

        let token = {
            let mut tenant = state.storage.tenant_by_domain(DOMAIN).expect("tenant");
            tenant
                .authenticate_jwt(
                    &std::collections::HashSet::new(),
                    "http://localhost",
                    DOMAIN,
                    "mallory",
                    15,
                )
                .await
                .expect("session token")
        };

        let res = service
            .handle(build(
                salvo::http::Method::GET,
                "http://localhost/scim/v2/Users",
                Some(&token),
                None,
            ))
            .await;
        assert_eq!(
            res.status_code,
            Some(StatusCode::FORBIDDEN),
            "default-deny: a VALID `user`-role session is authenticated-but-forbidden (403, G-28) — 401 stays reserved for missing/invalid credentials"
        );
    }

    /// H-3: the SCIM `{id}` UUID path is tenant-scoped — tenant A's machine
    /// token addressing tenant B's user UUID 404s on GET/PUT/PATCH/DELETE.
    /// Before the fix `user_by_id` was the GLOBAL PK, so any leaked UUID
    /// became full cross-tenant authority: read the profile, deactivate,
    /// squat `externalId`, attach emails (→ magic-link session as the victim
    /// on the attacker's tenant). UUIDs are unguessable but never secret.
    #[tokio::test]
    async fn scim_uuid_path_is_tenant_scoped() {
        let (state, _tmp) = two_tenant_scim_env().await;
        let service = scim_service(state.clone());
        let token_a = machine_token_for(&service, "a.localhost", "scim-client-a").await;
        let bearer = Some(token_a.as_str());

        // Tenant B owns a user; capture its UUID directly.
        let victim_b = {
            let mut b = state.storage.tenant_by_id("tenant-b").expect("b");
            b.user_create_external(Some("emp-b"), true)
                .await
                .expect("victim")
        };

        // Every verb against the foreign UUID: 404, and nothing applied.
        for (method, body) in [
            (
                salvo::http::Method::GET,
                None::<serde_json::Value>,
            ),
            (
                salvo::http::Method::PUT,
                Some(serde_json::json!({
                    "schemas": [USER_SCHEMA],
                    "userName": "squat@evil.local",
                    "externalId": "squat",
                    "active": false,
                    "emails": [{"value": "attacker@evil.local"}]
                })),
            ),
            (
                salvo::http::Method::PATCH,
                Some(serde_json::json!({
                    "schemas": [PATCH_OP_SCHEMA],
                    "Operations": [{"op": "replace", "path": "active", "value": false}]
                })),
            ),
            (salvo::http::Method::DELETE, None),
        ] {
            let res = service
                .handle(build_with_host(
                    "a.localhost",
                    method.clone(),
                    &format!("http://a.localhost/scim/v2/Users/{}", victim_b.id),
                    bearer,
                    body,
                ))
                .await;
            assert_eq!(
                res.status_code,
                Some(StatusCode::NOT_FOUND),
                "{method} on a foreign-tenant UUID must be a 404"
            );
        }

        // Tenant B's user survives untouched: active, same join key, no
        // squatted id, no attacker email.
        {
            let mut b = state.storage.tenant_by_id("tenant-b").expect("b");
            let v = b.user_by_id(victim_b.id).await.expect("victim survives");
            assert!(v.active, "victim must stay active");
            assert_eq!(v.external_id.as_deref(), Some("emp-b"));
            assert!(b.user_by_external_id("squat").await.is_err());
            assert!(b.user_by_email("attacker@evil.local").await.is_err());
        }

        // Sanity: the same token still addresses its OWN tenant's users.
        let res = service
            .handle(build_with_host(
                "a.localhost",
                salvo::http::Method::POST,
                "http://a.localhost/scim/v2/Users",
                bearer,
                Some(serde_json::json!({
                    "schemas": [USER_SCHEMA],
                    "userName": "own-a",
                    "active": true
                })),
            ))
            .await;
        assert_eq!(res.status_code, Some(StatusCode::CREATED));
    }

    /// H-1: `externalId` is server-unique within the tenant — a PUT squatting
    /// an id another account already holds 409s with `uniqueness` (before the
    /// fix the replace path wrote through the funnel with NO check at all,
    /// making identifier squatting deterministic and breaking seed
    /// idempotency). The original claimant keeps the id.
    #[tokio::test]
    async fn scim_external_id_squat_refused() {
        let (state, _tmp) = scim_test_env().await;
        let service = scim_service(state.clone());
        let token = machine_token(&service).await;
        let bearer = Some(token.as_str());

        // User X holds "ext-taken".
        let mut res = service
            .handle(build(
                salvo::http::Method::POST,
                "http://localhost/scim/v2/Users",
                bearer,
                Some(serde_json::json!({
                    "schemas": [USER_SCHEMA],
                    "userName": "holder@x.local",
                    "externalId": "ext-taken"
                })),
            ))
            .await;
        assert_eq!(res.status_code, Some(StatusCode::CREATED));
        let x_id = scim_json(&mut res).await["id"]
            .as_str()
            .expect("id")
            .to_string();

        // User Y (no external id) tries to squat it via PUT.
        let mut res = service
            .handle(build(
                salvo::http::Method::POST,
                "http://localhost/scim/v2/Users",
                bearer,
                Some(serde_json::json!({
                    "schemas": [USER_SCHEMA],
                    "userName": "squat@y.local"
                })),
            ))
            .await;
        assert_eq!(res.status_code, Some(StatusCode::CREATED));
        let y_id = scim_json(&mut res).await["id"]
            .as_str()
            .expect("id")
            .to_string();

        let mut res = service
            .handle(build(
                salvo::http::Method::PUT,
                &format!("http://localhost/scim/v2/Users/{y_id}"),
                bearer,
                Some(serde_json::json!({
                    "schemas": [USER_SCHEMA],
                    "userName": "squat@y.local",
                    "externalId": "ext-taken"
                })),
            ))
            .await;
        assert_eq!(res.status_code, Some(StatusCode::CONFLICT));
        assert_eq!(scim_json(&mut res).await["scimType"], "uniqueness");

        // X still holds the id; Y never got it.
        {
            let mut tenant = state.storage.tenant_by_domain(DOMAIN).expect("tenant");
            let x = tenant
                .user_by_id(uuid::Uuid::parse_str(&x_id).expect("uuid"))
                .await
                .expect("x");
            assert_eq!(x.external_id.as_deref(), Some("ext-taken"));
            let y = tenant
                .user_by_id(uuid::Uuid::parse_str(&y_id).expect("uuid"))
                .await
                .expect("y");
            assert_eq!(y.external_id, None, "the squat never landed");
            assert_eq!(
                tenant.user_by_external_id("ext-taken")
                    .await
                    .expect("x resolves")
                    .id,
                x.id
            );
        }
    }
}
