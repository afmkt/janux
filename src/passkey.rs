use crate::cache::EphemCache;
use crate::db::{AuthType, JwtVerify, Tenant};
use crate::domain::Domain;
use crate::server::ServerState;
use crate::user::User;
use crate::utils::{ApiProblem, ApiResponse};
use anyhow::Result;
use base64::Engine as _;
use salvo::prelude::*;
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::sync::LazyLock;
use toasty::*;
use url::Url;
use webauthn_rs::prelude::{self as pk, RequestChallengeResponse};
// ─── Database Models ────────────────────────────────────────────────────────

/// Primary passkey credential with realm support.
#[derive(Debug, toasty::Model, Clone)]
pub struct Passkey {
    #[key]
    pub id: String,

    #[index]
    pub user_id: uuid::Uuid,

    #[index]
    pub domain_id: String,

    #[index]
    pub active: bool,

    pub credential: Vec<u8>,

    #[index]
    pub public_key: String,

    #[auto]
    pub created_at: jiff::Timestamp,
    #[auto]
    pub updated_at: jiff::Timestamp,

    #[belongs_to(key = user_id, references = id)]
    pub user: Deferred<User>,

    #[belongs_to(key = domain_id, references = id)]
    pub domain: Deferred<Domain>,
}

impl Passkey {
    pub fn get_passkey(&self) -> Result<pk::Passkey> {
        serde_json::from_slice::<pk::Passkey>(&self.credential).map_err(Into::into)
    }
    pub fn cred_id(credential: &[u8]) -> Result<String> {
        let passkey = serde_json::from_slice::<pk::Passkey>(credential)?;
        let cred_id_bytes = passkey.cred_id();
        Ok(base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(cred_id_bytes))
    }
}

// ─── Tenant Methods ─────────────────────────────────────────────────────────

impl Tenant {
    /// Create a passkey credential record.
    ///
    /// Legacy name-based entry: resolve, then attach by id. Credential-first
    /// callers hold the user already (a fresh nameless signup or a session's
    /// own user) and call [`passkey_create_for_user`] directly.
    #[cfg(all(test, janux_internal_tests))]
    #[allow(dead_code)] // fixture: not exercised by every target's tests
    pub async fn passkey_create(
        &mut self,
        user: &str,
        domain: &str,
        credential: Vec<u8>,
        public_key_str: String,
    ) -> Result<Passkey> {
        // Test fixture: resolve by external join key, then create by id.
        let user = self.user(user).await?;
        self.passkey_create_for_user(user.id, domain, credential, public_key_str)
            .await
    }

    /// UUID-keyed core (credential-first): attaches the credential to the
    /// user with the given id. The `cred_id` PK is the duplicate guard —
    /// with stored names gone, a re-registered credential fails here instead
    /// of on a name-uniqueness constraint.
    pub async fn passkey_create_for_user(
        &mut self,
        user_id: uuid::Uuid,
        domain: &str,
        credential: Vec<u8>,
        public_key_str: String,
    ) -> Result<Passkey> {
        toasty::create!(Passkey {
            id: Passkey::cred_id(&credential)?,
            user_id,
            domain_id: domain.to_string(),
            active: true,
            credential,
            public_key: public_key_str,
        })
        .exec(&mut self.database)
        .await
        .map_err(Into::into)
    }
    #[cfg(all(test, janux_internal_tests))]
    #[allow(dead_code)] // fixture: not exercised by every target's tests
    pub async fn active_passkey(
        &mut self,
        user: Option<&str>,
        domain: Option<&str>,
    ) -> Result<Vec<Passkey>> {
        match self.passkey(user, domain).await {
            Ok(ps) => Ok(ps.into_iter().filter(|p| p.active).collect()),
            Err(e) => Err(e),
        }
    }
    /// Test fixture: list passkeys by external join key (optionally scoped
    /// to realm). Production callers hold the user and use the id-keyed
    /// cores — credential-first (D1).
    #[cfg(all(test, janux_internal_tests))]
    #[allow(dead_code)] // fixture: not exercised by every target's tests
    pub async fn passkey(
        &mut self,
        user: Option<&str>,
        domain: Option<&str>,
    ) -> Result<Vec<Passkey>> {
        let uid = match user {
            Some(name) => Some(self.user(name).await?.id),
            None => None,
        };
        // Shared-DB scoping: Passkey carries no tenant_id column. A user or
        // domain filter is always tenant-scoped (a user/domain belongs to one
        // tenant); the unfiltered (None, None) case would list EVERY tenant's
        // passkeys, so it is refused (mirrors Totp::totps_page).
        if uid.is_none() && domain.is_none() {
            return Err(anyhow::anyhow!(
                "passkey listing requires a user or domain filter"
            ));
        }
        match (uid, domain) {
            (Some(uid), Some(rid)) => Passkey::filter(
                Passkey::fields()
                    .user_id()
                    .eq(uid)
                    .and(Passkey::fields().domain_id().eq(rid)),
            )
            .exec(&mut self.database),
            (Some(uid), None) => {
                Passkey::filter(Passkey::fields().user_id().eq(uid)).exec(&mut self.database)
            }
            (None, Some(rid)) => {
                Passkey::filter(Passkey::fields().domain_id().eq(rid)).exec(&mut self.database)
            }
            (None, None) => unreachable!("guarded above: unfiltered listing is refused"),
        }
        .await
        .map_err(Into::into)
    }

    /// Every passkey belonging to one user (by `User.id`), across all of that
    /// user's domains. Shared-DB safe: `user_id` is globally unique and
    /// belongs to exactly one tenant, so this can never cross tenants. Used by
    /// the tenant dump where the unfiltered `passkey(None, None)` is refused.
    pub async fn passkeys_for_user_id(&mut self, user_id: uuid::Uuid) -> Result<Vec<Passkey>> {
        Passkey::filter(Passkey::fields().user_id().eq(user_id))
            .exec(&mut self.database)
            .await
            .map_err(Into::into)
    }

    /// Test fixture: deactivate by external join key. Production callers
    /// hold the user and call [`deactivate_passkeys_for_user_id`](Self::deactivate_passkeys_for_user_id).
    #[cfg(all(test, janux_internal_tests))]
    #[allow(dead_code)] // fixture: not exercised by every target's tests
    pub async fn deactivate_passkeys(&mut self, user: &str, domain: &str) -> Result<()> {
        let user = self.user(user).await?;
        self.deactivate_passkeys_for_user_id(user.id, domain).await
    }

    /// UUID-keyed core (credential-first): deactivates by id — works for
    /// nameless accounts, never touches another user's credentials.
    pub async fn deactivate_passkeys_for_user_id(
        &mut self,
        user_id: uuid::Uuid,
        domain: &str,
    ) -> Result<()> {
        toasty::update!(Passkey::filter(
            Passkey::fields()
                .user_id()
                .eq(user_id)
                .and(Passkey::fields().domain_id().eq(domain))
        ) { active: false })
        .exec(&mut self.database)
        .await
        .map(|_| ())
        .map_err(Into::into)
    }
}

static WEBAUTHN_CACHE: LazyLock<EphemCache<String, pk::Webauthn>> =
    LazyLock::new(|| EphemCache::new("webauthn_cache", None));

async fn build_webauthn(domain: &str, origin: &str) -> Result<pk::Webauthn> {
    let cache_key = format!("{}|{}", domain, origin);
    if let Some(tmp) = WEBAUTHN_CACHE.get(&cache_key).await {
        return Ok(tmp);
    }
    // The origin MUST be exactly the URL clients reach this server at
    // (`<scheme>://<host>[:port]`, i.e. the issuer): WebAuthn verifies the
    // browser's `collectedClientData.origin` by exact match, and browsers
    // include the scheme and any non-default port. Hardcoding `https` or
    // dropping the port breaks every ceremony on http dev origins
    // (`http://localhost:8080` is a browser secure context) and on
    // non-default ports.
    let origin_url = Url::parse(origin)?;
    let webauthn = pk::WebauthnBuilder::new(domain, &origin_url)
        .map_err(|e| anyhow::anyhow!("Invalid WebAuthN configuration: {}", e))?;

    let ret = webauthn.rp_name("Passkey").build().map_err(Into::into);
    if let Ok(tmp) = ret {
        let cached = (*WEBAUTHN_CACHE).get_or_insert(cache_key, tmp).await;
        Ok(cached)
    } else {
        ret
    }
}

// ─── Registration Flow Helpers ──────────────────────────────────────────────

/// Challenge-cache key. The `token` is a random per-flow UUID handed to the
/// client with the challenge and echoed back at `verify` time. Keying
/// by username (the old `uuid_v5(username)` scheme) let an attacker who can
/// reach the unauthenticated login endpoint start a flow for a victim and
/// block the victim's own flow for the whole 600 s TTL ("Duplicated
/// request"); a random key is unguessable and collisions are impossible.
#[derive(Clone, Hash, Eq, PartialEq)]
struct PasskeyCacheKey {
    domain: String,
    token: uuid::Uuid,
}

#[derive(Clone)]
struct PasskeyCacheRegistrationValue {
    state: pk::PasskeyRegistration,
    /// The username this registration challenge was issued for. `verify`
    /// must present the same username: without this binding an attacker can
    /// start a ceremony for one identity and cash the flow token in to
    /// persist the credential under a different user (the same takeover the
    /// login cache's `username` already prevents).
    username: String,
}

static PASSKEY_CACHE: LazyLock<EphemCache<PasskeyCacheKey, PasskeyCacheRegistrationValue>> =
    LazyLock::new(|| EphemCache::new("passkey_session", Some(600)));

async fn start_passkey_registration(
    domain: &str,
    origin: &str,
    username: &str,
    existing: &[pk::Passkey],
) -> Result<(pk::CreationChallengeResponse, uuid::Uuid)> {
    let webauthn = build_webauthn(domain, origin).await?;
    let user_uuid = uuid::Uuid::new_v5(&uuid::Uuid::NAMESPACE_DNS, username.as_bytes());
    let token = uuid::Uuid::new_v4();
    let key = PasskeyCacheKey {
        domain: domain.to_string(),
        token,
    };
    // tell the authenticator which credentials already exist so it
    // refuses to re-register one of them (imported/stale credentials would
    // otherwise duplicate or shadow the stored ones).
    let exclude_credentials = if existing.is_empty() {
        None
    } else {
        Some(existing.iter().map(|c| c.cred_id().clone()).collect())
    };
    match webauthn.start_passkey_registration(user_uuid, username, username, exclude_credentials) {
        Ok((challenge_opts, reg_state)) => {
            PASSKEY_CACHE
                .insert(
                    key,
                    PasskeyCacheRegistrationValue {
                        state: reg_state,
                        username: username.to_string(),
                    },
                )
                .await
                .map_err(|e| anyhow::anyhow!("{}", e))?;

            Ok((challenge_opts, token))
        }
        Err(e) => Err(anyhow::anyhow!("Passkey registration start failed: {}", e)),
    }
}

async fn finish_passkey_registration(
    domain: &str,
    origin: &str,
    token: uuid::Uuid,
    username: &str,
    credential: &pk::RegisterPublicKeyCredential,
) -> Result<pk::Passkey> {
    let webauthn = build_webauthn(domain, origin).await?;
    let key = PasskeyCacheKey {
        domain: domain.to_string(),
        token,
    };
    if let Some(PasskeyCacheRegistrationValue {
        state,
        username: issued_for,
    }) = PASSKEY_CACHE.get_one_shot(&key).await
    {
        // The ceremony is bound to the username it was started for: a flow
        // token issued for one identity can never be completed under another.
        if issued_for != username {
            return Err(anyhow::anyhow!(
                "Passkey registration token was issued for a different user"
            ));
        }
        match webauthn.finish_passkey_registration(credential, &state) {
            Ok(passkey) => Ok(passkey),
            Err(e) => Err(anyhow::anyhow!("Passkey verification failed: {}", e)),
        }
    } else {
        Err(anyhow::anyhow!("Unrecognized passkey registration token"))
    }
}

// ─── Login Flow Helpers ──────────────────────────────────────────────────────

#[derive(Clone)]
struct PasskeyCacheRequestValue {
    state: pk::PasskeyAuthentication,
    /// The user id this challenge was issued FOR (resolved from the claimed
    /// identifier through the credential chain). `verify` must resolve to
    /// the SAME id: without this binding an attacker can complete a ceremony
    /// with their own authenticator and cash the flow token in for a session
    /// belonging to any other user (full account takeover).
    uid: String,
}

static LOGIN_CACHE: LazyLock<EphemCache<PasskeyCacheKey, PasskeyCacheRequestValue>> =
    LazyLock::new(|| EphemCache::new("passkey_session", Some(600)));

async fn start_passkey_login(
    creds: &[pk::Passkey],
    domain: &str,
    origin: &str,
    uid: &str,
) -> Result<(RequestChallengeResponse, uuid::Uuid)> {
    let webauthn = build_webauthn(domain, origin).await?;
    let token = uuid::Uuid::new_v4();
    let key = PasskeyCacheKey {
        domain: domain.to_string(),
        token,
    };
    match webauthn.start_passkey_authentication(creds) {
        Ok((challenge_opts, auth_state)) => {
            LOGIN_CACHE
                .insert(
                    key,
                    PasskeyCacheRequestValue {
                        state: auth_state,
                        uid: uid.to_string(),
                    },
                )
                .await
                .map_err(|e| anyhow::anyhow!("{}", e))?;

            Ok((challenge_opts, token))
        }
        Err(e) => Err(anyhow::anyhow!("Passkey login start failed: {}", e)),
    }
}

async fn finish_passkey_login(
    domain: &str,
    origin: &str,
    token: uuid::Uuid,
    uid: &str,
    credential: &pk::PublicKeyCredential,
) -> Result<pk::AuthenticationResult> {
    let webauthn = build_webauthn(domain, origin).await?;
    let key = PasskeyCacheKey {
        domain: domain.to_string(),
        token,
    };

    if let Some(PasskeyCacheRequestValue {
        state,
        uid: challenge_uid,
    }) = LOGIN_CACHE.get_one_shot(&key).await
    {
        if challenge_uid != uid {
            return Err(anyhow::anyhow!(
                "Passkey login token was issued for a different user"
            ));
        }
        webauthn
            .finish_passkey_authentication(credential, &state)
            .map_err(Into::into)
    } else {
        Err(anyhow::anyhow!("Unrecognized passkey login token"))
    }
}

#[allow(clippy::too_many_arguments)]
async fn render_passkey_auth_success(
    res: &mut Response,
    tenant: &mut Tenant,
    issuer: &str,
    domain: &str,
    user_id: uuid::Uuid,
    previous_fa: &HashSet<String>,
    // M-11: presence-only signal — the client-chosen cookie NAME is
    // ignored; the canonical SESSION_COOKIE is set instead.
    cookie: Option<String>,
    // M-11: the operator-declared scope for the canonical session cookie.
    cookie_scope: Option<String>,
    // G-90: session lifetime in minutes, already clamped by the caller.
    lifetime_min: i32,
) {
    // Step-up consistent with the other verify handlers: a passkey
    // ceremony completed inside an existing session carries the session's
    // prior factors forward instead of collapsing to passkey-only.
    let mut fa = previous_fa.clone();
    fa.insert(AuthType::PassKey.as_str().to_string());
    // Credential-first (D3): the ceremony resolved the user already — mint
    // by id, never re-resolve from a name.
    if let Ok(jwt) = tenant
        .authenticate_jwt_by_id(&fa, issuer, domain, user_id, lifetime_min)
        .await
    {
        // M-11: the client-chosen cookie NAME is ignored — the canonical
        // SESSION_COOKIE with the operator scope (the cookie `refresh`/
        // `logout` manipulate) is always set; see otp.rs's verify for the
        // planting/clobber rationale.
        if cookie.is_some() {
            crate::verify::set_session_cookie(res, Some(&jwt), cookie_scope.as_deref());
        }
        res.status_code(StatusCode::OK);
        res.render(Json(ApiResponse::ok(jwt)));
    } else {
        // e.g. the `User` row disappeared between challenge and verify —
        // deletion cascades its passkeys, so this is only a race
        // window. Report an auth failure, never a server error.
        res.status_code(StatusCode::UNAUTHORIZED);
        res.render(Json(ApiProblem::unauthorized()));
    }
}

// ─── Request Endpoint (Registration Challenge) ─────────────────────────────

#[derive(Deserialize, Serialize, Debug, ToSchema)]
pub struct PasskeyRequest(String);

async fn login(domain: &str, origin: &str, uid: &str, creds: &[pk::Passkey], res: &mut Response) {
    match start_passkey_login(creds, domain, origin, uid).await {
        Ok((challenge_opts, token)) => {
            res.status_code(StatusCode::OK);
            res.render(Json(PasskeyResponse {
                public_key_opts: serde_json::to_value(challenge_opts).unwrap_or_default(),
                token,
            }));
        }
        Err(_e) => {
            res.status_code(StatusCode::UNAUTHORIZED);
            let err = ApiProblem::unauthorized();
            res.render(Json(err))
        }
    }
}

async fn register(
    domain: &str,
    origin: &str,
    reg_req: &PasskeyRequest,
    existing: &[pk::Passkey],
    res: &mut Response,
) {
    // Start passkey registration flow; PASSKEY_CACHE now holds challenge + identity.
    match start_passkey_registration(domain, origin, reg_req.0.as_str(), existing).await {
        Ok((challenge_opts, token)) => {
            res.status_code(StatusCode::OK);
            res.render(Json(PasskeyResponse {
                public_key_opts: serde_json::to_value(challenge_opts).unwrap_or_default(),
                token,
            }));
        }
        Err(_e) => {
            res.status_code(StatusCode::UNAUTHORIZED);
            let err = ApiProblem::unauthorized();
            res.render(Json(err))
        }
    }
}

/// Response body for the registration/login challenge.
#[derive(Serialize, ToSchema)]
pub struct PasskeyResponse {
    #[serde(rename = "publicKey")]
    pub public_key_opts: serde_json::Value,
    // pk::CreationChallengeResponse for registration request
    // pk::RequestChallengeResponse for login request
    /// Opaque per-flow handle the client must echo back to `verify`
    ///. Replaces the old username-derived cache key.
    pub token: uuid::Uuid,
}

#[endpoint(
    summary = "Request a new passkey registration challenge",
    description = "Initiates the WebAuthN passkey registration flow.",
    request_body = PasskeyRequest,
    responses(
        (status_code = 200, description = "Registration started successfully", body = PasskeyResponse),
        (status_code = 401, description = "Failed or no tenant found")
    )
)]
pub async fn request(req: &mut Request, depot: &mut Depot, res: &mut Response) {
    if let Some(passkey_req) = crate::utils::extract::<PasskeyRequest>(req, None).await {
        if !passkey_req.0.is_empty() {
            let state = depot.get_typed_mut::<ServerState>().unwrap();
            let domain = crate::utils::get_domain(req, state)
                .unwrap_or("")
                .to_string();
            // Exact client-visible origin (scheme + host + non-default port) —
            // WebAuthn matches it against the browser's collected origin.
            let origin = crate::utils::get_issuer(req, state).unwrap_or_default();

            // Collect the stored credentials and the target user's id,
            // and release the tenant borrow before touching the depot again
            // (session validation below).
            let (user_id, active_creds, all_creds) = match state.storage.tenant_by_domain(&domain) {
                Some(mut tenant) => {
                    // The subject is an IDENTIFIER (D8-consistent): any
                    // credential the account holds — email, mobile, or
                    // the UUID — resolves through the chain. (Phase 9
                    // removes the subject entirely: discoverable
                    // ceremonies need no identifier at all.)
                    let user_id = tenant.resolve(&passkey_req.0).await.ok().map(|u| u.id);
                    // The realm's stored rows: the ACTIVE ones scope the
                    // login challenge, ALL of them exclude re-registration
                    // (deactivated credentials still live in
                    // authenticators, so they must not be re-registered).
                    let realm_rows: Vec<Passkey> = match user_id {
                        Some(uid) => tenant
                            .passkeys_for_user_id(uid)
                            .await
                            .unwrap_or_default()
                            .into_iter()
                            .filter(|p| p.domain_id == domain)
                            .collect(),
                        None => Vec::new(),
                    };
                    let active_creds: Vec<pk::Passkey> = realm_rows
                        .iter()
                        .filter(|p| p.active)
                        .filter_map(|s| s.get_passkey().ok())
                        .collect();
                    let all_creds: Vec<pk::Passkey> = realm_rows
                        .iter()
                        .filter_map(|s| s.get_passkey().ok())
                        .collect();
                    (user_id, active_creds, all_creds)
                }
                None => (None, Vec::new(), Vec::new()),
            };

            if !active_creds.is_empty() {
                let uid = user_id
                    .expect("active credentials imply a user")
                    .to_string();
                return login(&domain, &origin, &uid, &active_creds, res).await;
            }
            if user_id.is_none() {
                // No such user — a sign-up. A brand-new user has no stored
                // credentials (empty exclude set) and nothing to gate a
                // session on; the NAMELESS provisioning happens at `verify`
                // under the tenant write guard, anchored by the credential
                // itself (the `cred_id` PK is the duplicate guard).
                return register(&domain, &origin, &passkey_req, &[], res).await;
            }
            // Existing user with no active passkey — a registration that
            // attaches a credential. It requires a valid session for exactly
            // this user — compared BY ID (credential-first: the session's
            // UUID is the identity, never a name) — validated without the
            // policy engine so MFA step-up is not circular.
            let uid = user_id.expect("user_id.is_none() returned above");
            match crate::utils::validate_session(req, depot).await {
                Some(session) if session.jwt_data.user == uid.to_string() => {
                    // G-132 sudo mode: registering a passkey attaches a
                    // login credential — require a freshly AUTHENTICATED
                    // session, not a merely rotated one.
                    if !crate::verify::session_is_fresh(&session) {
                        crate::verify::mark_reauth_required(res);
                        res.render(Json(ApiProblem::forbidden_reason(
                            "session too old; re-authenticate and retry",
                        )));
                        return;
                    }
                    return register(&domain, &origin, &passkey_req, &all_creds, res).await;
                }
                _ => {
                    res.status_code(StatusCode::UNAUTHORIZED);
                    res.render(Json(ApiProblem::unauthorized()));
                }
            }
        } else {
            res.status_code(StatusCode::BAD_REQUEST);
            let err = ApiProblem::validation_error("Bad request: Empty user name");
            res.render(Json(err))
        }
    } else {
        res.status_code(StatusCode::BAD_REQUEST);
        let err = ApiProblem::validation_error("Bad request: Missing request body");
        res.render(Json(err))
    }
}

// ─── Login Verify Endpoint ──────────────────────────────────────────────────
#[derive(Debug, Deserialize, ToSchema)]
pub struct VerifyRequest {
    pub username: String,
    #[serde(rename = "credential")]
    pub credential_json: serde_json::Value,
    /// Flow handle from `passkey/request`: selects the cached
    /// challenge. Required — without it no ceremony can be completed.
    pub token: uuid::Uuid,
    pub cookie: Option<String>,
    /// Requested session lifetime in seconds (G-90), clamped to the
    /// 15-minute ceiling — a caller may shorten its session, never
    /// lengthen it. Omitted → 15 minutes.
    #[serde(default)]
    pub lifetime: Option<i64>,
}

#[endpoint(
    summary = "Verify passkey registration/login",
    description = "Validates the WebAuthN credential returned from the authenticator during login.",
    request_body = VerifyRequest,
    responses(
        (status_code = 200, description = "Login successful", body = ApiResponse<String>),
        (status_code = 401, description = "Verification failed or expired token")
    )
)]
pub async fn verify(req: &mut Request, depot: &mut Depot, res: &mut Response) {
    // Session gate for the *registration* branch, policy-free so MFA
    // step-up is not circular. Login may proceed without a session.
    let session = crate::utils::validate_session(req, depot).await;
    let state = depot.get_typed_mut::<ServerState>().unwrap();
    let domain = crate::utils::get_domain(req, state)
        .unwrap_or("")
        .to_string();
    let issuer = crate::utils::get_issuer(req, state).unwrap_or_default();

    if let Some(mut tenant) = state.storage.tenant_by_domain(&domain)
        && let Some(rqst) = crate::utils::extract::<VerifyRequest>(req, None).await
    {
        // G-89: attribute the WebAuthn attempt to the claimed identity.
        crate::audit::record_target_detail(res, "auth", &rqst.username, "factor=passkey");
        if let Ok(x) =
            serde_json::from_value::<pk::RegisterPublicKeyCredential>(rqst.credential_json.clone())
        {
            // A registration completed inside a session attaches a credential
            // to that session's OWN user (resolved and compared BY ID —
            // credential-first). With no session it is a sign-up: a NAMELESS
            // identity is provisioned and the credential itself anchors it
            // (the `cred_id` PK is the duplicate guard — no name is claimed).
            // Either way the flow token is bound to `rqst.username` (enforced
            // in `finish_passkey_registration`), so a ceremony started for
            // one identity can never be cashed in under another.
            let session_uid = session.as_ref().map(|s| s.jwt_data.user.clone());
            if let Some(su) = session_uid.as_deref() {
                // The requested name must resolve to the session's own user —
                // a session may never attach a credential to another account.
                let session_user = match uuid::Uuid::parse_str(su) {
                    Ok(id) => id,
                    Err(_) => {
                        res.status_code(StatusCode::UNAUTHORIZED);
                        res.render(Json(ApiProblem::unauthorized()));
                        return;
                    }
                };
                match tenant.resolve(&rqst.username).await {
                    Ok(u) if u.id == session_user => {}
                    _ => {
                        res.status_code(StatusCode::UNAUTHORIZED);
                        res.render(Json(ApiProblem::unauthorized()));
                        return;
                    }
                }
            }
            match finish_passkey_registration(&domain, &issuer, rqst.token, &rqst.username, &x)
                .await
            {
                Ok(passkey) => {
                    // The account the credential attaches to: the session's
                    // own user (validated above), or — sign-up — a freshly
                    // provisioned NAMELESS identity.
                    let attach_uid = match session_uid.as_deref() {
                        Some(su) => uuid::Uuid::parse_str(su).expect("validated above"),
                        None => match tenant.signup_provision_nameless().await {
                            Ok(u) => u.id,
                            Err(_) => {
                                res.status_code(StatusCode::INTERNAL_SERVER_ERROR);
                                let err = ApiProblem::server_error("Failed to provision account");
                                res.render(Json(err));
                                return;
                            }
                        },
                    };
                    let credential_bytes = match serde_json::to_vec(&passkey) {
                        Ok(b) => b,
                        Err(_e) => {
                            res.status_code(StatusCode::INTERNAL_SERVER_ERROR);
                            let err = ApiProblem::server_error("error");
                            res.render(Json(err));
                            return;
                        }
                    };
                    let public_key_str = match serde_json::to_string(passkey.get_public_key()) {
                        Ok(s) => s,
                        Err(_e) => {
                            res.status_code(StatusCode::INTERNAL_SERVER_ERROR);
                            let err = ApiProblem::server_error("error");
                            res.render(Json(err));
                            return;
                        }
                    };
                    if tenant
                        .passkey_create_for_user(
                            attach_uid,
                            &domain,
                            credential_bytes,
                            public_key_str,
                        )
                        .await
                        .is_err()
                    {
                        res.status_code(StatusCode::INTERNAL_SERVER_ERROR);
                        let err = ApiProblem::server_error("Failed to persist passkey");
                        res.render(Json(err));
                        return;
                    }
                    // Registration happens inside a session — carry its
                    // factors forward (consistency); a sign-up has no prior
                    // factors.
                    let previous_fa = session
                        .as_ref()
                        .map(|s| s.jwt_data.mfa.clone())
                        .unwrap_or_default();
                    // M-11: resolve the operator scope for the canonical
                    // session cookie (the client-chosen name is ignored).
                    let cookie_scope = state.session_config(&domain).cookie_scope;
                    render_passkey_auth_success(
                        res,
                        &mut tenant,
                        &issuer,
                        &domain,
                        attach_uid,
                        &previous_fa,
                        rqst.cookie.clone(),
                        cookie_scope,
                        crate::utils::clamped_token_lifetime_minutes(rqst.lifetime, 15),
                    )
                    .await;
                    return;
                }
                Err(_e) => {
                    res.status_code(StatusCode::UNAUTHORIZED);
                    let err = ApiProblem::unauthorized();
                    res.render(Json(err));
                    return;
                }
            }
        }
        if let Ok(x) = serde_json::from_value::<pk::PublicKeyCredential>(rqst.credential_json) {
            // The subject is an identifier (D8-consistent): resolve it through
            // the credential chain. The flow token was bound to THIS user's
            // id at request time, so a mismatch is a substituted ceremony.
            let Ok(user) = tenant.resolve(&rqst.username).await else {
                res.status_code(StatusCode::UNAUTHORIZED);
                res.render(Json(ApiProblem::unauthorized()));
                return;
            };
            let uid = user.id.to_string();
            match finish_passkey_login(&domain, &issuer, rqst.token, &uid, &x).await {
                Ok(auth_result) => {
                    // The ceremony proved possession of *a* credential bound
                    // to this flow's user; prove it is one of THEIR stored
                    // credentials in this realm before minting a session.
                    let asserted_id = base64::engine::general_purpose::URL_SAFE_NO_PAD
                        .encode(auth_result.cred_id());
                    let stored = tenant
                        .passkeys_for_user_id(user.id)
                        .await
                        .unwrap_or_default()
                        .into_iter()
                        .filter(|p| p.domain_id == domain && p.active)
                        .find(|p| p.id == asserted_id);
                    let Some(stored) = stored else {
                        res.status_code(StatusCode::UNAUTHORIZED);
                        res.render(Json(ApiProblem::unauthorized()));
                        return;
                    };
                    if let Ok(mut passkey) = stored.get_passkey()
                        && passkey.update_credential(&auth_result).unwrap_or(false)
                        && let Ok(updated_bytes) = serde_json::to_vec(&passkey)
                    {
                        let _ = toasty::update!(
                            Passkey::filter(Passkey::fields().id().eq(stored.id))
                        { credential: updated_bytes })
                        .exec(&mut tenant.database)
                        .await;
                    }
                    // A login completed while already holding a session for
                    // the same user accumulates factors; an unrelated or
                    // absent session contributes none. Issuance is BY ID
                    // (credential-first).
                    let previous_fa = session
                        .as_ref()
                        .filter(|s| s.jwt_data.user == uid)
                        .map(|s| s.jwt_data.mfa.clone())
                        .unwrap_or_default();
                    // M-11: resolve the operator scope for the canonical
                    // session cookie (the client-chosen name is ignored).
                    let cookie_scope = state.session_config(&domain).cookie_scope;
                    render_passkey_auth_success(
                        res,
                        &mut tenant,
                        &issuer,
                        &domain,
                        user.id,
                        &previous_fa,
                        rqst.cookie.clone(),
                        cookie_scope,
                        crate::utils::clamped_token_lifetime_minutes(rqst.lifetime, 15),
                    )
                    .await;
                    return;
                }
                Err(_) => {
                    res.status_code(StatusCode::UNAUTHORIZED);
                    let err = ApiProblem::unauthorized();
                    res.render(Json(err));
                    return;
                }
            }
        }
    }

    let err = ApiProblem::validation_error("Failed to parse request body");
    res.status_code(StatusCode::BAD_REQUEST);
    res.render(Json(err));
}

// ─── Admin recovery: deactivate a user's passkeys (G-101) ───────────────────

#[derive(Deserialize, Serialize, Debug, ToSchema)]
pub struct RemovePasskeyRequest {
    /// Target identifier: UUID, email, mobile, or external id.
    pub identifier: String,
}

#[endpoint(
    summary = "Deactivate all passkeys of a user (admin recovery path)",
    description = "G-101: a user who lost every authenticator was unrecoverable — passkey deactivation was self-session-only, so there was no admin path back into a passkey-only account. This is the recovery lever: an admin (outranking the target, H3) deactivates the user's passkeys on this domain; the user then signs in with a remaining factor, or an admin vouches an email credential (`email/attach`, G-131) and the user re-registers passkeys after the magic-link signin.",
    request_body = RemovePasskeyRequest,
    responses(
        (status_code = 200, description = "Success", body = ApiResponse<()>),
        (status_code = 400, description = "Unknown user or bad request", body = ApiProblem),
        (status_code = 401, description = "No verified session", body = ApiProblem),
        (status_code = 403, description = "Level gate refused the target user", body = ApiProblem)
    )
)]
pub async fn deactivate(req: &mut Request, depot: &mut Depot, res: &mut Response) {
    // H3, symmetric with `email::remove`/`otp::remove`: credential
    // removal is a user-lifecycle mutation — the caller must outrank the
    // target, or a lower admin could strip root's factors.
    let caller = match crate::utils::caller_from_depot(depot) {
        Some(c) => c,
        None => {
            res.status_code(StatusCode::UNAUTHORIZED);
            res.render(Json(ApiProblem::unauthorized()));
            return;
        }
    };
    let state = depot.get_typed_mut::<ServerState>().unwrap();
    let domain = crate::utils::get_domain(req, state)
        .unwrap_or("")
        .to_string();
    if let Some(body) = crate::utils::extract::<RemovePasskeyRequest>(req, None).await
        && !body.identifier.is_empty()
        && let Some(mut tenant) = state.storage.tenant_by_domain(domain.as_ref())
    {
        crate::audit::record_target_detail(
            res,
            "credential",
            "passkey",
            &format!("user={},flow=admin-remove-all", body.identifier),
        );
        // Credential-first: `name` is an IDENTIFIER (`resolve_admin`);
        // deactivation acts BY ID.
        let target = match tenant.resolve_admin(&body.identifier).await {
            Ok(t) => t,
            Err(_) => {
                res.status_code(StatusCode::BAD_REQUEST);
                res.render(Json(ApiProblem::validation_error("Unknown user")));
                return;
            }
        };
        if let Err(e) = tenant.require_above_user(&caller, target.id).await {
            crate::utils::render_admin_error(res, e);
            return;
        }
        match tenant
            .deactivate_passkeys_for_user_id(target.id, &domain)
            .await
        {
            Ok(_) => {
                res.status_code(StatusCode::OK);
                res.render(Json(ApiResponse::ok(())));
            }
            Err(_) => {
                res.status_code(StatusCode::BAD_REQUEST);
                res.render(Json(ApiProblem::validation_error(
                    "Failed to deactivate passkeys",
                )));
            }
        }
        return;
    }
    res.status_code(StatusCode::BAD_REQUEST);
    res.render(Json(ApiProblem::validation_error(
        "Failed to parse request body",
    )))
}

// ─── Remove Endpoint (Deactivate Own Passkeys) ─────────────────────────────

#[endpoint(
    summary = "Deactivate all passkeys of the authenticated user",
    description = "Requires an authenticated session; deactivates the caller's own passkeys only.",
    responses(
        (status_code = 200, description = "Passkeys deactivated", body = ApiResponse<String>),
        (status_code = 401, description = "Unauthorized")
    )
)]
pub async fn remove(req: &mut Request, depot: &mut Depot, res: &mut Response) {
    // Credential-first: the session's own UUID is the actor — the
    // transitional username claim is empty for nameless accounts.
    let user = match depot.get_typed_mut::<JwtVerify>() {
        // G-132 sudo mode: wiping every passkey of an account requires a
        // freshly AUTHENTICATED session — a stolen-and-rotated session
        // must not be able to strip the victim's factors.
        Ok(v) if !crate::verify::session_is_fresh(v) => {
            crate::verify::mark_reauth_required(res);
            res.render(Json(ApiProblem::forbidden()));
            return;
        }
        Ok(v) => match uuid::Uuid::parse_str(&v.jwt_data.user) {
            Ok(id) => id,
            Err(_) => {
                res.status_code(StatusCode::UNAUTHORIZED);
                res.render(Json(ApiProblem::unauthorized()));
                return;
            }
        },
        Err(_) => {
            res.status_code(StatusCode::UNAUTHORIZED);
            res.render(Json(ApiProblem::unauthorized()));
            return;
        }
    };
    let uid = user.to_string();
    let state = depot.get_typed_mut::<ServerState>().unwrap();
    let domain = crate::utils::get_domain(req, state)
        .unwrap_or("")
        .to_string();
    crate::audit::record_target_detail(
        res,
        "credential",
        "passkey",
        &format!("user={uid},flow=remove-all"),
    );
    if let Some(mut tenant) = state.storage.tenant_by_domain(domain.as_ref())
        && tenant
            .deactivate_passkeys_for_user_id(user, &domain)
            .await
            .is_ok()
    {
        res.status_code(StatusCode::OK);
        res.render(Json(ApiResponse::ok(String::new())));
        return;
    }

    res.status_code(StatusCode::UNAUTHORIZED);
    res.render(Json(ApiProblem::unauthorized()))
}

#[cfg(all(test, janux_internal_tests))]
mod tests {
    use super::*;
    use salvo::test::ResponseExt;
    use std::sync::LazyLock;

    /// Must be a registrable domain (dots) — `WebauthnBuilder::new` rejects
    /// `localhost` because `Url::domain()` is None for it.
    const DOMAIN: &str = "auth.example.com";
    const TEST_ISSUER: &str = "http://auth.example.com";

    /// The revocation store is a process-wide singleton, so all tests share one
    /// backing directory that must outlive every individual test's TempDir
    /// (same pattern as the totp.rs/oidc.rs endpoint tests).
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

    /// In-process tenant with a signing key and one user.
    async fn passkey_test_env() -> (crate::server::ServerState, tempfile::TempDir) {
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
            tenant
                .key_create(DOMAIN, "key1")
                .await
                .expect("signing key");
            tenant.user_create("alice").await.expect("user");
            tenant.user_create("bob").await.expect("user");
            // The ceremony subjects are IDENTIFIERS (D8-consistent): give the
            // fixture accounts an email so the chain resolves them — a bare
            // name no longer resolves anywhere.
            tenant
                .email_create("alice", "alice@example.com")
                .await
                .expect("alice email");
            tenant
                .email_create("bob", "bob@example.com")
                .await
                .expect("bob email");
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

    fn passkey_service(state: crate::server::ServerState) -> Service {
        Service::new(
            Router::new()
                .hoop(salvo::affix_state::inject(state))
                .push(Router::with_path("passkey/request").post(request))
                .push(Router::with_path("passkey/verify").post(verify)),
        )
    }

    /// A real single-factor session for `alice`, minted exactly like the
    /// magic-link/OTP verify handlers do.
    async fn alice_token(state: &crate::server::ServerState) -> String {
        let mut tenant = state.storage.tenant_by_domain(DOMAIN).expect("tenant");
        tenant
            .authenticate_jwt(&HashSet::new(), TEST_ISSUER, DOMAIN, "alice", 15)
            .await
            .expect("session token")
    }

    /// A real session for `alice` whose AUTHENTICATION is older than the
    /// sudo window (G-132): minted directly with an aged `auth_time` — the
    /// shape a stolen-and-rotated chain presents (`refresh_jwt` preserves
    /// the original `auth_time`). The subject is the user's UUID
    /// (credential-first): the passkey gates compare BY ID, so a stale
    /// session must carry the real id to be recognized as alice's at all.
    async fn stale_alice_token(state: &crate::server::ServerState) -> String {
        let mut tenant = state.storage.tenant_by_domain(DOMAIN).expect("tenant");
        let alice = tenant.user("alice").await.expect("alice");
        let key = tenant.current_key(DOMAIN).expect("key");
        let old = (jiff::Timestamp::now().as_second() - crate::verify::SUDO_WINDOW_SEC as i64 - 60)
            .max(0) as usize;
        let uid = alice.id.to_string();
        let data = crate::db::JwtData {
            user: uid.clone(),
            username: "alice".to_string(),
            domain: DOMAIN.to_string(),
            mfa: HashSet::new(),
            roles: HashSet::new(),
            groups: Vec::new(),
            typ: None,
            scope: None,
            jti: None,
            client_id: None,
        };
        crate::jwt::jwt_authenticate(
            TEST_ISSUER,
            &uid,
            &data,
            &key,
            15,
            crate::jwt::JwtOidcParams {
                client_id: DOMAIN.to_string(),
                nonce: None,
                amr: None,
                acr: None,
                access_token: None,
                auth_time: Some(old),
            },
        )
        .expect("stale session token")
    }

    /// G-132: passkey REGISTRATION attaches a login credential, so it
    /// requires a freshly authenticated session — a stale one gets 403 +
    /// `X-Reauth-Required` instead of a challenge; a fresh one proceeds.
    #[tokio::test]
    async fn passkey_register_refuses_stale_session() {
        let (state, _tmp) = passkey_test_env().await;
        let service = passkey_service(state.clone());

        let stale = stale_alice_token(&state).await;
        let res = salvo::test::TestClient::post(format!("http://{DOMAIN}/passkey/request"))
            .add_header("Host", DOMAIN, true)
            .add_header("Authorization", format!("Bearer {stale}"), true)
            .json(&serde_json::json!("alice@example.com"))
            .send(&service)
            .await;
        assert_eq!(res.status_code.expect("status"), StatusCode::FORBIDDEN);
        assert_eq!(
            res.headers()
                .get(crate::verify::REAUTH_HEADER)
                .and_then(|v| v.to_str().ok()),
            Some("true"),
            "the 403 must carry the re-auth signal"
        );

        // Positive control: a freshly authenticated session gets the
        // registration challenge.
        let fresh = alice_token(&state).await;
        let (status, _body) = post_request(
            &service,
            &serde_json::json!("alice@example.com"),
            Some(&fresh),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "a fresh session may register");
    }

    /// G-132: wiping every passkey of an account is a credential mutation
    /// too — a stale session must not be able to strip the victim's
    /// factors, a fresh one passes the gate.
    #[tokio::test]
    async fn passkey_remove_refuses_stale_session() {
        let (state, _tmp) = passkey_test_env().await;
        let service = Service::new(
            Router::new()
                .hoop(salvo::affix_state::inject(state.clone()))
                .push(
                    Router::with_path("passkey/remove")
                        .hoop(crate::verify::session)
                        .post(remove),
                ),
        );

        let stale = stale_alice_token(&state).await;
        let res = salvo::test::TestClient::post(format!("http://{DOMAIN}/passkey/remove"))
            .add_header("Host", DOMAIN, true)
            .add_header("Authorization", format!("Bearer {stale}"), true)
            .json(&serde_json::json!({}))
            .send(&service)
            .await;
        assert_eq!(res.status_code.expect("status"), StatusCode::FORBIDDEN);
        assert_eq!(
            res.headers()
                .get(crate::verify::REAUTH_HEADER)
                .and_then(|v| v.to_str().ok()),
            Some("true")
        );

        let fresh = alice_token(&state).await;
        let res = salvo::test::TestClient::post(format!("http://{DOMAIN}/passkey/remove"))
            .add_header("Host", DOMAIN, true)
            .add_header("Authorization", format!("Bearer {fresh}"), true)
            .json(&serde_json::json!({}))
            .send(&service)
            .await;
        assert_ne!(
            res.status_code.expect("status"),
            StatusCode::FORBIDDEN,
            "a fresh session passes the sudo gate"
        );
    }

    /// Stands in for the `protect` hoop: an `admin` (level 80) session as
    /// the RBAC caller for the admin-gated deactivate endpoint.
    #[handler]
    async fn inject_admin_caller(
        req: &mut Request,
        depot: &mut Depot,
        res: &mut Response,
        ctrl: &mut FlowCtrl,
    ) {
        depot.insert_typed(JwtVerify {
            can_access: true,
            jwt_data: crate::db::JwtData {
                user: uuid::Uuid::nil().to_string(),
                username: "alice".to_string(),
                domain: DOMAIN.to_string(),
                mfa: HashSet::new(),
                roles: HashSet::from(["admin".to_string()]),
                groups: Vec::new(),
                typ: None,
                scope: None,
                jti: None,
                client_id: None,
            },
            expect_mfa: false,
            domain: DOMAIN.to_string(),
            auth_time: Some(jiff::Timestamp::now().as_second().max(0) as usize),
        });
        ctrl.call_next(req, depot, res).await;
    }

    /// G-101: the admin recovery lever — deactivating a user's passkeys is
    /// level-gated (H3) like every credential removal: an admin may free a
    /// locked-out user, but may not strip a root-level account's factors.
    #[tokio::test]
    async fn admin_passkey_deactivate_is_level_gated() {
        let (state, _tmp) = passkey_test_env().await;
        {
            let mut tenant = state.storage.tenant_by_domain(DOMAIN).expect("tenant");
            let bootstrap = crate::role::Caller::Bootstrap;
            for (name, _) in crate::role::BUILTIN_ROLES {
                tenant
                    .role_create(&bootstrap, name, 0)
                    .await
                    .expect("builtin role");
            }
            tenant.user_create("newbie").await.expect("newbie");
            tenant.user_create("boss").await.expect("boss");
            tenant
                .user_add_role(&bootstrap, "boss", "root")
                .await
                .expect("boss holds root");
        }
        let service = Service::new(
            Router::new()
                .hoop(salvo::affix_state::inject(state.clone()))
                .hoop(inject_admin_caller)
                .push(Router::with_path("passkey/remove").post(deactivate)),
        );
        async fn call(service: &Service, name: &str) -> Option<StatusCode> {
            salvo::test::TestClient::post(format!("http://{DOMAIN}/passkey/remove"))
                .add_header("Host", DOMAIN, true)
                .json(&serde_json::json!({ "identifier": name }))
                .send(service)
                .await
                .status_code
        }

        // admin (80) → credential-less user: allowed (the recovery path).
        assert_eq!(
            call(&service, "newbie").await,
            Some(StatusCode::OK),
            "admin may deactivate a lower user's passkeys"
        );

        // admin (80) → root (100): refused by the H3 level gate.
        assert_eq!(
            call(&service, "boss").await,
            Some(StatusCode::FORBIDDEN),
            "admin must not strip a root account's factors"
        );

        // Unknown user: 400, not a silent no-op.
        assert_eq!(call(&service, "ghost").await, Some(StatusCode::BAD_REQUEST));
    }

    async fn post_request(
        service: &Service,
        body: &serde_json::Value,
        bearer: Option<&str>,
    ) -> (StatusCode, serde_json::Value) {
        let mut client = salvo::test::TestClient::post(format!("http://{DOMAIN}/passkey/request"))
            .add_header("Host", DOMAIN, true);
        if let Some(token) = bearer {
            client = client.add_header("Authorization", format!("Bearer {token}"), true);
        }
        let mut res = client.json(body).send(service).await;
        let status = res.status_code.expect("status code");
        let body = res.take_string().await.unwrap_or_default();
        (
            status,
            serde_json::from_str(&body).unwrap_or(serde_json::Value::Null),
        )
    }

    async fn post_verify(
        service: &Service,
        body: &serde_json::Value,
        bearer: Option<&str>,
    ) -> (StatusCode, serde_json::Value) {
        let mut client = salvo::test::TestClient::post(format!("http://{DOMAIN}/passkey/verify"))
            .add_header("Host", DOMAIN, true);
        if let Some(token) = bearer {
            client = client.add_header("Authorization", format!("Bearer {token}"), true);
        }
        let mut res = client.json(body).send(service).await;
        let status = res.status_code.expect("status code");
        let body = res.take_string().await.unwrap_or_default();
        (
            status,
            serde_json::from_str(&body).unwrap_or(serde_json::Value::Null),
        )
    }

    /// A syntactically valid `RegisterPublicKeyCredential` (field names per
    /// webauthn-rs-proto); the ceremony itself cannot complete because the
    /// challenge is unknown — enough to exercise the gating around it.
    fn registration_credential() -> serde_json::Value {
        serde_json::json!({
            "id": "AAAA",
            "rawId": "AAAA",
            "response": {
                "attestationObject": "o2NmbXRkbm9uZWdhdHRTdG10oGhhdXRoRGF0YVjk",
                "clientDataJSON": "eyJ0eXBlIjoid2ViYXV0aG4uY3JlYXRlIn0"
            },
            "type": "public-key"
        })
    }

    // ── sign-up: a NEW user gets a registration challenge from `request`
    //    with no session; the create-or-refuse happens at `verify` under the
    //    tenant write guard ───────────────────────────────────────────────

    #[tokio::test]
    async fn request_signs_up_new_user_and_gates_existing() {
        let (state, _tmp) = passkey_test_env().await;
        let service = passkey_service(state);
        // "alice" is the fixture user — registering for her without a session
        // is refused (attaching a credential to an existing user is
        // session-gated).
        let (status, _body) =
            post_request(&service, &serde_json::json!("alice@example.com"), None).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
        // A brand-new user gets the WebAuthn sign-up challenge with no
        // session — the same `request` an existing user calls, decided by
        // the database.
        let (status, body) = post_request(&service, &serde_json::json!("newbie"), None).await;
        assert_eq!(status, StatusCode::OK);
        assert!(body["publicKey"].is_object());
    }

    /// Sign-up provisions a NAMELESS identity anchored by the credential
    /// (D1): the requested name is never stored, the session is minted BY
    /// ID, and the `cred_id` PK — not a name-uniqueness constraint — is the
    /// duplicate guard. Completes the whole ceremony over HTTP with a soft
    /// authenticator: request → verify → session.
    #[tokio::test]
    async fn passkey_signup_provisions_nameless_user() {
        let (state, _tmp) = passkey_test_env().await;
        let service = passkey_service(state.clone());
        let auth = SoftAuthenticator::new();

        // An unknown name gets the sign-up challenge with no session.
        let (status, body) = post_request(&service, &serde_json::json!("newbie"), None).await;
        assert_eq!(status, StatusCode::OK);
        let token = body["token"].as_str().expect("flow token").to_string();
        let challenge = URL_SAFE_NO_PAD
            .decode(
                body["publicKey"]["publicKey"]["challenge"]
                    .as_str()
                    .expect("challenge"),
            )
            .expect("challenge bytes");

        // The real registration ceremony completes: the account is
        // provisioned and the credential attached, all-or-nothing.
        let (status, body) = post_verify(
            &service,
            &serde_json::json!({
                "username": "newbie",
                "credential": auth.registration_credential(&challenge),
                "token": uuid::Uuid::parse_str(&token).expect("uuid"),
            }),
            None,
        )
        .await;
        assert_eq!(status, StatusCode::OK, "sign-up must complete");
        let jwt = body["data"].as_str().expect("session jwt");
        let payload = jwt.split('.').nth(1).expect("jwt payload segment");
        let claims: serde_json::Value =
            serde_json::from_slice(&URL_SAFE_NO_PAD.decode(payload).expect("payload b64"))
                .expect("claims json");
        let sub = uuid::Uuid::parse_str(claims["sub"].as_str().expect("sub")).expect("sub uuid");

        // The account exists, is NAMELESS, and holds exactly the credential.
        let mut tenant = state.storage.tenant_by_domain(DOMAIN).expect("tenant");
        tenant.user_by_id(sub).await.expect("user");
        let creds = tenant.passkeys_for_user_id(sub).await.expect("passkeys");
        assert_eq!(creds.len(), 1);
        // The derived label for a credential-less (nameless, no email/mobile)
        // account is its UUID (D2) — the claim tracks the credential chain.
        let sub_str = sub.to_string();
        assert_eq!(claims["username"].as_str(), Some(sub_str.as_str()));
    }

    // ── regression: registration is session-gated ──────────────────────

    #[tokio::test]
    async fn registration_without_a_session_is_rejected() {
        let (state, _tmp) = passkey_test_env().await;
        let service = passkey_service(state.clone());

        let (status, _body) =
            post_request(&service, &serde_json::json!("alice@example.com"), None).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn registration_for_another_user_is_rejected() {
        let (state, _tmp) = passkey_test_env().await;
        let service = passkey_service(state.clone());
        let token = alice_token(&state).await;

        // Alice's session cannot start a registration for bob.
        let (status, _body) = post_request(
            &service,
            &serde_json::json!("bob@example.com"),
            Some(&token),
        )
        .await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn registration_with_a_matching_session_starts_a_challenge() {
        let (state, _tmp) = passkey_test_env().await;
        let service = passkey_service(state.clone());
        let token = alice_token(&state).await;

        let (status, body) = post_request(
            &service,
            &serde_json::json!("alice@example.com"),
            Some(&token),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert!(body["publicKey"].is_object());
        assert!(
            body["token"].is_string(),
            "challenge must carry a flow token"
        );
    }

    // ── regression: per-flow tokens kill the username-keyed DoS ───────

    #[tokio::test]
    async fn concurrent_registration_flows_do_not_block_each_other() {
        let (state, _tmp) = passkey_test_env().await;
        let service = passkey_service(state.clone());
        let token = alice_token(&state).await;

        // The old scheme keyed the challenge cache by uuid_v5(username) and
        // rejected duplicates, so a second flow within the 600 s TTL failed.
        let (status1, body1) = post_request(
            &service,
            &serde_json::json!("alice@example.com"),
            Some(&token),
        )
        .await;
        let (status2, body2) = post_request(
            &service,
            &serde_json::json!("alice@example.com"),
            Some(&token),
        )
        .await;
        assert_eq!(status1, StatusCode::OK);
        assert_eq!(status2, StatusCode::OK, "a second flow must not be blocked");
        assert_ne!(
            body1["token"], body2["token"],
            "every flow gets its own random token"
        );
    }

    #[tokio::test]
    async fn verify_with_an_unknown_flow_token_is_rejected() {
        let (state, _tmp) = passkey_test_env().await;
        let service = passkey_service(state.clone());
        let token = alice_token(&state).await;

        let (status, _body) = post_verify(
            &service,
            &serde_json::json!({
                "username": "alice@example.com",
                "credential": registration_credential(),
                "token": uuid::Uuid::new_v4(),
            }),
            Some(&token),
        )
        .await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn verify_without_a_flow_token_is_a_bad_request() {
        let (state, _tmp) = passkey_test_env().await;
        let service = passkey_service(state.clone());
        let token = alice_token(&state).await;

        let (status, _body) = post_verify(
            &service,
            &serde_json::json!({
                "username": "alice@example.com",
                "credential": registration_credential(),
            }),
            Some(&token),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn registration_verify_without_a_session_is_rejected() {
        let (state, _tmp) = passkey_test_env().await;
        let service = passkey_service(state.clone());

        // Registration-shaped credential but no session: the registration
        // branch must not run unauthenticated.
        let (status, _body) = post_verify(
            &service,
            &serde_json::json!({
                "username": "alice@example.com",
                "credential": registration_credential(),
                "token": uuid::Uuid::new_v4(),
            }),
            None,
        )
        .await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
    }

    // ── soft WebAuthn authenticator (P-256/ES256, "none" attestation) ────
    //
    // Runs real ceremonies against webauthn-rs so the login branch can be
    // tested end to end: registration yields a genuine `pk::Passkey` for
    // the DB and assertions carry genuine signatures.

    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use openssl::bn::{BigNum, BigNumContext};
    use openssl::ec::{EcGroup, EcKey};
    use openssl::ecdsa::EcdsaSig;
    use openssl::nid::Nid;
    use serde_cbor_2::value::Value as Cbor;
    use sha2::{Digest, Sha256};
    use std::collections::BTreeMap;

    fn b64url(bytes: &[u8]) -> String {
        URL_SAFE_NO_PAD.encode(bytes)
    }

    struct SoftAuthenticator {
        cred_id: Vec<u8>,
        key: EcKey<openssl::pkey::Private>,
    }

    impl SoftAuthenticator {
        fn new() -> Self {
            let group = EcGroup::from_curve_name(Nid::X9_62_PRIME256V1).expect("p256 group");
            let key = EcKey::generate(&group).expect("p256 key");
            let (x, y) = Self::coordinates(&key);
            let mut seed = x;
            seed.extend_from_slice(&y);
            Self {
                cred_id: Sha256::digest(seed).to_vec(),
                key,
            }
        }

        fn coordinates(key: &EcKey<openssl::pkey::Private>) -> (Vec<u8>, Vec<u8>) {
            let group = key.group();
            let mut ctx = BigNumContext::new().expect("bn ctx");
            let mut x = BigNum::new().expect("x");
            let mut y = BigNum::new().expect("y");
            key.public_key()
                .affine_coordinates(group, &mut x, &mut y, &mut ctx)
                .expect("affine coordinates");
            (
                x.to_vec_padded(32).expect("x padded"),
                y.to_vec_padded(32).expect("y padded"),
            )
        }

        /// COSE_Key for ES256 (EC2 / P-256).
        fn cose_key(&self) -> Vec<u8> {
            let (x, y) = Self::coordinates(&self.key);
            let mut key = BTreeMap::new();
            key.insert(Cbor::Integer(1), Cbor::Integer(2)); // kty: EC2
            key.insert(Cbor::Integer(3), Cbor::Integer(-7)); // alg: ES256
            key.insert(Cbor::Integer(-1), Cbor::Integer(1)); // crv: P-256
            key.insert(Cbor::Integer(-2), Cbor::Bytes(x));
            key.insert(Cbor::Integer(-3), Cbor::Bytes(y));
            serde_cbor_2::to_vec(&Cbor::Map(key)).expect("cose cbor")
        }

        fn client_data(&self, ty: &str, challenge: &[u8]) -> Vec<u8> {
            serde_json::to_vec(&serde_json::json!({
                "type": ty,
                "challenge": b64url(challenge),
                "origin": TEST_ISSUER,
                "crossOrigin": false,
            }))
            .expect("client data json")
        }

        fn auth_data(&self, flags: u8, attested: bool) -> Vec<u8> {
            let mut auth_data = Sha256::digest(DOMAIN.as_bytes()).to_vec(); // rpIdHash
            auth_data.push(flags);
            auth_data.extend_from_slice(&0u32.to_be_bytes()); // signCount
            if attested {
                auth_data.extend_from_slice(&[0u8; 16]); // aaguid
                auth_data
                    .extend_from_slice(&(u16::try_from(self.cred_id.len()).unwrap()).to_be_bytes());
                auth_data.extend_from_slice(&self.cred_id);
                auth_data.extend_from_slice(&self.cose_key());
            }
            auth_data
        }

        /// `navigator.credentials.create()` response, as the endpoint JSON.
        fn registration_credential(&self, challenge: &[u8]) -> serde_json::Value {
            let client_data_json = self.client_data("webauthn.create", challenge);
            // UP | UV | AT — registration runs UserVerificationPolicy::Required.
            let auth_data = self.auth_data(0x45, true);
            let mut attestation = BTreeMap::new();
            attestation.insert(Cbor::Text("fmt".into()), Cbor::Text("none".into()));
            attestation.insert(Cbor::Text("attStmt".into()), Cbor::Map(BTreeMap::new()));
            attestation.insert(Cbor::Text("authData".into()), Cbor::Bytes(auth_data));
            let attestation_object =
                serde_cbor_2::to_vec(&Cbor::Map(attestation)).expect("attestation cbor");
            serde_json::json!({
                "id": b64url(&self.cred_id),
                "rawId": b64url(&self.cred_id),
                "response": {
                    "attestationObject": b64url(&attestation_object),
                    "clientDataJSON": b64url(&client_data_json),
                },
                "type": "public-key",
            })
        }

        /// `navigator.credentials.get()` response, as the endpoint JSON.
        fn assertion_credential(&self, challenge: &[u8]) -> serde_json::Value {
            let client_data_json = self.client_data("webauthn.get", challenge);
            // UP | UV — authentication runs UserVerificationPolicy::Required.
            let auth_data = self.auth_data(0x05, false);
            let mut signed = auth_data.clone();
            signed.extend_from_slice(&Sha256::digest(&client_data_json));
            // ES256 = ECDSA over SHA-256 of the signature base; ECDSA_do_sign
            // expects the pre-hashed digest.
            let signature = EcdsaSig::sign(Sha256::digest(&signed).as_slice(), &self.key)
                .expect("ecdsa sign")
                .to_der()
                .expect("ecdsa der");
            serde_json::json!({
                "id": b64url(&self.cred_id),
                "rawId": b64url(&self.cred_id),
                "response": {
                    "authenticatorData": b64url(&auth_data),
                    "clientDataJSON": b64url(&client_data_json),
                    "signature": b64url(&signature),
                },
                "type": "public-key",
            })
        }
    }

    /// Run a real registration ceremony and persist the credential so
    /// `username` has an active passkey and `passkey/request` takes the
    /// login branch.
    async fn seed_passkey(
        state: &crate::server::ServerState,
        username: &str,
        auth: &SoftAuthenticator,
    ) {
        let webauthn = build_webauthn(DOMAIN, TEST_ISSUER).await.expect("webauthn");
        let user_uuid = uuid::Uuid::new_v5(&uuid::Uuid::NAMESPACE_DNS, username.as_bytes());
        let (challenge_opts, reg_state) = webauthn
            .start_passkey_registration(user_uuid, username, username, None)
            .expect("start registration");
        let credential = serde_json::from_value::<pk::RegisterPublicKeyCredential>(
            auth.registration_credential(challenge_opts.public_key.challenge.as_slice()),
        )
        .expect("registration credential");
        let passkey = webauthn
            .finish_passkey_registration(&credential, &reg_state)
            .expect("finish registration");
        let credential_bytes = serde_json::to_vec(&passkey).expect("passkey bytes");
        let public_key_str = serde_json::to_string(passkey.get_public_key()).expect("public key");
        let mut tenant = state.storage.tenant_by_domain(DOMAIN).expect("tenant");
        tenant
            .passkey_create(username, DOMAIN, credential_bytes, public_key_str)
            .await
            .expect("persist passkey");
    }

    /// Start a login challenge through the endpoint; returns `(token, challenge)`.
    async fn login_challenge(service: &Service, username: &str) -> (uuid::Uuid, Vec<u8>) {
        let (status, body) = post_request(service, &serde_json::json!(username), None).await;
        assert_eq!(
            status,
            StatusCode::OK,
            "a user with an active passkey gets a login challenge"
        );
        let token =
            uuid::Uuid::parse_str(body["token"].as_str().expect("flow token")).expect("uuid");
        // `PasskeyResponse.publicKey` wraps the whole `RequestChallengeResponse`,
        // whose own `publicKey` field holds the options.
        let challenge = URL_SAFE_NO_PAD
            .decode(
                body["publicKey"]["publicKey"]["challenge"]
                    .as_str()
                    .expect("challenge"),
            )
            .expect("challenge bytes");
        (token, challenge)
    }

    // ── regression C1: login ceremonies are bound to the username ───────

    #[tokio::test]
    async fn login_verify_for_a_different_username_is_rejected() {
        let (state, _tmp) = passkey_test_env().await;
        let service = passkey_service(state.clone());
        let alice_auth = SoftAuthenticator::new();
        seed_passkey(&state, "alice", &alice_auth).await;

        let (token, challenge) = login_challenge(&service, "alice@example.com").await;
        let credential = alice_auth.assertion_credential(&challenge);

        // A fully valid ceremony by alice's authenticator must never cash in
        // for a session belonging to bob (account takeover).
        let (status, _body) = post_verify(
            &service,
            &serde_json::json!({
                "username": "bob@example.com",
                "credential": credential,
                "token": token,
            }),
            None,
        )
        .await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn login_verify_with_matching_username_succeeds() {
        let (state, _tmp) = passkey_test_env().await;
        let service = passkey_service(state.clone());
        let alice_auth = SoftAuthenticator::new();
        seed_passkey(&state, "alice", &alice_auth).await;

        let (token, challenge) = login_challenge(&service, "alice@example.com").await;
        let credential = alice_auth.assertion_credential(&challenge);

        let (status, body) = post_verify(
            &service,
            &serde_json::json!({
                "username": "alice@example.com",
                "credential": credential,
                "token": token,
            }),
            None,
        )
        .await;
        assert_eq!(status, StatusCode::OK);

        // The minted session must belong to alice: `sub` is her UUID
        // (credential-first issuance by id) and the `username` claim carries
        // the DERIVED label (D2) — the fixture's email for her account.
        let jwt = body["data"].as_str().expect("session jwt");
        let payload = jwt.split('.').nth(1).expect("jwt payload segment");
        let claims: serde_json::Value =
            serde_json::from_slice(&URL_SAFE_NO_PAD.decode(payload).expect("payload b64"))
                .expect("claims json");
        let alice_id = {
            let mut tenant = state.storage.tenant_by_domain(DOMAIN).expect("tenant");
            tenant.user("alice").await.expect("alice").id
        };
        assert_eq!(claims["sub"].as_str(), Some(alice_id.to_string().as_str()));
        assert_eq!(claims["username"].as_str(), Some("alice@example.com"));
    }

    #[tokio::test]
    async fn login_flow_token_is_single_use() {
        let (state, _tmp) = passkey_test_env().await;
        let service = passkey_service(state.clone());
        let alice_auth = SoftAuthenticator::new();
        seed_passkey(&state, "alice", &alice_auth).await;

        let (token, challenge) = login_challenge(&service, "alice@example.com").await;
        let credential = alice_auth.assertion_credential(&challenge);
        let body = serde_json::json!({
            "username": "alice@example.com",
            "credential": credential,
            "token": token,
        });

        let (status, _body) = post_verify(&service, &body, None).await;
        assert_eq!(status, StatusCode::OK);
        // Replaying the same flow token must not mint a second session.
        let (status, _body) = post_verify(&service, &body, None).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
    }
}
