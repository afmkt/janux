use crate::cache::EphemCache;
use crate::config::OTPDTO;
use crate::db::AuthType;
use crate::db::JwtVerify;
use crate::db::Tenant;
use crate::server::ServerState;
use crate::user::User;
use crate::utils::{ApiProblem, ApiResponse, Page};

use crate::tenant::TenantRecord;
use anyhow::Result;
use dashmap::mapref::one::RefMut;
use salvo::prelude::*;
use serde::{Deserialize, Serialize};
use std::sync::LazyLock;
use toasty::*;
#[derive(Debug, toasty::Model, Clone)]
#[allow(clippy::upper_case_acronyms)] // OTP is a domain acronym
pub struct OTP {
    #[key]
    pub id: String,
    #[key]
    #[index]
    pub tenant_id: String,
    #[index]
    pub user_id: uuid::Uuid,

    #[auto]
    pub created_at: jiff::Timestamp,
    #[auto]
    pub updated_at: jiff::Timestamp,

    #[belongs_to(key = user_id, references = id)]
    pub user: Deferred<User>,

    #[belongs_to(key = tenant_id, references = id)]
    pub tenant_record: Deferred<TenantRecord>,
}

/// Module-level cache for OTP verification codes (flow handle -> 6-digit code).
pub static OTP_CODE_CACHE: LazyLock<EphemCache<String, String>> =
    LazyLock::new(|| EphemCache::new("otp_codes", Some(300)));

/// Flow handle -> ceremony JWT (H1). The ceremony JWT's base64 `sub`
/// carries the RESOLVED username, so handing it to the client on the
/// unauthenticated `request` endpoint leaked a phone→username mapping.
/// The client now receives an opaque random handle instead; the JWT —
/// the server-signed envelope binding (name, mobile, signup) — never
/// leaves the process. Same lifetime as the code cache: the handle is
/// meaningless once the one-shot code is consumed or expired.
static OTP_FLOW_CACHE: LazyLock<EphemCache<String, String>> =
    LazyLock::new(|| EphemCache::new("otp_flows", Some(300)));

impl Tenant {
    /// Credential-first nameless signup (G-99 + D1): provisions a nameless
    /// identity within this ceremony, then attaches the mobile the completed
    /// OTP ceremony just proved. All-or-nothing: if the attach fails (e.g. the
    /// mobile was claimed by another user between `request` and `verify`), the
    /// just-created user is rolled back so the number is not burned by an
    /// orphan row.
    #[allow(dead_code)] // wired into otp/verify in Phase 2
    pub async fn signup_user_mobile_nameless(&mut self, mobile: &str) -> Result<User> {
        let user = self.signup_provision_nameless().await?;
        if let Err(e) = self.mobile_create_for_user(user.id, mobile).await {
            // System-initiated rollback — the caller's gate does not apply.
            self.user_delete_by_id(&crate::role::Caller::Bootstrap, user.id)
                .await
                .ok();
            return Err(e);
        }
        Ok(user)
    }

    /// Credential-first nameless signin: the mobile must already belong to an
    /// account. Resolve its owner. Nothing is attached — OTP carries no
    /// verified flag; the completed code check IS the ownership proof. No name
    /// is compared; the credential is the identity.
    #[allow(dead_code)] // wired into otp/verify in Phase 2
    pub async fn signin_user_mobile_nameless(&mut self, mobile: &str) -> Result<User> {
        let user = self.user_by_mobile(mobile).await?;
        Ok(user)
    }
    /// Test fixture: list by external join key (or every number in the
    /// tenant with `None`). Production callers hold the user and list by
    /// user id — credential-first (D1): there is no name-keyed listing in
    /// the product.
    #[cfg(all(test, janux_internal_tests))]
    #[allow(dead_code)] // fixture: not exercised by every target's tests
    pub async fn all_mobiles(&mut self, username: Option<&str>) -> Result<Vec<OTP>> {
        if let Some(user_name) = username {
            let user = self.user(user_name).await?;
            OTP::filter(OTP::fields().user_id().eq(user.id))
                .exec(&mut self.database)
                .await
                .map_err(Into::into)
        } else {
            // Shared-DB scoping: mobile numbers are PII; an unscoped
            // `OTP::all()` would list every tenant's.
            OTP::filter(OTP::fields().tenant_id().eq(&self.name))
                .exec(&mut self.database)
                .await
                .map_err(Into::into)
        }
    }

    /// Test fixture: paginated mobile list by external join key (or every
    /// user with `None`) — the list-API sibling of [`all_mobiles`].
    /// Production callers hold the user and call
    /// [`mobiles_page_for_user`](Self::mobiles_page_for_user).
    #[cfg(all(test, janux_internal_tests))]
    #[allow(dead_code)] // fixture: not exercised by every target's tests
    pub async fn mobiles_page(
        &mut self,
        user: Option<&str>,
        limit: usize,
        offset: usize,
    ) -> Result<Page<OTP>> {
        match user {
            Some(name) => {
                let uid = self.user(name).await?.id;
                self.mobiles_page_for_user(uid, limit, offset).await
            }
            None => {
                // Shared-DB scoping: never list every tenant's mobiles.
                let (fetch, offset) = crate::utils::page_bounds(limit, offset);
                let rows = OTP::filter(OTP::fields().tenant_id().eq(&self.name))
                    .order_by(OTP::fields().id().asc())
                    .limit(fetch)
                    .offset(offset)
                    .exec(&mut self.database)
                    .await
                    .map_err::<anyhow::Error, _>(Into::into)?;
                Ok(Page::from_rows(rows, limit, offset))
            }
        }
    }

    /// UUID-keyed core (credential-first): pages one user's mobiles by id —
    /// no name resolution, so a nameless account lists too.
    pub async fn mobiles_page_for_user(
        &mut self,
        user_id: uuid::Uuid,
        limit: usize,
        offset: usize,
    ) -> Result<Page<OTP>> {
        let (fetch, offset) = crate::utils::page_bounds(limit, offset);
        let rows = OTP::filter(OTP::fields().user_id().eq(user_id))
            .order_by(OTP::fields().id().asc())
            .limit(fetch)
            .offset(offset)
            .exec(&mut self.database)
            .await
            .map_err::<anyhow::Error, _>(Into::into)?;
        Ok(Page::from_rows(rows, limit, offset))
    }

    #[cfg(all(test, janux_internal_tests))]
    #[allow(dead_code)] // fixture: not exercised by every target's tests
    pub async fn mobile_create(&mut self, user_name: &str, mobile: &str) -> Result<()> {
        // Test fixture: resolve by external join key, then attach by id.
        let user = self.user(user_name).await?;
        self.mobile_create_for_user(user.id, mobile).await
    }

    /// UUID-keyed core (credential-first): attaches a mobile to the user with
    /// the given id. G-105 canonicalization lives here — one canonical
    /// spelling per phone. Shared-DB scoping: `OTP.id` is the mobile number
    /// and the PK is (id, tenant_id), so a bare `get_by_id(mobile)` is
    /// tenant-blind — match the full PK. Nameless signup passes a
    /// freshly-provisioned identity's id directly, with no name to resolve.
    pub async fn mobile_create_for_user(
        &mut self,
        user_id: uuid::Uuid,
        mobile: &str,
    ) -> Result<()> {
        // E.164 attach policy: a NEW number states its country and passes
        // structural validation before any row is created.
        let mobile = canonical_mobile_e164(mobile).ok_or_else(|| {
            anyhow::anyhow!(
                "invalid mobile number — E.164 with country code required (e.g. +8613800138000)"
            )
        })?;
        match OTP::get_by_id_and_tenant_id(&mut self.database, &mobile, &self.name).await {
            Ok(otp) => {
                if otp.user_id != user_id {
                    Err(anyhow::anyhow!("Mobile already exist"))
                } else {
                    Ok(())
                }
            }
            Err(_) => toasty::create!(OTP {
                id: mobile,
                tenant_id: self.name.clone(),
                user_id,
            })
            .exec(&mut self.database)
            .await
            .map(|_| ())
            .map_err(Into::into),
        }
    }
    #[cfg(all(test, janux_internal_tests))]
    #[allow(dead_code)] // fixture: not exercised by every target's tests
    pub async fn mobile_delete(&mut self, user_name: &str, mobile: &str) -> Result<()> {
        // Test fixture: resolve by external join key, then delete by id.
        let user = self.user(user_name).await?;
        self.mobile_delete_for_user(user.id, mobile).await
    }

    /// UUID-keyed delete (credential-first): removes the row only when
    /// `user_id` owns it — works for nameless accounts, never touches
    /// another user's number. G-105 canonicalization lives here.
    pub async fn mobile_delete_for_user(
        &mut self,
        user_id: uuid::Uuid,
        mobile: &str,
    ) -> Result<()> {
        let mobile =
            canonical_mobile(mobile).ok_or_else(|| anyhow::anyhow!("invalid mobile number"))?;
        OTP::filter(
            OTP::fields()
                .id()
                .eq(mobile)
                .and(OTP::fields().user_id().eq(user_id)),
        )
        .delete()
        .exec(&mut self.database)
        .await
        .map(|_| ())
        .map_err(Into::into)
    }
}

/// Body for the OTP ceremony's `request` endpoint — credential-first: the
/// MOBILE is the subject (sign-in AND sign-up are decided by it), so there is
/// no name field. The hosted SPA posts exactly `{mobile}` (+ `captcha` when
/// the tenant gates it); a required field here once broke every browser OTP
/// request. The admin removal surface has its own payload ([`RemoveRequest`])
/// — the two share no shape, so neither can accidentally re-break the other.
#[derive(Deserialize, Serialize, Debug, ToSchema)]
struct ReqRequest {
    mobile: String,
    /// ALTCHA proof-of-work payload (base64 `{challenge, solution}` JSON),
    /// required when the tenant has `captcha_enabled`. This endpoint serves
    /// sign-in AND sign-up (the mobile decides), so the one check gates both:
    /// sign-up always proves a human, and the SMS OTP request can no longer
    /// be used as an SMS-bombing tool. See `crate::captcha`.
    #[serde(default)]
    captcha: Option<String>,
}

/// Body for the admin `remove` endpoint: `identifier` is the target
/// (UUID, email, mobile, or external id — resolved via `resolve_admin`),
/// `mobile` the number to detach from it. Split from the ceremony's
/// [`ReqRequest`]: the removal surface needs a target field the nameless
/// ceremony must never require.
#[derive(Deserialize, Serialize, Debug, ToSchema)]
struct RemoveRequest {
    /// Target identifier: UUID, email, mobile, or external id.
    identifier: String,
    mobile: String,
}

#[derive(Deserialize, Debug, ToSchema)]
struct VerifyRequest {
    token: String,
    mobile: String,
    code: String,
    cookie: Option<String>,
    /// Requested session lifetime in seconds (G-90), clamped to the
    /// 15-minute ceiling — a caller may shorten its session, never
    /// lengthen it. Omitted → 15 minutes.
    #[serde(default)]
    lifetime: Option<i64>,
}

/// Payload of the 15-minute OTP JWT. A struct (not a bare `String`) because
/// the claim's `data` field is `#[serde(flatten)]`, which can only serialize
/// maps.
///
/// `signup` fixes the ceremony mode at `request` time: `verify`
/// enforces the recorded mode instead of re-deriving it from DB state that
/// may have changed during the token's lifetime. Tokens minted before this
/// field existed deserialize with `signup = false` — signin-only — which
/// fails closed for the old signup-attach attack.
#[derive(Serialize, Deserialize, Clone, Debug)]
struct OtpData {
    mobile: String,
    #[serde(default)]
    signup: bool,
}

#[derive(Deserialize, Serialize, Debug, ToSchema)]
struct MobileResponse {
    ok: bool,
    code: u16,
    msg: String,
    /// Endpoint-dependent token field (the name is historical):
    /// - `request`: an OPAQUE flow handle — NOT a JWT. Echo it back to
    ///   `verify` as `token`. The ceremony JWT stays server-side (H1):
    ///   its base64 `sub` would leak the resolved username on this
    ///   unauthenticated endpoint.
    /// - `verify` (success): the session JWT.
    jwt: Option<String>,
}

async fn sendsms(config: &OTPDTO, mobile: &str, code: &str) -> anyhow::Result<String> {
    crate::aliclient::send_otp(
        config.api_key.as_str(),
        config.api_secret.as_str(),
        config.endpoint.as_str(),
        config.region_id.as_str(),
        mobile,
        code,
        config.sign_name.as_str(),
        config.template_code.as_str(),
    )
    .await
}

/// Phase 1 of the OTP ceremony — runs WHILE the tenant guard is held:
/// mints the ceremony JWT (needs the tenant's signing key) and draws the
/// 6-digit code. Cheap, local, no network.
async fn prepare_ceremony<'a>(
    tenant: &mut RefMut<'a, String, Tenant>,
    issuer: &str,
    domain: &str,
    mobile: String,
    signup: bool,
) -> Result<(String, String), String> {
    // Credential-first: the ceremony JWT's `sub` is the mobile number — the
    // credential being authenticated — not a stored name.
    if let Ok(token) = tenant
        .jwt_authenticate(
            issuer,
            domain,
            &mobile,
            &OtpData {
                mobile: mobile.clone(),
                signup,
            },
            15,
        )
        .await
    {
        use rsa::rand_core::{OsRng, RngCore};

        let mut rng = OsRng;
        let mut buf = [0u8; 1];
        let mut digits = String::with_capacity(6);
        while digits.len() < 6 {
            rng.fill_bytes(&mut buf);
            // Rejection sampling: 256 is not a multiple of 10, so a bare
            // `buf[0] % 10` would bias digits 0-5 (26/256) over 6-9
            // (25/256) and shrink the effective code space.
            if buf[0] < 250 {
                digits.push(char::from((buf[0] % 10) + b'0'));
            }
        }
        Ok((token, digits))
    } else {
        Err("Fail to issue JWT".to_string())
    }
}

/// Phase 2 of the OTP ceremony — runs AFTER the tenant guard is dropped
/// (H6): the SMS dispatch is the only network hop, and a hung Aliyun peer
/// must not pin the tenant's `DashMap` write guard (which would stall
/// every other request for the domain). Parks the ceremony state under an
/// opaque flow handle and returns it.
async fn dispatch_ceremony(
    domain: &str,
    otp_cfg: &OTPDTO,
    mobile: &str,
    code: String,
    ceremony_jwt: String,
) -> Result<String, String> {
    if sendsms(otp_cfg, mobile, code.as_str()).await.is_ok() {
        // H1: return an opaque flow handle, never the ceremony JWT —
        // its `sub` would disclose the resolved username to whoever
        // called this unauthenticated endpoint. Both cache entries
        // are keyed by the handle; `verify` resolves it back.
        let flow = crate::oidc::random_urlsafe_string();
        let flow_key = format!("{}:{}", domain, flow);
        OTP_FLOW_CACHE
            .insert(flow_key.clone(), ceremony_jwt)
            .await
            .map_err(|_| "Fail to start OTP ceremony".to_string())?;
        OTP_CODE_CACHE
            .insert(flow_key, code)
            .await
            .map_err(|_| "Fail to start OTP ceremony".to_string())?;
        Ok(flow)
    } else {
        Err("Fail to send SMS".to_string())
    }
}

#[endpoint(
    summary = "Request OTP",
    request_body = ReqRequest,
    responses(
        (status_code = 200, description = "Success", body = MobileResponse),
        (status_code = 401, description = "Failed", body = MobileResponse),
        (status_code = 429, description = "Dispatch budget exhausted, or account locked after repeated verify failures", body = MobileResponse)
    )
)]
pub async fn request(req: &mut Request, depot: &mut Depot, res: &mut Response) {
    let mut err_msg: String = String::new();
    let state = depot.get_typed_mut::<ServerState>().unwrap();
    let domain = crate::utils::get_domain(req, state)
        .unwrap_or("")
        .to_string();
    let issuer = crate::utils::get_issuer(req, state).unwrap_or_default();
    if let Some(req_request) = crate::utils::extract::<ReqRequest>(req, None).await {
        // G-105 + E.164 attach policy: canonicalize at the boundary so
        // the ceremony token, throttle key, account lookup and provider
        // dispatch all carry the same form, and refuse non-numbers with
        // a clean 400 instead of an opaque provider failure. (Subsumes
        // the old digits-only throttle key.) `+` numbers are validated
        // HERE — before any SMS credit is spent; bare national numbers
        // stay lenient because they can only resolve to LEGACY rows (the
        // sign-up gate below refuses them before dispatch).
        let trimmed = req_request.mobile.trim();
        let canonical = if trimmed.starts_with('+') {
            canonical_mobile_e164(trimmed)
        } else {
            canonical_mobile(trimmed)
        };
        let Some(mobile) = canonical else {
            res.status_code(StatusCode::BAD_REQUEST);
            res.render(Json(MobileResponse {
                ok: false,
                code: StatusCode::BAD_REQUEST.as_u16(),
                msg: "Invalid mobile number".to_string(),
                jwt: None,
            }));
            return;
        };
        // CAPTCHA gate (tenant opt-in): same two-step discipline as
        // email/request — flag read under a short tenant guard, PoW
        // verification with NO guard held (H6), and BEFORE the per-recipient
        // throttle so a rejected captcha consumes no dispatch budget. The
        // endpoint serves sign-in AND sign-up (the mobile decides), so this
        // one check gates both modes.
        let captcha_required = match state.storage.tenant_by_domain(domain.as_ref()) {
            Some(mut tenant) => crate::captcha::required(&mut tenant).await,
            None => false,
        };
        if captcha_required && let Err(e) = crate::captcha::verify(req_request.captcha.as_deref()).await {
            res.status_code(StatusCode::BAD_REQUEST);
            res.render(Json(MobileResponse {
                ok: false,
                code: StatusCode::BAD_REQUEST.as_u16(),
                msg: e,
                jwt: None,
            }));
            return;
        }
        // per-recipient throttle on top of the per-IP quota —
        // distributed clients must not be able to SMS-bomb one phone.
        let mobile_ident = throttle_digits(&mobile);
        if !crate::utils::send_throttle_allows(&format!("{domain}|mobile:{mobile_ident}"), 3)
            .await
        {
            res.status_code(StatusCode::TOO_MANY_REQUESTS);
            res.render(Json(MobileResponse {
                ok: false,
                code: StatusCode::TOO_MANY_REQUESTS.as_u16(),
                msg: "Too many requests".to_string(),
                jwt: None,
            }));
            return;
        }
        // M-9 day budgets: the per-recipient ceiling (toll fraud per number)
        // and the per-tenant ceiling (the aggregate fraud cap — keyed by
        // TENANT via the domain→tenant router, so multi-domain tenants cannot
        // multiply it). Refused sends consume no budget; a missing router
        // mapping fails CLOSED (an unrouted domain is an inconsistent state —
        // the per-recipient ceiling alone never justifies spending SMS credit).
        let tenant_name = state
            .storage
            .router
            .get(domain.as_str())
            .map(|g| g.value().clone());
        let daily_ok =
            crate::utils::send_daily_allows(domain.as_str(), "mobile", &mobile_ident, crate::utils::SMS_PER_DAY)
                .await
                && match &tenant_name {
                    Some(t) => {
                        crate::utils::tenant_daily_allows(t, crate::utils::TENANT_PER_DAY).await
                    }
                    None => {
                        tracing::warn!(
                            domain = %domain,
                            "dispatch budget: no tenant mapping for domain — failing closed"
                        );
                        false
                    }
                };
        if !daily_ok {
            res.status_code(StatusCode::TOO_MANY_REQUESTS);
            res.render(Json(MobileResponse {
                ok: false,
                code: StatusCode::TOO_MANY_REQUESTS.as_u16(),
                msg: "Too many requests".to_string(),
                jwt: None,
            }));
            return;
        }
        // Credential-first: the lockout gate is keyed on the MOBILE — the
        // OTP identifier — not a claimed name (a nameless account has none).
        // A locked-out account gets no fresh codes: issuing one would burn
        // the recipient's dispatch budget for a ceremony that cannot be
        // verified anyway.
        let gate_key = crate::utils::verify_gate_key(&domain, &mobile);
        if crate::utils::verify_gate_allows(&gate_key).await {
            // DB-backed SMS config (D2: domain → tenant → driver row,
            // instance default as fallback), resolved before the tenant
            // guard (an owned clone — no borrow crosses it).
            let otp_cfg = state.otp_config(domain.as_str()).await;
            if let Some(mut tenant) = state.storage.tenant_by_domain(domain.as_ref()) {
                // A tenant without SMS provider config fails closed with a
                // clean error (same shape as the add flow) instead of
                // panicking the request task.
                let cfg = match otp_cfg {
                    Some(c) => c,
                    None => {
                        res.status_code(StatusCode::UNAUTHORIZED);
                        res.render(Json(MobileResponse {
                            ok: false,
                            code: StatusCode::UNAUTHORIZED.as_u16(),
                            msg: "Unauthorized: Failed to load OTP config".to_string(),
                            jwt: None,
                        }));
                        return;
                    }
                };
                // Credential-first: the mobile decides the ceremony mode —
                // an existing number signs in, an unknown one signs up (verify
                // provisions a nameless identity). No username is involved, so
                // no resolved-identity gate re-check is needed: the mobile-keyed
                // gate above already covers lockout.
                let signup = tenant.user_by_mobile(&mobile).await.is_err();
                // E.164 attach policy: a number that would SIGN UP must
                // state its country — a bare national number can only ever
                // resolve to a legacy row, and attaching one would fail at
                // verify AFTER the SMS was spent. Refuse here, pre-dispatch,
                // with an actionable message. Legacy sign-in is untouched.
                if signup && !mobile.starts_with('+') {
                    res.status_code(StatusCode::BAD_REQUEST);
                    res.render(Json(MobileResponse {
                        ok: false,
                        code: StatusCode::BAD_REQUEST.as_u16(),
                        msg: "Sign-up requires the country code in E.164 format, e.g. +8613800138000"
                            .to_string(),
                        jwt: None,
                    }));
                    return;
                }
                // Phase 1 under the tenant guard: mint the JWT (local, cheap).
                let prepared = prepare_ceremony(
                    &mut tenant,
                    issuer.as_str(),
                    domain.as_str(),
                    mobile.clone(),
                    signup,
                )
                .await;
                // H6: drop the tenant's write guard BEFORE the SMS network
                // hop — a hung Aliyun peer must not stall every other
                // caller for this domain.
                drop(tenant);
                match prepared {
                    Ok((ceremony_jwt, code)) => {
                        match dispatch_ceremony(domain.as_str(), &cfg, &mobile, code, ceremony_jwt)
                            .await
                        {
                            Ok(flow) => {
                                res.status_code(StatusCode::OK);
                                res.render(Json(MobileResponse {
                                    ok: true,
                                    code: StatusCode::OK.as_u16(),
                                    msg: format!("Success{}", err_msg),
                                    jwt: Some(flow),
                                }));
                                return;
                            }
                            Err(e) => {
                                err_msg = e;
                            }
                        }
                    }
                    Err(e) => {
                        err_msg = e;
                    }
                }
            } else {
                err_msg = "Failed to find tenant".to_string();
            }
        } else {
            res.status_code(StatusCode::TOO_MANY_REQUESTS);
            res.render(Json(MobileResponse {
                ok: false,
                code: StatusCode::TOO_MANY_REQUESTS.as_u16(),
                msg: "Too many failed attempts; try again later".to_string(),
                jwt: None,
            }));
            return;
        }
    } else {
        err_msg = "Invalid request".to_string();
    }
    res.status_code(StatusCode::UNAUTHORIZED);
    res.render(Json(MobileResponse {
        ok: false,
        code: StatusCode::UNAUTHORIZED.as_u16(),
        msg: format!("Unauthorized: {}", err_msg),
        jwt: None,
    }))
}

#[endpoint(
    summary = "Verify OTP",
    parameters(
        ("token" = String, Query, description="Unique token"),
        ("mobile" = String, Query, description="User mobile"),
        ("code" = String, Query, description="OTP code"),
    ),
    responses(
        (status_code = 200, description = "Success", body = MobileResponse),
        (status_code = 401, description = "Failed", body = MobileResponse),
        (status_code = 429, description = "Account locked after repeated verify failures", body = MobileResponse)
    )
)]
pub async fn verify(req: &mut Request, depot: &mut Depot, res: &mut Response) {
    let mut err_msg = String::from("");
    // prior factors are inherited only from a session belonging to
    // the user being authenticated; an unrelated session contributes none
    // (passkey pattern). The session is captured here and filtered once the
    // ceremony identity is known below.
    let session = depot
        .get_typed_mut::<JwtVerify>()
        .ok()
        .map(|a| (a.jwt_data.user.clone(), a.jwt_data.mfa.clone()));

    let state = depot.get_typed_mut::<ServerState>().unwrap();
    let domain = crate::utils::get_domain(req, state)
        .unwrap_or("")
        .to_string();
    let issuer = crate::utils::get_issuer(req, state).unwrap_or_default();
    // Set once the claimed identity is known; the failure fall-through at
    // the bottom records against it — but only when the ceremony token
    // validated for that identity (`ceremony_valid`), so junk bodies
    // cannot create lockout entries for arbitrary names and server-side
    // failures are not charged to the account.
    let mut gate_key: Option<String> = None;
    let mut ceremony_valid = false;
    if let Some(verify_reqest) = crate::utils::extract::<VerifyRequest>(req, None).await {
        // M-6: canonicalize the presented mobile EXACTLY like `request`
        // does (G-105 boundary canonicalization — `+` forms through the
        // strict E.164 check, bare forms through the lenient pairing). The
        // ceremony's `sub`/`data.mobile`, the gate key and the row lookup
        // all speak the canonical form, so a client replaying a differently
        // spelled variant of the number it typed (`+86 138-0000-0000`
        // against the canonical `+8613800000000`) still completes ITS OWN
        // ceremony — pre-fix the sub mismatch made verify unable to
        // succeed, burning the one-shot code on every attempt and splitting
        // the lockout accounting per spelling.
        let trimmed = verify_reqest.mobile.trim();
        let canonical = if trimmed.starts_with('+') {
            canonical_mobile_e164(trimmed)
        } else {
            canonical_mobile(trimmed)
        };
        // G-89: attribute the authentication attempt — successes AND
        // failures — to the claimed identity (the canonical form; the raw
        // presented form when it cannot be canonicalized — that case gets
        // the uniform 401 below WITHOUT touching the code or the lockout
        // accounting, matching the junk-body discipline at the tail).
        crate::audit::record_target_detail(
            res,
            "auth",
            canonical.as_deref().unwrap_or(&verify_reqest.mobile),
            "factor=otp",
        );
        let Some(mobile) = canonical else {
            // M-6: an uncanonicalizable mobile can never match a ceremony —
            // uniform failure, no one-shot consumption, no lockout entry.
            res.status_code(StatusCode::UNAUTHORIZED);
            res.render(Json(MobileResponse {
                ok: false,
                code: StatusCode::UNAUTHORIZED.as_u16(),
                msg: format!("Unauthorized: {}", err_msg),
                jwt: None,
            }));
            return;
        };
        // The account gate is checked BEFORE the one-shot code is
        // consumed: a locked-out attacker must not be able to burn the
        // code just issued to the legitimate user.
        let key = crate::utils::verify_gate_key(&domain, &mobile);
        if !crate::utils::verify_gate_allows(&key).await {
            // M-10: UNIFORM response — a locked account is indistinguishable
            // from a wrong-code failure (same 401 + the same generic body the
            // failure tail renders), so the 429/401 split cannot be used as an
            // MFA-presence oracle. `err_msg` is still empty here, matching the
            // failure tail's `format!("Unauthorized: {}", err_msg)` exactly.
            // The gate still runs BEFORE the one-shot code is consumed.
            res.status_code(StatusCode::UNAUTHORIZED);
            res.render(Json(MobileResponse {
                ok: false,
                code: StatusCode::UNAUTHORIZED.as_u16(),
                msg: format!("Unauthorized: {}", err_msg),
                jwt: None,
            }));
            return;
        }
        gate_key = Some(key);
        let flow_key = format!("{}:{}", domain, verify_reqest.token);
        if let Some(stored_code) = OTP_CODE_CACHE.get_one_shot(&flow_key).await {
            if let Some(mut tenant) = state.storage.tenant_by_domain(domain.as_ref()) {
                // H1: the client presents the opaque flow handle; the
                // ceremony JWT it maps to never left the server. The
                // handle is consumed alongside the one-shot code.
                let data_wrap = match OTP_FLOW_CACHE.get_one_shot(&flow_key).await {
                    Some(ceremony) => {
                        tenant
                            .jwt_verify::<OtpData>(issuer.as_str(), &mobile, &ceremony)
                            .await
                    }
                    None => Err(anyhow::anyhow!("unknown OTP flow handle")),
                };
                if data_wrap.is_ok() {
                    ceremony_valid = true;
                    let data = data_wrap.unwrap();
                    if data.mobile == mobile
                        // Low (P2-15): constant-time code compare — the
                        // OIDC PKCE verifier compare already uses this; a
                        // one-shot code must not leak by timing.
                        && crate::oidc::constant_time_eq(
                            stored_code.as_bytes(),
                            verify_reqest.code.as_bytes(),
                        )
                    {
                        let bound = if data.signup {
                            tenant
                                .signup_user_mobile_nameless(&mobile)
                                .await
                                .map(|u| u.id)
                        } else {
                            tenant
                                .signin_user_mobile_nameless(&mobile)
                                .await
                                .map(|u| u.id)
                        };
                        if let Ok(user_id) = bound {
                            let uid = user_id.to_string();
                            let mut previous_fa = session
                                .as_ref()
                                .filter(|(user, _)| *user == uid)
                                .map(|(_, mfa)| mfa.clone())
                                .unwrap_or_default();
                            previous_fa.insert(AuthType::OTP.as_str().to_string());
                            if let Ok(jwt) = tenant
                                .authenticate_jwt_by_id(
                                    &previous_fa,
                                    issuer.as_str(),
                                    domain.as_ref(),
                                    user_id,
                                    crate::utils::clamped_token_lifetime_minutes(
                                        verify_reqest.lifetime,
                                        15,
                                    ),
                                )
                                .await
                            {
                                if let Some(key) = &gate_key {
                                    crate::utils::clear_verify_failures(key).await;
                                }
                                // M-11: the client-chosen cookie NAME is
                                // ignored — the canonical SESSION_COOKIE with
                                // the operator scope (the cookie `refresh`/
                                // `logout` manipulate) is always set. Arbitrary
                                // names enabled cookie planting (login CSRF),
                                // sibling-cookie clobbering, and host-only vs
                                // scoped divergence (first-match wins →
                                // post-refresh 401s). The SPA passes the
                                // canonical name (G-139): transparent for it.
                                if verify_reqest.cookie.is_some() {
                                    let scope = state.session_config(&domain).cookie_scope;
                                    crate::verify::set_session_cookie(
                                        res,
                                        Some(&jwt),
                                        scope.as_deref(),
                                    );
                                }
                                res.status_code(StatusCode::OK);
                                res.render(Json(MobileResponse {
                                    ok: true,
                                    code: StatusCode::OK.as_u16(),
                                    msg: format!("Success{}", err_msg),
                                    jwt: Some(jwt),
                                }));
                                return;
                            }
                        }
                    }
                }
            } else {
                err_msg = "Failed to find tenant".to_string();
            }
        } else {
            err_msg = "Invalid request".to_string();
        }
    } else {
        err_msg = "Invalid request".to_string();
    }
    // Every failed verify of a VALID ceremony counts against the account,
    // across ceremonies: the one-shot code bounds guesses per ceremony,
    // this bounds the request→verify loop itself. Attempts without a
    // token valid for the claimed identity are not recorded — they guess
    // nothing, and recording them would let junk traffic flood the
    // lockout cache.
    if ceremony_valid && let Some(key) = &gate_key {
        crate::utils::record_verify_failure(key).await;
    }
    res.status_code(StatusCode::UNAUTHORIZED);
    res.render(Json(MobileResponse {
        ok: false,
        code: StatusCode::UNAUTHORIZED.as_u16(),
        msg: format!("Unauthorized: {}", err_msg),
        jwt: None,
    }))
}

#[endpoint(
    summary = "Remove OTP",
    parameters(
        ("identifier" = String, Query, description="Target identifier: UUID, email, mobile, or external id"),
        ("mobile" = String, Query, description="Mobile number to detach from the target"),
    ),
    responses(
        (status_code = 200, description = "Success", body = MobileResponse),
        (status_code = 400, description = "Failed", body = MobileResponse),
        (status_code = 401, description = "No verified session", body = ApiProblem),
        (status_code = 403, description = "Level gate refused the target user", body = ApiProblem)
    )
)]

pub async fn remove(req: &mut Request, depot: &mut Depot, res: &mut Response) {
    // H3: credential removal is a user-lifecycle mutation — the caller
    // must outrank the target on the role ladder (the same gate
    // `user_delete` enforces), or a lower admin could strip root's login
    // factors. Fail closed without a verified session.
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
    if let Some(req_request) = crate::utils::extract::<RemoveRequest>(req, None).await
        && !req_request.identifier.is_empty()
        && let Some(mut tenant) = state.storage.tenant_by_domain(domain.as_ref())
    {
        crate::audit::record_target_detail(
            res,
            "credential",
            &format!("mobile:{}", req_request.mobile),
            &format!("user={},flow=remove", req_request.identifier),
        );
        // Credential-first: `name` is an IDENTIFIER (UUID, email, mobile, or
        // external id — `resolve_admin`); removal acts BY ID.
        let target = match tenant.resolve_admin(&req_request.identifier).await {
            Ok(t) => t,
            Err(_) => {
                res.status_code(StatusCode::BAD_REQUEST);
                res.render(Json(MobileResponse {
                    ok: false,
                    code: StatusCode::BAD_REQUEST.as_u16(),
                    msg: "Failure".to_string(),
                    jwt: None,
                }));
                return;
            }
        };
        if let Err(e) = tenant.require_above_user(&caller, target.id).await {
            crate::utils::render_admin_error(res, e);
            return;
        }
        if tenant
            .mobile_delete_for_user(target.id, &req_request.mobile)
            .await
            .is_ok()
        {
            res.status_code(StatusCode::OK);
            res.render(Json(MobileResponse {
                ok: true,
                code: StatusCode::OK.as_u16(),
                msg: "Success".to_string(),
                jwt: None,
            }));
            return;
        }
    }

    res.status_code(StatusCode::BAD_REQUEST);
    res.render(Json(MobileResponse {
        ok: false,
        code: StatusCode::BAD_REQUEST.as_u16(),
        msg: "Failure".to_string(),
        jwt: None,
    }))
}

#[derive(Deserialize, Serialize, Debug, ToSchema)]
struct RemoveSelfRequest {
    pub mobile: String,
}

#[endpoint(
    summary = "Remove a mobile number from the authenticated user's own account",
    description = "Self-service removal, sudo-gated like every credential mutation: a freshly authenticated session is required, and a removal that would leave the account with no login factor is refused (the G-101 self-lockout). The number must belong to the session's own user.",
    request_body = RemoveSelfRequest,
    responses(
        (status_code = 200, description = "Success", body = ApiResponse<()>),
        (status_code = 400, description = "Refused — last login factor, or the number is not yours", body = ApiProblem),
        (status_code = 401, description = "No verified session", body = ApiProblem),
        (status_code = 403, description = "Sudo window expired — re-authenticate", body = ApiProblem)
    )
)]
pub async fn remove_self(req: &mut Request, depot: &mut Depot, res: &mut Response) {
    // Sudo gate (G-132): stripping a login factor needs a freshly
    // authenticated session — a stolen-and-rotated session must not be able
    // to lock the victim out.
    // Credential-first: the session's own UUID is the actor — the
    // transitional username claim is empty for nameless accounts.
    let user = match depot.get_typed_mut::<JwtVerify>() {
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
    let Some(req_request) = crate::utils::extract::<RemoveSelfRequest>(req, None).await else {
        res.status_code(StatusCode::BAD_REQUEST);
        res.render(Json(ApiProblem::validation_error("Invalid request")));
        return;
    };
    let mobile = req_request.mobile.trim().to_string();
    if mobile.is_empty() {
        res.status_code(StatusCode::BAD_REQUEST);
        res.render(Json(ApiProblem::validation_error("Mobile is required")));
        return;
    }
    let Some(mut tenant) = state.storage.tenant_by_domain(domain.as_ref()) else {
        res.status_code(StatusCode::BAD_REQUEST);
        res.render(Json(ApiProblem::validation_error("Failed to find tenant")));
        return;
    };
    // Last-factor guard: refuse a removal that would leave no login factor.
    // Fail closed — an uncomputable count refuses rather than risk a lockout.
    if tenant
        .login_factor_count_for_user(user, &domain)
        .await
        .unwrap_or(0)
        <= 1
    {
        crate::audit::record_target_detail(
            res,
            "credential",
            &format!("mobile:{mobile}"),
            &format!("user={uid},flow=remove-self,refused=last-factor"),
        );
        res.status_code(StatusCode::BAD_REQUEST);
        res.render(Json(ApiProblem::validation_error(
            "This is your only login factor — removing it would lock you out. Add another credential first.",
        )));
        return;
    }
    crate::audit::record_target_detail(
        res,
        "credential",
        &format!("mobile:{mobile}"),
        &format!("user={uid},flow=remove-self"),
    );
    match tenant.mobile_delete_for_user(user, &mobile).await {
        Ok(()) => {
            res.status_code(StatusCode::OK);
            res.render(Json(ApiResponse::ok(())));
        }
        Err(_) => {
            res.status_code(StatusCode::BAD_REQUEST);
            res.render(Json(ApiProblem::validation_error(
                "Failed to remove mobile number",
            )));
        }
    }
}

#[derive(Deserialize, Serialize, Debug, ToSchema)]
struct AllMobileRequest {
    /// Optional target identifier: UUID, email, mobile, or external id.
    /// Omitted → the caller's own user.
    pub identifier: Option<String>,
}
#[derive(Deserialize, Serialize, Debug, ToSchema)]
/// One number of the listed target. No owner label: the listing is
/// already scoped to one user, and the number is self-describing.
struct MobileEntry {
    pub mobile: String,
}

#[endpoint(
    summary = "List a target user's mobile numbers: self for any session, any user for admin",
    request_body = AllMobileRequest,
    parameters(
        ("limit" = Option<usize>, Query, description = "Max items per page (server-enforced default and cap)"),
        ("offset" = Option<usize>, Query, description = "Number of items to skip"),
    ),
    responses(
        (status_code = 200, description = "Success", body = ApiResponse<Page<MobileEntry>>),
        (status_code = 400, description = "Failed", body = ApiProblem),
        (status_code = 401, description = "No verified session", body = ApiProblem),
        (status_code = 403, description = "Caller may not read this user's credentials", body = ApiProblem)
    )
)]
pub async fn list_mobiles(req: &mut Request, depot: &mut Depot, res: &mut Response) {
    // G-140: credential *listing* is self-scoped by default (see
    // `email::list_emails`). Any authenticated caller reads its own numbers;
    // only an admin-tier caller may name a different user. `name` omitted →
    // the caller's own user. Fail closed without a session. Mirrors
    // `totp::list_totp` (name-scoped, paginated) — the only addition is the
    // per-target gate, so a non-admin cannot enumerate others.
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
    let (limit, offset) = crate::utils::page_params(req);
    if let Some(req_request) = crate::utils::extract::<AllMobileRequest>(req, None).await
        && let Some(mut tenant) = state.storage.tenant_by_domain(domain.as_ref())
    {
        // Resolve the target: an explicit `identifier` (admin naming a
        // target), else the caller's OWN user via the session UUID
        // (credential-first — the session's UUID is the identity).
        let explicit = req_request
            .identifier
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let target = match (&caller, explicit) {
            (crate::role::Caller::Jwt(d), None) => match uuid::Uuid::parse_str(&d.user) {
                Ok(id) => tenant.user_by_id(id).await.ok(),
                Err(_) => None,
            },
            // Credential-first: an explicit target is an IDENTIFIER
            // (`resolve_admin`) — UUID, email, mobile, or external id.
            (_, Some(n)) => tenant.resolve_admin(n).await.ok(),
            _ => None,
        };
        if let Some(target) = target {
            crate::audit::record_target_detail(
                res,
                "credential",
                "list",
                &format!("user={},flow=list", target.id),
            );
            // Gate: a non-admin may name only its own user; an admin any user. The
            // target is always resolved, so the page is single-owner and the
            // entry's owner comes from the resolved target, not the (unloaded)
            // deferred `OTP.user` join.
            if let Err(e) = tenant.require_self_or_admin(&caller, &target).await {
                crate::utils::render_admin_error(res, e);
                return;
            }
            if let Ok(page) = tenant.mobiles_page_for_user(target.id, limit, offset).await {
                let page = page.map(|a| MobileEntry {
                    mobile: a.id.clone(),
                });
                res.status_code(StatusCode::OK);
                res.render(Json(ApiResponse::ok(page)));
                return;
            }
        }
    }

    res.status_code(StatusCode::BAD_REQUEST);
    res.render(Json(ApiProblem::validation_error(
        "Failed to list mobile numbers",
    )));
}

// ── session-gated mobile add ─────────────────────────────────────────
//
// Closing removed the implicit resolve-or-create path, so an existing
// user had no way to attach a phone. These endpoints restore it the safe
// way: the ceremony is session-gated and the credential is attached to the
// session's own user — never to a client-supplied name. The SMS code to
// the NEW number proves possession before anything is attached.

#[derive(Deserialize, Serialize, Debug, ToSchema)]
struct MobileAddRequest {
    pub mobile: String,
}

#[derive(Deserialize, Serialize, Debug, ToSchema)]
struct MobileAddVerifyRequest {
    pub token: String,
    pub code: String,
}

/// Admin-driven attach: the target `name` and the new `mobile` to prove.
/// Gated by `require_above_user` (H3) — the caller must outrank the target.
#[derive(Deserialize, Serialize, Debug, ToSchema)]
pub struct MobileAttachRequest {
    /// Target identifier: UUID, email, mobile, or external id.
    pub identifier: String,
    pub mobile: String,
}

/// Second half of the admin-driven attach: the proof token from
/// `mobile/attach`, the one-time code texted to the number, and the target
/// `identifier` (re-gated at verify so a changed admin session cannot reuse
/// a token against a now-forbidden target).
#[derive(Deserialize, Serialize, Debug, ToSchema)]
pub struct MobileAttachVerifyRequest {
    /// Target identifier: UUID, email, mobile, or external id.
    pub identifier: String,
    pub token: String,
    pub code: String,
}

/// Payload of the 15-minute add-ceremony JWT. The subject is the
/// session user at `add` time; `add_verify` attaches only to that user.
/// Tokens live under the `otp_add:` cache namespace, so a login ceremony
/// can never consume one and vice versa.
#[derive(Serialize, Deserialize, Clone, Debug)]
struct OtpAddData {
    mobile: String,
}

/// The canonical spelling of a mobile identifier (G-105): separators
/// (spaces, dashes, parens, dots) stripped, a leading `+` preserved,
/// every remaining character an ASCII digit. `None` when what is left is
/// empty or non-numeric. The ceremony proves the number receives SMS
/// under ANY formatting — canonicalization guarantees one spelling per
/// phone for storage, lookup and uniqueness, and this is the single
/// format check that earns its keep because the provider would otherwise
/// fail (or silently succeed) on variants.
///
/// This is the LENIENT pairing — lookups, deletes, and throttle keys all
/// fold through it, so legacy `+`-less rows keep resolving forever. NEW
/// numbers attach under the strict E.164 form ([`canonical_mobile_e164`]).
pub fn canonical_mobile(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    let (plus, rest) = match trimmed.strip_prefix('+') {
        Some(r) => (true, r),
        None => (false, trimmed),
    };
    let cleaned: String = rest
        .chars()
        .filter(|c| !matches!(c, ' ' | '-' | '(' | ')' | '.'))
        .collect();
    if cleaned.is_empty() || !cleaned.chars().all(|c| c.is_ascii_digit()) {
        return None;
    }
    Some(if plus { format!("+{cleaned}") } else { cleaned })
}

/// The strict attach form (E.164 policy): a NEW number must state its
/// country — a leading `+` is required, never inferred — and pass
/// structural validation via phonelib: known country code, plan-consistent
/// length, assigned NANP area code, valid exchange. Separators normalize
/// away, so "+86 138-0000.0000" and "+8613800000000" are ONE number.
/// Validation is STRUCTURAL, not range-allocation: a number whose range
/// opened recently is still accepted — the gate exists to stop typos and
/// junk BEFORE an SMS credit is spent, not to act as a carrier directory.
///
/// The lenient [`canonical_mobile`] remains the lookup/delete/throttle
/// spelling so legacy `+`-less rows keep resolving; every NEW attach
/// stores this E.164 form, which collapses the `13800000000` vs
/// `+8613800000000` double-identity for all newly attached numbers.
pub fn canonical_mobile_e164(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    // phonelib would also resolve bare NANP digits and `00`-international
    // dialing; a new number must state its country explicitly, so the `+`
    // is enforced here before delegating.
    if !trimmed.starts_with('+') {
        return None;
    }
    phonelib::normalize_phone_number(trimmed)
}

/// The throttle key form of a canonical mobile: digits only, so a `+`
/// country-code prefix cannot rotate around the per-recipient budget
/// (the canonical form itself keeps the `+` for storage/lookup).
fn throttle_digits(canonical: &str) -> String {
    canonical.chars().filter(|c| c.is_ascii_digit()).collect()
}

fn generate_otp_code() -> String {
    use rsa::rand_core::{OsRng, RngCore};
    let mut rng = OsRng;
    let mut buf = [0u8; 1];
    let mut digits = String::with_capacity(6);
    while digits.len() < 6 {
        rng.fill_bytes(&mut buf);
        digits.push(char::from((buf[0] % 10) + b'0'));
    }
    digits
}

#[endpoint(
    summary = "Add a mobile number to the session's own account",
    request_body = MobileAddRequest,
    responses(
        (status_code = 200, description = "Success — SMS code sent", body = MobileResponse),
        (status_code = 401, description = "No valid session or failed", body = MobileResponse),
        (status_code = 429, description = "Per-recipient dispatch budget exhausted", body = MobileResponse)
    )
)]
pub async fn add(req: &mut Request, depot: &mut Depot, res: &mut Response) {
    let err_msg: String;
    // session-gated — the identity comes from the validated session
    // (hoop), never from the request body. Credential-first: the session's
    // own UUID anchors the ceremony (the transitional username claim is
    // empty for nameless accounts).
    let user = match depot.get_typed_mut::<JwtVerify>() {
        // G-132 sudo mode: attaching a login credential requires a freshly
        // AUTHENTICATED session, not a merely rotated one — a stolen
        // session must not be able to make the takeover persistent.
        Ok(v) if !crate::verify::session_is_fresh(v) => {
            crate::verify::mark_reauth_required(res);
            res.render(Json(MobileResponse {
                ok: false,
                code: StatusCode::FORBIDDEN.as_u16(),
                msg: "Re-authentication required before changing credentials".to_string(),
                jwt: None,
            }));
            return;
        }
        Ok(v) => match uuid::Uuid::parse_str(&v.jwt_data.user) {
            Ok(id) => id,
            Err(_) => {
                res.status_code(StatusCode::UNAUTHORIZED);
                res.render(Json(MobileResponse {
                    ok: false,
                    code: StatusCode::UNAUTHORIZED.as_u16(),
                    msg: "Unauthorized: no valid session".to_string(),
                    jwt: None,
                }));
                return;
            }
        },
        Err(_) => {
            res.status_code(StatusCode::UNAUTHORIZED);
            res.render(Json(MobileResponse {
                ok: false,
                code: StatusCode::UNAUTHORIZED.as_u16(),
                msg: "Unauthorized: no valid session".to_string(),
                jwt: None,
            }));
            return;
        }
    };
    let uid = user.to_string();
    let state = depot.get_typed_mut::<ServerState>().unwrap();
    let domain = crate::utils::get_domain(req, state)
        .unwrap_or("")
        .to_string();
    let issuer = crate::utils::get_issuer(req, state).unwrap_or_default();
    if let Some(req_request) = crate::utils::extract::<MobileAddRequest>(req, None).await {
        crate::audit::record_target_detail(
            res,
            "credential",
            &format!("mobile:{}", req_request.mobile),
            &format!("user={uid},flow=add"),
        );
        // G-105 + E.164 attach policy: adding is a NEW attach — the
        // number must state its country and pass structural validation
        // here, before the ceremony (and any SMS spend) starts.
        let Some(mobile) = canonical_mobile_e164(&req_request.mobile) else {
            res.status_code(StatusCode::BAD_REQUEST);
            res.render(Json(MobileResponse {
                ok: false,
                code: StatusCode::BAD_REQUEST.as_u16(),
                msg: "Invalid mobile number — include the country code, e.g. +8613800138000"
                    .to_string(),
                jwt: None,
            }));
            return;
        };
        // per-recipient throttle — adding must not become an SMS
        // bomb either.
        if !crate::utils::send_throttle_allows(
            &format!("{domain}|mobile:{}", throttle_digits(&mobile)),
            3,
        )
        .await
        {
            res.status_code(StatusCode::TOO_MANY_REQUESTS);
            res.render(Json(MobileResponse {
                ok: false,
                code: StatusCode::TOO_MANY_REQUESTS.as_u16(),
                msg: "Too many requests".to_string(),
                jwt: None,
            }));
            return;
        }
        if !mobile.is_empty() {
            // DB-backed SMS config (D2: domain → tenant → driver row,
            // instance default as fallback), resolved before the tenant
            // guard (an owned clone — no borrow crosses it).
            let otp_cfg = state.otp_config(domain.as_str()).await;
            if let Some(mut tenant) = state.storage.tenant_by_domain(domain.as_ref()) {
                if tenant.user_by_mobile(&mobile).await.is_ok() {
                    err_msg = "Mobile already in use".to_string();
                } else {
                    let cfg = match otp_cfg {
                        Some(c) => c,
                        None => {
                            err_msg = "Failed to load OTP config".to_string();
                            res.status_code(StatusCode::UNAUTHORIZED);
                            res.render(Json(MobileResponse {
                                ok: false,
                                code: StatusCode::UNAUTHORIZED.as_u16(),
                                msg: format!("Unauthorized: {}", err_msg),
                                jwt: None,
                            }));
                            return;
                        }
                    };
                    match tenant
                        .jwt_authenticate(
                            issuer.as_str(),
                            domain.as_str(),
                            // Credential-first: the ceremony's sub is the
                            // session user's UUID — the binding `add_verify`
                            // checks, never a name.
                            &uid,
                            &OtpAddData {
                                mobile: mobile.clone(),
                            },
                            15,
                        )
                        .await
                    {
                        Ok(token) => {
                            let code = generate_otp_code();
                            // G-153: drop the tenant write guard BEFORE the
                            // SMS network hop (the H6 pattern from the
                            // login request flow) — a slow provider must
                            // not stall every request for the tenant.
                            drop(tenant);
                            if sendsms(&cfg, &mobile, code.as_str()).await.is_ok() {
                                OTP_CODE_CACHE
                                    .insert(format!("otp_add:{}:{}", domain, token), code)
                                    .await
                                    .ok();
                                res.status_code(StatusCode::OK);
                                res.render(Json(MobileResponse {
                                    ok: true,
                                    code: StatusCode::OK.as_u16(),
                                    msg: "Success".to_string(),
                                    jwt: Some(token),
                                }));
                                return;
                            }
                            err_msg = "Fail to send SMS".to_string();
                        }
                        Err(_) => {
                            err_msg = "Fail to issue JWT".to_string();
                        }
                    }
                }
            } else {
                err_msg = "Failed to find tenant".to_string();
            }
        } else {
            err_msg = "Empty mobile".to_string();
        }
    } else {
        err_msg = "Invalid request".to_string();
    }
    res.status_code(StatusCode::UNAUTHORIZED);
    res.render(Json(MobileResponse {
        ok: false,
        code: StatusCode::UNAUTHORIZED.as_u16(),
        msg: format!("Unauthorized: {}", err_msg),
        jwt: None,
    }));
}

#[endpoint(
    summary = "Complete a session-gated mobile add",
    request_body = MobileAddVerifyRequest,
    responses(
        (status_code = 200, description = "Success — mobile attached to the session's account", body = MobileResponse),
        (status_code = 401, description = "No valid session, unknown/consumed token, wrong code, or the number was claimed in the meantime", body = MobileResponse),
        (status_code = 403, description = "Sudo window expired — re-authenticate (P2-15: completing an add is gated like starting one)", body = MobileResponse)
    )
)]
pub async fn add_verify(req: &mut Request, depot: &mut Depot, res: &mut Response) {
    let err_msg: String;
    // Credential-first: the session's own UUID is the actor and the
    // ceremony binding — no name resolution anywhere in this flow.
    let uid = match depot.get_typed_mut::<JwtVerify>() {
        // P2-15 Low: COMPLETING an add is a credential mutation — the same
        // sudo gate the `add` that started it enforces. A stale (rotated but
        // still valid) session must not finish attaching a mobile even while
        // holding the one-shot token; the gate mirrors `add`'s.
        Ok(v) if !crate::verify::session_is_fresh(v) => {
            crate::verify::mark_reauth_required(res);
            res.render(Json(MobileResponse {
                ok: false,
                code: StatusCode::FORBIDDEN.as_u16(),
                msg: "Re-authentication required before changing credentials".to_string(),
                jwt: None,
            }));
            return;
        }
        Ok(v) => v.jwt_data.user.clone(),
        Err(_) => {
            res.status_code(StatusCode::UNAUTHORIZED);
            res.render(Json(MobileResponse {
                ok: false,
                code: StatusCode::UNAUTHORIZED.as_u16(),
                msg: "Unauthorized: no valid session".to_string(),
                jwt: None,
            }));
            return;
        }
    };
    let Ok(user_id) = uuid::Uuid::parse_str(&uid) else {
        res.status_code(StatusCode::UNAUTHORIZED);
        res.render(Json(MobileResponse {
            ok: false,
            code: StatusCode::UNAUTHORIZED.as_u16(),
            msg: "Unauthorized: no valid session".to_string(),
            jwt: None,
        }));
        return;
    };
    let state = depot.get_typed_mut::<ServerState>().unwrap();
    let domain = crate::utils::get_domain(req, state)
        .unwrap_or("")
        .to_string();
    let issuer = crate::utils::get_issuer(req, state).unwrap_or_default();
    if let Some(verify_request) = crate::utils::extract::<MobileAddVerifyRequest>(req, None).await {
        crate::audit::record_target_detail(res, "auth", &uid, "factor=otp,flow=add");
        if let Some(mut tenant) = state.storage.tenant_by_domain(domain.as_ref()) {
            let stored = OTP_CODE_CACHE
                .get_one_shot(&format!("otp_add:{}:{}", domain, verify_request.token))
                .await;
            if let Some(stored_code) = stored
                && let Ok(data) = tenant
                    .jwt_verify::<OtpAddData>(&issuer, &uid, &verify_request.token)
                    .await
                // Low (P2-15): constant-time code compare.
                && crate::oidc::constant_time_eq(
                    stored_code.as_bytes(),
                    verify_request.code.as_bytes(),
                )
            {
                if tenant
                    .mobile_create_for_user(user_id, &data.mobile)
                    .await
                    .is_ok()
                {
                    res.status_code(StatusCode::OK);
                    res.render(Json(MobileResponse {
                        ok: true,
                        code: StatusCode::OK.as_u16(),
                        msg: "Success".to_string(),
                        jwt: None,
                    }));
                    return;
                }
                err_msg = "Mobile already in use".to_string();
            } else {
                err_msg = "Invalid or expired token".to_string();
            }
        } else {
            err_msg = "Failed to find tenant".to_string();
        }
    } else {
        err_msg = "Invalid request".to_string();
    }
    res.status_code(StatusCode::UNAUTHORIZED);
    res.render(Json(MobileResponse {
        ok: false,
        code: StatusCode::UNAUTHORIZED.as_u16(),
        msg: format!("Unauthorized: {}", err_msg),
        jwt: None,
    }));
}

// ── admin-driven mobile attach (possession-proven) ─────────────────────
//
// `email/attach` VOUCHES a credential (G-131): a possession factor like a
// mobile cannot be vouched, so the admin-driven attach instead *proves* it.
// The admin specifies a target identifier and a new number; `attach` texts
// a one-time code to that number, and `attach/verify` attaches it only once the code is
// presented. Both steps are H3 level-gated (`require_above_user`), so a lower
// admin cannot grant a login factor onto an equal-or-higher account, and the
// proof token is bound to the *target* user, not the caller.

#[endpoint(
    summary = "Admin-driven mobile attach: text a one-time code to a target user's new number",
    description = "G-131 (admin), possession-proven. The admin specifies a target identifier and a new mobile; the system texts a one-time code to that number and attaches it only once the admin proves possession (call `mobile/attach/verify`). Unlike `email/attach` this vouches nothing — a possession factor must be proven, so the number never lands unverified. H3 level-gated: the caller must outrank the target, so a lower admin cannot grant a login factor onto an equal-or-higher account.",
    request_body = MobileAttachRequest,
    responses(
        (status_code = 200, description = "Success — SMS code sent", body = MobileResponse),
        (status_code = 400, description = "Unknown user, invalid number, or the number is already in use", body = MobileResponse),
        (status_code = 401, description = "No verified session", body = ApiProblem),
        (status_code = 403, description = "Caller does not outrank the target user", body = ApiProblem),
        (status_code = 429, description = "Per-recipient dispatch budget exhausted", body = MobileResponse)
    )
)]
pub async fn attach(req: &mut Request, depot: &mut Depot, res: &mut Response) {
    // H3: a credential mutation — the caller must outrank the target. Fail
    // closed without a session; vouch nothing (a possession factor is proven).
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
    let issuer = crate::utils::get_issuer(req, state).unwrap_or_default();
    let req_request = match crate::utils::extract::<MobileAttachRequest>(req, None).await {
        Some(r) => r,
        None => {
            res.status_code(StatusCode::BAD_REQUEST);
            res.render(Json(MobileResponse {
                ok: false,
                code: StatusCode::BAD_REQUEST.as_u16(),
                msg: "Invalid request".to_string(),
                jwt: None,
            }));
            return;
        }
    };
    if req_request.identifier.is_empty() {
        res.status_code(StatusCode::BAD_REQUEST);
        res.render(Json(MobileResponse {
            ok: false,
            code: StatusCode::BAD_REQUEST.as_u16(),
            msg: "Unknown user".to_string(),
            jwt: None,
        }));
        return;
    }
    // DB-backed SMS config (D2), resolved before the tenant guard is taken
    // (an owned clone — no borrow crosses the guard).
    let otp_cfg = state.otp_config(domain.as_str()).await;
    let mut tenant = match state.storage.tenant_by_domain(domain.as_ref()) {
        Some(t) => t,
        None => {
            res.status_code(StatusCode::BAD_REQUEST);
            res.render(Json(MobileResponse {
                ok: false,
                code: StatusCode::BAD_REQUEST.as_u16(),
                msg: "Failed to find tenant".to_string(),
                jwt: None,
            }));
            return;
        }
    };
    // H3: the caller must outrank the target before we spend an SMS.
    // Credential-first: `name` is an IDENTIFIER (`resolve_admin`); the proof
    // token is bound to the RESOLVED account id (never the typed string).
    let target = match tenant.resolve_admin(&req_request.identifier).await {
        Ok(t) => t,
        Err(_) => {
            res.status_code(StatusCode::BAD_REQUEST);
            res.render(Json(MobileResponse {
                ok: false,
                code: StatusCode::BAD_REQUEST.as_u16(),
                msg: "Unknown user".to_string(),
                jwt: None,
            }));
            return;
        }
    };
    if let Err(e) = tenant.require_above_user(&caller, target.id).await {
        crate::utils::render_admin_error(res, e);
        return;
    }
    crate::audit::record_target_detail(
        res,
        "credential",
        &format!("mobile:{}", req_request.mobile),
        &format!("user={},flow=attach", req_request.identifier),
    );
    // G-105 + E.164 attach policy: an admin attach is a NEW number —
    // validated at the boundary; non-E.164 input gets a clean 400.
    let Some(mobile) = canonical_mobile_e164(&req_request.mobile) else {
        res.status_code(StatusCode::BAD_REQUEST);
        res.render(Json(MobileResponse {
            ok: false,
            code: StatusCode::BAD_REQUEST.as_u16(),
            msg: "Invalid mobile number — include the country code, e.g. +8613800138000"
                .to_string(),
            jwt: None,
        }));
        return;
    };
    // per-recipient throttle — adding must not become an SMS bomb.
    if !crate::utils::send_throttle_allows(
        &format!("{domain}|mobile:{}", throttle_digits(&mobile)),
        3,
    )
    .await
    {
        res.status_code(StatusCode::TOO_MANY_REQUESTS);
        res.render(Json(MobileResponse {
            ok: false,
            code: StatusCode::TOO_MANY_REQUESTS.as_u16(),
            msg: "Too many requests".to_string(),
            jwt: None,
        }));
        return;
    }
    // Foreign ownership is refused — a number already in use cannot be
    // re-pointed at another user (ownership disputes are never settled here).
    if tenant.user_by_mobile(&mobile).await.is_ok() {
        res.status_code(StatusCode::BAD_REQUEST);
        res.render(Json(MobileResponse {
            ok: false,
            code: StatusCode::BAD_REQUEST.as_u16(),
            msg: "Mobile already in use".to_string(),
            jwt: None,
        }));
        return;
    }
    let cfg = match otp_cfg {
        Some(c) => c,
        None => {
            res.status_code(StatusCode::UNAUTHORIZED);
            res.render(Json(MobileResponse {
                ok: false,
                code: StatusCode::UNAUTHORIZED.as_u16(),
                msg: "Failed to load OTP config".to_string(),
                jwt: None,
            }));
            return;
        }
    };
    // Bind the proof token to the TARGET user (not the caller) so
    // `attach_verify` can only attach to the vouched target — by the
    // account's UUID, resolved once above.
    let target_sub = target.id.to_string();
    if let Ok(token) = tenant
        .jwt_authenticate(
            issuer.as_str(),
            domain.as_str(),
            &target_sub,
            &OtpAddData {
                mobile: mobile.clone(),
            },
            15,
        )
        .await
    {
        let code = generate_otp_code();
        // G-153: drop the tenant write guard before the SMS network hop —
        // a slow provider must not stall every request for the tenant.
        drop(tenant);
        if sendsms(&cfg, &mobile, code.as_str()).await.is_ok() {
            OTP_CODE_CACHE
                .insert(format!("otp_attach:{}:{}", domain, token), code)
                .await
                .ok();
            res.status_code(StatusCode::OK);
            res.render(Json(MobileResponse {
                ok: true,
                code: StatusCode::OK.as_u16(),
                msg: "Success".to_string(),
                jwt: Some(token),
            }));
            return;
        }
    }
    res.status_code(StatusCode::BAD_REQUEST);
    res.render(Json(MobileResponse {
        ok: false,
        code: StatusCode::BAD_REQUEST.as_u16(),
        msg: "Fail to send SMS".to_string(),
        jwt: None,
    }));
}

#[endpoint(
    summary = "Complete an admin-driven mobile attach by proving the texted code",
    request_body = MobileAttachVerifyRequest,
    responses(
        (status_code = 200, description = "Success — mobile attached to the target user", body = MobileResponse),
        (status_code = 400, description = "Unknown user or the number was claimed in the meantime", body = MobileResponse),
        (status_code = 401, description = "No session, unknown/consumed token, or wrong code", body = MobileResponse),
        (status_code = 403, description = "Caller does not outrank the target user, or the sudo window expired (P2-15: completing an attach is gated like every credential mutation)", body = ApiProblem)
    )
)]
pub async fn attach_verify(req: &mut Request, depot: &mut Depot, res: &mut Response) {
    // P2-15 Low: COMPLETING an admin attach is a credential mutation — the
    // same sudo gate the add/attach family enforces inline (and M-13's hoop
    // carries on the destructive admin routes). A stale admin session must
    // not finish attaching a mobile to a target even holding the texted code.
    if let Ok(v) = depot.get_typed_mut::<JwtVerify>()
        && !crate::verify::session_is_fresh(v)
    {
        crate::verify::mark_reauth_required(res);
        res.render(Json(ApiProblem::forbidden()));
        return;
    }
    // Re-gate at verify (H3): the token is bound to a target, but a changed
    // admin session must not reuse it against a now-forbidden target.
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
    let issuer = crate::utils::get_issuer(req, state).unwrap_or_default();
    let verify_request = match crate::utils::extract::<MobileAttachVerifyRequest>(req, None).await {
        Some(r) => r,
        None => {
            res.status_code(StatusCode::UNAUTHORIZED);
            res.render(Json(MobileResponse {
                ok: false,
                code: StatusCode::UNAUTHORIZED.as_u16(),
                msg: "Invalid request".to_string(),
                jwt: None,
            }));
            return;
        }
    };
    if verify_request.identifier.is_empty() {
        res.status_code(StatusCode::BAD_REQUEST);
        res.render(Json(MobileResponse {
            ok: false,
            code: StatusCode::BAD_REQUEST.as_u16(),
            msg: "Unknown user".to_string(),
            jwt: None,
        }));
        return;
    }
    let mut tenant = match state.storage.tenant_by_domain(domain.as_ref()) {
        Some(t) => t,
        None => {
            res.status_code(StatusCode::BAD_REQUEST);
            res.render(Json(MobileResponse {
                ok: false,
                code: StatusCode::BAD_REQUEST.as_u16(),
                msg: "Failed to find tenant".to_string(),
                jwt: None,
            }));
            return;
        }
    };
    // Credential-first: `name` is an IDENTIFIER (`resolve_admin`); the token
    // was bound to the resolved account id at `attach` time.
    let target = match tenant.resolve_admin(&verify_request.identifier).await {
        Ok(t) => t,
        Err(_) => {
            res.status_code(StatusCode::BAD_REQUEST);
            res.render(Json(MobileResponse {
                ok: false,
                code: StatusCode::BAD_REQUEST.as_u16(),
                msg: "Unknown user".to_string(),
                jwt: None,
            }));
            return;
        }
    };
    if let Err(e) = tenant.require_above_user(&caller, target.id).await {
        crate::utils::render_admin_error(res, e);
        return;
    }
    crate::audit::record_target_detail(
        res,
        "auth",
        &verify_request.identifier,
        "factor=otp,flow=attach",
    );
    // One-shot code from the `attach` step, bound to the target's token.
    let stored = OTP_CODE_CACHE
        .get_one_shot(&format!("otp_attach:{}:{}", domain, verify_request.token))
        .await;
    if let Some(stored_code) = stored
        && let Ok(data) = tenant
            .jwt_verify::<OtpAddData>(&issuer, &target.id.to_string(), &verify_request.token)
            .await
        // Low (P2-15): constant-time code compare.
        && crate::oidc::constant_time_eq(
            stored_code.as_bytes(),
            verify_request.code.as_bytes(),
        )
    {
        if tenant
            .mobile_create_for_user(target.id, &data.mobile)
            .await
            .is_ok()
        {
            res.status_code(StatusCode::OK);
            res.render(Json(MobileResponse {
                ok: true,
                code: StatusCode::OK.as_u16(),
                msg: "Success".to_string(),
                jwt: None,
            }));
            return;
        }
        res.status_code(StatusCode::BAD_REQUEST);
        res.render(Json(MobileResponse {
            ok: false,
            code: StatusCode::BAD_REQUEST.as_u16(),
            msg: "Mobile already in use".to_string(),
            jwt: None,
        }));
        return;
    }
    res.status_code(StatusCode::UNAUTHORIZED);
    res.render(Json(MobileResponse {
        ok: false,
        code: StatusCode::UNAUTHORIZED.as_u16(),
        msg: "Invalid or expired token".to_string(),
        jwt: None,
    }));
}

#[cfg(all(test, janux_internal_tests))]
mod tests {
    use super::*;
    use salvo::test::ResponseExt;
    use std::collections::HashSet;
    use std::sync::LazyLock;

    const DOMAIN: &str = "localhost";
    const TEST_ISSUER: &str = "http://localhost";
    const MOBILE: &str = "+8613800000000";

    /// The revocation store is a process-wide singleton, so all tests share
    /// one backing directory that must outlive every individual test's
    /// TempDir (same pattern as the totp.rs/oidc.rs endpoint tests).
    static TEST_STORE_DIR: LazyLock<tempfile::TempDir> =
        LazyLock::new(|| tempfile::tempdir().expect("tempdir"));

    /// toasty spawns the store's connection task on whichever runtime is
    /// current during `init_global`; a `#[tokio::test]` runtime dies with
    /// its test. Initialize once on a dedicated multi-thread runtime whose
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
    async fn otp_test_env() -> (crate::server::ServerState, tempfile::TempDir) {
        init_revocation_store().await;
        // Signing keys are encrypted at rest (H2); the process-wide
        // encryption key is first-call-wins across test envs.
        let _ = crate::crypto::setup_encryption_key(&"0".repeat(64));
        // The verify-failure gate is process-wide and — credential-first —
        // keyed by the credential itself (the MOBILE, not a name). Wrong-code
        // tests record against the fixture account's mobile, so each env starts
        // with that key cleared to keep tests independent.
        crate::utils::clear_verify_failures(&crate::utils::verify_gate_key(DOMAIN, MOBILE)).await;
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
            // Ceremony tokens are signin-only after , so the signin
            // fixture user must already own her credential.
            tenant.mobile_create("alice", MOBILE).await.expect("mobile");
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

    fn otp_service(state: crate::server::ServerState) -> Service {
        Service::new(
            Router::new()
                .hoop(salvo::affix_state::inject(state))
                .push(Router::with_path("verify").post(verify)),
        )
    }

    /// Mints the ceremony token exactly like `request` does (minus the SMS
    /// hop, which needs a live Aliyun endpoint) and seeds BOTH caches under
    /// an opaque flow handle — the same contract `request` hands clients
    /// (H1: the ceremony JWT itself never reaches the caller).
    async fn issue_ceremony_for(
        state: &crate::server::ServerState,
        _name: &str,
        mobile: &str,
        signup: bool,
        code: &str,
    ) -> String {
        let mut tenant = state.storage.tenant_by_domain(DOMAIN).expect("tenant");
        // Credential-first: the ceremony's `sub` is the MOBILE — the OTP
        // identifier — not a claimed name; `verify` resolves with it.
        let token = tenant
            .jwt_authenticate(
                TEST_ISSUER,
                DOMAIN,
                mobile,
                &OtpData {
                    mobile: mobile.to_string(),
                    signup,
                },
                15,
            )
            .await
            .expect("ceremony token");
        let flow = crate::oidc::random_urlsafe_string();
        let flow_key = format!("{}:{}", DOMAIN, flow);
        OTP_FLOW_CACHE
            .insert(flow_key.clone(), token)
            .await
            .expect("flow insert");
        OTP_CODE_CACHE
            .insert(flow_key, code.to_string())
            .await
            .expect("cache insert");
        flow
    }

    /// Signin ceremony token for the fixture user (signup defaults to false
    /// for tokens minted before , so this matches legacy tokens too).
    async fn issue_ceremony(state: &crate::server::ServerState, code: &str) -> String {
        issue_ceremony_for(state, "alice", MOBILE, false, code).await
    }

    async fn post_verify(
        service: &Service,
        body: &serde_json::Value,
    ) -> (StatusCode, serde_json::Value) {
        let mut res = salvo::test::TestClient::post("http://localhost/verify")
            .add_header("Host", DOMAIN, true)
            .json(body)
            .send(service)
            .await;
        let status = res.status_code.expect("status code");
        let body = res.take_string().await.unwrap_or_default();
        (
            status,
            serde_json::from_str(&body).unwrap_or(serde_json::Value::Null),
        )
    }

    // ── regression tests ─────────────────────────────────────────────

    /// The ceremony completes end-to-end once the client holds the token
    /// minted by `request` (now returned in its `jwt` response field).
    #[tokio::test]
    async fn verify_with_issued_token_and_correct_code_succeeds() {
        let _gate = crate::test_gate::otp().await;
        let (state, _tmp) = otp_test_env().await;
        let service = otp_service(state.clone());
        let token = issue_ceremony(&state, "123456").await;

        let (status, body) = post_verify(
            &service,
            &serde_json::json!({
                "token": token,
                "name": "alice",
                "mobile": MOBILE,
                "code": "123456",
            }),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["ok"], true);
        assert!(!body["jwt"].as_str().unwrap_or("").is_empty());
    }

    /// M-6: `verify` canonicalizes the presented mobile exactly like
    /// `request` does — a client replaying a differently spelled variant of
    /// the number it typed (`+86 138-0000-0000` against the canonical
    /// `+8613800000000`) completes its own ceremony. Pre-fix the ceremony
    /// `sub` mismatch made verify NEVER succeed for such spellings, and
    /// every attempt burned the one-shot code.
    #[tokio::test]
    async fn verify_accepts_a_differently_spelled_mobile() {
        let _gate = crate::test_gate::otp().await;
        let (state, _tmp) = otp_test_env().await;
        let service = otp_service(state.clone());
        // The ceremony is issued under the canonical form — what `request`
        // stores after G-105 boundary canonicalization.
        let token = issue_ceremony(&state, "123456").await;

        let (status, body) = post_verify(
            &service,
            &serde_json::json!({
                "token": token,
                "name": "alice",
                "mobile": "+86 138-0000-0000",
                "code": "123456",
            }),
        )
        .await;
        assert_eq!(
            status,
            StatusCode::OK,
            "a formatted variant of the typed number must complete the ceremony"
        );
        assert_eq!(body["ok"], true);
    }

    /// M-6: an uncanonicalizable mobile gets the uniform 401 — and, crucially,
    /// does NOT consume the one-shot code (a junk verify must not burn the
    /// legitimate user's code) and records no lockout entry.
    #[tokio::test]
    async fn verify_garbage_mobile_is_uniform_401_and_spares_the_code() {
        let _gate = crate::test_gate::otp().await;
        let (state, _tmp) = otp_test_env().await;
        let service = otp_service(state.clone());
        let token = issue_ceremony(&state, "123456").await;

        let (status, _body) = post_verify(
            &service,
            &serde_json::json!({
                "token": token,
                "name": "alice",
                "mobile": "call me",
                "code": "123456",
            }),
        )
        .await;
        assert_eq!(
            status,
            StatusCode::UNAUTHORIZED,
            "a garbage mobile is a uniform failure"
        );

        // The SAME ceremony still verifies with the correct spelling — the
        // junk attempt left the one-shot code and flow handle untouched.
        let (status, body) = post_verify(
            &service,
            &serde_json::json!({
                "token": token,
                "name": "alice",
                "mobile": MOBILE,
                "code": "123456",
            }),
        )
        .await;
        assert_eq!(
            status,
            StatusCode::OK,
            "the junk attempt must not have consumed the one-shot code"
        );
        assert_eq!(body["ok"], true);
    }

    /// M-11: the client-chosen cookie NAME is ignored — the ceremony sets
    /// the CANONICAL `janux.session` cookie (the one `refresh`/`logout`
    /// manipulate, with the operator scope) with the canonical attributes.
    /// A client-supplied name was a cookie-planting vector (login CSRF), a
    /// sibling-cookie clobber, and a host-only-vs-scoped divergence source.
    #[tokio::test]
    async fn verify_sets_canonical_cookie_not_the_client_chosen_name() {
        let _gate = crate::test_gate::otp().await;
        let (state, _tmp) = otp_test_env().await;
        let service = otp_service(state.clone());
        let token = issue_ceremony(&state, "123456").await;

        let res = salvo::test::TestClient::post("http://localhost/verify")
            .add_header("Host", DOMAIN, true)
            .json(&serde_json::json!({
                "token": token,
                "name": "alice",
                "mobile": MOBILE,
                "code": "123456",
                "cookie": "attacker-chosen-name",
            }))
            .send(&service)
            .await;
        assert_eq!(res.status_code.expect("status"), StatusCode::OK);
        let cookies: Vec<String> = res
            .headers()
            .get_all("set-cookie")
            .iter()
            .filter_map(|v| v.to_str().ok())
            .map(str::to_string)
            .collect();
        let canonical = cookies
            .iter()
            .find(|c| c.starts_with("janux.session="))
            .cloned();
        assert!(
            canonical.is_some(),
            "the canonical session cookie must be set, got: {cookies:?}"
        );
        assert!(
            !cookies
                .iter()
                .any(|c| c.starts_with("attacker-chosen-name=")),
            "the client-chosen cookie name must be ignored (M-11), got: {cookies:?}"
        );
        let canonical = canonical.expect("found above");
        assert!(canonical.contains("HttpOnly"), "{canonical}");
        assert!(canonical.contains("SameSite=Strict"), "{canonical}");
    }

    /// regression H1: the token `request` hands out is an opaque flow
    /// handle, not the ceremony JWT — no `header.payload.signature`
    /// structure, no base64 `sub` leaking the resolved username.
    #[tokio::test]
    async fn ceremony_handle_is_opaque_not_a_jwt() {
        let _gate = crate::test_gate::otp().await;
        let (state, _tmp) = otp_test_env().await;
        let flow = issue_ceremony(&state, "123456").await;

        assert_ne!(
            flow.split('.').count(),
            3,
            "the flow handle must not be JWT-shaped"
        );
        let mut tenant = state.storage.tenant_by_domain(DOMAIN).expect("tenant");
        assert!(
            tenant
                .jwt_verify::<OtpData>(TEST_ISSUER, "alice", &flow)
                .await
                .is_err(),
            "the flow handle must not verify as a ceremony JWT"
        );
    }

    /// regression H1: a raw ceremony JWT is no longer a valid `verify`
    /// token — only the flow handle resolves to the server-side envelope,
    /// so a JWT obtained by any other means cannot drive the ceremony.
    #[tokio::test]
    async fn verify_with_raw_ceremony_jwt_is_rejected() {
        let _gate = crate::test_gate::otp().await;
        let (state, _tmp) = otp_test_env().await;
        let service = otp_service(state.clone());
        // Mint the ceremony JWT directly (the pre-H1 client-visible token)
        // and seed ONLY the code cache under it — the old contract.
        let mut tenant = state.storage.tenant_by_domain(DOMAIN).expect("tenant");
        let raw_jwt = tenant
            .jwt_authenticate(
                TEST_ISSUER,
                DOMAIN,
                "alice",
                &OtpData {
                    mobile: MOBILE.to_string(),
                    signup: false,
                },
                15,
            )
            .await
            .expect("ceremony token");
        drop(tenant);
        OTP_CODE_CACHE
            .insert(format!("{}:{}", DOMAIN, raw_jwt), "123456".to_string())
            .await
            .expect("cache insert");

        let (status, body) = post_verify(
            &service,
            &serde_json::json!({
                "token": raw_jwt,
                "name": "alice",
                "mobile": MOBILE,
                "code": "123456",
            }),
        )
        .await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
        assert_ne!(body["ok"], true);
    }

    /// The pre-fix frontend sent `token: ''` because `request` discarded
    /// the token; that must be refused, not silently pass.
    #[tokio::test]
    async fn verify_with_empty_token_is_rejected() {
        let _gate = crate::test_gate::otp().await;
        let (state, _tmp) = otp_test_env().await;
        let service = otp_service(state.clone());

        let (status, body) = post_verify(
            &service,
            &serde_json::json!({
                "token": "",
                "name": "alice",
                "mobile": MOBILE,
                "code": "123456",
            }),
        )
        .await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
        assert_ne!(body["ok"], true);
    }

    #[tokio::test]
    async fn verify_with_wrong_code_is_rejected() {
        let _gate = crate::test_gate::otp().await;
        let (state, _tmp) = otp_test_env().await;
        let service = otp_service(state.clone());
        let token = issue_ceremony(&state, "123456").await;

        let (status, body) = post_verify(
            &service,
            &serde_json::json!({
                "token": token,
                "name": "alice",
                "mobile": MOBILE,
                "code": "000000",
            }),
        )
        .await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
        assert_ne!(body["ok"], true);
    }

    /// regression: verify failures count against the account ACROSS
    /// ceremonies — after the budget (5) is exhausted the account locks
    /// out with 429 even for a correct code, and the gated attempt must
    /// not consume the one-shot code.
    #[tokio::test]
    async fn verify_locks_the_account_after_repeated_failures() {
        let _gate = crate::test_gate::otp().await;
        let (state, _tmp) = otp_test_env().await;
        let service = otp_service(state.clone());

        // Each wrong-code attempt burns one ceremony (the code is
        // one-shot), so every failure needs a fresh token — exactly the
        // distributed request→verify loop the per-account gate bounds.
        for _ in 0..5 {
            let token = issue_ceremony(&state, "123456").await;
            let (status, _body) = post_verify(
                &service,
                &serde_json::json!({
                    "token": token,
                    "name": "alice",
                    "mobile": MOBILE,
                    "code": "000000",
                }),
            )
            .await;
            assert_eq!(status, StatusCode::UNAUTHORIZED);
        }

        let token = issue_ceremony(&state, "123456").await;
        let (status, _body) = post_verify(
            &service,
            &serde_json::json!({
                "token": token,
                "name": "alice",
                "mobile": MOBILE,
                "code": "123456",
            }),
        )
        .await;
        assert_eq!(
            status,
            StatusCode::UNAUTHORIZED,
            "a locked-out account must be refused (uniform 401, M-10) before the code is checked"
        );

        // The gated attempt must not have consumed the one-shot code:
        // after the lock clears, the same ceremony completes. The gate is
        // keyed by the credential (the mobile), credential-first.
        crate::utils::clear_verify_failures(&crate::utils::verify_gate_key(DOMAIN, MOBILE)).await;
        let (status, body) = post_verify(
            &service,
            &serde_json::json!({
                "token": token,
                "name": "alice",
                "mobile": MOBILE,
                "code": "123456",
            }),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["ok"], true);
    }

    /// The one-shot code is consumed on first use; a replay of the same
    /// token+code pair must not mint a second session.
    #[tokio::test]
    async fn verify_token_is_single_use() {
        let _gate = crate::test_gate::otp().await;
        let (state, _tmp) = otp_test_env().await;
        let service = otp_service(state.clone());
        let token = issue_ceremony(&state, "123456").await;
        let body = serde_json::json!({
            "token": token,
            "name": "alice",
            "mobile": MOBILE,
            "code": "123456",
        });

        let (status, _) = post_verify(&service, &body).await;
        assert_eq!(status, StatusCode::OK);

        let (status, body) = post_verify(&service, &body).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
        assert_ne!(body["ok"], true);
    }

    // ── regression tests ─────────────────────────────────────────────

    /// Takeover attempt (credential-first): a signup ceremony for a MOBILE that
    /// already belongs to someone else must fail, and must not attach the number
    /// to a new identity or disturb the owner. There is no username to collide —
    /// the mobile IS the account.
    #[tokio::test]
    async fn signup_with_claimed_mobile_is_rejected_and_attaches_nothing() {
        let _gate = crate::test_gate::otp().await;
        let (state, _tmp) = otp_test_env().await;
        let service = otp_service(state.clone());
        // MOBILE already belongs to alice — a "signup" ceremony for it is a
        // takeover attempt.
        let token = issue_ceremony_for(&state, "alice", MOBILE, true, "123456").await;

        let (status, body) = post_verify(
            &service,
            &serde_json::json!({
                "token": token,
                "mobile": MOBILE,
                "code": "123456",
            }),
        )
        .await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
        assert_ne!(body["ok"], true);

        let mut tenant = state.storage.tenant_by_domain(DOMAIN).expect("tenant");
        // alice still owns MOBILE, and it still resolves to alice.
        let owner = tenant
            .user_by_mobile(MOBILE)
            .await
            .expect("mobile still owned");
        let alice = tenant.user("alice").await.expect("alice");
        assert_eq!(owner.id, alice.id, "no new identity claimed the mobile");
        let mobiles = tenant.all_mobiles(Some("alice")).await.expect("mobiles");
        assert_eq!(
            mobiles.iter().map(|m| m.id.as_str()).collect::<Vec<_>>(),
            vec![MOBILE]
        );
    }

    /// Legit signup (credential-first): a NAMELESS identity is created and the
    /// mobile attached within the same ceremony.
    #[tokio::test]
    async fn signup_creates_nameless_user_and_attaches_mobile() {
        let _gate = crate::test_gate::otp().await;
        let (state, _tmp) = otp_test_env().await;
        let service = otp_service(state.clone());
        let token = issue_ceremony_for(&state, "carol", "+8613777777777", true, "123456").await;

        let (status, body) = post_verify(
            &service,
            &serde_json::json!({
                "token": token,
                "mobile": "+8613777777777",
                "code": "123456",
            }),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["ok"], true);

        let mut tenant = state.storage.tenant_by_domain(DOMAIN).expect("tenant");
        // user_by_mobile resolving proves the mobile is attached to the owner.
        let owner = tenant
            .user_by_mobile("+8613777777777")
            .await
            .expect("mobile owner");
        assert!(
            owner.external_id.is_none(),
            "credential-first signup carries no external id"
        );
    }

    /// Signup is all-or-nothing: when the mobile already belongs to
    /// someone else, the just-created user is rolled back so the username
    /// stays available instead of being burned by an orphan row.
    #[tokio::test]
    async fn signup_rolls_back_user_when_mobile_is_already_claimed() {
        let _gate = crate::test_gate::otp().await;
        let (state, _tmp) = otp_test_env().await;
        let mut tenant = state.storage.tenant_by_domain(DOMAIN).expect("tenant");

        // The claimed number refuses the ceremony, and the rollback left
        // no orphan identity behind.
        let before = tenant.users_count().await.expect("count");
        assert!(tenant.signup_user_mobile_nameless(MOBILE).await.is_err());
        let after = tenant.users_count().await.expect("count");
        assert_eq!(
            before, after,
            "the failed ceremony rolled its identity back"
        );
    }

    /// A signin ceremony must never attach: an unknown mobile is rejected
    /// instead of provisioning.
    #[tokio::test]
    async fn signin_with_unknown_mobile_is_rejected_and_attaches_nothing() {
        let _gate = crate::test_gate::otp().await;
        let (state, _tmp) = otp_test_env().await;
        let service = otp_service(state.clone());
        let token = issue_ceremony_for(&state, "alice", "+8613666666666", false, "123456").await;

        let (status, body) = post_verify(
            &service,
            &serde_json::json!({
                "token": token,
                "name": "alice",
                "mobile": "+8613666666666",
                "code": "123456",
            }),
        )
        .await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
        assert_ne!(body["ok"], true);

        let mut tenant = state.storage.tenant_by_domain(DOMAIN).expect("tenant");
        assert!(tenant.user_by_mobile("+8613666666666").await.is_err());
    }

    // ── regression tests ──────────────────────────────────────────────

    /// Stands in for the `protect` hoop: an authenticated session for alice
    /// carrying a TOTP factor, injected into the depot. Production mints
    /// `jwt_data.user` as the user's UUID and the credential-first inheritance
    /// filter compares against it, so resolve alice's real id from state.
    #[handler]
    async fn inject_alice_totp_session(
        req: &mut Request,
        depot: &mut Depot,
        res: &mut Response,
        ctrl: &mut FlowCtrl,
    ) {
        let state = depot
            .get_typed::<crate::server::ServerState>()
            .expect("server state");
        let alice_id = {
            let mut tenant = state.storage.tenant_by_domain(DOMAIN).expect("tenant");
            tenant.user("alice").await.expect("alice").id.to_string()
        };
        depot.insert_typed(JwtVerify {
            can_access: true,
            jwt_data: crate::db::JwtData {
                user: alice_id,
                username: "alice".to_string(),
                domain: DOMAIN.to_string(),
                mfa: HashSet::from([AuthType::TOTP.as_str().to_string()]),
                roles: HashSet::new(),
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

    /// Same, but for bob — the user who completes the ceremony below.
    #[handler]
    async fn inject_bob_totp_session(
        req: &mut Request,
        depot: &mut Depot,
        res: &mut Response,
        ctrl: &mut FlowCtrl,
    ) {
        let state = depot
            .get_typed::<crate::server::ServerState>()
            .expect("server state");
        let bob_id = {
            let mut tenant = state.storage.tenant_by_domain(DOMAIN).expect("tenant");
            tenant.user("bob").await.expect("bob").id.to_string()
        };
        depot.insert_typed(JwtVerify {
            can_access: true,
            jwt_data: crate::db::JwtData {
                user: bob_id,
                username: "bob".to_string(),
                domain: DOMAIN.to_string(),
                mfa: HashSet::from([AuthType::TOTP.as_str().to_string()]),
                roles: HashSet::new(),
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

    fn otp_service_with_session(
        state: crate::server::ServerState,
        session: impl salvo::Handler,
    ) -> Service {
        Service::new(
            Router::new()
                .hoop(salvo::affix_state::inject(state))
                .push(Router::with_path("verify").hoop(session).post(verify)),
        )
    }

    /// G-105: the canonical mobile form — separators stripped, leading
    /// `+` preserved, digits required.
    #[test]
    fn canonical_mobile_shapes() {
        assert_eq!(
            canonical_mobile("13800000000").as_deref(),
            Some("13800000000")
        );
        assert_eq!(
            canonical_mobile("138 0000-0000").as_deref(),
            Some("13800000000")
        );
        assert_eq!(
            canonical_mobile(" 138(0000)0000 ").as_deref(),
            Some("13800000000")
        );
        assert_eq!(
            canonical_mobile("+86 138-0000.0000").as_deref(),
            Some("+8613800000000")
        );
        assert_eq!(canonical_mobile("+"), None);
        assert_eq!(canonical_mobile(""), None);
        assert_eq!(canonical_mobile("   "), None);
        assert_eq!(canonical_mobile("call me"), None);
        assert_eq!(canonical_mobile("138x0000000"), None);
        // The throttle key ignores the `+` so a country-code prefix
        // cannot rotate around the per-recipient budget.
        assert_eq!(throttle_digits("+8613800000000"), "8613800000000");
    }

    /// The strict attach form (E.164 policy): `+` required, structural
    /// validation refuses impossible numbers before any SMS spend, and
    /// separators collapse into one canonical E.164 spelling.
    #[test]
    fn canonical_mobile_e164_shapes() {
        // separators and spacing collapse into one canonical E.164 form
        assert_eq!(
            canonical_mobile_e164("+8613800138000").as_deref(),
            Some("+8613800138000")
        );
        assert_eq!(
            canonical_mobile_e164("+86 138-0000.0000").as_deref(),
            Some("+8613800000000")
        );
        assert_eq!(
            canonical_mobile_e164("+1 (202) 555-0173").as_deref(),
            Some("+12025550173")
        );
        // bare national numbers never attach — even where phonelib itself
        // could infer the country (NANP): the country must be stated
        assert_eq!(canonical_mobile_e164("13800138000"), None);
        assert_eq!(canonical_mobile_e164("2025550173"), None);
        // structural refusals: unknown country code, unassigned NANP area
        // code, invalid exchange, over-length
        assert_eq!(canonical_mobile_e164("+9999999999999"), None);
        assert_eq!(canonical_mobile_e164("+11111111111"), None);
        assert_eq!(canonical_mobile_e164("+12021111111"), None);
        assert_eq!(canonical_mobile_e164("+1234567890123456"), None);
        // garbage
        assert_eq!(canonical_mobile_e164("+"), None);
        assert_eq!(canonical_mobile_e164(""), None);
        assert_eq!(canonical_mobile_e164("call me"), None);
        assert_eq!(canonical_mobile_e164("+86138x0000000"), None);
    }

    /// G-105 + E.164 policy: one spelling per phone — attaches store the
    /// E.164 form and lookups fold formatting rotations, so neither can
    /// split an identity nor evade uniqueness. A bare national number no
    /// longer folds into the `+` form (new numbers must state their
    /// country); legacy `+`-less rows keep their stored spelling through
    /// the lenient lookup path.
    #[tokio::test]
    async fn mobile_identity_canonicalizes() {
        let _gate = crate::test_gate::otp().await;
        let (state, _tmp) = otp_test_env().await;
        let mut tenant = state.storage.tenant_by_domain(DOMAIN).expect("tenant");
        tenant.user_create("mobileuser").await.expect("user");
        tenant.user_create("mobilerival").await.expect("rival");

        tenant
            .mobile_create("mobileuser", "+86 139-1111-2222")
            .await
            .expect("create canonicalizes");

        // the attach stored E.164; every formatting of it folds on lookup
        for queried in ["+8613911112222", "+86 139 1111 2222", "+86-139-1111.2222"] {
            let owner = tenant.user_by_mobile(queried).await.expect("lookup folds");
            assert_eq!(
                owner.external_id.as_deref().unwrap_or(""),
                "mobileuser",
                "query {queried:?}"
            );
        }

        let err = tenant
            .mobile_create("mobilerival", "+86 (139) 1111 2222")
            .await
            .expect_err("uniqueness sees through formatting");
        assert!(err.to_string().contains("already"), "{err}");

        // a bare national number neither attaches (the country must be
        // stated) nor folds into the stored `+` form
        assert!(
            tenant
                .mobile_create("mobilerival", "13911112222")
                .await
                .is_err(),
            "bare national numbers are refused at attach"
        );
        assert!(
            tenant.user_by_mobile("13911112222").await.is_err(),
            "a bare-national lookup does not fold into the `+` form"
        );

        assert!(
            tenant
                .mobile_create("mobileuser", "not-a-number")
                .await
                .is_err(),
            "non-numeric identifiers are refused"
        );
        assert!(
            tenant.user_by_mobile("call me").await.is_err(),
            "lookup of a non-number fails cleanly"
        );

        tenant
            .mobile_delete("mobileuser", "+86 139 1111 2222")
            .await
            .expect("delete folds");
        assert!(tenant.user_by_mobile("+8613911112222").await.is_err());
    }

    /// Resolve a fixture user's UUID from the live tenant — session
    /// injectors must present the REAL id: credential-first handlers parse
    /// `jwt_data.user` by id, never by name. The tenant guard is scoped so
    /// it drops before the handler re-acquires it.
    async fn session_user_id(state: &crate::server::ServerState, name: &str) -> String {
        let mut tenant = state.storage.tenant_by_domain(DOMAIN).expect("tenant");
        tenant.user(name).await.expect(name).id.to_string()
    }

    /// Stands in for a session whose authentication is OLDER than the sudo
    /// window (G-132) — the shape a stolen-and-rotated chain presents
    /// (`refresh_jwt` preserves the original `auth_time`).
    #[handler]
    async fn inject_stale_alice_session(
        req: &mut Request,
        depot: &mut Depot,
        res: &mut Response,
        ctrl: &mut FlowCtrl,
    ) {
        let state = depot
            .get_typed::<crate::server::ServerState>()
            .expect("state");
        let uid = session_user_id(state, "alice").await;
        depot.insert_typed(JwtVerify {
            can_access: true,
            jwt_data: crate::db::JwtData {
                user: uid,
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
            auth_time: Some(
                (jiff::Timestamp::now().as_second() - crate::verify::SUDO_WINDOW_SEC as i64 - 60)
                    .max(0) as usize,
            ),
        });
        ctrl.call_next(req, depot, res).await;
    }

    /// G-132: attaching a mobile credential requires a freshly
    /// AUTHENTICATED session — a stale one gets 403 and no SMS leaves.
    #[tokio::test]
    async fn add_mobile_refuses_stale_session() {
        let _gate = crate::test_gate::otp().await;
        let (state, _tmp) = otp_test_env().await;
        let service = Service::new(
            Router::new()
                .hoop(salvo::affix_state::inject(state.clone()))
                .push(
                    Router::with_path("add")
                        .hoop(inject_stale_alice_session)
                        .post(add),
                ),
        );
        let res = salvo::test::TestClient::post("http://localhost/add")
            .add_header("Host", DOMAIN, true)
            .json(&serde_json::json!({ "mobile": "+8613800000001" }))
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
    }

    /// Provision bob with a mobile so he can run a signin ceremony.
    async fn create_bob(state: &crate::server::ServerState) {
        let mut tenant = state.storage.tenant_by_domain(DOMAIN).expect("tenant");
        tenant.user_create("bob").await.expect("bob");
        tenant
            .mobile_create("bob", "+8613555555555")
            .await
            .expect("bob mobile");
    }

    /// Factor laundering: a session belonging to alice must not contribute
    /// its factors to bob's new JWT.
    #[tokio::test]
    async fn verify_does_not_inherit_factors_from_another_users_session() {
        let _gate = crate::test_gate::otp().await;
        let (state, _tmp) = otp_test_env().await;
        create_bob(&state).await;
        let service = otp_service_with_session(state.clone(), inject_alice_totp_session);
        let token = issue_ceremony_for(&state, "bob", "+8613555555555", false, "123456").await;

        let (status, body) = post_verify(
            &service,
            &serde_json::json!({
                "token": token,
                "name": "bob",
                "mobile": "+8613555555555",
                "code": "123456",
            }),
        )
        .await;
        assert_eq!(status, StatusCode::OK);

        let jwt = body["jwt"].as_str().expect("jwt").to_string();
        let mut tenant = state.storage.tenant_by_domain(DOMAIN).expect("tenant");
        let bob = tenant.user("bob").await.expect("bob");
        let data: crate::db::JwtData = tenant
            .jwt_verify(TEST_ISSUER, &bob.id.to_string(), &jwt)
            .await
            .expect("decode session jwt");
        assert!(
            data.mfa.contains(AuthType::OTP.as_str()),
            "this ceremony's own factor must be present"
        );
        assert!(
            !data.mfa.contains(AuthType::TOTP.as_str()),
            "alice's factor must not be inherited by bob"
        );
    }

    /// Step-up control: a session belonging to the same user still carries
    /// its factors forward.
    #[tokio::test]
    async fn verify_inherits_factors_from_the_same_users_session() {
        let _gate = crate::test_gate::otp().await;
        let (state, _tmp) = otp_test_env().await;
        create_bob(&state).await;
        let service = otp_service_with_session(state.clone(), inject_bob_totp_session);
        let token = issue_ceremony_for(&state, "bob", "+8613555555555", false, "123456").await;

        let (status, body) = post_verify(
            &service,
            &serde_json::json!({
                "token": token,
                "name": "bob",
                "mobile": "+8613555555555",
                "code": "123456",
            }),
        )
        .await;
        assert_eq!(status, StatusCode::OK);

        let jwt = body["jwt"].as_str().expect("jwt").to_string();
        let mut tenant = state.storage.tenant_by_domain(DOMAIN).expect("tenant");
        let bob = tenant.user("bob").await.expect("bob");
        let data: crate::db::JwtData = tenant
            .jwt_verify(TEST_ISSUER, &bob.id.to_string(), &jwt)
            .await
            .expect("decode session jwt");
        assert!(data.mfa.contains(AuthType::OTP.as_str()));
        assert!(
            data.mfa.contains(AuthType::TOTP.as_str()),
            "the same user's prior factor must be carried forward"
        );
    }

    // ── regression tests ──────────────────────────────────────────────

    /// Tenant with OTP config pointing at a dead endpoint — SMS dispatch
    /// fails fast, which is all the throttle probe needs. The endpoint is
    /// a BARE HOST (the production shape, cf. janux.toml's
    /// `dysmsapi.aliyuncs.com`): `call_api` prepends `https://`, so a
    /// value like `http://127.0.0.1:9` would mangle into
    /// `https://http://127.0.0.1:9/` — a real DNS lookup of the hostname
    /// "http" that stalls seconds per request with no client timeout.
    async fn otp_throttle_env() -> (crate::server::ServerState, tempfile::TempDir) {
        init_revocation_store().await;
        // Process-wide encryption key, first-call-wins (signing keys at
        // rest), matching the social test envs.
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
        }
        // SMS config is FILE-BASED: the boot map is fed from the seed
        // config exactly as a real deployment's janux.toml feeds it — the
        // config store no longer exists.
        let dto: crate::seed::TenantDTO = toml::from_str(&format!(
            r#"
name = "test-tenant"
domains = [{{ id = "{DOMAIN}", cors = [] }}]

[alisms]
api_secret = "secret"
api_key = "key"
template_code = "tpl"
sign_name = "sign"
region_id = "cn-hangzhou"
endpoint = "127.0.0.1:9"
"#
        ))
        .expect("seed dto parses");
        let config = crate::server::JanuxConfig {
            seed: Some(vec![dto]),
            ..Default::default()
        };
        let state = crate::server::ServerState::create_with(storage, false, false, &config)
            .await
            .expect("server state");
        (state, tmp)
    }

    /// regression: the SMS flow is throttled per mobile number. The
    /// in-budget requests end at the SMS send failure (no Aliyun in tests,
    /// hence 401); the 429 on the 4th proves the throttle fires before
    /// dispatch.
    #[tokio::test]
    async fn request_throttles_per_mobile() {
        let _gate = crate::test_gate::otp().await;
        let (state, _tmp) = otp_throttle_env().await;
        let service = Service::new(
            Router::new()
                .hoop(salvo::affix_state::inject(state))
                .push(Router::with_path("otp/request").post(request)),
        );

        // The throttle is a fixed 60 s wall-clock window: if a minute
        // boundary falls between the first and the fourth request, the
        // budget resets and the 4th slips through (the C3 flake). Start
        // only with enough runway left in the current window; tokio sleep
        // never wakes early, so landing on the boundary is safe — the
        // fresh window carries the full budget.
        let remaining = 60 - jiff::Timestamp::now().as_second().rem_euclid(60);
        if remaining < 5 {
            tokio::time::sleep(std::time::Duration::from_secs(remaining as u64)).await;
        }

        for i in 0..3 {
            let res = salvo::test::TestClient::post("http://localhost/otp/request")
                .add_header("Host", DOMAIN, true)
                .json(&serde_json::json!({ "name": "u", "mobile": "+8613800001111" }))
                .send(&service)
                .await;
            assert_ne!(
                res.status_code.expect("status code"),
                StatusCode::TOO_MANY_REQUESTS,
                "request {i} is within the per-recipient budget"
            );
        }
        let res = salvo::test::TestClient::post("http://localhost/otp/request")
            .add_header("Host", DOMAIN, true)
            .json(&serde_json::json!({ "name": "u", "mobile": "+86 138 0000-1111" }))
            .send(&service)
            .await;
        assert_eq!(
            res.status_code.expect("status code"),
            StatusCode::TOO_MANY_REQUESTS,
            "the 4th request for the same number must be throttled — formatting must not evade"
        );
    }

    /// regression: a tenant without SMS provider config must fail closed
    /// with a clean error, not panic the request task on the missing
    /// config unwrap.
    #[tokio::test]
    async fn request_without_sms_config_fails_closed() {
        let _gate = crate::test_gate::otp().await;
        // otp_test_env seeds no otp.* config values.
        let (state, _tmp) = otp_test_env().await;
        let service = Service::new(
            Router::new()
                .hoop(salvo::affix_state::inject(state))
                .push(Router::with_path("otp/request").post(request)),
        );
        let res = salvo::test::TestClient::post("http://localhost/otp/request")
            .add_header("Host", DOMAIN, true)
            .json(&serde_json::json!({ "name": "alice", "mobile": "+8613800002222" }))
            .send(&service)
            .await;
        assert_eq!(
            res.status_code.expect("status code"),
            StatusCode::UNAUTHORIZED,
            "missing SMS config must fail closed, not panic"
        );
    }

    /// regression (credential-first): the hosted SPA posts ONLY `{mobile}` —
    /// the ceremony is mobile-keyed and the handler never reads a name. A
    /// required `name` field on the request struct made extraction fail with
    /// a 400 before the handler ran, breaking every browser OTP request (the
    /// HTTP tests all sent a name, so the gap was invisible). The no-name
    /// payload must reach the same SMS-config gate as the named one — 401
    /// here, never a parse 400. (The named tests above double as the
    /// backward-compat proof: a stray `name` is now ignored, not required.)
    #[tokio::test]
    async fn request_accepts_the_spa_payload_without_a_name() {
        let _gate = crate::test_gate::otp().await;
        let (state, _tmp) = otp_test_env().await;
        let service = Service::new(
            Router::new()
                .hoop(salvo::affix_state::inject(state))
                .push(Router::with_path("otp/request").post(request)),
        );
        let res = salvo::test::TestClient::post("http://localhost/otp/request")
            .add_header("Host", DOMAIN, true)
            .json(&serde_json::json!({ "mobile": "+8613800003333" }))
            .send(&service)
            .await;
        let status = res.status_code.expect("status code");
        assert_ne!(
            status,
            StatusCode::BAD_REQUEST,
            "the SPA's nameless payload must not fail request extraction"
        );
        assert_eq!(
            status,
            StatusCode::UNAUTHORIZED,
            "the no-name payload reaches the same SMS-config gate as the named one"
        );
    }

    // ── regression tests (session-gated mobile add) ───────────────────

    #[handler]
    async fn inject_alice_session(
        req: &mut Request,
        depot: &mut Depot,
        res: &mut Response,
        ctrl: &mut FlowCtrl,
    ) {
        let state = depot
            .get_typed::<crate::server::ServerState>()
            .expect("state");
        let uid = session_user_id(state, "alice").await;
        depot.insert_typed(JwtVerify {
            can_access: true,
            jwt_data: crate::db::JwtData {
                user: uid,
                username: "alice".to_string(),
                domain: DOMAIN.to_string(),
                mfa: HashSet::from([AuthType::OTP.as_str().to_string()]),
                roles: HashSet::new(),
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

    #[handler]
    async fn inject_bob_session(
        req: &mut Request,
        depot: &mut Depot,
        res: &mut Response,
        ctrl: &mut FlowCtrl,
    ) {
        let state = depot
            .get_typed::<crate::server::ServerState>()
            .expect("state");
        let uid = session_user_id(state, "bob").await;
        depot.insert_typed(JwtVerify {
            can_access: true,
            jwt_data: crate::db::JwtData {
                user: uid,
                username: "bob".to_string(),
                domain: DOMAIN.to_string(),
                mfa: HashSet::from([AuthType::OTP.as_str().to_string()]),
                roles: HashSet::new(),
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

    /// An `admin` (level 80) session for alice, standing in for the
    /// `protect_admin` hoop on the admin surface — the caller the H3 gate
    /// (`require_above_user`) must compare against its target.
    #[handler]
    async fn inject_admin_caller(
        req: &mut Request,
        depot: &mut Depot,
        res: &mut Response,
        ctrl: &mut FlowCtrl,
    ) {
        let state = depot
            .get_typed::<crate::server::ServerState>()
            .expect("state");
        let uid = session_user_id(state, "alice").await;
        depot.insert_typed(JwtVerify {
            can_access: true,
            jwt_data: crate::db::JwtData {
                user: uid,
                username: "alice".to_string(),
                domain: DOMAIN.to_string(),
                mfa: HashSet::from([AuthType::OTP.as_str().to_string()]),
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

    fn otp_add_service<H: salvo::Handler>(
        state: crate::server::ServerState,
        session: H,
    ) -> Service {
        Service::new(
            Router::new()
                .hoop(salvo::affix_state::inject(state))
                .hoop(session)
                .push(Router::with_path("otp/add").post(add))
                .push(Router::with_path("otp/add/verify").post(add_verify)),
        )
    }

    /// An owned number is refused outright — ownership is never settled by
    /// whoever asks (class).
    #[tokio::test]
    async fn add_refuses_an_owned_mobile() {
        let _gate = crate::test_gate::otp().await;
        use salvo::test::ResponseExt;
        let (state, _tmp) = otp_test_env().await;
        {
            // The session injector presents bob's REAL id (credential-first
            // handlers parse `jwt_data.user` by id), so bob must exist.
            let mut tenant = state.storage.tenant_by_domain(DOMAIN).expect("tenant");
            tenant.user_create("bob").await.expect("bob");
        }
        let service = otp_add_service(state, inject_bob_session);

        // alice owns MOBILE (seeded by otp_test_env).
        let mut res = salvo::test::TestClient::post("http://localhost/otp/add")
            .add_header("Host", DOMAIN, true)
            .json(&serde_json::json!({ "mobile": MOBILE }))
            .send(&service)
            .await;
        assert_eq!(
            res.status_code.expect("status code"),
            StatusCode::UNAUTHORIZED
        );
        let body = res.take_string().await.unwrap_or_default();
        assert!(body.contains("already in use"), "{body}");
    }

    /// Mint an add-ceremony token the way `add` does (minus the SMS hop)
    /// and register its code under the `otp_add:` namespace. Credential-first:
    /// the ceremony's `sub` is the user's UUID — the binding `add_verify`
    /// checks against the completing session.
    async fn issue_add_ceremony(
        state: &crate::server::ServerState,
        user: &str,
        mobile: &str,
        code: &str,
    ) -> String {
        let mut tenant = state.storage.tenant_by_domain(DOMAIN).expect("tenant");
        let uid = tenant.user(user).await.expect("user").id.to_string();
        let token = tenant
            .jwt_authenticate(
                TEST_ISSUER,
                DOMAIN,
                &uid,
                &OtpAddData {
                    mobile: mobile.to_string(),
                },
                15,
            )
            .await
            .expect("ceremony token");
        OTP_CODE_CACHE
            .insert(format!("otp_add:{DOMAIN}:{token}"), code.to_string())
            .await
            .expect("cache insert");
        token
    }

    /// Completing the ceremony attaches the mobile to the session's own
    /// user.
    #[tokio::test]
    async fn add_verify_attaches_mobile_to_the_session_user() {
        let _gate = crate::test_gate::otp().await;
        use salvo::test::ResponseExt;
        let (state, _tmp) = otp_test_env().await;
        let service = otp_add_service(state.clone(), inject_alice_session);
        let token = issue_add_ceremony(&state, "alice", "+8613777777777", "123456").await;

        let mut res = salvo::test::TestClient::post("http://localhost/otp/add/verify")
            .add_header("Host", DOMAIN, true)
            .json(&serde_json::json!({ "token": token, "code": "123456" }))
            .send(&service)
            .await;
        assert_eq!(
            res.status_code.expect("status code"),
            StatusCode::OK,
            "the session owner must complete their own add ceremony"
        );
        let body = res.take_string().await.unwrap_or_default();
        let body: serde_json::Value = serde_json::from_str(&body).unwrap_or_default();
        assert_eq!(body["ok"], true);

        let mut tenant = state.storage.tenant_by_domain(DOMAIN).expect("tenant");
        assert_eq!(
            tenant
                .user_by_mobile("+8613777777777")
                .await
                .expect("attached mobile")
                .external_id
                .as_deref()
                .unwrap_or(""),
            "alice"
        );
    }

    /// A DIFFERENT session cannot complete someone else's add ceremony.
    #[tokio::test]
    async fn add_verify_refuses_a_foreign_session() {
        let _gate = crate::test_gate::otp().await;
        let (state, _tmp) = otp_test_env().await;
        {
            let mut tenant = state.storage.tenant_by_domain(DOMAIN).expect("tenant");
            tenant.user_create("bob").await.expect("bob");
        }
        let service = otp_add_service(state.clone(), inject_bob_session);
        let token = issue_add_ceremony(&state, "alice", "+8613777777777", "123456").await;

        let res = salvo::test::TestClient::post("http://localhost/otp/add/verify")
            .add_header("Host", DOMAIN, true)
            .json(&serde_json::json!({ "token": token, "code": "123456" }))
            .send(&service)
            .await;
        assert_eq!(
            res.status_code.expect("status code"),
            StatusCode::UNAUTHORIZED,
            "a foreign session must not complete the ceremony"
        );

        let mut tenant = state.storage.tenant_by_domain(DOMAIN).expect("tenant");
        assert!(tenant.user_by_mobile("+8613777777777").await.is_err());
    }

    /// Namespace separation: an add-ceremony token must not be consumable
    /// at the LOGIN verify endpoint, even though both share
    /// OTP_CODE_CACHE.
    #[tokio::test]
    async fn add_token_is_not_a_login_token() {
        let _gate = crate::test_gate::otp().await;
        let (state, _tmp) = otp_test_env().await;
        let service = Service::new(
            Router::new()
                .hoop(salvo::affix_state::inject(state.clone()))
                .push(Router::with_path("otp/verify").post(verify)),
        );
        let token = issue_add_ceremony(&state, "alice", "+8613777777777", "123456").await;

        let res = salvo::test::TestClient::post("http://localhost/otp/verify")
            .add_header("Host", DOMAIN, true)
            .json(&serde_json::json!({
                "token": token,
                "name": "alice",
                "mobile": "+8613777777777",
                "code": "123456",
            }))
            .send(&service)
            .await;
        assert_eq!(
            res.status_code.expect("status code"),
            StatusCode::UNAUTHORIZED,
            "the login ceremony must not consume an add token"
        );
    }

    /// H3: the admin-driven `mobile/attach` is level-gated exactly like every
    /// other credential mutation — an admin (80) may not attach a login factor
    /// onto a root (100) account, and an unknown target is a clean 400, not a
    /// silent no-op. The SMS proof hop is not exercised here (it needs a live
    /// provider); the gate runs *before* the hop, so the denials are decisive.
    #[tokio::test]
    async fn mobile_attach_enforces_the_level_gate() {
        let _gate = crate::test_gate::otp().await;
        let (state, _tmp) = otp_test_env().await;
        {
            let mut tenant = state.storage.tenant_by_domain(DOMAIN).expect("tenant");
            let bootstrap = crate::role::Caller::Bootstrap;
            for (name, _) in crate::role::BUILTIN_ROLES {
                tenant
                    .role_create(&bootstrap, name, 0)
                    .await
                    .expect("builtin role");
            }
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
                .push(Router::with_path("mobile/attach").post(attach)),
        );
        async fn post(service: &Service, name: &str, mobile: &str) -> StatusCode {
            let res = salvo::test::TestClient::post(format!("http://{DOMAIN}/mobile/attach"))
                .add_header("Host", DOMAIN, true)
                .json(&serde_json::json!({ "identifier": name, "mobile": mobile }))
                .send(service)
                .await;
            res.status_code.expect("status")
        }

        // H3: an admin (80) may not attach a factor onto a root (100) account.
        assert_eq!(
            post(&service, "boss", "+8613900000000").await,
            StatusCode::FORBIDDEN,
            "a lower admin cannot grant a factor onto a higher account"
        );
        // Unknown user → 400, not a silent no-op.
        assert_eq!(
            post(&service, "ghost", "+8613900000000").await,
            StatusCode::BAD_REQUEST,
            "an unknown target must be refused, not silently ignored"
        );
    }

    // ── self-service removal: last-factor guard ───────────────────────

    fn remove_self_service(
        state: crate::server::ServerState,
        session: impl salvo::Handler,
    ) -> Service {
        Service::new(
            Router::new().hoop(salvo::affix_state::inject(state)).push(
                Router::with_path("otp/remove")
                    .hoop(session)
                    .post(remove_self),
            ),
        )
    }

    /// The account's only login factor (her mobile) is refused — removing it
    /// would lock the holder out (G-101).
    #[tokio::test]
    async fn remove_self_refuses_last_factor() {
        let _gate = crate::test_gate::otp().await;
        let (state, _tmp) = otp_test_env().await;
        let service = remove_self_service(state.clone(), inject_alice_totp_session);
        let res = salvo::test::TestClient::post("http://localhost/otp/remove")
            .add_header("Host", DOMAIN, true)
            .json(&serde_json::json!({ "mobile": MOBILE }))
            .send(&service)
            .await;
        assert_eq!(res.status_code, Some(StatusCode::BAD_REQUEST));
    }
}
