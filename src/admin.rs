use crate::utils::{ApiProblem, ApiResponse, Page};
use salvo::prelude::*;
use serde::{Deserialize, Serialize};

#[derive(Deserialize, ToSchema)]
pub struct NewTenant {
    pub name: String,
    /// First domain of the new tenant; the standard admin policy set is
    /// bound to it. Without a domain the
    /// tenant stays default-deny locked until one is added.
    pub domain: Option<String>,
    /// First admin user; created and granted the builtin `admin` role.
    pub admin: Option<String>,
    /// Credential for the first admin (G-131): an email
    /// address (magic-link ceremony) or a mobile number (OTP
    /// possession). Mutually exclusive with `admin_mobile`.
    /// The credential lands UNVERIFIED — the admin proves
    /// ownership at first login via the normal ceremony.
    /// Without a contact the new tenant's admin is
    /// credential-less and can never sign in.
    pub admin_email: Option<String>,
    /// Alternative to `admin_email`: a mobile number for
    /// provisioning via SMS OTP. No verified flag needed —
    /// OTP possession at first login IS the ownership proof.
    #[serde(default)]
    pub admin_mobile: Option<String>,
}

#[endpoint(
    summary = "Create a new tenant",
    request_body = NewTenant,
    responses(
        (status_code = 200, description = "Tenant created successfully", body = ApiResponse<()>),
        (status_code = 400, description = "Bad request", body = ApiProblem)
    )
)]
pub async fn new_tenant(req: &mut Request, depot: &mut Depot, res: &mut Response) {
    let body = match crate::utils::extract::<NewTenant>(req, None).await {
        Some(b) => b,
        None => {
            let err = ApiProblem::validation_error("Failed to parse request body");
            res.status_code(StatusCode::BAD_REQUEST);
            res.render(Json(err));
            return;
        }
    };
    crate::audit::record_target_detail(
        res,
        "tenant",
        &body.name,
        &format!(
            "domain={},admin={},contact={}",
            body.domain.as_deref().unwrap_or("-"),
            body.admin.as_deref().unwrap_or("-"),
            match (body.admin_email.as_deref(), body.admin_mobile.as_deref()) {
                (Some(e), None) => e,
                (None, Some(m)) => m,
                _ => "-",
            }
        ),
    );

    let state = depot.get_typed_mut::<crate::server::ServerState>().unwrap();

    // `.map(|_| ())` drops the RefMut before the bootstrap re-borrows.
    let created = state.storage.new_tenant(&body.name).await.map(|_| ());
    match created {
        Ok(()) => {
            // Bootstrap the builtin role catalog, its domain, and the first admin
            // as the trust anchor (§4). Built-in routes are guarded in code, so no
            // admin policy rows are created. On failure the tenant is rolled back
            // instead of leaving a half-provisioned one.
            if let Err(e) = crate::seed::bootstrap_tenant(
                &state.storage,
                &body.name,
                body.domain.as_deref(),
                body.admin.as_deref(),
                body.admin_email.as_deref(),
                body.admin_mobile.as_deref(),
            )
            .await
            {
                let _ = state.storage.delete_tenant(&body.name).await;
                let err = ApiProblem::validation_error(&e.to_string());
                res.status_code(StatusCode::BAD_REQUEST);
                res.render(Json(err));
                return;
            }
            res.status_code(StatusCode::OK);
            res.render(Json(ApiResponse::ok(())));
        }
        Err(e) => {
            let err = ApiProblem::validation_error(&e.to_string());
            res.status_code(StatusCode::BAD_REQUEST);
            res.render(Json(err));
        }
    }
}

#[derive(Deserialize, ToSchema)]
pub struct AddDomain {
    pub tenant: String,
    pub domain: String,
}

/// The DNS record a pending domain must publish to be verified
/// (`crate::dns`): add it at the registrar/DNS provider for the domain, then
/// call `admin/domain/verify`.
#[derive(Serialize, ToSchema)]
pub struct ChallengeRecord {
    /// Record name: `_janux-challenge.<domain>`.
    pub name: String,
    /// Record type (always `TXT`).
    pub kind: String,
    /// Record value: `janux-verify=<token>`.
    pub value: String,
}

/// Outcome of `domain/create`: a domain that is a label-aligned subdomain of
/// one of the tenant's VERIFIED domains is `verified` immediately (no
/// challenge); anything else is `pending` and carries the record to publish.
#[derive(Serialize, ToSchema)]
pub struct AddDomainResponse {
    pub domain: String,
    /// `"verified"` = routed and live; `"pending"` = not routed until the
    /// DNS TXT challenge matches.
    pub state: String,
    /// The challenge record — `Some` exactly while `state == "pending"`.
    pub challenge: Option<ChallengeRecord>,
}

#[derive(Deserialize, ToSchema)]
pub struct DomainVerifyRequest {
    pub domain: String,
}

#[derive(Deserialize, ToSchema)]
pub struct DomainChallengeRequest {
    pub domain: String,
    /// Replace the active token instead of re-displaying it (useful after a
    /// record was published with a stale value, or to invalidate one).
    #[serde(default)]
    pub rotate: bool,
}

#[derive(Serialize, ToSchema)]
pub struct DomainStateResponse {
    pub domain: String,
    /// `"verified"` — the domain is routed and live.
    pub state: String,
}

/// One listed domain: the id plus its verification state, so the console can
/// show pending challenges instead of a flat name list.
#[derive(Serialize, ToSchema)]
pub struct DomainEntry {
    pub id: String,
    /// `false` = pending DNS challenge: the domain is NOT routed yet.
    pub verified: bool,
}

#[endpoint(
    summary = "Add domain to tenant",
    description = "Adds a domain to the CALLER's tenant. Domains that are a \
        label-aligned subdomain of one of the tenant's VERIFIED domains join \
        immediately (state `verified`). Anything else is created PENDING: \
        the response carries the DNS TXT record to publish at \
        `_janux-challenge.<domain>`, and the domain is not routed until \
        `admin/domain/verify` matches it. Pending domains serve nothing.",
    request_body = AddDomain,
    responses(
        (status_code = 200, description = "Domain created (verified or pending)", body = ApiResponse<AddDomainResponse>),
        (status_code = 400, description = "Refused: empty/malformed domain, foreign tenant, already registered, or pending cap", body = ApiProblem)
    )
)]
pub async fn add_domain(req: &mut Request, depot: &mut Depot, res: &mut Response) {
    if let Some(body) = crate::utils::extract::<AddDomain>(req, None).await {
        // Normalize + shape-validate BEFORE anything else: the name is a
        // global routing key, so junk or case variants must not become rows
        // (the router matches exactly — a case variant would be a second,
        // squattable name).
        let Some(domain) = crate::dns::normalize_domain(&body.domain) else {
            res.status_code(StatusCode::BAD_REQUEST);
            res.render(Json(ApiProblem::validation_error("domain is empty")));
            return;
        };
        if !crate::dns::valid_domain(&domain) {
            res.status_code(StatusCode::BAD_REQUEST);
            res.render(Json(ApiProblem::validation_error(&format!(
                "'{domain}' is not a well-formed domain name"
            ))));
            return;
        }
        crate::audit::record_target_detail(
            res,
            "domain",
            &domain,
            &format!("tenant={}", body.tenant),
        );
        let state = depot.get_typed_mut::<crate::server::ServerState>().unwrap();
        let request_domain = crate::utils::get_domain(req, state).unwrap_or("");
        let tenant_name = {
            match state.storage.tenant_by_domain(request_domain) {
                Some(tenant) => Some(tenant.name.clone()),
                None => None,
            }
        };
        // Ownership (unchanged): the domain may only join the caller's OWN
        // tenant. The add itself is one of:
        //   verified — a label-aligned subdomain of a VERIFIED domain of this
        //               tenant (free; `may_add_without_challenge`);
        //   pending  — anything else: DNS TXT challenge required.
        if let Some(name) = tenant_name.filter(|n| *n == body.tenant) {
            let free = {
                let Some(mut tenant) = state.storage.tenant_by_domain(request_domain) else {
                    res.status_code(StatusCode::BAD_REQUEST);
                    res.render(Json(ApiProblem::validation_error("unknown domain")));
                    return;
                };
                tenant.may_add_without_challenge(&domain).await
                // RefMut drops here — the storage mutations below re-borrow.
            };
            let challenge_token = if free {
                match state.storage.add_domain(&domain, &name).await {
                    Ok(()) => None,
                    Err(e) => {
                        res.status_code(StatusCode::BAD_REQUEST);
                        res.render(Json(ApiProblem::validation_error(&e.to_string())));
                        return;
                    }
                }
            } else {
                match state.storage.add_domain_pending(&domain, &name).await {
                    Ok(token) => Some(token),
                    Err(e) => {
                        res.status_code(StatusCode::BAD_REQUEST);
                        res.render(Json(ApiProblem::validation_error(&e.to_string())));
                        return;
                    }
                }
            };
            let resp = AddDomainResponse {
                domain: domain.clone(),
                state: if challenge_token.is_some() {
                    "pending".to_string()
                } else {
                    "verified".to_string()
                },
                challenge: challenge_token.map(|token| ChallengeRecord {
                    name: crate::dns::challenge_name(&domain).unwrap_or_default(),
                    kind: "TXT".to_string(),
                    value: crate::dns::challenge_value(&token),
                }),
            };
            res.status_code(StatusCode::OK);
            res.render(Json(ApiResponse::ok(resp)));
            return;
        }
    };
    let err = ApiProblem::validation_error("Failed to parse request body");
    res.status_code(StatusCode::BAD_REQUEST);
    res.render(Json(err))
}

#[endpoint(
    summary = "Show (or rotate) a pending domain's DNS challenge record",
    description = "Returns the TXT record the domain must publish to be \
        verified. Re-displaying is the default (a published record keeps \
        working); `rotate: true` replaces the token, invalidating any \
        previously published value. Only pending domains have a challenge — \
        verified domains refuse.",
    request_body = DomainChallengeRequest,
    responses(
        (status_code = 200, description = "The challenge record", body = ApiResponse<ChallengeRecord>),
        (status_code = 400, description = "Unknown, foreign, or already-verified domain", body = ApiProblem)
    )
)]
pub async fn domain_challenge(req: &mut Request, depot: &mut Depot, res: &mut Response) {
    if let Some(body) = crate::utils::extract::<DomainChallengeRequest>(req, None).await {
        let Some(domain) = crate::dns::normalize_domain(&body.domain) else {
            res.status_code(StatusCode::BAD_REQUEST);
            res.render(Json(ApiProblem::validation_error("domain is empty")));
            return;
        };
        crate::audit::record_target_detail(
            res,
            "domain",
            &domain,
            &format!("challenge rotate={}", body.rotate),
        );
        let state = depot.get_typed_mut::<crate::server::ServerState>().unwrap();
        let request_domain = crate::utils::get_domain(req, state).unwrap_or("");
        // The challenge surface acts on the CALLER's tenant only (the session
        // is domain-bound); `challenge_record`'s tenant-scoped fetch refuses
        // any domain the caller's tenant does not own.
        let Some(tenant) = state
            .storage
            .tenant_by_domain(request_domain)
            .map(|t| t.name.clone())
        else {
            res.status_code(StatusCode::BAD_REQUEST);
            res.render(Json(ApiProblem::validation_error("unknown domain")));
            return;
        };
        match state
            .storage
            .challenge_record(&domain, &tenant, body.rotate)
            .await
        {
            Ok(token) => {
                let record = ChallengeRecord {
                    name: crate::dns::challenge_name(&domain).unwrap_or_default(),
                    kind: "TXT".to_string(),
                    value: crate::dns::challenge_value(&token),
                };
                res.status_code(StatusCode::OK);
                res.render(Json(ApiResponse::ok(record)));
            }
            Err(e) => {
                res.status_code(StatusCode::BAD_REQUEST);
                res.render(Json(ApiProblem::validation_error(&e.to_string())));
            }
        }
        return;
    };
    let err = ApiProblem::validation_error("Failed to parse request body");
    res.status_code(StatusCode::BAD_REQUEST);
    res.render(Json(err))
}

#[endpoint(
    summary = "Verify a pending domain via its DNS TXT challenge",
    description = "Resolves `_janux-challenge.<domain>` and compares the TXT \
        value against the issued token. On a match the domain flips to \
        verified and is routed to the tenant; until then it serves nothing. \
        Lookup failures are reported generically (the detail stays \
        server-side).",
    request_body = DomainVerifyRequest,
    responses(
        (status_code = 200, description = "Domain verified and routed", body = ApiResponse<DomainStateResponse>),
        (status_code = 400, description = "Challenge missing, unmatched, or lookup failed", body = ApiProblem)
    )
)]
pub async fn domain_verify(req: &mut Request, depot: &mut Depot, res: &mut Response) {
    if let Some(body) = crate::utils::extract::<DomainVerifyRequest>(req, None).await {
        let Some(domain) = crate::dns::normalize_domain(&body.domain) else {
            res.status_code(StatusCode::BAD_REQUEST);
            res.render(Json(ApiProblem::validation_error("domain is empty")));
            return;
        };
        crate::audit::record_target_detail(res, "domain", &domain, "verify");
        let state = depot.get_typed_mut::<crate::server::ServerState>().unwrap();
        let request_domain = crate::utils::get_domain(req, state).unwrap_or("");
        let Some(tenant) = state
            .storage
            .tenant_by_domain(request_domain)
            .map(|t| t.name.clone())
        else {
            res.status_code(StatusCode::BAD_REQUEST);
            res.render(Json(ApiProblem::validation_error("unknown domain")));
            return;
        };
        // Read the verification state through a SHORT-LIVED handle: the
        // mutation below re-borrows storage.
        let (verified, token) = {
            let Some(mut tenant) = state.storage.tenant_by_domain(request_domain) else {
                res.status_code(StatusCode::BAD_REQUEST);
                res.render(Json(ApiProblem::validation_error("unknown domain")));
                return;
            };
            match tenant.domain_of_tenant(&domain).await {
                Ok(row) => (row.verified, row.verification_token),
                Err(e) => {
                    res.status_code(StatusCode::BAD_REQUEST);
                    res.render(Json(ApiProblem::validation_error(&e.to_string())));
                    return;
                }
            }
        };
        if verified {
            res.status_code(StatusCode::BAD_REQUEST);
            res.render(Json(ApiProblem::validation_error(&format!(
                "domain '{domain}' is already verified"
            ))));
            return;
        }
        let Some(token) = token else {
            res.status_code(StatusCode::BAD_REQUEST);
            res.render(Json(ApiProblem::validation_error(
                "domain has no active challenge — issue one via admin/domain/challenge",
            )));
            return;
        };
        let challenge_name = crate::dns::challenge_name(&domain).unwrap_or_default();
        match crate::dns::verify_challenge(&domain, &token).await {
            Ok(crate::dns::ChallengeOutcome::Matched) => {
                match state.storage.complete_verification(&domain, &tenant).await {
                    Ok(()) => {
                        crate::audit::record_target_diff(
                            res,
                            "domain",
                            &domain,
                            "verified=false",
                            "verified=true",
                        );
                        res.status_code(StatusCode::OK);
                        res.render(Json(ApiResponse::ok(DomainStateResponse {
                            domain: domain.clone(),
                            state: "verified".to_string(),
                        })));
                    }
                    Err(e) => {
                        res.status_code(StatusCode::BAD_REQUEST);
                        res.render(Json(ApiProblem::validation_error(&e.to_string())));
                    }
                }
            }
            Ok(crate::dns::ChallengeOutcome::NoRecords) => {
                res.status_code(StatusCode::BAD_REQUEST);
                res.render(Json(ApiProblem::validation_error(&format!(
                    "no TXT record found at {challenge_name} — publish it and retry \
                     (DNS propagation can take a moment)"
                ))));
            }
            Ok(crate::dns::ChallengeOutcome::NoMatch) => {
                res.status_code(StatusCode::BAD_REQUEST);
                res.render(Json(ApiProblem::validation_error(&format!(
                    "the TXT record at {challenge_name} does not match the challenge value"
                ))));
            }
            Err(e) => {
                // Resolver detail (timeout, SERVFAIL, …) stays server-side.
                tracing::warn!(domain = %domain, error = %e, "domain verification DNS lookup failed");
                res.status_code(StatusCode::BAD_REQUEST);
                res.render(Json(ApiProblem::validation_error(
                    "verification could not complete — DNS lookup failed, try again",
                )));
            }
        }
        return;
    };
    let err = ApiProblem::validation_error("Failed to parse request body");
    res.status_code(StatusCode::BAD_REQUEST);
    res.render(Json(err))
}

#[derive(Deserialize, ToSchema)]
pub struct SetCors {
    pub domain: String,
    pub share_tenant: Option<bool>,
    pub cors: Vec<String>,
}

#[endpoint(
    summary = "List all tenants",
    parameters(
        ("limit" = Option<usize>, Query, description = "Max items per page (server-enforced default and cap)"),
        ("offset" = Option<usize>, Query, description = "Number of items to skip"),
    ),
    responses(
        (status_code = 200, description = "All tenant names", body = ApiResponse<Page<String>>),
        (status_code = 400, description = "Bad request", body = ApiProblem),
    )
)]
pub async fn all_tenants(req: &mut Request, depot: &mut Depot, res: &mut Response) {
    crate::audit::record_target(res, "read", "tenant");
    let state = depot
        .get_typed_mut::<crate::server::ServerState>()
        .expect("ServerState not found");
    let (limit, offset) = crate::utils::page_params(req);
    if let Ok(data) = state.storage.all_tenants().await {
        res.status_code(StatusCode::OK);
        res.render(Json(ApiResponse::ok(Page::from_all(data, limit, offset))));
        return;
    }
    let err = ApiProblem::validation_error("Failed to parse request body");
    res.status_code(StatusCode::BAD_REQUEST);
    res.render(Json(err))
}

#[endpoint(
    summary = "Set CORS",
    request_body = SetCors,
    responses(
        (status_code = 200, description = "Success", body = ApiResponse<()>),
        (status_code = 400, description = "Bad request", body = ApiProblem)
    )
)]
pub async fn set_cors(req: &mut Request, depot: &mut Depot, res: &mut Response) {
    let state = depot.get_typed_mut::<crate::server::ServerState>().unwrap();
    if let Some(body) = crate::utils::extract::<SetCors>(req, None).await {
        crate::audit::record_target_detail(res, "domain", &body.domain, "cors");
        if body.share_tenant.is_some() && body.share_tenant.unwrap() {
            let ret = state
                .storage
                .domain_cors(&body.domain, vec!["tenant".to_string()])
                .await;
            if ret.is_ok() {
                res.status_code(StatusCode::OK);
                res.render(Json(ApiResponse::ok(())));
                return;
            }
        } else {
            let ret = state.storage.domain_cors(&body.domain, body.cors).await;
            if ret.is_ok() {
                res.status_code(StatusCode::OK);
                res.render(Json(ApiResponse::ok(())));
                return;
            }
        }
    }
    let err = ApiProblem::validation_error("Failed to parse request body");
    res.status_code(StatusCode::BAD_REQUEST);
    res.render(Json(err))
}

#[endpoint(
    summary = "Return all domains in a tenant",
    parameters(
        ("limit" = Option<usize>, Query, description = "Max items per page (server-enforced default and cap)"),
        ("offset" = Option<usize>, Query, description = "Number of items to skip"),
    ),
    responses(
        (status_code = 200, description = "All domains of the tenant with their verification state", body = ApiResponse<Page<DomainEntry>>),
        (status_code = 400, description = "Bad request", body = ApiProblem)
    )
)]
pub async fn all_domains(req: &mut Request, depot: &mut Depot, res: &mut Response) {
    let state = depot.get_typed_mut::<crate::server::ServerState>().unwrap();
    let domain = crate::utils::get_domain(req, state).unwrap_or("");
    let (limit, offset) = crate::utils::page_params(req);
    if let Some(mut tenant) = state.storage.tenant_by_domain(domain.as_ref()) {
        let page = tenant
            .domains_page(limit, offset)
            .await
            .map(|d| DomainEntry {
                id: d.id,
                verified: d.verified,
            });
        res.status_code(StatusCode::OK);
        res.render(Json(ApiResponse::ok(page)));
        return;
    }
    let err = ApiProblem::validation_error("Failed to parse request body");
    res.status_code(StatusCode::BAD_REQUEST);
    res.render(Json(err))
}

#[derive(Deserialize, ToSchema)]
pub struct DeleteTenant {
    pub name: String,
}

#[endpoint(
    summary = "Delete a tenant (db backed up before removal)",
    request_body = DeleteTenant,
    responses(
        (status_code = 200, description = "Tenant deleted successfully", body = ApiResponse<String>),
        (status_code = 400, description = "Bad request", body = ApiProblem)
    )
)]
pub async fn remove_tenant(req: &mut Request, depot: &mut Depot, res: &mut Response) {
    let body = match crate::utils::extract::<DeleteTenant>(req, None).await {
        Some(b) => b,
        None => {
            let err = ApiProblem::validation_error("Failed to parse request body");
            res.status_code(StatusCode::BAD_REQUEST);
            res.render(Json(err));
            return;
        }
    };
    crate::audit::record_target(res, "tenant", &body.name);

    let state = depot.get_typed_mut::<crate::server::ServerState>().unwrap();

    match state.storage.delete_tenant(&body.name).await {
        Ok(()) => {
            res.status_code(StatusCode::OK);
            res.render(Json(ApiResponse::ok("Tenant deleted successfully")));
        }
        Err(e) => {
            let err = ApiProblem::validation_error(&e.to_string());
            res.status_code(StatusCode::BAD_REQUEST);
            res.render(Json(err));
        }
    }
}

#[derive(Deserialize, ToSchema)]
pub struct DeleteDomain {
    pub tenant: String,
    pub domain: String,
}

#[endpoint(
    summary = "Remove a domain from tenant",
    request_body = DeleteDomain,
    responses(
        (status_code = 200, description = "Domain removed successfully", body = ApiResponse<()>),
        (status_code = 400, description = "Bad request", body = ApiProblem)
    )
)]
pub async fn delete_domain(req: &mut Request, depot: &mut Depot, res: &mut Response) {
    if let Some(body) = crate::utils::extract::<DeleteDomain>(req, None).await {
        crate::audit::record_target_detail(
            res,
            "domain",
            &body.domain,
            &format!("tenant={}", body.tenant),
        );
        let state = depot.get_typed_mut::<crate::server::ServerState>().unwrap();
        let domain = crate::utils::get_domain(req, state).unwrap_or("");
        let tenant_name = {
            match state.storage.tenant_by_domain(domain) {
                Some(tenant) => Some(tenant.name.clone()),
                None => None,
            }
        };
        if let Some(name) = tenant_name
            && body.tenant == name
            && state
                .storage
                .remove_domain(&body.domain, &body.tenant)
                .await
                .is_ok()
        {
            res.status_code(StatusCode::OK);
            res.render(Json(ApiResponse::ok(())));
            return;
        }
    };
    let err = ApiProblem::validation_error("Failed to parse request body");
    res.status_code(StatusCode::BAD_REQUEST);
    res.render(Json(err))
}

// ── OAuth2 client CRUD endpoints (G8 follow-up) ─────────────────────────────
