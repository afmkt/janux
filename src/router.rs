use salvo::logging::Logger;
use salvo::prelude::*;
use salvo::rate_limiter::{BasicQuota, FixedGuard, MokaStore, RateLimiter};

/// The frontend override dirs for this request (the tenant root + the
/// domain's subdir), when the operator declared a tenant-level `pages_dir`
/// in the seed config. Resolution goes through the same trusted host chain
/// as every other endpoint, so an unregistered host never reaches a disk
/// dir — it gets the embedded frontend.
fn override_dir(req: &Request, depot: &Depot) -> Option<crate::pages::DomainPages> {
    let state = depot.get_typed::<crate::server::ServerState>().ok()?;
    let domain = crate::utils::get_domain(req, state)?;
    state
        .pages_dirs
        .get(domain)
        .map(|entry| entry.value().clone())
}

async fn serve_page(req: &Request, depot: &Depot, res: &mut Response, name: &str) {
    let dir = override_dir(req, depot);
    crate::pages::serve(req, res, name, dir.as_ref()).await;
}

pub fn frontend() -> Router {
    Router::with_path("{*path}")
        .get(static_asset)
        .hoop(Logger::new())
}

/// The generated locale index (`/i18n/index.json`): the locale tags the
/// domain's override chain plus the shipped embed actually provide — file
/// presence IS the availability list (docs/frontend-customization.md, #9 resolved).
/// Unauthenticated and cheap like the discovery documents; `no-cache` because
/// dropping a locale file changes it immediately. An unregistered host gets
/// the embedded list (no `pages_dir` in play).
#[handler]
async fn i18n_index(req: &Request, depot: &Depot, res: &mut Response) {
    let pages = override_dir(req, depot);
    let locales = crate::pages::locale_index(pages.as_ref());
    res.headers_mut().insert(
        salvo::http::header::CACHE_CONTROL,
        salvo::http::HeaderValue::from_static("no-cache"),
    );
    res.render(Json(serde_json::json!({ "locales": locales })));
}

pub fn i18n_routes() -> Router {
    Router::new().push(Router::with_path("i18n/index.json").get(i18n_index))
}

#[handler]
async fn static_asset(req: &mut Request, depot: &mut Depot, res: &mut Response) {
    let path = req
        .params()
        .get("path")
        .map(String::as_str)
        .unwrap_or_default();
    if path.is_empty() {
        res.status_code(StatusCode::NOT_FOUND);
        return;
    }
    serve_page(req, depot, res, path).await;
}

#[handler]
async fn login_page(req: &mut Request, depot: &mut Depot, res: &mut Response) {
    serve_page(req, depot, res, "login.html").await;
}

#[handler]
async fn consent_page(req: &mut Request, depot: &mut Depot, res: &mut Response) {
    serve_page(req, depot, res, "consent.html").await;
}

#[handler]
async fn device_login_page(req: &mut Request, depot: &mut Depot, res: &mut Response) {
    serve_page(req, depot, res, "device.html").await;
}

#[handler]
async fn admin_page(req: &mut Request, depot: &mut Depot, res: &mut Response) {
    serve_page(req, depot, res, "admin.html").await;
}

#[handler]
fn root_redirect(res: &mut Response) {
    res.status_code(StatusCode::FOUND);
    res.headers_mut().insert(
        salvo::http::header::LOCATION,
        salvo::http::HeaderValue::from_static("/login"),
    );
}

pub fn pages() -> Router {
    Router::new()
        .push(Router::new().get(root_redirect))
        .push(Router::with_path("login").get(login_page))
        .push(Router::with_path("signup").get(login_page))
        .push(Router::with_path("consent").get(consent_page))
        .push(Router::with_path("device-login").get(device_login_page))
        .push(Router::with_path("admin").get(admin_page))
}

/// G-136 enabler: the conformance harness drives the whole suite from a
/// single IP and would exhaust the per-minute quotas in seconds.
/// `disable_rate_limits` (TEST CONFIG ONLY — see `JanuxConfig`) widens
/// every quota to absurdity while keeping hoop order and the 429
/// machinery intact. Never enable on a reachable host.
pub(crate) fn quota(disable_rate_limits: bool, per_minute: usize) -> usize {
    if disable_rate_limits {
        1_000_000_000
    } else {
        per_minute
    }
}

pub fn api(disable_rate_limits: bool) -> Router {
    // The unauthenticated login ceremony (magic-link / OTP / passkey / social
    // request + code-guessing verify) rides the tight 6/min per-IP brake — the
    // enumeration and brute-force surface.
    let limiter = RateLimiter::new(
        FixedGuard::new(),
        MokaStore::new(),
        crate::utils::JanuxIssuer,
        BasicQuota::per_minute(quota(disable_rate_limits, 6)),
    );
    // The session-gated console reads (whoami + the API-key surface) ride a
    // generous per-IP brake instead. The session IS the barrier; this only slows
    // a leaked-session flood. Console navigation re-fetches whoami (deduped to
    // one) and the key list (per panel), so the tight 6/min would 429 a
    // legitimate operator within seconds.
    let read_limiter = RateLimiter::new(
        FixedGuard::new(),
        MokaStore::new(),
        crate::utils::JanuxIssuer,
        BasicQuota::per_minute(quota(disable_rate_limits, 120)),
    );
    // The captcha challenge dispenser gets its own modest per-IP brake: the
    // response is cheap (random nonce + HMAC, no DB), but the login page's
    // widget refetches an expired challenge and a flood must not turn the
    // endpoint into a CPU tax. The ceremony limiter's 6/min would 429 a
    // legitimate solver mid-ceremony, so it cannot share that quota.
    let captcha_limiter = RateLimiter::new(
        FixedGuard::new(),
        MokaStore::new(),
        crate::utils::JanuxIssuer,
        BasicQuota::per_minute(quota(disable_rate_limits, 30)),
    );
    // Domain verification performs a REAL DNS TXT lookup per call: a tighter
    // per-IP brake than the admin subtree's generous 120/min — room for an
    // admin retrying after DNS propagation, not enough for a leaked session
    // to turn the endpoint into a resolver tax on the host.
    let dns_verify_limiter = RateLimiter::new(
        FixedGuard::new(),
        MokaStore::new(),
        crate::utils::JanuxIssuer,
        BasicQuota::per_minute(quota(disable_rate_limits, 6)),
    );
    // M-14: `/auth/verify` (forward-auth) was the ONLY auth route without a
    // per-IP brake — every proxied API request hits it, making it the
    // hottest endpoint in a deployment. Generous tier on purpose: with
    // `trust_forwarded_headers` on, this keys per END-USER IP, where
    // 6000/min is beyond legitimate reach; an untrusted single-proxy
    // deployment reads it as a global cap — still orders of magnitude below
    // a line-rate anonymous flood. The DB amplification itself (store
    // cache-miss → two point queries per unknown token) is killed by the
    // malformed-token short-circuit in `validate_token`, also M-14.
    let verify_limiter = RateLimiter::new(
        FixedGuard::new(),
        MokaStore::new(),
        crate::utils::JanuxIssuer,
        BasicQuota::per_minute(quota(disable_rate_limits, 6000)),
    );

    Router::with_path("api/v1")
        // metrics_hoop is outermost so it also observes 429s produced by
        // the rate limiters pushed further inside.
        .hoop(crate::ops::metrics_hoop)
        .hoop(crate::cors::cors_middleware)
        .push(Router::with_path("healthy").get(crate::ops::healthy))
        .push(
            Router::with_path("health")
                .push(Router::with_path("live").get(crate::ops::live))
                .push(Router::with_path("ready").get(crate::ops::ready)),
        )
        .push(
            // GET + POST are the two methods forward-auth proxies use
            // (Step 1.4); the other five methods were never a meaningful
            // entry point for authorization decisions. M-14: the per-IP
            // brake (`verify_limiter`) — see its construction for the
            // quota rationale.
            Router::with_path("auth/verify")
                .hoop(verify_limiter)
                .post(crate::verify::verify)
                .get(crate::verify::verify),
        )
        .push(
            Router::with_path("auth/refresh")
                .hoop(crate::audit::audit)
                .post(crate::verify::refresh),
        )
        .push(
            Router::with_path("auth/logout")
                .hoop(crate::audit::audit)
                .post(crate::verify::logout),
        )
        .push(
            Router::with_path("auth")
                // Session enrichment for the whole subtree: inject a valid
                // session when present so the self-service handlers act on it.
                // Lives on the outer `auth` router so both rate tiers below
                // share it.
                .hoop(crate::verify::session)
                // ── session-gated console reads ──────────────────────────────
                // whoami + the API-key surface are reached on every console
                // navigation, so they ride the generous per-IP `read_limiter`.
                // whoami dedups to one fetch; the key list re-fetches per panel
                // — the tight ceremony brake would 429 a legitimate operator
                // within seconds.
                .push(
                    Router::new()
                        .hoop(read_limiter)
                        .push(Router::with_path("session").get(crate::verify::session_info))
                        .push(
                            // Long-lived API key: session-gated, and a key
                            // drives this surface exactly like the session it
                            // was minted from (U12/C5): the control plane is
                            // the role set + policy engine + user-scoping
                            // (`list`/`revoke` act only on the session
                            // owner's keys), never a `typ` gate. A leaked key
                            // can therefore mint/list/revoke its user's
                            // siblings within its role set — the accepted
                            // consequence of R6 completion; the registry has
                            // no mint lineage, so every key stays individually
                            // revocable.
                            //
                            // M-13/H-4 step-up: LIST is a read (no gate); MINT
                            // and REVOKE destroy or extend long-lived bearer
                            // credentials — they ride the `require_fresh_auth`
                            // hoop, so a stale session gets 403 +
                            // `X-Reauth-Required` instead of a key (a freshly
                            // minted key is inside the sudo window — C1). The
                            // hoop sits inside `audit`, so a gated refusal is
                            // still recorded in the trail.
                            Router::with_path("api-key")
                                .hoop(crate::audit::audit)
                                .get(crate::apikey::list)
                                .push(
                                    Router::new()
                                        .hoop(crate::verify::require_fresh_auth)
                                        .post(crate::apikey::mint)
                                        .push(Router::with_path("revoke").post(crate::apikey::revoke)),
                                ),
                        ),
                )
                // ── captcha challenge dispenser ──────────────────────────────
                // Unauthenticated by design: the login page's ALTCHA widget
                // fetches a signed PoW challenge before any sign-in/sign-up
                // request. The payload it produces is verified inside the
                // ceremony handlers below (tenant opt-in), never here.
                .push(
                    Router::with_path("captcha").push(
                        Router::with_path("challenge")
                            .hoop(captcha_limiter)
                            .get(crate::captcha::challenge),
                    ),
                )
                // ── unauthenticated login ceremony ────────────────────────────
                // The enumeration / code-guessing brake: 6 requests/minute per
                // IP. Every route below is a login entry point or a verify that
                // guesses a one-time code.
                .push(
                    Router::new()
                        .hoop(limiter)
                        // Low (P2-15): the request-side ceremonies now ride
                        // the audit hoop too — the verify endpoints already
                        // did; a dispatch-only trail was half a story.
                        .push(
                            Router::with_path("email/request")
                                .hoop(crate::audit::audit)
                                .post(crate::email::request),
                        )
                        .push(
                            Router::with_path("email/verify")
                                .hoop(crate::audit::audit)
                                .post(crate::email::verify),
                        )
                        .push(
                            // session-gated credential add — the parent
                            // `session` hoop injects a valid session and the
                            // handlers act only on the session's own user.
                            Router::with_path("email/add")
                                .hoop(crate::audit::audit)
                                .post(crate::email::add),
                        )
                        .push(
                            Router::with_path("email/add/verify")
                                .hoop(crate::audit::audit)
                                .post(crate::email::add_verify),
                        )
                        .push(
                            Router::with_path("otp/request")
                                .hoop(crate::audit::audit)
                                .post(crate::otp::request),
                        )
                        .push(
                            Router::with_path("otp/verify")
                                .hoop(crate::audit::audit)
                                .post(crate::otp::verify),
                        )
                        .push(
                            // session-gated credential add (same pattern as
                            // email/add).
                            Router::with_path("otp/add")
                                .hoop(crate::audit::audit)
                                .post(crate::otp::add),
                        )
                        .push(
                            Router::with_path("otp/add/verify")
                                .hoop(crate::audit::audit)
                                .post(crate::otp::add_verify),
                        )
                        .push(Router::with_path("passkey/request").post(crate::passkey::request))
                        .push(
                            Router::with_path("passkey/verify")
                                .hoop(crate::audit::audit)
                                .post(crate::passkey::verify),
                        )
                        .push(
                            Router::with_path("passkey/remove")
                                // Session-gated by the parent `auth` hoop;
                                // the handler acts only on the session's own user.
                                .hoop(crate::audit::audit)
                                .post(crate::passkey::remove),
                        )
                        .push(
                            Router::with_path("email/remove")
                                // Self-service removal: session-gated by the parent
                                // `auth` hoop, sudo-gated and last-factor guarded in
                                // the handler; acts only on the session's own user.
                                .hoop(crate::audit::audit)
                                .post(crate::email::remove_self),
                        )
                        .push(
                            Router::with_path("otp/remove")
                                .hoop(crate::audit::audit)
                                .post(crate::otp::remove_self),
                        )
                        .push(
                            Router::with_path("totp/remove")
                                .hoop(crate::audit::audit)
                                .post(crate::totp::remove_self),
                        )
                        .push(
                            Router::with_path("social/unlink")
                                .hoop(crate::audit::audit)
                                .post(crate::social::unlink_self),
                        )
                        .push(
                            Router::with_path("social/{id}/request")
                                .post(crate::social::request)
                                .get(crate::social::request),
                        )
                        .push(
                            // session-gated identity link — starts the same
                            // OAuth dance flagged for the callback to attach the
                            // IdP binding to the session's own account.
                            Router::with_path("social/{id}/link")
                                .hoop(crate::audit::audit)
                                .post(crate::social::link)
                                .get(crate::social::link),
                        )
                        .push(
                            Router::with_path("social/{id}/verify")
                                .hoop(crate::audit::audit)
                                .post(crate::social::verify)
                                .get(crate::social::verify),
                        )
                        .push(
                            Router::with_path("social/redeem")
                                .hoop(crate::audit::audit)
                                .post(crate::social::redeem),
                        )
                        .push(
                            Router::with_path("totp/enroll")
                                // Session-gated by the parent `auth` hoop:
                                // enrollment must work with any valid single-factor
                                // session, otherwise MFA step-up is circular.
                                .hoop(crate::audit::audit)
                                .post(crate::totp::enroll),
                        )
                        .push(
                            // Onboard a NEW user with TOTP (create-or-refuse,
                            // no session). Onboarding finishes via `totp/verify`
                            // (which also handles sign-in and enrollment).
                            Router::with_path("totp/onboard")
                                .hoop(crate::audit::audit)
                                .post(crate::totp::onboard),
                        )
                        .push(
                            Router::with_path("totp/verify")
                                .hoop(crate::audit::audit)
                                .post(crate::totp::verify),
                        ),
                ),
        )
        .push(
            // ── Self-service account surface ─────────────────────────────────
            // The caller's OWN OAuth2 clients: session-gated (any
            // authenticated caller — the handlers act only on the session's
            // own user, mirroring `email/list`), never a target parameter.
            // It rides the same generous per-IP brake as the console reads:
            // the session is the barrier; this hoop only slows a
            // leaked-session flood. The real abuse brakes live in the
            // handlers (tenant opt-in + per-user quota).
            Router::with_path("account")
                .hoop(crate::verify::session)
                .hoop(RateLimiter::new(
                    FixedGuard::new(),
                    MokaStore::new(),
                    crate::utils::JanuxIssuer,
                    BasicQuota::per_minute(quota(disable_rate_limits, 120)),
                ))
                .push(
                    // No typ gate here (U12/C5): an API key manages the
                    // session's OWN clients exactly like the session it was
                    // minted from — user-scoping is the control plane.
                    Router::with_path("oauth2client")
                        .push(Router::with_path("list").get(crate::oidc_ext::self_list_clients))
                        .push(
                            Router::with_path("register")
                                .hoop(crate::audit::audit)
                                .post(crate::oidc_ext::self_register_client),
                        )
                        .push(
                            Router::with_path("update")
                                .hoop(crate::audit::audit)
                                .post(crate::oidc_ext::self_update_client),
                        )
                        .push(
                            Router::with_path("delete")
                                .hoop(crate::audit::audit)
                                .post(crate::oidc_ext::self_delete_client),
                        ),
                ),
        )
        .push(
            // Admin routes get their own per-IP rate limiter (B-2) — separate
            // from the auth-rate limiter to avoid inflating counts when admin
            // calls verify. The budget is generous because the console fans
            // out: one user-detail page issues ~7 admin calls (roles, the role
            // catalog, the credential lists, the API-key list), so a tight
            // per-minute quota would 429 an operator browsing more than one
            // user. The session + role gate is the barrier; this hoop only
            // slows a leaked-session flood.
            Router::with_path("admin")
                .hoop(RateLimiter::new(
                    FixedGuard::new(),
                    MokaStore::new(),
                    crate::utils::JanuxIssuer,
                    BasicQuota::per_minute(quota(disable_rate_limits, 120)),
                ))
                // code tier: each route is guarded by one built-in
                // role's middleware; the guard on the route IS the
                // grant (no policy row). root -> tenant lifecycle,
                // admin -> in-tenant surface, user -> the /self routes.
                // tenant
                .push(
                    Router::with_path("tenant/list")
                        .hoop(crate::verify::protect_root)
                        .hoop(crate::audit::audit)
                        .get(crate::admin::all_tenants),
                )
                .push(
                    Router::with_path("tenant/create")
                        .hoop(crate::verify::protect_root)
                        .hoop(crate::audit::audit)
                        .post(crate::admin::new_tenant),
                )
                .push(
                    Router::with_path("tenant/delete")
                        .hoop(crate::verify::protect_root)
                        .hoop(crate::audit::audit)
                        .post(crate::admin::remove_tenant),
                )
                .push(
                    Router::with_path("domain/list")
                        .hoop(crate::verify::protect_admin)
                        .get(crate::admin::all_domains),
                )
                .push(
                    Router::with_path("domain/create")
                        .hoop(crate::verify::protect_admin)
                        .hoop(crate::audit::audit)
                        .post(crate::admin::add_domain),
                )
                .push(
                    Router::with_path("domain/challenge")
                        .hoop(crate::verify::protect_admin)
                        .hoop(crate::audit::audit)
                        .post(crate::admin::domain_challenge),
                )
                .push(
                    // Nested inside the admin subtree's limiter: the DNS-lookup
                    // brake (see `dns_verify_limiter`) rides outermost so a
                    // flood is rejected before any auth work.
                    Router::with_path("domain/verify")
                        .hoop(dns_verify_limiter)
                        .hoop(crate::verify::protect_admin)
                        .hoop(crate::audit::audit)
                        .post(crate::admin::domain_verify),
                )
                .push(
                    Router::with_path("domain/delete")
                        .hoop(crate::verify::protect_admin)
                        .hoop(crate::audit::audit)
                        .post(crate::admin::delete_domain),
                )
                // user
                .push(
                    Router::with_path("user/list")
                        .hoop(crate::verify::protect_admin)
                        .hoop(crate::audit::audit)
                        .get(crate::user::all_users),
                )
                .push(
                    Router::with_path("user/create")
                        .hoop(crate::verify::protect_admin)
                        .hoop(crate::audit::audit)
                        .post(crate::user::add_user),
                )
                .push(
                    // M-13 step-up: deactivation is destructive account
                    // mutation — `require_fresh_auth` after `audit`, so a
                    // stale session gets 403 + `X-Reauth-Required` and the
                    // attempt is recorded.
                    Router::with_path("user/activate")
                        .hoop(crate::verify::protect_admin)
                        .hoop(crate::audit::audit)
                        .hoop(crate::verify::require_fresh_auth)
                        .post(crate::user::activate_user),
                )
                .push(
                    Router::with_path("user/activate/self")
                        .hoop(crate::verify::protect_user)
                        .hoop(crate::audit::audit)
                        .post(crate::user::activate_self),
                )
                .push(
                    // M-13 step-up: user deletion — see `user/activate`.
                    Router::with_path("user/delete")
                        .hoop(crate::verify::protect_admin)
                        .hoop(crate::audit::audit)
                        .hoop(crate::verify::require_fresh_auth)
                        .post(crate::user::delete_user),
                )
                .push(
                    Router::with_path("user/delete/self")
                        .hoop(crate::verify::protect_user)
                        .hoop(crate::audit::audit)
                        .post(crate::user::delete_self),
                )
                .push(
                    // M-13 step-up: role grant — lateral movement on the
                    // tenant's privilege ladder; see `user/activate`.
                    Router::with_path("user/add_role")
                        .hoop(crate::verify::protect_admin)
                        .hoop(crate::audit::audit)
                        .hoop(crate::verify::require_fresh_auth)
                        .post(crate::user::add_role),
                )
                .push(
                    // M-13 step-up: role revoke — see `user/activate`.
                    Router::with_path("user/remove_role")
                        .hoop(crate::verify::protect_admin)
                        .hoop(crate::audit::audit)
                        .hoop(crate::verify::require_fresh_auth)
                        .post(crate::user::remove_role),
                )
                .push(
                    Router::with_path("email/remove")
                        .hoop(crate::verify::protect_admin)
                        .hoop(crate::audit::audit)
                        .post(crate::email::remove),
                )
                .push(
                    Router::with_path("email/attach")
                        .hoop(crate::verify::protect_admin)
                        .hoop(crate::audit::audit)
                        .post(crate::email::attach),
                )
                .push(
                    Router::with_path("mobile/remove")
                        .hoop(crate::verify::protect_admin)
                        .hoop(crate::audit::audit)
                        .post(crate::otp::remove),
                )
                // G-140: credential *listing* is self-scoped by default, and
                // mirrors `totp/list` — one route per factor under the factor
                // name (`email/list`, `mobile/list`). The `session` hoop (not
                // `protect_admin`) admits any authenticated caller; the handler
                // gates the target — a non-admin reads only its own credentials,
                // an admin any user.
                .push(
                    Router::with_path("email/list")
                        .hoop(crate::verify::session)
                        .hoop(crate::audit::audit)
                        .post(crate::email::list_emails),
                )
                .push(
                    Router::with_path("mobile/list")
                        .hoop(crate::verify::session)
                        .hoop(crate::audit::audit)
                        .post(crate::otp::list_mobiles),
                )
                // G-131 (admin), possession-proven: the admin specifies a target
                // user and a new mobile; `attach` texts a one-time code to that
                // number, `attach/verify` attaches it once the admin proves
                // possession. Unlike `email/attach` this vouches nothing — a
                // possession factor must be proven. Admin-gated + level-gated
                // (`require_above_user`) like every credential mutation.
                .push(
                    Router::with_path("mobile/attach")
                        .hoop(crate::verify::protect_admin)
                        .hoop(crate::audit::audit)
                        .post(crate::otp::attach),
                )
                .push(
                    Router::with_path("mobile/attach/verify")
                        .hoop(crate::verify::protect_admin)
                        .hoop(crate::audit::audit)
                        .post(crate::otp::attach_verify),
                )
                .push(
                    Router::with_path("passkey/remove")
                        .hoop(crate::verify::protect_admin)
                        .hoop(crate::audit::audit)
                        .post(crate::passkey::deactivate),
                )
                .push(
                    Router::with_path("social/remove")
                        .hoop(crate::verify::protect_admin)
                        .hoop(crate::audit::audit)
                        .post(crate::social::remove),
                )
                .push(
                    Router::with_path("social/list")
                        .hoop(crate::verify::session)
                        .hoop(crate::audit::audit)
                        .post(crate::social::all_oauth2),
                )
                .push(
                    Router::with_path("user/roles")
                        .hoop(crate::verify::protect_admin)
                        .get(crate::user::user_roles),
                )
                // Default role set for newly provisioned users — the tenant
                // knob that replaces the hardcoded `guest` signup floor.
                // Admin-gated like the rest of the in-tenant surface (the
                // tenant/* lifecycle routes above stay root-only).
                .push(
                    Router::with_path("user/default_roles")
                        .hoop(crate::verify::protect_admin)
                        .get(crate::user::default_roles),
                )
                .push(
                    Router::with_path("user/default_roles")
                        .hoop(crate::verify::protect_admin)
                        .hoop(crate::audit::audit)
                        .post(crate::user::set_default_roles),
                )
                // role
                .push(
                    Router::with_path("role/list")
                        .hoop(crate::verify::protect_admin)
                        .get(crate::role::all_roles),
                )
                .push(
                    Router::with_path("role/create")
                        .hoop(crate::verify::protect_admin)
                        .hoop(crate::audit::audit)
                        .post(crate::role::add_role),
                )
                .push(
                    Router::with_path("role/delete")
                        .hoop(crate::verify::protect_admin)
                        .hoop(crate::audit::audit)
                        .post(crate::role::delete_role),
                )
                // groups (design D-G4: structure acts are admin-tier behind the
                // hoop + ceiling; member acts are batch role assignment and
                // carry the M-13 step-up like user/add_role|remove_role).
                .push(
                    Router::with_path("group/list")
                        .hoop(crate::verify::protect_admin)
                        .get(crate::group::list_groups),
                )
                .push(
                    Router::with_path("group/members")
                        .hoop(crate::verify::protect_admin)
                        .hoop(crate::audit::audit)
                        .get(crate::group::list_group_members),
                )
                .push(
                    Router::with_path("group/roles")
                        .hoop(crate::verify::protect_admin)
                        .hoop(crate::audit::audit)
                        .get(crate::group::list_group_roles),
                )
                .push(
                    Router::with_path("group/create")
                        .hoop(crate::verify::protect_admin)
                        .hoop(crate::audit::audit)
                        .post(crate::group::create_group),
                )
                .push(
                    Router::with_path("group/rename")
                        .hoop(crate::verify::protect_admin)
                        .hoop(crate::audit::audit)
                        .post(crate::group::rename_group),
                )
                .push(
                    Router::with_path("group/move")
                        .hoop(crate::verify::protect_admin)
                        .hoop(crate::audit::audit)
                        .post(crate::group::move_group),
                )
                .push(
                    Router::with_path("group/delete")
                        .hoop(crate::verify::protect_admin)
                        .hoop(crate::audit::audit)
                        .post(crate::group::delete_group),
                )
                .push(
                    Router::with_path("group/role/add")
                        .hoop(crate::verify::protect_admin)
                        .hoop(crate::audit::audit)
                        .post(crate::group::add_group_role),
                )
                .push(
                    Router::with_path("group/role/remove")
                        .hoop(crate::verify::protect_admin)
                        .hoop(crate::audit::audit)
                        .post(crate::group::remove_group_role),
                )
                .push(
                    // M-13 step-up: join is batch role assignment (D-G4 Part 2).
                    Router::with_path("group/member/add")
                        .hoop(crate::verify::protect_admin)
                        .hoop(crate::audit::audit)
                        .hoop(crate::verify::require_fresh_auth)
                        .post(crate::group::add_group_member),
                )
                .push(
                    Router::with_path("group/member/remove")
                        .hoop(crate::verify::protect_admin)
                        .hoop(crate::audit::audit)
                        .hoop(crate::verify::require_fresh_auth)
                        .post(crate::group::remove_group_member),
                )
                .push(
                    Router::with_path("group/validate")
                        .hoop(crate::verify::protect_admin)
                        .hoop(crate::audit::audit)
                        .get(crate::group::validate_groups),
                )
                // social login providers
                .push(
                    Router::with_path("provider/list")
                        .hoop(crate::verify::protect_admin)
                        .hoop(crate::audit::audit)
                        .get(crate::social::all_providers),
                )
                .push(
                    Router::with_path("provider/create")
                        .hoop(crate::verify::protect_admin)
                        .hoop(crate::audit::audit)
                        .post(crate::social::add_provider),
                )
                .push(
                    Router::with_path("provider/dcr")
                        .hoop(crate::verify::protect_admin)
                        .hoop(crate::audit::audit)
                        .post(crate::social::dcr_register),
                )
                .push(
                    Router::with_path("provider/snippet")
                        .hoop(crate::verify::protect_admin)
                        .hoop(crate::audit::audit)
                        .post(crate::social::provider_snippet),
                )
                .push(
                    Router::with_path("provider/delete")
                        .hoop(crate::verify::protect_admin)
                        .hoop(crate::audit::audit)
                        .post(crate::social::remove_provider),
                )
                // social provider issuer presets (admin-gated read; edited via janux.toml)
                .push(
                    Router::with_path("provider/presets")
                        .hoop(crate::verify::protect_admin)
                        .hoop(crate::audit::audit)
                        .get(crate::social::social_presets),
                )
                // outbound SCIM provisioning (provision.rs) — the source half:
                // targets janux pushes user lifecycle TO
                .push(
                    Router::with_path("scim/outbound/target/list")
                        .hoop(crate::verify::protect_admin)
                        .hoop(crate::audit::audit)
                        .get(crate::provision::list_targets),
                )
                .push(
                    Router::with_path("scim/outbound/target/create")
                        .hoop(crate::verify::protect_admin)
                        .hoop(crate::audit::audit)
                        .post(crate::provision::create_target),
                )
                .push(
                    Router::with_path("scim/outbound/target/delete")
                        .hoop(crate::verify::protect_admin)
                        .hoop(crate::audit::audit)
                        .post(crate::provision::delete_target),
                )
                .push(
                    Router::with_path("scim/outbound/target/set_enabled")
                        .hoop(crate::verify::protect_admin)
                        .hoop(crate::audit::audit)
                        .post(crate::provision::set_target_enabled),
                )
                .push(
                    Router::with_path("scim/outbound/target/update_secret")
                        .hoop(crate::verify::protect_admin)
                        .hoop(crate::audit::audit)
                        .post(crate::provision::update_target_secret),
                )
                .push(
                    Router::with_path("scim/outbound/target/test")
                        .hoop(crate::verify::protect_admin)
                        .hoop(crate::audit::audit)
                        .post(crate::provision::test_target),
                )
                .push(
                    Router::with_path("scim/outbound/status")
                        .hoop(crate::verify::protect_admin)
                        .hoop(crate::audit::audit)
                        .get(crate::provision::provisioning_status),
                )
                .push(
                    Router::with_path("scim/outbound/sync")
                        .hoop(crate::verify::protect_admin)
                        .hoop(crate::audit::audit)
                        .post(crate::provision::sync_provisioning),
                )
                // policy
                .push(
                    Router::with_path("policy/list")
                        .hoop(crate::verify::protect_admin)
                        .get(crate::policy::all_policies),
                )
                .push(
                    Router::with_path("policy/create")
                        .hoop(crate::verify::protect_admin)
                        .hoop(crate::audit::audit)
                        .post(crate::policy::add_policy),
                )
                .push(
                    Router::with_path("policy/snippet")
                        .hoop(crate::verify::protect_admin)
                        .hoop(crate::audit::audit)
                        .post(crate::policy::snippet),
                )
                .push(
                    Router::with_path("policy/delete")
                        .hoop(crate::verify::protect_admin)
                        .hoop(crate::audit::audit)
                        .post(crate::policy::delete_policy),
                )
                // key
                .push(
                    Router::with_path("key/list")
                        .hoop(crate::verify::protect_admin)
                        .hoop(crate::audit::audit)
                        .get(crate::key::all_keys),
                )
                .push(
                    Router::with_path("key/create")
                        .hoop(crate::verify::protect_admin)
                        .hoop(crate::audit::audit)
                        .post(crate::key::add_key),
                )
                .push(
                    Router::with_path("key/jwks")
                        .hoop(crate::verify::protect_admin)
                        .hoop(crate::audit::audit)
                        .get(crate::key::jwks),
                )
                .push(
                    // M-13 step-up: deleting a signing key invalidates every
                    // token it signed — the most destructive act on the
                    // surface; see `user/activate`.
                    Router::with_path("key/delete")
                        .hoop(crate::verify::protect_admin)
                        .hoop(crate::audit::audit)
                        .hoop(crate::verify::require_fresh_auth)
                        .post(crate::key::delete_key),
                )
                .push(
                    // M-13 step-up: retiring a signing key stops it signing —
                    // the rotation pair with `key/delete`; see above.
                    Router::with_path("key/retire")
                        .hoop(crate::verify::protect_admin)
                        .hoop(crate::audit::audit)
                        .hoop(crate::verify::require_fresh_auth)
                        .post(crate::key::retire_key),
                )
                // totp
                .push(
                    Router::with_path("totp/list")
                        .hoop(crate::verify::session)
                        .hoop(crate::audit::audit)
                        .post(crate::totp::list_totp),
                )
                .push(
                    Router::with_path("totp/remove")
                        .hoop(crate::verify::protect_admin)
                        .hoop(crate::audit::audit)
                        .post(crate::totp::remove_totp),
                )
                // api-key (admin) — per-user management: an `admin` may
                // list/mint/revoke any user's keys. Self-scoped when `name`
                // is omitted, mirroring the `email/list`/`totp/list` target
                // gate. No typ gate rides this subtree (U12/C5): a key whose
                // role set passes `protect_admin` + the operation-shaped
                // target gate drives it like any other caller — the level
                // gate (H-5) and the `require_fresh_auth` step-up are the
                // brakes.
                .push(
                    Router::with_path("api-key/list")
                        .hoop(crate::verify::protect_admin)
                        .hoop(crate::audit::audit)
                        .post(crate::apikey::admin_list),
                )
                .push(
                    // M-13/H-4 step-up: minting a long-lived bearer credential
                    // — `require_fresh_auth` after `audit` (see `user/activate`).
                    Router::with_path("api-key/mint")
                        .hoop(crate::verify::protect_admin)
                        .hoop(crate::audit::audit)
                        .hoop(crate::verify::require_fresh_auth)
                        .post(crate::apikey::admin_mint),
                )
                .push(
                    // M-13 step-up: retiring a user's keys — see `api-key/mint`.
                    Router::with_path("api-key/revoke")
                        .hoop(crate::verify::protect_admin)
                        .hoop(crate::audit::audit)
                        .hoop(crate::verify::require_fresh_auth)
                        .post(crate::apikey::admin_revoke),
                )
                // mail/SMS driver (D2) — database-backed driver config,
                // TENANT-level: the request domain's owning tenant owns the
                // row (set/get/delete). Admin-gated + audited like the other
                // management endpoints. `get` returns the full config incl.
                // secrets: the caller is an admin managing this instance's
                // own credential (the same trust level as janux.toml).
                .push(
                    Router::with_path("email-driver/set")
                        .hoop(crate::verify::protect_admin)
                        .hoop(crate::audit::audit)
                        .post(crate::driver::admin_email_driver_set),
                )
                .push(
                    Router::with_path("email-driver/get")
                        .hoop(crate::verify::protect_admin)
                        .get(crate::driver::admin_email_driver_get),
                )
                .push(
                    Router::with_path("email-driver/delete")
                        .hoop(crate::verify::protect_admin)
                        .hoop(crate::audit::audit)
                        .post(crate::driver::admin_email_driver_delete),
                )
                .push(
                    Router::with_path("sms-driver/set")
                        .hoop(crate::verify::protect_admin)
                        .hoop(crate::audit::audit)
                        .post(crate::driver::admin_sms_driver_set),
                )
                .push(
                    Router::with_path("sms-driver/get")
                        .hoop(crate::verify::protect_admin)
                        .get(crate::driver::admin_sms_driver_get),
                )
                .push(
                    Router::with_path("sms-driver/delete")
                        .hoop(crate::verify::protect_admin)
                        .hoop(crate::audit::audit)
                        .post(crate::driver::admin_sms_driver_delete),
                )
                // oauth2 client (G8 follow-up)
                .push(
                    Router::with_path("oauth2client/list")
                        .hoop(crate::verify::protect_admin)
                        .get(crate::idp::list_oauth2clients),
                )
                .push(
                    Router::with_path("oauth2client/create")
                        .hoop(crate::verify::protect_admin)
                        .hoop(crate::audit::audit)
                        .post(crate::idp::new_oauth2client),
                )
                .push(
                    Router::with_path("oauth2client/snippet")
                        .hoop(crate::verify::protect_admin)
                        .hoop(crate::audit::audit)
                        .post(crate::idp::oauth2client_snippet),
                )
                .push(
                    Router::with_path("oauth2client/delete")
                        .hoop(crate::verify::protect_admin)
                        .hoop(crate::audit::audit)
                        .post(crate::idp::delete_oauth2client),
                )
                .push(
                    Router::with_path("oauth2client/reactivate")
                        .hoop(crate::verify::protect_admin)
                        .hoop(crate::audit::audit)
                        .post(crate::idp::reactivate_oauth2client),
                )
                .push(
                    Router::with_path("oauth2client/rotate")
                        .hoop(crate::verify::protect_admin)
                        .hoop(crate::audit::audit)
                        .post(crate::idp::rotate_oauth2client_secret),
                )
                .push(
                    Router::with_path("oauth2client/meta")
                        .hoop(crate::verify::protect_admin)
                        .hoop(crate::audit::audit)
                        .post(crate::oidc_ext::set_client_meta),
                )
                // tenant OIDC feature switches (Dynamic Client Registration)
                .push(
                    Router::with_path("oidc/config")
                        .hoop(crate::verify::protect_admin)
                        .get(crate::oidc_ext::oidc_config),
                )
                .push(
                    Router::with_path("oidc/config")
                        .hoop(crate::verify::protect_admin)
                        .hoop(crate::audit::audit)
                        .post(crate::oidc_ext::set_oidc_config),
                )
                // captcha (ALTCHA PoW) tenant switch — the sign-in/sign-up
                // flood brake, same admin-gated read/write shape as the OIDC
                // feature switches above.
                .push(
                    Router::with_path("captcha/config")
                        .hoop(crate::verify::protect_admin)
                        .get(crate::captcha::config),
                )
                .push(
                    Router::with_path("captcha/config")
                        .hoop(crate::verify::protect_admin)
                        .hoop(crate::audit::audit)
                        .post(crate::captcha::set_config),
                )
                // observability (process-global telemetry, admin-gated)
                .push(
                    Router::with_path("metrics")
                        .hoop(crate::verify::protect_admin)
                        .get(crate::ops::metrics),
                ),
        )
}

pub fn public_routes(disable_rate_limits: bool) -> Router {
    // OIDC Discovery & Metadata.
    // NOTE: every route is pushed onto a plain root router. Using
    // Router::with_path(".well-known/openid-configuration") as the base would
    // nest ALL of these under that prefix (e.g. /.well-known/openid-configuration/token).
    //
    // the protocol endpoints are rate-limited per client IP
    // (JanuxIssuer carries the identity rules). `/token` and friends
    // force an Argon2id verification per wrong client_secret, so an
    // unauthenticated attacker could otherwise spend server CPU at line
    // rate; `/device-login/info` is an unauthenticated user_code oracle
    // with no attempt budget. The discovery documents stay exempt: cheap,
    // cacheable GETs that every RP fetches.
    let limiter = RateLimiter::new(
        FixedGuard::new(),
        MokaStore::new(),
        crate::utils::JanuxIssuer,
        BasicQuota::per_minute(quota(disable_rate_limits, 12)),
    );
    Router::new()
        .hoop(crate::ops::metrics_hoop)
        .push(Router::with_path(".well-known/openid-configuration").get(crate::oidc::well_known))
        .push(Router::with_path(".well-known/jwks.json").get(crate::key::jwks_endpoint))
        .push(
            Router::new()
                .hoop(limiter)
                .push(
                    // ── Authorization Endpoint (RFC 6749 §3.1) ───────────────
                    Router::with_path("authorize")
                        .get(crate::oidc::authorize)
                        .post(crate::oidc::authorize),
                )
                .push(
                    // ── Resume after login (SPA, Bearer JWT) ─────────────────
                    Router::with_path("authorize/resume")
                        .get(crate::oidc::authorize_resume)
                        .post(crate::oidc::authorize_resume),
                )
                .push(
                    // ── Consent round-trip (SPA, Bearer JWT) ─────────────────
                    Router::with_path("consent")
                        .hoop(crate::audit::audit)
                        .post(crate::oidc::consent_submit)
                        .push(Router::with_path("info").get(crate::oidc::consent_info)),
                )
                .push(
                    // ── Token Endpoint (RFC 6749 §3.2) ───────────────────────
                    Router::with_path("token").post(crate::oidc::token),
                )
                .push(
                    // ── UserInfo Endpoint (OpenID Core §5.3) ─────────────────
                    Router::with_path("userinfo").get(crate::oidc::userinfo),
                )
                .push(
                    // ── Token Revocation Endpoint (RFC 7009 / RFC 8414 §3.2) ─
                    Router::with_path("revoke")
                        .hoop(crate::audit::audit)
                        .post(crate::oidc::revoke),
                )
                .push(
                    // ── Token Introspection Endpoint (RFC 7662 / RFC 8414 §3.2) ─
                    Router::with_path("introspect").post(crate::oidc::introspect),
                )
                .push(
                    // ── Device Authorization Grant (RFC 8628) ────────────────
                    Router::with_path("device_authorization")
                        .post(crate::oidc::device_authorization),
                )
                .push(
                    // ── Dynamic Client Registration (RFC 7591 / RFC 7592) ─
                    // POST /register carries two gates: the tenant
                    // `dcr_enabled` switch (checked in the handler) and the
                    // `dcr` builtin role (guard here). Registration is a
                    // machine surface, so the grant is role membership on the
                    // bearer token — a session or, typically, a minted API
                    // key. The /register/{client_id} management routes are a
                    // separate sibling: they authenticate with the
                    // registration_access_token (RFC 7592 §2.1), not the role.
                    Router::with_path("register")
                        .hoop(crate::verify::protect_dcr)
                        .hoop(crate::audit::audit)
                        .post(crate::oidc_ext::register),
                )
                .push(
                    Router::with_path("register/{client_id}")
                        .hoop(crate::audit::audit)
                        .get(crate::oidc_ext::register_read)
                        .put(crate::oidc_ext::register_update)
                        .delete(crate::oidc_ext::register_delete),
                )
                .push(
                    // ── RP-Initiated Logout 1.0 ──────────────────────────────
                    Router::with_path("end_session")
                        .hoop(crate::audit::audit)
                        .get(crate::oidc_ext::end_session)
                        .post(crate::oidc_ext::end_session),
                )
                .push(
                    // GET /device-login serves the frontend page (pages()); these
                    // are the JSON APIs it calls.
                    Router::with_path("device-login")
                        .push(Router::with_path("info").get(crate::oidc::device_login_info))
                        .push(
                            Router::with_path("approve")
                                .hoop(crate::audit::audit)
                                .post(crate::oidc::device_login_approve),
                        ),
                ),
        )
}

pub fn api_with_doc(disable_rate_limits: bool) -> Router {
    let api_router = api(disable_rate_limits);
    let doc = OpenApi::new("Secure Auth Microservice API", "1.0.0").merge_router(&api_router);

    // public_routes() MUST come before frontend(): the SPA catch-all "{*path}"
    // would otherwise shadow every public endpoint (GET -> 404, POST -> 405).
    // pages() comes before public_routes() so GET /consent serves the page
    // while POST /consent still reaches the consent API.
    // request_id is outermost so EVERY response (including 404/405 from the
    // catch-all) carries a correlation id.
    Router::new()
        .hoop(crate::ops::request_id)
        .push(doc.into_router("/api/v1/doc/openapi.json"))
        .push(Scalar::new("/api/v1/doc/openapi.json").into_router("/api/v1/doc/scalar"))
        .push(api_router)
        .push(crate::jwt_decode::routes(disable_rate_limits))
        .push(pages())
        .push(public_routes(disable_rate_limits))
        .push(crate::scim::router(disable_rate_limits))
        // Before frontend(): the generated index must not be shadowed by the
        // static catch-all (an operator-dropped i18n/index.json file would be
        // a decoy — the generated one is the source of truth).
        .push(i18n_routes())
        .push(frontend())
}

#[cfg(all(test, janux_internal_tests))]
mod tests {
    use super::*;

    /// ServerState with an empty router table — the public endpoints
    /// resolve no tenant and render their cheap error responses, which is
    /// all the limiter probes need (same shape as `utils::tests`).
    async fn empty_state() -> crate::server::ServerState {
        let storage = crate::db::Storage {
            db_url: "turso:/tmp/janux-router-tests/janux.db".to_string(),
            tenants: dashmap::DashMap::new(),
            router: dashmap::DashMap::new(),
            topology: tokio::sync::Mutex::new(()),
            // Router-only test state: no shared tenant DB is ever opened
            // (these tests never create a tenant).
            shared_db: std::sync::OnceLock::new(),
        };
        crate::server::ServerState::create_with(
            storage,
            false,
            false,
            &crate::server::JanuxConfig::default(),
        )
        .await
        .expect("server state")
    }

    fn public_service(state: crate::server::ServerState) -> Service {
        Service::new(
            Router::new()
                .hoop(salvo::affix_state::inject(state))
                .push(public_routes(false)),
        )
    }

    fn get_from(peer: &str, path: &str) -> Request {
        let mut req = Request::new();
        req.set_uri(format!("http://localhost{path}").parse().unwrap());
        *req.remote_addr_mut() = peer.parse::<std::net::SocketAddr>().unwrap().into();
        req
    }

    /// regression: the public OIDC endpoints are rate-limited per
    /// client IP (quota 12/min). The 13th request from one IP is refused
    /// while a different IP still passes.
    #[tokio::test]
    async fn public_oidc_endpoints_are_rate_limited_per_ip() {
        let service = public_service(empty_state().await);
        const ATTACKER: &str = "203.0.113.30:5000";
        let path = "/authorize?response_type=code&client_id=x&redirect_uri=http://x/cb";

        for _ in 0..12 {
            let res = service.handle(get_from(ATTACKER, path)).await;
            assert_ne!(
                res.status_code,
                Some(StatusCode::TOO_MANY_REQUESTS),
                "requests within the quota must pass the limiter"
            );
        }
        let res = service.handle(get_from(ATTACKER, path)).await;
        assert_eq!(
            res.status_code,
            Some(StatusCode::TOO_MANY_REQUESTS),
            "the quota must cut off further requests"
        );

        // A different client IP has its own budget.
        let res = service.handle(get_from("203.0.113.31:5000", path)).await;
        assert_ne!(res.status_code, Some(StatusCode::TOO_MANY_REQUESTS));
    }

    /// keeps the discovery documents unlimited on purpose: cheap,
    /// cacheable GETs that every RP fetches.
    #[tokio::test]
    async fn discovery_documents_stay_unlimited() {
        let service = public_service(empty_state().await);

        for _ in 0..15 {
            let res = service
                .handle(get_from(
                    "203.0.113.32:5000",
                    "/.well-known/openid-configuration",
                ))
                .await;
            assert_ne!(
                res.status_code,
                Some(StatusCode::TOO_MANY_REQUESTS),
                "discovery must not be rate-limited"
            );
        }
        for _ in 0..15 {
            let res = service
                .handle(get_from("203.0.113.32:5000", "/.well-known/jwks.json"))
                .await;
            assert_ne!(res.status_code, Some(StatusCode::TOO_MANY_REQUESTS));
        }
    }

    /// Tier-A discovery: an unregistered host still receives a well-formed
    /// skeleton document — issuer derived from the request, no factors,
    /// `janux_provisioned: false` — instead of an opaque 404.
    #[tokio::test]
    async fn discovery_serves_skeleton_for_unprovisioned_host() {
        use salvo::test::ResponseExt;
        let service = public_service(empty_state().await);
        let mut req = get_from("203.0.113.33:5000", "/.well-known/openid-configuration");
        req.headers_mut().insert(
            salvo::http::header::HOST,
            "fresh.example.com".parse().unwrap(),
        );
        let mut res = service.handle(req).await;
        assert_eq!(res.status_code, Some(StatusCode::OK));
        let doc: serde_json::Value = res.take_json().await.expect("json body");
        assert_eq!(doc["janux_provisioned"], serde_json::json!(false));
        assert_eq!(doc["issuer"], serde_json::json!("http://fresh.example.com"));
        assert_eq!(doc["janux_factors"], serde_json::json!({}));
        assert_eq!(doc["acr_values_supported"], serde_json::json!([]));
        assert_eq!(
            doc["token_endpoint"],
            serde_json::json!("http://fresh.example.com/token")
        );
        assert!(
            doc.get("registration_endpoint").is_none(),
            "the skeleton must not advertise DCR"
        );
    }

    /// regression H5: discovery advertises S256 as the ONLY PKCE method —
    /// `plain` is forbidden by OAuth 2.1 / RFC 9700 §2.1.2 and authorize
    /// rejects it outright.
    #[tokio::test]
    async fn discovery_advertises_only_s256_pkce() {
        use salvo::test::ResponseExt;
        let service = public_service(empty_state().await);
        let mut req = get_from("203.0.113.34:5000", "/.well-known/openid-configuration");
        req.headers_mut().insert(
            salvo::http::header::HOST,
            "pkce.example.com".parse().unwrap(),
        );
        let mut res = service.handle(req).await;
        assert_eq!(res.status_code, Some(StatusCode::OK));
        let doc: serde_json::Value = res.take_json().await.expect("json body");
        assert_eq!(
            doc["code_challenge_methods_supported"],
            serde_json::json!(["S256"]),
            "plain must not be advertised (OAuth 2.1)"
        );
    }

    /// A request with no usable host at all still 404s — no Host header AND
    /// no authority on the request URI. (h2/h3 carry the host as
    /// `:authority`, surfaced as an absolute-form URI — that shape is the
    /// skeleton case below, not a 404.)
    #[tokio::test]
    async fn discovery_without_host_is_not_found() {
        let service = public_service(empty_state().await);
        let mut req = get_from("203.0.113.34:5000", "/.well-known/openid-configuration");
        *req.uri_mut() = "/.well-known/openid-configuration".parse().unwrap();
        let res = service.handle(req).await;
        assert_eq!(res.status_code, Some(StatusCode::NOT_FOUND));
    }

    /// h2/h3 shape: NO Host header — the client's host arrives as
    /// `:authority` (get_from's absolute-form URI stands in for it).
    /// Discovery must answer with the unprovisioned-host skeleton instead
    /// of 404ing — the regression that broke the login page over HTTP/2.
    #[tokio::test]
    async fn discovery_h2_style_request_without_host_header_gets_skeleton() {
        use salvo::test::ResponseExt;
        let service = public_service(empty_state().await);
        let mut res = service
            .handle(get_from(
                "203.0.113.34:5000",
                "/.well-known/openid-configuration",
            ))
            .await;
        assert_eq!(res.status_code, Some(StatusCode::OK));
        let doc: serde_json::Value = res.take_json().await.expect("json body");
        assert_eq!(doc["janux_provisioned"], serde_json::json!(false));
    }

    /// JWKS for an unprovisioned host stays a valid, empty key set — the
    /// skeleton discovery document points at it, so it must not 404.
    #[tokio::test]
    async fn jwks_for_unprovisioned_host_is_empty_but_valid() {
        use salvo::test::ResponseExt;
        let service = public_service(empty_state().await);
        let mut req = get_from("203.0.113.35:5000", "/.well-known/jwks.json");
        req.headers_mut().insert(
            salvo::http::header::HOST,
            "fresh.example.com".parse().unwrap(),
        );
        let mut res = service.handle(req).await;
        assert_eq!(res.status_code, Some(StatusCode::OK));
        let doc: serde_json::Value = res.take_json().await.expect("json body");
        assert_eq!(doc["keys"], serde_json::json!([]));
    }
}
