use reqwest::header::{
    ACCESS_CONTROL_ALLOW_CREDENTIALS, ACCESS_CONTROL_ALLOW_HEADERS, ACCESS_CONTROL_ALLOW_METHODS,
    ACCESS_CONTROL_ALLOW_ORIGIN, VARY,
};
use salvo::http::Method;
use salvo::prelude::*;

/// Per-request dynamic CORS handler (Salvo "middleware" = a hoop/handler)
#[handler]
pub async fn cors_middleware(
    req: &mut Request,
    depot: &mut Depot,
    res: &mut Response,
    ctrl: &mut FlowCtrl,
) {
    let Ok(state) = depot.get_typed_mut::<crate::server::ServerState>() else {
        // State not available yet (e.g., during startup or misconfigured).
        // Allow all CORS headers to avoid blocking requests.
        ctrl.call_next(req, depot, res).await;
        return;
    };
    let domain = crate::utils::get_domain(req, state).unwrap_or("");

    // 1. Get and validate the origin
    let request_origin = req.headers().get("ORIGIN").and_then(|v| v.to_str().ok());
    let allowed_origins = state
        .storage
        .load_domain_cors(domain)
        .await
        .unwrap_or_default();

    // `origin` came through `HeaderValue::to_str()` above, so it is
    // visible ASCII and this parse cannot fail today; the guard keeps
    // that invariant local. If a future edit echoes a configured
    // allow-list value instead of the request's own origin, an
    // unparsable value skips the CORS headers fail-closed (the request
    // continues below) instead of panicking the task.
    if let Some(origin) = request_origin
        && allowed_origins.contains(&origin.to_string())
        && let Ok(origin_value) = origin.parse::<salvo::http::HeaderValue>()
    {
        // 2. Set necessary headers
        res.headers_mut()
            .insert(ACCESS_CONTROL_ALLOW_ORIGIN, origin_value);
        res.headers_mut()
            .insert(ACCESS_CONTROL_ALLOW_CREDENTIALS, "true".parse().unwrap());
        res.headers_mut().insert(VARY, "Origin".parse().unwrap()); // Important for cache correctness

        // 3. Handle OPTIONS preflight
        if req.method() == Method::OPTIONS {
            res.headers_mut().insert(
                ACCESS_CONTROL_ALLOW_METHODS,
                "GET, POST, PUT, DELETE, OPTIONS".parse().unwrap(),
            );
            res.headers_mut().insert(
                ACCESS_CONTROL_ALLOW_HEADERS,
                "Content-Type, Authorization".parse().unwrap(),
            );
            res.status_code(StatusCode::NO_CONTENT);
            ctrl.skip_rest(); // Preflight finished, no need to call next handlers
            return;
        }
    }

    // If no origin match, just continue (or return Forbidden if you prefer strict mode)
    ctrl.call_next(req, depot, res).await;
}

// ===========================================================================
// OIDC protocol-route CORS (per-client, derived from redirect URIs)
// ===========================================================================
//
// The `api/v1` allow-list above never applies to the OIDC protocol routes
// (`router::public_routes`): `/token` carries no CORS hoop, so a browser-side
// Authorization-Code+PKCE client cannot read its token response cross-origin.
// These helpers give those routes a *per-client* allow-list — the shape
// Keycloak ("Web Origins") and Auth0 ("Allowed Origins (CORS)") use — keyed on
// the OAuth2 client named in the request.
//
// Two per-client knobs decide the allow-list, composed by
// `client_cors_origins`:
//   - `cors_derive_from_redirect_uris` (default true) — DERIVE origins from
//     the client's registered `redirect_uris` (the Keycloak `+` default): a
//     redirect URI is an origin the IdP already vouched for as an app endpoint,
//     so its origin is a sound CORS target. For an SPA the callback and the
//     token call share an origin, so derivation covers the common case.
//   - `cors_origins` — an explicit allow-list (origins, or `*` for any),
//     unioned with the derived set. Derivation off + this set = explicit-only;
//     `*` allows any origin.
// Effective allow-list = (derive ? origins(redirect_uris) : ∅) ∪ cors_origins.
//
// SCOPE / PREFLIGHT: only the actual `POST /token` is answered. OAuth token
// requests are `application/x-www-form-urlencoded` — a CORS-*simple* request
// that triggers no preflight — so the `client_id` in the body is available
// here. An `OPTIONS` preflight carries no body (no `client_id`) and is not
// answered per-client; `/token` is routed POST-only, so a preflight simply
// gets no CORS. Fail-closed throughout: no `Access-Control-Allow-Origin`
// unless the origin matches, and never `Access-Control-Allow-Credentials` (a
// public client sends no cookies; reflecting credentials would widen the
// surface for no benefit).

/// The CORS origin (`scheme://host[:port]`) of a registered redirect URI.
///
/// `None` when the URI does not parse or yields an opaque origin. Redirect
/// URIs are validated to absolute http(s) URLs at registration, so the opaque
/// branch is defensive only.
pub fn origin_from_redirect_uri(uri: &str) -> Option<String> {
    let url = reqwest::Url::parse(uri).ok()?;
    let origin = url.origin();
    // A tuple origin (scheme, host, port) serializes to exactly the
    // `scheme://host[:port]` form a browser sends in the `Origin` header
    // (default ports omitted). Opaque origins (e.g. `file:`) are not valid
    // CORS targets; redirect URIs are validated to absolute http(s) URLs at
    // registration, so that branch is defensive only.
    if origin.is_tuple() {
        Some(origin.ascii_serialization())
    } else {
        None
    }
}

/// Validate an explicit `cors_origins` entry: either the wildcard `*` or an
/// origin (`scheme://host[:port]`) with no path, query, or fragment. CORS
/// `Origin` matching is exact, so a URL carrying a path would never match a
/// request and is rejected at write time rather than stored dead.
pub fn validate_cors_origin(s: &str) -> Result<(), String> {
    let s = s.trim();
    if s == "*" {
        return Ok(());
    }
    let url = reqwest::Url::parse(s).map_err(|_| format!("'{s}' is not a valid origin"))?;
    if !matches!(url.scheme(), "http" | "https") {
        return Err(format!("'{s}' must be an http(s) origin"));
    }
    if !url.path().is_empty() && url.path() != "/" {
        return Err(format!(
            "'{s}' must be an origin (scheme://host[:port]), not a URL with a path"
        ));
    }
    if url.query().is_some() || url.fragment().is_some() {
        return Err(format!("'{s}' must not carry a query or fragment"));
    }
    Ok(())
}

/// The concrete (non-wildcard) origins allowed for a client: the explicit
/// `cors_origins` (normalized) unioned with the origins derived from
/// `redirect_uris` when `derive` is set. The `*` wildcard is NOT part of this
/// list — the caller checks for it separately (it means "allow any origin").
pub fn client_cors_origins(
    derive: bool,
    cors_origins: &[String],
    redirect_uris: &[String],
) -> Vec<String> {
    let mut origins: Vec<String> = Vec::new();
    for e in cors_origins {
        if e.trim() == "*" {
            continue; // wildcard handled by the caller
        }
        // An explicit origin normalizes through the same parser (an origin
        // string parses to its canonical `scheme://host[:port]` form), so a
        // stored `https://x.com:443` still matches a browser's `https://x.com`.
        if let Some(o) = origin_from_redirect_uri(e) {
            origins.push(o);
        }
    }
    if derive {
        for u in redirect_uris {
            if let Some(o) = origin_from_redirect_uri(u) {
                origins.push(o);
            }
        }
    }
    origins.sort();
    origins.dedup();
    origins
}

/// Reflect the request `Origin` onto `res` when the client allows it, so a
/// browser-side OIDC client can read the `/token` response. `derive` toggles
/// redirect-URI derivation; `cors_origins` is the explicit allow-list (an
/// entry of `*` allows any origin). Fail-closed: no header when there is no
/// `Origin` (same-origin / non-browser caller) or when it is not allowed. Never
/// sets `Access-Control-Allow-Credentials`.
pub fn apply_oidc_client_cors(
    derive: bool,
    cors_origins: &[String],
    redirect_uris: &[String],
    req: &Request,
    res: &mut Response,
) {
    let Some(origin) = req.headers().get("ORIGIN").and_then(|v| v.to_str().ok()) else {
        return;
    };
    // Wildcard: any origin allowed → reflect it. Reflecting (rather than
    // sending the literal `*`) keeps it correct even if a credentialed request
    // ever arrives, though a public client sends no cookies.
    if cors_origins.iter().any(|o| o.trim() == "*") {
        reflect_cors_origin(origin, res);
        return;
    }
    let allowed = client_cors_origins(derive, cors_origins, redirect_uris);
    if allowed.iter().any(|o| o.as_str() == origin) {
        reflect_cors_origin(origin, res);
    }
    // else: fail closed — no CORS headers.
}

fn reflect_cors_origin(origin: &str, res: &mut Response) {
    if let Ok(value) = origin.parse::<salvo::http::HeaderValue>() {
        res.headers_mut()
            .insert(ACCESS_CONTROL_ALLOW_ORIGIN, value);
        res.headers_mut()
            .insert(VARY, "Origin".parse().unwrap());
    }
}

/// OIDC discovery (`/.well-known/openid-configuration`) is public, cacheable
/// metadata with no credentials — allow any origin to read it so browser-side
/// RPs can fetch the configuration. Per-client CORS (the redirect-URI-derived
/// allow-list) governs `/token`, not discovery, which has no client context.
pub fn apply_discovery_cors(res: &mut Response) {
    res.headers_mut()
        .insert(ACCESS_CONTROL_ALLOW_ORIGIN, "*".parse().unwrap());
}

#[cfg(all(test, janux_internal_tests))]
mod tests {
    use super::*;

    // ── Per-client OIDC CORS helpers (pure — no DB, no server) ─────────────

    #[test]
    fn origin_from_redirect_uri_parses_scheme_host_port() {
        assert_eq!(
            origin_from_redirect_uri("https://rp.example.com/cb"),
            Some("https://rp.example.com".to_string())
        );
        assert_eq!(
            origin_from_redirect_uri("http://localhost:8080/cb"),
            Some("http://localhost:8080".to_string())
        );
        // Default ports are omitted from the Origin form.
        assert_eq!(
            origin_from_redirect_uri("https://app.example.com/"),
            Some("https://app.example.com".to_string())
        );
        // Unparseable / opaque → None (defensive; registration validates URIs).
        assert_eq!(origin_from_redirect_uri("not a url"), None);
    }

    #[test]
    fn client_cors_origins_derives_and_dedups() {
        let uris = vec![
            "https://app.example.com/cb".to_string(),
            "https://app.example.com/other".to_string(), // same origin → dedup
            "https://other.example.com/cb".to_string(),
        ];
        assert_eq!(
            client_cors_origins(true, &[], &uris),
            vec![
                "https://app.example.com".to_string(),
                "https://other.example.com".to_string()
            ]
        );
    }

    #[test]
    fn client_cors_origins_combines_explicit_and_derived() {
        let uris = vec!["https://app.example.com/cb".to_string()];
        let explicit = vec!["https://spa.example.com".to_string()];
        // derive on → explicit ∪ derived (sorted).
        assert_eq!(
            client_cors_origins(true, &explicit, &uris),
            vec![
                "https://app.example.com".to_string(),
                "https://spa.example.com".to_string()
            ]
        );
        // derive off → explicit only (derived origins dropped).
        assert_eq!(
            client_cors_origins(false, &explicit, &uris),
            vec!["https://spa.example.com".to_string()]
        );
    }

    #[test]
    fn client_cors_origins_derive_off_without_explicit_is_empty() {
        let uris = vec!["https://app.example.com/cb".to_string()];
        assert!(client_cors_origins(false, &[], &uris).is_empty());
    }

    #[test]
    fn apply_oidc_client_cors_reflects_registered_origin_only() {
        let uris = vec!["https://app.example.com/cb".to_string()];

        // Registered origin (derived) → reflected, with Vary.
        let mut req = Request::new();
        req.headers_mut()
            .insert("ORIGIN", "https://app.example.com".parse().unwrap());
        let mut res = Response::new();
        apply_oidc_client_cors(true, &[], &uris, &req, &mut res);
        assert_eq!(
            res.headers()
                .get(ACCESS_CONTROL_ALLOW_ORIGIN)
                .and_then(|v| v.to_str().ok()),
            Some("https://app.example.com")
        );
        assert!(res.headers().contains_key(VARY));

        // Unregistered origin → no CORS header (fail closed).
        let mut req2 = Request::new();
        req2.headers_mut()
            .insert("ORIGIN", "https://evil.example.com".parse().unwrap());
        let mut res2 = Response::new();
        apply_oidc_client_cors(true, &[], &uris, &req2, &mut res2);
        assert!(res2.headers().get(ACCESS_CONTROL_ALLOW_ORIGIN).is_none());

        // No Origin header → no CORS header, and never credentials.
        let req3 = Request::new();
        let mut res3 = Response::new();
        apply_oidc_client_cors(true, &[], &uris, &req3, &mut res3);
        assert!(res3.headers().get(ACCESS_CONTROL_ALLOW_ORIGIN).is_none());
        assert!(res3
            .headers()
            .get(ACCESS_CONTROL_ALLOW_CREDENTIALS)
            .is_none());
    }

    #[test]
    fn apply_oidc_client_cors_wildcard_allows_any_origin() {
        let wildcard = vec!["*".to_string()];
        let mut req = Request::new();
        req.headers_mut()
            .insert("ORIGIN", "https://anything.example.com".parse().unwrap());
        let mut res = Response::new();
        apply_oidc_client_cors(true, &wildcard, &[], &req, &mut res);
        assert_eq!(
            res.headers()
                .get(ACCESS_CONTROL_ALLOW_ORIGIN)
                .and_then(|v| v.to_str().ok()),
            Some("https://anything.example.com")
        );
    }

    #[test]
    fn apply_oidc_client_cors_derive_off_ignores_redirect_uris() {
        let uris = vec!["https://app.example.com/cb".to_string()];
        // derive off + no explicit → the derived origin is NOT allowed.
        let mut req = Request::new();
        req.headers_mut()
            .insert("ORIGIN", "https://app.example.com".parse().unwrap());
        let mut res = Response::new();
        apply_oidc_client_cors(false, &[], &uris, &req, &mut res);
        assert!(res.headers().get(ACCESS_CONTROL_ALLOW_ORIGIN).is_none());
    }

    #[test]
    fn validate_cors_origin_rules() {
        assert!(validate_cors_origin("*").is_ok());
        assert!(validate_cors_origin("https://app.example.com").is_ok());
        assert!(validate_cors_origin("http://localhost:8080").is_ok());
        assert!(validate_cors_origin("https://app.example.com/").is_ok());
        // A URL with a path is not an origin.
        assert!(validate_cors_origin("https://app.example.com/cb").is_err());
        // Query / fragment rejected.
        assert!(validate_cors_origin("https://app.example.com?q=1").is_err());
        assert!(validate_cors_origin("https://app.example.com#f").is_err());
        // Non-http(s) scheme rejected.
        assert!(validate_cors_origin("ftp://app.example.com").is_err());
        // Garbage rejected.
        assert!(validate_cors_origin("not an origin").is_err());
    }

    #[test]
    fn apply_discovery_cors_allows_any_origin() {
        let mut res = Response::new();
        apply_discovery_cors(&mut res);
        assert_eq!(
            res.headers()
                .get(ACCESS_CONTROL_ALLOW_ORIGIN)
                .and_then(|v| v.to_str().ok()),
            Some("*")
        );
    }

    const DOMAIN: &str = "localhost";
    const ALLOWED: &str = "https://app.example.com";

    async fn cors_test_env() -> (crate::server::ServerState, tempfile::TempDir) {
        let tmp = tempfile::tempdir().expect("tempdir");
        let storage = crate::db::Storage::init(tmp.path())
            .await
            .expect("storage init");
        storage.new_tenant("test-tenant").await.expect("tenant");
        storage
            .add_domain(DOMAIN, "test-tenant")
            .await
            .expect("domain");
        storage
            .domain_cors(DOMAIN, vec![ALLOWED.to_string()])
            .await
            .expect("cors allow-list");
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

    /// Low (P2-15): the `"tenant"` expansion normalizes to FULL origins —
    /// the middleware matches the request's `Origin` string
    /// (`https://host`), so the bare hostnames this returned before could
    /// NEVER match (the feature was broken, fail-closed). Each tenant
    /// domain expands to both scheme variants: the deployment scheme
    /// (http in dev, https in prod) is not knowable at expansion time, and
    /// the tenant's own hosts are the trust boundary here, not the scheme.
    #[tokio::test]
    async fn tenant_cors_expansion_yields_matchable_origins() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let storage = crate::db::Storage::init(tmp.path())
            .await
            .expect("storage");
        storage.new_tenant("test-tenant").await.expect("tenant");
        storage.add_domain(DOMAIN, "test-tenant").await.expect("domain");
        storage
            .add_domain("sibling.localhost", "test-tenant")
            .await
            .expect("sibling domain");
        storage
            .domain_cors(DOMAIN, vec!["tenant".to_string()])
            .await
            .expect("tenant scheme");

        let origins = storage.load_domain_cors(DOMAIN).await.expect("cors origins");
        for expected in [
            format!("https://{DOMAIN}"),
            format!("http://{DOMAIN}"),
            "https://sibling.localhost".to_string(),
            "http://sibling.localhost".to_string(),
        ] {
            assert!(
                origins.contains(&expected),
                "{expected} missing from {origins:?}"
            );
        }
        assert!(
            !origins.iter().any(|o| !o.contains("://")),
            "a bare hostname can never match an Origin header: {origins:?}"
        );
    }

    #[handler]
    async fn ping(res: &mut Response) {
        res.render("pong");
    }

    fn cors_service(state: crate::server::ServerState) -> Service {
        Service::new(
            Router::new()
                .hoop(salvo::affix_state::inject(state))
                .hoop(cors_middleware)
                .push(Router::with_path("ping").get(ping)),
        )
    }

    /// regression: an allow-listed origin is echoed with the CORS
    /// headers; an Origin that cannot round-trip a header value
    /// (non-ASCII obs-text) is filtered by `to_str` and skips the echo
    /// fail-closed — no panic, no `Access-Control-Allow-Origin`, and the
    /// request still runs; an origin missing from the allow-list gets
    /// nothing either.
    #[tokio::test]
    async fn cors_origin_echo_fails_closed() {
        let (state, _tmp) = cors_test_env().await;
        let service = cors_service(state);

        let res = salvo::test::TestClient::get("http://localhost/ping")
            .add_header("Host", DOMAIN, true)
            .add_header("Origin", ALLOWED, true)
            .send(&service)
            .await;
        assert_eq!(res.status_code.expect("status code"), StatusCode::OK);
        assert_eq!(
            res.headers()
                .get(ACCESS_CONTROL_ALLOW_ORIGIN)
                .and_then(|v| v.to_str().ok()),
            Some(ALLOWED),
            "an allow-listed origin must be echoed"
        );
        assert!(
            res.headers()
                .get(ACCESS_CONTROL_ALLOW_CREDENTIALS)
                .is_some()
                && res.headers().get(VARY).is_some(),
            "the echo carries credentials and Vary"
        );

        let res = salvo::test::TestClient::get("http://localhost/ping")
            .add_header("Host", DOMAIN, true)
            .add_header("Origin", "https://app.example.com/é", true)
            .send(&service)
            .await;
        assert_eq!(res.status_code.expect("status code"), StatusCode::OK);
        assert!(
            res.headers().get(ACCESS_CONTROL_ALLOW_ORIGIN).is_none(),
            "an origin that cannot round-trip a header value must skip CORS fail-closed"
        );

        let res = salvo::test::TestClient::get("http://localhost/ping")
            .add_header("Host", DOMAIN, true)
            .add_header("Origin", "https://evil.example.com", true)
            .send(&service)
            .await;
        assert_eq!(res.status_code.expect("status code"), StatusCode::OK);
        assert!(
            res.headers().get(ACCESS_CONTROL_ALLOW_ORIGIN).is_none(),
            "an origin missing from the allow-list gets no CORS headers"
        );
    }
}
