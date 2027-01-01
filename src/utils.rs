use crate::db::HttpMethod;
use crate::db::JwtVerify;

use crate::server::ServerState;

use serde::{Deserialize, Serialize};

use salvo::http::Method;
use salvo::prelude::*;
use salvo::rate_limiter::RateIssuer;
use serde::de::DeserializeOwned;
use std::collections::HashMap;
use std::sync::LazyLock;

/// The RFC 7807-style error body every failure endpoint renders.
///
/// `detail` is the human-readable reason. For the security-sensitive
/// [`unauthorized`](ApiProblem::unauthorized) /
/// [`forbidden`](ApiProblem::forbidden) failures it is exposed to the client
/// ONLY while the server runs in debug mode ([`crate::ops::debug`]); in
/// production the field is omitted so a 401/403 reveals *that* a client was
/// refused but never *why* (which token check failed, which role was
/// missing). The other constructors (bad request, validation, conflict, 429,
/// 500) always carry `detail` — those are client-caused or already
/// non-secret, and surfacing them is standard and helpful.
#[derive(Debug, Serialize, Deserialize, ToSchema)]
pub struct ApiProblem {
    pub status: u16,
    #[serde(rename = "type")]
    pub r#type: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

impl ApiProblem {
    /// Expose a failure reason to the client only in debug mode; otherwise the
    /// reason stays server-side. See the struct docs for why the auth /
    /// forbidden reasons are gated while the others are not.
    fn gated(reason: &str) -> Option<String> {
        crate::ops::debug().then(|| reason.to_string())
    }

    pub fn bad_request(msg: &str) -> Self {
        ApiProblem {
            status: StatusCode::BAD_REQUEST.as_u16(),
            r#type: "bad request".into(),
            detail: Some(msg.into()),
        }
    }
    pub fn not_found(msg: &str) -> Self {
        ApiProblem {
            status: StatusCode::NOT_FOUND.as_u16(),
            r#type: "not_found".into(),
            detail: Some(msg.into()),
        }
    }
    pub fn validation_error(detail: &str) -> Self {
        ApiProblem {
            status: StatusCode::UNPROCESSABLE_ENTITY.as_u16(),
            r#type: "validation_error".into(),
            detail: Some(detail.into()),
        }
    }
    /// A bare 401 with no reason attached — the generic "no session" case
    /// (e.g. a per-handler session gate). In debug mode the reason
    /// "no valid session" is surfaced; use [`unauthorized_reason`] where the
    /// specific cause (expired, revoked, wrong domain) is known.
    pub fn unauthorized() -> Self {
        ApiProblem {
            status: StatusCode::UNAUTHORIZED.as_u16(),
            r#type: "unauthorized".into(),
            detail: Self::gated("no valid session"),
        }
    }
    /// A 401 carrying its specific reason (token expired / revoked / wrong
    /// issuer / domain, or the token was absent). The reason is exposed to the
    /// client only in debug mode.
    pub fn unauthorized_reason(reason: &str) -> Self {
        ApiProblem {
            status: StatusCode::UNAUTHORIZED.as_u16(),
            r#type: "unauthorized".into(),
            detail: Self::gated(reason),
        }
    }
    pub fn too_many_requests(detail: &str) -> Self {
        ApiProblem {
            status: StatusCode::TOO_MANY_REQUESTS.as_u16(),
            r#type: "too_many_requests".into(),
            detail: Some(detail.into()),
        }
    }
    /// A bare 403 with no specific reason attached. In debug mode the neutral
    /// fallback "access denied" is surfaced (it never claims a *wrong* cause,
    /// unlike a role-specific reason); use [`forbidden_reason`] where the
    /// specific cause — a cross-domain key, an API-key caller, an expired
    /// sudo-mode session — is known.
    pub fn forbidden() -> Self {
        ApiProblem {
            status: StatusCode::FORBIDDEN.as_u16(),
            r#type: "forbidden".into(),
            detail: Self::gated("access denied"),
        }
    }
    /// A 403 carrying its specific reason. Exposed to the client only in
    /// debug mode.
    pub fn forbidden_reason(reason: &str) -> Self {
        ApiProblem {
            status: StatusCode::FORBIDDEN.as_u16(),
            r#type: "forbidden".into(),
            detail: Self::gated(reason),
        }
    }
    pub fn conflict(msg: &str) -> Self {
        ApiProblem {
            status: StatusCode::CONFLICT.as_u16(),
            r#type: "conflict".into(),
            detail: Some(msg.into()),
        }
    }
    pub fn server_error(msg: &str) -> Self {
        ApiProblem {
            status: StatusCode::INTERNAL_SERVER_ERROR.as_u16(),
            r#type: "server_error".into(),
            detail: Some(msg.into()),
        }
    }
}

/// Build the role-administration [`Caller`](crate::role::Caller) from the
/// session the `protect` hoop injected into the depot. Returns `None`
/// when no verified session is present — handlers must fail closed.
pub fn caller_from_depot(depot: &Depot) -> Option<crate::role::Caller> {
    depot
        .get_typed::<JwtVerify>()
        .ok()
        .map(|v| crate::role::Caller::Jwt(v.jwt_data.clone()))
}

/// Render a role-administration failure with its proper status: 403 for the
/// level gate, 409 for role-name conflicts, 400 for everything else.
pub fn render_admin_error(res: &mut Response, err: anyhow::Error) {
    match err.downcast::<crate::role::AdminError>() {
        Ok(crate::role::AdminError::Forbidden) => {
            res.status_code(StatusCode::FORBIDDEN);
            res.render(Json(ApiProblem::forbidden()));
        }
        Ok(crate::role::AdminError::Conflict(msg)) => {
            res.status_code(StatusCode::CONFLICT);
            res.render(Json(ApiProblem::conflict(&msg)));
        }
        Err(other) => {
            res.status_code(StatusCode::BAD_REQUEST);
            res.render(Json(ApiProblem::validation_error(&other.to_string())));
        }
    }
}

/// Render seed-ready inline TOML — `key = [\n  { … },\n]` — from the very
/// same structs the seeder parses ([`crate::policy::PolicyDTO`],
/// [`crate::config::SocialProviderDTO`]), so the admin "copy snippet" boxes
/// can never drift from the `[seed]` schema they target.
///
/// `toml::to_string` emits expanded `[[key]]`-style tables; this reparses
/// into a [`toml::Table`] and re-emits each row as one inline table, matching
/// the compact style of the example template `janux.example.toml`. Fields carrying
/// `skip_serializing_if` at their defaults are omitted. Keys sort
/// alphabetically (`toml::Table` is a `BTreeMap`); values travel through
/// serde, so externally tagged enums (`source = "User"`,
/// `target = { FromPath = { pname = "id" } }`) format with no schema
/// knowledge here.
pub fn toml_snippet<T: Serialize>(key: &str, items: &[T]) -> anyhow::Result<String> {
    let mut out = format!("{key} = [\n");
    for item in items {
        let table: toml::Table = toml::from_str(&toml::to_string(item)?)?;
        let fields: Vec<String> = table
            .iter()
            .map(|(k, v)| format!("{k} = {}", inline_toml(v)))
            .collect();
        out.push_str(&format!("  {{ {} }},\n", fields.join(", ")));
    }
    out.push(']');
    Ok(out)
}

/// One TOML value as inline syntax: scalars via their `Display`/`Debug`
/// form, arrays and tables recursively inlined (`[a, b]` / `{ k = v }`).
fn inline_toml(v: &toml::Value) -> String {
    match v {
        toml::Value::String(s) => format!("{s:?}"),
        toml::Value::Integer(i) => i.to_string(),
        toml::Value::Float(f) => f.to_string(),
        toml::Value::Boolean(b) => b.to_string(),
        toml::Value::Array(a) => {
            let parts: Vec<String> = a.iter().map(inline_toml).collect();
            format!("[{}]", parts.join(", "))
        }
        toml::Value::Table(t) => {
            let parts: Vec<String> = t
                .iter()
                .map(|(k, v)| format!("{k} = {}", inline_toml(v)))
                .collect();
            format!("{{ {} }}", parts.join(", "))
        }
        other => other.to_string(),
    }
}

#[derive(Debug, Serialize, Deserialize, ToSchema)]
pub struct ApiResponse<T> {
    pub ok: bool,
    pub data: T,
}

impl<T> ApiResponse<T> {
    pub fn ok(data: T) -> Self {
        ApiResponse { ok: true, data }
    }
}

/// Default page size for paginated list endpoints.
pub const DEFAULT_PAGE_LIMIT: usize = 50;

/// Hard cap on page size, matching SCIM's `filter.maxResults`.
pub const MAX_PAGE_LIMIT: usize = 200;

/// Parse the `limit`/`offset` query parameters shared by all paginated list
/// endpoints. `limit` is clamped to `[1, MAX_PAGE_LIMIT]` (default
/// [`DEFAULT_PAGE_LIMIT`]); a missing or malformed `offset` falls back to 0.
/// `offset` is capped at `i64::MAX` because toasty's query builder panics on
/// larger values.
pub fn page_params(req: &Request) -> (usize, usize) {
    let limit = req
        .query::<usize>("limit")
        .unwrap_or(DEFAULT_PAGE_LIMIT)
        .clamp(1, MAX_PAGE_LIMIT);
    let offset = req
        .query::<usize>("offset")
        .unwrap_or(0)
        .min(i64::MAX as usize);
    (limit, offset)
}

/// Translate a client-facing page window into safe toasty query bounds:
/// fetch one extra row to probe for a next page (see [`Page::from_rows`]),
/// and keep both values within the `i64` range toasty's builder requires
/// (it panics above `i64::MAX`).
pub fn page_bounds(limit: usize, offset: usize) -> (usize, usize) {
    (
        limit.saturating_add(1).min(i64::MAX as usize),
        offset.min(i64::MAX as usize),
    )
}

/// Pagination envelope for list endpoints. `next_offset` is `Some` only when
/// more rows follow this page, so clients can loop without a total count.
#[derive(Debug, Serialize, Deserialize, ToSchema)]
pub struct Page<T> {
    pub items: Vec<T>,
    pub limit: usize,
    pub offset: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub next_offset: Option<usize>,
}

impl<T> Page<T> {
    /// Build a page from rows fetched with `limit + 1`: the extra probe row
    /// (when present) signals that more data follows and is dropped. This
    /// avoids a separate `COUNT(*)` query.
    pub fn from_rows(mut rows: Vec<T>, limit: usize, offset: usize) -> Self {
        let has_more = rows.len() > limit;
        if has_more {
            rows.truncate(limit);
        }
        Page {
            items: rows,
            limit,
            offset,
            next_offset: has_more.then_some(offset + limit),
        }
    }

    /// Page an already-loaded in-memory collection (used for the tenant
    /// directory, which lives in a `DashMap` rather than the DB).
    pub fn from_all(rows: Vec<T>, limit: usize, offset: usize) -> Self {
        let end = offset.saturating_add(limit);
        let has_more = rows.len() > end;
        let items = rows.into_iter().skip(offset).take(limit).collect();
        Page {
            items,
            limit,
            offset,
            next_offset: has_more.then_some(end),
        }
    }

    pub fn map<U>(self, f: impl FnMut(T) -> U) -> Page<U> {
        Page {
            items: self.items.into_iter().map(f).collect(),
            limit: self.limit,
            offset: self.offset,
            next_offset: self.next_offset,
        }
    }
}

pub fn get_method(req: &Request) -> HttpMethod {
    match *req.method() {
        Method::GET => HttpMethod::GET,
        Method::CONNECT => HttpMethod::CONNECT,
        Method::DELETE => HttpMethod::DELETE,
        Method::HEAD => HttpMethod::HEAD,
        Method::OPTIONS => HttpMethod::OPTIONS,
        Method::PATCH => HttpMethod::PATCH,
        Method::POST => HttpMethod::POST,
        Method::PUT => HttpMethod::PUT,
        Method::TRACE => HttpMethod::TRACE,
        _ => HttpMethod::GET,
    }
}

/// Parse an HTTP method name (e.g. from `X-Forwarded-Method`).
pub fn parse_http_method(s: &str) -> Option<HttpMethod> {
    match s.trim().to_ascii_uppercase().as_str() {
        "GET" => Some(HttpMethod::GET),
        "CONNECT" => Some(HttpMethod::CONNECT),
        "DELETE" => Some(HttpMethod::DELETE),
        "HEAD" => Some(HttpMethod::HEAD),
        "OPTIONS" => Some(HttpMethod::OPTIONS),
        "PATCH" => Some(HttpMethod::PATCH),
        "POST" => Some(HttpMethod::POST),
        "PUT" => Some(HttpMethod::PUT),
        "TRACE" => Some(HttpMethod::TRACE),
        _ => None,
    }
}

/// The path used for authorization decisions: always the real request path.
///
/// The router already routed on this path, so authorizing against anything
/// else (a client-supplied `X-Forwarded-Uri`) would let a caller choose which
/// policy applies to their request. The only legitimate consumer of
/// `X-Forwarded-Uri` is the forward-auth `verify` endpoint, which opts in
/// explicitly via [`forwarded_origin`].
pub fn get_path(req: &Request) -> &str {
    req.uri().path()
}

/// Split a host value into `(host, port)` sub-slices of the input.
fn split_port(host: &str) -> Option<(&str, &str)> {
    if let Some(end) = host.find(']') {
        // Bracketed IPv6 literal: "[::1]:8080" -> ("[::1]", "8080").
        let rest = &host[end + 1..];
        return if !rest.is_empty() && rest.starts_with(':') {
            Some((&host[..end + 1], &rest[1..]))
        } else {
            None
        };
    }
    let idx = host.rfind(':')?;
    let port = &host[idx + 1..];
    if idx > 0 && !port.is_empty() && port.chars().all(|c| c.is_ascii_digit()) {
        Some((&host[..idx], port))
    } else {
        None
    }
}

/// Strip the port from a host value, returning a sub-slice of the input.
fn strip_port(host: &str) -> Option<&str> {
    split_port(host).map(|(bare, _)| bare)
}

/// Drop the port from a host when it is the scheme's default port
/// (`80`/http, `443`/https); non-default ports are preserved.
fn strip_default_port<'a>(host: &'a str, scheme: &str) -> &'a str {
    let default = if scheme == "https" { "443" } else { "80" };
    match split_port(host) {
        Some((bare, port)) if port == default => bare,
        _ => host,
    }
}

/// Client-visible host candidates in trust order: the proxy-forwarded host
/// first (only when forwarding headers are trusted), then the raw `Host`
/// header, then the request URI's authority. Shared by tenant resolution
/// ([`resolve_host`]) and the registration-free issuer derivation
/// ([`raw_issuer`]) so both always see the same host the client used.
///
/// The URI-authority fallback covers HTTP/2 and HTTP/3, which carry NO
/// `Host` header: the client's host arrives as the `:authority` pseudo-header
/// and the h2 stack surfaces it as an absolute-form request URI (scheme +
/// authority + path). Without it, host-based resolution sees nothing on
/// h2/h3 — discovery 404s, tenant lookup misses. The fallback is consulted
/// only when no header supplied a host, so HTTP/1 behavior is unchanged.
/// The trust model is unchanged too: `:authority` is client-supplied exactly
/// like `Host`, and [`resolve_host`] still matches registered domains only.
/// Userinfo is never a host — an authority carrying `@` is dropped rather
/// than leaking into an issuer.
fn host_candidates<'a>(req: &'a Request, state: &ServerState) -> Vec<&'a str> {
    let mut candidates: Vec<&'a str> = Vec::new();
    if state.trust_forwarded_headers
        && let Some(first) = req
            .headers()
            .get("X-Forwarded-Host")
            .and_then(|v| v.to_str().ok())
            .and_then(|xfh| xfh.split(',').next())
            .map(str::trim)
        && !first.is_empty()
    {
        candidates.push(first);
    }
    if let Some(host) = req
        .headers()
        .get("Host")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        && !host.is_empty()
    {
        candidates.push(host);
    }
    // h2/h3 carry no `Host` header — the client's host arrives as
    // `:authority` and is surfaced as an absolute-form request URI. Consult
    // it only when no header supplied a host, so HTTP/1 behavior is
    // unchanged; drop userinfo-bearing authorities (never a host).
    if candidates.is_empty()
        && let Some(authority) = req.uri().authority()
        && let host = authority.as_str()
        && !host.is_empty()
        && !host.contains('@')
    {
        candidates.push(host);
    }
    candidates
}

fn resolve_host<'a>(req: &'a Request, state: &ServerState) -> Option<(&'a str, &'a str)> {
    for candidate in host_candidates(req, state) {
        if state.storage.router.contains_key(candidate) {
            return Some((candidate, candidate));
        }
        if let Some(bare) = strip_port(candidate)
            && state.storage.router.contains_key(bare)
        {
            return Some((candidate, bare));
        }
    }
    None
}

/// The registered tenant domain for this request (see [`resolve_host`]).
pub fn get_domain<'a>(req: &'a Request, state: &ServerState) -> Option<&'a str> {
    resolve_host(req, state).map(|(_, domain)| domain)
}

/// RFC 6265 §5.1.3 `domain-match`: does `host` belong to `parent`?
///
/// Two strings domain-match when `host == parent`, or `parent` is a
/// label-aligned suffix of `host` (the boundary is a '.', never a substring).
/// Label alignment is the security-critical detail: `example.com.evil.com`
/// does NOT match `example.com`, even though it contains it as a
/// substring.
///
/// Used to validate a declared `cookie_scope` — janux NEVER infers the scope
/// from the request, it only confirms the host the operator served actually
/// falls inside the scope they declared.
pub fn domain_matches(host: &str, parent: &str) -> bool {
    if host == parent {
        return true;
    }
    let host_labels: Vec<&str> = host.split('.').collect();
    let parent_labels: Vec<&str> = parent.split('.').collect();
    if host_labels.len() < parent_labels.len() + 1 {
        return false;
    }
    // The last `parent_labels.len()` of `host`'s labels must equal `parent`
    // exactly (label-aligned), which makes the substring / cross-TLD traps
    // impossible.
    let n = parent_labels.len();
    host_labels[host_labels.len() - n..] == parent_labels
}

/// Is a single DNS label well-formed (RFC 1035, lightly relaxed)? 1–63
/// alnum/hyphen chars, no leading or trailing hyphen.
///
/// `pub` for the domain-verification flow (`crate::dns` shape-validates a
/// candidate domain label-by-label with the same rule the cookie scope uses —
/// underscores included, which is what keeps `_janux-challenge.*` names
/// unclaimable as domains themselves).
pub fn valid_dns_label(label: &str) -> bool {
    let s = label;
    let ok_len = (1..=63).contains(&s.len());
    let ok_ascii = s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-');
    let ok_ends = !s.starts_with('-') && !s.ends_with('-');
    ok_len && ok_ascii && ok_ends
}

/// Validate a declared `cookie_scope` against the domain janux serves it for.
///
/// Returns `Ok(())` only when BOTH hold:
///      1. `scope` is a plausible registrable domain — >= 2 labels, every
///       label a valid DNS label, no leading/trailing dot or empty label.
///      2. `host` (the domain being written the scoped cookie for) actually
///       domain-matches `scope` (label-aligned, see [`domain_matches`]); a
///       host inside its own scope must sit in it, so a scope that does not
///       cover the served host is rejected rather than silently widening.
///
/// This is a deliberately conservative, *non-public-suffix* check: janux
/// cannot ship the PSL, so it guards the two traps that matter operationally
/// — a bare TLD (`.com`, `co`) and the `evil.com.evil..` misalignment — while
/// trusting the operator to name a real registrable domain. The cookie stays
/// `Secure` + `SameSite=Strict` + `HttpOnly`; only the `Domain` attribute
/// here is widened, and only to a domain the operator declared.
pub fn validate_cookie_scope(scope: &str, host: &str) -> Result<(), String> {
    let scope = scope.trim();
    if scope.is_empty() {
        return Err("cookie_scope is empty".into());
    }
    if scope.starts_with('.') || scope.ends_with('.') || scope.contains("..") {
        return Err(format!("cookie_scope {scope:?} has a bad label boundary"));
    }
    if scope == host.trim() {
        // A host-equal scope is a no-op Domain — the host-only default.
        // Reject it so an operator cannot express "no widening" this way;
        // leave the field unset instead.
        return Err(format!(
            "cookie_scope {scope:?} equals the host; leave it unset for host-only"
        ));
    }
    let labels: Vec<&str> = scope.split('.').collect();
    if labels.len() < 2 {
        return Err(format!("cookie_scope {scope:?} has < 2 labels"));
    }
    for l in &labels {
        if !valid_dns_label(l) {
            return Err(format!(
                "cookie_scope {scope:?} has an invalid DNS label {l:?}"
            ));
        }
    }
    if !domain_matches(host, scope) {
        return Err(format!(
            "cookie_scope {scope:?} does not cover host {host:?}"
        ));
    }
    Ok(())
}

/// The scheme the client used to reach this server: `X-Forwarded-Proto`
/// (first entry) when forwarded headers are trusted, otherwise the actual
/// connection scheme. Untrusted or malformed forwarding values fall back
/// to the connection scheme, so a forged header can never steer the issuer
/// (same trust model as [`get_domain`], /).
pub(crate) fn get_scheme(req: &Request, state: &ServerState) -> String {
    if state.trust_forwarded_headers
        && let Some(first) = req
            .headers()
            .get("X-Forwarded-Proto")
            .and_then(|v| v.to_str().ok())
            .and_then(|proto| proto.split(',').next())
            .map(|p| p.trim().to_ascii_lowercase())
        && (first == "http" || first == "https")
    {
        return first;
    }
    req.scheme().as_str().to_string()
}

/// Original (method, path) of the proxied request, for the forward-auth
/// `verify` endpoint only.
///
/// `None` unless `trust_forwarded_headers` is enabled. The path comes from
/// `X-Forwarded-Uri` (query stripped), the method from `X-Forwarded-Method`
/// (falling back to the actual request method — proxies such as Caddy always
/// send GET to the auth endpoint).
pub fn forwarded_origin<'a>(
    req: &'a Request,
    state: &ServerState,
) -> Option<(HttpMethod, &'a str)> {
    if !state.trust_forwarded_headers {
        return None;
    }
    let path = req
        .headers()
        .get("X-Forwarded-Uri")
        .and_then(|v| v.to_str().ok())?
        .split('?')
        .next()
        .filter(|p| !p.is_empty())?;
    let method = req
        .headers()
        .get("X-Forwarded-Method")
        .and_then(|v| v.to_str().ok())
        .and_then(parse_http_method)
        .unwrap_or_else(|| get_method(req));
    Some((method, path))
}

/// Canonical issuer URL for this request's tenant: `<scheme>://<host>[:<port>]`,
/// built on the unified domain resolver.
///
/// Derived from the request itself — connection scheme (or the trusted
/// proxy's `X-Forwarded-Proto`) and the client-visible host — so the same
/// binary works unchanged as `https://auth.example.com` in production and
/// `http://localhost:8080` in local development; no issuer configuration
/// exists. Non-default ports are kept because discovery builds every
/// endpoint URL from this value, so it must be exactly the URL clients
/// reach the server at. Discovery, token issuance and every `iss`
/// comparison MUST use this one function so the three always agree
/// (OIDC Core §3.1.3.7, RFC 8414 §2).
///
/// Returns `None` when no registered tenant matches the request.
pub fn get_issuer(req: &Request, state: &ServerState) -> Option<String> {
    let (host, _domain) = resolve_host(req, state)?;
    Some(issuer_url(host, req, state))
}

/// Issuer URL derived from the request WITHOUT requiring a registered
/// tenant — the Tier-A discovery fallback for unprovisioned hosts.
///
/// Same trust model as [`get_issuer`]: the host comes from the trusted
/// proxy's `X-Forwarded-Host` or the raw `Host` header, the scheme from
/// [`get_scheme`]. Unlike [`get_issuer`] it never consults the tenant
/// router, so any host the client visibly used yields a well-formed issuer.
/// Only used to render the skeleton discovery document
/// (`janux_provisioned: false`); token issuance still requires a tenant.
/// Returns `None` only when the request carries no host at all.
pub fn raw_issuer(req: &Request, state: &ServerState) -> Option<String> {
    let host = host_candidates(req, state).into_iter().next()?;
    Some(issuer_url(host, req, state))
}

/// The single issuer-URL assembly: `<scheme>://<host>[:<port>]` from a
/// client-visible host value. BOTH [`get_issuer`] and [`raw_issuer`] must
/// build through this helper so the provisioned and skeleton documents can
/// never drift apart in scheme, port or (future) normalization handling —
/// discovery, token issuance and every `iss` comparison rely on that
/// single-derivation invariant (OIDC Core §3.1.3.7, RFC 8414 §2).
fn issuer_url(host: &str, req: &Request, state: &ServerState) -> String {
    let scheme = get_scheme(req, state);
    let host = strip_default_port(host, scheme.as_str());
    format!("{}://{}", scheme, host)
}

/// Canonicalize a DECLARED issuer URL into the exact `<scheme>://<host>[:<port>]`
/// form [`issuer_url`] produces at verification time — the single-derivation
/// invariant extended to operator-declared issuers (seed config, where no
/// request exists to derive one from). The url crate already drops the
/// scheme's default port on parse; the explicit filter below covers both
/// spellings, and a trailing slash normalizes to the bare origin.
///
/// Returns `None` for anything that cannot be an issuer — a non-http(s) scheme,
/// userinfo, a path, query, fragment, or empty host — so a typo fails loudly at
/// declaration time instead of producing a token that never verifies
/// (`validate_token` compares `iss` byte-for-byte).
pub fn canonical_issuer_url(input: &str) -> Option<String> {
    let parsed = url::Url::parse(input).ok()?;
    if !matches!(parsed.scheme(), "http" | "https") {
        return None;
    }
    if !parsed.username().is_empty()
        || parsed.path() != "/"
        || parsed.query().is_some()
        || parsed.fragment().is_some()
    {
        return None;
    }
    let host = parsed.host_str()?;
    if host.is_empty() {
        return None;
    }
    let default_port = if parsed.scheme() == "https" { 443 } else { 80 };
    let port = parsed.port().filter(|p| *p != default_port);
    Some(match port {
        Some(p) => format!("{}://{}:{}", parsed.scheme(), host, p),
        None => format!("{}://{}", parsed.scheme(), host),
    })
}

/// Extract the bearer token from the `Authorization` header. The
/// auth-scheme is case-insensitive (RFC 6749 §2.1, RFC 6750 §2.1), so
/// `Bearer`, `bearer` and `BEARER` all match. This is the SINGLE bearer
/// extractor — the internal `/api/v1/*` paths and the OIDC resource
/// endpoints (`/userinfo`) both go through it so their scheme handling
/// can never drift apart. The `to_str()` filter guarantees visible
/// ASCII, so the 7-byte prefix slice is always char-boundary safe.
/// The canonical session cookie name (G-139). The verify endpoints set an
/// HttpOnly cookie under this name when the request carries
/// `cookie: "janux.session"`, and `get_jwt` reads it back — so browser
/// callers can keep the session JWT out of JS-readable storage entirely
/// (no sessionStorage/localStorage exfiltration surface for XSS). The
/// Authorization header takes precedence: non-browser clients and RPs keep
/// using Bearer, and SameSite=Strict means cross-site requests never carry
/// the cookie, so cookie auth adds no CSRF surface.
pub const SESSION_COOKIE: &str = "janux.session";

pub fn get_jwt(req: &Request) -> Option<&str> {
    req.headers()
        .get("Authorization")
        .and_then(|h| h.to_str().ok())
        .and_then(|h| {
            if h.len() >= 7 && h[..7].eq_ignore_ascii_case("bearer ") {
                Some(&h[7..])
            } else {
                None
            }
        })
        .or_else(|| session_cookie_jwt(req))
}

/// The session JWT from the canonical cookie, if present. Parsed from the
/// raw `Cookie` header because `get_jwt` takes `&Request` while salvo's
/// cookie-jar accessor needs `&mut`; JWTs are base64url, so there is no
/// quoting or escaping to undo. Public so `refresh` can tell whether the
/// rotated token must be re-set into the cookie (G-139).
pub fn session_cookie_jwt(req: &Request) -> Option<&str> {
    req.headers()
        .get(salvo::http::header::COOKIE)?
        .to_str()
        .ok()?
        .split(';')
        .find_map(|pair| {
            let (name, value) = pair.split_once('=')?;
            let value = value.trim();
            (name.trim() == SESSION_COOKIE && !value.is_empty()).then_some(value)
        })
}

// ─────────────────────────────────────────────────────────────────────────────
// Token lifecycle primitives (Step 1 of the API consolidation plan)
//
// Every endpoint that validates or revokes a token goes through exactly one
// of the two primitives below. Before this consolidation the internal
// (`/api/v1/auth/*`) and OIDC (`/introspect`, `/userinfo`, `/revoke`) paths
// each carried their own revocation checks and divergent guarantees.
// ─────────────────────────────────────────────────────────────────────────────

/// Why a token failed [`validate_token`]. Endpoints map these to their wire
/// errors; the variants carry no token-derived data, so error responses
/// never leak which check failed beyond what the caller already knows.
#[derive(Debug)]
pub enum TokenReject {
    /// Structure, `kid` lookup, signature or expiry failed (`jwt_decode`).
    Invalid,
    /// The `iss` claim does not match this tenant's canonical issuer.
    IssuerMismatch,
    /// The token is recorded in the process-wide revocation store.
    Revoked,
    /// The token carries a rejected `typ` marker (e.g. a refresh token
    /// presented where only access tokens are accepted).
    TypeMismatch,
    /// The token is bound to a different tenant domain.
    DomainMismatch,
}

impl std::fmt::Display for TokenReject {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let msg = match self {
            TokenReject::Invalid => "token is invalid or expired",
            TokenReject::IssuerMismatch => "token issuer does not match",
            TokenReject::Revoked => "token is revoked",
            TokenReject::TypeMismatch => "token type is not accepted here",
            TokenReject::DomainMismatch => "token is bound to another tenant domain",
        };
        f.write_str(msg)
    }
}

/// The request context the tenant policy engine evaluates against. Passing
/// this in [`ValidateOpts::policy`] opts the validation into RBAC; omitting
/// it keeps the decision at token validity alone.
#[derive(Clone, Copy)]
pub struct PolicyCtx<'a> {
    pub act: &'a HttpMethod,
    pub path: &'a str,
    pub query: &'a HashMap<String, String>,
    pub header: &'a HashMap<String, String>,
}

/// Options for [`validate_token`]. All fields default to off: a bare
/// `ValidateOpts::default()` validates signature, expiry, issuer and
/// revocation only — the semantics OIDC introspection/userinfo need.
#[derive(Default, Clone, Copy)]
pub struct ValidateOpts<'a> {
    /// Evaluate the tenant policy engine against this request context.
    /// `None` skips the engine entirely (session hoop, `/introspect`,
    /// `/userinfo`) — token validity alone decides.
    pub policy: Option<PolicyCtx<'a>>,
    /// Require the token's bound domain to equal the request's tenant
    /// domain (session tokens are tenant-bound).
    pub domain_bound: bool,
    /// Reject tokens whose `typ` marker equals this value (e.g. `"refresh"`
    /// at `/userinfo`, where a refresh token must never pass as an access
    /// token).
    pub reject_typ: Option<&'a str>,
}

/// The outcome of [`validate_token`]: the decoded claim envelope plus the
/// authorization decision. Without a policy check a valid token yields
/// `can_access = true`; with one, the engine decides (deny by default).
pub struct TokenDecision<T> {
    pub claims: crate::jwt::Claim<T>,
    pub can_access: bool,
    pub expect_mfa: bool,
}

/// The single token-validation primitive (Step 1.1): signature, expiry,
/// issuer, `typ`, tenant-domain binding, revocation — and, opt-in, the
/// tenant policy engine. Every validation path in the server calls this:
/// the `verify`/`protect`/`session` hoops through the request adapters
/// below, `/introspect` and `/userinfo` directly.
///
/// Policy evaluation is an opt-in flag so OIDC semantics are preserved:
/// introspection reports token validity to relying parties and never runs
/// the engine. When the engine runs it denies by default — a token whose
/// roles match no policy is rejected, exactly as before.
pub async fn validate_token<T>(
    tenant: &mut crate::db::Tenant,
    issuer: &str,
    domain: &str,
    jwt: &str,
    opts: ValidateOpts<'_>,
) -> Result<TokenDecision<T>, TokenReject>
where
    T: serde::de::DeserializeOwned + crate::db::TokenPayload,
{
    // M-14: short-circuit structurally malformed tokens BEFORE the
    // revocation read-through — `/auth/verify` is the hottest endpoint in
    // a deployment (every forward-auth proxy request) and the store is not
    // cheap for unknown tokens (cache miss → two DB point queries), so an
    // anonymous flood of garbage bearer tokens must not become a DB
    // amplification vector. `decode_header` refuses malformed base64/JSON
    // with no key lookup and no crypto; a missing `kid` is refused here
    // exactly as `jwt_decode` would refuse it — just before any store/DB
    // work. Structurally valid tokens continue through the identical
    // checks below, in the identical order.
    let header = jsonwebtoken::decode_header(jwt).map_err(|_| TokenReject::Invalid)?;
    if header.kid.is_none() {
        return Err(TokenReject::Invalid);
    }
    // Revocation gate first: the store is the only authority on
    // revocation state, and checking it before decoding keeps a revoked
    // token from being processed any further on every path.
    if crate::jwt::InvalidJwt::global().is_valid(jwt).await {
        return Err(TokenReject::Revoked);
    }
    let all_data = crate::jwt::jwt_decode::<T>(jwt, crate::jwt::VERIFICATION_GRACE_MINUTES, tenant)
        .await
        .map_err(|_| TokenReject::Invalid)?;
    if all_data.claims.iss != issuer {
        return Err(TokenReject::IssuerMismatch);
    }
    // G-123: a deleted OAuth2 client poisons a marker keyed by its service
    // identity (`sub` = `OAuth2Client.uuid`). Machine tokens are stateless
    // 90-day JWTs with no other kill switch, so every live principal of the
    // deleted client fails here from then on. Only machine-shaped tokens
    // (the mint-time `client:<id>` username) pay the extra store lookup;
    // user sessions never carry a client uuid as `sub`.
    if all_data.claims.data.machine_username().is_some()
        && crate::jwt::InvalidJwt::global()
            .is_valid(&client_machine_marker(&all_data.claims.sub))
            .await
    {
        return Err(TokenReject::Revoked);
    }
    if let Some(rejected) = opts.reject_typ
        && all_data.claims.data.typ() == Some(rejected)
    {
        return Err(TokenReject::TypeMismatch);
    }
    if opts.domain_bound && all_data.claims.data.bound_domain() != Some(domain) {
        return Err(TokenReject::DomainMismatch);
    }

    let (can_access, expect_mfa) = match opts.policy {
        // No policy engine requested: a token that survived the checks
        // above is a valid session.
        None => (true, false),
        Some(ctx) => {
            let mut permitted: Option<bool> = None;
            let mut expect_mfa: bool = false;
            // Only internal session claims carry roles the engine can
            // evaluate; any other payload is denied by default here.
            if let Some(data) = all_data.claims.data.jwt_data()
                && let Some(domain_map) = tenant.policies.get(domain)
            {
                let target_path: Vec<&str> = ctx.path.split("/").collect();
                'outer: for r in &data.roles {
                    if let Some(policies) = domain_map.get(r) {
                        let ps = policies.value();
                        for p in ps {
                            match p.can_access(
                                ctx.act,
                                domain,
                                data,
                                &target_path,
                                ctx.query,
                                ctx.header,
                            ) {
                                None => continue,
                                Some(tmp) => {
                                    expect_mfa |= tmp.expect_mfa;
                                    if tmp.can_access {
                                        if permitted.is_none() {
                                            permitted = Some(true);
                                        }
                                    } else {
                                        permitted = Some(false);
                                        break 'outer;
                                    }
                                }
                            }
                        }
                    }
                }
            }
            // Reject by default: no applicable policy means no access.
            (matches!(permitted, Some(true)), expect_mfa)
        }
    };

    Ok(TokenDecision {
        claims: all_data.claims,
        can_access,
        expect_mfa,
    })
}

/// The single revocation primitive (Step 1.2): record `jwt` in the
/// process-wide `InvalidJwt` store so every path that consults the store —
/// [`validate_token`], refresh rotation, `/introspect`, `/userinfo` —
/// rejects it from now on. `auth/logout`, RFC 7009 `/revoke` and (later)
/// RP-Initiated Logout are all callers of this one function, never separate
/// implementations.
///
/// `exp` is the token's expiry when the caller already holds a decoded
/// claim envelope; pass `None` to have the token decoded here (which also
/// refuses garbage input, matching the historical logout behavior).
///
/// Returns `true` when THIS call recorded the revocation and `false` when
/// the token was already revoked — the store's insert-wins atomicity makes
/// this the commit point for refresh rotation, exactly as `handle_refresh`
/// relies on it.
pub async fn revoke_token(
    tenant: &mut crate::db::Tenant,
    jwt: &str,
    exp: Option<jiff::Timestamp>,
    reason: &str,
) -> anyhow::Result<bool> {
    let store = crate::jwt::InvalidJwt::global();
    let newly = match exp {
        Some(exp) => store.invalid_raw(jwt, exp).await?,
        None => store.invalid(jwt, tenant).await?,
    };
    tracing::debug!(target: "auth::revoke", reason, newly, "token revocation recorded");
    Ok(newly)
}

/// Marker covering a whole internal session-rotation chain (H4). Every
/// token in a `/auth/refresh` chain shares its `sub` and ORIGINAL
/// `auth_time` (refresh preserves both), so the pair is a family key
/// without any token-shape change. Once poisoned, every surviving member
/// of the chain fails the family check on its next refresh attempt and
/// the chain dies out within one token lifetime — the RFC 9700 §4.14.2
/// replay response, mirroring the OIDC refresh-token family
/// (`oidc_refresh_family:*`). Two logins of the same user within the same
/// second share a family; poisoning then conservatively kills both.
pub fn session_family_marker(sub: &str, auth_time: usize) -> String {
    format!("session_family:{sub}:{auth_time}")
}

/// The poison marker only has to outlive the newest chain member minted
/// before the poisoning (session tokens live 15 minutes at every
/// `refresh_jwt`/`authenticate_jwt` call site); 24 h is ample headroom
/// and expired markers are gc'd by the revocation store.
const SESSION_FAMILY_POISON_TTL_SEC: i64 = 24 * 3600;

/// Poison an internal session family after refresh-token reuse (theft
/// indicator): successors of the stolen token stop rotating immediately.
pub async fn poison_session_family(sub: &str, auth_time: usize) {
    let exp = jiff::Timestamp::from_second(
        jiff::Timestamp::now().as_second() + SESSION_FAMILY_POISON_TTL_SEC,
    )
    .unwrap_or_else(|_| jiff::Timestamp::now());
    crate::jwt::InvalidJwt::global()
        .invalid_raw(&session_family_marker(sub, auth_time), exp)
        .await
        .ok();
}

/// Whether the internal session family has been poisoned.
pub async fn session_family_poisoned(sub: &str, auth_time: usize) -> bool {
    crate::jwt::InvalidJwt::global()
        .is_valid(&session_family_marker(sub, auth_time))
        .await
}

/// Absolute lifetime of an internal session refresh CHAIN (G-151).
/// Rotation preserves the original `auth_time`, so without a cap a
/// session refreshed every 15 minutes would never re-authenticate; the
/// OIDC refresh families are bounded at 30 days and the internal chain —
/// which gates the admin API — matches that bound. Enforced in
/// `Tenant::refresh_jwt`.
pub const INTERNAL_SESSION_MAX_AGE_SEC: i64 = 30 * 24 * 3600;

/// Resolve a client-requested token lifetime (G-90). `requested_sec` is
/// the optional `lifetime` API parameter in SECONDS; the compile-time
/// constants act as CEILINGS, never defaults to exceed: a caller may
/// shorten its token — never lengthen it past policy (an uncapped
/// client-chosen lifetime would let a stolen ceremony mint a year-long
/// session and would break the kill-chain math keyed to the caps, e.g.
/// the G-123 marker TTL). `None` keeps the ceiling (the pre-G-90
/// behavior). Returned in whole minutes — the mint API's granularity —
/// with a 1-minute floor; sub-minute requests round down to the floor,
/// values above the ceiling clamp to it.
pub fn clamped_token_lifetime_minutes(requested_sec: Option<i64>, max_minutes: i32) -> i32 {
    match requested_sec {
        None => max_minutes,
        Some(sec) => ((sec / 60).clamp(1, max_minutes as i64)) as i32,
    }
}

/// Shortest and longest lifetimes a caller may request for a long-lived
/// API key. Both are compile-time caps, not defaults: a caller may pick any
/// value in the band, and out-of-band requests clamp to the nearest bound
/// (see [`clamp_api_key_lifetime_secs`]) rather than being silently ignored.
pub const API_KEY_MIN_LIFETIME_SECS: i64 = 3600; // 1 hour
pub const API_KEY_MAX_LIFETIME_SECS: i64 = 31_536_000; // 1 year

/// Resolve a caller-requested API-key lifetime in SECONDS (G: api-key mint).
///
/// Unlike [`clamped_token_lifetime_minutes`], which floors at 1 minute for
/// the short-lived session/OIDC tokens, an API key has a **1-hour floor**:
/// sub-hour requests clamp UP to the minimum, and requests above the 1-year
/// ceiling clamp down to it. `None` (or a non-positive request) takes the
/// minimum. The result is the effective lifetime, echoed back in the mint
/// response's `expires_in`; divide by 60 only at the `jwt_authenticate`
/// minute boundary.
pub fn clamp_api_key_lifetime_secs(requested: Option<i64>) -> i64 {
    match requested {
        None => API_KEY_MIN_LIFETIME_SECS,
        Some(sec) if sec <= 0 => API_KEY_MIN_LIFETIME_SECS,
        Some(sec) => sec.clamp(API_KEY_MIN_LIFETIME_SECS, API_KEY_MAX_LIFETIME_SECS),
    }
}

/// Marker covering every machine token of one OAuth2 client (G-123).
/// `client_credentials` tokens are stateless 90-day JWTs keyed by the
/// client's service identity (`sub` = `OAuth2Client.uuid`), so deleting a
/// client poisons this marker instead of enumerating tokens —
/// `validate_token` rejects every live principal of the deleted client
/// from then on. Mirrors the `session_family:*` / `oidc_refresh_family:*`
/// marker precedent.
pub fn client_machine_marker(client_uuid: &str) -> String {
    format!("machine_client:{client_uuid}")
}

/// Poison a deleted client's machine-token marker. The marker must outlive
/// the longest token that could have been minted before the deletion
/// (machine tokens live `CLIENT_CREDENTIALS_TOKEN_LIFETIME_MINUTES`);
/// expired markers are gc'd by the revocation store. The write result is
/// returned, not swallowed: a deletion whose kill switch failed to persist
/// would leave 90-day SCIM principals alive, and the caller must be able to
/// surface (and retry) that.
pub async fn poison_client_machine_tokens(client_uuid: &str) -> anyhow::Result<()> {
    let exp = jiff::Timestamp::from_second(
        jiff::Timestamp::now().as_second()
            + i64::from(crate::oidc::CLIENT_CREDENTIALS_TOKEN_LIFETIME_MINUTES) * 60,
    )
    .unwrap_or_else(|_| jiff::Timestamp::now());
    crate::jwt::InvalidJwt::global()
        .invalid_raw(&client_machine_marker(client_uuid), exp)
        .await?;
    Ok(())
}

/// Outbound HTTP client with bounded timeouts (H6). Every server-initiated
/// call (Aliyun SMS, Resend email, social IdP discovery/token/userinfo)
/// MUST use this: a hung peer otherwise pins the request handler — which
/// for the auth flows means pinning the tenant's `DashMap` write guard and
/// stalling every other caller for that domain until the peer gives up.
/// The bounds turn an indefinite freeze into a bounded, auditable failure.
/// One shared client keeps connection pooling; clones are `Arc`-cheap.
static OUTBOUND_HTTP_CLIENT: LazyLock<reqwest::Client> = LazyLock::new(|| {
    reqwest::Client::builder()
        .connect_timeout(std::time::Duration::from_secs(5))
        .timeout(std::time::Duration::from_secs(15))
        .build()
        // The builder only fails on TLS-backend init; fall back to the
        // (unbounded) default rather than making every dispatch fail.
        .unwrap_or_else(|_| reqwest::Client::new())
});

pub fn outbound_http_client() -> reqwest::Client {
    OUTBOUND_HTTP_CLIENT.clone()
}

fn jwt_verify_from(decision: TokenDecision<crate::db::JwtData>, domain: &str) -> JwtVerify {
    JwtVerify {
        can_access: decision.can_access,
        jwt_data: decision.claims.data,
        expect_mfa: decision.expect_mfa,
        domain: domain.to_string(),
        auth_time: decision.claims.auth_time,
    }
}

pub async fn validate_jwt(req: &Request, depot: &mut Depot) -> Option<JwtVerify> {
    validate_jwt_for(req, depot, None).await
}

/// Validate the bearer JWT and evaluate the tenant policy engine.
///
/// `at` optionally overrides the (method, path) the policy is evaluated
/// against. Only the forward-auth `verify` endpoint passes the original
/// proxied request here (via [`forwarded_origin`]); every in-process caller
/// passes `None`, which authorizes against the real request the router
/// matched.
pub async fn validate_jwt_for(
    req: &Request,
    depot: &mut Depot,
    at: Option<(HttpMethod, &str)>,
) -> Option<JwtVerify> {
    let jwt = get_jwt(req)?;
    let _port = req.local_addr().port()?;
    let state = depot.get_typed_mut::<ServerState>().ok()?;
    let domain = get_domain(req, state)?;
    let issuer = get_issuer(req, state)?;
    let (method, path) = match at {
        Some((m, p)) => (m, p.to_string()),
        None => (get_method(req), get_path(req).to_string()),
    };
    let mut tenant = state.storage.tenant_by_domain(domain)?;
    let query_map: HashMap<String, String> = req
        .queries()
        .iter()
        .map(|(k, v)| (k.clone(), v.clone()))
        .collect();
    let header_map: HashMap<String, String> = req
        .headers()
        .iter()
        .map(|(k, v)| {
            (
                k.as_str().to_lowercase().to_string(),
                v.to_str().unwrap_or_default().to_string(),
            )
        })
        .collect();
    let decision = validate_token::<crate::db::JwtData>(
        &mut tenant,
        &issuer,
        domain,
        jwt,
        ValidateOpts {
            policy: Some(PolicyCtx {
                act: &method,
                path: &path,
                query: &query_map,
                header: &header_map,
            }),
            ..Default::default()
        },
    )
    .await
    .ok()?;
    Some(jwt_verify_from(decision, domain))
}

/// Validate the bearer JWT as a *session* for the self-service auth
/// endpoints, skipping the policy engine: these endpoints are how a
/// session acquires factors, so RBAC-gating them is circular (a token
/// denied for missing MFA must still be able to complete MFA). Returns the
/// session when the token is cryptographically valid, unrevoked, and bound
/// to this tenant.
pub async fn validate_session(req: &Request, depot: &mut Depot) -> Option<JwtVerify> {
    match validate_session_diag(req, depot).await {
        Some(Ok(session)) => Some(session),
        _ => None,
    }
}

/// Like [`validate_session`], but distinguishes the two ways a session is
/// absent so the caller can name the cause:
///
/// * `None` — no usable session context at all (no token presented, or no
///   tenant registered for the request host). The caller renders a bare 401.
/// * `Some(Ok(session))` — a valid, unrevoked, tenant-bound session.
/// * `Some(Err(reason))` — a token was presented but rejected (expired,
///   revoked, wrong issuer/domain, wrong `typ`); `reason` is the human-
///   readable cause ([`TokenReject`]'s `Display`), surfaced only in debug
///   mode via [`ApiProblem::unauthorized_reason`].
pub async fn validate_session_diag(
    req: &Request,
    depot: &mut Depot,
) -> Option<Result<JwtVerify, String>> {
    // No token at all is the anonymous case: `None`, so the caller renders a
    // bare 401 rather than a "token invalid" reason for a client that held no
    // token to begin with.
    let jwt = get_jwt(req)?;
    let state = depot.get_typed_mut::<ServerState>().ok()?;
    let domain = get_domain(req, state)?;
    let issuer = get_issuer(req, state)?;
    let mut tenant = state.storage.tenant_by_domain(domain)?;
    match validate_token::<crate::db::JwtData>(
        &mut tenant,
        &issuer,
        domain,
        jwt,
        ValidateOpts {
            domain_bound: true,
            ..Default::default()
        },
    )
    .await
    {
        Ok(decision) => Some(Ok(jwt_verify_from(decision, domain))),
        Err(reject) => Some(Err(reject.to_string())),
    }
}

pub async fn refresh_jwt(req: &Request, depot: &mut Depot) -> Option<String> {
    let jwt = get_jwt(req)?;

    let state = depot.get_typed_mut::<ServerState>().ok()?;
    let domain = get_domain(req, state)?;
    let issuer = get_issuer(req, state)?;
    let mut tenant = state.storage.tenant_by_domain(domain)?;
    tenant.refresh_jwt(&issuer, domain, jwt, 15).await.ok()
}

#[allow(dead_code)] // extraction sources accepted by `extract`
pub enum ExtractSource {
    Form,
    Body,
    Query,
}

pub async fn extract<T>(req: &mut Request, source: Option<ExtractSource>) -> Option<T>
where
    T: DeserializeOwned,
{
    match source {
        None => {
            if let Ok(data) = req.parse_form::<T>().await {
                return Some(data);
            }
            if let Ok(data) = req.parse_json::<T>().await {
                return Some(data);
            }
            if let Ok(data) = req.parse_queries::<T>() {
                return Some(data);
            }
            None
        }
        Some(ExtractSource::Form) => {
            if let Ok(data) = req.parse_form::<T>().await {
                return Some(data);
            }
            None
        }
        Some(ExtractSource::Body) => {
            if let Ok(data) = req.parse_json::<T>().await {
                return Some(data);
            }
            None
        }
        Some(ExtractSource::Query) => {
            if let Ok(data) = req.parse_queries::<T>() {
                return Some(data);
            }
            None
        }
    }
}

fn client_ip(req: &Request, depot: &Depot) -> String {
    let trusted = depot
        .get_typed::<ServerState>()
        .map(|state| state.trust_forwarded_headers)
        .unwrap_or(false);
    if trusted
        && let Some(xff) = req
            .headers()
            .get("X-Forwarded-For")
            .and_then(|v| v.to_str().ok())
        && let Some(last) = xff
            .rsplit(',')
            .next()
            .map(str::trim)
            .filter(|ip| !ip.is_empty())
    {
        return last.to_string();
    }
    req.remote_addr()
        .ip()
        .map(|ip| ip.to_string())
        .unwrap_or_else(|| req.remote_addr().to_string())
}

pub struct JanuxIssuer;

impl RateIssuer for JanuxIssuer {
    type Key = String;
    async fn issue(&self, req: &mut Request, depot: &Depot) -> Option<Self::Key> {
        Some(client_ip(req, depot))
    }
}

/// per-recipient dispatch throttle — the send timestamps inside the
/// sliding window, keyed `email:<addr>` / `mobile:<number>`. The per-IP quota
/// on `/api/v1/auth` only bounds single-source floods; distributed clients
/// could still SMS-bomb one phone or burn the mail quota. Entries die
/// shortly after their window closes.
// M-9 eviction hardening: the capacity was the 10k default — an attacker
// flooding junk recipient keys could evict a victim's live throttle state
// (and the day budgets below) before it did any damage. 200k entries of
// short-lived timestamp vectors is a few MB; the eviction metric on every
// EphemCache makes capacity pressure visible if it ever recurs.
static SEND_THROTTLE: LazyLock<crate::cache::EphemCache<String, Vec<i64>>> =
    LazyLock::new(|| crate::cache::EphemCache::with_capacity("send_throttle", Some(120), 200_000));

/// Sliding-window budget per recipient identifier, independent of the
/// client IP. Returns `true` while `key` has fewer than `limit` sends in
/// the PAST 60 s — a sliding window, not a fixed bucket. M-9: the old
/// fixed window let a sender burst `limit` at the end of one bucket and
/// `limit` more at the start of the next (2×limit across every boundary);
/// counting actual timestamps removes the boundary burst. The identifier is
/// only known after body extraction, so this runs inside the handlers (a
/// hoop issuer cannot read the body without consuming it).
///
/// G-152: callers MUST tenant-scope the key (`"{domain}|email:{addr}"` /
/// `"{domain}|mobile:{digits}"`) — an unscoped key let any account on one
/// tenant exhaust a victim's per-recipient budget on ANOTHER tenant of
/// the same deployment (the verify-failure gate is domain-scoped for the
/// same reason).
///
/// The cold-key path runs inside the same per-key compute as the update:
/// retain-and-push is one atomic step, so N concurrent first hits (first
/// ever, or after the TTL) cannot all observe an empty window and all pass
/// — the budget holds even for a coordinated burst on an idle key.
pub async fn send_throttle_allows(key: &str, limit: u64) -> bool {
    let now = jiff::Timestamp::now().as_second();
    let cutoff = now - 60;
    SEND_THROTTLE
        .compute_or_insert(key, Vec::new, |stamps| {
            stamps.retain(|t| *t > cutoff);
            if (stamps.len() as u64) >= limit {
                return false;
            }
            stamps.push(now);
            true
        })
        .await
}

// ── M-9: per-day dispatch budgets ─────────────────────────────────────────

/// The daily ceiling that bounds TOTAL abuse over time. The 60 s sliding
/// window ([`send_throttle_allows`]) bounds bursts — but 3/min still allows
/// ~4,320 sends per recipient per DAY, and nothing bounded aggregate
/// dispatch at all: a botnet rotating recipients (or one compromised
/// sender) pumps SMS/email without a ceiling — toll fraud is the #1 cost
/// attack on self-hosters paying for SMS.
///
/// IN-MEMORY by decision (M-9): day-keyed entries live as long as the
/// process; a restart resets the budgets (an attacker cannot force a
/// restart, and every crash also halts dispatch). Day keys are UTC day
/// indices, so rollover needs no cleanup — stale days simply stop being
/// read and the TTL reclaims the entries.
static SEND_DAILY: LazyLock<crate::cache::EphemCache<String, u64>> =
    LazyLock::new(|| {
        crate::cache::EphemCache::with_capacity("send_daily", Some(48 * 3600), 200_000)
    });

/// Per-recipient per-UTC-day ceilings. Generous for legitimate use — nobody
/// needs >10 SMS or >20 emails to ONE address per day — low enough that
/// pumping a single number/mailbox is not worth the spend.
pub const SMS_PER_DAY: u64 = 10;
pub const EMAIL_PER_DAY: u64 = 20;

/// Per-tenant per-day aggregate ceiling (the toll-fraud cap): bounds one
/// tenant's TOTAL dispatch across all recipients. 0 disables. Keyed by
/// TENANT (via the domain→tenant router), not by domain, so a tenant owning
/// several domains cannot multiply the ceiling.
pub const TENANT_PER_DAY: u64 = 10_000;

/// UTC day index — the day-key component that makes rollover cleanup-free.
fn day_index() -> i64 {
    jiff::Timestamp::now().as_second().div_euclid(86_400)
}

/// One day-budget check. A REFUSED send consumes no budget — mirrors the
/// sliding window — and the create-and-increment runs inside moka's per-key
/// compute, so concurrent first dispatches on a cold key cannot all observe
/// an empty counter. `limit == 0` disables the budget.
pub async fn dispatch_budget_allows(key: &str, limit: u64) -> bool {
    if limit == 0 {
        return true;
    }
    SEND_DAILY
        .compute_or_insert(key, || 0u64, |count| {
            if *count >= limit {
                false
            } else {
                *count += 1;
                true
            }
        })
        .await
}

/// The per-RECIPIENT day budget for one dispatch — `kind` is `mobile` or
/// `email`, `ident` the canonical identifier. Tenant-scope the key via
/// `domain` exactly like [`send_throttle_allows`] (G-152).
pub async fn send_daily_allows(domain: &str, kind: &str, ident: &str, limit: u64) -> bool {
    dispatch_budget_allows(
        &format!("{domain}|{kind}:{ident}|day:{}", day_index()),
        limit,
    )
    .await
}

/// The per-TENANT day budget (toll-fraud ceiling). `tenant` comes from the
/// domain→tenant router — callers fail CLOSED on a missing mapping.
pub async fn tenant_daily_allows(tenant: &str, limit: u64) -> bool {
    dispatch_budget_allows(&format!("tenant:{tenant}|day:{}", day_index()), limit).await
}

/// Per-account verify-failure state: the current fixed window and the
/// failures counted in it, the lockout deadline, and how many lockout
/// cycles have fired (drives the exponential backoff).
#[derive(Clone)]
struct VerifyFailures {
    window: i64,
    failures: u32,
    locked_until: i64,
    cycles: u32,
}

/// Per-account budget on the code-verify paths. The per-IP quota on
/// `/api/v1/auth` bounds a single source only; this budget binds to the
/// account, so a distributed attacker cannot multiply guesses by rotating
/// IPs. `VERIFY_FAILURE_LIMIT` failed verifies in a
/// `VERIFY_FAILURE_WINDOW_SEC` window lock the account's code ceremonies
/// (verify AND the matching code-issuing request) for
/// `VERIFY_LOCKOUT_BASE_SEC`, doubling per repeated cycle up to
/// `VERIFY_LOCKOUT_CAP_SEC`. A successful verify clears the state.
/// The lock covers only guessable-code ceremonies — magic links,
/// passkeys, and social dances are not gated — so a deliberate lockout
/// cannot deny the victim every factor.
const VERIFY_FAILURE_LIMIT: u32 = 5;
const VERIFY_FAILURE_WINDOW_SEC: i64 = 15 * 60;
const VERIFY_LOCKOUT_BASE_SEC: i64 = 15 * 60;
const VERIFY_LOCKOUT_CAP_SEC: i64 = 24 * 60 * 60;

static VERIFY_FAILURES: LazyLock<crate::cache::EphemCache<String, VerifyFailures>> =
    LazyLock::new(|| {
        // The TTL must outlive the longest lockout, or expiry would
        // silently lift the lock; every write refreshes it. The capacity
        // is sized well above the default so an attacker flooding junk
        // keys cannot evict a victim's live lockout (failures are also
        // only recorded for identities tied to a real ceremony, which
        // bounds how cheaply entries can be created).
        crate::cache::EphemCache::with_capacity("verify_failures", Some(25 * 3600), 200_000)
    });

/// The gate key: the account a code ceremony targets, scoped by tenant.
pub fn verify_gate_key(domain: &str, user: &str) -> String {
    format!("verify:{domain}:{user}")
}

/// Whether the account's code-verify path is open. Checked at handler
/// entry (the identity is only known after body extraction) BEFORE any
/// one-shot ceremony secret is consumed, so a locked-out attacker cannot
/// burn a code just issued to the legitimate user.
pub async fn verify_gate_allows(key: &str) -> bool {
    match VERIFY_FAILURES.get(key).await {
        Some(state) => jiff::Timestamp::now().as_second() >= state.locked_until,
        None => true,
    }
}

/// Record one failed code verify against the account. Failures count
/// across ceremonies within a fixed window; reaching the limit arms the
/// lockout and escalates the backoff for the next cycle. The
/// create-and-increment runs inside the cache's per-key compute, so
/// concurrent failures on a cold key cannot lose counts.
pub async fn record_verify_failure(key: &str) {
    let now = jiff::Timestamp::now().as_second();
    let window = now - now.rem_euclid(VERIFY_FAILURE_WINDOW_SEC);
    VERIFY_FAILURES
        .compute_or_insert(
            key,
            || VerifyFailures {
                window,
                failures: 0,
                locked_until: 0,
                cycles: 0,
            },
            |state| {
                if state.window != window {
                    state.window = window;
                    state.failures = 0;
                }
                state.failures += 1;
                if state.failures >= VERIFY_FAILURE_LIMIT {
                    // Exponential backoff per lockout cycle, capped; the
                    // shift is bounded so the multiply cannot overflow.
                    let backoff = VERIFY_LOCKOUT_BASE_SEC
                        .saturating_mul(1i64 << state.cycles.min(16))
                        .min(VERIFY_LOCKOUT_CAP_SEC);
                    state.locked_until = now + backoff;
                    state.cycles += 1;
                    state.failures = 0;
                }
            },
        )
        .await;
}

/// Clear the account's failure state after a successful verify.
pub async fn clear_verify_failures(key: &str) {
    VERIFY_FAILURES.remove(key).await;
}

#[cfg(all(test, janux_internal_tests))]
mod tests {
    use super::*;
    use salvo::http::header::HOST;
    use salvo::http::header::HeaderName;

    /// #1 / #5: cookie_scope validation. The label-alignment rule is the
    /// security load-bearing part: `example.com.evil.com` must NOT be
    /// treated as inside `example.com` even though it contains it.
    #[test]
    fn cookie_scope_label_matching() {
        // Exact match and genuine subdomains of the scope pass.
        assert!(domain_matches("example.com", "example.com"));
        assert!(domain_matches("a.example.com", "example.com"));
        assert!(domain_matches("a.b.example.com", "example.com"));

        // The substring trap: contains the suffix at a NON-label boundary
        // (or is a distinct domain that merely ends in it).
        assert!(!domain_matches("notexample.com", "example.com"));
        assert!(!domain_matches("example.com.evil.com", "example.com"));
        assert!(!domain_matches("evil.com", "example.com"));

        // A scope must actually cover the host written the cookie for.
        assert!(validate_cookie_scope("example.com", "a.example.com").is_ok());

        // Traps that MUST be rejected before the cookie is ever written.
        assert!(validate_cookie_scope("example.com", "a.notexample.com").is_err());
        assert!(validate_cookie_scope("example.com", "evil.com").is_err());
        assert!(validate_cookie_scope("example.com.evil.com", "example.com").is_err());

        // A bare TLD / too few labels, and a host-equals-scope no-op widen.
        assert!(validate_cookie_scope("com", "example.com").is_err());
        assert!(validate_cookie_scope("example.com", "example.com").is_err());
        assert!(validate_cookie_scope(".example.com", "example.com").is_err());
        assert!(validate_cookie_scope("", "example.com").is_err());
        assert!(validate_cookie_scope("ex-ample..com", "example.com").is_err());
    }

    /// ServerState with an in-memory router table — no storage init, no
    /// revocation store, no runtime dependencies.
    async fn test_state(trust_forwarded_headers: bool, domains: &[&str]) -> ServerState {
        let storage = crate::db::Storage {
            db_url: "turso:/tmp/janux-resolver-tests/janux.db".to_string(),
            tenants: dashmap::DashMap::new(),
            router: dashmap::DashMap::new(),
            topology: tokio::sync::Mutex::new(()),
            // Router-only test state: no shared tenant DB is ever opened
            // (these tests never create a tenant).
            shared_db: std::sync::OnceLock::new(),
        };
        for d in domains {
            storage
                .router
                .insert((*d).to_string(), "test-tenant".to_string());
        }
        ServerState::create_with(
            storage,
            trust_forwarded_headers,
            false,
            &crate::server::JanuxConfig::default(),
        )
        .await
        .expect("server state")
    }

    fn req_with(
        host: Option<&str>,
        xfh: Option<&str>,
        xfu: Option<&str>,
        xfm: Option<&str>,
        path: &str,
    ) -> Request {
        let mut req = Request::new();
        if let Some(h) = host {
            req.headers_mut().insert(HOST, h.parse().unwrap());
        }
        if let Some(h) = xfh {
            req.headers_mut().insert(
                HeaderName::from_static("x-forwarded-host"),
                h.parse().unwrap(),
            );
        }
        if let Some(u) = xfu {
            req.headers_mut().insert(
                HeaderName::from_static("x-forwarded-uri"),
                u.parse().unwrap(),
            );
        }
        if let Some(m) = xfm {
            req.headers_mut().insert(
                HeaderName::from_static("x-forwarded-method"),
                m.parse().unwrap(),
            );
        }
        req.set_uri(path.parse().unwrap());
        req
    }

    // ── get_domain: untrusted mode (default) ────────────────────────────────

    #[tokio::test]
    async fn domain_untrusted_resolves_from_host_header() {
        let state = test_state(false, &["tenant.example.com"]).await;
        let req = req_with(Some("tenant.example.com"), None, None, None, "/");
        assert_eq!(get_domain(&req, &state), Some("tenant.example.com"));
    }

    #[tokio::test]
    async fn domain_untrusted_ignores_x_forwarded_host() {
        // regression: a spoofed X-Forwarded-Host must never steer tenant
        // resolution when forwarding headers are not trusted.
        let state = test_state(false, &["tenant.example.com", "victim.example.com"]).await;
        let req = req_with(
            Some("tenant.example.com"),
            Some("victim.example.com"),
            None,
            None,
            "/",
        );
        assert_eq!(get_domain(&req, &state), Some("tenant.example.com"));

        // Known XFH + unknown Host → rejection, not fallback to XFH.
        let req = req_with(
            Some("unknown.example.com"),
            Some("victim.example.com"),
            None,
            None,
            "/",
        );
        assert_eq!(get_domain(&req, &state), None);
    }

    #[tokio::test]
    async fn domain_untrusted_strips_port_from_host() {
        let state = test_state(false, &["tenant.example.com"]).await;
        let req = req_with(Some("tenant.example.com:8080"), None, None, None, "/");
        assert_eq!(get_domain(&req, &state), Some("tenant.example.com"));
    }

    #[tokio::test]
    async fn domain_unknown_or_missing_host_is_none() {
        let state = test_state(false, &["tenant.example.com"]).await;
        let req = req_with(Some("evil.example.com"), None, None, None, "/");
        assert_eq!(get_domain(&req, &state), None);
        let req = req_with(None, None, None, None, "/");
        assert_eq!(get_domain(&req, &state), None);
    }

    // ── get_domain: trusted mode ────────────────────────────────────────────

    #[tokio::test]
    async fn domain_trusted_prefers_x_forwarded_host() {
        let state = test_state(true, &["public.example.com", "internal.upstream"]).await;
        let req = req_with(
            Some("internal.upstream"),
            Some("public.example.com"),
            None,
            None,
            "/",
        );
        assert_eq!(get_domain(&req, &state), Some("public.example.com"));
    }

    #[tokio::test]
    async fn domain_trusted_falls_back_to_host() {
        let state = test_state(true, &["tenant.example.com"]).await;
        // Unknown XFH falls back to Host.
        let req = req_with(
            Some("tenant.example.com"),
            Some("unknown.example.com"),
            None,
            None,
            "/",
        );
        assert_eq!(get_domain(&req, &state), Some("tenant.example.com"));
        // Missing XFH uses Host.
        let req = req_with(Some("tenant.example.com"), None, None, None, "/");
        assert_eq!(get_domain(&req, &state), Some("tenant.example.com"));
    }

    #[tokio::test]
    async fn domain_trusted_uses_first_x_forwarded_host_entry_and_strips_port() {
        let state = test_state(true, &["tenant.example.com"]).await;
        let req = req_with(
            Some("other.example.com"),
            Some("tenant.example.com:8443, proxy.internal"),
            None,
            None,
            "/",
        );
        assert_eq!(get_domain(&req, &state), Some("tenant.example.com"));
    }

    // ── get_domain: HTTP/2 / HTTP/3 — no Host header, absolute-form URI ─────

    #[tokio::test]
    async fn domain_h2_authority_resolves_without_host_header() {
        // h2/h3 requests carry no `Host` header: the h2 stack surfaces
        // `:authority` as an absolute-form request URI. Tenant resolution
        // must find the host there exactly as it would in the header —
        // without it, discovery 404s and every lookup misses on h2.
        let state = test_state(false, &["tenant.example.com"]).await;
        let req = req_with(
            None,
            None,
            None,
            None,
            "https://tenant.example.com/.well-known/openid-configuration",
        );
        assert_eq!(get_domain(&req, &state), Some("tenant.example.com"));
    }

    #[tokio::test]
    async fn domain_h2_authority_with_port_resolves_bare_domain() {
        let state = test_state(false, &["tenant.example.com"]).await;
        let req = req_with(
            None,
            None,
            None,
            None,
            "https://tenant.example.com:8443/path",
        );
        assert_eq!(get_domain(&req, &state), Some("tenant.example.com"));
    }

    #[tokio::test]
    async fn domain_host_header_still_wins_over_uri_authority() {
        // Both present (h1 absolute-form target): the Host header keeps
        // steering resolution; the fallback is never consulted.
        let state = test_state(false, &["tenant.example.com", "other.example.com"]).await;
        let req = req_with(
            Some("tenant.example.com"),
            None,
            None,
            None,
            "https://other.example.com/",
        );
        assert_eq!(get_domain(&req, &state), Some("tenant.example.com"));
    }

    #[tokio::test]
    async fn domain_authority_with_userinfo_is_dropped() {
        // An authority carrying userinfo is never a host: it must not match
        // a registered domain, nor leak into a derived issuer.
        let state = test_state(false, &["tenant.example.com"]).await;
        let req = req_with(None, None, None, None, "https://user@tenant.example.com/");
        assert_eq!(get_domain(&req, &state), None);
    }

    // ── get_jwt: Bearer first, canonical session cookie fallback (G-139) ──

    #[test]
    fn get_jwt_prefers_bearer_and_falls_back_to_the_session_cookie() {
        // Nothing at all.
        let req = Request::new();
        assert_eq!(get_jwt(&req), None);

        // The Authorization header wins.
        let mut req = Request::new();
        req.headers_mut().insert(
            salvo::http::header::AUTHORIZATION,
            "Bearer header-token".parse().unwrap(),
        );
        assert_eq!(get_jwt(&req), Some("header-token"));

        // Case-insensitive scheme (G-117) still wins over the cookie.
        let mut req = Request::new();
        req.headers_mut().insert(
            salvo::http::header::AUTHORIZATION,
            "bearer header-token".parse().unwrap(),
        );
        req.headers_mut().insert(
            salvo::http::header::COOKIE,
            format!("other=1; {SESSION_COOKIE}=cookie-token")
                .parse()
                .unwrap(),
        );
        assert_eq!(get_jwt(&req), Some("header-token"));

        // Without the header the canonical cookie is used, alongside
        // unrelated cookies.
        let mut req = Request::new();
        req.headers_mut().insert(
            salvo::http::header::COOKIE,
            format!("theme=dark; {SESSION_COOKIE}=cookie-token; other=x")
                .parse()
                .unwrap(),
        );
        assert_eq!(get_jwt(&req), Some("cookie-token"));

        // A non-canonical cookie is ignored.
        let mut req = Request::new();
        req.headers_mut().insert(
            salvo::http::header::COOKIE,
            "janux.other=nope".parse().unwrap(),
        );
        assert_eq!(get_jwt(&req), None);

        // An empty cookie value is ignored — that is the cleared state
        // `logout` leaves behind.
        let mut req = Request::new();
        req.headers_mut().insert(
            salvo::http::header::COOKIE,
            format!("{SESSION_COOKIE}=").parse().unwrap(),
        );
        assert_eq!(get_jwt(&req), None);
    }

    /// G-90: the requested lifetime is clamped into [1 min, ceiling] —
    /// a caller may shorten a token, never lengthen it past policy.
    #[test]
    fn lifetime_requests_clamp_into_policy_ceiling() {
        assert_eq!(
            clamped_token_lifetime_minutes(None, 15),
            15,
            "omitted keeps the ceiling (legacy behavior)"
        );
        assert_eq!(clamped_token_lifetime_minutes(Some(300), 15), 5);
        assert_eq!(
            clamped_token_lifetime_minutes(Some(900), 15),
            15,
            "exactly the ceiling"
        );
        assert_eq!(
            clamped_token_lifetime_minutes(Some(3600), 15),
            15,
            "above the ceiling clamps down"
        );
        assert_eq!(
            clamped_token_lifetime_minutes(Some(999_999_999), 90 * 24 * 60),
            90 * 24 * 60,
            "absurd requests clamp to the machine-token ceiling"
        );
        assert_eq!(
            clamped_token_lifetime_minutes(Some(30), 15),
            1,
            "sub-minute rounds to the 1-minute floor"
        );
        assert_eq!(clamped_token_lifetime_minutes(Some(0), 15), 1);
        assert_eq!(
            clamped_token_lifetime_minutes(Some(-600), 15),
            1,
            "negative clamps to the floor"
        );
    }

    // ── get_path: always the real path ────────────────────────────────

    #[tokio::test]
    async fn path_is_always_the_real_request_path() {
        let req = req_with(
            Some("tenant.example.com"),
            None,
            Some("/api/v1/some/allowed/path"),
            None,
            "/api/v1/admin/user/delete",
        );
        assert_eq!(get_path(&req), "/api/v1/admin/user/delete");
    }

    // ── forwarded_origin: forward-auth opt-in ───────────────────────────────

    #[tokio::test]
    async fn forwarded_origin_disabled_is_none() {
        let state = test_state(false, &["tenant.example.com"]).await;
        let req = req_with(
            Some("tenant.example.com"),
            None,
            Some("/orig"),
            Some("POST"),
            "/api/v1/auth/verify",
        );
        assert!(forwarded_origin(&req, &state).is_none());
    }

    #[tokio::test]
    async fn forwarded_origin_trusted_returns_original_method_and_path() {
        let state = test_state(true, &["tenant.example.com"]).await;
        let req = req_with(
            Some("tenant.example.com"),
            None,
            Some("/orig/path?with=query"),
            Some("delete"),
            "/api/v1/auth/verify",
        );
        let (method, path) = forwarded_origin(&req, &state).expect("forwarded origin");
        assert_eq!(method, HttpMethod::DELETE);
        assert_eq!(path, "/orig/path");
    }

    #[tokio::test]
    async fn forwarded_origin_trusted_falls_back_to_real_method() {
        let state = test_state(true, &["tenant.example.com"]).await;
        let req = req_with(
            Some("tenant.example.com"),
            None,
            Some("/orig"),
            None,
            "/api/v1/auth/verify",
        );
        let (method, path) = forwarded_origin(&req, &state).expect("forwarded origin");
        assert_eq!(method, HttpMethod::GET); // Request::new default
        assert_eq!(path, "/orig");
    }

    #[tokio::test]
    async fn forwarded_origin_without_uri_is_none() {
        let state = test_state(true, &["tenant.example.com"]).await;
        let req = req_with(Some("tenant.example.com"), None, None, Some("POST"), "/");
        assert!(forwarded_origin(&req, &state).is_none());
    }

    // ── get_issuer / parse_http_method ──────────────────────────────────────

    fn with_proto(mut req: Request, proto: &str) -> Request {
        req.headers_mut().insert(
            HeaderName::from_static("x-forwarded-proto"),
            proto.parse().unwrap(),
        );
        req
    }

    fn with_scheme(mut req: Request, scheme: salvo::http::uri::Scheme) -> Request {
        *req.scheme_mut() = scheme;
        req
    }

    #[tokio::test]
    async fn issuer_uses_connection_scheme_and_keeps_non_default_port() {
        // Request::new defaults to the http scheme — a local dev deployment
        // must advertise an http issuer that includes the port.
        let state = test_state(false, &["localhost"]).await;
        let req = req_with(Some("localhost:8080"), None, None, None, "/");
        assert_eq!(
            get_issuer(&req, &state),
            Some("http://localhost:8080".to_string())
        );
    }

    #[tokio::test]
    async fn issuer_uses_https_when_the_connection_is_tls() {
        let state = test_state(false, &["tenant.example.com"]).await;
        let req = with_scheme(
            req_with(Some("tenant.example.com"), None, None, None, "/"),
            salvo::http::uri::Scheme::HTTPS,
        );
        assert_eq!(
            get_issuer(&req, &state),
            Some("https://tenant.example.com".to_string())
        );
    }

    #[tokio::test]
    async fn issuer_strips_default_ports() {
        let state = test_state(false, &["tenant.example.com"]).await;
        let req = with_scheme(
            req_with(Some("tenant.example.com:443"), None, None, None, "/"),
            salvo::http::uri::Scheme::HTTPS,
        );
        assert_eq!(
            get_issuer(&req, &state),
            Some("https://tenant.example.com".to_string())
        );
        let req = req_with(Some("tenant.example.com:80"), None, None, None, "/");
        assert_eq!(
            get_issuer(&req, &state),
            Some("http://tenant.example.com".to_string())
        );
        // Non-default port for the scheme is preserved.
        let req = req_with(Some("tenant.example.com:8443"), None, None, None, "/");
        assert_eq!(
            get_issuer(&req, &state),
            Some("http://tenant.example.com:8443".to_string())
        );
    }

    #[tokio::test]
    async fn issuer_trusted_mode_uses_forwarded_proto_and_host() {
        let state = test_state(true, &["public.example.com"]).await;
        let req = with_proto(
            req_with(
                Some("internal.upstream"),
                Some("public.example.com"),
                None,
                None,
                "/",
            ),
            "https",
        );
        assert_eq!(
            get_issuer(&req, &state),
            Some("https://public.example.com".to_string())
        );
    }

    #[tokio::test]
    async fn issuer_untrusted_mode_ignores_forwarded_proto() {
        // /regression: a spoofed X-Forwarded-Proto must never steer
        // the issuer when forwarding headers are not trusted.
        let state = test_state(false, &["tenant.example.com"]).await;
        let req = with_proto(
            req_with(Some("tenant.example.com"), None, None, None, "/"),
            "https",
        );
        assert_eq!(
            get_issuer(&req, &state),
            Some("http://tenant.example.com".to_string())
        );
    }

    #[tokio::test]
    async fn issuer_trusted_mode_rejects_invalid_forwarded_proto() {
        let state = test_state(true, &["tenant.example.com"]).await;
        let req = with_proto(
            req_with(Some("tenant.example.com"), None, None, None, "/"),
            "ftp",
        );
        assert_eq!(
            get_issuer(&req, &state),
            Some("http://tenant.example.com".to_string())
        );
    }

    #[tokio::test]
    async fn issuer_unknown_tenant_is_none() {
        let state = test_state(false, &["tenant.example.com"]).await;
        let req = req_with(Some("unknown.example.com"), None, None, None, "/");
        assert_eq!(get_issuer(&req, &state), None);
    }

    // ── raw_issuer: Tier-A discovery fallback ───────────────────────────────

    #[tokio::test]
    async fn raw_issuer_derives_from_unregistered_host() {
        let state = test_state(false, &["tenant.example.com"]).await;
        let req = req_with(Some("fresh.example.com"), None, None, None, "/");
        assert_eq!(
            raw_issuer(&req, &state),
            Some("http://fresh.example.com".to_string())
        );
        // Registered hosts derive the same issuer through both paths.
        let req = req_with(Some("tenant.example.com"), None, None, None, "/");
        assert_eq!(raw_issuer(&req, &state), get_issuer(&req, &state));
    }

    #[tokio::test]
    async fn raw_issuer_strips_default_port_and_honors_scheme() {
        let state = test_state(false, &[]).await;
        let req = with_scheme(
            req_with(Some("fresh.example.com:443"), None, None, None, "/"),
            salvo::http::uri::Scheme::HTTPS,
        );
        assert_eq!(
            raw_issuer(&req, &state),
            Some("https://fresh.example.com".to_string())
        );
        let req = req_with(Some("fresh.example.com:8080"), None, None, None, "/");
        assert_eq!(
            raw_issuer(&req, &state),
            Some("http://fresh.example.com:8080".to_string())
        );
    }

    #[tokio::test]
    async fn raw_issuer_follows_the_same_header_trust_model() {
        // Untrusted: a spoofed XFH must not steer the skeleton issuer.
        let state = test_state(false, &[]).await;
        let req = req_with(
            Some("real.example.com"),
            Some("spoofed.example.com"),
            None,
            None,
            "/",
        );
        assert_eq!(
            raw_issuer(&req, &state),
            Some("http://real.example.com".to_string())
        );
        // Trusted: the proxy-forwarded host is the client-visible one.
        let state = test_state(true, &[]).await;
        let req = with_proto(
            req_with(
                Some("internal.upstream"),
                Some("public.example.com"),
                None,
                None,
                "/",
            ),
            "https",
        );
        assert_eq!(
            raw_issuer(&req, &state),
            Some("https://public.example.com".to_string())
        );
    }

    #[tokio::test]
    async fn raw_issuer_without_any_host_is_none() {
        let state = test_state(false, &[]).await;
        let req = req_with(None, None, None, None, "/");
        assert_eq!(raw_issuer(&req, &state), None);
    }

    #[test]
    fn parse_http_method_accepts_known_methods() {
        assert_eq!(parse_http_method("GET"), Some(HttpMethod::GET));
        assert_eq!(parse_http_method("post"), Some(HttpMethod::POST));
        assert_eq!(parse_http_method(" Delete "), Some(HttpMethod::DELETE));
        assert_eq!(parse_http_method(""), None);
        assert_eq!(parse_http_method("HACK"), None);
    }

    // ── rate-limit identity is the client IP, not spoofable ──────────

    fn with_xff(mut req: Request, xff: &str) -> Request {
        req.headers_mut().insert(
            HeaderName::from_static("x-forwarded-for"),
            xff.parse().unwrap(),
        );
        req
    }

    fn with_peer(mut req: Request, peer: &str) -> Request {
        *req.remote_addr_mut() = peer.parse::<std::net::SocketAddr>().unwrap().into();
        req
    }

    fn depot_with(state: ServerState) -> Depot {
        let mut depot = Depot::new();
        depot.insert_typed(state);
        depot
    }

    #[tokio::test]
    async fn rate_key_untrusted_is_the_peer_ip_without_port() {
        let state = test_state(false, &["tenant.example.com"]).await;
        let depot = depot_with(state);
        // The ephemeral port must not be part of the key — otherwise every
        // new TCP connection is a fresh rate-limit identity.
        let req = with_peer(Request::new(), "203.0.113.7:55555");
        assert_eq!(client_ip(&req, &depot), "203.0.113.7");
    }

    #[tokio::test]
    async fn rate_key_untrusted_ignores_x_forwarded_for() {
        // /regression: without trusted forwarding headers a spoofed
        // XFF must not steer the rate-limit identity.
        let state = test_state(false, &["tenant.example.com"]).await;
        let depot = depot_with(state);
        let req = with_peer(with_xff(Request::new(), "1.2.3.4"), "203.0.113.7:55555");
        assert_eq!(client_ip(&req, &depot), "203.0.113.7");
    }

    #[tokio::test]
    async fn rate_key_trusted_uses_the_rightmost_xff_entry() {
        // Behind Caddy/Traefik the peer is the proxy; the trusted proxy
        // appends the address it observed. Entries further left can be
        // client-supplied (CDN chains preserve them), so only the rightmost
        // one is acceptable.
        let state = test_state(true, &["tenant.example.com"]).await;
        let depot = depot_with(state);
        let req = with_peer(
            with_xff(Request::new(), "6.6.6.6, 10.0.0.1, 203.0.113.9"),
            "127.0.0.1:1000",
        );
        assert_eq!(client_ip(&req, &depot), "203.0.113.9");
    }

    #[tokio::test]
    async fn rate_key_trusted_single_entry_is_the_client() {
        // The common forward-auth topology: the proxy writes exactly one
        // entry — the client IP.
        let state = test_state(true, &["tenant.example.com"]).await;
        let depot = depot_with(state);
        let req = with_peer(with_xff(Request::new(), "198.51.100.23"), "127.0.0.1:1000");
        assert_eq!(client_ip(&req, &depot), "198.51.100.23");
    }

    #[tokio::test]
    async fn rate_key_trusted_falls_back_to_the_peer() {
        let state = test_state(true, &["tenant.example.com"]).await;
        let depot = depot_with(state);
        let req = with_peer(Request::new(), "203.0.113.7:55555");
        assert_eq!(client_ip(&req, &depot), "203.0.113.7");
        // Whitespace-only header also falls back.
        let req = with_peer(with_xff(Request::new(), " , "), "203.0.113.7:55555");
        assert_eq!(client_ip(&req, &depot), "203.0.113.7");
    }

    // ── end-to-end: the real limiter, both deployment modes ───────────
    //
    // These run the actual `RateLimiter` + `JanuxIssuer` through a `Service`
    // wired like `main.rs`: affix (ServerState) hoop on the root router, the
    // limiter on a child router — which also proves ServerState reaches the
    // issuer's depot (without it, trusted mode would silently key on the
    // proxy's peer address and the "second client" assertions below fail).

    use salvo::rate_limiter::{BasicQuota, FixedGuard, MokaStore, RateLimiter};

    #[handler]
    async fn ok_handler(res: &mut Response) {
        res.render(Text::Plain("ok"));
    }

    fn limited_service(state: ServerState) -> Service {
        let limiter = RateLimiter::new(
            FixedGuard::new(),
            MokaStore::new(),
            JanuxIssuer,
            BasicQuota::per_minute(3),
        );
        Service::new(
            Router::new()
                .hoop(salvo::affix_state::inject(state))
                .push(Router::with_path("auth").hoop(limiter).get(ok_handler)),
        )
    }

    fn ip_request(peer: &str, xff: Option<&str>) -> Request {
        let mut req = Request::new();
        req.set_uri("http://tenant.example.com/auth".parse().unwrap());
        *req.remote_addr_mut() = peer.parse::<std::net::SocketAddr>().unwrap().into();
        if let Some(xff) = xff {
            req.headers_mut().insert(
                HeaderName::from_static("x-forwarded-for"),
                xff.parse().unwrap(),
            );
        }
        req
    }

    /// Mode 1: forward-auth behind a proxy (`trust_forwarded_headers = true`).
    /// Every request arrives from the proxy's peer address; the identity must
    /// come from the trusted proxy's `X-Forwarded-For` entry.
    #[tokio::test]
    async fn limiter_behind_a_proxy_keys_on_the_forwarded_client() {
        let state = test_state(true, &["tenant.example.com"]).await;
        let service = limited_service(state);
        const PROXY: &str = "127.0.0.1:1000";

        for _ in 0..3 {
            let res = service
                .handle(ip_request(PROXY, Some("203.0.113.10")))
                .await;
            assert_eq!(res.status_code, Some(StatusCode::OK));
        }
        // 4th request from the same client exhausts the budget…
        let res = service
            .handle(ip_request(PROXY, Some("203.0.113.10")))
            .await;
        assert_eq!(res.status_code, Some(StatusCode::TOO_MANY_REQUESTS));

        // …but a different client behind the SAME proxy still gets through:
        // the key is the forwarded client IP, not the shared proxy peer.
        let res = service
            .handle(ip_request(PROXY, Some("203.0.113.11")))
            .await;
        assert_eq!(res.status_code, Some(StatusCode::OK));

        // Rotating client-supplied entries to the LEFT of the trusted
        // proxy's entry buys nothing — the rightmost entry is the identity.
        let res = service
            .handle(ip_request(PROXY, Some("6.6.6.6, 203.0.113.10")))
            .await;
        assert_eq!(res.status_code, Some(StatusCode::TOO_MANY_REQUESTS));
    }

    /// Mode 2: stand-alone (`trust_forwarded_headers = false`). The identity
    /// is the TCP peer; client-sent `X-Forwarded-For` must be ignored.
    #[tokio::test]
    async fn limiter_standalone_keys_on_the_peer_and_ignores_xff() {
        let state = test_state(false, &["tenant.example.com"]).await;
        let service = limited_service(state);

        for _ in 0..3 {
            let res = service
                .handle(ip_request("203.0.113.20:4000", Some("6.6.6.6")))
                .await;
            assert_eq!(res.status_code, Some(StatusCode::OK));
        }
        // 4th request from the same peer exhausts the budget — the spoofed
        // XFF did not create a separate identity…
        let res = service
            .handle(ip_request("203.0.113.20:4000", Some("6.6.6.6")))
            .await;
        assert_eq!(res.status_code, Some(StatusCode::TOO_MANY_REQUESTS));

        // …and a different peer sending the SAME spoofed XFF is a fresh
        // identity: the key is the peer IP, not the header.
        let res = service
            .handle(ip_request("203.0.113.21:4000", Some("6.6.6.6")))
            .await;
        assert_eq!(res.status_code, Some(StatusCode::OK));
    }

    // ── per-recipient dispatch throttle ──────────────────────────────

    #[tokio::test]
    async fn send_throttle_enforces_the_window_budget() {
        let key = format!("g76:{}", uuid::Uuid::new_v4());
        for _ in 0..3 {
            assert!(send_throttle_allows(&key, 3).await);
        }
        assert!(
            !send_throttle_allows(&key, 3).await,
            "the budget must be exhausted after the limit"
        );

        // A different identifier has its own budget.
        let other = format!("g76:{}", uuid::Uuid::new_v4());
        assert!(send_throttle_allows(&other, 3).await);
    }

    #[tokio::test]
    async fn send_throttle_resets_on_a_new_window() {
        let key = format!("g76:{}", uuid::Uuid::new_v4());
        let now = jiff::Timestamp::now().as_second();
        // Seed an exhausted budget from timestamps that have slid out of the
        // 60 s window — a sliding window counts only recent sends.
        SEND_THROTTLE
            .insert(key.clone(), vec![now - 1000, now - 999, now - 998])
            .await
            .expect("seed");
        assert!(
            send_throttle_allows(&key, 3).await,
            "an aged-out window must reset the budget"
        );
    }

    /// M-9: the sliding window counts sends from the PAST 60 s, not a fixed
    /// bucket — `limit` recent sends exhaust the budget even when they straddle
    /// a fixed-window boundary (the old fixed window allowed a 2× burst there).
    #[tokio::test]
    async fn send_throttle_sliding_window_counts_recent_sends() {
        let key = format!("g76:{}", uuid::Uuid::new_v4());
        let now = jiff::Timestamp::now().as_second();
        // Three sends within the last 60 s (limit = 3) — the next must be
        // refused: the budget is consumed by RECENT sends, however bucketed.
        let recent: Vec<i64> = vec![now - 50, now - 30, now - 10];
        SEND_THROTTLE.insert(key.clone(), recent).await.expect("seed");
        assert!(
            !send_throttle_allows(&key, 3).await,
            "recent sends inside the sliding window consume the budget"
        );
    }

    /// regression: on a cold key (first ever hit, or after the TTL), N
    /// concurrent requests must not all observe absence and all pass —
    /// create-and-increment is one atomic per-key compute, so the budget
    /// holds even for a coordinated burst on an idle key.
    #[tokio::test]
    async fn send_throttle_cold_key_burst_respects_the_limit() {
        let key = format!("g119:{}", uuid::Uuid::new_v4());
        let mut handles = Vec::new();
        for _ in 0..10 {
            let key = key.clone();
            handles.push(tokio::spawn(
                async move { send_throttle_allows(&key, 3).await },
            ));
        }
        let mut allowed = 0;
        for h in handles {
            if h.await.expect("task") {
                allowed += 1;
            }
        }
        assert_eq!(
            allowed, 3,
            "a concurrent burst on a cold key must not exceed the budget"
        );
    }

    /// M-9: the per-day dispatch budget caps sends per UTC day, refuses
    /// WITHOUT consuming budget (a refused send is not a send — mirrors the
    /// sliding window), and `limit == 0` disables the budget entirely.
    #[tokio::test]
    async fn dispatch_daily_budget_caps_per_day_and_never_consumes_on_refusal() {
        let day = day_index();
        let key = format!("budget:{}|mobile:1|day:{day}", uuid::Uuid::new_v4());
        assert!(dispatch_budget_allows(&key, 3).await);
        assert!(dispatch_budget_allows(&key, 3).await);
        assert!(dispatch_budget_allows(&key, 3).await);
        assert!(
            !dispatch_budget_allows(&key, 3).await,
            "the day's cap is reached"
        );
        // Refusals do not consume: the counter stays at the cap and the
        // budget does not drift (no double-penalty on repeated refusals).
        assert!(!dispatch_budget_allows(&key, 3).await);
        assert!(!dispatch_budget_allows(&key, 3).await);

        // 0 = disabled.
        let off = format!("budget-off:{}|day:{day}", uuid::Uuid::new_v4());
        for _ in 0..50 {
            assert!(dispatch_budget_allows(&off, 0).await);
        }

        // The tenant-ceiling helper behaves identically under its own key.
        let tenant = format!("tenant-budget:{}", uuid::Uuid::new_v4());
        assert!(tenant_daily_allows(&tenant, 2).await);
        assert!(tenant_daily_allows(&tenant, 2).await);
        assert!(!tenant_daily_allows(&tenant, 2).await);
    }

    /// M-9: a concurrent burst on a cold day-key must not exceed the budget
    /// — create-and-increment is one atomic per-key compute, exactly like
    /// the sliding window's cold-key guarantee.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn dispatch_daily_budget_cold_key_burst_respects_the_limit() {
        let key = format!(
            "budget-burst:{}|mobile:2|day:{}",
            uuid::Uuid::new_v4(),
            day_index()
        );
        let mut handles = Vec::new();
        for _ in 0..10 {
            let key = key.clone();
            handles.push(tokio::spawn(async move { dispatch_budget_allows(&key, 4).await }));
        }
        let mut allowed = 0;
        for h in handles {
            if h.await.expect("task") {
                allowed += 1;
            }
        }
        assert_eq!(
            allowed, 4,
            "a concurrent burst on a cold day-key must not exceed the budget"
        );
    }

    /// M-9/G-152: the per-recipient day budget is domain-scoped like the
    /// sliding window — one tenant burning its recipients' budgets cannot
    /// touch another tenant's (same identifier, different domain).
    #[tokio::test]
    async fn send_daily_budget_is_domain_scoped() {
        let ident = format!("g104-{}", uuid::Uuid::new_v4());
        assert!(send_daily_allows("domain-a.test", "mobile", &ident, 1).await);
        assert!(
            !send_daily_allows("domain-a.test", "mobile", &ident, 1).await,
            "domain A's budget is spent"
        );
        assert!(
            send_daily_allows("domain-b.test", "mobile", &ident, 1).await,
            "domain B's budget is independent of A's (G-152 scoping)"
        );
    }

    #[tokio::test]
    async fn verify_gate_locks_after_repeated_failures() {
        let key = verify_gate_key("localhost", &format!("g104-{}", uuid::Uuid::new_v4()));
        for _ in 0..(VERIFY_FAILURE_LIMIT - 1) {
            record_verify_failure(&key).await;
            assert!(
                verify_gate_allows(&key).await,
                "under the limit the gate stays open"
            );
        }
        record_verify_failure(&key).await;
        assert!(
            !verify_gate_allows(&key).await,
            "reaching the limit must lock the account's verify path"
        );

        // Another account has its own budget.
        let other = verify_gate_key("localhost", &format!("g104-{}", uuid::Uuid::new_v4()));
        assert!(verify_gate_allows(&other).await);

        // A successful verify clears the lock.
        clear_verify_failures(&key).await;
        assert!(verify_gate_allows(&key).await);
    }

    #[tokio::test]
    async fn verify_gate_backoff_escalates_per_cycle() {
        let key = verify_gate_key("localhost", &format!("g104-{}", uuid::Uuid::new_v4()));
        for _ in 0..VERIFY_FAILURE_LIMIT {
            record_verify_failure(&key).await;
        }
        let state = VERIFY_FAILURES.get(&key).await.expect("state");
        assert_eq!(state.cycles, 1);
        let now = jiff::Timestamp::now().as_second();
        assert!(
            (now + VERIFY_LOCKOUT_BASE_SEC - 5..=now + VERIFY_LOCKOUT_BASE_SEC + 5)
                .contains(&state.locked_until),
            "first lockout lasts the base backoff"
        );

        // Simulate the first lockout expiring, then trip the limit again.
        VERIFY_FAILURES
            .get_mut(&key, |s| {
                s.locked_until = 0;
            })
            .await;
        for _ in 0..VERIFY_FAILURE_LIMIT {
            record_verify_failure(&key).await;
        }
        let state = VERIFY_FAILURES.get(&key).await.expect("state");
        assert_eq!(state.cycles, 2, "each lockout cycle must escalate");
        assert!(
            (now + 2 * VERIFY_LOCKOUT_BASE_SEC - 5..=now + 2 * VERIFY_LOCKOUT_BASE_SEC + 5)
                .contains(&state.locked_until),
            "second lockout lasts twice the base backoff"
        );
        clear_verify_failures(&key).await;
    }

    #[tokio::test]
    async fn verify_gate_window_reset_drops_stale_failures() {
        let key = verify_gate_key("localhost", &format!("g104-{}", uuid::Uuid::new_v4()));
        // Seed a nearly-exhausted budget from a long-gone window.
        VERIFY_FAILURES
            .insert(
                key.clone(),
                VerifyFailures {
                    window: 0,
                    failures: VERIFY_FAILURE_LIMIT - 1,
                    locked_until: 0,
                    cycles: 0,
                },
            )
            .await
            .expect("seed");
        record_verify_failure(&key).await;
        assert!(
            verify_gate_allows(&key).await,
            "a new window must reset the failure count"
        );
        let state = VERIFY_FAILURES.get(&key).await.expect("state");
        assert_eq!(state.failures, 1);
        clear_verify_failures(&key).await;
    }

    /// regression: the auth-scheme is case-insensitive (RFC 6749 §2.1 /
    /// RFC 6750 §2.1) — `BEARER` must extract the token exactly like
    /// `Bearer`, and non-bearer schemes or short values must not match.
    #[test]
    fn get_jwt_matches_bearer_scheme_case_insensitively() {
        fn req_with_auth(value: &str) -> Request {
            let mut req = Request::new();
            req.headers_mut().insert(
                salvo::http::header::AUTHORIZATION,
                salvo::http::HeaderValue::from_str(value).expect("header value"),
            );
            req
        }

        for scheme in ["Bearer", "bearer", "BEARER", "BeArEr"] {
            let req = req_with_auth(&format!("{scheme} abc.def.ghi"));
            assert_eq!(
                get_jwt(&req),
                Some("abc.def.ghi"),
                "scheme `{scheme}` must match case-insensitively"
            );
        }
        assert_eq!(get_jwt(&req_with_auth("Basic dXNlcjpwYXNz")), None);
        assert_eq!(
            get_jwt(&req_with_auth("bearer")),
            None,
            "a scheme without the space and token must not match"
        );
        assert_eq!(get_jwt(&Request::new()), None, "a missing header");
    }

    // ── pagination (G-113) ──────────────────────────────────────────────────

    fn req_with_query(query: &str) -> Request {
        let mut req = Request::new();
        req.set_uri(format!("/list?{query}").parse().unwrap());
        req
    }

    #[test]
    fn page_params_defaults_and_clamping() {
        // defaults when absent
        let mut req = Request::new();
        req.set_uri("/list".parse().unwrap());
        assert_eq!(page_params(&req), (DEFAULT_PAGE_LIMIT, 0));

        // explicit values pass through
        assert_eq!(page_params(&req_with_query("limit=10&offset=20")), (10, 20));

        // limit is clamped into [1, MAX_PAGE_LIMIT]
        assert_eq!(page_params(&req_with_query("limit=0")).0, 1);
        assert_eq!(
            page_params(&req_with_query("limit=100000")).0,
            MAX_PAGE_LIMIT
        );

        // malformed values fall back to defaults
        assert_eq!(
            page_params(&req_with_query("limit=abc&offset=-1")),
            (DEFAULT_PAGE_LIMIT, 0)
        );

        // offset is capped at i64::MAX — toasty's builder panics above it
        assert_eq!(
            page_params(&req_with_query("offset=18446744073709551615")).1,
            i64::MAX as usize
        );
    }

    #[test]
    fn page_bounds_probes_one_extra_row_within_toasty_limits() {
        assert_eq!(page_bounds(50, 0), (51, 0));
        // the probe must not overflow usize or exceed toasty's i64 bound
        assert_eq!(page_bounds(usize::MAX, 0).0, i64::MAX as usize);
        assert_eq!(page_bounds(50, usize::MAX).1, i64::MAX as usize);
    }

    #[test]
    fn page_from_rows_uses_the_probe_row_to_detect_a_next_page() {
        // limit + 1 rows fetched → the extra row is dropped and next_offset set
        let page = Page::from_rows(vec![1, 2, 3], 2, 4);
        assert_eq!(page.items, vec![1, 2]);
        assert_eq!(page.limit, 2);
        assert_eq!(page.offset, 4);
        assert_eq!(page.next_offset, Some(6));

        // fewer rows than the limit → last page
        let page = Page::from_rows(vec![1, 2], 5, 0);
        assert_eq!(page.items, vec![1, 2]);
        assert_eq!(page.next_offset, None);

        // exactly `limit` rows (no probe row) → treated as last page
        let page = Page::from_rows(vec![1, 2], 2, 0);
        assert_eq!(page.next_offset, None);

        // empty result
        let page = Page::<i32>::from_rows(vec![], 2, 0);
        assert!(page.items.is_empty());
        assert_eq!(page.next_offset, None);
    }

    #[test]
    fn page_from_all_slices_in_memory_rows() {
        let rows: Vec<i32> = (0..7).collect();
        let page = Page::from_all(rows.clone(), 3, 0);
        assert_eq!(page.items, vec![0, 1, 2]);
        assert_eq!(page.next_offset, Some(3));

        let page = Page::from_all(rows.clone(), 3, 6);
        assert_eq!(page.items, vec![6]);
        assert_eq!(page.next_offset, None);

        // offset past the end yields an empty page, not a panic
        let page = Page::from_all(rows.clone(), 3, 100);
        assert!(page.items.is_empty());
        assert_eq!(page.next_offset, None);

        // extreme offsets saturate instead of overflowing `offset + limit`
        let page = Page::from_all(rows, 3, usize::MAX);
        assert!(page.items.is_empty());
        assert_eq!(page.next_offset, None);
    }

    #[test]
    fn page_map_preserves_pagination_metadata() {
        let page = Page::from_rows(vec![1, 2, 3], 2, 0).map(|n| n.to_string());
        assert_eq!(page.items, vec!["1", "2"]);
        assert_eq!(page.next_offset, Some(2));
    }

    #[test]
    fn page_serializes_without_next_offset_on_the_last_page() {
        let last = Page::from_rows(vec![1], 5, 0);
        let json = serde_json::to_value(&last).expect("serialize");
        assert_eq!(json["items"], serde_json::json!([1]));
        assert!(
            json.get("next_offset").is_none(),
            "next_offset must be omitted on the last page: {json}"
        );

        let more = Page::from_rows(vec![1, 2], 1, 0);
        let json = serde_json::to_value(&more).expect("serialize");
        assert_eq!(json["next_offset"], serde_json::json!(1));
    }

    #[test]
    fn auth_problem_detail_is_gated_by_debug_mode() {
        // Save/restore the process-global so the toggle cannot leak into other
        // tests (the suite is single-threaded, but be safe regardless).
        let prev = crate::ops::debug();

        // OFF (the production posture): the security-sensitive reasons stay
        // server-side — a client learns only that it was refused, never why.
        crate::ops::set_debug(false);
        assert!(ApiProblem::unauthorized().detail.is_none());
        assert!(ApiProblem::forbidden().detail.is_none());
        assert!(
            ApiProblem::unauthorized_reason("token is revoked")
                .detail
                .is_none(),
            "a rejected-token reason must not leak in production"
        );
        assert!(
            ApiProblem::forbidden_reason("missing role 'admin'")
                .detail
                .is_none(),
            "a missing-role reason must not leak in production"
        );
        // The client-caused / non-secret errors are never gated.
        assert_eq!(
            ApiProblem::bad_request("bad body").detail.as_deref(),
            Some("bad body")
        );
        assert_eq!(
            ApiProblem::validation_error("nope").detail.as_deref(),
            Some("nope")
        );
        assert_eq!(
            ApiProblem::server_error("boom").detail.as_deref(),
            Some("boom")
        );
        // The wire body omits the `detail` key entirely when off.
        let json = serde_json::to_value(ApiProblem::unauthorized()).unwrap();
        assert!(json.get("detail").is_none(), "off omits detail: {json}");

        // ON (development): every auth/forbidden reason is surfaced.
        crate::ops::set_debug(true);
        assert_eq!(
            ApiProblem::unauthorized().detail.as_deref(),
            Some("no valid session")
        );
        assert_eq!(
            ApiProblem::unauthorized_reason("token is revoked")
                .detail
                .as_deref(),
            Some("token is revoked")
        );
        assert_eq!(
            ApiProblem::forbidden_reason("missing role 'admin'")
                .detail
                .as_deref(),
            Some("missing role 'admin'")
        );
        // Non-gated errors keep their detail regardless of the flag.
        assert_eq!(
            ApiProblem::bad_request("bad body").detail.as_deref(),
            Some("bad body")
        );
        let json =
            serde_json::to_value(ApiProblem::unauthorized_reason("token is revoked")).unwrap();
        assert_eq!(json["detail"], serde_json::json!("token is revoked"));

        crate::ops::set_debug(prev);
    }

    #[test]
    fn canonical_issuer_url_normalizes_and_rejects() {
        // Canonical origins pass through unchanged.
        assert_eq!(
            super::canonical_issuer_url("http://localhost"),
            Some("http://localhost".to_string())
        );
        assert_eq!(
            super::canonical_issuer_url("https://auth.example.com"),
            Some("https://auth.example.com".to_string())
        );
        assert_eq!(
            super::canonical_issuer_url("http://localhost:8080"),
            Some("http://localhost:8080".to_string())
        );
        // The declaration normalizes onto the verification-time form: default
        // ports drop (both spellings), trailing slashes go.
        assert_eq!(
            super::canonical_issuer_url("http://localhost:80/"),
            Some("http://localhost".to_string())
        );
        assert_eq!(
            super::canonical_issuer_url("https://auth.example.com:443"),
            Some("https://auth.example.com".to_string())
        );
        // Anything that cannot be an issuer is refused, not guessed.
        for bad in [
            "ftp://localhost",
            "localhost",
            "http://user@localhost",
            "http://localhost/login",
            "http://localhost?x=1",
            "http://localhost#f",
            "",
        ] {
            assert_eq!(
                super::canonical_issuer_url(bad),
                None,
                "'{bad}' must be refused as an issuer"
            );
        }
    }
}
