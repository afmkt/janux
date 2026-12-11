//! Page-builder API — the tenant's per-domain page JSON
//! (docs/page-builder.md §5). The editor (M5/M6) composes a page as JSON; this
//! module stores it in the tenant Config store under `pagedata.<domain>.<name>`
//! and serves it back, mirroring the migration-free pattern of `pages.<domain>`
//! and `session.*.<domain>`.
//!
//! Security boundary (§5): the guard on the route is the grant. Each route is
//! `protect_admin` — a tenant `admin` manages its own domain's pages. The
//! `audit` hoop records the write. JSON is schema-validated on save (the
//! envelope shape + schema version); the renderer (M7-mount / M8) is the one that
//! falls back on an unknown component type or a stale schema (§6 dependency 2 —
//! the CSP is the final backstop, since a page can only name library types).
//!
//! Namespace note (§5): the key is `pagedata.` not `page.` — a one-character
//! distinction from the override-dir key `pages.<domain>` that `starts_with`
//! handles but a human would not; the doc asks for a deliberate choice and
//! recommends this collision-avoiding prefix.
use crate::utils::{ApiProblem, ApiResponse};
use salvo::oapi::ToSchema;
use salvo::prelude::*;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

/// The current page-JSON schema version. Bump on an incompatible change; the
/// renderer validates and falls back on a mismatch (§5). Mirrors the frontend
/// `SCHEMA_VERSION` (frontend/src/shared/page/schema.ts).
pub const PAGE_SCHEMA_VERSION: u32 = 1;

/// The Config-store key namespace for page JSON (see module docs).
const PAGE_DATA_PREFIX: &str = "pagedata.";

/// Build the per-tenant config key for a page: `pagedata.<domain>.<name>`.
fn page_key(domain: &str, name: &str) -> String {
    format!("{PAGE_DATA_PREFIX}{domain}.{name}")
}

/// One node in a page tree: `type` names a library component, `props` are its
/// tokens, `children` nest. Mirrors the frontend `PageNode` (schema.ts) — the
/// shared data contract the editor emits and the renderer consumes.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct PageNode {
    /// The registry key the renderer resolves. `type` is a Rust keyword, so the
    /// field is named `kind` and serialized as `"type"`.
    #[serde(rename = "type")]
    pub kind: String,
    /// The component's tokens. Absent in the source means "no props"; an empty
    /// object is carried verbatim (the editor writes `{}` for prop-less nodes).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub props: Option<Map<String, Value>>,
    /// Nested nodes. A leaf omits it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub children: Option<Vec<PageNode>>,
}

/// The per-tenant branding tokens (docs/page-builder.md §3, §8) — the visual
/// knobs that make a page read as the tenant's product instead of a framework
/// default. Carried *inside* the stored page envelope (§3: "branding tokens are
/// one of the things the page JSON carries"), so composition + branding are one
/// artifact. Delivered to the client as a CSP-safe, server-rendered per-tenant
/// stylesheet ([`page_css`]) — never a runtime `<style>` (the hosted CSP blocks
/// it, §2), which is what replaces the global static `theme.css`'s branding role.
///
/// Field names are camelCase to mirror the frontend `Branding` contract
/// (frontend/src/shared/page/branding.ts), which the composed SPA links.
#[derive(Debug, Clone, Default, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct Branding {
    /// Accent color — any CSS color value. → `--janux-primary` + the Mantine
    /// primary the existing console reads.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub primary_color: Option<String>,
    /// Default logo image URL — the Logo primitive's default `src`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub logo: Option<String>,
    /// Font stack. → `--janux-font`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub font: Option<String>,
    /// Corner radius in px. → `--janux-radius`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub radius: Option<f64>,
}

/// The versioned page envelope the editor emits and the renderer consumes (§5):
/// `{"schema": 1, "page": {...}}`, so the inner shape can change later without a
/// key change — the renderer validates `schema` first and falls back on a mismatch.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct PageEnvelope {
    pub schema: u32,
    pub page: PageNode,
    /// The per-tenant branding tokens (optional — the CSS route and the renderer
    /// fall back to the shipped defaults when absent). Carried inside the
    /// envelope (§3) so composition + branding are one artifact. `#[serde(default)]`
    /// keeps envelopes written before this field deserialized cleanly (no schema
    /// bump: it is additive and optional).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub branding: Option<Branding>,
}

/// The POST body for saving a page: which page (`name`) and its envelope.
#[derive(Debug, Deserialize, ToSchema)]
pub struct SavePage {
    pub name: String,
    pub envelope: PageEnvelope,
}

/// Resolve the request's tenant by Host (multi-tenancy by domain, the idiom every
/// domain-scoped route uses) and load its stored page envelope for `?name=`.
/// Returns `None` when there is no tenant, no page is stored, or the stored
/// envelope is malformed or under a stale schema — so a caller (the editor, the
/// renderer, the CSS route) degrades to its template / shipped defaults (§6
/// dependency 2: the fallback). Shared by the authenticated editor read
/// ([`get_page`]) and the public render read ([`public_get_page`]).
async fn load_envelope(
    state: &crate::server::ServerState,
    req: &Request,
    name: &str,
) -> Option<PageEnvelope> {
    let domain = crate::utils::get_domain(req, state).unwrap_or("");
    let mut tenant = state.storage.tenant_by_domain(domain)?;
    let value = tenant.config_get(&page_key(domain, name)).await?;
    // Parse + version-check; any problem degrades to "not found" so the caller
    // falls back to its template — the same fallback the renderer takes.
    serde_json::from_value::<PageEnvelope>(value)
        .ok()
        .filter(|env| env.schema == PAGE_SCHEMA_VERSION)
}

/// Load a tenant's stored page JSON for `?name=`. Returns the envelope on 200, or
/// 404 when no page is stored, or it is stored under a stale schema — the editor
/// then seeds its template (the fallback, §6 dependency 2). The tenant is
/// resolved from the Host (multi-tenancy by domain), the same idiom every admin
/// route uses; the None case is defensive, since `protect_admin` already
/// admitted a domain-bound session.
#[endpoint(
    summary = "Load a tenant's stored page JSON",
    parameters(("name" = &str, Query, description = "Page name, e.g. login")),
    responses(
        (status_code = 200, description = "The stored page envelope", body = ApiResponse<PageEnvelope>),
        (status_code = 404, description = "No page stored, or a stale schema", body = ApiProblem),
    )
)]
pub async fn get_page(req: &mut Request, depot: &mut Depot, res: &mut Response) {
    read_page(req, depot, res).await;
}

/// The shared read logic behind [`get_page`] (authenticated, the editor's
/// round-trip) and [`public_get_page`] (public, the composed SPA's render
/// surface). Kept a plain async fn — not a `#[handler]`/`#[endpoint]` — so both
/// thin wrappers can call it (the macro-expanded handlers are not plain
/// callables).
async fn read_page(req: &mut Request, depot: &mut Depot, res: &mut Response) {
    let Some(name) = req
        .query::<String>("name")
        .filter(|s| !s.is_empty())
    else {
        let err = ApiProblem::not_found("Missing page name");
        res.status_code(StatusCode::NOT_FOUND);
        res.render(Json(err));
        return;
    };
    let state = depot
        .get_typed_mut::<crate::server::ServerState>()
        .expect("ServerState not found");
    match load_envelope(&*state, req, &name).await {
        Some(env) => {
            res.status_code(StatusCode::OK);
            res.render(Json(ApiResponse::ok(env)));
        }
        None => {
            let err = ApiProblem::not_found("No page stored, or a stale schema");
            res.status_code(StatusCode::NOT_FOUND);
            res.render(Json(err));
        }
    }
}

/// Save (upsert) a tenant's page JSON. The envelope is schema-validated on the
/// way in (shape by serde, version by `PAGE_SCHEMA_VERSION`); a bad shape or a
/// stale schema is a 422, not a stored blob the renderer would later reject.
#[endpoint(
    summary = "Save (upsert) a tenant's page JSON",
    request_body = SavePage,
    responses(
        (status_code = 200, description = "Page saved", body = ApiResponse<()>),
        (status_code = 422, description = "Invalid or stale-schema page JSON", body = ApiProblem),
        (status_code = 404, description = "No tenant for this domain", body = ApiProblem),
    )
)]
pub async fn save_page(req: &mut Request, depot: &mut Depot, res: &mut Response) {
    let body = match crate::utils::extract::<SavePage>(req, None).await {
        Some(b) => b,
        None => {
            let err = ApiProblem::validation_error("Failed to parse page JSON");
            res.status_code(StatusCode::UNPROCESSABLE_ENTITY);
            res.render(Json(err));
            return;
        }
    };
    // Schema-validated on save (§5): reject a stale version before it is stored,
    // so the renderer never loads a shape it can't read.
    if body.envelope.schema != PAGE_SCHEMA_VERSION {
        let err = ApiProblem::validation_error(&format!(
            "Unsupported page schema version {} (expected {PAGE_SCHEMA_VERSION})",
            body.envelope.schema
        ));
        res.status_code(StatusCode::UNPROCESSABLE_ENTITY);
        res.render(Json(err));
        return;
    }
    let state = depot
        .get_typed_mut::<crate::server::ServerState>()
        .expect("ServerState not found");
    let domain = crate::utils::get_domain(req, state).unwrap_or("");
    let Some(mut tenant) = state.storage.tenant_by_domain(domain) else {
        let err = ApiProblem::not_found("No tenant for this domain");
        res.status_code(StatusCode::NOT_FOUND);
        res.render(Json(err));
        return;
    };
    let key = page_key(domain, &body.name);
    // Re-serialize the validated envelope to its canonical form before storing.
    let value = match serde_json::to_value(&body.envelope) {
        Ok(v) => v,
        Err(_) => {
            let err = ApiProblem::validation_error("Failed to serialize page JSON");
            res.status_code(StatusCode::UNPROCESSABLE_ENTITY);
            res.render(Json(err));
            return;
        }
    };
    match tenant.config_set(&key, value).await {
        Ok(_) => {
            crate::audit::record_target_detail(
                res,
                "page",
                &body.name,
                &format!("domain={domain}"),
            );
            res.status_code(StatusCode::OK);
            res.render(Json(ApiResponse::ok(())));
        }
        Err(e) => {
            let err = ApiProblem::validation_error(&e.to_string());
            res.status_code(StatusCode::UNPROCESSABLE_ENTITY);
            res.render(Json(err));
        }
    }
}

/// Public, domain-scoped read of the tenant's stored page JSON — the render
/// surface for the composed page SPA (M8: `/login1`, `/admin1` sit alongside the
/// existing `/login`, `/admin`). The login page is unauthenticated, and the page
/// JSON is layout + branding (non-secret), so a public read is no worse than
/// serving the HTML itself. The editor's authenticated round-trip stays on the
/// admin-gated [`get_page`]; the write boundary ([`save_page`]) is untouched (§5).
#[endpoint(
    summary = "Public render read of a tenant's stored page JSON",
    parameters(("name" = &str, Query, description = "Page name, e.g. login")),
    responses(
        (status_code = 200, description = "The stored page envelope", body = ApiResponse<PageEnvelope>),
        (status_code = 404, description = "No page stored, or a stale schema", body = ApiProblem),
    )
)]
pub async fn public_get_page(req: &mut Request, depot: &mut Depot, res: &mut Response) {
    read_page(req, depot, res).await;
}

/// Render the tenant's per-tenant branding as a CSP-safe external stylesheet
/// (docs/page-builder.md §8 — the delivery that replaces the global static
/// `theme.css` for branding). Resolves the tenant from the Host, reads the stored
/// page envelope's `branding` for `?name=`, and emits a `:root` override of the
/// `--janux-*` variables the component library reads (components.css) plus the
/// Mantine primary the existing console reads.
///
/// CSP-safety (§2): the response is an external stylesheet (`style-src 'self'`
/// admits it), never a runtime-injected `<style>`. Branding values are
/// operator-set but untrusted, so each is sanitized against rule-breakout (`{`,
/// `}`, `;`, newlines stripped) — a malformed value degrades to "looks off",
/// never a breakout. Absent or malformed branding emits an empty `:root` override;
/// the components.css defaults then apply.
#[handler]
pub async fn page_css(req: &mut Request, depot: &mut Depot, res: &mut Response) {
    // A missing/empty name, no ServerState, no tenant, or no stored branding all
    // degrade to the shipped defaults — a page with no branding still gets a
    // valid stylesheet.
    let name = req.query::<String>("name").filter(|s| !s.is_empty()).map(String::from);
    let branding = match name {
        Some(name) => match depot.get_typed::<crate::server::ServerState>() {
            Ok(state) => load_envelope(&state, req, &name).await.and_then(|env| env.branding),
            // No ServerState (a misconfigured server, not a tenant issue): the
            // page still gets a valid stylesheet — the components.css defaults.
            Err(_) => None,
        },
        None => None,
    };
    write_branding_css(res, branding.as_ref());
}

/// Emit the per-tenant branding as a `:root` override. `None` (no branding stored,
/// or a malformed/unavailable envelope) emits an empty override — the components.css
/// `:root` defaults then apply. CSP-safe: `text/css` with `no-cache` (a branding
/// save must take effect on the next load, so a plain reload revalidates rather
/// than serving a stale override).
fn write_branding_css(res: &mut Response, branding: Option<&Branding>) {
    let mut css = String::from(":root {\n");
    if let Some(b) = branding {
        if let Some(primary) = &b.primary_color {
            let primary = sanitize_css(primary);
            css.push_str(&format!("  --janux-primary: {primary};\n"));
            // The Mantine primary the existing console reads. Hover/light shades
            // approximate with the same accent for M8 (a full shade ladder is a
            // later refinement); the filled color is the one that drives buttons.
            css.push_str(&format!("  --mantine-primary-color-filled: {primary};\n"));
            css.push_str(&format!("  --mantine-primary-color-filled-hover: {primary};\n"));
            css.push_str(&format!("  --mantine-primary-color-light: {primary};\n"));
            css.push_str(&format!("  --mantine-primary-color-light-color: {primary};\n"));
        }
        if let Some(font) = &b.font {
            css.push_str(&format!("  --janux-font: {};\n", sanitize_css(font)));
        }
        if let Some(radius) = &b.radius {
            css.push_str(&format!("  --janux-radius: {}px;\n", format_radius(*radius)));
        }
    }
    css.push_str("}\n");

    res.status_code(StatusCode::OK);
    res.headers_mut().insert(
        salvo::http::header::CONTENT_TYPE,
        salvo::http::HeaderValue::from_static("text/css; charset=utf-8"),
    );
    res.headers_mut().insert(
        salvo::http::header::CACHE_CONTROL,
        salvo::http::HeaderValue::from_static("no-cache"),
    );
    res.render(Text::Plain(css));
}

/// Strip the characters that would break out of a `:root { … }` rule — a branding
/// value is operator-set but untrusted, so a value like `} body { x: }` must not
/// inject rules. Stripping (not rejecting) keeps a malformed value degrading to
/// "looks off" instead of a hard failure or a broken stylesheet.
fn sanitize_css(v: &str) -> String {
    v.chars()
        .filter(|c| !matches!(c, '{' | '}' | ';' | '\n' | '\r' | '\\' | '"'))
        .collect()
}

/// Format a radius (px) without a trailing `.0`: `8.0` → `8`, `8.5` → `8.5`.
fn format_radius(px: f64) -> String {
    if px.fract() == 0.0 {
        format!("{}", px as i64)
    } else {
        format!("{px}")
    }
}

#[cfg(test)]
mod tests {
    use super::{format_radius, sanitize_css};

    /// A branding value that tries to inject a second CSS rule is neutralised —
    /// the breakout characters (`{ } ; \n \r " \`) are stripped, so the value can
    /// only make the page "look off", never escape the `:root { … }` rule. This is
    /// the CSP-safety property (§2): operator-set but untrusted branding stays a
    /// value, not a rule.
    #[test]
    fn sanitize_strips_rule_breakout() {
        assert_eq!(sanitize_css("} body { x: 0 }"), " body  x: 0 ");
        assert_eq!(sanitize_css("a; b; c"), "a b c");
        assert_eq!(sanitize_css("#123456\n} .x{"), "#123456 .x");
        // A well-formed value (a color, a font stack, a number) survives intact.
        assert_eq!(sanitize_css("#123456"), "#123456");
        assert_eq!(sanitize_css("Inter, sans-serif"), "Inter, sans-serif");
        assert_eq!(sanitize_css("8"), "8");
    }

    /// A whole-number radius drops the trailing `.0`; a fractional one keeps it.
    #[test]
    fn radius_omits_trailing_zero() {
        assert_eq!(format_radius(8.0), "8");
        assert_eq!(format_radius(0.0), "0");
        assert_eq!(format_radius(8.5), "8.5");
    }
}
