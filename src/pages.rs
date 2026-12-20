//! Frontend page overrides: a tenant-level `pages_dir` root with
//! per-domain subdirs.
//!
//! The built-in frontend is embedded at compile time ([`Assets`]). The
//! operator declares ONE root per tenant (`pages_dir` in the seed config)
//! and customizes any subset of it, per domain:
//!
//! 1. `janux dump-frontend <dir>` writes the embedded frontend to `<dir>`
//!    as a scaffold, plus a `.janux-version` marker recording the binary
//!    version that produced it.
//! 2. `<dir>` becomes the tenant root: root-level files are inherited by
//!    every domain, and `{root}/{domain-id}/` (name equal to the domain id
//!    EXACTLY, case-sensitive) customizes one domain. `pages_dir` is
//!    file-based: janux reads it from the config file at boot into
//!    `ServerState::pages_dirs` and NEVER stores it — there is no database
//!    row, no seeding step, and nothing for `on_conflict` to gate.
//! 3. At request time [`serve`] resolves per file through the chain
//!    `{root}/{domain-id}/{rel}` → `{root}/{rel}` → embedded → 404. A
//!    pruned scaffold therefore only overrides the files the operator kept.
//!
//! Overrides are config-file-only by design: whoever can edit the config
//! already holds the encryption keys, so no upload API (and no new
//! privilege boundary) exists. Disk paths are confined under the override
//! root — see [`confine`].
//!
//! # Security headers (G-112)
//!
//! Every response carrying hosted content (200 and 304, both tiers) gets
//! the full [`security_headers`] set: a strict CSP, frame denial, nosniff,
//! HSTS, referrer and cross-origin isolation policies. The embedded
//! frontend is CSP-ready by construction (external hashed bundles only, no
//! inline scripts or styles, `data:` images for the TOTP QR). Operator
//! overrides get the SAME headers — a scaffold that reintroduces inline
//! scripts or styles will be blocked by the CSP, which is the point: the
//! login page is the most phishing-sensitive surface the server has.

use anyhow::Result;
use rust_embed::RustEmbed;
use salvo::http::StatusCode;
use salvo::http::header::{
    CACHE_CONTROL, CONTENT_TYPE, ETAG, HeaderName, HeaderValue, IF_NONE_MATCH,
};
use salvo::prelude::*;
use std::path::{Path, PathBuf};

#[derive(RustEmbed)]
#[folder = "./frontend/dist"]
pub struct Assets;

/// Marker file written by [`dump_frontend`]: the janux version that
/// produced the scaffold. Boot compares it against the running binary and
/// warns on drift (the embedded fallback assets evolve while a dumped
/// scaffold stays frozen).
pub const VERSION_MARKER: &str = ".janux-version";

/// Version stamped into dumped scaffolds and compared on boot.
pub fn version() -> &'static str {
    env!("CARGO_PKG_VERSION")
}

/// Dump every embedded asset into `dir` (created if missing) and stamp it
/// with [`VERSION_MARKER`]. Returns the number of assets written. BOTH embeds
/// are pulled: the frontend (`frontend/dist` — HTML entries, hashed bundles,
/// the shipped `brand.css`/`brand.json` defaults) AND the email templates
/// (`template/email/`) — the dump is the operator's starting point for every
/// override slot, templates included.
///
/// Existing files are overwritten — the dump is a scaffold refresh, and
/// operator edits live in version control or a copied dir, not in place.
pub fn dump_frontend(dir: &Path) -> Result<usize> {
    std::fs::create_dir_all(dir)?;
    let mut count = 0usize;
    for name in Assets::iter() {
        if name == VERSION_MARKER {
            continue;
        }
        if let Some(file) = Assets::get(name.as_ref()) {
            count += write_embedded(dir, name.as_ref(), &file.data)?;
        }
    }
    for name in crate::email::Template::iter() {
        if let Some(file) = crate::email::Template::get(name.as_ref()) {
            count += write_embedded(dir, name.as_ref(), &file.data)?;
        }
    }
    std::fs::write(dir.join(VERSION_MARKER), version())?;
    Ok(count)
}

/// Write one embedded file under `dir`, creating parents as needed; the path
/// is confined exactly like every served request ([`confine`] rejects
/// escapes). Returns 1 written, 0 rejected.
fn write_embedded(dir: &Path, name: &str, data: &[u8]) -> Result<usize> {
    let Some(dest) = confine(dir, name) else {
        return Ok(0);
    };
    if let Some(parent) = dest.parent() {
        std::fs::create_dir_all(parent)?;
    }
    std::fs::write(dest, data)?;
    Ok(1)
}

/// Confine a client-supplied relative path under `root`.
///
/// The request path is untrusted network input joined onto an
/// operator-configured filesystem root, so it is percent-decoded FIRST
/// (a literal `%2e%2e%2f` must not survive as an opaque segment) and any
/// `..` segment rejects the lookup outright. Empty and `.` segments are
/// dropped (normalization). The final `starts_with` check is component-
/// based and catches platform edge cases such as a Windows drive prefix
/// (`C:`) replacing the root during `push`.
///
/// Returns `None` when the path escapes, is malformed UTF-8, or normalizes
/// to the root itself.
pub fn confine(root: &Path, rel: &str) -> Option<PathBuf> {
    let decoded = percent_encoding::percent_decode_str(rel)
        .decode_utf8()
        .ok()?;
    let mut out = root.to_path_buf();
    let mut pushed = false;
    for seg in decoded.split(['/', '\\']) {
        match seg {
            "" | "." => continue,
            ".." => return None,
            s => {
                out.push(s);
                pushed = true;
            }
        }
    }
    if !pushed || !out.starts_with(root) {
        return None;
    }
    Some(out)
}

/// `Cache-Control` for a hosted resource: HTML entry documents AND the
/// mutable slot files (`brand.css`, `brand.json`, logo assets,
/// `i18n/*.json` — unhashed, operator-editable, read per request) get
/// `no-cache` so a plain reload revalidates instead of serving a stale page
/// or theme that points at an already-replaced, content-hashed bundle.
/// Hashed static assets keep the browser's default caching.
fn cache_control(rel: &str) -> Option<HeaderValue> {
    let mutable_slot = matches!(rel, "brand.css" | "brand.json" | "logo.svg" | "logo.png")
        || (rel.starts_with("i18n/") && rel.ends_with(".json"));
    (rel.ends_with(".html") || mutable_slot).then(|| HeaderValue::from_static("no-cache"))
}

/// The resolved override dirs for ONE domain: the tenant-level root
/// (`pages_dir`) and the domain's own subdir under it
/// (`{root}/{domain-id}`). The per-file serving chain consults them in
/// order — `domain/{rel}` first, then `root/{rel}`, then the embedded
/// asset — so a domain inherits everything at the root it does not override
/// itself. Built once at boot into `ServerState::pages_dirs`; the tree is
/// read per request, so edits land without a restart.
#[derive(Debug, Clone)]
pub struct DomainPages {
    pub root: PathBuf,
    pub domain: PathBuf,
}

/// Serve one frontend asset through the override chain: the domain's own
/// subdir, then the tenant root, then the embedded asset, 404 last. Honors
/// conditional requests: every tier carries an ETag and an `If-None-Match`
/// hit answers 304 with no body (the behavior the replaced `static_embed`
/// handler provided).
pub async fn serve(req: &Request, res: &mut Response, rel: &str, pages: Option<&DomainPages>) {
    // HTML entry pages must be revalidated every load so a freshly built,
    // content-hashed bundle reference is never served stale from the browser
    // cache on a plain reload. Set before the tiers so both the 200 body and
    // the 304 revalidation carry the directive.
    if let Some(cc) = cache_control(rel) {
        res.headers_mut().insert(CACHE_CONTROL, cc);
    }
    if let Some(p) = pages {
        if serve_disk(req, res, rel, &p.domain).await {
            return;
        }
        if serve_disk(req, res, rel, &p.root).await {
            return;
        }
    }
    if let Some(file) = Assets::get(rel) {
        let etag = embedded_etag(&file);
        if revalidates(req, &etag) {
            not_modified(res, &etag);
            return;
        }
        prepare(res, rel, &etag);
        // Zero-copy for the static (release) embed: `Cow::Borrowed` goes
        // straight into `ResBody` via `From<&'static [u8]>`/`Bytes::from_static`.
        match file.data {
            std::borrow::Cow::Borrowed(bytes) => res.body(bytes),
            std::borrow::Cow::Owned(bytes) => res.body(bytes),
        };
        return;
    }
    res.status_code(StatusCode::NOT_FOUND);
}

/// One disk tier of the chain: confined lookup, ETag revalidation, body.
/// Returns `true` when this tier served the request (200 or 304). A path
/// that escapes the root, a missing file, or a file that vanished between
/// metadata and read (the operator pruned the tree live) returns `false` —
/// the caller falls through to the next tier.
async fn serve_disk(req: &Request, res: &mut Response, rel: &str, root: &Path) -> bool {
    let Some(path) = confine(root, rel) else {
        return false;
    };
    let Ok(meta) = tokio::fs::metadata(&path).await else {
        return false;
    };
    if !meta.is_file() {
        return false;
    }
    let etag = disk_etag(&meta);
    if revalidates(req, &etag) {
        not_modified(res, &etag);
        return true;
    }
    if let Ok(data) = tokio::fs::read(&path).await {
        prepare(res, rel, &etag);
        res.body(data);
        return true;
    }
    false
}

/// Read `rel` through the override chain: domain subdir, tenant root, then
/// the caller-supplied embedded fallbacks in order (each already resolved —
/// [`Assets::get`] / `email::Template::get` return `Option`). Disk reads are
/// per-request, the same hot-reload semantics as [`serve`]. Used by the email
/// slots (template, brand files), whose embedded fallbacks live in a
/// different embed than the frontend.
pub fn read_chain(pages: Option<&DomainPages>, rel: &str, embeds: &[Vec<u8>]) -> Option<Vec<u8>> {
    if let Some(p) = pages {
        for root in [&p.domain, &p.root] {
            if let Some(path) = confine(root, rel)
                && let Ok(data) = std::fs::read(&path)
            {
                return Some(data);
            }
        }
    }
    embeds.iter().find(|d| !d.is_empty()).cloned()
}

/// The locale tags an override chain (plus the shipped `i18n/*.json` embed)
/// actually provides — the generated index behind `/i18n/index.json`. File
/// presence IS the availability list (docs/customization.md, #9 resolved):
/// dropping `i18n/de.json` into the tree adds German with no config and no
/// restart. The domain tier and the root tier are unioned, plus every locale
/// embedded in the frontend dist (`en` today).
pub fn locale_index(pages: Option<&DomainPages>) -> Vec<String> {
    let mut locales: Vec<String> = Vec::new();
    let mut push = |name: &str| {
        if let Some(tag) = name
            .strip_prefix("i18n/")
            .and_then(|rest| rest.strip_suffix(".json"))
            && !tag.is_empty()
            && !locales.iter().any(|l| l == tag)
        {
            locales.push(tag.to_string());
        }
    };
    if let Some(p) = pages {
        for root in [&p.domain, &p.root] {
            if let Ok(entries) = std::fs::read_dir(root.join("i18n")) {
                for entry in entries.flatten() {
                    // `push` matches on the relative name form
                    // ("i18n/<tag>.json", as `Assets::iter` yields), while
                    // read_dir entries carry the bare file name — re-prefix.
                    if entry.path().is_file()
                        && let Ok(name) = entry.file_name().into_string()
                    {
                        push(&format!("i18n/{name}"));
                    }
                }
            }
        }
    }
    for name in Assets::iter() {
        push(name.as_ref());
    }
    locales.sort();
    locales
}

fn prepare(res: &mut Response, name: &str, etag: &str) {
    let mime = mime_guess::from_path(name).first_or_octet_stream();
    if let Ok(v) = HeaderValue::from_str(mime.as_ref()) {
        res.headers_mut().insert(CONTENT_TYPE, v);
    }
    if let Ok(v) = HeaderValue::from_str(etag) {
        res.headers_mut().insert(ETAG, v);
    }
    security_headers(res);
    res.status_code(StatusCode::OK);
}

fn not_modified(res: &mut Response, etag: &str) {
    if let Ok(v) = HeaderValue::from_str(etag) {
        res.headers_mut().insert(ETAG, v);
    }
    security_headers(res);
    res.status_code(StatusCode::NOT_MODIFIED);
}

/// Content-Security-Policy for hosted pages. The frontend needs exactly:
/// same-origin hashed bundles (script/style/font/connect), `data:` images
/// (the admin TOTP QR is a base64 PNG), and nothing else — no inline
/// script or style sources, no plugin objects, no foreign frames.
/// `frame-ancestors 'none'` is the CSP-native clickjacking defense
/// (X-Frame-Options covers the legacy browsers); `base-uri`/`form-action`
/// close `<base>` hijack and form exfiltration on a page that only ever
/// talks to its own origin via fetch.
const CSP: &str = "default-src 'self'; \
     script-src 'self'; \
     style-src 'self'; \
     img-src 'self' data:; \
     font-src 'self'; \
     connect-src 'self'; \
     object-src 'none'; \
     base-uri 'none'; \
     form-action 'self'; \
     frame-ancestors 'none'";

/// G-112: security headers on every content-bearing hosted-page response.
///
/// - HSTS uses a one-year max-age WITHOUT `includeSubDomains`: tenant
///   domains are operator-chosen and a subdomain assertion could force
///   HTTPS on hostnames this server knows nothing about. Over plain HTTP
///   (dev, or TLS terminated upstream without header forwarding) browsers
///   ignore the header entirely, so it is safe to send unconditionally.
/// - `no-referrer` keeps tenant domains and ceremony paths out of the
///   Referer seen by social-login IdPs.
/// - COOP `same-origin` severs cross-origin `window.opener` channels
///   (reverse tabnabbing); the frontend navigates to IdPs with full-page
///   redirects and never opens popups, so nothing legitimate breaks.
/// - CORP `same-origin`: hosted assets are only consumed by hosted pages.
const SECURITY_HEADERS: [(&str, &str); 7] = [
    ("content-security-policy", CSP),
    ("x-frame-options", "DENY"),
    ("x-content-type-options", "nosniff"),
    ("strict-transport-security", "max-age=31536000"),
    ("referrer-policy", "no-referrer"),
    ("cross-origin-opener-policy", "same-origin"),
    ("cross-origin-resource-policy", "same-origin"),
];

fn security_headers(res: &mut Response) {
    for (name, value) in SECURITY_HEADERS {
        res.headers_mut().insert(
            HeaderName::from_static(name),
            HeaderValue::from_static(value),
        );
    }
}

/// Strong validator for embedded assets: the compile-time (release) or
/// on-load (debug/dynamic) sha256 of the asset bytes.
fn embedded_etag(file: &rust_embed::EmbeddedFile) -> String {
    format!("\"{}\"", hex::encode(file.metadata.sha256_hash()))
}

/// Weak validator for disk overrides: mtime + size. Weak because mtime
/// granularity can hide same-second edits; content changes still produce
/// a new validator in every realistic edit cycle.
fn disk_etag(meta: &std::fs::Metadata) -> String {
    let (secs, nanos) = meta
        .modified()
        .ok()
        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
        .map(|d| (d.as_secs(), d.subsec_nanos()))
        .unwrap_or((0, 0));
    format!("W/\"{:x}-{:x}-{:x}\"", secs, nanos, meta.len())
}

/// RFC 9110 §13.1.2 weak comparison: `If-None-Match` matches when any
/// candidate equals the validator with both `W/` prefixes stripped, or is
/// `*`.
fn revalidates(req: &Request, etag: &str) -> bool {
    let Some(inm) = req
        .headers()
        .get(IF_NONE_MATCH)
        .and_then(|v| v.to_str().ok())
    else {
        return false;
    };
    let bare = etag.strip_prefix("W/").unwrap_or(etag);
    inm.split(',')
        .map(str::trim)
        .any(|cand| cand == "*" || cand.strip_prefix("W/").unwrap_or(cand) == bare)
}

/// Boot-time drift check for one configured override ROOT: warn when the
/// root is missing, or when the scaffold was dumped by a different janux
/// version (or carries no marker at all), because the embedded fallback
/// assets it mixes with may have moved on (hashed bundle names, discovery
/// contract changes). A missing root is harmless — every request simply
/// falls back to the embedded frontend — while a missing per-domain subdir
/// is the NORMAL state (root inheritance + per-file fallback) and is never
/// checked here.
pub fn check_drift(tenant: &str, dir: &Path) {
    if !dir.is_dir() {
        tracing::warn!(
            tenant,
            dir = %dir.display(),
            "pages_dir root does not exist; every request falls back to the embedded frontend"
        );
        return;
    }
    match std::fs::read_to_string(dir.join(VERSION_MARKER)) {
        Ok(stamp) if stamp.trim() == version() => {}
        Ok(stamp) => tracing::warn!(
            tenant,
            dir = %dir.display(),
            dumped_by = %stamp.trim(),
            running = version(),
            "pages override scaffold was dumped by a different janux version; \
             embedded fallback assets may have drifted — re-run `janux dump-frontend` \
             into a fresh dir and re-apply your edits"
        ),
        Err(_) => tracing::warn!(
            tenant,
            dir = %dir.display(),
            "pages override dir has no {VERSION_MARKER} marker (not dumped by \
             `janux dump-frontend`?); version drift cannot be detected"
        ),
    }
}

/// Names of subdirs under `root` that match no registered domain id. The
/// serving chain looks up exactly `{root}/{domain-id}/…`, so such a dir is
/// inert: a typo, a case mismatch (`App.Test` vs `app.test` — matching is
/// exact, and only observable on case-sensitive filesystems: on case-
/// insensitive ones the OS resolves the variant itself), or a leftover from
/// a deleted domain, and its files will never be served. Surfacing them is
/// a boot WARN, never a failure: janux is fully usable without any subdir
/// (docs/customization.md, issue #11(b)) — and the inverse case (a domain
/// with no subdir) is the normal state and stays silent. Hidden dirs
/// (tooling, VCS) are skipped; root-level FILES are legitimate tenant-wide
/// overrides, never orphans; RESERVED dirs (the locale slot, `i18n/`) are
/// not domain dirs and never orphans either.
pub const RESERVED_SUBDIRS: &[&str] = &["i18n"];

pub fn orphan_subdirs(root: &Path, domain_ids: &[String]) -> Vec<String> {
    let Ok(entries) = std::fs::read_dir(root) else {
        return Vec::new();
    };
    let mut orphans: Vec<String> = Vec::new();
    for entry in entries.flatten() {
        let Ok(name) = entry.file_name().into_string() else {
            continue;
        };
        if name.starts_with('.') {
            continue;
        }
        if RESERVED_SUBDIRS.contains(&name.as_str()) {
            continue;
        }
        if !entry.file_type().map(|t| t.is_dir()).unwrap_or(false) {
            continue;
        }
        if !domain_ids.iter().any(|id| id == &name) {
            orphans.push(name);
        }
    }
    orphans.sort();
    orphans
}

#[cfg(test)]
mod tests {
    use super::*;
    use salvo::test::ResponseExt;

    #[test]
    fn confine_accepts_plain_relative_paths() {
        let root = Path::new("/srv/pages");
        assert_eq!(
            confine(root, "login.html"),
            Some(PathBuf::from("/srv/pages/login.html"))
        );
        assert_eq!(
            confine(root, "/assets/app.css"),
            Some(PathBuf::from("/srv/pages/assets/app.css"))
        );
        assert_eq!(
            confine(root, "./a/./b.js"),
            Some(PathBuf::from("/srv/pages/a/b.js"))
        );
    }

    #[test]
    fn confine_rejects_traversal() {
        let root = Path::new("/srv/pages");
        assert_eq!(confine(root, "../base.toml"), None);
        assert_eq!(confine(root, "a/../../etc/passwd"), None);
        assert_eq!(confine(root, "..%2f..%2fetc%2fpasswd"), None);
        assert_eq!(confine(root, "%2e%2e/%2e%2e/etc/passwd"), None);
        assert_eq!(confine(root, "..\\..\\windows\\system32"), None);
        // Double-encoded traversal decodes to a literal "%2e%2e%2fetc"
        // filename — harmless, but it must stay confined under the root.
        let doubled = confine(root, "%252e%252e%252fetc");
        assert!(
            doubled.as_ref().is_none_or(|p| p.starts_with(root)),
            "double-encoded input must never escape the root: {doubled:?}"
        );
    }

    #[test]
    fn confine_rejects_root_itself_and_garbage() {
        let root = Path::new("/srv/pages");
        assert_eq!(confine(root, ""), None);
        assert_eq!(confine(root, "/"), None);
        assert_eq!(confine(root, "%ff%fe"), None);
    }

    #[test]
    fn dump_writes_scaffold_and_version_marker() {
        let dir = tempfile::tempdir().expect("tempdir");
        let target = dir.path().join("pages");
        let n = dump_frontend(&target).expect("dump");
        assert!(n > 0, "the embedded frontend must not be empty");
        assert_eq!(
            std::fs::read_to_string(target.join(VERSION_MARKER)).expect("marker"),
            version()
        );
        assert!(target.join("login.html").is_file());
        // The shipped slot defaults ride the dump too (Build contract):
        // brand.css/brand.json are the operator's starting point for theming.
        assert!(target.join("brand.css").is_file());
        assert!(target.join("brand.json").is_file());
        // Both embeds ride the dump: the email template lands beside the
        // frontend files (the operator's starting point for the email slot).
        assert!(target.join("verify.html").is_file());
        // Re-dump over an existing scaffold is a refresh, not an error.
        dump_frontend(&target).expect("re-dump");
    }

    /// The tenant-root + per-domain-subdir pair for a test tree: `root` is
    /// the tenant root, `domain` is `{root}/{domain-id}`.
    fn pages(dir: &Path, domain_id: &str) -> DomainPages {
        DomainPages {
            root: dir.to_path_buf(),
            domain: dir.join(domain_id),
        }
    }

    #[tokio::test]
    async fn serve_chain_domain_over_root_over_embedded() {
        let dir = tempfile::tempdir().expect("tempdir");
        let root = dir.path();
        let p = pages(root, "app.test");
        std::fs::create_dir_all(&p.domain).expect("mkdir domain");
        // Same file at BOTH disk tiers — the domain subdir must win.
        std::fs::write(root.join("login.html"), b"<html>root</html>").expect("write");
        std::fs::write(p.domain.join("login.html"), b"<html>domain</html>").expect("write");
        // Root-tier-only file: inherited by the domain.
        std::fs::write(root.join("consent.html"), b"<html>root-only</html>").expect("write");
        let req = Request::new();

        // Domain tier beats root tier.
        let mut res = Response::new();
        serve(&req, &mut res, "login.html", Some(&p)).await;
        assert_eq!(res.status_code, Some(StatusCode::OK));
        assert_eq!(
            res.take_string().await.expect("body"),
            "<html>domain</html>"
        );

        // Root tier serves what the domain does not override.
        let mut res = Response::new();
        serve(&req, &mut res, "consent.html", Some(&p)).await;
        assert_eq!(res.status_code, Some(StatusCode::OK));
        assert_eq!(
            res.take_string().await.expect("body"),
            "<html>root-only</html>"
        );

        // Neither disk tier has it: the embedded asset serves it.
        let mut res = Response::new();
        serve(&req, &mut res, "device.html", Some(&p)).await;
        assert_eq!(res.status_code, Some(StatusCode::OK));
        assert!(res.take_string().await.expect("body").starts_with("<!"));

        // Traversal attempts never reach the filesystem outside either
        // tier's root; they fall through to the embedded tier, which 404s.
        let mut res = Response::new();
        serve(&req, &mut res, "../base.toml", Some(&p)).await;
        assert_eq!(res.status_code, Some(StatusCode::NOT_FOUND));
        let mut res = Response::new();
        serve(&req, &mut res, "app.test/../../base.toml", Some(&p)).await;
        assert_eq!(res.status_code, Some(StatusCode::NOT_FOUND));
    }

    #[tokio::test]
    async fn serve_revalidates_with_etag_on_both_tiers() {
        let dir = tempfile::tempdir().expect("tempdir");
        let root = dir.path();
        let p = pages(root, "app.test");
        std::fs::write(root.join("login.html"), b"<html>override</html>").expect("write");

        // Disk tier: first response carries a weak validator; echoing it in
        // If-None-Match answers 304 with no body.
        let mut res = Response::new();
        serve(&Request::new(), &mut res, "login.html", Some(&p)).await;
        let etag = res
            .headers()
            .get(ETAG)
            .expect("disk etag")
            .to_str()
            .expect("ascii")
            .to_string();
        assert!(etag.starts_with("W/\""), "disk tier uses a weak validator");
        let mut req = Request::new();
        req.headers_mut()
            .insert(IF_NONE_MATCH, etag.parse().unwrap());
        let mut res = Response::new();
        serve(&req, &mut res, "login.html", Some(&p)).await;
        assert_eq!(res.status_code, Some(StatusCode::NOT_MODIFIED));

        // Embedded tier: strong sha256 validator, same 304 round-trip.
        let mut res = Response::new();
        serve(&Request::new(), &mut res, "consent.html", None).await;
        let etag = res
            .headers()
            .get(ETAG)
            .expect("embedded etag")
            .to_str()
            .expect("ascii")
            .to_string();
        assert!(
            !etag.starts_with("W/") && etag.len() == 66,
            "embedded tier uses a strong sha256 validator: {etag}"
        );
        let mut req = Request::new();
        req.headers_mut()
            .insert(IF_NONE_MATCH, etag.parse().unwrap());
        let mut res = Response::new();
        serve(&req, &mut res, "consent.html", None).await;
        assert_eq!(res.status_code, Some(StatusCode::NOT_MODIFIED));

        // A foreign validator must not revalidate.
        let mut req = Request::new();
        req.headers_mut()
            .insert(IF_NONE_MATCH, "\"deadbeef\"".parse().unwrap());
        let mut res = Response::new();
        serve(&req, &mut res, "consent.html", None).await;
        assert_eq!(res.status_code, Some(StatusCode::OK));
    }

    #[tokio::test]
    async fn serve_without_override_dir_uses_embedded() {
        let req = Request::new();
        let mut res = Response::new();
        serve(&req, &mut res, "login.html", None).await;
        assert_eq!(res.status_code, Some(StatusCode::OK));
        let mut res = Response::new();
        serve(&req, &mut res, "nope.html", None).await;
        assert_eq!(res.status_code, Some(StatusCode::NOT_FOUND));
    }

    /// G-112: every content-bearing hosted response (200 on both tiers,
    /// 304 revalidation) carries the full security header set.
    #[tokio::test]
    async fn serve_sets_security_headers() {
        fn assert_headers(res: &Response, ctx: &str) {
            let h = res.headers();
            let csp = h
                .get("content-security-policy")
                .unwrap_or_else(|| panic!("{ctx}: CSP"))
                .to_str()
                .expect("ascii");
            for directive in [
                "default-src 'self'",
                "script-src 'self'",
                "style-src 'self'",
                "img-src 'self' data:",
                "connect-src 'self'",
                "object-src 'none'",
                "base-uri 'none'",
                "form-action 'self'",
                "frame-ancestors 'none'",
            ] {
                assert!(csp.contains(directive), "{ctx}: CSP lacks {directive}");
            }
            assert!(
                !csp.contains("unsafe-inline") && !csp.contains("unsafe-eval"),
                "{ctx}: CSP must stay strict"
            );
            for (name, want) in [
                ("x-frame-options", "DENY"),
                ("x-content-type-options", "nosniff"),
                ("strict-transport-security", "max-age=31536000"),
                ("referrer-policy", "no-referrer"),
                ("cross-origin-opener-policy", "same-origin"),
                ("cross-origin-resource-policy", "same-origin"),
            ] {
                assert_eq!(
                    h.get(name)
                        .unwrap_or_else(|| panic!("{ctx}: {name}"))
                        .to_str()
                        .expect("ascii"),
                    want,
                    "{ctx}: {name}"
                );
            }
        }

        // Embedded tier, 200.
        let mut res = Response::new();
        serve(&Request::new(), &mut res, "login.html", None).await;
        assert_headers(&res, "embedded 200");

        // Disk tier, 200 — overrides get the same headers.
        let dir = tempfile::tempdir().expect("tempdir");
        std::fs::write(dir.path().join("login.html"), b"<html>override</html>").expect("write");
        let mut res = Response::new();
        serve(
            &Request::new(),
            &mut res,
            "login.html",
            Some(&pages(dir.path(), "app.test")),
        )
        .await;
        assert_headers(&res, "disk 200");

        // 304 revalidation on the embedded tier.
        let mut res = Response::new();
        serve(&Request::new(), &mut res, "consent.html", None).await;
        let etag = res
            .headers()
            .get(ETAG)
            .expect("etag")
            .to_str()
            .expect("ascii")
            .to_string();
        let mut req = Request::new();
        req.headers_mut()
            .insert(IF_NONE_MATCH, etag.parse().unwrap());
        let mut res = Response::new();
        serve(&req, &mut res, "consent.html", None).await;
        assert_eq!(res.status_code, Some(StatusCode::NOT_MODIFIED));
        assert_headers(&res, "embedded 304");
    }

    /// HTML entry pages AND the mutable slot files (`brand.css`,
    /// `brand.json`, `logo.svg`, `i18n/*.json` — unhashed, operator-editable,
    /// read per request) carry `Cache-Control: no-cache` (on the 200 body and
    /// the 304 revalidation) so a plain reload revalidates instead of serving
    /// stale content pointing at an already-replaced, content-hashed bundle.
    /// Hashed static assets get no `Cache-Control` — the browser keeps caching
    /// them by their content-hash name.
    #[tokio::test]
    async fn serve_no_cache_for_html_and_slots_but_not_assets() {
        let dir = tempfile::tempdir().expect("tempdir");
        let root = dir.path();
        let p = pages(root, "app.test");
        std::fs::write(root.join("login.html"), b"<html>override</html>").expect("write");
        std::fs::write(root.join("brand.css"), b"/* slot */").expect("write");
        std::fs::write(root.join("app.js"), b"1").expect("write");
        std::fs::create_dir_all(root.join("i18n")).expect("mkdir i18n");
        std::fs::write(root.join("i18n/en.json"), b"{}").expect("write");

        // HTML entry page: 200 carries no-cache.
        let mut res = Response::new();
        serve(&Request::new(), &mut res, "login.html", Some(&p)).await;
        assert_eq!(res.status_code, Some(StatusCode::OK));
        assert_eq!(
            res.headers()
                .get(CACHE_CONTROL)
                .and_then(|v| v.to_str().ok()),
            Some("no-cache"),
            "HTML entry page must be revalidated, not served stale"
        );

        // The 304 revalidation must carry it too, so the browser keeps the
        // directive across reloads.
        let etag = res
            .headers()
            .get(ETAG)
            .expect("disk etag")
            .to_str()
            .expect("ascii")
            .to_string();
        let mut req = Request::new();
        req.headers_mut()
            .insert(IF_NONE_MATCH, etag.parse().unwrap());
        let mut res = Response::new();
        serve(&req, &mut res, "login.html", Some(&p)).await;
        assert_eq!(res.status_code, Some(StatusCode::NOT_MODIFIED));
        assert_eq!(
            res.headers()
                .get(CACHE_CONTROL)
                .and_then(|v| v.to_str().ok()),
            Some("no-cache"),
            "304 revalidation must carry no-cache"
        );

        // Mutable slot files: no-cache as well — unhashed and editable, so
        // theme/locale iteration must revalidate.
        for slot in ["brand.css", "i18n/en.json"] {
            let mut res = Response::new();
            serve(&Request::new(), &mut res, slot, Some(&p)).await;
            assert_eq!(res.status_code, Some(StatusCode::OK), "{slot}");
            assert_eq!(
                res.headers()
                    .get(CACHE_CONTROL)
                    .and_then(|v| v.to_str().ok()),
                Some("no-cache"),
                "slot file {slot} must revalidate"
            );
        }

        // A hashed static asset is not a slot: no Cache-Control, so the
        // browser keeps caching it.
        let mut res = Response::new();
        serve(&Request::new(), &mut res, "app.js", Some(&p)).await;
        assert_eq!(res.status_code, Some(StatusCode::OK));
        assert!(
            res.headers().get(CACHE_CONTROL).is_none(),
            "non-HTML assets must not get no-cache"
        );
    }

    /// Orphan-subdir detection (#11(b)): dirs matching no registered domain
    /// id are named (sorted), hidden dirs and files are skipped, a missing
    /// root yields nothing. Detection is a pure function — boot WARNS with
    /// its output, never fails.
    #[test]
    fn orphan_subdirs_flags_unmatched_dirs_only() {
        let dir = tempfile::tempdir().expect("tempdir");
        let root = dir.path();
        std::fs::create_dir_all(root.join("app.test")).expect("mkdir"); // matches
        std::fs::create_dir_all(root.join("typo.test")).expect("mkdir"); // no such domain
        std::fs::create_dir_all(root.join(".git")).expect("mkdir"); // hidden: tooling
        std::fs::create_dir_all(root.join("i18n")).expect("mkdir"); // reserved slot
        std::fs::write(root.join("brand.css"), b"").expect("write"); // not a dir
        let ids = vec!["app.test".to_string()];
        assert_eq!(
            orphan_subdirs(root, &ids),
            vec!["typo.test".to_string()],
            "sorted, dirs only, hidden skipped, files never orphans"
        );
        // NOTE: a case-mismatch orphan (`App.Test` vs `app.test`) is only
        // observable on case-SENSITIVE filesystems (the Linux/Docker deploy
        // target); on case-insensitive dev filesystems the OS resolves the
        // variant name itself, so nothing is inert and nothing warns. The
        // fixture above cannot even create both names — detection is exact
        // string equality either way.
        // A missing root yields no orphans — check_drift warns about that.
        assert!(orphan_subdirs(&root.join("nope"), &ids).is_empty());
    }
}
