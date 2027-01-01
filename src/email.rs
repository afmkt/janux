use crate::cache::EphemCache;
use crate::db::AuthType;
use crate::db::JwtVerify;
use crate::db::Tenant;
use crate::server::ServerState;
use crate::user::User;
use crate::utils::{ApiProblem, ApiResponse, Page};

use crate::mailer::{MailCommon, Mailer, TenantMailConfig, build_mailer};
use crate::pages::{Assets, DomainPages};
use crate::tenant::TenantRecord;
use crate::utils::extract;
use anyhow::Result;
use dashmap::mapref::one::RefMut;
use salvo::prelude::*;
use serde::{Deserialize, Serialize};
use serde_json::{Map as JsonMap, Value as JsonValue};
use std::collections::BTreeMap;
use std::sync::LazyLock;
use tera::Tera;
use toasty::*;
use url::Url;

#[derive(Debug, toasty::Model, Clone)]
pub struct Email {
    #[key]
    #[index]
    pub tenant_id: String,
    #[key]
    pub id: String,

    #[index]
    pub user_id: uuid::Uuid,

    /// Whether ownership of the address was ever proven to this IdP: a
    /// magic-link ceremony completed here, or an upstream IdP asserted
    /// `email_verified` during social provisioning. SCIM/admin-provisioned
    /// addresses start `false`. `/userinfo` reports this value verbatim as
    /// the `email_verified` claim (M3) — RPs doing email-based account
    /// linking must not see `true` for an address nobody proved control of.
    pub verified: bool,

    #[auto]
    pub created_at: jiff::Timestamp,
    #[auto]
    pub updated_at: jiff::Timestamp,

    #[belongs_to(key = user_id, references = id)]
    pub user: Deferred<User>,

    #[belongs_to(key = tenant_id, references = id)]
    pub tenant_record: Deferred<TenantRecord>,
}

/// Module-level cache for magic link login (token -> username).
pub static MLINK_CACHE: LazyLock<EphemCache<String, String>> =
    LazyLock::new(|| EphemCache::new("magic_link_tokens", Some(900)));

impl Tenant {
    /// Credential-first nameless signup (G-99 + D1): provisions a nameless
    /// identity within this ceremony, then attaches the address the completed
    /// magic-link ceremony just proved. All-or-nothing: if the attach fails
    /// (e.g. the address was claimed by another user between `request` and
    /// `verify`), the just-created user is rolled back so the address is not
    /// burned by an orphan row.
    #[allow(dead_code)] // wired into email/verify in 2b-i.2
    pub async fn signup_user_email_nameless(&mut self, email: &str) -> Result<User> {
        let user = self.signup_provision_nameless().await?;
        if let Err(e) = self.email_create_for_user(user.id, email, true).await {
            // System-initiated rollback — the caller's gate does not apply.
            self.user_delete_by_id(&crate::role::Caller::Bootstrap, user.id)
                .await
                .ok();
            return Err(e);
        }
        Ok(user)
    }

    /// Credential-first nameless signin: the address must already belong to an
    /// account. Resolve its owner and converge the row to verified (the
    /// completed ceremony is a fresh proof of ownership). Nothing is attached
    /// and no name is compared — the credential is the identity.
    #[allow(dead_code)] // wired into email/verify in 2b-i.2
    pub async fn signin_user_email_nameless(&mut self, email: &str) -> Result<User> {
        let user = self.user_by_email(email).await?;
        self.email_mark_verified_for(user.id, email).await?;
        Ok(user)
    }

    /// Test fixture: list one user's addresses by external join key (or every
    /// address in the tenant with `None`). Production paths hold the user
    /// already and call [`all_emails_for_user`](Self::all_emails_for_user) —
    /// credential-first (D1): there is no name-keyed listing in the product.
    #[cfg(all(test, janux_internal_tests))]
    #[allow(dead_code)] // fixture: not exercised by every target's tests
    pub async fn all_emails(&mut self, username: Option<&str>) -> Result<Vec<Email>> {
        if let Some(user_name) = username {
            let user = self.user(user_name).await?;
            self.all_emails_for_user(user.id).await
        } else {
            // Shared-DB scoping: an unscoped `Email::all()` lists every
            // tenant's addresses from the one shared database.
            Email::filter(Email::fields().tenant_id().eq(&self.name))
                .exec(&mut self.database)
                .await
                .map_err(Into::into)
        }
    }

    /// UUID-keyed core (credential-first): lists one user's addresses by id —
    /// no name resolution, so a nameless account lists too.
    pub async fn all_emails_for_user(&mut self, user_id: uuid::Uuid) -> Result<Vec<Email>> {
        Email::filter(Email::fields().user_id().eq(user_id))
            .exec(&mut self.database)
            .await
            .map_err(Into::into)
    }

    /// Test fixture: paginated email list by external join key (or every
    /// user with `None`) — the list-API sibling of [`all_emails`]. Production
    /// callers hold the user and call [`emails_page_for_user`](Self::emails_page_for_user).
    #[cfg(all(test, janux_internal_tests))]
    #[allow(dead_code)] // fixture: not exercised by every target's tests
    pub async fn emails_page(
        &mut self,
        user: Option<&str>,
        limit: usize,
        offset: usize,
    ) -> Result<Page<Email>> {
        match user {
            Some(name) => {
                let uid = self.user(name).await?.id;
                self.emails_page_for_user(uid, limit, offset).await
            }
            None => {
                // Shared-DB scoping: never list every tenant's emails.
                let (fetch, offset) = crate::utils::page_bounds(limit, offset);
                let rows = Email::filter(Email::fields().tenant_id().eq(&self.name))
                    .order_by(Email::fields().id().asc())
                    .limit(fetch)
                    .offset(offset)
                    .exec(&mut self.database)
                    .await
                    .map_err::<anyhow::Error, _>(Into::into)?;
                Ok(Page::from_rows(rows, limit, offset))
            }
        }
    }

    /// UUID-keyed core (credential-first): pages one user's emails by id —
    /// no name resolution, so a nameless account lists too.
    pub async fn emails_page_for_user(
        &mut self,
        user_id: uuid::Uuid,
        limit: usize,
        offset: usize,
    ) -> Result<Page<Email>> {
        let (fetch, offset) = crate::utils::page_bounds(limit, offset);
        let rows = Email::filter(Email::fields().user_id().eq(user_id))
            .order_by(Email::fields().id().asc())
            .limit(fetch)
            .offset(offset)
            .exec(&mut self.database)
            .await
            .map_err::<anyhow::Error, _>(Into::into)?;
        Ok(Page::from_rows(rows, limit, offset))
    }

    /// Attach an email WITHOUT an ownership proof (SCIM/admin provisioning).
    /// The row starts unverified, so `/userinfo` reports
    /// `email_verified: false` for it (M3). Re-attaching an address the same
    /// user already owns is an idempotent no-op — it never downgrades a
    /// verified row.
    #[cfg(all(test, janux_internal_tests))]
    #[allow(dead_code)] // fixture: not exercised by every target's tests
    pub async fn email_create(&mut self, user_name: &str, email: &str) -> Result<()> {
        self.email_create_inner(user_name, email, false).await
    }

    /// Attach an email AFTER ownership was proven — a completed magic-link
    /// ceremony here, or an upstream IdP that asserted `email_verified`
    /// during social provisioning. Re-attaching an address the same user
    /// already owns UPGRADES it to verified: the self-service convergence
    /// path for SCIM-provisioned and pre-M3 legacy rows.
    #[cfg(all(test, janux_internal_tests))]
    #[allow(dead_code)] // fixture: not exercised by every target's tests
    pub async fn email_create_verified(&mut self, user_name: &str, email: &str) -> Result<()> {
        self.email_create_inner(user_name, email, true).await
    }

    #[cfg(all(test, janux_internal_tests))]
    #[allow(dead_code)] // fixture: not exercised by every target's tests
    async fn email_create_inner(
        &mut self,
        user_name: &str,
        email: &str,
        verified: bool,
    ) -> Result<()> {
        // Test fixture: resolve by external join key, then attach by id.
        let user = self.user(user_name).await?;
        self.email_create_for_user(user.id, email, verified).await
    }

    /// UUID-keyed core (credential-first): attaches an email to the user with
    /// the given id. Delegates to the email funnel ([`Tenant::funnel_upsert_email`],
    /// provision.rs) — the single choke point where every attach path (signup,
    /// add flow, admin vouch, social provisioning, SCIM) agrees on ONE spelling
    /// per mailbox (G-105: ASCII case-fold and trim — the ceremony already
    /// proved deliverability, so there is no syntax policing) AND emits the
    /// outbound-provisioning event. Nameless signup passes a freshly-provisioned
    /// identity's id directly, with no name to resolve.
    pub async fn email_create_for_user(
        &mut self,
        user_id: uuid::Uuid,
        email: &str,
        verified: bool,
    ) -> Result<()> {
        self.funnel_upsert_email(user_id, email, verified).await
    }

    /// Flip an existing row to verified. Update-only: a missing row is a
    /// no-op, so this can never attach an address nobody owns. Called when a
    /// magic-link signin proves ownership of an already-attached address —
    /// legacy and SCIM-provisioned rows converge to verified on the next
    /// successful ceremony (M3).
    ///
    /// Non-owner-scoped convenience over the funnel; production callers use
    /// [`email_mark_verified_for`] (the ceremony knows the session's user),
    /// so this is fixture-only now — same gating as [`user_create`].
    #[cfg(all(test, janux_internal_tests))]
    #[allow(dead_code)]
    pub async fn email_mark_verified(&mut self, email: &str) -> Result<()> {
        // Funnel (provision.rs): the only writer of `Email.verified`. The
        // G-105 fold and the no-op-on-already-verified guard live there.
        self.funnel_update_email_verified(email).await
    }

    /// Owner-scoped variant of [`email_mark_verified`]: flips the row only
    /// when `user_id` owns it. Used where a third-party assertion (an
    /// upstream IdP's `email_verified` on a repeat social login) re-attests
    /// an address — the attestation applies to the account that logged in,
    /// never to another user's row holding the same address (M3).
    pub async fn email_mark_verified_for(
        &mut self,
        user_id: uuid::Uuid,
        email: &str,
    ) -> Result<()> {
        // Funnel (provision.rs): owner-scoped verified flip.
        self.funnel_update_email_verified_for(user_id, email).await
    }
    #[cfg(all(test, janux_internal_tests))]
    #[allow(dead_code)] // fixture: not exercised by every target's tests
    pub async fn email_delete(&mut self, user_name: &str, email: &str) -> Result<()> {
        let user = self.user(user_name).await?;
        // Funnel (provision.rs): the only writer of Email row removal.
        self.funnel_delete_email(user.id, email).await
    }

    /// UUID-keyed delete (credential-first): removes the row only when
    /// `user_id` owns it — the rollback path for a failed social provisioning
    /// never touches another user's address, and works for nameless accounts.
    pub async fn email_delete_for_user(&mut self, user_id: uuid::Uuid, email: &str) -> Result<()> {
        // Funnel (provision.rs): owner-scoped removal.
        self.funnel_delete_email(user_id, email).await
    }
}

#[derive(Deserialize, Serialize, Debug, ToSchema)]
struct ReqRequest {
    email: String,
    /// Return context parked on the login page: an in-flight OIDC
    /// `/authorize` (client_id + state) or a plain same-origin redirect.
    /// Embedded in the emailed link so the magic-link round-trip can resume
    /// it after verify — safe because resume/redirect targets are validated
    /// server-side (parked authorize) or same-origin-checked client-side.
    #[serde(default)]
    client_id: Option<String>,
    #[serde(default)]
    state: Option<String>,
    #[serde(default)]
    redirect_uri: Option<String>,
    /// The SPA's active locale (#6): request-time only, validated against
    /// the locale index (file presence), never persisted. Absent =
    /// `Accept-Language` fallback, then `en`.
    #[serde(default)]
    lang: Option<String>,
    /// ALTCHA proof-of-work payload (base64 `{challenge, solution}` JSON),
    /// required when the tenant has `captcha_enabled`. This endpoint serves
    /// sign-in AND sign-up (the address decides), so the one check gates
    /// both: sign-up always proves a human, and the email-link sign-in can
    /// no longer be used as a flooding tool. See `crate::captcha`.
    #[serde(default)]
    captcha: Option<String>,
}

#[derive(Deserialize, Debug, ToSchema)]
struct VerifyRequest {
    token: String,
    cookie: Option<String>,
    /// Requested session lifetime in seconds (G-90), clamped to the
    /// 15-minute ceiling — a caller may shorten its session, never
    /// lengthen it. Omitted → 15 minutes.
    #[serde(default)]
    lifetime: Option<i64>,
}

/// Payload of the 15-minute magic-link JWT. A struct (not a bare `String`)
/// because the claim's `data` field is `#[serde(flatten)]`, which can only
/// serialize maps.
///
/// `signup` fixes the ceremony mode at `request` time: `verify`
/// enforces the recorded mode instead of re-deriving it from DB state that
/// may have changed during the token's lifetime. Tokens minted before this
/// field existed deserialize with `signup = false` — signin-only — which
/// fails closed for the old signup-attach attack.
#[derive(Serialize, Deserialize, Clone, Debug)]
struct MagicLinkData {
    email: String,
    #[serde(default)]
    signup: bool,
}

#[derive(Deserialize, Serialize, Debug, ToSchema)]
struct EmailResponse {
    ok: bool,
    code: u16,
    msg: String,
    jwt: Option<String>,
}

/// The brand context for one send: `--janux-*` literal tokens scanned from
/// the domain-resolved `brand.css` (the generic scan that keeps pages and
/// email on ONE knob — docs/frontend-customization.md, Brand model) plus identity
/// from the resolved `brand.json`. Seeded with the neutral defaults so the
/// shipped template renders standalone with no brand files at all; scanned
/// tokens override the seeds.
#[derive(Debug, Clone, Default)]
pub struct BrandContext {
    tokens: BTreeMap<String, String>,
    name: Option<String>,
    logo: Option<String>,
}

impl BrandContext {
    /// Neutral defaults — the values the shipped template hardcodes, seeded
    /// server-side so templates carry bare `{{ brand.* }}` references. (Tera
    /// `default(value="…")` literals would collide with the double quotes of
    /// an HTML style attribute; the seed keeps the fallback in one place.)
    fn seeded() -> Self {
        let mut tokens = BTreeMap::new();
        tokens.insert("primary".into(), "#be4bdb".into());
        tokens.insert("on_primary".into(), "#ffffff".into());
        tokens.insert(
            "font".into(),
            "-apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, Helvetica, Arial, sans-serif"
                .into(),
        );
        BrandContext {
            tokens,
            name: Some("Janux".into()),
            logo: None,
        }
    }
}

/// Scan a stylesheet for `--janux-*` declarations. Literal-only contract:
/// values containing parentheses (`var()`, `color-mix()`, …) are computed,
/// not literal, and no email client consumes them — skipped. Kebab-case
/// names become snake_case Tera keys (`--janux-on-primary` → `on_primary`).
fn scan_janux_tokens(css: &str, into: &mut BTreeMap<String, String>) {
    for line in css.lines() {
        let line = line.trim();
        let Some(rest) = line.strip_prefix("--janux-") else {
            continue;
        };
        let Some((name, value)) = rest.split_once(':') else {
            continue;
        };
        let value = value.trim().trim_end_matches(';').trim();
        if value.is_empty() || value.contains('(') {
            continue;
        }
        let key = name.trim().replace('-', "_");
        if !key.is_empty() {
            into.insert(key, value.to_string());
        }
    }
}

/// Bundled-default fallbacks for a chain read: the frontend embed serves the
/// shipped slot defaults (`brand.css`, `brand.json`, `i18n/*.json`) AND the
/// shipped email template (`email-template.html`) — one embed for every slot, the
/// frontend dist copied verbatim from `frontend/public/` at build time.
fn embedded_slots(rel: &str) -> Vec<Vec<u8>> {
    Assets::get(rel)
        .map(|f| vec![f.data.into_owned()])
        .unwrap_or_default()
}

/// Resolve the brand for one domain: `brand.css` (token scan) and `brand.json`
/// (name/logo) through the override chain — domain subdir, tenant root, then
/// the shipped defaults.
fn resolve_brand(pages: Option<&DomainPages>) -> BrandContext {
    let mut ctx = BrandContext::seeded();
    if let Some(css) = crate::pages::read_chain(pages, "brand.css", &embedded_slots("brand.css")) {
        scan_janux_tokens(&String::from_utf8_lossy(&css), &mut ctx.tokens);
    }
    if let Some(json) = crate::pages::read_chain(pages, "brand.json", &embedded_slots("brand.json"))
        && let Ok(JsonValue::Object(map)) = serde_json::from_slice::<JsonValue>(&json)
    {
        if let Some(JsonValue::String(name)) = map.get("name") {
            ctx.name = Some(name.clone());
        }
        if let Some(JsonValue::String(logo)) = map.get("logo") {
            ctx.logo = Some(logo.clone());
        }
    }
    ctx
}

/// Resolve the email template for `lang`: the configured `template` name
/// goes through the SAME chain as every other slot — domain subdir, tenant
/// root, embedded — per candidate name: the language VARIANT
/// (`email-template.de.html` from an `email-template.html` base), the base name, and finally
/// the embedded `email-template.html` as the last-resort default. Language variants
/// are whole-template forks: email copy is markup-bound
/// ("…expire in `<strong>15 minutes</strong>`…"), so unlike UI strings it is
/// not extracted into flat locale keys (docs/frontend-customization.md, #6). The old
/// disk-first read (cwd-relative or absolute path, ahead of the chain) is
/// gone: one loading path for pages and templates, and a configured name is
/// now either an override-tree file or the embedded default — never an
/// arbitrary disk location.
fn read_template_lang(base: &str, lang: &str, pages: Option<&DomainPages>) -> Option<String> {
    let stem = base.strip_suffix(".html").unwrap_or(base);
    let mut names: Vec<String> = Vec::new();
    if lang != "en" {
        names.push(format!("{stem}.{lang}.html"));
    }
    names.push(base.to_string());
    if !names.iter().any(|n| n == "email-template.html") {
        names.push("email-template.html".to_string());
    }
    for name in &names {
        if let Some(data) = crate::pages::read_chain(pages, name, &embedded_slots(name))
            && let Ok(content) = String::from_utf8(data)
        {
            return Some(content);
        }
    }
    None
}

/// Boot-time validation (#7): parse whatever `base` resolves to with Tera —
/// a SYNTAX error fails the boot fail-closed, exactly like `cookie_scope`.
/// An unresolvable name is not an error (the chain's last-resort embedded
/// `email-template.html` always resolves); the missing-`{{ link }}` check is
/// send-time and WARNS instead — a heuristic must not brick a boot.
pub fn validate_template(base: &str, pages: Option<&DomainPages>) -> Result<()> {
    let Some(html) = read_template_lang(base, "en", pages) else {
        return Ok(());
    };
    let mut tera = Tera::new();
    // P2-15: the `.html` name turns Tera's autoescape ON (it keys off the
    // template name) — the old bare "email" name rendered raw.
    tera.add_raw_template("email.html", &html)?;
    Ok(())
}

/// The first tag of an `Accept-Language` header — quality-suffix-free and
/// lowercased: the fallback signal when the request carries no `lang`.
fn first_accept_language_tag(header: Option<&str>) -> Option<String> {
    let tag = header?.split(',').next()?.split(';').next()?.trim();
    if tag.is_empty() {
        None
    } else {
        Some(tag.to_lowercase())
    }
}

/// The effective email language (#6, derived from the settled UI side): the
/// request's explicit `lang` (the SPA sends its active locale) first, the
/// browser's `Accept-Language` first tag as fallback — each matched against
/// the SAME availability source as the UI dropdown (`pages::locale_index`:
/// file presence), with language-subtag granularity; the CANONICAL file tag
/// is returned (template variants name after the file: `de`, not `de-DE`).
/// Unknown tags fall through to the next candidate, then to `en`. Nothing is
/// persisted: the signal lives only in this request.
fn resolve_lang(
    explicit: Option<&str>,
    accept_language: Option<&str>,
    pages: Option<&DomainPages>,
) -> String {
    let available = crate::pages::locale_index(pages);
    let candidates = [
        explicit.map(str::to_lowercase),
        first_accept_language_tag(accept_language),
    ];
    for tag in candidates.into_iter().flatten().filter(|t| !t.is_empty()) {
        let lang = tag.split('-').next().unwrap_or("");
        if let Some(hit) = available
            .iter()
            .find(|a| a.as_str() == tag.as_str() || a.split('-').next().unwrap_or("") == lang)
        {
            return hit.clone();
        }
    }
    "en".to_string()
}

/// Subjects are FLAT strings — they live in the locale files
/// (`email.subjectLogin` / `email.subjectConfirm`), resolved through the
/// same chain as the UI copy and seeded from the shipped `en.json`; the
/// hardcoded defaults are the last resort. (Markup-bound body copy travels
/// with the template variant instead — see [`read_template_lang`].)
fn email_subject(lang: &str, pages: Option<&DomainPages>, confirm: bool) -> String {
    let key = if confirm {
        "email.subjectConfirm"
    } else {
        "email.subjectLogin"
    };
    let fallback = if confirm {
        "Confirm your email"
    } else {
        "Janux login"
    };
    for lng in [lang, "en"] {
        let rel = format!("i18n/{lng}.json");
        if let Some(json) = crate::pages::read_chain(pages, &rel, &embedded_slots(&rel))
            && let Ok(JsonValue::Object(map)) = serde_json::from_slice::<JsonValue>(&json)
            && let Some(JsonValue::String(s)) = map.get(key)
        {
            return s.clone();
        }
    }
    fallback.to_string()
}

fn render_email(
    cfg: &MailCommon,
    to: &str,
    subject: &str,
    link: &str,
    template: &str,
    brand: &BrandContext,
) -> anyhow::Result<String> {
    let mut tera = Tera::new();
    // P2-15: `.html` name → Tera autoescape ON (the bare "email" name
    // rendered interpolations RAW — a hostile/typo'd recipient address or
    // brand token could inject markup into the rendered email). Every
    // interpolation in the shipped template sits in an HTML text/attribute
    // context, where escaping is the correct encoding.
    tera.add_raw_template("email.html", template)?;

    let mut context = tera::Context::new();
    context.insert("link", link);
    context.insert("subject", subject);
    context.insert("from", &cfg.from);
    context.insert("to", to);

    // Brand object: scanned --janux-* tokens + identity. The logo becomes an
    // ABSOLUTE url (email clients never resolve relative paths), derived from
    // the ceremony link's authority.
    let mut brand_obj = JsonMap::new();
    for (key, value) in &brand.tokens {
        brand_obj.insert(key.clone(), JsonValue::String(value.clone()));
    }
    if let Some(name) = &brand.name {
        brand_obj.insert("name".into(), JsonValue::String(name.clone()));
    }
    if let Some(logo) = &brand.logo
        && let Ok(url) = Url::parse(link)
        && let Some(host) = url.host_str()
    {
        let scheme = url.scheme();
        let authority = match url.port() {
            Some(port) => format!("{host}:{port}"),
            None => host.to_string(),
        };
        let path = if logo.starts_with('/') {
            logo.clone()
        } else {
            format!("/{logo}")
        };
        brand_obj.insert(
            "logo_url".into(),
            JsonValue::String(format!("{scheme}://{authority}{path}")),
        );
    }
    context.insert("brand", &JsonValue::Object(brand_obj));

    let html = tera.render("email.html", &context)?;
    // #7: a magic-link email WITHOUT the link is useless — the template
    // dropped the link variable (or renders it inside a branch the ceremony
    // context didn't take). Send anyway (refusing would change behavior on
    // a heuristic), but make it loud instead of silent.
    if !html.contains(link) {
        tracing::warn!(
            "rendered email template does not contain the magic link — \
             recipients would get a link-less email; check the template \
             references the link variable"
        );
    }
    Ok(html)
}

/// Return context the magic link carries through the email hop.
#[derive(Default)]
struct MagicLinkContext<'a> {
    client_id: Option<&'a str>,
    state: Option<&'a str>,
    redirect_uri: Option<&'a str>,
    /// Marks the link's ceremony for the landing page: `Some("add")` tells
    /// the hosted SPA to complete an email-ADD verification (session-gated
    /// `email/add/verify`) instead of a login (G-162: without it the SPA
    /// had no way to tell the two link kinds apart).
    flow: Option<&'a str>,
}

/// Build the magic link: the ceremony token plus the login page's parked
/// return context, so the round-trip can resume a parked `/authorize` or
/// same-origin redirect after verify. Credential-first (D10): no username
/// and no email in the URL — `email` rides along only for the email-add
/// ceremony, which is session-gated and carries the address being added.
fn build_magic_link(
    verify_url: &str,
    issuer: &str,
    token: &str,
    email: Option<&str>,
    ctx: MagicLinkContext<'_>,
) -> Result<Url, url::ParseError> {
    let template = Url::parse(verify_url)?;
    // The ceremony is domain-bound end to end: the token parks under
    // `{domain}:{token}`, the JWT carries `iss = <issuer>`, is signed with
    // that domain's key, and the session cookie verify mints is host-only.
    // A link landing on a host other than the one the request came from
    // fails verify with a bare "Unauthorized" (cache miss) even though the
    // token is valid — so the landing ORIGIN follows the request's issuer
    // and only the configured landing PATH is kept. An empty issuer (host
    // not resolvable) falls back to the configured URL untouched.
    let mut link = if issuer.is_empty() {
        template
    } else {
        let origin = Url::parse(issuer)?;
        let host = origin.host_str().ok_or(url::ParseError::EmptyHost)?;
        let port = origin.port().map(|p| format!(":{p}")).unwrap_or_default();
        let mut url = format!("{}://{}{}{}", origin.scheme(), host, port, template.path());
        if let Some(query) = template.query() {
            url.push('?');
            url.push_str(query);
        }
        Url::parse(&url)?
    };
    let mut q = link.query_pairs_mut();
    // Credential-first (D10): the login link is TOKEN-ONLY — no username, no
    // email in the URL (they leaked into every proxy log and browser history).
    // `email` stays Optional for the session-gated email-add ceremony, which
    // still carries the address being added; login passes `None`.
    q.append_pair("token", token);
    if let Some(e) = email {
        q.append_pair("email", e);
    }
    if let Some(v) = ctx.client_id {
        q.append_pair("client_id", v);
    }
    if let Some(v) = ctx.state {
        q.append_pair("state", v);
    }
    if let Some(v) = ctx.redirect_uri {
        q.append_pair("redirect_uri", v);
    }
    if let Some(v) = ctx.flow {
        q.append_pair("flow", v);
    }
    drop(q);
    Ok(link)
}

/// Phase 1 of the magic-link ceremony — runs WHILE the tenant guard is
/// held: mint the ceremony JWT, build the mailer from the boot-resolved
/// backend config, render the link and the email body. Local-only, no
/// network. Returns everything phase 2 needs; the verify cache maps the
/// token to the email (credential-first — there is no username).
#[allow(clippy::too_many_arguments)]
async fn prepare_magic_link<'a>(
    tenant: &mut RefMut<'a, String, Tenant>,
    issuer: &str,
    domain: &str,
    email: String,
    signup: bool,
    ctx: MagicLinkContext<'_>,
    mail: Option<&TenantMailConfig>,
    lang: &str,
    pages: Option<&DomainPages>,
) -> Result<(String, Box<dyn Mailer>, String, String), String> {
    // Credential-first: the ceremony JWT's `sub` is the email — the credential
    // being authenticated — not a stored name. The magic-link URL is
    // token-only (D10); verify resolves the owner from the address.
    let token = tenant
        .jwt_authenticate(
            issuer,
            domain,
            &email,
            &MagicLinkData {
                email: email.clone(),
                signup,
            },
            15,
        )
        .await
        .map_err(|_| "Fail to issue JWT".to_string())?;
    let subject = email_subject(lang, pages, false);
    // D2/D3/Q1: the driver config is prepared HERE — the `{domain}` sender
    // template is derived, and a zonemail config referencing a labelled key
    // resolves it (live → token, expired → rotated in place, dead label →
    // the ceremony fails loudly; no silent mail degradation).
    let mail_cfg = crate::mailer::prepare_mail_config(tenant, mail, domain).await?;
    let mailer = mail_cfg
        .as_ref()
        .and_then(build_mailer)
        .ok_or("No mail backend configured (set [seed.resend], [seed.zonemail], or [seed.smtp])")?;
    let link = build_magic_link(
        mailer.common().verify_url.as_str(),
        issuer,
        token.as_str(),
        None,
        ctx,
    )
    .map_err(|e| format!("Invalid verify_url in email config: {e}"))?;
    let brand = resolve_brand(pages);
    let template = read_template_lang(mailer.common().template.as_str(), lang, pages).ok_or(
        "No email template resolvable — check the `template` config and the embedded email-template.html",
    )?;
    let content = render_email(
        mailer.common(),
        &email,
        &subject,
        link.as_str(),
        &template,
        &brand,
    )
    .map_err(|e| format!("Failed to render email: {e}"))?;
    Ok((token, mailer, subject, content))
}

/// Phase 2 — runs AFTER the tenant guard is dropped (H6): the mail network
/// hop must not pin the tenant's `DashMap` write guard and stall every other
/// caller for the domain. On success, parks the token → email mapping
/// `verify` consumes (credential-first: the cached value is the ceremony's
/// `sub`, the address itself — there is no username to resolve).
#[allow(clippy::too_many_arguments)]
async fn dispatch_magic_link(
    domain: &str,
    email: &str,
    token: &str,
    mailer: &dyn Mailer,
    subject: &str,
    content: &str,
) -> Result<(), String> {
    if let Err(e) = mailer.send(email, subject, content).await {
        // Keep a stable prefix but attach the backend's cause so a
        // misconfiguration (e.g. an unverified `from` domain) is not lost.
        return Err(format!("Fail to send email: {e:#}"));
    }
    MLINK_CACHE
        .insert(format!("{}:{}", domain, token), email.to_string())
        .await
        .ok();
    Ok(())
}

#[endpoint(
    summary = "Request Magic Link",
    request_body = ReqRequest,
    responses(
        (status_code = 200, description = "Success", body = EmailResponse),
        (status_code = 401, description = "Failed", body = EmailResponse),
        (status_code = 429, description = "Per-recipient dispatch budget exhausted", body = EmailResponse)
    )
)]

pub async fn request(req: &mut Request, depot: &mut Depot, res: &mut Response) {
    let mut err_msg: String = String::new();
    // ServerState may not be available if affix_state hasn't injected it yet (e.g.,
    // during server startup). Skip email processing gracefully.
    let state = match depot.get_typed::<ServerState>() {
        Ok(s) => s,
        Err(_) => return, // Can't process without ServerState; no valid response to send.
    };
    let domain = crate::utils::get_domain(req, state)
        .unwrap_or("")
        .to_string();
    let issuer = crate::utils::get_issuer(req, state).unwrap_or_default();
    // Override dirs for the resolved domain: the email slots (template,
    // brand.css, brand.json) resolve through the same chain as the pages.
    let pages = state
        .pages_dirs
        .get(domain.as_str())
        .map(|r| r.value().clone());
    if let Some(req_request) = extract::<ReqRequest>(req, None).await {
        // CAPTCHA gate (tenant opt-in): read the flag under a short tenant
        // guard, then verify the payload with NO guard held — the PoW
        // re-derivation is CPU work and must not pin the tenant's write
        // guard (the H6 discipline). Runs BEFORE the per-recipient throttle
        // so a rejected captcha consumes no dispatch budget. The endpoint
        // serves sign-in AND sign-up (the address decides), so this one
        // check gates both modes.
        let captcha_required = match state.storage.tenant_by_domain(domain.as_ref()) {
            Some(mut tenant) => crate::captcha::required(&mut tenant).await,
            None => false,
        };
        if captcha_required && let Err(e) = crate::captcha::verify(req_request.captcha.as_deref()).await {
            res.status_code(StatusCode::BAD_REQUEST);
            res.render(Json(EmailResponse {
                ok: false,
                code: StatusCode::BAD_REQUEST.as_u16(),
                msg: e,
                jwt: None,
            }));
            return;
        }
        let email_ident = req_request.email.to_lowercase();
        if !crate::utils::send_throttle_allows(&format!("{domain}|email:{email_ident}"), 3)
            .await
        {
            res.status_code(StatusCode::TOO_MANY_REQUESTS);
            res.render(Json(EmailResponse {
                ok: false,
                code: StatusCode::TOO_MANY_REQUESTS.as_u16(),
                msg: "Too many requests".to_string(),
                jwt: None,
            }));
            return;
        }
        // M-9 day budgets: the per-recipient ceiling (mail flooding per
        // address) and the per-tenant ceiling (the aggregate fraud cap —
        // keyed by TENANT via the domain→tenant router). Refused sends
        // consume no budget; a missing router mapping fails CLOSED (the
        // per-recipient ceiling alone never justifies burning mail quota).
        let tenant_name = state
            .storage
            .router
            .get(domain.as_str())
            .map(|g| g.value().clone());
        let daily_ok =
            crate::utils::send_daily_allows(domain.as_str(), "email", &email_ident, crate::utils::EMAIL_PER_DAY)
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
            res.render(Json(EmailResponse {
                ok: false,
                code: StatusCode::TOO_MANY_REQUESTS.as_u16(),
                msg: "Too many requests".to_string(),
                jwt: None,
            }));
            return;
        }
        // H-7(a): the magic link's return context must reference a LIVE
        // parked /authorize entry whose client matches — a link can never
        // carry a fabricated, stale, or mismatched client_id/state into the
        // post-login resume. Without this, an attacker parks their own
        // /authorize (their client + redirect_uri), reads the server-random
        // `state`, and embeds it in a magic link requested for a victim; the
        // victim's fresh session would then resume the ATTACKER's parked flow.
        // (The resume-time bind cookie — H-7(b) — is the hard stop; this keeps
        // the context honest at request time too.) Only enforced when a
        // context is present; a plain login (no client_id/state) is unaffected.
        if req_request.client_id.is_some() || req_request.state.is_some() {
            let context_problem = match (
                req_request.client_id.as_deref(),
                req_request.state.as_deref(),
            ) {
                (Some(cid), Some(st)) => {
                    let entry = crate::oidc::OIDC_AUTH_PENDING_CACHE
                        .get(&format!("auth_pending:{st}"))
                        .await;
                    match entry {
                        None => Some("unknown or expired authorization state".to_string()),
                        Some(e) if e["client_id"].as_str() != Some(cid) => Some(
                            "client_id does not match the parked authorization state".to_string(),
                        ),
                        Some(_) => None,
                    }
                }
                // Partial context (client_id without state, or vice versa) is
                // useless for a resume and suspicious — fail closed.
                _ => Some("incomplete authorization context".to_string()),
            };
            if let Some(msg) = context_problem {
                res.status_code(StatusCode::BAD_REQUEST);
                res.render(Json(EmailResponse {
                    ok: false,
                    code: StatusCode::BAD_REQUEST.as_u16(),
                    msg,
                    jwt: None,
                }));
                return;
            }
        }
        // DB-backed mail config (D2: domain → tenant → driver row, with
        // the instance default as fallback), resolved before the tenant
        // guard is taken (an owned clone — no borrow crosses the guard).
        let mail_cfg = state.mail_config(domain.as_str()).await;
        // #6: request-time language signal — the SPA's active locale,
        // Accept-Language fallback, validated against the locale index.
        let lang = resolve_lang(
            req_request.lang.as_deref(),
            req.headers()
                .get("accept-language")
                .and_then(|v| v.to_str().ok()),
            pages.as_ref(),
        );
        if req_request.email.trim().is_empty() {
            // Credential-first: the address IS the identity, so an empty one
            // is the only invalid input left (the old empty-username gate is
            // gone) — fail closed rather than mail a link to nowhere.
            err_msg = "Empty email".to_string();
        } else if let Some(mut tenant) = state.storage.tenant_by_domain(domain.as_ref()) {
            // carry the login page's parked return context through the
            // email hop.
            let ctx = MagicLinkContext {
                client_id: req_request.client_id.as_deref(),
                state: req_request.state.as_deref(),
                redirect_uri: req_request.redirect_uri.as_deref(),
                flow: None,
            };
            // Credential-first: the address decides the ceremony mode — an
            // existing credential signs in, an unknown one signs up (verify
            // provisions a nameless identity). No username is involved, so
            // there is no empty-name gate.
            let signup = tenant.user_by_email(&req_request.email).await.is_err();
            // Phase 1 under the tenant guard: mint the JWT and render the
            // email (local only).
            let prepared = prepare_magic_link(
                &mut tenant,
                issuer.as_str(),
                domain.as_str(),
                req_request.email.clone(),
                signup,
                ctx,
                mail_cfg.as_ref(),
                &lang,
                pages.as_ref(),
            )
            .await;
            // H6: drop the tenant's write guard BEFORE the mail network
            // hop — a hung peer must not stall every other caller for this
            // domain.
            drop(tenant);
            match prepared {
                Ok((token, mailer, subject, content)) => {
                    match dispatch_magic_link(
                        domain.as_str(),
                        &req_request.email,
                        &token,
                        &*mailer,
                        &subject,
                        &content,
                    )
                    .await
                    {
                        Ok(()) => {
                            res.status_code(StatusCode::OK);
                            res.render(Json(EmailResponse {
                                ok: true,
                                code: StatusCode::OK.as_u16(),
                                msg: format!("Success{}", err_msg),
                                jwt: None,
                            }));
                            // without this return the handler fell through
                            // to the 401 render below, so every successful
                            // request still answered 401.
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
        err_msg = "Invalid request".to_string();
    }
    res.status_code(StatusCode::UNAUTHORIZED);
    res.render(Json(EmailResponse {
        ok: false,
        code: StatusCode::UNAUTHORIZED.as_u16(),
        msg: format!("Unauthorized: {}", err_msg),
        jwt: None,
    }))
}

#[endpoint(
    summary = "Verify Magic Link",
    parameters(
        ("token" = String, Query, description="Unique token"),
    ),
    responses(
        (status_code = 200, description = "Success", body = EmailResponse),
        (status_code = 401, description = "Failed", body = EmailResponse)
    )
)]

pub async fn verify(req: &mut Request, depot: &mut Depot, res: &mut Response) {
    let err_msg = String::from("");
    // prior factors are inherited only from a session belonging to
    // the user being authenticated; an unrelated session contributes none
    // (passkey pattern). The session is captured here AS THE UUID and
    // filtered once the ceremony resolves the owner.
    let session = depot
        .get_typed_mut::<JwtVerify>()
        .ok()
        .map(|a| (a.jwt_data.user.clone(), a.jwt_data.mfa.clone()));

    let state = depot.get_typed_mut::<ServerState>().unwrap();
    let domain = crate::utils::get_domain(req, state)
        .unwrap_or("")
        .to_string();
    let issuer = crate::utils::get_issuer(req, state).unwrap_or_default();
    if let Some(verify_reqest) = extract::<VerifyRequest>(req, None).await
        // The one-shot cache holds the ceremony's `sub` — the email itself
        // (credential-first: there is no username to resolve).
        && let Some(email) = MLINK_CACHE
            .get_one_shot(&format!("{}:{}", domain, verify_reqest.token))
            .await
        && let Some(mut tenant) = state.storage.tenant_by_domain(domain.as_ref())
    {
        // G-89: attribute the authentication attempt — successes AND
        // failures — to the claimed identifier (the email), pre-resolution.
        crate::audit::record_target_detail(res, "auth", &email, "factor=email");
        let data_wrap = tenant
            .jwt_verify::<MagicLinkData>(issuer.as_str(), &email, &verify_reqest.token)
            .await;
        if data_wrap.is_ok() {
            let data = data_wrap.unwrap();
            // the ceremony mode is fixed in the signed token. Signup
            // provisions a NAMELESS identity within the ceremony and attaches
            // the proven address; signin only resolves the email's owner and
            // never attaches. No username is compared — the credential is the
            // identity.
            let bound = if data.signup {
                tenant
                    .signup_user_email_nameless(&email)
                    .await
                    .map(|u| u.id)
            } else {
                tenant
                    .signin_user_email_nameless(&email)
                    .await
                    .map(|u| u.id)
            };
            if let Ok(user_id) = bound {
                // inherit only if the injected session
                // belongs to the user being authenticated.
                let uid = user_id.to_string();
                let mut previous_fa = session
                    .as_ref()
                    .filter(|(user, _)| *user == uid)
                    .map(|(_, mfa)| mfa.clone())
                    .unwrap_or_default();
                previous_fa.insert(AuthType::Email.as_str().to_string());
                if let Ok(jwt) = tenant
                    .authenticate_jwt_by_id(
                        &previous_fa,
                        issuer.as_str(),
                        domain.as_ref(),
                        user_id,
                        crate::utils::clamped_token_lifetime_minutes(verify_reqest.lifetime, 15),
                    )
                    .await
                {
                    // M-11: the client-chosen cookie NAME is ignored — the
                    // canonical SESSION_COOKIE with the operator scope (the
                    // cookie `refresh`/`logout` manipulate) is always set;
                    // see otp.rs's verify for the planting/clobber rationale.
                    if verify_reqest.cookie.is_some() {
                        let scope = state.session_config(&domain).cookie_scope;
                        crate::verify::set_session_cookie(res, Some(&jwt), scope.as_deref());
                    }
                    res.status_code(StatusCode::OK);
                    res.render(Json(EmailResponse {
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

    res.status_code(StatusCode::UNAUTHORIZED);
    res.render(Json(EmailResponse {
        ok: false,
        code: StatusCode::UNAUTHORIZED.as_u16(),
        msg: format!("Unauthorized: {}", err_msg),
        jwt: None,
    }))
}

/// Request body for the session-gated `email/remove` management endpoint:
/// which named user's address to strip. Dedicated (not `ReqRequest`) — the
/// login ceremony is name-free (credential-first), but this admin mutation
/// still targets a user by identifier (`resolve_admin`) — the ceremony
/// payload is name-free; this admin mutation carries its own target field.
#[derive(Deserialize, Debug, ToSchema)]
struct EmailRemoveRequest {
    /// Target identifier: UUID, email, mobile, or external id.
    identifier: String,
    email: String,
}

#[endpoint(
    summary = "Remove Magic Link",
    parameters(
        ("identifier" = String, Query, description="Target identifier: UUID, email, mobile, or external id"),
        ("email" = String, Query, description="Email address to remove"),
    ),
    responses(
        (status_code = 200, description = "Success", body = EmailResponse),
        (status_code = 400, description = "Failed", body = EmailResponse),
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
    if let Some(req_request) = extract::<EmailRemoveRequest>(req, None).await
        && !req_request.identifier.is_empty()
        && let Some(mut tenant) = state.storage.tenant_by_domain(domain.as_ref())
    {
        crate::audit::record_target_detail(
            res,
            "credential",
            &format!("email:{}", req_request.email),
            &format!("user={},flow=remove", req_request.identifier),
        );
        // Credential-first: `name` is an IDENTIFIER (UUID, email, mobile, or
        // external id — `resolve_admin`); removal acts BY ID.
        let target = match tenant.resolve_admin(&req_request.identifier).await {
            Ok(t) => t,
            Err(_) => {
                res.status_code(StatusCode::BAD_REQUEST);
                res.render(Json(EmailResponse {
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
            .email_delete_for_user(target.id, &req_request.email)
            .await
            .is_ok()
        {
            res.status_code(StatusCode::OK);
            res.render(Json(EmailResponse {
                ok: true,
                code: StatusCode::OK.as_u16(),
                msg: "Success".to_string(),
                jwt: None,
            }));
            return;
        }
    }

    res.status_code(StatusCode::BAD_REQUEST);
    res.render(Json(EmailResponse {
        ok: false,
        code: StatusCode::BAD_REQUEST.as_u16(),
        msg: "Failure".to_string(),
        jwt: None,
    }))
}

#[derive(Deserialize, Serialize, Debug, ToSchema)]
struct RemoveSelfRequest {
    pub email: String,
}

#[endpoint(
    summary = "Remove an email address from the authenticated user's own account",
    description = "Self-service removal, sudo-gated like every credential mutation: a freshly authenticated session is required, and a removal that would leave the account with no login factor is refused (the G-101 self-lockout). The address must belong to the session's own user.",
    request_body = RemoveSelfRequest,
    responses(
        (status_code = 200, description = "Success", body = ApiResponse<()>),
        (status_code = 400, description = "Refused — last login factor, or the address is not yours", body = ApiProblem),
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
    let Some(req_request) = extract::<RemoveSelfRequest>(req, None).await else {
        res.status_code(StatusCode::BAD_REQUEST);
        res.render(Json(ApiProblem::validation_error("Invalid request")));
        return;
    };
    let email = req_request.email.trim().to_string();
    if email.is_empty() {
        res.status_code(StatusCode::BAD_REQUEST);
        res.render(Json(ApiProblem::validation_error("Email is required")));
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
            &format!("email:{email}"),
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
        &format!("email:{email}"),
        &format!("user={uid},flow=remove-self"),
    );
    match tenant.email_delete_for_user(user, &email).await {
        Ok(()) => {
            res.status_code(StatusCode::OK);
            res.render(Json(ApiResponse::ok(())));
        }
        Err(_) => {
            res.status_code(StatusCode::BAD_REQUEST);
            res.render(Json(ApiProblem::validation_error(
                "Failed to remove email address",
            )));
        }
    }
}

#[derive(Deserialize, Serialize, Debug, ToSchema)]
pub struct AttachEmailRequest {
    /// Target identifier: UUID, email, mobile, or external id.
    pub identifier: String,
    pub email: String,
}

#[endpoint(
    summary = "Attach a verified email credential to a user (admin vouches)",
    description = "G-131 bootstrap/repair path: seeded and admin-created users are credential-less, and strict signup refuses a pre-existing username — without an admin-driven attach such a user could never sign in (only DB surgery recovered them). The admin VOUCHES for the address (no ownership ceremony — the same trust model SCIM email provisioning uses), so the row lands verified and the user can immediately sign in with a magic link. Level-gated like every credential mutation (H3): the caller must outrank the target, so peers cannot grant each other login factors. Re-attaching an address the same user already owns is an idempotent upgrade; an address owned by ANOTHER user is refused.",
    request_body = AttachEmailRequest,
    responses(
        (status_code = 200, description = "Success", body = EmailResponse),
        (status_code = 400, description = "Unknown user, or the address belongs to another user", body = EmailResponse),
        (status_code = 401, description = "No verified session", body = ApiProblem),
        (status_code = 403, description = "Level gate refused the target user", body = ApiProblem)
    )
)]
pub async fn attach(req: &mut Request, depot: &mut Depot, res: &mut Response) {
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
    if let Some(req_request) = extract::<AttachEmailRequest>(req, None).await
        && !req_request.identifier.is_empty()
        && !req_request.email.is_empty()
        && let Some(mut tenant) = state.storage.tenant_by_domain(domain.as_ref())
    {
        // G-105: normalization lives in the data layer now
        // (`email_create_inner` / `user_by_email` fold case and
        // whitespace) — one choke point shared by every flow.
        let email = req_request.email.trim().to_string();
        crate::audit::record_target_detail(
            res,
            "credential",
            &format!("email:{email}"),
            &format!("user={},flow=attach,verified", req_request.identifier),
        );
        // Credential-first: `name` is an IDENTIFIER (`resolve_admin`);
        // the vouch acts BY ID.
        let target = match tenant.resolve_admin(&req_request.identifier).await {
            Ok(t) => t,
            Err(_) => {
                res.status_code(StatusCode::BAD_REQUEST);
                res.render(Json(EmailResponse {
                    ok: false,
                    code: StatusCode::BAD_REQUEST.as_u16(),
                    msg: "Unknown user".to_string(),
                    jwt: None,
                }));
                return;
            }
        };
        // H3, symmetric with `remove`: granting a login factor is a
        // user-lifecycle mutation — the caller must outrank the target.
        if let Err(e) = tenant.require_above_user(&caller, target.id).await {
            crate::utils::render_admin_error(res, e);
            return;
        }
        match tenant.email_create_for_user(target.id, &email, true).await {
            Ok(()) => {
                res.status_code(StatusCode::OK);
                res.render(Json(EmailResponse {
                    ok: true,
                    code: StatusCode::OK.as_u16(),
                    msg: "Success".to_string(),
                    jwt: None,
                }));
            }
            // The only failure left is foreign ownership — ownership
            // disputes are never settled by whoever asks (class rule).
            Err(_) => {
                res.status_code(StatusCode::BAD_REQUEST);
                res.render(Json(EmailResponse {
                    ok: false,
                    code: StatusCode::BAD_REQUEST.as_u16(),
                    msg: "Email already in use".to_string(),
                    jwt: None,
                }));
            }
        }
        return;
    }

    res.status_code(StatusCode::BAD_REQUEST);
    res.render(Json(EmailResponse {
        ok: false,
        code: StatusCode::BAD_REQUEST.as_u16(),
        msg: "Failure".to_string(),
        jwt: None,
    }))
}

#[derive(Deserialize, Serialize, Debug, ToSchema)]
struct AllEmailRequest {
    /// Optional target identifier: UUID, email, mobile, or external id.
    /// Omitted → the caller's own user.
    pub identifier: Option<String>,
}
#[derive(Deserialize, Serialize, Debug, ToSchema)]
/// One address of the listed target. No owner label: the listing is
/// already scoped to one user, and the address is self-describing.
struct EmailEntry {
    pub email: String,
}

#[endpoint(
    summary = "List a target user's email addresses: self for any session, any user for admin",
    request_body = AllEmailRequest,
    parameters(
        ("limit" = Option<usize>, Query, description = "Max items per page (server-enforced default and cap)"),
        ("offset" = Option<usize>, Query, description = "Number of items to skip"),
    ),
    responses(
        (status_code = 200, description = "Success", body = ApiResponse<Page<EmailEntry>>),
        (status_code = 400, description = "Failed", body = ApiProblem),
        (status_code = 401, description = "No verified session", body = ApiProblem),
        (status_code = 403, description = "Caller may not read this user's credentials", body = ApiProblem)
    )
)]
pub async fn list_emails(req: &mut Request, depot: &mut Depot, res: &mut Response) {
    // G-140: credential *listing* is self-scoped by default. Any authenticated
    // caller reads its own addresses; only an admin-tier caller may name a
    // different user. `name` omitted → the caller's own user. Fail closed
    // without a session. Mirrors `totp::list_totp` (name-scoped, paginated) —
    // the only addition is the per-target gate, so a non-admin cannot
    // enumerate others.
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
    if let Some(req_request) = extract::<AllEmailRequest>(req, None).await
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
            // deferred `Email.user` join.
            if let Err(e) = tenant.require_self_or_admin(&caller, &target).await {
                crate::utils::render_admin_error(res, e);
                return;
            }
            if let Ok(page) = tenant.emails_page_for_user(target.id, limit, offset).await {
                let page = page.map(|a| EmailEntry {
                    email: a.id.clone(),
                });
                res.status_code(StatusCode::OK);
                res.render(Json(ApiResponse::ok(page)));
                return;
            }
        }
    }

    res.status_code(StatusCode::BAD_REQUEST);
    res.render(Json(ApiProblem::validation_error(
        "Failed to list email addresses",
    )));
}

// ── session-gated email add ──────────────────────────────────────────
//
// Closing removed the implicit resolve-or-create path, so an existing
// user had no way to attach a new email. These endpoints restore it the
// safe way: the ceremony is session-gated and the credential is attached
// to the session's own user — never to a client-supplied name. The magic
// link to the NEW address proves possession before anything is attached.

#[derive(Deserialize, Serialize, Debug, ToSchema)]
struct EmailAddRequest {
    pub email: String,
    /// Active locale, as in [`ReqRequest::lang`] (#6).
    #[serde(default)]
    pub lang: Option<String>,
}

#[derive(Deserialize, Serialize, Debug, ToSchema)]
struct EmailAddVerifyRequest {
    pub token: String,
    pub email: String,
}

/// Payload of the 15-minute add-ceremony JWT. The subject is the
/// session user at `add` time; `add_verify` attaches only to that user.
/// Tokens live under the `email_add:` cache namespace, so a login
/// ceremony can never consume one and vice versa.
#[derive(Serialize, Deserialize, Clone, Debug)]
struct EmailAddData {
    email: String,
}

/// Phase 1 of the add ceremony — runs UNDER the tenant guard: mint the
/// ceremony JWT and prepare the mail (config, link, rendered content).
/// G-153: the network send must NOT run while the guard is held — a slow
/// provider hop used to stall every request for the tenant up to the 15 s
/// timeout (the login `request` flow learned this as H6).
struct PreparedAddMail {
    token: String,
    mailer: Box<dyn Mailer>,
    to: String,
    subject: String,
    content: String,
}

/// Prepare the email-add ceremony: issue the add JWT and render the mail.
/// Credential-first: `user_sub` is the session user's UUID — the JWT `sub`
/// that `add_verify` checks against the completing session, never a name.
#[allow(clippy::too_many_arguments)]
async fn prepare_add_email_ceremony(
    tenant: &mut RefMut<'_, String, Tenant>,
    issuer: &str,
    domain: &str,
    user_sub: &str,
    email: &str,
    mail: Option<&TenantMailConfig>,
    lang: &str,
    pages: Option<&DomainPages>,
) -> Result<PreparedAddMail, String> {
    let token = tenant
        .jwt_authenticate(
            issuer,
            domain,
            user_sub,
            &EmailAddData {
                email: email.to_string(),
            },
            15,
        )
        .await
        .map_err(|_| "Fail to issue JWT".to_string())?;
    let subject = email_subject(lang, pages, true);
    // D2/D3/Q1: as the magic-link ceremony — sender derivation and labelled-
    // key resolution happen here, and a dead label fails the add-email
    // ceremony loudly.
    let mail_cfg = crate::mailer::prepare_mail_config(tenant, mail, domain).await?;
    let mailer = mail_cfg
        .as_ref()
        .and_then(build_mailer)
        .ok_or("No mail backend configured (set [seed.resend], [seed.zonemail], or [seed.smtp])")?;
    let link = build_magic_link(
        mailer.common().verify_url.as_str(),
        issuer,
        token.as_str(),
        Some(email),
        MagicLinkContext {
            flow: Some("add"),
            ..Default::default()
        },
    )
    .map_err(|e| format!("Invalid verify_url in email config: {e}"))?;
    let brand = resolve_brand(pages);
    let template = read_template_lang(mailer.common().template.as_str(), lang, pages).ok_or(
        "No email template resolvable — check the `template` config and the embedded email-template.html",
    )?;
    let content = render_email(
        mailer.common(),
        email,
        &subject,
        link.as_str(),
        &template,
        &brand,
    )
    .map_err(|e| e.to_string())?;
    Ok(PreparedAddMail {
        token,
        mailer,
        to: email.to_string(),
        subject: subject.to_string(),
        content,
    })
}

/// Phase 2 of the add ceremony — runs AFTER the tenant guard is dropped
/// (G-153): the provider hop, then the one-shot park.
async fn deliver_add_email_ceremony(
    domain: &str,
    user_sub: &str,
    prepared: PreparedAddMail,
) -> Result<String, String> {
    if let Err(e) = prepared
        .mailer
        .send(&prepared.to, &prepared.subject, &prepared.content)
        .await
    {
        return Err(format!("Fail to send email: {e:#}"));
    }
    // The parked value is vestigial — the JWT `sub` (the user's UUID) is the
    // binding `add_verify` checks; the cache entry only makes the token
    // one-shot.
    MLINK_CACHE
        .insert(
            format!("email_add:{}:{}", domain, prepared.token),
            user_sub.to_string(),
        )
        .await
        .ok();
    Ok(prepared.token)
}

#[endpoint(
    summary = "Add an email address to the session's own account",
    request_body = EmailAddRequest,
    responses(
        (status_code = 200, description = "Success — confirmation link sent", body = EmailResponse),
        (status_code = 401, description = "No valid session or failed", body = EmailResponse),
        (status_code = 429, description = "Per-recipient dispatch budget exhausted", body = EmailResponse)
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
            res.render(Json(EmailResponse {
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
                res.render(Json(EmailResponse {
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
            res.render(Json(EmailResponse {
                ok: false,
                code: StatusCode::UNAUTHORIZED.as_u16(),
                msg: "Unauthorized: no valid session".to_string(),
                jwt: None,
            }));
            return;
        }
    };
    let uid = user.to_string();
    let state = match depot.get_typed::<ServerState>() {
        Ok(s) => s,
        Err(_) => return,
    };
    let domain = crate::utils::get_domain(req, state)
        .unwrap_or("")
        .to_string();
    let issuer = crate::utils::get_issuer(req, state).unwrap_or_default();
    // Override dirs for the resolved domain (email slots, as in `request`).
    let pages = state
        .pages_dirs
        .get(domain.as_str())
        .map(|r| r.value().clone());
    if let Some(req_request) = extract::<EmailAddRequest>(req, None).await {
        // G-105: the data layer canonicalizes (see `email_create_inner`).
        let email = req_request.email.trim().to_string();
        crate::audit::record_target_detail(
            res,
            "credential",
            &format!("email:{email}"),
            &format!("user={uid},flow=add"),
        );
        // per-recipient throttle — adding must not become a mail
        // bomb either.
        if !crate::utils::send_throttle_allows(&format!("{domain}|email:{email}"), 3).await {
            res.status_code(StatusCode::TOO_MANY_REQUESTS);
            res.render(Json(EmailResponse {
                ok: false,
                code: StatusCode::TOO_MANY_REQUESTS.as_u16(),
                msg: "Too many requests".to_string(),
                jwt: None,
            }));
            return;
        }
        if !email.is_empty() {
            // DB-backed mail config (D2), resolved before the tenant guard
            // is taken (an owned clone — no borrow crosses the guard).
            let mail_cfg = state.mail_config(domain.as_str()).await;
            // #6: request-time language signal, as in `request`.
            let lang = resolve_lang(
                req_request.lang.as_deref(),
                req.headers()
                    .get("accept-language")
                    .and_then(|v| v.to_str().ok()),
                pages.as_ref(),
            );
            if let Some(mut tenant) = state.storage.tenant_by_domain(domain.as_ref()) {
                // An owned address is refused outright — ownership disputes
                // are never settled by whoever asks (class).
                if tenant.user_by_email(&email).await.is_ok() {
                    err_msg = "Email already in use".to_string();
                } else {
                    match prepare_add_email_ceremony(
                        &mut tenant,
                        issuer.as_str(),
                        domain.as_str(),
                        &uid,
                        &email,
                        mail_cfg.as_ref(),
                        &lang,
                        pages.as_ref(),
                    )
                    .await
                    {
                        Ok(prepared) => {
                            // G-153: drop the tenant write guard BEFORE the
                            // mail network hop (the H6 pattern from the
                            // login request flow).
                            drop(tenant);
                            match deliver_add_email_ceremony(domain.as_str(), &uid, prepared).await
                            {
                                Ok(_token) => {
                                    res.status_code(StatusCode::OK);
                                    res.render(Json(EmailResponse {
                                        ok: true,
                                        code: StatusCode::OK.as_u16(),
                                        msg: "Success".to_string(),
                                        jwt: None,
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
                }
            } else {
                err_msg = "Failed to find tenant".to_string();
            }
        } else {
            err_msg = "Empty email".to_string();
        }
    } else {
        err_msg = "Invalid request".to_string();
    }
    res.status_code(StatusCode::UNAUTHORIZED);
    res.render(Json(EmailResponse {
        ok: false,
        code: StatusCode::UNAUTHORIZED.as_u16(),
        msg: format!("Unauthorized: {}", err_msg),
        jwt: None,
    }));
}

#[endpoint(
    summary = "Complete a session-gated email add",
    request_body = EmailAddVerifyRequest,
    responses(
        (status_code = 200, description = "Success — email attached to the session's account", body = EmailResponse),
        (status_code = 401, description = "No valid session, unknown/consumed token, or the email was claimed in the meantime", body = EmailResponse),
        (status_code = 403, description = "Sudo window expired — re-authenticate (P2-15: completing an add is gated like starting one)", body = EmailResponse)
    )
)]
pub async fn add_verify(req: &mut Request, depot: &mut Depot, res: &mut Response) {
    let err_msg: String;
    // Credential-first: the session's own UUID is the actor and the
    // ceremony binding — no name resolution anywhere in this flow.
    let uid = match depot.get_typed_mut::<JwtVerify>() {
        // P2-15 Low: COMPLETING an add is a credential mutation — the same
        // sudo gate the `add` that started it enforces. A stale (rotated but
        // still valid) session must not finish attaching an email even while
        // holding the one-shot token; the gate mirrors `add`'s.
        Ok(v) if !crate::verify::session_is_fresh(v) => {
            crate::verify::mark_reauth_required(res);
            res.render(Json(EmailResponse {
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
            res.render(Json(EmailResponse {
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
        res.render(Json(EmailResponse {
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
    if let Some(verify_request) = extract::<EmailAddVerifyRequest>(req, None).await {
        crate::audit::record_target_detail(res, "auth", &uid, "factor=email,flow=add");
        if let Some(mut tenant) = state.storage.tenant_by_domain(domain.as_ref()) {
            // One-shot consume under the add namespace — login tokens can
            // never be consumed here and vice versa.
            if MLINK_CACHE
                .get_one_shot(&format!("email_add:{}:{}", domain, verify_request.token))
                .await
                .is_some()
                && let Ok(data) = tenant
                    .jwt_verify::<EmailAddData>(&issuer, &uid, &verify_request.token)
                    .await
                && data.email == verify_request.email
            {
                // Attach to the session's own user; `email_create_for_user`
                // refuses an address owned by anyone else, so a raced claim
                // fails closed. The magic link to this address proved
                // possession, so the row is recorded verified (M3).
                if tenant
                    .email_create_for_user(user_id, &verify_request.email, true)
                    .await
                    .is_ok()
                {
                    res.status_code(StatusCode::OK);
                    res.render(Json(EmailResponse {
                        ok: true,
                        code: StatusCode::OK.as_u16(),
                        msg: "Success".to_string(),
                        jwt: None,
                    }));
                    return;
                }
                err_msg = "Email already in use".to_string();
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
    res.render(Json(EmailResponse {
        ok: false,
        code: StatusCode::UNAUTHORIZED.as_u16(),
        msg: format!("Unauthorized: {}", err_msg),
        jwt: None,
    }));
}

#[cfg(all(test, janux_internal_tests))]
mod tests {
    use super::*;
    use std::collections::HashSet;

    fn query_map(link: &Url) -> std::collections::HashMap<String, String> {
        link.query_pairs().into_owned().collect()
    }

    /// regression: the magic link must carry the parked return
    /// context (OIDC client_id/state or redirect_uri) through the email
    /// hop, alongside the ceremony halves.
    #[test]
    fn magic_link_embeds_ceremony_and_return_context() {
        let ctx = MagicLinkContext {
            client_id: Some("client-a"),
            state: Some("st&ate 1"),
            redirect_uri: Some("/admin"),
            flow: None,
        };
        let link = build_magic_link(
            "https://idp.example/login",
            "https://idp.example",
            "tok123",
            None,
            ctx,
        )
        .expect("link builds");
        let q = query_map(&link);
        assert_eq!(q.get("token").map(String::as_str), Some("tok123"));
        // Credential-first (D10): a login link carries NO username and NO
        // email — the signed token resolves the account.
        assert!(!q.contains_key("username"));
        assert!(!q.contains_key("email"));
        assert_eq!(q.get("client_id").map(String::as_str), Some("client-a"));
        assert_eq!(q.get("state").map(String::as_str), Some("st&ate 1"));
        assert_eq!(q.get("redirect_uri").map(String::as_str), Some("/admin"));
        assert!(link.as_str().starts_with("https://idp.example/login?"));
        assert!(!q.contains_key("flow"), "login links carry no flow marker");

        // G-162: add-ceremony links mark `flow=add` so the hosted SPA
        // completes them against `email/add/verify` instead of the login
        // endpoint (the token namespaces are disjoint — a login verify
        // could never consume an add token).
        let add_link = build_magic_link(
            "https://idp.example/login",
            "https://idp.example",
            "tok-add",
            Some("new@example.com"),
            MagicLinkContext {
                flow: Some("add"),
                ..Default::default()
            },
        )
        .expect("add link builds");
        let add_q = query_map(&add_link);
        assert_eq!(add_q.get("flow").map(String::as_str), Some("add"));
        // The email-add ceremony still carries the address being added — but
        // never a username.
        assert_eq!(
            add_q.get("email").map(String::as_str),
            Some("new@example.com")
        );
        assert!(!add_q.contains_key("username"));
    }

    #[test]
    fn magic_link_omits_absent_context_fields() {
        let link = build_magic_link(
            "https://idp.example/login",
            "https://idp.example",
            "t",
            None,
            MagicLinkContext::default(),
        )
        .expect("link builds");
        let q = query_map(&link);
        assert!(!q.contains_key("client_id"));
        assert!(!q.contains_key("state"));
        assert!(!q.contains_key("redirect_uri"));
        // Credential-first: a token-only link carries no username or email.
        assert!(!q.contains_key("username"));
        assert!(!q.contains_key("email"));
    }

    /// The ceremony is domain-bound end to end (token parked under
    /// `{domain}:{token}`, `iss` claim, per-domain signing key, host-only
    /// session cookie), so the link must land back on the host the auth
    /// request came from — not on the host baked into `verify_url`. A
    /// mismatched origin fails verify with a bare "Unauthorized" even
    /// though the token is valid (examples experiment 2: a request under
    /// `auth.local` emailed a `https://localhost/...` link).
    #[test]
    fn magic_link_origin_follows_request_origin() {
        // Landing path survives; the origin follows the issuer.
        let link = build_magic_link(
            "https://localhost/login",
            "https://auth.local",
            "tok",
            None,
            MagicLinkContext::default(),
        )
        .expect("link builds");
        assert!(link.as_str().starts_with("https://auth.local/login?"));

        // A non-default port survives.
        let link = build_magic_link(
            "https://localhost:8443/login",
            "http://localhost:8080",
            "tok",
            None,
            MagicLinkContext::default(),
        )
        .expect("link builds");
        assert!(link.as_str().starts_with("http://localhost:8080/login?"));

        // Empty issuer (host not resolvable) → configured URL untouched.
        let link = build_magic_link(
            "https://localhost/login",
            "",
            "tok",
            None,
            MagicLinkContext::default(),
        )
        .expect("link builds");
        assert!(link.as_str().starts_with("https://localhost/login?"));
    }

    #[test]
    fn magic_link_rejects_invalid_verify_url() {
        assert!(
            build_magic_link(
                "not a url",
                "https://idp.example",
                "t",
                None,
                MagicLinkContext::default()
            )
            .is_err()
        );
    }

    /// Tokens minted before added the ceremony-mode flag deserialize
    /// as signin-only, failing closed for the old signup-attach attack.
    #[test]
    fn legacy_ceremony_payload_defaults_to_signin() {
        let data: MagicLinkData =
            serde_json::from_str(r#"{"email":"a@example.com"}"#).expect("deserialize");
        assert!(!data.signup);
    }

    // ── regression tests (endpoint-level) ───────────────────────────

    const DOMAIN: &str = "localhost";
    const TEST_ISSUER: &str = "http://localhost";
    const ALICE_EMAIL: &str = "alice@example.com";

    /// The revocation store is a process-wide singleton, so all tests share
    /// one backing directory that must outlive every individual test's
    /// TempDir (same pattern as the otp.rs/totp.rs endpoint tests).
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

    /// In-process tenant with a signing key and one user who owns an email.
    async fn email_test_env() -> (crate::server::ServerState, tempfile::TempDir) {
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
            // Ceremony tokens are signin-only after , so the signin
            // fixture user must already own her credential.
            tenant
                .email_create("alice", ALICE_EMAIL)
                .await
                .expect("email");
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

    fn email_service(state: crate::server::ServerState) -> Service {
        Service::new(
            Router::new()
                .hoop(salvo::affix_state::inject(state))
                .push(Router::with_path("verify").post(verify)),
        )
    }

    /// H-7(a): the magic link's return context must reference a LIVE parked
    /// `/authorize` entry whose client matches. A fabricated, stale, or
    /// mismatched `client_id`/`state` — the attacker-embedded context that
    /// feeds the resume ATO chain — is refused at request time with a 400 and
    /// no mail is dispatched. A plain login (no context) is unaffected.
    #[tokio::test]
    async fn email_request_refuses_unverified_authorize_context() {
        use salvo::test::ResponseExt;
        let (state, _tmp) = email_test_env().await;
        let service = Service::new(
            Router::new()
                .hoop(salvo::affix_state::inject(state.clone()))
                .push(Router::with_path("email/request").post(request)),
        );
        // Park a live entry for client "client-a" to test the mismatch case.
        crate::oidc::OIDC_AUTH_PENDING_CACHE
            .insert(
                "auth_pending:h7-email-state".to_string(),
                serde_json::json!({
                    "client_id": "client-a",
                    "callback_uri": "https://rp.example/cb",
                    "scope": "openid",
                    "stage": "login",
                }),
            )
            .await
            .expect("park entry");

        async fn post_request(service: &Service, body: serde_json::Value) -> Response {
            salvo::test::TestClient::post("http://localhost/email/request")
                .add_header("Host", DOMAIN, true)
                .json(&body)
                .send(service)
                .await
        }

        // (1) Unknown / fabricated state → 400, no mail.
        let mut res = post_request(
            &service,
            serde_json::json!({
                "email": "h7-unknown@example.com",
                "client_id": "client-a",
                "state": "no-such-state",
            }),
        )
        .await;
        assert_eq!(res.status_code, Some(StatusCode::BAD_REQUEST));
        let body: serde_json::Value =
            serde_json::from_str(&res.take_string().await.unwrap_or_default()).unwrap();
        assert_eq!(body["ok"], false);
        assert!(
            body["msg"].as_str().unwrap_or_default().contains("authorization state"),
            "{body}"
        );

        // (2) Live state but MISMATCHED client_id → 400.
        let mut res = post_request(
            &service,
            serde_json::json!({
                "email": "h7-mismatch@example.com",
                "client_id": "client-b",
                "state": "h7-email-state",
            }),
        )
        .await;
        assert_eq!(res.status_code, Some(StatusCode::BAD_REQUEST));
        let body: serde_json::Value =
            serde_json::from_str(&res.take_string().await.unwrap_or_default()).unwrap();
        assert!(
            body["msg"].as_str().unwrap_or_default().contains("does not match"),
            "{body}"
        );

        // (3) PARTIAL context (state without client_id) → 400, fail closed.
        let mut res = post_request(
            &service,
            serde_json::json!({
                "email": "h7-partial@example.com",
                "state": "h7-email-state",
            }),
        )
        .await;
        assert_eq!(res.status_code, Some(StatusCode::BAD_REQUEST));
        let body: serde_json::Value =
            serde_json::from_str(&res.take_string().await.unwrap_or_default()).unwrap();
        assert!(
            body["msg"]
                .as_str()
                .unwrap_or_default()
                .contains("incomplete authorization context"),
            "{body}"
        );

        // (4) A VALID matching context passes the gate — it proceeds to mail
        // processing (which may fail downstream in this mail-less env), but it
        // is NOT refused as an unverifiable context.
        let mut res = post_request(
            &service,
            serde_json::json!({
                "email": "h7-valid@example.com",
                "client_id": "client-a",
                "state": "h7-email-state",
            }),
        )
        .await;
        let body: serde_json::Value =
            serde_json::from_str(&res.take_string().await.unwrap_or_default()).unwrap();
        let msg = body["msg"].as_str().unwrap_or_default();
        assert!(
            !msg.contains("authorization state")
                && !msg.contains("does not match")
                && !msg.contains("incomplete authorization context"),
            "a valid context must clear the gate: {msg}"
        );

        // Consume the parked entry so it cannot leak into other tests.
        crate::oidc::OIDC_AUTH_PENDING_CACHE
            .get_one_shot(&"auth_pending:h7-email-state".to_string())
            .await;
    }

    /// Mints the ceremony token exactly like `request` does (minus the email
    /// hop, which needs a live Resend endpoint) and seeds the one-shot
    /// cache under the same key `request` uses. Credential-first: the
    /// ceremony's `sub` AND the cached value are the EMAIL (there is no
    /// username) — `verify` reads it back and resolves the owner from it.
    /// `name` is retained only so existing call sites compile; it is ignored.
    async fn issue_ceremony_for(
        state: &crate::server::ServerState,
        _name: &str,
        email: &str,
        signup: bool,
    ) -> String {
        let mut tenant = state.storage.tenant_by_domain(DOMAIN).expect("tenant");
        let token = tenant
            .jwt_authenticate(
                TEST_ISSUER,
                DOMAIN,
                email,
                &MagicLinkData {
                    email: email.to_string(),
                    signup,
                },
                15,
            )
            .await
            .expect("ceremony token");
        MLINK_CACHE
            .insert(format!("{}:{}", DOMAIN, token), email.to_string())
            .await
            .expect("cache insert");
        token
    }

    async fn post_verify(
        service: &Service,
        body: &serde_json::Value,
    ) -> (StatusCode, serde_json::Value) {
        use salvo::test::ResponseExt;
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

    /// G-90: a verify request may shorten the minted session (clamped to
    /// the 15-minute ceiling) — callers embedding the ceremony can pick
    /// a smaller exposure window than the default.
    #[tokio::test]
    async fn verify_honors_clamped_session_lifetime() {
        let (state, _tmp) = email_test_env().await;
        let service = email_service(state.clone());
        let token = issue_ceremony_for(&state, "alice", ALICE_EMAIL, false).await;

        let (status, body) = post_verify(
            &service,
            &serde_json::json!({
                "token": token,
                "name": "alice",
                "email": ALICE_EMAIL,
                "lifetime": 300,
            }),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let jwt = body["jwt"].as_str().expect("session jwt");

        let mut tenant = state.storage.tenant_by_domain(DOMAIN).expect("tenant");
        let decoded = crate::jwt::jwt_decode::<crate::db::JwtData>(
            jwt,
            crate::jwt::VERIFICATION_GRACE_MINUTES,
            &mut tenant,
        )
        .await
        .expect("decode");
        assert_eq!(
            decoded.claims.exp - decoded.claims.iat,
            300,
            "the session must carry the requested 5-minute lifetime"
        );
    }

    /// G-99 (owner decision): signup is open, and the provisioned user
    /// lands on the builtin `guest` floor — no governed surface (the
    /// standard policy set binds nothing to guest), but a positive
    /// `roles: ["guest"]` claim for RPs and an explicit hierarchy rung.
    #[tokio::test]
    async fn signup_provisions_the_guest_floor_role() {
        let (state, _tmp) = email_test_env().await;
        let mut tenant = state.storage.tenant_by_domain(DOMAIN).expect("tenant");
        let bootstrap = crate::role::Caller::Bootstrap;
        for (name, _) in crate::role::BUILTIN_ROLES {
            tenant
                .role_create(&bootstrap, name, 0)
                .await
                .expect("builtin role");
        }
        let user = tenant
            .signup_user_email_nameless("newcomer@example.com")
            .await
            .expect("signup");
        let roles = tenant.user_roles(user.id).await.expect("roles");
        let names: Vec<&str> = roles.iter().map(|r| r.id.as_str()).collect();
        assert_eq!(names, vec!["guest"], "signup lands on the guest floor");
    }

    /// Credential-first nameless email ceremony (2b-i.1): signup provisions a
    /// nameless identity with the address attached VERIFIED; signin resolves the
    /// owner with no name involved; a claimed address fails all-or-nothing.
    #[tokio::test]
    async fn nameless_email_signup_and_signin() {
        let (state, _tmp) = email_test_env().await;
        let mut tenant = state.storage.tenant_by_domain(DOMAIN).expect("tenant");
        let bootstrap = crate::role::Caller::Bootstrap;
        for (name, _) in crate::role::BUILTIN_ROLES {
            tenant
                .role_create(&bootstrap, name, 0)
                .await
                .expect("builtin role");
        }

        // Signup: a nameless identity, address attached verified.
        let user = tenant
            .signup_user_email_nameless("newcomer@example.com")
            .await
            .expect("nameless signup");
        assert!(
            user.external_id.is_none(),
            "the identity carries no external id"
        );
        let emails = tenant.user_email(user.id).await.expect("emails");
        let row = emails
            .iter()
            .find(|e| e.id == "newcomer@example.com")
            .expect("address attached");
        assert!(row.verified, "the ceremony proved ownership");

        // The address resolves to the nameless owner.
        assert_eq!(
            tenant
                .user_by_email("newcomer@example.com")
                .await
                .expect("resolve")
                .id,
            user.id
        );

        // Signin resolves the same owner — no name compared.
        assert_eq!(
            tenant
                .signin_user_email_nameless("newcomer@example.com")
                .await
                .expect("nameless signin")
                .id,
            user.id
        );

        // A claimed address fails (all-or-nothing guard; the temp user is rolled
        // back, so the address still resolves to the original owner).
        assert!(
            tenant
                .signup_user_email_nameless("newcomer@example.com")
                .await
                .is_err()
        );
        assert_eq!(
            tenant
                .user_by_email("newcomer@example.com")
                .await
                .expect("still resolves")
                .id,
            user.id
        );
    }

    /// Takeover attempt (credential-first): a signup ceremony for an address
    /// that already belongs to someone else must fail, and must neither attach
    /// the address to a new identity nor disturb the owner. There is no
    /// username to collide — the address IS the account.
    #[tokio::test]
    async fn signup_with_claimed_email_is_rejected_and_attaches_nothing() {
        let (state, _tmp) = email_test_env().await;
        let service = email_service(state.clone());
        // ALICE_EMAIL already belongs to alice — a "signup" ceremony for it is
        // a takeover attempt.
        let token = issue_ceremony_for(&state, "alice", ALICE_EMAIL, true).await;

        let (status, body) = post_verify(&service, &serde_json::json!({ "token": token })).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
        assert_ne!(body["ok"], true);

        let mut tenant = state.storage.tenant_by_domain(DOMAIN).expect("tenant");
        // alice still owns ALICE_EMAIL, and it still resolves to alice.
        let owner = tenant
            .user_by_email(ALICE_EMAIL)
            .await
            .expect("address still owned");
        let alice = tenant.user("alice").await.expect("alice");
        assert_eq!(owner.id, alice.id, "no new identity claimed the address");
        let emails = tenant.all_emails(Some("alice")).await.expect("emails");
        assert_eq!(
            emails.iter().map(|e| e.id.as_str()).collect::<Vec<_>>(),
            vec![ALICE_EMAIL]
        );
    }

    /// Legit signup (credential-first): a NAMELESS identity is created and the
    /// address attached verified within the same ceremony.
    #[tokio::test]
    async fn signup_creates_nameless_user_and_attaches_email() {
        let (state, _tmp) = email_test_env().await;
        let service = email_service(state.clone());
        let token = issue_ceremony_for(&state, "carol", "carol@example.com", true).await;

        let (status, body) = post_verify(&service, &serde_json::json!({ "token": token })).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["ok"], true);

        let mut tenant = state.storage.tenant_by_domain(DOMAIN).expect("tenant");
        let owner = tenant
            .user_by_email("carol@example.com")
            .await
            .expect("email owner");
        assert!(
            owner.external_id.is_none(),
            "credential-first signup carries no external id"
        );
        let emails = tenant.user_email(owner.id).await.expect("emails");
        assert!(
            emails
                .iter()
                .any(|e| e.id == "carol@example.com" && e.verified),
            "address attached verified"
        );
    }

    /// Signup is all-or-nothing: when the email already belongs to
    /// someone else, the just-created user is rolled back so the username
    /// stays available instead of being burned by an orphan row.
    #[tokio::test]
    async fn signup_rolls_back_user_when_email_is_already_claimed() {
        let (state, _tmp) = email_test_env().await;
        let mut tenant = state.storage.tenant_by_domain(DOMAIN).expect("tenant");

        // The claimed address refuses the ceremony, and the rollback left
        // no orphan identity behind.
        let before = tenant.users_count().await.expect("count");
        assert!(
            tenant
                .signup_user_email_nameless(ALICE_EMAIL)
                .await
                .is_err()
        );
        let after = tenant.users_count().await.expect("count");
        assert_eq!(
            before, after,
            "the failed ceremony rolled its identity back"
        );
    }

    /// Legit signin: the email's owner gets a session; nothing is attached.
    #[tokio::test]
    async fn signin_with_known_email_succeeds() {
        let (state, _tmp) = email_test_env().await;
        let service = email_service(state.clone());
        let token = issue_ceremony_for(&state, "alice", ALICE_EMAIL, false).await;

        let (status, body) = post_verify(
            &service,
            &serde_json::json!({
                "token": token,
                "name": "alice",
                "email": ALICE_EMAIL,
            }),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["ok"], true);
        assert!(!body["jwt"].as_str().unwrap_or("").is_empty());
    }

    /// A signin ceremony must never attach: an unknown email is rejected
    /// instead of provisioning.
    #[tokio::test]
    async fn signin_with_unknown_email_is_rejected_and_attaches_nothing() {
        let (state, _tmp) = email_test_env().await;
        let service = email_service(state.clone());
        let token = issue_ceremony_for(&state, "alice", "unknown@example.com", false).await;

        let (status, body) = post_verify(
            &service,
            &serde_json::json!({
                "token": token,
                "name": "alice",
                "email": "unknown@example.com",
            }),
        )
        .await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
        assert_ne!(body["ok"], true);

        let mut tenant = state.storage.tenant_by_domain(DOMAIN).expect("tenant");
        assert!(tenant.user_by_email("unknown@example.com").await.is_err());
    }

    // ── regression tests ──────────────────────────────────────────────

    /// Stands in for the `protect` hoop: an authenticated session for alice
    /// carrying a TOTP factor, injected into the depot. Production mints
    /// `jwt_data.user` as the user's UUID, and the credential-first
    /// inheritance filter compares it to the resolved id — so resolve
    /// alice's real id from state rather than a name. The tenant guard is
    /// scoped so it drops before `verify` re-acquires it.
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
        // Production mints `jwt_data.user` as the user's UUID, and the
        // credential-first inheritance filter compares it to the resolved
        // id — so resolve bob's real id from state rather than a name. The
        // tenant guard is scoped so it drops before `verify` re-acquires it.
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

    fn email_service_with_session(
        state: crate::server::ServerState,
        session: impl salvo::Handler,
    ) -> Service {
        Service::new(
            Router::new()
                .hoop(salvo::affix_state::inject(state))
                .push(Router::with_path("verify").hoop(session).post(verify)),
        )
    }

    /// G-152: the send throttle is tenant-scoped — the same address on a
    /// sibling domain has its own budget. The key used to be the bare
    /// recipient, so any account on one tenant could exhaust a victim's
    /// 3/min magic-link budget on ANOTHER tenant of the same deployment.
    #[tokio::test]
    async fn send_throttle_is_scoped_per_domain() {
        const SIBLING: &str = "throttle-sibling.test";
        let (state, _tmp) = email_test_env().await;
        state
            .storage
            .add_domain(SIBLING, "test-tenant")
            .await
            .expect("sibling domain");
        let service = Service::new(
            Router::new()
                .hoop(salvo::affix_state::inject(state.clone()))
                .push(Router::with_path("email/request").post(request)),
        );
        // Unique address: SEND_THROTTLE is process-global across tests.
        // (The env has no mail provider, so sends may fail downstream —
        // the throttle increments before the send and that is what is
        // pinned here.)
        let body = serde_json::json!({
            "name": "throttled",
            "email": "throttle-scoped@example.com",
        });

        for i in 0..3 {
            let res = salvo::test::TestClient::post("http://localhost/email/request")
                .add_header("Host", DOMAIN, true)
                .json(&body)
                .send(&service)
                .await;
            assert_ne!(
                res.status_code,
                Some(StatusCode::TOO_MANY_REQUESTS),
                "send {i} is within the domain's budget"
            );
        }
        let res = salvo::test::TestClient::post("http://localhost/email/request")
            .add_header("Host", DOMAIN, true)
            .json(&body)
            .send(&service)
            .await;
        assert_eq!(
            res.status_code,
            Some(StatusCode::TOO_MANY_REQUESTS),
            "the 4th send on the same domain is throttled"
        );

        let res = salvo::test::TestClient::post("http://sibling.test/email/request")
            .add_header("Host", SIBLING, true)
            .json(&body)
            .send(&service)
            .await;
        assert_ne!(
            res.status_code,
            Some(StatusCode::TOO_MANY_REQUESTS),
            "the sibling domain has its own budget for the same recipient"
        );
    }

    /// G-105: one spelling per mailbox — the data layer folds case and
    /// whitespace on store AND lookup, killing both the add-flow lockout
    /// (register "Alice@X", sign in with "Alice@X" → miss → strict-signup
    /// refusal) and the duplicate-identity bypass (uniqueness missing a
    /// case variant of an owned address).
    #[tokio::test]
    async fn email_identity_folds_at_the_data_layer() {
        let (state, _tmp) = email_test_env().await;
        let mut tenant = state.storage.tenant_by_domain(DOMAIN).expect("tenant");
        tenant.user_create("folder").await.expect("user");
        tenant.user_create("rival").await.expect("rival");

        tenant
            .email_create_verified("folder", "  Mixed@Case.Example  ")
            .await
            .expect("attach folds and trims");

        // Lookup resolves under any spelling.
        for queried in [
            "mixed@case.example",
            "Mixed@Case.Example",
            "MIXED@CASE.EXAMPLE",
            "  mixed@CASE.example  ",
        ] {
            let owner = tenant
                .user_by_email(queried)
                .await
                .expect("folded lookup resolves");
            assert_eq!(
                owner.external_id.as_deref().unwrap_or(""),
                "folder",
                "query {queried:?}"
            );
        }

        // The stored form is canonical.
        let emails = tenant.all_emails(Some("folder")).await.expect("emails");
        assert!(
            emails
                .iter()
                .any(|e| e.id == "mixed@case.example" && e.verified),
            "stored canonical + verified"
        );

        // Uniqueness sees through case: a rival cannot take the mailbox.
        let err = tenant
            .email_create("rival", "MIXED@case.EXAMPLE")
            .await
            .expect_err("foreign ownership must be detected across case");
        assert!(err.to_string().contains("already"), "{err}");

        // Delete folds too.
        tenant
            .email_delete("folder", "MiXeD@CaSe.ExAmPlE")
            .await
            .expect("delete folds");
        assert!(tenant.user_by_email("mixed@case.example").await.is_err());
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
        depot.insert_typed(JwtVerify {
            can_access: true,
            jwt_data: crate::db::JwtData {
                user: "alice".to_string(),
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

    /// G-132: attaching an email credential requires a freshly
    /// AUTHENTICATED session — a stale one gets 403 plus the
    /// machine-readable `X-Reauth-Required` signal, and no ceremony is
    /// started (no mail leaves the building).
    #[tokio::test]
    async fn add_email_refuses_stale_session() {
        let (state, _tmp) = email_test_env().await;
        let service = Service::new(
            Router::new()
                .hoop(salvo::affix_state::inject(state.clone()))
                .push(
                    Router::with_path("add")
                        .hoop(inject_stale_alice_session)
                        .post(add),
                ),
        );
        let mut res = salvo::test::TestClient::post("http://localhost/add")
            .add_header("Host", DOMAIN, true)
            .json(&serde_json::json!({ "email": "fresh@example.com" }))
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
        use salvo::test::ResponseExt;
        let body = res.take_string().await.unwrap_or_default();
        let json: serde_json::Value = serde_json::from_str(&body).expect("json body");
        assert_eq!(json["ok"], false);
    }

    /// Stands in for the `protect` hoop on the admin surface: an `admin`
    /// (level 80) session for alice, injected as the RBAC caller.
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

    async fn post_attach(
        service: &Service,
        name: &str,
        email: &str,
    ) -> (StatusCode, serde_json::Value) {
        use salvo::test::ResponseExt;
        let mut res = salvo::test::TestClient::post("http://localhost/email/attach")
            .add_header("Host", DOMAIN, true)
            .json(&serde_json::json!({ "identifier": name, "email": email }))
            .send(service)
            .await;
        let status = res.status_code.expect("status code");
        let body = res.take_string().await.unwrap_or_default();
        (
            status,
            serde_json::from_str(&body).unwrap_or(serde_json::Value::Null),
        )
    }

    /// G-131: the admin-vouched attach gives a credential-less user its
    /// FIRST login credential (seeded/admin-created users cannot self-
    /// signup over a pre-existing username). The row lands verified and
    /// lowercased; re-attach is idempotent; an address owned by another
    /// user is refused; and the H3 level gate applies — an admin cannot
    /// vouch credentials onto a root-level account.
    #[tokio::test]
    async fn attach_email_vouches_a_first_credential() {
        let (state, _tmp) = email_test_env().await;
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
                .push(Router::with_path("email/attach").post(attach)),
        );

        // The credential-less user gets a first, VERIFIED credential —
        // stored lowercase (the wire boundary folds case).
        let (status, body) = post_attach(&service, "newbie", "Newbie@Example.com").await;
        assert_eq!(status, StatusCode::OK, "{body}");
        {
            let mut tenant = state.storage.tenant_by_domain(DOMAIN).expect("tenant");
            let owner = tenant
                .user_by_email("newbie@example.com")
                .await
                .expect("attached lowercase");
            assert_eq!(owner.external_id.as_deref().unwrap_or(""), "newbie");
            let emails = tenant.all_emails(Some("newbie")).await.expect("emails");
            assert!(
                emails.iter().any(|e| e.verified),
                "a vouched credential lands verified — signin, not signup"
            );
        }

        // Idempotent re-attach for the same user.
        let (status, _) = post_attach(&service, "newbie", "newbie@example.com").await;
        assert_eq!(status, StatusCode::OK, "re-attach is an idempotent upgrade");

        // An address owned by ANOTHER user is refused — ownership disputes
        // are never settled by whoever asks.
        let (status, body) = post_attach(&service, "newbie", ALICE_EMAIL).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_ne!(body["ok"], true);

        // Unknown user → 400, not a silent no-op.
        let (status, _) = post_attach(&service, "ghost", "ghost@example.com").await;
        assert_eq!(status, StatusCode::BAD_REQUEST);

        // H3: admin (80) may not vouch credentials onto root (100).
        let (status, _) = post_attach(&service, "boss", "boss@example.com").await;
        assert_eq!(status, StatusCode::FORBIDDEN);
    }

    /// Provision bob with an email so he can run a signin ceremony.
    async fn create_bob(state: &crate::server::ServerState) {
        let mut tenant = state.storage.tenant_by_domain(DOMAIN).expect("tenant");
        tenant.user_create("bob").await.expect("bob");
        tenant
            .email_create("bob", "bob@example.com")
            .await
            .expect("bob email");
    }

    /// Factor laundering: a session belonging to alice must not contribute
    /// its factors to bob's new JWT.
    #[tokio::test]
    async fn verify_does_not_inherit_factors_from_another_users_session() {
        let (state, _tmp) = email_test_env().await;
        create_bob(&state).await;
        let service = email_service_with_session(state.clone(), inject_alice_totp_session);
        let token = issue_ceremony_for(&state, "bob", "bob@example.com", false).await;

        let (status, body) = post_verify(
            &service,
            &serde_json::json!({
                "token": token,
                "name": "bob",
                "email": "bob@example.com",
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
            data.mfa.contains(AuthType::Email.as_str()),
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
        let (state, _tmp) = email_test_env().await;
        create_bob(&state).await;
        let service = email_service_with_session(state.clone(), inject_bob_totp_session);
        let token = issue_ceremony_for(&state, "bob", "bob@example.com", false).await;

        let (status, body) = post_verify(
            &service,
            &serde_json::json!({
                "token": token,
                "name": "bob",
                "email": "bob@example.com",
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
        assert!(data.mfa.contains(AuthType::Email.as_str()));
        assert!(
            data.mfa.contains(AuthType::TOTP.as_str()),
            "the same user's prior factor must be carried forward"
        );
    }

    // ── regression tests ──────────────────────────────────────────────

    fn header_end(buf: &[u8]) -> Option<usize> {
        buf.windows(4).position(|w| w == b"\r\n\r\n")
    }

    /// A minimal stand-in for the Resend API: accepts any request and
    /// answers 200 with an email id, which is all `send` needs to succeed.
    async fn spawn_mock_resend() -> String {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind mock resend");
        let addr = listener.local_addr().expect("mock addr");
        tokio::spawn(async move {
            use tokio::io::{AsyncReadExt, AsyncWriteExt};
            loop {
                let (mut sock, _) = match listener.accept().await {
                    Ok(s) => s,
                    Err(_) => break,
                };
                tokio::spawn(async move {
                    let mut buf = Vec::new();
                    let mut chunk = [0u8; 4096];
                    loop {
                        let n = sock.read(&mut chunk).await.unwrap_or(0);
                        if n == 0 {
                            break;
                        }
                        buf.extend_from_slice(&chunk[..n]);
                        if let Some(pos) = header_end(&buf) {
                            let headers = String::from_utf8_lossy(&buf[..pos]).to_lowercase();
                            let content_length = headers
                                .lines()
                                .find_map(|l| l.strip_prefix("content-length:"))
                                .and_then(|v| v.trim().parse::<usize>().ok())
                                .unwrap_or(0);
                            if buf.len() >= pos + 4 + content_length {
                                break;
                            }
                        }
                    }
                    let body = r#"{"id":"mock-email-id"}"#;
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = sock.write_all(resp.as_bytes()).await;
                    let _ = sock.shutdown().await;
                });
            }
        });
        format!("http://{addr}")
    }

    /// Tenant whose Resend config points at the given base URL.
    async fn email_request_env(base_url: &str) -> (crate::server::ServerState, tempfile::TempDir) {
        init_revocation_store().await;
        // Process-wide encryption key, first-call-wins (signing keys at
        // rest), matching the social test envs.
        let _ = crate::crypto::setup_encryption_key(&"0".repeat(64));
        let tmp = tempfile::tempdir().expect("tempdir");
        let mut storage = crate::db::Storage::init(tmp.path())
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
        // D2: the seed config BOOTSTRAPS the tenant's driver row — save it
        // exactly as a real deployment's janux.toml seeds it, and the
        // ceremony-time lookup resolves the row.
        let dto: crate::seed::TenantDTO = toml::from_str(&format!(
            r#"
name = "test-tenant"
domains = [{{ id = "{DOMAIN}", cors = [] }}]

[resend]
from = "noreply@example.com"
resend_key = "re_test_key"
template = ""
verify_url = "http://localhost:8080/email/verify"
base_url = "{base_url}"
"#
        ))
        .expect("seed dto parses");
        dto.save(&mut storage, crate::config::OnConflict::Warning, true)
            .await
            .expect("seed");
        let config = crate::server::JanuxConfig {
            seed: Some(vec![dto]),
            ..Default::default()
        };
        let state = crate::server::ServerState::create_with(storage, false, false, &config)
            .await
            .expect("server state");
        (state, tmp)
    }

    fn request_service(state: crate::server::ServerState) -> Service {
        Service::new(
            Router::new()
                .hoop(salvo::affix_state::inject(state))
                .push(Router::with_path("email/request").post(request)),
        )
    }

    /// regression: a successful magic-link request must answer 200.
    /// Before the fix both success branches rendered 200 but never
    /// returned, so the handler fell through to the 401 render.
    #[tokio::test]
    async fn request_returns_200_on_success() {
        use salvo::test::ResponseExt;
        let base_url = spawn_mock_resend().await;
        let (state, _tmp) = email_request_env(&base_url).await;
        let service = request_service(state);

        let mut res = salvo::test::TestClient::post("http://localhost/email/request")
            .add_header("Host", DOMAIN, true)
            .json(&serde_json::json!({ "name": "carol", "email": "carol@example.com" }))
            .send(&service)
            .await;
        assert_eq!(
            res.status_code.expect("status code"),
            StatusCode::OK,
            "a successful request must answer 200"
        );
        let body = res.take_string().await.unwrap_or_default();
        let body: serde_json::Value = serde_json::from_str(&body).unwrap_or_default();
        assert_eq!(body["ok"], true);
    }

    /// The failure contract is unchanged: a malformed request still ends
    /// at the trailing 401 render.
    #[tokio::test]
    async fn request_still_returns_401_on_failure() {
        use salvo::test::ResponseExt;
        let base_url = spawn_mock_resend().await;
        let (state, _tmp) = email_request_env(&base_url).await;
        let service = request_service(state);

        let mut res = salvo::test::TestClient::post("http://localhost/email/request")
            .add_header("Host", DOMAIN, true)
            .json(&serde_json::json!({ "email": "" }))
            .send(&service)
            .await;
        assert_eq!(
            res.status_code.expect("status code"),
            StatusCode::UNAUTHORIZED
        );
        let body = res.take_string().await.unwrap_or_default();
        let body: serde_json::Value = serde_json::from_str(&body).unwrap_or_default();
        assert_eq!(body["ok"], false);
    }

    /// regression: per-recipient throttle — the 4th request for the
    /// same email within the window gets 429 while another recipient keeps
    /// its own budget.
    #[tokio::test]
    async fn request_throttles_per_recipient() {
        let base_url = spawn_mock_resend().await;
        let (state, _tmp) = email_request_env(&base_url).await;
        let service = request_service(state);

        for i in 0..3 {
            let res = salvo::test::TestClient::post("http://localhost/email/request")
                .add_header("Host", DOMAIN, true)
                .json(&serde_json::json!({ "name": "carol", "email": "victim@example.com" }))
                .send(&service)
                .await;
            assert_eq!(
                res.status_code.expect("status code"),
                StatusCode::OK,
                "request {i} is within the per-recipient budget"
            );
        }
        let res = salvo::test::TestClient::post("http://localhost/email/request")
            .add_header("Host", DOMAIN, true)
            .json(&serde_json::json!({ "name": "carol", "email": "victim@example.com" }))
            .send(&service)
            .await;
        assert_eq!(
            res.status_code.expect("status code"),
            StatusCode::TOO_MANY_REQUESTS,
            "the 4th request for the same recipient must be throttled"
        );

        // A different recipient is unaffected.
        let res = salvo::test::TestClient::post("http://localhost/email/request")
            .add_header("Host", DOMAIN, true)
            .json(&serde_json::json!({ "name": "dave", "email": "other@example.com" }))
            .send(&service)
            .await;
        assert_eq!(res.status_code.expect("status code"), StatusCode::OK);
    }

    // ── regression tests (session-gated email add) ────────────────────

    /// Resolve a fixture user's UUID from the live tenant — session
    /// injectors must present the REAL id: credential-first handlers parse
    /// `jwt_data.user` by id, never by name.
    async fn session_user_id(state: &crate::server::ServerState, name: &str) -> String {
        let mut tenant = state.storage.tenant_by_domain(DOMAIN).expect("tenant");
        tenant.user(name).await.expect(name).id.to_string()
    }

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
                mfa: HashSet::from([AuthType::Email.as_str().to_string()]),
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
                mfa: HashSet::from([AuthType::Email.as_str().to_string()]),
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

    fn email_add_service<H: salvo::Handler>(
        state: crate::server::ServerState,
        session: H,
    ) -> Service {
        Service::new(
            Router::new()
                .hoop(salvo::affix_state::inject(state))
                .hoop(session)
                .push(Router::with_path("email/add").post(add))
                .push(Router::with_path("email/add/verify").post(add_verify))
                .push(Router::with_path("email/verify").post(verify)),
        )
    }

    /// The add ceremony succeeds for a session user adding an unowned
    /// address (dispatch via the mock Resend server).
    #[tokio::test]
    async fn add_sends_confirmation_for_unowned_email() {
        use salvo::test::ResponseExt;
        let base_url = spawn_mock_resend().await;
        let (state, _tmp) = email_request_env(&base_url).await;
        {
            let mut tenant = state.storage.tenant_by_domain(DOMAIN).expect("tenant");
            tenant.user_create("alice").await.expect("alice");
        }
        let service = email_add_service(state, inject_alice_session);

        let mut res = salvo::test::TestClient::post("http://localhost/email/add")
            .add_header("Host", DOMAIN, true)
            .json(&serde_json::json!({ "email": "alice2@example.com" }))
            .send(&service)
            .await;
        assert_eq!(
            res.status_code.expect("status code"),
            StatusCode::OK,
            "session-gated add of an unowned email must succeed"
        );
        let body = res.take_string().await.unwrap_or_default();
        let body: serde_json::Value = serde_json::from_str(&body).unwrap_or_default();
        assert_eq!(body["ok"], true);
    }

    /// An address owned by ANY user is refused outright — ownership is
    /// never settled by whoever asks (class).
    #[tokio::test]
    async fn add_refuses_an_owned_email() {
        use salvo::test::ResponseExt;
        let base_url = spawn_mock_resend().await;
        let (state, _tmp) = email_request_env(&base_url).await;
        {
            let mut tenant = state.storage.tenant_by_domain(DOMAIN).expect("tenant");
            tenant.user_create("alice").await.expect("alice");
            tenant.user_create("bob").await.expect("bob");
            tenant
                .email_create("bob", "bob@example.com")
                .await
                .expect("bob email");
        }
        let service = email_add_service(state, inject_alice_session);

        let mut res = salvo::test::TestClient::post("http://localhost/email/add")
            .add_header("Host", DOMAIN, true)
            .json(&serde_json::json!({ "email": "bob@example.com" }))
            .send(&service)
            .await;
        assert_eq!(
            res.status_code.expect("status code"),
            StatusCode::UNAUTHORIZED
        );
        let body = res.take_string().await.unwrap_or_default();
        assert!(body.contains("already in use"), "{body}");
    }

    /// Mint an add-ceremony token the way `add` does (minus the email hop)
    /// and register it under the `email_add:` namespace. Credential-first:
    /// the ceremony's `sub` is the user's UUID — the binding `add_verify`
    /// checks against the completing session.
    async fn issue_add_ceremony(
        state: &crate::server::ServerState,
        user: &str,
        email: &str,
    ) -> String {
        let mut tenant = state.storage.tenant_by_domain(DOMAIN).expect("tenant");
        let uid = tenant.user(user).await.expect("user").id.to_string();
        let token = tenant
            .jwt_authenticate(
                TEST_ISSUER,
                DOMAIN,
                &uid,
                &EmailAddData {
                    email: email.to_string(),
                },
                15,
            )
            .await
            .expect("ceremony token");
        MLINK_CACHE
            .insert(format!("email_add:{DOMAIN}:{token}"), uid)
            .await
            .expect("cache insert");
        token
    }

    /// Completing the ceremony attaches the email to the session's own
    /// user.
    #[tokio::test]
    async fn add_verify_attaches_email_to_the_session_user() {
        use salvo::test::ResponseExt;
        let (state, _tmp) = email_test_env().await;
        let service = email_add_service(state.clone(), inject_alice_session);
        let token = issue_add_ceremony(&state, "alice", "alice2@example.com").await;

        let mut res = salvo::test::TestClient::post("http://localhost/email/add/verify")
            .add_header("Host", DOMAIN, true)
            .json(&serde_json::json!({ "token": token, "email": "alice2@example.com" }))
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
                .user_by_email("alice2@example.com")
                .await
                .expect("attached email")
                .external_id
                .as_deref()
                .unwrap_or(""),
            "alice"
        );
    }

    /// A DIFFERENT session cannot complete someone else's add ceremony —
    /// the token subject and the session user must match.
    #[tokio::test]
    async fn add_verify_refuses_a_foreign_session() {
        let (state, _tmp) = email_test_env().await;
        create_bob(&state).await;
        let service = email_add_service(state.clone(), inject_bob_session);
        let token = issue_add_ceremony(&state, "alice", "alice2@example.com").await;

        let res = salvo::test::TestClient::post("http://localhost/email/add/verify")
            .add_header("Host", DOMAIN, true)
            .json(&serde_json::json!({ "token": token, "email": "alice2@example.com" }))
            .send(&service)
            .await;
        assert_eq!(
            res.status_code.expect("status code"),
            StatusCode::UNAUTHORIZED,
            "a foreign session must not complete the ceremony"
        );

        let mut tenant = state.storage.tenant_by_domain(DOMAIN).expect("tenant");
        assert!(tenant.user_by_email("alice2@example.com").await.is_err());
    }

    /// Namespace separation: an add-ceremony token must not be consumable
    /// at the LOGIN verify endpoint (and vice versa), even though both
    /// share MLINK_CACHE.
    #[tokio::test]
    async fn add_token_is_not_a_login_token() {
        let (state, _tmp) = email_test_env().await;
        let service = email_add_service(state.clone(), inject_alice_session);
        let token = issue_add_ceremony(&state, "alice", "alice2@example.com").await;

        let res = salvo::test::TestClient::post("http://localhost/email/verify")
            .add_header("Host", DOMAIN, true)
            .json(&serde_json::json!({
                "token": token,
                "name": "alice",
                "email": "alice2@example.com",
            }))
            .send(&service)
            .await;
        assert_eq!(
            res.status_code.expect("status code"),
            StatusCode::UNAUTHORIZED,
            "the login ceremony must not consume an add token"
        );
    }

    /// regression: a broken email template must surface as an error the
    /// caller turns into a clean failure, not a panic inside render.
    #[test]
    fn render_email_surfaces_template_errors() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("broken.html");
        std::fs::write(&path, "{{ nope }}").expect("write");
        let cfg = MailCommon {
            from: "noreply@example.com".into(),
            template: path.to_string_lossy().to_string(),
            verify_url: "http://localhost/email/verify".into(),
        };
        assert!(
            render_email(
                &cfg,
                "alice@example.com",
                "Janux login",
                "http://localhost/l",
                "{{ nope }}",
                &BrandContext::default(),
            )
            .is_err(),
            "a template referencing a missing variable must error, not panic"
        );
    }

    /// The `--janux-*` scan keeps literal values (kebab → snake_case) and
    /// skips computed ones — `var()` / `color-mix()` are not consumable by
    /// an email client — and never touches `--mantine-*`.
    #[test]
    fn janux_token_scan_is_literal_only_and_snake_case() {
        let mut tokens = BTreeMap::new();
        scan_janux_tokens(
            ":root {\n  --janux-primary: #be4bdb;\n  --janux-on-primary: #fff;\n  --janux-derived: color-mix(in srgb, red, blue);\n  --janux-ref: var(--janux-primary);\n  --mantine-primary-color-filled: var(--janux-primary);\n}",
            &mut tokens,
        );
        assert_eq!(tokens.get("primary").map(String::as_str), Some("#be4bdb"));
        assert_eq!(tokens.get("on_primary").map(String::as_str), Some("#fff"));
        assert!(
            !tokens.contains_key("derived"),
            "computed values are skipped"
        );
        assert!(!tokens.contains_key("ref"), "var() references are skipped");
        assert!(!tokens.contains_key("mantine_primary_color_filled"));
    }

    /// Chain resolution order: domain subdir > tenant root > embedded
    /// fallbacks — the same order [`crate::pages::serve`] walks for pages.
    #[test]
    fn read_chain_prefers_domain_then_root_then_embeds() {
        let dir = tempfile::tempdir().expect("tempdir");
        let pages = crate::pages::DomainPages {
            root: dir.path().to_path_buf(),
            domain: dir.path().join("app.test"),
        };
        std::fs::create_dir_all(&pages.domain).expect("mkdir");
        std::fs::write(pages.root.join("brand.css"), b"root").expect("write");
        std::fs::write(pages.domain.join("brand.css"), b"domain").expect("write");
        let embed: Vec<Vec<u8>> = vec![b"embed".to_vec()];
        assert_eq!(
            crate::pages::read_chain(Some(&pages), "brand.css", &embed),
            Some(b"domain".to_vec())
        );
        assert_eq!(
            crate::pages::read_chain(Some(&pages), "missing.css", &embed),
            Some(b"embed".to_vec())
        );
        assert_eq!(
            crate::pages::read_chain(None, "brand.css", &embed),
            Some(b"embed".to_vec())
        );
    }

    /// The shipped template is tokenized: rendered with the seeded brand
    /// context it carries the canonical grape colors and the neutral name —
    /// no unresolved placeholders, no leftover hardcoded indigo.
    #[test]
    fn shipped_template_renders_with_seeded_brand() {
        let cfg = MailCommon {
            from: "noreply@example.com".into(),
            template: "email-template.html".into(),
            verify_url: "http://localhost/email/verify".into(),
        };
        let html = render_email(
            &cfg,
            "alice@example.com",
            "Janux login",
            "http://localhost/l?token=t",
            &read_template_lang("email-template.html", "en", None).expect("embedded template"),
            &BrandContext::seeded(),
        )
        .expect("render");
        assert!(html.contains("#be4bdb"), "primary token rendered");
        assert!(html.contains("Janux"), "name rendered");
        assert!(!html.contains("{{"), "no unresolved placeholders left");
        assert!(!html.contains("#4f46e5"), "hardcoded indigo is gone");
    }

    /// Low (P2-15): the template registers as `email.html` — Tera's
    /// autoescape keys off the name and is now ON — so a hostile or typo'd
    /// recipient address cannot inject markup into the rendered email.
    #[test]
    fn rendered_email_escapes_the_recipient_address() {
        let cfg = MailCommon {
            from: "noreply@example.com".into(),
            template: "email-template.html".into(),
            verify_url: "http://localhost/email/verify".into(),
        };
        let html = render_email(
            &cfg,
            "a<b>&\"quoted@example.com",
            "Janux login",
            "http://localhost/l?token=t",
            &read_template_lang("email-template.html", "en", None).expect("embedded template"),
            &BrandContext::seeded(),
        )
        .expect("render");
        assert!(
            !html.contains("<b>"),
            "the address must not inject markup into the email"
        );
        assert!(
            html.contains("a&lt;b&gt;&amp;"),
            "the address is HTML-escaped"
        );
    }

    /// #6: language variants resolve through the chain BEFORE the base
    /// name; a base fork beats the embedded base; with nothing on disk the
    /// embedded last resort renders.
    #[test]
    fn read_template_lang_prefers_variant_then_base_then_last_resort() {
        let dir = tempfile::tempdir().expect("tempdir");
        let root = dir.path();
        // base fork at the root tier
        std::fs::write(root.join("email-template.html"), b"BASE-FORK").expect("write");
        let pages = crate::pages::DomainPages {
            root: root.to_path_buf(),
            domain: root.join("nope"),
        };
        assert_eq!(
            read_template_lang("email-template.html", "de", Some(&pages)).as_deref(),
            Some("BASE-FORK"),
            "no variant anywhere: the base fork wins"
        );
        // domain-tier variant beats the base fork
        std::fs::create_dir_all(root.join("app.test")).expect("mkdir");
        std::fs::write(root.join("app.test/email-template.de.html"), b"VARIANT").expect("write");
        let pages = crate::pages::DomainPages {
            root: root.to_path_buf(),
            domain: root.join("app.test"),
        };
        assert_eq!(
            read_template_lang("email-template.html", "de", Some(&pages)).as_deref(),
            Some("VARIANT")
        );
        // en never takes the variant
        assert_eq!(
            read_template_lang("email-template.html", "en", Some(&pages)).as_deref(),
            Some("BASE-FORK")
        );
        // nothing on disk: the embedded template is the last resort
        let html = read_template_lang("email-template.html", "de", None).expect("embedded");
        assert!(html.contains("Verify &amp; Sign In"), "embedded template");
    }

    /// #6: resolve_lang validates against the locale index (file presence):
    /// explicit beats Accept-Language, subtags match the canonical file tag,
    /// unknown tags fall through, nothing available means `en`.
    #[test]
    fn resolve_lang_validates_against_availability() {
        // the embedded tree ships de/en/es/fr/zh: an embedded locale resolves
        // with no override tree at all
        assert_eq!(resolve_lang(Some("de"), None, None), "de");
        assert_eq!(resolve_lang(None, Some("de-DE,de;q=0.9"), None), "de");
        assert_eq!(resolve_lang(Some("EN"), None, None), "en");
        // a tag no locale file provides falls through to the en floor
        assert_eq!(resolve_lang(Some("ja"), None, None), "en");
        assert_eq!(resolve_lang(None, Some("ja-JP,ja;q=0.9"), None), "en");

        let dir = tempfile::tempdir().expect("tempdir");
        std::fs::create_dir_all(dir.path().join("i18n")).expect("mkdir");
        std::fs::write(dir.path().join("i18n/it.json"), b"{}").expect("write");
        let pages = crate::pages::DomainPages {
            root: dir.path().to_path_buf(),
            domain: dir.path().join("nope"),
        };
        // a DISK-added locale (it — not embedded) resolves; it-IT matches
        // the it FILE tag canonically
        assert_eq!(resolve_lang(Some("it-IT"), None, Some(&pages)), "it");
        assert_eq!(
            resolve_lang(None, Some("it-IT,it;q=0.9"), Some(&pages)),
            "it"
        );
        // unknown explicit falls through to the next candidate
        assert_eq!(resolve_lang(Some("ja"), Some("it"), Some(&pages)), "it");
        assert_eq!(resolve_lang(Some("ja"), None, Some(&pages)), "en");
    }

    /// #6: subjects are flat strings from the locale files — the lang file
    /// wins, untranslated keys fall back to en.json's seed.
    #[test]
    fn email_subject_reads_locale_files() {
        assert_eq!(email_subject("en", None, false), "Janux login");
        assert_eq!(email_subject("en", None, true), "Confirm your email");
        let dir = tempfile::tempdir().expect("tempdir");
        std::fs::create_dir_all(dir.path().join("i18n")).expect("mkdir");
        std::fs::write(
            dir.path().join("i18n/de.json"),
            br#"{"email.subjectLogin": "Janux-Anmeldung"}"#,
        )
        .expect("write");
        let pages = crate::pages::DomainPages {
            root: dir.path().to_path_buf(),
            domain: dir.path().join("nope"),
        };
        assert_eq!(email_subject("de", Some(&pages), false), "Janux-Anmeldung");
        // key absent from de.json → en.json seed
        assert_eq!(
            email_subject("de", Some(&pages), true),
            "Confirm your email"
        );
    }

    /// #7: a Tera SYNTAX error fails validation (boot, fail-closed); the
    /// shipped template parses clean. (`{{ nope }}` is a valid expression
    /// that only fails at RENDER — a missing variable stays a send-time
    /// error, which is the existing render path's job.) The broken template
    /// arrives through the override chain — the one loading path templates
    /// have (the old cwd/absolute disk-first read is gone, and an
    /// unresolvable name falls through to the embedded last resort rather
    /// than erroring).
    #[test]
    fn validate_template_fails_on_syntax_error() {
        let dir = tempfile::tempdir().expect("tempdir");
        std::fs::write(dir.path().join("email-template.html"), b"{% endif %}").expect("write");
        let pages = crate::pages::DomainPages {
            root: dir.path().to_path_buf(),
            domain: dir.path().join("nope"),
        };
        assert!(validate_template("email-template.html", Some(&pages)).is_err());
        assert!(validate_template("email-template.html", None).is_ok());
    }

    /// The shipped brand files seed the context even with no `pages_dir`:
    /// tokens scanned from the embedded `brand.css` (the font seed is
    /// overridden to the Inter stack), name from the embedded `brand.json`.
    #[test]
    fn resolve_brand_seeds_and_overrides_from_shipped_defaults() {
        let brand = resolve_brand(None);
        assert_eq!(
            brand.tokens.get("primary").map(String::as_str),
            Some("#be4bdb")
        );
        assert_eq!(
            brand.tokens.get("on_primary").map(String::as_str),
            Some("#ffffff")
        );
        assert!(
            brand
                .tokens
                .get("font")
                .is_some_and(|f| f.starts_with("'Inter'")),
            "shipped brand.css overrides the font seed: {:?}",
            brand.tokens.get("font")
        );
        assert_eq!(brand.name.as_deref(), Some("Janux"));
        assert!(
            brand.logo.is_none(),
            "the default manifest declares no logo"
        );
    }
    // ── M3: email verification provenance ──────────────────────────────────

    /// M3: provenance is recorded per row — the bare `email_create`
    /// (SCIM/admin path) stays unverified; `email_create_verified`
    /// (post-ceremony path) records the proof; a proven re-attach upgrades
    /// an unverified row, and an unproven re-attach never downgrades one.
    #[tokio::test]
    async fn email_verified_tracks_provenance() {
        let (state, _tmp) = email_test_env().await;
        let mut tenant = state.storage.tenant_by_domain(DOMAIN).expect("tenant");
        tenant.user_create("carol").await.expect("carol");

        tenant
            .email_create("carol", "carol@example.com")
            .await
            .expect("attach");
        let emails = tenant.all_emails(Some("carol")).await.expect("emails");
        assert!(
            !emails[0].verified,
            "an admin/SCIM-path attach must start unverified"
        );

        tenant
            .email_create_verified("carol", "carol@example.com")
            .await
            .expect("proven re-attach");
        let emails = tenant.all_emails(Some("carol")).await.expect("emails");
        assert!(emails[0].verified, "an ownership proof upgrades the row");

        tenant
            .email_create("carol", "carol@example.com")
            .await
            .expect("idempotent re-attach");
        let emails = tenant.all_emails(Some("carol")).await.expect("emails");
        assert!(
            emails[0].verified,
            "an unproven re-attach must never downgrade a verified row"
        );
    }

    /// M3: the magic-link signin ceremony is a fresh proof of ownership —
    /// an unverified (SCIM-provisioned or pre-M3 legacy) row converges to
    /// verified when the user completes the ceremony end to end.
    #[tokio::test]
    async fn signin_ceremony_converges_unverified_row() {
        let (state, _tmp) = email_test_env().await;
        {
            let mut tenant = state.storage.tenant_by_domain(DOMAIN).expect("tenant");
            tenant.user_create("carol").await.expect("carol");
            tenant
                .email_create("carol", "carol@example.com")
                .await
                .expect("unverified attach");
        }
        let service = email_service(state.clone());
        let token = issue_ceremony_for(&state, "carol", "carol@example.com", false).await;

        let (status, _body) = post_verify(
            &service,
            &serde_json::json!({
                "token": token,
                "name": "carol",
                "email": "carol@example.com",
            }),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "signin ceremony succeeds");

        let mut tenant = state.storage.tenant_by_domain(DOMAIN).expect("tenant");
        let emails = tenant.all_emails(Some("carol")).await.expect("emails");
        assert!(
            emails[0].verified,
            "the completed ceremony must converge the row to verified"
        );
    }

    /// M3: the owner-scoped mark (repeat social login re-attestation) never
    /// upgrades a row belonging to a different user.
    #[tokio::test]
    async fn verified_mark_is_owner_scoped() {
        let (state, _tmp) = email_test_env().await;
        let mut tenant = state.storage.tenant_by_domain(DOMAIN).expect("tenant");
        tenant.user_create("carol").await.expect("carol");
        tenant
            .email_create("carol", "carol@example.com")
            .await
            .expect("attach");
        let carol = tenant.user("carol").await.expect("carol").id;
        let alice = tenant.user("alice").await.expect("alice").id;

        tenant
            .email_mark_verified_for(alice, "carol@example.com")
            .await
            .expect("foreign mark is a no-op");
        let emails = tenant.all_emails(Some("carol")).await.expect("emails");
        assert!(
            !emails[0].verified,
            "another user's attestation must not upgrade the row"
        );

        tenant
            .email_mark_verified_for(carol, "carol@example.com")
            .await
            .expect("owner mark");
        let emails = tenant.all_emails(Some("carol")).await.expect("emails");
        assert!(emails[0].verified, "the owner's attestation upgrades");
    }

    // ── self-service removal: sudo gate + last-factor guard ───────────

    /// A freshly authenticated session for alice (sudo window open).
    #[handler]
    async fn inject_fresh_alice(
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
            auth_time: Some(jiff::Timestamp::now().as_second().max(0) as usize),
        });
        ctrl.call_next(req, depot, res).await;
    }

    /// The same identity with the sudo window closed (no `auth_time`):
    /// credential mutations must refuse it before any guard runs.
    #[handler]
    async fn inject_stale_alice(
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
            auth_time: None,
        });
        ctrl.call_next(req, depot, res).await;
    }

    fn remove_self_service(
        state: crate::server::ServerState,
        session: impl salvo::Handler,
    ) -> Service {
        Service::new(
            Router::new().hoop(salvo::affix_state::inject(state)).push(
                Router::with_path("email/remove")
                    .hoop(session)
                    .post(remove_self),
            ),
        )
    }

    /// A removal that leaves another login factor standing succeeds — and the
    /// guard counts across factor types (her mobile keeps the email removable).
    #[tokio::test]
    async fn remove_self_allows_when_another_factor_remains() {
        let (state, _tmp) = email_test_env().await;
        {
            let mut tenant = state.storage.tenant_by_id("test-tenant").expect("tenant");
            tenant
                .mobile_create("alice", "+8613800000001")
                .await
                .expect("mobile");
        }
        let service = remove_self_service(state.clone(), inject_fresh_alice);
        let res = salvo::test::TestClient::post("http://localhost/email/remove")
            .add_header("Host", DOMAIN, true)
            .json(&serde_json::json!({ "email": ALICE_EMAIL }))
            .send(&service)
            .await;
        assert_eq!(res.status_code, Some(StatusCode::OK));
    }

    /// The account's only login factor is refused — removing it would lock the
    /// holder out (G-101), so the guard must catch it before the delete.
    #[tokio::test]
    async fn remove_self_refuses_last_factor() {
        let (state, _tmp) = email_test_env().await;
        let service = remove_self_service(state.clone(), inject_fresh_alice);
        let res = salvo::test::TestClient::post("http://localhost/email/remove")
            .add_header("Host", DOMAIN, true)
            .json(&serde_json::json!({ "email": ALICE_EMAIL }))
            .send(&service)
            .await;
        assert_eq!(res.status_code, Some(StatusCode::BAD_REQUEST));
    }

    /// A stale (non-sudo) session is refused at the gate — a stolen-and-rotated
    /// session must not be able to strip the holder's factors.
    #[tokio::test]
    async fn remove_self_refuses_stale_session() {
        let (state, _tmp) = email_test_env().await;
        let service = remove_self_service(state.clone(), inject_stale_alice);
        let res = salvo::test::TestClient::post("http://localhost/email/remove")
            .add_header("Host", DOMAIN, true)
            .json(&serde_json::json!({ "email": ALICE_EMAIL }))
            .send(&service)
            .await;
        assert_eq!(res.status_code, Some(StatusCode::FORBIDDEN));
    }
}
