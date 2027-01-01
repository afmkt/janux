use anyhow::{Result, anyhow};
use dashmap::DashMap;

use crate::config::OnConflict;
use crate::crypto::{decrypt_secret, encrypt_secret};
use crate::db::JwtVerify;
use crate::db::Tenant;
use crate::server::ServerState;
use crate::tenant::TenantRecord;

use crate::user::User;
use crate::utils::{ApiProblem, ApiResponse, Page};
use toasty::*;

use std::sync::LazyLock;

use crate::cache::EphemCache;

use oauth2::reqwest::Client as HttpClient;
use oauth2::{AuthType, AuthorizationCode, CsrfToken, RedirectUrl};

/// H6: bounded-timeout client for IdP discovery/token/userinfo calls — a
/// hung peer must not pin the caller (and the tenant write guard the
/// callback flow holds). Built on the reqwest re-exported by `oauth2`:
/// the `AsyncHttpClient` impls exist for THAT client type (reqwest 0.12),
/// while the workspace's own reqwest is a newer, distinct type.
///
/// A `User-Agent` is pinned on every request: several REST APIs — GitHub's
/// most notably — reject a request that carries none, answering `403` with an
/// HTML body ("Request forbidden by administrative rules") instead of JSON.
/// That hit the OAuth2-only identity fetch (`fetch_json` -> `user_uri`/
/// `email_uri`), whose plain `.get()` never goes through the `oauth2` crate's
/// own request builder (the only reason the code/token exchange above still
/// got a UA). A generic agent is accepted by every provider, so a client-level
/// default covers discovery, token, and user/email calls alike.
pub(crate) fn social_http_client() -> HttpClient {
    let mut headers = oauth2::reqwest::header::HeaderMap::new();
    headers.insert(
        oauth2::reqwest::header::USER_AGENT,
        oauth2::reqwest::header::HeaderValue::from_static("janux"),
    );
    HttpClient::builder()
        .default_headers(headers)
        .connect_timeout(std::time::Duration::from_secs(5))
        .timeout(std::time::Duration::from_secs(15))
        .build()
        .unwrap_or_else(|_| HttpClient::new())
}

use openidconnect::core::{
    CoreAuthDisplay, CoreAuthPrompt, CoreErrorResponseType, CoreGenderClaim, CoreJsonWebKey,
    CoreJweContentEncryptionAlgorithm, CoreProviderMetadata, CoreResponseType, CoreRevocableToken,
    CoreRevocationErrorResponse, CoreTokenIntrospectionResponse, CoreTokenResponse,
};
use openidconnect::{
    AccessToken, AccessTokenHash, AuthUrl, AuthenticationFlow, Client, ClientId, ClientSecret,
    EmptyAdditionalClaims, EndpointMaybeSet, EndpointNotSet, EndpointSet, IssuerUrl, JsonWebKeySet,
    Nonce, OAuth2TokenResponse, PkceCodeChallenge, PkceCodeVerifier, ProviderMetadata, Scope,
    StandardErrorResponse, TokenResponse, TokenUrl,
};

// use openidconnect::*;

use salvo::http::cookie::{Cookie, SameSite};
use salvo::prelude::*;
use serde::{Deserialize, Serialize};
// use std::collections::HashMap;
// use toasty::*;

// Concrete `Client` type produced by OIDC discovery. `from_provider_metadata`
// returns a client whose auth + token endpoints are set (required for the
// authorization-code flow), so we pin those type-state params here.
type DiscoveredClient = Client<
    EmptyAdditionalClaims,
    CoreAuthDisplay,
    CoreGenderClaim,
    CoreJweContentEncryptionAlgorithm,
    CoreJsonWebKey,
    CoreAuthPrompt,
    StandardErrorResponse<CoreErrorResponseType>,
    CoreTokenResponse,
    CoreTokenIntrospectionResponse,
    CoreRevocableToken,
    CoreRevocationErrorResponse,
    EndpointSet,
    EndpointNotSet,
    EndpointNotSet,
    EndpointNotSet,
    EndpointSet,
    EndpointMaybeSet,
>;

// TTL-based cache of social providers keyed by tenant domain (10 min).
static SOCIAL_PROVIDERS_CACHE: LazyLock<EphemCache<String, Vec<SocialProvider>>> =
    LazyLock::new(|| EphemCache::new("social_providers", Some(600)));

/// Module-level cache for OAuth2 auth sessions during the authorize/verify flow.
pub static SOCIAL_SESSION_CACHE: LazyLock<EphemCache<String, SocialAuthSession>> =
    LazyLock::new(|| EphemCache::new("oauth2_sessions", Some(900)));

/// One-shot login codes issued at the social callback. The callback
/// is a top-level browser navigation, so the session JWT cannot be rendered
/// for JS to read; instead the browser is redirected to the login page with
/// a short-lived one-shot code that the SPA exchanges at `redeem` — the
/// authorization-code pattern applied to the internal hop, so the JWT never
/// appears in a URL, log, or browser history.
pub static SOCIAL_LOGIN_CODE_CACHE: LazyLock<EphemCache<String, LoginCodeEntry>> =
    LazyLock::new(|| EphemCache::new("social_login_codes", Some(120)));

/// Name of the HttpOnly cookie that binds a login code to the browser that
/// completed the IdP round-trip (login-CSRF mitigation, see `redeem`).
pub const SOCIAL_BIND_COOKIE: &str = "janux_social_bind";

/// Name of the HttpOnly cookie that binds a LINK dance to the browser that
/// STARTED it — the `SOCIAL_BIND_COOKIE` pattern applied to the link flow.
/// Set on the `link` initiation 303, required back (and matched against the
/// parked session's `bind`) at the callback before any IdP identity is
/// attached. Without it, a stranger who completes a parked dance (the
/// authorize URL carries only the CSRF `state`) could bind THEIR IdP
/// identity to the linker's account — the link-flow twin of the login CSRF
/// `redeem` already blocks. `SameSite=Lax` so the cookie rides the IdP's
/// cross-site top-level redirect back to the callback, and nothing else;
/// `HttpOnly` + `Secure` keep it out of JS and off plain HTTP.
pub const LINK_BIND_COOKIE: &str = "janux_link_bind";

/// Name of the HttpOnly cookie that binds a LOGIN dance to the browser that
/// STARTED it — the `LINK_BIND_COOKIE` pattern applied to the login flow
/// (P2-15 Low). The login callback used to be bound only at `redeem`, where
/// the CALLBACK itself mints the cookie: a stranger who completes someone
/// else's parked dance by luring the VICTIM to the callback URL (it carries
/// only the CSRF state + the attacker's IdP assertion) gets a fresh cookie
/// in the victim's browser and `redeem` accepts it — the victim ends up
/// operating inside the attacker's account. Set on the `request` initiation
/// 303, required back (constant-time match against the parked session's
/// `bind`) at the callback BEFORE the IdP token exchange. `SameSite=Lax` so
/// it rides the IdP's cross-site top-level redirect back; `HttpOnly` +
/// `Secure` keep it out of JS and off plain HTTP.
pub const SOCIAL_LOGIN_BIND_COOKIE: &str = "janux_social_login_bind";

/// A one-shot login-code entry: the session JWT plus a browser-binding
/// secret. The secret is set as an HttpOnly cookie on the callback's 303
/// and must be presented alongside the code at `redeem`, so a code copied
/// from the address bar (or crafted via an attacker's own login) cannot be
/// exchanged by a different browser.
#[derive(Clone)]
pub struct LoginCodeEntry {
    pub jwt: String,
    pub bind: String,
}

// ── 1. Provider config ─────────────────────────────────────────────────────
#[derive(Debug, toasty::Model, Clone)]

pub struct OAuth2 {
    #[key]
    #[index]
    pub provider_id: uuid::Uuid,
    #[key]
    pub provider_user_id: String,

    #[index]
    pub user_id: uuid::Uuid,

    #[auto]
    pub created_at: jiff::Timestamp,
    #[auto]
    pub updated_at: jiff::Timestamp,

    #[belongs_to(key = provider_id, references = id)]
    pub provider: Deferred<SocialProvider>,

    #[belongs_to(key = user_id, references = id)]
    pub user: Deferred<User>,
}

#[derive(Debug, Clone, toasty::Model, ToSchema, Serialize, Deserialize)]
#[unique(tenant_id, client_id, issuer_url)]
pub struct SocialProvider {
    #[key]
    #[auto]
    pub id: uuid::Uuid,

    pub name: String,
    #[index]
    pub tenant_id: String,

    /// Schema completeness only (D1): lets `TenantRecord::delete()` cascade to
    /// a tenant's social providers. Mirrors `Domain::tenant_record`; auto-pairs
    /// with `TenantRecord::providers` (no `pair` needed — the back-relation is
    /// unique to this model). `#[serde(skip)]` keeps the provider JSON shape and
    /// OpenAPI schema unchanged; `Deferred<TenantRecord>: Default` so legacy rows
    /// still deserialize.
    #[belongs_to(key = tenant_id, references = id)]
    #[serde(skip)]
    pub tenant_record: Deferred<TenantRecord>,

    pub client_id: String,
    pub client_secret: String,
    pub issuer_url: String,
    /// The callback the upstream IdP must redirect the browser back to —
    /// janux's own `social/{id}/verify` endpoint. A FIXED, operator-pinned
    /// value (NOT derived from each request's Host/X-Forwarded-Host): the
    /// upstream IdP validates the incoming `redirect_uri` against exactly the
    /// URI registered in its dashboard, so a per-request value would either
    /// be rejected by every real IdP or be exfiltrable through a forwarded
    /// header. `#[serde(default)]` gives empty for legacy rows that predate
    /// the column; such a provider is fail-closed ("misconfigured") until an
    /// admin re-pins it.
    #[serde(default)]
    pub redirect_uri: String,
    /// The OAuth2-only identity/endpoints config (JSON). When NON-empty the
    /// provider is OAuth2-only — no `/.well-known/openid-configuration`
    /// discovery — and its authorize/token/user endpoints come from this block
    /// instead of `issuer_url`. Empty (the `#[serde(default)]`) ⇒ OIDC
    /// discovery via `issuer_url`, exactly as before, so every existing row is
    /// an OIDC provider unchanged.
    #[serde(default)]
    pub oauth2_config: String,
    #[serde(default = "default_scopes")]
    pub scopes: Vec<String>,

    // OAuth2.provider is a `#[belongs_to(key = provider_id)]`; without this
    // parent-side relation, `provider_delete` would leave the user bindings
    // orphaned instead of cascading. `pair = provider` because toasty matches
    // the pair by field name (parent model snake_case by default) and the
    // child field is `provider`, not `social_provider`. Skipped in serde so
    // the provider JSON shape (and the OpenAPI schema) is unchanged — the
    // bindings are queried explicitly by provider id everywhere, never
    // through this relation.
    #[has_many(pair = provider)]
    #[serde(skip)]
    pub oauth2s: Deferred<Vec<OAuth2>>,
}

pub(crate) fn default_scopes() -> Vec<String> {
    vec![
        "openid".to_string(),
        "email".to_string(),
        "profile".to_string(),
    ]
}

/// The OAuth2-only endpoint + identity config, stored as JSON in the
/// `SocialProvider.oauth2_config` column. When a provider's `oauth2_config` is
/// NON-empty it is OAuth2-only — it publishes no `/.well-known/openid-configuration`
/// discovery document (GitHub, for example) — so the authorize/token/user
/// endpoints come from here instead of discovery, and the user identity is
/// resolved by `GET`-ing `user_uri` with the access token and reading `subject`
/// (and optionally `email`) from the JSON response, in place of an ID token.
///
/// This is what lets an operator add an OAuth2-only IdP via `[seed.social]` in
/// `janux.toml` with no code change.
#[derive(Debug, Clone, PartialEq, Deserialize, Serialize, ToSchema)]
pub struct OAuth2Config {
    /// The authorization endpoint the browser is redirected to.
    pub auth_uri: String,
    /// The token endpoint the authorization code is exchanged at.
    pub token_uri: String,
    /// The user-identity endpoint, `GET` with the access token as a bearer.
    /// Required for OAuth2 providers — there is no ID token to read the
    /// subject from.
    #[serde(default)]
    pub user_uri: String,
    /// Dotted JSON field path into the `user_uri` response holding the stable
    /// subject — GitHub's numeric `id`, for example. The binding is
    /// `(provider_id, subject)`, so this MUST be a stable id, not a mutable
    /// handle (not GitHub `login`, which a user can rename).
    #[serde(default)]
    pub subject: String,
    /// Optional dotted JSON field path into the `user_uri` response holding the
    /// email. Prefer `email_uri` when the email lives in a separate endpoint,
    /// as GitHub's does. M-4: this path is trusted ONLY together with a
    /// declared [`email_verified`](Self::email_verified) field — a bare
    /// address without a verification signal is not an attestation and is
    /// dropped (login is keyed on `subject` regardless).
    #[serde(default)]
    pub email: Option<String>,
    /// Optional endpoint returning a JSON array of email objects
    /// (`{email, primary, verified}`); the primary+verified address is chosen,
    /// else the first verified, else NONE — M-4: an unverified address is
    /// never a fallback, because it would leave janux as an
    /// `email_verified: true` claim downstream.
    #[serde(default)]
    pub email_uri: Option<String>,
    /// Optional dotted JSON field path into the `user_uri` response holding a
    /// BOOLEAN email-verification flag (Google's `verified_email`, for
    /// example). M-4: the bare `email` field is accepted only when this is
    /// declared AND reads as boolean `true` — mirroring the OIDC path's
    /// `email_verified == Some(true)` gate. The `email_uri` path carries its
    /// own per-entry `verified` flag and does not use this.
    #[serde(default)]
    pub email_verified: Option<String>,
}

/// Fail-closed validation for an OAuth2-only provider's config: every endpoint
/// it will call must be a non-empty, parseable http(s) URL, and the network
/// endpoints must be HTTPS (loopback http excepted — see
/// [`require_https_or_loopback`]). An operator-typed typo here would
/// otherwise surface as an opaque runtime error mid-login.
fn validate_oauth2_config(cfg: &OAuth2Config) -> Result<()> {
    for (name, url) in [
        ("auth_uri", &cfg.auth_uri),
        ("token_uri", &cfg.token_uri),
        ("user_uri", &cfg.user_uri),
        ("subject", &cfg.subject),
    ] {
        if url.trim().is_empty() {
            return Err(anyhow!("oauth2 provider config is missing '{name}'"));
        }
        if name != "subject" {
            let parsed = url::Url::parse(url.trim())
                .map_err(|e| anyhow!("oauth2 provider '{name}' is not a valid URL: {e}"))?;
            require_https_or_loopback(name, &parsed)?;
        }
    }
    if let Some(email_uri) = cfg.email_uri.as_deref() {
        let parsed = url::Url::parse(email_uri.trim())
            .map_err(|e| anyhow!("oauth2 provider 'email_uri' is not a valid URL: {e}"))?;
        require_https_or_loopback("email_uri", &parsed)?;
    }
    // M-4: a bare `email` field without a declared `email_verified` field
    // attaches NOTHING at runtime (an unverified address is not an
    // attestation of `email_verified=true`) — surface that at config time so
    // the operator knows why the email never arrives. A warning, not an
    // error: existing configs must keep building (the subject binding —
    // the credential — is unaffected).
    if cfg.email.is_some() && cfg.email_verified.is_none() && cfg.email_uri.is_none() {
        tracing::warn!(
            "oauth2 provider config has `email` but no `email_verified` field — \
             emails will not be attached (M-4); declare the provider's boolean \
             verification field, or use `email_uri` (per-entry verified flags)"
        );
    }
    Ok(())
}

/// Low (P2-15): these endpoints carry the client secret (`token_uri`) and
/// bearer credentials (`user_uri` / `email_uri`) — cleartext http leaks both
/// to the network, and the old parseability-only check let `http://` and
/// even non-http schemes through until request time. HTTPS is required;
/// LOOPBACK http stays allowed for local dev and the mock harnesses (the
/// same posture as `validate_client_uri`'s RFC 8252 native-app exception).
fn require_https_or_loopback(name: &str, url: &url::Url) -> Result<()> {
    match url.scheme() {
        "https" => Ok(()),
        "http" => {
            let loopback = matches!(
                url.host_str(),
                Some("localhost") | Some("127.0.0.1") | Some("::1")
            );
            if loopback {
                Ok(())
            } else {
                Err(anyhow!(
                    "oauth2 provider '{name}' must use https — cleartext http would leak \
                     the client secret / bearer tokens (loopback http is the only exception)"
                ))
            }
        }
        other => Err(anyhow!(
            "oauth2 provider '{name}' must be an http(s) URL (got '{other}')"
        )),
    }
}

/// The per-provider client the registry holds, built by
/// [`SocialProvider::build`]. OIDC providers go through discovery; OAuth2-only
/// providers are built from their `oauth2_config` with no discovery hop.
///
/// Both variants are boxed: the OIDC client carries a large discovery-derived
/// type-state payload, so the enum stays pointer-sized for its small variant
/// instead of reserving the largest variant's space in every entry.
pub enum ProviderClient {
    /// OIDC provider: a client whose endpoints came from `issuer_url`
    /// discovery.
    Oidc(Box<DiscoveredClient>),
    /// OAuth2-only provider: the raw material to build a client on demand
    /// (`auth_uri`/`token_uri`/`user_uri` from config; the decrypted secret and
    /// the row's `issuer_url` — used as the client's stored issuer — held for
    /// the token exchange).
    Oauth2(Box<Oauth2ClientData>),
}

/// The raw material to build an OAuth2-only client on demand, boxed so
/// [`ProviderClient`] stays pointer-sized. The row's `issuer_url` doubles as the
/// client's stored issuer; `client_secret` is decrypted, held for the exchange.
pub struct Oauth2ClientData {
    issuer_url: String,
    client_id: String,
    /// Decrypted client secret, held for the token exchange.
    client_secret: String,
    config: OAuth2Config,
}

/// The wire shape of `admin/provider/list` (G-147): `client_secret` is
/// WRITE-ONLY. The raw model used to serialize straight to the response,
/// handing every admin session (and anything logging responses) the
/// stored secret — plaintext for legacy rows, ciphertext for newer ones.
#[derive(Serialize, ToSchema)]
pub struct ProviderEntry {
    pub id: String,
    /// The operator-given name (the login page's social button label and the
    /// callback path's segment). Exposed so the admin table can show what a
    /// provider IS instead of its UUID.
    pub name: String,
    pub client_id: String,
    pub issuer_url: String,
    /// Exposed so the admin can see / re-pin the registered callback; unlike
    /// `client_secret`, it is NOT write-only (it is public knowledge at the
    /// IdP) but must never be request-derived.
    pub redirect_uri: String,
    pub scopes: Vec<String>,
}

impl From<&SocialProvider> for ProviderEntry {
    fn from(p: &SocialProvider) -> Self {
        ProviderEntry {
            id: p.id.to_string(),
            name: p.name.clone(),
            client_id: p.client_id.clone(),
            issuer_url: p.issuer_url.clone(),
            redirect_uri: p.redirect_uri.clone(),
            scopes: p.scopes.clone(),
        }
    }
}

pub struct SocialLoginEntry {
    pub scopes: Vec<String>,
    pub client: ProviderClient,
    /// The provider's registered callback, threaded from the row so the
    /// authorize request carries the SAME URI the IdP was registered with.
    pub redirect_uri: String,
}

impl SocialProvider {
    pub async fn build(&self) -> Result<ProviderClient> {
        // H6: bounded-timeout shared client (discovery/token/userinfo calls).
        let http_client = social_http_client();
        let plaintext_secret = decrypt_secret(&self.client_secret)?;

        // Empty `oauth2_config` ⇒ OIDC provider: discover the endpoints from
        // `issuer_url`, exactly as before. Non-empty ⇒ an OAuth2-only provider
        // built straight from the config, with no discovery hop.
        if self.oauth2_config.trim().is_empty() {
            let issuer = IssuerUrl::new(self.issuer_url.clone())?;
            let provider_metadata: CoreProviderMetadata =
                ProviderMetadata::discover_async(issuer, &http_client).await?;
            let token_uri = provider_metadata
                .token_endpoint()
                .cloned()
                .ok_or_else(|| anyhow!("provider metadata is missing a token endpoint"))?;
            let client = Client::from_provider_metadata(
                provider_metadata,
                ClientId::new(self.client_id.clone()),
                Some(ClientSecret::new(plaintext_secret)),
            )
            .set_token_uri(token_uri)
            // The oauth2/openidconnect default is HTTP Basic auth, which puts
            // the credentials ONLY in the Authorization header — no client_id
            // in the POST body. Strict IdPs that resolve the client from the
            // form body (janux's own token endpoint included, and the
            // compliance harness duplicates client_id into the body for that
            // reason) reject such requests with
            // `invalid_client: Missing required parameter: client_id`.
            // RFC 6749 §2.3.1 explicitly allows form-body client auth
            // (`client_secret_post`), which every major IdP accepts — so
            // send credentials that way and stay interoperable.
            .set_auth_type(AuthType::RequestBody);
            return Ok(ProviderClient::Oidc(Box::new(client)));
        }

        // OAuth2-only: no discovery — parse and validate the operator config,
        // then hold the raw material to build the client on demand.
        let config: OAuth2Config = serde_json::from_str(&self.oauth2_config)
            .map_err(|e| anyhow!("invalid oauth2_config: {e}"))?;
        validate_oauth2_config(&config)?;
        Ok(ProviderClient::Oauth2(Box::new(Oauth2ClientData {
            issuer_url: self.issuer_url.clone(),
            client_id: self.client_id.clone(),
            client_secret: plaintext_secret,
            config,
        })))
    }
}

impl Tenant {
    pub async fn all_providers(&mut self) -> Vec<SocialProvider> {
        // Shared-DB scoping: an unscoped `SocialProvider::all()` lists every
        // tenant's providers (and their encrypted secrets).
        SocialProvider::filter(SocialProvider::fields().tenant_id().eq(&self.name))
            .exec(&mut self.database)
            .await
            .unwrap_or_default()
    }

    /// One DB-level page of providers, ordered by id so pages are stable and
    /// disjoint. The `limit + 1` probe row (see [`crate::utils::Page`]) is
    /// fetched and folded into `next_offset` internally.
    pub async fn providers_page(&mut self, limit: usize, offset: usize) -> Page<SocialProvider> {
        let (fetch, offset) = crate::utils::page_bounds(limit, offset);
        let rows = SocialProvider::filter(SocialProvider::fields().tenant_id().eq(&self.name))
            .order_by(SocialProvider::fields().id().asc())
            .limit(fetch)
            .offset(offset)
            .exec(&mut self.database)
            .await
            .unwrap_or_default();
        Page::from_rows(rows, limit, offset)
    }

    /// Build a `DashMap` from pre-fetched providers (no DB query).
    /// The provider ROWS for a domain: TTL cache first, DB on miss (and
    /// populate). G-153: split from registry building so callers can drop
    /// the tenant write guard before the discovery network hop —
    /// [`registry_from_providers`] is guard-free.
    pub async fn providers_cached(&mut self, domain: &str) -> Vec<SocialProvider> {
        if let Some(providers) = SOCIAL_PROVIDERS_CACHE.get(domain).await {
            return providers;
        }
        let providers = self.all_providers().await;
        if !providers.is_empty() {
            SOCIAL_PROVIDERS_CACHE
                .insert(domain.to_string(), providers.clone())
                .await
                .ok();
        }
        providers
    }

    /// Invalidate the social providers cache for a tenant's domain.
    /// Call this after a provider is created or deleted.
    pub async fn invalidate_social_cache(&self, domain: &str) {
        SOCIAL_PROVIDERS_CACHE.invalidate(domain).await;
    }
    #[allow(clippy::too_many_arguments)]
    pub async fn provider_create(
        &mut self,
        name: &str,
        client_id: &str,
        client_secret: &str,
        issuer_url: &str,
        redirect_uri: &str,
        scopes: Vec<String>,
        oauth2_config: String,
    ) -> Result<SocialProvider> {
        // The upstream IdP pins the callback URI, so it must be a fixed,
        // operator-controlled value — never a request-derived one. Fail closed
        // on a blank/relative/malformed value, and require its host to be one of
        // the tenant's own domains so a callback can't point the IdP at a
        // foreign host that would steal the auth code.
        let redirect_uri = self.validate_provider_redirect_uri(redirect_uri).await?;
        let encrypted = encrypt_secret(client_secret)?;
        toasty::create!(SocialProvider {
            name,
            tenant_id: self.name.clone(),
            client_id,
            client_secret: encrypted,
            issuer_url,
            redirect_uri,
            oauth2_config,
            scopes,
        })
        .exec(&mut self.database)
        .await
        .map_err(Into::into)
    }

    /// Seed one social provider on boot, honoring the entry's
    /// [`OnConflict`](crate::config::OnConflict) policy. The dedup key is the
    /// row's UNIQUE `(tenant_id, client_id, issuer_url)` constraint — NOT the
    /// seed `id` (which is stored as the row's display `name`, the login
    /// button's label).
    ///
    /// - `Warning` (default): a matching row is left entirely untouched, and
    ///   [`warn_provider_seed_drift`] logs the differing fields when the
    ///   config has drifted — the config edit is NOT applied.
    /// - `Update`: the config is authoritative — the row's mutable fields
    ///   (`name`, `redirect_uri`, `scopes`, `oauth2_config`, `client_secret`)
    ///   are overwritten from the config, with the same fail-closed
    ///   `redirect_uri` validation and at-rest encryption as creation.
    ///
    /// Either mode is a silent no-op when nothing differs, so rebooting
    /// against an unchanged `janux.toml` stays free. New rows (no key match)
    /// delegate to [`provider_create`]. `oauth2_config` empty ⇒ an OIDC
    /// provider (discovery via `issuer_url`); non-empty ⇒ an OAuth2-only
    /// provider whose endpoints come from that config.
    #[allow(clippy::too_many_arguments)]
    pub async fn provider_seed(
        &mut self,
        id: &str,
        client_id: &str,
        client_secret: &str,
        issuer_url: &str,
        redirect_uri: &str,
        scopes: Vec<String>,
        oauth2_config: String,
        on_conflict: OnConflict,
    ) -> Result<()> {
        if let Ok(existing) = SocialProvider::get_by_tenant_id_and_client_id_and_issuer_url(
            &mut self.database,
            &self.name,
            client_id,
            issuer_url,
        )
        .await
        {
            let drift = provider_seed_drift(
                &existing,
                id,
                redirect_uri,
                &scopes,
                &oauth2_config,
                client_secret,
            );
            if drift.is_empty() {
                return Ok(());
            }
            match on_conflict {
                OnConflict::Warning => {
                    warn_provider_seed_drift(&existing, &drift);
                    return Ok(());
                }
                OnConflict::Update => {
                    // Fail closed exactly like creation: the stored URI must
                    // stay an absolute http(s) URL on one of this tenant's
                    // domains — `update` mode does not bypass the guard.
                    let redirect_uri = self.validate_provider_redirect_uri(redirect_uri).await?;
                    let secret = encrypt_secret(client_secret)?;
                    let name = id.to_string();
                    SocialProvider::update_by_id(existing.id)
                        .name(name.clone())
                        .redirect_uri(redirect_uri)
                        .scopes(scopes)
                        .oauth2_config(oauth2_config)
                        .client_secret(secret)
                        .exec(&mut self.database)
                        .await?;
                    tracing::info!(
                        provider = %name,
                        tenant = %self.name,
                        drifted = %drift.join("; "),
                        "social provider seed: on_conflict = \"update\" — applied \
                         the config to the existing row"
                    );
                    return Ok(());
                }
            }
        }
        self.provider_create(
            id,
            client_id,
            client_secret,
            issuer_url,
            redirect_uri,
            scopes,
            oauth2_config,
        )
        .await?;
        Ok(())
    }

    /// Fail-closed validation for a provider's callback URI: it must be an
    /// absolute http(s) URL and its host must be one of the tenant's registered
    /// domains. A foreign host would let the IdP hand the auth code to someone
    /// else; an empty value means the provider predates the column and is not
    /// usable yet.
    async fn validate_provider_redirect_uri(&mut self, redirect_uri: &str) -> Result<String> {
        let trimmed = redirect_uri.trim();
        if trimmed.is_empty() {
            return Err(anyhow!("redirect_uri is required for social login"));
        }
        let parsed = url::Url::parse(trimmed)
            .map_err(|e| anyhow!("redirect_uri is not a valid absolute URL: {e}"))?;
        let scheme = parsed.scheme();
        if scheme != "http" && scheme != "https" {
            return Err(anyhow!(
                "redirect_uri must use http or https (got '{scheme}')"
            ));
        }
        let host = parsed
            .host_str()
            .ok_or_else(|| anyhow!("redirect_uri has no host"))?;
        let domains = self.all_domains().await;
        if !domains.iter().any(|d| d.id.eq_ignore_ascii_case(host)) {
            let list: Vec<&str> = domains.iter().map(|d| d.id.as_str()).collect();
            let names = if list.is_empty() {
                "none registered".to_string()
            } else {
                list.join(", ")
            };
            return Err(anyhow!(
                "redirect_uri host '{host}' is not one of this tenant's domains ({names})"
            ));
        }
        Ok(trimmed.to_string())
    }

    pub async fn provider_delete(&mut self, id: &uuid::Uuid) -> Result<()> {
        SocialProvider::delete_by_id(&mut self.database, id)
            .await
            .map_err(Into::into)
    }

    #[cfg(all(test, janux_internal_tests))]
    #[allow(dead_code)] // fixture: not exercised by every target's tests
    pub async fn all_oauth2(&mut self, username: Option<&str>) -> Result<Vec<OAuth2>> {
        if let Some(user_name) = username {
            // Test fixture: resolve by external join key, then list by id.
            let user = self.user(user_name).await?;
            self.all_oauth2_for_user(user.id).await
        } else {
            // Shared-DB scoping: OAuth2 carries no tenant_id column, so a
            // tenant's bindings are those whose PROVIDER belongs to it
            // (SocialProvider.tenant_id). An unscoped `OAuth2::all()` would
            // return every tenant's social bindings.
            let provider_ids: Vec<uuid::Uuid> = self
                .all_providers()
                .await
                .into_iter()
                .map(|p| p.id)
                .collect();
            if provider_ids.is_empty() {
                return Ok(vec![]);
            }
            OAuth2::filter(toasty::stmt::Expr::in_list(
                OAuth2::fields().provider_id(),
                provider_ids,
            ))
            .exec(&mut self.database)
            .await
            .map_err(Into::into)
        }
    }

    /// UUID-keyed core (credential-first): lists one user's bindings by id —
    /// no name resolution, so a nameless account lists too.
    pub async fn all_oauth2_for_user(&mut self, user_id: uuid::Uuid) -> Result<Vec<OAuth2>> {
        OAuth2::filter(OAuth2::fields().user_id().eq(user_id))
            .exec(&mut self.database)
            .await
            .map_err(Into::into)
    }

    /// Look up the user an IdP identity is bound to: the
    /// `(provider, subject)` pair is the authentication key for social
    /// logins.
    pub async fn oauth2_by_subject(
        &mut self,
        provider_id: &uuid::Uuid,
        provider_user_id: &str,
    ) -> Result<OAuth2> {
        let mut rows: Vec<OAuth2> = OAuth2::filter(
            OAuth2::fields()
                .provider_id()
                .eq(provider_id)
                .and(OAuth2::fields().provider_user_id().eq(provider_user_id)),
        )
        .exec(&mut self.database)
        .await
        .map_err(anyhow::Error::from)?;
        rows.pop()
            .ok_or_else(|| anyhow::anyhow!("no OAuth2 binding for subject"))
    }

    #[cfg(all(test, janux_internal_tests))]
    #[allow(dead_code)] // fixture: not exercised by every target's tests
    pub async fn oauth2_create(
        &mut self,
        user_name: &str,
        provider_id: &uuid::Uuid,
        provider_user_id: String,
    ) -> Result<OAuth2> {
        // Test fixture: resolve by external join key, then bind by id. Credential-first
        // callers (the social ceremony, the session-gated link) hold the user
        // already and call [`oauth2_binding_create`] directly.
        let user = self.user(user_name).await?;
        self.oauth2_binding_create(user.id, provider_id, provider_user_id)
            .await
    }

    /// UUID-keyed core (credential-first): attaches the `(provider, subject)`
    /// binding to the user with the given id, with no name resolution — so a
    /// nameless account (name = NULL) can bind too.
    pub async fn oauth2_binding_create(
        &mut self,
        user_id: uuid::Uuid,
        provider_id: &uuid::Uuid,
        provider_user_id: String,
    ) -> Result<OAuth2> {
        toasty::create!(OAuth2 {
            user_id,
            provider_id,
            provider_user_id,
        })
        .exec(&mut self.database)
        .await
        .map_err(Into::into)
    }

    #[cfg(all(test, janux_internal_tests))]
    #[allow(dead_code)] // fixture: not exercised by every target's tests
    pub async fn oauth2_delete(
        &mut self,
        user_name: &str,
        provider: &uuid::Uuid,
        provider_user_id: &str,
    ) -> Result<()> {
        let user = self.user(user_name).await?;
        self.oauth2_delete_for_user(user.id, provider, provider_user_id)
            .await
    }

    /// UUID-keyed core (credential-first): removes one binding by id —
    /// works for nameless accounts, never touches another user's binding.
    pub async fn oauth2_delete_for_user(
        &mut self,
        user_id: uuid::Uuid,
        provider: &uuid::Uuid,
        provider_user_id: &str,
    ) -> Result<()> {
        OAuth2::filter(
            OAuth2::fields()
                .provider_id()
                .eq(provider)
                .and(OAuth2::fields().provider_user_id().eq(provider_user_id))
                .and(OAuth2::fields().user_id().eq(user_id)),
        )
        .delete()
        .exec(&mut self.database)
        .await
        .map_err(Into::into)
    }

    /// Remove every binding of one provider for a user (self-service unlink:
    /// the holder knows the provider, not the IdP subject). Mirrors
    /// [`oauth2_delete`], which keys on the `(provider, subject)` pair.
    ///
    /// Test fixture: the session-scoped handler calls
    /// [`oauth2_delete_by_provider_for_user`](Self::oauth2_delete_by_provider_for_user)
    /// with the user in hand — this name-keyed entry exists for tests only.
    #[cfg(all(test, janux_internal_tests))]
    #[allow(dead_code)] // fixture: not exercised by every target's tests
    pub async fn oauth2_delete_by_provider(
        &mut self,
        user_name: &str,
        provider: &uuid::Uuid,
    ) -> Result<()> {
        // Test fixture: resolve by external join key, then delete by id.
        let user = self.user(user_name).await?;
        self.oauth2_delete_by_provider_for_user(user.id, provider)
            .await
    }

    /// UUID-keyed core (credential-first): removes the bindings by id —
    /// works for nameless accounts, never touches another user's bindings.
    pub async fn oauth2_delete_by_provider_for_user(
        &mut self,
        user_id: uuid::Uuid,
        provider: &uuid::Uuid,
    ) -> Result<()> {
        OAuth2::filter(
            OAuth2::fields()
                .provider_id()
                .eq(provider)
                .and(OAuth2::fields().user_id().eq(user_id)),
        )
        .delete()
        .exec(&mut self.database)
        .await
        .map(|_| ())
        .map_err(Into::into)
    }
}

/// The fields in which a seed entry differs from the existing `SocialProvider`
/// row it matched — neutral phrasing (no remedy, no "ignored") so both conflict
/// modes can log it. Secret VALUES never reach the log: `client_secret` is
/// compared decrypted, but only the fact of a difference is reported. A config
/// edit that changed `name`/`redirect_uri`/… used to vanish without a trace —
/// surfacing only as the upstream IdP rejecting the STALE stored `redirect_uri`
/// at authorize time, far from the cause.
fn provider_seed_drift(
    existing: &SocialProvider,
    seed_name: &str,
    seed_redirect_uri: &str,
    seed_scopes: &[String],
    seed_oauth2_config: &str,
    seed_client_secret: &str,
) -> Vec<String> {
    let mut drift: Vec<String> = Vec::new();
    if existing.name != seed_name {
        drift.push(format!(
            "name '{}' -> '{}' (config)",
            existing.name, seed_name
        ));
    }
    let stored_redirect = existing.redirect_uri.trim();
    let seed_redirect = seed_redirect_uri.trim();
    if stored_redirect != seed_redirect {
        drift.push(format!(
            "redirect_uri '{}' -> '{}' (config)",
            stored_redirect, seed_redirect
        ));
    }
    // Order-insensitive: reordering the scope list in the file is not drift.
    let mut stored_scopes = existing.scopes.clone();
    stored_scopes.sort();
    let mut seed_scopes_sorted = seed_scopes.to_vec();
    seed_scopes_sorted.sort();
    if stored_scopes != seed_scopes_sorted {
        drift.push(format!(
            "scopes {:?} -> {:?} (config)",
            stored_scopes, seed_scopes_sorted
        ));
    }
    if existing.oauth2_config.trim() != seed_oauth2_config.trim() {
        drift.push("oauth2_config differs (config)".to_string());
    }
    match decrypt_secret(&existing.client_secret) {
        Ok(stored) if stored != seed_client_secret => {
            drift.push("client_secret differs (config)".to_string());
        }
        Ok(_) => {}
        Err(_) => {
            drift.push("client_secret could not be decrypted for comparison".to_string());
        }
    }
    drift
}

/// `on_conflict = "warning"` (the default): the existing row wins — log what
/// the config wanted to change and the ways to apply it.
fn warn_provider_seed_drift(existing: &SocialProvider, drift: &[String]) {
    if drift.is_empty() {
        return;
    }
    tracing::warn!(
        provider = %existing.name,
        tenant = %existing.tenant_id,
        drifted = %drift.join("; "),
        "social provider seed entry matches an existing row but the config \
         has drifted — on_conflict = \"warning\" (the default) does NOT \
         apply config edits; set on_conflict = \"update\", remove the row \
         (admin UI or DB) and restart, or wipe the data volume, to apply"
    );
}

// Parsed token response fields; kept for protocol completeness even where
// the current flows only consume part of them.
#[allow(dead_code)]
pub struct ExchangeResult {
    pub access_token: AccessToken,
    pub token_type: String, // typically "Bearer"
    pub id_token: Option<
        openidconnect::IdToken<
            EmptyAdditionalClaims,
            CoreGenderClaim,
            CoreJweContentEncryptionAlgorithm,
            openidconnect::core::CoreJwsSigningAlgorithm,
        >,
    >,
    pub subject: Option<String>,
    pub email: Option<String>,
}

/// Credential-first social resolve — the single sign-in *and* sign-up path.
///
/// The `(provider, subject)` binding IS the credential (D1): a subject already
/// bound signs in as its owner; an unbound subject provisions a NAMELESS
/// account and attaches the binding. There is no name input and no refuse
/// path — the database decides, exactly like the magic-link and OTP
/// ceremonies. The Q1 guarantee holds structurally: an existing account is
/// reached only through a credential it already holds, because the binding is
/// the only route to it — a subject bound to another account simply signs in
/// as THAT account, never as both.
///
/// Sign-up is all-or-nothing: the binding attach failing rolls the fresh
/// identity (and any email it attached) back, so no half-provisioned account
/// is left behind. The IdP-asserted email is attached only when no other user
/// owns it (M3) — onboarding never merges into an existing account.
pub async fn resolve_or_onboard_social(
    tenant: &mut Tenant,
    provider_id: &uuid::Uuid,
    subject: &str,
    email: Option<&str>,
) -> Result<User> {
    // ── bound subject: sign in as its owner ─────────────────────────────
    if let Ok(binding) = tenant.oauth2_by_subject(provider_id, subject).await {
        let user = tenant.user_by_id(binding.user_id).await?;
        // `email` is only Some when the upstream asserted `email_verified=true`
        // on THIS login; a fresh attestation for an address this user owns
        // converges the row to verified (legacy/SCIM rows self-heal).
        // Owner-scoped, update-only — an address owned by another user is
        // never touched (M3).
        if let Some(email) = email {
            tenant.email_mark_verified_for(user.id, email).await.ok();
        }
        return Ok(user);
    }

    // ── unbound subject: sign up — provision and attach ──────────────────
    let user = tenant.signup_provision_nameless().await?;
    let mut email_attached = false;
    if let Some(email) = email {
        // Fails (and is skipped) when another user already owns the email —
        // onboarding never merges into an existing account. `email` is only
        // Some when the IdP asserted `email_verified=true`, so the row is
        // recorded verified (M3).
        if tenant
            .email_create_for_user(user.id, email, true)
            .await
            .is_ok()
        {
            email_attached = true;
        }
    }
    if let Err(e) = tenant
        .oauth2_binding_create(user.id, provider_id, subject.to_string())
        .await
    {
        if email_attached {
            let email = email.expect("email_attached implies email is Some");
            tenant.email_delete_for_user(user.id, email).await.ok();
        }
        // System-initiated rollback — the caller gate does not apply.
        tenant
            .user_delete_by_id(&crate::role::Caller::Bootstrap, user.id)
            .await
            .ok();
        return Err(e);
    }
    Ok(user)
}

/// Explicit, session-gated identity link. Attaches the
/// `(provider, subject)` binding to `link_user` — never resolves or
/// creates a user, so a link ceremony cannot provision or take over an
/// account. The target is the SESSION's user id (a UUID), never a
/// client-supplied name. A binding that already belongs to ANOTHER user is
/// refused; one already owned by `link_user` is idempotent success. The
/// IdP-asserted email is attached only when no other user owns it (same
/// rule as provisioning) — linking never moves email ownership.
pub async fn link_user_from_social(
    tenant: &mut Tenant,
    link_user: uuid::Uuid,
    provider_id: &uuid::Uuid,
    subject: &str,
    email: Option<&str>,
) -> Result<()> {
    let linked = tenant.user_by_id(link_user).await?;
    match tenant.oauth2_by_subject(provider_id, subject).await {
        Ok(binding) if binding.user_id == linked.id => return Ok(()),
        Ok(_) => return Err(anyhow!("identity already linked to another account")),
        Err(_) => {}
    }
    tenant
        .oauth2_binding_create(linked.id, provider_id, subject.to_string())
        .await?;
    if let Some(email) = email {
        // Fails (and is skipped) when another user already owns the
        // email — linking never merges into an existing account.
        // `email` is only Some when the upstream IdP asserted
        // `email_verified=true`, so the row is recorded verified (M3).
        let _ = tenant.email_create_for_user(linked.id, email, true).await;
    }
    Ok(())
}

// ── 3. Client registry ─────────────────────────────────────────────────────

pub struct SocialLoginRegistry {
    entries: DashMap<uuid::Uuid, SocialLoginEntry>,
}

/// Build a registry from pre-fetched provider rows. Pure network work
/// (OIDC discovery per provider), no tenant access — safe to run with the
/// tenant write guard DROPPED (G-153: a slow or hung IdP must not stall
/// every request for the tenant, the H6 lesson from the login flows).
///
/// A provider whose build fails (discovery unreachable, TLS verification
/// against a private CA, malformed metadata) is omitted from the registry —
/// but the reason is logged at warn level. A silent drop once let a
/// misconfigured IdP surface only as a 422 "not found or misconfigured" at
/// login time, with no server-side trace.
pub async fn registry_from_providers(providers: &[SocialProvider]) -> SocialLoginRegistry {
    let entries = DashMap::new();
    for p in providers {
        match p.build().await {
            Ok(client) => {
                entries.insert(
                    p.id,
                    SocialLoginEntry {
                        scopes: p.scopes.clone(),
                        client,
                        redirect_uri: p.redirect_uri.clone(),
                    },
                );
            }
            // `{err:#}` prints anyhow's full context chain — the layer that
            // names the actual failure (e.g. "invalid peer certificate")
            // rather than the generic top-level message.
            Err(err) => {
                tracing::warn!(
                    provider = %p.name,
                    provider_id = %p.id,
                    "social provider build failed; omitted from login registry: {err:#}"
                );
            }
        }
    }
    SocialLoginRegistry { entries }
}

/// The concrete `Client` type-state produced by [`build_oauth2_client`]: the
/// auth + token endpoints are set (from config), the rest are not — unlike
/// [`DiscoveredClient`], whose jwks endpoint comes from the discovery document
/// (an OAuth2-only provider publishes none).
type Oauth2Client = Client<
    EmptyAdditionalClaims,
    CoreAuthDisplay,
    CoreGenderClaim,
    CoreJweContentEncryptionAlgorithm,
    CoreJsonWebKey,
    CoreAuthPrompt,
    StandardErrorResponse<CoreErrorResponseType>,
    CoreTokenResponse,
    CoreTokenIntrospectionResponse,
    CoreRevocableToken,
    CoreRevocationErrorResponse,
    EndpointSet,
    EndpointNotSet,
    EndpointNotSet,
    EndpointNotSet,
    EndpointSet,
    EndpointNotSet,
>;

/// Build an OAuth2-only client from operator config, with no discovery hop.
/// The client is reconstructed per authorize/exchange call — cheap and
/// stateless — so the registry need not pin its concrete type-state on the
/// entry. `validate_oauth2_config` already checked the endpoints parse.
fn build_oauth2_client(
    issuer_url: &str,
    client_id: &str,
    client_secret: &str,
    config: &OAuth2Config,
) -> Result<Oauth2Client> {
    // No discovery for an OAuth2-only provider: build the client from the
    // operator config. `Client::new` requires an issuer + a JWKS; the row's
    // `issuer_url` is a display/dedup key here (not a discovery endpoint), so
    // it doubles as the stored issuer, and the JWKS is empty — the OAuth2 path
    // never verifies an ID token.
    let client = Client::new(
        ClientId::new(client_id.to_string()),
        IssuerUrl::new(issuer_url.to_string())?,
        JsonWebKeySet::default(),
    )
    .set_client_secret(ClientSecret::new(client_secret.to_string()))
    // Same rationale as the OIDC path in `SocialProvider::build`: send client
    // credentials in the request body (`client_secret_post`) rather than the
    // oauth2 default of Basic-header-only auth, which strict IdPs reject for
    // a missing body `client_id`.
    .set_auth_type(AuthType::RequestBody)
    .set_auth_uri(
        AuthUrl::new(config.auth_uri.trim().to_string())
            .map_err(|e| anyhow!("invalid auth_uri: {e}"))?,
    )
    .set_token_uri(
        TokenUrl::new(config.token_uri.trim().to_string())
            .map_err(|e| anyhow!("invalid token_uri: {e}"))?,
    );
    Ok(client)
}

impl SocialLoginRegistry {
    /// Build an authorization URL with a fresh PKCE challenge.
    ///
    /// Returns `(auth_url, csrf_token)`. The caller **must** persist the CSRF
    /// token together with the PKCE *verifier* secret in the session cache
    /// before redirecting — see [`SocialAuthSession`].
    pub fn authorization_url(
        &self,
        provider_id: &uuid::Uuid,
    ) -> Option<(String, PkceCodeVerifier, CsrfToken, Nonce)> {
        let entry = self.entries.get(provider_id)?;

        // The upstream IdP validates the incoming `redirect_uri` against exactly
        // the URI registered in its dashboard, so we must pin the SAME value the
        // admin registered — stored on the provider row — NOT a per-request
        // derivation. An empty/malformed value (a legacy row that predates the
        // column) means every real IdP would reject the request, so fail closed:
        // return None and let the caller report "not found or misconfigured".
        let redirect = RedirectUrl::new(entry.redirect_uri.clone()).ok()?;

        // Generate a fresh PKCE challenge/verifier pair.
        let (pkce_challenge, pkce_verifier_string) = PkceCodeChallenge::new_random_sha256();

        let csrf = CsrfToken::new_random();
        let nonce = Nonce::new_random();
        // Capture our own nonce so we can verify the ID token on callback (OIDC).
        //
        // The authorize request is built identically for both provider kinds;
        // only the client differs — OIDC clients are held ready, OAuth2-only
        // clients are reconstructed from config. GitHub ignores the `nonce`
        // query param, so it is harmless for OAuth2 providers.
        let (auth_url, csrf_returned, idp_nonce) = match &entry.client {
            ProviderClient::Oidc(client) => {
                let mut auth_req = client
                    .authorize_url(
                        AuthenticationFlow::<CoreResponseType>::AuthorizationCode,
                        move || csrf.clone(),
                        move || nonce.clone(),
                    )
                    .set_redirect_uri(std::borrow::Cow::Owned(redirect));
                // Add each scope individually — passing them comma-joined creates
                // a single composite scope that the IdP won't understand.
                for scope_str in &entry.scopes {
                    auth_req = auth_req.add_scope(Scope::new(scope_str.clone()));
                }
                auth_req.set_pkce_challenge(pkce_challenge).url()
            }
            ProviderClient::Oauth2(data) => {
                let client = match build_oauth2_client(
                    &data.issuer_url,
                    &data.client_id,
                    &data.client_secret,
                    &data.config,
                ) {
                    Ok(c) => c,
                    // A typo in the operator's config surfaces as a 400 ("not
                    // found or misconfigured") rather than a redirect to a
                    // malformed URL.
                    Err(_) => return None,
                };
                let mut auth_req = client
                    .authorize_url(
                        AuthenticationFlow::<CoreResponseType>::AuthorizationCode,
                        move || csrf.clone(),
                        move || nonce.clone(),
                    )
                    .set_redirect_uri(std::borrow::Cow::Owned(redirect));
                for scope_str in &entry.scopes {
                    auth_req = auth_req.add_scope(Scope::new(scope_str.clone()));
                }
                auth_req.set_pkce_challenge(pkce_challenge).url()
            }
        };
        Some((
            auth_url.to_string(),
            pkce_verifier_string,
            csrf_returned,
            idp_nonce,
        ))
    }

    /// Exchange an authorization code for tokens + ID token.
    /// Call this method afer CSRF checking
    pub async fn exchange_code(
        &self,
        provider_id: &uuid::Uuid,
        auth_code: AuthorizationCode,
        pkce_verifier: PkceCodeVerifier,
        nonce: &Nonce,
    ) -> Result<ExchangeResult> {
        let entry = self
            .entries
            .get(provider_id)
            .ok_or_else(|| anyhow!("provider '{}' not found in registry", provider_id))?;

        // H6: bounded-timeout shared client (discovery/token/userinfo calls).
        let http_client = social_http_client();

        match &entry.client {
            // OIDC: the ID token carries the identity; verify it via the
            // provider's JWKS, as before.
            ProviderClient::Oidc(client) => {
                let token_response = client
                    .exchange_code(auth_code)
                    .set_pkce_verifier(pkce_verifier)
                    .request_async(&http_client)
                    .await
                    .map_err(|err| anyhow!("token exchange failed: {}", err_chain(&err)))?;

                let id_token = token_response
                    .id_token()
                    .ok_or_else(|| anyhow!("Server did not return an ID token"))?;

                let id_token_verifier = client.id_token_verifier();
                let claim = id_token.claims(&id_token_verifier, nonce)?;

                if let Some(hash) = claim.access_token_hash() {
                    let actual_hash = AccessTokenHash::from_token(
                        token_response.access_token(),
                        id_token.signing_alg()?,
                        id_token.signing_key(&id_token_verifier)?,
                    )?;
                    if actual_hash != *hash {
                        return Err(anyhow!("Invalid access token"));
                    }
                }

                let access_token = token_response.access_token().secret().to_string();
                let token_type = token_response.token_type().as_ref().to_string();
                let subject = Some(claim.subject().to_string());
                let email = match claim.email_verified() {
                    Some(true) => claim.email().map(|e| e.to_string()),
                    _ => None,
                };

                Ok(ExchangeResult {
                    access_token: openidconnect::AccessToken::new(access_token),
                    token_type,
                    id_token: Some(id_token.clone()),
                    subject,
                    email,
                })
            }

            // OAuth2-only: there is no ID token, so the identity is resolved
            // from the provider's user endpoint (keyed by the configured
            // `subject` field) instead of an ID-token claim.
            ProviderClient::Oauth2(data) => {
                let client = build_oauth2_client(
                    &data.issuer_url,
                    &data.client_id,
                    &data.client_secret,
                    &data.config,
                )?;
                let token_response = client
                    .exchange_code(auth_code)
                    .set_pkce_verifier(pkce_verifier)
                    .request_async(&http_client)
                    .await
                    .map_err(|err| anyhow!("token exchange failed: {}", err_chain(&err)))?;

                let access_token = token_response.access_token().secret().to_string();
                let token_type = token_response.token_type().as_ref().to_string();
                let (subject, email) =
                    resolve_oauth2_identity(&data.config, &access_token, &http_client).await?;

                Ok(ExchangeResult {
                    access_token: openidconnect::AccessToken::new(access_token),
                    token_type,
                    id_token: None,
                    subject: Some(subject),
                    email,
                })
            }
        }
    }
}

/// Resolve an OAuth2-only provider's user identity from its `user_uri` (and
/// optional `email_uri`), replacing the ID token an OIDC provider would have
/// supplied. The access token is the bearer for both calls. Fail-closed: a
/// missing/empty `subject` is an error — it is the `(provider, subject)`
/// binding key, so a blank one could collide.
async fn resolve_oauth2_identity(
    config: &OAuth2Config,
    access_token: &str,
    http: &HttpClient,
) -> Result<(String, Option<String>)> {
    let user = fetch_json(http, &config.user_uri, access_token)
        .await
        .map_err(|e| anyhow!("user fetch failed: {e}"))?;

    let subject = extract_json(&user, &config.subject)
        .and_then(|v| json_scalar(&v))
        .ok_or_else(|| {
            anyhow!(
                "subject field '{}' not found or not a scalar in the user response",
                config.subject
            )
        })?;
    if subject.is_empty() {
        return Err(anyhow!("subject field '{}' is empty", config.subject));
    }

    // The email, when present: a dedicated `email_uri` (GitHub's shape — an
    // array of `{email, primary, verified}`) wins, else the bare `email`
    // field — accepted only with an operator-declared `email_verified`
    // flag reading `true` (M-4) — else no email (login still succeeds; the
    // binding is on `subject`). Both branches are verified-ONLY: an
    // unverified address must never leave janux as an `email_verified:
    // true` claim.
    let email = if let Some(email_uri) = config.email_uri.as_deref() {
        let emails = fetch_json(http, email_uri, access_token)
            .await
            .map_err(|e| anyhow!("email fetch failed: {e}"))?;
        pick_primary_verified_email(&emails)
    } else {
        config
            .email
            .as_deref()
            .and_then(|field| {
                pick_bare_verified_email(&user, field, config.email_verified.as_deref())
            })
    };

    Ok((subject, email))
}

/// Flatten an error and its `source()` chain into one colon-joined line
/// ("top: cause: cause's cause"). reqwest/hyper errors Display ONLY their top
/// layer — "error sending request for url (...)" — while the actionable cause
/// (DNS failure, connection refused/reset, TLS error) lives in the source
/// chain; oauth2's `RequestTokenError::Request` likewise Displays the bare
/// "Request failed". Without the walk, neither the 422 body nor the logs ever
/// see WHY a provider call failed.
fn err_chain(e: &(dyn std::error::Error + 'static)) -> String {
    let mut msg = e.to_string();
    let mut cur = e.source();
    while let Some(cause) = cur {
        let text = cause.to_string();
        if msg.ends_with(&text) {
            break; // a wrapper that repeats its source's message adds nothing
        }
        msg.push_str(": ");
        msg.push_str(&text);
        cur = cause.source();
    }
    msg
}

/// `GET` a URL with a bearer token and parse the body as JSON, on the shared
/// bounded-timeout client (H6). Uses `.text()` + `serde_json` rather than
/// reqwest's `.json()` because the `oauth2`-re-exported client is built without
/// its `json` feature.
async fn fetch_json(http: &HttpClient, url: &str, token: &str) -> Result<serde_json::Value> {
    let body = http
        .get(url.trim())
        .header(
            oauth2::reqwest::header::AUTHORIZATION,
            format!("Bearer {token}"),
        )
        .send()
        .await
        .map_err(|e| anyhow!("http request failed: {}", err_chain(&e)))?
        .text()
        .await
        .map_err(|e| anyhow!("http body read failed: {}", err_chain(&e)))?;
    serde_json::from_str(&body).map_err(|e| anyhow!("response is not JSON: {e}"))
}

/// Dotted-path lookup into a JSON document: each `.`-separated segment descends
/// into an object field or array index. An empty path returns the document
/// itself; a missing segment returns `None`.
fn extract_json(doc: &serde_json::Value, path: &str) -> Option<serde_json::Value> {
    let mut cur = doc;
    for seg in path.split('.').filter(|s| !s.is_empty()) {
        cur = if let Ok(idx) = seg.parse::<usize>() {
            cur.get(idx)?
        } else {
            cur.get(seg)?
        };
    }
    Some(cur.clone())
}

/// Render a JSON scalar (string/number/bool) as the subject string; objects and
/// arrays are not valid subjects and yield `None`.
fn json_scalar(v: &serde_json::Value) -> Option<String> {
    match v {
        serde_json::Value::String(s) => Some(s.clone()),
        serde_json::Value::Number(n) => Some(n.to_string()),
        serde_json::Value::Bool(b) => Some(b.to_string()),
        _ => None,
    }
}

/// Pick the email from a provider's emails array (GitHub's `/user/emails`
/// shape): the primary+verified address, else the first verified, else
/// NONE. M-4: an unverified address is NEVER a fallback — an
/// attacker-controlled unverified address persisted as `verified=true`
/// leaves janux as an `email_verified: true` claim downstream
/// (userinfo/ID tokens/outbound SCIM) → email-claim impersonation.
/// Login is keyed on `subject`, so dropping the email degrades
/// gracefully. Non-array responses yield `None`.
fn pick_primary_verified_email(emails: &serde_json::Value) -> Option<String> {
    let arr = emails.as_array()?;
    let mut first_verified = None;
    for e in arr {
        let Some(email) = e.get("email").and_then(|v| v.as_str()) else {
            continue;
        };
        let email = email.to_string();
        let primary = e.get("primary").and_then(|v| v.as_bool()).unwrap_or(false);
        let verified = e.get("verified").and_then(|v| v.as_bool()).unwrap_or(false);
        if primary && verified {
            return Some(email);
        }
        if verified {
            first_verified.get_or_insert(email);
        }
    }
    first_verified
}

/// The bare-`email`-field branch of an OAuth2-only provider's identity
/// resolution (M-4): the address is accepted ONLY when the operator
/// declared an `email_verified` field (a dotted path into the same user
/// document) AND it reads as boolean `true` — mirroring the OIDC path's
/// `email_verified == Some(true)` gate. A bare address with no
/// verification signal, a `false`/non-boolean flag, or a missing field
/// all yield `None`; login is keyed on `subject` regardless.
fn pick_bare_verified_email(
    user: &serde_json::Value,
    email_field: &str,
    verified_field: Option<&str>,
) -> Option<String> {
    let address = extract_json(user, email_field)
        .and_then(|v| v.as_str().map(str::to_string))?;
    let verified_field = verified_field?;
    let verified = extract_json(user, verified_field)
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    verified.then_some(address)
}

/// Session state persisted in `ServerState.cache` during the OAuth dance.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SocialAuthSession {
    /// Provider id (matches callback path segment).
    pub provider: uuid::Uuid,
    /// CSRF state token — validated against the IdP's `state` query param.
    pub csrf_token: String,
    /// PKCE code *verifier* secret (not the challenge) — needed for `/token`.
    pub pkce_verifier_secret: String,
    /// OIDC nonce sent with the authorize request — used to verify the ID token on callback.
    pub nonce: Nonce,
    /// Parked OIDC `/authorize` context carried from the login page:
    /// the `client_id` + `state` query params the SPA needs after login to
    /// resume the authorization request via `/authorize/resume`. `state` is
    /// the server-side `auth_pending` cache key, so nothing about the parked
    /// request itself travels through the external IdP.
    pub oidc_client_id: Option<String>,
    pub oidc_state: Option<String>,
    /// Post-login `redirect_uri` carried from the login page for the
    /// non-OIDC hop (validated by the frontend).
    pub redirect_uri: Option<String>,
    /// set when the dance was started via `link` — the IdP identity
    /// must be attached to THIS (session-derived) user, as a UUID, instead
    /// of running the resolve-or-provision login path. `#[serde(default)]`
    /// keeps entries parked before this field existed login-only.
    #[serde(default)]
    pub link_user: Option<uuid::Uuid>,
    /// Browser binding for a dance: a random secret set as the
    /// `LINK_BIND_COOKIE` (link) or `SOCIAL_LOGIN_BIND_COOKIE` (login)
    /// HttpOnly cookie at initiation and required back (constant-time match)
    /// at the callback BEFORE any identity is attached / session minted.
    /// Ties the dance's completion to the browser that started it — see
    /// [`LINK_BIND_COOKIE`] and [`SOCIAL_LOGIN_BIND_COOKIE`]. `None` on
    /// entries parked before the field existed — such a callback is refused
    /// (fail closed; parked sessions live at most 15 minutes). The login
    /// flow additionally binds callback→`redeem` via [`SOCIAL_BIND_COOKIE`].
    #[serde(default)]
    pub bind: Option<String>,
    /// Requested session lifetime in MINUTES (G-90), clamped at request
    /// time to the 15-minute ceiling — the callback mint honors it.
    /// `#[serde(default)]` → entries parked before this field existed
    /// mint at the ceiling, as before.
    #[serde(default)]
    pub lifetime_min: Option<i32>,
}

/// Generate a unique key prefix so every `request` call writes to its own
/// one-shot slot inside the 15-minute moka cache.
fn auth_key(domain: &str, csrf: &CsrfToken) -> String {
    format!("{}:oauth2:{}", domain, csrf.secret())
}

/// Post-callback landing URL: the login page plus a one-shot `code`
/// to redeem for the session JWT at `redeem`, plus any return context
/// carried through the social round-trip. Always a same-origin relative
/// path — the callback never redirects off-site.
fn landing_url(session: &SocialAuthSession, code: &str) -> String {
    let mut url = format!("/login?code={}", urlencoding::encode(code));
    if let Some(client_id) = &session.oidc_client_id {
        url.push_str(&format!("&client_id={}", urlencoding::encode(client_id)));
    }
    if let Some(state) = &session.oidc_state {
        url.push_str(&format!("&state={}", urlencoding::encode(state)));
    }
    if let Some(redirect_uri) = &session.redirect_uri {
        url.push_str(&format!(
            "&redirect_uri={}",
            urlencoding::encode(redirect_uri)
        ));
    }
    url
}

/// A post-link / redirect target must be a same-origin relative path — never an
/// absolute/foreign URL or a `//host` scheme-relative one — so a crafted
/// `redirect_uri` cannot bounce the just-authenticated user off site.
///
/// M-5: backslashes are rejected too. WHATWG URL parsing resolves `/\evil.com`
/// and `/\/evil.com` to the FOREIGN origin `//evil.com` (browsers treat `\` as
/// `/` in the path-authority position), so a target passing the `/`+`//`+`://`
/// checks above can still open-redirect off site. A legitimate same-origin path
/// never contains `\`, so refusing it is safe.
fn same_origin_path(target: &str) -> bool {
    let t = target.trim();
    t.starts_with('/') && !t.starts_with("//") && !t.contains("://") && !t.contains('\\')
}

/// The post-link landing: the admin "Connect" screen returns to its own
/// `redirect_uri` (e.g. `/admin`) with a `social_linked` (success) or
/// `social_link_failed` marker the SPA surfaces; with no target it falls back
/// to the login page.
fn link_landing_url(session: &SocialAuthSession, marker: &str, provider: &uuid::Uuid) -> String {
    let provider_str = provider.to_string();
    let p = urlencoding::encode(&provider_str);
    let q = format!("{marker}={p}");
    match &session.redirect_uri {
        Some(target) => {
            if target.contains('?') {
                format!("{target}&{q}")
            } else {
                format!("{target}?{q}")
            }
        }
        None => format!("/login?{q}"),
    }
}

/// A 303 to `location`: the social callback is a top-level navigation, so the
/// SPA lands there (not a raw JSON body).
fn redirect_to(res: &mut Response, location: &str) {
    // Low (P2-15): fail CLOSED on a header value that cannot be
    // represented — the `.unwrap()` used to panic the request task on
    // anything `HeaderValue::from_str` rejects (the live vector: a control
    // character in the link-flow `redirect_uri` — CRLF is a
    // response-splitting attempt). The OIDC equivalent already fails
    // closed with a 400.
    match salvo::http::HeaderValue::from_str(location) {
        Ok(value) => {
            res.status_code(StatusCode::SEE_OTHER);
            res.headers_mut().insert(salvo::http::header::LOCATION, value);
        }
        Err(_) => {
            res.status_code(StatusCode::BAD_REQUEST);
            res.render(Json(ApiProblem::bad_request(
                "redirect location is not header-representable",
            )));
        }
    }
}

#[endpoint(
    summary = "Start social (OAuth2/OIDC) login or sign-up via redirect to IdP",

    description = "The single social entry: starts the OAuth dance and the \
        callback (`verify`) decides sign-in vs sign-up from the credential — \
        an `(provider, subject)` binding that already exists signs in as its \
        owner, an unbound subject provisions a nameless account and attaches \
        the binding. There is no name input.",

    parameters(("id" = String, Path, description = "Provider id, e.g. `github`")),
    responses((status_code = 303, description = "Redirect to IdP auth page"))
)]
pub async fn request(req: &mut Request, depot: &mut Depot, res: &mut Response) {
    start_social_dance(req, depot, res).await
}

/// Shared start of the OAuth2/OIDC dance. Credential-first: nothing about the
/// user rides along — the callback's `(provider, subject)` binding is the whole
/// decision (see [`resolve_or_onboard_social`]).
async fn start_social_dance(req: &mut Request, depot: &mut Depot, res: &mut Response) {
    let state = depot
        .get_typed::<ServerState>()
        .expect("ServerState not found");

    // The route segment is `{id}` (see router.rs) — reading any other name
    // silently yields an empty provider id and a 400 for every request.

    let provider_id = match req.param::<uuid::Uuid>("id") {
        Some(id) => id,
        None => {
            res.status_code(StatusCode::BAD_REQUEST);
            return res.render(Json(ApiProblem::validation_error("invalid provider id")));
        }
    };

    // 1. Grab the tenant so we can query SocialProvider records from DB.
    let domain = crate::utils::get_domain(req, state)
        .unwrap_or("")
        .to_string();

    let mut tenant = match state.storage.tenant_by_domain(domain.as_ref()) {
        Some(t) => t,
        None => {
            res.status_code(StatusCode::INTERNAL_SERVER_ERROR);
            return res.render(Json(ApiProblem::validation_error("tenant not found")));
        }
    };

    // 2. Build the registry (in-memory client pool) from discovered providers.
    // Uses TTL-based cache in Storage — invalidated on provider CRUD.
    // G-153: the provider ROWS come from the guarded DB/cache, but OIDC
    // discovery is a network hop — drop the tenant write guard first (the
    // H6 head-of-line-blocking lesson from the login flows).
    let providers = tenant.providers_cached(domain.as_ref()).await;
    drop(tenant);
    let registry = registry_from_providers(&providers).await;

    // 3. Generate auth URL + fresh PKCE challenge + nonce.
    let (auth_url, pkce_verifier, csrf, nonce) = match registry.authorization_url(&provider_id) {
        Some(tuple) => tuple,
        None => {
            res.status_code(StatusCode::BAD_REQUEST);
            return res.render(Json(ApiProblem::validation_error(&format!(
                "Provider '{}' not found or misconfigured",
                provider_id
            ))));
        }
    };

    // 4. Persist the full auth session in server cache (for verify to consume).
    // The login page's return context (parked OIDC `/authorize` params or a
    // plain post-login `redirect_uri`) rides along in the session record so
    // the callback knows where to send the user afterwards — the
    // external IdP only ever sees our opaque CSRF `state`.
    //
    // P2-15 Low: the LOGIN dance gets the same browser binding the LINK
    // dance has always had — a fresh secret parked here AND set as the
    // SOCIAL_LOGIN_BIND_COOKIE on the initiation 303 below; the callback
    // requires it back before the IdP token exchange. Without it, a stranger
    // who lures the victim to a completed callback URL (state + the
    // attacker's IdP assertion) mints a session for the ATTACKER's account
    // in the victim's browser — login CSRF.
    let bind = crate::oidc::random_urlsafe_string();
    let session = SocialAuthSession {
        provider: provider_id,
        csrf_token: csrf.secret().to_string(),
        pkce_verifier_secret: pkce_verifier.secret().to_string(),
        nonce,
        oidc_client_id: req.query::<String>("client_id").filter(|s| !s.is_empty()),
        oidc_state: req.query::<String>("state").filter(|s| !s.is_empty()),
        redirect_uri: req
            .query::<String>("redirect_uri")
            .filter(|s| !s.is_empty()),
        // Credential-first: no login-form input rides the dance — the
        // callback resolves purely from the `(provider, subject)` binding.
        link_user: None,
        bind: Some(bind.clone()),
        // G-90: `lifetime` (seconds) requested at initiation, clamped to
        // the 15-minute ceiling; the callback mint honors it.
        lifetime_min: Some(crate::utils::clamped_token_lifetime_minutes(
            req.query::<String>("lifetime")
                .and_then(|s| s.parse::<i64>().ok()),
            15,
        )),
    };
    let key = auth_key(domain.as_str(), &csrf);
    if SOCIAL_SESSION_CACHE.insert(key, session).await.is_err() {
        res.status_code(StatusCode::INTERNAL_SERVER_ERROR);
        return res.render(Json(ApiProblem::validation_error(
            "failed to cache auth session",
        )));
    }

    // 5. Redirect the user-agent to the IdP's authorization page. A URL the
    // IdP library produced should always parse; if it somehow does not, fail
    // closed with a server error instead of redirecting somewhere bogus.
    let location = match url::Url::parse(&auth_url) {
        Ok(u) => u,
        Err(_) => {
            res.status_code(StatusCode::INTERNAL_SERVER_ERROR);
            return res.render(Json(ApiProblem::server_error(
                "provider produced an invalid authorization URL",
            )));
        }
    };
    // The bind cookie rides the initiation 303 (same-origin response, so it
    // is stored), then travels back on the IdP's cross-site top-level
    // redirect — `Lax` sends it there and nowhere foreign (the LINK flow's
    // dance, P2-15 Low).
    let cookie = Cookie::build((SOCIAL_LOGIN_BIND_COOKIE, bind))
        .path("/api/v1/auth/social")
        .http_only(true)
        .secure(true)
        .same_site(SameSite::Lax)
        .build();
    res.add_cookie(cookie);
    res.status_code(StatusCode::SEE_OTHER);
    res.headers_mut().insert(
        salvo::http::header::LOCATION,
        salvo::http::HeaderValue::from_str(location.as_str()).unwrap(),
    );
}

#[endpoint(
    summary = "Link an IdP identity to the session's own account",

    parameters(("id" = String, Path, description = "Provider id, e.g. `github`")),
    responses(
        (status_code = 303, description = "Redirect to IdP auth page"),
        (status_code = 401, description = "No valid session", body = ApiProblem)
    )
)]
pub async fn link(req: &mut Request, depot: &mut Depot, res: &mut Response) {
    // session-gated — the identity the IdP binding attaches to is
    // the session's own user (a UUID), never anything client-supplied.
    let user = match depot.get_typed_mut::<JwtVerify>() {
        // G-132 sudo mode: linking an external identity requires a freshly
        // AUTHENTICATED session, not a merely rotated one.
        Ok(v) if !crate::verify::session_is_fresh(v) => {
            crate::verify::mark_reauth_required(res);
            res.render(Json(ApiProblem::forbidden_reason(
                "session too old; re-authenticate and retry",
            )));
            return;
        }
        Ok(v) => match uuid::Uuid::parse_str(&v.jwt_data.user) {
            Ok(id) => id,
            // A session whose subject is not a user id is broken — fail closed.
            Err(_) => {
                res.status_code(StatusCode::UNAUTHORIZED);
                return res.render(Json(ApiProblem::unauthorized()));
            }
        },
        Err(_) => {
            res.status_code(StatusCode::UNAUTHORIZED);
            return res.render(Json(ApiProblem::unauthorized()));
        }
    };
    let state = depot
        .get_typed::<ServerState>()
        .expect("ServerState not found");

    let provider_id = match req.param::<uuid::Uuid>("id") {
        Some(id) => id,
        None => {
            res.status_code(StatusCode::BAD_REQUEST);
            return res.render(Json(ApiProblem::validation_error("invalid provider id")));
        }
    };
    crate::audit::record_target_detail(
        res,
        "credential",
        &format!("social:{provider_id}"),
        &format!("user={user},flow=link"),
    );
    let domain = crate::utils::get_domain(req, state)
        .unwrap_or("")
        .to_string();

    let mut tenant = match state.storage.tenant_by_domain(domain.as_ref()) {
        Some(t) => t,
        None => {
            res.status_code(StatusCode::INTERNAL_SERVER_ERROR);
            return res.render(Json(ApiProblem::validation_error("tenant not found")));
        }
    };

    // G-153: same guard-drop as the login request handler — OIDC
    // discovery is a network hop and must not hold the tenant write lock.
    let providers = tenant.providers_cached(domain.as_ref()).await;
    drop(tenant);
    let registry = registry_from_providers(&providers).await;

    let (auth_url, pkce_verifier, csrf, nonce) = match registry.authorization_url(&provider_id) {
        Some(tuple) => tuple,
        None => {
            res.status_code(StatusCode::BAD_REQUEST);
            return res.render(Json(ApiProblem::validation_error(&format!(
                "Provider '{}' not found or misconfigured",
                provider_id
            ))));
        }
    };

    // Same dance as login, but flagged for the callback: no OIDC parking
    // context (there is no RP to return to), and the session user rides
    // along as the link target. The optional `redirect_uri` is the
    // post-link landing (e.g. the admin "Connect" screen returns to
    // `/admin`); it must be a same-origin path so a crafted value cannot
    // bounce the just-authenticated user off site.
    // Browser binding for this dance: a fresh secret parked in the session
    // AND set as the LINK_BIND_COOKIE HttpOnly cookie on the initiation
    // 303 — the callback requires it back before attaching any identity
    // (see `verify` and [`LINK_BIND_COOKIE`]).
    let bind = crate::oidc::random_urlsafe_string();
    let session = SocialAuthSession {
        provider: provider_id,
        csrf_token: csrf.secret().to_string(),
        pkce_verifier_secret: pkce_verifier.secret().to_string(),
        nonce,
        oidc_client_id: None,
        oidc_state: None,
        redirect_uri: req
            .query::<String>("redirect_uri")
            .filter(|s| !s.is_empty() && same_origin_path(s)),
        link_user: Some(user),
        bind: Some(bind.clone()),
        // G-90: same clamped `lifetime` query parameter as the login
        // initiation — the re-minted session honors it.
        lifetime_min: Some(crate::utils::clamped_token_lifetime_minutes(
            req.query::<String>("lifetime")
                .and_then(|s| s.parse::<i64>().ok()),
            15,
        )),
    };
    let key = auth_key(domain.as_str(), &csrf);
    if SOCIAL_SESSION_CACHE.insert(key, session).await.is_err() {
        res.status_code(StatusCode::INTERNAL_SERVER_ERROR);
        return res.render(Json(ApiProblem::validation_error(
            "failed to cache auth session",
        )));
    }

    let location = match url::Url::parse(&auth_url) {
        Ok(u) => u,
        Err(_) => {
            res.status_code(StatusCode::INTERNAL_SERVER_ERROR);
            return res.render(Json(ApiProblem::server_error(
                "provider produced an invalid authorization URL",
            )));
        }
    };
    // The bind cookie rides the initiation 303 (same-origin response, so it
    // is stored), then travels back on the IdP's cross-site top-level
    // redirect — `Lax` sends it there and nowhere foreign.
    let cookie = Cookie::build((LINK_BIND_COOKIE, bind))
        .path("/api/v1/auth/social")
        .http_only(true)
        .secure(true)
        .same_site(SameSite::Lax)
        .build();
    res.add_cookie(cookie);
    res.status_code(StatusCode::SEE_OTHER);
    res.headers_mut().insert(
        salvo::http::header::LOCATION,
        salvo::http::HeaderValue::from_str(location.as_str()).unwrap(),
    );
}

#[endpoint(
    summary = "Handle OAuth2/OIDC authorization callback from an IdP",

    parameters(("id" = String, Path)),
    responses(
        (status_code = 303, description = "Redirect to the login page with a one-shot login code"),
        (status_code = 400, description = "Missing code/state, invalid or expired state, or exchange/user failure"),
        (status_code = 401, description = "State mismatch — possible CSRF attack"),
    )
)]
pub async fn verify(req: &mut Request, depot: &mut Depot, res: &mut Response) {
    // prior factors are inherited only from a session belonging to
    // the user being authenticated; an unrelated session contributes none
    // (passkey pattern). The session is captured here AS THE UUID and
    // filtered once the ceremony resolves the owner.
    let prior_session = depot
        .get_typed_mut::<JwtVerify>()
        .ok()
        .map(|a| (a.jwt_data.user.clone(), a.jwt_data.mfa.clone()));

    let state = depot
        .get_typed::<ServerState>()
        .expect("ServerState not found");

    // G-166: the legacy social compatibility callback records its audit
    // target up front so a failed or denied callback is still attributed
    // in the trail (who tried to log in through which IdP) even when the
    // exchange never completes. The provider id is the path segment.
    let provider = req.params().get("id").cloned().unwrap_or_default();
    let social_target = if provider.is_empty() {
        "social".to_string()
    } else {
        format!("social:{provider}")
    };
    crate::audit::record_target_detail(res, "auth", &social_target, "factor=social,legacy");

    // (provider from path is available via request params if needed)
    let auth_code = match req.query::<String>("code") {
        Some(code) if !code.is_empty() => code,
        _ => {
            res.status_code(StatusCode::BAD_REQUEST);
            return res.render(Json(ApiProblem::validation_error(
                "missing authorization code",
            )));
        }
    };
    let returned_state = match req.query::<String>("state") {
        Some(s) if !s.is_empty() => s,
        _ => {
            res.status_code(StatusCode::BAD_REQUEST);
            return res.render(Json(ApiProblem::validation_error(
                "missing state parameter",
            )));
        }
    };

    let domain = crate::utils::get_domain(req, state)
        .unwrap_or("")
        .to_string();
    let issuer = crate::utils::get_issuer(req, state).unwrap_or_default();

    // 1. G-153 (Phase 1): load the provider ROWS under the tenant write
    // guard, then release it before the network hops. OIDC discovery and
    // the code exchange are network — a slow or hung IdP must not stall
    // every request for this tenant up to the 15 s timeout (the H6
    // head-of-line-blocking lesson, now applied to the callback — the most
    // delicate flow: factor laundering, bind cookies, link vs login).
    let providers = {
        let mut tenant = match state.storage.tenant_by_domain(domain.as_ref()) {
            Some(t) => t,
            None => {
                res.status_code(StatusCode::BAD_REQUEST);
                return res.render(Json(ApiProblem::validation_error("tenant not found")));
            }
        };
        tenant.providers_cached(domain.as_ref()).await
    };
    // G-153 (Phase 2): the tenant guard is DROPPED here — the session/CSRF
    // checks, the discovery-backed registry build, and the token exchange
    // below are all guard-free (global caches + external network, never the
    // tenant record).
    let registry = registry_from_providers(&providers).await;

    let auth_key = format!("{}:oauth2:{}", domain, returned_state);
    let session = match SOCIAL_SESSION_CACHE.get_one_shot(&auth_key).await {
        Some(s) => s,
        None => {
            res.status_code(StatusCode::UNAUTHORIZED);
            return res.render(Json(ApiProblem::validation_error(
                "invalid or expired state",
            )));
        }
    };

    // 2. Validate the IdP-returned state against our stored CSRF token.
    if session.csrf_token != returned_state {
        res.status_code(StatusCode::UNAUTHORIZED);
        return res.render(Json(ApiProblem::validation_error(
            "state mismatch — possible CSRF attack",
        )));
    }

    // 2b. Link-dance binding: a LINK callback must come back to the browser
    // that STARTED the dance — `link` set LINK_BIND_COOKIE (HttpOnly, Lax)
    // with the secret parked in the session. A stranger who completes
    // someone else's parked dance (the authorize URL carries only the CSRF
    // `state`) would otherwise bind THEIR IdP identity to the linker's
    // account — the link-flow twin of the login CSRF that `redeem`'s bind
    // cookie blocks. Checked BEFORE the token exchange, so a refused
    // callback neither burns the IdP code nor calls the IdP at all.
    // Sessions parked before the bind field existed (bind=None) are refused:
    // fail closed. Login sessions (link_user=None) are untouched — they bind
    // at `redeem` instead.
    if session.link_user.is_some() {
        let bind_ok = match (&session.bind, req.cookie(LINK_BIND_COOKIE)) {
            (Some(expected), Some(c)) => {
                crate::oidc::constant_time_eq(expected.as_bytes(), c.value().as_bytes())
            }
            _ => false,
        };
        if !bind_ok {
            tracing::warn!(
                provider = %session.provider,
                "link callback refused: missing or mismatched bind cookie"
            );
            redirect_to(
                res,
                &link_landing_url(&session, "social_link_failed", &session.provider),
            );
            return;
        }
    } else {
        // P2-15 Low: LOGIN-dance binding — the callback must come back to
        // the browser that STARTED the dance. `request` set
        // SOCIAL_LOGIN_BIND_COOKIE (HttpOnly, Lax) with the secret parked in
        // the session. A stranger who lures the victim to a completed
        // callback URL (it carries only the CSRF state + the attacker's IdP
        // assertion) would otherwise mint a session for the ATTACKER's
        // account in the victim's browser — and `redeem`'s callback-minted
        // cookie accepts it there. Checked BEFORE the token exchange (same
        // discipline as the link branch): a refused callback neither burns
        // the IdP code nor calls the IdP. Sessions parked before the bind
        // field existed (bind=None) are refused: fail closed.
        let bind_ok = match (&session.bind, req.cookie(SOCIAL_LOGIN_BIND_COOKIE)) {
            (Some(expected), Some(c)) => {
                crate::oidc::constant_time_eq(expected.as_bytes(), c.value().as_bytes())
            }
            _ => false,
        };
        if !bind_ok {
            tracing::warn!(
                provider = %session.provider,
                "login callback refused: missing or mismatched bind cookie"
            );
            res.status_code(StatusCode::UNAUTHORIZED);
            return res.render(Json(ApiProblem::validation_error(
                "missing or mismatched login bind cookie",
            )));
        }
    }

    // 3. Exchange the authorization code for tokens (PKCE verifier + nonce needed).
    let pkce_verifier = PkceCodeVerifier::new(session.pkce_verifier_secret.clone());
    let auth_code_obj = AuthorizationCode::new(auth_code);
    let exchange_result = match registry
        .exchange_code(
            &session.provider,
            auth_code_obj,
            pkce_verifier,
            &session.nonce, // proper OIDC nonce verification
        )
        .await
    {
        Ok(r) => r,
        Err(e) => {
            // The inner error already names the stage that failed (token
            // exchange vs. user-identity fetch) — do NOT add a blanket
            // "token exchange failed" prefix on top, it mislabels
            // post-exchange failures (and double-prefixes the exchange
            // branch itself). Log the full message too: the 422 body can
            // be lost to a redirect, the log is not.
            tracing::warn!(provider = %session.provider, "social exchange failed: {e}");
            let detail = e.to_string();
            return res.render(Json(ApiProblem::validation_error(&detail)));
        }
    };

    // 4. authenticate on `(provider, subject)` — the binding is the
    // identity. The email is used only for first-time provisioning and
    // never merges into an existing account. A missing subject fails
    // closed (the old code recorded an empty-subject binding instead).
    let subject = match exchange_result.subject.as_deref() {
        Some(s) if !s.is_empty() => s,
        _ => {
            return res.render(Json(ApiProblem::validation_error(
                "missing subject in ID token",
            )));
        }
    };
    let email = exchange_result.email.as_deref();

    // G-153 (Phase 3): re-acquire the tenant write guard for the
    // authenticated-user resolution (link or resolve-or-provision) and the
    // JWT mint. The network hop is finished, so the guard is now held only
    // across local DB / cache writes, never across a network round-trip.
    let mut tenant = match state.storage.tenant_by_domain(domain.as_ref()) {
        Some(t) => t,
        None => {
            res.status_code(StatusCode::BAD_REQUEST);
            return res.render(Json(ApiProblem::validation_error("tenant not found")));
        }
    };

    // explicit session-gated link — attach the IdP identity to the
    // linking user and stop; never run the resolve/onboard path. The
    // post-link landing honors `redirect_uri` (the admin "Connect" screen
    // returns to `/admin`), carrying a marker the SPA surfaces.
    if let Some(link_user) = session.link_user {
        match link_user_from_social(&mut tenant, link_user, &session.provider, subject, email).await
        {
            Ok(()) => {
                // The caller keeps its existing session — nothing to redeem.
                redirect_to(
                    res,
                    &link_landing_url(&session, "social_linked", &session.provider),
                );
            }
            // A failed link (e.g. the subject is already bound to another
            // account) returns to the same landing with a failure marker
            // rather than a raw JSON body on this top-level navigation.
            Err(_) => redirect_to(
                res,
                &link_landing_url(&session, "social_link_failed", &session.provider),
            ),
        }
        return;
    }

    // Credential-first: the `(provider, subject)` binding decides everything —
    // bound signs in as its owner, unbound provisions a nameless account and
    // attaches the binding. No name input, no refuse path.
    let user = match resolve_or_onboard_social(&mut tenant, &session.provider, subject, email).await
    {
        Ok(u) => u,
        Err(e) => {
            return res.render(Json(ApiProblem::server_error(&format!(
                "user resolve failed: {e}"
            ))));
        }
    };

    // 6. Issue a JWT for the authenticated session.
    // inherit only if the injected session
    // belongs to the user being authenticated.
    let uid = user.id.to_string();
    let mut previous_fa = prior_session
        .as_ref()
        .filter(|(user, _)| *user == uid)
        .map(|(_, mfa)| mfa.clone())
        .unwrap_or_default();
    previous_fa.insert(crate::db::AuthType::OAuth2.as_str().to_string());

    let jwt = match tenant
        .authenticate_jwt_by_id(
            &previous_fa,
            issuer.as_str(),
            domain.as_ref(),
            user.id,
            // G-90: honor the lifetime requested at initiation
            // (already clamped); parked entries without it mint at the
            // 15-minute ceiling, as before.
            session.lifetime_min.unwrap_or(15),
        )
        .await
    {
        Ok(j) => j,
        Err(e) => {
            return res.render(Json(ApiProblem::validation_error(&format!(
                "JWT generation failed: {}",
                e
            ))));
        }
    };

    // 7. Hand the session to the login page: store the JWT under a
    // one-shot code and 303 to the landing page, carrying the return
    // context through. Rendering the JWT as JSON to this top-level
    // navigation stranded it with no consumer. The bind secret couples
    // the code to THIS browser: it travels only via HttpOnly cookie, so
    // a code copied from the address bar cannot be redeemed elsewhere
    // (login CSRF).
    let login_code = crate::oidc::random_urlsafe_string();
    let bind = crate::oidc::random_urlsafe_string();
    if SOCIAL_LOGIN_CODE_CACHE
        .insert(
            login_code.clone(),
            LoginCodeEntry {
                jwt,
                bind: bind.clone(),
            },
        )
        .await
        .is_err()
    {
        res.status_code(StatusCode::INTERNAL_SERVER_ERROR);
        return res.render(Json(ApiProblem::server_error("failed to store login code")));
    }
    let cookie = Cookie::build((SOCIAL_BIND_COOKIE, bind))
        .path("/api/v1/auth/social")
        .http_only(true)
        .secure(true)
        .same_site(SameSite::Lax)
        .build();
    res.add_cookie(cookie);
    let location = landing_url(&session, &login_code);
    res.status_code(StatusCode::SEE_OTHER);
    res.headers_mut().insert(
        salvo::http::header::LOCATION,
        salvo::http::HeaderValue::from_str(&location).unwrap(),
    );
}

#[derive(Deserialize, Debug, ToSchema)]
struct RedeemRequest {
    code: String,
    /// When set, the session JWT is additionally stored in an HttpOnly
    /// cookie under this name (G-139: keeps the token out of JS-readable
    /// storage for browser callers).
    cookie: Option<String>,
}

#[derive(Serialize, Debug, ToSchema)]
struct RedeemResponse {
    ok: bool,
    code: u16,
    msg: String,
    jwt: Option<String>,
}

#[endpoint(
    summary = "Redeem a one-shot social login code for the session JWT",
    request_body = RedeemRequest,
    responses(
        (status_code = 200, description = "ok — session JWT issued"),
        (status_code = 401, description = "Unknown, expired, or already-redeemed code"),
    )
)]
pub async fn redeem(req: &mut Request, depot: &mut Depot, res: &mut Response) {
    // The bind cookie was set by the callback's 303 for the browser that
    // completed the IdP round-trip. Requiring it at exchange couples the
    // code to that browser — a code copied from the address bar (or an
    // attacker's own completed login) cannot be redeemed by anyone else
    // (login CSRF).
    let bind = req
        .cookie(SOCIAL_BIND_COOKIE)
        .map(|c| c.value().to_string());
    if let Some(body) = crate::utils::extract::<RedeemRequest>(req, None).await
        && let Some(entry) = SOCIAL_LOGIN_CODE_CACHE.get_one_shot(&body.code).await
        && bind.as_deref() == Some(entry.bind.as_str())
    {
        // G-89: attribute the social login to the authenticated identity.
        // The username rides inside the parked session JWT (flattened
        // JwtData); decode the payload WITHOUT verification — it was
        // minted and stored by this server, and this is audit metadata,
        // not an authorization decision.
        let username = entry
            .jwt
            .split('.')
            .nth(1)
            .and_then(|p| {
                base64::Engine::decode(&base64::engine::general_purpose::URL_SAFE_NO_PAD, p).ok()
            })
            .and_then(|b| serde_json::from_slice::<serde_json::Value>(&b).ok())
            .and_then(|v| {
                v.get("username")
                    .and_then(|u| u.as_str())
                    .map(str::to_string)
            })
            .unwrap_or_else(|| "-".to_string());
        crate::audit::record_target_detail(
            res,
            "auth",
            &username,
            &format!("factor=social,bind={}", entry.bind),
        );
        // G-139: same HttpOnly session-cookie option as the other verify
        // endpoints (attributes are server-side, H5/G-111). M-11: the
        // client-chosen NAME is ignored — the canonical SESSION_COOKIE with
        // the operator scope is always set (see otp.rs's verify for the
        // planting/clobber rationale).
        if body.cookie.is_some() {
            let state = depot
                .get_typed_mut::<crate::server::ServerState>()
                .expect("ServerState not found");
            let domain = crate::utils::get_domain(req, state)
                .unwrap_or_default()
                .to_string();
            let scope = state.session_config(&domain).cookie_scope;
            crate::verify::set_session_cookie(res, Some(&entry.jwt), scope.as_deref());
        }
        res.status_code(StatusCode::OK);
        res.render(Json(RedeemResponse {
            ok: true,
            code: StatusCode::OK.as_u16(),
            msg: "Success".to_string(),
            jwt: Some(entry.jwt),
        }));
        return;
    }
    // A missing/mismatched bind cookie still consumes the code (one-shot
    // take above), so a stolen or replayed code burns instead of leaking.
    res.status_code(StatusCode::UNAUTHORIZED);
    res.render(Json(RedeemResponse {
        ok: false,
        code: StatusCode::UNAUTHORIZED.as_u16(),
        msg: "Invalid or expired login code".to_string(),
        jwt: None,
    }));
}

#[derive(Deserialize, Serialize, Debug, ToSchema)]
pub struct RemoveOAuth2 {
    /// Target identifier: UUID, email, mobile, or external id.
    pub identifier: String,
    pub provider: uuid::Uuid,
    pub provider_user_id: String,
}

#[endpoint(
    summary = "Remove OAuth2/OIDC authentication record",
    responses(
        (status_code = 200, description = "Success"),
        (status_code = 400, description = "Failure"),
        (status_code = 401, description = "No verified session", body = ApiProblem),
        (status_code = 403, description = "Level gate refused the target user", body = ApiProblem),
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
    if let Some(req_request) = crate::utils::extract::<RemoveOAuth2>(req, None).await
        && !req_request.identifier.is_empty()
        && let Some(mut tenant) = state.storage.tenant_by_domain(domain.as_ref())
    {
        // Credential-first: `name` is an IDENTIFIER (UUID, email, mobile, or
        // external id — `resolve_admin`); removal acts BY ID.
        let target = match tenant.resolve_admin(&req_request.identifier).await {
            Ok(t) => t,
            Err(_) => {
                let err = ApiProblem::validation_error("Unknown user");
                res.status_code(StatusCode::BAD_REQUEST);
                res.render(Json(err));
                return;
            }
        };
        if let Err(e) = tenant.require_above_user(&caller, target.id).await {
            crate::utils::render_admin_error(res, e);
            return;
        }
        if tenant
            .oauth2_delete_for_user(
                target.id,
                &req_request.provider,
                &req_request.provider_user_id,
            )
            .await
            .is_ok()
        {
            let resp = ApiResponse::ok(());
            res.status_code(StatusCode::OK);
            res.render(Json(resp));
            return;
        }
    }

    let err = ApiProblem::validation_error("Failed to parse request body");
    res.status_code(StatusCode::BAD_REQUEST);
    res.render(Json(err))
}

#[derive(Deserialize, Serialize, Debug, ToSchema)]
struct UnlinkSelfRequest {
    pub provider: uuid::Uuid,
}

#[endpoint(
    summary = "Unlink a social provider from the authenticated user's own account",
    description = "Self-service removal, sudo-gated like every credential mutation: a freshly authenticated session is required, and a removal that would leave the account with no login factor is refused (the G-101 self-lockout). Removes the session user's binding(s) for the provider.",
    request_body = UnlinkSelfRequest,
    responses(
        (status_code = 200, description = "Success", body = ApiResponse<()>),
        (status_code = 400, description = "Refused — last login factor, or the provider is not linked", body = ApiProblem),
        (status_code = 401, description = "No verified session", body = ApiProblem),
        (status_code = 403, description = "Sudo window expired — re-authenticate", body = ApiProblem)
    )
)]
pub async fn unlink_self(req: &mut Request, depot: &mut Depot, res: &mut Response) {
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
    let Some(req_request) = crate::utils::extract::<UnlinkSelfRequest>(req, None).await else {
        res.status_code(StatusCode::BAD_REQUEST);
        res.render(Json(ApiProblem::validation_error("Invalid request")));
        return;
    };
    let provider = req_request.provider;
    if provider.is_nil() {
        res.status_code(StatusCode::BAD_REQUEST);
        res.render(Json(ApiProblem::validation_error("Provider is required")));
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
            &format!("social:{provider}"),
            &format!("user={uid},flow=unlink-self,refused=last-factor"),
        );
        res.status_code(StatusCode::BAD_REQUEST);
        res.render(Json(ApiProblem::validation_error(
            "This is your only login factor — unlinking it would lock you out. Link another credential first.",
        )));
        return;
    }
    crate::audit::record_target_detail(
        res,
        "credential",
        &format!("social:{provider}"),
        &format!("user={uid},flow=unlink-self"),
    );
    match tenant
        .oauth2_delete_by_provider_for_user(user, &provider)
        .await
    {
        Ok(()) => {
            res.status_code(StatusCode::OK);
            res.render(Json(ApiResponse::ok(())));
        }
        Err(_) => {
            res.status_code(StatusCode::BAD_REQUEST);
            res.render(Json(ApiProblem::validation_error(
                "Failed to unlink provider",
            )));
        }
    }
}

#[derive(Deserialize, Serialize, Debug, ToSchema)]
struct AllIdentityRequest {
    /// Optional target identifier: UUID, email, mobile, or external id.
    /// Omitted → the caller's own user.
    pub identifier: Option<String>,
}
#[derive(Deserialize, Serialize, Debug, ToSchema)]
/// One social binding of the listed target. No owner label: the listing is
/// already scoped to one user.
struct IdentityEntry {
    pub provider: uuid::Uuid,
    pub provider_user_id: String,
}

#[endpoint(
    summary = "List a target user's social identities: self for any session, any user for admin",
    request_body = AllIdentityRequest,
    responses(
        (status_code = 200, description = "Success", body = ApiResponse<Vec<IdentityEntry>>),
        (status_code = 400, description = "Failure", body = ApiProblem),
        (status_code = 401, description = "No verified session", body = ApiProblem),
        (status_code = 403, description = "Caller may not read this user's credentials", body = ApiProblem)
    )
)]
pub async fn all_oauth2(req: &mut Request, depot: &mut Depot, res: &mut Response) {
    // G-140: identity *listing* is self-scoped by default. Any authenticated
    // caller reads its own bindings; only an admin-tier caller may name a
    // different user. `name` omitted → the caller's own user. Fail closed
    // without a session. Mirrors `email::list_emails`.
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
    if let Some(req_request) = crate::utils::extract::<AllIdentityRequest>(req, None).await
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
            if let Err(e) = tenant.require_self_or_admin(&caller, &target).await {
                crate::utils::render_admin_error(res, e);
                return;
            }
            if let Ok(data) = tenant.all_oauth2_for_user(target.id).await {
                let tmp: Vec<IdentityEntry> = data
                    .iter()
                    .map(|a| IdentityEntry {
                        provider: a.provider_id,
                        provider_user_id: a.provider_user_id.clone(),
                    })
                    .collect();
                res.status_code(StatusCode::OK);
                res.render(Json(ApiResponse {
                    ok: true,
                    data: Some(tmp),
                }));
                return;
            }
        }
    }

    let err = ApiProblem::validation_error("Failed to parse request body");
    res.status_code(StatusCode::BAD_REQUEST);
    res.render(Json(err))
}

#[derive(Deserialize, Serialize, Debug, ToSchema)]
pub struct AddProvider {
    pub name: String,
    pub issuer_url: String,
    pub client_id: String,
    pub client_secret: String,
    /// The callback the upstream IdP must redirect back to (janux's own
    /// `social/{name}/verify`). Must be an absolute http(s) URL whose host is
    /// one of this tenant's domains; the upstream IdP validates it, so it is
    /// registered once and stored — never derived per request.
    pub redirect_uri: String,
    /// Optional scope list; defaults to the OIDC `openid email profile` set.
    /// OAuth2-only providers should set their own (e.g. `read:user`,
    /// `user:email`).
    #[serde(default)]
    pub scopes: Option<Vec<String>>,
    /// OAuth2-only endpoint/identity config. When present the provider is
    /// OAuth2-only (no `/.well-known` discovery) and `issuer_url` is a display
    /// / dedup key only.
    #[serde(default)]
    pub oauth2: Option<OAuth2Config>,
}

#[endpoint(
    summary = "Add external IdP",
    request_body = AddProvider,
    responses(
        (status_code = 200, description = "Success", body = ApiResponse<()>),
        (status_code = 400, description = "Token exchange failed", body = ApiProblem),
    )
)]
pub async fn add_provider(req: &mut Request, depot: &mut Depot, res: &mut Response) {
    let state = depot.get_typed_mut::<ServerState>().unwrap();
    let domain = crate::utils::get_domain(req, state)
        .unwrap_or("")
        .to_string();
    if let Some(req_request) = crate::utils::extract::<AddProvider>(req, None).await
        && !req_request.name.is_empty()
        && let Some(mut tenant) = state.storage.tenant_by_domain(domain.as_ref())
        && tenant
            .provider_create(
                &req_request.name,
                &req_request.client_id,
                &req_request.client_secret,
                &req_request.issuer_url,
                &req_request.redirect_uri,
                req_request.scopes.clone().unwrap_or_else(default_scopes),
                req_request
                    .oauth2
                    .clone()
                    .map(|c| serde_json::to_string(&c).unwrap_or_default())
                    .unwrap_or_default(),
            )
            .await
            .is_ok()
    {
        crate::audit::record_target_detail(
            res,
            "provider",
            &req_request.name,
            &format!("client_id={}", req_request.client_id),
        );
        // Invalidate TTL-based social providers cache so next login uses fresh discovery
        let _ = tenant.invalidate_social_cache(domain.as_ref()).await;
        let resp = ApiResponse::ok(());
        res.status_code(StatusCode::OK);
        res.render(Json(resp));
        return;
    }

    let err = ApiProblem::validation_error("Failed to parse request body");
    res.status_code(StatusCode::BAD_REQUEST);
    res.render(Json(err))
}

/// Render a seed-ready `providers = [...]` TOML snippet from the same
/// request shape [`add_provider`] accepts — no DB write, no IdP discovery, no
/// cache touch. Built from [`crate::config::SocialProviderDTO`] (the seeder's
/// own row type) so the snippet can never drift from `[seed.social]`'s schema.
///
/// `client_secret` IS rendered — the snippet's destination is the operator's
/// own `janux.toml`, the secret's home — but it is never logged: the router's
/// `audit` hoop records method/path/status/actor only, and this handler
/// records no target detail (the route is hit live while typing).
#[endpoint(
    summary = "Render a janux.toml providers snippet for a provider form (no DB write)",
    request_body = AddProvider,
    responses(
        (status_code = 200, description = "Success — `providers = [...]` TOML snippet", body = ApiResponse<String>),
        (status_code = 400, description = "Bad request", body = ApiProblem),
    )
)]
pub async fn provider_snippet(req: &mut Request, _depot: &mut Depot, res: &mut Response) {
    let Some(body) = crate::utils::extract::<AddProvider>(req, None).await else {
        let err = ApiProblem::validation_error("Failed to parse request body");
        res.status_code(StatusCode::BAD_REQUEST);
        res.render(Json(err));
        return;
    };
    let dto = crate::config::SocialProviderDTO {
        id: body.name,
        client_id: body.client_id,
        client_secret: body.client_secret,
        issuer_url: body.issuer_url,
        redirect_uri: body.redirect_uri,
        scopes: body.scopes,
        oauth2: body.oauth2,
    };
    match crate::utils::toml_snippet("providers", &[dto]) {
        Ok(text) => {
            res.status_code(StatusCode::OK);
            res.render(Json(ApiResponse::ok(text)));
        }
        Err(e) => {
            res.status_code(StatusCode::INTERNAL_SERVER_ERROR);
            res.render(Json(ApiProblem::server_error(&e.to_string())));
        }
    }
}

#[endpoint(
    summary = "List all external IdPs",
    parameters(
        ("limit" = Option<usize>, Query, description = "Max items per page (server-enforced default and cap)"),
        ("offset" = Option<usize>, Query, description = "Number of items to skip"),
    ),
    responses(
        (status_code = 200, description = "Success — client_secret is write-only and never returned (G-147)", body = ApiResponse<Page<ProviderEntry>>),
        (status_code = 400, description = "Bad request", body = ApiProblem),
    )
)]
pub async fn all_providers(req: &mut Request, depot: &mut Depot, res: &mut Response) {
    crate::audit::record_target(res, "read", "provider");
    let state = depot.get_typed_mut::<ServerState>().unwrap();
    let domain = crate::utils::get_domain(req, state)
        .unwrap_or("")
        .to_string();
    let (limit, offset) = crate::utils::page_params(req);
    if let Some(mut tenant) = state.storage.tenant_by_domain(domain.as_ref()) {
        let page = tenant.providers_page(limit, offset).await;
        // G-147: map to the wire DTO — the model's client_secret never
        // leaves the process.
        let entries = crate::utils::Page {
            items: page.items.iter().map(ProviderEntry::from).collect(),
            limit: page.limit,
            offset: page.offset,
            next_offset: page.next_offset,
        };
        res.status_code(StatusCode::OK);
        res.render(Json(ApiResponse::ok(entries)));
        return;
    }
    let err = ApiProblem::validation_error("Failed to parse request body");
    res.status_code(StatusCode::BAD_REQUEST);
    res.render(Json(err))
}

#[endpoint(
    summary = "List social provider presets (issuer-URL picker data)",
    responses(
        (status_code = 200, description = "Preset IdPs", body = ApiResponse<Vec<crate::config::ProviderPreset>>),
        (status_code = 400, description = "Bad request", body = ApiProblem),
    )
)]
pub async fn social_presets(req: &mut Request, depot: &mut Depot, res: &mut Response) {
    let state = depot.get_typed_mut::<ServerState>().unwrap();
    let domain = crate::utils::get_domain(req, state).unwrap_or("");
    // The domain must resolve to a tenant (404 otherwise); the presets
    // themselves are file-based config, resolved at boot.
    if state.storage.tenant_by_domain(domain).is_none() {
        res.status_code(StatusCode::BAD_REQUEST);
        res.render(Json(ApiProblem::not_found("Unknown domain")));
        return;
    }
    // The picker's presets come entirely from the operator's `[seed.social]`
    // config — janux.toml is the source of truth, never stored; a domain
    // with none gets an empty list (free-text issuer input).
    let presets = state.presets_for(domain);
    res.status_code(StatusCode::OK);
    res.render(Json(ApiResponse::ok(presets)));
}

#[derive(Deserialize, Serialize, Debug, ToSchema)]
pub struct RemoveProvider {
    pub id: uuid::Uuid,
}

#[endpoint(
    summary = "Remove an external IdP",
    request_body = RemoveProvider,
    responses(
        (status_code = 200, description = "Success", body = ApiResponse<()>),
        (status_code = 400, description = "Bad request", body = ApiProblem),
    )
)]
pub async fn remove_provider(req: &mut Request, depot: &mut Depot, res: &mut Response) {
    let state = depot.get_typed_mut::<ServerState>().unwrap();
    let domain = crate::utils::get_domain(req, state)
        .unwrap_or("")
        .to_string();
    if let Some(req_request) = crate::utils::extract::<RemoveProvider>(req, None).await
        && let Some(mut tenant) = state.storage.tenant_by_domain(domain.as_ref())
        && tenant.provider_delete(&req_request.id).await.is_ok()
    {
        crate::audit::record_target_detail(res, "provider", &req_request.id.to_string(), "delete");
        // Invalidate TTL-based social providers cache so next login uses fresh discovery
        let _ = tenant.invalidate_social_cache(domain.as_ref()).await;
        let resp = ApiResponse::ok(());
        res.status_code(StatusCode::OK);
        res.render(Json(resp));
        return;
    }

    let err = ApiProblem::validation_error("Failed to parse request body");
    res.status_code(StatusCode::BAD_REQUEST);
    res.render(Json(err))
}

// ── Dynamic Client Registration (RFC 7591) ───────────────────────────────────

/// The fixed callback path DCR-registered providers use.
///
/// The `social/{id}/verify` handler resolves the provider from the `state`
/// parameter (the path segment serves audit attribution only — see G-166), so
/// one slug can serve every DCR provider — and, unlike the UUID-path callback
/// manual providers use, the callback URI is knowable BEFORE the provider row
/// exists. That is what dissolves the RFC 7591 chicken-and-egg: the IdP needs
/// the exact `redirect_uri` at registration time, while the row id only exists
/// after the insert.
///
/// The admin console proposes `{origin}` + this path — keep both sides in sync.
pub const DCR_CALLBACK_PATH: &str = "/api/v1/auth/social/dcr/verify";

/// The token-client auth method janux's dance uses for EVERY social provider:
/// credentials go in the form body ([`AuthType::RequestBody`], see
/// [`SocialProvider::build`]). DCR registration requests this method and fails
/// closed when the IdP insists on another.
const DCR_AUTH_METHOD: &str = "client_secret_post";

#[derive(Deserialize, Serialize, Debug, ToSchema)]
pub struct DcrRegister {
    /// The upstream IdP issuer. Must publish
    /// `/.well-known/openid-configuration` with a `registration_endpoint`.
    /// A path is allowed (Entra-style `/{tid}/v2.0`); normalized to an
    /// absolute http(s) URL with the trailing slash trimmed.
    pub issuer_url: String,
    /// Display name (the login button's label). Defaults to the issuer's host.
    #[serde(default)]
    pub name: Option<String>,
    /// The callback URI to register at the IdP and store on the provider row.
    /// Defaults to this request's client-visible origin +
    /// [`DCR_CALLBACK_PATH`]. Must be one of the tenant's domains — validated
    /// BEFORE the IdP is called, so a callback janux would refuse never leaves
    /// an orphan client upstream.
    #[serde(default)]
    pub redirect_uri: Option<String>,
    /// Scopes to request at registration and for the dance. Defaults to
    /// [`default_scopes`].
    #[serde(default)]
    pub scopes: Option<Vec<String>>,
}

/// A successful RFC 7591 registration: the credentials the IdP issued.
/// `Debug` masks the secret — it must never reach a log line or a panic
/// dump (the same hygiene as `client_secret` never crossing the wire, G-147).
struct DcrRegistration {
    client_id: String,
    client_secret: String,
}

impl std::fmt::Debug for DcrRegistration {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DcrRegistration")
            .field("client_id", &self.client_id)
            .field("client_secret", &"[redacted]")
            .finish()
    }
}

/// Why a DCR attempt failed. Every variant renders an actionable admin message
/// — in particular [`DcrError::Unsupported`] is the COMMON case (most IdPs
/// publish no registration endpoint) and must point at the manual provider
/// form rather than look like a janux fault.
#[derive(Debug)]
enum DcrError {
    /// The discovery document was unreachable, unparseable, or its issuer did
    /// not match the requested one.
    Discovery(String),
    /// The issuer publishes no `registration_endpoint`.
    Unsupported,
    /// The IdP rejected the registration request: (HTTP status, body snippet).
    /// Status 0 means the request itself never completed.
    Rejected(u16, String),
    /// The IdP registered a public client (no `client_secret`). The dance
    /// authenticates every provider with `client_secret_post`, so v1 requires
    /// a confidential client.
    PublicClient,
    /// The IdP insists on a `token_endpoint_auth_method` other than
    /// [`DCR_AUTH_METHOD`] — the dance's token exchange would fail.
    AuthMethod(String),
    /// The registration response was unparseable or lacked a `client_id`.
    BadResponse(String),
}

impl std::fmt::Display for DcrError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Discovery(e) => write!(f, "OIDC discovery failed: {}", e),
            Self::Unsupported => write!(
                f,
                "issuer does not publish a registration_endpoint — \
                 Dynamic Client Registration is not supported; add the provider \
                 manually instead"
            ),
            Self::Rejected(0, body) => {
                write!(f, "registration request to the IdP failed: {}", body)
            }
            Self::Rejected(status, body) => write!(
                f,
                "IdP rejected the registration (HTTP {}): {}",
                status, body
            ),
            Self::PublicClient => write!(
                f,
                "IdP registered a public client (no client_secret); janux \
                 authenticates social providers with {} — add the provider \
                 manually instead",
                DCR_AUTH_METHOD
            ),
            Self::AuthMethod(m) => write!(
                f,
                "IdP requires token_endpoint_auth_method '{}'; janux's dance \
                 uses {} — add the provider manually instead",
                m, DCR_AUTH_METHOD
            ),
            Self::BadResponse(e) => write!(f, "unusable registration response: {}", e),
        }
    }
}

impl std::error::Error for DcrError {}

/// Normalize an operator-declared upstream issuer: absolute http(s) URL,
/// trailing slash trimmed so the stored value and the discovery document's
/// `issuer` match byte-for-byte (discovery validates exactly that). Unlike
/// janux's own issuer ([`crate::utils::canonical_issuer_url`]), a PATH is
/// allowed — upstream IdPs legitimately carry one (Entra-style `/{tid}/v2.0`)
/// — while userinfo, query, and fragment are rejected as typos.
fn normalize_upstream_issuer(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("issuer_url is required".to_string());
    }
    let parsed = url::Url::parse(trimmed)
        .map_err(|e| format!("issuer_url is not a valid absolute URL: {}", e))?;
    if !matches!(parsed.scheme(), "http" | "https") {
        return Err(format!(
            "issuer_url must use http or https (got '{}')",
            parsed.scheme()
        ));
    }
    if !parsed.username().is_empty() {
        return Err("issuer_url must not carry userinfo".to_string());
    }
    if parsed.query().is_some() || parsed.fragment().is_some() {
        return Err("issuer_url must not carry a query or fragment".to_string());
    }
    Ok(parsed.as_str().trim_end_matches('/').to_string())
}

/// Trim a verbose IdP error page so it cannot bloat the problem response.
/// Char-boundary safe.
fn truncate_detail(s: &str, max: usize) -> String {
    if s.chars().count() <= max {
        s.to_string()
    } else {
        let cut: String = s.chars().take(max).collect();
        format!("{}…", cut)
    }
}

/// Discover the issuer's metadata and register janux as a confidential client
/// via RFC 7591. Network-only — no tenant, no DB — so it runs without holding
/// the write guard (G-153) and is directly testable against a mock IdP.
async fn dcr_register_with_idp(
    issuer: &str,
    redirect_uri: &str,
    client_name: &str,
    scopes: &[String],
) -> Result<DcrRegistration, DcrError> {
    let http = social_http_client();

    // 1. Discovery — the same path [`SocialProvider::build`] uses: the
    //    bounded-timeout client, issuer-match validation, and the JWKS fetch.
    let issuer_url = IssuerUrl::new(issuer.to_string())
        .map_err(|e| DcrError::Discovery(format!("invalid issuer URL: {}", e)))?;
    let metadata: CoreProviderMetadata = ProviderMetadata::discover_async(issuer_url, &http)
        .await
        .map_err(|e| DcrError::Discovery(e.to_string()))?;

    // 2. RFC 7591 requires the discovery document to carry a registration
    //    endpoint. Its absence is the common case and operator-actionable —
    //    not a server error.
    let Some(registration_endpoint) = metadata.registration_endpoint() else {
        return Err(DcrError::Unsupported);
    };

    // 3. Register. `client_secret_post` is requested up front because the dance
    //    sends credentials in the form body; an IdP that cannot accommodate
    //    fails HERE with a clear message instead of mysteriously at first
    //    login. The oauth2-reexported reqwest lacks the `json` feature, so the
    //    body is serialized by hand.
    let body = serde_json::json!({
        "client_name": client_name,
        "redirect_uris": [redirect_uri],
        "token_endpoint_auth_method": DCR_AUTH_METHOD,
        "grant_types": ["authorization_code"],
        "response_types": ["code"],
        "scope": scopes.join(" "),
    });
    let response = http
        .post(registration_endpoint.as_str())
        .header(oauth2::reqwest::header::CONTENT_TYPE, "application/json")
        .body(body.to_string())
        .send()
        .await
        .map_err(|e| DcrError::Rejected(0, e.to_string()))?;
    let status = response.status().as_u16();
    let text = response.text().await.unwrap_or_default();
    if !(200..300).contains(&status) {
        return Err(DcrError::Rejected(status, truncate_detail(&text, 200)));
    }

    // 4. Parse the registration response (RFC 7591 §3.2.1). `client_secret` is
    //    required (v1 is confidential-clients-only), and an echoed
    //    `token_endpoint_auth_method` must match what the dance sends. Absence
    //    is tolerated: post was requested, and a conforming server overrides
    //    only when it cannot accommodate.
    let parsed: serde_json::Value = serde_json::from_str(&text)
        .map_err(|e| DcrError::BadResponse(format!("response is not JSON: {}", e)))?;
    let client_id = parsed
        .get("client_id")
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
        .ok_or_else(|| DcrError::BadResponse("response has no client_id".to_string()))?;
    let client_secret = parsed
        .get("client_secret")
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
        .ok_or(DcrError::PublicClient)?;
    if let Some(method) = parsed
        .get("token_endpoint_auth_method")
        .and_then(|v| v.as_str())
        && method != DCR_AUTH_METHOD
    {
        return Err(DcrError::AuthMethod(method.to_string()));
    }
    Ok(DcrRegistration {
        client_id: client_id.to_string(),
        client_secret: client_secret.to_string(),
    })
}

/// Render a DCR failure in the same shape the manual provider form uses
/// (HTTP 400 + validation-error detail), so the console renders it identically.
fn fail_dcr(res: &mut Response, msg: &str) {
    res.status_code(StatusCode::BAD_REQUEST);
    res.render(Json(ApiProblem::validation_error(msg)));
}

#[endpoint(
    summary = "Add external IdP via Dynamic Client Registration (RFC 7591)",
    description = "Admin-only shortcut for IdPs that publish a registration_endpoint: \
        janux discovers the issuer's metadata, registers itself as a confidential client \
        (client_secret_post, authorization code), and stores the resulting SocialProvider — \
        the login page picks it up through the normal social flow with no further setup. \
        IdPs without DCR (the majority) fail with an actionable message pointing at the \
        manual provider form. The callback defaults to a fixed DCR slug: the verify handler \
        resolves the provider from `state`, so one path serves every DCR provider and the \
        URI is known before the row exists.",
    request_body = DcrRegister,
    responses(
        (status_code = 200, description = "Success — provider created", body = ApiResponse<()>),
        (status_code = 400, description = "Bad request / unsupported issuer / IdP rejected registration", body = ApiProblem),
    )
)]
pub async fn dcr_register(req: &mut Request, depot: &mut Depot, res: &mut Response) {
    let state = depot.get_typed_mut::<ServerState>().unwrap();
    let domain = crate::utils::get_domain(req, state)
        .unwrap_or("")
        .to_string();

    let input = match crate::utils::extract::<DcrRegister>(req, None).await {
        Some(i) => i,
        None => {
            fail_dcr(res, "Failed to parse request body");
            return;
        }
    };
    let issuer = match normalize_upstream_issuer(&input.issuer_url) {
        Ok(i) => i,
        Err(e) => {
            fail_dcr(res, &e);
            return;
        }
    };

    // Callback: operator-supplied, or the fixed DCR slug on this request's
    // client-visible origin. Validated against the tenant's domains BEFORE any
    // network call, so a callback janux would refuse never leaves an orphan
    // client registered upstream.
    let redirect_uri = match input.redirect_uri.filter(|s| !s.trim().is_empty()) {
        Some(r) => r.trim().to_string(),
        None => match crate::utils::get_issuer(req, state) {
            Some(origin) => format!("{}{}", origin, DCR_CALLBACK_PATH),
            None => {
                fail_dcr(
                    res,
                    "cannot derive a callback origin for this request — set redirect_uri explicitly",
                );
                return;
            }
        },
    };
    let mut tenant = match state.storage.tenant_by_domain(domain.as_ref()) {
        Some(t) => t,
        None => {
            fail_dcr(res, "tenant not found");
            return;
        }
    };
    if let Err(e) = tenant.validate_provider_redirect_uri(&redirect_uri).await {
        fail_dcr(res, &e.to_string());
        return;
    }
    // G-153: the tenant write guard is DROPPED before the discovery and
    // registration network hops — a slow or hung IdP must not stall every
    // other request for this tenant.
    drop(tenant);

    let scopes = input.scopes.unwrap_or_else(default_scopes);
    let name = input
        .name
        .map(|n| n.trim().to_string())
        .filter(|n| !n.is_empty())
        .or_else(|| {
            url::Url::parse(&issuer)
                .ok()
                .and_then(|u| u.host_str().map(str::to_string))
        })
        .filter(|n| !n.is_empty());
    let Some(name) = name else {
        fail_dcr(res, "name is required (the issuer has no usable host)");
        return;
    };

    let reg = match dcr_register_with_idp(&issuer, &redirect_uri, &name, &scopes).await {
        Ok(r) => r,
        Err(e) => {
            fail_dcr(res, &e.to_string());
            return;
        }
    };

    // Store the row through the SAME path the manual form uses — encryption,
    // redirect validation, and the unique constraint all apply unchanged. A
    // failure here leaves the IdP-side client orphaned (deletable in the IdP's
    // dashboard): the accepted register-then-insert trade.
    let mut tenant = match state.storage.tenant_by_domain(domain.as_ref()) {
        Some(t) => t,
        None => {
            fail_dcr(res, "tenant not found");
            return;
        }
    };
    if let Err(e) = tenant
        .provider_create(
            &name,
            &reg.client_id,
            &reg.client_secret,
            &issuer,
            &redirect_uri,
            scopes,
            String::new(),
        )
        .await
    {
        fail_dcr(
            res,
            &format!(
                "registered at the IdP but janux could not store the provider: {}",
                e
            ),
        );
        return;
    }
    // Invalidate the TTL cache so the next login page fetch offers the new
    // provider immediately (same as the manual create/delete).
    let _ = tenant.invalidate_social_cache(domain.as_ref()).await;
    crate::audit::record_target_detail(
        res,
        "provider",
        &name,
        &format!("via=dcr,client_id={}", reg.client_id),
    );
    res.status_code(StatusCode::OK);
    res.render(Json(ApiResponse::ok(())));
}

#[cfg(all(test, janux_internal_tests))]
mod tests {
    use super::*;
    use salvo::conn::{Listener, TcpListener};
    use salvo::test::ResponseExt;
    use std::sync::LazyLock;

    const DOMAIN: &str = "social.test";

    /// M-5: `same_origin_path` must reject backslash-relative targets — WHATWG
    /// URL parsing resolves `/\evil.com` and `/\/evil.com` to the FOREIGN
    /// origin `//evil.com`, so passing the `/`+`//`+`://` checks alone still
    /// open-redirects the just-authenticated user off site.
    #[test]
    fn same_origin_path_rejects_backslash_open_redirects() {
        // Legitimate same-origin relative paths pass.
        assert!(same_origin_path("/admin"));
        assert!(same_origin_path("/foo/bar?x=1"));
        assert!(same_origin_path("/"));
        // Absolute URLs, protocol-relative hosts, and bare hosts are refused.
        assert!(!same_origin_path("https://evil.com"));
        assert!(!same_origin_path("http://evil.com"));
        assert!(!same_origin_path("//evil.com"));
        assert!(!same_origin_path("evil.com"));
        assert!(!same_origin_path(""));
        // M-5: the backslash variants that WHATWG resolves to //evil.com.
        assert!(!same_origin_path("/\\evil.com"));
        assert!(!same_origin_path("/\\/evil.com"));
        assert!(!same_origin_path("/path/\\evil.com"));
    }

    /// Low (P2-15): `redirect_to` fails CLOSED on a header value that
    /// cannot be represented — the `.unwrap()` used to panic the request
    /// task on anything `HeaderValue::from_str` rejects. The live vector is
    /// a control character in the link-flow `redirect_uri` (CRLF =
    /// response-splitting attempt; obs-text like `é` is actually ACCEPTED
    /// by the http crate, so the audit's "non-ASCII" label was off — the
    /// fix covers every rejected value either way). The OIDC equivalent
    /// already failed closed with a 400.
    #[test]
    fn redirect_to_fails_closed_on_unrepresentable_location() {
        let mut res = salvo::Response::new();
        redirect_to(&mut res, "/login?r=https://ex.com/\r\nInjected: yes");
        assert_eq!(
            res.status_code,
            Some(StatusCode::BAD_REQUEST),
            "a CRLF-laden Location must 400, not panic"
        );

        let mut ok = salvo::Response::new();
        redirect_to(&mut ok, "/login?ok=1");
        assert_eq!(ok.status_code, Some(StatusCode::SEE_OTHER));
        assert!(
            ok.headers()
                .get(salvo::http::header::LOCATION)
                .is_some(),
            "a representable location still redirects"
        );
    }

    // Test shim over the credential-first resolver: call sites name the
    // provider ("mockp") while the lib API keys on `SocialProvider.id`.
    // Sign-in and sign-up are the same path — the `(provider, subject)`
    // binding decides which.
    /// Resolves a seeded provider's name to its UUID row id. Test call sites
    /// name providers ("mockp"); the lib API keys on `SocialProvider.id`.
    async fn provider_id(tenant: &mut Tenant, name: &str) -> uuid::Uuid {
        tenant
            .all_providers()
            .await
            .into_iter()
            .find(|p| p.name == name)
            .unwrap_or_else(|| panic!("provider '{name}' is not registered"))
            .id
    }

    /// One resolve: bound subject → sign in as its owner; unbound → provision
    /// a nameless account and bind. Returns the resolved user.
    async fn resolve_social(
        tenant: &mut Tenant,
        provider: &str,
        subject: &str,
        email: Option<&str>,
    ) -> Result<User> {
        let id = provider_id(tenant, provider).await;
        resolve_or_onboard_social(tenant, &id, subject, email).await
    }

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

    /// In-process tenant with one registered social provider whose issuer
    /// points at a local mock discovery server.
    async fn social_test_env(issuer_url: &str) -> (crate::server::ServerState, tempfile::TempDir) {
        social_test_env_for(issuer_url, DOMAIN).await
    }

    /// Like `social_test_env`, but on an explicit domain. The social
    /// provider registry cache is keyed by domain and process-wide, so
    /// endpoint tests that build the registry must not share a domain or
    /// they serve each other's cached providers.
    async fn social_test_env_for(
        issuer_url: &str,
        domain: &str,
    ) -> (crate::server::ServerState, tempfile::TempDir) {
        init_revocation_store().await;
        // Client-secret encryption uses a process-wide key; first test wins.
        let _ = crate::crypto::setup_encryption_key(&"0".repeat(64));
        let tmp = tempfile::tempdir().expect("tempdir");
        let storage = crate::db::Storage::init(tmp.path())
            .await
            .expect("storage init");
        storage.new_tenant("test-tenant").await.expect("tenant");
        storage
            .add_domain(domain, "test-tenant")
            .await
            .expect("domain");
        {
            let mut tenant = storage.tenant_by_id("test-tenant").expect("tenant");
            tenant
                .provider_create(
                    "mockp",
                    "client-1",
                    "secret-1",
                    issuer_url,
                    &format!("http://{domain}/api/v1/auth/social/mockp/verify"),
                    default_scopes(),
                    "".to_string(),
                )
                .await
                .expect("provider");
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

    /// Minimal OIDC discovery document, built from the request's Host so
    /// the `issuer` always matches what the client requested.
    #[handler]
    async fn mock_discovery(req: &mut Request, _depot: &mut Depot, res: &mut Response) {
        let host = req
            .headers()
            .get("host")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("127.0.0.1")
            .to_string();
        let base = format!("http://{}", host);
        res.render(Json(serde_json::json!({
            "issuer": base,
            "authorization_endpoint": format!("{}/authorize", base),
            "token_endpoint": format!("{}/token", base),
            "jwks_uri": format!("{}/jwks", base),
            "response_types_supported": ["code"],
            "subject_types_supported": ["public"],
            "id_token_signing_alg_values_supported": ["RS256"],
        })));
    }

    /// Empty JWKS — discovery fetches it right after the metadata document.
    #[handler]
    async fn mock_jwks(_req: &mut Request, _depot: &mut Depot, res: &mut Response) {
        res.render(Json(serde_json::json!({ "keys": [] })));
    }

    /// STRICT mock IdP authorize endpoint: a real upstream (GitHub/Google/…)
    /// validates the incoming `redirect_uri` against the value registered in its
    /// dashboard, so an authorize request that OMITS `redirect_uri` is rejected
    /// with 400. This is the in-test stand-in for "the gap can't regress": if
    /// janux ever stopped pinning the provider's registered callback, the
    /// round-trip below would 400 here.
    #[handler]
    async fn mock_authorize(req: &mut Request, _depot: &mut Depot, res: &mut Response) {
        let query = req.uri().query().unwrap_or("");
        let has_redirect_uri = query.split('&').any(|pair| {
            pair.split_once('=')
                .is_some_and(|(k, _)| k == "redirect_uri")
        });
        if !has_redirect_uri {
            res.status_code(StatusCode::BAD_REQUEST);
            res.render(Json(
                serde_json::json!({ "error": "redirect_uri required" }),
            ));
            return;
        }
        res.render(Json(serde_json::json!({ "ok": true })));
    }

    /// Records the `User-Agent` the caller sent, as JSON (the test reads it via
    /// `.text()` — the oauth2-reexported reqwest lacks the `json` feature).
    #[handler]
    async fn mock_user_agent(req: &mut Request, _depot: &mut Depot, res: &mut Response) {
        let ua = req
            .headers()
            .get(salvo::http::header::USER_AGENT)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("<none>");
        res.render(Json(serde_json::json!({ "user_agent": ua })));
    }

    /// Spawn a real HTTP server serving the mock discovery document and
    /// return its issuer URL.
    async fn spawn_mock_issuer() -> String {
        let router = Router::new()
            .push(Router::with_path(".well-known/openid-configuration").get(mock_discovery))
            .push(Router::with_path("jwks").get(mock_jwks))
            .push(Router::with_path("authorize").get(mock_authorize));
        // Bind port 0 and read back the address actually assigned. The old
        // bind → drop → rebind sequence raced other tests for the freed
        // port, leaving this issuer dead on arrival.
        let acceptor = TcpListener::new("127.0.0.1:0").bind().await;
        let addr = acceptor.local_addr().expect("bound addr");
        tokio::spawn(async move {
            Server::new(acceptor).serve(router).await;
        });
        format!("http://{}", addr)
    }

    // ── DCR (RFC 7591) test mocks ─────────────────────────────────────

    /// Configurable reply for the mock IdP's `POST /register`: (HTTP status,
    /// JSON body). The suite runs single-threaded (`--test-threads=1`, see
    /// justfile), so the process-wide static is safe under the same contract
    /// as the revocation-store singleton.
    static DCR_REGISTER_REPLY: LazyLock<std::sync::RwLock<(u16, serde_json::Value)>> =
        LazyLock::new(|| {
            std::sync::RwLock::new((
                201,
                serde_json::json!({
                    "client_id": "dcr-client-1",
                    "client_secret": "dcr-secret-1",
                    "token_endpoint_auth_method": "client_secret_post",
                }),
            ))
        });

    /// The last registration request body the mock IdP received — tests assert
    /// what janux SENT (callback, auth method, scopes), not just the reply.
    static DCR_LAST_REQUEST: LazyLock<std::sync::RwLock<Option<serde_json::Value>>> =
        LazyLock::new(|| std::sync::RwLock::new(None));

    fn set_dcr_register_reply(status: u16, body: serde_json::Value) {
        *DCR_REGISTER_REPLY.write().expect("reply lock") = (status, body);
    }

    fn last_dcr_request() -> Option<serde_json::Value> {
        DCR_LAST_REQUEST.read().expect("request lock").clone()
    }

    /// Discovery document ADVERTISING a `registration_endpoint`, built from the
    /// request's Host exactly like [`mock_discovery`]. For an issuer WITHOUT
    /// DCR, use [`spawn_mock_issuer`] (its document has no registration
    /// endpoint).
    #[handler]
    async fn mock_dcr_discovery(req: &mut Request, _depot: &mut Depot, res: &mut Response) {
        let host = req
            .headers()
            .get("host")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("127.0.0.1")
            .to_string();
        let base = format!("http://{}", host);
        res.render(Json(serde_json::json!({
            "issuer": base,
            "authorization_endpoint": format!("{}/authorize", base),
            "token_endpoint": format!("{}/token", base),
            "jwks_uri": format!("{}/jwks", base),
            "registration_endpoint": format!("{}/register", base),
            "response_types_supported": ["code"],
            "subject_types_supported": ["public"],
            "id_token_signing_alg_values_supported": ["RS256"],
        })));
    }

    /// `POST /register`: records the request body, then replies with the
    /// configured [`DCR_REGISTER_REPLY`].
    #[handler]
    async fn mock_dcr_register(req: &mut Request, _depot: &mut Depot, res: &mut Response) {
        let body: Option<serde_json::Value> = req.parse_json().await.ok();
        *DCR_LAST_REQUEST.write().expect("request lock") = body;
        let (status, reply) = DCR_REGISTER_REPLY.read().expect("reply lock").clone();
        res.status_code(StatusCode::from_u16(status).unwrap_or(StatusCode::OK));
        res.render(Json(reply));
    }

    /// Spawn a DCR-capable mock IdP: discovery advertises the registration
    /// endpoint, and `POST /register` replies per [`DCR_REGISTER_REPLY`].
    async fn spawn_mock_dcr_issuer() -> String {
        let router = Router::new()
            .push(
                Router::with_path(".well-known/openid-configuration")
                    .get(mock_dcr_discovery),
            )
            .push(Router::with_path("jwks").get(mock_jwks))
            .push(Router::with_path("register").post(mock_dcr_register));
        let acceptor = TcpListener::new("127.0.0.1:0").bind().await;
        let addr = acceptor.local_addr().expect("bound addr");
        tokio::spawn(async move {
            Server::new(acceptor).serve(router).await;
        });
        format!("http://{}", addr)
    }

    // ── DCR (RFC 7591) tests ───────────────────────────────────────────

    /// Issuer normalization: trailing slash trimmed, paths allowed (Entra-style),
    /// and typos fail loudly instead of becoming confusing discovery errors.
    #[test]
    fn normalizes_upstream_issuer_variants() {
        assert_eq!(
            normalize_upstream_issuer("https://idp.example.com/").unwrap(),
            "https://idp.example.com"
        );
        assert_eq!(
            normalize_upstream_issuer("https://idp.example.com/tenant/v2.0").unwrap(),
            "https://idp.example.com/tenant/v2.0"
        );
        assert_eq!(
            normalize_upstream_issuer(" http://localhost:8080 ").unwrap(),
            "http://localhost:8080"
        );
        assert!(normalize_upstream_issuer("").is_err());
        assert!(normalize_upstream_issuer("idp.example.com").is_err());
        assert!(normalize_upstream_issuer("ftp://idp.example.com").is_err());
        assert!(normalize_upstream_issuer("https://user@idp.example.com").is_err());
        assert!(normalize_upstream_issuer("https://idp.example.com?q=1").is_err());
    }

    /// Happy path: the IdP's credentials come back, and the registration
    /// request carried the callback, auth method, grant, and scopes janux
    /// requires.
    #[tokio::test]
    async fn dcr_register_returns_credentials_and_requests_post_auth() {
        let _gate = crate::test_gate::dcr().await;
        set_dcr_register_reply(
            201,
            serde_json::json!({
                "client_id": "dcr-client-1",
                "client_secret": "dcr-secret-1",
                "token_endpoint_auth_method": "client_secret_post",
            }),
        );
        let issuer = spawn_mock_dcr_issuer().await;
        let redirect = format!("https://{}{}", DOMAIN, DCR_CALLBACK_PATH);
        let reg = dcr_register_with_idp(&issuer, &redirect, DOMAIN, &default_scopes())
            .await
            .expect("registration succeeds");
        assert_eq!(reg.client_id, "dcr-client-1");
        assert_eq!(reg.client_secret, "dcr-secret-1");

        let sent = last_dcr_request().expect("register request was recorded");
        assert_eq!(sent["redirect_uris"][0], serde_json::json!(redirect));
        assert_eq!(
            sent["token_endpoint_auth_method"],
            serde_json::json!("client_secret_post")
        );
        assert_eq!(sent["grant_types"][0], serde_json::json!("authorization_code"));
        assert_eq!(sent["scope"], serde_json::json!("openid email profile"));
    }

    /// An issuer without a registration endpoint is the COMMON case: fail with
    /// `Unsupported` — the message points at the manual form, never at a
    /// generic error.
    #[tokio::test]
    async fn dcr_unsupported_issuer_fails_cleanly() {
        let _gate = crate::test_gate::dcr().await;
        let issuer = spawn_mock_issuer().await; // no registration_endpoint
        let err = dcr_register_with_idp(
            &issuer,
            &format!("https://{}{}", DOMAIN, DCR_CALLBACK_PATH),
            DOMAIN,
            &default_scopes(),
        )
        .await
        .expect_err("must not register");
        assert!(
            matches!(err, DcrError::Unsupported),
            "expected Unsupported, got {:?}",
            err
        );
        assert!(
            err.to_string().contains("manually"),
            "message must point at the manual form: {}",
            err
        );
    }

    /// An IdP rejection (non-2xx) surfaces the status and a body snippet.
    #[tokio::test]
    async fn dcr_idp_rejection_surfaces_status_and_body() {
        let _gate = crate::test_gate::dcr().await;
        set_dcr_register_reply(400, serde_json::json!({ "error": "invalid_client_metadata" }));
        let issuer = spawn_mock_dcr_issuer().await;
        let err = dcr_register_with_idp(
            &issuer,
            &format!("https://{}{}", DOMAIN, DCR_CALLBACK_PATH),
            DOMAIN,
            &default_scopes(),
        )
        .await
        .expect_err("must not register");
        match err {
            DcrError::Rejected(status, body) => {
                assert_eq!(status, 400);
                assert!(
                    body.contains("invalid_client_metadata"),
                    "body snippet: {}",
                    body
                );
            }
            other => panic!("expected Rejected, got {:?}", other),
        }
    }

    /// A public-client response (no secret) is refused: the dance authenticates
    /// every provider with client_secret_post.
    #[tokio::test]
    async fn dcr_public_client_response_is_rejected() {
        let _gate = crate::test_gate::dcr().await;
        set_dcr_register_reply(201, serde_json::json!({ "client_id": "dcr-pub" }));
        let issuer = spawn_mock_dcr_issuer().await;
        let err = dcr_register_with_idp(
            &issuer,
            &format!("https://{}{}", DOMAIN, DCR_CALLBACK_PATH),
            DOMAIN,
            &default_scopes(),
        )
        .await
        .expect_err("must not register");
        assert!(matches!(err, DcrError::PublicClient), "got {:?}", err);
    }

    /// A foreign token_endpoint_auth_method is refused up front rather than
    /// failing mysteriously at the first login's token exchange.
    #[tokio::test]
    async fn dcr_foreign_auth_method_is_rejected() {
        let _gate = crate::test_gate::dcr().await;
        set_dcr_register_reply(
            201,
            serde_json::json!({
                "client_id": "dcr-basic",
                "client_secret": "s",
                "token_endpoint_auth_method": "client_secret_basic",
            }),
        );
        let issuer = spawn_mock_dcr_issuer().await;
        let err = dcr_register_with_idp(
            &issuer,
            &format!("https://{}{}", DOMAIN, DCR_CALLBACK_PATH),
            DOMAIN,
            &default_scopes(),
        )
        .await
        .expect_err("must not register");
        assert!(matches!(err, DcrError::AuthMethod(_)), "got {:?}", err);
    }

    /// A successful registration feeds `provider_create` unchanged: the row
    /// stores the IdP's credentials and the registered callback, and lands in
    /// the tenant's provider list — the source the login page's factor
    /// discovery reads through the cache.
    #[tokio::test]
    async fn dcr_registration_feeds_provider_create() {
        let _gate = crate::test_gate::dcr().await;
        set_dcr_register_reply(
            201,
            serde_json::json!({
                "client_id": "dcr-stored",
                "client_secret": "dcr-stored-secret",
            }),
        );
        let issuer = spawn_mock_dcr_issuer().await;
        let (state, _tmp) = social_test_env_for(&issuer, "dcr-store.test").await;
        let redirect = format!("https://dcr-store.test{}", DCR_CALLBACK_PATH);
        let reg = dcr_register_with_idp(&issuer, &redirect, "dcr-store.test", &default_scopes())
            .await
            .expect("registration");
        let mut tenant = state.storage.tenant_by_id("test-tenant").expect("tenant");
        tenant
            .provider_create(
                "dcrp",
                &reg.client_id,
                &reg.client_secret,
                &issuer,
                &redirect,
                default_scopes(),
                String::new(),
            )
            .await
            .expect("provider_create accepts DCR credentials");
        let providers = tenant.all_providers().await;
        let stored = providers
            .iter()
            .find(|p| p.name == "dcrp")
            .expect("DCR provider is listed");
        assert_eq!(stored.client_id, "dcr-stored");
        assert_eq!(stored.redirect_uri, redirect);
    }

    // ── regression tests ─────────────────────────────────────────────

    /// The shared social HTTP client must pin a `User-Agent` on every request.
    /// Several IdP REST APIs — GitHub's most notably — reject a request that
    /// carries none, answering `403` with an HTML body instead of JSON, which
    /// broke the OAuth2-only identity fetch (`fetch_json` -> `user_uri`). The
    /// user/email call is a plain `.get()` that never passes through the oauth2
    /// crate's own request builder (the sole reason the token exchange above
    /// still got a UA), so the agent is pinned client-wide.
    #[tokio::test]
    async fn social_http_client_pins_user_agent() {
        let router = Router::new().push(Router::with_path("ua").get(mock_user_agent));
        let acceptor = TcpListener::new("127.0.0.1:0").bind().await;
        let addr = acceptor.local_addr().expect("bound addr");
        tokio::spawn(async move {
            Server::new(acceptor).serve(router).await;
        });

        let client = social_http_client();
        // The spawned server needs a tick to accept; retry briefly so the test
        // is deterministic regardless of runtime scheduling.
        let mut last = String::new();
        for _ in 0..50 {
            match client.get(format!("http://{addr}/ua")).send().await {
                Ok(resp) => {
                    last = resp.text().await.unwrap_or_default();
                    if !last.is_empty() {
                        break;
                    }
                }
                Err(_) => tokio::time::sleep(std::time::Duration::from_millis(10)).await,
            }
        }
        assert!(
            last.contains("janux"),
            "the social HTTP client must pin a User-Agent on every request; response was: {last}"
        );
    }

    fn session_with_context() -> SocialAuthSession {
        SocialAuthSession {
            provider: uuid::Uuid::new_v4(),
            csrf_token: "csrf".to_string(),
            pkce_verifier_secret: "verifier".to_string(),
            nonce: Nonce::new("n".to_string()),
            oidc_client_id: Some("rp-1".to_string()),
            oidc_state: Some("parked state/&x".to_string()),
            redirect_uri: Some("https://app.example/after?x=1".to_string()),
            link_user: None,
            bind: None,
            lifetime_min: None,
        }
    }

    #[test]
    fn landing_url_without_context_is_plain_login() {
        let session = SocialAuthSession {
            provider: uuid::Uuid::new_v4(),
            csrf_token: "csrf".to_string(),
            pkce_verifier_secret: "verifier".to_string(),
            nonce: Nonce::new("n".to_string()),
            oidc_client_id: None,
            oidc_state: None,
            redirect_uri: None,
            link_user: None,
            bind: None,
            lifetime_min: None,
        };
        assert_eq!(landing_url(&session, "abc123"), "/login?code=abc123");
    }

    /// The parked OIDC context and post-login target survive the IdP hop
    /// via the landing URL, percent-encoded.
    #[test]
    fn landing_url_carries_return_context_encoded() {
        let url = landing_url(&session_with_context(), "abc123");
        assert!(url.starts_with("/login?code=abc123"));
        assert!(url.contains("&client_id=rp-1"));
        assert!(url.contains("&state=parked%20state%2F%26x"));
        assert!(url.contains("&redirect_uri=https%3A%2F%2Fapp.example%2Fafter%3Fx%3D1"));
    }

    fn redeem_service() -> Service {
        Service::new(Router::with_path("redeem").post(redeem))
    }

    /// Seed a login-code entry the way `verify` does; returns (code, bind).
    async fn seed_login_code(jwt: &str) -> (String, String) {
        let code = crate::oidc::random_urlsafe_string();
        let bind = crate::oidc::random_urlsafe_string();
        SOCIAL_LOGIN_CODE_CACHE
            .insert(
                code.clone(),
                LoginCodeEntry {
                    jwt: jwt.to_string(),
                    bind: bind.clone(),
                },
            )
            .await
            .expect("insert");
        (code, bind)
    }

    async fn post_redeem(
        service: &Service,
        body: &serde_json::Value,
        bind: Option<&str>,
    ) -> (StatusCode, serde_json::Value) {
        let client = salvo::test::TestClient::post("http://localhost/redeem").json(body);
        let client = match bind {
            Some(b) => client.add_header("Cookie", format!("{}={}", SOCIAL_BIND_COOKIE, b), true),
            None => client,
        };
        let mut res = client.send(service).await;
        let status = res.status_code.expect("status code");
        let body = res.take_string().await.unwrap_or_default();
        (
            status,
            serde_json::from_str(&body).unwrap_or(serde_json::Value::Null),
        )
    }

    #[tokio::test]
    async fn redeem_exchanges_one_shot_code_for_jwt() {
        let service = redeem_service();
        let (code, bind) = seed_login_code("session-jwt").await;

        let (status, body) =
            post_redeem(&service, &serde_json::json!({ "code": code }), Some(&bind)).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["ok"], true);
        assert_eq!(body["jwt"], "session-jwt");
    }

    #[tokio::test]
    async fn redeem_code_is_single_use() {
        let service = redeem_service();
        let (code, bind) = seed_login_code("session-jwt").await;

        let (status, _) =
            post_redeem(&service, &serde_json::json!({ "code": code }), Some(&bind)).await;
        assert_eq!(status, StatusCode::OK);

        let (status, body) =
            post_redeem(&service, &serde_json::json!({ "code": code }), Some(&bind)).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
        assert_ne!(body["ok"], true);
    }

    #[tokio::test]
    async fn redeem_refuses_unknown_code() {
        let service = redeem_service();
        let (status, body) = post_redeem(
            &service,
            &serde_json::json!({ "code": "no-such-code" }),
            None,
        )
        .await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
        assert_ne!(body["ok"], true);
    }

    /// Login-CSRF binding (review): a code is only redeemable by the
    /// browser that received the callback's bind cookie. A missing or wrong
    /// cookie is refused AND burns the code, so a stolen code cannot be
    /// retried with the victim's cookie either.
    #[tokio::test]
    async fn redeem_requires_matching_binding_cookie() {
        let service = redeem_service();
        let (code, bind) = seed_login_code("session-jwt").await;

        let (status, _) = post_redeem(&service, &serde_json::json!({ "code": code }), None).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);

        // The failed attempt consumed the code — even the rightful cookie
        // cannot redeem it afterwards.
        let (status, _) =
            post_redeem(&service, &serde_json::json!({ "code": code }), Some(&bind)).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);

        // A fresh code with a WRONG cookie is refused too.
        let (code2, _bind2) = seed_login_code("session-jwt").await;
        let (status, body) = post_redeem(
            &service,
            &serde_json::json!({ "code": code2 }),
            Some("attacker-bind"),
        )
        .await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
        assert_ne!(body["ok"], true);
    }

    /// `request` carries the login page's return context into the cached
    /// session (keyed by the CSRF state sent to the IdP), so `verify` can
    /// rebuild the landing URL after the callback.
    #[tokio::test]
    async fn request_carries_return_context_into_session() {
        let issuer = spawn_mock_issuer().await;
        let (state, _tmp) = social_test_env(&issuer).await;
        let service = Service::new(
            Router::new()
                .hoop(salvo::affix_state::inject(state.clone()))
                .push(Router::with_path("social/{id}/request").get(request)),
        );

        // The route segment is a UUID: resolve the seeded provider's row id
        // (scoped so the tenant write guard is dropped before the request).
        let mockp = {
            let mut tenant = state.storage.tenant_by_id("test-tenant").expect("tenant");
            provider_id(&mut tenant, "mockp").await
        };

        let res = salvo::test::TestClient::get(format!(
            "http://social.test/social/{mockp}/request?client_id=rp-1&state=parked-1&redirect_uri=https%3A%2F%2Fapp%2Fafter",
        ))
        .add_header("Host", DOMAIN, true)
        .send(&service)
        .await;

        assert_eq!(res.status_code, Some(StatusCode::SEE_OTHER));
        let location = res
            .headers()
            .get(salvo::http::header::LOCATION)
            .and_then(|v| v.to_str().ok())
            .expect("Location header")
            .to_string();
        // The browser is sent to the external IdP's authorization endpoint…
        assert!(location.starts_with(&format!("{}/authorize", issuer)));
        // …and must carry the provider's REGISTERED callback (the value
        // upstream validates), NOT a request-derived one.
        assert!(
            location.contains("redirect_uri="),
            "authorize URL must carry the provider's redirect_uri: {location}"
        );
        // …carrying only our opaque CSRF state.
        let csrf = url::Url::parse(&location)
            .expect("parse location")
            .query_pairs()
            .find(|(k, _)| k == "state")
            .map(|(_, v)| v.to_string())
            .expect("state param");

        let session = SOCIAL_SESSION_CACHE
            .get(&format!("{}:oauth2:{}", DOMAIN, csrf))
            .await
            .expect("cached session");
        assert_eq!(session.provider, mockp);
        assert_eq!(session.oidc_client_id.as_deref(), Some("rp-1"));
        assert_eq!(session.oidc_state.as_deref(), Some("parked-1"));
        assert_eq!(session.redirect_uri.as_deref(), Some("https://app/after"));
    }

    /// `provider_create` fails closed on a callback that is empty, relative, or
    /// points at a host that is not one of the tenant's own domains — a foreign
    /// host would let the upstream IdP hand the auth code to a stranger.
    #[tokio::test]
    async fn provider_create_rejects_empty_and_foreign_redirect_uri() {
        let issuer = spawn_mock_issuer().await;
        let (state, _tmp) = social_test_env_for(&issuer, "reject.test").await;

        let mut tenant = state.storage.tenant_by_id("test-tenant").expect("tenant");
        assert!(
            tenant
                .provider_create(
                    "p_empty",
                    "c1",
                    "s1",
                    &issuer,
                    "",
                    default_scopes(),
                    "".to_string()
                )
                .await
                .is_err(),
            "empty redirect_uri must be rejected"
        );
        assert!(
            tenant
                .provider_create(
                    "p_rel",
                    "c2",
                    "s2",
                    &issuer,
                    "/relative/callback",
                    default_scopes(),
                    "".to_string(),
                )
                .await
                .is_err(),
            "a relative redirect_uri must be rejected"
        );
        assert!(
            tenant
                .provider_create(
                    "p_foreign",
                    "c3",
                    "s3",
                    &issuer,
                    "https://evil.example/cb",
                    default_scopes(),
                    "".to_string(),
                )
                .await
                .is_err(),
            "a foreign-host redirect_uri must be rejected"
        );
        assert!(
            tenant
                .provider_create(
                    "p_ok",
                    "c4",
                    "s4",
                    &issuer,
                    "https://reject.test/api/v1/auth/social/p_ok/verify",
                    default_scopes(),
                    "".to_string(),
                )
                .await
                .is_ok(),
            "a tenant-domain redirect_uri must be accepted"
        );
    }

    /// `provider_seed` is idempotent: seeding the same `id` twice (a reboot
    /// against the same `janux.toml`) leaves exactly one row and no
    /// duplicate-key error — the guard is what makes first-boot bootstrap safe
    /// to repeat.
    #[tokio::test]
    async fn provider_seed_is_idempotent() {
        init_revocation_store().await;
        let _ = crate::crypto::setup_encryption_key(&"0".repeat(64));
        let tmp = tempfile::tempdir().expect("tempdir");
        let storage = crate::db::Storage::init(tmp.path())
            .await
            .expect("storage init");
        storage.new_tenant("seed-p").await.expect("tenant");
        storage
            .add_domain("seed-p.test", "seed-p")
            .await
            .expect("domain");
        let mut tenant = storage.tenant_by_id("seed-p").expect("tenant");
        let cb = "https://seed-p.test/api/v1/auth/social/google/verify";
        tenant
            .provider_seed(
                "google",
                "cid",
                "csecret",
                "https://accounts.google.com",
                cb,
                default_scopes(),
                "".to_string(),
                OnConflict::Warning,
            )
            .await
            .expect("seed");
        // A reboot re-seeds the same id: a no-op, not a duplicate.
        tenant
            .provider_seed(
                "google",
                "cid",
                "csecret",
                "https://accounts.google.com",
                cb,
                default_scopes(),
                "".to_string(),
                OnConflict::Warning,
            )
            .await
            .expect("re-seed");
        let providers = tenant.all_providers().await;
        assert_eq!(providers.len(), 1, "the re-seed must not duplicate the row");
        assert_eq!(providers[0].name, "google");
    }

    /// First-boot-wins, pinned: a re-seed that matches the existing row by
    /// (tenant_id, client_id, issuer_url) but carries DIFFERENT `id` /
    /// `redirect_uri` must leave the stored row untouched — the config edit is
    /// not applied (`provider_seed` warns instead). This is the drift trap:
    /// the login button label and the callback sent to the IdP keep the
    /// FIRST-seeded values until the row is removed or the volume wiped.
    #[tokio::test]
    async fn provider_seed_does_not_apply_config_drift_to_existing_row() {
        init_revocation_store().await;
        let _ = crate::crypto::setup_encryption_key(&"0".repeat(64));
        let tmp = tempfile::tempdir().expect("tempdir");
        let storage = crate::db::Storage::init(tmp.path())
            .await
            .expect("storage init");
        storage.new_tenant("seed-drift").await.expect("tenant");
        storage
            .add_domain("seed-drift.test", "seed-drift")
            .await
            .expect("domain");
        let mut tenant = storage.tenant_by_id("seed-drift").expect("tenant");
        let cb = "https://seed-drift.test/api/v1/auth/social/gh/verify";
        tenant
            .provider_seed(
                "gh",
                "cid",
                "csecret",
                "https://github.com",
                cb,
                vec!["user:email".to_string()],
                "".to_string(),
                OnConflict::Warning,
            )
            .await
            .expect("seed");
        // A later config edits the SAME provider (same client_id + issuer_url):
        // renamed id, new callback. First-boot-wins must NOT rewrite the row.
        tenant
            .provider_seed(
                "gh-renamed",
                "cid",
                "csecret",
                "https://github.com",
                "https://seed-drift.test/api/v1/auth/social/gh-renamed/verify",
                vec!["user:email".to_string()],
                "".to_string(),
                OnConflict::Warning,
            )
            .await
            .expect("re-seed");
        let providers = tenant.all_providers().await;
        assert_eq!(
            providers.len(),
            1,
            "the drifted re-seed must not duplicate the row"
        );
        assert_eq!(
            providers[0].name, "gh",
            "the stored name must survive the drifted re-seed"
        );
        assert_eq!(
            providers[0].redirect_uri, cb,
            "the stored redirect_uri must survive the drifted re-seed"
        );
    }

    /// `on_conflict = "update"`: a re-seed matching the existing row by
    /// (tenant_id, client_id, issuer_url) but carrying a new `id` /
    /// `redirect_uri` / scopes / secret REWRITES the row from the config — the
    /// file is authoritative — without duplicating it. The fail-closed
    /// redirect_uri validation still applies: a foreign callback host is
    /// refused, not stored.
    #[tokio::test]
    async fn provider_seed_update_mode_applies_config() {
        init_revocation_store().await;
        let _ = crate::crypto::setup_encryption_key(&"0".repeat(64));
        let tmp = tempfile::tempdir().expect("tempdir");
        let storage = crate::db::Storage::init(tmp.path())
            .await
            .expect("storage init");
        storage.new_tenant("seed-upd").await.expect("tenant");
        storage
            .add_domain("seed-upd.test", "seed-upd")
            .await
            .expect("domain");
        let mut tenant = storage.tenant_by_id("seed-upd").expect("tenant");
        let cb = "https://seed-upd.test/api/v1/auth/social/gh/verify";
        tenant
            .provider_seed(
                "gh",
                "cid",
                "csecret",
                "https://github.com",
                cb,
                vec!["user:email".to_string()],
                "".to_string(),
                OnConflict::Warning,
            )
            .await
            .expect("seed");
        // Same key, changed config: rename + new callback + new secret + a scope.
        let cb2 = "https://seed-upd.test/api/v1/auth/social/gh2/verify";
        tenant
            .provider_seed(
                "gh2",
                "cid",
                "csecret2",
                "https://github.com",
                cb2,
                vec!["user:email".to_string(), "repo".to_string()],
                "".to_string(),
                OnConflict::Update,
            )
            .await
            .expect("update re-seed");
        let providers = tenant.all_providers().await;
        assert_eq!(
            providers.len(),
            1,
            "update mode must rewrite, never duplicate"
        );
        assert_eq!(providers[0].name, "gh2");
        assert_eq!(providers[0].redirect_uri, cb2);
        assert_eq!(
            providers[0].scopes,
            vec!["user:email".to_string(), "repo".to_string()]
        );
        // The new secret is what's stored (re-encrypted at rest).
        assert_eq!(
            decrypt_secret(&providers[0].client_secret).unwrap(),
            "csecret2"
        );

        // A foreign redirect host is still refused in update mode — the
        // fail-closed guard is not bypassed by the flag.
        let err = tenant
            .provider_seed(
                "gh2",
                "cid",
                "csecret2",
                "https://github.com",
                "https://evil.example/cb",
                vec![],
                "".to_string(),
                OnConflict::Update,
            )
            .await
            .expect_err("a foreign redirect host must fail closed");
        assert!(
            err.to_string().contains("not one of this tenant's domains"),
            "{err:#}"
        );
        let providers = tenant.all_providers().await;
        assert_eq!(
            providers[0].redirect_uri, cb2,
            "the refused update left the row untouched"
        );
    }

    /// End-to-end: the `request` handler must hand the provider's REGISTERED
    /// callback to the upstream authorize endpoint, and the (STRICT) mock IdP
    /// must accept it. The negative half (an authorize request that omits
    /// `redirect_uri` is 400'd by the same mock) is the regression guard — a
    /// future change that stops pinning the callback would trip it here.
    #[tokio::test]
    async fn upstream_authorize_receives_provider_redirect_uri() {
        let issuer = spawn_mock_issuer().await;
        // Unique domain: the provider-row cache is process-wide and keyed by
        // domain (10 min TTL), so a shared domain would serve another test's
        // providers (a stale registry built against a different issuer).
        let (state, _tmp) = social_test_env_for(&issuer, "upstream.cb.test").await;
        let service = Service::new(
            Router::new()
                .hoop(salvo::affix_state::inject(state.clone()))
                .push(Router::with_path("social/{id}/request").get(request)),
        );

        // The route segment is a UUID: resolve the seeded provider's row id
        // (scoped so the tenant write guard is dropped before the request).
        let mockp = {
            let mut tenant = state.storage.tenant_by_id("test-tenant").expect("tenant");
            provider_id(&mut tenant, "mockp").await
        };

        let res = salvo::test::TestClient::get(format!(
            "http://upstream.cb.test/social/{mockp}/request?client_id=rp-1&state=parked-1&redirect_uri=https%3A%2F%2Fapp%2Fafter",
        ))
        .add_header("Host", "upstream.cb.test", true)
        .send(&service)
        .await;
        assert_eq!(res.status_code, Some(StatusCode::SEE_OTHER));
        let location = res
            .headers()
            .get(salvo::http::header::LOCATION)
            .and_then(|v| v.to_str().ok())
            .expect("Location header")
            .to_string();

        // Positive: the mock IdP accepts the authorize request because janux
        // pinned the provider's registered callback on the row.
        let upstream = reqwest::get(&location).await.expect("upstream authorize");
        assert_eq!(upstream.status(), reqwest::StatusCode::OK);

        // Regression guard: the same mock rejects an authorize request that
        // omits redirect_uri — exactly what a future un-pinning would send.
        let no_cb = format!(
            "{}/authorize?client_id=rp-1&state=s&response_type=code",
            issuer
        );
        let bad = reqwest::get(&no_cb).await.expect("upstream authorize");
        assert_eq!(bad.status(), reqwest::StatusCode::BAD_REQUEST);
    }

    // ── regression test ──────────────────────────────────────────────

    /// G-153: the callback's OIDC discovery + token exchange must NEVER run
    /// while the tenant write guard is held (a slow or hung IdP must not
    /// stall every request for the tenant for up to the 15 s timeout). The
    /// three-phase split loads the provider rows under the guard, DROPS it,
    /// builds the registry and exchanges the code guard-free, then re-acquires
    /// the guard for user resolution + the JWT mint. This pins the crux: the
    /// discovery-backed registry build is pure wrt the guard, so it completes
    /// even while another task holds the write lock — the pre-fix shape
    /// (building the registry under a held guard) would block indefinitely
    /// here and trip the timeout.
    #[tokio::test]
    async fn callback_registry_build_runs_guard_free() {
        let issuer = spawn_mock_issuer().await;
        // Unique domain — the provider registry cache is process-wide and
        // keyed by domain, so a shared domain would serve another test's
        // providers.
        let (state, _tmp) = social_test_env_for(&issuer, "callback.guard.test").await;

        // Phase 1 — under the guard: prime the provider-row cache, then
        // release the guard by leaving the block.
        {
            let mut tenant = state
                .storage
                .tenant_by_domain("callback.guard.test")
                .expect("tenant");
            let _ = tenant.providers_cached("callback.guard.test").await;
        }

        // Hold the tenant write guard for the whole discovery + registry
        // build. If the callback ever grabbed the guard across the network
        // hop, this holder and the builder would deadlock; instead the
        // guard-free build completes and the timeout is never hit.
        let state_b = state.clone();
        let holder = tokio::spawn(async move {
            let _guard = state_b
                .storage
                .tenant_by_domain("callback.guard.test")
                .expect("tenant");
            tokio::time::sleep(std::time::Duration::from_millis(300)).await;
        });

        let (registry, mockp) = tokio::time::timeout(std::time::Duration::from_secs(5), async {
            let providers = SOCIAL_PROVIDERS_CACHE
                .get("callback.guard.test")
                .await
                .expect("cached providers");
            let mockp = providers
                .iter()
                .find(|p| p.name == "mockp")
                .expect("mockp provider")
                .id;
            let registry = registry_from_providers(&providers).await;
            (registry, mockp)
        })
        .await
        .expect("registry build must not block on the held tenant guard");
        holder.await.expect("holder task panicked");

        // The provider was discovered without the guard ever being needed.
        assert!(
            registry.entries.contains_key(&mockp),
            "registry built guard-free"
        );
    }

    /// A first-time social *onboard* must attach the email to the freshly
    /// created named user — not to a phantom user named after the provider —
    /// and a repeat login with the same subject must land on the same user.
    #[tokio::test]
    async fn social_email_attaches_to_new_user_not_provider() {
        let issuer = spawn_mock_issuer().await;
        let (state, _tmp) = social_test_env(&issuer).await;
        let mut tenant = state.storage.tenant_by_id("test-tenant").expect("tenant");

        let user = resolve_social(&mut tenant, "mockp", "sub-1", Some("alice@example.com"))
            .await
            .expect("onboard user");

        let by_email = tenant
            .user_by_email("alice@example.com")
            .await
            .expect("email must resolve to a user");
        assert_eq!(by_email.id, user.id);
        assert!(
            user.external_id.is_none(),
            "social signup provisions an unkeyed identity"
        );

        let again = resolve_social(&mut tenant, "mockp", "sub-1", Some("alice@example.com"))
            .await
            .expect("second login with same subject");
        assert_eq!(again.id, user.id);
    }

    // ── regression tests ─────────────────────────────────────────────

    /// The `(provider, subject)` binding is the identity: a repeat login
    /// under the same subject resolves to the same user even when the IdP
    /// now asserts a different email — and the new email is not attached.
    #[tokio::test]
    async fn social_login_is_subject_keyed_not_email_keyed() {
        let issuer = spawn_mock_issuer().await;
        let (state, _tmp) = social_test_env(&issuer).await;
        let mut tenant = state.storage.tenant_by_id("test-tenant").expect("tenant");

        let user = resolve_social(&mut tenant, "mockp", "sub-1", Some("alice@example.com"))
            .await
            .expect("first login");

        let again = resolve_social(&mut tenant, "mockp", "sub-1", Some("other@example.com"))
            .await
            .expect("repeat login, changed email");
        assert_eq!(again.id, user.id, "subject binding must win over email");
        assert!(
            tenant.user_by_email("other@example.com").await.is_err(),
            "a changed IdP email must not be attached on signin"
        );
    }

    /// No email-merge takeover: a social login asserting a verified email
    /// that another user already owns must NOT merge into that account. It
    /// provisions a distinct user (without the email), and the binding
    /// makes subsequent logins stable.
    #[tokio::test]
    async fn social_login_never_merges_into_existing_email_owner() {
        let issuer = spawn_mock_issuer().await;
        let (state, _tmp) = social_test_env(&issuer).await;
        let mut tenant = state.storage.tenant_by_id("test-tenant").expect("tenant");

        // bob owns the email via a different factor.
        let bob = tenant.user_create("bob").await.expect("bob");
        tenant
            .email_create("bob", "bob@example.com")
            .await
            .expect("bob email");

        let user = resolve_social(&mut tenant, "mockp", "sub-9", Some("bob@example.com"))
            .await
            .expect("social login");
        assert_ne!(
            user.id, bob.id,
            "must not merge into the email owner's account"
        );
        assert_eq!(
            tenant
                .user_by_email("bob@example.com")
                .await
                .expect("bob keeps his email")
                .id,
            bob.id
        );

        // The binding makes the new account stable across logins.
        let again = resolve_social(&mut tenant, "mockp", "sub-9", Some("bob@example.com"))
            .await
            .expect("repeat login");
        assert_eq!(again.id, user.id);
    }

    /// Logins without a verified email are stable: the subject binding
    /// resolves the same user every time (no throwaway UUID per login).
    #[tokio::test]
    async fn social_login_without_email_is_stable() {
        let issuer = spawn_mock_issuer().await;
        let (state, _tmp) = social_test_env(&issuer).await;
        let mut tenant = state.storage.tenant_by_id("test-tenant").expect("tenant");

        let user = resolve_social(&mut tenant, "mockp", "sub-2", None)
            .await
            .expect("first onboard without email");
        let again = resolve_social(&mut tenant, "mockp", "sub-2", None)
            .await
            .expect("second login without email");
        assert_eq!(
            again.id, user.id,
            "subject binding must prevent throwaway users"
        );
    }

    /// Different providers isolating the same subject: the same subject
    /// string under a different provider is a different identity.
    #[tokio::test]
    async fn social_binding_is_scoped_to_provider() {
        let issuer = spawn_mock_issuer().await;
        let (state, _tmp) = social_test_env(&issuer).await;
        let mut tenant = state.storage.tenant_by_id("test-tenant").expect("tenant");
        tenant
            .provider_create(
                "otherp",
                "client-2",
                "secret-2",
                &issuer,
                "http://social.test/api/v1/auth/social/otherp/verify",
                default_scopes(),
                "".to_string(),
            )
            .await
            .expect("second provider");

        let user_a = resolve_social(&mut tenant, "mockp", "sub-1", None)
            .await
            .expect("provider A onboard");
        let user_b = resolve_social(&mut tenant, "otherp", "sub-1", None)
            .await
            .expect("provider B onboard");
        assert_ne!(
            user_a.id, user_b.id,
            "subjects must not collide across providers"
        );
    }

    // ── regression tests (credential-first: the binding is the identity) ──

    /// Q1 holds structurally: the only route to an account is the credential
    /// bound to it. An unbound subject provisions a NEW nameless account and
    /// leaves every existing account untouched — an unrelated named fixture
    /// (no binding for the subject) is never signed into or taken over.
    #[tokio::test]
    async fn social_signup_never_touches_an_unrelated_existing_account() {
        let issuer = spawn_mock_issuer().await;
        let (state, _tmp) = social_test_env(&issuer).await;
        let mut tenant = state.storage.tenant_by_id("test-tenant").expect("tenant");
        let lonely = tenant.user_create("lonely").await.expect("lonely");
        let mockp = provider_id(&mut tenant, "mockp").await;

        let user = resolve_or_onboard_social(&mut tenant, &mockp, "sub-x", None)
            .await
            .expect("resolve");
        assert_ne!(user.id, lonely.id);
        assert!(
            user.external_id.is_none(),
            "the provisioned identity carries no external id"
        );
        // The existing account is untouched: still there, still holds no
        // binding for the new subject.
        assert!(tenant.user("lonely").await.is_ok());
        assert!(
            tenant
                .all_oauth2(Some("lonely"))
                .await
                .expect("list")
                .is_empty(),
            "the existing account gains no binding"
        );
    }

    /// Onboarding provisions a NAMELESS identity (D1: names are derived,
    /// never stored) and the binding makes repeat logins resolve to the same
    /// user.
    #[tokio::test]
    async fn social_signup_provisions_nameless_user_and_binds() {
        let issuer = spawn_mock_issuer().await;
        let (state, _tmp) = social_test_env(&issuer).await;
        let mut tenant = state.storage.tenant_by_id("test-tenant").expect("tenant");

        let user = resolve_social(&mut tenant, "mockp", "sub-new", None)
            .await
            .expect("onboard");
        assert!(
            user.external_id.is_none(),
            "the account carries no external id — names are derived"
        );
        let mockp = provider_id(&mut tenant, "mockp").await;
        let binding = tenant
            .oauth2_by_subject(&mockp, "sub-new")
            .await
            .expect("binding");
        assert_eq!(binding.user_id, user.id);
        // A repeat login with the same subject resolves to the same user.
        let again = resolve_social(&mut tenant, "mockp", "sub-new", None)
            .await
            .expect("login");
        assert_eq!(again.id, user.id);
    }

    /// A subject already bound signs in its OWNER — sign-up never provisions
    /// a second account for the same `(provider, subject)`; the subject is
    /// tenant-unique, so there is exactly one route (and one owner).
    #[tokio::test]
    async fn bound_subject_signs_in_its_owner_no_second_account() {
        let issuer = spawn_mock_issuer().await;
        let (state, _tmp) = social_test_env(&issuer).await;
        let mut tenant = state.storage.tenant_by_id("test-tenant").expect("tenant");
        let first = resolve_social(&mut tenant, "mockp", "sub-bound", None)
            .await
            .expect("first onboard");

        let mockp = provider_id(&mut tenant, "mockp").await;
        let second = resolve_or_onboard_social(&mut tenant, &mockp, "sub-bound", None)
            .await
            .expect("resolve");
        assert_eq!(second.id, first.id, "the bound owner signs in");
        let binding = tenant
            .oauth2_by_subject(&mockp, "sub-bound")
            .await
            .expect("binding");
        assert_eq!(binding.user_id, first.id, "no re-binding, no second owner");
    }

    // ── regression tests (explicit identity link) ─────────────────────

    /// Linking attaches the IdP binding to the given user; re-linking the
    /// same identity is idempotent; a later social login with the linked
    /// subject resolves to that user (no duplicate account).
    #[tokio::test]
    async fn link_attaches_binding_to_the_session_user() {
        let issuer = spawn_mock_issuer().await;
        let (state, _tmp) = social_test_env(&issuer).await;
        let mut tenant = state.storage.tenant_by_id("test-tenant").expect("tenant");
        let alice = tenant.user_create("alice").await.expect("alice");
        let mockp = provider_id(&mut tenant, "mockp").await;
        link_user_from_social(
            &mut tenant,
            alice.id,
            &mockp,
            "sub-link",
            Some("alice@example.com"),
        )
        .await
        .expect("link");
        assert_eq!(
            tenant
                .oauth2_by_subject(&mockp, "sub-link")
                .await
                .expect("binding")
                .user_id,
            alice.id
        );
        assert_eq!(
            tenant
                .user_by_email("alice@example.com")
                .await
                .expect("email attached")
                .id,
            alice.id
        );

        // Idempotent re-link.
        link_user_from_social(&mut tenant, alice.id, &mockp, "sub-link", None)
            .await
            .expect("re-link");

        // A social login with the linked subject lands on alice — no
        // duplicate account.
        let user = resolve_social(&mut tenant, "mockp", "sub-link", None)
            .await
            .expect("login");
        assert_eq!(user.id, alice.id);
    }

    /// Linking never steals a binding that belongs to another user, and
    /// never moves email ownership.
    #[tokio::test]
    async fn link_refuses_foreign_bindings_and_keeps_email_ownership() {
        let issuer = spawn_mock_issuer().await;
        let (state, _tmp) = social_test_env(&issuer).await;
        let mut tenant = state.storage.tenant_by_id("test-tenant").expect("tenant");
        let alice = tenant.user_create("alice").await.expect("alice");
        let bob = tenant.user_create("bob").await.expect("bob");
        tenant
            .email_create("bob", "bob@example.com")
            .await
            .expect("bob email");
        let mockp = provider_id(&mut tenant, "mockp").await;

        // bob's identity cannot be re-linked to alice.
        link_user_from_social(&mut tenant, bob.id, &mockp, "sub-bob", None)
            .await
            .expect("bob links");
        assert!(
            link_user_from_social(&mut tenant, alice.id, &mockp, "sub-bob", None)
                .await
                .is_err(),
            "a binding owned by another user must be refused"
        );

        // Linking with an email owned by bob attaches the binding but
        // leaves the email with bob.
        link_user_from_social(
            &mut tenant,
            alice.id,
            &mockp,
            "sub-a2",
            Some("bob@example.com"),
        )
        .await
        .expect("link proceeds");
        assert_eq!(
            tenant
                .user_by_email("bob@example.com")
                .await
                .expect("email still owned")
                .id,
            bob.id,
            "linking must never move email ownership"
        );
    }

    /// The synthetic user id the session injectors present. The `link`
    /// handler never resolves it against the DB — it only parks the dance
    /// target — so a fixed UUID suffices; callback-side tests that need a
    /// real user create one explicitly.
    fn inject_alice_id() -> uuid::Uuid {
        uuid::Uuid::from_u128(0xa11c_e000_0000_0000_0000_0000_0000_0001)
    }

    #[handler]
    async fn inject_alice_session(
        req: &mut Request,
        depot: &mut Depot,
        res: &mut Response,
        ctrl: &mut FlowCtrl,
    ) {
        let uid = inject_alice_id().to_string();
        depot.insert_typed(JwtVerify {
            can_access: true,
            jwt_data: crate::db::JwtData {
                user: uid.clone(),
                username: String::new(),
                domain: DOMAIN.to_string(),
                mfa: std::collections::HashSet::new(),
                roles: std::collections::HashSet::new(),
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
        let uid = inject_alice_id().to_string();
        depot.insert_typed(JwtVerify {
            can_access: true,
            jwt_data: crate::db::JwtData {
                user: uid,
                username: String::new(),
                domain: DOMAIN.to_string(),
                mfa: std::collections::HashSet::new(),
                roles: std::collections::HashSet::new(),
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

    /// G-132: starting the identity-link dance attaches an external login
    /// credential, so it requires a freshly AUTHENTICATED session — a stale
    /// one gets 403 + `X-Reauth-Required` and no IdP redirect is parked.
    #[tokio::test]
    async fn link_refuses_stale_session() {
        // Own domain: the provider registry cache is keyed by domain and
        // process-wide — endpoint tests must not share it.
        const STALE_DOMAIN: &str = "stale-link.test";
        let issuer = spawn_mock_issuer().await;
        let (state, _tmp) = social_test_env_for(&issuer, STALE_DOMAIN).await;
        let service = Service::new(
            Router::new()
                .hoop(salvo::affix_state::inject(state.clone()))
                .push(
                    Router::with_path("social/{id}/link")
                        .hoop(inject_stale_alice_session)
                        .get(link),
                ),
        );

        let res = salvo::test::TestClient::get("http://social.test/social/mockp/link")
            .add_header("Host", STALE_DOMAIN, true)
            .send(&service)
            .await;
        assert_eq!(res.status_code, Some(StatusCode::FORBIDDEN));
        assert_eq!(
            res.headers()
                .get(crate::verify::REAUTH_HEADER)
                .and_then(|v| v.to_str().ok()),
            Some("true"),
            "the 403 must carry the re-auth signal"
        );
    }

    /// G-147: the provider list is an admin surface, but the secret is
    /// write-only — `client_secret` (plaintext for legacy rows,
    /// ciphertext for newer ones) must never leave the process.
    #[tokio::test]
    async fn provider_list_never_serializes_client_secret() {
        let issuer = spawn_mock_issuer().await;
        let (state, _tmp) = social_test_env(&issuer).await;
        {
            let mut tenant = state.storage.tenant_by_domain(DOMAIN).expect("tenant");
            // Unique id: the env already seeds the "mockp" provider.
            tenant
                .provider_create(
                    "listp",
                    "client-123",
                    "s3cret-value",
                    &issuer,
                    "http://social.test/api/v1/auth/social/listp/verify",
                    default_scopes(),
                    "".to_string(),
                )
                .await
                .expect("provider");
        }
        let service = Service::new(
            Router::new()
                .hoop(salvo::affix_state::inject(state.clone()))
                .push(Router::with_path("provider/list").get(all_providers)),
        );
        let mut res = salvo::test::TestClient::get("http://social.test/provider/list")
            .add_header("Host", DOMAIN, true)
            .send(&service)
            .await;
        assert_eq!(res.status_code, Some(StatusCode::OK));
        use salvo::test::ResponseExt;
        let body = res.take_string().await.unwrap_or_default();
        assert!(
            !body.contains("client_secret"),
            "the secret field must not appear in the wire shape: {body}"
        );
        assert!(
            !body.contains("s3cret-value"),
            "the plaintext secret must never be serialized: {body}"
        );
        assert!(
            body.contains("listp") && body.contains("client-123"),
            "non-secret fields are listed: {body}"
        );
    }

    /// The link dance parks a session flagged with the session user and no
    /// RP return context; without a session it fails closed.
    #[tokio::test]
    async fn link_parks_the_session_user_and_requires_a_session() {
        // Own domain: the provider registry cache is keyed by domain and
        // process-wide — endpoint tests must not share it.
        const LINK_DOMAIN: &str = "link.test";
        let issuer = spawn_mock_issuer().await;
        let (state, _tmp) = social_test_env_for(&issuer, LINK_DOMAIN).await;
        let service = Service::new(
            Router::new()
                .hoop(salvo::affix_state::inject(state.clone()))
                .push(
                    Router::with_path("social/{id}/link")
                        .hoop(inject_alice_session)
                        .get(link),
                )
                .push(Router::with_path("social/{id}/link-anon").get(link)),
        );

        // The route segment is a UUID: resolve the seeded provider's row id
        // (scoped so the tenant write guard is dropped before the request).
        let mockp = {
            let mut tenant = state.storage.tenant_by_id("test-tenant").expect("tenant");
            provider_id(&mut tenant, "mockp").await
        };

        let res = salvo::test::TestClient::get(format!("http://social.test/social/{mockp}/link",))
            .add_header("Host", LINK_DOMAIN, true)
            .send(&service)
            .await;
        assert_eq!(res.status_code, Some(StatusCode::SEE_OTHER));
        let location = res
            .headers()
            .get(salvo::http::header::LOCATION)
            .and_then(|v| v.to_str().ok())
            .expect("Location header")
            .to_string();
        assert!(location.starts_with(&format!("{}/authorize", issuer)));
        let csrf = url::Url::parse(&location)
            .expect("parse location")
            .query_pairs()
            .find(|(k, _)| k == "state")
            .map(|(_, v)| v.to_string())
            .expect("state param");
        let session = SOCIAL_SESSION_CACHE
            .get(&format!("{}:oauth2:{}", LINK_DOMAIN, csrf))
            .await
            .expect("cached session");
        assert_eq!(
            session.link_user,
            Some(inject_alice_id()),
            "the dance must carry the session user as link target"
        );
        assert!(session.oidc_client_id.is_none());

        // No session → 401.
        let res = salvo::test::TestClient::get("http://social.test/social/mockp/link-anon")
            .add_header("Host", LINK_DOMAIN, true)
            .send(&service)
            .await;
        assert_eq!(
            res.status_code,
            Some(StatusCode::UNAUTHORIZED),
            "linking without a session must fail closed"
        );
    }

    /// Link-dance browser binding (the link-flow twin of the login CSRF that
    /// `redeem` blocks): `link` sets the bind cookie on its initiation 303 —
    /// HttpOnly + Secure + `SameSite=Lax` (so it rides the IdP's cross-site
    /// top-level redirect back to the callback) + path-scoped to the social
    /// API — carrying the same random secret parked in the session.
    #[tokio::test]
    async fn link_start_sets_bind_cookie_matching_parked_session() {
        const BIND_DOMAIN: &str = "bind-start.test";
        let issuer = spawn_mock_issuer().await;
        let (state, _tmp) = social_test_env_for(&issuer, BIND_DOMAIN).await;
        let service = Service::new(
            Router::new()
                .hoop(salvo::affix_state::inject(state.clone()))
                .push(
                    Router::with_path("social/{id}/link")
                        .hoop(inject_alice_session)
                        .get(link),
                ),
        );
        let mockp = {
            let mut tenant = state.storage.tenant_by_id("test-tenant").expect("tenant");
            provider_id(&mut tenant, "mockp").await
        };

        let res = salvo::test::TestClient::get(format!("http://social.test/social/{mockp}/link"))
            .add_header("Host", BIND_DOMAIN, true)
            .send(&service)
            .await;
        assert_eq!(res.status_code, Some(StatusCode::SEE_OTHER));

        let cookies: Vec<String> = res
            .headers()
            .get_all("set-cookie")
            .iter()
            .filter_map(|v| v.to_str().ok())
            .map(str::to_string)
            .collect();
        let bind_cookie = cookies
            .iter()
            .find(|c| c.starts_with(&format!("{LINK_BIND_COOKIE}=")))
            .cloned()
            .expect("the link 303 must set the bind cookie");
        assert!(bind_cookie.contains("HttpOnly"), "{bind_cookie}");
        assert!(bind_cookie.contains("Secure"), "{bind_cookie}");
        assert!(bind_cookie.contains("SameSite=Lax"), "{bind_cookie}");
        assert!(
            bind_cookie.contains("Path=/api/v1/auth/social"),
            "{bind_cookie}"
        );

        // The cookie value must equal the secret parked in the session.
        let csrf = url::Url::parse(
            res.headers()
                .get(salvo::http::header::LOCATION)
                .and_then(|v| v.to_str().ok())
                .expect("Location header"),
        )
        .expect("parse location")
        .query_pairs()
        .find(|(k, _)| k == "state")
        .map(|(_, v)| v.to_string())
        .expect("state param");
        let session = SOCIAL_SESSION_CACHE
            .get(&format!("{BIND_DOMAIN}:oauth2:{csrf}"))
            .await
            .expect("cached session");
        let cookie_val = bind_cookie
            .split_once('=')
            .and_then(|(_, rest)| rest.split(';').next())
            .expect("cookie value")
            .to_string();
        assert_eq!(session.bind.as_deref(), Some(cookie_val.as_str()));
        assert_eq!(session.link_user, Some(inject_alice_id()));
    }

    /// Link-dance browser binding, callback side: the callback is refused
    /// (no binding created, failure-marker landing) unless it carries the
    /// bind cookie matching the parked dance — a stranger completing someone
    /// else's parked link dance cannot bind their IdP identity to the
    /// linker's account. The check runs BEFORE the token exchange, so a
    /// refused callback never calls the IdP; a callback with the correct
    /// cookie passes the gate and proceeds to the exchange (which fails here
    /// on the mock issuer's missing token endpoint — the proof the gate let
    /// it through).
    #[tokio::test]
    async fn link_callback_requires_matching_bind_cookie() {
        const CB_DOMAIN: &str = "bind-cb.test";
        let issuer = spawn_mock_issuer().await;
        let (state, _tmp) = social_test_env_for(&issuer, CB_DOMAIN).await;
        let alice_id = {
            let mut tenant = state.storage.tenant_by_id("test-tenant").expect("tenant");
            tenant.user_create("alice").await.expect("alice").id
        };
        let mockp = {
            let mut tenant = state.storage.tenant_by_id("test-tenant").expect("tenant");
            provider_id(&mut tenant, "mockp").await
        };
        let service = Service::new(
            Router::new()
                .hoop(salvo::affix_state::inject(state.clone()))
                .push(Router::with_path("social/{id}/verify").get(verify)),
        );

        // Park a link dance exactly as `link` would. The session is one-shot
        // (consumed by the first callback), so each attempt parks a fresh one.
        let park = || async {
            let session = SocialAuthSession {
                provider: mockp,
                csrf_token: "csrf-cb".to_string(),
                pkce_verifier_secret: "verifier".to_string(),
                nonce: Nonce::new("n".to_string()),
                oidc_client_id: None,
                oidc_state: None,
                redirect_uri: Some("/admin".to_string()),
                link_user: Some(alice_id),
                bind: Some("b1nd-secret".to_string()),
                lifetime_min: Some(15),
            };
            SOCIAL_SESSION_CACHE
                .insert(format!("{CB_DOMAIN}:oauth2:csrf-cb"), session)
                .await
                .expect("park dance");
        };
        let alice_bindings = || async {
            let mut tenant = state.storage.tenant_by_id("test-tenant").expect("tenant");
            tenant
                .all_oauth2(Some("alice"))
                .await
                .expect("list bindings")
        };

        // 1. No cookie → refused with the failure marker; nothing linked.
        park().await;
        let res = salvo::test::TestClient::get(
            "http://social.test/social/mockp/verify?code=an-code&state=csrf-cb",
        )
        .add_header("Host", CB_DOMAIN, true)
        .send(&service)
        .await;
        assert_eq!(res.status_code, Some(StatusCode::SEE_OTHER));
        let loc = res
            .headers()
            .get(salvo::http::header::LOCATION)
            .and_then(|v| v.to_str().ok())
            .unwrap_or_default()
            .to_string();
        assert!(
            loc.contains("social_link_failed") && loc.contains("/admin"),
            "a cookie-less callback must land on the parked target with the failure marker: {loc}"
        );
        assert!(
            alice_bindings().await.is_empty(),
            "no binding without the cookie"
        );

        // 2. Wrong cookie → refused the same way.
        park().await;
        let res = salvo::test::TestClient::get(
            "http://social.test/social/mockp/verify?code=an-code&state=csrf-cb",
        )
        .add_header("Host", CB_DOMAIN, true)
        .add_header("Cookie", format!("{LINK_BIND_COOKIE}=attacker-bind"), true)
        .send(&service)
        .await;
        assert_eq!(res.status_code, Some(StatusCode::SEE_OTHER));
        let loc = res
            .headers()
            .get(salvo::http::header::LOCATION)
            .and_then(|v| v.to_str().ok())
            .unwrap_or_default()
            .to_string();
        assert!(loc.contains("social_link_failed"), "{loc}");
        assert!(
            alice_bindings().await.is_empty(),
            "no binding with a wrong cookie"
        );

        // 3. Correct cookie → past the bind gate; the callback then dies on
        //    the mock issuer's missing token endpoint, proving the gate was
        //    traversed (a refused callback 303s; this one reaches the
        //    exchange and renders its failure body). Still no binding — the
        //    exchange never completed. NB: the exchange-failure branch renders
        //    its problem JSON without setting a status (pre-existing), so
        //    assert on the body, not the code.
        park().await;
        let mut res = salvo::test::TestClient::get(
            "http://social.test/social/mockp/verify?code=an-code&state=csrf-cb",
        )
        .add_header("Host", CB_DOMAIN, true)
        .add_header("Cookie", format!("{LINK_BIND_COOKIE}=b1nd-secret"), true)
        .send(&service)
        .await;
        use salvo::test::ResponseExt;
        let body = res.take_string().await.unwrap_or_default();
        assert!(
            body.contains("token exchange failed"),
            "the correct cookie must pass the bind gate and reach the (mock-less) token exchange; got: {body}"
        );
        assert!(
            alice_bindings().await.is_empty(),
            "no binding before a successful exchange"
        );
    }

    /// Login-dance browser binding (P2-15 Low — the callback-side twin of
    /// the link gate above): a LOGIN callback must come back to the browser
    /// that STARTED the dance. `request` set SOCIAL_LOGIN_BIND_COOKIE with
    /// the secret parked in the session; a stranger who lures the victim to
    /// a completed callback URL (state + the attacker's IdP assertion) must
    /// NOT get a session for the attacker's account in the victim's browser.
    /// The check runs BEFORE the token exchange, so a refused callback never
    /// calls the IdP; the correct cookie passes the gate and proceeds to the
    /// exchange (which fails here on the mock issuer's missing token endpoint
    /// — the proof the gate let it through).
    #[tokio::test]
    async fn login_callback_requires_matching_bind_cookie() {
        const CB_DOMAIN: &str = "login-bind-cb.test";
        let issuer = spawn_mock_issuer().await;
        let (state, _tmp) = social_test_env_for(&issuer, CB_DOMAIN).await;
        let mockp = {
            let mut tenant = state.storage.tenant_by_id("test-tenant").expect("tenant");
            provider_id(&mut tenant, "mockp").await
        };
        let service = Service::new(
            Router::new()
                .hoop(salvo::affix_state::inject(state.clone()))
                .push(Router::with_path("social/{id}/verify").get(verify)),
        );

        // Park a LOGIN dance exactly as `request` would (link_user: None,
        // bind: Some). The session is one-shot (consumed by the first
        // callback), so each attempt parks a fresh one.
        let park = || async {
            let session = SocialAuthSession {
                provider: mockp,
                csrf_token: "csrf-lb".to_string(),
                pkce_verifier_secret: "verifier".to_string(),
                nonce: Nonce::new("n".to_string()),
                oidc_client_id: None,
                oidc_state: None,
                redirect_uri: None,
                link_user: None,
                bind: Some("b1nd-secret".to_string()),
                lifetime_min: Some(15),
            };
            SOCIAL_SESSION_CACHE
                .insert(format!("{CB_DOMAIN}:oauth2:csrf-lb"), session)
                .await
                .expect("park dance");
        };

        // 1. No cookie → refused 401; no session minted.
        park().await;
        let res = salvo::test::TestClient::get(
            "http://social.test/social/mockp/verify?code=an-code&state=csrf-lb",
        )
        .add_header("Host", CB_DOMAIN, true)
        .send(&service)
        .await;
        assert_eq!(
            res.status_code,
            Some(StatusCode::UNAUTHORIZED),
            "a cookie-less login callback must be refused"
        );

        // 2. Wrong cookie → refused the same way.
        park().await;
        let res = salvo::test::TestClient::get(
            "http://social.test/social/mockp/verify?code=an-code&state=csrf-lb",
        )
        .add_header("Host", CB_DOMAIN, true)
        .add_header(
            "Cookie",
            format!("{SOCIAL_LOGIN_BIND_COOKIE}=attacker-bind"),
            true,
        )
        .send(&service)
        .await;
        assert_eq!(
            res.status_code,
            Some(StatusCode::UNAUTHORIZED),
            "a wrong-cookie login callback must be refused"
        );

        // 3. Correct cookie → past the bind gate; the callback then dies on
        //    the mock issuer's missing token endpoint, proving the gate was
        //    traversed (a refused callback never calls the IdP). NB: the
        //    exchange-failure branch renders its problem JSON without setting
        //    a status (pre-existing), so assert on the body, not the code.
        park().await;
        let mut res = salvo::test::TestClient::get(
            "http://social.test/social/mockp/verify?code=an-code&state=csrf-lb",
        )
        .add_header("Host", CB_DOMAIN, true)
        .add_header(
            "Cookie",
            format!("{SOCIAL_LOGIN_BIND_COOKIE}=b1nd-secret"),
            true,
        )
        .send(&service)
        .await;
        use salvo::test::ResponseExt;
        let body = res.take_string().await.unwrap_or_default();
        assert!(
            body.contains("token exchange failed"),
            "the correct cookie must pass the bind gate and reach the (mock-less) token exchange; got: {body}"
        );
    }

    // ── OAuth2-only (non-OIDC) provider tests ──────────────────────────

    /// The pure JSON helpers a non-OIDC provider's identity resolution
    /// depends on.
    #[test]
    fn oauth2_json_helpers_walk_paths_and_pick_verified_email() {
        // Dotted paths + array indexes.
        let v = serde_json::json!({ "user": { "id": 12345 }, "items": [10, 20] });
        assert_eq!(
            json_scalar(&extract_json(&v, "user.id").unwrap()).as_deref(),
            Some("12345"),
            "a scalar nested under an object resolves via the dotted path"
        );
        assert_eq!(
            json_scalar(&extract_json(&v, "items.1").unwrap()).as_deref(),
            Some("20"),
            "an array index resolves"
        );
        assert!(extract_json(&v, "user.missing").is_none());

        // GitHub's `/user/emails` shape: prefer the primary+verified address.
        let emails = serde_json::json!([
            { "email": "unverified@x.com", "primary": true, "verified": false },
            { "email": "primary@x.com", "primary": true, "verified": true },
            { "email": "secondary@x.com", "primary": false, "verified": true },
        ]);
        assert_eq!(
            pick_primary_verified_email(&emails).as_deref(),
            Some("primary@x.com"),
            "the primary AND verified address wins over verified-only"
        );
        // No primary+verified: the first VERIFIED address still wins.
        let no_primary = serde_json::json!([
            { "email": "unverified@x.com", "primary": false, "verified": false },
            { "email": "first-verified@x.com", "primary": false, "verified": true },
            { "email": "second-verified@x.com", "primary": false, "verified": true },
        ]);
        assert_eq!(
            pick_primary_verified_email(&no_primary).as_deref(),
            Some("first-verified@x.com")
        );
        // M-4: NO verified address at all → no email. The old
        // `.or(first)` fallback persisted an UNVERIFIED address as a
        // verified claim (userinfo/ID tokens/outbound SCIM) — an
        // attacker-controlled address at an OAuth2-only provider could
        // impersonate any email downstream. Login is keyed on `subject`,
        // so dropping it degrades gracefully.
        let unverified = serde_json::json!([
            { "email": "unverified@x.com", "primary": true, "verified": false },
            { "email": "also-unverified@x.com", "primary": false, "verified": false },
        ]);
        assert_eq!(
            pick_primary_verified_email(&unverified).as_deref(),
            None,
            "an unverified address is never a fallback (M-4)"
        );
        // A non-array response yields no email.
        assert!(pick_primary_verified_email(&serde_json::json!({ "email": "x@y.com" })).is_none());
    }

    /// M-4: the bare-`email`-field branch trusts an address ONLY when the
    /// operator declared an `email_verified` field and it reads as boolean
    /// `true` — the OIDC path's `email_verified == Some(true)` gate,
    /// mirrored. No declared field, `false`, a non-boolean, or a missing
    /// field all drop the email.
    #[test]
    fn bare_email_is_accepted_only_with_a_true_verification_flag() {
        let user = serde_json::json!({
            "id": 1,
            "email": "user@example.com",
            "verified_email": true,
        });
        assert_eq!(
            pick_bare_verified_email(&user, "email", Some("verified_email")).as_deref(),
            Some("user@example.com"),
            "a declared boolean-true flag attests the address"
        );

        let unverified = serde_json::json!({ "email": "user@example.com", "verified_email": false });
        assert_eq!(
            pick_bare_verified_email(&unverified, "email", Some("verified_email")).as_deref(),
            None,
            "verified=false drops the address"
        );

        let non_boolean =
            serde_json::json!({ "email": "user@example.com", "verified_email": "true" });
        assert_eq!(
            pick_bare_verified_email(&non_boolean, "email", Some("verified_email")).as_deref(),
            None,
            "a non-boolean flag is not an attestation (fail closed)"
        );

        // No declared verification field → no signal → no email, even
        // though the address itself is present.
        assert_eq!(
            pick_bare_verified_email(&user, "email", None).as_deref(),
            None,
            "an undeclared verification field drops the address (M-4)"
        );

        // Declared field missing from the document → no signal.
        assert_eq!(
            pick_bare_verified_email(&user, "email", Some("missing_flag")).as_deref(),
            None
        );

        // No address at all → None regardless.
        assert_eq!(
            pick_bare_verified_email(
                &serde_json::json!({ "verified_email": true }),
                "email",
                Some("verified_email")
            )
            .as_deref(),
            None
        );
    }

    /// A misconfigured OAuth2 block fails closed before any network hop.
    #[test]
    fn validate_oauth2_config_requires_auth_token_and_subject() {
        let missing_auth = OAuth2Config {
            auth_uri: "".to_string(),
            token_uri: "https://t".to_string(),
            user_uri: "https://u".to_string(),
            subject: "id".to_string(),
            email: None,
            email_uri: None,
            email_verified: None,
        };
        assert!(
            validate_oauth2_config(&missing_auth).is_err(),
            "a missing auth_uri must fail"
        );
        let empty_subject = OAuth2Config {
            auth_uri: "https://a".to_string(),
            token_uri: "https://t".to_string(),
            user_uri: "https://u".to_string(),
            subject: "   ".to_string(),
            email: None,
            email_uri: None,
            email_verified: None,
        };
        assert!(
            validate_oauth2_config(&empty_subject).is_err(),
            "a blank subject must fail"
        );
        let good = OAuth2Config {
            auth_uri: "https://a".to_string(),
            token_uri: "https://t".to_string(),
            user_uri: "https://u".to_string(),
            subject: "id".to_string(),
            email: None,
            email_uri: None,
            email_verified: None,
        };
        assert!(validate_oauth2_config(&good).is_ok());
    }

    /// Low (P2-15): the network endpoints carry the client secret and
    /// bearer tokens — cleartext http to a real host, and non-http schemes,
    /// are refused at config time. Loopback http stays allowed (local dev +
    /// the mock harnesses).
    #[test]
    fn oauth2_config_rejects_cleartext_and_non_http_schemes() {
        // Helper: a valid config with `user_uri` swapped out.
        let cfg_with_user_uri = |uri: &str| OAuth2Config {
            auth_uri: "https://a".to_string(),
            token_uri: "https://t".to_string(),
            user_uri: uri.to_string(),
            subject: "id".to_string(),
            email: None,
            email_uri: None,
            email_verified: None,
        };
        assert!(
            validate_oauth2_config(&cfg_with_user_uri("http://api.example.com/user")).is_err(),
            "cleartext http to a real host must be refused (bearer-token leak)"
        );
        assert!(
            validate_oauth2_config(&cfg_with_user_uri("http://127.0.0.1:8443/user")).is_ok(),
            "loopback http is the dev/mock exception"
        );
        assert!(
            validate_oauth2_config(&cfg_with_user_uri("http://localhost/user")).is_ok(),
            "loopback localhost is the exception"
        );
        assert!(
            validate_oauth2_config(&cfg_with_user_uri("ftp://files.example.com/user")).is_err(),
            "a non-http scheme is refused at config time, not request time"
        );

        // email_uri follows the same rule.
        let mut cfg = cfg_with_user_uri("https://u");
        cfg.email_uri = Some("http://emails.example.com/list".to_string());
        assert!(
            validate_oauth2_config(&cfg).is_err(),
            "email_uri follows the same rule"
        );
        cfg.email_uri = Some("http://127.0.0.1:8443/list".to_string());
        assert!(validate_oauth2_config(&cfg).is_ok());
    }

    /// A provider with `oauth2_config` builds its client with NO discovery
    /// network hop (the whole point of a non-OIDC provider).
    #[tokio::test]
    async fn oauth2_provider_builds_from_config_without_discovery() {
        let _ = crate::crypto::setup_encryption_key(&"0".repeat(64));
        let provider = SocialProvider {
            id: uuid::Uuid::new_v4(),
            name: "ghp".to_string(),
            tenant_id: uuid::Uuid::new_v4().to_string(),
            client_id: "gh-client".to_string(),
            client_secret: crate::crypto::encrypt_secret("gh-secret").expect("encrypt"),
            issuer_url: "https://github.com".to_string(),
            redirect_uri: "http://gh.test/cb".to_string(),
            oauth2_config: serde_json::json!({
                "auth_uri": "https://github.com/login/oauth/authorize",
                "token_uri": "https://github.com/login/oauth/access_token",
                "user_uri": "https://api.github.com/user",
                "subject": "id",
                "email_uri": "https://api.github.com/user/emails",
            })
            .to_string(),
            scopes: default_scopes(),
            oauth2s: Default::default(),
            tenant_record: Default::default(),
        };
        let built = provider.build().await.expect("build from config");
        assert!(
            matches!(built, ProviderClient::Oauth2(_)),
            "an OAuth2-config provider must build without discovery"
        );
    }

    /// Mock non-OIDC provider: a bare token (no id_token), a user document,
    /// and an emails array.
    #[handler]
    async fn mock_oauth2_token(_req: &mut Request, _depot: &mut Depot, res: &mut Response) {
        res.render(Json(serde_json::json!({
            "access_token": "gh-token-123",
            "token_type": "bearer",
            "scope": "read:user user:email",
        })));
    }

    #[handler]
    async fn mock_oauth2_user(_req: &mut Request, _depot: &mut Depot, res: &mut Response) {
        res.render(Json(serde_json::json!({ "id": 12345, "login": "octocat" })));
    }

    #[handler]
    async fn mock_oauth2_emails(_req: &mut Request, _depot: &mut Depot, res: &mut Response) {
        res.render(Json(serde_json::json!([
            { "email": "octocat@github.com", "primary": true, "verified": true },
            { "email": "other@x.com", "primary": false, "verified": true },
        ])));
    }

    async fn spawn_mock_oauth2() -> String {
        let router = Router::new()
            .push(Router::with_path("token").post(mock_oauth2_token))
            .push(Router::with_path("user").get(mock_oauth2_user))
            .push(Router::with_path("user/emails").get(mock_oauth2_emails));
        let acceptor = TcpListener::new("127.0.0.1:0").bind().await;
        let addr = acceptor.local_addr().expect("bound addr");
        tokio::spawn(async move {
            Server::new(acceptor).serve(router).await;
        });
        format!("http://{}", addr)
    }

    /// End-to-end OAuth2 login: the authorize URL targets the configured
    /// endpoint, and the exchange resolves the identity from the user/email
    /// endpoints (NOT from an id_token — there is none).
    #[tokio::test]
    async fn oauth2_exchange_resolves_identity_from_user_endpoint() {
        let _ = crate::crypto::setup_encryption_key(&"0".repeat(64));
        let base = spawn_mock_oauth2().await;
        let provider = SocialProvider {
            id: uuid::Uuid::new_v4(),
            name: "ghp".to_string(),
            tenant_id: uuid::Uuid::new_v4().to_string(),
            client_id: "gh-client".to_string(),
            client_secret: crate::crypto::encrypt_secret("gh-secret").expect("encrypt"),
            issuer_url: "https://github.com".to_string(),
            redirect_uri: format!("{}/cb", base),
            oauth2_config: serde_json::json!({
                "auth_uri": format!("{}/authorize", base),
                "token_uri": format!("{}/token", base),
                "user_uri": format!("{}/user", base),
                "subject": "id",
                "email_uri": format!("{}/user/emails", base),
            })
            .to_string(),
            scopes: vec!["read:user".to_string(), "user:email".to_string()],
            oauth2s: Default::default(),
            tenant_record: Default::default(),
        };

        let registry = registry_from_providers(std::slice::from_ref(&provider)).await;
        let (auth_url, pkce, _csrf, nonce) = registry
            .authorization_url(&provider.id)
            .expect("auth url for OAuth2 provider");
        assert!(
            auth_url.contains("/authorize") && auth_url.contains("code_challenge="),
            "the OAuth2 authorize URL must carry the PKCE challenge: {auth_url}"
        );

        // A real IdP returns a code; the mock token endpoint ignores it and
        // returns a bare access token.
        let result = registry
            .exchange_code(
                &provider.id,
                oauth2::AuthorizationCode::new("auth-code".to_string()),
                pkce,
                &nonce,
            )
            .await
            .expect("token exchange");
        assert_eq!(
            result.subject.as_deref(),
            Some("12345"),
            "subject comes from the user_uri's configured `subject` field"
        );
        assert_eq!(
            result.email.as_deref(),
            Some("octocat@github.com"),
            "the primary+verified email wins from the email_uri array"
        );
    }

    // ── self-scoped listing gate (G-140) ─────────────────────────────

    /// A session carrying alice's REAL surrogate id, so the listing gate's
    /// self-check (`d.user == target.id`) resolves the way it does in
    /// production — where `user` is the UUID, not a placeholder.
    #[handler]
    async fn inject_alice_id_session(
        req: &mut Request,
        depot: &mut Depot,
        res: &mut Response,
        ctrl: &mut FlowCtrl,
    ) {
        let user = {
            let state = depot.get_typed_mut::<ServerState>().unwrap();
            let mut user = "alice".to_string();
            if let Some(mut tenant) = state.storage.tenant_by_domain(DOMAIN)
                && let Ok(u) = tenant.user("alice").await
            {
                user = u.id.to_string();
            }
            user
        };
        depot.insert_typed(JwtVerify {
            can_access: true,
            jwt_data: crate::db::JwtData {
                user,
                username: "alice".to_string(),
                domain: DOMAIN.to_string(),
                mfa: std::collections::HashSet::new(),
                roles: std::collections::HashSet::new(),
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

    /// `name` omitted → the caller lists its OWN social bindings.
    #[tokio::test]
    async fn list_identities_self_scopes_to_caller() {
        let (state, _tmp) = social_test_env("https://idp.example.com").await;
        {
            let mut tenant = state.storage.tenant_by_domain(DOMAIN).expect("tenant");
            tenant.user_create("alice").await.expect("alice");
            let mockp = provider_id(&mut tenant, "mockp").await;
            tenant
                .oauth2_create("alice", &mockp, "subject-1".to_string())
                .await
                .expect("binding");
        }
        let service = Service::new(
            Router::new()
                .hoop(salvo::affix_state::inject(state.clone()))
                .push(
                    Router::with_path("social/list")
                        .hoop(inject_alice_id_session)
                        .post(all_oauth2),
                ),
        );
        let res = salvo::test::TestClient::post("http://localhost/social/list")
            .add_header("Host", DOMAIN, true)
            .json(&serde_json::json!({}))
            .send(&service)
            .await;
        assert_eq!(res.status_code, Some(StatusCode::OK));
    }

    /// A non-admin naming another user is refused — the gate that keeps one
    /// account from enumerating another's social bindings.
    #[tokio::test]
    async fn list_identities_non_admin_cannot_name_other() {
        let (state, _tmp) = social_test_env("https://idp.example.com").await;
        {
            let mut tenant = state.storage.tenant_by_domain(DOMAIN).expect("tenant");
            tenant.user_create("alice").await.expect("alice");
            tenant.user_create("bob").await.expect("bob");
        }
        let service = Service::new(
            Router::new()
                .hoop(salvo::affix_state::inject(state.clone()))
                .push(
                    Router::with_path("social/list")
                        .hoop(inject_alice_session)
                        .post(all_oauth2),
                ),
        );
        let res = salvo::test::TestClient::post("http://localhost/social/list")
            .add_header("Host", DOMAIN, true)
            .json(&serde_json::json!({ "identifier": "bob" }))
            .send(&service)
            .await;
        assert_eq!(res.status_code, Some(StatusCode::FORBIDDEN));
    }
}
