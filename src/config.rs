use crate::db::Tenant;
use crate::tenant::TenantRecord;
use crate::utils::{ApiProblem, ApiResponse};
use anyhow::Result;
use salvo::oapi::ToSchema;
use salvo::prelude::*;
use serde::{Deserialize, Serialize};
use toasty::Deferred;
#[derive(Debug, toasty::Model, Clone)]
pub struct Config {
    #[key]
    #[index]
    pub tenant_id: String,
    #[key]
    pub id: String,

    pub value: String,

    #[auto]
    pub created_at: jiff::Timestamp,
    #[auto]
    pub updated_at: jiff::Timestamp,

    #[belongs_to(key = tenant_id, references = id)]
    pub tenant_record: Deferred<TenantRecord>,
}

impl Tenant {
    pub async fn config_set(&mut self, name: &str, data_json: serde_json::Value) -> Result<Config> {
        let jsonx = serde_json::to_string(&data_json);
        if jsonx.is_err() {
            return Err(anyhow::anyhow!("Failed to serialize config data to JSON"));
        }
        let json = jsonx.unwrap();
        match Config::get_by_tenant_id_and_id(&mut self.database, &self.name, name).await {
            Ok(mut record) => {
                record
                    .update()
                    .value(json.clone())
                    .exec(&mut self.database)
                    .await?;
                record.value = json;
                Ok(record)
            }
            Err(_) => toasty::create!(Config {
                id: name.to_string(),
                tenant_id: self.name.clone(),
                value: json,
            })
            .exec(&mut self.database)
            .await
            .map_err(Into::into),
        }
    }

    /// Get a config entry by type and name.
    pub async fn config_get(&mut self, name: &str) -> Option<serde_json::Value> {
        Config::get_by_tenant_id_and_id(&mut self.database, &self.name, name)
            .await
            .ok()
            .and_then(|r| serde_json::from_str(&r.value).ok())
    }

    /// Delete a config entry. Deleting a missing key is a no-op, NOT an
    /// error — declarative seeding (e.g. `pages_dir` removed from the seed
    /// config) must succeed on tenants that never carried the key.
    pub async fn config_delete(&mut self, name: &str) -> Result<()> {
        if Config::get_by_tenant_id_and_id(&mut self.database, &self.name, name)
            .await
            .is_err()
        {
            return Ok(());
        }
        Config::delete_by_tenant_id_and_id(&mut self.database, &self.name, name)
            .await
            .map(|_| ())
            .map_err(Into::into)
    }

    /// Get all config entries for a given type.
    pub async fn config_list(&mut self, prefix: &str) -> Vec<(String, serde_json::Value)> {
        // Shared-DB scoping: an unscoped `Config::all()` returns every
        // tenant's config rows from the one shared database.
        match Config::filter(Config::fields().tenant_id().eq(&self.name))
            .exec(&mut self.database)
            .await
            .ok()
        {
            Some(rows) => rows
                .into_iter()
                .filter_map(|r| {
                    if r.id.starts_with(prefix) {
                        serde_json::from_str(&r.value)
                            .ok()
                            .map(|v| (r.id.clone(), v))
                    } else {
                        None
                    }
                })
                .collect(),
            None => vec![],
        }
    }
}

#[derive(Debug, Deserialize, Clone)]
pub struct ResendDTO {
    pub from: String,
    pub resend_key: String,
    pub template: String,
    pub verify_url: String,
    /// Optional override of the Resend API base URL — a proxy or a test
    /// server (resend-rs documents this use case). `None` = the official
    /// Resend endpoint.
    pub base_url: Option<String>,
}

const RESEND_FROM: &str = "resend.from";
pub const RESEND_KEY: &str = "resend.key";
const RESEND_TEMPLATE: &str = "resend.template";
const RESEND_VERIFY_URL: &str = "resend.verify_url";
const RESEND_BASE_URL: &str = "resend.base_url";

impl ResendDTO {
    pub async fn load(tenant: &mut Tenant) -> Option<Self> {
        let from = tenant.config_get(RESEND_FROM).await?;
        let key = tenant.config_get(RESEND_KEY).await?;
        let template = tenant.config_get(RESEND_TEMPLATE).await?;
        let verify_url = tenant.config_get(RESEND_VERIFY_URL).await?;
        // Optional — tenants configured before this key existed keep
        // working against the official endpoint.
        let base_url = tenant
            .config_get(RESEND_BASE_URL)
            .await
            .and_then(|v| v.as_str().map(str::to_string));

        Some(Self {
            from: from.as_str()?.to_string(),
            // The API key is a send-capable credential (mail quota,
            // phishing reach under the tenant's from address), so it is
            // stored encrypted; values written before encryption at rest
            // load through the legacy fallback.
            resend_key: crate::crypto::decrypt_secret_or_legacy(key.as_str()?),
            template: template.as_str()?.to_string(),
            verify_url: verify_url.as_str()?.to_string(),
            base_url,
        })
    }
    pub async fn save(&self, tenant: &mut Tenant) -> Result<()> {
        tenant
            .config_set(RESEND_FROM, serde_json::json!(&self.from))
            .await?;
        tenant
            .config_set(
                RESEND_KEY,
                serde_json::json!(crate::crypto::encrypt_secret(&self.resend_key)?),
            )
            .await?;
        tenant
            .config_set(RESEND_TEMPLATE, serde_json::json!(&self.template))
            .await?;
        tenant
            .config_set(RESEND_VERIFY_URL, serde_json::json!(&self.verify_url))
            .await?;
        if let Some(base_url) = &self.base_url {
            tenant
                .config_set(RESEND_BASE_URL, serde_json::json!(base_url))
                .await?;
        }

        Ok(())
    }
}

/// Per-domain session configuration, stored in the tenant Config store under
/// `session.cookie_scope.<domain>` / `session.redirect_url.<domain>` — the same
/// migration-free pattern as `pages.<domain>` (`DomainDTO::pages_dir`).
///
/// Both fields default absent so every existing tenant behaves exactly as
/// before.
#[derive(Debug, Deserialize, Clone, Default)]
pub struct SessionDTO {
    /// Where janux should send an UNAUTHENTICATED forward-auth probe to log in
    /// (the tenant-scoped target of `JanuxConfig::forward_auth_redirect`). An
    /// absolute origin, e.g. `https://auth.example.com`; janux appends
    /// `/login`. When unset the probe is redirected to the bare relative
    /// `/login` on its current host — correct for single-host deployments
    /// where the proxy front-ends janux's own `/login`.
    #[serde(default)]
    pub redirect_url: Option<String>,
    /// The registrable domain to scope the session cookie to (sub-domain SSO).
    /// When set, the session cookie carries `Domain=<cookie_scope>`, so a
    /// browser shares one login across every sibling domain janux serves
    /// within `cookie_scope` (e.g. `auth.example.com` + `app.example.com`
    /// under `example.com`). Validated label-aligned (RFC 6265) at write time
    /// and never auto-inferred from the request — scoping is operator-declared.
    #[serde(default)]
    pub cookie_scope: Option<String>,
}

pub const SESSION_COOKIE_SCOPE_PREFIX: &str = "session.cookie_scope.";
pub const SESSION_REDIRECT_URL_PREFIX: &str = "session.redirect_url.";

/// Build a `session.*.<domain>` config key (the inverse of
/// `crate::domain::DomainDTO::save`).
fn session_config_key(prefix: &str, domain: &str) -> String {
    format!("{prefix}{domain}")
}

impl SessionDTO {
    /// Load the per-domain session config. Missing keys read as `None` — the
    /// pre-feature default. A domain that has neither set returns a fully
    /// empty DTO.
    pub async fn load(tenant: &mut Tenant, domain: &str) -> Self {
        let redirect_url = tenant
            .config_get(&session_config_key(SESSION_REDIRECT_URL_PREFIX, domain))
            .await
            .and_then(|v| v.as_str().map(str::to_string));
        let cookie_scope = tenant
            .config_get(&session_config_key(SESSION_COOKIE_SCOPE_PREFIX, domain))
            .await
            .and_then(|v| v.as_str().map(str::to_string));
        Self {
            redirect_url,
            cookie_scope,
        }
    }

    /// Upsert the per-domain session config. An absent field REMOVES a
    /// previously seeded value so editing the seed config actually turns the
    /// feature off (seed is otherwise upsert-only, like `pages_dir`).
    pub async fn save(&self, tenant: &mut Tenant, domain: &str) -> Result<()> {
        let r = session_config_key(SESSION_REDIRECT_URL_PREFIX, domain);
        match &self.redirect_url {
            Some(u) => {
                tenant.config_set(&r, serde_json::json!(u)).await?;
            }
            None => {
                tenant.config_delete(&r).await?;
            }
        }
        let c = session_config_key(SESSION_COOKIE_SCOPE_PREFIX, domain);
        match &self.cookie_scope {
            Some(s) => {
                // Validate before persisting: a malformed or too-broad scope
                // is a boot-time failure, never a runtime surprise.
                crate::utils::validate_cookie_scope(s, domain)
                    .map_err(|e| anyhow::anyhow!("invalid cookie_scope at domain {domain}: {e}"))?;
                tenant.config_set(&c, serde_json::json!(s)).await?;
            }
            None => {
                tenant.config_delete(&c).await?;
            }
        }
        Ok(())
    }
}

#[derive(Debug, Deserialize, Clone)]
#[allow(clippy::upper_case_acronyms)] // OTP is a domain acronym
pub struct OTPDTO {
    pub api_secret: String,
    pub api_key: String,
    pub template_code: String,
    pub sign_name: String,
    pub region_id: String,
    pub endpoint: String,
}

pub const OTP_API_SECRET: &str = "otp.api_secret";
pub const OTP_API_KEY: &str = "otp.api_key";
const OTP_TEMPLATE_CODE: &str = "otp.template_code";
const OTP_SIGN_NAME: &str = "otp.sign_name";
const OTP_REGION_ID: &str = "otp.region_id";
const OTP_ENDPOINT: &str = "otp.endpoint";

impl OTPDTO {
    pub async fn load(tenant: &mut Tenant) -> Option<Self> {
        let api_secret = tenant.config_get(OTP_API_SECRET).await?;
        let api_key = tenant.config_get(OTP_API_KEY).await?;
        let template_code = tenant.config_get(OTP_TEMPLATE_CODE).await?;
        let sign_name = tenant.config_get(OTP_SIGN_NAME).await?;
        let region_id = tenant.config_get(OTP_REGION_ID).await?;
        let endpoint = tenant.config_get(OTP_ENDPOINT).await?;

        Some(Self {
            // Send-capable SMS credentials — stored encrypted, with the
            // legacy fallback for values written before encryption at
            // rest (see ResendDTO::load).
            api_secret: crate::crypto::decrypt_secret_or_legacy(api_secret.as_str()?),
            api_key: crate::crypto::decrypt_secret_or_legacy(api_key.as_str()?),
            template_code: template_code.as_str()?.to_string(),
            sign_name: sign_name.as_str()?.to_string(),
            region_id: region_id.as_str()?.to_string(),
            endpoint: endpoint.as_str()?.to_string(),
        })
    }
    pub async fn save(&self, tenant: &mut Tenant) -> Result<()> {
        tenant
            .config_set(
                OTP_API_SECRET,
                serde_json::json!(crate::crypto::encrypt_secret(&self.api_secret)?),
            )
            .await?;
        tenant
            .config_set(
                OTP_API_KEY,
                serde_json::json!(crate::crypto::encrypt_secret(&self.api_key)?),
            )
            .await?;
        tenant
            .config_set(OTP_TEMPLATE_CODE, serde_json::json!(&self.template_code))
            .await?;
        tenant
            .config_set(OTP_SIGN_NAME, serde_json::json!(&self.sign_name))
            .await?;
        tenant
            .config_set(OTP_REGION_ID, serde_json::json!(&self.region_id))
            .await?;
        tenant
            .config_set(OTP_ENDPOINT, serde_json::json!(&self.endpoint))
            .await?;
        Ok(())
    }
}

// ── Mailer backends (G-mailer) ──────────────────────────────────────────────
// The email factor is delivered through one of three pluggable backends
// selected by `crate::mailer::build_mailer`: Resend (the existing SaaS path),
// Zonemail (the self-hosted DNS+SMTP stack, by afmkt), and a built-in SMTP
// relay fallback. Each backend is a self-contained config DTO mirroring the
// ResendDTO / OTPDTO pattern; `mail.backend` forces one, else the first
// configured wins (resend -> zonemail -> smtp).

/// Outbound SMTP transport security for the built-in relay fallback, mirroring
/// Zonemail's `[outbound]` table. Defaults to `Required` (STARTTLS on the
/// submission port) — the secure posture for an auth server that ships magic
/// links; a local/dev relay that speaks no TLS sets `tls = "plain"`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SmtpTls {
    /// Clear text, no TLS. Dev/localhost relays only — never for production.
    Plain,
    /// STARTTLS if the peer advertises it, else clear text. MITM-risky.
    Opportunistic,
    #[default]
    /// STARTTLS is mandatory; a non-TLS peer fails the send (MITM-safe).
    Required,
    /// Implicit TLS from connect (SMTPS, conventionally :465).
    Implicit,
}

impl SmtpTls {
    pub fn parse(name: &str) -> Option<SmtpTls> {
        Some(match name.trim().to_ascii_lowercase().as_str() {
            "plain" => SmtpTls::Plain,
            "opportunistic" => SmtpTls::Opportunistic,
            "required" => SmtpTls::Required,
            "implicit" => SmtpTls::Implicit,
            _ => return None,
        })
    }
}

impl std::fmt::Display for SmtpTls {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            SmtpTls::Plain => "plain",
            SmtpTls::Opportunistic => "opportunistic",
            SmtpTls::Required => "required",
            SmtpTls::Implicit => "implicit",
        })
    }
}

/// The Zonemail backend: a self-hosted DNS+SMTP stack
/// (github.com/afmkt/zonemail). Janux POSTs `/{base_url}/mail`, which enqueues
/// a durable delivery job — the fast, non-blocking path. Its wire contract is
/// janux's own `{ ok, data }` envelope, so parsing is trivial.
#[derive(Debug, Deserialize, Clone)]
pub struct ZonemailDTO {
    pub base_url: String,
    pub from: String,
    pub template: String,
    pub verify_url: String,
    /// Bearer token presented when Zonemail's API auth is enabled. Absent by
    /// default (the Zonemail API is open unless `auth.enabled` is flipped).
    #[serde(default)]
    pub api_token: Option<String>,
}

const ZONEMAIL_BASE_URL: &str = "zonemail.base_url";
pub const ZONEMAIL_API_TOKEN: &str = "zonemail.api_token";
const ZONEMAIL_FROM: &str = "zonemail.from";
const ZONEMAIL_TEMPLATE: &str = "zonemail.template";
const ZONEMAIL_VERIFY_URL: &str = "zonemail.verify_url";

impl ZonemailDTO {
    pub async fn load(tenant: &mut Tenant) -> Option<Self> {
        let base_url = tenant.config_get(ZONEMAIL_BASE_URL).await?;
        let from = tenant.config_get(ZONEMAIL_FROM).await?;
        let template = tenant.config_get(ZONEMAIL_TEMPLATE).await?;
        let verify_url = tenant.config_get(ZONEMAIL_VERIFY_URL).await?;
        // Optional bearer — a send-capable credential, encrypted at rest like
        // the Resend key, with the legacy fallback for pre-encryption values.
        let api_token = tenant
            .config_get(ZONEMAIL_API_TOKEN)
            .await
            .and_then(|v| v.as_str().map(crate::crypto::decrypt_secret_or_legacy));
        Some(Self {
            base_url: base_url.as_str()?.to_string(),
            from: from.as_str()?.to_string(),
            template: template.as_str()?.to_string(),
            verify_url: verify_url.as_str()?.to_string(),
            api_token,
        })
    }
    pub async fn save(&self, tenant: &mut Tenant) -> Result<()> {
        tenant
            .config_set(ZONEMAIL_BASE_URL, serde_json::json!(&self.base_url))
            .await?;
        tenant
            .config_set(ZONEMAIL_FROM, serde_json::json!(&self.from))
            .await?;
        tenant
            .config_set(ZONEMAIL_TEMPLATE, serde_json::json!(&self.template))
            .await?;
        tenant
            .config_set(ZONEMAIL_VERIFY_URL, serde_json::json!(&self.verify_url))
            .await?;
        if let Some(token) = &self.api_token {
            tenant
                .config_set(
                    ZONEMAIL_API_TOKEN,
                    serde_json::json!(crate::crypto::encrypt_secret(token)?),
                )
                .await?;
        }
        Ok(())
    }
}

/// The built-in fallback: a relay-only SMTP client (`lettre`). It hands the
/// message to an operator-configured `host:port` (optionally authenticated),
/// never to a recipient's MX — MX resolution + delivery reputation belong to a
/// Zonemail instance, not to an auth server.
#[derive(Debug, Deserialize, Clone)]
pub struct SmtpRelayDTO {
    pub host: String,
    #[serde(default = "default_smtp_port")]
    pub port: u16,
    pub from: String,
    pub template: String,
    pub verify_url: String,
    #[serde(default)]
    pub user: Option<String>,
    #[serde(default)]
    pub password: Option<String>,
    #[serde(default)]
    pub tls: SmtpTls,
    /// Accept certificates that fail verification — a dev/localhost relay only.
    #[serde(default)]
    pub insecure: bool,
}

fn default_smtp_port() -> u16 {
    587
}

const SMTP_HOST: &str = "smtp.host";
const SMTP_PORT: &str = "smtp.port";
const SMTP_FROM: &str = "smtp.from";
const SMTP_TEMPLATE: &str = "smtp.template";
const SMTP_VERIFY_URL: &str = "smtp.verify_url";
const SMTP_USER: &str = "smtp.user";
const SMTP_PASSWORD: &str = "smtp.password";
const SMTP_TLS: &str = "smtp.tls";
const SMTP_INSECURE: &str = "smtp.insecure";

/// Selects a single mailer backend explicitly (overriding the priority
/// fallback). One of `"resend"`, `"zonemail"`, `"smtp"`.
pub const MAIL_BACKEND: &str = "mail.backend";

impl SmtpRelayDTO {
    pub async fn load(tenant: &mut Tenant) -> Option<Self> {
        // `host` is the presence signal — a relay configured without a host
        // is not configured at all.
        let host = tenant.config_get(SMTP_HOST).await?;
        let port = tenant
            .config_get(SMTP_PORT)
            .await
            .and_then(|v| v.as_u64())
            .map(|n| n as u16)
            .unwrap_or_else(default_smtp_port);
        let from = tenant.config_get(SMTP_FROM).await?;
        let template = tenant.config_get(SMTP_TEMPLATE).await?;
        let verify_url = tenant.config_get(SMTP_VERIFY_URL).await?;
        let user = tenant
            .config_get(SMTP_USER)
            .await
            .and_then(|v| v.as_str().map(str::to_string));
        // Send-capable credential, encrypted at rest with the legacy fallback.
        let password = tenant
            .config_get(SMTP_PASSWORD)
            .await
            .and_then(|v| v.as_str().map(crate::crypto::decrypt_secret_or_legacy));
        let tls = match tenant.config_get(SMTP_TLS).await {
            Some(v) => v.as_str().and_then(SmtpTls::parse).unwrap_or_default(),
            None => SmtpTls::default(),
        };
        let insecure = tenant
            .config_get(SMTP_INSECURE)
            .await
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
        Some(Self {
            host: host.as_str()?.to_string(),
            port,
            from: from.as_str()?.to_string(),
            template: template.as_str()?.to_string(),
            verify_url: verify_url.as_str()?.to_string(),
            user,
            password,
            tls,
            insecure,
        })
    }
    pub async fn save(&self, tenant: &mut Tenant) -> Result<()> {
        tenant
            .config_set(SMTP_HOST, serde_json::json!(&self.host))
            .await?;
        tenant
            .config_set(SMTP_PORT, serde_json::json!(&self.port))
            .await?;
        tenant
            .config_set(SMTP_FROM, serde_json::json!(&self.from))
            .await?;
        tenant
            .config_set(SMTP_TEMPLATE, serde_json::json!(&self.template))
            .await?;
        tenant
            .config_set(SMTP_VERIFY_URL, serde_json::json!(&self.verify_url))
            .await?;
        if let Some(user) = &self.user {
            tenant
                .config_set(SMTP_USER, serde_json::json!(user))
                .await?;
        }
        if let Some(password) = &self.password {
            tenant
                .config_set(
                    SMTP_PASSWORD,
                    serde_json::json!(crate::crypto::encrypt_secret(password)?),
                )
                .await?;
        }
        tenant
            .config_set(SMTP_TLS, serde_json::json!(&self.tls.to_string()))
            .await?;
        if self.insecure {
            tenant
                .config_set(SMTP_INSECURE, serde_json::json!(&self.insecure))
                .await?;
        }
        Ok(())
    }
}

/// One preset IdP surfaced in the admin "Social providers" tab's Issuer-URL
/// picker: a friendly `name` plus its OIDC discovery URL. The picker is
/// entirely configuration-driven: every preset comes from the operator's
/// `[seed.social] presets` in `janux.toml`; none ship hardcoded in janux.
#[derive(Debug, Deserialize, Serialize, Clone, PartialEq, ToSchema)]
pub struct ProviderPreset {
    pub name: String,
    pub issuer_url: String,
    /// Optional link to the IdP's app-creation docs, shown alongside the preset.
    #[serde(default)]
    pub docs: Option<String>,
    /// OAuth2-only API entries. When present, this preset is an OAuth2-only IdP
    /// (e.g. GitHub) that publishes no `/.well-known/openid-configuration`, so
    /// its authorize/token/user endpoints come from here instead of discovery.
    /// Selecting it in the picker pre-fills the create form's `oauth2` block, so
    /// the operator only supplies client_id / client_secret / redirect_uri.
    /// `issuer_url` stays a display / dedup key only.
    #[serde(default)]
    pub oauth2: Option<crate::social::OAuth2Config>,
}

/// One social provider to seed as a real `SocialProvider` row on boot, so the
/// login page lists a `Continue with {id}` button for it. Mirrors the runtime
/// `admin/provider/create` shape: `client_secret` is encrypted at rest like
/// every other stored secret, and `redirect_uri` is validated fail-closed
/// against the tenant's own domains at seed time.
#[derive(Debug, Deserialize, Serialize, PartialEq, Clone)]
pub struct SocialProviderDTO {
    /// The provider's id — the label on the login page's button.
    pub id: String,
    pub client_id: String,
    pub client_secret: String,
    pub issuer_url: String,
    /// The callback the upstream IdP must redirect to (janux's
    /// `social/{id}/verify`): a fixed, operator-pinned absolute URL whose host
    /// is one of this tenant's domains.
    pub redirect_uri: String,
    /// Optional scope list; defaults to the OIDC `openid email profile` set.
    /// OAuth2-only providers should set their own (e.g. `read:user`,
    /// `user:email`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scopes: Option<Vec<String>>,
    /// OAuth2-only endpoint/identity config. When present the provider is
    /// OAuth2-only (no `/.well-known` discovery) and `issuer_url` is a display
    /// / dedup key only.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub oauth2: Option<crate::social::OAuth2Config>,
}

/// The `social` seed section: the preset IdPs the admin "Social providers"
/// Issuer-URL picker offers, plus the real providers seeded as login options on
/// boot. `presets` are stored as one JSON array under `social.presets`
/// (read-only from the UI, edited via `janux.toml`); `providers` are created as
/// `SocialProvider` rows. Each empty = no presets / no providers.
#[derive(Debug, Deserialize, Clone)]
pub struct SocialDTO {
    #[serde(default)]
    pub presets: Vec<ProviderPreset>,
    /// Real providers seeded as login options on boot. Each becomes a
    /// `SocialProvider` row (first-boot-wins: the dedup key is the row's
    /// `(tenant_id, client_id, issuer_url)` UNIQUE constraint, NOT the seed
    /// `id` — a matching row is left untouched and any drift between it and
    /// the config is logged as a boot warning), so the login page lists a
    /// `Continue with {name}` button: the seed `id` is stored as the row's
    /// display `name` and is what the button (and the OIDC discovery
    /// document) advertise. Editing an existing entry's `id` or
    /// `redirect_uri` after first boot therefore changes nothing until the
    /// row is removed (admin UI or DB) or the volumes are wiped.
    #[serde(default)]
    pub providers: Vec<SocialProviderDTO>,
}

const SOCIAL_PRESETS: &str = "social.presets";

impl SocialDTO {
    /// Load the operator-configured preset list (`social.presets`) — the
    /// picker's only source. A missing or malformed key reads as an empty
    /// list (the picker then offers free text only).
    pub async fn load(tenant: &mut Tenant) -> Vec<ProviderPreset> {
        tenant
            .config_get(SOCIAL_PRESETS)
            .await
            .and_then(|v| serde_json::from_value::<Vec<ProviderPreset>>(v).ok())
            .unwrap_or_default()
    }

    pub async fn save(&self, tenant: &mut Tenant) -> Result<()> {
        tenant
            .config_set(SOCIAL_PRESETS, serde_json::json!(&self.presets))
            .await?;
        // Seed real providers as login options. First-boot-wins: a row matching
        // (tenant_id, client_id, issuer_url) is left untouched, so rebooting
        // against the same `janux.toml` is a no-op. Unlike the user/policy
        // steps this does NOT converge config edits into the row —
        // `provider_seed` logs a warning when the config has drifted instead.
        for p in &self.providers {
            tenant
                .provider_seed(
                    &p.id,
                    &p.client_id,
                    &p.client_secret,
                    &p.issuer_url,
                    &p.redirect_uri,
                    p.scopes
                        .clone()
                        .unwrap_or_else(crate::social::default_scopes),
                    p.oauth2
                        .clone()
                        .map(|c| serde_json::to_string(&c).unwrap_or_default())
                        .unwrap_or_default(),
                )
                .await?;
        }
        Ok(())
    }
}

/// One `[[seed.oauth2_clients]]` row — a downstream OAuth2 client (an RP
/// credential for an app that *calls* janux, listed in the admin "OAuth2
/// clients" tab) provisioned at boot. Mirrors [`SocialProviderDTO`]'s
/// idempotent semantics: upserted by `client_id`, and an existing client row
/// is left untouched, so operator edits, secret rotations, and deactivations
/// in the admin UI always win over the config file. The plaintext
/// `client_secret` is hashed and encrypted at rest via the same
/// `oauth2client_create` path the admin UI uses.
///
/// Field defaults mirror the admin UI's create form, so a minimal row
/// provisions exactly what "Create OAuth2 client" would.
#[derive(Debug, Deserialize, Serialize, Clone, PartialEq)]
pub struct OAuth2ClientSeedDTO {
    /// The client id — also the seed's idempotency key.
    pub client_id: String,
    /// Plaintext client secret. Hashed at write (Argon2id), never stored
    /// plaintext. May be empty only for `token_endpoint_auth_method = "none"`
    /// clients.
    pub client_secret: String,
    /// Registered redirect URIs — each matched exactly at authorize. Unlike
    /// the social provider's `redirect_uri`, these are the RP's own callbacks
    /// and are not constrained to this tenant's domains.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub redirect_uris: Vec<String>,
    /// Domain the client registers on; defaults to the tenant's first seeded
    /// domain.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub domain: Option<String>,
    #[serde(default = "default_oauth2_grant_types", skip_serializing_if = "is_default_grant_types")]
    pub grant_types: Vec<String>,
    #[serde(
        default = "default_oauth2_response_types",
        skip_serializing_if = "is_default_response_types"
    )]
    pub response_types: Vec<String>,
    #[serde(
        default = "default_oauth2_auth_method",
        skip_serializing_if = "is_default_auth_method"
    )]
    pub token_endpoint_auth_method: String,
    #[serde(default = "default_oauth2_scopes", skip_serializing_if = "is_default_scopes")]
    pub scope: Vec<String>,
    #[serde(
        default = "default_oauth2_aud_is_domain",
        skip_serializing_if = "is_default_aud_is_domain"
    )]
    pub aud_is_domain: bool,
}

fn default_oauth2_grant_types() -> Vec<String> {
    vec!["authorization_code".into(), "refresh_token".into()]
}
fn default_oauth2_response_types() -> Vec<String> {
    vec!["code".into()]
}
fn default_oauth2_auth_method() -> String {
    "client_secret_post".into()
}
fn default_oauth2_scopes() -> Vec<String> {
    vec!["openid".into(), "email".into(), "profile".into()]
}
fn default_oauth2_aud_is_domain() -> bool {
    true
}

/// `skip_serializing_if` predicates for [`OAuth2ClientSeedDTO`]: a rendered
/// snippet shows only fields that deviate from the documented defaults,
/// keeping generated `oauth2_clients = [...]` rows as compact as
/// `examples/janux.example.toml` — same convention as `PolicyDTO` and
/// `SocialProviderDTO`. `domain`'s `Option::is_none` skip is also what keeps
/// `toml_snippet`'s `toml::to_string` round-trip legal (TOML has no null).
fn is_default_grant_types(v: &[String]) -> bool {
    v == default_oauth2_grant_types().as_slice()
}
fn is_default_response_types(v: &[String]) -> bool {
    v == default_oauth2_response_types().as_slice()
}
fn is_default_auth_method(v: &str) -> bool {
    *v == default_oauth2_auth_method()
}
fn is_default_scopes(v: &[String]) -> bool {
    v == default_oauth2_scopes().as_slice()
}
fn is_default_aud_is_domain(v: &bool) -> bool {
    *v
}

#[endpoint(
    summary = "List all configuraions in a tenant",
    responses(
        (status_code = 200, description = "Success — list of (key, value) pairs", body = serde_json::Value),
        (status_code = 400, description = "Bad request", body = ApiProblem),
    )
)]
pub async fn all_configs(req: &mut Request, depot: &mut Depot, res: &mut Response) {
    let state = depot
        .get_typed_mut::<crate::server::ServerState>()
        .expect("ServerState not found");
    let domain = crate::utils::get_domain(req, state).unwrap_or("");
    if let Some(mut tenant) = state.storage.tenant_by_domain(domain) {
        let data = tenant.config_list("").await;
        res.status_code(StatusCode::OK);
        res.render(Json(ApiResponse::ok(data)));
        return;
    }
    let err = ApiProblem::validation_error("Failed to parse request body");
    res.status_code(StatusCode::BAD_REQUEST);
    res.render(Json(err))
}

#[cfg(test)]
mod snippet_tests {
    use super::*;
    use crate::social::OAuth2Config;

    fn github() -> SocialProviderDTO {
        SocialProviderDTO {
            id: "github".to_string(),
            client_id: "Iv1.abc".to_string(),
            client_secret: "s3cr3t".to_string(),
            issuer_url: "https://github.com".to_string(),
            redirect_uri: "https://tenant.test/api/v1/auth/social/github/verify".to_string(),
            scopes: Some(vec!["read:user".to_string(), "user:email".to_string()]),
            oauth2: Some(OAuth2Config {
                auth_uri: "https://github.com/login/oauth/authorize".to_string(),
                token_uri: "https://github.com/login/oauth/access_token".to_string(),
                user_uri: "https://api.github.com/user".to_string(),
                subject: "id".to_string(),
                email: None,
                email_uri: Some("https://api.github.com/user/emails".to_string()),
            }),
        }
    }

    #[test]
    fn provider_snippet_round_trips_and_includes_secret() {
        let dto = github();
        let text = crate::utils::toml_snippet("providers", std::slice::from_ref(&dto)).unwrap();
        assert!(text.starts_with("providers = [\n"), "got:\n{text}");
        // The seed file is the secret's home: the snippet must carry it.
        assert!(text.contains(r#"client_secret = "s3cr3t""#), "got:\n{text}");
        assert!(
            text.contains(r#"scopes = ["read:user", "user:email"]"#),
            "got:\n{text}"
        );
        assert!(
            text.contains(r#"oauth2 = { auth_uri = "https://github.com/login/oauth/authorize""#),
            "got:\n{text}"
        );
        // Parses back as the seeder's own `SocialDTO` — the drift alarm.
        let doc: SocialDTO = toml::from_str(&text).unwrap();
        assert_eq!(doc.providers, vec![dto]);
        assert!(doc.presets.is_empty());
    }

    #[test]
    fn minimal_provider_omits_optional_blocks() {
        let dto = SocialProviderDTO {
            id: "google".to_string(),
            client_id: "gid".to_string(),
            client_secret: "gsec".to_string(),
            issuer_url: "https://accounts.google.com".to_string(),
            redirect_uri: "https://tenant.test/api/v1/auth/social/google/verify".to_string(),
            scopes: None,
            oauth2: None,
        };
        let text = crate::utils::toml_snippet("providers", std::slice::from_ref(&dto)).unwrap();
        assert!(!text.contains("scopes"), "got:\n{text}");
        assert!(!text.contains("oauth2"), "got:\n{text}");
        let doc: SocialDTO = toml::from_str(&text).unwrap();
        assert_eq!(doc.providers, vec![dto]);
    }

    #[derive(Deserialize)]
    struct SnippetDoc {
        oauth2_clients: Vec<OAuth2ClientSeedDTO>,
    }

    #[test]
    fn oauth2client_snippet_round_trips_and_omits_defaults() {
        let dto = OAuth2ClientSeedDTO {
            client_id: "webapp".to_string(),
            client_secret: "s3cr3t".to_string(),
            redirect_uris: vec!["https://app.test/cb".to_string()],
            domain: None,
            grant_types: default_oauth2_grant_types(),
            response_types: default_oauth2_response_types(),
            token_endpoint_auth_method: default_oauth2_auth_method(),
            scope: default_oauth2_scopes(),
            aud_is_domain: default_oauth2_aud_is_domain(),
        };
        let text =
            crate::utils::toml_snippet("oauth2_clients", std::slice::from_ref(&dto)).unwrap();
        assert!(text.starts_with("oauth2_clients = [\n"), "got:\n{text}");
        // The seed file is the secret's home: the snippet must carry it.
        assert!(text.contains(r#"client_secret = "s3cr3t""#), "got:\n{text}");
        assert!(
            text.contains(r#"redirect_uris = ["https://app.test/cb"]"#),
            "got:\n{text}"
        );
        // Fields at their documented defaults are omitted — compact rows.
        assert!(!text.contains("domain"), "got:\n{text}");
        assert!(!text.contains("grant_types"), "got:\n{text}");
        assert!(!text.contains("response_types"), "got:\n{text}");
        assert!(!text.contains("scope"), "got:\n{text}");
        assert!(!text.contains("aud_is_domain"), "got:\n{text}");
        // Parses back as the seeder's own row type — the drift alarm.
        let doc: SnippetDoc = toml::from_str(&text).unwrap();
        assert_eq!(doc.oauth2_clients, vec![dto]);
    }

    #[test]
    fn oauth2client_snippet_renders_non_default_fields() {
        let dto = OAuth2ClientSeedDTO {
            client_id: "machine".to_string(),
            client_secret: String::new(),
            redirect_uris: vec![],
            domain: Some("tenant.test".to_string()),
            grant_types: vec!["client_credentials".to_string()],
            response_types: default_oauth2_response_types(),
            token_endpoint_auth_method: "none".to_string(),
            scope: vec!["scim".to_string()],
            aud_is_domain: false,
        };
        let text =
            crate::utils::toml_snippet("oauth2_clients", std::slice::from_ref(&dto)).unwrap();
        assert!(
            text.contains(r#"grant_types = ["client_credentials"]"#),
            "got:\n{text}"
        );
        assert!(text.contains(r#"domain = "tenant.test""#), "got:\n{text}");
        assert!(
            text.contains(r#"token_endpoint_auth_method = "none""#),
            "got:\n{text}"
        );
        assert!(text.contains(r#"scope = ["scim"]"#), "got:\n{text}");
        assert!(text.contains("aud_is_domain = false"), "got:\n{text}");
        // Empty redirect_uris and default response_types stay omitted.
        assert!(!text.contains("redirect_uris"), "got:\n{text}");
        assert!(!text.contains("response_types"), "got:\n{text}");
        let doc: SnippetDoc = toml::from_str(&text).unwrap();
        assert_eq!(doc.oauth2_clients, vec![dto]);
    }
}
