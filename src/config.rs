use crate::db::Tenant;
use anyhow::Result;
use salvo::oapi::ToSchema;
use serde::{Deserialize, Serialize};

#[derive(Debug, Deserialize, Serialize, Clone)]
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

/// Per-domain session configuration, declared on the `domains = [...]`
/// entries of janux.toml. File-based configuration: janux resolves it once
/// at boot into the `ServerState` session map and reads it from there on
/// the request path — it is never stored in the database, so `on_conflict`
/// does not apply to it. Edit the file, restart, done.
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
    /// under `example.com`). Validated label-aligned (RFC 6265) at boot —
    /// a malformed or too-broad scope fails the boot — and never
    /// auto-inferred from the request: scoping is operator-declared.
    #[serde(default)]
    pub cookie_scope: Option<String>,
}

#[derive(Debug, Deserialize, Serialize, Clone)]
#[allow(clippy::upper_case_acronyms)] // OTP is a domain acronym
pub struct OTPDTO {
    pub api_secret: String,
    pub api_key: String,
    pub template_code: String,
    pub sign_name: String,
    pub region_id: String,
    pub endpoint: String,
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
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize, Serialize)]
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
#[derive(Debug, Deserialize, Serialize, Clone)]
pub struct ZonemailDTO {
    pub base_url: String,
    pub from: String,
    pub template: String,
    pub verify_url: String,
    /// Bearer token presented when Zonemail's API auth is enabled. Absent by
    /// default (the Zonemail API is open unless `auth.enabled` is flipped).
    /// Mutually exclusive with `api_key_label` — setting both fails the boot.
    #[serde(default)]
    pub api_token: Option<String>,
    /// D3: reference to a janux-minted API key by label instead of a pasted
    /// token. janux resolves the label through its key registry at send time
    /// (liveness check, in-place rotation on expiry) and injects the JWT as
    /// the Bearer credential — no token ever lives in janux.toml. Boot
    /// validation fails loudly if the label names no key, a revoked key, or a
    /// key whose roles lack what the zonemail backend needs. With neither
    /// field set, no Authorization header is sent (only viable when the
    /// Zonemail API auth is off).
    #[serde(default)]
    pub api_key_label: Option<String>,
}

/// The built-in fallback: a relay-only SMTP client (`lettre`). It hands the
/// message to an operator-configured `host:port` (optionally authenticated),
/// never to a recipient's MX — MX resolution + delivery reputation belong to a
/// Zonemail instance, not to an auth server.
#[derive(Debug, Deserialize, Serialize, Clone)]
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

/// What a seed entry does when its row already exists — the
/// `ON CONFLICT`-style policy knob (SQL's `DO UPDATE` / `DO NOTHING`
/// analogue), set per `[[seed]]` entry: `on_conflict = "warning"` (the
/// default) or `"update"`.
///
/// It governs the SEED DATA items — the rows janux writes into its own
/// tables from janux.toml: users, domains (their row fields), policies,
/// social providers, and OAuth2 clients. One contract, no per-item
/// exceptions:
///
/// 1. A MISSING row is created, in both modes.
/// 2. An EXISTING row that differs from the config: `warning` leaves it
///    untouched and logs the differing fields as a boot `WARN`; `update`
///    overwrites it from the config. Identical state is a silent no-op in
///    both modes.
/// 3. Seeding never DELETES, and fields the config does not declare are
///    never touched — in either mode.
///
/// Nothing else in janux.toml is seeded, so nothing else has a conflict:
/// file-based CONFIG (`pages_dir`, the per-domain session settings, the
/// mail/SMS backends, the social presets) is read from the file at boot and
/// never stored; RUNTIME STATE (the DCR switch, extended client metadata)
/// lives in columns the admin API writes. Two uniform notes on the seed data
/// itself: a changed KEY field (a policy's resource/role/action, a provider's
/// client_id/issuer_url) is a different row — the seed creates it and the old
/// row survives, in both modes; and an OAuth2 client's `client_secret` is a
/// normal field (stored one-way, so drift is detected by verifying the
/// config's plaintext against the stored hash, and `update` re-applies it by
/// replacing the hash). See docs/config.md.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum OnConflict {
    /// The config file is authoritative: an existing row is overwritten from
    /// the config on every boot — every field, an OAuth2 client's
    /// `client_secret` included (its drift is detected by verifying the
    /// config's plaintext against the stored one-way hash, and re-applying
    /// replaces the hash) — and a deactivated OAuth2 client is resurrected
    /// from it. A changed key field creates a new row instead of rewriting
    /// the old: it is a different row.
    Update,
    /// The existing row wins: left untouched, and config drift is logged as a
    /// boot `WARN` naming the differing fields. The default.
    #[default]
    Warning,
}

/// The production clamp for the seed conflict policy: `debug = false` IS the
/// production posture, where `update` (the file overwrites admin-edited rows
/// at every boot) is coerced to `warning`. Returns `(effective, coerced)` so
/// callers log the WARN.
pub fn clamp_on_conflict(configured: OnConflict, debug: bool) -> (OnConflict, bool) {
    if !debug && configured == OnConflict::Update {
        (OnConflict::Warning, true)
    } else {
        (configured, false)
    }
}

#[cfg(all(test, janux_internal_tests))]
mod clamp_tests {
    use super::*;

    #[test]
    fn clamp_on_conflict_forces_warning_in_production() {
        assert_eq!(
            clamp_on_conflict(OnConflict::Update, false),
            (OnConflict::Warning, true)
        );
        assert_eq!(
            clamp_on_conflict(OnConflict::Update, true),
            (OnConflict::Update, false)
        );
        assert_eq!(
            clamp_on_conflict(OnConflict::Warning, false),
            (OnConflict::Warning, false)
        );
        assert_eq!(
            clamp_on_conflict(OnConflict::Warning, true),
            (OnConflict::Warning, false)
        );
    }
}

/// The `social` seed section: the preset IdPs the admin "Social providers"
/// Issuer-URL picker offers, plus the real providers seeded as login options on
/// boot. `presets` are file-based — resolved from janux.toml at boot into the
/// `ServerState` presets map, never stored (the UI reads them read-only);
/// `providers` are seed DATA, created as `SocialProvider` rows under
/// `on_conflict`. Each empty = no presets / no providers.
#[derive(Debug, Deserialize, Clone)]
pub struct SocialDTO {
    #[serde(default)]
    pub presets: Vec<ProviderPreset>,
    /// Real providers seeded as login options on boot. Each becomes a
    /// `SocialProvider` row (the dedup key is the row's
    /// `(tenant_id, client_id, issuer_url)` UNIQUE constraint, NOT the seed
    /// `id`), so the login page lists a `Continue with {name}` button: the
    /// seed `id` is stored as the row's display `name` and is what the button
    /// (and the OIDC discovery document) advertise. A re-seed follows the
    /// tenant's `on_conflict` flag: `warning` (default) leaves a matching row
    /// untouched and logs any drift as a boot warning; `update` converges the
    /// row's mutable fields onto the config. See `docs/config.md`.
    #[serde(default)]
    pub providers: Vec<SocialProviderDTO>,
}

impl SocialDTO {
    /// Seed the real providers as login options — seed DATA under
    /// `on_conflict`. `presets` are file-based config: resolved from
    /// janux.toml at boot into the `ServerState` presets map, never stored,
    /// so there is nothing here for them to do.
    pub async fn save(&self, tenant: &mut Tenant, on_conflict: OnConflict) -> Result<()> {
        // A provider row matching (tenant_id, client_id, issuer_url) follows
        // the tenant's `on_conflict` flag: `warning` (default) leaves it
        // untouched and `provider_seed` logs config drift; `update` makes the
        // file authoritative — the row's mutable fields are overwritten from
        // the config on every boot.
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
                    on_conflict,
                )
                .await?;
        }
        Ok(())
    }
}

/// One `[[seed.oauth2_clients]]` row — a downstream OAuth2 client (an RP
/// credential for an app that *calls* janux, listed in the admin "OAuth2
/// clients" tab) provisioned at boot. A re-seed follows the tenant's
/// `on_conflict` flag: `warning` (default) leaves an existing client row
/// untouched, so operator edits, secret rotations, and deactivations in the
/// admin UI win over the config file; `update` converges the row onto the
/// config and resurrects a deactivated client. The plaintext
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
    /// The responsible human's USERNAME (owner-everywhere): resolved to
    /// `User.id` at seed time — users are seeded before clients, and a
    /// missing owner is a loud boot failure, never an owner-less row.
    pub owner: String,
    /// Registered redirect URIs — each matched exactly at authorize. Unlike
    /// the social provider's `redirect_uri`, these are the RP's own callbacks
    /// and are not constrained to this tenant's domains.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub redirect_uris: Vec<String>,
    /// Domain the client registers on; defaults to the tenant's first seeded
    /// domain.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub domain: Option<String>,
    #[serde(
        default = "default_oauth2_grant_types",
        skip_serializing_if = "is_default_grant_types"
    )]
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
    #[serde(
        default = "default_oauth2_scopes",
        skip_serializing_if = "is_default_scopes"
    )]
    pub scope: Vec<String>,
    #[serde(
        default = "default_oauth2_aud_is_domain",
        skip_serializing_if = "is_default_aud_is_domain"
    )]
    pub aud_is_domain: bool,
    /// Whether browser `/token` CORS origins are derived from this client's
    /// `redirect_uris` (default `true`). Mirrors the model column of the same
    /// name; `false` restricts CORS to `cors_origins` only.
    #[serde(
        default = "default_cors_derive_seed",
        skip_serializing_if = "is_default_cors_derive_seed"
    )]
    pub cors_derive_from_redirect_uris: bool,
    /// Explicit browser `/token` CORS origins (each an origin or `*`). Mirrors
    /// the model column; empty (the default) is omitted from the snippet.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub cors_origins: Vec<String>,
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
/// the example template `janux.example.toml` — same convention as `PolicyDTO` and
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
fn default_cors_derive_seed() -> bool {
    true
}
fn is_default_cors_derive_seed(v: &bool) -> bool {
    *v
}

/// A long-lived API key minted at boot from `[[seed.api_keys]]` — the
/// config-file bootstrap/automation path for credentials the session-gated
/// mint endpoint (`POST /api/v1/auth/api-key`) and the cold CLI (`janux
/// mint`) would otherwise own.
///
/// Idempotency identity is `(user, domain, label)`: a LIVE (unrevoked,
/// unexpired) registry row for that identity means the key already exists —
/// its token was printed to stdout ONCE, at the boot that minted it, and can
/// never be re-displayed (the registry stores it encrypted and the token is
/// show-once by design), so seeding SKIPS it. An expired or revoked identity
/// re-mints on a later boot and prints the new token. `on_conflict`
/// deliberately does NOT apply: the config holds no token to converge onto,
/// and rotating on every boot would invalidate live keys.
///
/// The token is a session-shaped JWT verified by exact issuer match —
/// `issuer` MUST be the client-visible origin (`<scheme>://<host>[:<port>]`,
/// canonicalized at boot) clients actually reach janux at, or the key never
/// verifies. Like the CLI, a seeded key's `mfa` is empty: no factor ceremony
/// happened; the config file is the proof.
#[derive(Debug, Deserialize, Clone)]
pub struct ApiKeySeedDTO {
    /// Username of the key's owner — a seeded (or previously existing) user,
    /// resolved to its `User.id` at seed time; users are seeded before keys,
    /// and a missing owner is a loud boot failure, never a key-less row. The
    /// user must be active.
    pub user: String,
    /// The client-visible issuer URL stamped into the token, canonicalized
    /// via [`crate::utils::canonical_issuer_url`] (default ports and
    /// trailing slashes normalize; non-origin shapes fail the boot).
    pub issuer: String,
    /// Stable human-readable identity of this seeded key — the
    /// `(user, domain, label)` idempotency key, and what `list` shows.
    pub label: String,
    /// Domain the key is minted on; defaults to the tenant's first seeded
    /// domain. Must be a seeded domain (seeding provisions its signing key).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub domain: Option<String>,
    /// Requested lifetime in seconds, clamped into
    /// `[API_KEY_MIN_LIFETIME_SECS, API_KEY_MAX_LIFETIME_SECS]`; omitted →
    /// the 1-hour minimum.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lifetime_seconds: Option<i64>,
    /// Roles the key carries — must be a subset of the user's roles (no
    /// escalation, the same rule as the mint endpoint and CLI); omitted /
    /// empty → the full role set.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub roles: Vec<String>,
}

#[cfg(all(test, janux_internal_tests))]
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
                email_verified: None,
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
            owner: "admin".to_string(),
            redirect_uris: vec!["https://app.test/cb".to_string()],
            domain: None,
            grant_types: default_oauth2_grant_types(),
            response_types: default_oauth2_response_types(),
            token_endpoint_auth_method: default_oauth2_auth_method(),
            scope: default_oauth2_scopes(),
            aud_is_domain: default_oauth2_aud_is_domain(),
            cors_derive_from_redirect_uris: default_cors_derive_seed(),
            cors_origins: vec![],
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
            owner: "provisioner".to_string(),
            redirect_uris: vec![],
            domain: Some("tenant.test".to_string()),
            grant_types: vec!["client_credentials".to_string()],
            response_types: default_oauth2_response_types(),
            token_endpoint_auth_method: "none".to_string(),
            scope: vec!["scim".to_string()],
            aud_is_domain: false,
            cors_derive_from_redirect_uris: default_cors_derive_seed(),
            cors_origins: vec![],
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
