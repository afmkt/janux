use crate::config::OnConflict;
use crate::db::Storage;
use crate::db::Tenant;
use crate::seed::TenantDTO;
use anyhow::Result;
use config::{Config, ConfigError, Environment, File};

use salvo::conn::rustls::{Keycert, RustlsAcceptor, RustlsConfig};
use salvo::conn::tcp::TcpAcceptor;
use salvo::conn::{Acceptor, Listener, TcpListener};
use salvo::prelude::*;
use serde::Deserialize;

use salvo::acme::{AcmeAcceptor, AcmeListener};
use std::collections::{HashMap, HashSet};
use tokio::task::JoinSet;

use salvo::server::ServerHandle;

use tokio::signal;
#[derive(Debug, Deserialize, Clone, Default)]
pub struct BindConfig {
    pub address: String,
    pub port: u16,
}
impl BindConfig {
    pub fn string(&self) -> String {
        format!("{}:{}", self.address, self.port)
    }
}

#[derive(Debug, Clone)]
pub struct Acme {
    emails: HashSet<String>,
    domains: HashSet<String>,
}

impl Acme {
    pub fn merge(&self, other: &Acme) -> Self {
        let mut merged_emails = self.emails.clone();
        merged_emails.extend(other.emails.iter().cloned());

        let mut merged_domains = self.domains.clone();
        merged_domains.extend(other.domains.iter().cloned());

        Acme {
            emails: merged_emails,
            domains: merged_domains,
        }
    }
}
#[derive(Debug, Deserialize, Clone)]
pub struct Tls {
    cert: String,
    key: String,
}

#[derive(Debug, Clone)]
pub struct Http {
    domains: HashSet<String>,
}

impl Http {
    pub fn merge(&self, other: &Http) -> Self {
        let mut merged_domains = self.domains.clone();
        merged_domains.extend(other.domains.iter().cloned());

        Http {
            domains: merged_domains,
        }
    }
}

#[derive(Debug, Clone)]
pub struct VHostConfig {
    pub acme: Option<Acme>,
    pub tls: Option<HashMap<String, Tls>>,
    pub http: Option<Http>,
}

impl VHostConfig {
    pub fn acme_parameter(&self) -> Option<(Vec<String>, Vec<String>)> {
        if let Some(acme) = &self.acme
            && !acme.domains.is_empty()
        {
            return Some((
                acme.domains.clone().into_iter().collect(),
                acme.emails.clone().into_iter().collect(),
            ));
        }

        None
    }
    pub fn tls_parameter(&self) -> Option<RustlsConfig> {
        if let Some(tls) = &self.tls {
            if tls.is_empty() {
                return None;
            }
            let mut iter = tls.iter();
            if let Some((_domain, tls)) = iter.next() {
                let first_keycert = Keycert::new()
                    .cert_from_path(tls.cert.clone())
                    .expect("Failed to load cert")
                    .key_from_path(tls.key.clone())
                    .expect("Failed to load key");
                let mut config = RustlsConfig::new(first_keycert);
                for (domain, tls) in iter {
                    let keycert = Keycert::new()
                        .cert_from_path(tls.cert.clone())
                        .expect("Failed to load cert")
                        .key_from_path(tls.key.clone())
                        .expect("Failed to load key");
                    config = config.keycert(domain.clone(), keycert);
                }
                return Some(config);
            }
        }
        None
    }
    pub fn http_parameter(&self) -> Option<Vec<String>> {
        if let Some(http) = &self.http {
            if http.domains.is_empty() {
                return None;
            } else {
                return Some(http.domains.clone().into_iter().collect());
            }
        }
        None
    }

    pub fn merge(&self, other: &VHostConfig) -> Self {
        let acme = match (&self.acme, &other.acme) {
            (Some(a), Some(b)) => Some(a.merge(b)),
            (Some(a), None) => Some(a.clone()),
            (None, Some(b)) => Some(b.clone()),
            (None, None) => None,
        };
        let http = match (&self.http, &other.http) {
            (Some(a), Some(b)) => Some(a.merge(b)),
            (Some(a), None) => Some(a.clone()),
            (None, Some(b)) => Some(b.clone()),
            (None, None) => None,
        };
        match (&self.tls, &other.tls) {
            (Some(a), Some(b)) => {
                let mut merged_tls = a.clone();
                for (domain, tls) in b {
                    merged_tls.insert(domain.clone(), tls.clone());
                }
                VHostConfig {
                    acme,
                    tls: Some(merged_tls),
                    http,
                }
            }
            (Some(a), None) => VHostConfig {
                acme,
                tls: Some(a.clone()),
                http,
            },
            (None, Some(b)) => VHostConfig {
                acme,
                tls: Some(b.clone()),
                http,
            },
            (None, None) => VHostConfig {
                acme,
                tls: None,
                http,
            },
        }
    }

    pub async fn from_tenant(tenant: &mut Tenant) -> Result<Self> {
        let domains = tenant.all_domains().await;
        let mut acme = Acme {
            emails: HashSet::new(),
            domains: HashSet::new(),
        };
        let mut tls: HashMap<String, Tls> = HashMap::new();
        let mut http = Http {
            domains: HashSet::new(),
        };
        for domain in domains {
            if let Some(acme_email) = domain.acme_email.clone() {
                acme.emails.insert(acme_email);
                // A domain with an ACME contact email is an ACME domain: it
                // joins the explicit domain set the acceptor's certificate
                // order covers (`acme_parameter` is `None` while the set is
                // empty, which kept the ACME listener from ever activating).
                acme.domains.insert(domain.id.clone());
            }
            if let Some(cert) = domain.cert.clone()
                && let Some(key) = domain.key.clone()
            {
                let tls_entry = Tls { cert, key };
                tls.insert(domain.id.clone(), tls_entry);
            }

            http.domains.insert(domain.id.clone());
        }

        Ok(VHostConfig {
            acme: if !acme.domains.is_empty() {
                Some(acme)
            } else {
                None
            },
            tls: if !tls.is_empty() { Some(tls) } else { None },
            http: if !http.domains.is_empty() {
                Some(http)
            } else {
                None
            },
        })
    }
}

/// Bound on the graceful-shutdown drain (M8). Unbounded, a single hung
/// connection (slow client, stalled poll) pins the process forever;
/// container runtimes SIGKILL anyway — 9s stays inside docker's default
/// 10s stop-grace window so the process exits on its own terms.
const SHUTDOWN_GRACE: std::time::Duration = std::time::Duration::from_secs(9);

async fn listen_shutdown_signal(handle: ServerHandle) {
    // Wait Shutdown Signal
    let ctrl_c = async {
        // Handle Ctrl+C signal
        signal::ctrl_c()
            .await
            .expect("failed to install Ctrl+C handler");
    };

    #[cfg(unix)]
    let terminate = async {
        // Handle SIGTERM on Unix systems
        signal::unix::signal(signal::unix::SignalKind::terminate())
            .expect("failed to install signal handler")
            .recv()
            .await;
    };

    #[cfg(windows)]
    let terminate = async {
        // Handle Ctrl+C on Windows (alternative implementation)
        signal::windows::ctrl_c()
            .expect("failed to install signal handler")
            .recv()
            .await;
    };

    // Wait for either signal to be received
    tokio::select! {
        _ = ctrl_c => println!("ctrl_c signal received"),
        _ = terminate => println!("terminate signal received"),
    };

    // Graceful Shutdown Server, bounded (M8): in-flight requests get
    // SHUTDOWN_GRACE to drain, then connections are force-closed.
    handle.stop_graceful(Some(SHUTDOWN_GRACE));
}

enum Acceptors {
    Tcp(TcpAcceptor),
    Acme(AcmeAcceptor<TcpAcceptor>),
    Tls(RustlsAcceptor<TcpAcceptor>),
}

async fn create_acceptor(
    config: &VHostConfig,
    tcp_listener: TcpListener<String>,
    acme_dir: Option<&std::path::Path>,
) -> Result<Acceptors> {
    if let Some((domains, emails)) = config.acme_parameter() {
        // `run` refuses to boot with ACME configured and no `acme_dir`
        // (before any bind); the `ok_or_else` here is the type-level
        // guarantee for any other caller — an in-memory ACME cache would
        // re-order certificates on every restart.
        let dir = acme_dir.ok_or_else(|| {
            anyhow::anyhow!("ACME domains are configured but `acme_dir` is not set")
        })?;
        let acceptor = tcp_listener
            .acme()
            .cache_path(dir)
            .domains(domains)
            .contacts(emails)
            .bind()
            .await;
        Ok(Acceptors::Acme(acceptor))
    } else if let Some(tls) = config.tls_parameter() {
        let acceptor = tcp_listener.rustls(tls).bind().await;
        Ok(Acceptors::Tls(acceptor))
    } else if let Some(_http) = config.http_parameter() {
        let acceptor = tcp_listener.bind().await;
        Ok(Acceptors::Tcp(acceptor))
    } else {
        Err(anyhow::anyhow!(
            "No valid listener configuration (ACME, TLS, or HTTP) found"
        ))
    }
}

async fn run_server<A>(acceptor: A, router: Router)
where
    A: Acceptor + Send + 'static,
{
    let server = Server::new(acceptor);
    let handle = server.handle();
    tokio::spawn(listen_shutdown_signal(handle));
    server.serve(router).await;
}

/// The well-known example `encryption_key` shipped with `janux.example.toml`
/// — public knowledge, so at-rest encryption protects nothing (P2-15).
pub const EXAMPLE_ENCRYPTION_KEY: &str =
    "1234567812345678123456781234567812345678123456781234567812345678";

/// Outcome of the example-key gate: `debug = false` IS the production
/// posture, so the example key is a boot FATAL there; `debug = true` keeps
/// the loud WARN.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExampleKeyGate {
    /// Not the example key — nothing to do.
    Ok,
    /// Example key, `debug = true` — serve, but WARN loudly.
    Warn,
    /// Example key, `debug = false` — refuse to boot.
    Fatal,
}

/// `Default` yields an empty config (no seed, no bind address) — a carrier
/// for test harnesses and callers that build the state from other sources.
#[derive(Debug, Deserialize, Clone, Default)]
pub struct JanuxConfig {
    /// Platform-wide default for the seed-data `on_conflict` policy: the
    /// value applied to every `[[seed]]` entry that does not declare its own
    /// — a tenant's explicit `on_conflict` wins over this. Same contract as
    /// the per-tenant flag: `warning` (the default) leaves existing rows
    /// untouched and logs config drift at boot; `update` makes the config
    /// file authoritative. See `TenantDTO` and docs/config.md. Production
    /// clamp: when `debug = false`, `update` is coerced to `warning` —
    /// platform-level and per-tenant alike — with a boot WARN.
    #[serde(default)]
    pub on_conflict: OnConflict,
    /// THE database connection URL — required, and the ONLY locator janux
    /// has for its data. janux runs against ONE database: every table —
    /// tenant data and the `invalid_jwts` revocation table — lives in a
    /// single instance, and this URL decides which one and where it is.
    /// Nothing is derived from any other config field; there is no fallback
    /// location.
    ///
    /// The scheme selects the driver:
    /// - `turso:<path>` — a LOCAL turso file (e.g. `turso:./data/janux.db`),
    ///   opened with `.concurrent_writes()` (MVCC) and a lock-contention
    ///   retry, because `concurrent_writes` is a turso-driver option
    ///   `connect()` does not expose.
    /// - `postgresql://` / `postgres://` — and any other scheme toasty's
    ///   native dispatch knows (the matching `toasty` feature must be
    ///   enabled — `turso` and `postgresql` are) — routed to `connect()`.
    ///
    /// Missing or empty is a boot FATAL.
    ///
    /// Example: `database_url = "postgresql://user:pass@host:5432/janux"`
    ///
    /// NOTE: the URL may contain credentials — keep the config file private.
    pub database_url: String,
    /// Directory for the ACME certificate cache — the ACME account key and
    /// issued certificates salvo's `cache_path` persists (see `create_acceptor`).
    /// OPTIONAL at parse time, MANDATORY exactly when ACME is used (any
    /// tenant domain resolving to an ACME-managed listener): boot is
    /// FATAL — before any bind — when ACME is configured and this is not
    /// set. janux never invents a location: without persisted ACME state
    /// every restart orders new certificates until the CA's rate limits
    /// refuse them.
    #[serde(default)]
    pub acme_dir: Option<String>,
    pub bind: BindConfig,
    pub seed: Option<Vec<TenantDTO>>,
    /// Instance-level DEFAULT mail/SMS driver config (Q5): the fallback
    /// applied to tenants with no driver row of their own (D2) — runtime
    /// tenants (`admin/tenant/create`) get email/SMS capability from here,
    /// config-only, no restart. Same shape as the per-tenant seed sections:
    /// `mail_backend` forces one backend, else the resend → zonemail → smtp
    /// priority picks. A tenant's own row (seed-bootstrapped or
    /// admin-set) always wins over these.
    #[serde(default)]
    pub mail_backend: Option<String>,
    #[serde(default)]
    pub resend: Option<crate::config::ResendDTO>,
    #[serde(default)]
    pub zonemail: Option<crate::config::ZonemailDTO>,
    #[serde(default)]
    pub smtp: Option<crate::config::SmtpRelayDTO>,
    #[serde(default)]
    pub alisms: Option<crate::config::OTPDTO>,
    #[serde(default)]
    pub encryption_key: Option<String>,
    /// Whether `X-Forwarded-Host` / `X-Forwarded-Uri` / `X-Forwarded-Method`
    /// headers are trusted for tenant and path resolution.
    ///
    /// Set this ONLY when every request reaches janux through a reverse proxy
    /// that owns (overwrites) these headers — e.g. Caddy `forward_auth` with
    /// `header_up X-Forwarded-Host {host}`. When `false` (the default) the
    /// headers are ignored and resolution uses the raw `Host` header and the
    /// real request path, which is safe even when the port is exposed
    /// directly.
    #[serde(default)]
    pub trust_forwarded_headers: bool,
    /// Opt-in: when a forward-auth probe (`X-Forwarded-*` present and the
    /// request is a forwarded one) is UNAUTHENTICATED, janux answers it with a
    /// 303 redirect to the hosted `/login` page instead of a bare 401
    /// problem+json. This is what lets a browser be sent to log in by a proxy
    /// gate (Caddy `forward_auth`, nginx `auth_request`), whose upstream
    /// `handle_response` cannot inject a `Location` into a copied 3xx.
    ///
    /// Default `false` — the historical behavior (401 problem+json). Harmless
    /// to leave on for any deployment: only the forwarded, unauthenticated
    /// path changes, and direct callers always see the 401.
    #[serde(default)]
    pub forward_auth_redirect: bool,
    /// TEST HARNESS ONLY (G-136 enabler): widen every per-IP rate-limit
    /// quota (auth 6/min, OIDC public 12/min, admin 12/min, SCIM 60/min)
    /// to absurdity. The conformance suite drives the whole protocol from
    /// a single IP and would otherwise exhaust the quotas in seconds.
    /// NEVER enable on a reachable host — the limiters are the primary
    /// CPU-spend and enumeration brake on unauthenticated endpoints.
    /// Coerced to `false` with a boot WARN when `debug = false` — the
    /// conformance harness declares `debug = true`.
    #[serde(default)]
    pub disable_rate_limits: bool,
    /// THE environment switch. `false` (the default) IS the production
    /// posture: the well-known example `encryption_key` is a boot FATAL,
    /// `on_conflict = "update"` and `disable_rate_limits` are coerced to
    /// their safe values with a boot WARN. `true` is development: the
    /// example key only WARNs and both flags work as written — it also
    /// enables the verbose 401/403 `detail` reasons (see [`crate::ops::debug`]).
    /// Never leave `true` on a reachable host.
    #[serde(default)]
    pub debug: bool,
    /// M-9: the captcha posture for NEW tenants — the `captcha_enabled`
    /// default seeded onto every TenantRecord row (`new_tenant`). Default
    /// TRUE: the dispatch ceremonies (`email/request`, `otp/request`,
    /// `totp/onboard`) prove a human by default — toll fraud is the #1 cost
    /// attack on self-hosters paying for SMS, and a captcha an operator
    /// never flips is no captcha at all. Tenants created BEFORE this default
    /// keep their stored column value (the flip never surprises a running
    /// deployment); operators flip per tenant via the admin API / console.
    /// The test harness config opts out explicitly (`tests/common.rs`).
    #[serde(default = "default_captcha_enabled")]
    pub captcha_default_enabled: bool,
}

fn default_captcha_enabled() -> bool {
    true
}

impl JanuxConfig {
    /// Load config from the ONE file passed via the CLI `--config` argument
    /// (default `./janux.toml`).
    ///
    /// The file is REQUIRED — a typo or a missing mount must surface as a
    /// boot error, not vanish into an empty config. `JANUX__*` env vars
    /// override individual values from the file (highest precedence).
    pub fn load_from(config_path: &str) -> Result<Self, ConfigError> {
        let s = Config::builder()
            .add_source(File::with_name(config_path))
            .add_source(Environment::with_prefix("JANUX").separator("__"))
            .build()?;
        let cfg: Self = s.try_deserialize()?;
        Ok(cfg)
    }

    pub async fn run<F>(&self, config: VHostConfig, factory: F) -> Result<()>
    where
        F: Fn() -> Router + Send + Sync + 'static,
    {
        let mut bind_addresses: HashSet<String> = HashSet::new();
        let mut set = JoinSet::new();

        // `acme_dir` is optional at parse time and MANDATORY exactly when
        // ACME is used: refuse to boot — before any bind — with ACME
        // domains and no cache dir. Never invent a location.
        let acme_dir: Option<std::path::PathBuf> =
            self.acme_dir.as_deref().map(std::path::PathBuf::from);
        if config.acme_parameter().is_some() && acme_dir.is_none() {
            return Err(anyhow::anyhow!(
                "ACME domains are configured but `acme_dir` is not set — \
                 set `acme_dir` in the config; it is required whenever ACME is used"
            ));
        }
        let bind_addr = self.bind.string();
        if !bind_addresses.insert(bind_addr.clone()) {
            return Err(anyhow::anyhow!("Duplicated bind address/port"));
        }
        let router = factory();
        set.spawn(async move {
            let tcp_listener = TcpListener::new(bind_addr);
            let acpt = create_acceptor(&config, tcp_listener, acme_dir.as_deref()).await?;
            match acpt {
                Acceptors::Acme(acpt) => {
                    run_server(acpt, router).await;
                }
                Acceptors::Tls(acpt) => {
                    run_server(acpt, router).await;
                }
                Acceptors::Tcp(acpt) => {
                    run_server(acpt, router).await;
                }
            }
            Ok(())
        });

        while let Some(res) = set.join_next().await {
            match res {
                Ok(Ok(_)) => {}              // Task finished successfully
                Ok(Err(e)) => return Err(e), // Task returned an error
                Err(e) => return Err(anyhow::anyhow!("Task panicked: {}", e)), // Task panicked
            }
        }
        Ok(())
    }

    /// The example-key gate decision (P2-15): `Ok` unless the configured
    /// `encryption_key` is [`EXAMPLE_ENCRYPTION_KEY`], which is `Fatal` in
    /// production (`debug = false`) and `Warn` in development.
    pub fn example_key_gate(&self) -> ExampleKeyGate {
        if self.encryption_key.as_deref() != Some(EXAMPLE_ENCRYPTION_KEY) {
            return ExampleKeyGate::Ok;
        }
        if self.debug {
            ExampleKeyGate::Warn
        } else {
            ExampleKeyGate::Fatal
        }
    }

    /// `(effective, coerced)` for the TEST-HARNESS-only rate-limit knob:
    /// forced OFF in production (`debug = false`), honored as declared
    /// otherwise.
    pub fn effective_disable_rate_limits(&self) -> (bool, bool) {
        if self.disable_rate_limits && !self.debug {
            (false, true)
        } else {
            (self.disable_rate_limits, false)
        }
    }
}

pub struct ServerStateInner {
    pub storage: Storage,
    /// Deployment-wide switch for trusting `X-Forwarded-*` headers during
    /// tenant/path resolution (see `JanuxConfig::trust_forwarded_headers`).
    pub trust_forwarded_headers: bool,
    /// domain -> the override dir pair for that domain (`crate::pages::
    /// DomainPages`: the tenant root + `{root}/{domain-id}`). Built once at
    /// boot from the seed config — `pages_dir` is TENANT-level in janux.toml
    /// (file-based, never stored); every domain of a rooted tenant is mapped
    /// eagerly (a missing subdir is the normal state, not an error), so the
    /// cache never needs invalidation at runtime.
    pub pages_dirs: dashmap::DashMap<String, crate::pages::DomainPages>,
    // ── File-based per-domain config, resolved from the seed file at boot ──
    // None of these maps is stored in the database: janux.toml is the single
    // source of truth, these are the boot-time reads, and `on_conflict` does
    // not apply to them. Edit the file, restart, done.
    /// domain -> session settings (`cookie_scope` / `redirect_url`).
    pub session_settings: dashmap::DashMap<String, crate::config::SessionDTO>,
    /// Instance-level DEFAULT mail driver config (Q5) — the fallback for
    /// tenants with no `EmailDriver` row of their own. D2: lookups resolve
    /// domain → tenant → driver row; this is what a runtime tenant (created
    /// via `admin/tenant/create`, no seed entry) gets its email capability
    /// from — config-only, no restart. A tenant's own row always wins.
    /// `None` = no instance default.
    pub instance_mail: Option<crate::mailer::TenantMailConfig>,
    /// Instance-level DEFAULT SMS driver config (Q5), same fallback rule.
    pub instance_otp: Option<crate::config::OTPDTO>,
    /// domain -> admin picker's social-provider presets.
    pub presets: dashmap::DashMap<String, Vec<crate::config::ProviderPreset>>,
    /// When a forwarded forward-auth probe is unauthenticated, respond 303 to
    /// `/login` instead of 401. See `JanuxConfig::forward_auth_redirect`.
    pub forward_auth_redirect: bool,
}

/// Shared server state, cheap to clone (Arc inside) so it can be injected
/// into every request depot via `affix_state::inject`.
///
/// Handlers access it with `depot.get_typed_mut::<ServerState>()` and reach the
/// inner fields through `Deref` (`state.storage`). The revocation store is
/// NOT carried here — it is the process-wide `InvalidJwt::global()` singleton,
/// so it never needs to be cloned along with the state.
/// NOTE: the injected value MUST be `ServerState` itself — injecting
/// `Arc<ServerState>` registers under a different TypeId and every
/// `obtain_mut::<ServerState>()` lookup silently fails.
#[derive(Clone)]
pub struct ServerState {
    inner: std::sync::Arc<ServerStateInner>,
}

impl std::ops::Deref for ServerState {
    type Target = ServerStateInner;
    fn deref(&self) -> &Self::Target {
        &self.inner
    }
}

/// Collect the frontend override dirs from the SEED CONFIG. `pages_dir` is
/// TENANT-level (the root): each of the tenant's seeded domains maps to the
/// `{root}` + `{root}/{domain-id}` pair eagerly — a missing subdir is the
/// normal state and costs one missed stat at request time. Canonicalized
/// once here so request-time confinement compares against an absolute,
/// `..`-free root; a root that cannot be canonicalized (missing at boot) is
/// kept as an absolute path — per-file lookups then miss and fall back to
/// the embedded frontend. Runs the boot-time version drift check on the
/// ROOT, and warns (never fails — docs/frontend-customization.md #11(b)) about
/// subdirs matching no registered domain id: their files would be silently
/// inert. `registered` is the router table's domain set at boot (seeding has
/// already run, so it carries every seeded domain plus any runtime-added
/// ones).
fn load_pages_dirs(
    config: &JanuxConfig,
    registered: &dashmap::DashMap<String, String>,
) -> dashmap::DashMap<String, crate::pages::DomainPages> {
    let map = dashmap::DashMap::new();
    let Some(seed) = &config.seed else {
        return map;
    };
    for tenant in seed {
        let Some(dir) = tenant.pages_dir() else {
            continue;
        };
        let path = std::path::PathBuf::from(dir);
        let root = std::fs::canonicalize(&path)
            .or_else(|_| std::path::absolute(&path))
            .unwrap_or(path);
        crate::pages::check_drift(tenant.tenant_name(), &root);
        let mut expected: Vec<String> = Vec::new();
        for d in tenant.domains() {
            expected.push(d.id.clone());
            map.insert(
                d.id.clone(),
                crate::pages::DomainPages {
                    root: root.clone(),
                    domain: root.join(&d.id),
                },
            );
        }
        // Orphan-subdir warning: this tenant's seeded domains UNION the
        // registered router keys — the warning fires only on names that can
        // never be served under this root (or any other).
        expected.extend(registered.iter().map(|r| r.key().clone()));
        expected.sort();
        expected.dedup();
        let orphans = crate::pages::orphan_subdirs(&root, &expected);
        if !orphans.is_empty() {
            tracing::warn!(
                tenant = %tenant.tenant_name(),
                root = %root.display(),
                orphans = %orphans.join(", "),
                "frontend override subdir(s) match no registered domain id — \
                 their files will never be served (subdir names must equal \
                 domain ids exactly, case-sensitive); rename or remove them"
            );
        }
    }
    map
}

impl ServerState {
    /// Build the process-wide server state from the storage backend and the
    /// boot config. `config` is the ONLY source for the file-based per-domain
    /// maps (`pages_dirs`, `session_settings`, `mail`, `sms`, `presets`) —
    /// none of them is stored in the database, so `on_conflict` never
    /// applies to them: edit janux.toml, restart, done.
    pub async fn create_with(
        storage: Storage,
        trust_forwarded_headers: bool,
        forward_auth_redirect: bool,
        config: &JanuxConfig,
    ) -> Result<ServerState> {
        let pages_dirs = load_pages_dirs(config, &storage.router);
        // #7: boot-time template validation — a Tera SYNTAX error in the
        // shipped template fails the boot fail-closed, exactly like
        // cookie_scope. Per-domain configured templates are validated in
        // the seed loop below (through each domain's chain).
        crate::email::validate_template("email-template.html", None)
            .map_err(|e| anyhow::anyhow!("embedded email-template.html does not parse: {e}"))?;
        // File-based per-domain config, resolved once here. Session settings
        // and presets are tenant-level in the seed file but keyed by domain
        // below: every request path resolves domain → tenant anyway, and a
        // tenant whose domains are not seeded is unreachable regardless.
        // Mail/SMS driver config is NOT mapped here — D2 moved it to the
        // database: seed entries bootstrap driver rows in `TenantDTO::save`,
        // and lookups resolve domain → tenant → row at ceremony time.
        let session_settings = dashmap::DashMap::new();
        let presets = dashmap::DashMap::new();
        // Q5: the instance-level DEFAULT driver config — the fallback for
        // tenants with no driver row of their own (a runtime tenant gets
        // email capability from this, config-only, no restart). Tenant rows
        // always win.
        let instance_mail = {
            let cfg = crate::mailer::TenantMailConfig {
                forced: config.mail_backend.clone(),
                resend: config.resend.clone(),
                zonemail: config.zonemail.clone(),
                smtp: config.smtp.clone(),
            };
            if cfg.forced.is_some()
                || cfg.resend.is_some()
                || cfg.zonemail.is_some()
                || cfg.smtp.is_some()
            {
                Some(cfg)
            } else {
                None
            }
        };
        let instance_otp = config.alisms.clone();
        if let Some(seeds) = &config.seed {
            for t in seeds {
                let mail_cfg = t.mail_config();
                let tenant_presets = t.presets();
                // D3 boot validation: a zonemail config referencing a LABELLED
                // API key must name a live, role-carrying key in THIS tenant —
                // a tenant that boots with a dead mail credential is exactly
                // what seeding exists to prevent. Expiry is NOT checked here:
                // rotation is lazy, at first send (D3). Setting both
                // `api_key_label` and `api_token` is a config contradiction —
                // fail closed, never guess which one the operator meant.
                if let Some(m) = &mail_cfg {
                    if let Some(z) = &m.zonemail
                        && z.api_key_label.is_some()
                        && z.api_token.is_some()
                    {
                        anyhow::bail!(
                            "tenant '{}': zonemail sets BOTH api_token and \
                             api_key_label — mutually exclusive; pick one",
                            t.tenant_name()
                        );
                    }
                    if crate::mailer::selected_backend(m) == Some("zonemail")
                        && let Some(label) = m
                            .zonemail
                            .as_ref()
                            .and_then(|z| z.api_key_label.as_deref())
                    {
                        let mut tenant = storage
                            .tenant_by_id(t.tenant_name())
                            .ok_or_else(|| {
                                anyhow::anyhow!("tenant '{}' is not seeded", t.tenant_name())
                            })?;
                        tenant
                            .validate_labelled_key(
                                label,
                                Some(crate::mailer::ZONEMAIL_MAIL_ROLE),
                            )
                            .await
                            .map_err(|e| anyhow::anyhow!("tenant '{}': {e}", t.tenant_name()))?;
                    }
                }
                for d in t.domains() {
                    let session = crate::config::SessionDTO {
                        redirect_url: d.redirect_url.clone(),
                        cookie_scope: d.cookie_scope.clone(),
                    };
                    if session.redirect_url.is_some() || session.cookie_scope.is_some() {
                        // cookie_scope is validated unconditionally
                        // (fail-closed at boot, exactly as the old
                        // SessionDTO::save did): a malformed or too-broad
                        // scope is a config error, never a runtime surprise.
                        if let Some(scope) = &session.cookie_scope {
                            crate::utils::validate_cookie_scope(scope, &d.id).map_err(|e| {
                                anyhow::anyhow!("invalid cookie_scope at domain {}: {e}", d.id)
                            })?;
                        }
                        session_settings.insert(d.id.clone(), session);
                    }
                    if let Some(m) = &mail_cfg {
                        // #7: the configured template (of whichever backend
                        // wins), as resolved through this domain's chain,
                        // must parse — fail-closed. No backend configured =
                        // no template to validate.
                        // (D2: the seed file stays boot-validated even
                        // though the LOOKUP path is now the DB row — a typo'd
                        // template must not wait for the first ceremony.)
                        if let Some(mailer) = crate::mailer::build_mailer(m) {
                            crate::email::validate_template(
                                mailer.common().template.as_str(),
                                pages_dirs.get(&d.id).map(|r| r.value().clone()).as_ref(),
                            )
                            .map_err(|e| {
                                anyhow::anyhow!("invalid email template at domain {}: {e}", d.id)
                            })?;
                        }
                    }
                    if !tenant_presets.is_empty() {
                        presets.insert(d.id.clone(), tenant_presets.clone());
                    }
                }
            }
        }
        Ok(ServerState {
            inner: std::sync::Arc::new(ServerStateInner {
                storage,
                trust_forwarded_headers,
                forward_auth_redirect,
                pages_dirs,
                session_settings,
                instance_mail,
                instance_otp,
                presets,
            }),
        })
    }

    /// The per-domain session settings (`cookie_scope` / `redirect_url`)
    /// resolved from the config file at boot. An unknown domain — or one
    /// that declared neither field — reads as the defaults: host-only
    /// cookie, bare relative `/login` redirect.
    pub fn session_config(&self, domain: &str) -> crate::config::SessionDTO {
        self.session_settings
            .get(domain)
            .map(|r| r.value().clone())
            .unwrap_or_default()
    }

    /// The resolved mail-backend config for a domain. D2: the DATABASE is
    /// the source of truth — domain → tenant → `EmailDriver` row — with the
    /// instance-level default (Q5) as the fallback for tenants with no row.
    /// A row that fails reconstruction fails THIS tenant's email factor at
    /// ceremony time, loudly (D2: the failure mode moved from boot to
    /// tenant) — never silently, never instance-wide. `None` = no backend
    /// configured anywhere: the email factor is unavailable.
    pub async fn mail_config(&self, domain: &str) -> Option<crate::mailer::TenantMailConfig> {
        let mut tenant = self.storage.tenant_by_domain(domain)?;
        match tenant.email_driver_row().await {
            Ok(Some(row)) => match crate::driver::mail_config_from_row(&row) {
                Ok(cfg) => Some(cfg),
                Err(e) => {
                    tracing::error!(domain, error = %e, "mail driver row is invalid");
                    None
                }
            },
            Ok(None) => self.instance_mail.clone(),
            Err(e) => {
                tracing::error!(domain, error = %e, "mail driver lookup failed");
                None
            }
        }
    }

    /// The SMS (Aliyun OTP) config for a domain — D2/Q5: same resolution
    /// (domain → tenant → `SMSDriver` row) and instance-default fallback as
    /// [`ServerState::mail_config`].
    pub async fn otp_config(&self, domain: &str) -> Option<crate::config::OTPDTO> {
        let mut tenant = self.storage.tenant_by_domain(domain)?;
        match tenant.sms_driver_row().await {
            Ok(Some(row)) => match crate::driver::otp_config_from_row(&row) {
                Ok(cfg) => Some(cfg),
                Err(e) => {
                    tracing::error!(domain, error = %e, "SMS driver row is invalid");
                    None
                }
            },
            Ok(None) => self.instance_otp.clone(),
            Err(e) => {
                tracing::error!(domain, error = %e, "SMS driver lookup failed");
                None
            }
        }
    }

    /// The admin picker's social-provider presets for a domain.
    pub fn presets_for(&self, domain: &str) -> Vec<crate::config::ProviderPreset> {
        self.presets
            .get(domain)
            .map(|r| r.value().clone())
            .unwrap_or_default()
    }

    pub async fn load_server_config(&self) -> Result<VHostConfig> {
        let mut config = VHostConfig {
            acme: None,
            tls: None,
            http: None,
        };
        for tname in self.storage.all_tenants().await? {
            if let Some(mut tenant) = self.storage.tenants.get_mut(&tname) {
                let tmp = VHostConfig::from_tenant(&mut tenant).await?;
                config = config.merge(&tmp);
            }
        }
        Ok(config)
    }
}

#[cfg(all(test, janux_internal_tests))]
mod tests {
    use super::*;

    /// `pages_dir` is TENANT-level file-based config: the boot map is built
    /// from the seed config — never from the database — and EVERY domain of
    /// the rooted tenant is mapped eagerly (a missing subdir is the normal
    /// state, not an unmapped one).
    #[test]
    fn load_pages_dirs_reads_the_seed_config() {
        let tmp = tempfile::tempdir().unwrap();
        let pages = tmp.path().join("pages");
        std::fs::create_dir(&pages).unwrap();

        let dto: crate::seed::TenantDTO = toml::from_str(&format!(
            r#"
name = "pd-test"
pages_dir = "{}"
domains = [
  {{ id = "with.test", cors = [] }},
  {{ id = "without.test", cors = [] }}
]
"#,
            pages.display()
        ))
        .unwrap();
        let config = JanuxConfig {
            seed: Some(vec![dto]),
            ..JanuxConfig::default()
        };
        let registered = dashmap::DashMap::new();
        let map = load_pages_dirs(&config, &registered);
        assert_eq!(map.len(), 2, "every domain of a rooted tenant is mapped");
        let canonical = std::fs::canonicalize(&pages).unwrap();
        for id in ["with.test", "without.test"] {
            let entry = map.get(id).map(|r| r.value().clone()).expect("mapped");
            assert_eq!(entry.root, canonical, "{id}: root tier");
            assert_eq!(entry.domain, canonical.join(id), "{id}: domain tier");
        }
    }

    /// A tenant WITHOUT a root maps nothing — its domains serve the embedded
    /// frontend (the documented default for file-less tenants).
    #[test]
    fn load_pages_dirs_without_a_root_maps_nothing() {
        let dto: crate::seed::TenantDTO = toml::from_str(
            r#"
name = "no-root"
domains = [{ id = "plain.test", cors = [] }]
"#,
        )
        .unwrap();
        let config = JanuxConfig {
            seed: Some(vec![dto]),
            ..JanuxConfig::default()
        };
        let map = load_pages_dirs(&config, &dashmap::DashMap::new());
        assert!(map.is_empty());
    }

    /// A domain row carrying `acme_email` is an ACME domain: it must land in
    /// the `Acme.domains` set the acceptor's certificate order covers. The
    /// seed path used to collect only the contact address, so the set stayed
    /// empty and `acme_parameter()` was always `None` — the ACME listener
    /// never activated.
    #[tokio::test]
    async fn from_tenant_collects_acme_domains_from_acme_email() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let storage = crate::db::Storage::init(tmp.path())
            .await
            .expect("storage init");
        storage.new_tenant("acme").await.expect("tenant");
        {
            let mut tenant = storage.tenant_by_id("acme").expect("tenant");
            tenant
                .domain_create("plain.test", vec![], None, None, None)
                .await
                .expect("plain domain");
            tenant
                .domain_create(
                    "acme.test",
                    vec![],
                    Some("ops@acme.test".into()),
                    None,
                    None,
                )
                .await
                .expect("acme domain");
        }
        let mut tenant = storage.tenant_by_id("acme").expect("tenant");
        let vhost = VHostConfig::from_tenant(&mut tenant).await.expect("vhost");
        let (domains, emails) = vhost
            .acme_parameter()
            .expect("acme_parameter must be Some for an acme_email domain");
        assert_eq!(domains, vec!["acme.test".to_string()]);
        assert_eq!(emails, vec!["ops@acme.test".to_string()]);
        assert!(
            !domains.contains(&"plain.test".to_string()),
            "a domain without acme_email must not be ordered"
        );
    }

    /// Without any `acme_email` domain the config carries no ACME block, so
    /// the boot picks the plain-TCP / static-TLS acceptor instead.
    #[tokio::test]
    async fn from_tenant_without_acme_email_has_no_acme_parameter() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let storage = crate::db::Storage::init(tmp.path())
            .await
            .expect("storage init");
        storage.new_tenant("no-acme").await.expect("tenant");
        {
            let mut tenant = storage.tenant_by_id("no-acme").expect("tenant");
            tenant
                .domain_create("plain.test", vec![], None, None, None)
                .await
                .expect("domain");
        }
        let mut tenant = storage.tenant_by_id("no-acme").expect("tenant");
        let vhost = VHostConfig::from_tenant(&mut tenant).await.expect("vhost");
        assert!(vhost.acme_parameter().is_none());
    }

    /// Orphan subdirs (a typo, a stray name) WARN but never fail the boot —
    /// janux stays fully usable with any subdir layout (#11(b)) — and the
    /// domains themselves still map. (The fixture uses a name distinguishable
    /// case-insensitively: on macOS dev filesystems a case-variant of
    /// `good.test` cannot even be created as a separate dir — see the
    /// `orphan_subdirs` note in `pages::tests`.)
    #[test]
    fn load_pages_dirs_tolerates_orphan_subdirs() {
        let tmp = tempfile::tempdir().unwrap();
        let pages = tmp.path().join("pages");
        std::fs::create_dir_all(pages.join("good.test")).unwrap();
        std::fs::create_dir_all(pages.join("stray-dir")).unwrap(); // orphan
        std::fs::create_dir_all(pages.join(".git")).unwrap(); // hidden: skipped

        let dto: crate::seed::TenantDTO = toml::from_str(&format!(
            r#"
name = "orphan"
pages_dir = "{}"
domains = [{{ id = "good.test", cors = [] }}]
"#,
            pages.display()
        ))
        .unwrap();
        let config = JanuxConfig {
            seed: Some(vec![dto]),
            ..JanuxConfig::default()
        };
        let map = load_pages_dirs(&config, &dashmap::DashMap::new());
        assert_eq!(map.len(), 1, "boot survives orphan subdirs");
        assert!(map.contains_key("good.test"));

        // Detection itself is a pure function — exact string equality:
        let orphans = crate::pages::orphan_subdirs(&pages, &["good.test".to_string()]);
        assert_eq!(orphans, vec!["stray-dir".to_string()]);
    }

    /// The file-based boot config (session settings, picker presets) is fed
    /// ONLY by the seed config — nothing is stored, and `on_conflict` has no
    /// say in it. Mail/SMS driver config is D2 now: the seed file BOOTSTRAPS
    /// the tenant's driver rows (`TenantDTO::save`), and the lookups resolve
    /// domain → tenant → row. An unknown domain reads as the documented
    /// defaults.
    #[tokio::test]
    async fn create_with_resolves_the_file_based_boot_maps() {
        let _ = crate::crypto::setup_encryption_key(&"0".repeat(64));
        let tmp = tempfile::tempdir().expect("tempdir");
        let mut storage = crate::db::Storage::init(tmp.path())
            .await
            .expect("storage init");
        let dto: crate::seed::TenantDTO = toml::from_str(r#"
name = "boot"
domains = [{ id = "app.boot.test", cors = [], redirect_url = "https://auth.boot.test", cookie_scope = "boot.test" }]

[smtp]
host = "mail.boot.test"
from = "noreply@boot.test"
template = "email-template.html"
verify_url = "https://boot.test/login"

[alisms]
api_key = "k"
api_secret = "s"
template_code = "t"
sign_name = "n"
region_id = "cn-test"
endpoint = "127.0.0.1:9"

[social]
presets = [{ name = "Google", issuer_url = "https://accounts.google.com" }]
"#)
        .expect("dto parses");
        let config = JanuxConfig {
            seed: Some(vec![dto]),
            ..JanuxConfig::default()
        };
        // The production seeding path: `Storage::seed` saves every entry
        // (D2: mail/SMS bootstrap their driver rows) and REBUILDS the
        // router from the database — the same flow main.rs runs.
        let storage = storage.seed(&config).await.expect("seed");
        let state = ServerState::create_with(storage, false, false, &config)
            .await
            .expect("state");

        // Session settings resolve per domain (still file-based).
        let session = state.session_config("app.boot.test");
        assert_eq!(
            session.redirect_url.as_deref(),
            Some("https://auth.boot.test")
        );
        assert_eq!(session.cookie_scope.as_deref(), Some("boot.test"));
        // The mail backend resolves from the BOOTSTRAPPED DB row (D2).
        let mail = state.mail_config("app.boot.test").await.expect("mail config");
        assert_eq!(mail.smtp.as_ref().expect("smtp").host, "mail.boot.test");
        // The SMS config resolves from the bootstrapped row too.
        assert_eq!(
            state.otp_config("app.boot.test").await.expect("otp").api_key,
            "k"
        );
        // The picker presets resolve.
        let presets = state.presets_for("app.boot.test");
        assert_eq!(presets.len(), 1);
        assert_eq!(presets[0].name, "Google");

        // An unknown domain reads as the defaults.
        assert!(state.mail_config("other.test").await.is_none());
        assert!(state.otp_config("other.test").await.is_none());
        assert!(state.presets_for("other.test").is_empty());
        let none = state.session_config("other.test");
        assert!(none.redirect_url.is_none() && none.cookie_scope.is_none());
    }

    /// A malformed `cookie_scope` fails the boot unconditionally — the
    /// validation is fail-closed config checking, not a conflict decision,
    /// so it applies to file-based config exactly as it did to the store.
    #[tokio::test]
    async fn create_with_rejects_a_malformed_cookie_scope() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let storage = crate::db::Storage::init(tmp.path())
            .await
            .expect("storage init");
        let dto: crate::seed::TenantDTO = toml::from_str(
            r#"
name = "bad"
domains = [{ id = "bad.test", cors = [], cookie_scope = "-bad.scope" }]
"#,
        )
        .expect("dto parses");
        let config = JanuxConfig {
            seed: Some(vec![dto]),
            ..JanuxConfig::default()
        };
        match ServerState::create_with(storage, false, false, &config).await {
            Ok(_) => panic!("a malformed scope must fail the boot"),
            Err(e) => assert!(e.to_string().contains("cookie_scope"), "{e:#}"),
        }
    }

    /// D3 boot validation: a zonemail config referencing a LABELLED key must
    /// find a live, `mail-write`-carrying key in the tenant — missing,
    /// revoked, and role-gap each fail the boot LOUDLY, and `api_token` +
    /// `api_key_label` together is a config contradiction. Expiry is NOT
    /// checked at boot (rotation is lazy, at first send).
    #[tokio::test]
    async fn create_with_validates_zonemail_labelled_keys() {
        // Registry tokens are encrypted at rest; the process-wide key is
        // first-call-wins across test envs.
        let _ = crate::crypto::setup_encryption_key(&"0".repeat(64));

        /// Seed the tenant with the given `[[api_keys]]` block and a zonemail
        /// mail config referencing label "mailer" (plus optional extra
        /// zonemail fields), and hand back everything `create_with` needs.
        async fn seeded(
            api_keys_block: &str,
            zonemail_extra: &str,
        ) -> (crate::db::Storage, tempfile::TempDir, JanuxConfig) {
            let tmp = tempfile::tempdir().expect("tempdir");
            let mut storage = crate::db::Storage::init(tmp.path())
                .await
                .expect("storage init");
            let raw = format!(
                r#"
name = "zboot"
domains = [{{ id = "z.boot.test", cors = [] }}]
roles = ["root", "mail-write"]
policies = []
users = [{{ external_id = "root", active = true, roles = ["root", "mail-write"] }}]
{api_keys_block}
[zonemail]
base_url = "http://zonemail.test"
from = "noreply@z.boot.test"
template = "email-template.html"
verify_url = "https://z.boot.test/login"
api_key_label = "mailer"
{zonemail_extra}
"#
            );
            let dto: crate::seed::TenantDTO = toml::from_str(&raw).expect("dto parses");
            dto.save(&mut storage, OnConflict::Warning, true)
                .await
                .expect("seed");
            let config = JanuxConfig {
                seed: Some(vec![dto]),
                ..JanuxConfig::default()
            };
            (storage, tmp, config)
        }

        let good_keys = "\n[[api_keys]]\nuser = \"root\"\nissuer = \"http://z.boot.test\"\nlabel = \"mailer\"\nroles = [\"mail-write\"]\n";
        let no_role_keys = "\n[[api_keys]]\nuser = \"root\"\nissuer = \"http://z.boot.test\"\nlabel = \"mailer\"\nroles = [\"root\"]\n";

        // Happy path: a live key carrying the required role boots.
        {
            let (storage, _tmp, config) = seeded(good_keys, "").await;
            ServerState::create_with(storage, false, false, &config)
                .await
                .expect("a live labelled key boots");
        }
        // Missing label: loud failure.
        {
            let (storage, _tmp, config) = seeded("", "").await;
            match ServerState::create_with(storage, false, false, &config).await {
                Ok(_) => panic!("a missing label must fail the boot"),
                Err(e) => assert!(e.to_string().contains("no API key row"), "{e:#}"),
            }
        }
        // Revoked: loud failure — never revived at boot (Q3).
        {
            let (storage, _tmp, config) = seeded(good_keys, "").await;
            {
                let mut tenant = storage.tenant_by_id("zboot").expect("tenant");
                let root = tenant.user("root").await.expect("root");
                let page = tenant
                    .api_keys_page(root.id, "z.boot.test", 10, 0)
                    .await
                    .expect("page");
                assert_eq!(page.items.len(), 1);
                assert!(
                    tenant
                        .revoke_api_key(root.id, page.items[0].id)
                        .await
                        .expect("revoke"),
                    "revoking the seeded key must succeed"
                );
            }
            match ServerState::create_with(storage, false, false, &config).await {
                Ok(_) => panic!("a revoked label must fail the boot"),
                Err(e) => assert!(e.to_string().contains("REVOKED"), "{e:#}"),
            }
        }
        // Role gap: loud failure — the backend could never authorize sends.
        {
            let (storage, _tmp, config) = seeded(no_role_keys, "").await;
            match ServerState::create_with(storage, false, false, &config).await {
                Ok(_) => panic!("a role gap must fail the boot"),
                Err(e) => assert!(e.to_string().contains("lacks the required role"), "{e:#}"),
            }
        }
        // Mutual exclusion: `api_token` + `api_key_label` is a contradiction —
        // D2's seed bootstrap validates through the same boundary as admin
        // mutations, so it fails loudly AT SEED TIME, before any boot map is
        // built.
        {
            let tmp = tempfile::tempdir().expect("tempdir");
            let mut storage = crate::db::Storage::init(tmp.path())
                .await
                .expect("storage init");
            let raw = r#"
name = "zboot"
domains = [{ id = "z.boot.test", cors = [] }]
roles = ["root", "mail-write"]
policies = []
users = [{ external_id = "root", active = true, roles = ["root", "mail-write"] }]

[zonemail]
base_url = "http://zonemail.test"
from = "noreply@z.boot.test"
template = "email-template.html"
verify_url = "https://z.boot.test/login"
api_key_label = "mailer"
api_token = "pasted-token"
"#;
            let dto: crate::seed::TenantDTO = toml::from_str(raw).expect("dto parses");
            let err = dto
                .save(&mut storage, OnConflict::Warning, true)
                .await
                .expect_err("both credential fields must fail the seed");
            assert!(
                err.to_string().contains("mutually exclusive"),
                "{err:#}"
            );
        }
    }

    #[test]
    fn debug_is_opt_in_and_explicit_true_still_wins() {
        // P2-15: `debug` defaults to `false` — production is the undeclared
        // safe default: a deployment that never mentions `debug` gets no rich
        // 401/403 reasons, the example-key FATAL, and the flag coercions. Local
        // development opts in explicitly (`debug = true`).
        let dir = tempfile::tempdir().unwrap();
        let plain_path = dir.path().join("plain.toml");
        std::fs::write(
            &plain_path,
            "database_url = \"turso:/tmp/x/janux.db\"\nencryption_key = \"k\"\n\n[bind]\naddress = \"127.0.0.1\"\nport = 8080\n",
        )
        .unwrap();
        let plain = plain_path.with_extension("").to_string_lossy().to_string();
        let config = JanuxConfig::load_from(&plain).unwrap();
        assert!(!config.debug, "debug defaults to false — the production posture");

        let explicit_path = dir.path().join("explicit.toml");
        std::fs::write(
            &explicit_path,
            "database_url = \"turso:/tmp/x/janux.db\"\nencryption_key = \"k\"\ndebug = true\n\n[bind]\naddress = \"127.0.0.1\"\nport = 8080\n",
        )
        .unwrap();
        let explicit = explicit_path.with_extension("").to_string_lossy().to_string();
        let config = JanuxConfig::load_from(&explicit).unwrap();
        assert!(config.debug, "an explicit debug = true wins");
    }

    /// M-9: the captcha default for NEW tenants is ON unless the config
    /// opts out — a captcha an operator never flips is no captcha at all
    /// (toll fraud is the #1 cost attack on self-hosters).
    #[test]
    fn captcha_default_is_on_unless_opted_out() {
        let dir = tempfile::tempdir().unwrap();
        let default_path = dir.path().join("default.toml");
        std::fs::write(
            &default_path,
            "database_url = \"turso:/tmp/x/janux.db\"\nencryption_key = \"k\"\n\n[bind]\naddress = \"127.0.0.1\"\nport = 8080\n",
        )
        .unwrap();
        let default_p = default_path.with_extension("").to_string_lossy().to_string();
        let config = JanuxConfig::load_from(&default_p).unwrap();
        assert!(
            config.captcha_default_enabled,
            "captcha must be ON by default for new tenants"
        );

        let optout_path = dir.path().join("optout.toml");
        std::fs::write(
            &optout_path,
            "database_url = \"turso:/tmp/x/janux.db\"\nencryption_key = \"k\"\ncaptcha_default_enabled = false\n\n[bind]\naddress = \"127.0.0.1\"\nport = 8080\n",
        )
        .unwrap();
        let optout = optout_path.with_extension("").to_string_lossy().to_string();
        let config = JanuxConfig::load_from(&optout).unwrap();
        assert!(
            !config.captcha_default_enabled,
            "an explicit opt-out must be respected"
        );
    }

    /// The config file is REQUIRED: a missing path is a hard parse error,
    /// never a silent empty config (a typo or a missing bind mount must
    /// surface at boot).
    #[test]
    fn missing_config_file_is_a_hard_error() {
        let dir = tempfile::tempdir().unwrap();
        let missing = dir
            .path()
            .join("does-not-exist.toml")
            .to_string_lossy()
            .to_string();
        assert!(
            JanuxConfig::load_from(&missing).is_err(),
            "a missing config file must fail the load"
        );
    }

    /// The platform-level `on_conflict` parses with the same enum as the
    /// per-tenant flag, defaults to `warning` when absent, and rejects an
    /// unknown value at config-parse time.
    #[test]
    fn platform_on_conflict_parses_and_defaults_to_warning() {
        let bind = "[bind]\naddress = \"127.0.0.1\"\nport = 8080\n";
        let cfg: JanuxConfig =
            toml::from_str(&format!("database_url = \"turso:/tmp/janux-oc/janux.db\"\n{bind}")).unwrap();
        assert_eq!(cfg.on_conflict, OnConflict::Warning, "absent = warning");
        let cfg: JanuxConfig = toml::from_str(&format!(
            "database_url = \"turso:/tmp/janux-oc/janux.db\"\non_conflict = \"update\"\n{bind}"
        ))
        .unwrap();
        assert_eq!(cfg.on_conflict, OnConflict::Update);
        let bad = toml::from_str::<JanuxConfig>(&format!(
            "database_url = \"turso:/tmp/janux-oc/janux.db\"\non_conflict = \"upsert\"\n{bind}"
        ));
        assert!(bad.is_err(), "an unknown value must fail the config parse");
    }

    /// P2-15 × debug equivalence: the example key is FATAL in production mode
    /// (debug = false), WARN with debug = true, irrelevant for any other key.
    #[test]
    fn example_key_gate_keys_off_debug() {
        let bind = "[bind]\naddress = \"127.0.0.1\"\nport = 8080\n";
        let mk = |key: &str, debug: &str| -> JanuxConfig {
            toml::from_str(&format!(
                "database_url = \"turso:/tmp/x/janux.db\"\nencryption_key = \"{key}\"\ndebug = {debug}\n{bind}"
            ))
            .unwrap()
        };
        assert_eq!(
            mk(EXAMPLE_ENCRYPTION_KEY, "false").example_key_gate(),
            ExampleKeyGate::Fatal
        );
        assert_eq!(
            mk(EXAMPLE_ENCRYPTION_KEY, "true").example_key_gate(),
            ExampleKeyGate::Warn
        );
        assert_eq!(
            mk(
                "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789",
                "false"
            )
            .example_key_gate(),
            ExampleKeyGate::Ok
        );
    }

    /// (effective, coerced): the test-harness knob is forced OFF in production.
    #[test]
    fn disable_rate_limits_coerces_off_in_production() {
        let bind = "[bind]\naddress = \"127.0.0.1\"\nport = 8080\n";
        let mk = |v: bool, debug: bool| -> JanuxConfig {
            toml::from_str(&format!(
                "database_url = \"turso:/tmp/x/janux.db\"\ndisable_rate_limits = {v}\ndebug = {debug}\n\n{bind}"
            ))
            .unwrap()
        };
        assert_eq!(mk(true, false).effective_disable_rate_limits(), (false, true));
        assert_eq!(mk(true, true).effective_disable_rate_limits(), (true, false));
        assert_eq!(mk(false, false).effective_disable_rate_limits(), (false, false));
    }
}
