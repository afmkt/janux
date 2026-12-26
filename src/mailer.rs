//! Mail delivery backends (G-mailer).
//!
//! The email factor ships its ceremony email through one of three pluggable
//! backends, selected by [`build_mailer`]:
//!
//! * **Resend** — the existing SaaS API (`api.resend.com`), the zero-config
//!   hosted path.
//! * **Zonemail** — a self-hosted DNS+SMTP stack
//!   (github.com/afmkt/zonemail); Janux POSTs `/{base_url}/mail`, which
//!   enqueues a durable delivery job — the fast, non-blocking path.
//! * **SMTP relay** — a built-in fallback that hands the message to an
//!   operator-configured `host:port` (optionally authenticated), never to a
//!   recipient's MX.
//!
//! Every backend delivers the *same* rendered email, so the ceremony, the
//! link, and the UI are backend-agnostic — adding a backend is a `Mailer`
//! impl plus config, not a new ceremony.
//!
//! The `Mailer` trait boxes its future so it can be held as `Box<dyn Mailer>`
//! across the tenant-guard drop in the two-phase ceremony (H6) — `async fn`
//! in a trait is not yet `dyn`-compatible.

use crate::config::{ResendDTO, SmtpRelayDTO, SmtpTls, ZonemailDTO};
use resend_rs::types::CreateEmailBaseOptions;
use resend_rs::*;

/// A boxed, `Send` ceremony-send future — the object-safe form of
/// `async fn send` (which is not yet `dyn`-compatible).
type SendFuture<'a> = std::pin::Pin<Box<dyn Future<Output = anyhow::Result<()>> + Send + 'a>>;

/// The backend-agnostic fields shared by every mailer: the sending address,
/// the Tera template for the body, and the verify URL the magic link points
/// at. The ceremony renders the body from `from`+`template` and the link from
/// `verify_url`, then hands the result to whichever backend is selected.
///
/// `verify_url` defines the magic link's landing PATH; its ORIGIN
/// (scheme/host/port) is replaced with the requesting host's issuer before
/// the link is built, because the ceremony is domain-bound (token cache key,
/// `iss` claim, signing key and session cookie are all scoped to the host
/// the auth request came from). One `verify_url` therefore serves every
/// registered domain of an instance.
#[derive(Debug, Clone)]
pub struct MailCommon {
    pub from: String,
    pub template: String,
    pub verify_url: String,
}

/// A mail delivery backend. One impl per transport; the ceremony never names a
/// backend — [`build_mailer`] does.
pub trait Mailer: Send + Sync {
    /// The shared render fields (`from`/`template`/`verify_url`).
    fn common(&self) -> &MailCommon;
    /// Deliver a rendered email to `to`.
    fn send<'a>(&'a self, to: &'a str, subject: &'a str, html: &'a str) -> SendFuture<'a>;
}

/// The Resend SaaS backend — the historical default.
pub struct ResendMailer {
    common: MailCommon,
    api_key: String,
    base_url: Option<String>,
}

impl Mailer for ResendMailer {
    fn common(&self) -> &MailCommon {
        &self.common
    }
    fn send<'a>(&'a self, to: &'a str, subject: &'a str, html: &'a str) -> SendFuture<'a> {
        Box::pin(async move {
            // An optional base_url override of the official Resend endpoint — a
            // proxy in production, a mock server in tests. H6: both branches run
            // on the bounded-timeout shared client, so a hung Resend (or proxy)
            // peer cannot pin the caller for the network's entire lifetime.
            let http = crate::utils::outbound_http_client();
            let resend = match self.base_url.as_deref() {
                Some(url) => {
                    let cfg = resend_rs::ConfigBuilder::new(self.api_key.as_str())
                        .base_url(url.parse()?)
                        .client(http)
                        .build();
                    Resend::with_config(cfg)
                }
                None => {
                    let cfg = resend_rs::ConfigBuilder::new(self.api_key.as_str())
                        .client(http)
                        .build();
                    Resend::with_config(cfg)
                }
            };
            let email = CreateEmailBaseOptions::new(self.common.from.clone(), vec![to], subject)
                .with_html(html);
            let response = resend.emails.send(email).await;
            // Surface the Resend-side reason (status + body) in the console — the
            // failure is otherwise swallowed downstream into a bare "Fail to send
            // email", leaving nothing to act on.
            if let Err(e) = &response {
                tracing::error!(
                    from = %self.common.from,
                    to,
                    error = %format!("{e:#}"),
                    "Magic-link email failed to send via Resend"
                );
            }
            if let Err(e) = response {
                return Err(anyhow::anyhow!(describe_resend_error(&e)));
            }
            Ok(())
        })
    }
}

/// The Zonemail self-hosted backend. Janux POSTs `/{base_url}/mail` (Zonemail
/// enqueues a durable delivery job — the fast, non-blocking path). Its wire
/// contract is janux's own `{ ok, data }` envelope, so a `false`/error status
/// carries the `detail`.
pub struct ZonemailMailer {
    common: MailCommon,
    base_url: String,
    api_token: Option<String>,
}

impl ZonemailMailer {
    /// ONE `POST /mail` attempt, classified for the D5 ladder. Transport and
    /// parse failures surface directly — a network fault is not repairable
    /// by provisioning.
    async fn attempt_send(
        &self,
        to: &str,
        subject: &str,
        html: &str,
    ) -> Result<crate::zonemail::SendOutcome, anyhow::Error> {
        let url = format!("{}/mail", self.base_url.trim_end_matches('/'));
        let mut builder = crate::utils::outbound_http_client()
            .post(url.as_str())
            .json(&serde_json::json!({
                "from": &self.common.from,
                "to": [to],
                "subject": subject,
                "body": html,
                "content_type": "text/html",
            }));
        if let Some(token) = &self.api_token {
            builder = builder.header("Authorization", format!("Bearer {token}"));
        }
        let res = builder.send().await?;
        let status = res.status().as_u16();
        let text = res.text().await.unwrap_or_default();
        // Zonemail speaks janux's `{ ok, data }` envelope (or an ApiProblem
        // `{ status, type, detail }`); a non-JSON body rides along as the
        // detail so nothing is lost when surfacing.
        let mut parsed = serde_json::from_str::<serde_json::Value>(&text).unwrap_or_default();
        if parsed.is_null() && !text.is_empty() {
            parsed = serde_json::json!({ "detail": text });
        }
        Ok(crate::zonemail::classify_mail_response(status, &parsed))
    }
}

impl Mailer for ZonemailMailer {
    fn common(&self) -> &MailCommon {
        &self.common
    }
    /// The send, riding the D5 lazy-provisioning ladder: a 409
    /// (sender-not-provisioned) or 403 (domain-not-verified) rejection is
    /// repaired INLINE — provision the domain/records/mailbox, run the
    /// verify loop — and the send retried, bounded by
    /// `crate::zonemail::MAX_LADDER_ATTEMPTS`. Every other outcome surfaces
    /// exactly as before (the envelope rejection or the failure detail). The
    /// sender provisioned is this mailer's own `from` — concrete by send
    /// time (the Q1 `{domain}` template is derived before the mailer is
    /// built).
    fn send<'a>(&'a self, to: &'a str, subject: &'a str, html: &'a str) -> SendFuture<'a> {
        Box::pin(async move {
            let provisioner =
                crate::zonemail::Provisioner::new(&self.base_url, self.api_token.as_deref());
            let mut attempts = 0u32;
            loop {
                match self.attempt_send(to, subject, html).await? {
                    crate::zonemail::SendOutcome::Delivered => return Ok(()),
                    crate::zonemail::SendOutcome::Failed(msg) => {
                        return Err(anyhow::anyhow!("{msg}"));
                    }
                    outcome => {
                        attempts += 1;
                        if attempts > crate::zonemail::MAX_LADDER_ATTEMPTS {
                            return Err(anyhow::anyhow!(
                                "[Zonemail] the provisioning ladder did not converge after \
                                 {} attempts for sender '{}' — giving up loudly; check the \
                                 zonemail details above",
                                attempts - 1,
                                self.common.from
                            ));
                        }
                        let repair = match outcome {
                            crate::zonemail::SendOutcome::SenderNotProvisioned => {
                                provisioner.ensure_sender(&self.common.from).await
                            }
                            _ => {
                                let (_, domain) = crate::zonemail::split_sender(&self.common.from)
                                    .map_err(|e| anyhow::anyhow!("{e}"))?;
                                provisioner.ensure_verified(domain).await
                            }
                        };
                        repair.map_err(|e| anyhow::anyhow!("[Zonemail] {e}"))?;
                    }
                }
            }
        })
    }
}

/// The built-in SMTP relay fallback (via `lettre`). Hands the message to an
/// operator-configured `host:port` (optionally authenticated, STARTTLS by
/// default) — never to a recipient's MX. Delivery reputation / MX resolution
/// belong to a Zonemail instance, not to an auth server, so this is the
/// lowest-friction option for a relay you control.
pub struct SmtpRelayMailer {
    common: MailCommon,
    host: String,
    port: u16,
    tls: SmtpTls,
    insecure: bool,
    user: Option<String>,
    password: Option<String>,
}

impl Mailer for SmtpRelayMailer {
    fn common(&self) -> &MailCommon {
        &self.common
    }
    fn send<'a>(&'a self, to: &'a str, subject: &'a str, html: &'a str) -> SendFuture<'a> {
        Box::pin(async move {
            use lettre::message::header::ContentType;
            use lettre::transport::AsyncTransport;
            use lettre::transport::smtp::AsyncSmtpTransport;
            use lettre::transport::smtp::authentication::Credentials;
            use lettre::transport::smtp::client::{Tls, TlsParameters};
            use lettre::{Message, Tokio1Executor};

            // `builder_dangerous` skips DNS resolution so the operator's
            // `host:port` is used verbatim — a relay address, not an MX lookup.
            let tls_params = TlsParameters::builder(self.host.clone())
                .dangerous_accept_invalid_certs(self.insecure)
                .build()
                .map_err(|e| anyhow::anyhow!("[SMTP] tls: {e}"))?;
            let base = AsyncSmtpTransport::<Tokio1Executor>::builder_dangerous(self.host.as_str())
                .port(self.port);
            let builder = match self.tls {
                SmtpTls::Plain => base.tls(Tls::None),
                SmtpTls::Opportunistic => base.tls(Tls::Opportunistic(tls_params)),
                SmtpTls::Required => base.tls(Tls::Required(tls_params)),
                SmtpTls::Implicit => base.tls(Tls::Wrapper(tls_params)),
            };
            let builder = if let (Some(user), Some(password)) =
                (self.user.as_deref(), self.password.as_deref())
            {
                builder.credentials(Credentials::new(user.to_string(), password.to_string()))
            } else {
                builder
            };
            let transport = builder.build();
            let message = Message::builder()
                .from(
                    self.common
                        .from
                        .parse()
                        .map_err(|e| anyhow::anyhow!("[SMTP] from: {e}"))?,
                )
                .to(to.parse().map_err(|e| anyhow::anyhow!("[SMTP] to: {e}"))?)
                .subject(subject)
                .header(ContentType::TEXT_HTML)
                .body(html.to_string())
                .map_err(|e| anyhow::anyhow!("[SMTP] build: {e}"))?;
            transport
                .send(message)
                .await
                .map_err(|e| anyhow::anyhow!("[SMTP] send: {e}"))?;
            Ok(())
        })
    }
}

/// The verb a labelled zonemail key must carry (D3 boot validation): Zonemail's
/// send surface is gated on `mail-write`, so a key without it could never send.
pub const ZONEMAIL_MAIL_ROLE: &str = "mail-write";

/// The resolved mail-backend configuration for one domain, assembled at boot
/// from the seed file. Mail backends are file-based configuration: nothing
/// about them is stored in the database, and `on_conflict` does not apply —
/// edit janux.toml and restart. `forced` mirrors `mail.backend` (None = the
/// first *configured* backend wins in the order resend → zonemail → smtp).
#[derive(Debug, Clone)]
pub struct TenantMailConfig {
    pub forced: Option<String>,
    pub resend: Option<ResendDTO>,
    pub zonemail: Option<ZonemailDTO>,
    pub smtp: Option<SmtpRelayDTO>,
}

/// Which backend the config resolves to — `"resend"` / `"zonemail"` /
/// `"smtp"` — or `None` when no backend is configured (the email factor is
/// then unavailable). `mail.backend` (`forced`) pins one backend; otherwise
/// the first *configured* backend wins in the order
/// `resend → zonemail → smtp`. Shared by [`build_mailer`] (construction) and
/// the D3 label machinery (boot validation and send-time resolution gate on
/// `Some("zonemail")` alone).
pub fn selected_backend(cfg: &TenantMailConfig) -> Option<&'static str> {
    let backend = cfg.forced.as_deref().map(str::to_ascii_lowercase);
    let order: Vec<&str> = match backend.as_deref() {
        Some(b) => vec![b],
        None => vec!["resend", "zonemail", "smtp"],
    };
    for name in order {
        let configured = match name {
            "resend" => cfg.resend.is_some(),
            "zonemail" => cfg.zonemail.is_some(),
            "smtp" => cfg.smtp.is_some(),
            other => {
                tracing::warn!(mail_backend = %other, "unknown mail.backend - skipping");
                false
            }
        };
        if configured {
            return match name {
                "resend" => Some("resend"),
                "zonemail" => Some("zonemail"),
                _ => Some("smtp"),
            };
        }
    }
    None
}

/// Select a mail backend from the boot-resolved config and build it. See
/// [`selected_backend`] for the selection rule.
pub fn build_mailer(cfg: &TenantMailConfig) -> Option<Box<dyn Mailer>> {
    match selected_backend(cfg)? {
        "resend" => {
            let dto = cfg.resend.as_ref()?;
            Some(Box::new(ResendMailer {
                common: MailCommon {
                    from: dto.from.clone(),
                    template: dto.template.clone(),
                    verify_url: dto.verify_url.clone(),
                },
                api_key: dto.resend_key.clone(),
                base_url: dto.base_url.clone(),
            }))
        }
        "zonemail" => {
            let dto = cfg.zonemail.as_ref()?;
            Some(Box::new(ZonemailMailer {
                common: MailCommon {
                    from: dto.from.clone(),
                    template: dto.template.clone(),
                    verify_url: dto.verify_url.clone(),
                },
                base_url: dto.base_url.clone(),
                api_token: dto.api_token.clone(),
            }))
        }
        _ => {
            let dto = cfg.smtp.as_ref()?;
            Some(Box::new(SmtpRelayMailer {
                common: MailCommon {
                    from: dto.from.clone(),
                    template: dto.template.clone(),
                    verify_url: dto.verify_url.clone(),
                },
                host: dto.host.clone(),
                port: dto.port,
                tls: dto.tls,
                insecure: dto.insecure,
                user: dto.user.clone(),
                password: dto.password.clone(),
            }))
        }
    }
}

/// Q1: the driver config's `from` may be a SENDER TEMPLATE — `{domain}` is
/// replaced with the requesting domain at ceremony time, so
/// `noreply@{domain}` is the zero-config per-tenant sender (a tenant-chosen
/// sender later rides a nullable override column, no schema pain). Configs
/// without the placeholder pass through unchanged; derivation is idempotent
/// (a derived address carries no placeholder left).
pub fn derive_sender_template(cfg: &mut TenantMailConfig, domain: &str) {
    let derive = |from: &str| from.replace("{domain}", domain);
    match selected_backend(cfg) {
        Some("resend") => {
            if let Some(d) = cfg.resend.as_mut() {
                d.from = derive(&d.from);
            }
        }
        Some("zonemail") => {
            if let Some(d) = cfg.zonemail.as_mut() {
                d.from = derive(&d.from);
            }
        }
        Some("smtp") => {
            if let Some(d) = cfg.smtp.as_mut() {
                d.from = derive(&d.from);
            }
        }
        _ => {}
    }
}

/// The ceremony-side preparation of a mail config, returning what to build
/// the mailer from:
///
/// - `None` config → `None` (no backend configured).
/// - The `{domain}` sender template is derived for `domain` (Q1) — every
///   backend, before construction.
/// - D3: a zonemail config WITH `api_key_label` resolves the label through
///   the tenant's registry ([`Tenant::resolve_labelled_token`]: live →
///   token, expired → rotate IN PLACE, revoked/missing/owner-gone → `Err`)
///   and stamps the resolved token into the config. The token never leaves
///   this path — it is stamped into the mailer, never logged or returned to
///   a caller that could show it. Any other backend (or zonemail with a
///   static `api_token` / no label) passes through unchanged.
///
/// `Err` = the ceremony must fail LOUDLY: a mailer with a dead credential
/// must not silently degrade into "email sent, nobody got it".
pub async fn prepare_mail_config(
    tenant: &mut crate::db::Tenant,
    cfg: Option<&TenantMailConfig>,
    domain: &str,
) -> Result<Option<TenantMailConfig>, String> {
    let Some(cfg) = cfg else { return Ok(None) };
    let mut cfg = cfg.clone();
    derive_sender_template(&mut cfg, domain);
    if selected_backend(&cfg) != Some("zonemail") {
        return Ok(Some(cfg));
    }
    let Some(label) = cfg.zonemail.as_ref().and_then(|z| z.api_key_label.as_deref()) else {
        return Ok(Some(cfg));
    };
    let token = tenant.resolve_labelled_token(label).await?;
    cfg.zonemail
        .as_mut()
        .expect("zonemail selected implies a zonemail config")
        .api_token = Some(token);
    Ok(Some(cfg))
}

/// Map a `resend-rs` error to a single message that leads with an actionable
/// hint but keeps the raw Resend response (status + name + body) intact, so
/// email failures are both *diagnosable* and never silently collapsed to a
/// bare "Fail to send email".
fn describe_resend_error(err: &resend_rs::Error) -> String {
    match err {
        resend_rs::Error::Resend(resp) => {
            let hint = match resp.status_code {
                401 => "Invalid or revoked Resend API key - check `resend_key` in your seed/config",
                403 => {
                    "Resend refused the send - the `from` domain is usually not verified or not \
                     authorized on your Resend account"
                }
                400 | 422 => {
                    "Resend rejected the request - check `from`/`to` and your account mode (test \
                   mode only delivers to test@resend.dev)"
                }
                429 => "Resend rate limit exceeded - send less often or check your plan",
                500..=599 => "Resend-side error - resend.com may be degraded; try again shortly",
                other => return format!("Resend HTTP {other}: {}", resp.message),
            };
            if resp.message.trim().is_empty() {
                format!("{hint} (HTTP {} {})", resp.status_code, resp.name)
            } else {
                format!(
                    "{hint} (HTTP {} {}): {}",
                    resp.status_code, resp.name, resp.message,
                )
            }
        }
        resend_rs::Error::Http(req_err) => format!(
            "Could not reach Resend - check outbound network / `resend.base_url`: {req_err}"
        ),
        resend_rs::Error::RateLimit {
            ratelimit_limit,
            ratelimit_reset,
            ..
        } => {
            let limit = ratelimit_limit
                .map(|n| n.to_string())
                .unwrap_or_else(|| "?".to_string());
            let seconds = ratelimit_reset
                .map(|n| n.to_string())
                .unwrap_or_else(|| "?".to_string());
            format!("Resend rate limit exceeded - {limit} requests / {seconds}s")
        }
        resend_rs::Error::Parse { message, .. } => {
            format!("Resend returned an unparseable response: {message}")
        }
        resend_rs::Error::Other(msg) => msg.clone(),
    }
}

#[cfg(all(test, janux_internal_tests))]
mod tests {
    use super::*;

    /// regression: a failed Resend send must surface an *actionable* hint and
    /// the *raw* Resend response (status + name + body), not just the bare
    /// "Fail to send email". This is the unverified-`from`-domain case.
    #[test]
    fn describe_resend_error_keeps_hint_and_raw_body() {
        use resend_rs::types::ErrorResponse;
        let err = resend_rs::Error::Resend(ErrorResponse {
            status_code: 403,
            message: "The gmail.com domain is not verified. Please, add and verify your domain."
                .to_string(),
            name: "validation_error".to_string(),
        });

        let msg = describe_resend_error(&err);
        // actionable: points at the likely cause
        assert!(
            msg.contains("not verified"),
            "actionable hint missing from: {msg}"
        );
        // raw: the actual Resend status + name + body are preserved
        assert!(msg.contains("HTTP 403"), "status missing from: {msg}");
        assert!(
            msg.contains("validation_error"),
            "resend 'name' missing from: {msg}"
        );
        assert!(
            msg.contains("gmail.com domain is not verified"),
            "resend body missing from: {msg}"
        );
    }

    #[test]
    fn describe_resend_error_maps_401_to_key_hint() {
        use resend_rs::types::ErrorResponse;
        let err = resend_rs::Error::Resend(ErrorResponse {
            status_code: 401,
            message: "API key is invalid".to_string(),
            name: "invalid_api_key".to_string(),
        });
        let msg = describe_resend_error(&err);
        assert!(msg.contains("API key"), "401 hint missing from: {msg}");
        assert!(
            msg.contains("API key is invalid"),
            "raw body missing from: {msg}"
        );
    }

    #[test]
    fn smtp_tls_round_trips_through_serde_and_display() {
        // The production path is serde (the `tls = "..."` field of
        // `[seed.smtp]`, lowercase-renamed on the enum) — not a hand-rolled
        // parser.
        for s in ["plain", "opportunistic", "required", "implicit"] {
            let dto: crate::config::SmtpRelayDTO = toml::from_str(&format!(
                "host = \"h\"\nfrom = \"f\"\ntemplate = \"t\"\nverify_url = \"u\"\ntls = \"{s}\""
            ))
            .expect("dto parses");
            assert_eq!(dto.tls.to_string(), s);
        }
        assert!(
            toml::from_str::<crate::config::SmtpRelayDTO>(
                "host = \"h\"\nfrom = \"f\"\ntemplate = \"t\"\nverify_url = \"u\"\ntls = \"bogus\""
            )
            .is_err(),
            "unknown tls mode is rejected"
        );
        // The secure default: a self-hoster that omits `tls` gets STARTTLS,
        // never clear text.
        assert_eq!(SmtpTls::default(), SmtpTls::Required);
    }

    /// A minimal HTTP server that replies with a fixed JSON body — stands in
    /// for a Zonemail `/mail` endpoint in tests. Returns the base URL and a
    /// buffer the test inspects to assert the request shape.
    async fn spawn_mock(body: &str) -> (String, std::sync::Arc<std::sync::Mutex<Vec<Vec<u8>>>>) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind mock");
        let addr = listener.local_addr().expect("mock addr");
        let body = std::sync::Arc::new(body.to_string());
        let captured = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let captured_tx = captured.clone();
        tokio::spawn(async move {
            use tokio::io::{AsyncReadExt, AsyncWriteExt};
            loop {
                let (mut sock, _) = match listener.accept().await {
                    Ok(s) => s,
                    Err(_) => break,
                };
                let body = body.clone();
                let captured = captured_tx.clone();
                tokio::spawn(async move {
                    let mut buf = Vec::new();
                    let mut chunk = [0u8; 4096];
                    loop {
                        let n = sock.read(&mut chunk).await.unwrap_or(0);
                        if n == 0 {
                            break;
                        }
                        buf.extend_from_slice(&chunk[..n]);
                        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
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
                    {
                        let mut guard = captured.lock().expect("mock capture lock");
                        guard.push(buf.clone());
                    }
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        body.len(),
                        body
                    );
                    let _ = sock.write_all(resp.as_bytes()).await;
                    let _ = sock.shutdown().await;
                });
            }
        });
        (format!("http://{addr}"), captured)
    }

    fn zonemail(base_url: &str) -> ZonemailMailer {
        ZonemailMailer {
            common: MailCommon {
                from: "noreply@example.com".to_string(),
                template: "email-template.html".to_string(),
                verify_url: "http://localhost/login".to_string(),
            },
            base_url: base_url.to_string(),
            api_token: None,
        }
    }

    /// Zonemail accepts its `{ ok: true }` envelope — the send succeeds.
    #[tokio::test]
    async fn zonemail_send_accepts_ok_envelope() {
        let (base, _captured) = spawn_mock(r#"{"ok":true}"#).await;
        let mailer = zonemail(&base);
        mailer
            .send("to@example.com", "hi", "<p>body</p>")
            .await
            .expect("ok envelope should succeed");
    }

    /// A Zonemail `{ ok: false, detail }` rejection must surface the detail —
    /// the ceremony turns it into an actionable failure, not a silent drop.
    #[tokio::test]
    async fn zonemail_send_surfaces_rejection_detail() {
        let (base, _captured) = spawn_mock(r#"{"ok":false,"detail":"quota exceeded"}"#).await;
        let mailer = zonemail(&base);
        let err = mailer
            .send("to@example.com", "hi", "<p>body</p>")
            .await
            .unwrap_err();
        assert!(
            err.to_string().contains("quota exceeded"),
            "the rejection detail must surface: {err}"
        );
    }

    /// Zonemail's `/mail` request is the `{from, to[], subject, body,
    /// content_type}` envelope — a one-recipient array, `text/html` body.
    #[tokio::test]
    async fn zonemail_posts_the_envelope_shape() {
        let (base, captured) = spawn_mock(r#"{"ok":true}"#).await;
        let mailer = zonemail(&base);
        mailer
            .send("to@example.com", "hi", "<p>body</p>")
            .await
            .expect("ok envelope should succeed");
        // The mock is fire-and-forget; give it a beat to record the request.
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        let raw = captured.lock().expect("mock capture lock")[0].clone();
        // Split the raw HTTP request at the header/body boundary.
        let body = String::from_utf8_lossy(
            &raw[raw.windows(4).position(|w| w == b"\r\n\r\n").unwrap() + 4..],
        );
        let v: serde_json::Value = serde_json::from_str(&body).expect("request body is JSON");
        assert_eq!(v["from"], "noreply@example.com");
        assert_eq!(v["to"], serde_json::json!(["to@example.com"]));
        assert_eq!(v["subject"], "hi");
        assert_eq!(v["body"], "<p>body</p>");
        assert_eq!(v["content_type"], "text/html");
    }

    // ── D5: the lazy-provisioning ladder ─────────────────────────────────
    //
    // Scripted stand-ins for zonemail's wire: each request consumes the next
    // queued (status, body) pair; an exhausted queue answers 500 "script
    // exhausted" so an implementation making extra calls fails loudly instead
    // of silently proceeding.

    /// Scripted HTTP server: queued (status, body) responses consumed in
    /// order; captures the raw request buffers for assertions.
    async fn spawn_scripted(
        script: Vec<(u16, &'static str)>,
    ) -> (String, std::sync::Arc<std::sync::Mutex<Vec<Vec<u8>>>>) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind mock");
        let addr = listener.local_addr().expect("mock addr");
        let queue = std::sync::Arc::new(std::sync::Mutex::new(
            script.into_iter().collect::<std::collections::VecDeque<_>>(),
        ));
        let captured = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let captured_tx = captured.clone();
        tokio::spawn(async move {
            use tokio::io::{AsyncReadExt, AsyncWriteExt};
            loop {
                let (mut sock, _) = match listener.accept().await {
                    Ok(s) => s,
                    Err(_) => break,
                };
                let queue = queue.clone();
                let captured = captured_tx.clone();
                tokio::spawn(async move {
                    let mut buf = Vec::new();
                    let mut chunk = [0u8; 4096];
                    loop {
                        let n = sock.read(&mut chunk).await.unwrap_or(0);
                        if n == 0 {
                            break;
                        }
                        buf.extend_from_slice(&chunk[..n]);
                        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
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
                    {
                        let mut guard = captured.lock().expect("mock capture lock");
                        guard.push(buf.clone());
                    }
                    let (status, body) = queue
                        .lock()
                        .expect("script lock")
                        .pop_front()
                        .unwrap_or((500, r#"{"detail":"script exhausted"}"#));
                    let reason = match status {
                        200 => "OK",
                        403 => "Forbidden",
                        409 => "Conflict",
                        _ => "Internal Server Error",
                    };
                    let resp = format!(
                        "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = sock.write_all(resp.as_bytes()).await;
                    let _ = sock.shutdown().await;
                });
            }
        });
        (format!("http://{addr}"), captured)
    }

    /// The request-line path of a captured raw request.
    fn req_path(raw: &[u8]) -> String {
        let text = String::from_utf8_lossy(raw);
        let head = text.lines().next().unwrap_or("");
        head.split(' ').nth(1).unwrap_or("").to_string()
    }

    /// The JSON body of a captured raw request.
    fn req_json(raw: &[u8]) -> serde_json::Value {
        let pos = raw.windows(4).position(|w| w == b"\r\n\r\n").expect("headers") + 4;
        serde_json::from_slice(&raw[pos..]).expect("json body")
    }

    /// Collect (path, body) for every captured request, in order.
    fn captured_requests(
        captured: &std::sync::Mutex<Vec<Vec<u8>>>,
    ) -> Vec<(String, serde_json::Value)> {
        captured
            .lock()
            .expect("capture lock")
            .iter()
            .map(|r| (req_path(r), req_json(r)))
            .collect()
    }

    // Scripted bodies — zonemail's own wire shapes.
    const MAIL_OK: &str = r#"{"ok":true,"data":{"message_id":1,"outbound_ids":[1]}}"#;
    const NOT_PROVISIONED: &str = r#"{"status":409,"type":"conflict","detail":"sender 'noreply@example.com' is not a provisioned mailbox"}"#;
    const NOT_VERIFIED: &str = r#"{"status":403,"type":"domain_not_verified","detail":"domain 'example.com' is not verified"}"#;
    const MAILBOX_QUOTA: &str =
        r#"{"status":409,"type":"conflict","detail":"mailbox quota (1) reached for domain 'example.com'"}"#;
    const STEP_OK: &str = r#"{"ok":true,"data":{}}"#;
    const CHALLENGE: &str = r#"{"ok":true,"data":{"token":"abc123","txt_name":"_zonemail-verify.example.com","txt_value":"zonemail-verify=abc123"}}"#;
    const VERIFIED: &str = r#"{"ok":true,"data":{"verified":true}}"#;
    const UNVERIFIED: &str = r#"{"ok":true,"data":{"verified":false}}"#;

    /// D5 ladder, 409 branch: sender not provisioned → domain + mail-records
    /// bundle + mailbox provisioned, then the send retried and delivered.
    #[tokio::test]
    async fn zonemail_ladder_provisions_sender_on_409() {
        let (base, captured) = spawn_scripted(vec![
            (409, NOT_PROVISIONED),
            (200, STEP_OK), // POST /domains
            (200, STEP_OK), // POST /domains/{d}/mail-records
            (200, STEP_OK), // POST /mailboxes
            (200, MAIL_OK), // the retried POST /mail
        ])
        .await;
        let mailer = zonemail(&base);
        mailer
            .send("to@example.com", "hi", "<p>body</p>")
            .await
            .expect("the ladder provisions and the retry delivers");
        let reqs = captured_requests(&captured);
        let paths: Vec<&str> = reqs.iter().map(|(p, _)| p.as_str()).collect();
        assert_eq!(
            paths,
            vec![
                "/mail",
                "/domains",
                "/domains/example.com/mail-records",
                "/mailboxes",
                "/mail",
            ]
        );
        assert_eq!(reqs[1].1["id"], "example.com", "the domain is the sender's");
        assert_eq!(
            reqs[2].1["provider"], "internal",
            "the bundle applies to zonemail's served zone"
        );
        assert_eq!(
            reqs[3].1["id"], "noreply@example.com",
            "the mailbox is the sender address"
        );
        // The retried send carries the same envelope.
        assert_eq!(reqs[4].1["from"], "noreply@example.com");
        assert_eq!(reqs[4].1["to"], serde_json::json!(["to@example.com"]));
    }

    /// D5 ladder, 403 branch: unverified domain → challenge issued, its TXT
    /// published into the served zone, checked, then the send retried.
    #[tokio::test]
    async fn zonemail_ladder_verifies_on_403() {
        let (base, captured) = spawn_scripted(vec![
            (403, NOT_VERIFIED),
            (200, CHALLENGE), // POST /domains/{d}/verify
            (200, STEP_OK),   // POST /records — the challenge TXT
            (200, VERIFIED),  // POST /domains/{d}/verify/check
            (200, MAIL_OK),   // the retried POST /mail
        ])
        .await;
        let mailer = zonemail(&base);
        mailer
            .send("to@example.com", "hi", "<p>body</p>")
            .await
            .expect("the verify loop unblocks the retry");
        let reqs = captured_requests(&captured);
        let paths: Vec<&str> = reqs.iter().map(|(p, _)| p.as_str()).collect();
        assert_eq!(
            paths,
            vec![
                "/mail",
                "/domains/example.com/verify",
                "/records",
                "/domains/example.com/verify/check",
                "/mail",
            ]
        );
        assert_eq!(reqs[2].1["domain_id"], "example.com");
        assert_eq!(
            reqs[2].1["name"], "_zonemail-verify.example.com",
            "the challenge TXT name is published verbatim"
        );
        assert_eq!(reqs[2].1["record_type"], "TXT");
        assert_eq!(reqs[2].1["value"], "zonemail-verify=abc123");
    }

    /// Cold start in ONE send: 409 → provisioning → mailbox creation hits the
    /// verified-domain gate (403) → the verify loop runs INLINE → mailbox
    /// retried → send retried.
    #[tokio::test]
    async fn zonemail_ladder_cold_start_verifies_inline() {
        let (base, captured) = spawn_scripted(vec![
            (409, NOT_PROVISIONED),
            (200, STEP_OK),      // POST /domains
            (200, STEP_OK),      // POST /domains/{d}/mail-records
            (403, NOT_VERIFIED), // POST /mailboxes — gated
            (200, CHALLENGE),    // verify loop, inline
            (200, STEP_OK),      // POST /records
            (200, VERIFIED),     // verify/check
            (200, STEP_OK),      // POST /mailboxes — retried
            (200, MAIL_OK),      // POST /mail — retried
        ])
        .await;
        let mailer = zonemail(&base);
        mailer
            .send("to@example.com", "hi", "<p>body</p>")
            .await
            .expect("cold start converges in one send");
        let reqs = captured_requests(&captured);
        assert_eq!(reqs.len(), 9, "one send, nine API calls: {reqs:#?}");
        assert_eq!(reqs[3].0, "/mailboxes", "the gated step is the mailbox");
        assert_eq!(reqs[7].0, "/mailboxes", "retried after verification");
    }

    /// Q7 loud failure: the TXT published, but the check still says
    /// unverified → the ceremony fails naming BOTH outs (external DNS
    /// publish, or zonemail's `require_verified_domain = false`).
    #[tokio::test]
    async fn zonemail_ladder_fails_loud_when_verification_stalls() {
        let (base, _captured) = spawn_scripted(vec![
            (403, NOT_VERIFIED),
            (200, CHALLENGE),
            (200, STEP_OK),
            (200, UNVERIFIED),
        ])
        .await;
        let mailer = zonemail(&base);
        let err = mailer
            .send("to@example.com", "hi", "<p>body</p>")
            .await
            .unwrap_err()
            .to_string();
        assert!(err.contains("still reports 'example.com' unverified"), "{err}");
        assert!(
            err.contains("_zonemail-verify.example.com = zonemail-verify=abc123"),
            "the failure names the TXT to publish: {err}"
        );
        assert!(
            err.contains("require_verified_domain = false"),
            "the failure names the trusted-deployment out: {err}"
        );
    }

    /// Bounded ladder: zonemail keeps rejecting the send while provisioning
    /// keeps "succeeding" — the ladder stops loudly after MAX_LADDER_ATTEMPTS
    /// repairs instead of looping forever.
    #[tokio::test]
    async fn zonemail_ladder_gives_up_after_bounded_attempts() {
        let max = crate::zonemail::MAX_LADDER_ATTEMPTS;
        let mut script = Vec::new();
        for _ in 0..max {
            script.push((409, NOT_PROVISIONED));
            script.push((200, STEP_OK)); // domain
            script.push((200, STEP_OK)); // mail-records
            script.push((200, STEP_OK)); // mailbox
        }
        script.push((409, NOT_PROVISIONED)); // the rejection that ends it
        let (base, captured) = spawn_scripted(script).await;
        let mailer = zonemail(&base);
        let err = mailer
            .send("to@example.com", "hi", "<p>body</p>")
            .await
            .unwrap_err()
            .to_string();
        assert!(err.contains("did not converge"), "{err}");
        let reqs = captured_requests(&captured);
        let mail_calls = reqs.iter().filter(|(p, _)| p == "/mail").count();
        assert_eq!(
            mail_calls,
            max as usize + 1,
            "the send is attempted once per repair plus the final refusal"
        );
    }

    /// A 409 with a DIFFERENT detail (mailbox quota) is not a ladder trigger:
    /// it surfaces as-is and no provisioning call is made — quotas are a
    /// wall, not a repair.
    #[tokio::test]
    async fn zonemail_non_ladder_409_surfaces_without_provisioning() {
        let (base, captured) = spawn_scripted(vec![(409, MAILBOX_QUOTA)]).await;
        let mailer = zonemail(&base);
        let err = mailer
            .send("to@example.com", "hi", "<p>body</p>")
            .await
            .unwrap_err()
            .to_string();
        assert!(err.contains("quota"), "the quota detail surfaces: {err}");
        assert_eq!(
            captured_requests(&captured).len(),
            1,
            "no provisioning call for a non-ladder 409"
        );
    }
}
