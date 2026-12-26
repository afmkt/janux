//! D5: the lazy-provisioning ladder for the Zonemail mail backend.
//!
//! Zonemail's send surface requires the `from` address to be a **provisioned
//! mailbox** in a **verified domain** (409 `sender-not-provisioned` / 403
//! `domain_not_verified` otherwise). For runtime multi-tenancy that check
//! cannot run at boot — new domains appear between restarts — so janux
//! repairs a rejected send INLINE, the first time it sees the rejection
//! (seconds inside a login ceremony; everything after is warm):
//!
//! ```text
//! POST /mail (service key, from = sender)
//!  ├─ 200                                        → done; zonemail's worker delivers
//!  ├─ 409 sender-not-provisioned                → ensure_sender:
//!  │     POST /domains/{d}                      (idempotent by design)
//!  │     POST /domains/{d}/mail-records         (MX/SPF/DKIM/DMARC bundle,
//!  │                                             provider = "internal", applied
//!  │                                             to zonemail's served zone)
//!  │     POST /mailboxes                        (the sender address; the
//!  │                                             verified-domain gate runs the
//!  │                                             verify loop if it 403s)
//!  │     → retry /mail
//!  └─ 403 domain_not_verified                   → ensure_verified:
//!        POST /domains/{d}/verify               (issue the challenge)
//!        POST /records                          (publish the TXT — zonemail's
//!                                                served zone, record-write ⇒
//!                                                closed loop, no external DNS)
//!        POST /domains/{d}/verify/check         (verified:false ⇒ LOUD, Q7)
//!        → retry /mail
//! ```
//!
//! Any step failing (or the ladder not converging within
//! [`MAX_LADDER_ATTEMPTS`]) is a LOUD ceremony failure — consistent with
//! janux's boot-fail-closed culture: a mailer that silently gave up would
//! mean "magic link sent, nobody got it".
//!
//! **Idempotence** (per-domain): provisioning calls are idempotent on
//! zonemail's side (repeated domain creates confirm the row; identical
//! records/mailboxes re-create as 200), AND concurrent first-sends for the
//! same domain serialize on [`DOMAIN_LOCKS`] — the retry-then-recheck shape
//! means a lost race costs one extra idempotent call, never a duplicate.
//!
//! **Q7 (external DNS):** the TXT publish writes zonemail's OWN served zone,
//! and `verify/check` reads it back — a closed loop that works regardless of
//! where the domain's real DNS lives. If the check still says unverified
//! (zonemail falling back to public DNS for a zone it does not serve), the
//! failure is loud and names both outs: publish the TXT at the real DNS
//! provider, or set `require_verified_domain = false` on zonemail for
//! trusted deployments.
//!
//! The ladder needs no janux config of its own: it rides the driver config's
//! `base_url` and the resolved Bearer credential (static `api_token` or the
//! D3 labelled-key token), and the sender address it provisions is the
//! mailer's own `from` — concrete by send time (the Q1 `{domain}` template
//! is derived before the mailer is built).

use std::sync::LazyLock;

use serde_json::{json, Value};

/// How many ladder repairs ONE send may absorb before giving up loudly. Two
/// distinct rejections (409 then 403) each consume one attempt; anything
/// beyond this means the repair loop is not converging (zonemail rejecting
/// its own provisioning, a quota wall, a send rule we do not know) — silence
/// would be worse than a loud ceremony failure.
pub(crate) const MAX_LADDER_ATTEMPTS: u32 = 3;

/// The classified outcome of one `POST /mail` attempt.
pub enum SendOutcome {
    /// 2xx with a non-`false` envelope — delivered to zonemail's queue.
    Delivered,
    /// 409 `sender '<addr>' is not a provisioned mailbox` — the ladder's
    /// provisioning trigger. NOTE: a 409 mailbox QUOTA carries a different
    /// detail and classifies as [`SendOutcome::Failed`] — quotas are not
    /// repairable by provisioning.
    SenderNotProvisioned,
    /// 403 `domain_not_verified` — the ladder's verification trigger.
    DomainNotVerified,
    /// Anything else — surfaced verbatim (status + body), never retried.
    Failed(String),
}

/// A structured Zonemail API failure: the status, the problem `type` (when
/// the body carries one), and the `detail`/raw text.
#[derive(Debug)]
pub struct ApiFailure {
    pub status: u16,
    pub kind: String,
    pub detail: String,
}

impl std::fmt::Display for ApiFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "HTTP {}: {}", self.status, self.detail)
    }
}

impl std::error::Error for ApiFailure {}

/// `?`-friendly: the ladder's public surface speaks `String`, and the
/// Display form already carries status + detail + step.
impl From<ApiFailure> for String {
    fn from(f: ApiFailure) -> String {
        f.to_string()
    }
}

/// The zonemail API client the ladder rides: the driver config's `base_url`
/// and the resolved Bearer credential (either form — a static `api_token` or
/// the D3 labelled-key token; `None` = zonemail's API auth is off).
pub struct Provisioner {
    base_url: String,
    api_token: Option<String>,
}

/// One lock per `(instance, domain)` — concurrent first-sends for the same
/// domain serialize, so provisioning runs once and the losers re-check an
/// already-provisioned world through idempotent calls. Keyed by base_url
/// too: two Zonemail instances (test rigs, split stacks) never share a lock.
static DOMAIN_LOCKS: LazyLock<
    dashmap::DashMap<String, std::sync::Arc<tokio::sync::Mutex<()>>>,
> = LazyLock::new(dashmap::DashMap::new);

impl Provisioner {
    pub fn new(base_url: &str, api_token: Option<&str>) -> Self {
        Provisioner {
            base_url: base_url.trim_end_matches('/').to_string(),
            api_token: api_token.map(str::to_string),
        }
    }

    /// The full ladder for one sender address: domain → mail-records bundle →
    /// mailbox (running [`Self::ensure_verified`] inline if mailbox creation
    /// hits the verified-domain gate). Every step idempotent; held under the
    /// per-domain lock. `Err` = loud: the ceremony fails with the step and
    /// the API's own detail.
    pub async fn ensure_sender(&self, sender: &str) -> Result<(), String> {
        let (_local, domain) = split_sender(sender)?;
        let lock = self.domain_lock(domain);
        let _guard = lock.lock().await;
        self.ensure_sender_inner(sender).await
    }

    /// The verification loop: issue the challenge, publish its TXT into
    /// zonemail's served zone, check. `verified: false` after the publish is
    /// the Q7 loud failure — both outs named in the message. Held under the
    /// per-domain lock (public entry; [`Self::ensure_verified_inner`] is the
    /// lock-free form the provisioning path calls).
    pub async fn ensure_verified(&self, domain: &str) -> Result<(), String> {
        let domain = domain.trim().to_string();
        if domain.is_empty() {
            return Err("cannot verify an empty domain".to_string());
        }
        let lock = self.domain_lock(&domain);
        let _guard = lock.lock().await;
        self.ensure_verified_inner(&domain).await
    }

    /// The per-domain mutex, held by the caller: the Arc clone outlives the
    /// map entry guard, so the returned guard borrows a local — no lifetime
    /// entanglement with the DashMap.
    fn domain_lock(&self, domain: &str) -> std::sync::Arc<tokio::sync::Mutex<()>> {
        let key = format!("{}\u{0}{}", self.base_url, domain.to_ascii_lowercase());
        DOMAIN_LOCKS.entry(key).or_default().value().clone()
    }

    async fn ensure_sender_inner(&self, sender: &str) -> Result<(), String> {
        let sender = sender.trim();
        let (_local, domain) = split_sender(sender)?;
        // 1. The domain — idempotent by design on zonemail's side (a repeat
        //    create confirms the existing row with 200).
        self.post("/domains", json!({ "id": domain }), "create domain")
            .await?;
        // 2. The standard mail record set (MX/SPF/DKIM/DMARC), applied to
        //    zonemail's served zone — idempotent; conflicts are reported in
        //    the response and never block the ladder (force is an operator
        //    decision, not janux's).
        self.post(
            &format!("/domains/{domain}/mail-records"),
            json!({ "provider": "internal" }),
            "provision mail records",
        )
        .await?;
        // 3. The sender mailbox. Creation rides the verified-domain gate —
        //    run the verify loop inline and retry ONCE if it 403s; any other
        //    rejection is loud (a quota wall is not repairable by us).
        match self.post("/mailboxes", json!({ "id": sender }), "create mailbox").await {
            Ok(_) => Ok(()),
            Err(f) if f.status == 403 && f.kind == "domain_not_verified" => {
                self.ensure_verified_inner(domain).await?;
                self.post("/mailboxes", json!({ "id": sender }), "create mailbox (after verify)")
                    .await
                    .map_err(String::from)?;
                Ok(())
            }
            Err(f) => Err(format!("step 'create mailbox': {f}")),
        }
    }

    async fn ensure_verified_inner(&self, domain: &str) -> Result<(), String> {
        // 1. Issue the challenge.
        let challenge = self
            .post(
                &format!("/domains/{domain}/verify"),
                json!({}),
                "issue verification challenge",
            )
            .await?;
        let data = challenge
            .get("data")
            .ok_or_else(|| "verification response carries no data".to_string())?;
        let txt_name = data
            .get("txt_name")
            .and_then(Value::as_str)
            .ok_or_else(|| "verification challenge carries no txt_name".to_string())?;
        let txt_value = data
            .get("txt_value")
            .and_then(Value::as_str)
            .ok_or_else(|| "verification challenge carries no txt_value".to_string())?;
        // 2. Publish the challenge TXT into zonemail's served zone — the
        //    closed loop (record-write + internal zone; no external DNS in
        //    the path). Identical re-publishes are 200 (idempotent create).
        self.post(
            "/records",
            json!({
                "domain_id": domain,
                "name": txt_name,
                "record_type": "TXT",
                "value": txt_value,
            }),
            "publish verification TXT",
        )
        .await?;
        // 3. Check. `verified: false` after a successful publish means the
        //    lookup did not see our TXT — the Q7 loud failure, with both
        //    outs named.
        let check = self
            .post(
                &format!("/domains/{domain}/verify/check"),
                json!({}),
                "check verification",
            )
            .await?;
        let verified = check
            .get("data")
            .and_then(|d| d.get("verified"))
            .and_then(Value::as_bool)
            .unwrap_or(false);
        if !verified {
            return Err(format!(
                "zonemail still reports '{domain}' unverified after publishing the \
                 challenge TXT ({txt_name} = {txt_value}) into its served zone — if \
                 DNS for this domain is external to zonemail, publish that TXT at \
                 your DNS provider and retry the send, or set \
                 require_verified_domain = false on zonemail for trusted deployments"
            ));
        }
        Ok(())
    }

    /// POST one JSON body, returning the parsed envelope on success. The
    /// `step` labels the call in loud errors. Non-2xx (or a 2xx `ok: false`)
    /// becomes an [`ApiFailure`] carrying status/type/detail.
    async fn post(&self, path: &str, body: Value, step: &str) -> Result<Value, ApiFailure> {
        let url = format!("{}{path}", self.base_url);
        let mut builder = crate::utils::outbound_http_client()
            .post(url.as_str())
            .json(&body);
        if let Some(token) = &self.api_token {
            builder = builder.header("Authorization", format!("Bearer {token}"));
        }
        let res = builder.send().await.map_err(|e| ApiFailure {
            status: 0,
            kind: "transport".to_string(),
            detail: format!("step '{step}': {url}: {e}"),
        })?;
        let status = res.status().as_u16();
        let text = res.text().await.unwrap_or_default();
        let parsed: Value = serde_json::from_str(&text).unwrap_or(Value::Null);
        if (200..300).contains(&status)
            && parsed.get("ok").and_then(Value::as_bool) != Some(false)
        {
            return Ok(parsed);
        }
        let detail = parsed
            .get("detail")
            .and_then(Value::as_str)
            .map(str::to_string)
            .unwrap_or_else(|| text.clone());
        let kind = parsed
            .get("type")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        Err(ApiFailure {
            status,
            kind,
            detail: format!("step '{step}': {detail}"),
        })
    }
}

/// Split a sender address into (local, domain), rejecting anything that is
/// not a concrete address — an unresolved Q1 `{domain}` template or a bare
/// word can never name a domain to provision, and guessing would provision
/// the wrong one.
pub(crate) fn split_sender(sender: &str) -> Result<(&str, &str), String> {
    let sender = sender.trim();
    let (local, domain) = sender.rsplit_once('@').ok_or_else(|| {
        format!(
            "sender '{sender}' is not an address — cannot derive the domain to provision"
        )
    })?;
    if local.is_empty() || domain.is_empty() || sender.contains('{') {
        return Err(format!(
            "sender '{sender}' is not a concrete address (unresolved template?) — \
             cannot provision"
        ));
    }
    Ok((local, domain))
}

/// Classify one `POST /mail` response into the ladder's decision. The 409
/// arm matches the sender-provisioning detail EXACTLY — a 409 mailbox quota
/// (different detail) is a wall, not a repair, and must surface.
pub fn classify_mail_response(status: u16, body: &Value) -> SendOutcome {
    let detail = body
        .get("detail")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    let kind = body.get("type").and_then(Value::as_str).unwrap_or("");
    if (200..300).contains(&status) {
        if body.get("ok").and_then(Value::as_bool) == Some(false) {
            return SendOutcome::Failed(format!(
                "[Zonemail] rejected the send: HTTP {status}, detail={detail}"
            ));
        }
        return SendOutcome::Delivered;
    }
    if status == 409 && detail.contains("not a provisioned mailbox") {
        return SendOutcome::SenderNotProvisioned;
    }
    if status == 403 && kind == "domain_not_verified" {
        return SendOutcome::DomainNotVerified;
    }
    SendOutcome::Failed(format!("[Zonemail] send failed: HTTP {status}, {detail}"))
}
#[cfg(all(test, janux_internal_tests))]
mod tests {
    use super::*;

    /// D5 integration: the ladder against a REAL zonemail instance — gated on
    /// `JANUX_ZONEMAIL_BASE_URL` (unset ⇒ skipped, so the suite never needs
    /// the container). Bring one up with auth off (or a service key in hand):
    ///
    /// ```sh
    /// docker run -d --name zonemail-probe -p 18081:8081 \
    ///   -e ZONEMAIL_AUTH__ENABLED=false -e ZONEMAIL_SMTP=12525 \
    ///   -e ZONEMAIL_DNS=15354 -e ZONEMAIL_DATABASE_URL=turso:/data/zonemail.db \
    ///   -v /tmp/zonemail-probe:/data ghcr.io/afmkt/zonemail:latest
    ///
    /// JANUX_ZONEMAIL_BASE_URL=http://127.0.0.1:18081 \
    ///   JANUX_INTERNAL_TESTS=1 cargo test --bin janux zonemail_live -- --nocapture
    /// ```
    ///
    /// A FRESH random domain per run, so the cold-start path always executes
    /// end to end: domain → mail-records bundle → mailbox → verify loop →
    /// check. The second pass proves idempotence (every call re-confirming).
    #[tokio::test]
    async fn zonemail_live_ladder_provisions_a_probe_sender() {
        let Some(base) = std::env::var("JANUX_ZONEMAIL_BASE_URL").ok() else {
            eprintln!("skipping: JANUX_ZONEMAIL_BASE_URL is unset");
            return;
        };
        let domain = format!("probe-{}.local", uuid::Uuid::new_v4().simple());
        let sender = format!("noreply@{domain}");
        let p = Provisioner::new(&base, None);

        p.ensure_sender(&sender)
            .await
            .expect("cold-start ladder provisions the probe sender");
        // Idempotence: everything already exists — the second pass re-confirms.
        p.ensure_sender(&sender)
            .await
            .expect("the second pass is idempotent");
        p.ensure_verified(&domain)
            .await
            .expect("verification re-checks clean");
    }
}
