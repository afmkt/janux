//! D2: database-backed mail/SMS driver configuration.
//!
//! Mail and SMS backends used to be FILE-based: resolved from `[[seed]]`
//! entries into domain-keyed boot maps at `ServerState::create_with`, with no
//! runtime writer — a runtime tenant's admin-email first login could not
//! complete until someone edited janux.toml and restarted (the G-131 hole).
//!
//! This module moves the config into the database:
//!
//! * [`EmailDriver`] — ONE row per tenant (unique on `tenant_id`): the
//!   driver-agnostic `MailCommon` fields (`driver` discriminator, `from`,
//!   `template`, `verify_url`) as typed columns, and the driver-specific part
//!   as ONE encrypted JSON blob (`settings`) — D2's "typed shared columns +
//!   one encrypted settings blob" shape.
//! * [`SMSDriver`] — the same shape for the SMS provider (v1: Aliyun OTP);
//!   the whole `OTPDTO` is the encrypted blob (every field is a secret or
//!   operator config).
//!
//! The seed file remains the BOOTSTRAP source: `TenantDTO::save` upserts the
//! selected backend's config as a row under the usual `on_conflict`
//! semantics. The admin endpoints below mutate rows at runtime — and
//! VALIDATE the typed DTO before persisting (D2: "the admin API must
//! validate DTOs before persisting, or the fail-closed culture gets a
//! hole"). Rows are reconstructed into the existing [`TenantMailConfig`] /
//! `OTPDTO` shapes, so `build_mailer`, the D3 labelled-key resolver, and the
//! ceremonies are unchanged.
//!
//! Failure mode moves from boot to tenant (D2): a bad row fails that tenant's
//! email factor AT CEREMONY TIME with a loud error — it never silently
//! degrades, and it never takes the instance down.

use crate::config::{OTPDTO, ResendDTO, SmtpRelayDTO, ZonemailDTO};
use crate::db::Tenant;
use crate::mailer::TenantMailConfig;
use crate::server::ServerState;
use crate::utils::{ApiProblem, ApiResponse, extract, get_domain};
use anyhow::Result;
use salvo::oapi::ToSchema;
use salvo::prelude::*;
use serde::Serialize;

/// The mail-driver discriminators — the same backend names `build_mailer`
/// selects on and `mail_backend` forces.
pub const DRIVER_RESEND: &str = "resend";
pub const DRIVER_ZONEMAIL: &str = "zonemail";
pub const DRIVER_SMTP: &str = "smtp";
/// The only SMS provider in v1 (Aliyun OTP — `OTPDTO`).
pub const DRIVER_ALISMS: &str = "alisms";

#[derive(Debug, toasty::Model, Clone)]
#[unique(name = "uniq_email_drivers_tenant", tenant_id)]
pub struct EmailDriver {
    /// Registry identity. Never exposed as a handle — the row is selected by
    /// tenant, and there is exactly one per tenant (v1).
    #[key]
    pub id: uuid::Uuid,

    /// The owning tenant (the same `Tenant.name` convention every other
    /// tenant-scoped table uses). ONE row per tenant: a tenant has exactly
    /// one mail driver in v1 — the discriminator picks the backend, the
    /// unique index makes "which row wins" unanswerable by construction.
    pub tenant_id: String,

    /// Which backend this row configures: `"resend"` | `"zonemail"` |
    /// `"smtp"`. Validated against the typed DTOs at the mutation boundary.
    pub driver: String,

    /// `MailCommon.from` — the sending address. May carry the `{domain}`
    /// template (Q1: `noreply@{domain}`), derived per ceremony at send time
    /// ([`crate::mailer::derive_sender_template`]). The COLUMN is `from` per
    /// D2; the Rust field is `sender` because toasty's generated create/update
    /// builders collide with `From::from` on a field named `from`.
    #[column("from")]
    pub sender: String,

    /// The Tera template for the body (embedded or pages-dir resolved).
    pub template: String,

    /// The magic link's landing PATH — its origin is replaced with the
    /// requesting domain's issuer at send time, same as the file-based config.
    pub verify_url: String,

    /// The driver-specific settings, ENCRYPTED at rest, JSON: the backend
    /// DTO's fields MINUS the three shared columns above (zonemail:
    /// `base_url`/`api_token`/`api_key_label`; resend: `resend_key`/
    /// `base_url`; smtp: `host`/`port`/`tls`/`insecure`/`user`/`password`).
    /// Validated against the typed DTO at the mutation boundary (D2);
    /// reconstruction failure fails that tenant's email factor loudly at
    /// ceremony time.
    pub settings: String,

    #[auto]
    pub created_at: jiff::Timestamp,
    #[auto]
    pub updated_at: jiff::Timestamp,
}

#[derive(Debug, toasty::Model, Clone)]
#[allow(clippy::upper_case_acronyms)] // SMS is a domain acronym (D2 names it)
#[unique(name = "uniq_sms_drivers_tenant", tenant_id)]
pub struct SMSDriver {
    #[key]
    pub id: uuid::Uuid,

    /// The owning tenant — one row per tenant, same convention as
    /// [`EmailDriver`].
    pub tenant_id: String,

    /// The provider discriminator — v1 has exactly one SMS provider
    /// (`"alisms"`, Aliyun OTP). A second provider is a new DTO + arm, not a
    /// schema change.
    pub driver: String,

    /// The provider DTO ([`OTPDTO`]), ENCRYPTED at rest, JSON — every field
    /// (`api_key`, `api_secret`, `template_code`, `sign_name`, `region_id`,
    /// `endpoint`) is a secret or operator config, so the whole blob is the
    /// settings unit.
    pub settings: String,

    #[auto]
    pub created_at: jiff::Timestamp,
    #[auto]
    pub updated_at: jiff::Timestamp,
}

// ── Row ↔ config conversion ─────────────────────────────────────────────────

/// Reconstruct a [`TenantMailConfig`] from a stored row: decrypt `settings`,
/// re-merge the typed shared columns into the JSON object, deserialize the
/// driver's typed DTO. `forced` is the row's own driver — the row IS the
/// selection (the file's priority-order dance has no meaning once one row per
/// tenant exists). Any failure is a loud `Err`: the ceremony surfaces it
/// (D2 — failure moves from boot to tenant, never silent).
pub fn mail_config_from_row(row: &EmailDriver) -> Result<TenantMailConfig, String> {
    // M-8: an undecryptable marked/v0 row is a hard error here, not silent
    // ciphertext-as-JSON garbage.
    let decrypted = crate::crypto::decrypt_secret_strict(&row.settings)
        .map_err(|e| format!("driver '{}' settings: {e}", row.driver))?;
    let mut value: serde_json::Value = serde_json::from_str(&decrypted)
        .map_err(|e| format!("driver '{}' settings are not valid JSON: {e}", row.driver))?;
    let Some(obj) = value.as_object_mut() else {
        return Err(format!(
            "driver '{}' settings are not a JSON object",
            row.driver
        ));
    };
    // The shared columns are typed on the row and never live in `settings` —
    // re-merge them so the DTO deserializer sees the full shape it validated
    // at the mutation boundary.
    obj.insert("from".into(), serde_json::Value::String(row.sender.clone()));
    obj.insert("template".into(), serde_json::Value::String(row.template.clone()));
    obj.insert(
        "verify_url".into(),
        serde_json::Value::String(row.verify_url.clone()),
    );
    match row.driver.as_str() {
        DRIVER_RESEND => Ok(TenantMailConfig {
            forced: Some(DRIVER_RESEND.to_string()),
            resend: Some(
                serde_json::from_value(value)
                    .map_err(|e| format!("resend driver row is invalid: {e}"))?,
            ),
            zonemail: None,
            smtp: None,
        }),
        DRIVER_ZONEMAIL => Ok(TenantMailConfig {
            forced: Some(DRIVER_ZONEMAIL.to_string()),
            resend: None,
            zonemail: Some(
                serde_json::from_value(value)
                    .map_err(|e| format!("zonemail driver row is invalid: {e}"))?,
            ),
            smtp: None,
        }),
        DRIVER_SMTP => Ok(TenantMailConfig {
            forced: Some(DRIVER_SMTP.to_string()),
            resend: None,
            zonemail: None,
            smtp: Some(
                serde_json::from_value(value)
                    .map_err(|e| format!("smtp driver row is invalid: {e}"))?,
            ),
        }),
        other => Err(format!("unknown mail driver '{other}' in the registry")),
    }
}

/// Reconstruct the SMS provider DTO from a stored row. Loud `Err` on any
/// failure — same D2 rule as [`mail_config_from_row`].
pub fn otp_config_from_row(row: &SMSDriver) -> Result<OTPDTO, String> {
    // M-8: loud on undecryptable marked/v0 rows (same D2 rule).
    let decrypted = crate::crypto::decrypt_secret_strict(&row.settings)
        .map_err(|e| format!("SMS driver row: {e}"))?;
    serde_json::from_str(&decrypted)
        .map_err(|e| format!("SMS driver row is invalid: {e}"))
}

// ── Mutation-boundary validation (D2) ───────────────────────────────────────

/// The validated, split form of an email-driver config: the typed shared
/// columns plus the PLAINTEXT JSON settings blob (the caller encrypts).
#[derive(Debug, Clone)]
pub struct EmailDriverParts {
    pub driver: String,
    pub from: String,
    pub template: String,
    pub verify_url: String,
    pub settings: String,
}

/// The fields that are typed columns on the row, not settings-blob members.
const SHARED_EMAIL_FIELDS: [&str; 3] = ["from", "template", "verify_url"];

/// Validate an admin-supplied email-driver body at the mutation boundary —
/// D2's "validate DTOs before persisting, or the fail-closed culture gets a
/// hole". `driver` selects the typed DTO; the WHOLE body is deserialized as
/// that DTO (serde rejects missing/ill-typed fields with its own message),
/// then split into the shared columns + the driver-specific settings JSON.
///
/// The zonemail arm additionally enforces the D3 rule: `api_token` and
/// `api_key_label` are mutually exclusive (the same contradiction boot
/// validation fails on — it fails HERE first now, at the source).
pub fn validate_email_driver_body(
    driver: &str,
    body: &serde_json::Value,
) -> Result<EmailDriverParts, String> {
    match driver {
        DRIVER_RESEND => {
            let dto: ResendDTO = serde_json::from_value(body.clone())
                .map_err(|e| format!("invalid resend driver config: {e}"))?;
            split_email_parts(driver, body, &dto.from, &dto.template, &dto.verify_url)
        }
        DRIVER_ZONEMAIL => {
            let dto: ZonemailDTO = serde_json::from_value(body.clone())
                .map_err(|e| format!("invalid zonemail driver config: {e}"))?;
            if dto.api_token.is_some() && dto.api_key_label.is_some() {
                return Err(
                    "zonemail: api_token and api_key_label are mutually exclusive — pick one"
                        .to_string(),
                );
            }
            split_email_parts(driver, body, &dto.from, &dto.template, &dto.verify_url)
        }
        DRIVER_SMTP => {
            let dto: SmtpRelayDTO = serde_json::from_value(body.clone())
                .map_err(|e| format!("invalid smtp driver config: {e}"))?;
            split_email_parts(driver, body, &dto.from, &dto.template, &dto.verify_url)
        }
        other => Err(format!(
            "unknown mail driver '{other}' — expected resend, zonemail, or smtp"
        )),
    }
}

/// Validate an admin-supplied SMS-driver body: the whole body IS the DTO
/// (every field secret or operator config), normalized back through serde so
/// defaults (`endpoint` etc.) land canonically in the stored blob.
pub fn validate_sms_driver_body(body: &serde_json::Value) -> Result<String, String> {
    let dto: OTPDTO =
        serde_json::from_value(body.clone()).map_err(|e| format!("invalid SMS driver config: {e}"))?;
    serde_json::to_string(&dto).map_err(|e| format!("SMS driver config does not serialize: {e}"))
}

fn split_email_parts(
    driver: &str,
    body: &serde_json::Value,
    from: &str,
    template: &str,
    verify_url: &str,
) -> Result<EmailDriverParts, String> {
    let obj = body
        .as_object()
        .ok_or_else(|| "driver config body must be a JSON object".to_string())?;
    let mut settings = obj.clone();
    for key in SHARED_EMAIL_FIELDS {
        settings.remove(key);
    }
    // The discriminator is a column, not a settings member.
    settings.remove("driver");
    Ok(EmailDriverParts {
        driver: driver.to_string(),
        from: from.to_string(),
        template: template.to_string(),
        verify_url: verify_url.to_string(),
        settings: serde_json::to_string(&settings)
            .map_err(|e| format!("driver config does not serialize: {e}"))?,
    })
}

/// Seed-bootstrap helper (D2): the backend a boot-resolved mail config
/// selects — the same `resend → zonemail → smtp` priority `build_mailer`
/// used to apply per lookup — becomes the tenant's row parts, through the
/// SAME validation path an admin mutation takes (a seed file that would have
/// failed boot validation fails here instead).
pub fn row_parts_from_mail_config(cfg: &TenantMailConfig) -> Result<EmailDriverParts, String> {
    let driver = crate::mailer::selected_backend(cfg).ok_or("mail config selects no backend")?;
    let dto_value = match driver {
        DRIVER_RESEND => cfg
            .resend
            .as_ref()
            .map(serde_json::to_value)
            .transpose()
            .map_err(|e| e.to_string())?
            .ok_or("resend selected but absent")?,
        DRIVER_ZONEMAIL => cfg
            .zonemail
            .as_ref()
            .map(serde_json::to_value)
            .transpose()
            .map_err(|e| e.to_string())?
            .ok_or("zonemail selected but absent")?,
        DRIVER_SMTP => cfg
            .smtp
            .as_ref()
            .map(serde_json::to_value)
            .transpose()
            .map_err(|e| e.to_string())?
            .ok_or("smtp selected but absent")?,
        other => return Err(format!("unknown mail driver '{other}'")),
    };
    validate_email_driver_body(driver, &dto_value)
}

// ── Tenant-side row operations ──────────────────────────────────────────────

impl Tenant {
    /// The tenant's mail-driver row, if any (at most one — unique index).
    pub async fn email_driver_row(&mut self) -> Result<Option<EmailDriver>> {
        let rows: Vec<EmailDriver> = EmailDriver::filter(EmailDriver::fields()
            .tenant_id()
            .eq(self.name.as_str()))
        .exec(&mut self.database)
        .await
        .map_err::<anyhow::Error, _>(Into::into)?;
        Ok(rows.into_iter().next())
    }

    /// Upsert the tenant's mail-driver row (D2): one row per tenant,
    /// `settings` ENCRYPTED at rest. `updated_at` rides toasty's `#[auto]`
    /// update semantics.
    pub async fn set_email_driver(&mut self, parts: &EmailDriverParts) -> Result<EmailDriver> {
        let encrypted = crate::crypto::encrypt_secret(&parts.settings)?;
        if let Some(existing) = self.email_driver_row().await? {
            toasty::update!(EmailDriver::filter(EmailDriver::fields().id().eq(existing.id)) {
                driver: parts.driver.clone(),
                sender: parts.from.clone(),
                template: parts.template.clone(),
                verify_url: parts.verify_url.clone(),
                settings: encrypted,
            })
            .exec(&mut self.database)
            .await
            .map_err::<anyhow::Error, _>(Into::into)?;
        } else {
            toasty::create!(EmailDriver {
                id: uuid::Uuid::new_v4(),
                tenant_id: self.name.clone(),
                driver: parts.driver.clone(),
                sender: parts.from.clone(),
                template: parts.template.clone(),
                verify_url: parts.verify_url.clone(),
                settings: encrypted,
            })
            .exec(&mut self.database)
            .await
            .map_err::<anyhow::Error, _>(Into::into)?;
        }
        self.email_driver_row()
            .await?
            .ok_or_else(|| anyhow::anyhow!("driver row vanished after write"))
    }

    /// Delete the tenant's mail-driver row. `Ok(false)` = none existed.
    pub async fn delete_email_driver(&mut self) -> Result<bool> {
        let Some(row) = self.email_driver_row().await? else {
            return Ok(false);
        };
        EmailDriver::filter(EmailDriver::fields().id().eq(row.id))
            .delete()
            .exec(&mut self.database)
            .await
            .map_err::<anyhow::Error, _>(Into::into)?;
        Ok(true)
    }

    /// The tenant's SMS-driver row, if any (at most one).
    pub async fn sms_driver_row(&mut self) -> Result<Option<SMSDriver>> {
        let rows: Vec<SMSDriver> = SMSDriver::filter(SMSDriver::fields()
            .tenant_id()
            .eq(self.name.as_str()))
        .exec(&mut self.database)
        .await
        .map_err::<anyhow::Error, _>(Into::into)?;
        Ok(rows.into_iter().next())
    }

    /// Upsert the tenant's SMS-driver row; `settings` is the PLAINTEXT JSON
    /// (this method encrypts it).
    pub async fn set_sms_driver(&mut self, driver: &str, settings: &str) -> Result<SMSDriver> {
        let encrypted = crate::crypto::encrypt_secret(settings)?;
        if let Some(existing) = self.sms_driver_row().await? {
            toasty::update!(SMSDriver::filter(SMSDriver::fields().id().eq(existing.id)) {
                driver: driver.to_string(),
                settings: encrypted,
            })
            .exec(&mut self.database)
            .await
            .map_err::<anyhow::Error, _>(Into::into)?;
        } else {
            toasty::create!(SMSDriver {
                id: uuid::Uuid::new_v4(),
                tenant_id: self.name.clone(),
                driver: driver.to_string(),
                settings: encrypted,
            })
            .exec(&mut self.database)
            .await
            .map_err::<anyhow::Error, _>(Into::into)?;
        }
        self.sms_driver_row()
            .await?
            .ok_or_else(|| anyhow::anyhow!("SMS driver row vanished after write"))
    }

    /// Delete the tenant's SMS-driver row. `Ok(false)` = none existed.
    pub async fn delete_sms_driver(&mut self) -> Result<bool> {
        let Some(row) = self.sms_driver_row().await? else {
            return Ok(false);
        };
        SMSDriver::filter(SMSDriver::fields().id().eq(row.id))
            .delete()
            .exec(&mut self.database)
            .await
            .map_err::<anyhow::Error, _>(Into::into)?;
        Ok(true)
    }
}

// ── Admin endpoints (D2: runtime mutation of the driver rows) ───────────────
//
// Gated `protect_admin` + audited at the router, like the other admin
// management endpoints. The tenant is the request domain's owner — driver
// config is tenant-level, never per-user. `get` returns the FULL config
// including secrets: the caller is an admin managing this instance's own
// credential (the same trust level as reading janux.toml), and the
// get→edit→set round-trip is the point of the endpoint.

#[derive(Debug, Serialize, ToSchema)]
pub struct EmailDriverData {
    pub driver: String,
    pub from: String,
    pub template: String,
    pub verify_url: String,
    /// The driver-specific settings, DECRYPTED and JSON-serialized (see the
    /// endpoint summary for the trust model).
    pub settings: String,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct SmsDriverData {
    pub driver: String,
    /// The provider DTO, DECRYPTED and JSON-serialized.
    pub settings: String,
}

fn email_driver_data(row: &EmailDriver) -> Result<EmailDriverData, String> {
    // M-8: loud on undecryptable marked/v0 rows — never render the
    // ciphertext itself as if it were the stored config.
    let settings = crate::crypto::decrypt_secret_strict(&row.settings)
        .map_err(|e| format!("driver '{}' settings: {e}", row.driver))?;
    Ok(EmailDriverData {
        driver: row.driver.clone(),
        from: row.sender.clone(),
        template: row.template.clone(),
        verify_url: row.verify_url.clone(),
        settings,
    })
}

#[endpoint(
    summary = "Set the tenant's mail-driver config (admin) — validated DTO, upserted row",
    responses(
        (status_code = 200, description = "Mail driver stored", body = ApiResponse<EmailDriverData>),
        (status_code = 400, description = "Invalid driver config (DTO validation / mutual exclusion)", body = ApiProblem),
        (status_code = 401, description = "No valid session", body = ApiProblem),
        (status_code = 403, description = "Caller is not an admin", body = ApiProblem),
        (status_code = 500, description = "Storage failure", body = ApiProblem),
    )
)]
pub async fn admin_email_driver_set(req: &mut Request, depot: &mut Depot, res: &mut Response) {
    let state = match depot.get_typed::<ServerState>() {
        Ok(s) => s,
        Err(_) => return,
    };
    let domain = match get_domain(req, state) {
        Some(d) => d.to_string(),
        None => return,
    };
    let mut tenant = match state.storage.tenant_by_domain(domain.as_str()) {
        Some(t) => t,
        None => {
            res.status_code(StatusCode::INTERNAL_SERVER_ERROR);
            res.render(Json(ApiProblem::server_error("no tenant for domain")));
            return;
        }
    };
    let body = match extract::<serde_json::Value>(req, None).await {
        Some(b) => b,
        None => {
            res.status_code(StatusCode::BAD_REQUEST);
            res.render(Json(ApiProblem::bad_request("invalid request body")));
            return;
        }
    };
    let driver = match body.get("driver").and_then(|v| v.as_str()) {
        Some(d) => d.to_string(),
        None => {
            res.status_code(StatusCode::BAD_REQUEST);
            res.render(Json(ApiProblem::bad_request(
                "driver is required — one of resend, zonemail, smtp",
            )));
            return;
        }
    };
    // D2: validate the typed DTO BEFORE persisting — a bad row must never
    // reach the registry, or the fail-closed culture gets a hole.
    let parts = match validate_email_driver_body(&driver, &body) {
        Ok(p) => p,
        Err(e) => {
            res.status_code(StatusCode::BAD_REQUEST);
            res.render(Json(ApiProblem::bad_request(&e)));
            return;
        }
    };
    match tenant.set_email_driver(&parts).await {
        Ok(row) => match email_driver_data(&row) {
            Ok(data) => {
                res.status_code(StatusCode::OK);
                res.render(Json(ApiResponse::ok(data)));
            }
            Err(e) => {
                // Can't happen for a row written under the current key —
                // M-8 makes it loud rather than guessing if it ever does.
                tracing::warn!(target: "auth::driver", error = %e, "freshly stored mail driver row unreadable");
                res.status_code(StatusCode::INTERNAL_SERVER_ERROR);
                res.render(Json(ApiProblem::server_error("failed to read mail driver config")));
            }
        },
        Err(e) => {
            tracing::warn!(target: "auth::driver", error = %e, "failed to store mail driver");
            res.status_code(StatusCode::INTERNAL_SERVER_ERROR);
            res.render(Json(ApiProblem::server_error("failed to store mail driver")));
        }
    }
}

#[endpoint(
    summary = "Read the tenant's mail-driver config (admin; full config incl. secrets)",
    responses(
        (status_code = 200, description = "The stored driver config", body = ApiResponse<EmailDriverData>),
        (status_code = 401, description = "No valid session", body = ApiProblem),
        (status_code = 403, description = "Caller is not an admin", body = ApiProblem),
        (status_code = 404, description = "No mail driver configured", body = ApiProblem),
        (status_code = 500, description = "Storage or reconstruction failure", body = ApiProblem),
    )
)]
pub async fn admin_email_driver_get(req: &mut Request, depot: &mut Depot, res: &mut Response) {
    let state = match depot.get_typed::<ServerState>() {
        Ok(s) => s,
        Err(_) => return,
    };
    let domain = match get_domain(req, state) {
        Some(d) => d.to_string(),
        None => return,
    };
    let mut tenant = match state.storage.tenant_by_domain(domain.as_str()) {
        Some(t) => t,
        None => {
            res.status_code(StatusCode::INTERNAL_SERVER_ERROR);
            res.render(Json(ApiProblem::server_error("no tenant for domain")));
            return;
        }
    };
    match tenant.email_driver_row().await {
        Ok(Some(row)) => match email_driver_data(&row) {
            Ok(data) => {
                res.status_code(StatusCode::OK);
                res.render(Json(ApiResponse::ok(data)));
            }
            Err(e) => {
                // M-8: a stored row that no longer decrypts (key rotated
                // without rekey, tampered row) is a loud 500 — the config
                // is NOT renderable, and the ciphertext must never be
                // handed out as if it were the secrets.
                tracing::warn!(target: "auth::driver", error = %e, "stored mail driver row unreadable");
                res.status_code(StatusCode::INTERNAL_SERVER_ERROR);
                res.render(Json(ApiProblem::server_error("failed to read mail driver config")));
            }
        },
        Ok(None) => {
            res.status_code(StatusCode::NOT_FOUND);
            res.render(Json(ApiProblem::not_found("no mail driver configured")));
        }
        Err(e) => {
            tracing::warn!(target: "auth::driver", error = %e, "failed to read mail driver");
            res.status_code(StatusCode::INTERNAL_SERVER_ERROR);
            res.render(Json(ApiProblem::server_error("failed to read mail driver")));
        }
    }
}

#[endpoint(
    summary = "Delete the tenant's mail-driver config (admin)",
    responses(
        (status_code = 200, description = "Mail driver deleted", body = ApiResponse<()>),
        (status_code = 401, description = "No valid session", body = ApiProblem),
        (status_code = 403, description = "Caller is not an admin", body = ApiProblem),
        (status_code = 404, description = "No mail driver configured", body = ApiProblem),
        (status_code = 500, description = "Storage failure", body = ApiProblem),
    )
)]
pub async fn admin_email_driver_delete(
    req: &mut Request,
    depot: &mut Depot,
    res: &mut Response,
) {
    let state = match depot.get_typed::<ServerState>() {
        Ok(s) => s,
        Err(_) => return,
    };
    let domain = match get_domain(req, state) {
        Some(d) => d.to_string(),
        None => return,
    };
    let mut tenant = match state.storage.tenant_by_domain(domain.as_str()) {
        Some(t) => t,
        None => {
            res.status_code(StatusCode::INTERNAL_SERVER_ERROR);
            res.render(Json(ApiProblem::server_error("no tenant for domain")));
            return;
        }
    };
    match tenant.delete_email_driver().await {
        Ok(true) => {
            res.status_code(StatusCode::OK);
            res.render(Json(ApiResponse::ok(())));
        }
        Ok(false) => {
            res.status_code(StatusCode::NOT_FOUND);
            res.render(Json(ApiProblem::not_found("no mail driver configured")));
        }
        Err(e) => {
            tracing::warn!(target: "auth::driver", error = %e, "failed to delete mail driver");
            res.status_code(StatusCode::INTERNAL_SERVER_ERROR);
            res.render(Json(ApiProblem::server_error("failed to delete mail driver")));
        }
    }
}

#[endpoint(
    summary = "Set the tenant's SMS-driver config (admin) — validated DTO, upserted row",
    responses(
        (status_code = 200, description = "SMS driver stored", body = ApiResponse<SmsDriverData>),
        (status_code = 400, description = "Invalid driver config (DTO validation)", body = ApiProblem),
        (status_code = 401, description = "No valid session", body = ApiProblem),
        (status_code = 403, description = "Caller is not an admin", body = ApiProblem),
        (status_code = 500, description = "Storage failure", body = ApiProblem),
    )
)]
pub async fn admin_sms_driver_set(req: &mut Request, depot: &mut Depot, res: &mut Response) {
    let state = match depot.get_typed::<ServerState>() {
        Ok(s) => s,
        Err(_) => return,
    };
    let domain = match get_domain(req, state) {
        Some(d) => d.to_string(),
        None => return,
    };
    let mut tenant = match state.storage.tenant_by_domain(domain.as_str()) {
        Some(t) => t,
        None => {
            res.status_code(StatusCode::INTERNAL_SERVER_ERROR);
            res.render(Json(ApiProblem::server_error("no tenant for domain")));
            return;
        }
    };
    let body = match extract::<serde_json::Value>(req, None).await {
        Some(b) => b,
        None => {
            res.status_code(StatusCode::BAD_REQUEST);
            res.render(Json(ApiProblem::bad_request("invalid request body")));
            return;
        }
    };
    // D2: validate before persist — the whole body IS the provider DTO.
    let settings = match validate_sms_driver_body(&body) {
        Ok(s) => s,
        Err(e) => {
            res.status_code(StatusCode::BAD_REQUEST);
            res.render(Json(ApiProblem::bad_request(&e)));
            return;
        }
    };
    match tenant.set_sms_driver(DRIVER_ALISMS, &settings).await {
        Ok(row) => match crate::crypto::decrypt_secret_strict(&row.settings) {
            // Can't happen for a row written under the current key — M-8
            // makes it loud rather than guessing if it ever does.
            Ok(plain) => {
                res.status_code(StatusCode::OK);
                res.render(Json(ApiResponse::ok(SmsDriverData {
                    driver: row.driver.clone(),
                    settings: plain,
                })));
            }
            Err(e) => {
                tracing::warn!(target: "auth::driver", error = %e, "freshly stored SMS driver row unreadable");
                res.status_code(StatusCode::INTERNAL_SERVER_ERROR);
                res.render(Json(ApiProblem::server_error("failed to read SMS driver config")));
            }
        },
        Err(e) => {
            tracing::warn!(target: "auth::driver", error = %e, "failed to store SMS driver");
            res.status_code(StatusCode::INTERNAL_SERVER_ERROR);
            res.render(Json(ApiProblem::server_error("failed to store SMS driver")));
        }
    }
}

#[endpoint(
    summary = "Read the tenant's SMS-driver config (admin; full config incl. secrets)",
    responses(
        (status_code = 200, description = "The stored driver config", body = ApiResponse<SmsDriverData>),
        (status_code = 401, description = "No valid session", body = ApiProblem),
        (status_code = 403, description = "Caller is not an admin", body = ApiProblem),
        (status_code = 404, description = "No SMS driver configured", body = ApiProblem),
        (status_code = 500, description = "Storage or reconstruction failure", body = ApiProblem),
    )
)]
pub async fn admin_sms_driver_get(req: &mut Request, depot: &mut Depot, res: &mut Response) {
    let state = match depot.get_typed::<ServerState>() {
        Ok(s) => s,
        Err(_) => return,
    };
    let domain = match get_domain(req, state) {
        Some(d) => d.to_string(),
        None => return,
    };
    let mut tenant = match state.storage.tenant_by_domain(domain.as_str()) {
        Some(t) => t,
        None => {
            res.status_code(StatusCode::INTERNAL_SERVER_ERROR);
            res.render(Json(ApiProblem::server_error("no tenant for domain")));
            return;
        }
    };
    match tenant.sms_driver_row().await {
        Ok(Some(row)) => match crate::crypto::decrypt_secret_strict(&row.settings) {
            // M-8: a stored row that no longer decrypts (key rotated
            // without rekey, tampered row) is a loud 500 — the ciphertext
            // must never be handed out as if it were the secrets.
            Ok(plain) => {
                res.status_code(StatusCode::OK);
                res.render(Json(ApiResponse::ok(SmsDriverData {
                    driver: row.driver.clone(),
                    settings: plain,
                })));
            }
            Err(e) => {
                tracing::warn!(target: "auth::driver", error = %e, "stored SMS driver row unreadable");
                res.status_code(StatusCode::INTERNAL_SERVER_ERROR);
                res.render(Json(ApiProblem::server_error("failed to read SMS driver config")));
            }
        },
        Ok(None) => {
            res.status_code(StatusCode::NOT_FOUND);
            res.render(Json(ApiProblem::not_found("no SMS driver configured")));
        }
        Err(e) => {
            tracing::warn!(target: "auth::driver", error = %e, "failed to read SMS driver");
            res.status_code(StatusCode::INTERNAL_SERVER_ERROR);
            res.render(Json(ApiProblem::server_error("failed to read SMS driver")));
        }
    }
}

#[endpoint(
    summary = "Delete the tenant's SMS-driver config (admin)",
    responses(
        (status_code = 200, description = "SMS driver deleted", body = ApiResponse<()>),
        (status_code = 401, description = "No valid session", body = ApiProblem),
        (status_code = 403, description = "Caller is not an admin", body = ApiProblem),
        (status_code = 404, description = "No SMS driver configured", body = ApiProblem),
        (status_code = 500, description = "Storage failure", body = ApiProblem),
    )
)]
pub async fn admin_sms_driver_delete(req: &mut Request, depot: &mut Depot, res: &mut Response) {
    let state = match depot.get_typed::<ServerState>() {
        Ok(s) => s,
        Err(_) => return,
    };
    let domain = match get_domain(req, state) {
        Some(d) => d.to_string(),
        None => return,
    };
    let mut tenant = match state.storage.tenant_by_domain(domain.as_str()) {
        Some(t) => t,
        None => {
            res.status_code(StatusCode::INTERNAL_SERVER_ERROR);
            res.render(Json(ApiProblem::server_error("no tenant for domain")));
            return;
        }
    };
    match tenant.delete_sms_driver().await {
        Ok(true) => {
            res.status_code(StatusCode::OK);
            res.render(Json(ApiResponse::ok(())));
        }
        Ok(false) => {
            res.status_code(StatusCode::NOT_FOUND);
            res.render(Json(ApiProblem::not_found("no SMS driver configured")));
        }
        Err(e) => {
            tracing::warn!(target: "auth::driver", error = %e, "failed to delete SMS driver");
            res.status_code(StatusCode::INTERNAL_SERVER_ERROR);
            res.render(Json(ApiProblem::server_error("failed to delete SMS driver")));
        }
    }
}
#[cfg(all(test, janux_internal_tests))]
mod tests {
    use super::*;
    use crate::config::OnConflict;
    use crate::db::Storage;
    use crate::server::{JanuxConfig, ServerState};

    /// The shared D2-test harness: encryption key installed (settings are
    /// encrypted at rest), fresh storage.
    async fn driver_test_storage() -> (Storage, tempfile::TempDir) {
        let _ = crate::crypto::setup_encryption_key(&"0".repeat(64));
        let tmp = tempfile::tempdir().expect("tempdir");
        let storage = Storage::init(tmp.path()).await.expect("storage init");
        (storage, tmp)
    }

    fn zonemail_body(api_key_label: Option<&str>) -> serde_json::Value {
        let mut body = serde_json::json!({
            "driver": "zonemail",
            "base_url": "http://zonemail.test",
            "from": "noreply@{domain}",
            "template": "email-template.html",
            "verify_url": "https://drv.test/login",
        });
        if let Some(label) = api_key_label {
            body["api_key_label"] = serde_json::json!(label);
        }
        body
    }

    /// D2: the mutation boundary validates the typed DTO — unknown drivers,
    /// missing fields, ill-typed fields, and the zonemail api_token /
    /// api_key_label contradiction are all refused BEFORE anything persists.
    #[test]
    fn driver_config_validation_is_fail_closed() {
        let base = zonemail_body(None);
        assert!(validate_email_driver_body("zonemail", &base).is_ok());

        // Unknown driver.
        let e = validate_email_driver_body("postfix", &base).expect_err("unknown driver");
        assert!(e.contains("unknown mail driver"), "{e}");

        // Missing required field (zonemail needs base_url).
        let mut missing = base.clone();
        missing
            .as_object_mut()
            .expect("object")
            .remove("base_url");
        let e = validate_email_driver_body("zonemail", &missing).expect_err("missing base_url");
        assert!(e.contains("invalid zonemail"), "{e}");

        // Ill-typed field.
        let mut bad = base.clone();
        bad["verify_url"] = serde_json::json!(42);
        assert!(validate_email_driver_body("zonemail", &bad).is_err());

        // D3 contradiction: api_token + api_key_label together.
        let mut both = zonemail_body(Some("mailer"));
        both["api_token"] = serde_json::json!("pasted");
        let e = validate_email_driver_body("zonemail", &both).expect_err("contradiction");
        assert!(e.contains("mutually exclusive"), "{e}");

        // The shared fields never live in the settings blob.
        let parts = validate_email_driver_body("zonemail", &zonemail_body(Some("mailer")))
            .expect("valid");
        assert_eq!(parts.from, "noreply@{domain}");
        let settings: serde_json::Value = serde_json::from_str(&parts.settings).expect("json");
        assert!(settings.get("from").is_none(), "shared column leaked into settings");
        assert!(settings.get("driver").is_none(), "discriminator leaked into settings");
        assert_eq!(
            settings.get("api_key_label").and_then(|v| v.as_str()),
            Some("mailer")
        );

        // SMS: every OTPDTO field is required.
        assert!(validate_sms_driver_body(&serde_json::json!({"api_key": "k"})).is_err());
        let sms = serde_json::json!({
            "api_key": "k", "api_secret": "s", "template_code": "t",
            "sign_name": "n", "region_id": "r", "endpoint": "e",
        });
        assert!(validate_sms_driver_body(&sms).is_ok());
    }

    /// D2: a stored row round-trips through the typed DTO — settings are
    /// ENCRYPTED at rest, the shared columns re-merge into the JSON, and the
    /// reconstructed config selects the same backend with the same fields.
    #[tokio::test]
    async fn email_driver_row_round_trips_through_the_typed_dto() {
        let (storage, _tmp) = driver_test_storage().await;
        storage.new_tenant("drv-round").await.expect("tenant");
        let mut tenant = storage.tenant_by_id("drv-round").expect("tenant");
        let parts =
            validate_email_driver_body("zonemail", &zonemail_body(Some("mailer")))
                .expect("valid body");
        let row = tenant.set_email_driver(&parts).await.expect("set");
        assert_eq!(row.driver, "zonemail");
        assert_eq!(row.sender, "noreply@{domain}");
        assert!(
            !row.settings.contains("zonemail.test"),
            "settings are encrypted at rest, got: {}",
            row.settings
        );

        let cfg = mail_config_from_row(&row).expect("reconstruct");
        assert_eq!(cfg.forced.as_deref(), Some("zonemail"));
        assert!(cfg.resend.is_none() && cfg.smtp.is_none());
        let z = cfg.zonemail.as_ref().expect("zonemail");
        assert_eq!(z.base_url, "http://zonemail.test");
        assert_eq!(z.from, "noreply@{domain}");
        assert_eq!(z.template, "email-template.html");
        assert_eq!(z.verify_url, "https://drv.test/login");
        assert_eq!(z.api_key_label.as_deref(), Some("mailer"));
        assert_eq!(z.api_token, None);
        // The row IS the selection — `build_mailer`'s priority dance agrees.
        assert_eq!(crate::mailer::selected_backend(&cfg), Some("zonemail"));
        assert!(crate::mailer::build_mailer(&cfg).is_some());

        // Upsert replaces the ONE row — never appends a twin.
        let parts2 = validate_email_driver_body(
            "zonemail",
            &serde_json::json!({
                "driver": "zonemail",
                "base_url": "http://zonemail2.test",
                "from": "noreply@{domain}",
                "template": "email-template.html",
                "verify_url": "https://drv.test/login",
                "api_token": "static",
            }),
        )
        .expect("valid body");
        let row2 = tenant.set_email_driver(&parts2).await.expect("upsert");
        assert_eq!(row2.id, row.id, "upsert UPDATEs the same row");
        let rows = EmailDriver::filter(EmailDriver::fields().tenant_id().eq("drv-round"))
            .exec(&mut tenant.database)
            .await
            .expect("select");
        assert_eq!(rows.len(), 1, "one row per tenant");
        let cfg2 = mail_config_from_row(&row2).expect("reconstruct");
        assert_eq!(
            cfg2.zonemail.as_ref().expect("zonemail").api_token.as_deref(),
            Some("static")
        );

        // Delete removes it; deleting again is `false`, not an error.
        assert!(tenant.delete_email_driver().await.expect("delete"));
        assert!(!tenant.delete_email_driver().await.expect("delete again"));
        assert!(tenant.email_driver_row().await.expect("row gone").is_none());
    }

    /// The SMS row round-trips the same way (whole DTO = encrypted blob).
    #[tokio::test]
    async fn sms_driver_row_round_trips() {
        let (storage, _tmp) = driver_test_storage().await;
        storage.new_tenant("drv-sms").await.expect("tenant");
        let mut tenant = storage.tenant_by_id("drv-sms").expect("tenant");
        let settings = validate_sms_driver_body(&serde_json::json!({
            "api_key": "k", "api_secret": "s", "template_code": "t",
            "sign_name": "n", "region_id": "cn-test", "endpoint": "dysmsapi.test",
        }))
        .expect("valid");
        let row = tenant
            .set_sms_driver(DRIVER_ALISMS, &settings)
            .await
            .expect("set");
        assert!(!row.settings.contains("dysmsapi.test"), "encrypted at rest");
        let dto = otp_config_from_row(&row).expect("reconstruct");
        assert_eq!(dto.api_key, "k");
        assert_eq!(dto.endpoint, "dysmsapi.test");
        assert!(tenant.delete_sms_driver().await.expect("delete"));
        assert!(tenant.sms_driver_row().await.expect("gone").is_none());
    }

    /// D2 seed bootstrap: the seed file writes the tenant's driver rows under
    /// `on_conflict` — `warning` leaves an existing row untouched (drift
    /// tolerated), `update` makes the config authoritative. One row per
    /// tenant in both modes.
    #[tokio::test]
    async fn seed_driver_bootstrap_follows_on_conflict() {
        let (mut storage, _tmp) = driver_test_storage().await;
        let raw = |from: &str| {
            format!(
                r#"
name = "drv-seed"
domains = [{{ id = "drv.test", cors = [] }}]
roles = ["root"]
policies = []
users = [{{ external_id = "root", active = true, roles = ["root"] }}]

[smtp]
host = "smtp.drv.test"
from = "{from}"
template = "email-template.html"
verify_url = "https://drv.test/login"
"#
            )
        };
        let dto: crate::seed::TenantDTO =
            toml::from_str(&raw("noreply@one.test")).expect("dto parses");
        dto.save(&mut storage, OnConflict::Warning, true)
            .await
            .expect("first seed");
        let row = {
            let mut tenant = storage.tenant_by_id("drv-seed").expect("tenant");
            tenant
                .email_driver_row()
                .await
                .expect("row")
                .expect("the seed bootstrapped a row")
        };
        assert_eq!(row.driver, "smtp");
        assert_eq!(row.sender, "noreply@one.test");

        // warning: the existing row wins over changed config.
        let dto2: crate::seed::TenantDTO =
            toml::from_str(&raw("noreply@two.test")).expect("dto parses");
        dto2.save(&mut storage, OnConflict::Warning, true)
            .await
            .expect("re-seed");
        let row = {
            let mut tenant = storage.tenant_by_id("drv-seed").expect("tenant");
            tenant.email_driver_row().await.expect("row").expect("row")
        };
        assert_eq!(
            row.sender, "noreply@one.test",
            "warning mode leaves the admin/runtime row untouched"
        );

        // update: the config file is authoritative.
        dto2.save(&mut storage, OnConflict::Update, true)
            .await
            .expect("update re-seed");
        let mut tenant = storage.tenant_by_id("drv-seed").expect("tenant");
        let row = tenant.email_driver_row().await.expect("row").expect("row");
        assert_eq!(row.sender, "noreply@two.test");
        let rows = EmailDriver::filter(EmailDriver::fields().tenant_id().eq("drv-seed"))
            .exec(&mut tenant.database)
            .await
            .expect("select");
        assert_eq!(rows.len(), 1, "still exactly one row");
    }

    /// Q5 + G-131: a RUNTIME tenant (no seed entry) gets email capability
    /// with no restart — its domain resolves mail config from the DB (the
    /// admin-set row when there is one, the instance-level default when
    /// there is not), and the tenant's own row always wins.
    #[tokio::test]
    async fn runtime_tenant_mail_config_needs_no_restart() {
        let (storage, _tmp) = driver_test_storage().await;
        storage.new_tenant("rt-tenant").await.expect("tenant");
        storage
            .add_domain("rt.test", "rt-tenant")
            .await
            .expect("domain");
        {
            let mut tenant = storage.tenant_by_id("rt-tenant").expect("tenant");
            let parts =
                validate_email_driver_body("zonemail", &zonemail_body(None)).expect("valid");
            tenant.set_email_driver(&parts).await.expect("row");
        }
        // An instance default that DIFFERS — the tenant's row must win.
        let config = JanuxConfig {
            zonemail: Some(crate::config::ZonemailDTO {
                base_url: "http://instance-default.test".to_string(),
                from: "noreply@{domain}".to_string(),
                template: "email-template.html".to_string(),
                verify_url: "https://instance.test/login".to_string(),
                api_token: None,
                api_key_label: None,
            }),
            ..JanuxConfig::default()
        };
        let state = ServerState::create_with(storage, false, false, &config)
            .await
            .expect("state");
        let mail = state.mail_config("rt.test").await.expect("mail config");
        let z = mail.zonemail.as_ref().expect("zonemail");
        assert_eq!(z.base_url, "http://zonemail.test", "the row wins");
        assert_eq!(mail.forced.as_deref(), Some("zonemail"));

        // Q1: the `{domain}` sender template derives at ceremony time.
        let mut derived = mail.clone();
        crate::mailer::derive_sender_template(&mut derived, "rt.test");
        assert_eq!(
            derived.zonemail.as_ref().expect("zonemail").from,
            "noreply@rt.test"
        );
        // Idempotent: a second derivation is a no-op.
        crate::mailer::derive_sender_template(&mut derived, "other.test");
        assert_eq!(
            derived.zonemail.as_ref().expect("zonemail").from,
            "noreply@rt.test"
        );

        // An unknown domain has no tenant — no config, not even the default.
        assert!(state.mail_config("unknown.test").await.is_none());
    }

    /// D2 schema pin: the driver tables `push_schema` creates from the models
    /// are EXACTLY the tables the tolerant migration (`migrate_driver_tables`)
    /// adds to an upgraded database — same names, one-row-per-tenant indexes
    /// included. A toasty naming change that drifts from the hand-written DDL
    /// would silently orphan the migration's tables on upgrades; this fails
    /// instead.
    #[tokio::test]
    async fn driver_table_names_match_the_migration_ddl() {
        let (storage, tmp) = driver_test_storage().await;
        drop(storage);
        let db_path = tmp.path().join("janux.db").display().to_string();
        let db = turso::Builder::new_local(&db_path)
            .build()
            .await
            .expect("open the test db");
        let conn = db.connect().expect("connect");
        let mut rows = conn
            .query(
                "SELECT name FROM sqlite_master WHERE name LIKE '%driver%' ORDER BY name",
                (),
            )
            .await
            .expect("query");
        let mut names = Vec::new();
        while let Some(row) = rows.next().await.expect("next") {
            let name: String = row.get(0).expect("name");
            names.push(name);
        }
        // The `sqlite_autoindex_*` sidecars are libSQL's record of the
        // CREATE UNIQUE INDEX (push_schema's on a fresh db, the migration's
        // on an upgraded one — same names, same sidecars either way).
        assert_eq!(
            names,
            vec![
                "email_drivers".to_string(),
                "sms_drivers".to_string(),
                "sqlite_autoindex_email_drivers_1".to_string(),
                "sqlite_autoindex_sms_drivers_1".to_string(),
                "uniq_email_drivers_tenant".to_string(),
                "uniq_sms_drivers_tenant".to_string(),
            ],
            "push_schema table names must match the migration DDL exactly"
        );
    }

    /// Q5: with NO row of its own, a tenant falls back to the instance-level
    /// default — config-only bootstrap, no restart, no seed entry.
    #[tokio::test]
    async fn instance_defaults_apply_when_tenant_has_no_row() {
        let (storage, _tmp) = driver_test_storage().await;
        storage.new_tenant("q5-tenant").await.expect("tenant");
        storage
            .add_domain("q5.test", "q5-tenant")
            .await
            .expect("domain");
        let config = JanuxConfig {
            zonemail: Some(crate::config::ZonemailDTO {
                base_url: "http://zonemail.test".to_string(),
                from: "noreply@{domain}".to_string(),
                template: "email-template.html".to_string(),
                verify_url: "https://q5.test/login".to_string(),
                api_token: None,
                api_key_label: None,
            }),
            ..JanuxConfig::default()
        };
        let state = ServerState::create_with(storage, false, false, &config)
            .await
            .expect("state");
        let mail = state
            .mail_config("q5.test")
            .await
            .expect("instance default applies");
        assert_eq!(
            mail.zonemail.as_ref().expect("zonemail").base_url,
            "http://zonemail.test"
        );
    }
}
