use crate::domain::Domain;
use crate::jwt::InvalidJwt;
use crate::key::Key;
use crate::policy::Policy;
use crate::server::JanuxConfig;
use crate::tenant::TenantRecord;
use anyhow::Result;
use dashmap::DashMap;
use dashmap::mapref::entry::Entry;
use dashmap::mapref::one::RefMut;
use salvo::oapi::ToSchema;
use serde::de::DeserializeOwned;
use std::collections::HashSet;
use tracing::info;

use crate::jwt::{JwtOidcParams, jwt_authenticate, jwt_decode};

use serde::{Deserialize, Serialize};
use std::path::Path;

use tokio::fs::*;

#[derive(Eq, Clone, Hash, Debug, PartialEq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "lowercase")]
#[allow(clippy::upper_case_acronyms)] // OTP/TOTP are domain acronyms
pub enum AuthType {
    PassKey,
    Email,
    OTP,
    OAuth2,
    TOTP,
}

impl AuthType {
    pub fn as_str(&self) -> &'static str {
        match self {
            AuthType::PassKey => "passkey",
            AuthType::Email => "email",
            AuthType::OTP => "otp",
            AuthType::OAuth2 => "oauth2",
            AuthType::TOTP => "totp",
        }
    }
    pub fn _all_str() -> HashSet<&'static str> {
        let mut ret = HashSet::new();
        ret.insert("passkey");
        ret.insert("email");
        ret.insert("otp");
        ret.insert("oauth2");
        ret.insert("totp");
        ret
    }
}

pub fn amr_values(mfa: &HashSet<String>) -> Option<Vec<String>> {
    let mut out: Vec<String> = mfa
        .iter()
        .filter_map(|label| match label.as_str() {
            "passkey" => Some("hwk"),
            "email" => Some("mca"),
            "otp" => Some("sms"),
            "totp" => Some("otp"),
            _ => None, // "oauth2", legacy "Social", anything unknown
        })
        .map(str::to_string)
        .collect();
    if out.is_empty() {
        return None;
    }
    out.sort();
    out.dedup();
    Some(out)
}

/// The `acr` vocabulary is the factor names themselves — the same vocabulary
/// discovery advertises in `acr_values_supported` (G-94), not opaque numeric
/// levels. A multi-factor session reports the *strongest* factor achieved per
/// the order below; the full method list always travels in `amr` (RFC 8176).
/// Internal labels map to their external names (`oauth2`/legacy `Social` →
/// `social`). The canonical step-up session (`{email, totp}`) reports `totp`,
/// preserving the old `"2"` = MFA semantics.
pub fn acr_value(mfa: &HashSet<String>) -> Option<String> {
    if mfa.is_empty() {
        return None;
    }
    // Strongest first: hardware-backed user-verified passkeys are
    // phishing-resistant; TOTP step-up next; then possession factors;
    // federated login inherits the external IdP's (unknown) assurance.
    const STRENGTH_ORDER: &[(&str, &str)] = &[
        ("passkey", "passkey"),
        ("totp", "totp"),
        ("otp", "otp"),
        ("email", "email"),
        ("oauth2", "social"),
        ("Social", "social"),
    ];
    if let Some((_, external)) = STRENGTH_ORDER
        .iter()
        .find(|(internal, _)| mfa.contains(*internal))
    {
        return Some(external.to_string());
    }
    // Unknown factor label (forward-compat): deterministic first-sorted label
    // so a non-empty set never loses the claim.
    mfa.iter().min().cloned()
}

#[derive(Debug, PartialEq, toasty::Embed, Serialize, Deserialize, Clone, ToSchema)]
#[allow(clippy::upper_case_acronyms)] // HTTP method names are uppercase by convention
pub enum HttpMethod {
    #[column(variant = 1)]
    GET,

    #[column(variant = 2)]
    POST,

    #[column(variant = 3)]
    PUT,

    #[column(variant = 4)]
    OPTIONS,

    #[column(variant = 5)]
    DELETE,

    #[column(variant = 6)]
    PATCH,

    #[column(variant = 7)]
    CONNECT,

    #[column(variant = 8)]
    HEAD,

    #[column(variant = 9)]
    TRACE,
}

impl std::fmt::Display for HttpMethod {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let s = match self {
            HttpMethod::CONNECT => "CONNECT",
            HttpMethod::HEAD => "HEAD",
            HttpMethod::TRACE => "TRACE",
            HttpMethod::PATCH => "PATCH",
            HttpMethod::DELETE => "DELETE",
            HttpMethod::OPTIONS => "OPTIONS",
            HttpMethod::PUT => "PUT",
            HttpMethod::POST => "POST",
            HttpMethod::GET => "GET",
        };
        f.write_str(s)
    }
}

#[derive(Serialize, Deserialize, Clone, Debug, Default)]
pub struct JwtData {
    /// The user's surrogate key (`User.id`, UUID) as a string — matches
    /// the token `sub`. Stable across renames.
    pub user: String,
    /// The login name at mint time (SCIM `userName`); informational — all
    /// authorization decisions key off `user`.
    pub username: String,
    pub domain: String,
    pub mfa: HashSet<String>,
    pub roles: HashSet<String>,
    /// Group name-paths at mint/refresh (one root→leaf path per direct
    /// membership, e.g. "Company/Engineering/Backend" — D-G3). Omitted from
    /// the wire when empty; `serde(default)` keeps pre-field tokens
    /// verifiable — the `typ` field's pattern.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub groups: Vec<String>,
    /// Token-type marker in the payload: `None` for ordinary sessions;
    /// `Some(API_KEY_TYP)` for a long-lived API key; `Some(OIDC_ACCESS_TYP)`
    /// for OIDC access tokens. INFORMATIONAL (R6): no gate reads it for
    /// authorization — the sole surviving refusal is `refresh_jwt`'s direct
    /// U13 check ("is this token refreshable?"), a routing read at that one
    /// call site. Absent from the wire for sessions (`skip_serializing_if`),
    /// so existing tokens verify unchanged and `serde(default)` keeps them
    /// deserializable.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub typ: Option<String>,
    /// OIDC scope string (bearer access tokens); None for sessions/keys.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scope: Option<String>,
    /// Token jti (bearer access tokens); None for sessions/keys.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub jti: Option<String>,
    /// Registered client_id the token was minted for (OIDC flows); None otherwise.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_id: Option<String>,
}

/// The payload `typ` marker stamped on a long-lived API key (see
/// `apikey::mint`). An API key is a session JWT carrying this marker.
/// Informational under R6 — the one read that remains is `refresh_jwt`'s
/// direct U13 refusal (keys never self-extend), via `TokenPayload::typ()`.
pub const API_KEY_TYP: &str = "api_key+jwt";

/// Informational marker on OIDC access tokens (paths 5-7). Read by no gate (U11).
pub const OIDC_ACCESS_TYP: &str = "oidc_access+jwt";

pub trait TokenPayload {
    fn bound_domain(&self) -> Option<&str>;
    fn typ(&self) -> Option<&str>;
    fn jwt_data(&self) -> Option<&JwtData>;
    /// The `client:<id>` username convention machine principals
    /// (`client_credentials`) carry from mint time. `validate_token` uses it
    /// to scope the client-deletion revocation-marker check (G-123) to
    /// machine tokens only, so user sessions never pay the extra store
    /// lookup.
    fn machine_username(&self) -> Option<&str> {
        None
    }
}

impl TokenPayload for JwtData {
    fn bound_domain(&self) -> Option<&str> {
        Some(&self.domain)
    }
    fn typ(&self) -> Option<&str> {
        self.typ.as_deref()
    }
    fn jwt_data(&self) -> Option<&JwtData> {
        Some(self)
    }
    fn machine_username(&self) -> Option<&str> {
        self.username.strip_prefix("client:")
    }
}

impl TokenPayload for serde_json::Value {
    fn bound_domain(&self) -> Option<&str> {
        self.get("domain").and_then(|v| v.as_str())
    }
    fn typ(&self) -> Option<&str> {
        self.get("typ").and_then(|v| v.as_str())
    }
    fn jwt_data(&self) -> Option<&JwtData> {
        None
    }
    fn machine_username(&self) -> Option<&str> {
        self.get("username")
            .and_then(|v| v.as_str())
            .and_then(|u| u.strip_prefix("client:"))
    }
}

async fn ensure_dir(dir: &Path) -> Result<(), std::io::Error> {
    let exists = try_exists(dir).await?;
    if !exists {
        create_dir_all(dir).await?;
    }
    if metadata(dir).await?.is_dir() {
        Ok(())
    } else {
        Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("{} is not a directory", dir.display()),
        ))
    }
}

#[derive(Clone, Debug)]
pub struct JwtVerify {
    pub can_access: bool,
    pub jwt_data: JwtData,
    pub expect_mfa: bool,
    pub domain: String,
    pub auth_time: Option<usize>,
}

pub type PolicyCache = DashMap<String, DashMap<String, Vec<Policy>>>;

pub struct Tenant {
    pub name: String,
    pub database: toasty::Db,
    pub keys: DashMap<String, Key>, //domain -> Key
    pub policies: PolicyCache,      // domain -> role -> Policy
}

impl Tenant {
    /// Thin internal-family convenience: key selection via
    /// `current_key(domain)` and `aud = domain` (via `client_id`). It
    /// assembles NO payload — `crate::jwt::jwt_authenticate` remains the
    /// single encoder (R2's "collapse": the wrapper carries no divergent
    /// logic; the OIDC inline copies it replaced have been collapsed).
    pub async fn jwt_authenticate<T: Serialize + Clone>(
        &mut self,
        issuer: &str,
        domain: &str,
        sub: &str,
        data: &T,
        minutes: i32,
    ) -> Result<String> {
        let ekey = self.current_key(domain)?;
        let jwt = jwt_authenticate(
            issuer,
            sub,
            data,
            &ekey,
            minutes,
            JwtOidcParams {
                client_id: domain.to_string(),
                nonce: Some(uuid::Uuid::new_v4().to_string()),
                amr: None,
                acr: None,
                access_token: None,
                auth_time: None,
            },
        )?;
        Ok(jwt)
    }
    pub async fn jwt_verify<T>(&mut self, issuer: &str, sub: &str, token: &str) -> Result<T>
    where
        T: DeserializeOwned,
    {
        let all_data = jwt_decode::<T>(token, crate::jwt::VERIFICATION_GRACE_MINUTES, self).await?;
        if all_data.claims.iss != issuer {
            return Err(anyhow::anyhow!(
                "Invalid token issuer {} vs. {}",
                all_data.claims.iss,
                issuer
            ));
        }
        if all_data.claims.sub != sub {
            return Err(anyhow::anyhow!(
                "Invalid token subject {} vs. {}",
                all_data.claims.sub,
                sub
            ));
        }
        Ok(all_data.claims.data)
    }

    #[cfg(all(test, janux_internal_tests))]
    #[allow(dead_code)] // fixture: not exercised by every target's tests
    pub async fn authenticate_jwt(
        &mut self,
        mfa: &HashSet<String>,
        issuer: &str,
        domain: &str,
        user_name: &str,
        minutes: i32,
    ) -> Result<String> {
        // Test fixture: resolve by external join key, then mint by id. Credential-first
        // ceremonies resolve the user themselves (by credential or from a
        // just-created signup) and call [`Self::authenticate_jwt_by_id`].
        let user = self.user(user_name).await?;
        self.authenticate_jwt_by_id(mfa, issuer, domain, user.id, minutes)
            .await
    }

    /// UUID-keyed session-minting core (credential-first D3). Every factor
    /// resolves the user first — by credential (`resolve`), by name (legacy),
    /// or from a fresh signup — and mints through here, so the
    /// deactivated-user boundary and role/claim assembly live in one place.
    /// The `username` claim is transitional (legacy stored name, empty for
    /// nameless accounts) until the derived label is wired in Step 3.
    pub async fn authenticate_jwt_by_id(
        &mut self,
        mfa: &HashSet<String>,
        issuer: &str,
        domain: &str,
        user_id: uuid::Uuid,
        minutes: i32,
    ) -> Result<String> {
        let ekey = self.current_key(domain)?;
        let user = self.user_by_id(user_id).await?;
        // D2: the transitional `username` claim carries the DERIVED label
        // (email → mobile → UUID) — never a stored name, which is going away.
        // `sub` (the UUID) remains the only security input.
        let label = self.get_username(&user).await;
        // boundary: login is a central round-trip, so a deactivated user
        // cannot start a NEW session through any factor (email/OTP/TOTP/
        // passkey/social all mint through here). Already-issued tokens are
        // left to expire on their own — JWT verification stays stateless by
        // design; deactivation propagates within one token lifetime because
        // refresh (the only extension point) re-checks the user too.
        if !user.active {
            return Err(anyhow::anyhow!("user '{label}' is deactivated"));
        }
        let roles = self.effective_roles(user.id).await?;
        // D-G3: group-derived claims re-derive on every mint — the same two
        // calls feed the refresh path on rotation (G-128 posture).
        let groups = self.group_name_paths(user.id).await.unwrap_or_default();
        let data = JwtData {
            user: user.id.to_string(),
            username: label,
            mfa: mfa.clone(),
            domain: domain.to_string(),
            roles: HashSet::from_iter(roles.into_iter().map(|a| a.id)),
            groups,
            typ: None,
            scope: None,
            // U14: per-mint uniqueness — string-based revocation blacklists
            // the full token string, so a same-second re-mint with no entropy
            // left would be born revoked (the random nonce it replaced was
            // the old noise source; now_v7 is time-ordered).
            jti: Some(uuid::Uuid::now_v7().to_string()),
            client_id: None,
        };
        let jwt = jwt_authenticate(
            issuer,
            &user.id.to_string(),
            &data,
            &ekey,
            minutes,
            JwtOidcParams {
                client_id: domain.to_string(),
                nonce: None,
                amr: amr_values(mfa),
                acr: acr_value(mfa),
                access_token: None,
                // Fresh authentication just happened — stamp now (OIDC Core §2).
                auth_time: None,
            },
        )?;
        crate::ops::token_issued("session");
        Ok(jwt)
    }

    /// OIDC-family payload assembly (R5/U6) — the twin of
    /// [`Self::authenticate_jwt_by_id`] for bearer access tokens: the same
    /// deactivated-user boundary and the same role/group/label source
    /// (everything re-derives at every mint, G-128 posture), stamped with
    /// [`OIDC_ACCESS_TYP`] and echoing the `scope`/`jti`/`client_id`
    /// superset fields. The caller owns the envelope (`iss`/`aud`/`exp`/…)
    /// and signs through `crate::jwt::jwt_authenticate`.
    pub async fn oidc_token_data(
        &mut self,
        user_id: uuid::Uuid,
        domain: &str,
        mfa: &HashSet<String>,
        scope: &str,
        jti: &str,
        client_id: &str,
    ) -> Result<JwtData> {
        let user = self.user_by_id(user_id).await?;
        // D2: the transitional `username` claim carries the DERIVED label,
        // exactly as the session path does — `sub` (the UUID) is the only
        // security input.
        let label = self.get_username(&user).await;
        // boundary: mirrors the session path — a deactivated user cannot
        // mint a NEW token from a parked code, an approved device entry, or
        // a refresh. Already-issued tokens are left to expire on their own.
        if !user.active {
            return Err(anyhow::anyhow!("user '{label}' is deactivated"));
        }
        let roles = self.effective_roles(user.id).await?;
        let groups = self.group_name_paths(user.id).await.unwrap_or_default();
        Ok(JwtData {
            user: user.id.to_string(),
            username: label,
            mfa: mfa.clone(),
            domain: domain.to_string(),
            roles: HashSet::from_iter(roles.into_iter().map(|r| r.id)),
            groups,
            typ: Some(OIDC_ACCESS_TYP.to_string()),
            scope: Some(scope.to_string()),
            jti: Some(jti.to_string()),
            client_id: Some(client_id.to_string()),
        })
    }

    /// Mint a long-lived API key: a session-shaped JWT stamped with
    /// [`API_KEY_TYP`], carrying the minting session's identity (with `mfa`
    /// frozen at mint time) and an optional role subset. The caller supplies
    /// the requested lifetime in seconds; it is clamped into
    /// [`crate::utils::API_KEY_MIN_LIFETIME_SECS`,
    /// `crate::utils::API_KEY_MAX_LIFETIME_SECS`] and the EFFECTIVE value is
    /// returned alongside the token so the handler can echo it as
    /// `expires_in`. Signing uses the domain's current key, exactly like a
    /// session; `amr`/`acr` are left unset (an API key is not an OIDC token
    /// presented to a relying party).
    pub async fn mint_api_key(
        &mut self,
        issuer: &str,
        domain: &str,
        session: &JwtData,
        requested_secs: Option<i64>,
        roles: HashSet<String>,
    ) -> Result<(String, i64)> {
        let secs = crate::utils::clamp_api_key_lifetime_secs(requested_secs);
        let minutes = (secs / 60) as i32;
        let ekey = self.current_key(domain)?;
        let data = JwtData {
            user: session.user.clone(),
            username: session.username.clone(),
            domain: domain.to_string(),
            mfa: session.mfa.clone(),
            roles,
            groups: session.groups.clone(),
            typ: Some(API_KEY_TYP.to_string()),
            scope: None,
            // U14: per-mint uniqueness — see the session-mint site.
            jti: Some(uuid::Uuid::now_v7().to_string()),
            client_id: None,
        };
        let jwt = jwt_authenticate(
            issuer,
            &data.user,
            &data,
            &ekey,
            minutes,
            JwtOidcParams {
                client_id: domain.to_string(),
                nonce: None,
                amr: None,
                acr: None,
                access_token: None,
                // Mint time = the sudo-window freshness (C1: every token is
                // auth_time-fresh for 15 min). The one key-specific refusal
                // is U13 — it cannot refresh.
                auth_time: None,
            },
        )?;
        crate::ops::token_issued("api_key");
        Ok((jwt, secs))
    }
    pub async fn refresh_jwt(
        &mut self,
        issuer: &str,
        domain: &str,
        jwt: &str,
        minutes: i32,
    ) -> Result<String> {
        // U13 — the SOLE surviving `typ` gate in the tree (R6's one
        // exception): API keys never self-extend. Validation here is plain
        // (no `ValidateOpts` feature); the refusal below is a DIRECT
        // check — a refresh-routing read ("is this token refreshable?"),
        // consistent with typ-as-routing — so a stolen or long-lived key
        // can never enter the rotation chain. Keys live until `exp` or
        // explicit revoke. Every OTHER typ gate is gone: freshness is
        // auth_time-only (C1, `verify::session_is_fresh`), userinfo accepts
        // refresh tokens (C3); the router-mounted hoops go with R6 too (C5,
        // its own step).
        let decision = match crate::utils::validate_token::<JwtData>(
            self,
            issuer,
            domain,
            jwt,
            crate::utils::ValidateOpts::default(),
        )
        .await
        {
            Ok(decision) => decision,
            Err(crate::utils::TokenReject::Revoked) => {
                // H4: presenting an already-rotated (or logged-out) token
                // is a theft indicator — decode it (the signature is still
                // verified) to recover the chain identity and poison the
                // whole family, so the successor minted from the stolen
                // token stops rotating too (RFC 9700 §4.14.2 replay
                // response, mirroring the OIDC refresh path).
                if let Ok(tkn) =
                    jwt_decode::<JwtData>(jwt, crate::jwt::VERIFICATION_GRACE_MINUTES, self).await
                    && let Some(auth_time) = tkn.claims.auth_time
                {
                    crate::utils::poison_session_family(&tkn.claims.sub, auth_time).await;
                    tracing::warn!(
                        target: "auth::refresh",
                        sub = tkn.claims.sub.as_str(),
                        "internal session token replay detected; session family revoked"
                    );
                }
                return Err(anyhow::anyhow!(
                    "refresh token reuse detected; the session family has been revoked"
                ));
            }
            Err(e) => return Err(anyhow::anyhow!("{e}")),
        };
        // U13: the sole R6 exception — a direct refusal, not a primitive
        // feature. Keys live until `exp` or explicit revoke. (`typ()` is
        // `Option<&str>` — no deref needed; compare directly.)
        if decision.claims.data.typ() == Some(API_KEY_TYP) {
            return Err(anyhow::anyhow!(
                "an API key cannot refresh — keys live until exp or explicit revoke"
            ));
        }
        // H4: a family poisoned by an earlier reuse detection refuses
        // every surviving chain member — the stolen token's successors
        // must not keep rotating (RFC 9700 §4.14.2 replay response,
        // mirroring the OIDC refresh path).
        if let Some(auth_time) = decision.claims.auth_time
            && crate::utils::session_family_poisoned(&decision.claims.sub, auth_time).await
        {
            return Err(anyhow::anyhow!(
                "session token reuse was detected; the whole session chain has been revoked"
            ));
        }
        // G-151: absolute cap on the refresh CHAIN. Rotation preserves the
        // original `auth_time`, so without this a session refreshed every
        // 15 minutes never re-authenticates; the OIDC path bounds families
        // at 30 days and the internal chain — which gates the admin API —
        // now matches. A missing `auth_time` fails closed: the chain's age
        // cannot be proven.
        match decision.claims.auth_time {
            Some(auth_time)
                if jiff::Timestamp::now()
                    .as_second()
                    .saturating_sub(auth_time as i64)
                    <= crate::utils::INTERNAL_SESSION_MAX_AGE_SEC => {}
            _ => {
                return Err(anyhow::anyhow!(
                    "session exceeded its absolute lifetime; re-authentication required"
                ));
            }
        }
        let user_id = uuid::Uuid::try_parse(&decision.claims.data.user)
            .map_err(|_| anyhow::anyhow!("token subject is not a valid user id"))?;
        let user = match self.user_by_id(user_id).await {
            Ok(user) if user.active => user,
            Ok(_) => {
                return Err(anyhow::anyhow!(
                    "user '{}' is deactivated",
                    decision.claims.data.username
                ));
            }
            Err(_) => {
                return Err(anyhow::anyhow!(
                    "user '{}' no longer exists",
                    decision.claims.data.username
                ));
            }
        };
        let key = self.current_key(domain)?;
        // G-128: roles are authorization state, not authentication history —
        // reload them from the DB on every rotation (exactly as the login
        // path in `authenticate_jwt` does), so a revoked role stops
        // propagating within one token lifetime and a fresh grant is picked
        // up on the next refresh. `mfa` deliberately stays as-minted: it
        // records the factors proven at `auth_time` (and feeds amr/acr),
        // not the current credential inventory.
        let roles = self.effective_roles(user.id).await?;
        let mut d = decision.claims.data;
        // Re-derive the label on rotation (D2) — the claim tracks the
        // credential chain, not a stored name.
        d.username = self.get_username(&user).await;
        d.roles = HashSet::from_iter(roles.into_iter().map(|a| a.id));
        // REVIEW-FOCUS #1 (G-128 extended): group-derived claims re-derive on
        // rotation — without this, group roles and paths silently drop out of
        // every token at the first refresh.
        d.groups = self.group_name_paths(user.id).await.unwrap_or_default();
        // U14: a FRESH jti per rotation — the successor must never reproduce
        // the presented token (string-based revocation would then blacklist
        // the successor at birth; the nonce it replaced was the old entropy
        // source).
        d.jti = Some(uuid::Uuid::now_v7().to_string());
        // G-90: a client-shortened session stays shortened across
        // rotation — re-mint with the lifetime the presented token
        // itself carried (exp − iat), clamped into [1, `minutes`].
        // Callers that never requested a custom lifetime see no change
        // (presented == default).
        let presented_minutes = decision
            .claims
            .exp
            .saturating_sub(decision.claims.iat)
            .saturating_div(60)
            .clamp(1, minutes.max(1) as usize) as i32;
        let new_jwt = jwt_authenticate(
            issuer,
            &d.user,
            &d,
            &key,
            presented_minutes,
            JwtOidcParams {
                client_id: domain.to_string(),
                nonce: None,
                amr: amr_values(&d.mfa),
                acr: acr_value(&d.mfa),
                access_token: None,
                auth_time: decision.claims.auth_time,
            },
        )?;
        let exp = jiff::Timestamp::from_second(decision.claims.exp as i64)?;
        match crate::utils::revoke_token(self, jwt, Some(exp), "internal refresh rotation").await {
            Ok(true) => {
                crate::ops::token_refreshed("session");
                Ok(new_jwt)
            }
            Ok(false) => {
                // H4: presenting an already-rotated token indicates theft —
                // poison the whole session family so the successor minted
                // from the stolen token stops rotating too, instead of
                // living out its lifetime plus endless refreshes.
                if let Some(auth_time) = decision.claims.auth_time {
                    crate::utils::poison_session_family(&decision.claims.sub, auth_time).await;
                    tracing::warn!(
                        target: "auth::refresh",
                        sub = decision.claims.sub.as_str(),
                        "internal session token reuse detected; session family revoked"
                    );
                }
                Err(anyhow::anyhow!(
                    "refresh token reuse detected; the session family has been revoked"
                ))
            }
            Err(e) => Err(e),
        }
    }

    /// Count the login factors an account holds — credentials that can each
    /// complete a sign-in on their own. The self-removal last-factor guard
    /// refuses a removal that would drop this to zero: an account with no
    /// factor left is unrecoverable without an admin (G-101), so a
    /// self-service removal must never be the one that empties it.
    ///
    /// Every factor counts, TOTP included — discovery advertises it as a
    /// standalone sign-in (`verify` alone signs a user in) and `acr_value`
    /// ranks it among the login factors, so it is not merely a step-up. An
    /// email counts whether or not its `verified` flag is set: that flag feeds
    /// the `email_verified` claim (M3), never authentication. Passkeys and
    /// TOTP count only while `active`; a deactivated one cannot sign in.
    ///
    /// Keyed by user id (credential-first): direct `user_id` filters, no
    /// name resolution, so a nameless account is countable too. Used by the
    /// self-service last-factor guards.
    pub async fn login_factor_count_for_user(
        &mut self,
        user_id: uuid::Uuid,
        domain: &str,
    ) -> Result<usize> {
        use crate::email::Email;
        use crate::otp::OTP;
        use crate::passkey::Passkey;
        use crate::social::OAuth2;
        use crate::totp::Totp;

        let emails = Email::filter(Email::fields().user_id().eq(user_id))
            .exec(&mut self.database)
            .await?;
        let mobiles = OTP::filter(OTP::fields().user_id().eq(user_id))
            .exec(&mut self.database)
            .await?;
        let passkeys = Passkey::filter(
            Passkey::fields()
                .user_id()
                .eq(user_id)
                .and(Passkey::fields().domain_id().eq(domain))
                .and(Passkey::fields().active().eq(true)),
        )
        .exec(&mut self.database)
        .await?;
        let totps = Totp::filter(
            Totp::fields()
                .user_id()
                .eq(user_id)
                .and(Totp::fields().domain_id().eq(domain))
                .and(Totp::fields().active().eq(true)),
        )
        .exec(&mut self.database)
        .await?;
        let social = OAuth2::filter(OAuth2::fields().user_id().eq(user_id))
            .exec(&mut self.database)
            .await?;
        Ok(emails.len() + mobiles.len() + passkeys.len() + totps.len() + social.len())
    }

    pub async fn new(name: &str, db: toasty::Db) -> Result<Tenant> {
        let mut ret = Tenant {
            name: name.to_string(),
            database: db,
            keys: DashMap::new(),
            policies: DashMap::new(),
        };
        ret.policies = ret.all_policy_entries().await?;
        ret.keys = ret.active_key_cache().await?;
        Ok(ret)
    }
}

/// M3 micro-migration: a database created before `Email.verified` lacks the
/// column, and toasty's `push_schema` only issues `CREATE TABLE` (never
/// `ALTER`), so an old DB would fail every email query with "no such
/// column". Add the column idempotently before the schema push:
/// - fresh DB: no `emails` table yet → tolerated; `push_schema` creates the
///   table with the column;
/// - pre-M3 DB: column added; legacy rows default to NOT verified — the
///   honest state, since their provenance is unrecorded. They converge to
///   verified on the next ownership proof (magic-link signin, email-add
///   ceremony, or a social login whose upstream IdP asserts
///   `email_verified`);
/// - post-M3 DB: duplicate column → tolerated.
///
/// A genuine failure (I/O error) is logged and left to surface through the
/// toasty connection that opens the same file immediately after.
async fn migrate_email_verified(path: &Path) {
    async fn run(path: &Path) -> anyhow::Result<()> {
        let path_str = path.display().to_string();
        let db = turso::Builder::new_local(&path_str).build().await?;
        let conn = db.connect()?;
        conn.execute(
            "ALTER TABLE emails ADD COLUMN verified BOOLEAN NOT NULL DEFAULT FALSE",
            (),
        )
        .await?;
        Ok(())
    }
    if let Err(e) = run(path).await {
        let msg = e.to_string();
        let tolerated = msg.contains("duplicate column")
            || msg.contains("already exists")
            || msg.contains("no such table");
        if !tolerated {
            tracing::warn!(
                db = %path.display(),
                "email `verified` column migration skipped: {msg}"
            );
        }
    }
}

/// G-97 micro-migration: a database created before `Key.retired` lacks the
/// column, and toasty's `push_schema` only issues `CREATE TABLE` (never
/// `ALTER`), so an old DB would fail every key query with "no such column".
/// Same shape and tolerance rules as `migrate_email_verified`: fresh DBs
/// get the column from `push_schema`, pre-G-97 DBs get it added with the
/// honest default (every existing row keeps signing — nothing is retired
/// retroactively), post-G-97 DBs tolerate the duplicate.
async fn migrate_key_retired(path: &Path) {
    async fn run(path: &Path) -> anyhow::Result<()> {
        let path_str = path.display().to_string();
        let db = turso::Builder::new_local(&path_str).build().await?;
        let conn = db.connect()?;
        conn.execute(
            "ALTER TABLE keys ADD COLUMN retired BOOLEAN NOT NULL DEFAULT FALSE",
            (),
        )
        .await?;
        Ok(())
    }
    if let Err(e) = run(path).await {
        let msg = e.to_string();
        let tolerated = msg.contains("duplicate column")
            || msg.contains("already exists")
            || msg.contains("no such table");
        if !tolerated {
            tracing::warn!(
                db = %path.display(),
                "key `retired` column migration skipped: {msg}"
            );
        }
    }
}

/// Add the `redirect_uri` column to `social_providers` for a database that
/// predate it. `toasty::push_schema` never emits `ALTER TABLE`, so a provider
/// row created before this field existed (and a legacy `social_providers` table)
/// has no callback stored — the social-login authorize request would omit
/// `redirect_uri` and every real IdP would reject it. Backfill with `''`
/// (fail-closed: an empty callback makes the provider "misconfigured" until an
/// admin re-pins it via `provider/create`). Tolerate the idempotent cases so a
/// fresh DB (column already created by the model) and a re-migration are no-ops.
async fn migrate_social_redirect_uri(path: &Path) {
    async fn run(path: &Path) -> anyhow::Result<()> {
        let path_str = path.display().to_string();
        let db = turso::Builder::new_local(&path_str).build().await?;
        let conn = db.connect()?;
        conn.execute(
            "ALTER TABLE social_providers ADD COLUMN redirect_uri TEXT NOT NULL DEFAULT ''",
            (),
        )
        .await?;
        Ok(())
    }
    if let Err(e) = run(path).await {
        let msg = e.to_string();
        let tolerated = msg.contains("duplicate column")
            || msg.contains("already exists")
            || msg.contains("no such table");
        if !tolerated {
            tracing::warn!(
                db = %path.display(),
                "social_providers `redirect_uri` column migration skipped: {msg}"
            );
        }
    }
}

/// Add the `oauth2_config` column to `social_providers` for a database that
/// predate it. `toasty::push_schema` never emits `ALTER TABLE`, so a row
/// created before this field existed has no OAuth2 config — an empty column
/// means "OIDC discovery" (the `#[serde(default)]` on the model), so the
/// backfill `''` is exactly that: every legacy row stays an OIDC provider.
/// Tolerate the idempotent cases so a fresh DB (column already created by the
/// model) and a re-migration are no-ops.
async fn migrate_social_oauth2(path: &Path) {
    async fn run(path: &Path) -> anyhow::Result<()> {
        let path_str = path.display().to_string();
        let db = turso::Builder::new_local(&path_str).build().await?;
        let conn = db.connect()?;
        conn.execute(
            "ALTER TABLE social_providers ADD COLUMN oauth2_config TEXT NOT NULL DEFAULT ''",
            (),
        )
        .await?;
        Ok(())
    }
    if let Err(e) = run(path).await {
        let msg = e.to_string();
        let tolerated = msg.contains("duplicate column")
            || msg.contains("already exists")
            || msg.contains("no such table");
        if !tolerated {
            tracing::warn!(
                db = %path.display(),
                "social_providers `oauth2_config` column migration skipped: {msg}"
            );
        }
    }
}

/// Move the OIDC runtime state out of the Config store and onto the tables
/// that own it: `oidc.dcr` → `tenant_records.dcr_enabled`, and the
/// `oidc.client.<client_id>` JSON blob → the metadata columns on
/// `o_auth2_clients` (toasty's table name for the `OAuth2Client` model).
/// The Config store is being removed entirely; a subsequent migration drops
/// the table once the `Config` model is gone and these rows have been
/// lifted. Idempotent: the ALTERs tolerate existing columns, and the UPDATEs
/// simply re-match the same rows on a re-run. Fresh DBs (tables not created
/// yet — `push_schema` runs after the migrations) are tolerated like the
/// other migrations.
async fn migrate_oidc_state(path: &Path) {
    async fn run(path: &Path) -> anyhow::Result<()> {
        let path_str = path.display().to_string();
        let db = turso::Builder::new_local(&path_str).build().await?;
        let conn = db.connect()?;
        // Columns first — `push_schema` never emits ALTER TABLE, so a
        // pre-existing DB gets them here; a fresh DB already has them from
        // the model (tolerated below).
        for sql in [
            "ALTER TABLE tenant_records ADD COLUMN dcr_enabled BOOLEAN NOT NULL DEFAULT FALSE",
            "ALTER TABLE o_auth2_clients ADD COLUMN client_name TEXT",
            "ALTER TABLE o_auth2_clients ADD COLUMN backchannel_logout_uri TEXT",
            "ALTER TABLE o_auth2_clients ADD COLUMN post_logout_redirect_uris TEXT NOT NULL DEFAULT '[]'",
            "ALTER TABLE o_auth2_clients ADD COLUMN dynamic BOOLEAN NOT NULL DEFAULT FALSE",
        ] {
            if let Err(e) = conn.execute(sql, ()).await {
                let msg = e.to_string();
                let tolerated = msg.contains("duplicate column")
                    || msg.contains("already exists")
                    || msg.contains("no such table");
                if !tolerated {
                    return Err(anyhow::anyhow!("{sql}: {msg}"));
                }
            }
        }
        // `oidc.dcr` rows → dcr_enabled. The stored value is the JSON
        // literal `true`/`false` (the old config_set serialized it as text).
        conn.execute(
            "UPDATE tenant_records SET dcr_enabled = TRUE WHERE id IN (
                SELECT tenant_id FROM configs
                WHERE id = 'oidc.dcr' AND value = 'true'
            )",
            (),
        )
        .await?;
        // `oidc.client.<id>` rows → the metadata columns. The stored value
        // is the ClientMeta JSON; `json_extract` lifts each field (a missing
        // key extracts to SQL NULL → None / COALESCE defaults). The URIs
        // column keeps the JSON-array text form the model's Vec<String>
        // codec stores.
        conn.execute(
            "UPDATE o_auth2_clients SET
                client_name = (SELECT json_extract(c.value, '$.client_name') FROM configs c
                                 WHERE c.id = 'oidc.client.' || o_auth2_clients.id),
                backchannel_logout_uri = (SELECT json_extract(c.value, '$.backchannel_logout_uri') FROM configs c
                                 WHERE c.id = 'oidc.client.' || o_auth2_clients.id),
                post_logout_redirect_uris = COALESCE(
                    (SELECT json_extract(c.value, '$.post_logout_redirect_uris') FROM configs c
                      WHERE c.id = 'oidc.client.' || o_auth2_clients.id),
                    '[]'),
                dynamic = COALESCE(
                    (SELECT json_extract(c.value, '$.dynamic') FROM configs c
                      WHERE c.id = 'oidc.client.' || o_auth2_clients.id),
                    0)
             WHERE EXISTS (SELECT 1 FROM configs c WHERE c.id = 'oidc.client.' || o_auth2_clients.id)",
            (),
        )
        .await?;
        Ok(())
    }
    if let Err(e) = run(path).await {
        let msg = e.to_string();
        let tolerated = msg.contains("no such table") || msg.contains("no such column");
        if !tolerated {
            tracing::warn!(
                db = %path.display(),
                "OIDC state migration skipped: {msg}"
            );
        }
    }
}

/// Add the per-client CORS columns (`cors_derive_from_redirect_uris`,
/// `cors_origins`) to `o_auth2_clients` for databases that predate them.
/// `toasty::push_schema` never emits `ALTER TABLE`, so without this an old DB
/// would fail on any read/write of the new model fields. Same tolerant
/// posture as [`migrate_oidc_state`]: a fresh DB already has the columns from
/// the model, and a re-migration is a no-op.
async fn migrate_oauth2_cors(path: &Path) {
    async fn run(path: &Path) -> anyhow::Result<()> {
        let path_str = path.display().to_string();
        let db = turso::Builder::new_local(&path_str).build().await?;
        let conn = db.connect()?;
        for sql in [
            "ALTER TABLE o_auth2_clients ADD COLUMN cors_derive_from_redirect_uris BOOLEAN NOT NULL DEFAULT TRUE",
            "ALTER TABLE o_auth2_clients ADD COLUMN cors_origins TEXT NOT NULL DEFAULT '[]'",
        ] {
            if let Err(e) = conn.execute(sql, ()).await {
                let msg = e.to_string();
                let tolerated = msg.contains("duplicate column")
                    || msg.contains("already exists")
                    || msg.contains("no such table");
                if !tolerated {
                    return Err(anyhow::anyhow!("{sql}: {msg}"));
                }
            }
        }
        Ok(())
    }
    if let Err(e) = run(path).await {
        let msg = e.to_string();
        let tolerated = msg.contains("no such table") || msg.contains("no such column");
        if !tolerated {
            tracing::warn!(
                db = %path.display(),
                "oauth2 CORS column migration skipped: {msg}"
            );
        }
    }
}

/// Self-service client micro-migration: adds `o_auth2_clients.owner_user_id`
/// (TEXT — how toasty stores a `Uuid` on turso; NULL = the client was not
/// self-service registered) and the `tenant_records.self_service_clients_enabled`
/// opt-in column to databases that predate them. `toasty::push_schema` never
/// emits `ALTER TABLE`, so without this an old DB would fail every client
/// query with "no such column". Same shape and tolerance rules as
/// `migrate_key_retired`: fresh DBs get both columns from `push_schema`,
/// pre-existing DBs get them added here, re-runs tolerate the duplicate.
async fn migrate_self_service_clients(path: &Path) {
    async fn run(path: &Path) -> anyhow::Result<()> {
        let path_str = path.display().to_string();
        let db = turso::Builder::new_local(&path_str).build().await?;
        let conn = db.connect()?;
        for sql in [
            "ALTER TABLE o_auth2_clients ADD COLUMN owner_user_id TEXT",
            "ALTER TABLE tenant_records ADD COLUMN self_service_clients_enabled BOOLEAN NOT NULL DEFAULT FALSE",
        ] {
            if let Err(e) = conn.execute(sql, ()).await {
                let msg = e.to_string();
                let tolerated = msg.contains("duplicate column")
                    || msg.contains("already exists")
                    || msg.contains("no such table");
                if !tolerated {
                    return Err(anyhow::anyhow!("{sql}: {msg}"));
                }
            }
        }
        Ok(())
    }
    if let Err(e) = run(path).await {
        tracing::warn!(
            db = %path.display(),
            "self-service client migration skipped: {e}"
        );
    }
}

/// CAPTCHA opt-in micro-migration: adds the `tenant_records.captcha_enabled`
/// column to databases that predate it. Same shape and tolerance rules as
/// `migrate_self_service_clients`: fresh DBs get the column from
/// `push_schema`, pre-existing DBs get it added here, re-runs tolerate the
/// duplicate. Default FALSE — captcha is an operator choice per tenant.
async fn migrate_captcha(path: &Path) {
    async fn run(path: &Path) -> anyhow::Result<()> {
        let path_str = path.display().to_string();
        let db = turso::Builder::new_local(&path_str).build().await?;
        let conn = db.connect()?;
        conn.execute(
            "ALTER TABLE tenant_records ADD COLUMN captcha_enabled BOOLEAN NOT NULL DEFAULT FALSE",
            (),
        )
        .await?;
        Ok(())
    }
    if let Err(e) = run(path).await {
        let msg = e.to_string();
        let tolerated = msg.contains("duplicate column")
            || msg.contains("already exists")
            || msg.contains("no such table");
        if !tolerated {
            tracing::warn!(
                db = %path.display(),
                "captcha migration skipped: {msg}"
            );
        }
    }
}

/// Default-roles micro-migration: adds the `tenant_records.default_roles`
/// column (TEXT — how toasty stores a `Vec<String>`; JSON document) to
/// databases that predate it. Same shape and tolerance rules as
/// [`migrate_captcha`]: fresh DBs get the column from `push_schema`,
/// pre-existing DBs get it added here, re-runs tolerate the duplicate.
/// Default `'["guest"]'` — the historical hardcoded signup floor — so an
/// upgraded tenant keeps provisioning new accounts onto `guest` until an
/// admin retargets the set via the admin API.
async fn migrate_default_roles(path: &Path) {
    async fn run(path: &Path) -> anyhow::Result<()> {
        let path_str = path.display().to_string();
        let db = turso::Builder::new_local(&path_str).build().await?;
        let conn = db.connect()?;
        conn.execute(
            "ALTER TABLE tenant_records ADD COLUMN default_roles TEXT NOT NULL DEFAULT '[\"guest\"]'",
            (),
        )
        .await?;
        Ok(())
    }
    if let Err(e) = run(path).await {
        let msg = e.to_string();
        let tolerated = msg.contains("duplicate column")
            || msg.contains("already exists")
            || msg.contains("no such table");
        if !tolerated {
            tracing::warn!(
                db = %path.display(),
                "default-roles migration skipped: {msg}"
            );
        }
    }
}

/// Domain-verification micro-migration: a database created before
/// `Domain.verified` / `Domain.verification_token` lacks the columns, and
/// toasty's `push_schema` only issues `CREATE TABLE` (never `ALTER`), so an
/// old DB would fail every domain query with "no such column". Same shape
/// and tolerance rules as [`migrate_key_retired`] — each ALTER runs under
/// its OWN tolerance check so a partially-applied pair (first column added,
/// process died before the second) converges on re-run instead of masking
/// behind "duplicate column".
///
/// The grandfathering default is `TRUE`: every domain that exists before
/// this feature was routed and serving, so retroactively marking it pending
/// would brick live tenants. Only NEW admin-API additions start pending
/// (`Storage::add_domain_pending`).
///
/// Like every column migration here, this applies to the DEFAULT local
/// turso file only; a `database_url` database is provisioned from the models
/// (fresh) or repaired by the DBA (upgraded), per the runbook.
async fn migrate_domain_verification(path: &Path) {
    async fn run(path: &Path, sql: &str) -> anyhow::Result<()> {
        let path_str = path.display().to_string();
        let db = turso::Builder::new_local(&path_str).build().await?;
        let conn = db.connect()?;
        conn.execute(sql, ()).await?;
        Ok(())
    }
    for sql in [
        "ALTER TABLE domains ADD COLUMN verified BOOLEAN NOT NULL DEFAULT TRUE",
        "ALTER TABLE domains ADD COLUMN verification_token TEXT",
    ] {
        if let Err(e) = run(path, sql).await {
            let msg = e.to_string();
            let tolerated = msg.contains("duplicate column")
                || msg.contains("already exists")
                || msg.contains("no such table");
            if !tolerated {
                tracing::warn!(
                    db = %path.display(),
                    "domain-verification column migration skipped: {msg}"
                );
            }
        }
    }
}

/// M-1 micro-migration: adds `registration_token_jti` — the registration
/// access token allow-list column on `o_auth2_clients` — to databases that
/// predate it. Same shape and tolerance rules as
/// [`migrate_domain_verification`]: fresh DBs get the column from
/// `push_schema` (the model field) and this ALTER is a tolerated no-op;
/// upgraded DBs get it here, with every existing client left at `None`
/// (the verify-side legacy fallback) until its next RAT issuance records
/// a jti.
async fn migrate_rat_jti(path: &Path) {
    async fn run(path: &Path, sql: &str) -> anyhow::Result<()> {
        let path_str = path.display().to_string();
        let db = turso::Builder::new_local(&path_str).build().await?;
        let conn = db.connect()?;
        conn.execute(sql, ()).await?;
        Ok(())
    }
    if let Err(e) = run(path, "ALTER TABLE o_auth2_clients ADD COLUMN registration_token_jti TEXT").await
    {
        let msg = e.to_string();
        let tolerated = msg.contains("duplicate column")
            || msg.contains("already exists")
            || msg.contains("no such table");
        if !tolerated {
            tracing::warn!(db = %path.display(), "rat-jti column migration skipped: {msg}");
        }
    }
}

/// Outbound-SCIM-provisioning micro-migration (provision.rs): creates the
/// `scim_targets` / `scim_bindings` / `scim_outbox_events` tables on
/// databases that predate the feature. toasty's `push_schema` emits every
/// CREATE TABLE as ONE atomic batch with no IF NOT EXISTS, so the restart
/// path against an existing DB rolls the batch back — without this function
/// a new feature's tables would never appear on an upgraded DB, and
/// provisioning would fail on the first target create. The DDL is dumped
/// verbatim from a fresh `push_schema` run (uuid → BLOB, jiff timestamps →
/// TEXT), so migrated and fresh DBs end byte-identical. Same tolerance rules
/// as [`migrate_captcha`]; `IF NOT EXISTS` makes re-runs no-ops by
/// construction.
async fn migrate_provision_tables(path: &Path) {
    async fn run(path: &Path) -> anyhow::Result<()> {
        let path_str = path.display().to_string();
        let db = turso::Builder::new_local(&path_str).build().await?;
        let conn = db.connect()?;
        for sql in [
            r#"CREATE TABLE IF NOT EXISTS "scim_targets" ("id" BLOB NOT NULL, "tenant_id" TEXT NOT NULL, "name" TEXT NOT NULL, "base_url" TEXT NOT NULL, "auth_secret" TEXT NOT NULL, "enabled" BOOLEAN NOT NULL, "paused" BOOLEAN NOT NULL, "consecutive_failures" INTEGER NOT NULL, "last_error" TEXT, "last_sync_at" TEXT, "created_at" TEXT NOT NULL, "updated_at" TEXT NOT NULL, PRIMARY KEY ("id"))"#,
            r#"CREATE INDEX IF NOT EXISTS "index_scim_targets_by_tenant_id" ON "scim_targets" ("tenant_id")"#,
            r#"CREATE TABLE IF NOT EXISTS "scim_bindings" ("target_id" BLOB NOT NULL, "user_id" BLOB NOT NULL, "tenant_id" TEXT NOT NULL, "target_resource_id" TEXT NOT NULL, "created_at" TEXT NOT NULL, "updated_at" TEXT NOT NULL, PRIMARY KEY ("target_id", "user_id"))"#,
            r#"CREATE INDEX IF NOT EXISTS "index_scim_bindings_by_target_id" ON "scim_bindings" ("target_id")"#,
            r#"CREATE INDEX IF NOT EXISTS "index_scim_bindings_by_tenant_id" ON "scim_bindings" ("tenant_id")"#,
            r#"CREATE TABLE IF NOT EXISTS "scim_outbox_events" ("id" BLOB NOT NULL, "tenant_id" TEXT NOT NULL, "target_id" BLOB NOT NULL, "user_id" BLOB NOT NULL, "op" TEXT NOT NULL, "snapshot" TEXT NOT NULL, "attempts" INTEGER NOT NULL, "next_attempt_at" TEXT, "last_error" TEXT, "created_at" TEXT NOT NULL, "updated_at" TEXT NOT NULL, PRIMARY KEY ("id"))"#,
            r#"CREATE INDEX IF NOT EXISTS "index_scim_outbox_events_by_tenant_id" ON "scim_outbox_events" ("tenant_id")"#,
            r#"CREATE INDEX IF NOT EXISTS "index_scim_outbox_events_by_target_id" ON "scim_outbox_events" ("target_id")"#,
        ] {
            conn.execute(sql, ()).await?;
        }
        Ok(())
    }
    if let Err(e) = run(path).await {
        let msg = e.to_string();
        let tolerated = msg.contains("already exists") || msg.contains("no such table");
        if !tolerated {
            tracing::warn!(
                db = %path.display(),
                "scim provisioning migration skipped: {msg}"
            );
        }
    }
}

/// Group-module tables (design doc D-G1/D-G2: `groups`, `user_groups`,
/// `group_roles`). Same convention as [`migrate_provision_tables`]: a FRESH db
/// gets them from `push_schema` (the models are registered via `models!`) and
/// this is a no-op; on an UPGRADED db the push rolls back wholesale and this
/// is the ONLY creator. DDL dumped verbatim from a fresh `push_schema` run
/// (uuid → BLOB, jiff timestamps → TEXT), so migrated and fresh DBs end
/// byte-identical. Same tolerance rules as [`migrate_provision_tables`];
/// `IF NOT EXISTS` makes re-runs no-ops by construction.
async fn migrate_group_tables(path: &Path) {
    async fn run(path: &Path) -> anyhow::Result<()> {
        let path_str = path.display().to_string();
        let db = turso::Builder::new_local(&path_str).build().await?;
        let conn = db.connect()?;
        for sql in [
            r#"CREATE TABLE IF NOT EXISTS "groups" ("id" BLOB NOT NULL, "tenant_id" TEXT NOT NULL, "name" TEXT NOT NULL, "parent_id" BLOB, "created_at" TEXT NOT NULL, "updated_at" TEXT NOT NULL, PRIMARY KEY ("id"))"#,
            r#"CREATE INDEX IF NOT EXISTS "index_groups_by_tenant_id" ON "groups" ("tenant_id")"#,
            r#"CREATE INDEX IF NOT EXISTS "index_groups_by_parent_id" ON "groups" ("parent_id")"#,
            r#"CREATE TABLE IF NOT EXISTS "user_groups" ("tenant_id" TEXT NOT NULL, "user_id" BLOB NOT NULL, "group_id" BLOB NOT NULL, "created_at" TEXT NOT NULL, "updated_at" TEXT NOT NULL, PRIMARY KEY ("tenant_id", "user_id", "group_id"))"#,
            r#"CREATE INDEX IF NOT EXISTS "index_user_groups_by_tenant_id" ON "user_groups" ("tenant_id")"#,
            r#"CREATE INDEX IF NOT EXISTS "index_user_groups_by_user_id" ON "user_groups" ("user_id")"#,
            r#"CREATE INDEX IF NOT EXISTS "index_user_groups_by_group_id" ON "user_groups" ("group_id")"#,
            r#"CREATE TABLE IF NOT EXISTS "group_roles" ("tenant_id" TEXT NOT NULL, "group_id" BLOB NOT NULL, "role_id" TEXT NOT NULL, "created_at" TEXT NOT NULL, "updated_at" TEXT NOT NULL, PRIMARY KEY ("tenant_id", "group_id", "role_id"))"#,
            r#"CREATE INDEX IF NOT EXISTS "index_group_roles_by_group_id" ON "group_roles" ("group_id")"#,
            r#"CREATE INDEX IF NOT EXISTS "index_group_roles_by_role_id" ON "group_roles" ("role_id")"#,
            r#"CREATE INDEX IF NOT EXISTS "index_group_roles_by_tenant_id" ON "group_roles" ("tenant_id")"#,
        ] {
            conn.execute(sql, ()).await?;
        }
        Ok(())
    }
    if let Err(e) = run(path).await {
        let msg = e.to_string();
        let tolerated = msg.contains("already exists") || msg.contains("no such table");
        if !tolerated {
            tracing::warn!(
                db = %path.display(),
                "group module migration skipped: {msg}"
            );
        }
    }
}

/// Group-provisioning tables (plan Task 4 / design D-G5: `scim_group_bindings`,
/// `scim_group_outbox_events`). Same convention as [`migrate_provision_tables`]:
/// a FRESH db gets them from `push_schema` (models registered via `models!`)
/// and this is a no-op; on an UPGRADED db the push rolls back wholesale and
/// this is the ONLY creator. DDL dumped verbatim from a fresh `push_schema`
/// run (uuid → BLOB, jiff timestamps → TEXT — `user_id` is nullable BLOB:
/// `group_delete` events carry no member), so migrated and fresh DBs end
/// byte-identical. Same tolerance rules as [`migrate_provision_tables`];
/// `IF NOT EXISTS` makes re-runs no-ops by construction.
async fn migrate_group_provision_tables(path: &Path) {
    async fn run(path: &Path) -> anyhow::Result<()> {
        let path_str = path.display().to_string();
        let db = turso::Builder::new_local(&path_str).build().await?;
        let conn = db.connect()?;
        for sql in [
            r#"CREATE TABLE IF NOT EXISTS "scim_group_bindings" ("target_id" BLOB NOT NULL, "group_id" BLOB NOT NULL, "tenant_id" TEXT NOT NULL, "target_resource_id" TEXT NOT NULL, "created_at" TEXT NOT NULL, "updated_at" TEXT NOT NULL, PRIMARY KEY ("target_id", "group_id"))"#,
            r#"CREATE INDEX IF NOT EXISTS "index_scim_group_bindings_by_group_id" ON "scim_group_bindings" ("group_id")"#,
            r#"CREATE INDEX IF NOT EXISTS "index_scim_group_bindings_by_target_id" ON "scim_group_bindings" ("target_id")"#,
            r#"CREATE INDEX IF NOT EXISTS "index_scim_group_bindings_by_tenant_id" ON "scim_group_bindings" ("tenant_id")"#,
            r#"CREATE TABLE IF NOT EXISTS "scim_group_outbox_events" ("id" BLOB NOT NULL, "tenant_id" TEXT NOT NULL, "target_id" BLOB NOT NULL, "group_id" BLOB NOT NULL, "user_id" BLOB, "op" TEXT NOT NULL, "snapshot" TEXT NOT NULL, "attempts" INTEGER NOT NULL, "next_attempt_at" TEXT, "last_error" TEXT, "created_at" TEXT NOT NULL, "updated_at" TEXT NOT NULL, PRIMARY KEY ("id"))"#,
            r#"CREATE INDEX IF NOT EXISTS "index_scim_group_outbox_events_by_group_id" ON "scim_group_outbox_events" ("group_id")"#,
            r#"CREATE INDEX IF NOT EXISTS "index_scim_group_outbox_events_by_target_id" ON "scim_group_outbox_events" ("target_id")"#,
            r#"CREATE INDEX IF NOT EXISTS "index_scim_group_outbox_events_by_tenant_id" ON "scim_group_outbox_events" ("tenant_id")"#,
        ] {
            conn.execute(sql, ()).await?;
        }
        Ok(())
    }
    if let Err(e) = run(path).await {
        let msg = e.to_string();
        let tolerated = msg.contains("already exists") || msg.contains("no such table");
        if !tolerated {
            tracing::warn!(
                db = %path.display(),
                "group provisioning migration skipped: {msg}"
            );
        }
    }
}

/// D3 label-uniqueness micro-migration: backfills legacy EMPTY `label`s on
/// `api_keys`, then adds the `(label, tenant_id)` unique index.
///
/// `push_schema` cannot add an index to an upgraded database — its CREATE
/// INDEX rides the all-or-nothing CREATE TABLE batch that rolls back wholesale
/// on restart — so this runs AFTER the push, same slot as
/// [`migrate_provision_tables`]. The backfill rewrites every empty label to
/// `'legacy-<rowid>'` (deterministic, collision-free by rowid) so the index
/// can be built even on databases that predate required labels. Rows that
/// ALREADY share a non-empty label within a tenant (possible before the index
/// existed) are NOT deleted: index creation then fails and is tolerated with
/// a WARN — the operator resolves the duplicates by hand. On a fresh DB
/// `push_schema` creates the index from the model's struct-level `#[unique]`
/// and this migration is a no-op (`IF NOT EXISTS`).
async fn migrate_api_key_label_unique(path: &Path) {
    async fn run(path: &Path) -> anyhow::Result<()> {
        let path_str = path.display().to_string();
        let db = turso::Builder::new_local(&path_str).build().await?;
        let conn = db.connect()?;
        conn.execute(
            "UPDATE api_keys SET label = 'legacy-' || rowid WHERE label = ''",
            (),
        )
        .await?;
        conn.execute(
            r#"CREATE UNIQUE INDEX IF NOT EXISTS "uniq_api_keys_label_tenant" ON "api_keys" ("label", "tenant_id")"#,
            (),
        )
        .await?;
        Ok(())
    }
    if let Err(e) = run(path).await {
        let msg = e.to_string();
        let tolerated = msg.contains("already exists") || msg.contains("no such table");
        if !tolerated {
            tracing::warn!(
                db = %path.display(),
                "api-key label uniqueness migration skipped (duplicate labels? \\
                 resolve them by hand): {msg}"
            );
        }
    }
}

/// C-1/H-1 micro-migration: adds the `(tenant_id, external_id)` unique
/// index on `users` — the external join key is unique WITHIN a tenant, never
/// across the shared database. Before this, the creation-path duplicate check
/// was GLOBAL (a cross-tenant identifier-squatting DoS) and the SCIM replace
/// path checked nothing at all (any id could be squatted onto any account).
///
/// Same slot and tolerance rules as [`migrate_api_key_label_unique`]:
/// `push_schema` creates the index from the model's struct-level `#[unique]`
/// on a FRESH db (this is then a no-op, `IF NOT EXISTS`), while an UPGRADED
/// db needs this to add it (the push rolls back wholesale on restart). Rows
/// that ALREADY share a `(tenant_id, external_id)` — possible before the
/// index existed, via the unchecked SCIM replace path — are NOT deleted:
/// index creation then fails and is tolerated with a WARN, the operator
/// resolves the duplicates by hand. NULL external ids stay distinct per
/// SQLite unique-index semantics (unprovisioned accounts are unaffected).
async fn migrate_user_external_id_unique(path: &Path) {
    async fn run(path: &Path) -> anyhow::Result<()> {
        let path_str = path.display().to_string();
        let db = turso::Builder::new_local(&path_str).build().await?;
        let conn = db.connect()?;
        conn.execute(
            r#"CREATE UNIQUE INDEX IF NOT EXISTS "uniq_users_tenant_external_id" ON "users" ("tenant_id", "external_id")"#,
            (),
        )
        .await?;
        Ok(())
    }
    if let Err(e) = run(path).await {
        let msg = e.to_string();
        let tolerated = msg.contains("already exists") || msg.contains("no such table");
        if !tolerated {
            tracing::warn!(
                db = %path.display(),
                "user external_id uniqueness migration skipped (duplicate \\
                 external ids within a tenant? resolve them by hand): {msg}"
            );
        }
    }
}

/// D2 driver-tables micro-migration: creates the `email_drivers` /
/// `sms_drivers` tables (+ their one-row-per-tenant unique indexes) on
/// databases that predate database-backed mail/SMS config. Same slot and
/// tolerance rules as [`migrate_provision_tables`]: `push_schema` creates
/// them from the models on a FRESH db (this is then a no-op), while an
/// UPGRADED db rolls the CREATE TABLE batch back wholesale and needs this to
/// add the new tables. Default local file only, like the rest.
async fn migrate_driver_tables(path: &Path) {
    async fn run(path: &Path) -> anyhow::Result<()> {
        let path_str = path.display().to_string();
        let db = turso::Builder::new_local(&path_str).build().await?;
        let conn = db.connect()?;
        for sql in [
            r#"CREATE TABLE IF NOT EXISTS "email_drivers" ("id" BLOB NOT NULL, "tenant_id" TEXT NOT NULL, "driver" TEXT NOT NULL, "from" TEXT NOT NULL, "template" TEXT NOT NULL, "verify_url" TEXT NOT NULL, "settings" TEXT NOT NULL, "created_at" TEXT NOT NULL, "updated_at" TEXT NOT NULL, PRIMARY KEY ("id"))"#,
            r#"CREATE UNIQUE INDEX IF NOT EXISTS "uniq_email_drivers_tenant" ON "email_drivers" ("tenant_id")"#,
            r#"CREATE TABLE IF NOT EXISTS "sms_drivers" ("id" BLOB NOT NULL, "tenant_id" TEXT NOT NULL, "driver" TEXT NOT NULL, "settings" TEXT NOT NULL, "created_at" TEXT NOT NULL, "updated_at" TEXT NOT NULL, PRIMARY KEY ("id"))"#,
            r#"CREATE UNIQUE INDEX IF NOT EXISTS "uniq_sms_drivers_tenant" ON "sms_drivers" ("tenant_id")"#,
        ] {
            conn.execute(sql, ()).await?;
        }
        Ok(())
    }
    if let Err(e) = run(path).await {
        tracing::warn!(
            db = %path.display(),
            "driver-tables migration skipped: {e}"
        );
    }
}

/// Drop the Config key-value store. Registered AFTER [`migrate_oidc_state`],
/// so the OIDC rows it still owned have been lifted onto their columns by
/// the time the table goes. Idempotent (`IF EXISTS`); a fresh DB never has
/// the table at all — the `Config` model is gone from `push_schema`.
async fn drop_config_store(path: &Path) {
    async fn run(path: &Path) -> anyhow::Result<()> {
        let path_str = path.display().to_string();
        let db = turso::Builder::new_local(&path_str).build().await?;
        let conn = db.connect()?;
        conn.execute("DROP TABLE IF EXISTS configs", ()).await?;
        Ok(())
    }
    if let Err(e) = run(path).await {
        let msg = e.to_string();
        if !msg.contains("no such table") {
            tracing::warn!(
                db = %path.display(),
                "config-store drop migration skipped: {msg}"
            );
        }
    }
}

/// The local-file turso scheme: `turso:<path>`. A leading `//` of a
/// `turso://<path>` spelling is tolerated (stripped, so it does not read as
/// an authority), but a SINGLE leading slash is an ABSOLUTE filesystem path
/// and is kept: `turso:/var/lib/janux/janux.db` → `/var/lib/janux/janux.db`.
/// EVERY other scheme (`postgresql://`, `postgres://`, …) is not a local
/// file and routes to toasty's native dispatch.
pub fn local_file_path(database_url: &str) -> Option<std::path::PathBuf> {
    let rest = database_url.strip_prefix("turso:")?;
    let rest = rest.strip_prefix("//").unwrap_or(rest);
    Some(std::path::PathBuf::from(rest))
}

/// The URL of a local turso file inside `dir` (`<dir>/janux.db`) — the shape
/// the `Storage::init` test convenience and the test harnesses use.
pub fn local_database_url(dir: &Path) -> String {
    format!("turso:{}", dir.join("janux.db").display())
}

/// Open a `toasty::Db` for the given model set at the configured
/// `database_url`.
///
/// - `turso:<path>` → a local turso file, opened with `.concurrent_writes()`
///   (MVCC) and a short retry on transient file-lock contention. The driver
///   is built directly (toasty's documented escape hatch) because
///   `concurrent_writes` is a turso-driver option `connect()` does not
///   expose.
/// - any other scheme → toasty's NATIVE url dispatch (`Builder::connect`),
///   which selects the driver (`postgresql`/`postgres`, …; the matching
///   toasty feature must be enabled — `turso` and `postgresql` are).
///
/// `push_schema` runs once and tolerates "already exists" (the normal restart
/// path against an existing schema).
pub async fn open_toasty_db(
    models: toasty::ModelSet,
    database_url: &str,
) -> toasty::Result<toasty::Db> {
    let mut builder = toasty::Db::builder();
    builder.models(models);
    // Test-only resilience (parallel suites): deadpool opens pooled
    // connections lazily on whatever runtime first checks one out — under
    // parallel tests that can be a per-`#[tokio::test]` runtime which dies
    // at test end, taking the connection's worker task with it. A later
    // checkout of that pooled connection then fails with toasty's RecvError
    // (connection.rs:65) — the process-wide revocation-store pool is the
    // usual victim, since it grows on demand across every test's runtimes.
    // Pre-ping evicts a dead connection at checkout and the pool opens a
    // fresh one on the caller's live runtime, so tests never observe it.
    // Production keeps the default: one extra round-trip per checkout is a
    // real cost against remote databases, and a process-lifetime runtime
    // rarely orphans workers there.
    #[cfg(all(test, janux_internal_tests))]
    builder.pool_pre_ping(true);
    let db = match local_file_path(database_url) {
        Some(path) => {
            // Local turso file with MVCC concurrent writes. Retry on
            // transient file-lock contention (a prior connection to the same
            // file has not released its OS-level lock yet): 10 × 75 ms.
            let mut attempts = 0u32;
            loop {
                let driver = toasty_driver_turso::Turso::file(&path).concurrent_writes();
                match builder.build(driver).await {
                    Ok(db) => break db,
                    Err(e) => {
                        let msg = e.to_string();
                        if (msg.contains("lock") || msg.contains("locked")) && attempts < 10 {
                            attempts += 1;
                            tokio::time::sleep(std::time::Duration::from_millis(75)).await;
                        } else {
                            return Err(e);
                        }
                    }
                }
            }
        }
        // Native url dispatch: toasty's `connect` picks the driver from the
        // url scheme (postgresql://, postgres://, …).
        None => builder.connect(database_url).await?,
    };
    // push_schema, tolerating "already exists" (restart / seed re-init against
    // an existing schema: the atomic batch rolls back on the first pre-existing
    // object). The wording is backend-specific:
    //   SQLite/turso:  "table X already exists" / "index X already exists"
    //   PostgreSQL:    "relation X already exists" (tables AND indexes) and
    //                  "type X already exists" (enum types, e.g. SourceResolver)
    // Any of these means the schema is already in place, so the push is a
    // no-op; anything else is a real failure and surfaces.
    match db.push_schema().await {
        Ok(_) => Ok(db),
        Err(e) => {
            let msg = e.to_string();
            let object = msg.contains("table")
                || msg.contains("relation")
                || msg.contains("type")
                || msg.contains("index");
            if object && msg.contains("already exists") {
                Ok(db)
            } else {
                Err(e)
            }
        }
    }
}

/// Open the SINGLE shared tenant database.
///
/// The shared-database migration collapsed "one SQLite file per tenant" into
/// one database with a `tenant_id` discriminator on every tenant-scoped table.
/// That is the local file named by a `turso:` `database_url`, or the database
/// at that URL (e.g. PostgreSQL — see [`open_toasty_db`], which picks the
/// driver from the URL scheme). This opens a `toasty::Db` over it with every
/// model (`.concurrent_writes()` MVCC for a local turso file), runs the
/// file-level micro-migrations once (local `turso:` file only), then pushes
/// the schema once. `toasty::Db` is cheap to clone and
/// clones share the connection pool (`Db { shared: Arc<Shared> }`), so each
/// `Tenant.database` holds a clone of this handle — no per-tenant open and no
/// `Arc<Mutex<Db>>` (migration runbook D2).
///
/// The micro-migrations add columns that `push_schema` (CREATE TABLE only,
/// never ALTER) cannot retrofit. They run BEFORE the schema push, exactly as
/// the old per-tenant `connect_tenant` did. On a fresh shared DB every table is
/// still absent, so each ALTER is a tolerated no-op ("no such table"); on a DB
/// that already carries the column the duplicate is tolerated too.
///
/// `push_schema` emits every `CREATE TABLE` in one atomic batch with no
/// `IF NOT EXISTS`, so re-running it against an existing database fails with
/// "table already exists" and the batch rolls back — that is the normal restart
/// path and is tolerated here. The old legacy-repair driver
/// (`ensure_api_keys_table`) is gone: a fresh shared DB gets `api_keys` from the
/// same atomic batch, and there are no deployed per-tenant databases to repair
/// (migration runbook D3 — the shared schema starts clean).
async fn open_shared_db(database_url: &str) -> toasty::Result<toasty::Db> {
    // Legacy local-turso micro-migrations only apply to a LOCAL FILE
    // database: an explicit remote `database_url` names a database this
    // process did not create, and a fresh shared schema needs no column
    // repair (runbook D3). They are `ALTER TABLE` against a SQLite file, so
    // they cannot run against postgres anyway.
    let local_path = local_file_path(database_url);
    if let Some(db_path) = &local_path {
        if let Some(parent) = db_path.parent() {
            ensure_dir(parent).await?;
        }
        migrate_email_verified(db_path).await;
        migrate_key_retired(db_path).await;
        migrate_social_redirect_uri(db_path).await;
        migrate_social_oauth2(db_path).await;
        migrate_oidc_state(db_path).await;
        migrate_oauth2_cors(db_path).await;
        migrate_self_service_clients(db_path).await;
        migrate_captcha(db_path).await;
        migrate_default_roles(db_path).await;
        migrate_domain_verification(db_path).await;
        migrate_rat_jti(db_path).await;
        drop_config_store(db_path).await;
    }
    match &local_path {
        Some(p) => info!("opening shared tenant database {}", p.display()),
        // Never log the URL itself: it may carry credentials.
        None => info!("opening shared tenant database from database_url"),
    }
    let db = open_toasty_db(toasty::models!(crate::*), database_url).await?;
    // Table-creation migrations run AFTER the schema push — the opposite
    // order from the column ALTERs above, deliberately: `push_schema` emits
    // every CREATE TABLE as ONE atomic batch with no IF NOT EXISTS, so
    // pre-creating a new feature's tables here would fail the batch on a
    // FRESH db and roll back every table with it. On a fresh db the push
    // creates all tables (the models are registered via `models!`) and this
    // migration is a no-op; on an UPGRADED db the push rolls back wholesale
    // ("table already exists" — the tolerated restart path), and this
    // migration is what adds the new tables. Local `turso:` file only, like
    // the rest: an explicit remote URL names a database this process did not
    // create.
    if let Some(db_path) = &local_path {
        migrate_provision_tables(db_path).await;
        migrate_group_tables(db_path).await;
        migrate_group_provision_tables(db_path).await;
        migrate_api_key_label_unique(db_path).await;
        migrate_user_external_id_unique(db_path).await;
        migrate_driver_tables(db_path).await;
    }
    Ok(db)
}

pub struct Storage {
    /// The `database_url` this storage was opened with — the single locator
    /// for the backing database (a local `turso:<path>` file or a remote
    /// URL). Never logged: it may carry credentials.
    pub db_url: String,
    pub tenants: DashMap<String, Tenant>,
    pub router: DashMap<String, String>,
    pub topology: tokio::sync::Mutex<()>,
    /// The single shared tenant database every `Tenant` clones (shared-database
    /// migration). Set once by [`Storage::init`]; `OnceCell::new()` (unset) is
    /// only valid for router-only test states that never create a tenant.
    pub shared_db: std::sync::OnceLock<toasty::Db>,
}

impl Storage {
    /// A clone of the shared tenant `Db` (cheap — clones share the connection
    /// pool). Panics if called before [`Storage::init`] set it, which only the
    /// router-only test states do (and those never create a tenant).
    fn shared_handle(&self) -> toasty::Db {
        self.shared_db
            .get()
            .expect("shared database is initialized by Storage::init")
            .clone()
    }
    /// Storage-level CORS setter for a domain. No PRODUCTION caller: the
    /// dead `admin::set_cors` handler (never routed — Low/P2-15) was the
    /// only writer and has been removed. The cors test harness drives it as
    /// a fixture, and it remains the write path of the CORS feature whose
    /// `"tenant"` expansion [`Self::load_domain_cors`] now normalizes to
    /// matchable origins — a re-wired admin surface (or a seed) writes
    /// through here. (Same fixture posture as the totp test helpers.)
    #[allow(dead_code)] // fixture + future write path: not exercised by the prod build
    pub async fn domain_cors(&self, domain: &str, cors: Vec<String>) -> Result<()> {
        let tenant = self.tenant_by_domain(domain);
        if let Some(mut item) = tenant {
            item.domain_cors(domain, cors).await
        } else {
            Err(anyhow::anyhow!("Unknown domain '{}'", domain))
        }
    }
    pub async fn load_domain(&self, domain: &str) -> Result<Domain> {
        let tenant = self.tenant_by_domain(domain);
        if let Some(mut item) = tenant {
            item.domain(domain).await
        } else {
            Err(anyhow::anyhow!("Unknown domain '{}'", domain))
        }
    }
    pub async fn load_domain_cors(&self, domain: &str) -> Result<Vec<String>> {
        if let Ok(d) = self.load_domain(domain).await {
            if d.cors.len() == 1 && d.cors[0] == "tenant" {
                if let Some(mut t) = self.tenant_by_domain(domain) {
                    // Share among the tenant's domains — normalized to full
                    // ORIGINS (Low/P2-15): the middleware matches the
                    // request's `Origin` string (`https://host`), and the
                    // bare hostnames this returned before could NEVER match
                    // (the feature was broken, fail-closed). The deployment
                    // scheme is not knowable here (http in dev, https in
                    // prod), so each tenant domain expands to both variants;
                    // the tenant's own hosts are the trust boundary here,
                    // not the scheme.
                    let all = t.all_domains().await;
                    return Ok(all
                        .iter()
                        .flat_map(|a| {
                            [format!("https://{}", a.id), format!("http://{}", a.id)]
                        })
                        .collect());
                }
            } else if d.cors.is_empty() {
                return Ok(vec![]);
            //allow nothing
            } else {
                //custom cors
                return Ok(d.cors);
            }
        }
        Err(anyhow::anyhow!("Error loading domain"))
    }
    pub async fn add_domain(&self, domain: &str, tenant: &str) -> Result<()> {
        let _guard = self.topology.lock().await;
        if self.router.contains_key(domain) {
            return Err(anyhow::anyhow!(
                "Domain '{}' is already registered to a tenant",
                domain
            ));
        }
        // The router only carries VERIFIED domains; a name held PENDING by
        // any tenant is invisible here but owns the global PK — check the
        // row too so the refusal is actionable instead of a raw PK violation.
        if self.domain_row_exists(domain).await? {
            return Err(anyhow::anyhow!(
                "Domain '{}' is already registered (pending or verified) to a tenant",
                domain
            ));
        }
        let mut tenant_handle = self
            .tenants
            .get_mut(tenant)
            .ok_or_else(|| anyhow::anyhow!("Tenant '{}' not found", tenant))?;
        tenant_handle
            .domain_create(domain, vec![], None, None, None)
            .await?;
        self.router.insert(domain.to_string(), tenant.to_string());
        Ok(())
    }

    /// Does ANY tenant hold a `Domain` row with this id? The router map only
    /// sees verified domains, so pending rows are checked here (global PK =
    /// the real uniqueness authority).
    async fn domain_row_exists(&self, domain: &str) -> Result<bool> {
        let mut db = self.shared_handle();
        Ok(Domain::get_by_id(&mut db, domain).await.is_ok())
    }

    /// Max PENDING (unverified) domains one tenant may hold at once: bounds
    /// the DNS-lookup spend an admin session can demand and keeps the pending
    /// queue meaningful. Verified domains are uncapped.
    pub const MAX_PENDING_DOMAINS_PER_TENANT: usize = 10;

    /// Create a domain in PENDING state (the admin-API path): the row exists
    /// but is NEVER inserted into the router — the domain serves nothing
    /// until [`Self::complete_verification`] matches its DNS TXT challenge
    /// (`crate::dns`). Returns the fresh challenge token. Refuses names
    /// already registered (router OR any tenant's row) and tenants at the
    /// pending cap.
    pub async fn add_domain_pending(&self, domain: &str, tenant: &str) -> Result<String> {
        let _guard = self.topology.lock().await;
        if self.router.contains_key(domain) {
            return Err(anyhow::anyhow!(
                "Domain '{}' is already registered to a tenant",
                domain
            ));
        }
        if self.domain_row_exists(domain).await? {
            return Err(anyhow::anyhow!(
                "Domain '{}' is already registered (pending or verified) to a tenant",
                domain
            ));
        }
        let mut tenant_handle = self
            .tenants
            .get_mut(tenant)
            .ok_or_else(|| anyhow::anyhow!("Tenant '{}' not found", tenant))?;
        let pending = tenant_handle
            .all_domains()
            .await
            .into_iter()
            .filter(|d| !d.verified)
            .count();
        if pending >= Self::MAX_PENDING_DOMAINS_PER_TENANT {
            return Err(anyhow::anyhow!(
                "tenant '{tenant}' already has {pending} pending (unverified) domains — \
                 the cap is {}; verify or delete one first",
                Self::MAX_PENDING_DOMAINS_PER_TENANT
            ));
        }
        let token = crate::dns::new_challenge_token();
        tenant_handle.domain_create_pending(domain, &token).await?;
        Ok(token)
    }

    /// Re-display (or, with `rotate`, replace) the challenge token of a
    /// PENDING domain. Err when the name is not this tenant's domain or is
    /// already verified — a verified domain has no live challenge.
    pub async fn challenge_record(
        &self,
        domain: &str,
        tenant: &str,
        rotate: bool,
    ) -> Result<String> {
        let _guard = self.topology.lock().await;
        let mut tenant_handle = self
            .tenants
            .get_mut(tenant)
            .ok_or_else(|| anyhow::anyhow!("Tenant '{}' not found", tenant))?;
        let row = tenant_handle.domain_of_tenant(domain).await?;
        if row.verified {
            return Err(anyhow::anyhow!(
                "Domain '{domain}' is already verified — no challenge active"
            ));
        }
        if rotate || row.verification_token.is_none() {
            let token = crate::dns::new_challenge_token();
            tenant_handle.rotate_challenge_token(domain, &token).await?;
            return Ok(token);
        }
        Ok(row.verification_token.unwrap_or_default())
    }

    /// Complete a pending domain's verification: re-checks the row is still
    /// pending WITH a token (the caller proved the TXT match), flips it to
    /// verified, clears the spent token, and seats the router.
    pub async fn complete_verification(&self, domain: &str, tenant: &str) -> Result<()> {
        let _guard = self.topology.lock().await;
        let mut tenant_handle = self
            .tenants
            .get_mut(tenant)
            .ok_or_else(|| anyhow::anyhow!("Tenant '{}' not found", tenant))?;
        let row = tenant_handle.domain_of_tenant(domain).await?;
        if row.verified {
            return Err(anyhow::anyhow!("Domain '{domain}' is already verified"));
        }
        if row.verification_token.is_none() {
            return Err(anyhow::anyhow!(
                "Domain '{domain}' has no active challenge — issue one via admin/domain/challenge"
            ));
        }
        tenant_handle.mark_verified(domain).await?;
        self.router.insert(domain.to_string(), tenant.to_string());
        Ok(())
    }
    pub async fn remove_domain(&self, domain: &str, tenant: &str) -> Result<()> {
        let _guard = self.topology.lock().await;
        let tenant_name = self
            .router
            .get(domain)
            .ok_or_else(|| anyhow::anyhow!("Domain '{}' not found", domain))?
            .clone();
        if tenant_name != tenant {
            return Err(anyhow::anyhow!("Tenant mismatch"));
        }
        let mut tenant = self
            .tenants
            .get_mut(&tenant_name)
            .ok_or_else(|| anyhow::anyhow!("Tenant '{}' not found", tenant_name))?;
        tenant.domain_delete(domain).await?;

        self.router.remove(domain);
        Ok(())
    }

    pub async fn all_tenants(&self) -> Result<Vec<String>> {
        let mut ret = Vec::new();
        for t in self.tenants.iter() {
            ret.push(t.value().name.clone());
        }
        // Sorted so paginated views of the directory are stable across
        // requests (DashMap iteration order is arbitrary).
        ret.sort();
        Ok(ret)
    }

    pub fn tenant_by_domain(&self, domain: &str) -> Option<RefMut<'_, String, Tenant>> {
        let start = std::time::Instant::now();
        let ret = self
            .router
            .get(domain)
            .and_then(|id| self.tenants.get_mut(id.value()));
        crate::ops::record_guard_wait(start.elapsed());
        ret
    }
    pub fn tenant_by_id(&self, id: &str) -> Option<RefMut<'_, String, Tenant>> {
        let start = std::time::Instant::now();
        let ret = self.tenants.get_mut(id);
        crate::ops::record_guard_wait(start.elapsed());
        ret
    }

    /// All loaded tenant ids (G-126: the back-channel worker sweeps every
    /// tenant; ordering is unspecified).
    pub fn tenant_ids(&self) -> Vec<String> {
        self.tenants.iter().map(|e| e.key().clone()).collect()
    }

    pub async fn new_tenant(&self, name: &str) -> Result<RefMut<'_, String, Tenant>> {
        let _guard = self.topology.lock().await;
        if !Self::valid_tenant_name(name) {
            return Err(anyhow::anyhow!(
                "Invalid tenant name '{}': 1-64 characters of [a-z0-9-]",
                name
            ));
        }
        // Duplicate check against the TENANT map (M8). The old check looked
        // at `router`, which is keyed by DOMAIN: it never caught a real
        // tenant duplicate and wrongly refused a new tenant whose name merely
        // collided with a registered domain.
        if self.tenants.contains_key(name) {
            return Err(anyhow::anyhow!("Tenant '{}' already exists", name));
        }
        // Shared-database replacement for the old `path.exists()` directory
        // guard: a tenant IS a `TenantRecord` row in the shared DB, so the
        // durable duplicate check is that row's presence. Insert the row FIRST
        // — it is the cascade root every child `belongs_to` points at — then
        // build the in-memory tenant from a clone of the shared Db.
        let mut db = self.shared_handle();
        if TenantRecord::get_by_id(&mut db, name).await.is_ok() {
            return Err(anyhow::anyhow!("Tenant '{}' already exists", name));
        }
        // M-9: the captcha posture for the new tenant comes from the
        // deployment default (`captcha_default_enabled`, default true —
        // installed from config at startup; unset in cold tooling / the
        // in-process test suites). Existing rows are untouched by this.
        toasty::create!(TenantRecord {
            id: name.to_string(),
            captcha_enabled: crate::captcha::default_enabled(),
        })
        .exec(&mut db)
        .await
        .map_err(|e| anyhow::anyhow!("Failed to create tenant '{}': {e}", name))?;
        let tenant = Tenant::new(name, db).await?;

        match self.tenants.entry(name.to_string()) {
            Entry::Occupied(_v) => {
                return Err(anyhow::anyhow!("Tenant '{}' already exists", name));
            }
            Entry::Vacant(v) => {
                v.insert(tenant);
            }
        }
        let ret = self.tenant_by_id(name);
        assert!(ret.is_some());
        Ok(ret.unwrap())
    }

    pub async fn delete_tenant(&self, name: &str) -> Result<()> {
        let _guard = self.topology.lock().await;
        let tenant_exists = self.tenants.contains_key(name);
        if !tenant_exists {
            return Err(anyhow::anyhow!("Tenant '{}' not found", name));
        }

        let domains: Vec<String> = self
            .router
            .iter()
            .filter(|entry| entry.value() == name)
            .map(|entry| entry.key().clone())
            .collect();
        for domain in &domains {
            self.router.remove(domain);
        }

        self.tenants.remove(name);

        // Shared-database delete: the old code snapshotted the tenant's
        // janux.db file (+ WAL sidecars) into backups/ and pruned to a retention
        // count. There is no per-tenant file any more, so deletion goes through
        // the ORM: `TenantRecord::delete()` fires toasty's application-level
        // cascade (migration runbook D1 / ground rule 2), lowering the whole
        // tenant graph — domains, users, credentials, keys, policies, clients,
        // grants, tasks, configs, providers — in ONE transaction. Raw SQL or
        // file removal would bypass that cascade, so this MUST go through
        // `Model::delete()`. Recovery is deliberately not preserved (runbook D1
        // open item 2): the tenant's data is gone permanently.
        let mut db = self.shared_handle();
        TenantRecord::delete_by_id(&mut db, name)
            .await
            .map_err(|e| anyhow::anyhow!("Failed to delete tenant '{}': {e}", name))?;

        tracing::info!(tenant = name, "Tenant deleted successfully");
        Ok(())
    }

    async fn load_tenant(&mut self, name: &str) -> Result<()> {
        // Shared-DB discovery: every tenant clones the one shared `Db` opened
        // by `Storage::init` (there is no per-tenant file to open any more).
        let db = self.shared_handle();
        match self.tenants.entry(name.into()) {
            Entry::Occupied(_v) => {
                return Err(anyhow::anyhow!("Tenant '{}' already loaded", name));
            }
            Entry::Vacant(v) => {
                let mut tenant = Tenant::new(name, db).await?;
                let domains = tenant.all_domains().await;
                v.insert(tenant);
                for d in domains {
                    // PENDING (unverified) domains are NEVER routed: the DNS
                    // TXT challenge is what seats them
                    // (`Storage::complete_verification`). A pending row still
                    // occupies the global PK, so the Occupied arm below only
                    // ever sees verified rows.
                    if !d.verified {
                        continue;
                    }
                    match self.router.entry(d.id.clone()) {
                        Entry::Vacant(v) => {
                            v.insert(name.into());
                        }
                        Entry::Occupied(v) => {
                            let owner = v.get().clone();
                            // A domain name is a GLOBAL primary key
                            // (`Domain.id` = hostname), so two tenants can never
                            // own the same hostname. The old error blamed a stale
                            // tenant directory; there are no per-tenant
                            // directories any more, so the honest cause is two
                            // seed/config tenants claiming one domain.
                            return Err(anyhow::anyhow!(
                                "Domain '{}' is already claimed by tenant '{}'.\
                                   Tenant '{}' cannot also claim it.\
                                   Domain names are globally unique in the shared \
                                   database — make the janux.toml domain lists disjoint.",
                                d.id,
                                owner,
                                name,
                            ));
                        }
                    }
                }
            }
        }
        Ok(())
    }

    pub async fn seed(&mut self, config: &JanuxConfig) -> Result<Self> {
        if let Some(data) = &config.seed {
            // Before loading, enforce the single-root invariant: at most one
            // tenant may define a user holding the `root` role. The root role
            // is the cross-tenant platform authority; two roots would both be
            // apex-level and the model has no way to arbitrate between them.
            let root_tenants: Vec<&str> = data
                .iter()
                .filter(|t| t.has_root_user())
                .map(|t| t.tenant_name())
                .collect();
            if root_tenants.len() > 1 {
                return Err(anyhow::anyhow!(
                    "single-root invariant violated: {} tenants define a root user: {:?}. \
                     Only one tenant may hold the `root` role.",
                    root_tenants.len(),
                    root_tenants
                ));
            }
            // Production clamp for the fleet-wide key: `debug = false` coerces
            // `update` to `warning` once, here — per-tenant overrides clamp
            // (and WARN) inside TenantDTO::save.
            let (platform, platform_coerced) =
                crate::config::clamp_on_conflict(config.on_conflict, config.debug);
            if platform_coerced {
                tracing::warn!(
                    "on_conflict = \"update\" ignored — production mode (debug = false) \
                     always seeds as \"warning\"; existing rows win over the config file"
                );
            }
            for d in data {
                // The platform-level default (`JanuxConfig::on_conflict`);
                // each entry's explicit `on_conflict` overrides it.
                d.save(self, platform, config.debug).await?;
            }
        }
        // Rebuild the router + caches from the shared DB, REUSING this
        // Storage's handle (not a fresh open) so the revocation store —
        // initialized with this same handle in `init_with_database` — tenant
        // access, and router all stay on ONE connection pool over the ONE
        // database. (Re-opening here would fork a second pool.)
        Self::from_open_db(self.shared_handle(), self.db_url.clone()).await
    }

    pub fn valid_tenant_name(name: &str) -> bool {
        !name.is_empty()
            && name.len() <= 64
            && name
                .chars()
                .all(|c| matches!(c, 'a'..='z' | '0'..='9' | '-'))
    }

    // Convenience wrapper for a LOCAL FILE database inside `path` (the shape
    // the test harnesses use); the server entrypoint uses `init_with_database`
    // with the configured URL, so the bin build never calls this.
    #[allow(dead_code)]
    pub async fn init(path: &Path) -> Result<Self> {
        ensure_dir(path).await?;
        Self::init_with_database(&local_database_url(path)).await
    }

    /// Readiness of the backing database. For a local-file database the file
    /// must be present: a vanished or unmounted volume reads UNREADY instead
    /// of serving (the file-level guard the old data-dir `is_dir()` check only
    /// approximated — an empty mount point passes `is_dir()` but not
    /// `is_file()`). For a remote database the pool opened at boot and a probe
    /// here adds nothing a query would not surface: ready.
    pub fn database_ready(&self) -> bool {
        match local_file_path(&self.db_url) {
            Some(path) => path.is_file(),
            None => true,
        }
    }

    /// Initialize storage at the configured `database_url` — the ONLY locator;
    /// there is no fallback. The WHOLE system runs against ONE database:
    /// every table — tenant data AND the `invalid_jwts` revocation table —
    /// lives in a single instance (`turso:<path>` local file, or
    /// `postgresql://user:pass@host/db`, …; the scheme selects the driver via
    /// [`open_toasty_db`]). The revocation store shares this same database's
    /// handle.
    pub async fn init_with_database(database_url: &str) -> Result<Self> {
        let database_url = database_url.trim();
        if database_url.is_empty() {
            anyhow::bail!(
                "database_url is not configured — set it in janux.toml (e.g. \
                 \"turso:./data/janux.db\" or \
                 \"postgresql://user:pass@host:5432/janux\"); janux has no \
                 fallback database location"
            );
        }
        if let Some(path) = local_file_path(database_url)
            && path.as_os_str().is_empty()
        {
            anyhow::bail!("database_url \"turso:\" names no file path");
        }
        // ONE database for everything: open the shared DB with every model
        // (`models!(crate::*)` includes InvalidJWT, so `invalid_jwts` is created
        // here as a normal table), then hand the revocation store a clone of the
        // SAME handle. Tenant data and revocations share one instance and one
        // connection pool; toasty checks a connection out of the pool per query,
        // so concurrent access from different threads stays safe.
        // (open_shared_db ensures the parent dir of a local file exists.)
        let db = open_shared_db(database_url).await?;
        InvalidJwt::init_global_with_db(db.clone()).await?;
        Self::from_open_db(db, database_url.to_string()).await
    }

    /// Build a `Storage` on an ALREADY-OPEN shared database handle, then
    /// discover tenants (`TenantRecord` rows) and rebuild the domain router.
    ///
    /// Extracted from [`init_with_database`](Self::init_with_database) so
    /// [`seed`](Self::seed) can rebuild the router AFTER seeding while REUSING
    /// the same handle rather than opening a second one — keeping the
    /// revocation store, tenant access, and router on a SINGLE connection pool
    /// over the one database.
    async fn from_open_db(db: toasty::Db, db_url: String) -> Result<Self> {
        let mut storage = Self {
            db_url,
            tenants: DashMap::new(),
            router: DashMap::new(),
            topology: tokio::sync::Mutex::new(()),
            shared_db: std::sync::OnceLock::new(),
        };
        storage
            .shared_db
            .set(db)
            .expect("shared database set exactly once");
        // Discovery: the tenant set is the `TenantRecord` rows in the shared DB
        // (the old layout dir-scanned `tenants/`). No migration fallback is
        // needed — nothing is deployed, so the shared schema starts clean
        // (runbook D3). A fresh install with zero tenants is valid, so this
        // never aborts on an empty set; per-tenant load failures are logged and
        // skipped rather than taking the whole server down.
        let mut db = storage.shared_handle();
        let mut names: Vec<String> = TenantRecord::all()
            .exec(&mut db)
            .await?
            .into_iter()
            .map(|t| t.id)
            .collect();
        names.sort();
        let mut loaded = 0usize;
        let mut failed = Vec::new();
        for name in names {
            if let Err(e) = storage.load_tenant(&name).await {
                tracing::error!(tenant = name, "Failed to load tenant: {e}");
                failed.push(name);
            } else {
                loaded += 1;
                // Catalog convergence: builtin roles are code, not config — a
                // tenant created before a catalog addition (e.g. `dcr`) would
                // otherwise never receive the role, because `role_create`
                // reserves builtin names to Bootstrap and no API path can add
                // one later. Re-assert the catalog every boot; for roles that
                // already exist this is a read-only no-op.
                if let Some(mut tenant) = storage.tenant_by_id(&name) {
                    for (role, _) in crate::role::BUILTIN_ROLES_TENANT {
                        if let Err(e) = tenant
                            .role_create(&crate::role::Caller::Bootstrap, role, 0)
                            .await
                        {
                            tracing::warn!(tenant = %name, role, "Builtin role sync failed: {e}");
                        }
                    }
                }
            }
        }
        if !failed.is_empty() {
            tracing::warn!(
                loaded,
                "Loaded {}/{} tenants. Failed: {}.",
                loaded,
                loaded + failed.len(),
                failed.join(", ")
            );
        }
        Ok(storage)
    }
}

// ─── Encryption-key rotation (G-150) ─────────────────────────────────────────

/// What `janux rotate-key` rewrote.
#[derive(Debug, Default, serde::Serialize)]
pub struct RekeyReport {
    pub tenants: usize,
    pub signing_keys: usize,
    pub provider_secrets: usize,
    pub totp_secrets: usize,
    /// H-6: API-key tokens (`ApiKey.token`) — the revocation path
    /// blacklists `SHA256(decrypted token)`, so a row left under the OLD
    /// key would make revocation poison the ciphertext while the real JWT
    /// keeps verifying.
    pub api_keys: usize,
    /// H-6: driver `settings` blobs (mail + SMS) — the whole JSON blob is
    /// the encrypted unit and carries the backend credentials.
    pub driver_settings: usize,
    /// SCIM outbound target bearer tokens (`ScimTarget.auth_secret`) —
    /// encrypted at rest with the same discipline as
    /// `SocialProvider.client_secret`.
    pub scim_targets: usize,
    /// Rows that were still LEGACY PLAINTEXT and got upgraded to
    /// ciphertext under the new key on the way through.
    pub legacy_upgraded: usize,
    /// M-8: rows that could NOT be decrypted under the old key — skipped,
    /// never re-encrypted as if they were plaintext (that would
    /// double-encrypt the ciphertext). The usual cause is a wrong old key
    /// in the config; a row still undecryptable under the CORRECT old key
    /// is tampered/corrupt and must be re-enrolled by hand.
    pub skipped_undecryptable: usize,
}

/// Re-encrypt every at-rest secret in the configured database under a NEW
/// AES-256 key (G-150): signing-key privates, social provider secrets, TOTP
/// secrets, API-key tokens, SCIM target bearer tokens, and the driver
/// `settings` blobs (mail + SMS credentials — H-6 completed this coverage;
/// the doc previously claimed config-stored mail/SMS credentials that no
/// pass ever visited). COLD operation — the server must be stopped
/// (it holds the database's exclusive lock while running).
///
/// The OLD key is the process-wide encryption key (the caller sets it up
/// from config before calling); the NEW key is explicit because the
/// process-wide `OnceLock` cannot be swapped in place. Legacy plaintext
/// rows (written before encryption at rest) are upgraded to ciphertext
/// under the new key. Argon2 client-secret HASHES are one-way and need no
/// rekey. After a successful run the caller MUST persist the new key in
/// the config — the database no longer decrypts with the old one.
pub async fn rekey(database_url: &str, new_key_hex: &str) -> Result<RekeyReport> {
    let new_cipher = crate::crypto::parse_key_hex(new_key_hex)?;
    let storage = Storage::init_with_database(database_url).await?;
    let mut report = RekeyReport::default();
    for id in storage.tenant_ids() {
        let Some(mut tenant) = storage.tenant_by_id(&id) else {
            continue;
        };
        report.tenants += 1;

        // Signing-key privates (ciphertext bytes; pre-H2 rows are
        // plaintext PEM). `Key.id` is an arbitrary NAME and the PK is
        // (id, tenant_id), so the write is scoped by BOTH: a bare
        // `update_by_id(name)` would match every tenant's key of that name
        // in the shared DB and overwrite them with this tenant's ciphertext.
        let tenant_name = tenant.name.clone();
        for key in tenant.all_keys().await? {
            let stored = String::from_utf8_lossy(&key.private).to_string();
            // M-8: classify first — an undecryptable marked/v0 row is
            // skipped loudly; re-encrypting the ciphertext as if it were
            // plaintext would double-encrypt the row.
            let (plain, was_legacy) = match crate::crypto::decrypt_stored(&stored) {
                Ok(v) => v,
                Err(e) => {
                    report.skipped_undecryptable += 1;
                    tracing::warn!(
                        target: "auth::rekey",
                        error = %e,
                        key = %key.id,
                        tenant = %tenant_name,
                        "signing key not decryptable under the old key — skipping (is the configured old key correct?)"
                    );
                    continue;
                }
            };
            let ct = crate::crypto::encrypt_secret_with(&new_cipher, &plain)?;
            toasty::update!(Key::filter(
                Key::fields()
                    .id()
                    .eq(key.id.as_str())
                    .and(Key::fields().tenant_id().eq(&tenant_name))
            ) { private: ct.into_bytes() })
            .exec(&mut tenant.database)
            .await?;
            report.signing_keys += 1;
            if was_legacy {
                report.legacy_upgraded += 1;
            }
        }

        // Social provider secrets.
        for p in tenant.all_providers().await {
            // M-8: skip-and-report undecryptable rows (see the signing-key
            // pass above) — never double-encrypt.
            let (plain, was_legacy) = match crate::crypto::decrypt_stored(&p.client_secret) {
                Ok(v) => v,
                Err(e) => {
                    report.skipped_undecryptable += 1;
                    tracing::warn!(
                        target: "auth::rekey",
                        error = %e,
                        provider = %p.id,
                        tenant = %tenant_name,
                        "provider secret not decryptable under the old key — skipping (is the configured old key correct?)"
                    );
                    continue;
                }
            };
            let ct = crate::crypto::encrypt_secret_with(&new_cipher, &plain)?;
            crate::social::SocialProvider::update_by_id(p.id)
                .client_secret(ct)
                .exec(&mut tenant.database)
                .await?;
            report.provider_secrets += 1;
            if was_legacy {
                report.legacy_upgraded += 1;
            }
        }

        // TOTP secrets (composite key — the loop lives in totp.rs).
        let (n, legacy, skipped) = tenant.rekey_totp_secrets(&new_cipher).await?;
        report.totp_secrets += n;
        report.legacy_upgraded += legacy;
        report.skipped_undecryptable += skipped;

        // API-key tokens (H-6). The revocation path blacklists
        // `SHA256(decrypted token)` — a row left under the OLD key would
        // make `revoke_api_key` poison the CIPHERTEXT while the real JWT
        // keeps verifying until `exp` (up to a year), with the registry
        // reporting `revoked: true`. Tenant-scoped by `tenant_id` (the
        // column exists on the row — no domain indirection needed).
        let api_keys: Vec<crate::apikey::ApiKey> =
            crate::apikey::ApiKey::filter(crate::apikey::ApiKey::fields()
                .tenant_id()
                .eq(&tenant_name))
                .exec(&mut tenant.database)
                .await?;
        for k in api_keys {
            // M-8: skip-and-report undecryptable rows (see the signing-key
            // pass above) — never double-encrypt.
            let (plain, was_legacy) = match crate::crypto::decrypt_stored(&k.token) {
                Ok(v) => v,
                Err(e) => {
                    report.skipped_undecryptable += 1;
                    tracing::warn!(
                        target: "auth::rekey",
                        error = %e,
                        api_key = %k.id,
                        tenant = %tenant_name,
                        "api key token not decryptable under the old key — skipping (is the configured old key correct?)"
                    );
                    continue;
                }
            };
            let ct = crate::crypto::encrypt_secret_with(&new_cipher, &plain)?;
            toasty::update!(crate::apikey::ApiKey::filter(
                crate::apikey::ApiKey::fields().id().eq(k.id)
            ) { token: ct })
            .exec(&mut tenant.database)
            .await?;
            report.api_keys += 1;
            if was_legacy {
                report.legacy_upgraded += 1;
            }
        }

        // Driver settings (H-6): the WHOLE `settings` JSON blob is the
        // encrypted unit and carries the backend credentials (resend key,
        // SMTP password, Aliyun token…). Same legacy-plaintext tolerance
        // as every other pass. One row per tenant per kind (unique index),
        // PK-addressed updates like the signing-key pass above.
        let email_rows: Vec<crate::driver::EmailDriver> =
            crate::driver::EmailDriver::filter(
                crate::driver::EmailDriver::fields()
                    .tenant_id()
                    .eq(&tenant_name),
            )
            .exec(&mut tenant.database)
            .await?;
        for row in email_rows {
            // M-8: skip-and-report undecryptable rows (see the signing-key
            // pass above) — never double-encrypt.
            let (plain, was_legacy) = match crate::crypto::decrypt_stored(&row.settings) {
                Ok(v) => v,
                Err(e) => {
                    report.skipped_undecryptable += 1;
                    tracing::warn!(
                        target: "auth::rekey",
                        error = %e,
                        driver_row = %row.id,
                        tenant = %tenant_name,
                        "email driver settings not decryptable under the old key — skipping (is the configured old key correct?)"
                    );
                    continue;
                }
            };
            let ct = crate::crypto::encrypt_secret_with(&new_cipher, &plain)?;
            toasty::update!(crate::driver::EmailDriver::filter(
                crate::driver::EmailDriver::fields().id().eq(row.id)
            ) { settings: ct })
            .exec(&mut tenant.database)
            .await?;
            report.driver_settings += 1;
            if was_legacy {
                report.legacy_upgraded += 1;
            }
        }
        let sms_rows: Vec<crate::driver::SMSDriver> =
            crate::driver::SMSDriver::filter(
                crate::driver::SMSDriver::fields()
                    .tenant_id()
                    .eq(&tenant_name),
            )
            .exec(&mut tenant.database)
            .await?;
        for row in sms_rows {
            // M-8: skip-and-report undecryptable rows (see the signing-key
            // pass above) — never double-encrypt.
            let (plain, was_legacy) = match crate::crypto::decrypt_stored(&row.settings) {
                Ok(v) => v,
                Err(e) => {
                    report.skipped_undecryptable += 1;
                    tracing::warn!(
                        target: "auth::rekey",
                        error = %e,
                        driver_row = %row.id,
                        tenant = %tenant_name,
                        "SMS driver settings not decryptable under the old key — skipping (is the configured old key correct?)"
                    );
                    continue;
                }
            };
            let ct = crate::crypto::encrypt_secret_with(&new_cipher, &plain)?;
            toasty::update!(crate::driver::SMSDriver::filter(
                crate::driver::SMSDriver::fields().id().eq(row.id)
            ) { settings: ct })
            .exec(&mut tenant.database)
            .await?;
            report.driver_settings += 1;
            if was_legacy {
                report.legacy_upgraded += 1;
            }
        }

        // SCIM outbound target bearer tokens (ScimTarget.auth_secret) —
        // encrypted at rest with the same discipline as
        // SocialProvider.client_secret, so the same skip-and-report /
        // legacy-upgrade rules apply. Tenant-scoped by `tenant_id`.
        let scim_rows: Vec<crate::provision::ScimTarget> =
            crate::provision::ScimTarget::filter(
                crate::provision::ScimTarget::fields()
                    .tenant_id()
                    .eq(&tenant_name),
            )
            .exec(&mut tenant.database)
            .await?;
        for row in scim_rows {
            // M-8: skip-and-report undecryptable rows (see the signing-key
            // pass above) — never double-encrypt.
            let (plain, was_legacy) = match crate::crypto::decrypt_stored(&row.auth_secret) {
                Ok(v) => v,
                Err(e) => {
                    report.skipped_undecryptable += 1;
                    tracing::warn!(
                        target: "auth::rekey",
                        error = %e,
                        scim_target = %row.name,
                        tenant = %tenant_name,
                        "SCIM target auth_secret not decryptable under the old key — skipping (is the configured old key correct?)"
                    );
                    continue;
                }
            };
            let ct = crate::crypto::encrypt_secret_with(&new_cipher, &plain)?;
            toasty::update!(crate::provision::ScimTarget::filter(
                crate::provision::ScimTarget::fields().id().eq(row.id)
            ) { auth_secret: ct })
            .exec(&mut tenant.database)
            .await?;
            report.scim_targets += 1;
            if was_legacy {
                report.legacy_upgraded += 1;
            }
        }
    }
    Ok(report)
}

#[cfg(all(test, janux_internal_tests))]
mod tests {
    use super::*;
    use std::collections::HashMap;
    use std::sync::LazyLock;

    const DOMAIN: &str = "localhost";
    const TEST_ISSUER: &str = "http://localhost";

    static TEST_STORE_DIR: LazyLock<tempfile::TempDir> =
        LazyLock::new(|| tempfile::tempdir().expect("tempdir"));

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
                InvalidJwt::init_global(TEST_STORE_DIR.path())
                    .await
                    .expect("init revocation store");
            }))
            .await
            .expect("store init task");
    }

    async fn refresh_test_env() -> (Storage, tempfile::TempDir) {
        init_revocation_store().await;
        // Signing keys are encrypted at rest (H2); the process-wide
        // encryption key is first-call-wins across test envs.
        let _ = crate::crypto::setup_encryption_key(&"0".repeat(64));
        let tmp = tempfile::tempdir().expect("tempdir");
        let storage = Storage::init(tmp.path()).await.expect("storage init");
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
        }
        (storage, tmp)
    }

    fn refresh<'a>(
        tenant: &'a mut Tenant,
        token: &'a str,
    ) -> impl std::future::Future<Output = Result<String>> + 'a {
        tenant.refresh_jwt(TEST_ISSUER, DOMAIN, token, 15)
    }

    #[tokio::test]
    async fn refresh_of_live_token_issues_a_new_one() {
        let _gate = crate::test_gate::store().await;
        let (storage, _tmp) = refresh_test_env().await;
        let mut tenant = storage.tenant_by_domain(DOMAIN).expect("tenant");
        let token = tenant
            .authenticate_jwt(&HashSet::new(), TEST_ISSUER, DOMAIN, "alice", 15)
            .await
            .expect("token");

        let refreshed = refresh(&mut tenant, &token)
            .await
            .expect("refresh of a valid token succeeds");
        assert!(!refreshed.is_empty());
        assert_ne!(refreshed, token, "rotation must issue a NEW token");
    }

    #[tokio::test]
    async fn refresh_rejects_a_revoked_token() {
        let _gate = crate::test_gate::store().await;
        let (storage, _tmp) = refresh_test_env().await;
        let mut tenant = storage.tenant_by_domain(DOMAIN).expect("tenant");
        let token = tenant
            .authenticate_jwt(&HashSet::new(), TEST_ISSUER, DOMAIN, "alice", 15)
            .await
            .expect("token");

        InvalidJwt::global()
            .invalid(&token, &mut tenant)
            .await
            .expect("revoke");
        assert!(
            InvalidJwt::global().is_valid(&token).await,
            "token must be recorded as revoked"
        );

        let refreshed = refresh(&mut tenant, &token).await;
        assert!(
            refreshed.is_err(),
            "a revoked (logged-out) token must not be refreshable"
        );
    }

    #[tokio::test]
    async fn refresh_rotation_revokes_the_presented_token() {
        let _gate = crate::test_gate::store().await;
        let (storage, _tmp) = refresh_test_env().await;
        let mut tenant = storage.tenant_by_domain(DOMAIN).expect("tenant");
        let alice = tenant.user("alice").await.expect("alice");
        let token = tenant
            .authenticate_jwt(&HashSet::new(), TEST_ISSUER, DOMAIN, "alice", 15)
            .await
            .expect("token");

        let refreshed = refresh(&mut tenant, &token)
            .await
            .expect("refresh succeeds");
        assert!(
            InvalidJwt::global().is_valid(&token).await,
            "the presented token must be revoked by its own rotation"
        );
        assert!(
            !InvalidJwt::global().is_valid(&refreshed).await,
            "the successor must not be revoked"
        );
        let session = crate::utils::validate_token::<JwtData>(
            &mut tenant,
            TEST_ISSUER,
            DOMAIN,
            &refreshed,
            crate::utils::ValidateOpts {
                domain_bound: true,
                ..Default::default()
            },
        )
        .await
        .expect("the successor validates as a session");
        assert_eq!(session.claims.data.user, alice.id.to_string());
    }

    #[tokio::test]
    async fn refresh_rejects_reuse_of_a_rotated_token() {
        let _gate = crate::test_gate::store().await;
        let (storage, _tmp) = refresh_test_env().await;
        let mut tenant = storage.tenant_by_domain(DOMAIN).expect("tenant");
        let token = tenant
            .authenticate_jwt(&HashSet::new(), TEST_ISSUER, DOMAIN, "alice", 15)
            .await
            .expect("token");

        refresh(&mut tenant, &token).await.expect("first rotation");
        assert!(
            refresh(&mut tenant, &token).await.is_err(),
            "a token that was already rotated must be refused as reuse"
        );
    }

    /// regression H4: reuse detection must POISON the chain — the
    /// successor minted from a stolen token may not keep rotating once
    /// the replay surfaces; it expires with its (now unrefreshable)
    /// family instead of extending the stolen session indefinitely.
    #[tokio::test]
    async fn refresh_reuse_poisons_the_whole_session_chain() {
        let _gate = crate::test_gate::store().await;
        let (storage, _tmp) = refresh_test_env().await;
        let mut tenant = storage.tenant_by_domain(DOMAIN).expect("tenant");
        let token = tenant
            .authenticate_jwt(&HashSet::new(), TEST_ISSUER, DOMAIN, "alice", 15)
            .await
            .expect("token");

        let successor = refresh(&mut tenant, &token).await.expect("first rotation");
        assert!(
            refresh(&mut tenant, &token).await.is_err(),
            "replaying the rotated token must be refused"
        );
        assert!(
            refresh(&mut tenant, &successor).await.is_err(),
            "the successor of a replayed token must die with the family"
        );
    }

    #[tokio::test]
    async fn refresh_rotates_an_expired_within_leeway_token() {
        let _gate = crate::test_gate::store().await;
        let (storage, _tmp) = refresh_test_env().await;
        let mut tenant = storage.tenant_by_domain(DOMAIN).expect("tenant");
        let key = tenant.current_key(DOMAIN).expect("signing key");
        let alice = tenant.user("alice").await.expect("alice exists");
        let data = JwtData {
            user: alice.id.to_string(),
            username: "alice".into(),
            domain: DOMAIN.into(),
            mfa: HashSet::new(),
            roles: HashSet::new(),
            groups: Vec::new(),
            typ: None,
            scope: None,
            jti: None,
            client_id: None,
        };
        let token = crate::jwt::jwt_authenticate(
            TEST_ISSUER,
            &alice.id.to_string(),
            &data,
            &key,
            -1,
            crate::jwt::JwtOidcParams {
                client_id: DOMAIN.to_string(),
                nonce: None,
                amr: None,
                acr: None,
                access_token: None,
                auth_time: None,
            },
        )
        .expect("expired token");

        let refreshed = refresh(&mut tenant, &token)
            .await
            .expect("an expired-within-leeway token rotates instead of bouncing back");
        assert_ne!(refreshed, token, "the same expired token must not return");
        assert!(
            InvalidJwt::global().is_valid(&token).await,
            "the expired token must be revoked by its rotation"
        );
    }

    /// regression: an already-rotated token that is expired but still
    /// within the verification leeway must not mint a SECOND successor —
    /// the revocation record has to survive gc for the whole window in
    /// which the token can still rotate.
    #[tokio::test]
    async fn refresh_rejects_reuse_of_an_expired_rotated_token_after_gc() {
        let _gate = crate::test_gate::store().await;
        let (storage, _tmp) = refresh_test_env().await;
        let mut tenant = storage.tenant_by_domain(DOMAIN).expect("tenant");
        let key = tenant.current_key(DOMAIN).expect("signing key");
        let alice = tenant.user("alice").await.expect("alice exists");
        let data = JwtData {
            user: alice.id.to_string(),
            username: "alice".into(),
            domain: DOMAIN.into(),
            mfa: HashSet::new(),
            roles: HashSet::new(),
            groups: Vec::new(),
            typ: None,
            scope: None,
            jti: None,
            client_id: None,
        };
        let token = crate::jwt::jwt_authenticate(
            TEST_ISSUER,
            &alice.id.to_string(),
            &data,
            &key,
            -1,
            crate::jwt::JwtOidcParams {
                client_id: DOMAIN.to_string(),
                nonce: None,
                amr: None,
                acr: None,
                access_token: None,
                auth_time: None,
            },
        )
        .expect("expired token");

        refresh(&mut tenant, &token)
            .await
            .expect("first rotation of the expired-within-leeway token");
        InvalidJwt::global().gc().await.expect("gc");
        assert!(
            refresh(&mut tenant, &token).await.is_err(),
            "the rotated token must stay refused as reuse after gc (no second successor)"
        );
    }

    /// regression H2: the stored private key is AES-GCM ciphertext, not
    /// plaintext PEM — a DB or backup disclosure must not hand out the
    /// material to forge tokens — and the decrypted key still signs.
    #[tokio::test]
    async fn signing_key_private_is_encrypted_at_rest() {
        let (storage, _tmp) = refresh_test_env().await;
        let mut tenant = storage.tenant_by_domain(DOMAIN).expect("tenant");
        // `current_key` reads the row loaded from the DB at tenant init —
        // `private` is exactly what rests on disk.
        let key = tenant.current_key(DOMAIN).expect("key row");
        let stored = String::from_utf8(key.private.clone()).expect("utf8");
        assert!(
            !stored.contains("BEGIN PRIVATE KEY"),
            "the private key must not be stored as plaintext PEM"
        );
        let decrypted = crate::crypto::decrypt_secret(&stored)
            .expect("the stored value must decrypt with the process encryption key");
        assert_eq!(
            key.private_pem().expect("private_pem"),
            decrypted,
            "private_pem must hand consumers the plaintext"
        );
        assert!(decrypted.contains("PRIVATE KEY"));
        // And it still signs verifiable tokens end to end.
        let token = tenant
            .authenticate_jwt(&HashSet::new(), TEST_ISSUER, DOMAIN, "alice", 15)
            .await
            .expect("signing with the encrypted key works");
        assert!(!token.is_empty());
    }

    /// regression H2 (legacy): rows written before encryption at rest hold
    /// plaintext PEM; `private_pem` must fall back to them so pre-existing
    /// tenants keep signing after the upgrade (rotate to upgrade the row).
    #[tokio::test]
    async fn legacy_plaintext_signing_key_still_loads() {
        let kp = rcgen::KeyPair::generate_for(&rcgen::PKCS_RSA_SHA256).expect("keygen");
        let pem = kp.serialize_pem();
        let key = crate::key::Key {
            id: "legacy-key".to_string(),
            tenant_id: "test-tenant".to_string(),
            public: kp.public_key_pem().into_bytes(),
            private: pem.clone().into_bytes(),
            domain_id: DOMAIN.to_string(),
            retired: false,
            domain: Default::default(),
            tenant_record: Default::default(),
        };
        assert_eq!(
            key.private_pem().expect("legacy fallback"),
            pem,
            "a plaintext row must load unchanged"
        );
    }

    /// R7: a token minted before the `JwtData` superset existed carries no
    /// `scope`/`jti`/`client_id` on the wire. `serde(default)` must keep it
    /// verifiable at the session-validation surface, with the new fields
    /// reading as `None`.
    #[tokio::test]
    async fn pre_superset_tokens_still_validate() {
        let _gate = crate::test_gate::store().await;
        let (storage, _tmp) = refresh_test_env().await;
        let mut tenant = storage.tenant_by_domain(DOMAIN).expect("tenant");
        let key = tenant.current_key(DOMAIN).expect("signing key");
        // The pre-superset wire shape: none of the new fields present.
        let payload = serde_json::json!({
            "user": "u1",
            "username": "alice",
            "domain": DOMAIN,
            "mfa": [],
            "roles": ["user"],
        });
        let token = crate::jwt::jwt_authenticate(
            TEST_ISSUER,
            "u1",
            &payload,
            &key,
            15,
            crate::jwt::JwtOidcParams {
                client_id: DOMAIN.to_string(),
                nonce: None,
                amr: None,
                acr: None,
                access_token: None,
                auth_time: None,
            },
        )
        .expect("mint pre-superset token");

        let decision = match crate::utils::validate_token::<JwtData>(
            &mut tenant,
            TEST_ISSUER,
            DOMAIN,
            &token,
            crate::utils::ValidateOpts::default(),
        )
        .await
        {
            Ok(d) => d,
            Err(e) => panic!("pre-superset token must still validate: {e}"),
        };
        let data = decision.claims.data;
        assert!(data.scope.is_none(), "scope must default to None");
        assert!(data.jti.is_none(), "jti must default to None");
        assert!(data.client_id.is_none(), "client_id must default to None");
    }

    /// R1: the superset fields round-trip through the single encoder and
    /// appear on the wire only when set (`skip_serializing_if`), so session
    /// and API-key tokens keep their existing wire shape.
    #[tokio::test]
    async fn jwt_data_superset_round_trips() {
        let _gate = crate::test_gate::store().await;
        let (storage, _tmp) = refresh_test_env().await;
        let mut tenant = storage.tenant_by_domain(DOMAIN).expect("tenant");
        let key = tenant.current_key(DOMAIN).expect("signing key");
        let mut data = JwtData {
            user: "u1".into(),
            username: "alice".into(),
            domain: DOMAIN.into(),
            mfa: HashSet::new(),
            roles: HashSet::from(["user".to_string()]),
            groups: Vec::new(),
            typ: None,
            scope: Some("openid profile".into()),
            jti: Some("jti-abc".into()),
            client_id: Some("client-a".into()),
        };
        let token = crate::jwt::jwt_authenticate(
            TEST_ISSUER,
            "u1",
            &data,
            &key,
            15,
            crate::jwt::JwtOidcParams {
                client_id: "client-a".to_string(),
                nonce: None,
                amr: None,
                acr: None,
                access_token: None,
                auth_time: None,
            },
        )
        .expect("mint superset token");

        let decoded = crate::jwt::jwt_decode::<JwtData>(
            &token,
            crate::jwt::VERIFICATION_GRACE_MINUTES,
            &mut tenant,
        )
        .await
        .expect("decode superset token");
        let claims = decoded.claims.data;
        assert_eq!(claims.scope.as_deref(), Some("openid profile"));
        assert_eq!(claims.jti.as_deref(), Some("jti-abc"));
        assert_eq!(claims.client_id.as_deref(), Some("client-a"));

        // Wire JSON carries the keys when set...
        let wire = serde_json::to_value(&data).expect("serialize superset JwtData");
        assert_eq!(wire["scope"], "openid profile");
        assert_eq!(wire["jti"], "jti-abc");
        assert_eq!(wire["client_id"], "client-a");

        // ...and omits them when None (the session/API-key wire shape).
        data.scope = None;
        data.jti = None;
        data.client_id = None;
        let wire = serde_json::to_value(&data).expect("serialize session JwtData");
        assert!(wire.get("scope").is_none(), "scope omitted when None");
        assert!(wire.get("jti").is_none(), "jti omitted when None");
        assert!(
            wire.get("client_id").is_none(),
            "client_id omitted when None"
        );
    }

    /// Shared-database migration: `delete_tenant` no longer snapshots a
    /// per-tenant file (there is none). It drops the tenant's router entries
    /// and cascades the whole tenant graph through the ORM —
    /// `TenantRecord::delete()` lowers every descendant row in one
    /// transaction. Recovery is deliberately not preserved (runbook D1 open
    /// item 2): the data is gone permanently.
    #[tokio::test]
    async fn tenant_delete_cascades_rows_and_drops_router() {
        let (storage, _tmp) = refresh_test_env().await;
        storage.new_tenant("prune-me").await.expect("tenant");
        storage
            .add_domain("prune.local", "prune-me")
            .await
            .expect("domain");
        assert!(
            storage.tenant_by_domain("prune.local").is_some(),
            "the domain routes before the delete"
        );
        // Give the tenant a couple of rows the cascade must remove.
        {
            let mut tenant = storage.tenant_by_id("prune-me").expect("tenant");
            tenant.user_create("carol").await.expect("user");
            tenant
                .email_create_verified("carol", "carol@prune.local")
                .await
                .expect("email");
        }

        storage.delete_tenant("prune-me").await.expect("delete");

        // The tenant and its domains stop routing / are gone from the map.
        assert!(
            storage.tenant_by_domain("prune.local").is_none(),
            "tenant delete must drop the domain's router entry"
        );
        assert!(
            storage.tenant_by_id("prune-me").is_none(),
            "the tenant must be gone from the tenants map"
        );

        // The ORM cascade removed the tenant's rows from the SHARED database
        // (verified through a fresh handle on the shared Db).
        let mut db = storage.shared_handle();
        assert!(
            crate::tenant::TenantRecord::get_by_id(&mut db, "prune-me")
                .await
                .is_err(),
            "the TenantRecord row must be deleted"
        );
        assert!(
            crate::domain::Domain::filter(
                crate::domain::Domain::fields().tenant_id().eq("prune-me")
            )
            .exec(&mut db)
            .await
            .expect("domain query")
            .is_empty(),
            "the tenant's domains must cascade"
        );
        assert!(
            crate::email::Email::filter(crate::email::Email::fields().tenant_id().eq("prune-me"))
                .exec(&mut db)
                .await
                .expect("email query")
                .is_empty(),
            "the tenant's emails must cascade"
        );
        // The OTHER tenant's rows are untouched (the cascade is tenant-scoped).
        assert!(
            crate::tenant::TenantRecord::get_by_id(&mut db, "test-tenant")
                .await
                .is_ok(),
            "another tenant must survive the delete"
        );
    }

    /// regression H12: the domain→tenant router is persisted state, not
    /// memory-only decoration — a fresh `Storage::init` over the same data
    /// directory (a restart) rebuilds it from each tenant's `Domain` rows
    /// with no re-seeding. (Cross-node invalidation remains out of scope:
    /// single-instance deployment is the documented M1 constraint.)
    #[tokio::test]
    async fn router_is_rebuilt_from_disk_on_restart() {
        let (storage, tmp) = refresh_test_env().await;
        // A tenant + domain added at RUNTIME (never seeded from config).
        storage.new_tenant("second").await.expect("second tenant");
        storage
            .add_domain("second.local", "second")
            .await
            .expect("domain");
        assert!(storage.tenant_by_domain("second.local").is_some());
        drop(storage);

        // "Restart": a fresh Storage over the same directory.
        let restarted = Storage::init(tmp.path()).await.expect("re-init");
        assert!(
            restarted.tenant_by_domain(DOMAIN).is_some(),
            "the env's domain must route again after restart"
        );
        assert!(
            restarted.tenant_by_domain("second.local").is_some(),
            "a runtime-added domain must route again after restart"
        );
        assert!(
            restarted
                .tenant_by_domain("never-registered.local")
                .is_none(),
            "unknown domains must not route"
        );
    }

    #[tokio::test]
    async fn user_add_role_rejects_unknown_roles() {
        let (storage, _tmp) = refresh_test_env().await;
        let mut tenant = storage.tenant_by_domain(DOMAIN).expect("tenant");
        let bootstrap = crate::role::Caller::Bootstrap;

        tenant
            .user_add_role(&bootstrap, "alice", "ghost")
            .await
            .expect_err("assigning an undeclared role must fail");

        tenant
            .role_create(&bootstrap, "user", 0)
            .await
            .expect("role");
        tenant
            .user_add_role(&bootstrap, "alice", "user")
            .await
            .expect("assigning a declared role succeeds");
    }

    async fn role_gate_env() -> (Storage, tempfile::TempDir) {
        let (storage, tmp) = refresh_test_env().await;
        {
            let mut tenant = storage.tenant_by_domain(DOMAIN).expect("tenant");
            let bootstrap = crate::role::Caller::Bootstrap;
            for (name, _) in crate::role::BUILTIN_ROLES {
                tenant
                    .role_create(&bootstrap, name, 0)
                    .await
                    .expect("builtin role");
            }
            tenant.user_create("bob").await.expect("user");
            tenant.user_create("carol").await.expect("user");
            tenant
                .user_add_role(&bootstrap, "alice", "admin")
                .await
                .expect("grant");
            tenant
                .user_add_role(&bootstrap, "bob", "user")
                .await
                .expect("grant");
            for role in ["root", "admin", "user"] {
                tenant
                    .user_add_role(&bootstrap, "carol", role)
                    .await
                    .expect("grant");
            }
        }
        (storage, tmp)
    }

    fn jwt_caller(user: &str, roles: &[&str]) -> crate::role::Caller {
        crate::role::Caller::Jwt(JwtData {
            user: user.to_string(),
            username: user.to_string(),
            domain: DOMAIN.to_string(),
            mfa: HashSet::new(),
            roles: roles.iter().map(|s| s.to_string()).collect(),
            groups: Vec::new(),
            typ: None,
            scope: None,
            jti: None,
            client_id: None,
        })
    }

    fn is_forbidden(err: &anyhow::Error) -> bool {
        matches!(
            err.downcast_ref::<crate::role::AdminError>(),
            Some(crate::role::AdminError::Forbidden)
        )
    }

    fn is_conflict(err: &anyhow::Error) -> bool {
        matches!(
            err.downcast_ref::<crate::role::AdminError>(),
            Some(crate::role::AdminError::Conflict(_))
        )
    }

    #[tokio::test]
    async fn effective_level_is_the_max_resolvable_role_level() {
        let (storage, _tmp) = role_gate_env().await;
        let mut tenant = storage.tenant_by_domain(DOMAIN).expect("tenant");
        assert_eq!(
            tenant
                .effective_level(&crate::role::Caller::Bootstrap)
                .await,
            Some(i64::MAX)
        );
        assert_eq!(
            tenant
                .effective_level(&jwt_caller("alice", &["admin"]))
                .await,
            Some(80)
        );
        assert_eq!(
            tenant
                .effective_level(&jwt_caller("carol", &["root", "admin", "user"]))
                .await,
            Some(100)
        );
        assert_eq!(
            tenant.effective_level(&jwt_caller("bob", &["user"])).await,
            Some(40)
        );
        assert_eq!(
            tenant
                .effective_level(&jwt_caller("mallory", &["ghost"]))
                .await,
            None
        );
    }

    #[tokio::test]
    async fn grant_requires_strictly_higher_level() {
        let (storage, _tmp) = role_gate_env().await;
        let mut tenant = storage.tenant_by_domain(DOMAIN).expect("tenant");
        let alice = jwt_caller("alice", &["admin"]);
        let carol = jwt_caller("carol", &["root", "admin", "user"]);

        let err = tenant
            .user_add_role(&alice, "alice", "root")
            .await
            .expect_err("admin cannot self-grant root");
        assert!(is_forbidden(&err));
        let err = tenant
            .user_add_role(&alice, "alice", "admin")
            .await
            .expect_err("admin cannot self-grant admin");
        assert!(is_forbidden(&err));
        let err = tenant
            .user_add_role(&alice, "bob", "admin")
            .await
            .expect_err("admin cannot grant a peer role");
        assert!(is_forbidden(&err));

        tenant
            .user_add_role(&alice, "bob", "guest")
            .await
            .expect("downward grant succeeds");

        tenant
            .user_add_role(&carol, "bob", "admin")
            .await
            .expect("root delegates tenant admins");

        let err = tenant
            .user_add_role(&carol, "bob", "root")
            .await
            .expect_err("nobody grants root");
        assert!(is_forbidden(&err));
    }

    #[tokio::test]
    async fn revoke_is_symmetric_to_grant() {
        let _gate = crate::test_gate::store().await;
        let (storage, _tmp) = role_gate_env().await;
        let mut tenant = storage.tenant_by_domain(DOMAIN).expect("tenant");
        let alice = jwt_caller("alice", &["admin"]);
        let carol = jwt_caller("carol", &["root", "admin", "user"]);

        tenant
            .user_add_role(&carol, "bob", "admin")
            .await
            .expect("setup");

        let err = tenant
            .user_del_role(&alice, "bob", "admin")
            .await
            .expect_err("admin cannot strip a peer's admin role");
        assert!(is_forbidden(&err));
        tenant
            .user_del_role(&carol, "bob", "admin")
            .await
            .expect("root revokes admin");

        tenant
            .user_add_role(&alice, "bob", "guest")
            .await
            .expect("setup guest");
        tenant
            .user_del_role(&alice, "bob", "guest")
            .await
            .expect("downward revocation stays allowed");
    }

    #[tokio::test]
    async fn policy_writes_are_bound_by_level() {
        let (storage, _tmp) = role_gate_env().await;
        let mut tenant = storage.tenant_by_domain(DOMAIN).expect("tenant");
        let alice = jwt_caller("alice", &["admin"]);
        let carol = jwt_caller("carol", &["root", "admin", "user"]);
        let bootstrap = crate::role::Caller::Bootstrap;
        let nothing = crate::policy::SourceResolver::Nothing;
        let no_target = crate::policy::TargetResolver::Nothing;

        let err = tenant
            .policy_create(
                &alice,
                DOMAIN,
                None,
                "/api/v1/admin/tenant/delete",
                "admin",
                &nothing,
                &no_target,
                false,
                true,
            )
            .await
            .expect_err("admin cannot empower its own role");
        assert!(is_forbidden(&err));
        let err = tenant
            .policy_create(
                &alice,
                DOMAIN,
                None,
                "/api/v1/app/a",
                "root",
                &nothing,
                &no_target,
                false,
                true,
            )
            .await
            .expect_err("admin cannot empower root");
        assert!(is_forbidden(&err));

        tenant
            .policy_create(
                &alice,
                DOMAIN,
                None,
                "/api/v1/app/b",
                "user",
                &nothing,
                &no_target,
                false,
                true,
            )
            .await
            .expect("admin writes user policy");
        tenant
            .policy_create(
                &alice,
                DOMAIN,
                None,
                "/api/v1/app/c",
                "guest",
                &nothing,
                &no_target,
                false,
                true,
            )
            .await
            .expect("admin writes guest policy");

        tenant
            .policy_create(
                &carol,
                DOMAIN,
                None,
                "/api/v1/app/d",
                "admin",
                &nothing,
                &no_target,
                false,
                true,
            )
            .await
            .expect("root outranks admin");
        let err = tenant
            .policy_create(
                &carol,
                DOMAIN,
                None,
                "/api/v1/app/e",
                "root",
                &nothing,
                &no_target,
                false,
                true,
            )
            .await
            .expect_err("even root cannot expand root's policy set");
        assert!(is_forbidden(&err));

        tenant
            .policy_create(
                &bootstrap,
                DOMAIN,
                None,
                "/api/v1/app/f",
                "root",
                &nothing,
                &no_target,
                false,
                true,
            )
            .await
            .expect("bootstrap policy");
        let err = tenant
            .policy_delete(&alice, DOMAIN, "/api/v1/app/f", None, "root")
            .await
            .expect_err("admin cannot delete root's policy");
        assert!(is_forbidden(&err));
        tenant
            .policy_delete(&alice, DOMAIN, "/api/v1/app/b", None, "user")
            .await
            .expect("admin deletes user policy");
        tenant
            .policy_delete(&carol, DOMAIN, "/api/v1/app/d", None, "admin")
            .await
            .expect("root deletes admin policy");
    }

    #[tokio::test]
    async fn role_delete_cascades_policies_and_memberships() {
        // G-154: deleting only the Role row used to leave dangling Policy
        // rows (DB AND cache) plus UserRole memberships behind — and
        // re-creating a same-named role silently resurrected every stale
        // policy without passing policy_create's gates again.
        let (storage, _tmp) = role_gate_env().await;
        let mut tenant = storage.tenant_by_domain(DOMAIN).expect("tenant");
        let alice = jwt_caller("alice", &["admin"]);
        let nothing = crate::policy::SourceResolver::Nothing;
        let no_target = crate::policy::TargetResolver::Nothing;
        tenant
            .role_create(&alice, "temp", 50)
            .await
            .expect("custom role");
        tenant
            .policy_create(
                &alice,
                DOMAIN,
                None,
                "/api/v1/app/x",
                "temp",
                &nothing,
                &no_target,
                false,
                true,
            )
            .await
            .expect("policy");
        tenant
            .user_add_role(&alice, "bob", "temp")
            .await
            .expect("membership");
        assert!(
            tenant
                .policies
                .get(DOMAIN)
                .is_some_and(|m| m.contains_key("temp")),
            "the cache serves the new role's policies"
        );

        tenant.role_delete(&alice, "temp").await.expect("delete");

        // Cache entry evicted...
        assert!(
            !tenant
                .policies
                .get(DOMAIN)
                .is_some_and(|m| m.contains_key("temp")),
            "the cache must not keep the deleted role's policies"
        );
        // ...DB rows gone (a fresh load finds nothing for the role)...
        let fresh = tenant.all_policy_entries().await.expect("reload");
        assert!(
            !fresh.get(DOMAIN).is_some_and(|m| m.contains_key("temp")),
            "the policy rows must be deleted, not just evicted"
        );
        // ...and the membership no longer resolves.
        let bob = tenant.user("bob").await.expect("bob");
        let roles = tenant.user_roles(bob.id).await.expect("roles");
        assert!(
            !roles.iter().any(|r| r.id == "temp"),
            "memberships of a deleted role must be removed"
        );

        // Re-creating the name resurrects nothing.
        tenant
            .role_create(&alice, "temp", 50)
            .await
            .expect("recreate");
        let fresh = tenant.all_policy_entries().await.expect("reload");
        assert!(
            !fresh.get(DOMAIN).is_some_and(|m| m.contains_key("temp")),
            "a same-named role must start with a clean policy set"
        );
    }

    #[tokio::test]
    async fn role_create_is_bound_by_creator_level() {
        let (storage, _tmp) = role_gate_env().await;
        let mut tenant = storage.tenant_by_domain(DOMAIN).expect("tenant");
        let alice = jwt_caller("alice", &["admin"]);
        let carol = jwt_caller("carol", &["root", "admin", "user"]);

        tenant
            .role_create(&alice, "support", 30)
            .await
            .expect("30 < 80");
        tenant
            .role_create(&alice, "edge", 79)
            .await
            .expect("79 < 80");

        let err = tenant
            .role_create(&alice, "ops", 80)
            .await
            .expect_err("at own level");
        assert!(is_forbidden(&err));
        let err = tenant
            .role_create(&alice, "super", 120)
            .await
            .expect_err("above own level");
        assert!(is_forbidden(&err));
        let err = tenant
            .role_create(&alice, "admin", 5)
            .await
            .expect_err("builtin names are reserved");
        assert!(is_forbidden(&err));
        let err = tenant
            .role_create(&carol, "root", 50)
            .await
            .expect_err("reserved for root callers too");
        assert!(is_forbidden(&err));
        let err = tenant
            .role_create(&alice, "support", 30)
            .await
            .expect_err("existing name conflicts");
        assert!(is_conflict(&err));
        tenant
            .role_create(&alice, "neg", -1)
            .await
            .expect_err("negative levels are rejected");

        tenant
            .role_create(&carol, "platform", 99)
            .await
            .expect("root may create just below the apex");
    }

    #[tokio::test]
    async fn builtin_roles_are_undeletable_and_deletion_is_bounded() {
        let (storage, _tmp) = role_gate_env().await;
        let mut tenant = storage.tenant_by_domain(DOMAIN).expect("tenant");
        let alice = jwt_caller("alice", &["admin"]);
        let carol = jwt_caller("carol", &["root", "admin", "user"]);
        let bootstrap = crate::role::Caller::Bootstrap;

        let err = tenant
            .role_delete(&carol, "admin")
            .await
            .expect_err("builtin undeletable even for root");
        assert!(is_forbidden(&err));
        let err = tenant
            .role_delete(&alice, "guest")
            .await
            .expect_err("builtin undeletable");
        assert!(is_forbidden(&err));

        tenant
            .role_create(&alice, "support", 30)
            .await
            .expect("setup");
        tenant.user_create("dave").await.expect("user");
        tenant
            .user_add_role(&bootstrap, "dave", "guest")
            .await
            .expect("grant");
        let dave = jwt_caller("dave", &["guest"]);
        let err = tenant
            .role_delete(&dave, "support")
            .await
            .expect_err("20 is not above 30");
        assert!(is_forbidden(&err));
        tenant
            .role_delete(&alice, "support")
            .await
            .expect("80 > 30");
    }

    #[tokio::test]
    async fn transitive_delegation_stays_bounded() {
        let (storage, _tmp) = role_gate_env().await;
        let mut tenant = storage.tenant_by_domain(DOMAIN).expect("tenant");
        let alice = jwt_caller("alice", &["admin"]);
        let nothing = crate::policy::SourceResolver::Nothing;
        let no_target = crate::policy::TargetResolver::Nothing;

        tenant
            .role_create(&alice, "support", 30)
            .await
            .expect("create");
        tenant.user_create("dave").await.expect("user");
        tenant
            .user_add_role(&alice, "dave", "support")
            .await
            .expect("grant");

        let dave = jwt_caller("dave", &["support"]);
        tenant
            .user_add_role(&dave, "bob", "guest")
            .await
            .expect("30 > 20");
        let err = tenant
            .user_add_role(&dave, "bob", "support")
            .await
            .expect_err("30 is not above 30");
        assert!(is_forbidden(&err));
        let err = tenant
            .user_add_role(&dave, "bob", "user")
            .await
            .expect_err("30 is not above 40");
        assert!(is_forbidden(&err));
        let err = tenant
            .policy_create(
                &dave,
                DOMAIN,
                None,
                "/api/v1/app/g",
                "user",
                &nothing,
                &no_target,
                false,
                true,
            )
            .await
            .expect_err("policy write bound too");
        assert!(is_forbidden(&err));
        tenant
            .policy_create(
                &dave,
                DOMAIN,
                None,
                "/api/v1/app/h",
                "guest",
                &nothing,
                &no_target,
                false,
                true,
            )
            .await
            .expect("30 > 20 policy");
    }

    #[tokio::test]
    async fn unresolvable_roles_carry_no_level() {
        let (storage, _tmp) = role_gate_env().await;
        let mut tenant = storage.tenant_by_domain(DOMAIN).expect("tenant");
        let mallory = jwt_caller("mallory", &["ghost"]);
        let nothing = crate::policy::SourceResolver::Nothing;
        let no_target = crate::policy::TargetResolver::Nothing;

        let err = tenant
            .user_add_role(&mallory, "alice", "guest")
            .await
            .expect_err("grant refused");
        assert!(is_forbidden(&err));
        let err = tenant
            .role_create(&mallory, "x", 0)
            .await
            .expect_err("create refused");
        assert!(is_forbidden(&err));
        let err = tenant
            .policy_create(
                &mallory,
                DOMAIN,
                None,
                "/api/v1/app/i",
                "guest",
                &nothing,
                &no_target,
                false,
                true,
            )
            .await
            .expect_err("policy write refused");
        assert!(is_forbidden(&err));
    }

    #[tokio::test]
    async fn bootstrap_role_create_is_idempotent_and_unrestricted() {
        let (storage, _tmp) = role_gate_env().await;
        let mut tenant = storage.tenant_by_domain(DOMAIN).expect("tenant");
        let bootstrap = crate::role::Caller::Bootstrap;

        for (name, level) in crate::role::BUILTIN_ROLES {
            let role = tenant
                .role_create(&bootstrap, name, 0)
                .await
                .expect("idempotent reseed");
            assert_eq!(role.level, *level, "catalog level is fixed");
            assert!(role.builtin);
        }
        tenant
            .user_add_role(&bootstrap, "bob", "root")
            .await
            .expect("the seed anchor may grant root");
        let role = tenant
            .role_create(&bootstrap, "legacy", 55)
            .await
            .expect("custom seed role");
        assert_eq!(role.level, 55);
        assert!(!role.builtin);
    }

    async fn mfa_policy_env() -> (Storage, tempfile::TempDir) {
        let (storage, tmp) = refresh_test_env().await;
        {
            let mut tenant = storage.tenant_by_domain(DOMAIN).expect("tenant");
            let bootstrap = crate::role::Caller::Bootstrap;
            tenant
                .role_create(&bootstrap, "user", 0)
                .await
                .expect("role");
            tenant
                .user_add_role(&bootstrap, "alice", "user")
                .await
                .expect("role assignment");
            tenant
                .policy_create(
                    &bootstrap,
                    DOMAIN,
                    Some(HttpMethod::POST),
                    "/api/v1/app/data",
                    "user",
                    &crate::policy::SourceResolver::Nothing,
                    &crate::policy::TargetResolver::Nothing,
                    true, // mfa required
                    true, // allowed
                )
                .await
                .expect("policy");
        }
        (storage, tmp)
    }

    #[tokio::test]
    async fn session_validation_ignores_the_policy_engine() {
        let (storage, _tmp) = mfa_policy_env().await;
        let mut tenant = storage.tenant_by_domain(DOMAIN).expect("tenant");
        let token = tenant
            .authenticate_jwt(
                &HashSet::from(["email".to_string()]),
                TEST_ISSUER,
                DOMAIN,
                "alice",
                15,
            )
            .await
            .expect("token");

        let denied = crate::utils::validate_token::<JwtData>(
            &mut tenant,
            TEST_ISSUER,
            DOMAIN,
            &token,
            crate::utils::ValidateOpts {
                policy: Some(crate::utils::PolicyCtx {
                    act: &HttpMethod::POST,
                    path: "/api/v1/app/data",
                    query: &HashMap::new(),
                    header: &HashMap::new(),
                }),
                ..Default::default()
            },
        )
        .await
        .expect("policy validation");
        assert!(!denied.can_access);
        assert!(denied.expect_mfa);

        let session = crate::utils::validate_token::<JwtData>(
            &mut tenant,
            TEST_ISSUER,
            DOMAIN,
            &token,
            crate::utils::ValidateOpts {
                domain_bound: true,
                ..Default::default()
            },
        )
        .await
        .expect("session accepted despite the MFA policy denial");
        let alice = tenant.user("alice").await.expect("alice");
        assert_eq!(session.claims.data.user, alice.id.to_string());
        assert!(session.claims.data.mfa.contains("email"));
    }

    #[tokio::test]
    async fn session_validation_rejects_foreign_issuer_and_domain() {
        let (storage, _tmp) = refresh_test_env().await;
        let mut tenant = storage.tenant_by_domain(DOMAIN).expect("tenant");
        let token = tenant
            .authenticate_jwt(&HashSet::new(), TEST_ISSUER, DOMAIN, "alice", 15)
            .await
            .expect("token");

        let session_opts = crate::utils::ValidateOpts {
            domain_bound: true,
            ..Default::default()
        };
        assert!(
            crate::utils::validate_token::<JwtData>(
                &mut tenant,
                "https://evil.example.com",
                DOMAIN,
                &token,
                session_opts,
            )
            .await
            .is_err(),
            "wrong issuer must be rejected"
        );
        assert!(
            crate::utils::validate_token::<JwtData>(
                &mut tenant,
                TEST_ISSUER,
                "other.example.com",
                &token,
                session_opts,
            )
            .await
            .is_err(),
            "token bound to another tenant domain must be rejected"
        );
    }

    #[tokio::test]
    async fn deactivated_user_cannot_authenticate() {
        let (storage, _tmp) = refresh_test_env().await;
        let mut tenant = storage.tenant_by_domain(DOMAIN).expect("tenant");
        let alice = tenant.user("alice").await.expect("alice");
        tenant
            .user_deactivate_by_id(&crate::role::Caller::Bootstrap, alice.id)
            .await
            .expect("deactivate");
        assert!(
            tenant
                .authenticate_jwt(&HashSet::new(), TEST_ISSUER, DOMAIN, "alice", 15)
                .await
                .is_err(),
            "a deactivated user must not obtain a session"
        );
    }

    #[tokio::test]
    async fn refresh_rejects_a_deactivated_user() {
        let _gate = crate::test_gate::store().await;
        let (storage, _tmp) = refresh_test_env().await;
        let mut tenant = storage.tenant_by_domain(DOMAIN).expect("tenant");
        let token = tenant
            .authenticate_jwt(&HashSet::new(), TEST_ISSUER, DOMAIN, "alice", 15)
            .await
            .expect("token");
        let alice = tenant.user("alice").await.expect("alice");

        tenant
            .user_deactivate_by_id(&crate::role::Caller::Bootstrap, alice.id)
            .await
            .expect("deactivate");
        assert!(
            refresh(&mut tenant, &token).await.is_err(),
            "a deactivated user must not refresh back into a session"
        );

        tenant
            .user_activate_by_id(&crate::role::Caller::Bootstrap, alice.id)
            .await
            .expect("activate");
        assert!(
            refresh(&mut tenant, &token).await.is_ok(),
            "reactivation restores the ability to refresh"
        );
    }

    #[tokio::test]
    async fn refresh_reloads_roles_so_revocation_propagates() {
        let _gate = crate::test_gate::store().await;
        // G-128: refresh is the only extension point for internal sessions,
        // so it must re-mint roles from the DB — not copy them from the
        // presented token — or a demoted admin keeps rotating a stale role
        // set forever while the policy engine (which reads roles from the
        // token) keeps honoring it.
        let (storage, _tmp) = role_gate_env().await;
        let mut tenant = storage.tenant_by_domain(DOMAIN).expect("tenant");
        // alice holds "admin" at mint time (granted by role_gate_env).
        let token = tenant
            .authenticate_jwt(&HashSet::new(), TEST_ISSUER, DOMAIN, "alice", 15)
            .await
            .expect("token");
        let minted = crate::utils::validate_token::<JwtData>(
            &mut tenant,
            TEST_ISSUER,
            DOMAIN,
            &token,
            crate::utils::ValidateOpts::default(),
        )
        .await
        .expect("decode minted token");
        assert!(
            minted.claims.data.roles.contains("admin"),
            "the mint-time role set must contain the granted admin role"
        );

        let bootstrap = crate::role::Caller::Bootstrap;
        tenant
            .user_del_role(&bootstrap, "alice", "admin")
            .await
            .expect("revoke admin");
        tenant
            .user_add_role(&bootstrap, "alice", "guest")
            .await
            .expect("grant guest");

        let refreshed = refresh(&mut tenant, &token)
            .await
            .expect("refresh succeeds for an active user");
        let rotated = crate::utils::validate_token::<JwtData>(
            &mut tenant,
            TEST_ISSUER,
            DOMAIN,
            &refreshed,
            crate::utils::ValidateOpts::default(),
        )
        .await
        .expect("decode refreshed token");
        assert!(
            !rotated.claims.data.roles.contains("admin"),
            "a revoked role must not survive rotation"
        );
        assert!(
            rotated.claims.data.roles.contains("guest"),
            "a freshly granted role must be picked up on rotation"
        );
    }

    #[tokio::test]
    async fn refresh_rejects_chain_past_absolute_cap() {
        let _gate = crate::test_gate::store().await;
        // G-151: rotation preserves the original `auth_time`, so without
        // the absolute cap a session refreshed every 15 minutes would
        // never re-authenticate. Past the cap the chain must die; inside
        // it, an aged-but-valid chain still rotates.
        let (storage, _tmp) = refresh_test_env().await;
        let mut tenant = storage.tenant_by_domain(DOMAIN).expect("tenant");
        let key = tenant.current_key(DOMAIN).expect("key");
        let alice_id = {
            let u = tenant.user("alice").await.expect("alice");
            u.id.to_string()
        };
        let mint = |auth_time: usize| {
            crate::jwt::jwt_authenticate(
                TEST_ISSUER,
                &alice_id,
                &JwtData {
                    user: alice_id.clone(),
                    username: "alice".into(),
                    domain: DOMAIN.into(),
                    mfa: HashSet::new(),
                    roles: HashSet::new(),
                    groups: Vec::new(),
                    typ: None,
                    scope: None,
                    jti: None,
                    client_id: None,
                },
                &key,
                15,
                crate::jwt::JwtOidcParams {
                    client_id: DOMAIN.into(),
                    nonce: None,
                    amr: None,
                    acr: None,
                    access_token: None,
                    auth_time: Some(auth_time),
                },
            )
            .expect("token")
        };

        let now = jiff::Timestamp::now().as_second().max(0) as usize;
        let aged = mint(now - crate::utils::INTERNAL_SESSION_MAX_AGE_SEC as usize - 60);
        let err = refresh(&mut tenant, &aged)
            .await
            .expect_err("chains past the absolute cap must re-authenticate");
        assert!(err.to_string().contains("absolute lifetime"), "{err}");

        let recent = mint(now - 60);
        assert!(
            refresh(&mut tenant, &recent).await.is_ok(),
            "an aged-but-in-cap chain still rotates"
        );
    }

    #[tokio::test]
    async fn refresh_preserves_client_shortened_lifetime() {
        let _gate = crate::test_gate::store().await;
        // G-90: a session minted with a client-shortened lifetime keeps
        // it across rotation instead of silently jumping back to the
        // 15-minute default.
        let (storage, _tmp) = refresh_test_env().await;
        let mut tenant = storage.tenant_by_domain(DOMAIN).expect("tenant");

        let short = tenant
            .authenticate_jwt(&HashSet::new(), TEST_ISSUER, DOMAIN, "alice", 5)
            .await
            .expect("5-minute session");
        let rotated = refresh(&mut tenant, &short).await.expect("refresh");
        let decoded = crate::jwt::jwt_decode::<JwtData>(
            &rotated,
            crate::jwt::VERIFICATION_GRACE_MINUTES,
            &mut tenant,
        )
        .await
        .expect("decode");
        assert_eq!(
            decoded.claims.exp - decoded.claims.iat,
            300,
            "rotation must preserve the 5-minute lifetime"
        );

        // And the default-lifetime chain is unchanged by the mechanism.
        let full = tenant
            .authenticate_jwt(&HashSet::new(), TEST_ISSUER, DOMAIN, "alice", 15)
            .await
            .expect("15-minute session");
        let rotated = refresh(&mut tenant, &full).await.expect("refresh");
        let decoded = crate::jwt::jwt_decode::<JwtData>(
            &rotated,
            crate::jwt::VERIFICATION_GRACE_MINUTES,
            &mut tenant,
        )
        .await
        .expect("decode");
        assert_eq!(
            decoded.claims.exp - decoded.claims.iat,
            900,
            "a default-lifetime chain keeps rotating at the default"
        );
    }

    #[tokio::test]
    async fn verification_stays_stateless_for_deactivated_users() {
        let (storage, _tmp) = refresh_test_env().await;
        let mut tenant = storage.tenant_by_domain(DOMAIN).expect("tenant");
        let token = tenant
            .authenticate_jwt(&HashSet::new(), TEST_ISSUER, DOMAIN, "alice", 15)
            .await
            .expect("token");

        let alice = tenant.user("alice").await.expect("alice");
        tenant
            .user_deactivate_by_id(&crate::role::Caller::Bootstrap, alice.id)
            .await
            .expect("deactivate");
        let session = crate::utils::validate_token::<JwtData>(
            &mut tenant,
            TEST_ISSUER,
            DOMAIN,
            &token,
            crate::utils::ValidateOpts {
                domain_bound: true,
                ..Default::default()
            },
        )
        .await
        .expect("stateless verification must not consult user state");
        assert_eq!(session.claims.data.user, alice.id.to_string());
    }

    #[test]
    fn tenant_name_charset_is_strict() {
        assert!(Storage::valid_tenant_name("test-tenant"));
        assert!(Storage::valid_tenant_name("a"));
        assert!(Storage::valid_tenant_name("tenant-01"));
        assert!(!Storage::valid_tenant_name(""));
        assert!(!Storage::valid_tenant_name(".."));
        assert!(!Storage::valid_tenant_name("../evil"));
        assert!(!Storage::valid_tenant_name("a/b"));
        assert!(!Storage::valid_tenant_name("/abs"));
        assert!(!Storage::valid_tenant_name("UPPER"));
        assert!(!Storage::valid_tenant_name("white space"));
        assert!(!Storage::valid_tenant_name("dot.name"));
        assert!(!Storage::valid_tenant_name(&"a".repeat(65)));
    }

    #[tokio::test]
    async fn new_tenant_rejects_path_traversal_names() {
        init_revocation_store().await;
        let tmp = tempfile::tempdir().expect("tempdir");
        let storage = Storage::init(tmp.path()).await.expect("storage init");

        for name in [
            "../evil",
            "../../evil",
            "/tmp/janux-g72-abs",
            "a/b",
            "..",
            ".",
        ] {
            assert!(
                storage.new_tenant(name).await.is_err(),
                "name {name:?} must be rejected"
            );
        }

        assert!(!tmp.path().join("evil").exists());
        assert!(!std::path::Path::new("/tmp/janux-g72-abs").exists());
        // Shared-DB layout: rejected names must leave no `TenantRecord` row
        // (and no tenant) behind. The old `tenants/` directory is gone.
        let mut db = storage.shared_handle();
        let count = crate::tenant::TenantRecord::all()
            .exec(&mut db)
            .await
            .expect("tenant_records query")
            .len();
        assert_eq!(count, 0, "rejected names must not create tenant rows");
    }

    #[tokio::test]
    async fn tenant_lifecycle_stays_inside_the_data_dir() {
        init_revocation_store().await;
        let tmp = tempfile::tempdir().expect("tempdir");
        let storage = Storage::init(tmp.path()).await.expect("storage init");

        storage.new_tenant("g72-tenant").await.expect("create");
        assert!(storage.tenant_by_id("g72-tenant").is_some());
        // Shared-database migration: there is no per-tenant file any more —
        // every tenant lives in the single shared DB inside the data dir, and
        // the `tenants/` directory layout is gone.
        assert!(
            tmp.path().join("janux.db").exists(),
            "the shared DB lives inside the data dir"
        );
        assert!(
            !tmp.path().join("tenants").exists(),
            "the per-tenant directory layout is gone"
        );

        storage.delete_tenant("g72-tenant").await.expect("delete");
        assert!(storage.tenant_by_id("g72-tenant").is_none());
    }

    /// M-9: `new_tenant` seeds the tenant's captcha switch from the
    /// deployment default. The in-process suite never loads config, so the
    /// static reads its cold-tooling value (unset = OFF) — this pins the
    /// WIRING (row ← switch) without flipping the process-global (parallel
    /// dispatch tests create tenants concurrently and would inherit a flip).
    /// The ON side of the default is pinned by the config test in server.rs.
    #[tokio::test]
    async fn new_tenant_seeds_captcha_from_the_deployment_default() {
        init_revocation_store().await;
        assert!(!crate::captcha::default_enabled(), "unset in the in-process suite");
        let tmp = tempfile::tempdir().expect("tempdir");
        let storage = Storage::init(tmp.path()).await.expect("storage init");
        let mut tenant = storage.new_tenant("captcha-wiring").await.expect("tenant");
        assert!(
            !tenant.captcha_enabled().await,
            "a new tenant seeds the deployment default (unset here = OFF)"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn concurrent_add_domain_has_exactly_one_winner() {
        init_revocation_store().await;
        let tmp = tempfile::tempdir().expect("tempdir");
        let storage = std::sync::Arc::new(Storage::init(tmp.path()).await.expect("storage init"));
        storage.new_tenant("tenant-a").await.expect("tenant a");
        storage.new_tenant("tenant-b").await.expect("tenant b");

        let mut handles = Vec::new();
        for i in 0..8 {
            let s = storage.clone();
            let tenant = if i % 2 == 0 { "tenant-a" } else { "tenant-b" };
            handles.push(tokio::spawn(async move {
                s.add_domain("contested.example.com", tenant).await
            }));
        }
        let mut wins = 0;
        for h in handles {
            if h.await.expect("task").is_ok() {
                wins += 1;
            }
        }
        assert_eq!(wins, 1, "exactly one add may win the domain");

        let owner = storage
            .router
            .get("contested.example.com")
            .expect("router entry")
            .clone();
        let loser = if owner == "tenant-a" {
            "tenant-b"
        } else {
            "tenant-a"
        };
        // Shared-DB ownership check: the domain ROW is global (PK = hostname),
        // so "holds the domain" means OWNS it (tenant_id), not merely that a
        // row with that id resolves. `all_domains()` is tenant-scoped.
        assert!(
            storage
                .tenant_by_id(&owner)
                .expect("owner")
                .all_domains()
                .await
                .iter()
                .any(|d| d.id == "contested.example.com"),
            "winner must own the domain"
        );
        assert!(
            !storage
                .tenant_by_id(loser)
                .expect("loser")
                .all_domains()
                .await
                .iter()
                .any(|d| d.id == "contested.example.com"),
            "loser must not own the domain"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn concurrent_add_and_remove_stay_consistent() {
        init_revocation_store().await;
        let tmp = tempfile::tempdir().expect("tempdir");
        let storage = std::sync::Arc::new(Storage::init(tmp.path()).await.expect("storage init"));
        storage.new_tenant("tenant-a").await.expect("tenant a");
        storage.new_tenant("tenant-b").await.expect("tenant b");

        for round in 0..10 {
            let domain = format!("d{round}.example.com");
            storage
                .add_domain(&domain, "tenant-a")
                .await
                .expect("seed domain");

            let remover = {
                let s = storage.clone();
                let d = domain.clone();
                tokio::spawn(async move { s.remove_domain(&d, "tenant-a").await })
            };
            let adder = {
                let s = storage.clone();
                let d = domain.clone();
                tokio::spawn(async move { s.add_domain(&d, "tenant-b").await })
            };
            let _ = remover.await.expect("remover");
            let _ = adder.await.expect("adder");

            match storage.router.get(&domain) {
                Some(owner) => {
                    let owner = owner.clone();
                    // Shared-DB ownership check: `all_domains()` is
                    // tenant-scoped, so "holds the domain" means OWNS it.
                    assert!(
                        storage
                            .tenant_by_id(&owner)
                            .expect("owner")
                            .all_domains()
                            .await
                            .iter()
                            .any(|d| d.id == domain),
                        "round {round}: router points at a tenant without the domain"
                    );
                    let other = if owner == "tenant-a" {
                        "tenant-b"
                    } else {
                        "tenant-a"
                    };
                    assert!(
                        !storage
                            .tenant_by_id(other)
                            .expect("other")
                            .all_domains()
                            .await
                            .iter()
                            .any(|d| d.id == domain),
                        "round {round}: domain leaked into a second tenant"
                    );
                }
                None => {
                    for t in ["tenant-a", "tenant-b"] {
                        assert!(
                            !storage
                                .tenant_by_id(t)
                                .expect("tenant")
                                .all_domains()
                                .await
                                .iter()
                                .any(|d| d.id == domain),
                            "round {round}: unregistered domain still in tenant '{t}'"
                        );
                    }
                }
            }
        }
    }

    #[tokio::test]
    async fn user_delete_cascades_credentials() {
        init_revocation_store().await;
        // new_totp encrypts the secret at rest; the key is process-wide
        // and first-call-wins, matching the social test envs.
        let _ = crate::crypto::setup_encryption_key(&"0".repeat(64));
        let tmp = tempfile::tempdir().expect("tempdir");
        let storage = Storage::init(tmp.path()).await.expect("storage init");
        storage.new_tenant("test-tenant").await.expect("tenant");
        storage
            .add_domain(DOMAIN, "test-tenant")
            .await
            .expect("domain");

        let bootstrap = crate::role::Caller::Bootstrap;
        let alice_id;
        {
            let mut tenant = storage.tenant_by_id("test-tenant").expect("tenant");
            tenant.user_create("alice").await.expect("user");
            tenant
                .email_create("alice", "alice@example.com")
                .await
                .expect("email");
            tenant
                .mobile_create("alice", "+12025551234")
                .await
                .expect("mobile");
            tenant
                .new_totp("alice", "default", DOMAIN)
                .await
                .expect("totp");
            tenant
                .role_create(&bootstrap, "user", 0)
                .await
                .expect("role");
            tenant
                .user_add_role(&bootstrap, "alice", "user")
                .await
                .expect("grant");

            // Sanity: everything is attached before deletion.
            alice_id = tenant.user("alice").await.expect("alice").id;
            assert!(tenant.user_by_email("alice@example.com").await.is_ok());
            assert!(tenant.user_by_mobile("+12025551234").await.is_ok());
            assert_eq!(tenant.user_roles(alice_id).await.expect("roles").len(), 1);
            assert_eq!(
                tenant
                    .totps_page(Some("alice"), None, crate::utils::MAX_PAGE_LIMIT, 0)
                    .await
                    .expect("totps")
                    .items
                    .len(),
                1
            );
        }

        {
            let mut tenant = storage.tenant_by_id("test-tenant").expect("tenant");
            let alice = tenant.user("alice").await.expect("alice");
            tenant
                .user_delete_by_id(&bootstrap, alice.id)
                .await
                .expect("delete");
        }

        let mut tenant = storage.tenant_by_id("test-tenant").expect("tenant");

        assert!(tenant.user("alice").await.is_err());

        assert!(
            tenant.user_by_email("alice@example.com").await.is_err(),
            "email credential must be deleted with its user"
        );
        assert!(
            tenant.user_by_mobile("+12025551234").await.is_err(),
            "mobile credential must be deleted with its user"
        );

        assert!(
            tenant.user_roles(alice_id).await.expect("roles").is_empty(),
            "role grants must be deleted with their user"
        );
        let leftover_totps: Vec<crate::totp::Totp> =
            crate::totp::Totp::filter(crate::totp::Totp::fields().user_id().eq(alice_id))
                .exec(&mut tenant.database)
                .await
                .expect("totp query");
        assert!(
            leftover_totps.is_empty(),
            "TOTP records must be deleted with their user"
        );
    }

    #[tokio::test]
    async fn domain_delete_cascades_passkeys() {
        // Domain.passkeys pairs with Passkey.domain's `belongs_to(key =
        // domain_id)`: deleting a domain must delete its passkey rows, not
        // orphan them (the FK column carries no DB-level cascade).
        use crate::passkey::Passkey;
        let _ = crate::crypto::setup_encryption_key(&"0".repeat(64));
        let tmp = tempfile::tempdir().expect("tempdir");
        let storage = Storage::init(tmp.path()).await.expect("storage init");
        storage.new_tenant("test-tenant").await.expect("tenant");
        storage
            .add_domain(DOMAIN, "test-tenant")
            .await
            .expect("domain");

        let mut tenant = storage.tenant_by_id("test-tenant").expect("tenant");
        tenant.user_create("alice").await.expect("user");
        let alice = tenant.user("alice").await.expect("alice");
        let passkey_id = "cred-1".to_string();
        let domain_id = DOMAIN.to_string();
        let credential = vec![1, 2, 3];
        let public_key = "pk-1".to_string();
        toasty::create!(Passkey {
            id: passkey_id,
            user_id: alice.id,
            domain_id,
            active: true,
            credential,
            public_key,
        })
        .exec(&mut tenant.database)
        .await
        .expect("passkey");
        assert_eq!(
            Passkey::all()
                .exec(&mut tenant.database)
                .await
                .expect("passkey query")
                .len(),
            1,
            "the fixture passkey must exist before the delete"
        );

        tenant.domain_delete(DOMAIN).await.expect("domain delete");

        assert!(
            Passkey::all()
                .exec(&mut tenant.database)
                .await
                .expect("passkey query")
                .is_empty(),
            "passkeys must be deleted with their domain"
        );
    }

    #[tokio::test]
    async fn provider_delete_cascades_oauth2_bindings() {
        // SocialProvider.oauth2s pairs with OAuth2.provider's
        // `belongs_to(key = provider_id)`: deleting a provider must delete
        // its user bindings, not orphan them.
        let _ = crate::crypto::setup_encryption_key(&"0".repeat(64));
        let tmp = tempfile::tempdir().expect("tempdir");
        let storage = Storage::init(tmp.path()).await.expect("storage init");
        storage.new_tenant("test-tenant").await.expect("tenant");
        storage
            .add_domain(DOMAIN, "test-tenant")
            .await
            .expect("domain");

        let mut tenant = storage.tenant_by_id("test-tenant").expect("tenant");
        tenant.user_create("alice").await.expect("user");
        let provider = tenant
            .provider_create(
                "gh",
                "c1",
                "s1",
                "https://idp.example",
                &format!("https://{DOMAIN}/cb"),
                crate::social::default_scopes(),
                String::new(),
            )
            .await
            .expect("provider");
        tenant
            .oauth2_create("alice", &provider.id, "subject-1".to_string())
            .await
            .expect("binding");
        assert_eq!(
            tenant.all_oauth2(None).await.expect("bindings").len(),
            1,
            "the fixture binding must exist before the delete"
        );

        tenant
            .provider_delete(&provider.id)
            .await
            .expect("provider delete");

        assert!(
            tenant.all_oauth2(None).await.expect("bindings").is_empty(),
            "OAuth2 bindings must be deleted with their provider"
        );
    }

    /// D1: deleting a `TenantRecord` must cascade through toasty's relation
    /// graph all the way down — `TenantRecord -> Domain -> {Passkey,
    /// OAuth2Client -> AuthGrant}` — lowering every descendant row instead of
    /// orphaning it. The `OAuth2Client -> AuthGrant` leg sits three levels
    /// below the tenant: the deepest cascade path, and the only one the
    /// single-level domain/provider delete tests above never reach. `Email`
    /// hangs directly off the tenant (not through a domain), so it guards the
    /// root-level edge of the same cascade.
    #[tokio::test]
    async fn tenant_delete_cascades_all_children() {
        use crate::email::Email;
        use crate::idp::{AuthGrant, OAuth2Client};
        use crate::passkey::Passkey;
        use crate::tenant::TenantRecord;

        let _ = crate::crypto::setup_encryption_key(&"0".repeat(64));
        let tmp = tempfile::tempdir().expect("tempdir");
        let storage = Storage::init(tmp.path()).await.expect("storage init");
        // Shared-DB: `new_tenant` inserts the `TenantRecord` row (the cascade
        // root that Domain/Email belongs_to points at) itself, so no manual
        // insert is needed. The returned RefMut is a dropped temporary, so the
        // map lock releases before add_domain re-acquires it.
        storage.new_tenant("test-tenant").await.expect("tenant");
        storage
            .add_domain(DOMAIN, "test-tenant")
            .await
            .expect("domain");

        let mut tenant = storage.tenant_by_id("test-tenant").expect("tenant");
        tenant.user_create("alice").await.expect("user");
        let alice = tenant.user("alice").await.expect("alice");

        // Direct TenantRecord child (no domain in the path) — created through
        // the email funnel: provision.rs owns every Email write.
        tenant
            .email_create_for_user(alice.id, "alice@example.com", false)
            .await
            .expect("email");

        // Domain child: a passkey (two levels below the tenant).
        toasty::create!(Passkey {
            id: "cred-1".to_string(),
            user_id: alice.id,
            domain_id: DOMAIN.to_string(),
            active: true,
            credential: vec![1, 2, 3],
            public_key: "pk-1".to_string(),
        })
        .exec(&mut tenant.database)
        .await
        .expect("passkey");

        // Domain child: an OAuth2Client (two levels) carrying an AuthGrant
        // (three levels) through AuthGrant.o_auth2_client.
        toasty::create!(OAuth2Client {
            id: "test-client".to_string(),
            client_secret_hash: "secret-hash".to_string(),
            grant_types: "authorization_code".to_string(),
            response_types: "code".to_string(),
            token_endpoint_auth_method: "client_secret_basic".to_string(),
            scope: "openid".to_string(),
            domain_id: DOMAIN.to_string(),
            owner_user_id: alice.id,
            active: true,
            aud_is_domain: true,
        })
        .exec(&mut tenant.database)
        .await
        .expect("oauth2 client");
        tenant
            .auth_grant_create(
                "jti-1",
                "test-client",
                &alice.id.to_string(),
                "openid",
                "h",
                jiff::Timestamp::now(),
            )
            .await
            .expect("auth grant");

        // Guard: every descendant must exist before the delete, or the asserts
        // below would pass vacuously.
        assert_eq!(
            Email::all()
                .exec(&mut tenant.database)
                .await
                .expect("email query")
                .len(),
            1
        );
        assert_eq!(
            Passkey::all()
                .exec(&mut tenant.database)
                .await
                .expect("passkey query")
                .len(),
            1
        );
        assert_eq!(
            OAuth2Client::all()
                .exec(&mut tenant.database)
                .await
                .expect("client query")
                .len(),
            1
        );
        assert_eq!(
            AuthGrant::all()
                .exec(&mut tenant.database)
                .await
                .expect("grant query")
                .len(),
            1
        );

        TenantRecord::delete_by_id(&mut tenant.database, "test-tenant")
            .await
            .expect("tenant delete");

        // The cascade must lower every descendant row, not orphan it.
        assert!(
            Email::all()
                .exec(&mut tenant.database)
                .await
                .expect("email query")
                .is_empty(),
            "emails must cascade with the tenant"
        );
        assert!(
            Passkey::all()
                .exec(&mut tenant.database)
                .await
                .expect("passkey query")
                .is_empty(),
            "passkeys must cascade with the tenant"
        );
        assert!(
            OAuth2Client::all()
                .exec(&mut tenant.database)
                .await
                .expect("client query")
                .is_empty(),
            "oauth2 clients must cascade with the tenant"
        );
        assert!(
            AuthGrant::all()
                .exec(&mut tenant.database)
                .await
                .expect("grant query")
                .is_empty(),
            "auth grants must cascade with their oauth2 client"
        );
    }

    #[tokio::test]
    async fn refresh_rejects_a_deleted_user() {
        let _gate = crate::test_gate::store().await;
        let (storage, _tmp) = refresh_test_env().await;
        let mut tenant = storage.tenant_by_domain(DOMAIN).expect("tenant");
        let token = tenant
            .authenticate_jwt(&HashSet::new(), TEST_ISSUER, DOMAIN, "alice", 15)
            .await
            .expect("token");

        let alice = tenant.user("alice").await.expect("alice");
        tenant
            .user_delete_by_id(&crate::role::Caller::Bootstrap, alice.id)
            .await
            .expect("delete");

        assert!(
            refresh(&mut tenant, &token).await.is_err(),
            "a deleted user must not refresh back into a session"
        );
    }
    /// M3 deploy safety: a shared DB written before `Email.verified` gains the
    /// column on the next load (toasty's `push_schema` only CREATEs, never
    /// ALTERs), legacy rows come back unverified — the honest default — and
    /// email queries work again. (Shared-database migration: the column is
    /// restored on the single shared file, not a per-tenant one.)
    #[tokio::test]
    async fn legacy_tenant_db_gains_email_verified_column_on_reload() {
        let tmp = tempfile::tempdir().expect("tempdir");

        // First boot on the current schema; attach a proven email.
        {
            let storage = crate::db::Storage::init(tmp.path()).await.expect("init");
            storage.new_tenant("legacy").await.expect("tenant");
            let mut tenant = storage.tenant_by_id("legacy").expect("tenant");
            tenant.user_create("alice").await.expect("user");
            tenant
                .email_create_verified("alice", "alice@example.com")
                .await
                .expect("email");
        }

        // Simulate a pre-M3 database: drop the column behind toasty's back.
        let db_path = tmp.path().join("janux.db").display().to_string();
        {
            let db = turso::Builder::new_local(&db_path)
                .build()
                .await
                .expect("open legacy db");
            let conn = db.connect().expect("connect");
            conn.execute("ALTER TABLE emails DROP COLUMN verified", ())
                .await
                .expect("drop column");
        }

        // Reload: the micro-migration must restore the column, the legacy
        // row comes back unverified, and queries work.
        let storage = crate::db::Storage::init(tmp.path())
            .await
            .expect("reload storage");
        let mut tenant = storage.tenant_by_id("legacy").expect("tenant");
        let emails = tenant
            .all_emails(Some("alice"))
            .await
            .expect("email query works after migration");
        assert_eq!(emails.len(), 1, "the legacy row survives");
        assert_eq!(emails[0].id, "alice@example.com");
        assert!(
            !emails[0].verified,
            "legacy rows default to unverified until re-proven"
        );

        // And the convergence path works on the migrated schema.
        tenant
            .email_mark_verified("alice@example.com")
            .await
            .expect("mark verified");
        let emails = tenant.all_emails(Some("alice")).await.expect("emails");
        assert!(emails[0].verified);
    }

    /// G-97 micro-migration: a shared DB created before `Key.retired` gains
    /// the column on reload, the legacy row comes back NOT retired (nothing is
    /// retired retroactively — it keeps signing), and the key queries + signer
    /// seat work on the migrated schema. (Shared-database migration: restored
    /// on the single shared file.)
    #[tokio::test]
    async fn legacy_tenant_db_gains_key_retired_column_on_reload() {
        // Signing keys are encrypted at rest (H2); the process-wide
        // encryption key is first-call-wins across test envs.
        let _ = crate::crypto::setup_encryption_key(&"0".repeat(64));
        let tmp = tempfile::tempdir().expect("tempdir");

        // First boot on the current schema; create a signing key.
        {
            let storage = crate::db::Storage::init(tmp.path()).await.expect("init");
            storage.new_tenant("legacy").await.expect("tenant");
            storage
                .add_domain("localhost", "legacy")
                .await
                .expect("domain");
            let mut tenant = storage.tenant_by_id("legacy").expect("tenant");
            tenant
                .key_create("localhost", "key1")
                .await
                .expect("signing key");
        }

        // Simulate a pre-G-97 database: drop the column behind toasty's back.
        let db_path = tmp.path().join("janux.db").display().to_string();
        {
            let db = turso::Builder::new_local(&db_path)
                .build()
                .await
                .expect("open legacy db");
            let conn = db.connect().expect("connect");
            conn.execute("ALTER TABLE keys DROP COLUMN retired", ())
                .await
                .expect("drop column");
        }

        // Reload: the micro-migration must restore the column and the
        // legacy row must come back signable.
        let storage = crate::db::Storage::init(tmp.path())
            .await
            .expect("reload storage");
        let mut tenant = storage.tenant_by_id("legacy").expect("tenant");
        // Fully qualified: `tenant.key` would resolve to the DashMap
        // guard's 0-arg `key()`, not `Tenant::key` (same trap as the
        // delete_key handler's H9 comment).
        let key = Tenant::key(&mut tenant, "key1")
            .await
            .expect("key query works after migration");
        assert!(!key.retired, "legacy rows keep signing");
        assert_eq!(
            tenant.current_key("localhost").expect("seated").id,
            "key1",
            "the migrated row is seated as the domain signer"
        );
    }

    /// C-1/H-1 micro-migration: a shared DB created before the
    /// `(tenant_id, external_id)` unique index gains it on reload (clean
    /// upgrade), and an UPGRADED db carrying legacy duplicates (possible
    /// via the unchecked SCIM replace path) still BOOTS — the index
    /// creation fails and is tolerated with a WARN, the rows survive for
    /// the operator to resolve by hand.
    #[tokio::test]
    async fn user_external_id_unique_index_migration() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let db_path = tmp.path().join("janux.db").display().to_string();

        // First boot on the current schema; create a tenant with two users.
        {
            let storage = crate::db::Storage::init(tmp.path()).await.expect("init");
            storage.new_tenant("legacy").await.expect("tenant");
            storage
                .add_domain("localhost", "legacy")
                .await
                .expect("domain");
            let mut tenant = storage.tenant_by_id("legacy").expect("tenant");
            tenant
                .user_create_external(Some("emp-1"), true)
                .await
                .expect("user 1");
            tenant
                .user_create_external(Some("emp-2"), true)
                .await
                .expect("user 2");
        }

        // Simulate a pre-C-1 database: drop the index behind toasty's back.
        {
            let db = turso::Builder::new_local(&db_path)
                .build()
                .await
                .expect("open legacy db");
            let conn = db.connect().expect("connect");
            conn.execute(
                "DROP INDEX IF EXISTS uniq_users_tenant_external_id",
                (),
            )
            .await
            .expect("drop index");
        }

        // Reload WITHOUT duplicates: the migration recreates the index.
        {
            let storage = crate::db::Storage::init(tmp.path())
                .await
                .expect("reload storage");
            let mut tenant = storage.tenant_by_id("legacy").expect("tenant");
            // Both legacy users still resolve, and the id is claimable no
            // more within the tenant.
            assert!(tenant.user_by_external_id("emp-1").await.is_ok());
            assert!(tenant.user_by_external_id("emp-2").await.is_ok());
            let u1 = tenant.user_by_external_id("emp-1").await.expect("u1");
            assert!(
                tenant
                    .funnel_update_user(u1.id, None, Some(Some("emp-2".to_string())))
                    .await
                    .is_err(),
                "the recreated index refuses a duplicate within the tenant"
            );
        }
        {
            let db = turso::Builder::new_local(&db_path)
                .build()
                .await
                .expect("open db");
            let conn = db.connect().expect("connect");
            let mut rows = conn
                .query(
                    "SELECT name FROM sqlite_master WHERE type = 'index' \
                     AND name = 'uniq_users_tenant_external_id'",
                    (),
                )
                .await
                .expect("query catalog");
            let mut found = false;
            while let Some(row) = rows.next().await.expect("next row") {
                let _name: String = row.get(0).expect("index name");
                found = true;
            }
            assert!(
                found,
                "the migration must recreate the unique index"
            );
        }

        // Upgraded db WITH legacy duplicates: boot succeeds (tolerated
        // WARN), rows survive. The duplicate is planted with raw SQL while
        // the index is absent (the migration would otherwise recreate it on
        // the next boot) — exactly what the unchecked SCIM replace path
        // could produce pre-fix. The UUID `id` is a 16-byte BLOB in the
        // turso dialect; the timestamp/tenant columns are copied from a
        // valid row so the encodings match byte-for-byte.
        {
            let db = turso::Builder::new_local(&db_path)
                .build()
                .await
                .expect("open db");
            let conn = db.connect().expect("connect");
            conn.execute(
                "DROP INDEX IF EXISTS uniq_users_tenant_external_id",
                (),
            )
            .await
            .expect("drop index");
            conn.execute(
                "INSERT INTO users (id, tenant_id, external_id, active, created_at, updated_at) \
                 SELECT x'a0eebc999c0b4ef8bb6d6bb9bd380a11', tenant_id, external_id, \
                        active, created_at, updated_at \
                 FROM users WHERE tenant_id = 'legacy' AND external_id = 'emp-1' LIMIT 1",
                (),
            )
            .await
            .expect("plant duplicate");
        }
        {
            // Boot with the duplicate present: the migration's index creation
            // fails and is TOLERATED — the server still boots and the rows
            // survive for the operator to resolve by hand.
            let storage = crate::db::Storage::init(tmp.path())
                .await
                .expect("boot with duplicates tolerated");
            let mut tenant = storage.tenant_by_id("legacy").expect("tenant");
            assert!(tenant.user_by_external_id("emp-1").await.is_ok());
            assert!(tenant.user_by_external_id("emp-2").await.is_ok());
        }
    }

    /// G-150/H-6: `janux rotate-key` re-encrypts every at-rest secret under the
    /// new key — the old process key no longer decrypts, the new cipher
    /// decrypts everything, and the signing-key PEM / API-key token /
    /// driver settings survive intact.
    #[tokio::test]
    async fn rekey_reencrypts_every_secret_under_the_new_key() {
        use crate::provision::ScimTarget;
        let _ = crate::crypto::setup_encryption_key(&"0".repeat(64));
        let tmp = tempfile::tempdir().expect("tempdir");
        let new_hex = "b7".repeat(32);
        {
            let storage = crate::db::Storage::init(tmp.path()).await.expect("init");
            storage.new_tenant("rk").await.expect("tenant");
            storage
                .add_domain("rk.local", "rk")
                .await
                .expect("domain");
            let mut tenant = storage.tenant_by_id("rk").expect("tenant");
            tenant.key_create("rk.local", "key1").await.expect("key");
            tenant
                .provider_create(
                    "prov",
                    "cid",
                    "provider-secret",
                    "https://issuer.example",
                    "http://rk.local/api/v1/auth/social/prov/verify",
                    crate::social::default_scopes(),
                    "".to_string(),
                )
                .await
                .expect("provider");
            // H-6 rows: an API-key token and both driver settings blobs.
            let user = tenant.user_create("rk-user").await.expect("user");
            let expires = jiff::Timestamp::now() + jiff::Span::new().hours(24);
            tenant
                .record_api_key(
                    user.id,
                    "rk.local",
                    "rk.jwt.token",
                    &HashSet::from(["user".to_string()]),
                    "rk-label",
                    expires,
                )
                .await
                .expect("api key");
            tenant
                .set_email_driver(&crate::driver::EmailDriverParts {
                    driver: crate::driver::DRIVER_RESEND.to_string(),
                    from: "noreply@rk.local".to_string(),
                    template: "default".to_string(),
                    verify_url: "https://rk.local/login".to_string(),
                    settings: r#"{"resend_key":"mail-token"}"#.to_string(),
                })
                .await
                .expect("mail driver");
            tenant
                .set_sms_driver(
                    crate::driver::DRIVER_ALISMS,
                    r#"{"access_key_secret":"sms-token"}"#,
                )
                .await
                .expect("sms driver");
            // The SCIM outbound target secret (auth_secret) — the same
            // encryption-at-rest discipline as SocialProvider.client_secret.
            toasty::create!(ScimTarget {
                tenant_id: "rk".to_string(),
                name: "rk-scim".to_string(),
                base_url: "https://scim.example.com".to_string(),
                auth_secret: crate::crypto::encrypt_secret("scim-token").expect("encrypt"),
                enabled: false,
                paused: false,
                consecutive_failures: 0,
                last_error: None,
                last_sync_at: None,
            })
            .exec(&mut tenant.database)
            .await
            .expect("scim target");
        }

        let report = crate::db::rekey(&crate::db::local_database_url(tmp.path()), &new_hex)
            .await
            .expect("rekey");
        assert_eq!(report.tenants, 1);
        assert_eq!(report.signing_keys, 1);
        assert_eq!(report.provider_secrets, 1);
        assert_eq!(report.api_keys, 1, "H-6: the API-key pass ran");
        assert_eq!(report.driver_settings, 2, "H-6: mail + SMS driver rows");
        assert_eq!(report.scim_targets, 1, "the SCIM target pass ran");

        let cipher = crate::crypto::parse_key_hex(&new_hex).expect("cipher");
        let storage = crate::db::Storage::init(tmp.path()).await.expect("reload");
        let mut tenant = storage.tenant_by_id("rk").expect("tenant");

        // The OLD process key no longer decrypts the signing private;
        // the new cipher does, and the PEM is intact.
        let key = Tenant::key(&mut tenant, "key1").await.expect("key row");
        let stored = String::from_utf8(key.private.clone()).expect("utf8");
        assert!(
            crate::crypto::decrypt_secret(&stored).is_err(),
            "the old key must not decrypt rekeyed rows"
        );
        let pem = crate::crypto::decrypt_secret_with(&cipher, &stored).expect("new key decrypts");
        assert!(pem.contains("PRIVATE KEY"), "PEM survives the rekey");

        let providers = tenant.all_providers().await;
        assert_eq!(
            crate::crypto::decrypt_secret_with(&cipher, &providers[0].client_secret)
                .expect("provider secret"),
            "provider-secret"
        );

        // H-6: the API-key token re-encrypts under the new key — revocation
        // after a rotation blacklists the REAL token, not the ciphertext.
        let keys: Vec<crate::apikey::ApiKey> =
            crate::apikey::ApiKey::filter(crate::apikey::ApiKey::fields()
                .tenant_id()
                .eq("rk"))
                .exec(&mut tenant.database)
                .await
                .expect("keys");
        assert_eq!(keys.len(), 1);
        assert!(
            crate::crypto::decrypt_secret(&keys[0].token).is_err(),
            "the old key must not decrypt the rekeyed token"
        );
        assert_eq!(
            crate::crypto::decrypt_secret_with(&cipher, &keys[0].token)
                .expect("new key decrypts the token"),
            "rk.jwt.token",
            "the token survives the rekey byte-for-byte"
        );

        // H-6: the driver settings blobs ride along — the mail/SMS
        // credentials decrypt under the new key.
        let mail = tenant.email_driver_row().await.expect("row").expect("mail row");
        assert!(crate::crypto::decrypt_secret(&mail.settings).is_err());
        assert_eq!(
            crate::crypto::decrypt_secret_with(&cipher, &mail.settings)
                .expect("new key decrypts mail settings"),
            r#"{"resend_key":"mail-token"}"#
        );
        let sms = tenant.sms_driver_row().await.expect("row").expect("sms row");
        assert_eq!(
            crate::crypto::decrypt_secret_with(&cipher, &sms.settings)
                .expect("new key decrypts sms settings"),
            r#"{"access_key_secret":"sms-token"}"#
        );

        // The SCIM target secret rides along too — the bearer token decrypts
        // under the new key, never under the old one.
        let scim: Vec<crate::provision::ScimTarget> =
            crate::provision::ScimTarget::filter(
                crate::provision::ScimTarget::fields().tenant_id().eq("rk"),
            )
            .exec(&mut tenant.database)
            .await
            .expect("scim rows");
        assert_eq!(scim.len(), 1);
        assert!(crate::crypto::decrypt_secret(&scim[0].auth_secret).is_err());
        assert_eq!(
            crate::crypto::decrypt_secret_with(&cipher, &scim[0].auth_secret)
                .expect("new key decrypts the SCIM secret"),
            "scim-token"
        );
    }

    /// M-8: rekey must never DOUBLE-ENCRYPT a row it cannot decrypt. A row
    /// encrypted under a third key (or tampered with) is undecryptable under
    /// the configured old key — it is skipped and reported
    /// (`skipped_undecryptable`), not re-encrypted as if it were legacy
    /// plaintext (which would wrap the ciphertext in a new envelope and make
    /// the row look rekeyed while staying unusable).
    #[tokio::test]
    async fn rekey_skips_undecryptable_rows_without_double_encrypting() {
        use crate::apikey::ApiKey;
        let _ = crate::crypto::setup_encryption_key(&"0".repeat(64));
        let tmp = tempfile::tempdir().expect("tempdir");
        let new_hex = "c9".repeat(32);
        {
            let storage = crate::db::Storage::init(tmp.path()).await.expect("init");
            storage.new_tenant("sk").await.expect("tenant");
            storage
                .add_domain("sk.local", "sk")
                .await
                .expect("domain");
            let mut tenant = storage.tenant_by_id("sk").expect("tenant");
            tenant.key_create("sk.local", "key1").await.expect("key");
            let user = tenant.user_create("sk-user").await.expect("user");
            // A row under a THIRD key: undecryptable under the configured
            // old key. Inserted raw — the mint path encrypts with the
            // process key.
            let foreign = crate::crypto::parse_key_hex(&"1".repeat(64)).expect("foreign");
            let foreign_ct =
                crate::crypto::encrypt_secret_with(&foreign, "foreign.jwt.token").expect("encrypt");
            let expires = jiff::Timestamp::now() + jiff::Span::new().hours(24);
            toasty::create!(ApiKey {
                id: uuid::Uuid::new_v4(),
                tenant_id: "sk".to_string(),
                user_id: user.id,
                domain_id: "sk.local".to_string(),
                token: foreign_ct,
                roles: "[]".to_string(),
                label: "foreign".to_string(),
                expires_at: expires,
                revoked_at: None,
            })
            .exec(&mut tenant.database)
            .await
            .expect("foreign row");
        }

        let report = crate::db::rekey(&crate::db::local_database_url(tmp.path()), &new_hex)
            .await
            .expect("rekey completes despite the bad row");
        assert_eq!(report.signing_keys, 1, "the good row is still rekeyed");
        assert_eq!(report.api_keys, 0, "the undecryptable row is skipped");
        assert_eq!(
            report.skipped_undecryptable, 1,
            "the skip is reported loudly"
        );

        // The skipped row is UNCHANGED — not double-encrypted: the new key
        // does not decrypt it (it was never re-encrypted), and the old
        // process key still does not (it never could).
        let cipher = crate::crypto::parse_key_hex(&new_hex).expect("cipher");
        let storage = crate::db::Storage::init(tmp.path()).await.expect("reload");
        let mut tenant = storage.tenant_by_id("sk").expect("tenant");
        let keys: Vec<crate::apikey::ApiKey> = crate::apikey::ApiKey::filter(
            crate::apikey::ApiKey::fields().tenant_id().eq("sk"),
        )
        .exec(&mut tenant.database)
        .await
        .expect("keys");
        assert_eq!(keys.len(), 1);
        assert!(
            crate::crypto::decrypt_secret_with(&cipher, &keys[0].token).is_err(),
            "the skipped row was never re-encrypted under the new key"
        );
        assert!(
            crate::crypto::decrypt_secret(&keys[0].token).is_err(),
            "the skipped row was never decryptable under the old key"
        );
    }

    /// `migrate_oidc_state` lifts the Config-store OIDC rows onto the
    /// columns that own them: `oidc.dcr` → `tenant_records.dcr_enabled`, the
    /// `oidc.client.<id>` JSON blob → the OAuth2Client metadata columns.
    /// Simulates the pre-removal database by hand-crafting the Config-store
    /// table with raw SQL (the columns start at their defaults), runs the
    /// migration, and reads the state back through the model.
    #[tokio::test]
    async fn migrate_oidc_state_lifts_config_store_rows() {
        let _ = crate::crypto::setup_encryption_key(&"0".repeat(64));
        let tmp = tempfile::tempdir().expect("tempdir");
        {
            let storage = crate::db::Storage::init(tmp.path()).await.expect("init");
            storage.new_tenant("mig").await.expect("tenant");
            storage
                .add_domain("mig.local", "mig")
                .await
                .expect("domain");
            let mut tenant = storage.tenant_by_id("mig").expect("tenant");
            tenant
                .oauth2client_create(
                    "mig.local",
                    "my-app",
                    "s3cret",
                    &["https://rp.example.com/cb"],
                    "authorization_code",
                    "code",
                    "client_secret_post",
                    "openid email profile",
                    true,
                    uuid::Uuid::now_v7(),
                )
                .await
                .expect("client");
            // The pre-migration state: the columns sit at their defaults.
            assert!(
                !tenant.dcr_enabled().await,
                "dcr_enabled reads the COLUMN — still default pre-migration"
            );
            let meta = tenant.client_meta_load("my-app").await.expect("meta");
            assert!(
                meta.client_name.is_none(),
                "the metadata columns still default pre-migration"
            );
        } // storage dropped — the migration opens its own connection.

        // Simulate the pre-removal database: hand-craft the Config-store
        // table (a fresh build never creates it — the `Config` model is
        // gone) holding the OIDC rows the old code seeded there.
        {
            let db = turso::Builder::new_local(&tmp.path().join("janux.db").display().to_string())
                .build()
                .await
                .expect("turso open");
            let conn = db.connect().expect("connect");
            conn.execute(
                "CREATE TABLE configs (tenant_id TEXT NOT NULL, id TEXT NOT NULL, value TEXT NOT NULL, PRIMARY KEY (tenant_id, id))",
                (),
            )
            .await
            .expect("create configs");
            conn.execute("INSERT INTO configs VALUES ('mig', 'oidc.dcr', 'true')", ())
                .await
                .expect("dcr row");
            conn.execute(
                r#"INSERT INTO configs VALUES ('mig', 'oidc.client.my-app', '{"client_name": "My App", "backchannel_logout_uri": "https://rp.example.com/logout", "post_logout_redirect_uris": ["https://rp.example.com/lob"], "dynamic": true}')"#,
                (),
            )
            .await
            .expect("meta row");
        } // connection dropped.

        crate::db::migrate_oidc_state(&tmp.path().join("janux.db")).await;

        let storage = crate::db::Storage::init(tmp.path()).await.expect("reload");
        let mut tenant = storage.tenant_by_id("mig").expect("tenant");
        assert!(
            tenant.dcr_enabled().await,
            "oidc.dcr must land on tenant_records.dcr_enabled"
        );
        let meta = tenant
            .client_meta_load("my-app")
            .await
            .expect("client exists");
        assert_eq!(meta.client_name.as_deref(), Some("My App"));
        assert_eq!(
            meta.backchannel_logout_uri.as_deref(),
            Some("https://rp.example.com/logout")
        );
        assert_eq!(
            meta.post_logout_redirect_uris,
            vec!["https://rp.example.com/lob".to_string()],
            "the JSON-array text must read back as the Vec<String> column"
        );
        assert!(meta.dynamic, "dynamic provenance must survive the lift");
    }

    /// `migrate_default_roles` adds the `tenant_records.default_roles` column
    /// to a pre-existing database with the `'["guest"]'` floor as its default,
    /// so an upgraded tenant keeps provisioning signups onto `guest` until an
    /// admin retargets the set via the admin API. Simulates the pre-migration
    /// database by dropping the column (a fresh schema always carries it),
    /// runs the migration, and reads the state back through the model.
    #[tokio::test]
    async fn migrate_default_roles_adds_the_guest_floor_column() {
        let _ = crate::crypto::setup_encryption_key(&"0".repeat(64));
        let tmp = tempfile::tempdir().expect("tempdir");
        {
            let storage = crate::db::Storage::init(tmp.path()).await.expect("init");
            storage.new_tenant("mig").await.expect("tenant");
            let mut tenant = storage.tenant_by_id("mig").expect("tenant");
            assert_eq!(
                tenant.default_roles().await,
                vec!["guest".to_string()],
                "a fresh tenant starts on the guest floor"
            );
        } // storage dropped — the migration opens its own connection.

        // Simulate the pre-migration database: the column this feature adds
        // does not exist yet.
        {
            let db = turso::Builder::new_local(&tmp.path().join("janux.db").display().to_string())
                .build()
                .await
                .expect("turso open");
            let conn = db.connect().expect("connect");
            conn.execute("ALTER TABLE tenant_records DROP COLUMN default_roles", ())
                .await
                .expect("drop column");
        } // connection dropped.

        crate::db::migrate_default_roles(&tmp.path().join("janux.db")).await;

        let storage = crate::db::Storage::init(tmp.path()).await.expect("reload");
        let mut tenant = storage.tenant_by_id("mig").expect("tenant");
        assert_eq!(
            tenant.default_roles().await,
            vec!["guest".to_string()],
            "the migration must land existing tenants on the guest floor"
        );
    }

    /// M8: `new_tenant`'s duplicate check must consult the TENANT map. A
    /// tenant whose name collides with a registered domain is a new tenant
    /// (`router` is domain-keyed — the old check wrongly refused it), and a
    /// real duplicate is refused with the honest "already exists" error
    /// instead of the misleading "directory exists but was not loaded".
    #[tokio::test]
    async fn new_tenant_duplicate_check_uses_the_tenant_map() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let storage = crate::db::Storage::init(tmp.path())
            .await
            .expect("storage init");
        storage.new_tenant("alpha").await.expect("alpha");
        storage.add_domain("beta", "alpha").await.expect("domain");

        // "beta" is a registered domain but not a tenant — must be creatable.
        storage
            .new_tenant("beta")
            .await
            .expect("a domain name is not a tenant name");

        // A real duplicate is refused with the honest error. (`Tenant` is not
        // `Debug`, so `expect_err` is unavailable — match instead.)
        let err = match storage.new_tenant("alpha").await {
            Ok(_) => panic!("a duplicate tenant must be refused"),
            Err(e) => e,
        };
        assert!(
            err.to_string().contains("already exists"),
            "duplicate tenant must report 'already exists', got: {err}"
        );
    }

    // ── Long-lived API keys ────────────────────────────────────────────────
    //
    // An API key is a session-shaped JWT carrying `typ = API_KEY_TYP`, minted
    // from a live session. It must verify like a session but be refused on
    // refresh (no self-extension) and honored on revocation (no separate
    // registry — the full string is blacklisted, like any token).

    /// A minted API key carries the marker, a NARROWED role set, and the
    /// session's `mfa` frozen at mint time.
    #[tokio::test]
    async fn api_key_mint_carries_typ_and_subset_roles() {
        let (storage, _tmp) = refresh_test_env().await;
        let mut tenant = storage.tenant_by_domain(DOMAIN).expect("tenant");
        let alice = tenant.user("alice").await.expect("alice");
        let session = JwtData {
            user: alice.id.to_string(),
            username: "alice".into(),
            domain: DOMAIN.into(),
            mfa: HashSet::from(["email".to_string()]),
            roles: HashSet::from(["user".to_string(), "admin".to_string()]),
            groups: Vec::new(),
            typ: None,
            scope: None,
            jti: None,
            client_id: None,
        };
        let (jwt, secs) = tenant
            .mint_api_key(
                TEST_ISSUER,
                DOMAIN,
                &session,
                None,
                HashSet::from(["user".to_string()]),
            )
            .await
            .expect("mint");
        assert_eq!(
            secs,
            crate::utils::API_KEY_MIN_LIFETIME_SECS,
            "an omitted lifetime takes the 1-hour minimum"
        );

        let decision = crate::utils::validate_token::<JwtData>(
            &mut tenant,
            TEST_ISSUER,
            DOMAIN,
            &jwt,
            crate::utils::ValidateOpts::default(),
        )
        .await
        .expect("an API key verifies like a session");
        assert_eq!(decision.claims.data.typ.as_deref(), Some(API_KEY_TYP));
        assert_eq!(
            decision.claims.data.roles,
            HashSet::from(["user".to_string()])
        );
        assert!(
            decision.claims.data.mfa.contains("email"),
            "mfa is frozen from the session"
        );
    }

    /// The lifetime band clamps both ways: sub-hour rises to the floor,
    /// absurd falls to the ceiling, in-band is untouched, omitted takes the
    /// floor. This is the value the handler echoes as `expires_in`.
    #[test]
    fn api_key_lifetime_clamps_into_the_band() {
        assert_eq!(
            crate::utils::clamp_api_key_lifetime_secs(Some(300)),
            crate::utils::API_KEY_MIN_LIFETIME_SECS,
            "below the floor clamps up"
        );
        assert_eq!(
            crate::utils::clamp_api_key_lifetime_secs(Some(999_999_999)),
            crate::utils::API_KEY_MAX_LIFETIME_SECS,
            "above the ceiling clamps down"
        );
        assert_eq!(
            crate::utils::clamp_api_key_lifetime_secs(Some(2_592_000)),
            2_592_000,
            "an in-band value is untouched"
        );
        assert_eq!(
            crate::utils::clamp_api_key_lifetime_secs(None),
            crate::utils::API_KEY_MIN_LIFETIME_SECS,
            "omitted takes the minimum"
        );
    }

    /// An API key is accepted wherever a session is — the marker is
    /// informational under R6; plain session-style validation passes it.
    #[tokio::test]
    async fn api_key_is_accepted_as_a_session() {
        let (storage, _tmp) = refresh_test_env().await;
        let mut tenant = storage.tenant_by_domain(DOMAIN).expect("tenant");
        let alice = tenant.user("alice").await.expect("alice");
        let session = JwtData {
            user: alice.id.to_string(),
            username: "alice".into(),
            domain: DOMAIN.into(),
            mfa: HashSet::new(),
            roles: HashSet::from(["user".to_string()]),
            groups: Vec::new(),
            typ: None,
            scope: None,
            jti: None,
            client_id: None,
        };
        let (jwt, _) = tenant
            .mint_api_key(TEST_ISSUER, DOMAIN, &session, None, HashSet::new())
            .await
            .expect("mint");
        let decision = crate::utils::validate_token::<JwtData>(
            &mut tenant,
            TEST_ISSUER,
            DOMAIN,
            &jwt,
            crate::utils::ValidateOpts {
                domain_bound: true,
                ..Default::default()
            },
        )
        .await
        .expect("an API key passes session-style validation");
        assert!(decision.can_access);
    }

    /// U13 (the sole R6 exception): an API key must never enter the refresh
    /// chain — `refresh_jwt`'s DIRECT check refuses the marker, so a
    /// long-lived token can neither rotate nor extend. The marker itself is
    /// otherwise informational: the key still validates session-style and
    /// still carries `typ == api_key+jwt` on the wire.
    #[tokio::test]
    async fn api_key_is_refused_on_refresh() {
        let (storage, _tmp) = refresh_test_env().await;
        let mut tenant = storage.tenant_by_domain(DOMAIN).expect("tenant");
        let alice = tenant.user("alice").await.expect("alice");
        let session = JwtData {
            user: alice.id.to_string(),
            username: "alice".into(),
            domain: DOMAIN.into(),
            mfa: HashSet::new(),
            roles: HashSet::from(["user".to_string()]),
            groups: Vec::new(),
            typ: None,
            scope: None,
            jti: None,
            client_id: None,
        };
        let (jwt, _) = tenant
            .mint_api_key(TEST_ISSUER, DOMAIN, &session, None, HashSet::new())
            .await
            .expect("mint");
        // The U13 pin: the direct refusal in `refresh_jwt` stands.
        assert!(
            tenant
                .refresh_jwt(TEST_ISSUER, DOMAIN, &jwt, 15)
                .await
                .is_err(),
            "an API key must not rotate (U13)"
        );
        // …and the marker is informational everywhere else: the key still
        // validates session-style, and the typ still rides the payload.
        let decision = crate::utils::validate_token::<JwtData>(
            &mut tenant,
            TEST_ISSUER,
            DOMAIN,
            &jwt,
            crate::utils::ValidateOpts {
                domain_bound: true,
                ..Default::default()
            },
        )
        .await
        .expect("the key still validates session-style");
        assert!(decision.can_access);
        assert_eq!(
            decision.claims.data.typ.as_deref(),
            Some(API_KEY_TYP),
            "typ == api_key+jwt is informational, not a gate"
        );
    }

    /// Revocation (the RFC 7009 / logout path) blacklists the full API-key
    /// string exactly like any token — no separate registry.
    #[tokio::test]
    async fn api_key_revocation_blocks_it() {
        let (storage, _tmp) = refresh_test_env().await;
        let mut tenant = storage.tenant_by_domain(DOMAIN).expect("tenant");
        let alice = tenant.user("alice").await.expect("alice");
        let session = JwtData {
            user: alice.id.to_string(),
            username: "alice".into(),
            domain: DOMAIN.into(),
            mfa: HashSet::new(),
            roles: HashSet::from(["user".to_string()]),
            groups: Vec::new(),
            typ: None,
            scope: None,
            jti: None,
            client_id: None,
        };
        let (jwt, _) = tenant
            .mint_api_key(TEST_ISSUER, DOMAIN, &session, None, HashSet::new())
            .await
            .expect("mint");
        assert!(
            crate::utils::revoke_token(&mut tenant, &jwt, None, "test revoke")
                .await
                .is_ok(),
            "record the revocation"
        );
        assert!(
            matches!(
                crate::utils::validate_token::<JwtData>(
                    &mut tenant,
                    TEST_ISSUER,
                    DOMAIN,
                    &jwt,
                    crate::utils::ValidateOpts::default(),
                )
                .await,
                Err(crate::utils::TokenReject::Revoked)
            ),
            "a revoked API key must fail validation"
        );
    }

    /// The registry lists a minted key through its non-secret projection and
    /// revokes it by id: the token stops verifying, the revoke is idempotent,
    /// and the lookup is owner-scoped (a non-owner and an unknown id reach no
    /// key). The stored token is ciphertext, never the plaintext.
    #[tokio::test]
    async fn api_key_registry_lists_and_revokes() {
        let (storage, _tmp) = refresh_test_env().await;
        let mut tenant = storage.tenant_by_domain(DOMAIN).expect("tenant");
        let alice = tenant.user("alice").await.expect("alice");
        let session = JwtData {
            user: alice.id.to_string(),
            username: "alice".into(),
            domain: DOMAIN.into(),
            mfa: HashSet::new(),
            roles: HashSet::from(["user".to_string()]),
            groups: Vec::new(),
            typ: None,
            scope: None,
            jti: None,
            client_id: None,
        };
        let roles = HashSet::from(["user".to_string()]);
        let (jwt, secs) = tenant
            .mint_api_key(TEST_ISSUER, DOMAIN, &session, None, roles.clone())
            .await
            .expect("mint");
        // Match the token's own `exp` (minute-granularity), as the mint
        // handler does, so the stored window agrees with what verifies.
        let now = jiff::Timestamp::now();
        let expires_at =
            jiff::Timestamp::from_second(now.as_second() + (secs / 60) * 60).unwrap_or(now);
        let recorded = tenant
            .record_api_key(alice.id, DOMAIN, &jwt, &roles, "ci-bot", expires_at)
            .await
            .expect("record");
        let id = recorded.id;

        // It validates while live.
        let live = crate::utils::validate_token::<JwtData>(
            &mut tenant,
            TEST_ISSUER,
            DOMAIN,
            &jwt,
            crate::utils::ValidateOpts::default(),
        )
        .await
        .expect("a live key validates");
        assert_eq!(live.claims.data.typ.as_deref(), Some(API_KEY_TYP));

        // The page returns the owner's key, non-secret and not yet revoked.
        let page = tenant
            .api_keys_page(alice.id, DOMAIN, 50, 0)
            .await
            .expect("list");
        assert_eq!(page.items.len(), 1, "exactly one key recorded");
        assert_eq!(page.items[0].id, id);
        assert_eq!(page.items[0].label, "ci-bot");
        assert!(page.items[0].revoked_at.is_none(), "not revoked yet");
        assert_ne!(
            page.items[0].token.as_str(),
            jwt,
            "the token is stored encrypted, not plaintext"
        );

        // Revoke by id: the token stops verifying and the row is marked.
        assert!(
            tenant.revoke_api_key(alice.id, id).await.expect("revoke"),
            "first revoke reports success"
        );
        assert!(
            matches!(
                crate::utils::validate_token::<JwtData>(
                    &mut tenant,
                    TEST_ISSUER,
                    DOMAIN,
                    &jwt,
                    crate::utils::ValidateOpts::default(),
                )
                .await,
                Err(crate::utils::TokenReject::Revoked)
            ),
            "a revoked key must fail validation"
        );
        // Idempotent: revoking again is a clean no-op success.
        assert!(
            tenant
                .revoke_api_key(alice.id, id)
                .await
                .expect("revoke again"),
            "revoke is idempotent"
        );
        // Owner-scoped: a caller who does not own the key reaches no key, and
        // an unknown id is a clean not-found (neither is an error).
        assert!(
            !tenant
                .revoke_api_key(uuid::Uuid::new_v4(), id)
                .await
                .expect("scoped revoke"),
            "a non-owner cannot revoke another's key"
        );
        assert!(
            !tenant
                .revoke_api_key(alice.id, uuid::Uuid::new_v4())
                .await
                .expect("unknown id"),
            "an unknown id is a clean not-found"
        );
    }

    /// H-6: revocation must be LOUD, not silent. A token stored as ciphertext
    /// under a DIFFERENT encryption key (the state after rotating
    /// `encryption_key` without `janux rotate-key`) cannot be blacklisted
    /// correctly — the old `decrypt_secret_or_legacy` fallback poisoned the
    /// revocation store with `SHA256(ciphertext)` while the real JWT kept
    /// verifying until `exp`, with the registry reporting `revoked: true`.
    /// `decrypt_secret_strict` turns that into a hard error and the row stays
    /// UNREVOKED. A legacy plaintext row (not ciphertext-shaped — the stored
    /// value IS the token) still revokes as before.
    #[tokio::test]
    async fn api_key_revocation_is_loud_on_wrong_key_and_tolerates_legacy() {
        use crate::apikey::ApiKey;
        let (storage, _tmp) = refresh_test_env().await;
        let mut tenant = storage.tenant_by_domain(DOMAIN).expect("tenant");
        let alice = tenant.user("alice").await.expect("alice");
        let expires = jiff::Timestamp::now() + jiff::Span::new().hours(24);

        // A row encrypted under a FOREIGN key: the post-rotation state.
        let foreign = crate::crypto::parse_key_hex(&"1".repeat(64)).expect("foreign cipher");
        let foreign_ct =
            crate::crypto::encrypt_secret_with(&foreign, "real.jwt.token").expect("encrypt");
        let wrong_row = toasty::create!(ApiKey {
            id: uuid::Uuid::new_v4(),
            tenant_id: "test-tenant".to_string(),
            user_id: alice.id,
            domain_id: DOMAIN.to_string(),
            token: foreign_ct.clone(),
            roles: "[]".to_string(),
            label: "wrong-key".to_string(),
            expires_at: expires,
            revoked_at: None,
        })
        .exec(&mut tenant.database)
        .await
        .expect("row");

        let err = tenant
            .revoke_api_key(alice.id, wrong_row.id)
            .await
            .expect_err("wrong-key ciphertext must fail loudly");
        assert!(err.to_string().contains("decrypt failed"), "{err}");
        // Nothing poisoned: neither the ciphertext NOR the (now unreachable)
        // plaintext landed in the store, and no false `revoked: true`.
        let store = crate::jwt::InvalidJwt::global();
        assert!(
            !store.is_valid(&foreign_ct).await,
            "no ciphertext poisoning"
        );
        assert!(!store.is_valid("real.jwt.token").await);
        let row = ApiKey::get_by_id(&mut tenant.database, wrong_row.id)
            .await
            .expect("row");
        assert!(row.revoked_at.is_none(), "no false revoked state");

        // Legacy plaintext row: the stored value IS the token — it revokes,
        // and the REAL value is the one blacklisted.
        let legacy_row = toasty::create!(ApiKey {
            id: uuid::Uuid::new_v4(),
            tenant_id: "test-tenant".to_string(),
            user_id: alice.id,
            domain_id: DOMAIN.to_string(),
            token: "legacy.plaintext.jwt".to_string(),
            roles: "[]".to_string(),
            label: "legacy".to_string(),
            expires_at: expires,
            revoked_at: None,
        })
        .exec(&mut tenant.database)
        .await
        .expect("row");
        assert!(
            tenant
                .revoke_api_key(alice.id, legacy_row.id)
                .await
                .expect("legacy revoke"),
            "legacy plaintext rows revoke as before"
        );
        assert!(
            store.is_valid("legacy.plaintext.jwt").await,
            "the real value is blacklisted"
        );
    }

    // The old `legacy_tenant_db_gains_api_keys_table_on_reload` test is gone
    // with the shared-database migration. It exercised `ensure_api_keys_table`
    // (the bespoke legacy-repair driver for a pre-`api_keys` tenant DB), which
    // has been removed: a fresh shared DB gets `api_keys` from the single
    // atomic `push_schema` batch, and there are no deployed per-tenant
    // databases to repair (runbook D3). API-key listing/revocation are covered
    // by the `api_key_*` tests above.

    // ── Domain ownership verification (DNS TXT challenge) ──────────────────

    /// A pending domain is a DB row only: not in the router, `tenant_by_domain`
    /// misses it, and `complete_verification` is what seats it.
    #[tokio::test]
    async fn pending_domain_is_unrouted_until_verification() {
        let _ = crate::crypto::setup_encryption_key(&"0".repeat(64));
        let tmp = tempfile::tempdir().expect("tempdir");
        let storage = Storage::init(tmp.path()).await.expect("storage init");
        storage.new_tenant("pv").await.expect("tenant");

        let token = storage
            .add_domain_pending("wait.test", "pv")
            .await
            .expect("pending create");
        assert_eq!(token.len(), 64, "token is 256-bit hex");
        assert!(
            !storage.router.contains_key("wait.test"),
            "a pending domain is never routed"
        );
        assert!(storage.tenant_by_domain("wait.test").is_none());

        // Re-display returns the same token; rotation replaces it.
        let again = storage
            .challenge_record("wait.test", "pv", false)
            .await
            .expect("re-display");
        assert_eq!(again, token);
        let rotated = storage
            .challenge_record("wait.test", "pv", true)
            .await
            .expect("rotate");
        assert_ne!(rotated, token, "rotation replaces the token");

        // Verification completes the flow: the row is seated in the router.
        storage
            .complete_verification("wait.test", "pv")
            .await
            .expect("complete");
        assert!(storage.router.contains_key("wait.test"));
        assert!(storage.tenant_by_domain("wait.test").is_some());

        // A verified domain has no live challenge and refuses re-verification.
        assert!(
            storage
                .complete_verification("wait.test", "pv")
                .await
                .is_err()
        );
        assert!(
            storage
                .challenge_record("wait.test", "pv", false)
                .await
                .is_err()
        );
    }

    /// Duplicate and cap guards: a name held pending by ANY tenant is refused
    /// on both creation paths, the per-tenant pending budget caps, and
    /// completion is tenant-scoped.
    #[tokio::test]
    async fn pending_guards_duplicates_and_cap() {
        let _ = crate::crypto::setup_encryption_key(&"0".repeat(64));
        let tmp = tempfile::tempdir().expect("tempdir");
        let storage = Storage::init(tmp.path()).await.expect("storage init");
        storage.new_tenant("cap").await.expect("tenant");
        storage.new_tenant("cap2").await.expect("tenant2");

        // A pending-held name is globally taken: neither path recreates it.
        storage
            .add_domain_pending("held.test", "cap")
            .await
            .expect("pending create");
        assert!(
            storage
                .add_domain_pending("held.test", "cap2")
                .await
                .is_err(),
            "a pending-held name is globally taken"
        );
        assert!(
            storage.add_domain("held.test", "cap2").await.is_err(),
            "the verified path refuses a pending-held name too"
        );

        // The pending cap: held.test (1) + 9 more = the cap, the next refuses.
        for i in 1..Storage::MAX_PENDING_DOMAINS_PER_TENANT {
            storage
                .add_domain_pending(&format!("p{i}.test"), "cap")
                .await
                .expect("under cap");
        }
        let err = storage
            .add_domain_pending("overflow.test", "cap")
            .await
            .expect_err("the cap refuses");
        assert!(err.to_string().contains("pending"), "{err}");

        // A foreign tenant cannot complete another tenant's pending domain.
        assert!(
            storage
                .complete_verification("held.test", "cap2")
                .await
                .is_err(),
            "complete_verification is tenant-scoped"
        );
    }

    /// The boot-time router rebuild never seats a pending domain.
    #[tokio::test]
    async fn router_rebuild_skips_pending_domains() {
        let _ = crate::crypto::setup_encryption_key(&"0".repeat(64));
        let tmp = tempfile::tempdir().expect("tempdir");
        let storage = Storage::init(tmp.path()).await.expect("storage init");
        storage.new_tenant("rb").await.expect("tenant");
        {
            let mut t = storage.tenant_by_id("rb").expect("tenant");
            t.domain_create("live.test", vec![], None, None, None)
                .await
                .expect("verified domain");
        }
        storage
            .add_domain_pending("held.test", "rb")
            .await
            .expect("pending");

        let db = storage.shared_handle();
        let rebuilt = Storage::from_open_db(db, local_database_url(tmp.path()))
            .await
            .expect("rebuild");
        assert!(rebuilt.router.contains_key("live.test"));
        assert!(
            !rebuilt.router.contains_key("held.test"),
            "pending domains are never rebuilt into the router"
        );
    }

    /// R5/U6: the OIDC-family assembly is the session-mint twin — same
    /// deactivated-user boundary, same role/group/label source — stamped
    /// with `OIDC_ACCESS_TYP` and echoing the scope/jti/client_id superset.
    #[tokio::test]
    async fn oidc_token_data_assembles_session_parity() {
        let (storage, _tmp) = refresh_test_env().await;
        let mut tenant = storage.tenant_by_domain(DOMAIN).expect("tenant");
        let bootstrap = crate::role::Caller::Bootstrap;
        tenant
            .role_create(&bootstrap, "user", 0)
            .await
            .expect("role");
        tenant
            .user_add_role(&bootstrap, "alice", "user")
            .await
            .expect("grant");
        // A derived label needs a credential: the oldest email wins.
        tenant
            .email_create("alice", "alice@example.com")
            .await
            .expect("email attach");
        let alice = tenant.user("alice").await.expect("alice");

        let mfa: HashSet<String> = HashSet::new();
        let jti = uuid::Uuid::new_v4().to_string();
        let data = tenant
            .oidc_token_data(alice.id, DOMAIN, &mfa, "openid profile", &jti, "client-a")
            .await
            .expect("assembly");

        assert_eq!(data.user, alice.id.to_string());
        assert_eq!(data.domain, DOMAIN);
        assert!(
            data.roles.contains("user"),
            "effective role ids ride the token: {:?}",
            data.roles
        );
        assert_eq!(
            data.username, "alice@example.com",
            "username is the DERIVED label (oldest email), not the stored name"
        );
        assert_eq!(data.typ.as_deref(), Some(OIDC_ACCESS_TYP));
        assert_eq!(data.scope.as_deref(), Some("openid profile"));
        assert_eq!(data.jti.as_deref(), Some(jti.as_str()));
        assert_eq!(data.client_id.as_deref(), Some("client-a"));

        // boundary: the deactivated-user refusal mirrors the session path.
        tenant
            .user_deactivate_by_id(&bootstrap, alice.id)
            .await
            .expect("deactivate");
        assert!(
            tenant
                .oidc_token_data(alice.id, DOMAIN, &mfa, "openid", &jti, "client-a")
                .await
                .is_err(),
            "a deactivated user must not assemble OIDC token data"
        );
    }

    /// Review Focus #2: an OIDC-shaped token — assembled by `oidc_token_data`
    /// (Task 2's helper) and signed by the ONE encoder — PASSES session-style
    /// validation. After unification the OIDC family decodes as `JwtData`
    /// everywhere, and `domain_bound` binds on `JwtData.domain`, which every
    /// bearer payload now carries. Audience acceptance is the author's
    /// RBAC-only decision (spec: audience is not a janux concern; U7 — no
    /// audience gating): a token unauthenticated-by-role is rejected by the
    /// role set, not by its origin. Do NOT "fix" this by adding audience
    /// checks here. Doubles as the decode-surface verification deferred from
    /// Task 2's review.
    #[tokio::test]
    async fn oidc_shaped_token_passes_session_style_validation() {
        let (storage, _tmp) = refresh_test_env().await;
        let mut tenant = storage.tenant_by_domain(DOMAIN).expect("tenant");
        let bootstrap = crate::role::Caller::Bootstrap;
        tenant
            .role_create(&bootstrap, "user", 0)
            .await
            .expect("role");
        tenant
            .user_add_role(&bootstrap, "alice", "user")
            .await
            .expect("grant");
        let alice = tenant.user("alice").await.expect("alice");

        let mfa: HashSet<String> = HashSet::new();
        let jti = uuid::Uuid::new_v4().to_string();
        let data = tenant
            .oidc_token_data(alice.id, DOMAIN, &mfa, "openid profile", &jti, "client-a")
            .await
            .expect("assembly");
        let token = tenant
            .jwt_authenticate(TEST_ISSUER, DOMAIN, &data.user, &data, 15)
            .await
            .expect("sign");

        let decision = crate::utils::validate_token::<JwtData>(
            &mut tenant,
            TEST_ISSUER,
            DOMAIN,
            &token,
            crate::utils::ValidateOpts {
                domain_bound: true,
                ..Default::default()
            },
        )
        .await
        .expect("an OIDC-shaped token passes session-style validation");
        assert!(decision.can_access);
        assert_eq!(decision.claims.data.typ.as_deref(), Some(OIDC_ACCESS_TYP));
        assert_eq!(decision.claims.data.domain, DOMAIN);
    }

    /// R1/R3 matrix: the three internal bearer paths — session mint,
    /// API-key mint, refresh successor — share ONE shape on the wire: the
    /// same `JwtData` superset fields, `aud = domain` (no client row), no
    /// nonce noise (D-d), `jti` stamped per mint (U14 — the uniqueness
    /// source that replaced the nonce), and `scope`/`client_id` left None.
    /// Only the `typ` stamp differs (None / `api_key+jwt` / None).
    #[tokio::test]
    async fn bearer_paths_share_one_shape() {
        let _gate = crate::test_gate::store().await;
        let (storage, _tmp) = refresh_test_env().await;
        let mut tenant = storage.tenant_by_domain(DOMAIN).expect("tenant");
        let bootstrap = crate::role::Caller::Bootstrap;
        tenant
            .role_create(&bootstrap, "user", 0)
            .await
            .expect("role");
        tenant
            .user_add_role(&bootstrap, "alice", "user")
            .await
            .expect("role grant");

        // (a) session mint
        let alice = tenant.user("alice").await.expect("alice");
        let session = tenant
            .authenticate_jwt_by_id(&HashSet::new(), TEST_ISSUER, DOMAIN, alice.id, 15)
            .await
            .expect("session");

        // (b) API key minted FROM the session's decoded claims — the same
        // JwtData the wire carries.
        let session_claims =
            jwt_decode::<JwtData>(&session, crate::jwt::VERIFICATION_GRACE_MINUTES, &mut tenant)
                .await
                .expect("session decodes as JwtData")
                .claims;
        let (api_key, _secs) = tenant
            .mint_api_key(
                TEST_ISSUER,
                DOMAIN,
                &session_claims.data,
                None,
                session_claims.data.roles.clone(),
            )
            .await
            .expect("api key");

        // (c) the refresh successor of the session token (never an API key:
        // refresh refuses `api_key+jwt` by design until the U13 work).
        let refreshed = tenant
            .refresh_jwt(TEST_ISSUER, DOMAIN, &session, 15)
            .await
            .expect("refresh");

        let mut jtis = Vec::new();
        for (label, token, expect_typ) in [
            ("session", session.as_str(), None),
            ("api_key", api_key.as_str(), Some(API_KEY_TYP)),
            ("refresh successor", refreshed.as_str(), None),
        ] {
            let claims = jwt_decode::<JwtData>(
                token,
                crate::jwt::VERIFICATION_GRACE_MINUTES,
                &mut tenant,
            )
            .await
            .unwrap_or_else(|e| panic!("{label} must decode as JwtData: {e}"))
            .claims;
            let data = &claims.data;
            assert_eq!(data.domain, DOMAIN, "{label}: domain claim");
            assert!(!data.roles.is_empty(), "{label}: roles must be non-empty");
            assert_eq!(claims.aud, DOMAIN, "{label}: aud is the request domain");
            assert_eq!(data.typ.as_deref(), expect_typ, "{label}: typ stamp");
            assert!(
                claims.nonce.is_none(),
                "{label}: internal mints carry no nonce (D-d)"
            );
            assert!(data.scope.is_none(), "{label}: scope stays None");
            let jti = data
                .jti
                .as_deref()
                .unwrap_or_else(|| panic!("{label}: jti must be stamped (U14)"));
            assert!(!jti.is_empty(), "{label}: jti must be non-empty");
            jtis.push(jti.to_string());
            assert!(
                data.client_id.is_none(),
                "{label}: client_id stays None"
            );
        }
        let unique: std::collections::HashSet<&str> = jtis.iter().map(String::as_str).collect();
        assert_eq!(
            unique.len(),
            3,
            "the three mints carry DISTINCT jtis (per-mint uniqueness, U14)"
        );
    }

    /// U14 regression pin (rev-D-d): a rotation landing in the presented
    /// token's `iat` second must NOT reproduce it byte-for-byte — revocation
    /// blacklists the full token string, so an identical successor would be
    /// BORN REVOKED. The random nonce this replaced was the old (noise)
    /// uniqueness source; `jti` (time-ordered v7) is the canonical one.
    #[tokio::test]
    async fn same_second_rotation_successor_not_born_revoked() {
        let _gate = crate::test_gate::store().await;
        let (storage, _tmp) = refresh_test_env().await;
        let mut tenant = storage.tenant_by_domain(DOMAIN).expect("tenant");
        let bootstrap = crate::role::Caller::Bootstrap;
        tenant
            .role_create(&bootstrap, "user", 0)
            .await
            .expect("role");
        tenant
            .user_add_role(&bootstrap, "alice", "user")
            .await
            .expect("role grant");
        let alice = tenant.user("alice").await.expect("alice");

        // Force the collision: mint and rotate until a rotation lands in the
        // presented token's `iat` second (mint→refresh is sub-millisecond, so
        // this hits on the first or second attempt; the cap keeps a
        // pathological clock from spinning forever).
        let mut attempts = 0;
        let (session, refreshed) = loop {
            attempts += 1;
            assert!(
                attempts <= 100,
                "no same-second collision observed in 100 mint/rotate attempts"
            );
            let session = tenant
                .authenticate_jwt_by_id(&HashSet::new(), TEST_ISSUER, DOMAIN, alice.id, 15)
                .await
                .expect("session");
            let refreshed = tenant
                .refresh_jwt(TEST_ISSUER, DOMAIN, &session, 15)
                .await
                .expect("refresh");
            let s_iat = jwt_decode::<JwtData>(
                &session,
                crate::jwt::VERIFICATION_GRACE_MINUTES,
                &mut tenant,
            )
            .await
            .expect("decode session")
            .claims
            .iat;
            let r_iat = jwt_decode::<JwtData>(
                &refreshed,
                crate::jwt::VERIFICATION_GRACE_MINUTES,
                &mut tenant,
            )
            .await
            .expect("decode successor")
            .claims
            .iat;
            if s_iat == r_iat {
                break (session, refreshed);
            }
            // Otherwise the rotation crossed a second boundary — try again
            // until a same-second pair actually exercises the collision class.
        };

        assert_ne!(
            session, refreshed,
            "a same-second rotation must not reproduce the presented token byte-for-byte"
        );
        assert!(
            !InvalidJwt::global().is_valid(&refreshed).await,
            "the successor must not be born revoked"
        );
        let decision = crate::utils::validate_token::<JwtData>(
            &mut tenant,
            TEST_ISSUER,
            DOMAIN,
            &refreshed,
            crate::utils::ValidateOpts {
                domain_bound: true,
                ..Default::default()
            },
        )
        .await
        .expect("the successor validates cleanly after rotation");
        assert_eq!(decision.claims.data.user, alice.id.to_string());
    }
}
