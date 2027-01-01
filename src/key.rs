use crate::db::Tenant;
use crate::domain::Domain;
use crate::utils::{ApiProblem, ApiResponse, Page};
use anyhow::Result;
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use dashmap::DashMap;

use rsa::pkcs8::DecodePublicKey;

use jsonwebtoken::jwk::{
    AlgorithmParameters, CommonParameters, Jwk, JwkSet, PublicKeyUse, RSAKeyParameters, RSAKeyType,
};

use crate::tenant::TenantRecord;
use rsa::RsaPublicKey;
use rsa::traits::PublicKeyParts;
use salvo::prelude::*;
use serde::{Deserialize, Serialize};
use toasty::*;
#[derive(Debug, toasty::Model, Clone)]
pub struct Key {
    #[key]
    pub id: String,
    #[key]
    #[index]
    pub tenant_id: String,
    /// NOTE: `public`/`private` carry NO unique index (the model used to be
    /// `#[unique(public, private)]`). They are large `bytea` (PEM key
    /// material, `private` encrypted at rest), and a btree index over them
    /// exceeds PostgreSQL's ~2704-byte index-row limit — so the constraint is
    /// unbuildable on postgres. It was also never load-bearing: keys are
    /// looked up by the `(id, tenant_id)` PK / `domain_id` / `tenant_id` (never
    /// by key material), they are randomly generated so identical pairs cannot
    /// occur, and the PK already guarantees row uniqueness.
    pub public: Vec<u8>,
    pub private: Vec<u8>,
    #[index]
    pub domain_id: String,
    /// G-97: a retired key stops SIGNING (it is never seated as a domain's
    /// current key) but keeps VERIFYING — the row stays resolvable by `kid`
    /// and published in the JWKS so outstanding tokens drain naturally
    /// instead of dying at deletion. Deletion requires retirement first,
    /// which turns "invalidate every outstanding token" from an accident
    /// into a deliberate post-drain act.
    #[default(false)]
    pub retired: bool,
    #[belongs_to(key = domain_id, references = id)]
    pub domain: Deferred<Domain>,
    #[belongs_to(key = tenant_id, references = id)]
    pub tenant_record: Deferred<TenantRecord>,
}
impl Key {
    pub fn public_pem(&self) -> Result<String> {
        String::from_utf8(self.public.clone()).map_err(Into::into)
    }
    /// The private signing key PEM. Stored ciphertext (AES-256-GCM, H2) is
    /// decrypted with the process-wide key; since M-8 every new write is
    /// `v1:`-marked, and a marked row that fails to decrypt is a hard error
    /// (key rotated without `janux rotate-key`, or a tampered row) — never a
    /// silent fallback. Rows written before encryption at rest hold
    /// plaintext PEM and still load through the legacy-plaintext fallback,
    /// which now fires loudly (metric + WARN) until `janux rotate-key` upgrades
    /// the row. Rotate (delete + recreate) to upgrade a legacy row. A DB or
    /// backup disclosure therefore no longer hands out the material to
    /// forge any session/ID/refresh token.
    pub fn private_pem(&self) -> Result<String> {
        let stored = String::from_utf8(self.private.clone())?;
        crate::crypto::decrypt_secret_strict(&stored)
    }
}

impl Tenant {
    /// Populates the per-domain active key cache, which is used as a default signer
    /// when issuing new JWTs.
    ///
    /// A domain may have multiple keys (e.g. during rotation), but signing only needs
    /// one. Any non-retired key in the DB can sign tokens — the `kid` carried by each
    /// JWT header uniquely routes verification to the correct key regardless of which
    /// one this cache holds (retired keys still verify, G-97).
    ///
    /// Since iteration order of `all_keys()` is nondeterministic, if a domain has
    /// multiple signable keys the "active" key is chosen arbitrarily. This is
    /// intentional: any of them works for signing. To remove a key from signing
    /// consideration, retire it; to remove it entirely (invalidating its outstanding
    /// tokens), retire it, let the tokens drain, then delete it.
    pub async fn active_key_cache(&mut self) -> Result<DashMap<String, Key>> {
        let ret = DashMap::new();
        let ks = self.all_keys().await?;
        for k in ks {
            if !k.retired {
                ret.insert(k.domain_id.clone(), k);
            }
        }
        Ok(ret)
    }

    pub fn current_key(&self, domain: &str) -> Result<Key> {
        match self.keys.get(domain) {
            Some(key) => Ok(key.value().clone()),
            None => Err(anyhow::anyhow!("No active key")),
        }
    }

    pub async fn key_create(&mut self, domain: &str, name: &str) -> Result<()> {
        // P2-15: RSA-3072 for NEW keys — 2048 is below the current
        // recommendation for long-lived IdP signing keys. Existing rows keep
        // their size until rotated (verification is per-kid, so a mixed-size
        // set verifies unchanged). `generate_rsa_for` needs rcgen's
        // `aws_lc_rs` feature (ring cannot generate RSA) — declared
        // explicitly in Cargo.toml rather than riding feature unification.
        let alg = &rcgen::PKCS_RSA_SHA256;
        let pruned_key = rcgen::KeyPair::generate_rsa_for(alg, rcgen::RsaKeySize::_3072)?;
        // H2: the private signing key is the crown jewel — encrypt it at
        // rest like every other secret (TOTP/social/provider). Fail closed
        // when the process encryption key is missing: production cannot
        // reach this point without one (main exits during startup), and a
        // silent plaintext fallback would recreate exactly the exposure
        // this fixes. Reads go through `private_pem`'s legacy fallback, so
        // pre-existing plaintext rows keep signing.
        let private = crate::crypto::encrypt_secret(&pruned_key.serialize_pem())?.into_bytes();
        let public = pruned_key.public_key_pem().into_bytes();

        toasty::create!(Key {
            id: name,
            tenant_id: self.name.clone(),
            public,
            private,
            domain_id: domain,
        })
        .exec(&mut self.database)
        .await
        .map(|_| ())
        .map_err::<anyhow::Error, _>(Into::into)?;

        // Insert the new key into the in-memory cache so it is visible for signing.
        if let Ok(key) = self.key(name).await {
            self.keys.insert(domain.to_string(), key);
        }

        Ok(())
    }

    pub async fn key(&mut self, name: &str) -> Result<Key> {
        // Shared-DB scoping: `Key.id` is an arbitrary NAME (two tenants may
        // both seed a key called "jwt") and the PK is (id, tenant_id), so a
        // bare `get_by_id(name)` is tenant-blind and could load ANOTHER
        // tenant's key material onto the signing path. Match the full PK.
        Key::get_by_id_and_tenant_id(&mut self.database, name, &self.name)
            .await
            .map_err(Into::into)
    }

    pub async fn all_keys(&mut self) -> Result<Vec<Key>> {
        // Shared-DB scoping: key material must never cross tenants.
        Key::filter(Key::fields().tenant_id().eq(self.name.clone()))
            .exec(&mut self.database)
            .await
            .map_err(Into::into)
    }

    /// One DB-level page of keys, ordered by id so pages are stable and
    /// disjoint. The `limit + 1` probe row (see [`crate::utils::Page`]) is
    /// fetched and folded into `next_offset` internally.
    pub async fn keys_page(&mut self, limit: usize, offset: usize) -> Result<Page<Key>> {
        let (fetch, offset) = crate::utils::page_bounds(limit, offset);
        let rows = Key::filter(Key::fields().tenant_id().eq(self.name.clone()))
            .order_by(Key::fields().id().asc())
            .limit(fetch)
            .offset(offset)
            .exec(&mut self.database)
            .await
            .map_err::<anyhow::Error, _>(Into::into)?;
        Ok(Page::from_rows(rows, limit, offset))
    }

    /// Build this tenant's JWKS (public keys only), INCLUDING retired keys
    /// (G-97: they keep verifying outstanding tokens and stay published in
    /// the JWKS during the drain window between retirement and deletion).
    /// A single key's conversion failure is skipped (a malformed row must not
    /// blank the whole set); the query itself may still fail. Shared by the
    /// `.well-known/jwks.json` endpoint and the admin console's JWKS download
    /// endpoint so the two cannot drift; the private signing half is NEVER
    /// emitted (a verifier only needs the public key to check an RS256
    /// signature, so the private PEM stays in janux - it is the crown jewel).
    pub async fn build_jwks(&mut self) -> Result<JwkSet> {
        let mut jwk_set = JwkSet { keys: vec![] };
        for key_model in self.all_keys().await? {
            // Convert stored PEM public key into a jsonwebtoken JWK
            if let Ok(public_pem) = key_model.public_pem()
                && let Ok(jwk) = pem_to_jwk(&public_pem, &key_model.id)
            {
                jwk_set.keys.push(jwk);
            }
        }
        Ok(jwk_set)
    }

    /// Retire a signing key (G-97): stops signing, keeps verifying.
    ///
    /// The row stays in the DB, so `jwt_decode`'s `kid` lookup and the JWKS
    /// keep resolving it and outstanding tokens live out their natural
    /// lifetime. Refuses to retire a domain's last signable key — that
    /// would leave `current_key` empty and the domain unable to mint any
    /// token; create the replacement first. Idempotent: retiring an
    /// already-retired key is a no-op.
    pub async fn key_retire(&mut self, name: &str) -> Result<()> {
        let k = self.key(name).await?;
        if k.retired {
            return Ok(());
        }
        let signable_siblings = self
            .all_keys()
            .await?
            .into_iter()
            .filter(|key| key.domain_id == k.domain_id && !key.retired && key.id != k.id)
            .count();
        if signable_siblings == 0 {
            return Err(anyhow::anyhow!(
                "cannot retire the only active signing key of domain '{}' — create its replacement first",
                k.domain_id
            ));
        }
        // Scoped by the full PK (id, tenant_id): `update_by_id(name)` alone
        // would retire every tenant's key of that name in the shared DB.
        toasty::update!(Key::filter(
            Key::fields()
                .id()
                .eq(name)
                .and(Key::fields().tenant_id().eq(&self.name))
        ) { retired: true })
        .exec(&mut self.database)
        .await
        .map_err(Into::<anyhow::Error>::into)?;
        // Re-seat the in-memory signer if it was the retired key. The
        // guard above guarantees a signable sibling exists. (Compute the
        // flag before inserting: a DashMap `Ref` held across `insert` on
        // the same shard would deadlock.)
        let seated_is_target = self.keys.get(&k.domain_id).is_some_and(|r| r.id == k.id);
        if seated_is_target
            && let Ok(remaining) = self.all_keys().await
            && let Some(new_key) = remaining
                .into_iter()
                .find(|key| key.domain_id == k.domain_id && !key.retired)
        {
            self.keys.insert(k.domain_id, new_key);
        }
        Ok(())
    }

    /// Delete a key row. G-97: refuses ACTIVE keys — deletion immediately
    /// invalidates every outstanding token signed by the key (`jwt_decode`
    /// resolves `kid` against the row), so it must be preceded by
    /// retirement and the resulting drain. Deleting a retired key is the
    /// deliberate end of the rotation lifecycle: create the replacement →
    /// retire the old key → let outstanding tokens expire → delete.
    pub async fn key_delete(&mut self, name: &str) -> Result<()> {
        let k = self.key(name).await?;
        if !k.retired {
            return Err(anyhow::anyhow!(
                "refusing to delete active signing key '{}' — retire it first so outstanding tokens can drain (deleting it invalidates every token it signed)",
                name
            ));
        }

        // Remove from persistent storage — scoped by the full PK
        // (id, tenant_id) so a same-named key of another tenant is untouched.
        if let Err(e) = Key::filter(
            Key::fields()
                .id()
                .eq(name)
                .and(Key::fields().tenant_id().eq(&self.name)),
        )
        .delete()
        .exec(&mut self.database)
        .await
        {
            return Err(anyhow::anyhow!(
                "failed to delete key '{}' from DB: {}",
                name,
                e
            ));
        }
        // A retired key is never the seated signer (retire re-seats), but
        // defend the invariant anyway: if the seat does point at the
        // deleted row, drop it and re-seat from the remaining SIGNABLE
        // rows of this domain. Queried directly instead of via
        // `domain.keys.get()`: the deferred relation panics ("deferred
        // field not loaded") on a plain `Domain::get_by_id` row.
        let seated_is_target = self.keys.get(&k.domain_id).is_some_and(|r| r.id == k.id);
        if seated_is_target {
            self.keys.remove(&k.domain_id);
            if let Ok(remaining) = self.all_keys().await
                && let Some(new_key) = remaining
                    .into_iter()
                    .find(|key| key.domain_id == k.domain_id && !key.retired)
            {
                self.keys.insert(k.domain_id, new_key);
            }
        }
        Ok(())
    }
}

#[derive(Serialize, Deserialize, ToSchema)]
pub struct KeyEntry {
    pub name: String,
    pub public: String,
    pub domain: String,
    /// G-97: retired keys still verify outstanding tokens and stay in the
    /// JWKS, but never sign new ones and cannot be deleted-while-active.
    pub retired: bool,
}

#[endpoint(
    summary = "List all keys in a tenant",
    parameters(
        ("limit" = Option<usize>, Query, description = "Max items per page (server-enforced default and cap)"),
        ("offset" = Option<usize>, Query, description = "Number of items to skip"),
    ),
    responses(
        (status_code = 200, description = "Success", body = ApiResponse<Page<KeyEntry>>),
        (status_code = 400, description = "Bad request", body = ApiProblem),
    )
)]
pub async fn all_keys(req: &mut Request, depot: &mut Depot, res: &mut Response) {
    crate::audit::record_target(res, "read", "key");
    let state = depot
        .get_typed_mut::<crate::server::ServerState>()
        .expect("ServerState not found");
    let domain = crate::utils::get_domain(req, state).unwrap_or("");
    let (limit, offset) = crate::utils::page_params(req);
    if let Some(mut tenant) = state.storage.tenant_by_domain(domain)
        && let Ok(page) = tenant.keys_page(limit, offset).await
    {
        let page = page.map(|entry| {
            let public = entry
                .public_pem()
                .unwrap_or_else(|_| String::from("Invalid public key"));
            KeyEntry {
                name: entry.id,
                public,
                domain: entry.domain_id,
                retired: entry.retired,
            }
        });
        res.status_code(StatusCode::OK);
        res.render(Json(ApiResponse::ok(page)));
        return;
    }

    let err = ApiProblem::validation_error("Failed to parse request body");
    res.status_code(StatusCode::BAD_REQUEST);
    res.render(Json(err))
}

#[endpoint(
    summary = "Download the tenant's JSON Web Key Set (JWKS)",
    responses(
        (status_code = 200, description = "Success", body = ApiResponse<serde_json::Value>),
        (status_code = 500, description = "Failed to build JWKS", body = ApiProblem),
    )
)]
pub async fn jwks(req: &mut Request, depot: &mut Depot, res: &mut Response) {
    crate::audit::record_target(res, "read", "key");
    let state = depot
        .get_typed_mut::<crate::server::ServerState>()
        .expect("ServerState not found");
    // Tenant scope comes exclusively from the request's verified domain —
    // never from a caller-supplied tenant/domain parameter — so an admin can
    // only ever download its own tenant's keys.
    let domain = crate::utils::get_domain(req, state).unwrap_or("");
    if let Some(mut tenant) = state.storage.tenant_by_domain(domain)
        && let Ok(set) = tenant.build_jwks().await
        && let Ok(value) = serde_json::to_value(&set)
    {
        res.status_code(StatusCode::OK);
        res.render(Json(ApiResponse::ok(value)));
        return;
    }
    res.status_code(StatusCode::INTERNAL_SERVER_ERROR);
    res.render(Json(ApiProblem::server_error("failed to build JWKS")));
}

#[derive(Serialize, Deserialize, ToSchema)]
struct Addkey {
    /// The domain the key is for. H9: the AUTHENTICATED request domain is
    /// authoritative — a non-empty mismatch is refused unless the caller
    /// is root (level 100) AND the claimed domain is a sibling of the
    /// same tenant, the only path that can seed a second domain's first
    /// signing key.
    pub domain: String,
    pub name: String,
}

#[endpoint(
    summary = "Add scope to tenant",
    request_body = Addkey,
    responses(
        (status_code = 200, description = "Scope created successfully", body = ApiResponse<()>),
        (status_code = 400, description = "Bad request, or non-root cross-domain claim", body = ApiProblem),
        (status_code = 401, description = "Cross-domain claim without a verified session", body = ApiProblem)
    )
)]
pub async fn add_key(req: &mut Request, depot: &mut Depot, res: &mut Response) {
    // Extract the caller BEFORE borrowing ServerState out of the depot —
    // `obtain_mut` keeps depot mutably borrowed for the rest of the handler.
    let caller = crate::utils::caller_from_depot(depot);
    if let Some(body) = crate::utils::extract::<Addkey>(req, None).await {
        crate::audit::record_target(res, "key", &body.name);
        let state = depot.get_typed_mut::<crate::server::ServerState>().unwrap();
        let domain = crate::utils::get_domain(req, state).unwrap_or("");
        if let Some(mut tenant) = state.storage.tenant_by_domain(domain) {
            // H9: the authenticated domain is authoritative. A body domain
            // is honored only for a ROOT caller provisioning a SIBLING
            // domain of the same tenant — without that exception a second
            // domain could never obtain its first signing key (sessions
            // are domain-bound and `current_key` is per-domain), but
            // admin-level cross-domain injection stays refused.
            let target = if body.domain.is_empty() || body.domain == domain {
                domain.to_string()
            } else {
                let caller = match caller {
                    Some(c) => c,
                    None => {
                        res.status_code(StatusCode::UNAUTHORIZED);
                        res.render(Json(ApiProblem::unauthorized()));
                        return;
                    }
                };
                let is_root =
                    tenant.effective_level(&caller).await == crate::role::builtin_level("root");
                let is_sibling = tenant.domain(&body.domain).await.is_ok();
                if !is_root || !is_sibling {
                    let err = ApiProblem::validation_error(
                        "domain does not match the authenticated request domain",
                    );
                    res.status_code(StatusCode::BAD_REQUEST);
                    res.render(Json(err));
                    return;
                }
                body.domain.clone()
            };
            if tenant.key_create(&target, &body.name).await.is_ok() {
                let resp = ApiResponse::ok(());
                res.status_code(StatusCode::OK);
                res.render(Json(resp));
                return;
            }
        }
    };
    let err = ApiProblem::validation_error("Failed to parse request body");
    res.status_code(StatusCode::BAD_REQUEST);
    res.render(Json(err))
}

#[derive(Deserialize, ToSchema)]
pub struct DeleteKey {
    pub name: String,
}

#[derive(Deserialize, ToSchema)]
pub struct RetireKey {
    pub name: String,
}

#[endpoint(
    summary = "Retire a signing key (stops signing, keeps verifying until outstanding tokens drain)",
    request_body = RetireKey,
    responses(
        (status_code = 200, description = "Success", body = ApiResponse<()>),
        (status_code = 400, description = "Bad request, or the domain's last active key", body = ApiProblem),
        (status_code = 403, description = "Key belongs to another domain", body = ApiProblem)
    )
)]
pub async fn retire_key(req: &mut Request, depot: &mut Depot, res: &mut Response) {
    if let Some(body) = crate::utils::extract::<RetireKey>(req, None).await {
        crate::audit::record_target_detail(res, "key", &body.name, "retire");
        let state = depot.get_typed_mut::<crate::server::ServerState>().unwrap();
        let domain = crate::utils::get_domain(req, state).unwrap_or("");
        if let Some(mut tenant) = state.storage.tenant_by_domain(domain) {
            // H9 (same class as delete): one domain's admin must not
            // retire another domain's signing keys. Fully qualified call —
            // `tenant.key` would resolve to the DashMap guard's method.
            // G-166: read the prior active flag so the trail captures the
            // full active=true->false transition, not just the retire fact.
            let before_retired = Tenant::key(&mut tenant, &body.name)
                .await
                .ok()
                .map(|k| k.retired)
                .unwrap_or(true);
            crate::audit::record_target_diff(
                res,
                "key",
                &body.name,
                &format!("retired={before_retired}"),
                "retired=true",
            );
            match Tenant::key(&mut tenant, &body.name).await {
                Ok(key) if key.domain_id != domain => {
                    res.status_code(StatusCode::FORBIDDEN);
                    res.render(Json(ApiProblem::forbidden_reason(
                        "key belongs to another domain",
                    )));
                    return;
                }
                Ok(_) => match tenant.key_retire(&body.name).await {
                    Ok(_) => {
                        res.status_code(StatusCode::OK);
                        res.render(Json(ApiResponse::ok(())));
                        return;
                    }
                    // The last-active-key refusal carries the actionable
                    // message ("create its replacement first") — surface it
                    // instead of the generic parse error.
                    Err(e) => {
                        res.status_code(StatusCode::BAD_REQUEST);
                        res.render(Json(ApiProblem::validation_error(&e.to_string())));
                        return;
                    }
                },
                Err(_) => {}
            }
        }
    };
    let err = ApiProblem::validation_error("Failed to parse request body");
    res.status_code(StatusCode::BAD_REQUEST);
    res.render(Json(err))
}

#[endpoint(
    summary = "Remove a scope from tenant",
    request_body = DeleteKey,
    responses(
        (status_code = 200, description = "Success", body = ApiResponse<()>),
        (status_code = 400, description = "Bad request", body = ApiProblem),
        (status_code = 403, description = "Key belongs to another domain", body = ApiProblem)
    )
)]
pub async fn delete_key(req: &mut Request, depot: &mut Depot, res: &mut Response) {
    if let Some(body) = crate::utils::extract::<DeleteKey>(req, None).await {
        crate::audit::record_target_detail(res, "key", &body.name, "delete");
        let state = depot.get_typed_mut::<crate::server::ServerState>().unwrap();
        let domain = crate::utils::get_domain(req, state).unwrap_or("");
        if let Some(mut tenant) = state.storage.tenant_by_domain(domain) {
            // H9 (same class as create): one domain's admin must not
            // delete another domain's signing keys. Fully qualified call —
            // `tenant.key` would resolve to the DashMap guard's method.
            match Tenant::key(&mut tenant, &body.name).await {
                Ok(key) if key.domain_id != domain => {
                    res.status_code(StatusCode::FORBIDDEN);
                    res.render(Json(ApiProblem::forbidden_reason(
                        "key belongs to another domain",
                    )));
                    return;
                }
                Ok(_) => match tenant.key_delete(&body.name).await {
                    Ok(_) => {
                        res.status_code(StatusCode::OK);
                        res.render(Json(ApiResponse::ok(())));
                        return;
                    }
                    // G-97: the refuse-active-key message ("retire it
                    // first") is the actionable part — surface it.
                    Err(e) => {
                        res.status_code(StatusCode::BAD_REQUEST);
                        res.render(Json(ApiProblem::validation_error(&e.to_string())));
                        return;
                    }
                },
                Err(_) => {}
            }
        }
    };
    let err = ApiProblem::validation_error("Failed to parse request body");
    res.status_code(StatusCode::BAD_REQUEST);
    res.render(Json(err))
}

// #[endpoint(
// summary = "OIDC Discovery Configuration",
// responses((status_code = 200, description = "Success", body = serde_json::Value))
// )]
// pub async fn oidc_configuration(req: &mut Request, res: &mut Response) {
// let host = req
// .headers()
// .get("HOST")
// .and_then(|v| v.to_str().ok())
// .unwrap_or("localhost");
// let base_url = format!("https://{}", host);

// let config = serde_json::json!({
// "issuer": base_url,
// "jwks_uri": format!("{}/.well-known/jwks.json", base_url),
// "id_token_signing_alg_values_supported": ["RS256"],
// "subject_types_supported": ["public"],
// });

// res.render(Json(config));
// }

#[endpoint(
    summary = "JSON Web Key Set (JWKS)",
    responses((status_code = 200, description = "Success", body = serde_json::Value))
)]
pub async fn jwks_endpoint(req: &mut Request, depot: &mut Depot, res: &mut Response) {
    let state = depot
        .get_typed_mut::<crate::server::ServerState>()
        .expect("ServerState not found");
    let domain = crate::utils::get_domain(req, state).unwrap_or("");

    let mut jwk_set = JwkSet { keys: vec![] };

    if let Some(mut tenant) = state.storage.tenant_by_domain(domain)
        && let Ok(built) = tenant.build_jwks().await
    {
        jwk_set = built;
    }

    res.render(Json(jwk_set));
}

fn pem_to_jwk(pub_pem: &str, kid: &str) -> Result<Jwk, Box<dyn std::error::Error>> {
    let pub_key = RsaPublicKey::from_public_key_pem(pub_pem)?;

    let n_bytes = pub_key.n().to_bytes_be();
    let e_bytes = pub_key.e().to_bytes_be();

    let n = URL_SAFE_NO_PAD.encode(n_bytes);
    let e = URL_SAFE_NO_PAD.encode(e_bytes);

    let jwk = Jwk {
        common: CommonParameters {
            key_id: Some(kid.to_string()),
            public_key_use: Some(PublicKeyUse::Signature),
            ..Default::default()
        },
        algorithm: AlgorithmParameters::RSA(RSAKeyParameters {
            key_type: RSAKeyType::RSA,
            n,
            e,
        }),
    };

    Ok(jwk)
}

#[cfg(all(test, janux_internal_tests))]
mod tests {
    use super::*;
    use salvo::test::ResponseExt;
    use std::sync::LazyLock;

    const TENANT: &str = "test-tenant";
    const DOMAIN_A: &str = "a.local";
    const DOMAIN_B: &str = "b.local";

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

    /// Tenant serving two domains so cross-domain injection has a target.
    async fn key_test_env() -> (crate::server::ServerState, tempfile::TempDir) {
        init_revocation_store().await;
        // Signing keys are encrypted at rest (H2); the process-wide
        // encryption key is first-call-wins across test envs.
        let _ = crate::crypto::setup_encryption_key(&"0".repeat(64));
        let tmp = tempfile::tempdir().expect("tempdir");
        let storage = crate::db::Storage::init(tmp.path())
            .await
            .expect("storage init");
        storage.new_tenant(TENANT).await.expect("tenant");
        storage
            .add_domain(DOMAIN_A, TENANT)
            .await
            .expect("domain a");
        storage
            .add_domain(DOMAIN_B, TENANT)
            .await
            .expect("domain b");
        {
            // The builtin catalog gives `effective_level` something to
            // resolve the injected session roles against (admin=80,
            // root=100) — the H9 root exception is level-based.
            let mut tenant = storage.tenant_by_id(TENANT).expect("tenant");
            let bootstrap = crate::role::Caller::Bootstrap;
            for (name, _) in crate::role::BUILTIN_ROLES {
                tenant
                    .role_create(&bootstrap, name, 0)
                    .await
                    .expect("builtin role");
            }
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

    fn key_service(state: crate::server::ServerState) -> Service {
        Service::new(
            Router::new()
                .hoop(salvo::affix_state::inject(state))
                .push(Router::with_path("key/create").post(add_key))
                .push(Router::with_path("key/jwks").get(jwks))
                .push(Router::with_path("key/retire").post(retire_key))
                .push(Router::with_path("key/delete").post(delete_key)),
        )
    }

    /// Session injectors for the caller-level branch of the H9 gate.
    /// `effective_level` resolves the JWT role names against the live Role
    /// table, so the env's builtin catalog gives admin=80 / root=100.
    macro_rules! session_injector {
        ($name:ident, $user:literal, [$($role:literal),* $(,)?]) => {
            #[salvo::prelude::handler]
            async fn $name(
                req: &mut Request,
                depot: &mut Depot,
                res: &mut Response,
                ctrl: &mut FlowCtrl,
            ) {
                depot.insert_typed(crate::db::JwtVerify {
                    can_access: true,
                    jwt_data: crate::db::JwtData {
                        user: uuid::Uuid::nil().to_string(),
                        username: $user.to_string(),
                        domain: DOMAIN_A.to_string(),
                        mfa: std::collections::HashSet::new(),
                        roles: std::collections::HashSet::from([
                            $($role.to_string()),*
                        ]),
                        groups: Vec::new(),
                        typ: None,
                        scope: None,
                        jti: None,
                        client_id: None,
                    },
                    expect_mfa: false,
                    domain: DOMAIN_A.to_string(),
                    auth_time: None,
                });
                ctrl.call_next(req, depot, res).await;
            }
        };
    }
    session_injector!(inject_admin_session, "adminny", ["admin"]);
    session_injector!(inject_root_session, "rooty", ["root"]);

    fn keyed_service<H: salvo::Handler + 'static>(
        state: crate::server::ServerState,
        injector: H,
    ) -> Service {
        Service::new(
            Router::new()
                .hoop(salvo::affix_state::inject(state))
                .hoop(injector)
                .push(Router::with_path("key/create").post(add_key))
                .push(Router::with_path("key/jwks").get(jwks))
                .push(Router::with_path("key/retire").post(retire_key))
                .push(Router::with_path("key/delete").post(delete_key)),
        )
    }

    async fn post_key(
        service: &Service,
        host: &str,
        path: &str,
        body: &serde_json::Value,
    ) -> StatusCode {
        let res = salvo::test::TestClient::post(format!("http://{host}/{path}"))
            .add_header("Host", host, true)
            .json(body)
            .send(service)
            .await;
        res.status_code.expect("status code")
    }

    /// regression H9: the authenticated request domain is authoritative —
    /// a body-claimed foreign domain is refused. Without a session the
    /// root exception cannot be evaluated: fail closed with 401.
    #[tokio::test]
    async fn key_create_refuses_cross_domain_injection() {
        let (state, _tmp) = key_test_env().await;
        let service = key_service(state.clone());

        let status = post_key(
            &service,
            DOMAIN_A,
            "key/create",
            &serde_json::json!({ "domain": DOMAIN_B, "name": "injected" }),
        )
        .await;
        assert_eq!(
            status,
            StatusCode::UNAUTHORIZED,
            "a cross-domain claim without a session must fail closed"
        );

        // The refused key must not exist.
        let mut tenant = state.storage.tenant_by_domain(DOMAIN_A).expect("tenant");
        assert!(Tenant::key(&mut tenant, "injected").await.is_err());
    }

    /// regression H9: an ADMIN-level caller (80 < root 100) may not inject
    /// a key for a sibling domain — the pre-fix handler honored the body
    /// domain with only the tenant-level policy gate.
    #[tokio::test]
    async fn key_create_refuses_admin_level_cross_domain() {
        let (state, _tmp) = key_test_env().await;
        let service = keyed_service(state.clone(), inject_admin_session);

        let status = post_key(
            &service,
            DOMAIN_A,
            "key/create",
            &serde_json::json!({ "domain": DOMAIN_B, "name": "injected" }),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);

        let mut tenant = state.storage.tenant_by_domain(DOMAIN_A).expect("tenant");
        assert!(Tenant::key(&mut tenant, "injected").await.is_err());
    }

    /// The root exception that keeps multi-domain tenants operable: the
    /// tenant apex (level 100) provisions a SIBLING domain's first signing
    /// key — sessions are domain-bound and `current_key` is per-domain, so
    /// without this path a second domain could never mint its first token.
    /// A domain outside the tenant stays refused.
    #[tokio::test]
    async fn key_create_root_may_provision_sibling_domain() {
        let (state, _tmp) = key_test_env().await;
        let service = keyed_service(state.clone(), inject_root_session);

        let status = post_key(
            &service,
            DOMAIN_A,
            "key/create",
            &serde_json::json!({ "domain": DOMAIN_B, "name": "key-b" }),
        )
        .await;
        assert_eq!(
            status,
            StatusCode::OK,
            "root must be able to seed a sibling domain's first key"
        );

        // A domain that is NOT part of the tenant is still refused.
        let status = post_key(
            &service,
            DOMAIN_A,
            "key/create",
            &serde_json::json!({ "domain": "foreign.example", "name": "key-f" }),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);

        let mut tenant = state.storage.tenant_by_domain(DOMAIN_A).expect("tenant");
        let key_b = Tenant::key(&mut tenant, "key-b").await.expect("key-b");
        assert_eq!(key_b.domain_id, DOMAIN_B);
        assert!(Tenant::key(&mut tenant, "key-f").await.is_err());
    }

    /// The admin console's JWKS download is tenant-scoped: it includes every
    /// key of the authenticated tenant (across that tenant's domains, retired
    /// included) and must never leak another tenant's keys. Public material
    /// only — no private exponent may appear in the response.
    #[tokio::test]
    async fn admin_jwks_exports_only_the_authenticated_tenants_keys() {
        let (state, _tmp) = key_test_env().await;
        let service = key_service(state.clone());

        for (host, name) in [(DOMAIN_A, "key-a"), (DOMAIN_B, "key-b")] {
            let status = post_key(
                &service,
                host,
                "key/create",
                &serde_json::json!({ "domain": "", "name": name }),
            )
            .await;
            assert_eq!(status, StatusCode::OK, "create {name}");
        }
        // A second tenant with its own domain owns a key with a colliding name.
        state
            .storage
            .new_tenant("other-tenant")
            .await
            .expect("other tenant");
        state
            .storage
            .add_domain("other.local", "other-tenant")
            .await
            .expect("other domain");
        {
            let mut other = state
                .storage
                .tenant_by_domain("other.local")
                .expect("other tenant");
            other
                .key_create("other.local", "foreign-key")
                .await
                .expect("foreign key");
        }

        let mut res = salvo::test::TestClient::get(format!("http://{DOMAIN_A}/key/jwks"))
            .add_header("Host", DOMAIN_A, true)
            .send(&service)
            .await;
        assert_eq!(res.status_code.expect("status"), StatusCode::OK);
        let body = res.take_string().await.unwrap_or_default();
        let json: serde_json::Value = serde_json::from_str(&body).expect("jwks json");
        let mut kids: Vec<&str> = json["data"]["keys"]
            .as_array()
            .expect("keys array")
            .iter()
            .filter_map(|k| k["kid"].as_str())
            .collect();
        kids.sort();
        assert_eq!(kids, ["key-a", "key-b"], "tenant A keys only");
        assert!(
            !json.to_string().contains("\"d\""),
            "public material only: {json}"
        );
    }

    /// The matching (or empty) body domain creates the key for the
    /// AUTHENTICATED domain.
    #[tokio::test]
    async fn key_create_binds_to_the_authenticated_domain() {
        let (state, _tmp) = key_test_env().await;
        let service = key_service(state.clone());

        let status = post_key(
            &service,
            DOMAIN_A,
            "key/create",
            &serde_json::json!({ "domain": DOMAIN_A, "name": "key-a" }),
        )
        .await;
        assert_eq!(status, StatusCode::OK);

        // Empty domain = no claim; the authenticated domain still rules.
        let status = post_key(
            &service,
            DOMAIN_B,
            "key/create",
            &serde_json::json!({ "domain": "", "name": "key-b" }),
        )
        .await;
        assert_eq!(status, StatusCode::OK);

        let mut tenant = state.storage.tenant_by_domain(DOMAIN_A).expect("tenant");
        let key_a = Tenant::key(&mut tenant, "key-a").await.expect("key-a");
        assert_eq!(key_a.domain_id, DOMAIN_A);
        let key_b = Tenant::key(&mut tenant, "key-b").await.expect("key-b");
        assert_eq!(key_b.domain_id, DOMAIN_B);
    }

    /// regression H9 (delete side): one domain's admin surface must not
    /// delete another domain's signing key. G-97: deletion of an ACTIVE
    /// key is refused everywhere — the own-domain happy path now runs
    /// retire-then-delete.
    #[tokio::test]
    async fn key_delete_refuses_cross_domain_keys() {
        let (state, _tmp) = key_test_env().await;
        let service = key_service(state.clone());

        for name in ["key-b", "key-b2"] {
            let status = post_key(
                &service,
                DOMAIN_B,
                "key/create",
                &serde_json::json!({ "domain": "", "name": name }),
            )
            .await;
            assert_eq!(status, StatusCode::OK);
        }

        // Deleting B's key through A's authenticated domain: refused.
        let status = post_key(
            &service,
            DOMAIN_A,
            "key/delete",
            &serde_json::json!({ "name": "key-b" }),
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN);

        // Retiring B's key through A's authenticated domain: refused too.
        let status = post_key(
            &service,
            DOMAIN_A,
            "key/retire",
            &serde_json::json!({ "name": "key-b2" }),
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN);

        // The key survives; its own domain deletes it only after
        // retirement (G-97: an active key refuses deletion).
        let mut tenant = state.storage.tenant_by_domain(DOMAIN_A).expect("tenant");
        assert!(Tenant::key(&mut tenant, "key-b").await.is_ok());
        drop(tenant);
        let status = post_key(
            &service,
            DOMAIN_B,
            "key/delete",
            &serde_json::json!({ "name": "key-b" }),
        )
        .await;
        assert_eq!(
            status,
            StatusCode::BAD_REQUEST,
            "an active key must refuse deletion"
        );
        let status = post_key(
            &service,
            DOMAIN_B,
            "key/retire",
            &serde_json::json!({ "name": "key-b" }),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "B has a second signable key");
        let status = post_key(
            &service,
            DOMAIN_B,
            "key/delete",
            &serde_json::json!({ "name": "key-b" }),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
    }

    /// G-97 lifecycle: retirement stops SIGNING but keeps VERIFYING — the
    /// row stays resolvable by `kid` so outstanding tokens drain instead
    /// of dying — and only a retired key deletes.
    #[tokio::test]
    async fn key_retire_drains_then_deletes() {
        let (state, _tmp) = key_test_env().await;
        let mut tenant = state.storage.tenant_by_domain(DOMAIN_A).expect("tenant");
        tenant.key_create(DOMAIN_A, "key-a1").await.expect("k1");
        tenant.key_create(DOMAIN_A, "key-a2").await.expect("k2");

        // An active key refuses deletion — the old accident that
        // invalidated every outstanding token of the domain.
        let err = tenant
            .key_delete("key-a1")
            .await
            .expect_err("active keys must refuse deletion");
        assert!(err.to_string().contains("retire"), "{err}");

        // A token signed by key-a1 BEFORE retirement...
        let k1 = Tenant::key(&mut tenant, "key-a1").await.expect("row");
        let token = crate::jwt::jwt_authenticate(
            "http://a.local",
            "alice",
            &crate::db::JwtData {
                user: uuid::Uuid::nil().to_string(),
                username: "alice".into(),
                domain: DOMAIN_A.into(),
                mfa: std::collections::HashSet::new(),
                roles: std::collections::HashSet::new(),
                groups: Vec::new(),
                typ: None,
                scope: None,
                jti: None,
                client_id: None,
            },
            &k1,
            15,
            crate::jwt::JwtOidcParams {
                client_id: DOMAIN_A.into(),
                nonce: None,
                amr: None,
                acr: None,
                access_token: None,
                auth_time: None,
            },
        )
        .expect("sign with key-a1");

        tenant.key_retire("key-a1").await.expect("retire");
        let k1 = Tenant::key(&mut tenant, "key-a1").await.expect("row");
        assert!(k1.retired, "the row is marked retired");
        assert_eq!(
            tenant.current_key(DOMAIN_A).expect("signer").id,
            "key-a2",
            "a retired key never signs again"
        );

        // ...still VERIFIES through the kid lookup while retired.
        crate::jwt::jwt_decode::<crate::db::JwtData>(
            &token,
            crate::jwt::VERIFICATION_GRACE_MINUTES,
            &mut tenant,
        )
        .await
        .expect("retired keys keep verifying outstanding tokens");

        // Retirement is idempotent; retired keys delete cleanly.
        tenant.key_retire("key-a1").await.expect("retire again");
        tenant.key_delete("key-a1").await.expect("delete retired");
        assert!(Tenant::key(&mut tenant, "key-a1").await.is_err());
    }

    /// G-97 guard: a domain must never lose its last signable key —
    /// retirement refuses, and retiring the SEATED key re-lands the seat
    /// on a signable sibling.
    #[tokio::test]
    async fn key_retire_refuses_the_last_signable_key() {
        let (state, _tmp) = key_test_env().await;
        let mut tenant = state.storage.tenant_by_domain(DOMAIN_B).expect("tenant");
        tenant.key_create(DOMAIN_B, "key-b1").await.expect("k1");
        let err = tenant
            .key_retire("key-b1")
            .await
            .expect_err("the last signable key must refuse retirement");
        assert!(err.to_string().contains("replacement"), "{err}");

        tenant.key_create(DOMAIN_B, "key-b2").await.expect("k2");
        // key_create seats the newest key; retiring the seated key must
        // re-seat the remaining signable sibling.
        assert_eq!(tenant.current_key(DOMAIN_B).expect("signer").id, "key-b2");
        tenant
            .key_retire("key-b2")
            .await
            .expect("retire the seated key");
        assert_eq!(
            tenant.current_key(DOMAIN_B).expect("signer").id,
            "key-b1",
            "the seat re-lands on the signable sibling"
        );
        assert!(
            tenant.key_retire("key-b1").await.is_err(),
            "b1 is now the last signable key"
        );
    }
    /// G-97 export contract: `build_jwks` publishes EVERY key of the
    /// domain's tenant - retired keys included (they must keep verifying
    /// outstanding tokens until deleted) - and exposes public material
    /// only (no private key surface can leak through the verifier input).
    #[tokio::test]
    async fn build_jwks_publishes_every_key_including_retired() {
        let (state, _tmp) = key_test_env().await;
        let mut tenant = state
            .storage
            .tenant_by_domain(DOMAIN_A)
            .expect("DOMAIN_A tenant");
        tenant.key_create(DOMAIN_A, "k1").await.expect("k1");
        tenant.key_create(DOMAIN_A, "k2").await.expect("k2");
        tenant.key_retire("k1").await.expect("retire k1");

        let set = tenant.build_jwks().await.expect("build jwks");
        let mut kids: Vec<&str> = set
            .keys
            .iter()
            .map(|k| k.common.key_id.as_deref().unwrap_or(""))
            .collect();
        kids.sort();
        assert_eq!(kids, ["k1", "k2"], "retired keys stay in the export");

        // No private material: a JWK carries only the public `n`/`e`; the
        // serialized set must never contain a private exponent (`d`).
        let json = serde_json::to_string(&set).expect("serialize jwks");
        assert!(
            !json.contains("\"d\":"),
            "the export must expose public keys only: {json}"
        );
    }
}
