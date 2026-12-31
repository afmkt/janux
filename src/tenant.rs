use crate::apikey::ApiKey;
use crate::domain::Domain;
use crate::email::Email;
use crate::group::{Group, GroupRole, UserGroup};
use crate::key::Key;
use crate::oidc_ext::BackchannelTask;
use crate::otp::OTP;
use crate::policy::Policy;
use crate::provision::ScimTarget;
use crate::role::{Role, UserRole};
use crate::social::SocialProvider;
use crate::user::User;
// use crate::utils::{ApiProblem, ApiResponse, Page};
// use salvo::prelude::*;
// use serde::{Deserialize, Serialize};
use toasty::*;

#[derive(Debug, toasty::Model, Clone)]
pub struct TenantRecord {
    #[key]
    pub id: String,

    /// Dynamic Client Registration (RFC 7591) switch for this tenant —
    /// runtime state an admin flips via `POST oidc/config`. Lives here
    /// (not in a key-value store) because it IS tenant state: the old
    /// `oidc.dcr` Config-store row is migrated onto this column once, at
    /// boot. Default false — open registration is an abuse vector, so
    /// every tenant opts in explicitly.
    #[default(false)]
    pub dcr_enabled: bool,

    /// Self-service client registration switch for this tenant — the
    /// session-gated `/api/v1/account/oauth2client/*` surface. Mirrors
    /// `dcr_enabled`'s opt-in posture but is a SEPARATE switch: an operator
    /// may allow the anonymous RFC 7591 protocol flow, user-owned
    /// registration, both, or neither. Default false — registration by
    /// arbitrary signed-in users is an abuse vector (client spam, phishing
    /// RPs on a trusted issuer), so every tenant opts in explicitly, and
    /// the surface additionally caps clients per user.
    #[default(false)]
    pub self_service_clients_enabled: bool,

    /// ALTCHA proof-of-work captcha switch for this tenant — the gate that
    /// makes the sign-in/sign-up dispatch ceremonies (`email/request`,
    /// `otp/request`, `totp/onboard`) demand a solved captcha payload before
    /// dispatching a magic link / SMS or provisioning an account. M-9: the
    /// default for NEW tenants is the deployment's `captcha_default_enabled`
    /// (config, default TRUE — a captcha an operator never flips is no
    /// captcha at all, and toll fraud is the #1 cost attack on self-hosters);
    /// rows created before that default keep whatever they stored. Operators
    /// flip per tenant via `POST /api/v1/admin/captcha/config` (or the admin
    /// console's Security section). When enabled, sign-UP always proves a
    /// human (every dispatching/creation path is gated) and sign-IN through
    /// the message-dispatching factors (email link, SMS OTP) is gated too,
    /// so Janux cannot be used as an email/SMS flooding tool. Passkey and
    /// social sign-in stay ungated: the authenticator / upstream IdP already
    /// vouch for the human.
    #[default(false)]
    pub captcha_enabled: bool,

    /// The default role set granted to every newly provisioned account —
    /// self-signup through any factor (email magic link, SMS OTP, TOTP,
    /// passkey, social) and SCIM user provisioning. Replaces the previously
    /// hardcoded `guest` floor: per-tenant admins retarget new-user
    /// onboarding via `GET/POST /api/v1/admin/user/default_roles` instead of
    /// editing each account by hand. Stored as a JSON document (same codec
    /// as `OAuth2Client::post_logout_redirect_uris`). Default is the builtin
    /// `guest` floor — the historical behaviour — and an empty list
    /// provisions role-less accounts. The signup funnel skips roles the
    /// tenant does not have; the setter validates names and applies the R1
    /// level gate, so a stored list is always grantable by whoever set it.
    #[default(vec!["guest".to_string()])]
    pub default_roles: Vec<String>,

    #[auto]
    pub created_at: jiff::Timestamp,

    #[has_many]
    pub domains: Deferred<Vec<Domain>>,

    #[has_many]
    pub users: Deferred<Vec<User>>,

    #[has_many]
    pub policies: Deferred<Vec<Policy>>,

    // The following children each carry `#[belongs_to(key = tenant_id,
    // references = id)]` but had no parent-side relation, so the pair was
    // half-built: a tenant delete could never cascade to them. Tenant
    // deletion is file-level today (delete_tenant in db.rs removes the whole
    // tenant directory), so these relations are schema-completeness only —
    // they make the model graph honest and cascade-ready without changing
    // any runtime behavior.
    #[has_many]
    pub roles: Deferred<Vec<Role>>,

    #[has_many]
    pub user_roles: Deferred<Vec<UserRole>>,

    #[has_many]
    pub emails: Deferred<Vec<Email>>,

    #[has_many]
    pub otps: Deferred<Vec<OTP>>,

    #[has_many]
    pub api_keys: Deferred<Vec<ApiKey>>,

    #[has_many]
    pub backchannel_tasks: Deferred<Vec<BackchannelTask>>,

    #[has_many]
    pub keys: Deferred<Vec<Key>>,

    // SocialProvider.tenant_record is the child half of this pair (both sides
    // are schema completeness only — no runtime behavior change; deletion of a
    // TenantRecord cascades to these rows through toasty's lowering).
    #[has_many]
    pub providers: Deferred<Vec<SocialProvider>>,

    /// Outbound SCIM provisioning targets (provision.rs) — same schema-
    /// completeness pairing as the children above.
    #[has_many]
    pub scim_targets: Deferred<Vec<ScimTarget>>,

    /// Group-module tables (group.rs). `delete_tenant` lowers the tenant graph
    /// through toasty's ORM cascade, so WITHOUT these pairs the group rows
    /// survive a tenant delete — and re-creating the tenant name resurrects
    /// the tree and dangling GroupRole bindings (a G-154-class resurrection
    /// vector through the tenant lifecycle). The child halves are the
    /// `belongs_to tenant_record` on Group/UserGroup/GroupRole.
    #[has_many]
    pub groups: Deferred<Vec<Group>>,

    #[has_many]
    pub user_groups: Deferred<Vec<UserGroup>>,

    #[has_many]
    pub group_roles: Deferred<Vec<GroupRole>>,
}
