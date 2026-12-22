# Configuration & seed semantics

> **Operator?** This is the semantics reference — the bucket model, the
> `on_conflict` contract, per-item rules. For the task-oriented how-to (what
> you can configure, recipes, env overrides, boot behavior, gotchas,
> troubleshooting) see the operations guide:
> [`config-guide.md`](config-guide.md).

`janux.toml` is the single source of truth. Everything declared in it falls
into exactly one of three buckets, and each bucket has one behavior model —
no hybrids, no per-item exceptions:

| Bucket | What's in it | Where it lives | Edit + restart → |
|---|---|---|---|
| **Configuration** | mail/SMS backends (`[seed.resend]` / `[seed.zonemail]` / `[seed.smtp]` / `[seed.alisms]`, `mail_backend`), picker presets (`[seed.social] presets`), per-domain session settings (`cookie_scope` / `redirect_url`), `pages_dir` | janux.toml only — resolved into memory at boot, never stored | applied. No conflict, no drift warning: there is no database state to disagree with |
| **Seed data** | the tenant rows janux writes into its own tables: `users`, `domains`, `policies`, social `providers`, `[[seed.oauth2_clients]]` | their tables | governed by `on_conflict`: `warning` (default) skips existing rows and warns on drift; `update` overwrites them from the file |
| **Runtime state** | what the admin API writes after boot: the DCR switch, extended OAuth2 client metadata (`client_name`, back-channel/logout URIs, `dynamic`) | columns on the owning rows | not seeded at all — the admin UI is the writer |

There is **no configuration key-value store**. Janux used to keep one (a
`configs` table holding mail backends, presets, session settings and the OIDC
state); it is gone. Configuration is file-based, runtime state got real
columns, and upgrading migrates both automatically at boot (see
[Upgrading](#upgrading-from-the-config-store-build)).

## When seeding runs

- **Every boot**, not just the first: `main.rs` seeds before the server binds
  (`Storage::seed` → one `TenantDTO::save` per `[[seed]]` entry).
- **A seed error is fatal** — the boot aborts (the panic message is verbatim:
  "Can not seed data from configuraion file").
- **Idempotency contract:** rebooting against an *unchanged* file is a
  complete no-op in both conflict modes — no duplicate rows, no errors, no
  warnings.
- Each `[[seed]]` entry creates its tenant if absent (tenant names match
  `[a-z0-9-]`, 1–64 chars — no dots, unlike domain ids). Before any entry
  runs, the single-root invariant is enforced: two tenants both defining a
  `root` user fail the boot.

## Configuration (file-based)

janux resolves every configuration item from janux.toml once at boot:

- **Mail / SMS backends** — `[seed.resend]`, `[seed.zonemail]`, `[seed.smtp]`,
  `[seed.alisms]` and `mail_backend` assemble into a per-tenant mail config
  and an SMS config, held in memory for the process lifetime. `mail_backend`
  forces one backend (`"resend"` / `"zonemail"` / `"smtp"`); without it the
  first *configured* backend wins in the order resend → zonemail → smtp.
  Provider secrets live in janux.toml like the rest of the file — there is no
  encrypted database copy anymore, and `janux rekey` no longer touches them.
- **Picker presets** — `[seed.social] presets` feeds the admin "Social
  providers" Issuer-URL picker (read-only from the UI; a tenant with none
  gets free-text issuer input).
- **Session settings** — per-domain `cookie_scope` (sub-domain SSO: the
  session cookie carries `Domain=<cookie_scope>`, sharing one login across
  sibling domains) and `redirect_url` (the origin an unauthenticated
  forward-auth probe is bounced to, + `/login`; unset = bare relative
  `/login`). `cookie_scope` is validated at boot — a malformed or too-broad
  scope fails the boot, fail-closed, exactly as it always did.
- **`pages_dir`** — the tenant's frontend override ROOT (scaffold:
  `janux dump-frontend <dir>`; operations guide: `docs/customization-guide.md`;
  design: `docs/customization.md`). The per-file
  chain per request: `{root}/{domain-id}/{file}` → `{root}/{file}` → embedded
  frontend. Root-level files are inherited by every domain; per-domain subdirs
  must equal domain ids exactly (case-sensitive) — an unmatched subdir warns at
  boot, never fails. Serving reads the tree per request; the path itself is
  never stored.
- **Email template & brand slots** — `[seed.resend]`/`[seed.zonemail]`/
  `[seed.smtp]` `template` names the body template. Resolution per send: the
  same `pages_dir` chain as the pages (`{root}/{domain-id}/{template}` →
  `{root}/{template}` → embedded under the configured name), then embedded
  `email-template.html` as the last-resort default. At render time the
  domain-resolved `brand.css` (`--janux-*` literal tokens, scanned generically)
  and `brand.json` (name; logo → absolute `logo_url`) are injected as the Tera
  `brand` object, so email and pages re-brand from one place. Operations guide:
  `docs/customization-guide.md`. Design: `docs/customization.md`.

The lifecycle for all of it is the same: **edit janux.toml, restart janux.**
A tenant created at runtime (`admin/tenant/create`) has no file entry and
therefore no configuration — it gets the documented defaults: no mail/SMS
factor, host-only cookies, the bare `/login` bounce, the embedded frontend.

## Seed data & `on_conflict`

```toml
on_conflict = "warning"   # platform-wide default; "update" makes the file authoritative

[[seed]]
name = "localhost"
on_conflict = "warning"   # this tenant's flag — overrides the platform default when set
```

Precedence: a tenant's explicit `on_conflict` wins; an entry that omits it
inherits the platform-level key; neither set means `warning`. The platform key
answers `JANUX__on_conflict` like every other config value. Note the TOML
placement: a bare `on_conflict` line belongs to whichever table header it sits
under — at the top of the file it is the platform default, inside `[[seed]]`
it is that tenant's override, and after a sub-table header (e.g.
`[seed.smtp]`) it belongs to that sub-table and is ignored.

One contract, every seed-data item:

1. A **missing** row is **created** — in both modes.
2. An **existing** row that differs from the config: `warning` (default)
   leaves it **untouched** and logs the differing fields as a boot `WARN`
   (`'<stored>' -> '<config>' (config)`); `update` **overwrites** it from the
   config. Identical state is a silent no-op in both modes.
3. Seeding **never deletes**, and fields the config does not declare are
   never touched — in either mode. Turning a previously seeded value off is
   a DB operation, not an edit.

| Item | Dedup key | `warning` | `update` |
|---|---|---|---|
| `users` | tenant + external_id | skip; `active`/`roles`/missing-`email` drift warned | converge: `active` flips, `roles` diff both ways, email attaches |
| `domains` | tenant + domain id | skip; `cors`/`acme_email`/`cert`/`key` drift warned (values never logged) | converge those fields |
| `policies` | `(tenant, resource, domain, role, action)` | skip; `source`/`target`/`mfa`/`allowed` drift warned | converge the non-key fields |
| social `providers` | `(tenant, client_id, issuer_url)` | skip; drift warned | converge — `redirect_uri` re-validated fail-closed, secret re-encrypted |
| `[[seed.oauth2_clients]]` | `client_id` (+ tenant-domain guard) | skip; drift warned; deactivated stays dead | converge every field **including `client_secret`**; resurrect a deactivated client |
| `[[seed.api_keys]]` | `(user, domain, label)` | mint-once; a live row skips (token was printed at its minting boot) | same — `on_conflict` does **not** apply (see below) |

Uniform rules that fall out of the contract (not per-item behavior):

- **A changed key field is a different row.** A policy whose
  `resource`/`role`/`action` changed, or a provider whose `client_id`/
  `issuer_url` changed, matches no key: the seed creates the new row and the
  old one survives (seeding never deletes). Remove the old row via the admin
  API (or the DB) if that is not what you want.
- **The OAuth2 client secret is a normal field.** It is stored one-way
  (Argon2), so drift is detected by *verifying* the config's plaintext
  against the stored hash; `update` re-applies it by replacing the hash (the
  previous secret stops verifying). An unchanged file verifies clean and
  stays a no-op.
- **The OAuth2 client `owner` is required.** It names a seeded user,
  resolved to its surrogate key at seed time (users seed before clients); a
  missing owner is a loud boot failure, never an owner-less row. Ownership
  is stamped at creation only — an existing row keeps its owner (the file
  cannot reassign it). Owner-everywhere: deleting the owner user cascades —
  their owned clients are hard-deleted with their children (machine tokens
  poisoned first).
- **Resurrection.** A deactivated (soft-deleted) client is an existing row
  whose state differs from the file's intent: `warning` leaves it dead;
  `update` re-registers it with the config's credential — the fresh uuid
  keeps tokens leaked before the deactivation revoked (G-123/G-143). To keep
  a client dead, remove the entry from the config.
- **Users' vouched email (G-131).** The `email` credential attaches at first
  boot in both modes (a missing row is an INSERT, never a conflict). For an
  already-booted credential-less account, the repair is: add the email and
  set `on_conflict = "update"` — under the `warning` default the drift is
  logged, not applied. An address owned by another user always fails the
  boot loudly.

Per-item details worth knowing:

- **Policies**: the lookup filters the four non-NULL key columns and matches
  `action` in Rust (SQLite's UNIQUE index treats NULLs as distinct). Roles
  are seeded before policies, so a policy referencing an unseeded role fails
  the boot. Historical note: builds older than `policy_seed` may hold
  duplicate policy rows (the old blind re-INSERT); clean up with
  `DELETE FROM policies WHERE id NOT IN (SELECT MIN(id) FROM policies GROUP
  BY tenant_id, resource, domain_id, role_id, action);`
- **Social providers**: the seed `id` is not the dedup key — it is stored as
  the row's display `name` (the login button's label). `redirect_uri` is
  sent to the upstream IdP verbatim and validated against the tenant's own
  domains at creation *and* at every `update`-mode convergence. Changing
  `client_id`/`issuer_url` creates a second row (the login page then lists
  both buttons).
- **OAuth2 clients**: the tenant-domain guard means another tenant's client
  with the same `client_id` is *not* treated as "already seeded" — the
  collision surfaces loudly. A moved client's `aud` claim follows its new
  domain (issuance requires the request domain to BE the client's
  registered domain), so RPs validating `aud` see the change.
- **API keys** (`[[seed.api_keys]]`): boot-time minting for bootstrap and
  automation; the normal paths are the session-gated mint endpoint and the
  cold `janux mint` CLI. An entry declares `user` (a seeded, ACTIVE external id
  — resolved owner-everywhere like an OAuth2 client's `owner`), `issuer`
  (canonicalized via `<scheme>://<host>[:<port>]`; verification compares `iss`
  byte-for-byte, so it must be the client-visible origin) and `label`;
  `domain` defaults to the first seeded domain, `lifetime_seconds` and
  `roles` follow the mint endpoint's rules (clamped lifetime; roles must be a
  subset of the user's — no escalation). Mint-once: the token is printed to
  stdout ONCE — at the boot that mints it, on a grep-able `seeded api key:`
  line — stored encrypted in the registry, and never re-exposed; later boots
  skip while the row is live, and an expired or revoked identity re-mints (a
  revoked one mints a NEW key, the old token staying blacklisted). Every
  violation (unknown/inactive user, escalation, bad issuer, unresolvable
  domain) fails the boot loudly and leaves no row. `on_conflict` does not
  apply — the config holds no token to converge onto, and rotating on every
  boot would invalidate live keys. Owner lifecycle applies like any key's:
  deleting the user revokes and removes the row, deactivating retires it.

## Runtime state

Not in janux.toml, not seeded — written only through the admin API:

- **DCR switch** — `tenant_records.dcr_enabled` (per tenant, `POST
  oidc/config`). Default off: open registration is an abuse vector. When
  on, `POST /register` additionally requires the `dcr` builtin role on the
  bearer token (a session or a minted API key); the `/register/{client_id}`
  management routes stay `registration_access_token`-authenticated (RFC
  7592). Registered clients are stamped with the credential's principal as
  `owner_user_id` (owner-everywhere — every client row names its human).
- **Extended client metadata** — columns on the client row: `client_name`
  (RFC 7591 §2), `backchannel_logout_uri`, `post_logout_redirect_uris`,
  `dynamic` (created via DCR vs the admin API). Written by `POST
  oauth2client/meta`, the DCR registration flow, and client updates.
- **CAPTCHA switch** — `tenant_records.captcha_enabled` (per tenant, `POST
  captcha/config` or the admin console's Security section). Default off.
  When on, the sign-in/sign-up request ceremonies — `email/request` (magic
  link), `otp/request` (SMS one-time code) and `totp/onboard` (account
  creation) — require a solved ALTCHA proof-of-work payload (`captcha` field,
  challenges from `GET /api/v1/auth/captcha/challenge`): sign-up always
  proves a human, and the message-dispatching sign-in paths can no longer be
  used as an email/SMS flooding tool. Passkey and social sign-in stay
  ungated (authenticator / IdP vouching). Discovery advertises the state as
  `janux_captcha_enabled` so the login page renders the widget.

## Upgrading from the Config-store build

Two one-time migrations run at boot on an existing database (raw SQL, in
`open_shared_db`, before the ORM opens):

1. `migrate_oidc_state` — adds the DCR/metadata columns where missing and
   lifts the old `oidc.dcr` and `oidc.client.<id>` rows out of `configs`
   onto them (`json_extract` in SQL; idempotent).
2. `drop_config_store` — drops the `configs` table. Everything it held is
   either migrated (OIDC state) or file-based now (mail/SMS backends,
   presets, session settings, `pages_dir`): the file is re-read from
   janux.toml on the next boot, so stale stored copies need no migration —
   they simply disappear with the table.

A fresh database never has the table at all.

## Deletion never propagates

No seed item deletes state: removing an entry from the config and rebooting
leaves the row alive — in both modes. This is deliberate: runtime-created
rows (admin UI, SCIM) are indistinguishable from seeded ones, so reconciling
by absence would destroy operator state. To remove something: the admin UI
where one exists (providers, OAuth2 clients), otherwise DB surgery — or wipe
the data volume, which reseeds everything from the current file on next boot
(and drops all runtime state).

## Troubleshooting drift (seed data only)

Configuration has no drift — the file is the truth, read at boot. Drift
exists only where seed data can be edited at runtime:

- Warnings are `WARN`-level log lines at boot. In the examples stack:
  `docker compose logs auth | grep -i drift`.
- Each names every differing field as `'<stored>' -> '<config>' (config)`.
  Secret *values* never appear — only the fact of a difference.
- Remedy (also in the warning text): set `on_conflict = "update"` and restart
  to let the file win, or delete the matching row and restart — the seed
  recreates it from the config — or wipe the data volume.

## Pinned by tests

- `seed::tests::on_conflict_parses_defaults_to_warning_and_rejects_unknown_values`
- `seed::tests::seed_user_warning_mode_skips_all_drift`
- `seed::tests::seed_user_update_mode_applies_drift`
- `seed::tests::seed_user_email_attaches_verified_credential`
- `seed::tests::seed_domain_warning_mode_skips_drift`
- `seed::tests::seed_domain_update_mode_applies_drift`
- `seed::tests::seed_tenant_without_alisms_parses_with_no_sms_config`
- `seed::tests::seed_toml_bootstraps_builtin_roles`
- `seed::tests::seed_policies_do_not_duplicate_on_reboot`
- `seed::tests::seed_policy_does_not_apply_config_drift`
- `seed::tests::seed_policy_update_mode_applies_config`
- `seed::tests::seed_oauth2_clients_upserts_idempotently`
- `seed::tests::seed_oauth2_clients_update_mode_converges_active_client`
- `social::tests::provider_seed_is_idempotent`
- `social::tests::provider_seed_does_not_apply_config_drift_to_existing_row`
- `social::tests::provider_seed_update_mode_applies_config`
- `server::tests::load_pages_dirs_reads_the_seed_config`
- `server::tests::create_with_resolves_the_file_based_boot_maps`
- `server::tests::create_with_rejects_a_malformed_cookie_scope`
- `db::tests::migrate_oidc_state_lifts_config_store_rows`