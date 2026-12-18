# Configuration & seed semantics

Janux reads layered TOML (`janux.toml` by default; `-c <file>` layers more on top;
`JANUX__*` env vars override everything — see the README §Configuration). The
annotated field reference is `examples/janux.example.toml`. This document covers
the **runtime semantics of `[[seed]]`**: which seed items converge, which are
first-boot-wins, and what happens to a row that already exists when you edit the
config.

## When seeding runs

- **Every boot**, not just the first: `main.rs` seeds before the server binds
  (`Storage::seed` → one `TenantDTO::save` per `[[seed]]` entry). What differs
  per item is how an *existing* row is treated.
- **A seed error is fatal** — the boot aborts (the panic message is verbatim:
  "Can not seed data from configuraion file").
- **Idempotency contract:** rebooting against an *unchanged* file is a complete
  no-op — no duplicate rows, no errors, no warnings.
- Each `[[seed]]` entry creates its tenant if absent (tenant names match
  `[a-z0-9-]`, 1–64 chars — no dots, unlike domain ids). Before any entry runs,
  the single-root invariant is enforced: two tenants both defining a `root`
  user fail the boot.

## Behavior model

| Seed item | Semantics | Dedup key | Config edit to an existing row |
|---|---|---|---|
| `users` | convergent (upsert) | tenant + username | applied on restart |
| `domains` | convergent (upsert) | tenant + domain id | applied; `pages_dir`/session are declarative |
| `[seed.resend]` / `[seed.zonemail]` / `[seed.smtp]` / `[seed.alisms]` / `mail_backend` | convergent (`config_set`) | config key | applied (optional fields — see below) |
| `[seed.social] presets` | convergent (full replace) | `social.presets` key | applied |
| `providers = [...]` (social) | **first-boot-wins + drift warn** | `(tenant_id, client_id, issuer_url)` | NOT applied; boot warns |
| `policies` | **first-boot-wins + drift warn** | `(tenant_id, resource, domain_id, role_id, action)` | NOT applied; boot warns |
| `[[seed.oauth2_clients]]` | **first-boot-wins + drift warn** | `client_id` (+ tenant-domain guard) | NOT applied; boot warns |
| `roles` | existence-only | role name | n/a — names only, levels fixed |
| signing keys | existence-only | `seed-<domain>` key name | n/a — no mutable fields |

## Convergent items (config wins)

### Users (`users = [...]`)

Created if absent; otherwise converged on every boot:

- `active` flips the account's state.
- `roles` diff **both ways**: dropping a role from a seeded user's config and
  rebooting *strips* it from the user.
- `email` attaches as a VERIFIED credential (the G-131 bootstrap/repair path —
  "add the email, restart"). Additive only: it is never detached, and an
  address owned by another user fails the boot loudly instead of stealing it.
- Not covered: a user *removed* from the config is never deleted (see
  [Deletion never propagates](#deletion-never-propagates)).

### Domains (`domains = [...]`)

Updated in place when the domain exists (`cors`, `acme_email`, `cert`, `key`),
created otherwise. Two fields are **declarative** — absence removes:

- `pages_dir`: omitting it deletes the previously seeded frontend override on
  restart.
- per-domain session settings (`redirect_url`, `cookie_scope`): omitting either
  deletes the stored key.

### Mail / SMS backends and presets

Each backend writes its keys through `config_set`, so values converge on every
boot. Two precision points:

- **Optional-field quirk:** fields written only when present (Resend `base_url`,
  Zonemail `api_token`, SMTP `user`/`password`) keep the stored value when
  omitted; SMTP `insecure` is written only when `true`, so omitting it cannot
  switch a stored `true` back off. Required fields always converge.
- `[seed.social] presets` replaces the admin picker's list wholesale (one JSON
  key) — it is the only list-shaped convergent item.

## First-boot-wins items (warn and skip)

Shared contract (`Tenant::provider_seed`, `Tenant::policy_seed`,
`Tenant::oauth2client_seed`):

1. Look up the existing row by the item's dedup key.
2. **Hit** → the row is left entirely untouched. If the config has drifted, a
   boot `WARN` names every differing field (stored → config) plus the remedy.
   The config edit is **not** applied.
3. **Miss** → the row is created through the same path the admin UI uses
   (fail-closed validation, at-rest secret encryption/hashing, cache push).

Warnings never contain secret *values*: a provider's `client_secret` is compared
decrypted but only the fact of a difference is logged; an OAuth2 client's
secret is one-way Argon2-hashed, so client-secret drift is undetectable by
design and never part of the diff. Rebooting against an unchanged file stays
silent and free.

**Why first-boot-wins instead of upsert:** these rows have a second writer. The
admin UI creates and deletes providers, and creates, deactivates, and rotates
secrets for OAuth2 clients, at runtime; a deactivated client must never be
resurrected by a restart. The config file is the *bootstrap* source, not the
ongoing source of truth — the drift warning makes divergence visible without
letting the file silently clobber runtime state.

### Social providers (`providers = [...]` under `[seed.social]`)

- Key: `(tenant_id, client_id, issuer_url)` — the model's UNIQUE constraint.
  The seed `id` is **not** the key: it is stored as the row's display `name`,
  which is the login button's label ("Continue with {name}"). Renaming `id` in
  the config after first boot changes neither the label nor anything else —
  the stored name survives and the warning names it.
- Drift-warned fields: `name`, `redirect_uri`, `scopes` (order-insensitive),
  `oauth2_config`, `client_secret`.
- `redirect_uri` is sent to the upstream IdP **verbatim** at authorize time
  (never derived per request). The IdP compares it byte-for-byte against its
  registered callback, so a stale stored `redirect_uri` surfaces as an upstream
  error far from its cause — GitHub's "The redirect_uri is not associated with
  this application" is the canonical example. The drift warning names it at
  boot.
- Changing `client_id` or `issuer_url` matches no key → a **second row is
  created** and the old one survives: the login page lists both buttons.

### Policies (`policies = [...]` under `[[seed]]`)

- Key: `(tenant_id, resource, domain_id, role_id, action)` — the model's UNIQUE
  constraint. The lookup filters the four non-NULL columns and matches `action`
  in Rust, because SQLite's UNIQUE index treats NULLs as distinct (a DB-level
  equality match on the full key would miss a NULL-`action` row).
- Drift-warned fields: the non-key ones — `source`, `target`, `mfa`, `allowed`.
- Changing a key field (`resource`/`role`/`action`) creates a new row and the
  old policy **survives** — remove it via the admin API if that is not what you
  want.
- Roles are seeded before policies, so a policy referencing an unseeded role
  fails the boot loudly.
- **Historical note:** before `policy_seed` existed, seeding re-INSERTed
  blindly through `policy_create`: a NULL `action` duplicated the row on every
  boot, and a non-NULL `action` failed the boot on the UNIQUE violation. A
  database seeded by an older build may still hold duplicate policy rows; a
  one-time cleanup:

  ```sql
  DELETE FROM policies
  WHERE id NOT IN (
    SELECT MIN(id) FROM policies
    GROUP BY tenant_id, resource, domain_id, role_id, action
  );
  ```

### OAuth2 clients (`[[seed.oauth2_clients]]`)

- Key: `client_id` (a global PK), scoped by a tenant-domain guard: another
  tenant's client with the same id is *not* treated as "already seeded" — the
  collision surfaces loudly instead of silently skipping.
- Drift-warned fields: `domain`, `redirect_uris` (compared as sets),
  `grant_types` / `response_types` / `scope` (order-insensitive),
  `token_endpoint_auth_method`, `aud_is_domain`. `client_secret` cannot be
  diffed (one-way hash).
- A deactivated (soft-deleted) client is never resurrected by a reboot;
  admin-side edits, secret rotations, and deactivations always win over the
  file.

## Existence-only items

- `roles`: the config carries names only. Builtin catalog names are created at
  their fixed levels (`root` … `guest`); an existing role is returned
  unchanged. A custom name would be created level 0, non-builtin.
- Signing keys: one `seed-<domain>` key per seeded domain, created if absent.
  No mutable fields, so nothing can drift.

## Deletion never propagates

No seed item deletes state: removing an entry from the config and rebooting
leaves the row alive. This is deliberate — runtime-created rows (admin UI,
SCIM) are indistinguishable from seeded ones, so reconciling by absence would
destroy operator state. The only declarative exceptions are `pages_dir` and the
per-domain session settings, which are removed when absent.

To remove a first-boot-wins row: the admin UI where one exists (providers,
OAuth2 clients), otherwise DB surgery — or wipe the data volume, which reseeds
everything from the current file on next boot (and drops all runtime state).

## Troubleshooting drift

- Drift warnings are `WARN`-level log lines emitted at boot. In the examples
  stack: `docker compose logs auth | grep -i drift`.
- Each names every differing field as `'<stored>' -> '<config>' (config)`.
- Remedy (also in the warning text): delete the matching row and restart — the
  seed recreates it from the config — or wipe the data volume.

## Pinned by tests

- `social::tests::provider_seed_is_idempotent`
- `social::tests::provider_seed_does_not_apply_config_drift_to_existing_row`
- `seed::tests::seed_policies_do_not_duplicate_on_reboot`
- `seed::tests::seed_policy_does_not_apply_config_drift`
- `seed::tests::seed_oauth2_clients_upserts_idempotently` (includes a
  redirect-URI drift assertion)