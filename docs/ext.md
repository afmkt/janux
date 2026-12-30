# SCIM export extensions: displayName, groups, user metadata

> **Status: PROPOSED — direction settled in the design discussion of 2026-12-31.**
> This document records the settled direction: **attachable groups (admin-privileged)
> plus a self-service `displayName`**, stored in **two tables** — a user-owned bag of
> additional information, and a separate admin-only hardened-attachment table. It
> changes no code. It builds on the outbound provisions in `src/provision.rs`, the
> inbound surface in `src/scim.rs`, and the decisions in
> [`credential-first-identity.md`](credential-first-identity.md) (D1/D3/D5). The
> E-numbered decision log below is the short form of everything settled; open
> questions (OQ) are explicitly NOT settled.

## The idea in one sentence

**Identity stays on the frozen `userName` and the `externalId` join key; everything
human-facing rides mutable — `displayName` self-service from a user-owned bag, groups
admin-attached from a hardened table — and nothing that can change ever becomes a
key.**

## Context: what the export carries today

The outbound payload is minimal. Create (`src/provision.rs:682-694`): `userName`
(frozen), `active`, `externalId` (the janux uuid — the outbound join key), and
`emails[]` when present. Update (`src/provision.rs:660-668`): PATCH `active` +
`emails`. The wire types in both directions (`ScimUser` / `ScimUserRequest`) carry
no `name`/`displayName` at all.

Two gaps this document addresses:

1. **No human-readable identity.** Target consoles render the frozen UUID. RFC 7643's
   core `displayName` is absent from the wire.
2. **No groups.** Janux has no group concept, so targets that gate access by group
   membership cannot be driven from janux at all. Roles (`root/admin/scim/dcr/user/
   guest`, `src/role.rs:96-124`) are janux-internal authorization and were considered
   as the export source — and rejected (see *Roles are not groups*).

## Ground rules (established in discussion, not re-litigated here)

Everything below stays inside these five rules:

| # | Rule | Source |
|---|------|--------|
| G1 | `userName` is frozen at create, deterministic (`externalId` → uuid), never re-sent. Targets treat it as immutable; the outbox snapshot must be replay-stable. | `provision.rs:41-43`, `provision.rs:293-297` |
| G2 | Identity matching is `externalId` + `target_resource_id` only — never `displayName` (mutable, non-unique). Inbound `userName` matching runs through the credential chain, never a stored label. | D5, `provision.rs:608-615` |
| G3 | Mutable attributes ride the update path, recomputed at snapshot time (`emails[]` is the precedent). Immutable attributes must be chosen once, at create. | RFC 7643 §4.2 |
| G4 | Decoration never becomes identity: stored or derived display values never feed the credential chain, resolution, or uniqueness. | D1, D3 |
| G5 | Export-affecting changes stay transactional with the row change they describe — "a change landed ⇔ its events exist". | `provision.rs:18-24` |

The RFC facts this design leans on (RFC 7643 core User schema): `userName` is
`immutable`, required, server-unique; `displayName`, `name`, `nickName`,
`preferredLanguage`, `timezone`, `locale`, `emails` are all `readWrite`. Janux
already advertises exactly that split on its own schema endpoint
(`src/scim.rs:300-303`).

The consequence that shapes everything: **`displayName` never needs freezing.** It
is readWrite, so it recomputes per snapshot and rides the PATCH like `emails[]`. The
frozen-at-create problem only ever applied to `userName`.

## Decision log

| # | Decision | Rationale |
|---|----------|-----------|
| E1 | **Two tables, not one**: a self-service bag (user-owned) plus a hardened attachment table (admin-only). | The governance split is structural, not per-row. One table with an `admin_only` flag turns every writer into a privilege question; two tables make ownership obvious — users write A, admins write B — and audit paths and export policies differ per table. |
| E2 | **`displayName` is self-service**: users set it in the bag; an admin may override from the hardened table; the override wins on export. | `displayName` is readWrite decoration (G3/G4) — worst case a target console shows a bad label. Self-service is the natural owner; the hardened override keeps admin authority. |
| E3 | **Groups are admin-attached only**, never self-service. | Group membership on a target means access to whatever that target gates by group. Self-attach would be self-granting target-side access. A privileged setting, full stop. |
| E4 | **Groups are attachments, not roles.** Roles stay internal; builtin roles are never exported. | Roles answer "what may this user do IN janux"; groups answer "what can this user reach in the target's ecosystem". Exporting roles couples janux authz to target access as a side effect nobody chose. See *Roles are not groups*. |
| E5 | When no `displayName` is set, **derive a fallback from the oldest email's local-part**. | Same shape as D5: derive on the wire, store nothing. Gives targets something readable with zero new machinery. |
| E6 | **Match groups on the target by `externalId`** (the janux group id), never by name; namespace the group `displayName` for humans. | Target groups are org-global; janux tables are tenant-scoped. Two tenants provisioning one target must never collide on a bare name like "admin" or "Engineering". |
| E7 | Bag contents are **auto-exported to every enabled target** (tenant-wide fan-out is already the v1 model). | Consistent with `provision.rs:33-34`. The privacy consequence is real and must be surfaced in the attach UI — what a user attaches leaves the building. OQ2 challenges the default. |

## The two tables

### Table A — `user_meta`: the self-service bag

User-owned, key → value, decoration only.

- **Shape**: `(tenant_id, user_id, key, value)` with per-user size/count caps. KV
  rows rather than a JSON blob: per-key caps, auditability, and a key allowlist all
  need row granularity.
- **Initial key allowlist** — SCIM core readWrite scalars only: `displayName`,
  `nickName`, `preferredLanguage`, `timezone`, `locale`. Enterprise/extension keys
  are phase 3 (OQ1).
- **Write path**: the user's own profile surface (authenticated session,
  owner-scoped `user_id` — the same gating shape as the email-attach flows), plus
  admin write via the admin API.
- **Governance guardrails** (G4 — enforced in tests, not just prose):
  - never read by the credential chain or resolution; never unique; never a join key;
  - export-affecting changes emit their outbox event in the same transaction as the
    write (G5) — the funnel discipline, applied to a third table.
- **Export mapping**: bag key → SCIM attribute on create (when present) and on every
  update PATCH, recomputed at snapshot time like `emails[]`.

### Table B — hardened attachments: admin-only

Admin-owned; users have **no write path** (no session-scoped API touches it).
"Hardened" = changes require the admin caller tier, are audited
(`audit::record_target` pattern), and flow to targets transactionally (G5).

- **First and primary member: group attachments.** Recommended shape when built: a
  tenant-scoped group catalog plus membership rows —
  `group(tenant_id, id, name, …)` + `user_group(tenant_id, user_id, group_id)` —
  rather than generic KV rows, because membership carries lifecycle semantics KV
  cannot express: fan-out on every change, cascade on user delete, target-side group
  create/bind/drift-repair. A generic admin-attribute bag can sit beside it later
  for enterprise attributes (phase 3).
- Group `externalId` on targets is the janux group id (E6); the binding mirrors
  `ScimBinding` (janux remembers the target-assigned resource id; repair re-looks-up
  by `externalId`).

Why groups drive B's design: a group is the one attachment that exists as its own
SCIM resource on the target, with members. A KV row `group:Engineering` would force
matching target groups by name — precisely what E6 forbids.

## Wire mapping

What rides where in the outbound payload:

| Attribute | Mutability | Set from | On create | On update |
|-----------|------------|----------|-----------|-----------|
| `userName` | immutable | frozen at funnel insert (G1) | yes, once | never |
| `externalId` | readWrite | janux uuid (join key) | yes | replace via funnel (exists) |
| `active` | readWrite | lifecycle | yes | PATCH (exists) |
| `emails[]` | readWrite | credential chain | if present | PATCH recompute (exists) |
| `displayName` | readWrite | A (user), B overrides (E2) | if present | PATCH recompute (**new**) |
| group membership | readWrite (Group resource) | B (admin, E3) | — | separate Group-resource ops (**new**) |

Group wire detail: membership is **not** a user-PATCH attribute on most targets — it
lives on the Group resource (Okta: members add/remove; Entra: group PATCH). Group
sync is therefore its own outbox event class (membership add/remove per target
binding), not an extension of `patch_ops`. Target-side group lifecycle: create the
group on first member, bind `externalId` ↔ janux group id, repair drift by
`externalId` lookup (the existing repair pattern, `provision.rs:608-615`).

Inbound symmetry: phase 1 also extends janux's own SCIM server wire types
(`ScimUser`/`ScimUserRequest`) to carry `displayName`, so an upstream IdP can push
it in as well as receive it out.

## Roles are not groups (rejected alternative, recorded)

Considered and rejected: exporting janux roles as SCIM groups.

1. **Collision/hijack.** Builtin names are generic (`admin`, `user`, `root`,
   `guest`); target tenants usually already have groups with those names, and janux
   roles are tenant-scoped while target groups are org-global — two tenants on one
   target both export "admin".
2. **Accidental grants.** Target app-assignment rules key on group names; an
   exported `guest` group (every signup lands on the floor by default,
   `src/db.rs:1011`) could trip rules written for the target's own groups.
3. **Topology leak.** Exporting `scim`/`dcr` exposes janux internals to target
   admins — and to attackers with console access.
4. **Authz coupling.** A janux role change is a security operation; exported, it
   silently mutates target-side access — two authorization systems coupled by side
   effect.
5. **Semantic divergence.** Even user-defined roles drift from the org's real group
   structure. Attachments (table B) let groups mirror the org regardless of janux's
   role catalog.

Note the mechanics were never the objection: a role change IS a group change
(grant ⇔ add member, revoke ⇔ remove member) and the outbox would handle either
identically. If a tenant's role catalog genuinely mirrors their org, they can model
it as groups in B. The two concepts stay independent.

## Open questions (NOT settled)

| # | Question | Leaning |
|---|----------|---------|
| OQ1 | Open bag or closed allowlist for A's keys? | Closed initially; an open bag invites KV drift (the D1 lesson). Extend per demand. |
| OQ2 | Auto-export bag contents to all targets (E7 default), or per-key opt-in? | Auto for the core-scalar allowlist; revisit when enterprise attributes land. |
| OQ3 | Does the OIDC `profile` scope also expose `displayName` (and groups)? | A consistent story with SCIM is desirable, but claims are a separate surface — decide separately. |
| OQ4 | Large groups: chunking/pagination for membership pushes; group deleted target-side → recreate vs rebind? | Follow the existing drift-repair pattern; chunk at target limits. |
| OQ5 | Inbound: IdP-pushed groups → janux groups (not roles)? | Future, separate doc. Keeps inbound/outbound symmetric without touching authz. |

## Phased plan

1. **Phase 1 — displayName.** Table A + allowlist; user/admin write surfaces;
   snapshot + PATCH extension; local-part derivation fallback (E5); wire-type
   extension in both directions.
2. **Phase 2 — groups.** Group catalog + memberships (B); admin API; outbox event
   class for membership changes; target group lifecycle (create/bind/membership
   push/drift-repair); namespaced displayName + `externalId` matching (E6).
3. **Phase 3 — hardened attributes.** Enterprise/extension keys in B; revisit
   OQ1/OQ2.
4. **Phase 4 (optional) — inbound groups.** OQ5.

## Grounding references

- `src/provision.rs:31-49` — v1 scope: tenant-wide fan-out, frozen `userName`, intent-driven outbox
- `src/provision.rs:211-224` — `ProvisionSnapshot` (write-time capture)
- `src/provision.rs:251-257` — funnel invariant covers `User`/`Email` only; tables A and B are new and need their own emit discipline per G5
- `src/provision.rs:608-615, 660-694` — repair lookup, PATCH ops, create body
- `src/scim.rs:300-303` — schema mutability advertisement (`userName` readOnly, rest readWrite)
- `src/scim.rs:468-473` — D5: `userName` replaces are no-ops
- `src/role.rs:96-150` — `Role`/`UserRole`: internal authz, untouched by this design
- `src/user.rs:784-796` — `get_username` derivation chain (email → mobile → UUID)
- `docs/credential-first-identity.md` — D1 (no stored identity name), D3 (decoration never resolves), D5 (derived `userName`), D6 (SCIM create attaches a verified email)
