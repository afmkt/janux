//! Tenant-scoped groups: a forest of admin-attached collections that carry
//! janux-internal roles and export to SCIM targets as flattened memberships.
//! Design: `docs/superpowers/specs/2026-12-31-group-module-design.md`
//! (decision IDs D-G1…D-G7 cited throughout).

use anyhow::Result;

use crate::db::{Storage, Tenant};
use crate::provision::{group_fanout, GroupSnapshot};
use crate::role::{AdminError, Caller};
use crate::tenant::TenantRecord;
use crate::user::User;
use crate::utils::{ApiProblem, ApiResponse, Page};
use salvo::prelude::*;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use toasty::*;
use uuid::Uuid;

/// One node of a tenant's group forest (D-G1): single parent, no cycles, no
/// special root — a root is just a parentless group. Membership is explicit
/// ([`UserGroup`]); roles ride the path upward ([`GroupRole`], D-G2).
#[derive(Debug, Clone, toasty::Model)]
pub struct Group {
    #[key]
    #[auto]
    pub id: uuid::Uuid,

    #[index]
    pub tenant_id: String,

    /// Unique per tenant — enforced in the write helpers (Task 5), not by the DB.
    pub name: String,

    /// Self-FK as a plain column: no ORM self-relation, walks are explicit
    /// parent-pointer filters (spec, Schema leans). Indexed for orphaning
    /// children and descendant walks.
    #[index]
    #[default(None)]
    pub parent_id: Option<uuid::Uuid>,

    #[auto]
    pub created_at: jiff::Timestamp,
    #[auto]
    pub updated_at: jiff::Timestamp,

    #[belongs_to(key = tenant_id, references = id)]
    pub tenant_record: Deferred<TenantRecord>,
}

/// Explicit user↔group membership (D-G1) — the only stored membership fact;
/// ancestor coverage is derived (D-G2), never stored.
#[derive(Debug, Clone, toasty::Model)]
pub struct UserGroup {
    #[key]
    #[index]
    pub tenant_id: String,
    #[key]
    #[index]
    pub user_id: uuid::Uuid,
    #[key]
    #[index]
    pub group_id: uuid::Uuid,

    #[auto]
    pub created_at: jiff::Timestamp,
    #[auto]
    pub updated_at: jiff::Timestamp,

    #[belongs_to(key = user_id, references = id)]
    pub user: Deferred<crate::user::User>,
    #[belongs_to(key = group_id, references = id)]
    pub group: Deferred<Group>,
    /// Tenant-delete cascade pair (tenant.rs `user_groups` has_many) — the
    /// child half of the graph `delete_tenant` lowers.
    #[belongs_to(key = tenant_id, references = id)]
    pub tenant_record: Deferred<TenantRecord>,
}

/// Roles carried by a group (D-G2): they flow UP to every effective member.
/// Roles never export (E4) — internal authz only.
#[derive(Debug, Clone, toasty::Model)]
pub struct GroupRole {
    #[key]
    #[index]
    pub tenant_id: String,
    #[key]
    #[index]
    pub group_id: uuid::Uuid,
    #[key]
    #[index]
    pub role_id: String,

    #[auto]
    pub created_at: jiff::Timestamp,
    #[auto]
    pub updated_at: jiff::Timestamp,

    #[belongs_to(key = group_id, references = id)]
    pub group: Deferred<Group>,
    #[belongs_to(key = role_id, references = id)]
    pub role: Deferred<crate::role::Role>,
    /// Tenant-delete cascade pair (tenant.rs `group_roles` has_many) — the
    /// child half of the graph `delete_tenant` lowers.
    #[belongs_to(key = tenant_id, references = id)]
    pub tenant_record: Deferred<TenantRecord>,
}

// ── Derivation (D-G2) ────────────────────────────────────────────────────────

/// How a role reached a user: assigned directly, or carried by a group — an
/// ancestor of one of the user's direct memberships (union-up-to-root, D-G2).
#[derive(Debug, Clone, PartialEq)]
pub enum RoleSource {
    Direct,
    ViaGroup(uuid::Uuid),
}

/// A role and how it was acquired — the provenance view of
/// [`Tenant::effective_roles_detail`].
#[derive(Debug, Clone)]
pub struct EffectiveRole {
    pub role: crate::role::Role,
    /// Spec D-G2 provenance: how the role was acquired. Pinned by tests
    /// (via-group assertions); the BIN build has no consumer yet — the
    /// approved endpoint surface (plan Task 8) carries no "why does this
    /// user hold X" display. Targeted allow, not a mask: remove when a
    /// display surface consumes it (or delete the field if none ever lands).
    #[allow(dead_code)]
    pub source: RoleSource,
}

impl Tenant {
    /// Ancestors + self of each direct membership, deduped. Empty for
    /// groupless users.
    pub async fn effective_groups(&mut self, user_id: uuid::Uuid) -> Result<Vec<uuid::Uuid>> {
        let mut seen: Vec<uuid::Uuid> = Vec::new();
        for gid in self.user_group_ids(user_id).await? {
            for id in self.group_path(gid).await? {
                if !seen.contains(&id) {
                    seen.push(id);
                }
            }
        }
        Ok(seen)
    }

    /// Drop-in shape of `user_roles` (user.rs:648): direct UserRole rows ∪
    /// roles carried by every effective group; deduped by role id, SORTED by
    /// role id for determinism. Dangling role ids contribute nothing
    /// (posture: user.rs:640-647).
    pub async fn effective_roles(
        &mut self,
        user_id: uuid::Uuid,
    ) -> Result<Vec<crate::role::Role>> {
        Ok(self
            .effective_roles_detail(user_id)
            .await?
            .into_iter()
            .map(|e| e.role)
            .collect())
    }

    /// The same set as [`effective_roles`](Self::effective_roles) with
    /// provenance per role. Direct assignment wins ties: a role both held
    /// directly and group-carried reports `Direct`.
    pub async fn effective_roles_detail(
        &mut self,
        user_id: uuid::Uuid,
    ) -> Result<Vec<EffectiveRole>> {
        let mut by_role: std::collections::HashMap<String, EffectiveRole> =
            std::collections::HashMap::new();
        for role in self.user_roles(user_id).await? {
            by_role.entry(role.id.clone()).or_insert_with(|| EffectiveRole {
                role,
                source: RoleSource::Direct,
            });
        }
        for gid in self.effective_groups(user_id).await? {
            for (role_id, role) in self.group_carried_roles(gid).await? {
                by_role
                    .entry(role_id)
                    .or_insert_with(|| EffectiveRole {
                        role,
                        source: RoleSource::ViaGroup(gid),
                    });
            }
        }
        let mut out: Vec<EffectiveRole> = by_role.into_values().collect();
        out.sort_by(|a, b| a.role.id.cmp(&b.role.id));
        Ok(out)
    }

    /// One root→leaf slash-joined NAME path per direct membership (e.g.
    /// "Company/Engineering/Backend"), sorted lexicographically — feeds the
    /// JWT `groups` claim (D-G3).
    pub async fn group_name_paths(&mut self, user_id: uuid::Uuid) -> Result<Vec<String>> {
        let mut paths = Vec::new();
        for gid in self.user_group_ids(user_id).await? {
            paths.push(self.group_name_path(gid).await?);
        }
        paths.sort();
        Ok(paths)
    }

    // ── internals: adjacency walks (no materialized paths — spec Schema leans) ──

    /// The user's direct membership group ids.
    async fn user_group_ids(&mut self, user_id: uuid::Uuid) -> Result<Vec<uuid::Uuid>> {
        let rows: Vec<UserGroup> = UserGroup::filter(
            UserGroup::fields()
                .tenant_id()
                .eq(&self.name)
                .and(UserGroup::fields().user_id().eq(user_id)),
        )
        .exec(&mut self.database)
        .await?;
        Ok(rows.into_iter().map(|r| r.group_id).collect())
    }

    /// Root→leaf group ids, inclusive of `group_id`. The visited set turns a
    /// cycle into an error (validation prevents cycles upstream; the walk
    /// never hangs). A missing group row (dangling membership) ends the walk:
    /// that group contributes nothing, mirroring the dangling-role posture.
    pub(crate) async fn group_path(
        &mut self,
        group_id: uuid::Uuid,
    ) -> Result<Vec<uuid::Uuid>> {
        let mut leaf_to_root: Vec<uuid::Uuid> = Vec::new();
        let mut cur = group_id;
        loop {
            if leaf_to_root.contains(&cur) {
                anyhow::bail!("group cycle detected at {cur}");
            }
            leaf_to_root.push(cur);
            match Group::get_by_id(&mut self.database, &cur).await {
                Ok(g) => match g.parent_id {
                    Some(p) => cur = p,
                    None => break,
                },
                Err(_) => break,
            }
        }
        leaf_to_root.reverse();
        Ok(leaf_to_root)
    }

    /// Roles carried by the groups on `group_id`'s path; deduped by role id;
    /// dangling role ids contribute nothing (user.rs:640-647 posture).
    pub(crate) async fn path_roles(
        &mut self,
        group_id: uuid::Uuid,
    ) -> Result<Vec<crate::role::Role>> {
        let mut roles: Vec<crate::role::Role> = Vec::new();
        for gid in self.group_path(group_id).await? {
            for (role_id, role) in self.group_carried_roles(gid).await? {
                if !roles.iter().any(|r| r.id == role_id) {
                    roles.push(role);
                }
            }
        }
        Ok(roles)
    }

    /// Root→leaf group names joined with "/".
    pub(crate) async fn group_name_path(&mut self, group_id: uuid::Uuid) -> Result<String> {
        let ids = self.group_path(group_id).await?;
        let mut names = Vec::with_capacity(ids.len());
        for id in ids {
            let g = Group::get_by_id(&mut self.database, &id).await?;
            names.push(g.name);
        }
        Ok(names.join("/"))
    }

    /// The live Role rows `group_id` carries directly (GroupRole rows), in row
    /// order; role ids that no longer resolve are skipped.
    async fn group_carried_roles(
        &mut self,
        group_id: uuid::Uuid,
    ) -> Result<Vec<(String, crate::role::Role)>> {
        let rows: Vec<GroupRole> = GroupRole::filter(
            GroupRole::fields()
                .tenant_id()
                .eq(&self.name)
                .and(GroupRole::fields().group_id().eq(group_id)),
        )
        .exec(&mut self.database)
        .await?;
        let mut out = Vec::with_capacity(rows.len());
        for r in rows {
            if let Ok(role) = crate::role::Role::get_by_tenant_id_and_id(
                &mut self.database,
                &self.name,
                &r.role_id,
            )
            .await
            {
                out.push((r.role_id, role));
            }
        }
        Ok(out)
    }
}

// ── Tree validation (D-G4 Part 1) ────────────────────────────────────────────

/// What a validation pass found: the ceiling (a group carries a role at or
/// above the admin tier) or a tree-shape break (cycle, dangling parent).
#[derive(Debug, Clone, PartialEq, Serialize, ToSchema)]
pub enum ViolationKind {
    Ceiling,
    Cycle,
    DanglingParent,
}

#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct GroupViolation {
    pub kind: ViolationKind,
    pub group_id: Option<uuid::Uuid>,
    pub role: Option<String>,
    pub detail: String,
}

/// The ceiling predicate (D-G4 Part 1): a role may ride on a group only
/// strictly below the admin tier. Reused by Task 7's attach path — and by
/// nothing operator-shaped: the ceiling is unconditional, seed included.
pub(crate) fn role_passes_ceiling(level: i64) -> bool {
    level < crate::role::builtin_level("admin").expect("admin is a builtin role")
}

impl Tenant {
    /// Pure over tenant state (groups × group_roles × roles). NO caller
    /// parameter — the ceiling is a property of the tree, not of who built it
    /// (D-G4: "for everyone, seed included"). This is the audit/repair
    /// surface (spec D-G4); enforcement lives in the write helpers that call
    /// the same predicates.
    pub async fn validate_group_tree(&mut self) -> Vec<GroupViolation> {
        let mut violations = Vec::new();
        let groups: Vec<Group> = Group::filter(Group::fields().tenant_id().eq(&self.name))
            .exec(&mut self.database)
            .await
            .unwrap_or_default();

        // Shape: dangling parents, then one walk per group for cycles. Chains
        // are classified once (resolved/cyclic) so a ring is reported exactly
        // one time.
        let mut resolved: Vec<uuid::Uuid> = Vec::new();
        let mut cyclic: Vec<uuid::Uuid> = Vec::new();
        for g in &groups {
            if let Some(p) = g.parent_id
                && Group::get_by_id(&mut self.database, &p).await.is_err()
            {
                violations.push(GroupViolation {
                    kind: ViolationKind::DanglingParent,
                    group_id: Some(g.id),
                    role: None,
                    detail: format!(
                        "group '{}' has parent_id {} which does not exist",
                        g.name, p
                    ),
                });
            }
            let mut chain: Vec<uuid::Uuid> = Vec::new();
            let mut cur = g.id;
            let mut cycle_at: Option<uuid::Uuid> = None;
            loop {
                if resolved.contains(&cur) || cyclic.contains(&cur) {
                    break;
                }
                if chain.contains(&cur) {
                    cycle_at = Some(cur);
                    break;
                }
                chain.push(cur);
                let next = match Group::get_by_id(&mut self.database, &cur).await {
                    Ok(row) => row.parent_id,
                    // Dangling parent: flagged above; the walk stops here.
                    Err(_) => None,
                };
                match next {
                    Some(p) => cur = p,
                    None => break,
                }
            }
            if cycle_at.is_some() {
                violations.push(GroupViolation {
                    kind: ViolationKind::Cycle,
                    group_id: cycle_at,
                    role: None,
                    detail: format!("parent chain of group {} contains a cycle", chain[0]),
                });
                cyclic.extend(chain.iter().copied());
            } else {
                resolved.extend(chain.iter().copied());
            }
        }

        // Ceiling: every GroupRole row resolved against the live Role table.
        // Dangling role ids are not violations (they contribute nothing,
        // user.rs:640-647 posture) — only resolved levels are judged.
        let rows: Vec<GroupRole> =
            GroupRole::filter(GroupRole::fields().tenant_id().eq(&self.name))
                .exec(&mut self.database)
                .await
                .unwrap_or_default();
        for r in rows {
            if let Ok(role) =
                crate::role::Role::get_by_tenant_id_and_id(&mut self.database, &self.name, &r.role_id)
                    .await
                && !role_passes_ceiling(role.level)
            {
                violations.push(GroupViolation {
                    kind: ViolationKind::Ceiling,
                    group_id: Some(r.group_id),
                    role: Some(r.role_id.clone()),
                    detail: format!(
                        "group {} carries '{}' at level {} (>= admin tier)",
                        r.group_id, r.role_id, role.level
                    ),
                });
            }
        }
        violations
    }
}

// ── Boot/repair safety net (D-G4 enforcement shape, third part) ─────────────

/// Collect tree violations across every loaded tenant. The boot path logs
/// these as warnings — a bad tree must never block startup. Edit-time
/// preconditions block every API-reachable violation; this net covers manual
/// DB edits, migration bugs, and future write paths.
pub async fn collect_group_violations(storage: &Storage) -> Vec<(String, GroupViolation)> {
    let mut out = Vec::new();
    for tenant_id in storage.tenant_ids() {
        let Some(mut tenant) = storage.tenant_by_id(&tenant_id) else {
            continue;
        };
        for v in tenant.validate_group_tree().await {
            out.push((tenant_id.clone(), v));
        }
    }
    out
}

// ── Structure write core (D-G4 Part 1, D-G5) ─────────────────────────────────

/// In-memory snapshot of the tenant's tree at op start (parent + name maps).
/// The flatten-diff engine computes before/after effective sets from this
/// instead of pool reads: reads inside a txn see pre-commit state, and a
/// deleted group is gone from the pool by apply time. Pure data — ops mutate
/// it hypothetically to derive the after-state.
#[derive(Debug, Clone)]
struct TreeSnapshot {
    parent: HashMap<Uuid, Option<Uuid>>,
    name: HashMap<Uuid, String>,
}

impl TreeSnapshot {
    /// Root→leaf ids, inclusive. The cycle guard BREAKS (infallible): ops
    /// reject cycles before diffing, and the defensive break guarantees the
    /// walk terminates no matter what the map holds.
    fn path(&self, group_id: Uuid) -> Vec<Uuid> {
        let mut leaf_to_root: Vec<Uuid> = Vec::new();
        let mut cur = group_id;
        loop {
            if leaf_to_root.contains(&cur) {
                break;
            }
            leaf_to_root.push(cur);
            match self.parent.get(&cur).copied().flatten() {
                Some(p) => cur = p,
                None => break,
            }
        }
        leaf_to_root.reverse();
        leaf_to_root
    }

    /// The union of the paths of a user's direct memberships — D-G2's
    /// effective_groups as a pure function over (tree, memberships).
    fn effective_groups(&self, user_id: Uuid, memberships: &HashMap<Uuid, Vec<Uuid>>) -> Vec<Uuid> {
        let mut seen: Vec<Uuid> = Vec::new();
        if let Some(gs) = memberships.get(&user_id) {
            for g in gs {
                for id in self.path(*g) {
                    if !seen.contains(&id) {
                        seen.push(id);
                    }
                }
            }
        }
        seen
    }

    /// Root→leaf names joined with "/" — the caller namespaces it
    /// ("{tenant}/{path}", E6).
    fn name_path(&self, group_id: Uuid) -> String {
        self.path(group_id)
            .iter()
            .map(|id| self.name.get(id).cloned().unwrap_or_default())
            .collect::<Vec<_>>()
            .join("/")
    }
}

impl Tenant {
    /// C-1 (shared-DB scoping): the group must exist AND belong to this
    /// tenant. Every structure op starts here.
    async fn group_in_tenant(&mut self, group_id: Uuid) -> Result<Group> {
        let g = Group::get_by_id(&mut self.database, &group_id).await?;
        anyhow::ensure!(g.tenant_id == self.name, "group {group_id} is not this tenant's");
        Ok(g)
    }

    /// One pool read of the tenant's groups → snapshot maps.
    async fn tree_snapshot(&mut self) -> Result<TreeSnapshot> {
        let groups: Vec<Group> = Group::filter(Group::fields().tenant_id().eq(&self.name))
            .exec(&mut self.database)
            .await?;
        let mut parent = HashMap::new();
        let mut name = HashMap::new();
        for g in groups {
            parent.insert(g.id, g.parent_id);
            name.insert(g.id, g.name);
        }
        Ok(TreeSnapshot { parent, name })
    }

    /// The tenant's full membership map (user → direct group ids). v1 accepts
    /// the whole-tenant read per structure op (modest scale; spec Schema
    /// leans: no caching).
    async fn tenant_membership_map(&mut self) -> Result<HashMap<Uuid, Vec<Uuid>>> {
        let rows: Vec<UserGroup> =
            UserGroup::filter(UserGroup::fields().tenant_id().eq(&self.name))
                .exec(&mut self.database)
                .await?;
        let mut map: HashMap<Uuid, Vec<Uuid>> = HashMap::new();
        for r in rows {
            map.entry(r.user_id).or_default().push(r.group_id);
        }
        Ok(map)
    }

    /// Users whose effective_groups include `group_id`: direct members of
    /// `group_id` OR of any descendant (their paths run through it).
    async fn effective_members(&mut self, group_id: Uuid) -> Result<Vec<Uuid>> {
        self.group_in_tenant(group_id).await?;
        let groups: Vec<Group> = Group::filter(Group::fields().tenant_id().eq(&self.name))
            .exec(&mut self.database)
            .await?;
        // Subtree closure by expansion.
        let mut subtree = vec![group_id];
        let mut i = 0;
        while i < subtree.len() {
            let g = subtree[i];
            for row in &groups {
                if row.parent_id == Some(g) && !subtree.contains(&row.id) {
                    subtree.push(row.id);
                }
            }
            i += 1;
        }
        let rows: Vec<UserGroup> =
            UserGroup::filter(UserGroup::fields().tenant_id().eq(&self.name))
                .exec(&mut self.database)
                .await?;
        let mut users: Vec<Uuid> = Vec::new();
        for r in rows {
            if subtree.contains(&r.group_id) && !users.contains(&r.user_id) {
                users.push(r.user_id);
            }
        }
        Ok(users)
    }

    /// Create a group. Emits NOTHING: the target-side group materializes with
    /// its first member (D-G5 lifecycle). Name uniqueness is per-tenant (C-1).
    pub async fn group_create(
        &mut self,
        _caller: &Caller,
        name: &str,
        parent_id: Option<Uuid>,
    ) -> Result<Group> {
        let existing: Vec<Group> = Group::filter(
            Group::fields()
                .tenant_id()
                .eq(&self.name)
                .and(Group::fields().name().eq(name)),
        )
        .exec(&mut self.database)
        .await?;
        if !existing.is_empty() {
            return Err(AdminError::Conflict(format!("group '{name}' already exists")).into());
        }
        if let Some(p) = parent_id {
            let parent = Group::get_by_id(&mut self.database, &p).await?;
            anyhow::ensure!(
                parent.tenant_id == self.name,
                "parent group is not this tenant's"
            );
        }
        toasty::create!(Group {
            tenant_id: self.name.clone(),
            name: name.to_string(),
            parent_id,
        })
        .exec(&mut self.database)
        .await
        .map_err(Into::into)
    }

    /// Rename. Emits NO events — E6: matching on targets is by externalId;
    /// target displayName staleness after a rename is accepted cosmetic
    /// drift in v1.
    pub async fn group_rename(&mut self, _caller: &Caller, group_id: Uuid, name: &str) -> Result<()> {
        self.group_in_tenant(group_id).await?;
        let existing: Vec<Group> = Group::filter(
            Group::fields()
                .tenant_id()
                .eq(&self.name)
                .and(Group::fields().name().eq(name)),
        )
        .exec(&mut self.database)
        .await?;
        if existing.iter().any(|g| g.id != group_id) {
            return Err(AdminError::Conflict(format!("group '{name}' already exists")).into());
        }
        Group::update_by_id(group_id)
            .name(name.to_string())
            .exec(&mut self.database)
            .await?;
        Ok(())
    }

    /// Reparent. `new_parent_id = None` orphans to root. A move that would
    /// close a cycle (new parent is the group or one of its descendants) →
    /// Forbidden. Emits coverage-diff events for every effective member of
    /// the moved subtree (D-G5). Row change + events commit in ONE txn (G5).
    pub async fn group_move(
        &mut self,
        _caller: &Caller,
        group_id: Uuid,
        new_parent_id: Option<Uuid>,
    ) -> Result<()> {
        self.group_in_tenant(group_id).await?;
        if let Some(p) = new_parent_id {
            // Self-move is the degenerate cycle (brief: "new parent is self
            // or a descendant" → Forbidden).
            if p == group_id {
                return Err(AdminError::Forbidden.into());
            }
            self.group_in_tenant(p).await?;
            // Cycle check: walking up from the new parent must never reach
            // `group_id`. (Pre-flight ruling: this internal walk is the
            // per-op shape check; validate_group_tree stays the audit
            // surface.)
            let mut cur = Some(p);
            let mut hops = 0usize;
            while let Some(c) = cur {
                if c == group_id {
                    return Err(AdminError::Forbidden.into());
                }
                let row = Group::get_by_id(&mut self.database, &c).await?;
                cur = row.parent_id;
                hops += 1;
                anyhow::ensure!(hops < 100_000, "pathological parent chain");
            }
        }

        let affected = self.effective_members(group_id).await?;
        let tree = self.tree_snapshot().await?;
        let memberships = self.tenant_membership_map().await?;
        let before: Vec<(Uuid, Vec<Uuid>)> = affected
            .iter()
            .map(|u| (*u, tree.effective_groups(*u, &memberships)))
            .collect();
        let mut after_tree = tree.clone();
        after_tree.parent.insert(group_id, new_parent_id);
        let after: Vec<(Uuid, Vec<Uuid>)> = affected
            .iter()
            .map(|u| (*u, after_tree.effective_groups(*u, &memberships)))
            .collect();

        // Pool reads BEFORE the txn (the free diff engine can't take `&mut
        // self` while the txn borrows the database): member externalIds for
        // the snapshots — user rows are untouched by group ops.
        let mut user_ext: HashMap<Uuid, Option<String>> = HashMap::new();
        for u in &affected {
            user_ext.insert(
                *u,
                User::get_by_id(&mut self.database, *u)
                    .await
                    .ok()
                    .and_then(|u| u.external_id),
            );
        }
        let tenant_name = self.name.clone();
        let mut txn = self.database.transaction_builder().begin().await?;
        Group::update_by_id(group_id)
            .parent_id(new_parent_id)
            .exec(&mut txn)
            .await?;
        for (u, b) in &before {
            let a = after
                .iter()
                .find(|(x, _)| x == u)
                .map(|(_, a)| a)
                .expect("affected set unchanged");
            emit_membership_diff(
                &mut txn,
                &tenant_name,
                &tree,
                *u,
                user_ext.get(u).cloned().flatten(),
                b,
                a,
            )
            .await?;
        }
        txn.commit().await?;
        Ok(())
    }

    /// Delete a group: children orphan to root, `user_group` + `group_role`
    /// rows cascade explicitly (house pattern: `role_delete`, role.rs:334-387),
    /// and targets receive the `group_delete` event PLUS coverage-diff
    /// member_removes for every effective member of the subtree. The deleted
    /// group's own member_remove is subsumed by the pending group_delete at
    /// apply time (Task 10 coalescing). One txn (G5).
    pub async fn group_delete(&mut self, _caller: &Caller, group_id: Uuid) -> Result<()> {
        self.group_in_tenant(group_id).await?;
        let affected = self.effective_members(group_id).await?;
        let tree = self.tree_snapshot().await?;
        let memberships = self.tenant_membership_map().await?;
        let before: Vec<(Uuid, Vec<Uuid>)> = affected
            .iter()
            .map(|u| (*u, tree.effective_groups(*u, &memberships)))
            .collect();

        // Children to orphan + the hypothetical after-state.
        let children: Vec<Uuid> = Group::filter(
            Group::fields()
                .tenant_id()
                .eq(&self.name)
                .and(Group::fields().parent_id().eq(group_id)),
        )
        .exec(&mut self.database)
        .await?
        .into_iter()
        .map(|g| g.id)
        .collect();
        let mut after_tree = tree.clone();
        after_tree.parent.remove(&group_id);
        for c in &children {
            after_tree.parent.insert(*c, None);
        }
        let mut after_memberships = memberships.clone();
        for list in after_memberships.values_mut() {
            list.retain(|g| *g != group_id);
        }
        let after: Vec<(Uuid, Vec<Uuid>)> = affected
            .iter()
            .map(|u| (*u, after_tree.effective_groups(*u, &after_memberships)))
            .collect();

        // Pool reads BEFORE the txn (see group_move): member externalIds.
        let mut user_ext: HashMap<Uuid, Option<String>> = HashMap::new();
        for u in &affected {
            user_ext.insert(
                *u,
                User::get_by_id(&mut self.database, *u)
                    .await
                    .ok()
                    .and_then(|u| u.external_id),
            );
        }
        let tenant_name = self.name.clone();
        let mut txn = self.database.transaction_builder().begin().await?;
        let member_rows: Vec<UserGroup> = UserGroup::filter(
            UserGroup::fields()
                .tenant_id()
                .eq(&tenant_name)
                .and(UserGroup::fields().group_id().eq(group_id)),
        )
        .exec(&mut txn)
        .await?;
        for r in member_rows {
            UserGroup::delete_by_tenant_id_and_user_id_and_group_id(
                &mut txn,
                &tenant_name,
                &r.user_id,
                &group_id,
            )
            .await?;
        }
        let role_rows: Vec<GroupRole> = GroupRole::filter(
            GroupRole::fields()
                .tenant_id()
                .eq(&tenant_name)
                .and(GroupRole::fields().group_id().eq(group_id)),
        )
        .exec(&mut txn)
        .await?;
        for r in role_rows {
            GroupRole::delete_by_tenant_id_and_group_id_and_role_id(
                &mut txn,
                &tenant_name,
                &group_id,
                &r.role_id,
            )
            .await?;
        }
        for c in children {
            Group::update_by_id(c).parent_id(None).exec(&mut txn).await?;
        }
        Group::delete_by_id(&mut txn, group_id).await?;
        let snap = GroupSnapshot {
            display_name: format!("{tenant_name}/{}", tree.name_path(group_id)),
            group_external: group_id.to_string(),
            user_name: None,
            user_external: None,
        };
        group_fanout(&tenant_name, group_id, None, "group_delete", &snap, &mut txn).await?;
        for (u, b) in &before {
            let a = after
                .iter()
                .find(|(x, _)| x == u)
                .map(|(_, a)| a)
                .expect("affected set unchanged");
            emit_membership_diff(
                &mut txn,
                &tenant_name,
                &tree,
                *u,
                user_ext.get(u).cloned().flatten(),
                b,
                a,
            )
            .await?;
        }
        txn.commit().await?;
        Ok(())
    }

    // ── Membership ops (D-G4 Part 2): join/leave ARE batch role assignment ──

    /// Roles carried by a set of groups (deduped by role id), pool reads.
    async fn carried_roles_for(&mut self, groups: &[Uuid]) -> Result<Vec<crate::role::Role>> {
        let mut out: Vec<crate::role::Role> = Vec::new();
        for g in groups {
            for (_, role) in self.group_carried_roles(*g).await? {
                if !out.iter().any(|r| r.id == role.id) {
                    out.push(role);
                }
            }
        }
        Ok(out)
    }

    /// Join (D-G4 Part 2): batch role assignment. The gate runs BEFORE any
    /// write against the WHOLE batch — strict `require_level` for every role
    /// on the group's path; redundancy does not soften it (a role the joiner
    /// already holds still counts). Idempotent: already a member → Ok, no
    /// write, no events. Then ONE txn: membership insert + member_add for the
    /// newly-covered groups only (after\before). C-1: both endpoints in-tenant.
    pub async fn group_join(
        &mut self,
        caller: &Caller,
        user_id: Uuid,
        group_id: Uuid,
    ) -> Result<()> {
        self.user_by_id_in_tenant(user_id).await?;
        self.group_in_tenant(group_id).await?;
        let tenant_name = self.name.clone();
        if UserGroup::get_by_tenant_id_and_user_id_and_group_id(
            &mut self.database,
            &tenant_name,
            &user_id,
            &group_id,
        )
        .await
        .is_ok()
        {
            return Ok(()); // idempotent no-op
        }

        // ── Part-2 gate: R1 batch, whole-operation rejection ──
        let path = self.path_roles(group_id).await?;
        for r in &path {
            self.require_level(caller, r.level).await?;
        }

        // ── Apply: membership + coverage diff (the flatten engine) ──
        let tree = self.tree_snapshot().await?;
        let memberships = self.tenant_membership_map().await?;
        let before = tree.effective_groups(user_id, &memberships);
        let mut after_memberships = memberships.clone();
        after_memberships.entry(user_id).or_default().push(group_id);
        let after = tree.effective_groups(user_id, &after_memberships);

        let user_ext = User::get_by_id(&mut self.database, user_id)
            .await
            .ok()
            .and_then(|u| u.external_id);
        let mut txn = self.database.transaction_builder().begin().await?;
        toasty::create!(UserGroup {
            tenant_id: tenant_name.clone(),
            user_id,
            group_id,
        })
        .exec(&mut txn)
        .await?;
        emit_membership_diff(
            &mut txn,
            &tenant_name,
            &tree,
            user_id,
            user_ext,
            &before,
            &after,
        )
        .await?;
        txn.commit().await?;
        Ok(())
    }

    /// Leave (D-G4 Part 2): batch role revoke. lost = the roles the user
    /// held before minus those held after simulating the removal (retention
    /// via other memberships counts as retention). The gate is R2 batch: the
    /// caller must strictly outrank every LOST role — you can't strip what
    /// you couldn't grant. A no-op leave (nothing lost) is vacuously allowed.
    /// Idempotent: not a member → Ok. Then ONE txn: membership delete +
    /// member_remove for the groups whose coverage was lost.
    pub async fn group_leave(
        &mut self,
        caller: &Caller,
        user_id: Uuid,
        group_id: Uuid,
    ) -> Result<()> {
        self.user_by_id_in_tenant(user_id).await?;
        self.group_in_tenant(group_id).await?;
        let tenant_name = self.name.clone();
        let is_member = UserGroup::get_by_tenant_id_and_user_id_and_group_id(
            &mut self.database,
            &tenant_name,
            &user_id,
            &group_id,
        )
        .await
        .is_ok();
        if !is_member {
            return Ok(()); // idempotent no-op
        }

        let tree = self.tree_snapshot().await?;
        let memberships = self.tenant_membership_map().await?;
        let before_groups = tree.effective_groups(user_id, &memberships);
        let mut after_memberships = memberships.clone();
        if let Some(list) = after_memberships.get_mut(&user_id) {
            list.retain(|g| *g != group_id);
        }
        let after_groups = tree.effective_groups(user_id, &after_memberships);

        // lost = before-roles \ after-roles (direct roles survive both sides).
        let direct = self.user_roles(user_id).await?;
        let mut before_roles = self.carried_roles_for(&before_groups).await?;
        for r in &direct {
            if !before_roles.iter().any(|x| x.id == r.id) {
                before_roles.push(r.clone());
            }
        }
        let mut after_roles = self.carried_roles_for(&after_groups).await?;
        for r in &direct {
            if !after_roles.iter().any(|x| x.id == r.id) {
                after_roles.push(r.clone());
            }
        }
        let lost: Vec<crate::role::Role> = before_roles
            .into_iter()
            .filter(|r| !after_roles.iter().any(|a| a.id == r.id))
            .collect();

        // ── Part-2 gate: R2 batch on the roles ACTUALLY lost ──
        for r in &lost {
            self.require_level(caller, r.level).await?;
        }

        let user_ext = User::get_by_id(&mut self.database, user_id)
            .await
            .ok()
            .and_then(|u| u.external_id);
        let mut txn = self.database.transaction_builder().begin().await?;
        UserGroup::delete_by_tenant_id_and_user_id_and_group_id(
            &mut txn, &tenant_name, &user_id, &group_id,
        )
        .await?;
        emit_membership_diff(
            &mut txn,
            &tenant_name,
            &tree,
            user_id,
            user_ext,
            &before_groups,
            &after_groups,
        )
        .await?;
        txn.commit().await?;
        Ok(())
    }
    // ── Role binding (D-G2): groups carry roles that flow UP to members ──

    /// Attach a role to a group. Unknown role → Err (posture: user_add_role,
    /// user.rs:800-820). Duplicate → Conflict. The ceiling is UNCONDITIONAL
    /// (D-G4 Part 1): `role.level >= admin tier` → Forbidden, Bootstrap
    /// included — the ceiling is a property of the tree, not of who builds it.
    /// No caller-level ladder gate beyond the route hoop: under ceiling +
    /// protect_admin every structural caller is ≥ admin(80), so every
    /// attachable role (< 80) is one they could grant directly (spec D-G4).
    pub async fn group_role_add(
        &mut self,
        _caller: &Caller,
        group_id: Uuid,
        role_name: &str,
    ) -> Result<()> {
        self.group_in_tenant(group_id).await?;
        let role = self.role(role_name).await?; // unknown → Err
        if !role_passes_ceiling(role.level) {
            return Err(AdminError::Forbidden.into());
        }
        let existing: Vec<GroupRole> = GroupRole::filter(
            GroupRole::fields()
                .tenant_id()
                .eq(&self.name)
                .and(GroupRole::fields().group_id().eq(group_id))
                .and(GroupRole::fields().role_id().eq(role_name)),
        )
        .exec(&mut self.database)
        .await?;
        if !existing.is_empty() {
            return Err(
                AdminError::Conflict(format!("group already carries '{role_name}'")).into(),
            );
        }
        toasty::create!(GroupRole {
            tenant_id: self.name.clone(),
            group_id,
            role_id: role_name.to_string(),
        })
        .exec(&mut self.database)
        .await
        .map(|_| ())
        .map_err(Into::into)
    }

    /// Detach a role from a group. Idempotent no-op when the group doesn't
    /// carry it. Emits NOTHING target-side — E4: roles never export; binding
    /// is internal authz only.
    pub async fn group_role_remove(
        &mut self,
        _caller: &Caller,
        group_id: Uuid,
        role_name: &str,
    ) -> Result<()> {
        self.group_in_tenant(group_id).await?;
        let tenant_name = self.name.clone();
        let existing: Vec<GroupRole> = GroupRole::filter(
            GroupRole::fields()
                .tenant_id()
                .eq(&tenant_name)
                .and(GroupRole::fields().group_id().eq(group_id))
                .and(GroupRole::fields().role_id().eq(role_name)),
        )
        .exec(&mut self.database)
        .await?;
        if !existing.is_empty() {
            // Composite key → at most one row; the guard keeps the no-op path
            // from hitting a not-found delete.
            GroupRole::delete_by_tenant_id_and_group_id_and_role_id(
                &mut self.database,
                &tenant_name,
                &group_id,
                role_name,
            )
            .await?;
        }
        Ok(())
    }

    /// User-delete cascade (D-G5): called BEFORE `funnel_delete_user` — the
    /// group rows must still exist (snapshot-first discipline, mirroring
    /// funnel_delete_user's, provision.rs:352-376). ONE txn: compute
    /// effective_groups(u) — the flattened view targets know — delete u's
    /// `user_group` rows, and emit `member_remove` per (target × effective
    /// group). Targets are never relied on to clean group member lists
    /// implicitly. On failure the whole user-delete aborts (posture:
    /// revoke_user_api_keys, user.rs:544-549).
    pub async fn group_detach_user_cascade(&mut self, user_id: Uuid) -> Result<()> {
        let memberships = self.tenant_membership_map().await?;
        if !memberships.contains_key(&user_id) {
            // No memberships: nothing to cascade, nothing to emit.
            return Ok(());
        }
        let tree = self.tree_snapshot().await?;
        let groups = tree.effective_groups(user_id, &memberships);
        let user = User::get_by_id(&mut self.database, user_id).await.ok();
        // Mirror the frozen-userName convention for the snapshots.
        let user_name = user
            .and_then(|u| u.external_id)
            .or_else(|| Some(user_id.to_string()));
        let user_external = user_id.to_string();

        let tenant_name = self.name.clone();
        let mut txn = self.database.transaction_builder().begin().await?;
        let rows: Vec<UserGroup> = UserGroup::filter(
            UserGroup::fields()
                .tenant_id()
                .eq(&tenant_name)
                .and(UserGroup::fields().user_id().eq(user_id)),
        )
        .exec(&mut txn)
        .await?;
        for r in rows {
            UserGroup::delete_by_tenant_id_and_user_id_and_group_id(
                &mut txn,
                &tenant_name,
                &r.user_id,
                &r.group_id,
            )
            .await?;
        }
        for g in &groups {
            let snap = GroupSnapshot {
                display_name: format!("{tenant_name}/{}", tree.name_path(*g)),
                group_external: g.to_string(),
                user_name: user_name.clone(),
                user_external: Some(user_external.clone()),
            };
            group_fanout(
                &tenant_name,
                *g,
                Some(user_id),
                "member_remove",
                &snap,
                &mut txn,
            )
            .await?;
        }
        txn.commit().await?;
        Ok(())
    }
}

/// Flatten-diff engine (D-G5): member_add for after\before, member_remove for
/// before\after — one event per enabled target via [`group_fanout`]. A FREE
/// function mirroring [`provision_fanout`]: while the caller's txn is alive
/// it borrows the tenant database, so this must not touch `self`. Display
/// names come from the PRE-change snapshot: move/delete diffs only concern
/// ancestors, whose own paths the op leaves unchanged, and a deleted group is
/// still present in the snapshot (its member_remove is subsumed by the
/// pending group_delete at apply time — Task 10 coalescing).
async fn emit_membership_diff(
    txn: &mut toasty::Transaction<'_>,
    tenant_name: &str,
    tree: &TreeSnapshot,
    user_id: Uuid,
    user_external_id: Option<String>,
    before: &[Uuid],
    after: &[Uuid],
) -> Result<()> {
    // Mirror the frozen-userName convention (provision.rs:293-297):
    // externalId when present, else the uuid.
    let user_name = Some(user_external_id.unwrap_or_else(|| user_id.to_string()));
    let user_external = user_id.to_string();
    for g in after.iter().filter(|g| !before.contains(g)) {
        let snap = GroupSnapshot {
            display_name: format!("{tenant_name}/{}", tree.name_path(*g)),
            group_external: g.to_string(),
            user_name: user_name.clone(),
            user_external: Some(user_external.clone()),
        };
        group_fanout(tenant_name, *g, Some(user_id), "member_add", &snap, txn).await?;
    }
    for g in before.iter().filter(|g| !after.contains(g)) {
        let snap = GroupSnapshot {
            display_name: format!("{tenant_name}/{}", tree.name_path(*g)),
            group_external: g.to_string(),
            user_name: user_name.clone(),
            user_external: Some(user_external.clone()),
        };
        group_fanout(tenant_name, *g, Some(user_id), "member_remove", &snap, txn).await?;
    }
    Ok(())
}

// ── Admin surface (house pattern: role.rs:401-486) ───────────────────────────
//
// RBAC gate: protect_admin (E3 — groups are admin-attached only, Table B).
// Member routes ADDITIONALLY carry the M-13 step-up (router.rs:559-574
// pattern): join/leave are batch role assignment (D-G4 Part 2). Structure
// routes carry no step-up and no ladder gate — ceiling + hoop bound them
// (spec D-G4: under ceiling + protect_admin every structural caller is
// ≥ admin(80), so every structure act is within their direct-grant authority).

/// Wire entry for a group — `id` is the outbound join key (E6); timestamps
/// render as RFC 9555 strings (no jiff in the OpenAPI schema).
#[derive(Serialize, ToSchema)]
pub struct GroupEntry {
    pub id: Uuid,
    pub name: String,
    pub parent_id: Option<Uuid>,
    pub created_at: String,
}

impl GroupEntry {
    fn from_row(g: &Group) -> Self {
        Self {
            id: g.id,
            name: g.name.clone(),
            parent_id: g.parent_id,
            created_at: g.created_at.to_string(),
        }
    }
}

/// One member of a group — `user_id` is the stable join key, `username` the
/// D2-derived label the admin directory shows (`get_username`, same derivation
/// `user/list` renders).
#[derive(Serialize, ToSchema)]
pub struct GroupMemberEntry {
    pub user_id: Uuid,
    pub username: String,
}

impl Tenant {
    /// One DB-level page of groups, ordered by id so pages are stable and
    /// disjoint (mirror of `roles_page`, role.rs:256-266).
    pub async fn groups_page(&mut self, limit: usize, offset: usize) -> Result<Page<Group>> {
        let (fetch, offset) = crate::utils::page_bounds(limit, offset);
        let rows = Group::filter(Group::fields().tenant_id().eq(&self.name))
            .order_by(Group::fields().id().asc())
            .limit(fetch)
            .offset(offset)
            .exec(&mut self.database)
            .await?;
        Ok(Page::from_rows(rows, limit, offset))
    }

    /// One DB-level page of a group's members, ordered by user_id so pages are
    /// stable and disjoint (mirror of `groups_page`). A membership whose user
    /// row is gone contributes nothing (dangling-role posture; user-delete
    /// cascades `user_group` rows, so this is unreachable in practice).
    pub async fn group_members_page(
        &mut self,
        group_id: Uuid,
        limit: usize,
        offset: usize,
    ) -> Result<Page<GroupMemberEntry>> {
        let (fetch, offset) = crate::utils::page_bounds(limit, offset);
        let rows: Vec<UserGroup> = UserGroup::filter(
            UserGroup::fields()
                .tenant_id()
                .eq(&self.name)
                .and(UserGroup::fields().group_id().eq(group_id)),
        )
        .order_by(UserGroup::fields().user_id().asc())
        .limit(fetch)
        .offset(offset)
        .exec(&mut self.database)
        .await?;
        let mut items = Vec::with_capacity(rows.len());
        for r in rows {
            if let Ok(user) = User::get_by_id(&mut self.database, r.user_id).await {
                let username = self.get_username(&user).await;
                items.push(GroupMemberEntry {
                    user_id: r.user_id,
                    username,
                });
            }
        }
        Ok(Page::from_rows(items, limit, offset))
    }

    /// The role names `group_id` carries, sorted by role id; dangling role ids
    /// contribute nothing (`group_carried_roles` posture). Unknown group → empty.
    pub async fn group_role_names(&mut self, group_id: Uuid) -> Result<Vec<String>> {
        let mut names: Vec<String> = self
            .group_carried_roles(group_id)
            .await?
            .into_iter()
            .map(|(_, role)| role.id)
            .collect();
        names.sort();
        Ok(names)
    }
}

#[endpoint(
    summary = "List groups in a tenant",
    parameters(
        ("limit" = Option<usize>, Query, description = "Max items per page (server-enforced default and cap)"),
        ("offset" = Option<usize>, Query, description = "Number of items to skip")
    ),
    responses(
        (status_code = 200, description = "Success", body = ApiResponse<Page<GroupEntry>>),
        (status_code = 400, description = "Bad request", body = ApiProblem)
    )
)]
pub async fn list_groups(req: &mut Request, depot: &mut Depot, res: &mut Response) {
    let state = depot
        .get_typed_mut::<crate::server::ServerState>()
        .expect("ServerState not found");
    let domain = crate::utils::get_domain(req, state).unwrap_or("");
    let (limit, offset) = crate::utils::page_params(req);
    if let Some(mut tenant) = state.storage.tenant_by_domain(domain)
        && let Ok(page) = tenant.groups_page(limit, offset).await
    {
        let page = page.map(|g| GroupEntry::from_row(&g));
        res.status_code(StatusCode::OK);
        res.render(Json(ApiResponse::ok(page)));
        return;
    }
    let err = ApiProblem::validation_error("Failed to parse request body");
    res.status_code(StatusCode::BAD_REQUEST);
    res.render(Json(err))
}

#[derive(Deserialize, ToSchema)]
pub struct CreateGroup {
    pub name: String,
    #[serde(default)]
    pub parent_id: Option<Uuid>,
}

#[endpoint(
    summary = "Create a group",
    request_body = CreateGroup,
    responses(
        (status_code = 200, description = "Group created", body = ApiResponse<()>),
        (status_code = 400, description = "Bad request", body = ApiProblem),
        (status_code = 403, description = "Structure gate refused", body = ApiProblem),
        (status_code = 409, description = "Group name already exists", body = ApiProblem)
    )
)]
pub async fn create_group(req: &mut Request, depot: &mut Depot, res: &mut Response) {
    if let Some(body) = crate::utils::extract::<CreateGroup>(req, None).await {
        crate::audit::record_target_detail(res, "group", &body.name, &format!("parent={:?}", body.parent_id));
        let caller = match crate::utils::caller_from_depot(depot) {
            Some(c) => c,
            None => {
                res.status_code(StatusCode::UNAUTHORIZED);
                res.render(Json(ApiProblem::unauthorized()));
                return;
            }
        };
        let state = depot.get_typed_mut::<crate::server::ServerState>().unwrap();
        let domain = crate::utils::get_domain(req, state).unwrap_or("");
        if let Some(mut tenant) = state.storage.tenant_by_domain(domain) {
            match tenant.group_create(&caller, &body.name, body.parent_id).await {
                Ok(_) => {
                    res.status_code(StatusCode::OK);
                    res.render(Json(ApiResponse::ok(())));
                    return;
                }
                Err(e) => crate::utils::render_admin_error(res, e),
            }
            return;
        }
    };
    let err = ApiProblem::validation_error("Failed to parse request body");
    res.status_code(StatusCode::BAD_REQUEST);
    res.render(Json(err))
}

#[derive(Deserialize, ToSchema)]
pub struct RenameGroup {
    pub id: Uuid,
    pub name: String,
}

#[endpoint(
    summary = "Rename a group",
    request_body = RenameGroup,
    responses(
        (status_code = 200, description = "Group renamed", body = ApiResponse<()>),
        (status_code = 400, description = "Bad request", body = ApiProblem),
        (status_code = 403, description = "Structure gate refused", body = ApiProblem),
        (status_code = 409, description = "Group name already exists", body = ApiProblem)
    )
)]
pub async fn rename_group(req: &mut Request, depot: &mut Depot, res: &mut Response) {
    if let Some(body) = crate::utils::extract::<RenameGroup>(req, None).await {
        crate::audit::record_target_detail(res, "group", &body.name, "");
        let caller = match crate::utils::caller_from_depot(depot) {
            Some(c) => c,
            None => {
                res.status_code(StatusCode::UNAUTHORIZED);
                res.render(Json(ApiProblem::unauthorized()));
                return;
            }
        };
        let state = depot.get_typed_mut::<crate::server::ServerState>().unwrap();
        let domain = crate::utils::get_domain(req, state).unwrap_or("");
        if let Some(mut tenant) = state.storage.tenant_by_domain(domain) {
            match tenant.group_rename(&caller, body.id, &body.name).await {
                Ok(_) => {
                    res.status_code(StatusCode::OK);
                    res.render(Json(ApiResponse::ok(())));
                    return;
                }
                Err(e) => crate::utils::render_admin_error(res, e),
            }
            return;
        }
    };
    let err = ApiProblem::validation_error("Failed to parse request body");
    res.status_code(StatusCode::BAD_REQUEST);
    res.render(Json(err))
}

#[derive(Deserialize, ToSchema)]
pub struct MoveGroup {
    pub id: Uuid,
    #[serde(default)]
    pub new_parent_id: Option<Uuid>,
}

#[endpoint(
    summary = "Move a group in the hierarchy (None = orphan to root)",
    request_body = MoveGroup,
    responses(
        (status_code = 200, description = "Group moved; coverage-diff events emitted", body = ApiResponse<()>),
        (status_code = 400, description = "Bad request", body = ApiProblem),
        (status_code = 403, description = "Cycle refused", body = ApiProblem)
    )
)]
pub async fn move_group(req: &mut Request, depot: &mut Depot, res: &mut Response) {
    if let Some(body) = crate::utils::extract::<MoveGroup>(req, None).await {
        crate::audit::record_target_detail(res, "group", &body.id.to_string(), &format!("new_parent={:?}", body.new_parent_id));
        let caller = match crate::utils::caller_from_depot(depot) {
            Some(c) => c,
            None => {
                res.status_code(StatusCode::UNAUTHORIZED);
                res.render(Json(ApiProblem::unauthorized()));
                return;
            }
        };
        let state = depot.get_typed_mut::<crate::server::ServerState>().unwrap();
        let domain = crate::utils::get_domain(req, state).unwrap_or("");
        if let Some(mut tenant) = state.storage.tenant_by_domain(domain) {
            match tenant.group_move(&caller, body.id, body.new_parent_id).await {
                Ok(_) => {
                    res.status_code(StatusCode::OK);
                    res.render(Json(ApiResponse::ok(())));
                    return;
                }
                Err(e) => crate::utils::render_admin_error(res, e),
            }
            return;
        }
    };
    let err = ApiProblem::validation_error("Failed to parse request body");
    res.status_code(StatusCode::BAD_REQUEST);
    res.render(Json(err))
}

#[derive(Deserialize, ToSchema)]
pub struct DeleteGroup {
    pub id: Uuid,
}

#[endpoint(
    summary = "Delete a group (children orphan to root; targets get group_delete + coverage removes)",
    request_body = DeleteGroup,
    responses(
        (status_code = 200, description = "Group deleted", body = ApiResponse<()>),
        (status_code = 400, description = "Bad request", body = ApiProblem)
    )
)]
pub async fn delete_group(req: &mut Request, depot: &mut Depot, res: &mut Response) {
    if let Some(body) = crate::utils::extract::<DeleteGroup>(req, None).await {
        crate::audit::record_target_detail(res, "group", &body.id.to_string(), "");
        let caller = match crate::utils::caller_from_depot(depot) {
            Some(c) => c,
            None => {
                res.status_code(StatusCode::UNAUTHORIZED);
                res.render(Json(ApiProblem::unauthorized()));
                return;
            }
        };
        let state = depot.get_typed_mut::<crate::server::ServerState>().unwrap();
        let domain = crate::utils::get_domain(req, state).unwrap_or("");
        if let Some(mut tenant) = state.storage.tenant_by_domain(domain) {
            match tenant.group_delete(&caller, body.id).await {
                Ok(_) => {
                    res.status_code(StatusCode::OK);
                    res.render(Json(ApiResponse::ok(())));
                    return;
                }
                Err(e) => crate::utils::render_admin_error(res, e),
            }
            return;
        }
    };
    let err = ApiProblem::validation_error("Failed to parse request body");
    res.status_code(StatusCode::BAD_REQUEST);
    res.render(Json(err))
}

#[derive(Deserialize, ToSchema)]
pub struct AddGroupRole {
    pub group_id: Uuid,
    pub role: String,
}

#[endpoint(
    summary = "Attach a role to a group (flows UP to effective members; roles never export)",
    request_body = AddGroupRole,
    responses(
        (status_code = 200, description = "Role attached", body = ApiResponse<()>),
        (status_code = 400, description = "Bad request", body = ApiProblem),
        (status_code = 403, description = "Ceiling refused (role at/above admin tier)", body = ApiProblem),
        (status_code = 409, description = "Group already carries the role", body = ApiProblem)
    )
)]
pub async fn add_group_role(req: &mut Request, depot: &mut Depot, res: &mut Response) {
    if let Some(body) = crate::utils::extract::<AddGroupRole>(req, None).await {
        crate::audit::record_target_detail(res, "group", &body.group_id.to_string(), &format!("role={}", body.role));
        let caller = match crate::utils::caller_from_depot(depot) {
            Some(c) => c,
            None => {
                res.status_code(StatusCode::UNAUTHORIZED);
                res.render(Json(ApiProblem::unauthorized()));
                return;
            }
        };
        let state = depot.get_typed_mut::<crate::server::ServerState>().unwrap();
        let domain = crate::utils::get_domain(req, state).unwrap_or("");
        if let Some(mut tenant) = state.storage.tenant_by_domain(domain) {
            match tenant.group_role_add(&caller, body.group_id, &body.role).await {
                Ok(_) => {
                    res.status_code(StatusCode::OK);
                    res.render(Json(ApiResponse::ok(())));
                    return;
                }
                Err(e) => crate::utils::render_admin_error(res, e),
            }
            return;
        }
    };
    let err = ApiProblem::validation_error("Failed to parse request body");
    res.status_code(StatusCode::BAD_REQUEST);
    res.render(Json(err))
}

#[derive(Deserialize, ToSchema)]
pub struct RemoveGroupRole {
    pub group_id: Uuid,
    pub role: String,
}

#[endpoint(
    summary = "Detach a role from a group (idempotent; emits nothing — E4)",
    request_body = RemoveGroupRole,
    responses(
        (status_code = 200, description = "Role detached (or never carried)", body = ApiResponse<()>),
        (status_code = 400, description = "Bad request", body = ApiProblem)
    )
)]
pub async fn remove_group_role(req: &mut Request, depot: &mut Depot, res: &mut Response) {
    if let Some(body) = crate::utils::extract::<RemoveGroupRole>(req, None).await {
        crate::audit::record_target_detail(res, "group", &body.group_id.to_string(), &format!("role={}", body.role));
        let caller = match crate::utils::caller_from_depot(depot) {
            Some(c) => c,
            None => {
                res.status_code(StatusCode::UNAUTHORIZED);
                res.render(Json(ApiProblem::unauthorized()));
                return;
            }
        };
        let state = depot.get_typed_mut::<crate::server::ServerState>().unwrap();
        let domain = crate::utils::get_domain(req, state).unwrap_or("");
        if let Some(mut tenant) = state.storage.tenant_by_domain(domain) {
            match tenant.group_role_remove(&caller, body.group_id, &body.role).await {
                Ok(_) => {
                    res.status_code(StatusCode::OK);
                    res.render(Json(ApiResponse::ok(())));
                    return;
                }
                Err(e) => crate::utils::render_admin_error(res, e),
            }
            return;
        }
    };
    let err = ApiProblem::validation_error("Failed to parse request body");
    res.status_code(StatusCode::BAD_REQUEST);
    res.render(Json(err))
}

#[derive(Deserialize, ToSchema)]
pub struct AddGroupMember {
    pub group_id: Uuid,
    /// Target identifier: UUID, email, mobile, or external id.
    pub user: String,
}

#[endpoint(
    summary = "Add a member to a group by identifier (batch role assignment — R1 gate; M-13 step-up on the route)",
    request_body = AddGroupMember,
    responses(
        (status_code = 200, description = "Member added (or already a member)", body = ApiResponse<()>),
        (status_code = 400, description = "Bad request (unknown identifier or level gate)", body = ApiProblem),
        (status_code = 403, description = "Level gate refused the batch", body = ApiProblem)
    )
)]
pub async fn add_group_member(req: &mut Request, depot: &mut Depot, res: &mut Response) {
    if let Some(body) = crate::utils::extract::<AddGroupMember>(req, None).await {
        crate::audit::record_target_detail(res, "group", &body.group_id.to_string(), &format!("user={}", body.user));
        let caller = match crate::utils::caller_from_depot(depot) {
            Some(c) => c,
            None => {
                res.status_code(StatusCode::UNAUTHORIZED);
                res.render(Json(ApiProblem::unauthorized()));
                return;
            }
        };
        let state = depot.get_typed_mut::<crate::server::ServerState>().unwrap();
        let domain = crate::utils::get_domain(req, state).unwrap_or("");
        if let Some(mut tenant) = state.storage.tenant_by_domain(domain) {
            // Credential-first: identifier target (`resolve_admin`), joined BY ID —
            // the house pattern (user.rs add_role). The Part-2 batch gate runs
            // against the resolved id inside group_join, unchanged.
            let outcome = match tenant.resolve_admin(&body.user).await {
                Ok(target) => tenant.group_join(&caller, target.id, body.group_id).await,
                Err(e) => Err(e),
            };
            match outcome {
                Ok(_) => {
                    res.status_code(StatusCode::OK);
                    res.render(Json(ApiResponse::ok(())));
                    return;
                }
                Err(e) => crate::utils::render_admin_error(res, e),
            }
            return;
        }
    };
    let err = ApiProblem::validation_error("Failed to parse request body");
    res.status_code(StatusCode::BAD_REQUEST);
    res.render(Json(err))
}

#[derive(Deserialize, ToSchema)]
pub struct RemoveGroupMember {
    pub group_id: Uuid,
    /// Target identifier: UUID, email, mobile, or external id.
    pub user: String,
}

#[endpoint(
    summary = "Remove a member from a group by identifier (batch role revoke — R2 gate on roles actually lost; M-13 step-up on the route)",
    request_body = RemoveGroupMember,
    responses(
        (status_code = 200, description = "Member removed (or never a member)", body = ApiResponse<()>),
        (status_code = 400, description = "Bad request (unknown identifier or level gate)", body = ApiProblem),
        (status_code = 403, description = "Level gate refused: cannot strip what you couldn't grant", body = ApiProblem)
    )
)]
pub async fn remove_group_member(req: &mut Request, depot: &mut Depot, res: &mut Response) {
    if let Some(body) = crate::utils::extract::<RemoveGroupMember>(req, None).await {
        crate::audit::record_target_detail(res, "group", &body.group_id.to_string(), &format!("user={}", body.user));
        let caller = match crate::utils::caller_from_depot(depot) {
            Some(c) => c,
            None => {
                res.status_code(StatusCode::UNAUTHORIZED);
                res.render(Json(ApiProblem::unauthorized()));
                return;
            }
        };
        let state = depot.get_typed_mut::<crate::server::ServerState>().unwrap();
        let domain = crate::utils::get_domain(req, state).unwrap_or("");
        if let Some(mut tenant) = state.storage.tenant_by_domain(domain) {
            // Credential-first: identifier target (`resolve_admin`), left BY ID —
            // the house pattern (user.rs remove_role). The R2 batch gate runs
            // against the resolved id inside group_leave, unchanged.
            let outcome = match tenant.resolve_admin(&body.user).await {
                Ok(target) => tenant.group_leave(&caller, target.id, body.group_id).await,
                Err(e) => Err(e),
            };
            match outcome {
                Ok(_) => {
                    res.status_code(StatusCode::OK);
                    res.render(Json(ApiResponse::ok(())));
                    return;
                }
                Err(e) => crate::utils::render_admin_error(res, e),
            }
            return;
        }
    };
    let err = ApiProblem::validation_error("Failed to parse request body");
    res.status_code(StatusCode::BAD_REQUEST);
    res.render(Json(err))
}

#[endpoint(
    summary = "Validate the group tree (audit/repair surface — enforcement lives in the write helpers)",
    responses(
        (status_code = 200, description = "Success", body = ApiResponse<Vec<GroupViolation>>),
        (status_code = 400, description = "Bad request", body = ApiProblem)
    )
)]
pub async fn validate_groups(req: &mut Request, depot: &mut Depot, res: &mut Response) {
    let state = depot
        .get_typed_mut::<crate::server::ServerState>()
        .expect("ServerState not found");
    let domain = crate::utils::get_domain(req, state).unwrap_or("");
    if let Some(mut tenant) = state.storage.tenant_by_domain(domain) {
        let violations = tenant.validate_group_tree().await;
        res.status_code(StatusCode::OK);
        res.render(Json(ApiResponse::ok(violations)));
        return;
    }
    let err = ApiProblem::validation_error("Failed to parse request body");
    res.status_code(StatusCode::BAD_REQUEST);
    res.render(Json(err))
}

#[derive(Deserialize, ToSchema)]
pub struct ListGroupMembers {
    /// Target group: whose members page to list.
    pub group_id: Uuid,
}

#[endpoint(
    summary = "List a group's members (derived labels, paginated)",
    parameters(
        ("group_id" = Uuid, Query, description = "Group whose members to list"),
        ("limit" = Option<usize>, Query, description = "Max items per page (server-enforced default and cap)"),
        ("offset" = Option<usize>, Query, description = "Number of items to skip")
    ),
    responses(
        (status_code = 200, description = "Success", body = ApiResponse<Page<GroupMemberEntry>>),
        (status_code = 400, description = "Bad request", body = ApiProblem)
    )
)]
pub async fn list_group_members(req: &mut Request, depot: &mut Depot, res: &mut Response) {
    if let Some(body) = crate::utils::extract::<ListGroupMembers>(req, None).await {
        let (limit, offset) = crate::utils::page_params(req);
        let state = depot
            .get_typed_mut::<crate::server::ServerState>()
            .expect("ServerState not found");
        let domain = crate::utils::get_domain(req, state).unwrap_or("");
        if let Some(mut tenant) = state.storage.tenant_by_domain(domain)
            && let Ok(page) = tenant.group_members_page(body.group_id, limit, offset).await
        {
            res.status_code(StatusCode::OK);
            res.render(Json(ApiResponse::ok(page)));
            return;
        }
    }
    let err = ApiProblem::validation_error("Failed to parse request body");
    res.status_code(StatusCode::BAD_REQUEST);
    res.render(Json(err))
}

#[derive(Deserialize, ToSchema)]
pub struct ListGroupRoles {
    /// Target group: whose carried roles to list.
    pub group_id: Uuid,
}

#[endpoint(
    summary = "List the roles a group carries (sorted; dangling role ids skipped)",
    parameters(
        ("group_id" = Uuid, Query, description = "Group whose carried roles to list")
    ),
    responses(
        (status_code = 200, description = "Success", body = ApiResponse<Vec<String>>),
        (status_code = 400, description = "Bad request", body = ApiProblem)
    )
)]
pub async fn list_group_roles(req: &mut Request, depot: &mut Depot, res: &mut Response) {
    if let Some(body) = crate::utils::extract::<ListGroupRoles>(req, None).await {
        let state = depot
            .get_typed_mut::<crate::server::ServerState>()
            .expect("ServerState not found");
        let domain = crate::utils::get_domain(req, state).unwrap_or("");
        if let Some(mut tenant) = state.storage.tenant_by_domain(domain)
            && let Ok(names) = tenant.group_role_names(body.group_id).await
        {
            res.status_code(StatusCode::OK);
            res.render(Json(ApiResponse::ok(names)));
            return;
        }
    }
    let err = ApiProblem::validation_error("Failed to parse request body");
    res.status_code(StatusCode::BAD_REQUEST);
    res.render(Json(err))
}

#[cfg(all(test, janux_internal_tests))]
mod tests {
    use super::*;
    use crate::db::{JwtData, Storage, Tenant};
    use crate::jwt::InvalidJwt;
    use crate::provision::{ScimGroupOutboxEvent, ScimTarget};
    use crate::role::{AdminError, Caller, Role};
    use std::collections::HashSet;
    use std::sync::LazyLock;
    use uuid::Uuid;

    async fn group_env() -> (Storage, tempfile::TempDir) {
        let tmp = tempfile::tempdir().expect("tempdir");
        let storage = Storage::init(tmp.path()).await.expect("storage init");
        storage.new_tenant("test-tenant").await.expect("tenant");
        (storage, tmp)
    }

    /// Row roundtrip through the generated accessors: every table the module
    /// owns is readable by its composite key.
    #[tokio::test]
    async fn group_row_roundtrip() {
        let (storage, _tmp) = group_env().await;
        let mut tenant = storage.tenant_by_id("test-tenant").expect("tenant");
        let user = tenant
            .funnel_insert_user(Some("ext-1"), false)
            .await
            .expect("user");
        tenant
            .role_create(&Caller::Bootstrap, "tester", 30)
            .await
            .expect("role");

        let group = toasty::create!(Group {
            tenant_id: tenant.name.clone(),
            name: "Engineering".to_string(),
            parent_id: None,
        })
        .exec(&mut tenant.database)
        .await
        .expect("group create");

        toasty::create!(UserGroup {
            tenant_id: tenant.name.clone(),
            user_id: user.id,
            group_id: group.id,
        })
        .exec(&mut tenant.database)
        .await
        .expect("usergroup create");

        toasty::create!(GroupRole {
            tenant_id: tenant.name.clone(),
            group_id: group.id,
            role_id: "tester".to_string(),
        })
        .exec(&mut tenant.database)
        .await
        .expect("grouprole create");

        let g = Group::get_by_id(&mut tenant.database, &group.id)
            .await
            .expect("group readback");
        assert_eq!(g.name, "Engineering");
        assert!(g.parent_id.is_none());

        let tenant_name = tenant.name.clone();
        let ug = UserGroup::get_by_tenant_id_and_user_id_and_group_id(
            &mut tenant.database,
            &tenant_name,
            &user.id,
            &group.id,
        )
        .await
        .expect("usergroup readback");
        assert_eq!(ug.tenant_id, tenant.name);

        let gr = GroupRole::get_by_tenant_id_and_group_id_and_role_id(
            &mut tenant.database,
            &tenant_name,
            &group.id,
            "tester",
        )
        .await
        .expect("grouprole readback");
        assert_eq!(gr.role_id, "tester");
    }

    /// Upgrade path: a database predating the feature gains the three tables
    /// from `migrate_group_tables` on re-init — on an existing DB push_schema
    /// rolls back wholesale, so the migration is the only creator there
    /// (mirror of the scim upgrade test, provision.rs:2713).
    #[tokio::test]
    async fn upgrade_db_gains_group_tables_on_reinit() {
        let tmp = tempfile::tempdir().expect("tempdir");
        {
            let storage = Storage::init(tmp.path()).await.expect("init");
            storage.new_tenant("test-tenant").await.expect("tenant");
        }
        {
            let db = turso::Builder::new_local(
                tmp.path().join("janux.db").display().to_string().as_str(),
            )
            .build()
            .await
            .expect("open");
            let conn = db.connect().expect("connect");
            for table in ["groups", "user_groups", "group_roles"] {
                conn.execute(&format!("DROP TABLE IF EXISTS {table}"), ())
                    .await
                    .expect("drop");
            }
        }
        let storage = Storage::init(tmp.path()).await.expect("re-init");
        let mut tenant = storage.tenant_by_id("test-tenant").expect("tenant");
        let group = toasty::create!(Group {
            tenant_id: tenant.name.clone(),
            name: "upgraded".to_string(),
            parent_id: None,
        })
        .exec(&mut tenant.database)
        .await
        .expect("insert on migrated db");
        let g = Group::get_by_id(&mut tenant.database, &group.id)
            .await
            .expect("readback");
        assert_eq!(g.name, "upgraded");
    }

    // ── Task 2: derive fixtures (brief: Company > Engineering > Backend,
    // sibling Sales; user(40)@Company, deployer(50)@Engineering, guest(20)@Backend;
    // alice@Backend, bob@Company+Backend (diamond), carol groupless with direct scim) ──

    #[allow(dead_code)] // Sales is fixture fidelity for later tasks; not read here
    struct DeriveFixture {
        company: Uuid,
        engineering: Uuid,
        backend: Uuid,
        sales: Uuid,
        alice: Uuid,
        bob: Uuid,
        carol: Uuid,
    }

    async fn mk_group(tenant: &mut Tenant, name: &str, parent: Option<Uuid>) -> Uuid {
        toasty::create!(Group {
            tenant_id: tenant.name.clone(),
            name: name.to_string(),
            parent_id: parent,
        })
        .exec(&mut tenant.database)
        .await
        .expect("group create")
        .id
    }

    async fn mk_membership(tenant: &mut Tenant, user_id: Uuid, group_id: Uuid) {
        toasty::create!(UserGroup {
            tenant_id: tenant.name.clone(),
            user_id,
            group_id,
        })
        .exec(&mut tenant.database)
        .await
        .expect("membership create");
    }

    async fn mk_carries(tenant: &mut Tenant, group_id: Uuid, role_id: &str) {
        toasty::create!(GroupRole {
            tenant_id: tenant.name.clone(),
            group_id,
            role_id: role_id.to_string(),
        })
        .exec(&mut tenant.database)
        .await
        .expect("group_role create");
    }

    async fn derive_env() -> (Storage, tempfile::TempDir, DeriveFixture) {
        let (storage, tmp) = group_env().await;
        let mut tenant = storage.tenant_by_id("test-tenant").expect("tenant");
        for (name, level) in [("user", 40i64), ("deployer", 50), ("guest", 20), ("scim", 60)] {
            tenant
                .role_create(&Caller::Bootstrap, name, level)
                .await
                .expect("role");
        }
        let company = mk_group(&mut tenant, "Company", None).await;
        let engineering = mk_group(&mut tenant, "Engineering", Some(company)).await;
        let backend = mk_group(&mut tenant, "Backend", Some(engineering)).await;
        let sales = mk_group(&mut tenant, "Sales", Some(company)).await;
        mk_carries(&mut tenant, company, "user").await;
        mk_carries(&mut tenant, engineering, "deployer").await;
        mk_carries(&mut tenant, backend, "guest").await;
        let alice = tenant
            .funnel_insert_user(Some("alice"), false)
            .await
            .expect("alice")
            .id;
        let bob = tenant
            .funnel_insert_user(Some("bob"), false)
            .await
            .expect("bob")
            .id;
        let carol = tenant
            .funnel_insert_user(Some("carol"), false)
            .await
            .expect("carol")
            .id;
        mk_membership(&mut tenant, alice, backend).await;
        mk_membership(&mut tenant, bob, company).await;
        mk_membership(&mut tenant, bob, backend).await;
        tenant
            .user_add_role_by_id(&Caller::Bootstrap, carol, "scim")
            .await
            .expect("carol role");
        drop(tenant);
        (
            storage,
            tmp,
            DeriveFixture {
                company,
                engineering,
                backend,
                sales,
                alice,
                bob,
                carol,
            },
        )
    }

    #[tokio::test]
    async fn derive_single_membership_path_roles() {
        let (storage, _tmp, fx) = derive_env().await;
        let mut tenant = storage.tenant_by_id("test-tenant").expect("tenant");
        let roles = tenant.effective_roles(fx.alice).await.expect("effective_roles");
        let ids: Vec<&str> = roles.iter().map(|r| r.id.as_str()).collect();
        assert_eq!(
            ids,
            vec!["deployer", "guest", "user"],
            "path roles, sorted by role id"
        );
        let detail = tenant
            .effective_roles_detail(fx.alice)
            .await
            .expect("detail");
        let deployer = detail
            .iter()
            .find(|e| e.role.id == "deployer")
            .expect("deployer present");
        assert!(
            matches!(deployer.source, RoleSource::ViaGroup(g) if g == fx.engineering),
            "deployer arrives via Engineering (ancestor of Backend)"
        );
        let guest = detail.iter().find(|e| e.role.id == "guest").expect("guest");
        assert!(matches!(guest.source, RoleSource::ViaGroup(g) if g == fx.backend));
        let user_role = detail.iter().find(|e| e.role.id == "user").expect("user");
        assert!(matches!(user_role.source, RoleSource::ViaGroup(g) if g == fx.company));
    }

    #[tokio::test]
    async fn derive_diamond_dedupes() {
        // bob: Company direct + Backend direct — Backend's path already covers Company.
        let (storage, _tmp, fx) = derive_env().await;
        let mut tenant = storage.tenant_by_id("test-tenant").expect("tenant");
        let roles = tenant.effective_roles(fx.bob).await.expect("roles");
        let ids: Vec<String> = roles.iter().map(|r| r.id.clone()).collect();
        assert_eq!(ids, vec!["deployer", "guest", "user"], "diamond union deduped");
        let groups = tenant.effective_groups(fx.bob).await.expect("groups");
        assert_eq!(groups.len(), 3, "Company, Engineering, Backend — deduped");
    }

    #[tokio::test]
    async fn derive_groupless_user_direct_only() {
        let (storage, _tmp, fx) = derive_env().await;
        let mut tenant = storage.tenant_by_id("test-tenant").expect("tenant");
        let roles = tenant.effective_roles(fx.carol).await.expect("roles");
        let ids: Vec<&str> = roles.iter().map(|r| r.id.as_str()).collect();
        assert_eq!(ids, vec!["scim"], "groupless user: direct UserRole only");
        let detail = tenant
            .effective_roles_detail(fx.carol)
            .await
            .expect("detail");
        assert!(matches!(detail[0].source, RoleSource::Direct));
        let groups = tenant.effective_groups(fx.carol).await.expect("groups");
        assert!(groups.is_empty());
    }

    #[tokio::test]
    async fn derive_dangling_group_role_contributes_nothing() {
        let (storage, _tmp, fx) = derive_env().await;
        let mut tenant = storage.tenant_by_id("test-tenant").expect("tenant");
        mk_carries(&mut tenant, fx.backend, "ghost-role").await; // no Role row exists
        let roles = tenant.effective_roles(fx.alice).await.expect("no error on dangling");
        let ids: Vec<&str> = roles.iter().map(|r| r.id.as_str()).collect();
        assert_eq!(
            ids,
            vec!["deployer", "guest", "user"],
            "dangling role id silently skipped (user.rs:640-647 posture)"
        );
    }

    #[tokio::test]
    async fn derive_group_name_paths_sorted() {
        let (storage, _tmp, fx) = derive_env().await;
        let mut tenant = storage.tenant_by_id("test-tenant").expect("tenant");
        let paths = tenant.group_name_paths(fx.alice).await.expect("paths");
        assert_eq!(paths, vec!["Company/Engineering/Backend".to_string()]);
        let bob_paths = tenant.group_name_paths(fx.bob).await.expect("bob paths");
        assert_eq!(
            bob_paths,
            vec!["Company".to_string(), "Company/Engineering/Backend".to_string()],
            "one path per direct membership, sorted lexicographically"
        );
    }

    #[tokio::test]
    async fn derive_cycle_in_walk_errors() {
        let (storage, _tmp) = group_env().await;
        let mut tenant = storage.tenant_by_id("test-tenant").expect("tenant");
        let user = tenant
            .funnel_insert_user(Some("cyc"), false)
            .await
            .expect("user")
            .id;
        let a = mk_group(&mut tenant, "A", None).await;
        let b = mk_group(&mut tenant, "B", Some(a)).await;
        mk_membership(&mut tenant, user, a).await;
        // Hand-craft A → B → A. Validation prevents this upstream; the walk
        // must still terminate with an error, never hang.
        Group::update_by_id(a)
            .parent_id(Some(b))
            .exec(&mut tenant.database)
            .await
            .expect("close cycle");
        assert!(
            tenant.effective_groups(user).await.is_err(),
            "cycle in the parent chain errors instead of hanging"
        );
    }

    // ── Task 3: tree validation (D-G4 Part 1) ──

    #[tokio::test]
    async fn validate_healthy_tree_empty() {
        let (storage, _tmp, _fx) = derive_env().await;
        let mut tenant = storage.tenant_by_id("test-tenant").expect("tenant");
        let v = tenant.validate_group_tree().await;
        assert!(v.is_empty(), "healthy fixture tree validates clean: {v:?}");
    }

    #[tokio::test]
    async fn validate_ceiling_flags_admin_and_root() {
        let (storage, _tmp) = group_env().await;
        let mut tenant = storage.tenant_by_id("test-tenant").expect("tenant");
        for (name, level) in [("admin", 80i64), ("root", 100), ("scim", 60), ("helper", 30)] {
            tenant
                .role_create(&Caller::Bootstrap, name, level)
                .await
                .expect("role");
        }
        let g_admin = mk_group(&mut tenant, "G-Admin", None).await;
        let g_root = mk_group(&mut tenant, "G-Root", None).await;
        let g_ok = mk_group(&mut tenant, "G-Ok", None).await;
        mk_carries(&mut tenant, g_admin, "admin").await;
        mk_carries(&mut tenant, g_root, "root").await;
        mk_carries(&mut tenant, g_ok, "scim").await;
        mk_carries(&mut tenant, g_ok, "helper").await;
        let v = tenant.validate_group_tree().await;
        let mut ceiling_roles: Vec<String> = v
            .iter()
            .filter(|x| x.kind == ViolationKind::Ceiling)
            .filter_map(|x| x.role.clone())
            .collect();
        ceiling_roles.sort();
        assert_eq!(
            ceiling_roles,
            vec!["admin".to_string(), "root".to_string()],
            "admin(80) and root(100) flagged; scim(60)/helper(30) pass the ceiling"
        );
        assert!(
            v.iter().all(|x| x.kind == ViolationKind::Ceiling),
            "no shape violations in this fixture: {v:?}"
        );
    }

    #[tokio::test]
    async fn validate_ceiling_is_caller_blind() {
        // Rows planted directly via toasty — no role_create gate, no caller
        // anywhere in scope — are still flagged: the ceiling is a property of
        // the tree, not of who built it.
        let (storage, _tmp) = group_env().await;
        let mut tenant = storage.tenant_by_id("test-tenant").expect("tenant");
        toasty::create!(Role {
            tenant_id: tenant.name.clone(),
            id: "topper".to_string(),
            level: 90,
            builtin: false,
        })
        .exec(&mut tenant.database)
        .await
        .expect("role row");
        let g = mk_group(&mut tenant, "Planted", None).await;
        mk_carries(&mut tenant, g, "topper").await;
        let v = tenant.validate_group_tree().await;
        assert_eq!(v.len(), 1, "planted 90-level carry flagged: {v:?}");
        assert_eq!(v[0].kind, ViolationKind::Ceiling);
        assert_eq!(v[0].role.as_deref(), Some("topper"));
    }

    #[tokio::test]
    async fn validate_dangling_parent_flagged() {
        let (storage, _tmp) = group_env().await;
        let mut tenant = storage.tenant_by_id("test-tenant").expect("tenant");
        let orphan_parent = Uuid::new_v4();
        toasty::create!(Group {
            tenant_id: tenant.name.clone(),
            name: "Orphaned".to_string(),
            parent_id: Some(orphan_parent),
        })
        .exec(&mut tenant.database)
        .await
        .expect("group");
        let v = tenant.validate_group_tree().await;
        assert_eq!(v.len(), 1, "one violation: {v:?}");
        assert_eq!(v[0].kind, ViolationKind::DanglingParent);
    }

    #[tokio::test]
    async fn validate_cycle_flagged() {
        let (storage, _tmp) = group_env().await;
        let mut tenant = storage.tenant_by_id("test-tenant").expect("tenant");
        let a = mk_group(&mut tenant, "A", None).await;
        let b = mk_group(&mut tenant, "B", Some(a)).await;
        Group::update_by_id(a)
            .parent_id(Some(b))
            .exec(&mut tenant.database)
            .await
            .expect("close cycle");
        let v = tenant.validate_group_tree().await;
        assert_eq!(
            v.len(),
            1,
            "exactly one Cycle violation for the A↔B ring: {v:?}"
        );
        assert_eq!(v[0].kind, ViolationKind::Cycle);
    }

    // ── Task 5: structure write core (D-G4 Part 1, D-G5) ──

    /// Env WITH an encryption key + (per-test) seeded targets — the write core
    /// fans events out to targets, so its tests need `ScimTarget` rows.
    async fn group_prov_env() -> (Storage, tempfile::TempDir) {
        let _ = crate::crypto::setup_encryption_key(&"0".repeat(64));
        let tmp = tempfile::tempdir().expect("tempdir");
        let storage = Storage::init(tmp.path()).await.expect("storage init");
        storage.new_tenant("test-tenant").await.expect("tenant");
        (storage, tmp)
    }

    async fn seed_group_target(tenant: &mut Tenant, name: &str) -> Uuid {
        toasty::create!(ScimTarget {
            tenant_id: tenant.name.clone(),
            name: name.to_string(),
            base_url: format!("https://{name}.test"),
            auth_secret: crate::crypto::encrypt_secret("secret").expect("encrypt"),
            enabled: true,
            paused: false,
            consecutive_failures: 0,
            last_error: None,
            last_sync_at: None,
        })
        .exec(&mut tenant.database)
        .await
        .expect("target")
        .id
    }

    async fn group_outbox(tenant: &mut Tenant) -> Vec<ScimGroupOutboxEvent> {
        let mut rows: Vec<ScimGroupOutboxEvent> = ScimGroupOutboxEvent::filter(
            ScimGroupOutboxEvent::fields().tenant_id().eq(tenant.name.clone()),
        )
        .exec(&mut tenant.database)
        .await
        .unwrap_or_default();
        rows.sort_by_key(|e| e.id);
        rows
    }

    /// (op, group_id, user_id) triples — the assertion shape for event sets.
    fn event_triples(evs: &[ScimGroupOutboxEvent]) -> Vec<(String, Uuid, Option<Uuid>)> {
        evs.iter()
            .map(|e| (e.op.clone(), e.group_id, e.user_id))
            .collect()
    }

    #[tokio::test]
    async fn group_create_names_unique_per_tenant() {
        let (storage, _tmp) = group_env().await;
        let mut tenant = storage.tenant_by_id("test-tenant").expect("tenant");
        let caller = Caller::Bootstrap;
        tenant
            .group_create(&caller, "Eng", None)
            .await
            .expect("first create");
        let err = tenant
            .group_create(&caller, "Eng", None)
            .await
            .unwrap_err();
        assert!(
            matches!(
                err.downcast_ref::<AdminError>(),
                Some(AdminError::Conflict(_))
            ),
            "duplicate name must be a Conflict, got: {err}"
        );
    }

    #[tokio::test]
    async fn group_create_under_parent_sets_parent_id() {
        let (storage, _tmp) = group_env().await;
        let mut tenant = storage.tenant_by_id("test-tenant").expect("tenant");
        let caller = Caller::Bootstrap;
        let parent = tenant
            .group_create(&caller, "Company", None)
            .await
            .expect("parent");
        let child = tenant
            .group_create(&caller, "Engineering", Some(parent.id))
            .await
            .expect("child");
        assert_eq!(child.parent_id, Some(parent.id));
        assert_eq!(child.tenant_id, tenant.name);
    }

    #[tokio::test]
    async fn group_create_missing_parent_errors() {
        let (storage, _tmp) = group_env().await;
        let mut tenant = storage.tenant_by_id("test-tenant").expect("tenant");
        let caller = Caller::Bootstrap;
        tenant
            .group_create(&caller, "Orphan", Some(Uuid::new_v4()))
            .await
            .expect_err("missing parent must fail");
    }

    #[tokio::test]
    async fn group_move_rejects_cycle() {
        let (storage, _tmp) = group_env().await;
        let mut tenant = storage.tenant_by_id("test-tenant").expect("tenant");
        let caller = Caller::Bootstrap;
        let company = tenant
            .group_create(&caller, "Company", None)
            .await
            .expect("company");
        let engineering = tenant
            .group_create(&caller, "Engineering", Some(company.id))
            .await
            .expect("engineering");
        let backend = tenant
            .group_create(&caller, "Backend", Some(engineering.id))
            .await
            .expect("backend");
        let err = tenant
            .group_move(&caller, company.id, Some(backend.id))
            .await
            .unwrap_err();
        assert!(
            matches!(err.downcast_ref::<AdminError>(), Some(AdminError::Forbidden)),
            "cycle must be Forbidden, got: {err}"
        );
        let c = Group::get_by_id(&mut tenant.database, &company.id)
            .await
            .expect("re-read");
        assert_eq!(c.parent_id, None, "rejected move changes no rows");
        // self-move is the degenerate cycle
        let err2 = tenant
            .group_move(&caller, company.id, Some(company.id))
            .await
            .unwrap_err();
        assert!(matches!(
            err2.downcast_ref::<AdminError>(),
            Some(AdminError::Forbidden)
        ));
    }

    #[tokio::test]
    async fn group_move_orphans_to_root_when_parent_none() {
        let (storage, _tmp) = group_env().await;
        let mut tenant = storage.tenant_by_id("test-tenant").expect("tenant");
        let caller = Caller::Bootstrap;
        let company = tenant
            .group_create(&caller, "Company", None)
            .await
            .expect("company");
        let backend = tenant
            .group_create(&caller, "Backend", Some(company.id))
            .await
            .expect("backend");
        tenant
            .group_move(&caller, backend.id, None)
            .await
            .expect("orphan to root");
        let b = Group::get_by_id(&mut tenant.database, &backend.id)
            .await
            .expect("re-read");
        assert_eq!(b.parent_id, None);
    }

    /// REVIEW-FOCUS #3: moving a subtree moves the FLATTENED target coverage —
    /// gained ancestors get member_add, lost ancestors member_remove, unchanged
    /// coverage gets nothing.
    #[tokio::test]
    async fn move_emits_coverage_diff_events() {
        let (storage, _tmp) = group_prov_env().await;
        let mut tenant = storage.tenant_by_id("test-tenant").expect("tenant");
        seed_group_target(&mut tenant, "t1").await;
        let caller = Caller::Bootstrap;
        let company = tenant
            .group_create(&caller, "Company", None)
            .await
            .expect("company");
        let engineering = tenant
            .group_create(&caller, "Engineering", Some(company.id))
            .await
            .expect("engineering");
        let backend = tenant
            .group_create(&caller, "Backend", Some(engineering.id))
            .await
            .expect("backend");
        let sales = tenant
            .group_create(&caller, "Sales", Some(company.id))
            .await
            .expect("sales");
        let alice = tenant
            .funnel_insert_user(Some("alice"), false)
            .await
            .expect("alice")
            .id;
        mk_membership(&mut tenant, alice, backend.id).await;

        tenant
            .group_move(&caller, backend.id, Some(sales.id))
            .await
            .expect("move");

        let evs = group_outbox(&mut tenant).await;
        let triples = event_triples(&evs);
        assert!(
            triples.contains(&("member_add".to_string(), sales.id, Some(alice))),
            "alice gains Sales coverage: {triples:?}"
        );
        assert!(
            triples.contains(&("member_remove".to_string(), engineering.id, Some(alice))),
            "alice loses Engineering coverage: {triples:?}"
        );
        assert!(
            !triples.iter().any(|(_, g, _)| *g == company.id),
            "Company coverage unchanged — no event for it: {triples:?}"
        );
        assert_eq!(evs.len(), 2, "exactly the diff, one target: {triples:?}");
    }

    #[tokio::test]
    async fn group_delete_cascades_and_emits() {
        let (storage, _tmp) = group_prov_env().await;
        let mut tenant = storage.tenant_by_id("test-tenant").expect("tenant");
        seed_group_target(&mut tenant, "t1").await;
        let caller = Caller::Bootstrap;
        let company = tenant
            .group_create(&caller, "Company", None)
            .await
            .expect("company");
        let engineering = tenant
            .group_create(&caller, "Engineering", Some(company.id))
            .await
            .expect("engineering");
        let backend = tenant
            .group_create(&caller, "Backend", Some(engineering.id))
            .await
            .expect("backend");
        tenant
            .role_create(&Caller::Bootstrap, "deployer", 50)
            .await
            .expect("role");
        mk_carries(&mut tenant, engineering.id, "deployer").await;
        let alice = tenant
            .funnel_insert_user(Some("alice"), false)
            .await
            .expect("alice")
            .id;
        let bob = tenant
            .funnel_insert_user(Some("bob"), false)
            .await
            .expect("bob")
            .id;
        mk_membership(&mut tenant, alice, backend.id).await; // member of a DESCENDANT
        mk_membership(&mut tenant, bob, engineering.id).await; // DIRECT member

        tenant
            .group_delete(&caller, engineering.id)
            .await
            .expect("delete");

        // ── janux-side cascade ──
        assert!(
            Group::get_by_id(&mut tenant.database, &engineering.id)
                .await
                .is_err(),
            "group row gone"
        );
        let b = Group::get_by_id(&mut tenant.database, &backend.id)
            .await
            .expect("backend survives");
        assert_eq!(b.parent_id, None, "child orphaned to root");
        let eng_members: Vec<UserGroup> = UserGroup::filter(
            UserGroup::fields()
                .tenant_id()
                .eq(&tenant.name)
                .and(UserGroup::fields().group_id().eq(engineering.id)),
        )
        .exec(&mut tenant.database)
        .await
        .unwrap_or_default();
        assert!(eng_members.is_empty(), "user_group rows cascaded");
        let tenant_name = tenant.name.clone();
        assert!(
            UserGroup::get_by_tenant_id_and_user_id_and_group_id(
                &mut tenant.database,
                &tenant_name,
                &alice,
                &backend.id
            )
            .await
            .is_ok(),
            "surviving membership untouched"
        );
        let eng_roles: Vec<GroupRole> = GroupRole::filter(
            GroupRole::fields()
                .tenant_id()
                .eq(&tenant.name)
                .and(GroupRole::fields().group_id().eq(engineering.id)),
        )
        .exec(&mut tenant.database)
        .await
        .unwrap_or_default();
        assert!(eng_roles.is_empty(), "group_role rows cascaded");

        // ── target-side intent (D-G5): group_delete + lost-coverage removes ──
        let evs = group_outbox(&mut tenant).await;
        let triples = event_triples(&evs);
        assert!(
            triples.contains(&("group_delete".to_string(), engineering.id, None)),
            "group_delete event per target: {triples:?}"
        );
        // alice: before {Backend, Engineering, Company} → after {Backend}
        assert!(
            triples.contains(&("member_remove".to_string(), engineering.id, Some(alice))),
            "alice loses Engineering: {triples:?}"
        );
        assert!(
            triples.contains(&("member_remove".to_string(), company.id, Some(alice))),
            "alice loses Company (Backend orphaned): {triples:?}"
        );
        assert!(
            !triples.iter().any(|(_, g, _)| *g == backend.id),
            "Backend coverage retained: {triples:?}"
        );
        // bob: direct member — before {Engineering, Company} → after {}
        assert!(
            triples.contains(&("member_remove".to_string(), engineering.id, Some(bob))),
            "bob loses Engineering: {triples:?}"
        );
        assert!(
            triples.contains(&("member_remove".to_string(), company.id, Some(bob))),
            "bob loses Company: {triples:?}"
        );
    }

    /// G5 pin: every op leaves row-change ⇔ events-exist; the no-event ops
    /// (create/rename) leave no events at all.
    #[tokio::test]
    async fn group_ops_commit_with_events() {
        let (storage, _tmp) = group_prov_env().await;
        let mut tenant = storage.tenant_by_id("test-tenant").expect("tenant");
        seed_group_target(&mut tenant, "t1").await;
        let caller = Caller::Bootstrap;
        let company = tenant
            .group_create(&caller, "Company", None)
            .await
            .expect("create");
        assert!(
            group_outbox(&mut tenant).await.is_empty(),
            "create emits nothing (target group appears with its first member)"
        );
        tenant
            .group_rename(&caller, company.id, "Corp")
            .await
            .expect("rename");
        let c = Group::get_by_id(&mut tenant.database, &company.id)
            .await
            .expect("re-read");
        assert_eq!(c.name, "Corp");
        assert!(
            group_outbox(&mut tenant).await.is_empty(),
            "rename emits nothing (E6: matching is by externalId)"
        );
        let backend = tenant
            .group_create(&caller, "Backend", Some(company.id))
            .await
            .expect("backend");
        let sales = tenant
            .group_create(&caller, "Sales", Some(company.id))
            .await
            .expect("sales");
        let alice = tenant
            .funnel_insert_user(Some("alice"), false)
            .await
            .expect("alice")
            .id;
        mk_membership(&mut tenant, alice, backend.id).await;
        tenant
            .group_move(&caller, backend.id, Some(sales.id))
            .await
            .expect("move");
        let b = Group::get_by_id(&mut tenant.database, &backend.id)
            .await
            .expect("re-read");
        assert_eq!(b.parent_id, Some(sales.id), "row change landed");
        assert!(
            !group_outbox(&mut tenant).await.is_empty(),
            "…and its events exist in the same commit (G5)"
        );
        tenant
            .group_delete(&caller, backend.id)
            .await
            .expect("delete");
        assert!(Group::get_by_id(&mut tenant.database, &backend.id)
            .await
            .is_err());
        assert!(
            group_outbox(&mut tenant)
                .await
                .iter()
                .any(|e| e.op == "group_delete"),
            "delete's group_delete event exists (G5)"
        );
    }

    // ── Task 6: join/leave with the Part-2 batch gate (D-G4 Part 2) ──

    /// A session caller holding exactly `roles` (levels resolve against the
    /// live Role table, as `effective_level` does). Pattern: seed.rs:3017.
    fn jwt_caller(roles: &[&str]) -> Caller {
        Caller::Jwt(JwtData {
            roles: roles.iter().map(|s| s.to_string()).collect(),
            ..Default::default()
        })
    }

    async fn seed_roles(tenant: &mut Tenant, names: &[(&str, i64)]) {
        for (name, level) in names {
            tenant
                .role_create(&Caller::Bootstrap, name, *level)
                .await
                .expect("role");
        }
    }

    async fn membership_exists(tenant: &mut Tenant, user_id: Uuid, group_id: Uuid) -> bool {
        let tenant_name = tenant.name.clone();
        UserGroup::get_by_tenant_id_and_user_id_and_group_id(
            &mut tenant.database,
            &tenant_name,
            &user_id,
            &group_id,
        )
        .await
        .is_ok()
    }

    #[tokio::test]
    async fn join_inserts_membership_and_emits_new_coverage() {
        let (storage, _tmp) = group_prov_env().await;
        let mut tenant = storage.tenant_by_id("test-tenant").expect("tenant");
        seed_group_target(&mut tenant, "t1").await;
        let caller = Caller::Bootstrap;
        let company = tenant.group_create(&caller, "Company", None).await.expect("company");
        let engineering =
            tenant.group_create(&caller, "Engineering", Some(company.id)).await.expect("eng");
        let backend = tenant.group_create(&caller, "Backend", Some(engineering.id)).await.expect("backend");
        let alice = tenant.funnel_insert_user(Some("alice"), false).await.expect("alice").id;

        tenant.group_join(&caller, alice, backend.id).await.expect("join");

        let evs = group_outbox(&mut tenant).await;
        let triples = event_triples(&evs);
        for g in [backend.id, engineering.id, company.id] {
            assert!(
                triples.contains(&("member_add".to_string(), g, Some(alice))),
                "member_add for newly-covered group {g}: {triples:?}"
            );
        }
        assert_eq!(evs.len(), 3, "exactly the three newly-covered groups: {triples:?}");
        assert!(membership_exists(&mut tenant, alice, backend.id).await);
    }

    #[tokio::test]
    async fn join_skips_already_covered_groups() {
        let (storage, _tmp) = group_prov_env().await;
        let mut tenant = storage.tenant_by_id("test-tenant").expect("tenant");
        seed_group_target(&mut tenant, "t1").await;
        let caller = Caller::Bootstrap;
        let company = tenant.group_create(&caller, "Company", None).await.expect("company");
        let engineering =
            tenant.group_create(&caller, "Engineering", Some(company.id)).await.expect("eng");
        let backend = tenant.group_create(&caller, "Backend", Some(engineering.id)).await.expect("backend");
        let bob = tenant.funnel_insert_user(Some("bob"), false).await.expect("bob").id;
        mk_membership(&mut tenant, bob, company.id).await;

        tenant.group_join(&caller, bob, backend.id).await.expect("join");

        let evs = group_outbox(&mut tenant).await;
        let triples = event_triples(&evs);
        assert!(triples.contains(&("member_add".to_string(), backend.id, Some(bob))), "{triples:?}");
        assert!(triples.contains(&("member_add".to_string(), engineering.id, Some(bob))), "{triples:?}");
        assert!(
            !triples.iter().any(|(_, g, _)| *g == company.id),
            "Company already covered — no event: {triples:?}"
        );
        assert_eq!(evs.len(), 2, "{triples:?}");
    }

    #[tokio::test]
    async fn join_gates_strict_whole_operation() {
        let (storage, _tmp) = group_prov_env().await;
        let mut tenant = storage.tenant_by_id("test-tenant").expect("tenant");
        seed_group_target(&mut tenant, "t1").await;
        let boot = Caller::Bootstrap;
        let company = tenant.group_create(&boot, "Company", None).await.expect("company");
        let engineering =
            tenant.group_create(&boot, "Engineering", Some(company.id)).await.expect("eng");
        let backend = tenant.group_create(&boot, "Backend", Some(engineering.id)).await.expect("backend");
        seed_roles(&mut tenant, &[("user", 40), ("deployer", 50)]).await;
        mk_carries(&mut tenant, engineering.id, "deployer").await;
        let alice = tenant.funnel_insert_user(Some("alice"), false).await.expect("alice").id;

        let err = tenant
            .group_join(&jwt_caller(&["user"]), alice, backend.id)
            .await
            .unwrap_err();
        assert!(
            matches!(err.downcast_ref::<AdminError>(), Some(AdminError::Forbidden)),
            "40 caller vs 50-role path → Forbidden, got: {err}"
        );
        assert!(!membership_exists(&mut tenant, alice, backend.id).await, "no membership row");
        assert!(group_outbox(&mut tenant).await.is_empty(), "no events");
    }

    #[tokio::test]
    async fn join_redundancy_does_not_soften() {
        let (storage, _tmp) = group_prov_env().await;
        let mut tenant = storage.tenant_by_id("test-tenant").expect("tenant");
        seed_group_target(&mut tenant, "t1").await;
        let boot = Caller::Bootstrap;
        let company = tenant.group_create(&boot, "Company", None).await.expect("company");
        let engineering =
            tenant.group_create(&boot, "Engineering", Some(company.id)).await.expect("eng");
        let backend = tenant.group_create(&boot, "Backend", Some(engineering.id)).await.expect("backend");
        seed_roles(&mut tenant, &[("user", 40), ("deployer", 50)]).await;
        mk_carries(&mut tenant, engineering.id, "deployer").await;
        let alice = tenant.funnel_insert_user(Some("alice"), false).await.expect("alice").id;
        // alice ALREADY holds deployer directly — the batch still asserts it.
        tenant
            .user_add_role_by_id(&boot, alice, "deployer")
            .await
            .expect("direct grant");

        let err = tenant
            .group_join(&jwt_caller(&["user"]), alice, backend.id)
            .await
            .unwrap_err();
        assert!(
            matches!(err.downcast_ref::<AdminError>(), Some(AdminError::Forbidden)),
            "redundancy must not soften the batch, got: {err}"
        );
        assert!(!membership_exists(&mut tenant, alice, backend.id).await);
        assert!(group_outbox(&mut tenant).await.is_empty());
    }

    #[tokio::test]
    async fn join_idempotent_noop() {
        let (storage, _tmp) = group_prov_env().await;
        let mut tenant = storage.tenant_by_id("test-tenant").expect("tenant");
        seed_group_target(&mut tenant, "t1").await;
        let boot = Caller::Bootstrap;
        let backend = tenant.group_create(&boot, "Backend", None).await.expect("backend");
        let alice = tenant.funnel_insert_user(Some("alice"), false).await.expect("alice").id;
        mk_membership(&mut tenant, alice, backend.id).await;
        // Second join: Ok, nothing written, nothing emitted.
        tenant.group_join(&boot, alice, backend.id).await.expect("re-join is a no-op");
        assert!(group_outbox(&mut tenant).await.is_empty());
    }

    #[tokio::test]
    async fn leave_strips_lost_roles_and_emits() {
        let (storage, _tmp) = group_prov_env().await;
        let mut tenant = storage.tenant_by_id("test-tenant").expect("tenant");
        seed_group_target(&mut tenant, "t1").await;
        let boot = Caller::Bootstrap;
        let company = tenant.group_create(&boot, "Company", None).await.expect("company");
        let engineering =
            tenant.group_create(&boot, "Engineering", Some(company.id)).await.expect("eng");
        let backend = tenant.group_create(&boot, "Backend", Some(engineering.id)).await.expect("backend");
        seed_roles(&mut tenant, &[("admin", 80), ("deployer", 50)]).await;
        mk_carries(&mut tenant, engineering.id, "deployer").await;
        let alice = tenant.funnel_insert_user(Some("alice"), false).await.expect("alice").id;
        mk_membership(&mut tenant, alice, backend.id).await;
        mk_membership(&mut tenant, alice, company.id).await; // direct Company coverage survives

        tenant
            .group_leave(&jwt_caller(&["admin"]), alice, backend.id)
            .await
            .expect("admin outranks everything on the path");

        let evs = group_outbox(&mut tenant).await;
        let triples = event_triples(&evs);
        assert!(triples.contains(&("member_remove".to_string(), backend.id, Some(alice))), "{triples:?}");
        assert!(triples.contains(&("member_remove".to_string(), engineering.id, Some(alice))), "{triples:?}");
        assert!(
            !triples.iter().any(|(_, g, _)| *g == company.id),
            "Company coverage retained via direct membership — no event: {triples:?}"
        );
        assert!(!membership_exists(&mut tenant, alice, backend.id).await, "membership row gone");
        assert!(membership_exists(&mut tenant, alice, company.id).await, "direct membership untouched");
    }

    #[tokio::test]
    async fn leave_noop_when_role_retained_via_other_group() {
        let (storage, _tmp) = group_prov_env().await;
        let mut tenant = storage.tenant_by_id("test-tenant").expect("tenant");
        seed_group_target(&mut tenant, "t1").await;
        let boot = Caller::Bootstrap;
        let company = tenant.group_create(&boot, "Company", None).await.expect("company");
        let backend = tenant.group_create(&boot, "Backend", Some(company.id)).await.expect("backend");
        let sales = tenant.group_create(&boot, "Sales", Some(company.id)).await.expect("sales");
        seed_roles(&mut tenant, &[("user", 40), ("deployer", 50)]).await;
        // deployer rides BOTH paths — leaving Backend retains it via Sales.
        mk_carries(&mut tenant, backend.id, "deployer").await;
        mk_carries(&mut tenant, sales.id, "deployer").await;
        let alice = tenant.funnel_insert_user(Some("alice"), false).await.expect("alice").id;
        mk_membership(&mut tenant, alice, backend.id).await;
        mk_membership(&mut tenant, alice, sales.id).await;

        // A 40-caller leaves Backend: lost roles = ∅ → vacuously allowed.
        tenant
            .group_leave(&jwt_caller(&["user"]), alice, backend.id)
            .await
            .expect("no role lost — vacuous allow");

        let evs = group_outbox(&mut tenant).await;
        let triples = event_triples(&evs);
        assert!(
            triples.contains(&("member_remove".to_string(), backend.id, Some(alice))),
            "flatten consistency: coverage of Backend itself is lost: {triples:?}"
        );
        assert!(
            !triples.iter().any(|(_, g, _)| *g == sales.id || *g == company.id),
            "Sales/Company coverage retained: {triples:?}"
        );
    }

    #[tokio::test]
    async fn leave_gates_r2_batch() {
        let (storage, _tmp) = group_prov_env().await;
        let mut tenant = storage.tenant_by_id("test-tenant").expect("tenant");
        seed_group_target(&mut tenant, "t1").await;
        let boot = Caller::Bootstrap;
        let backend = tenant.group_create(&boot, "Backend", None).await.expect("backend");
        seed_roles(&mut tenant, &[("user", 40), ("deployer", 50)]).await;
        mk_carries(&mut tenant, backend.id, "deployer").await;
        let alice = tenant.funnel_insert_user(Some("alice"), false).await.expect("alice").id;
        mk_membership(&mut tenant, alice, backend.id).await;

        let err = tenant
            .group_leave(&jwt_caller(&["user"]), alice, backend.id)
            .await
            .unwrap_err();
        assert!(
            matches!(err.downcast_ref::<AdminError>(), Some(AdminError::Forbidden)),
            "cannot strip a role you couldn't grant, got: {err}"
        );
        assert!(membership_exists(&mut tenant, alice, backend.id).await, "membership intact");
        assert!(group_outbox(&mut tenant).await.is_empty(), "no events");
    }

    #[tokio::test]
    async fn join_leave_foreign_target_refused() {
        let (storage, _tmp) = group_prov_env().await;
        storage.new_tenant("other-tenant").await.expect("other tenant");
        let mut tenant = storage.tenant_by_id("test-tenant").expect("tenant");
        let boot = Caller::Bootstrap;
        let backend = tenant.group_create(&boot, "Backend", None).await.expect("backend");
        let alice = tenant.funnel_insert_user(Some("alice"), false).await.expect("alice").id;
        let mut other = storage.tenant_by_id("other-tenant").expect("other");
        let foreign_group = other.group_create(&boot, "Foreign", None).await.expect("foreign");
        let foreign_user = other.funnel_insert_user(Some("x"), false).await.expect("x").id;

        // Foreign user into this tenant's group; this user into a foreign group.
        assert!(tenant.group_join(&boot, foreign_user, backend.id).await.is_err());
        assert!(tenant.group_join(&boot, alice, foreign_group.id).await.is_err());
        assert!(tenant.group_leave(&boot, foreign_user, backend.id).await.is_err());
        assert!(tenant.group_leave(&boot, alice, foreign_group.id).await.is_err());
        assert!(group_outbox(&mut tenant).await.is_empty());
    }

    // ── Task 7: role binding + role_delete cascade (D-G2, D-G7) ──

    #[tokio::test]
    async fn role_add_carries_role_into_derive() {
        let (storage, _tmp) = group_env().await;
        let mut tenant = storage.tenant_by_id("test-tenant").expect("tenant");
        let boot = Caller::Bootstrap;
        let company = tenant.group_create(&boot, "Company", None).await.expect("company");
        let engineering =
            tenant.group_create(&boot, "Engineering", Some(company.id)).await.expect("eng");
        let backend = tenant.group_create(&boot, "Backend", Some(engineering.id)).await.expect("backend");
        seed_roles(&mut tenant, &[("deployer", 50)]).await;
        let alice = tenant.funnel_insert_user(Some("alice"), false).await.expect("alice").id;
        mk_membership(&mut tenant, alice, backend.id).await;

        tenant
            .group_role_add(&boot, engineering.id, "deployer")
            .await
            .expect("attach");

        let roles = tenant.effective_roles(alice).await.expect("derive");
        let ids: Vec<&str> = roles.iter().map(|r| r.id.as_str()).collect();
        assert_eq!(ids, vec!["deployer"], "role flows UP to effective members");
        let detail = tenant.effective_roles_detail(alice).await.expect("detail");
        assert!(
            matches!(detail[0].source, RoleSource::ViaGroup(g) if g == engineering.id),
            "provenance names the carrying group"
        );
    }

    #[tokio::test]
    async fn role_add_ceiling_rejects_admin_and_root() {
        let (storage, _tmp) = group_env().await;
        let mut tenant = storage.tenant_by_id("test-tenant").expect("tenant");
        let boot = Caller::Bootstrap;
        let backend = tenant.group_create(&boot, "Backend", None).await.expect("backend");
        seed_roles(&mut tenant, &[("admin", 80), ("root", 100), ("deployer", 50)]).await;

        for role in ["admin", "root"] {
            let err = tenant
                .group_role_add(&jwt_caller(&["admin"]), backend.id, role)
                .await
                .unwrap_err();
            assert!(
                matches!(err.downcast_ref::<AdminError>(), Some(AdminError::Forbidden)),
                "level-{role} carry must be Forbidden, got: {err}"
            );
        }
        // Below the ceiling passes — and the tree stays valid.
        tenant
            .group_role_add(&boot, backend.id, "deployer")
            .await
            .expect("50 < 80 passes");
        assert!(tenant.validate_group_tree().await.is_empty());
    }

    #[tokio::test]
    async fn role_add_ceiling_rejects_bootstrap_too() {
        // UNCONDITIONAL (D-G4 Part 1): the seed path cannot put the admin
        // tier on a group either — the ceiling is a property of the tree.
        let (storage, _tmp) = group_env().await;
        let mut tenant = storage.tenant_by_id("test-tenant").expect("tenant");
        let boot = Caller::Bootstrap;
        let backend = tenant.group_create(&boot, "Backend", None).await.expect("backend");
        seed_roles(&mut tenant, &[("admin", 80)]).await;
        let err = tenant
            .group_role_add(&boot, backend.id, "admin")
            .await
            .unwrap_err();
        assert!(matches!(
            err.downcast_ref::<AdminError>(),
            Some(AdminError::Forbidden)
        ));
        let tenant_name = tenant.name.clone();
        let rows: Vec<GroupRole> = GroupRole::filter(GroupRole::fields().tenant_id().eq(tenant_name))
            .exec(&mut tenant.database)
            .await
            .unwrap_or_default();
        assert!(rows.is_empty(), "nothing was written");
    }

    #[tokio::test]
    async fn role_add_unknown_role_errors() {
        // Posture of user_add_role (user.rs:800-820): naming an unknown role
        // fails instead of silently inventing an empty one.
        let (storage, _tmp) = group_env().await;
        let mut tenant = storage.tenant_by_id("test-tenant").expect("tenant");
        let boot = Caller::Bootstrap;
        let backend = tenant.group_create(&boot, "Backend", None).await.expect("backend");
        tenant
            .group_role_add(&boot, backend.id, "ghost")
            .await
            .expect_err("unknown role must fail");
    }

    #[tokio::test]
    async fn role_add_duplicate_conflicts() {
        let (storage, _tmp) = group_env().await;
        let mut tenant = storage.tenant_by_id("test-tenant").expect("tenant");
        let boot = Caller::Bootstrap;
        let backend = tenant.group_create(&boot, "Backend", None).await.expect("backend");
        seed_roles(&mut tenant, &[("deployer", 50)]).await;
        tenant
            .group_role_add(&boot, backend.id, "deployer")
            .await
            .expect("first attach");
        let err = tenant
            .group_role_add(&boot, backend.id, "deployer")
            .await
            .unwrap_err();
        assert!(
            matches!(err.downcast_ref::<AdminError>(), Some(AdminError::Conflict(_))),
            "duplicate attach must Conflict, got: {err}"
        );
    }

    #[tokio::test]
    async fn role_remove_idempotent_noop() {
        let (storage, _tmp) = group_env().await;
        let mut tenant = storage.tenant_by_id("test-tenant").expect("tenant");
        let boot = Caller::Bootstrap;
        let backend = tenant.group_create(&boot, "Backend", None).await.expect("backend");
        seed_roles(&mut tenant, &[("deployer", 50)]).await;
        // Never attached: removal is Ok.
        tenant
            .group_role_remove(&boot, backend.id, "deployer")
            .await
            .expect("no-op remove");
        // Attach, remove, verify gone, remove again.
        tenant
            .group_role_add(&boot, backend.id, "deployer")
            .await
            .expect("attach");
        tenant
            .group_role_remove(&boot, backend.id, "deployer")
            .await
            .expect("remove");
        let tenant_name = tenant.name.clone();
        let rows: Vec<GroupRole> = GroupRole::filter(
            GroupRole::fields()
                .tenant_id()
                .eq(tenant_name)
                .and(GroupRole::fields().group_id().eq(backend.id)),
        )
        .exec(&mut tenant.database)
        .await
        .unwrap_or_default();
        assert!(rows.is_empty(), "binding gone");
        tenant
            .group_role_remove(&boot, backend.id, "deployer")
            .await
            .expect("idempotent");
    }

    /// REVIEW-FOCUS #4 (G-154 regression pin): a dangling GroupRole
    /// resurrects at the NEW level when a same-named role is re-created —
    /// a silent mass role-delta (D-G7). Bindings must die with the role.
    /// (role.rs has no test module; this lives with the group fixtures.)
    #[tokio::test]
    async fn role_delete_cascades_group_role_no_resurrection() {
        let (storage, _tmp) = group_env().await;
        let mut tenant = storage.tenant_by_id("test-tenant").expect("tenant");
        let boot = Caller::Bootstrap;
        let backend = tenant.group_create(&boot, "Backend", None).await.expect("backend");
        seed_roles(&mut tenant, &[("helper", 30)]).await;
        mk_carries(&mut tenant, backend.id, "helper").await;
        let alice = tenant.funnel_insert_user(Some("alice"), false).await.expect("alice").id;
        mk_membership(&mut tenant, alice, backend.id).await;
        // Sanity: the role flows.
        let before: Vec<String> = tenant
            .effective_roles(alice)
            .await
            .expect("derive")
            .iter()
            .map(|r| r.id.clone())
            .collect();
        assert_eq!(before, vec!["helper".to_string()]);

        tenant.role_delete(&boot, "helper").await.expect("role_delete");

        let tenant_name = tenant.name.clone();
        let rows: Vec<GroupRole> = GroupRole::filter(GroupRole::fields().tenant_id().eq(tenant_name))
            .exec(&mut tenant.database)
            .await
            .unwrap_or_default();
        assert!(rows.is_empty(), "group_role rows cascaded with the role");

        // Re-create at a DIFFERENT level: no silent re-bind.
        tenant.role_create(&boot, "helper", 39).await.expect("re-create");
        assert!(
            tenant.validate_group_tree().await.is_empty(),
            "tree validates clean after re-creation"
        );
        let roles = tenant.effective_roles(alice).await.expect("derive after");
        assert!(roles.is_empty(), "the group carries NOTHING at the new level");
    }

    // ── Task 9: consumption reroutes + JWT `groups` claim (D-G2, D-G3) ──

    const JWT_DOMAIN: &str = "localhost";
    const JWT_ISSUER: &str = "http://localhost";

    // Revocation-store fixture — house pattern: every module that touches the
    // shared store carries its own copy (db.rs:2433-2455).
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

    /// Mint/refresh env: tenant + domain + signing key + revocation store +
    /// encryption key (the db.rs `refresh_test_env` pattern).
    async fn jwt_env() -> (Storage, tempfile::TempDir) {
        init_revocation_store().await;
        let _ = crate::crypto::setup_encryption_key(&"0".repeat(64));
        let tmp = tempfile::tempdir().expect("tempdir");
        let storage = Storage::init(tmp.path()).await.expect("storage init");
        storage.new_tenant("test-tenant").await.expect("tenant");
        storage
            .add_domain(JWT_DOMAIN, "test-tenant")
            .await
            .expect("domain");
        {
            let mut tenant = storage.tenant_by_id("test-tenant").expect("tenant");
            tenant
                .key_create(JWT_DOMAIN, "key1")
                .await
                .expect("signing key");
        }
        (storage, tmp)
    }

    /// Company > Backend with deployer(50) carried by Backend; alice ∈ Backend.
    /// Returns (alice, backend).
    async fn seed_group_membership(tenant: &mut Tenant) -> (Uuid, Uuid) {
        let boot = Caller::Bootstrap;
        let company = tenant
            .group_create(&boot, "Company", None)
            .await
            .expect("company");
        let backend = tenant
            .group_create(&boot, "Backend", Some(company.id))
            .await
            .expect("backend");
        seed_roles(tenant, &[("deployer", 50)]).await;
        mk_carries(tenant, backend.id, "deployer").await;
        let alice = tenant
            .funnel_insert_user(Some("alice"), false)
            .await
            .expect("alice")
            .id;
        mk_membership(tenant, alice, backend.id).await;
        (alice, backend.id)
    }

    async fn decode_jwt(tenant: &mut Tenant, jwt: &str) -> JwtData {
        crate::jwt::jwt_decode::<JwtData>(
            jwt,
            crate::jwt::VERIFICATION_GRACE_MINUTES,
            tenant,
        )
        .await
        .expect("decode")
        .claims
        .data
    }

    #[test]
    fn jwt_data_groups_serde_roundtrip() {
        let d = JwtData {
            user: "u1".into(),
            username: "alice".into(),
            domain: JWT_DOMAIN.into(),
            mfa: HashSet::new(),
            roles: HashSet::from(["deployer".to_string()]),
            groups: vec!["Company/Backend".to_string()],
            typ: None,
            scope: None,
            jti: None,
            client_id: None,
        };
        let json = serde_json::to_string(&d).expect("serialize");
        assert!(json.contains("\"groups\""), "non-empty groups serialize: {json}");
        assert!(json.contains("Company/Backend"));

        let mut empty = d.clone();
        empty.groups = Vec::new();
        let json2 = serde_json::to_string(&empty).expect("serialize");
        assert!(
            !json2.contains("groups"),
            "empty groups omitted from the wire: {json2}"
        );

        // A legacy token predating the field stays verifiable: serde(default).
        let legacy = r#"{"user":"u1","username":"alice","domain":"localhost","mfa":[],"roles":["deployer"]}"#;
        let d3: JwtData = serde_json::from_str(legacy).expect("legacy token deserializes");
        assert!(d3.groups.is_empty());
        assert!(d3.roles.contains("deployer"));
    }

    #[tokio::test]
    async fn user_effective_level_sees_group_roles() {
        let (storage, _tmp) = group_env().await;
        let mut tenant = storage.tenant_by_id("test-tenant").expect("tenant");
        let backend = tenant
            .group_create(&Caller::Bootstrap, "Backend", None)
            .await
            .expect("backend");
        seed_roles(&mut tenant, &[("deployer", 50)]).await;
        mk_carries(&mut tenant, backend.id, "deployer").await;
        let alice = tenant
            .funnel_insert_user(Some("alice"), false)
            .await
            .expect("alice")
            .id;
        mk_membership(&mut tenant, alice, backend.id).await;
        assert_eq!(
            tenant.user_effective_level(alice).await,
            Some(50),
            "the lifecycle gate must see group-derived levels"
        );
        let bob = tenant
            .funnel_insert_user(Some("bob"), false)
            .await
            .expect("bob")
            .id;
        assert_eq!(
            tenant.user_effective_level(bob).await,
            None,
            "groupless, roleless user has no level"
        );
    }

    /// REVIEW-FOCUS #1: `refresh_jwt` reloads claims on EVERY rotation —
    /// both the roles and the groups claims must re-derive through groups,
    /// or rotation silently drops group-derived state (G-128 comment applies).
    #[tokio::test]
    async fn refresh_rotation_preserves_group_roles_and_paths() {
        let _gate = crate::test_gate::store().await;
        let (storage, _tmp) = jwt_env().await;
        let mut tenant = storage.tenant_by_id("test-tenant").expect("tenant");
        let (alice, backend) = seed_group_membership(&mut tenant).await;

        let session = tenant
            .authenticate_jwt_by_id(&HashSet::new(), JWT_ISSUER, JWT_DOMAIN, alice, 15)
            .await
            .expect("session");
        let rotated = tenant
            .refresh_jwt(JWT_ISSUER, JWT_DOMAIN, &session, 15)
            .await
            .expect("rotation");
        assert_ne!(rotated, session, "rotation issues a NEW token");

        let claims = decode_jwt(&mut tenant, &rotated).await;
        assert!(
            claims.roles.contains("deployer"),
            "group-derived role survives rotation: {:?}",
            claims.roles
        );
        assert_eq!(
            claims.groups,
            vec!["Company/Backend".to_string()],
            "group path survives rotation"
        );

        // G-128 semantics: a grant that lands AFTER the session was minted is
        // picked up by the NEXT rotation — the claims re-derive, they don't
        // merely inherit from the presented token.
        let bob = tenant
            .funnel_insert_user(Some("bob"), false)
            .await
            .expect("bob")
            .id;
        let bob_session = tenant
            .authenticate_jwt_by_id(&HashSet::new(), JWT_ISSUER, JWT_DOMAIN, bob, 15)
            .await
            .expect("bob session");
        tenant
            .group_join(&Caller::Bootstrap, bob, backend)
            .await
            .expect("post-mint join");
        let bob_rotated = tenant
            .refresh_jwt(JWT_ISSUER, JWT_DOMAIN, &bob_session, 15)
            .await
            .expect("bob rotation");
        let bob_claims = decode_jwt(&mut tenant, &bob_rotated).await;
        assert!(
            bob_claims.roles.contains("deployer"),
            "post-mint grant picked up at rotation: {:?}",
            bob_claims.roles
        );
        assert_eq!(
            bob_claims.groups,
            vec!["Company/Backend".to_string()],
            "post-mint path picked up at rotation"
        );
    }

    #[tokio::test]
    async fn mint_carries_group_roles_and_paths() {
        let (storage, _tmp) = jwt_env().await;
        let mut tenant = storage.tenant_by_id("test-tenant").expect("tenant");
        let (alice, _backend) = seed_group_membership(&mut tenant).await;

        let session = tenant
            .authenticate_jwt_by_id(&HashSet::new(), JWT_ISSUER, JWT_DOMAIN, alice, 15)
            .await
            .expect("mint");
        let claims = decode_jwt(&mut tenant, &session).await;
        assert!(
            claims.roles.contains("deployer"),
            "mint carries the group-derived role: {:?}",
            claims.roles
        );
        assert_eq!(
            claims.groups,
            vec!["Company/Backend".to_string()],
            "mint carries the path"
        );

        // A groupless user: no groups claim on the wire at all.
        let bob = tenant
            .funnel_insert_user(Some("bob"), false)
            .await
            .expect("bob")
            .id;
        let bob_jwt = tenant
            .authenticate_jwt_by_id(&HashSet::new(), JWT_ISSUER, JWT_DOMAIN, bob, 15)
            .await
            .expect("bob mint");
        let bob_claims = decode_jwt(&mut tenant, &bob_jwt).await;
        assert!(bob_claims.groups.is_empty());
        let wire = serde_json::to_string(&bob_claims).expect("serialize");
        assert!(!wire.contains("groups"), "empty groups omitted on the wire");
    }

    #[tokio::test]
    async fn admin_key_mint_subset_accepts_group_roles() {
        // Pins the rerouted seam (apikey.rs:1408): the handler's subset check
        // reads the target's EFFECTIVE set, so group-derived roles are
        // subsumable — and unheld roles still can't ride along.
        let (storage, _tmp) = group_env().await;
        let mut tenant = storage.tenant_by_id("test-tenant").expect("tenant");
        let boot = Caller::Bootstrap;
        let backend = tenant.group_create(&boot, "Backend", None).await.expect("backend");
        seed_roles(&mut tenant, &[("deployer", 50), ("user", 40)]).await;
        mk_carries(&mut tenant, backend.id, "deployer").await;
        let alice = tenant
            .funnel_insert_user(Some("alice"), false)
            .await
            .expect("alice")
            .id;
        mk_membership(&mut tenant, alice, backend.id).await;

        let target_roles: HashSet<String> = tenant
            .effective_roles(alice)
            .await
            .expect("effective")
            .into_iter()
            .map(|r| r.id)
            .collect();
        assert_eq!(target_roles, HashSet::from(["deployer".to_string()]));
        assert!(
            crate::apikey::resolve_api_key_roles(
                Some(vec!["deployer".to_string()]),
                &target_roles
            )
            .is_some(),
            "a group-derived role is subsumable into a narrowed key"
        );
        assert!(
            crate::apikey::resolve_api_key_roles(
                Some(vec!["user".to_string()]),
                &target_roles
            )
            .is_none(),
            "unheld roles still cannot ride along"
        );
    }

    // ── Task 11: user-delete cascade (D-G5 deletion lifecycles) ──

    /// REVIEW-FOCUS #2: a user delete cascades memberships AND explicitly
    /// removes the flattened target view — no reliance on target-side
    /// implicit cleanup of group member lists.
    #[tokio::test]
    async fn user_delete_cascades_memberships_and_emits_removes() {
        let (storage, _tmp) = group_prov_env().await;
        let mut tenant = storage.tenant_by_id("test-tenant").expect("tenant");
        seed_group_target(&mut tenant, "t1").await;
        let boot = Caller::Bootstrap;
        let company = tenant
            .group_create(&boot, "Company", None)
            .await
            .expect("company");
        let engineering = tenant
            .group_create(&boot, "Engineering", Some(company.id))
            .await
            .expect("eng");
        let backend = tenant
            .group_create(&boot, "Backend", Some(engineering.id))
            .await
            .expect("backend");
        let alice = tenant
            .funnel_insert_user(Some("alice"), false)
            .await
            .expect("alice")
            .id;
        // The diamond: Company is covered directly AND via Backend's path.
        mk_membership(&mut tenant, alice, backend.id).await;
        mk_membership(&mut tenant, alice, company.id).await;

        tenant.user_delete_by_id(&boot, alice).await.expect("delete");

        let tenant_name = tenant.name.clone();
        let rows: Vec<UserGroup> = UserGroup::filter(
            UserGroup::fields()
                .tenant_id()
                .eq(&tenant_name)
                .and(UserGroup::fields().user_id().eq(alice)),
        )
        .exec(&mut tenant.database)
        .await
        .unwrap_or_default();
        assert!(rows.is_empty(), "user_group rows cascaded with the user");

        // Exactly one member_remove per EFFECTIVE group — deduped across the
        // diamond (Company appears once despite both paths covering it).
        let evs = group_outbox(&mut tenant).await;
        let triples = event_triples(&evs);
        for g in [backend.id, engineering.id, company.id] {
            let count = triples
                .iter()
                .filter(|(op, gid, uid)| {
                    op == "member_remove" && *gid == g && *uid == Some(alice)
                })
                .count();
            assert_eq!(count, 1, "exactly one member_remove for {g}: {triples:?}");
        }
        assert_eq!(evs.len(), 3, "no extra events: {triples:?}");
    }

    #[tokio::test]
    async fn user_delete_without_memberships_emits_nothing() {
        let (storage, _tmp) = group_prov_env().await;
        let mut tenant = storage.tenant_by_id("test-tenant").expect("tenant");
        seed_group_target(&mut tenant, "t1").await;
        let carol = tenant
            .funnel_insert_user(Some("carol"), false)
            .await
            .expect("carol")
            .id;
        tenant
            .user_delete_by_id(&Caller::Bootstrap, carol)
            .await
            .expect("delete");
        assert!(group_outbox(&mut tenant).await.is_empty());
    }

    // ── Final-review fix pass (Important 1): tenant-delete cascade ──

    /// `delete_tenant` lowers the tenant graph through toasty's ORM cascade;
    /// the group tables were the only children missing the parent-side
    /// `has_many` pair — rows would survive a tenant delete, and re-creating
    /// the tenant name would resurrect the tree and dangling GroupRole
    /// bindings (a G-154-class resurrection vector through the tenant
    /// lifecycle).
    #[tokio::test]
    async fn tenant_delete_cascades_group_tables() {
        let (storage, tmp) = group_prov_env().await;
        {
            let mut t = storage.tenant_by_id("test-tenant").expect("tenant");
            let boot = Caller::Bootstrap;
            let company = t.group_create(&boot, "Company", None).await.expect("company");
            let backend =
                t.group_create(&boot, "Backend", Some(company.id)).await.expect("backend");
            seed_roles(&mut t, &[("deployer", 50)]).await;
            mk_carries(&mut t, backend.id, "deployer").await;
            let alice = t
                .funnel_insert_user(Some("alice"), false)
                .await
                .expect("alice")
                .id;
            mk_membership(&mut t, alice, backend.id).await;
        }

        storage
            .delete_tenant("test-tenant")
            .await
            .expect("delete tenant");
        drop(storage);

        // Raw SQL on the shared DB: all three tables empty for the tenant.
        let db_path = tmp.path().join("janux.db").display().to_string();
        {
            let db = turso::Builder::new_local(&db_path).build().await.expect("open");
            let conn = db.connect().expect("connect");
            for table in ["groups", "user_groups", "group_roles"] {
                let mut rows = conn
                    .query(
                        &format!("SELECT COUNT(*) FROM {table} WHERE tenant_id = 'test-tenant'"),
                        (),
                    )
                    .await
                    .expect("count");
                let mut n = -1i64;
                while let Some(row) = rows.next().await.expect("next") {
                    n = row.get(0).expect("count value");
                }
                assert_eq!(n, 0, "{table} rows survived the tenant delete");
            }
        }

        // No resurrection: re-creating the name starts with a clean tree.
        let storage2 = Storage::init(tmp.path()).await.expect("re-init");
        storage2.new_tenant("test-tenant").await.expect("recreate");
        let mut t2 = storage2.tenant_by_id("test-tenant").expect("tenant2");
        assert!(t2.validate_group_tree().await.is_empty());
        let groups: Vec<Group> = Group::filter(Group::fields().tenant_id().eq("test-tenant"))
            .exec(&mut t2.database)
            .await
            .unwrap_or_default();
        assert!(groups.is_empty(), "no resurrected tree");
    }

    // ── Final-review fix (Important 5): boot/repair safety net ──

    /// D-G4's third enforcement part: the boot-time run that LOGS violations
    /// across every loaded tenant. Edit-time preconditions block every
    /// API-reachable violation; this net catches manual DB edits, migration
    /// bugs, and future write paths.
    #[tokio::test]
    async fn boot_safety_net_collects_violations_across_tenants() {
        let (storage, _tmp) = group_prov_env().await;
        storage.new_tenant("other-tenant").await.expect("other");
        {
            let mut t = storage.tenant_by_id("test-tenant").expect("tenant");
            let boot = Caller::Bootstrap;
            let backend = t
                .group_create(&boot, "Backend", None)
                .await
                .expect("backend");
            seed_roles(&mut t, &[("admin", 80)]).await;
            // Planted BEHIND the preconditions (direct row) — exactly what the
            // boot net exists for.
            mk_carries(&mut t, backend.id, "admin").await;
        }
        let violations = crate::group::collect_group_violations(&storage).await;
        assert_eq!(
            violations.len(),
            1,
            "exactly the planted violation: {violations:?}"
        );
        let (tenant_name, v) = &violations[0];
        assert_eq!(tenant_name, "test-tenant");
        assert_eq!(v.kind, ViolationKind::Ceiling);
        assert_eq!(v.role.as_deref(), Some("admin"));
    }

    // ── Console read surface: members + carried roles (plan Task 1) ──

    #[tokio::test]
    async fn group_members_page_lists_with_derived_labels() {
        let (storage, _tmp) = group_env().await;
        let mut tenant = storage.tenant_by_id("test-tenant").expect("tenant");
        let caller = Caller::Bootstrap;
        let company = tenant.group_create(&caller, "Company", None).await.expect("company");
        let alice = tenant.funnel_insert_user(Some("alice"), false).await.expect("alice").id;
        let bob = tenant.funnel_insert_user(Some("bob"), false).await.expect("bob").id;
        mk_membership(&mut tenant, alice, company.id).await;
        mk_membership(&mut tenant, bob, company.id).await;

        let page = tenant.group_members_page(company.id, 10, 0).await.expect("page");
        let mut ids: Vec<Uuid> = page.items.iter().map(|e| e.user_id).collect();
        ids.sort();
        let mut want = vec![alice, bob];
        want.sort();
        assert_eq!(ids, want);
        // Credential-less users derive to the UUID label (D2 fallback, get_username).
        for e in &page.items {
            assert_eq!(e.username, e.user_id.to_string());
        }
        assert!(page.next_offset.is_none());
    }

    #[tokio::test]
    async fn group_members_page_walks_all_pages() {
        let (storage, _tmp) = group_env().await;
        let mut tenant = storage.tenant_by_id("test-tenant").expect("tenant");
        let caller = Caller::Bootstrap;
        let g = tenant.group_create(&caller, "G", None).await.expect("g");
        let mut all = Vec::new();
        for n in ["u1", "u2", "u3"] {
            let u = tenant.funnel_insert_user(Some(n), false).await.expect("u").id;
            mk_membership(&mut tenant, u, g.id).await;
            all.push(u);
        }
        let p1 = tenant.group_members_page(g.id, 2, 0).await.expect("p1");
        assert_eq!(p1.items.len(), 2);
        assert_eq!(p1.next_offset, Some(2));
        let p2 = tenant
            .group_members_page(g.id, 2, p1.next_offset.expect("next"))
            .await
            .expect("p2");
        assert_eq!(p2.items.len(), 1);
        assert!(p2.next_offset.is_none());
        let mut seen: Vec<Uuid> = p1
            .items
            .into_iter()
            .chain(p2.items.into_iter())
            .map(|e| e.user_id)
            .collect();
        seen.sort();
        let mut want = all;
        want.sort();
        assert_eq!(seen, want, "REVIEW-FOCUS #4: every member reached across pages");
    }

    #[tokio::test]
    async fn group_members_page_unknown_group_is_empty() {
        let (storage, _tmp) = group_env().await;
        let mut tenant = storage.tenant_by_id("test-tenant").expect("tenant");
        let page = tenant
            .group_members_page(Uuid::new_v4(), 10, 0)
            .await
            .expect("empty");
        assert!(page.items.is_empty());
        assert!(page.next_offset.is_none());
    }

    #[tokio::test]
    async fn group_role_names_sorted_and_dangling_skipped() {
        let (storage, _tmp) = group_env().await;
        let mut tenant = storage.tenant_by_id("test-tenant").expect("tenant");
        let caller = Caller::Bootstrap;
        for (name, level) in [("zzz", 30), ("aaa", 40), ("guest", 20)] {
            tenant.role_create(&caller, name, level).await.expect("role");
        }
        let g = tenant.group_create(&caller, "G", None).await.expect("g");
        mk_carries(&mut tenant, g.id, "zzz").await;
        mk_carries(&mut tenant, g.id, "aaa").await;
        mk_carries(&mut tenant, g.id, "guest").await;
        mk_carries(&mut tenant, g.id, "ghost").await; // no Role row — contributes nothing
        let names = tenant.group_role_names(g.id).await.expect("names");
        assert_eq!(names, vec!["aaa".to_string(), "guest".to_string(), "zzz".to_string()]);
    }

    #[tokio::test]
    async fn group_role_names_unknown_group_is_empty() {
        let (storage, _tmp) = group_env().await;
        let mut tenant = storage.tenant_by_id("test-tenant").expect("tenant");
        assert!(tenant
            .group_role_names(Uuid::new_v4())
            .await
            .expect("empty")
            .is_empty());
    }
}
