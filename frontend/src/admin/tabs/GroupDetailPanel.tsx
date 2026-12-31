import { useCallback, useState } from 'react'
import { useTranslation } from 'react-i18next'
import {
  Badge,
  Button,
  Card,
  Group,
  Select,
  Stack,
  Text,
  TextInput,
  Title,
} from '@mantine/core'
import {
  openapiGroupAddGroupMember,
  openapiGroupAddGroupRole,
  openapiGroupDeleteGroup,
  openapiGroupListGroupMembers,
  openapiGroupListGroupRoles,
  openapiGroupMoveGroup,
  openapiGroupRemoveGroupMember,
  openapiGroupRemoveGroupRole,
  openapiGroupRenameGroup,
} from '../../api'
import { envelope, fetchAllPages, sessionExpired } from '../api'
import { ErrorAlert } from '../ErrorAlert'
import { useApi, useMount, type RoleRow } from '../common'
import { pathNames, subtreeIds, type GroupNode } from './groupTree'

// The wire shape of one `group/members` row, mirrored locally: generated type
// names shift between regenerations, and the house style is local row
// interfaces (cf. `RoleRow` in common.tsx).
interface GroupMemberEntry {
  user_id: string
  username: string
}

interface GroupDetailPanelProps {
  group: GroupNode
  /** The whole tenant tree — the breadcrumb and the move picker derive from it. */
  groups: GroupNode[]
  /** Role catalog for the attach picker (loaded once by the parent tab). */
  roleCatalog: RoleRow[]
  /** User-directory labels for the member picker (loaded once by the parent). */
  userLabels: string[]
  onReload: () => void
  onDeleted: () => void
}

/**
 * The selected group's management surface: breadcrumb path, rename, move,
 * carried roles, members, delete. The panel is keyed by group id upstream, so
 * every selection mounts fresh — the loads below need no effect-state juggling.
 */
function GroupDetailPanel({
  group,
  groups,
  roleCatalog,
  userLabels,
  onReload,
  onDeleted,
}: GroupDetailPanelProps) {
  const { t } = useTranslation()
  const { busy, error, run, setError } = useApi()
  const [name, setName] = useState(group.name)
  const [moveTarget, setMoveTarget] = useState<string | null>(null)
  const [heldRoles, setHeldRoles] = useState<string[]>([])
  const [roleToAdd, setRoleToAdd] = useState<string | null>(null)
  const [members, setMembers] = useState<GroupMemberEntry[]>([])
  const [userToAdd, setUserToAdd] = useState<string | null>(null)

  const path = pathNames(groups, group.id).join('/')

  // The move picker excludes the group itself and its own subtree — picking
  // from this list makes the server's 403 cycle refusal unreachable.
  const excluded = subtreeIds(groups, group.id)
  const moveOptions = groups
    .filter((g) => !excluded.has(g.id))
    .map((g) => ({ value: g.id, label: g.name }))

  const loadRoles = useCallback(async () => {
    const { ok, data } = await run(() =>
      openapiGroupListGroupRoles({ query: { group_id: group.id } }),
    )
    if (ok) setHeldRoles(envelope<string[]>(data).data ?? [])
  }, [run, group.id])

  const loadMembers = useCallback(async () => {
    // fetchAllPages walks every page — a large group's member list must not
    // truncate at the server's page cap (REVIEW-FOCUS #4).
    const walk = await fetchAllPages<GroupMemberEntry>((query) =>
      openapiGroupListGroupMembers({ query: { ...query, group_id: group.id } }),
    )
    if (walk.unauthorized) {
      sessionExpired()
      return
    }
    if (walk.errorText) {
      setError(walk.errorText)
      return
    }
    setMembers(walk.items)
  }, [group.id, setError])

  const loadAll = useCallback(async () => {
    await loadRoles()
    await loadMembers()
  }, [loadRoles, loadMembers])

  useMount(loadAll)

  const rename = async () => {
    const trimmed = name.trim()
    if (!trimmed || trimmed === group.name) return
    const { ok } = await run(() =>
      openapiGroupRenameGroup({ body: { id: group.id, name: trimmed } }),
    )
    if (ok) onReload()
  }

  const move = async () => {
    const { ok } = await run(() =>
      openapiGroupMoveGroup({ body: { id: group.id, new_parent_id: moveTarget } }),
    )
    if (ok) {
      setMoveTarget(null)
      onReload()
    }
  }

  const detachRole = async (role: string) => {
    if (!window.confirm(t('admin.groups.removeRoleConfirm', { role }))) return
    const { ok } = await run(() =>
      openapiGroupRemoveGroupRole({ body: { group_id: group.id, role } }),
    )
    if (ok) void loadRoles()
  }

  const attachRole = async () => {
    if (!roleToAdd) return
    const { ok } = await run(() =>
      openapiGroupAddGroupRole({ body: { group_id: group.id, role: roleToAdd } }),
    )
    if (!ok) return
    setRoleToAdd(null)
    void loadRoles()
  }

  // Remove identifies by the member's user_id (stable even if the derived
  // label changes); add identifies by the directory label. Both resolve via
  // the server's resolve_admin chain.
  const removeMember = async (member: GroupMemberEntry) => {
    if (!window.confirm(t('admin.groups.removeMemberConfirm', { user: member.username }))) return
    const { ok } = await run(() =>
      openapiGroupRemoveGroupMember({ body: { group_id: group.id, user: member.user_id } }),
    )
    if (ok) void loadMembers()
  }

  const addMember = async () => {
    if (!userToAdd) return
    const { ok } = await run(() =>
      openapiGroupAddGroupMember({ body: { group_id: group.id, user: userToAdd } }),
    )
    if (!ok) return
    setUserToAdd(null)
    void loadMembers()
  }

  const remove = async () => {
    if (!window.confirm(t('admin.groups.confirmDelete', { name: group.name }))) return
    const { ok } = await run(() => openapiGroupDeleteGroup({ body: { id: group.id } }))
    if (ok) onDeleted()
  }

  return (
    <Card withBorder padding="md" radius="md">
      <Stack gap="md">
        <div>
          <Title order={4}>{group.name}</Title>
          <Text size="sm" c="dimmed">
            {t('admin.groups.path')}: {path || group.id}
          </Text>
        </div>

        <ErrorAlert error={error} />

        <Group align="flex-end" gap="sm">
          <TextInput
            label={t('admin.groups.rename')}
            value={name}
            onChange={(e) => setName(e.currentTarget.value)}
            disabled={busy}
          />
          <Button
            onClick={rename}
            loading={busy}
            disabled={!name.trim() || name.trim() === group.name}
          >
            {t('admin.common.save')}
          </Button>
        </Group>

        <Group align="flex-end" gap="sm">
          <Select
            label={t('admin.groups.moveUnder')}
            placeholder={t('admin.groups.topLevel')}
            data={moveOptions}
            value={moveTarget}
            onChange={setMoveTarget}
            searchable
            clearable
            disabled={busy}
          />
          <Button onClick={move} loading={busy}>
            {t('admin.groups.move')}
          </Button>
        </Group>

        {/* ── Roles: carried roles flow UP to effective members; roles never
            export. The ceiling (level >= admin tier) is enforced server-side —
            a 403 here surfaces through ErrorAlert. ── */}
        <Stack gap="xs">
          <Title order={5}>{t('admin.groups.roles')}</Title>
          <Group gap="xs" wrap="wrap">
            {heldRoles.length === 0 && (
              <Text size="sm" c="dimmed">
                {t('admin.common.none')}
              </Text>
            )}
            {heldRoles.map((r) => (
              <Badge
                key={r}
                variant="light"
                rightSection={
                  <Button
                    size="compact-xs"
                    variant="transparent"
                    color="gray"
                    px={4}
                    disabled={busy}
                    onClick={() => detachRole(r)}
                    aria-label={t('admin.groups.detachRole', { role: r })}
                  >
                    ×
                  </Button>
                }
              >
                {r}
              </Badge>
            ))}
          </Group>
          <Group align="flex-end" gap="sm">
            <Select
              label={t('admin.groups.attachRole')}
              placeholder={t('admin.groups.pickRole')}
              data={roleCatalog
                .filter((r) => !heldRoles.includes(r.name))
                .map((r) => ({ value: r.name, label: `${r.name} (L${r.level})` }))}
              value={roleToAdd}
              onChange={setRoleToAdd}
              searchable
              clearable
              disabled={busy}
            />
            <Button onClick={attachRole} loading={busy} disabled={!roleToAdd}>
              {t('admin.common.add')}
            </Button>
          </Group>
        </Stack>

        {/* ── Members: join/leave are batch role assignment; the M-13 step-up
            rides the global signal panel (api.ts interceptor) — no code here. ── */}
        <Stack gap="xs">
          <Title order={5}>{t('admin.groups.members')}</Title>
          <Group gap="xs" wrap="wrap">
            {members.length === 0 && (
              <Text size="sm" c="dimmed">
                {t('admin.common.none')}
              </Text>
            )}
            {members.map((m) => (
              <Badge
                key={m.user_id}
                variant="light"
                rightSection={
                  <Button
                    size="compact-xs"
                    variant="transparent"
                    color="gray"
                    px={4}
                    disabled={busy}
                    onClick={() => removeMember(m)}
                    aria-label={t('admin.groups.removeMember', { user: m.username })}
                  >
                    ×
                  </Button>
                }
              >
                {m.username}
              </Badge>
            ))}
          </Group>
          <Group align="flex-end" gap="sm">
            <Select
              label={t('admin.groups.addUser')}
              placeholder={t('admin.groups.pickUser')}
              data={userLabels
                .filter((l) => !members.some((m) => m.username === l))
                .map((l) => ({ value: l, label: l }))}
              value={userToAdd}
              onChange={setUserToAdd}
              searchable
              clearable
              disabled={busy}
            />
            <Button onClick={addMember} loading={busy} disabled={!userToAdd}>
              {t('admin.common.add')}
            </Button>
          </Group>
        </Stack>

        <div>
          <Button color="red" variant="light" disabled={busy} onClick={remove}>
            {t('admin.groups.deleteGroup')}
          </Button>
        </div>
      </Stack>
    </Card>
  )
}

export default GroupDetailPanel