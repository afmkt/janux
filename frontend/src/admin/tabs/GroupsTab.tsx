import { useEffect, useState } from 'react'
import { useTranslation } from 'react-i18next'
import {
  ActionIcon,
  Alert,
  Badge,
  Button,
  Card,
  Group,
  Select,
  Stack,
  Text,
  TextInput,
} from '@mantine/core'
import {
  openapiGroupCreateGroup,
  openapiGroupListGroups,
  openapiGroupValidateGroups,
  openapiRoleAllRoles,
  openapiUserAllUsers,
} from '../../api'
import { envelope, pageItems } from '../api'
import { ErrorAlert } from '../ErrorAlert'
import { useCrud, type RoleRow } from '../common'
import GroupDetailPanel from './GroupDetailPanel'
import { groupName, treeRows, type GroupNode } from './groupTree'

// The wire shape of a `group/validate` violation, mirrored locally: generated
// type names shift between regenerations, and the house style is local row
// interfaces (cf. `RoleRow` in common.tsx).
interface GroupViolation {
  kind: string
  group_id: string | null
  role: string | null
  detail: string
}

/**
 * Groups is the tenant's forest: an expandable tree on the left, the selected
 * group's management surface on the right. Structure acts (create/rename/move/
 * delete) and the tree validator live here; the roles and members cards live
 * in GroupDetailPanel.
 */
function GroupsTab() {
  const { t } = useTranslation()
  const { items: groups, error, busy, run, load } = useCrud<GroupNode>((query) =>
    openapiGroupListGroups({ query }),
  )
  // The detail panel's attach pickers need the role catalog and the user
  // directory. Both load once per tab mount — not per selection — to stay
  // gentle on the per-IP admin limiter.
  const [roleCatalog, setRoleCatalog] = useState<RoleRow[]>([])
  const { items: userLabels, error: usersError } = useCrud<string>((query) =>
    openapiUserAllUsers({ query }),
  )
  useEffect(() => {
    void (async () => {
      const { ok, data } = await run(() =>
        openapiRoleAllRoles({ query: { limit: 500, offset: 0 } }),
      )
      if (ok) setRoleCatalog(pageItems<RoleRow>(data))
    })()
  }, [run])
  const [selectedId, setSelectedId] = useState<string | null>(null)
  const [collapsed, setCollapsed] = useState<Set<string>>(new Set())
  const [name, setName] = useState('')
  const [parentId, setParentId] = useState<string | null>(null)
  const [violations, setViolations] = useState<GroupViolation[] | null>(null)

  const selected = groups.find((g) => g.id === selectedId) ?? null

  const create = async () => {
    if (!name.trim()) return
    const { ok } = await run(() =>
      openapiGroupCreateGroup({ body: { name: name.trim(), parent_id: parentId } }),
    )
    if (!ok) return
    setName('')
    setParentId(null)
    setViolations(null)
    void load()
  }

  const validate = async () => {
    const { ok, data } = await run(() => openapiGroupValidateGroups())
    if (!ok) return
    setViolations(envelope<GroupViolation[]>(data).data ?? [])
  }

  const toggle = (id: string) => {
    setCollapsed((prev) => {
      const next = new Set(prev)
      if (next.has(id)) next.delete(id)
      else next.add(id)
      return next
    })
  }

  const rows = treeRows(groups, collapsed)

  return (
    <Stack gap="md">
      <ErrorAlert error={error ?? usersError} />
      <Group align="flex-end" gap="sm">
        <TextInput
          label={t('admin.groups.newGroup')}
          placeholder={t('admin.groups.namePlaceholder')}
          value={name}
          onChange={(e) => setName(e.currentTarget.value)}
          onKeyDown={(e) => {
            if (e.key === 'Enter') void create()
          }}
          disabled={busy}
        />
        <Select
          label={t('admin.groups.parent')}
          placeholder={t('admin.groups.topLevel')}
          data={groups.map((g) => ({ value: g.id, label: g.name }))}
          value={parentId}
          onChange={setParentId}
          searchable
          clearable
          disabled={busy}
        />
        <Button onClick={create} loading={busy} disabled={!name.trim()}>
          {t('admin.common.create')}
        </Button>
        <Button variant="default" onClick={validate} loading={busy} ml="auto">
          {t('admin.groups.validate')}
        </Button>
      </Group>

      {violations !== null &&
        (violations.length === 0 ? (
          <Alert color="green">{t('admin.groups.validateClean')}</Alert>
        ) : (
          <Alert color="orange" title={t('admin.groups.violations')}>
            <Stack gap="xs">
              {violations.map((v, i) => {
                // Point at the offending group by the name the tree shows —
                // the detail text embeds raw uuids for Cycle/Ceiling.
                const name = groupName(groups, v.group_id)
                return (
                  <Group key={i} gap="xs" wrap="wrap">
                    <Badge variant="light" color="orange">
                      {v.kind}
                    </Badge>
                    {name && (
                      <Text size="sm" fw={600}>
                        {name}
                      </Text>
                    )}
                    <Text size="sm">{v.detail}</Text>
                  </Group>
                )
              })}
            </Stack>
          </Alert>
        ))}

      {groups.length === 0 ? (
        busy ? null : (
          <Text size="sm" c="dimmed">
            {t('admin.groups.empty')}
          </Text>
        )
      ) : (
        <Group gap="md" align="flex-start" wrap="wrap">
          {/* Tree pane — indented DFS rows; a collapsed branch hides its
              subtree, the node itself stays visible. */}
          <Card withBorder padding="sm" radius="md" style={{ flex: '1 1 260px', minWidth: 240 }}>
            <Stack gap={2}>
              {rows.map(({ group, depth, hasChildren }) => (
                <Group key={group.id} gap={4} wrap="nowrap" style={{ paddingLeft: depth * 16 }}>
                  <ActionIcon
                    size="sm"
                    variant="subtle"
                    color="gray"
                    style={{ visibility: hasChildren ? 'visible' : 'hidden' }}
                    onClick={() => toggle(group.id)}
                    aria-label={
                      collapsed.has(group.id)
                        ? t('admin.groups.expand')
                        : t('admin.groups.collapse')
                    }
                  >
                    {collapsed.has(group.id) ? '▸' : '▾'}
                  </ActionIcon>
                  <Button
                    fullWidth
                    justify="flex-start"
                    variant={selectedId === group.id ? 'filled' : 'subtle'}
                    onClick={() => setSelectedId(group.id)}
                  >
                    {group.name}
                  </Button>
                </Group>
              ))}
            </Stack>
          </Card>
          <div style={{ flex: '2 1 380px', minWidth: 320 }}>
            {selected ? (
              /* key remounts the panel per selection, so its internal state
                 stays fresh without any setState-in-effect. */
              <GroupDetailPanel
                key={selected.id}
                group={selected}
                groups={groups}
                roleCatalog={roleCatalog}
                userLabels={userLabels}
                onReload={() => void load()}
                onDeleted={() => {
                  setSelectedId(null)
                  void load()
                }}
              />
            ) : (
              <Text size="sm" c="dimmed">
                {t('admin.groups.selectPrompt')}
              </Text>
            )}
          </div>
        </Group>
      )}
    </Stack>
  )
}

export default GroupsTab