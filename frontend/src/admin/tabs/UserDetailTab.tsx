import { useCallback, useMemo, useState } from 'react'
import { useTranslation } from 'react-i18next'
import {
  Alert,
  Badge,
  Button,
  Card,
  Group,
  Select,
  Stack,
  Text,
  Title,
} from '@mantine/core'
import {
  openapiRoleAllRoles,
  openapiUserActivateUser,
  openapiUserAddRole,
  openapiUserDeleteUser,
  openapiUserRemoveRole,
  openapiUserUserRoles,
} from '../../api'
import { envelope, pageItems } from '../api'
import { ErrorAlert } from '../ErrorAlert'
import { useApi, useMount, useWhoami, isAdmin, type RoleRow } from '../common'
import { ApiKeySection } from './ApiKeySection'
import { CredentialsSection } from './CredentialsSection'

// The highest role level among a set of role names, resolved against the live
// role catalog; null when none resolve. Mirrors the server's `effective_level`
// — the H3 level gate compares these.
function effectiveLevel(roleNames: string[], catalog: RoleRow[]): number | null {
  const levels: number[] = []
  for (const n of roleNames) {
    const row = catalog.find((r) => r.name === n)
    if (row) levels.push(row.level)
  }
  return levels.length ? Math.max(...levels) : null
}

interface UserDetailTabProps {
  username: string
  onBack: () => void
}

/**
 * Dedicated surface for a single user. All person-centric admin actions live
 * here (roles, credentials, status, danger zone, and — when viewing yourself —
 * API-key mint). The Users list is only a directory into this page.
 */
function UserDetailTab({ username, onBack }: UserDetailTabProps) {
  const { t } = useTranslation()
  const { me } = useWhoami()
  const { busy, error, run } = useApi()
  const [roles, setRoles] = useState<string[]>([])
  const [catalog, setCatalog] = useState<RoleRow[]>([])
  const [roleToAdd, setRoleToAdd] = useState<string | null>(null)
  const [notice, setNotice] = useState<string | null>(null)
  const [gateLoaded, setGateLoaded] = useState(false)

  // API key management is delegated to the shared section. Viewing yourself shows
  // it; an admin viewing another user shows it scoped to that user (the admin
  // endpoints accept a target name); a non-admin viewing another user cannot.
  const isSelf = me?.username === username

  const loadRoles = useCallback(async () => {
    const { ok, data } = await run(() => openapiUserUserRoles({ query: { identifier: username } }))
    if (!ok) return
    setRoles(envelope<string[]>(data).data ?? [])
  }, [run, username])

  const loadCatalog = useCallback(async () => {
    const { ok, data } = await run(() => openapiRoleAllRoles({ query: { limit: 500, offset: 0 } }))
    if (!ok) return
    setCatalog(pageItems<RoleRow>(data))
  }, [run])

  const loadAll = useCallback(async () => {
    await loadRoles()
    await loadCatalog()
    setGateLoaded(true)
  }, [loadRoles, loadCatalog])

  useMount(loadAll)

  // H3 level gate: the caller may manage the target's credentials only when
  // their effective role level strictly outranks the target's. Computed here
  // (the target roles + catalog are already loaded for the Roles card) and
  // passed to the shared section; `undefined` while resolving.
  const canManage = useMemo(() => {
    if (!me || !gateLoaded) return undefined
    const callerLevel = effectiveLevel(me.roles, catalog)
    const targetLevel = effectiveLevel(roles, catalog)
    return callerLevel != null && (targetLevel == null || callerLevel > targetLevel)
  }, [me, gateLoaded, catalog, roles])

  const activate = async (active: boolean) => {
    setNotice(null)
    const { ok } = await run(() => openapiUserActivateUser({ body: { identifier: username, active } }))
    if (!ok) return
    setNotice(active ? t('admin.userDetail.activated') : t('admin.userDetail.deactivated'))
  }

  const addRole = async () => {
    if (!roleToAdd) return
    setNotice(null)
    const { ok } = await run(() =>
      openapiUserAddRole({ body: { identifier: username, role: roleToAdd } }),
    )
    if (!ok) return
    setRoleToAdd(null)
    void loadRoles()
  }

  const removeRole = async (role: string) => {
    if (!window.confirm(t('admin.userDetail.removeRoleConfirm', { role, username }))) return
    setNotice(null)
    const { ok } = await run(() => openapiUserRemoveRole({ body: { identifier: username, role } }))
    if (!ok) return
    void loadRoles()
  }

  const removeUser = async () => {
    if (!window.confirm(t('admin.userDetail.deleteUserConfirm', { username })))
      return
    const { ok } = await run(() => openapiUserDeleteUser({ body: { identifier: username } }))
    if (!ok) return
    onBack()
  }

  const roleOptions = catalog.map((r) => ({ value: r.name, label: `${r.name} (L${r.level})` }))

  return (
    <Stack gap="lg">
      <Group gap="sm">
        <Button variant="subtle" color="gray" onClick={onBack} size="compact">
          ← {t('admin.userDetail.users')}
        </Button>
        <Text size="sm" c="dimmed">
          {t('admin.userDetail.breadcrumb', { username })}
        </Text>
      </Group>

      <Group justify="space-between" align="flex-start">
        <div>
          <Title order={3}>{username}</Title>
          {isSelf && (
            <Badge mt="xs" variant="light" color="grape">
              {t('admin.userDetail.you')}
            </Badge>
          )}
        </div>
        <Group gap="xs">
          <Button size="sm" variant="default" disabled={busy} onClick={() => activate(true)}>
            {t('admin.userDetail.activate')}
          </Button>
          <Button size="sm" variant="default" disabled={busy} onClick={() => activate(false)}>
            {t('admin.userDetail.deactivate')}
          </Button>
        </Group>
      </Group>

      <ErrorAlert error={error} />
      {notice && (
        <Alert color="green" withCloseButton onClose={() => setNotice(null)}>
          {notice}
        </Alert>
      )}

      {/* ── Roles ───────────────────────────────────────────────────────── */}
      <Card withBorder padding="md" radius="md">
        <Title order={4} mb="sm">
          {t('admin.userDetail.roles')}
        </Title>
        <Group gap="xs" mb="md" wrap="wrap">
          {roles.length === 0 && (
            <Text size="sm" c="dimmed">
              {t('admin.common.none')}
            </Text>
          )}
          {roles.map((r) => (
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
                  onClick={() => removeRole(r)}
                  aria-label={t('admin.userDetail.revokeRole', { role: r })}
                >
                  ×
                </Button>
              }
            >
              {r}
            </Badge>
          ))}
        </Group>
        <Group align="flex-end">
          <Select
            label={t('admin.userDetail.grantRole')}
            placeholder={t('admin.userDetail.pickRole')}
            data={roleOptions.filter((o) => !roles.includes(o.value))}
            value={roleToAdd}
            onChange={setRoleToAdd}
            searchable
            clearable
            disabled={busy}
            className="field-grow-180"
          />
          <Button onClick={addRole} loading={busy} disabled={!roleToAdd}>
            {t('admin.common.add')}
          </Button>
        </Group>
      </Card>

      {/* ── Credentials ─────────────────────────────────────────────────── */}
      <CredentialsSection target={username} canManage={canManage} />

      {/* ── API keys ────────────────────────────────────────────────────── */}
      {isSelf ? (
        <Card withBorder padding="md" radius="md">
          <ApiKeySection />
        </Card>
      ) : isAdmin(me) ? (
        <Card withBorder padding="md" radius="md">
          <ApiKeySection user={username} />
        </Card>
      ) : (
        <Card withBorder padding="md" radius="md">
          <Title order={4} mb="sm">
            {t('admin.userDetail.apiKeys')}
          </Title>
          <Text size="sm" c="dimmed">
            {t('admin.userDetail.apiKeysLocked', { username })}
          </Text>
        </Card>
      )}

      {/* ── Danger zone ─────────────────────────────────────────────────── */}
      <Card
        withBorder
        padding="md"
        radius="md"
        className="danger-card"
      >
        <Title order={4} mb="sm" c="red">
          {t('admin.userDetail.dangerZone')}
        </Title>
        <Text size="sm" c="dimmed" mb="md">
          {t('admin.userDetail.dangerDescription')}
        </Text>
        <Button color="red" variant="light" disabled={busy} onClick={removeUser}>
          {t('admin.userDetail.deleteUser')}
        </Button>
      </Card>
    </Stack>
  )
}

export default UserDetailTab