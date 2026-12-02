import { useCallback, useState } from 'react'
import {
  Alert,
  Badge,
  Button,
  Card,
  Group,
  Select,
  Stack,
  Table,
  Text,
  Title,
} from '@mantine/core'
import {
  openapiEmailRemove,
  openapiOtpRemove,
  openapiPasskeyDeactivate,
  openapiRoleAllRoles,
  openapiTotpListTotp,
  openapiTotpRemoveTotp,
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

interface TotpRecord {
  name: string
  active: boolean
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
  const { me } = useWhoami()
  const { busy, error, run } = useApi()
  const [roles, setRoles] = useState<string[]>([])
  const [catalog, setCatalog] = useState<RoleRow[]>([])
  const [roleToAdd, setRoleToAdd] = useState<string | null>(null)
  const [notice, setNotice] = useState<string | null>(null)

  // API key management is delegated to the shared section. Viewing yourself shows
  // it; an admin viewing another user shows it scoped to that user (the admin
  // endpoints accept a target name); a non-admin viewing another user cannot.
  const isSelf = me?.username === username
  const [totpRecords, setTotpRecords] = useState<TotpRecord[]>([])

  const loadRoles = useCallback(async () => {
    const { ok, data } = await run(() => openapiUserUserRoles({ query: { user: username } }))
    if (!ok) return
    setRoles(envelope<string[]>(data).data ?? [])
  }, [run, username])

  const loadCatalog = useCallback(async () => {
    const { ok, data } = await run(() => openapiRoleAllRoles({ query: { limit: 500, offset: 0 } }))
    if (!ok) return
    setCatalog(pageItems<RoleRow>(data))
  }, [run])

  const loadAll = useCallback(() => {
    void loadRoles()
    void loadCatalog()
  }, [loadRoles, loadCatalog])

  useMount(loadAll)

  const activate = async (active: boolean) => {
    setNotice(null)
    const { ok } = await run(() => openapiUserActivateUser({ body: { user: username, active } }))
    if (!ok) return
    setNotice(active ? 'User activated.' : 'User deactivated.')
  }

  const addRole = async () => {
    if (!roleToAdd) return
    setNotice(null)
    const { ok } = await run(() =>
      openapiUserAddRole({ body: { user: username, role: roleToAdd } }),
    )
    if (!ok) return
    setRoleToAdd(null)
    void loadRoles()
  }

  const removeRole = async (role: string) => {
    if (!window.confirm(`Revoke role "${role}" from "${username}"?`)) return
    setNotice(null)
    const { ok } = await run(() => openapiUserRemoveRole({ body: { user: username, role } }))
    if (!ok) return
    void loadRoles()
  }

  const removePasskeys = async () => {
    if (!window.confirm(`Deactivate ALL passkeys of "${username}"? They must re-register afterwards.`))
      return
    setNotice(null)
    const { ok } = await run(() => openapiPasskeyDeactivate({ body: { name: username } }))
    if (!ok) return
    setNotice('All passkeys deactivated.')
  }

  const removeEmail = async () => {
    const email = window.prompt(`Email address to remove from "${username}":`)
    if (!email?.trim()) return
    if (!window.confirm(`Remove ${email.trim()} from "${username}"?`)) return
    setNotice(null)
    const { ok } = await run(() =>
      openapiEmailRemove({ query: { name: username, email: email.trim() } }),
    )
    if (!ok) return
    setNotice(`Removed email ${email.trim()}.`)
  }

  const removeMobile = async () => {
    const mobile = window.prompt(`Mobile number to remove from "${username}":`)
    if (!mobile?.trim()) return
    if (!window.confirm(`Remove ${mobile.trim()} from "${username}"?`)) return
    setNotice(null)
    const { ok } = await run(() =>
      openapiOtpRemove({ query: { name: username, mobile: mobile.trim() } }),
    )
    if (!ok) return
    setNotice(`Removed mobile ${mobile.trim()}.`)
  }

  const removeUser = async () => {
    if (!window.confirm(`Delete user "${username}"? The account and its role grants are removed.`))
      return
    const { ok } = await run(() => openapiUserDeleteUser({ body: { user: username } }))
    if (!ok) return
    onBack()
  }

  // Admin management of this user's TOTP credentials (list/remove are admin-gated).
  const listTotp = useCallback(async () => {
    const { ok, data } = await run(() => openapiTotpListTotp({ body: { name: username } }))
    if (!ok) return
    setTotpRecords(pageItems<TotpRecord>(data))
  }, [run, username])

  const removeTotp = async (name: string) => {
    if (!window.confirm(`Remove TOTP credential "${name}" from "${username}"?`)) return
    const { ok } = await run(() => openapiTotpRemoveTotp({ body: { name: username, totp: name } }))
    if (!ok) return
    void listTotp()
  }

  const roleOptions = catalog.map((r) => ({ value: r.name, label: `${r.name} (L${r.level})` }))

  return (
    <Stack gap="lg">
      <Group gap="sm">
        <Button variant="subtle" color="gray" onClick={onBack} size="compact">
          ← Users
        </Button>
        <Text size="sm" c="dimmed">
          Identity / Users / {username}
        </Text>
      </Group>

      <Group justify="space-between" align="flex-start">
        <div>
          <Title order={3}>{username}</Title>
          {isSelf && (
            <Badge mt="xs" variant="light" color="grape">
              You
            </Badge>
          )}
        </div>
        <Group gap="xs">
          <Button size="sm" variant="default" disabled={busy} onClick={() => activate(true)}>
            Activate
          </Button>
          <Button size="sm" variant="default" disabled={busy} onClick={() => activate(false)}>
            Deactivate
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
          Roles
        </Title>
        <Group gap="xs" mb="md" wrap="wrap">
          {roles.length === 0 && (
            <Text size="sm" c="dimmed">
              (none)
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
                  aria-label={`Revoke ${r}`}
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
            label="Grant role"
            placeholder="Pick a role"
            data={roleOptions.filter((o) => !roles.includes(o.value))}
            value={roleToAdd}
            onChange={setRoleToAdd}
            searchable
            clearable
            disabled={busy}
            className="field-grow-180"
          />
          <Button onClick={addRole} loading={busy} disabled={!roleToAdd}>
            Add
          </Button>
        </Group>
      </Card>

      {/* ── Credentials ─────────────────────────────────────────────────── */}
      <Card withBorder padding="md" radius="md">
        <Title order={4} mb="sm">
          Credentials
        </Title>
        <Text size="sm" c="dimmed" mb="md">
          Recovery levers for a locked-out or compromised account. Each action is gated server-side.
        </Text>
        <Group gap="xs">
          <Button size="sm" variant="default" disabled={busy} onClick={removePasskeys}>
            Drop all passkeys
          </Button>
          <Button size="sm" variant="default" disabled={busy} onClick={removeEmail}>
            Remove email…
          </Button>
          <Button size="sm" variant="default" disabled={busy} onClick={removeMobile}>
            Remove mobile…
          </Button>
        </Group>
      </Card>

      {/* ── TOTP credentials (admin) ────────────────────────────────────── */}
      <Card withBorder padding="md" radius="md">
        <Title order={4} mb="sm">
          TOTP credentials
        </Title>
        <Text size="sm" c="dimmed" mb="md">
          Authenticator-app second factors enrolled by this user. Listing and removal are
          admin-gated.
        </Text>
        <Group gap="xs" mb="md">
          <Button size="sm" variant="default" disabled={busy} onClick={() => void listTotp()}>
            List TOTP
          </Button>
        </Group>
        <Table>
          <Table.Thead>
            <Table.Tr>
              <Table.Th>Name</Table.Th>
              <Table.Th>Active</Table.Th>
              <Table.Th>Actions</Table.Th>
            </Table.Tr>
          </Table.Thead>
          <Table.Tbody>
            {totpRecords.map((rec) => (
              <Table.Tr key={rec.name}>
                <Table.Td>{rec.name}</Table.Td>
                <Table.Td>{rec.active ? 'yes' : 'no'}</Table.Td>
                <Table.Td>
                  <Button
                    size="xs"
                    color="red"
                    variant="default"
                    disabled={busy}
                    onClick={() => removeTotp(rec.name)}
                  >
                    Remove
                  </Button>
                </Table.Td>
              </Table.Tr>
            ))}
          </Table.Tbody>
        </Table>
      </Card>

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
            API keys
          </Title>
          <Text size="sm" c="dimmed">
            API keys are minted by the account holder. Only an admin can manage another user&rsquo;s
            keys — sign in as {username} to mint your own.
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
          Danger zone
        </Title>
        <Text size="sm" c="dimmed" mb="md">
          Permanently delete the account and its role grants. Credentials are removed with the user.
        </Text>
        <Button color="red" variant="light" disabled={busy} onClick={removeUser}>
          Delete user
        </Button>
      </Card>
    </Stack>
  )
}

export default UserDetailTab
