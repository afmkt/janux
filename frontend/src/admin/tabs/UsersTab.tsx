import { useEffect, useRef, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { Badge, Button, Group, Stack, Table, Text, TextInput } from '@mantine/core'
import { openapiUserAddUser, openapiUserAllUsers, openapiUserUserRoles } from '../../api'
import { envelope } from '../api'
import { ErrorAlert } from '../ErrorAlert'
import { useCrud } from '../common'
import UserDetailTab from './UserDetailTab'

interface UsersTabProps {
  /** Username taken from the hash (`#users/alice`). When set, render the detail surface. */
  selectedUser?: string | null
  onSelectUser: (username: string | null) => void
}

/**
 * Users is a directory, not a control panel. The list shows identity + each
 * user's roles (loaded automatically, read-only) and one primary action (Open).
 * All person-centric operations live on the dedicated user detail page
 * (`UserDetailTab`).
 */
function UsersTab({ selectedUser, onSelectUser }: UsersTabProps) {
  const { t } = useTranslation()
  const { items: users, error, busy, run, load } = useCrud<string>((query) =>
    openapiUserAllUsers({ query }),
  )
  const [newUser, setNewUser] = useState('')
  // Per-row role cache; a user's entry appears once their roles have loaded.
  const [roleCache, setRoleCache] = useState<Record<string, string[]>>({})
  // Users whose roles have already been requested. A ref (not state) so that
  // requesting never re-triggers the effect that reads it.
  const requestedRoles = useRef<Set<string>>(new Set())

  const create = async () => {
    if (!newUser.trim()) return
    const { ok } = await run(() => openapiUserAddUser({ body: { external_id: newUser.trim() } }))
    if (!ok) return
    const name = newUser.trim()
    setNewUser('')
    void load()
    // Jump straight into the new user so the operator can grant roles next.
    onSelectUser(name)
  }

  // The Roles column is read-only, so roles load automatically for every user
  // in the directory — no "Load roles" click. Each user is fetched at most once
  // (`requestedRoles` guards re-renders and StrictMode's double-invocation),
  // sequentially to stay gentle on the per-IP admin rate limiter.
  useEffect(() => {
    const pending = users.filter((u) => !requestedRoles.current.has(u))
    if (pending.length === 0) return
    pending.forEach((u) => requestedRoles.current.add(u))
    void (async () => {
      for (const u of pending) {
        const { ok, data } = await run(() => openapiUserUserRoles({ query: { identifier: u } }))
        if (!ok) continue
        setRoleCache((prev) => ({ ...prev, [u]: envelope<string[]>(data).data ?? [] }))
      }
    })()
  }, [users, run])

  if (selectedUser) {
    return <UserDetailTab username={selectedUser} onBack={() => onSelectUser(null)} />
  }

  return (
    <Stack gap="md">
      <ErrorAlert error={error} />
      <Group>
        <TextInput
          label={t('admin.users.newUser')}
          placeholder={t('admin.users.usernamePlaceholder')}
          value={newUser}
          onChange={(e) => setNewUser(e.currentTarget.value)}
          disabled={busy}
          onKeyDown={(e) => {
            if (e.key === 'Enter') void create()
          }}
        />
        <Button onClick={create} loading={busy} mt="lg" disabled={!newUser.trim()}>
          {t('admin.common.create')}
        </Button>
      </Group>
      <Table highlightOnHover>
        <Table.Thead>
          <Table.Tr>
            <Table.Th>{t('admin.users.userColumn')}</Table.Th>
            <Table.Th>{t('admin.users.rolesColumn')}</Table.Th>
            <Table.Th className="th-actions" />
          </Table.Tr>
        </Table.Thead>
        <Table.Tbody>
          {users.length === 0 && (
            <Table.Tr>
              <Table.Td colSpan={3}>
                <Text size="sm" c="dimmed">
                  {t('admin.users.empty')}
                </Text>
              </Table.Td>
            </Table.Tr>
          )}
          {users.map((u) => {
            const cached = roleCache[u]
            return (
              <Table.Tr
                key={u}
                className="row-clickable"
                onClick={() => onSelectUser(u)}
              >
                <Table.Td>
                  <Text fw={500}>{u}</Text>
                </Table.Td>
                <Table.Td>
                  {cached === undefined ? (
                    <Text size="xs" c="dimmed">
                      …
                    </Text>
                  ) : cached.length === 0 ? (
                    <Text size="xs" c="dimmed">
                      {t('admin.common.none')}
                    </Text>
                  ) : (
                    <Group gap="xs" wrap="wrap">
                      {cached.map((r) => (
                        <Badge key={r} variant="light" size="sm">
                          {r}
                        </Badge>
                      ))}
                    </Group>
                  )}
                </Table.Td>
                <Table.Td>
                  <Button
                    size="xs"
                    variant="light"
                    onClick={(e) => {
                      e.stopPropagation()
                      onSelectUser(u)
                    }}
                  >
                    {t('admin.common.open')}
                  </Button>
                </Table.Td>
              </Table.Tr>
            )
          })}
        </Table.Tbody>
      </Table>
    </Stack>
  )
}

export default UsersTab
