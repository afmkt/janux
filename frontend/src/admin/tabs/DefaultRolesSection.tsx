import { useCallback, useState } from 'react'
import { Alert, Button, Group, Loader, MultiSelect, Stack, Text, Title } from '@mantine/core'
import {
  openapiRoleAllRoles,
  openapiUserDefaultRoles,
  openapiUserSetDefaultRoles,
} from '../../api'
import { envelope } from '../api'
import { useApi, useCrud, useMount, type RoleRow } from '../common'

// The tenant default-role set for newly provisioned accounts. Janux used to
// hardcode the builtin `guest` floor at signup, so every new account needed a
// manual role edit; this column replaces that with a per-tenant knob: each
// fresh account — self-signup through any factor, SCIM user provisioning —
// lands on exactly this set. The default is `guest`, and selecting nothing
// provisions role-less accounts. The server validates the names and the R1
// level gate: only roles strictly below the caller's own level can be
// preset, so an admin cannot preset a role they could not grant by hand.
function DefaultRolesSection() {
  const { items: roles, error: rolesError } = useCrud<RoleRow>((query) =>
    openapiRoleAllRoles({ query }),
  )
  const { busy, error, run } = useApi()
  // `null` = the initial read is still in flight; the Select stays hidden
  // behind a Loader so it never flashes an empty value.
  const [defaults, setDefaults] = useState<string[] | null>(null)
  const [notice, setNotice] = useState<string | null>(null)

  const load = useCallback(async () => {
    const { ok, data } = await run(() => openapiUserDefaultRoles())
    if (!ok) return
    setDefaults(envelope<string[]>(data).data ?? [])
  }, [run])
  useMount(load)

  const save = async () => {
    if (defaults === null) return
    setNotice(null)
    const { ok } = await run(() =>
      openapiUserSetDefaultRoles({ body: { default_roles: defaults } }),
    )
    if (!ok) return
    setNotice('Default roles for new users updated.')
  }

  return (
    <Stack gap="md">
      <Title order={4}>Default roles for new users</Title>
      <Text size="xs" c="dimmed">
        Roles granted to every newly provisioned account — self-signup through
        any factor, and SCIM user provisioning. Defaults to the builtin{' '}
        <code>guest</code> floor; select none to provision role-less accounts.
        Only roles strictly below your own level can be preset (level gate).
      </Text>
      {(error ?? rolesError) && <Alert color="red">{error ?? rolesError}</Alert>}
      {notice && (
        <Alert color="green" withCloseButton onClose={() => setNotice(null)}>
          {notice}
        </Alert>
      )}
      {defaults === null ? (
        <Loader size="sm" type="dots" />
      ) : (
        <MultiSelect
          label="Default roles"
          placeholder={roles.length ? 'Select roles' : 'No roles available'}
          data={roles.map((r) => r.name)}
          value={defaults}
          onChange={(value) => setDefaults(value)}
          disabled={busy}
          searchable
          nothingFoundMessage="No matching roles"
        />
      )}
      <Group>
        <Button
          onClick={() => void save()}
          loading={busy}
          disabled={defaults === null}
        >
          Save
        </Button>
      </Group>
    </Stack>
  )
}

export default DefaultRolesSection