import { useState } from 'react'
import { useTranslation } from 'react-i18next'
import { Badge, Button, NumberInput, TextInput, Group, Stack, Table } from '@mantine/core'
import { openapiRoleAddRole, openapiRoleAllRoles, openapiRoleDeleteRole } from '../../api'
import { ErrorAlert } from '../ErrorAlert'
import { useCrud, type RoleRow } from '../common'

function RolesTab() {
  const { t } = useTranslation()
  const { items: roles, error, busy, run, load } = useCrud<RoleRow>((query) =>
    openapiRoleAllRoles({ query }),
    )
  const [name, setName] = useState('')
  const [level, setLevel] = useState('10')

  const create = async () => {
    if (!name.trim()) return
    const { ok } = await run(() =>
      openapiRoleAddRole({ body: { name: name.trim(), level: Number(level) || 0 } }),
     )
    if (!ok) return
    setName('')
    void load()
    }

  const remove = async (role: string) => {
    if (!window.confirm(t('admin.roles.confirmDelete', { name: role }))) return
    const { ok } = await run(() => openapiRoleDeleteRole({ body: { name: role } }))
    if (!ok) return
    void load()
    }

  return (
     <Stack gap="md">
        <ErrorAlert error={error} />
        <Group>
          <TextInput
          label={t('admin.roles.newRole')}
          placeholder={t('admin.roles.roleNamePlaceholder')}
          value={name}
          onChange={(e) => setName(e.currentTarget.value)}
          disabled={busy}
          />
          <NumberInput
          label={t('admin.roles.level')}
          value={level}
          onChange={(v) => setLevel(String(v))}
          disabled={busy}
          min={0}
          />
          <Button onClick={create} loading={busy} mt="lg">
          {t('admin.common.create')}
          </Button>
        </Group>
        <Table>
          <Table.Thead>
            <Table.Tr>
              <Table.Th>{t('admin.roles.roleColumn')}</Table.Th>
              <Table.Th>{t('admin.roles.level')}</Table.Th>
              <Table.Th>{t('admin.roles.builtinColumn')}</Table.Th>
              <Table.Th>{t('admin.common.actions')}</Table.Th>
            </Table.Tr>
          </Table.Thead>
          <Table.Tbody>
            {roles.map((r) => (
              <Table.Tr key={r.name}>
                <Table.Td>{r.name}</Table.Td>
                <Table.Td>{r.level}</Table.Td>
                <Table.Td>{r.builtin ? <Badge>{t('admin.roles.builtinBadge')}</Badge> : null}</Table.Td>
                <Table.Td>
                  <Button
                  size="xs"
                  color="red"
                  variant="default"
                  disabled={busy || r.builtin}
                  onClick={() => remove(r.name)}
                  >
                  {t('admin.common.delete')}
                  </Button>
                </Table.Td>
              </Table.Tr>
            ))}
          </Table.Tbody>
        </Table>
      </Stack>
     )
}

export default RolesTab
