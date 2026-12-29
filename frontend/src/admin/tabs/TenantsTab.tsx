import { useState } from 'react'
import { useTranslation } from 'react-i18next'
import { Button, Group, Stack, Table, TextInput } from '@mantine/core'
import { openapiAdminAllTenants, openapiAdminNewTenant, openapiAdminRemoveTenant } from '../../api'
import { ErrorAlert } from '../ErrorAlert'
import { useCrud } from '../common'

function TenantsTab() {
  const { t } = useTranslation()
  const { items: tenants, error, busy, run, load } = useCrud<string>((query) =>
    openapiAdminAllTenants({ query }),
        )
  const [name, setName] = useState('')
  const [domain, setDomain] = useState('')
  const [admin, setAdmin] = useState('')

  const create = async () => {
    if (!name.trim()) return
    const { ok } = await run(() =>
      openapiAdminNewTenant({
        body: {
          name: name.trim(),
          domain: domain.trim() || null,
          admin: admin.trim() || null,
            },
             }),
             )
    if (!ok) return
    setName('')
    setDomain('')
    setAdmin('')
    void load()
       }

  const remove = async (tenantName: string) => {
    // G-156: the most destructive action in the console confirms first.
    if (!window.confirm(t('admin.tenants.confirmDelete', { name: tenantName }))) return
    const { ok } = await run(() => openapiAdminRemoveTenant({ body: { name: tenantName } }))
    if (!ok) return
    void load()
        }

  return (
        <Stack gap="md">
            <ErrorAlert error={error} />
            <Group>
                <TextInput
              label={t('admin.tenants.newTenant')}
              placeholder={t('admin.tenants.tenantNamePlaceholder')}
              value={name}
              onChange={(e) => setName(e.currentTarget.value)}
              disabled={busy}
                />
                <TextInput
              label={t('admin.tenants.firstDomain')}
              value={domain}
              onChange={(e) => setDomain(e.currentTarget.value)}
              disabled={busy}
                />
                <TextInput
              label={t('admin.tenants.firstAdmin')}
              value={admin}
              onChange={(e) => setAdmin(e.currentTarget.value)}
              disabled={busy}
                />
                <Button onClick={create} loading={busy} mt="lg">
                {t('admin.common.create')}
                </Button>
             </Group>
             <Table>
               <Table.Thead>
                 <Table.Tr>
                   <Table.Th>{t('admin.tenants.tenantColumn')}</Table.Th>
                   <Table.Th>{t('admin.common.actions')}</Table.Th>
                 </Table.Tr>
               </Table.Thead>
               <Table.Tbody>
                 {tenants.map((tenant) => (
                   <Table.Tr key={tenant}>
                     <Table.Td>{tenant}</Table.Td>
                     <Table.Td>
                       <Button
              size="xs"
              color="red"
              variant="default"
              disabled={busy}
              onClick={() => remove(tenant)}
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

export default TenantsTab
