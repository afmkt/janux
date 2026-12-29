import { useTranslation } from 'react-i18next'
import { Divider, Stack, Title } from '@mantine/core'
import TenantsTab from './TenantsTab'
import DomainsTab from './DomainsTab'
import DefaultRolesSection from './DefaultRolesSection'

// A tenant is a namespace and its domains are the hostnames that resolve into it,
// so the two live on one page instead of as parallel nav entries. The
// new-user default-role set is the third per-tenant knob and lives here too:
// tenant lifecycle is root's surface, while the default-roles section is the
// admin-side surface for onboarding new accounts.
function TenantsSection() {
  const { t } = useTranslation()
  return (
    <Stack gap="md">
      <Title order={4}>{t('admin.tenantsSection.tenants')}</Title>
      <TenantsTab />
      <Divider my="md" />
      <DefaultRolesSection />
      <Divider my="md" />
      <Title order={4}>{t('admin.tenantsSection.domains')}</Title>
      <DomainsTab />
    </Stack>
  )
}

export default TenantsSection
