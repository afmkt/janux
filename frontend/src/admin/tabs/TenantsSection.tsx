import { Divider, Stack, Title } from '@mantine/core'
import TenantsTab from './TenantsTab'
import DomainsTab from './DomainsTab'

// A tenant is a namespace and its domains are the hostnames that resolve into it,
// so the two live on one page instead of as parallel nav entries.
function TenantsSection() {
  return (
    <Stack gap="md">
      <Title order={4}>Tenants</Title>
      <TenantsTab />
      <Divider my="md" />
      <Title order={4}>Domains</Title>
      <DomainsTab />
    </Stack>
  )
}

export default TenantsSection
