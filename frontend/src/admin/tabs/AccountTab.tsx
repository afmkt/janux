import { Card, Stack } from '@mantine/core'
import { useWhoami } from '../common'
import { ApiKeySection } from './ApiKeySection'
import { CredentialsSection } from './CredentialsSection'
import { OAuth2ClientSection } from './OAuth2ClientSection'

/**
 * The self-service Account page: the signed-in user's own credential lifecycle
 * (list, add, remove), API keys, and their own OAuth2 client registrations,
 * via the shared sections. There is no user picker — managing another user
 * lives on their detail page (`#users/<name>`).
 */
function AccountTab() {
  const { me } = useWhoami()
  if (!me) return null
  return (
    <Stack gap="md">
      <CredentialsSection target={me.username} />
      <Card withBorder padding="md" radius="md">
        <ApiKeySection />
      </Card>
      <Card withBorder padding="md" radius="md">
        <OAuth2ClientSection />
      </Card>
    </Stack>
  )
}

export default AccountTab