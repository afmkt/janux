import { Alert, Button, Card, Stack } from '@mantine/core'
import { useState } from 'react'
import { useWhoami } from '../common'
import { ApiKeySection } from './ApiKeySection'
import { CredentialsSection } from './CredentialsSection'
import { OAuth2ClientSection } from './OAuth2ClientSection'

// The two-factor nudge (credential-first D9): a ONE-TIME dismissal per
// account. The stored value is the dismissed account's user id — any other
// account sees the nudge fresh. Persisted so a console reload does not
// nag twice.
const NUDGE_DISMISSED_KEY = 'janux:second-factor-nudge-dismissed'

/**
 * The self-service Account page: the signed-in user's own credential lifecycle
 * (list, add, remove), API keys, and their own OAuth2 client registrations,
 * via the shared sections. There is no user picker — managing another user
 * lives on their detail page (`#users/<name>`).
 */
function AccountTab() {
  const { me } = useWhoami()
  const [dismissedFor, setDismissedFor] = useState<string | null>(() =>
    localStorage.getItem(NUDGE_DISMISSED_KEY),
  )
  if (!me) return null

  // Non-blocking anti-lockout reminder (D9): fewer than two login factors
  // and losing the one that remains locks the account out. The whoami
  // provider refreshes after credential changes, so the nudge disappears
  // on its own once a second factor lands (unless dismissed).
  const showNudge = me.needs_second_factor && dismissedFor !== me.user
  const dismissNudge = () => {
    localStorage.setItem(NUDGE_DISMISSED_KEY, me.user)
    setDismissedFor(me.user)
  }

  return (
    <Stack gap="md">
      {showNudge && (
        <Alert color="yellow" title="Add a second sign-in method">
          {me.factor_count === 0
            ? 'This account has no sign-in method on file. '
            : `This account can currently sign in with ${me.factor_count} method${me.factor_count === 1 ? '' : 's'}. `}
          If you lose it, you are locked out. Add an email, mobile number,
          passkey, or authenticator app in the credentials section below.
          <Button variant="subtle" size="xs" mt="xs" onClick={dismissNudge}>
            Dismiss
          </Button>
        </Alert>
      )}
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