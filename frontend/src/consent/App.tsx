import { useCallback, useEffect, useState } from 'react'
import {
  Alert,
  Button,
  Container,
  Group,
  List,
  Stack,
  Text,
  Title,
} from '@mantine/core'
import '@mantine/core/styles.css'
import { useTranslation } from 'react-i18next'
import { BrandMount } from '../shared/Brand'
import { LanguageSwitcher } from '../shared/LanguageSwitcher'
import { ThemeProvider } from '../shared/providers'
import { clearSession } from '../shared/session'

const consentState = new URLSearchParams(window.location.search).get('state')

interface ConsentInfo {
  client_id: string
  scopes: { scope: string; label: string }[]
  username?: string
}

function backToLogin(): void {
  window.location.href = `/login?redirect_uri=${encodeURIComponent(
    `/consent?state=${consentState}`,
  )}`
}

function App() {
  const { t } = useTranslation()
  const [info, setInfo] = useState<ConsentInfo | null>(null)
  const [error, setError] = useState<string | null>(() =>
    consentState ? null : t('consent.missingState'),
  )
  const [busy, setBusy] = useState(false)

  useEffect(() => {
    if (!consentState) return
    // G-139: the session travels in the HttpOnly cookie the browser
    // attaches automatically — a missing or expired session surfaces as
    // the 401 below, which routes back through login.
    fetch(`/consent/info?state=${encodeURIComponent(consentState)}`)
      .then(async (res) => {
        const data = (await res.json().catch(() => ({}))) as {
          ok?: boolean
          data?: ConsentInfo
          detail?: string
        }
        if (res.status === 401) {
          clearSession()
          backToLogin()
          return
        }
        if (!res.ok || !data.data) {
          throw new Error(data.detail ?? t('consent.loadFailed', { status: res.status }))
        }
        setInfo(data.data)
      })
      .catch((e: Error) => setError(e.message))
  }, [])

  const decide = useCallback(async (decision: 'accept' | 'deny') => {
    if (!consentState) return
    setBusy(true)
    setError(null)
    try {
      const res = await fetch('/consent', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ state: consentState, decision }),
      })
      if (res.status === 401) {
        clearSession()
        backToLogin()
        return
      }
      const data = (await res.json().catch(() => ({}))) as { redirect?: string; detail?: string }
      if (data.redirect) {
        window.location.href = data.redirect
        return
      }
      throw new Error(data.detail ?? t('consent.submitFailed'))
    } catch (e) {
      setError((e as Error).message)
      setBusy(false)
    }
  }, [t])

  return (
    <ThemeProvider>
      <Container size="xs" py="xl">
        <Stack gap="md">
          <Group justify="space-between" align="center" wrap="nowrap" mb={2}>
            <BrandMount />
            <LanguageSwitcher />
          </Group>
          <div>
            <Title order={2}>{t('consent.title')}</Title>
            {info && (
              <Text c="dimmed" size="sm">
                {t('consent.accessRequest', { client: info.client_id })}
              </Text>
            )}
            {info?.username && (
              <Text size="sm" mt={4}>
                {t('consent.signedInAs', { user: info.username })}
              </Text>
            )}
          </div>

          {error && <Alert color="red">{error}</Alert>}

          {info && (
            <>
              {info.scopes.length > 0 ? (
                <List>
                  {info.scopes.map((s) => (
                    <List.Item key={s.scope}>{s.label}</List.Item>
                  ))}
                </List>
              ) : (
                <Text c="dimmed" size="sm">
                  {t('consent.noPermissions')}
                </Text>
              )}
              <Button fullWidth onClick={() => decide('accept')} loading={busy}>
                {t('consent.allow')}
              </Button>
              <Button
                variant="default"
                fullWidth
                onClick={() => decide('deny')}
                disabled={busy}
              >
                {t('consent.deny')}
              </Button>
            </>
          )}

          {!info && !error && <Text c="dimmed">{t('common.loading')}</Text>}
        </Stack>
      </Container>
    </ThemeProvider>
  )
}

export default App
