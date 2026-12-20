import { useEffect, useState } from 'react'
import {
  Alert,
  Button,
  Container,
  Group,
  List,
  Stack,
  Text,
  TextInput,
  Title,
} from '@mantine/core'
import '@mantine/core/styles.css'
import { useTranslation } from 'react-i18next'
import { BrandMount } from '../shared/Brand'
import { LanguageSwitcher } from '../shared/LanguageSwitcher'
import { ThemeProvider } from '../shared/providers'

const urlCode = new URLSearchParams(window.location.search).get('user_code')

interface DeviceInfo {
  client_id: string
  scopes: { scope: string; label: string }[]
}

interface InfoResponse {
  data?: DeviceInfo
  detail?: string
}

interface ApproveResponse {
  status?: string
  already_processed?: boolean
  redirect?: string
  detail?: string
}

type Phase = 'enter-code' | 'details' | 'done'

function loginRedirect(code: string): string {
  return `/login?redirect_uri=${encodeURIComponent(`/device-login?user_code=${code}`)}`
}

function App() {
  const { t } = useTranslation()
  const [phase, setPhase] = useState<Phase>(urlCode ? 'details' : 'enter-code')
  const [code, setCode] = useState(urlCode ?? '')
  const [info, setInfo] = useState<DeviceInfo | null>(null)
  const [result, setResult] = useState<string | null>(null)
  const [error, setError] = useState<string | null>(null)
  const [busy, setBusy] = useState(() => Boolean(urlCode))

  useEffect(() => {
    if (!urlCode) return
    fetch(`/device-login/info?user_code=${encodeURIComponent(urlCode)}`)
      .then(async (res) => {
        const data = (await res.json().catch(() => ({}))) as InfoResponse
        if (!res.ok || !data.data) {
          throw new Error(data.detail ?? t('device.unknownCode', { status: res.status }))
        }
        setInfo(data.data)
      })
      .catch((e: Error) => {
        setError(e.message)
        setPhase('enter-code')
      })
      .finally(() => setBusy(false))
  }, [])

  const submitCode = async () => {
    const trimmed = code.trim()
    if (!trimmed) return
    setBusy(true)
    setError(null)
    try {
      const res = await fetch(`/device-login/info?user_code=${encodeURIComponent(trimmed)}`)
      const data = (await res.json().catch(() => ({}))) as InfoResponse
      if (!res.ok || !data.data) {
        throw new Error(data.detail ?? t('device.unknownCode', { status: res.status }))
      }
      setInfo(data.data)
      setPhase('details')
    } catch (e) {
      setError((e as Error).message)
    } finally {
      setBusy(false)
    }
  }

  const decide = async (action: 'approve' | 'deny') => {
    const trimmed = code.trim()
    if (!trimmed) return
    setBusy(true)
    setError(null)
    try {
      // G-139: the session travels in the HttpOnly cookie the browser
      // attaches automatically; a 401 falls back to login, carrying the
      // code through so the decision can be retried after signing in.
      const res = await fetch('/device-login/approve', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ user_code: trimmed, action }),
      })
      const data = (await res.json().catch(() => ({}))) as ApproveResponse
      if (res.status === 401) {
        window.location.href = data.redirect ?? loginRedirect(trimmed)
        return
      }
      if (!res.ok) {
        throw new Error(data.detail ?? t('device.submitFailed', { status: res.status }))
      }
      setResult(
        data.already_processed
          ? t('device.alreadyProcessed', { status: data.status ?? 'processed' })
          : t('device.authorized', { status: data.status ?? 'processed' }),
      )
      setPhase('done')
    } catch (e) {
      setError((e as Error).message)
    } finally {
      setBusy(false)
    }
  }

  return (
    <ThemeProvider>
      <Container size="xs" py="xl">
        <Stack gap="md">
          <Group justify="space-between" align="center" wrap="nowrap" mb={2}>
            <BrandMount />
            <LanguageSwitcher />
          </Group>
          <div>
            <Title order={2}>{t('device.title')}</Title>
            <Text c="dimmed" size="sm">
              {t('device.subtitle')}
            </Text>
          </div>

          {error && <Alert color="red">{error}</Alert>}
          {result && <Alert color="green">{result}</Alert>}

          {phase === 'enter-code' && (
            <>
              <TextInput
                label={t('device.code')}
                placeholder={t('device.codePlaceholder')}
                value={code}
                onChange={(e) => setCode(e.currentTarget.value)}
                disabled={busy}
              />
              <Button fullWidth onClick={submitCode} loading={busy}>
                {t('device.continue')}
              </Button>
            </>
          )}

          {phase === 'details' && info && (
            <>
              <Text c="dimmed" size="sm">
                <b>{info.client_id}</b> {t('device.accessRequestTail')}
              </Text>
              {info.scopes.length > 0 ? (
                <List>
                  {info.scopes.map((s) => (
                    <List.Item key={s.scope}>{s.label}</List.Item>
                  ))}
                </List>
              ) : (
                <Text c="dimmed" size="sm">{t('device.noPermissions')}</Text>
              )}
              <Button fullWidth onClick={() => decide('approve')} loading={busy}>
                {t('device.approve')}
              </Button>
              <Button variant="default" fullWidth onClick={() => decide('deny')} disabled={busy}>
                {t('device.deny')}
              </Button>
              <Button
                variant="subtle"
                fullWidth
                disabled={busy}
                onClick={() => {
                  setPhase('enter-code')
                  setInfo(null)
                  setError(null)
                }}
              >
                {t('device.useDifferentCode')}
              </Button>
            </>
          )}

          {phase === 'details' && !info && busy && <Text c="dimmed">{t('common.loading')}</Text>}
        </Stack>
      </Container>
    </ThemeProvider>
  )
}

export default App
