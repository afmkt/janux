import { useCallback, useState } from 'react'
import { Alert, Stack, Switch, Text, Title } from '@mantine/core'
import {
  openapiCaptchaConfig,
  openapiCaptchaSetConfig,
  type OpenapiCaptchaCaptchaTenantConfig,
} from '../../api'
import { envelope } from '../api'
import { useApi, useMount } from '../common'

// The tenant-level ALTCHA captcha switch. Janux's sign-in and sign-up share
// one request API per factor, so when the switch is ON the shared endpoints
// (email link request, SMS OTP request, TOTP onboarding) demand a solved
// proof-of-work payload: sign-up always proves a human, and the
// message-dispatching sign-in paths can no longer be used as an email/SMS
// flooding tool. Passkey and social sign-in stay ungated (the authenticator /
// IdP vouches). The login page learns the state from discovery, not here.
function SecurityTab() {
  const { busy, error, run } = useApi()
  const [captchaEnabled, setCaptchaEnabled] = useState<boolean | null>(null)
  const [notice, setNotice] = useState<string | null>(null)

  const load = useCallback(async () => {
    const { ok, data } = await run(() => openapiCaptchaConfig())
    if (!ok) return
    const cfg = envelope<OpenapiCaptchaCaptchaTenantConfig>(data).data
    setCaptchaEnabled(cfg?.captcha_enabled ?? false)
  }, [run])

  useMount(load)

  const save = async (captcha_enabled: boolean) => {
    if (captcha_enabled === captchaEnabled) return
    setNotice(null)
    const { ok } = await run(() => openapiCaptchaSetConfig({ body: { captcha_enabled } }))
    if (!ok) return
    setCaptchaEnabled(captcha_enabled)
    setNotice(
      `CAPTCHA is now ${captcha_enabled ? 'enabled' : 'disabled'} for sign-in and sign-up.`,
    )
  }

  return (
    <Stack gap="md">
      <Title order={4}>Sign-in / sign-up CAPTCHA</Title>
      <Text size="xs" c="dimmed">
        ALTCHA proof-of-work (no cookies, no tracking, no image puzzles). When
        enabled, the sign-in and sign-up request ceremonies — email magic
        link, SMS one-time code, and TOTP account onboarding — require a
        solved CAPTCHA before the server dispatches a message or provisions an
        account. Sign-up always proves a human; sign-in through the
        message-dispatching factors is gated so Janux cannot be used as a
        flooding tool. Passkey and social sign-in are not gated. The login
        page picks the state up automatically from discovery.
      </Text>
      {notice && (
        <Alert color="green" withCloseButton onClose={() => setNotice(null)}>
          {notice}
        </Alert>
      )}
      {error && <Alert color="red">{error}</Alert>}
      <Switch
        label="Require CAPTCHA for sign-in / sign-up requests"
        labelPosition="left"
        checked={captchaEnabled ?? false}
        onChange={(e) => void save(e.currentTarget.checked)}
        disabled={busy || captchaEnabled === null}
      />
      <Text size="xs" c="dimmed">
        {captchaEnabled
          ? 'Enabled — the login page shows the captcha widget and the request endpoints refuse submissions without a solved challenge.'
          : 'Disabled — the login page shows no widget and the request endpoints accept submissions without a captcha.'}
      </Text>
    </Stack>
  )
}

export default SecurityTab