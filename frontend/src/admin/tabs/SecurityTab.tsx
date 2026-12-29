import { useCallback, useState } from 'react'
import { useTranslation } from 'react-i18next'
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
  const { t } = useTranslation()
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
      captcha_enabled
        ? t('admin.security.noticeEnabled')
        : t('admin.security.noticeDisabled'),
    )
  }

  return (
    <Stack gap="md">
      <Title order={4}>{t('admin.security.title')}</Title>
      <Text size="xs" c="dimmed">
        {t('admin.security.description')}
      </Text>
      {notice && (
        <Alert color="green" withCloseButton onClose={() => setNotice(null)}>
          {notice}
        </Alert>
      )}
      {error && <Alert color="red">{error}</Alert>}
      <Switch
        label={t('admin.security.requireCaptcha')}
        labelPosition="left"
        checked={captchaEnabled ?? false}
        onChange={(e) => void save(e.currentTarget.checked)}
        disabled={busy || captchaEnabled === null}
      />
      <Text size="xs" c="dimmed">
        {captchaEnabled
          ? t('admin.security.enabledHint')
          : t('admin.security.disabledHint')}
      </Text>
    </Stack>
  )
}

export default SecurityTab