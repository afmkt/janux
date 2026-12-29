import { useState } from 'react'
import { useTranslation } from 'react-i18next'
import { Alert, Button, Group, Text, TextInput } from '@mantine/core'
import { openapiTotpEnroll, openapiTotpVerify } from '../../api'
import { SESSION_COOKIE } from '../../shared/session'
import { TotpInput } from '../../shared/TotpInput'
import { envelope, type AuthSignal } from '../api'
import { ErrorAlert } from '../ErrorAlert'
import { useApi, useWhoami } from '../common'

function SignalPanel({ kind, onDone }: { kind: AuthSignal; onDone: () => void }) {
  const { t } = useTranslation()
  const { me } = useWhoami()
  const { busy, error, run, setError } = useApi()
  const [stage, setStage] = useState<'code1' | 'code2'>('code1')
  const [credName, setCredName] = useState('default')
  const [code, setCode] = useState('')
  const [stepToken, setStepToken] = useState('')

  if (kind === 'reauth') {
    return (
        <Alert color="orange" title={t('admin.signal.reauthTitle')} withCloseButton onClose={onDone}>
          <Text size="sm">
            {t('admin.signal.reauthMessage')}
          </Text>
          <Button
        mt="sm"
        size="xs"
        variant="default"
        onClick={() => {
             window.location.href = '/login?redirect_uri=%2Fadmin'
            }}
        >
         {t('admin.signal.goToSignIn')}
         </Button>
        </Alert>
        )
    }

  const submit = async (codeArg?: string) => {
    const finalCode = (codeArg ?? code).trim()
    if (!me || !finalCode) return
    if (stage === 'code1') {
        // Step 1: the CURRENT code exchanges for a one-time step-up token
        // (the server consumes the code and re-exposes nothing).
      const { ok, data } = await run(() =>
        openapiTotpEnroll({ body: { name: credName.trim() || 'default', code: finalCode } }),
         )
      if (!ok) return
      const token = envelope<{ token?: string }>(data).data?.token
      if (!token) return setError(t('admin.signal.stepUpMissing'))
      setStepToken(token)
      setStage('code2')
      setCode('')
      return
       }
      // Step 2: the NEXT code completes the step-up; the re-minted session
      // lands in the HttpOnly cookie (G-139) carrying the totp factor.
    const { ok } = await run(() =>
      openapiTotpVerify({
        body: {
          user: me.username,
          name: credName.trim() || 'default',
          code: finalCode,
          token: stepToken,
          cookie: SESSION_COOKIE,
           },
          })
    )
    if (!ok) return
    onDone()
     }

  return (
       <Alert color="blue" title={t('admin.signal.stepUpTitle')} withCloseButton onClose={onDone}>
        <ErrorAlert error={error} />
        <Text size="sm">
         {stage === 'code1'
          ? t('admin.signal.stepUpCode1')
          : t('admin.signal.stepUpCode2')}
        </Text>
        <Group mt="sm">
         <TextInput
         label={t('admin.signal.credentialNameLabel')}
         placeholder={t('admin.signal.defaultPlaceholder')}
         value={credName}
         onChange={(e) => setCredName(e.currentTarget.value)}
         disabled={busy || stage === 'code2'}
         size="xs"
             />
         <TotpInput
         label={t('admin.signal.codeLabel')}
         value={code}
         onChange={setCode}
         onComplete={(v) => void submit(v)}
         disabled={busy || !me}
             />
         <Button size="xs" onClick={() => void submit()} loading={busy} disabled={!me || !code.trim()}>
          {stage === 'code1' ? t('admin.signal.continue') : t('admin.signal.completeStepUp')}
          </Button>
        </Group>
        {!me && (
         <Text size="xs" c="dimmed" mt="xs">
          {t('admin.signal.loadingIdentity')}
          </Text>
          )}
        </Alert>
        )
}

export default SignalPanel
