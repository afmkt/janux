import { useCallback, useState } from 'react'
import { Trans, useTranslation } from 'react-i18next'
import {
  Alert,
  Badge,
  Button,
  Card,
  Group,
  Stack,
  Table,
  Text,
  TextInput,
  Title,
} from '@mantine/core'
import {
  openapiEmailAdd,
  openapiEmailAttach,
  openapiEmailListEmails,
  openapiEmailRemove,
  openapiEmailRemoveSelf,
  openapiOtpAdd,
  openapiOtpAddVerify,
  openapiOtpAttach,
  openapiOtpAttachVerify,
  openapiOtpListMobiles,
  openapiOtpRemove,
  openapiOtpRemoveSelf,
  openapiPasskeyDeactivate,
  openapiPasskeyRemove,
  openapiPasskeyRequest,
  openapiPasskeyVerify,
  openapiSocialAllOauth2,
  openapiSocialUnlinkSelf,
  openapiTotpEnroll,
  openapiTotpListTotp,
  openapiTotpRemoveSelf,
  openapiTotpRemoveTotp,
  openapiTotpVerify,
} from '../../api'
import { TotpInput } from '../../shared/TotpInput'
import { SESSION_COOKIE } from '../../shared/session'
import { base64urlToBytes, bytesToBase64url, challengeOptions } from '../../login/webauthn'
import { fetchDiscovery, type SocialProvider } from '../../login/api'
import { envelope, pageItems } from '../api'
import { ErrorAlert } from '../ErrorAlert'
import { useApi, useMount, useWhoami, isAdmin } from '../common'

interface TotpRecord {
  name: string
  active: boolean
}

interface SocialBinding {
  provider: string
  provider_user_id: string
}

interface CredentialsSectionProps {
  /**
   * The account this section manages. It is *self* mode when this is the
   * signed-in user (self-service ceremonies); otherwise it is *admin* mode
   * (recovery levers + vouched/possession attach), gated by `canManage`.
   */
  target: string
  /**
   * Admin-mode gate: whether the caller outranks the target on the role ladder
   * (the server's H3 `require_above_user`). Ignored in self mode. `undefined`
   * (still resolving) renders the actions and lets the server gate; `false`
   * disables them with an explanation.
   */
  canManage?: boolean
}

/**
 * The credential lifecycle for one account, shared by the self-service Account
 * page and the admin user-detail page. One component, two modes:
 *
 * - **self** (`target` is the signed-in user): list the account's email/mobile,
 *   run the ownership-proven add ceremonies (email, mobile, passkey, TOTP,
 *   social), and drop all passkeys.
 * - **admin** (`target` is another user): list the target's email/mobile/TOTP,
 *   vouch an email or prove a mobile (bootstrap/repair), and exercise the
 *   recovery levers — all gated by `canManage` (the caller must outrank the
 *   target, mirroring the server's H3 level gate).
 *
 * The endpoint choice follows the mode exactly as `apikeySurface` does for API
 * keys: self-service routes under `/api/v1/auth`, admin routes under
 * `/api/v1/admin`.
 */
export function CredentialsSection({ target, canManage }: CredentialsSectionProps) {
  const { t } = useTranslation()
  const { me, refresh } = useWhoami()
  const { busy, error, run, setError } = useApi()
  const [notice, setNotice] = useState<string | null>(null)

  const admin = isAdmin(me)
  const isSelf = me ? target === me.username : false
  // A non-admin may only ever manage its own account; deep-linking to another
  // user's page is a dead end (every credential route is admin- or self-gated).
  const restricted = !isSelf && !admin
  // In admin mode the actions follow the level gate; in self mode they are
  // always the account holder's to exercise.
  const manageable = isSelf ? true : canManage !== false

  // ── listings ──────────────────────────────────────────────────────────────
  const [emails, setEmails] = useState<string[]>([])
  const [mobiles, setMobiles] = useState<string[]>([])
  const [totps, setTotps] = useState<TotpRecord[]>([])

  // ── add-ceremony state ────────────────────────────────────────────────────
  const [email, setEmail] = useState('')
  const [mobile, setMobile] = useState('')
  const [otpToken, setOtpToken] = useState<string | null>(null)
  const [otpCode, setOtpCode] = useState('')
  const [credName, setCredName] = useState('default')
  const [pending, setPending] = useState<{ token: string; uri: string; qr: string } | null>(null)
  const [code, setCode] = useState('')
  // Social providers the operator has configured, from the public discovery
  // document (the login page's source) — no admin-gated provider list.
  // `id` is the routing UUID; `name` is the operator-chosen label the UI
  // renders ("Continue with {name}" on the login page, "Connect {name}" here).
  const [socialProviders, setSocialProviders] = useState<SocialProvider[]>([])

  // The account's own social bindings (provider + IdP subject), from the
  // self-scoped identity list.
  const [socialBindings, setSocialBindings] = useState<SocialBinding[]>([])

  // Load the listings for the current mode. `name` omitted → the caller's own
  // user (the list endpoints are session-hooped and self-scoped); an admin
  // naming the target reads that user's credentials. Re-runs when the mode
  // resolves (whoami lands) or the target changes.
  const load = useCallback(async () => {
    if (!me || restricted) return
    const identifier = isSelf ? null : target
    const e = await run(() =>
      openapiEmailListEmails({ body: { identifier }, query: { limit: 200, offset: 0 } }),
    )
    if (e.ok) setEmails(pageItems<{ email: string }>(e.data).map((r) => r.email))
    const m = await run(() =>
      openapiOtpListMobiles({ body: { identifier }, query: { limit: 200, offset: 0 } }),
    )
    if (m.ok) setMobiles(pageItems<{ mobile: string }>(m.data).map((r) => r.mobile))
    // TOTP records: self lists its own, an admin the target's.
    const totpRes = await run(() => openapiTotpListTotp({ body: { identifier } }))
    if (totpRes.ok) setTotps(pageItems<TotpRecord>(totpRes.data))
    if (isSelf) {
      // Social: configured providers (discovery) + the account's own bindings.
      try {
        const d = await fetchDiscovery()
        setSocialProviders(d.janux_factors?.social?.providers ?? [])
      } catch {
        // Discovery unreachable: leave the Connect list empty.
      }
      const b = await run(() => openapiSocialAllOauth2({ body: { identifier: null } }))
      if (b.ok) setSocialBindings(envelope<SocialBinding[]>(b.data).data ?? [])
    }
  }, [run, me, restricted, isSelf, target])
  useMount(load)

  // ── self-service add ceremonies (ownership-proven) ────────────────────────
  const addEmail = async () => {
    if (!email.trim()) return
    setNotice(null)
    const res = isSelf
      ? await run(() => openapiEmailAdd({ body: { email: email.trim() } }))
      : await run(() => openapiEmailAttach({ body: { email: email.trim(), identifier: target } }))
    if (!res.ok) return
    const sent = email.trim()
    setEmail('')
    setNotice(
      isSelf
        ? t('admin.credentials.emailSentSelf')
        : t('admin.credentials.vouchedNotice', { address: sent, target }),
    )
    void load()
  }

  const addMobile = async () => {
    if (!mobile.trim()) return
    setNotice(null)
    // Both add paths return the ceremony token in `jwt`.
    const res = isSelf
      ? await run(() => openapiOtpAdd({ body: { mobile: mobile.trim() } }))
      : await run(() => openapiOtpAttach({ body: { mobile: mobile.trim(), identifier: target } }))
    if (!res.ok) return
    const token = (res.data as { jwt?: string } | null)?.jwt
    if (!token) return setError(t('admin.credentials.noCeremonyToken'))
    setOtpToken(token)
  }

  const confirmMobile = async () => {
    if (!otpToken || !otpCode.trim()) return
    setNotice(null)
    const res = isSelf
      ? await run(() =>
          openapiOtpAddVerify({ body: { token: otpToken, code: otpCode.trim() } }),
        )
      : await run(() =>
          openapiOtpAttachVerify({ body: { identifier: target, token: otpToken, code: otpCode.trim() } }),
        )
    if (!res.ok) return
    setOtpToken(null)
    setOtpCode('')
    setMobile('')
    setNotice(isSelf ? t('admin.credentials.mobileAdded') : t('admin.credentials.mobileProven', { target }))
    void load()
  }

  const addPasskey = async () => {
    if (!me) return
    setNotice(null)
    const req = await run(() => openapiPasskeyRequest({ body: me.username }))
    if (!req.ok) return
    const challenge = req.data as { publicKey?: PublicKeyCredentialCreationOptionsJSON; token?: string }
    // The server nests the webAuthn options one level under the challenge
    // response's own `publicKey`; unwrap to the DOM options.
    const opts = challengeOptions(challenge.publicKey)
    const token = challenge.token
    if (!opts || !token) {
      setError(t('admin.credentials.badChallenge'))
      return
    }
    // The server sends the WebAuthn JSON wire shape; convert the base64url
    // fields to buffers and hand the DOM API its own type.
    const publicKey = {
      ...opts,
      challenge: base64urlToBytes(opts.challenge),
      user: {
        ...opts.user,
        id: base64urlToBytes(opts.user.id),
      },
      excludeCredentials: (opts.excludeCredentials ?? []).map((c) => ({
        id: base64urlToBytes(c.id),
        type: 'public-key',
        transports: c.transports,
      })),
    } as unknown as PublicKeyCredentialCreationOptions
    try {
      const credential = (await navigator.credentials.create({ publicKey })) as
        | PublicKeyCredential
        | null
      if (!credential) {
        setError(t('admin.credentials.passkeyCancelled'))
        return
      }
      const att = credential.response as AuthenticatorAttestationResponse
      const verify = await run(() =>
        openapiPasskeyVerify({
          body: {
            username: me.username,
            credential: {
              id: credential.id,
              rawId: bytesToBase64url(credential.rawId),
              type: credential.type,
              response: {
                clientDataJSON: bytesToBase64url(att.clientDataJSON),
                attestationObject: bytesToBase64url(att.attestationObject),
              },
            },
            token,
            cookie: SESSION_COOKIE,
          },
        }),
      )
      if (!verify.ok) return
      setNotice(t('admin.credentials.passkeyRegistered'))
      refresh()
    } catch (e) {
      setError(e instanceof Error ? e.message : t('admin.credentials.passkeyRegistrationFailed'))
    }
  }

  // TOTP enrollment: mint a secret + enrollment token, then prove possession
  // with a code to activate the record and re-mint the session.
  const startEnroll = async () => {
    if (!credName.trim()) return
    setNotice(null)
    const { ok, data } = await run(() => openapiTotpEnroll({ body: { name: credName.trim() } }))
    if (!ok) return
    const d = envelope<{ token?: string; uri?: string; qr?: string }>(data).data
    if (!d?.token) return setError(t('admin.credentials.badEnrollResponse'))
    setPending({ token: d.token, uri: d.uri ?? '', qr: d.qr ?? '' })
  }

  const confirmEnroll = async (codeArg?: string) => {
    const finalCode = (codeArg ?? code).trim()
    if (!me || !pending || !finalCode) return
    const { ok } = await run(() =>
      openapiTotpVerify({
        body: {
          user: me.username,
          name: credName.trim(),
          code: finalCode,
          token: pending.token,
          cookie: SESSION_COOKIE,
        },
      }),
    )
    if (!ok) return
    setPending(null)
    setCode('')
    setNotice(t('admin.credentials.totpEnrolledNotice'))
    refresh()
  }

  // A "Connect {name}" link starts the session-gated OAuth dance at the link
  // endpoint, landing back on /admin with a result marker the console surfaces.
  const connectSocial = (id: string) => {
    const url = `/api/v1/auth/social/${encodeURIComponent(id)}/link?redirect_uri=${encodeURIComponent('/admin')}`
    window.location.assign(url)
  }

  // A binding only carries the provider's routing UUID — render the
  // operator-chosen label ("janux-a") when discovery knows it, and surface
  // the IdP subject on hover so two bindings of one provider stay
  // distinguishable.
  const providerLabel = (id: string) => socialProviders.find((p) => p.id === id)?.name || id

  // ── removals ──────────────────────────────────────────────────────────────
  // Self: deactivate every passkey of the account (sudo-gated).
  const removePasskeys = async () => {
    if (
      !window.confirm(t('admin.credentials.deactivateAllPasskeysConfirm'))
    )
      return
    setNotice(null)
    const { ok } = await run(() => openapiPasskeyRemove())
    if (!ok) return
    setNotice(t('admin.credentials.allPasskeysDeactivated'))
  }

  // Self: remove one of the account's own email / mobile credentials. The
  // server refuses a removal that would leave no login factor (the G-101
  // last-factor guard) and the reason surfaces as the error below.
  const removeSelfEmail = async (address: string) => {
    if (!window.confirm(t('admin.credentials.removeEmailConfirmSelf', { address }))) return
    setNotice(null)
    const { ok } = await run(() => openapiEmailRemoveSelf({ body: { email: address } }))
    if (!ok) return
    setNotice(t('admin.credentials.removedEmail', { address }))
    void load()
  }

  const removeSelfMobile = async (number: string) => {
    if (!window.confirm(t('admin.credentials.removeMobileConfirmSelf', { number }))) return
    setNotice(null)
    const { ok } = await run(() => openapiOtpRemoveSelf({ body: { mobile: number } }))
    if (!ok) return
    setNotice(t('admin.credentials.removedMobile', { number }))
    void load()
  }

  // Admin: the recovery levers, each gated server-side (H3 level gate).
  const deactivatePasskeys = async () => {
    if (!window.confirm(t('admin.credentials.deactivatePasskeysOfConfirm', { target }))) return
    setNotice(null)
    const { ok } = await run(() => openapiPasskeyDeactivate({ body: { identifier: target } }))
    if (!ok) return
    setNotice(t('admin.credentials.allPasskeysDeactivated'))
  }

  const removeEmail = async (address: string) => {
    if (!window.confirm(t('admin.credentials.removeEmailConfirmAdmin', { address, target }))) return
    setNotice(null)
    const { ok } = await run(() => openapiEmailRemove({ query: { identifier: target, email: address } }))
    if (!ok) return
    setNotice(t('admin.credentials.removedEmail', { address }))
    void load()
  }

  const removeMobile = async (number: string) => {
    if (!window.confirm(t('admin.credentials.removeMobileConfirmAdmin', { number, target }))) return
    setNotice(null)
    const { ok } = await run(() => openapiOtpRemove({ query: { identifier: target, mobile: number } }))
    if (!ok) return
    setNotice(t('admin.credentials.removedMobile', { number }))
    void load()
  }

  const removeTotp = async (name: string) => {
    if (!window.confirm(t('admin.credentials.removeTotpConfirmAdmin', { name, target }))) return
    setNotice(null)
    const { ok } = await run(() => openapiTotpRemoveTotp({ body: { identifier: target, totp: name } }))
    if (!ok) return
    setNotice(t('admin.credentials.removedTotp', { name }))
    void load()
  }

  // Self: remove one of the account's own TOTP records / unlink a social
  // provider. The server refuses a removal that would leave no login factor
  // (the G-101 last-factor guard); the reason surfaces as the error below.
  const removeSelfTotp = async (name: string) => {
    if (!window.confirm(t('admin.credentials.removeTotpConfirmSelf', { name }))) return
    setNotice(null)
    const { ok } = await run(() => openapiTotpRemoveSelf({ body: { totp: name } }))
    if (!ok) return
    setNotice(t('admin.credentials.removedTotp', { name }))
    void load()
  }

  const unlinkSelfSocial = async (provider: string) => {
    if (!window.confirm(t('admin.credentials.unlinkConfirm', { provider }))) return
    setNotice(null)
    const { ok } = await run(() => openapiSocialUnlinkSelf({ body: { provider } }))
    if (!ok) return
    setNotice(t('admin.credentials.unlinked', { provider }))
    void load()
  }

  const qrSrc = pending?.qr
    ? pending.qr.startsWith('data:')
      ? pending.qr
      : `data:image/png;base64,${pending.qr}`
    : null

  if (!me) return null
  if (restricted) {
    return (
      <Card withBorder>
        <Title order={4} mb="sm">
          {t('admin.credentials.title')}
        </Title>
        <Text size="sm" c="dimmed">
          {t('admin.credentials.restrictedMessage')}
        </Text>
      </Card>
    )
  }

  return (
    <Stack gap="md">
      <ErrorAlert error={error} />
      {notice && (
        <Alert color="green" withCloseButton onClose={() => setNotice(null)}>
          {notice}
        </Alert>
      )}
      {!isSelf && !manageable && (
        <Alert color="yellow" title={t('admin.credentials.levelGateTitle')}>
          <Trans
            i18nKey="admin.credentials.levelGateMessage"
            values={{ target }}
            components={{ b: <b /> }}
          >
            You cannot manage <b>{target}</b>&rsquo;s credentials — your role does not outrank
            theirs, so every action below is disabled.
          </Trans>
        </Alert>
      )}

      <div className="two-col">
        {/* Email */}
        <Card withBorder>
          <Title order={5} mb="xs">
            {t('admin.credentials.email')}
          </Title>
          {emails.length > 0 && (
            <>
              <Text size="xs" c="dimmed" mb="xs">
                {isSelf ? t('admin.credentials.currentAddresses') : t('admin.credentials.addressesOn', { target })}
              </Text>
              <Group gap="xs" mb="md" wrap="wrap">
                {emails.map((e) => (
                  <Badge
                    key={e}
                    variant="light"
                    rightSection={
                      manageable ? (
                        <Button
                          size="compact-xs"
                          variant="transparent"
                          color="gray"
                          px={4}
                          disabled={busy}
                          onClick={() => (isSelf ? removeSelfEmail(e) : removeEmail(e))}
                          aria-label={t('admin.credentials.removeItem', { item: e })}
                        >
                          ×
                        </Button>
                      ) : undefined
                    }
                  >
                    {e}
                  </Badge>
                ))}
              </Group>
            </>
          )}
          <Group align="flex-end">
            <TextInput
              label={t('admin.credentials.email')}
              placeholder="you@example.com"
              value={email}
              onChange={(e) => setEmail(e.currentTarget.value)}
              disabled={busy || (!isSelf && !manageable)}
              name="email"
              autoComplete="email"
            />
            <Button
              onClick={addEmail}
              loading={busy}
              disabled={!email.trim() || (!isSelf && !manageable)}
            >
              {isSelf ? t('admin.credentials.sendConfirmation') : t('admin.credentials.vouchEmail')}
            </Button>
          </Group>
          {!isSelf && (
            <Text size="xs" c="dimmed" mt="xs">
              {t('admin.credentials.emailBootstrapHint')}
            </Text>
          )}
        </Card>

        {/* Phone */}
        <Card withBorder>
          <Title order={5} mb="xs">
            {t('admin.credentials.phone')}
          </Title>
          {mobiles.length > 0 && (
            <>
              <Text size="xs" c="dimmed" mb="xs">
                {isSelf ? t('admin.credentials.currentNumbers') : t('admin.credentials.numbersOn', { target })}
              </Text>
              <Group gap="xs" mb="md" wrap="wrap">
                {mobiles.map((m) => (
                  <Badge
                    key={m}
                    variant="light"
                    rightSection={
                      manageable ? (
                        <Button
                          size="compact-xs"
                          variant="transparent"
                          color="gray"
                          px={4}
                          disabled={busy}
                          onClick={() => (isSelf ? removeSelfMobile(m) : removeMobile(m))}
                          aria-label={t('admin.credentials.removeItem', { item: m })}
                        >
                          ×
                        </Button>
                      ) : undefined
                    }
                  >
                    {m}
                  </Badge>
                ))}
              </Group>
            </>
          )}
          {!otpToken ? (
            <Group align="flex-end">
              <TextInput
                label={t('admin.credentials.mobileLabel')}
                placeholder="13800000000"
                value={mobile}
                onChange={(e) => setMobile(e.currentTarget.value)}
                disabled={busy || (!isSelf && !manageable)}
                name="tel"
                autoComplete="tel"
              />
              <Button
                onClick={addMobile}
                loading={busy}
                disabled={!mobile.trim() || (!isSelf && !manageable)}
              >
                {isSelf ? t('admin.credentials.sendSmsCode') : t('admin.credentials.attachMobile')}
              </Button>
            </Group>
          ) : (
            <Group align="flex-end">
              <TextInput
                label={t('admin.credentials.smsCodeLabel')}
                placeholder="123456"
                value={otpCode}
                onChange={(e) => setOtpCode(e.currentTarget.value)}
                disabled={busy}
                inputMode="numeric"
                autoComplete="one-time-code"
              />
              <Button onClick={confirmMobile} loading={busy} disabled={!otpCode.trim()}>
                {t('admin.credentials.confirm')}
              </Button>
              <Button variant="subtle" color="gray" onClick={() => setOtpToken(null)} disabled={busy}>
                {t('admin.common.cancel')}
              </Button>
            </Group>
          )}
          {!isSelf && (
            <Text size="xs" c="dimmed" mt="xs">
              {t('admin.credentials.phoneBootstrapHint')}
            </Text>
          )}
        </Card>
      </div>

      <div className="two-col">
        {/* Passkey */}
        <Card withBorder>
          <Title order={5} mb="xs">
            {t('admin.credentials.passkeys')}
          </Title>
          <Text size="xs" c="dimmed" mb="md">
            {isSelf ? t('admin.credentials.passkeySelfHint') : t('admin.credentials.passkeyAdminHint')}
          </Text>
          <Group align="flex-end">
            {isSelf && (
              <Button onClick={addPasskey} loading={busy} disabled={!me}>
                {t('admin.credentials.registerPasskey')}
              </Button>
            )}
            <Button
              color="red"
              variant="default"
              onClick={isSelf ? removePasskeys : deactivatePasskeys}
              loading={busy}
              disabled={(!isSelf && !manageable) || !me}
            >
              {isSelf ? t('admin.credentials.dropAllPasskeys') : t('admin.credentials.dropAllPasskeysOf', { target })}
            </Button>
          </Group>
        </Card>

        {/* 2FA / TOTP */}
        <Card withBorder>
          <Title order={5} mb="xs">
            {isSelf ? t('admin.credentials.totpSelf') : t('admin.credentials.totpAdmin')}
          </Title>
          {isSelf ? (
            <>
              <Text size="xs" c="dimmed">
                {t('admin.credentials.totpSelfHint')}
              </Text>
              {totps.length > 0 && (
                <>
                  <Text size="xs" c="dimmed" mb="xs">
                    {t('admin.credentials.enrolled')}
                  </Text>
                  <Group gap="xs" mb="md" wrap="wrap">
                    {totps.map((rec) => (
                      <Badge
                        key={rec.name}
                        variant="light"
                        rightSection={
                          <Button
                            size="compact-xs"
                            variant="transparent"
                            color="gray"
                            px={4}
                            disabled={busy}
                            onClick={() => removeSelfTotp(rec.name)}
                            aria-label={t('admin.credentials.removeTotpAria', { name: rec.name })}
                          >
                            ×
                          </Button>
                        }
                      >
                        {rec.name}
                        {rec.active ? '' : ` · ${t('admin.credentials.inactive')}`}
                      </Badge>
                    ))}
                  </Group>
                </>
              )}
              {!pending ? (
                <Group align="flex-end">
                  <TextInput
                    label={t('admin.credentials.credentialName')}
                    placeholder="default"
                    value={credName}
                    onChange={(e) => setCredName(e.currentTarget.value)}
                    disabled={busy}
                  />
                  <Button onClick={startEnroll} loading={busy}>
                    {t('admin.credentials.enrollTotp')}
                  </Button>
                </Group>
              ) : (
                <Stack gap="sm">
                  <Text size="sm">{t('admin.credentials.scanQr')}</Text>
                  {qrSrc && (
                    <img src={qrSrc} alt={t('admin.credentials.qrAlt')} width={180} height={180} />
                  )}
                  <Text size="xs" c="dimmed" className="text-break">
                    {pending.uri}
                  </Text>
                  <Group align="flex-end">
                    <TotpInput
                      label={t('admin.credentials.codeLabel')}
                      value={code}
                      onChange={setCode}
                      onComplete={(v) => void confirmEnroll(v)}
                      disabled={busy}
                    />
                    <Button onClick={() => void confirmEnroll()} loading={busy} disabled={!code.trim()}>
                      {t('admin.credentials.confirmEnrollment')}
                    </Button>
                    <Button variant="subtle" color="gray" onClick={() => setPending(null)} disabled={busy}>
                      {t('admin.common.cancel')}
                    </Button>
                  </Group>
                </Stack>
              )}
            </>
          ) : (
            <>
              <Text size="xs" c="dimmed" mb="md">
                {t('admin.credentials.totpAdminHint')}
              </Text>
              {totps.length === 0 ? (
                <Text size="sm" c="dimmed">
                  {t('admin.credentials.noTotpCredentials')}
                </Text>
              ) : (
                <Table>
                  <Table.Thead>
                    <Table.Tr>
                      <Table.Th>{t('admin.common.name')}</Table.Th>
                      <Table.Th>{t('admin.credentials.activeColumn')}</Table.Th>
                      <Table.Th>{t('admin.common.actions')}</Table.Th>
                    </Table.Tr>
                  </Table.Thead>
                  <Table.Tbody>
                    {totps.map((rec) => (
                      <Table.Tr key={rec.name}>
                        <Table.Td>{rec.name}</Table.Td>
                        <Table.Td>{rec.active ? t('admin.credentials.yes') : t('admin.credentials.no')}</Table.Td>
                        <Table.Td>
                          <Button
                            size="xs"
                            color="red"
                            variant="default"
                            disabled={busy || !manageable}
                            onClick={() => removeTotp(rec.name)}
                          >
                            {t('admin.common.remove')}
                          </Button>
                        </Table.Td>
                      </Table.Tr>
                    ))}
                  </Table.Tbody>
                </Table>
              )}
            </>
          )}
        </Card>
      </div>

      {/* Social accounts: self-service link of a configured IdP. Session-gated
          (sudo mode), like the other self-service credential adds; the dance
          returns to /admin with a result banner. */}
      {isSelf && (socialProviders.length > 0 || socialBindings.length > 0) && (
        <Card withBorder>
          <Title order={5} mb="xs">
            {t('admin.credentials.social')}
          </Title>
          <Text size="xs" c="dimmed" mb="md">
            {t('admin.credentials.socialHint')}
          </Text>
          {socialBindings.length > 0 && (
            <>
              <Text size="xs" c="dimmed" mb="xs">
                {t('admin.credentials.connected')}
              </Text>
              <Group gap="xs" mb="md" wrap="wrap">
                {socialBindings.map((b) => (
                  <Badge
                    key={`${b.provider}:${b.provider_user_id}`}
                    variant="light"
                    title={b.provider_user_id}
                    rightSection={
                      <Button
                        size="compact-xs"
                        variant="transparent"
                        color="gray"
                        px={4}
                        disabled={busy}
                        onClick={() => unlinkSelfSocial(b.provider)}
                        aria-label={t('admin.credentials.unlinkAria', { provider: providerLabel(b.provider) })}
                      >
                        ×
                      </Button>
                    }
                  >
                    {providerLabel(b.provider)}
                  </Badge>
                ))}
              </Group>
            </>
          )}
          {socialProviders.length > 0 && (
            <Group wrap="wrap">
              {socialProviders.map((p) => (
                <Button
                  key={p.id}
                  variant="default"
                  onClick={() => connectSocial(p.id)}
                  disabled={busy}
                >
                  {t('admin.credentials.connectProvider', { name: p.name || p.id })}
                </Button>
              ))}
            </Group>
          )}
        </Card>
      )}
    </Stack>
  )
}

export default CredentialsSection