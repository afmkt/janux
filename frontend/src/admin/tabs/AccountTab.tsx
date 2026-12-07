import { useState } from 'react'
import {
  Alert,
  Button,
  Card,
  Group,
  Stack,
  Text,
  TextInput,
  Title,
} from '@mantine/core'
import {
  openapiEmailAdd,
  openapiOtpAdd,
  openapiOtpAddVerify,
  openapiPasskeyRequest,
  openapiPasskeyVerify,
  openapiSocialAllProviders,
  openapiTotpEnroll,
  openapiTotpVerify,
} from '../../api'
import { SESSION_COOKIE } from '../../shared/session'
import { base64urlToBytes, bytesToBase64url, challengeOptions } from '../../login/webauthn'
import { envelope, pageItems } from '../api'
import { ErrorAlert } from '../ErrorAlert'
import { useApi, useMount, useWhoami, isAdmin } from '../common'
import { UserSelect } from './UserSelect'

function AccountTab() {
  const { me, refresh } = useWhoami()
  const { busy, error, run, setError } = useApi()
  const [notice, setNotice] = useState<string | null>(null)
  // The target account this page shows. An admin may pick any user; a
  // non-admin is locked to its own account. Self-service credential add is
  // proven by the account holder, so the add forms are offered only for
  // yourself.
  const [selected, setSelected] = useState<string | null>(null)
  const target = selected ?? me?.username ?? null
  const isSelf = !isAdmin(me) || target === me?.username
  const [email, setEmail] = useState('')
  const [mobile, setMobile] = useState('')
  const [otpToken, setOtpToken] = useState<string | null>(null)
  const [otpCode, setOtpCode] = useState('')

  // TOTP second-factor enrollment (self-service)
  const [credName, setCredName] = useState('default')
  const [pending, setPending] = useState<{ token: string; uri: string; qr: string } | null>(null)
  const [code, setCode] = useState('')

  // Social accounts the operator has configured (the "Connect" list). A social
  // credential links to the current user's own account, so it is a self-service
  // action offered only in the self view.
  const [socialProviders, setSocialProviders] = useState<{ id: string }[]>([])
  const loadSocialProviders = async () => {
    const { ok, data } = await run(() => openapiSocialAllProviders())
    if (!ok) return
    setSocialProviders(pageItems<{ id: string }>(data).map((r) => ({ id: r.id })))
  }
  useMount(loadSocialProviders)

  // A "Connect {id}" link starts the session-gated OAuth dance at the link
  // endpoint, landing back on /admin with a result marker the console surfaces.
  // The endpoint needs a fresh (sudo) session; a 403 there prompts re-sign-in.
  const connectSocial = (id: string) => {
    const url = `/api/v1/auth/social/${encodeURIComponent(id)}/link?redirect_uri=${encodeURIComponent('/admin')}`
    window.location.assign(url)
  }

  const addEmail = async () => {
    if (!email.trim()) return
    setNotice(null)
    const { ok } = await run(() => openapiEmailAdd({ body: { email: email.trim() } }))
    if (!ok) return
    setEmail('')
    setNotice(
      'Confirmation link sent — open it in this browser while signed in to finish adding the address.',
    )
  }

  const addMobile = async () => {
    if (!mobile.trim()) return
    setNotice(null)
    const { ok, data } = await run(() => openapiOtpAdd({ body: { mobile: mobile.trim() } }))
    if (!ok) return
    // MobileResponse carries the add-ceremony token in `jwt`.
    const token = (data as { jwt?: string } | null)?.jwt
    if (!token) return setError('No ceremony token in the response')
    setOtpToken(token)
  }

  const confirmMobile = async () => {
    if (!otpToken || !otpCode.trim()) return
    const { ok } = await run(() =>
      openapiOtpAddVerify({ body: { token: otpToken, code: otpCode.trim() } }),
    )
    if (!ok) return
    setOtpToken(null)
    setOtpCode('')
    setMobile('')
    setNotice('Mobile number added — SMS sign-in is now available.')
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
      setError('Unexpected passkey challenge response')
      return
    }
    // The server sends the WebAuthn JSON wire shape; convert the
    // base64url fields to buffers and hand the DOM API its own type
    // (the JSON↔DOM field types differ only in string-vs-union
    // strictness, so one localized cast does the conversion).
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
        setError('Passkey creation was cancelled')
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
      setNotice('Passkey registered — you can now sign in with it.')
      refresh()
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Passkey registration failed')
    }
  }

  // TOTP enrollment: mint a secret + enrollment token, then prove possession with
  // a code to activate the record and re-mint the session carrying the factor.
  const startEnroll = async () => {
    if (!credName.trim()) return
    setNotice(null)
    const { ok, data } = await run(() => openapiTotpEnroll({ body: { name: credName.trim() } }))
    if (!ok) return
    const d = envelope<{ token?: string; uri?: string; qr?: string }>(data).data
    if (!d?.token) return setError('Unexpected enroll response')
    setPending({ token: d.token, uri: d.uri ?? '', qr: d.qr ?? '' })
  }

  const confirmEnroll = async () => {
    if (!me || !pending || !code.trim()) return
    const { ok } = await run(() =>
      openapiTotpVerify({
        body: {
          user: me.username,
          name: credName.trim(),
          code: code.trim(),
          token: pending.token,
          cookie: SESSION_COOKIE,
        },
      }),
    )
    if (!ok) return
    setPending(null)
    setCode('')
    setNotice('TOTP enrolled — your session was re-minted with the second factor.')
    refresh()
  }

  const qrSrc = pending?.qr
    ? pending.qr.startsWith('data:')
      ? pending.qr
      : `data:image/png;base64,${pending.qr}`
    : null

  return (
    <Stack gap="md">
      <ErrorAlert error={error} />
      {notice && (
        <Alert color="green" withCloseButton onClose={() => setNotice(null)}>
          {notice}
        </Alert>
      )}

      {/* Overview + target picker: an admin scopes this page to any user in the
          tenant; a non-admin is locked to its own account (the control stays
          disabled and offers only its own row). The picker lives in the overview
          so the section reads as one unit: whose account, and who is signed in. */}
      {me && (
        <Card withBorder>
          <Title order={5} mb="xs">
            Overview
          </Title>
          <Text size="sm" c="dimmed" mb="md">
            Scopes this page to one user — an admin may view anyone in the tenant,
            while a signed-in user stays on their own account.
          </Text>
          <Group align="flex-end" wrap="wrap">
            <UserSelect value={selected} onChange={setSelected} busy={busy} />
          </Group>
          <Text size="sm" c="dimmed" mt="md">
            Signed in as <b>{me.username}</b> — roles: {me.roles.join(', ') || '(none)'} — factors
            proven this session: {me.mfa.length > 0 ? me.mfa.join(', ') : '(single factor)'}
          </Text>
        </Card>
      )}

      {/* Self-service add: offered only for your own account. An admin viewing
          another user instead sees a pointer to that user's detail page. */}
      {isSelf ? (
      <>
      <div className="two-col">
      {/* Email */}
      <Card withBorder>
        <Title order={5} mb="xs">
          Email
        </Title>
        <Group align="flex-end">
          <TextInput
            label="Email"
            placeholder="you@example.com"
            value={email}
            onChange={(e) => setEmail(e.currentTarget.value)}
            disabled={busy}
          />
          <Button onClick={addEmail} loading={busy} disabled={!email.trim()}>
            Send confirmation
          </Button>
        </Group>
      </Card>

      {/* Phone */}
      <Card withBorder>
        <Title order={5} mb="xs">
          Phone
        </Title>
        {!otpToken ? (
          <Group align="flex-end">
            <TextInput
              label="Mobile"
              placeholder="13800000000"
              value={mobile}
              onChange={(e) => setMobile(e.currentTarget.value)}
              disabled={busy}
            />
            <Button onClick={addMobile} loading={busy} disabled={!mobile.trim()}>
              Send SMS code
            </Button>
          </Group>
        ) : (
          <Group align="flex-end">
            <TextInput
              label="SMS code"
              placeholder="123456"
              value={otpCode}
              onChange={(e) => setOtpCode(e.currentTarget.value)}
              disabled={busy}
              inputMode="numeric"
              autoComplete="one-time-code"
            />
            <Button onClick={confirmMobile} loading={busy} disabled={!otpCode.trim()}>
              Confirm
            </Button>
            <Button variant="subtle" color="gray" onClick={() => setOtpToken(null)} disabled={busy}>
              Cancel
            </Button>
          </Group>
        )}
      </Card>
      </div>

      <div className="two-col">
      {/* Passkey */}
      <Card withBorder>
        <Title order={5} mb="xs">
          Passkeys
        </Title>
        <Text size="xs" c="dimmed" mb="md">
          Adding credentials requires a recently authenticated session (sudo mode) — if you get a
          403, sign in again first.
        </Text>
        <Group align="flex-end">
          <Button onClick={addPasskey} loading={busy} disabled={!me}>
            Register a passkey
          </Button>
        </Group>
      </Card>

      {/* 2FA / TOTP */}
      <Card withBorder>
        <Title order={5} mb="xs">
          Authenticator apps (2FA)
        </Title>
        <Text size="xs" c="dimmed">
          A time-based one-time code (Google Authenticator, 1Password, …) as a step-up second factor.
        </Text>
        {!pending ? (
          <Group align="flex-end">
            <TextInput
              label="Credential name"
              placeholder="default"
              value={credName}
              onChange={(e) => setCredName(e.currentTarget.value)}
              disabled={busy}
            />
            <Button onClick={startEnroll} loading={busy}>
              Enroll TOTP
            </Button>
          </Group>
        ) : (
          <Stack gap="sm">
            <Text size="sm">
              Scan the QR code (or enter the URI manually) in your authenticator app, then confirm
              with a code:
            </Text>
            {qrSrc && <img src={qrSrc} alt="TOTP enrollment QR code" width={180} height={180} />}
            <Text size="xs" c="dimmed" className="text-break">
              {pending.uri}
            </Text>
            <Group align="flex-end">
              <TextInput
                label="Code"
                placeholder="123456"
                value={code}
                onChange={(e) => setCode(e.currentTarget.value)}
                disabled={busy}
                inputMode="numeric"
                autoComplete="one-time-code"
              />
              <Button onClick={confirmEnroll} loading={busy} disabled={!code.trim()}>
                Confirm enrollment
              </Button>
              <Button variant="subtle" color="gray" onClick={() => setPending(null)} disabled={busy}>
                Cancel
              </Button>
            </Group>
          </Stack>
        )}
      </Card>
      </div>

      {/* Social accounts: link a configured IdP to this account. Session-gated
          (sudo mode), like the other self-service credential adds above; the
          dance returns to /admin with a result banner. */}
      {socialProviders.length > 0 && (
        <Card withBorder>
          <Title order={5} mb="xs">
            Social accounts
          </Title>
          <Text size="xs" c="dimmed" mb="md">
            Connect a configured provider to sign in with it. A provider links to
            one account; the first link wins, so unlink it before linking
            elsewhere.
          </Text>
          <Group wrap="wrap">
            {socialProviders.map((p) => (
              <Button
                key={p.id}
                variant="default"
                onClick={() => connectSocial(p.id)}
                disabled={busy}
              >
                Connect {p.id}
              </Button>
            ))}
          </Group>
        </Card>
      )}
      </>
      ) : (
        <Card withBorder>
          <Title order={5} mb="xs">
            Credentials
          </Title>
          <Text size="sm" c="dimmed">
            Viewing <b>{target}</b>. Self-service credential add (email, mobile, passkey, TOTP) is
            proven by the account holder, so it is unavailable for another user. Manage this
            user&rsquo;s credentials from their detail page.
          </Text>
        </Card>
      )}
    </Stack>
  )
}

export default AccountTab
