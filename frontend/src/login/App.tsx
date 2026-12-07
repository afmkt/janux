import { useCallback, useEffect, useState } from 'react'
import {
  Alert,
  Button,
  Container,
  Divider,
  Stack,
  Text,
  TextInput,
  Title,
} from '@mantine/core'
import '@mantine/core/styles.css'
import { ThemeProvider } from '../shared/providers'
import {
  NOT_PROVISIONED_TEXT,
  SESSION_COOKIE,
  fetchDiscovery,
  markSession,
  postJson,
  routeAfterAuth,
  sessionJwt,
  type Discovery,
} from './api'
import { passkeyCeremony } from './webauthn'

const ERROR_TEXT: Record<string, string> = {
  session_expired: 'Your session expired — please sign in again.',
  invalid_state: 'This sign-in link is no longer valid — please try again.',
  // Social identity resolution: the `social/{id}/{verify|onboard}` refuse
  // surfaces redirect back to /login with one of these markers.
  social_no_binding:
    'No account is linked to this social login. Use “Sign up” to create one, or sign in and link it from your profile.',
  social_name_taken:
    'That user name is already taken. Pick another, or sign in to link this provider to the existing account.',
  social_linked_elsewhere:
    'This social login is already linked to another account, so it cannot be used here.',
  social_missing_name: 'Enter the user name for the new account, then continue.',
  social_link_failed: 'Linking this provider to your account did not complete.',
  social_link_stale: 'This link request expired — start it again from your profile.',
  social_foreign_binding: 'This social login belongs to another account and cannot be linked.',
}

const params = new URLSearchParams(window.location.search)
const urlError = params.get('error')
const landing = {
  token: params.get('token'),
  username: params.get('username'),
  email: params.get('email'),
  code: params.get('code'),
  // G-162: `flow=add` marks an email-ADD confirmation link — it completes
  // against the session-gated `email/add/verify` endpoint, not the login
  // ceremony (the token namespaces are disjoint server-side).
  flow: params.get('flow'),
}
// A magic-link landing is only actionable when the link carries all three
// ceremony halves; a bare `?token=…` used to render a blank page (G-25).
const landingTokenComplete = Boolean(landing.token && landing.username && landing.email)
let landingHandled = false

// Verify URL fallback when discovery is unreachable at landing time.
const EMAIL_VERIFY_FALLBACK = '/api/v1/auth/email/verify'

type Phase = 'form' | 'email-sent' | 'otp-code' | 'done'

function App() {
  const [discovery, setDiscovery] = useState<Discovery | null>(null)
  const [loadError, setLoadError] = useState<string | null>(null)
  const [phase, setPhase] = useState<Phase>('form')
  const [busy, setBusy] = useState(() => Boolean(landing.code || landingTokenComplete))
  const [error, setError] = useState<string | null>(() => {
    if (urlError) return ERROR_TEXT[urlError] ?? urlError
    if (landing.token && !landingTokenComplete) {
      return 'This sign-in link is incomplete — use the full link from your email.'
    }
    return null
  })
  const [username, setUsername] = useState('')
  const [notice, setNotice] = useState<string | null>(null)
  const [emailIdentifier, setEmailIdentifier] = useState('')
  const [otpIdentifier, setOtpIdentifier] = useState('')
  const [otpCode, setOtpCode] = useState('')
  const [otpToken, setOtpToken] = useState<string | null>(null)
  const [totpCode, setTotpCode] = useState('')
  // State copy of `landing.code` so a failed redeem can clear it and fall
  // back to the normal login form instead of a dead page.
  const [socialCode, setSocialCode] = useState<string | null>(landing.code)

  const finish = useCallback(async (jwt: string) => {
    // G-139: the session itself travels in the HttpOnly cookie the verify
    // response set (every verify call below passes `cookie`); the JWT is
    // used in-memory only for the immediate resume hop and never
    // persisted to JS-readable storage.
    markSession()
    // A completed login with no parked post-auth target (no OIDC
    // client_id/state resume, no redirect_uri) routes straight to the admin
    // console instead of parking on an intermediate "sign in — click continue"
    // screen. `routeAfterAuth` handles the explicit-target cases above.
    const navigated = await routeAfterAuth(jwt)
    if (!navigated) window.location.href = '/admin'
  }, [])

  useEffect(() => {
    if (landingHandled) return
    if (landing.code) {
      // Social callback landing (G-60): exchange the one-shot code for the
      // session JWT, then route onward (OIDC resume / redirect).
      landingHandled = true
      postJson('/api/v1/auth/social/redeem', { code: landing.code, cookie: SESSION_COOKIE })
        .then((data) => finish(sessionJwt(data)))
        .catch((e: Error) => {
          setError(e.message)
          // Consumed/expired code: fall back to the normal login form.
          setSocialCode(null)
        })
        .finally(() => {
          // The one-shot code is gone (consumed or expired) — strip it from
          // the URL so refresh/back never retries a dead code.
          const rest = new URLSearchParams(window.location.search)
          rest.delete('code')
          const qs = rest.toString()
          window.history.replaceState(null, '', qs ? `?${qs}` : window.location.pathname)
          setBusy(false)
        })
      return
    }
    if (landing.flow === 'add' && landing.token && landing.email) {
      landingHandled = true
      // Email-add confirmation: the session rides in the HttpOnly cookie
      // (the user clicked the link while signed in); the body carries only
      // the ceremony token and the address being added.
      postJson('/api/v1/auth/email/add/verify', {
        token: landing.token,
        email: landing.email,
      })
        .then(() => {
          setNotice('Email address verified and added to your account.')
          setPhase('done')
        })
        .catch((e: Error) => setError(e.message))
        .finally(() => setBusy(false))
      return
    }
    if (landingTokenComplete) {
      landingHandled = true
      // G-25: the verify URL comes from discovery (janux_factors), with the
      // well-known path as fallback when discovery is unreachable.
      fetchDiscovery()
        .then((d) => d.janux_factors.email?.verify ?? EMAIL_VERIFY_FALLBACK)
        .catch(() => EMAIL_VERIFY_FALLBACK)
        .then((verifyUrl) =>
          postJson(verifyUrl, {
            token: landing.token,
            name: landing.username,
            email: landing.email,
            cookie: SESSION_COOKIE,
          })
            .then((data) => finish(sessionJwt(data)))
            .catch((e: Error) => setError(e.message))
            .finally(() => setBusy(false)),
        )
      return
    }
    fetchDiscovery()
      .then((d) => {
        // Tier-A discovery: an unprovisioned host still gets a document,
        // but with no factors nothing can authenticate — say so instead
        // of rendering a dead login form.
        if (d.janux_provisioned === false) setLoadError(NOT_PROVISIONED_TEXT)
        else setDiscovery(d)
      })
      .catch((e: Error) => setLoadError(e.message))
  }, [finish])

  // A social-refuse / link failure arrives as ?error=<marker>; the `error`
  // state captured it on mount, so strip it from the URL now — a refresh or
  // back-navigation must not re-raise a stale marker. `urlError` is a module
  // constant read once on mount, so the effect runs a single time.
  useEffect(() => {
    if (!urlError) return
    const p = new URLSearchParams(window.location.search)
    p.delete('error')
    const qs = p.toString()
    window.history.replaceState(null, '', qs ? `?${qs}` : window.location.pathname)
  }, [])

  const factors = discovery?.janux_factors ?? {}
  const emailFactor = factors.email
  const otpFactor = factors.otp
  const passkeyFactor = factors.passkey
  const totpFactor = factors.totp
  const socialFactor = factors.social
  const socialProviders = socialFactor?.providers ?? []
  // The login page splits factors into two sections, decided here (a frontend
  // concern, not a backend flag): "sign up or in" for factors that can create a
  // new account (email/otp/social) and "sign in only" for per-account,
  // session-gated step-ups (passkey/totp).
  const showSignUp =
    Boolean(emailFactor) ||
    Boolean(otpFactor) ||
    Boolean(socialFactor && socialProviders.length > 0)
  const showSignInOnly = Boolean(passkeyFactor) || Boolean(totpFactor)

  const requireUsername = (): boolean => {
    if (!username.trim()) {
      setError('Enter your username first')
      return false
    }
    return true
  }

  const submitEmail = async () => {
    if (!emailFactor?.request || !requireUsername() || !emailIdentifier.trim()) return
    setBusy(true)
    setError(null)
    try {
      // G-25: carry the parked return context (OIDC client_id/state or a
      // plain redirect_uri) so the emailed link can resume it after verify.
      const body: Record<string, string> = {
        name: username.trim(),
        email: emailIdentifier.trim(),
      }
      const clientId = params.get('client_id')
      const state = params.get('state')
      const redirectUri = params.get('redirect_uri')
      if (clientId) body.client_id = clientId
      if (state) body.state = state
      if (redirectUri) body.redirect_uri = redirectUri
      await postJson(emailFactor.request, body)
      setPhase('email-sent')
    } catch (e) {
      setError((e as Error).message)
    } finally {
      setBusy(false)
    }
  }

  const submitOtpRequest = async () => {
    if (!otpFactor?.request || !requireUsername() || !otpIdentifier.trim()) return
    setBusy(true)
    setError(null)
    try {
      const data = await postJson(otpFactor.request, {
        name: username.trim(),
        mobile: otpIdentifier.trim(),
      })
      if (!data.jwt) throw new Error('OTP request succeeded but no ceremony token was issued')
      setOtpToken(data.jwt)
      setPhase('otp-code')
    } catch (e) {
      setError((e as Error).message)
    } finally {
      setBusy(false)
    }
  }

  const submitOtpVerify = async () => {
    if (!otpFactor?.verify || !otpCode.trim() || !otpToken) return
    setBusy(true)
    setError(null)
    try {
      const data = await postJson(otpFactor.verify, {
        token: otpToken,
        name: username.trim(),
        mobile: otpIdentifier.trim(),
        code: otpCode.trim(),
        cookie: SESSION_COOKIE,
      })
      await finish(sessionJwt(data))
    } catch (e) {
      setError((e as Error).message)
    } finally {
      setBusy(false)
    }
  }

  const submitPasskey = async () => {
    if (!passkeyFactor?.request || !passkeyFactor?.verify || !requireUsername()) return
    setBusy(true)
    setError(null)
    try {
      const jwt = await passkeyCeremony(passkeyFactor.request, passkeyFactor.verify, username.trim())
      await finish(jwt)
    } catch (e) {
      setError((e as Error).message)
    } finally {
      setBusy(false)
    }
  }

  // TOTP is a sign-in-only factor: it never creates an account, and its 6-digit
  // code is generated client-side, so there is no request step — the user enters
  // the code and we verify it directly. The username anchors the code to the
  // account (VerifyTotpRequest `user`).
  const submitTotp = async () => {
    if (!totpFactor?.verify) return
    if (!requireUsername() || !totpCode.trim()) return
    setBusy(true)
    setError(null)
    try {
      const data = await postJson(totpFactor.verify, {
        user: username.trim(),
        code: totpCode.trim(),
        cookie: SESSION_COOKIE,
      })
      await finish(sessionJwt(data))
    } catch (e) {
      setError((e as Error).message)
    } finally {
      setBusy(false)
    }
  }

  // Build a social dance URL carrying the parked OIDC return context (G-60)
  // and the typed user name. `name` rides on the query for both entries; the
  // create-or-refuse `onboard` endpoint uses it to set the new user's name,
  // while `verify` (sign-in) ignores it. Empty names are omitted so a
  // nameless sign-in still works.
  const socialUrl = (base: string) => {
    const ctx = new URLSearchParams()
    const clientId = params.get('client_id')
    const state = params.get('state')
    const redirectUri = params.get('redirect_uri')
    if (clientId) ctx.set('client_id', clientId)
    if (state) ctx.set('state', state)
    if (redirectUri) ctx.set('redirect_uri', redirectUri)
    const name = username.trim()
    if (name) ctx.set('name', name)
    const qs = ctx.toString()
    return qs ? `${base}?${qs}` : base
  }

  return (
    <ThemeProvider>
      <Container size="xs" py="xl">
        <Stack gap="md">
          <div>
            <Title order={2}>Sign in</Title>
            <Text c="dimmed" size="sm">
              Sign in or create an account — same flow.
            </Text>
          </div>

          {error && <Alert color="red">{error}</Alert>}
          {loadError && <Alert color="red">{loadError}</Alert>}
          {busy && phase === 'form' && !landingTokenComplete && !socialCode && (
            <Text c="dimmed">Working…</Text>
          )}

          {phase === 'form' && !landingTokenComplete && !socialCode && (
            <>
              <TextInput
                label="Username"
                value={username}
                onChange={(e) => setUsername(e.currentTarget.value)}
                disabled={busy}
              />

              {/* Factors that can create a new account. */}
              {showSignUp && (
                <>
                  <Text fw={700} tt="uppercase" fz="xs" c="dimmed" mb="xs">
                    Sign up or in
                  </Text>

                  {emailFactor && (
                    <>
                      <TextInput
                        label="Email address"
                        placeholder="you@example.com"
                        value={emailIdentifier}
                        onChange={(e) => setEmailIdentifier(e.currentTarget.value)}
                        disabled={busy}
                      />
                      <Button fullWidth onClick={submitEmail} loading={busy}>
                        Send link
                      </Button>
                    </>
                  )}

                  {otpFactor && (
                    <>
                      <TextInput
                        label="Mobile number"
                        placeholder="+86…"
                        value={otpIdentifier}
                        onChange={(e) => setOtpIdentifier(e.currentTarget.value)}
                        disabled={busy}
                      />
                      <Button fullWidth onClick={submitOtpRequest} loading={busy}>
                        Send code
                      </Button>
                    </>
                  )}

                  {socialProviders.length > 0 && !username.trim() && (
                    <Text c="dimmed" size="xs">
                      Enter your user name to continue with a social account.
                    </Text>
                  )}
                  {/* Sign-in entry: resolves to an existing account by its social
                      binding (refuses to create). */}
                  {socialProviders.map((p) => (
                    <Button
                      key={`signin-${p.id}`}
                      variant="default"
                      fullWidth
                      disabled={!username.trim() || busy}
                      onClick={() => {
                        window.location.href = socialUrl(p.request)
                      }}
                    >
                      Sign in with {p.id}
                    </Button>
                  ))}
                  {/* Onboarding entry: create-or-refuse, using the typed user
                      name for the new account. */}
                  {socialProviders.map((p) =>
                    p.onboard ? (
                      <Button
                        key={`signup-${p.id}`}
                        variant="default"
                        fullWidth
                        disabled={!username.trim() || busy}
                        onClick={() => {
                          window.location.href = socialUrl(p.onboard!)
                        }}
                      >
                        Sign up with {p.id}
                      </Button>
                    ) : null,
                  )}
                </>
              )}

              {showSignUp && showSignInOnly && (
                <Divider label="or" labelPosition="center" />
              )}

              {/* Factors that only sign an existing account in. */}
              {showSignInOnly && (
                <>
                  <Text fw={700} tt="uppercase" fz="xs" c="dimmed" mb="xs">
                    Sign in only
                  </Text>

                  {passkeyFactor && (
                    <Button fullWidth disabled={busy} onClick={submitPasskey}>
                      Use a passkey
                    </Button>
                  )}

                  {totpFactor && (
                    <>
                      <TextInput
                        label="Authenticator code"
                        placeholder="123456"
                        value={totpCode}
                        onChange={(e) => setTotpCode(e.currentTarget.value)}
                        disabled={busy}
                        inputMode="numeric"
                        autoComplete="one-time-code"
                      />
                      <Button fullWidth onClick={submitTotp} loading={busy}>
                        Verify code
                      </Button>
                    </>
                  )}
                </>
              )}

              {!discovery && !loadError && <Text c="dimmed">Loading…</Text>}
            </>
          )}

          {phase === 'email-sent' && (
            <>
              <Alert color="green">
                Check your inbox — a sign-in link is on its way to {emailIdentifier}.
              </Alert>
              <Button variant="default" fullWidth onClick={submitEmail} loading={busy}>
                Send it again
              </Button>
            </>
          )}

          {phase === 'otp-code' && (
            <>
              <Alert color="green">Enter the 6-digit code sent to {otpIdentifier}.</Alert>
              <TextInput
                label="Code"
                value={otpCode}
                onChange={(e) => setOtpCode(e.currentTarget.value)}
                disabled={busy}
                inputMode="numeric"
                autoComplete="one-time-code"
              />
              <Button fullWidth onClick={submitOtpVerify} loading={busy}>
                Verify
              </Button>
            </>
          )}

          {phase === 'done' && notice && <Alert color="green">{notice}</Alert>}
        </Stack>
      </Container>
    </ThemeProvider>
  )
}

export default App
