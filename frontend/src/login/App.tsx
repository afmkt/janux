import { useCallback, useEffect, useState } from 'react'
import {
  Accordion,
  Alert,
  Button,
  Container,
  Stack,
  Text,
  TextInput,
  Title,
} from '@mantine/core'
import '@mantine/core/styles.css'
import { ThemeProvider } from '../shared/providers'
import { TotpInput } from '../shared/TotpInput'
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
  // Social identity resolution: the `social/{id}/verify` refuse surface
  // redirects back to /login with one of these markers.
  social_no_binding:
    'This account is not linked to this social login, so it cannot be used to sign in. Link it from your profile instead.',
  social_name_taken:
    'That user name is already taken. Pick another, or sign in and link this provider to the existing account.',
  social_linked_elsewhere:
    'This social login is already linked to another account, so it cannot be used here.',
  social_missing_name: 'Enter your user name, then continue.',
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
  // TOTP onboarding sub-flow (create-or-refuse): a brand-new user has no TOTP
  // secret yet, so sign-up runs `totp/onboard` first (which returns the one-shot
  // token + the QR/URI to scan) and then `totp/verify` with that token. `null`
  // means the plain sign-in path (enter a code for an existing account).
  const [totpOnboard, setTotpOnboard] = useState<{
    token: string
    qr: string
    uri: string
  } | null>(null)
  // State copy of `landing.code` so a failed redeem can clear it and fall
  // back to the normal login form instead of a dead page.
  const [socialCode, setSocialCode] = useState<string | null>(landing.code)
  // Which factor's accordion panel is open (single-open; null = all closed).
  const [openFactor, setOpenFactor] = useState<string | null>(null)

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
  // Every factor signs a user up OR in — the server decides from the username
  // (an existing user is signed in through a credential it already holds; a new
  // username is provisioned). The page therefore renders one section, not the
  // old "sign up vs sign in only" split.
  const showFactors =
    Boolean(emailFactor) ||
    Boolean(otpFactor) ||
    Boolean(socialFactor && socialProviders.length > 0) ||
    Boolean(passkeyFactor) ||
    Boolean(totpFactor)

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

  // TOTP is unified like every other factor: the same `totp/verify` signs an
  // existing account in (enter the 6-digit code) AND completes a new account's
  // onboarding (the one-shot token from `totp/onboard`). The code is generated
  // client-side from a server-minted secret, so sign-in has no request step —
  // the username anchors the code to the account (VerifyTotpRequest `user`).
  // For a brand-new user the secret does not exist yet, so sign-up runs the
  // create-or-refuse `onboard` first to obtain it.
  const submitTotp = async (codeArg?: string) => {
    if (!totpFactor?.verify) return
    const finalCode = (codeArg ?? totpCode).trim()
    if (!requireUsername() || !finalCode) return
    setBusy(true)
    setError(null)
    try {
      const data = await postJson(totpFactor.verify, {
        user: username.trim(),
        code: finalCode,
        cookie: SESSION_COOKIE,
      })
      await finish(sessionJwt(data))
    } catch (e) {
      setError((e as Error).message)
    } finally {
      setBusy(false)
    }
  }

  // TOTP sign-up: create-or-refuse. `onboard` mints the secret for a username
  // that does not yet exist (409 if it does — that is a sign-in, not a sign-up)
  // and returns the one-shot token plus the QR/URI to scan.
  const startTotpOnboard = async () => {
    if (!totpFactor?.onboard || !requireUsername()) return
    setBusy(true)
    setError(null)
    try {
      const data = await postJson(totpFactor.onboard, { username: username.trim() })
      const d = data.data as { token?: string; qr?: string; uri?: string } | undefined
      if (!d?.token) throw new Error('Onboarding started but no secret was issued')
      setTotpOnboard({ token: d.token, qr: d.qr ?? '', uri: d.uri ?? '' })
      setTotpCode('')
    } catch (e) {
      setError((e as Error).message)
      setTotpOnboard(null)
    } finally {
      setBusy(false)
    }
  }

  // Complete the TOTP sign-up started by `startTotpOnboard`: confirm the code
  // against the cached secret, which provisions the new user and mints the
  // session.
  const confirmTotpOnboard = async (codeArg?: string) => {
    if (!totpFactor?.verify || !totpOnboard) return
    const finalCode = (codeArg ?? totpCode).trim()
    if (!finalCode) return
    setBusy(true)
    setError(null)
    try {
      const data = await postJson(totpFactor.verify, {
        user: username.trim(),
        name: username.trim(),
        code: finalCode,
        token: totpOnboard.token,
        cookie: SESSION_COOKIE,
      })
      setTotpOnboard(null)
      await finish(sessionJwt(data))
    } catch (e) {
      setError((e as Error).message)
    } finally {
      setBusy(false)
    }
  }

  // A QR is either a data: URI or a base64 PNG the server hands back; normalize
  // to an <img> src the same way the admin enrollment panel does.
  const totpQrSrc =
    totpOnboard?.qr &&
    (totpOnboard.qr.startsWith('data:') ? totpOnboard.qr : `data:image/png;base64,${totpOnboard.qr}`)

  // Build a social dance URL carrying the parked OIDC return context (G-60)
  // and the typed user name. `name` is the sign-in/sign-up decision key the
  // callback reads: an existing user is signed in, a new one is provisioned.
  // Empty names are omitted (the button is disabled without a username), and a
  // nameless dance is refused by the server.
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
                // Standard autofill tokens: let the browser remember and
                // suggest previously used user names (like it does for email).
                name="username"
                autoComplete="username"
              />

              {/* Every factor signs a user up OR in — the server decides from
                  the username (an existing user is signed in through a
                  credential it already holds; a new username is provisioned).
                  Factors stay collapsed behind an accordion to keep the page
                  compact — only the username above is always visible. */}
              {showFactors && (
                <Accordion
                  variant="contained"
                  chevronPosition="right"
                  value={openFactor}
                  onChange={setOpenFactor}
                >
                  {emailFactor && (
                    <Accordion.Item value="email">
                      <Accordion.Control>
                        <Text size="sm" fw={600}>Email link</Text>
                      </Accordion.Control>
                      <Accordion.Panel>
                        <Stack gap="xs">
                          <TextInput
                            label="Email address"
                            placeholder="you@example.com"
                            value={emailIdentifier}
                            onChange={(e) => setEmailIdentifier(e.currentTarget.value)}
                            disabled={busy}
                            onKeyDown={(e) => {
                              if (e.key === 'Enter') void submitEmail()
                            }}
                            name="email"
                            autoComplete="email"
                          />
                          <Button fullWidth onClick={submitEmail} loading={busy}>
                            Send link
                          </Button>
                        </Stack>
                      </Accordion.Panel>
                    </Accordion.Item>
                  )}

                  {otpFactor && (
                    <Accordion.Item value="otp">
                      <Accordion.Control>
                        <Text size="sm" fw={600}>SMS one-time code</Text>
                      </Accordion.Control>
                      <Accordion.Panel>
                        <Stack gap="xs">
                          <TextInput
                            label="Mobile number"
                            placeholder="+86…"
                            value={otpIdentifier}
                            onChange={(e) => setOtpIdentifier(e.currentTarget.value)}
                            disabled={busy}
                            onKeyDown={(e) => {
                              if (e.key === 'Enter') void submitOtpRequest()
                            }}
                            name="tel"
                            autoComplete="tel"
                          />
                          <Button fullWidth onClick={submitOtpRequest} loading={busy}>
                            Send code
                          </Button>
                        </Stack>
                      </Accordion.Panel>
                    </Accordion.Item>
                  )}

                  {socialProviders.length > 0 && (
                    <Accordion.Item value="social">
                      <Accordion.Control>
                        <Text size="sm" fw={600}>Social sign-in</Text>
                      </Accordion.Control>
                      <Accordion.Panel>
                        <Stack gap="xs">
                          {/* Single entry: the server decides sign-in vs sign-up
                              from the typed user name — an existing user is
                              signed in through a credential it already holds, a
                              new user is provisioned and the credential
                              attached. */}
                          {!username.trim() && (
                            <Text c="dimmed" size="xs">
                              Enter your user name to continue with a social account.
                            </Text>
                          )}
                          {socialProviders.map((p) => (
                            <Button
                              key={`social-${p.id}`}
                              fullWidth
                              disabled={!username.trim() || busy}
                              onClick={() => {
                                window.location.href = socialUrl(p.request)
                              }}
                            >
                              Continue with {p.name || p.id}
                            </Button>
                          ))}
                        </Stack>
                      </Accordion.Panel>
                    </Accordion.Item>
                  )}

                  {/* Passkey: one ceremony — the server returns a login challenge
                      for an existing account and a registration challenge for a
                      new one, so the same button signs up and in. */}
                  {passkeyFactor && (
                    <Accordion.Item value="passkey">
                      <Accordion.Control>
                        <Text size="sm" fw={600}>Passkey</Text>
                      </Accordion.Control>
                      <Accordion.Panel>
                        <Button fullWidth disabled={busy} onClick={submitPasskey}>
                          Use a passkey
                        </Button>
                      </Accordion.Panel>
                    </Accordion.Item>
                  )}

                  {/* TOTP: enter a code to sign in; a brand-new account onboards
                      through a scanned QR (create-or-refuse `totp/onboard`). */}
                  {totpFactor && (
                    <Accordion.Item value="totp">
                      <Accordion.Control>
                        <Text size="sm" fw={600}>Authenticator app</Text>
                      </Accordion.Control>
                      <Accordion.Panel>
                        <Stack gap="xs">
                          <TotpInput
                            label="Authenticator code"
                            value={totpCode}
                            onChange={setTotpCode}
                            onComplete={(v) => {
                              if (totpOnboard) void confirmTotpOnboard(v)
                              else void submitTotp(v)
                            }}
                            disabled={busy}
                          />
                          {!totpOnboard ? (
                            <>
                              <Button fullWidth onClick={() => void submitTotp()} loading={busy}>
                                Verify code
                              </Button>
                              {totpFactor.onboard && (
                                <Button
                                  fullWidth
                                  onClick={startTotpOnboard}
                                  loading={busy}
                                  disabled={!username.trim()}
                                >
                                  Set up a new account with an authenticator
                                </Button>
                              )}
                            </>
                          ) : (
                            <>
                              {totpQrSrc && (
                                <img
                                  src={totpQrSrc}
                                  alt="TOTP onboarding QR code"
                                  width={180}
                                  height={180}
                                  style={{ alignSelf: 'center' }}
                                />
                              )}
                              {totpOnboard.uri && (
                                <Text size="xs" c="dimmed" className="text-break">
                                  {totpOnboard.uri}
                                </Text>
                              )}
                              <Button fullWidth onClick={() => void confirmTotpOnboard()} loading={busy}>
                                Create account
                              </Button>
                              <Button
                                fullWidth
                                variant="subtle"
                                color="dimmed"
                                onClick={() => {
                                  setTotpOnboard(null)
                                  setError(null)
                                }}
                              >
                                Cancel
                              </Button>
                            </>
                          )}
                        </Stack>
                      </Accordion.Panel>
                    </Accordion.Item>
                  )}
                </Accordion>
              )}

              {!discovery && !loadError && <Text c="dimmed">Loading…</Text>}
            </>
          )}

          {phase === 'email-sent' && (
            <>
              <Alert color="green">
                Check your inbox — a sign-in link is on its way to {emailIdentifier}.
              </Alert>
              <Button fullWidth onClick={submitEmail} loading={busy}>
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
                onKeyDown={(e) => {
                  if (e.key === 'Enter') void submitOtpVerify()
                }}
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
