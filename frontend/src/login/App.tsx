import { useCallback, useEffect, useState } from 'react'
import {
  Accordion,
  Alert,
  Button,
  Container,
  Group,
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
import { TotpInput } from '../shared/TotpInput'
import { Captcha } from './Captcha'
import {
  SESSION_COOKIE,
  fetchDiscovery,
  markSession,
  postJson,
  routeAfterAuth,
  sessionJwt,
  type Discovery,
} from './api'
import { passkeyCeremony } from './webauthn'

// The `social/{id}/verify` refuse surface redirects back to /login with one
// of these markers; the copy lives in `login.errors.<marker>` in en.json —
// an unknown marker degrades to the raw code (the defaultValue below),
// exactly as the old ERROR_TEXT map's fallback did.

const params = new URLSearchParams(window.location.search)
const urlError = params.get('error')
const landing = {
  token: params.get('token'),
  email: params.get('email'),
  code: params.get('code'),
  // G-162: `flow=add` marks an email-ADD confirmation link — it completes
  // against the session-gated `email/add/verify` endpoint, not the login
  // ceremony (the token namespaces are disjoint server-side).
  flow: params.get('flow'),
}
// Credential-first (D10): the magic-link landing is TOKEN-ONLY — the signed
// token resolves the account, so `?token=…` alone is complete. The old
// three-param contract carried username+email in the URL (a proxy-log leak);
// G-25's blank-page guard is obsolete.
const landingTokenComplete = Boolean(landing.token)
let landingHandled = false

// Verify URL fallback when discovery is unreachable at landing time.
const EMAIL_VERIFY_FALLBACK = '/api/v1/auth/email/verify'

type Phase = 'form' | 'email-sent' | 'otp-code' | 'done'

function App() {
  const { t, i18n } = useTranslation()
  const [discovery, setDiscovery] = useState<Discovery | null>(null)
  const [loadError, setLoadError] = useState<string | null>(null)
  const [phase, setPhase] = useState<Phase>('form')
  const [busy, setBusy] = useState(() => Boolean(landing.code || landingTokenComplete))
  const [error, setError] = useState<string | null>(() => {
    if (urlError) return t(`login.errors.${urlError}`, { defaultValue: urlError })
    if (landing.token && !landingTokenComplete) {
      return t('login.incompleteLink')
    }
    return null
  })
  const [notice, setNotice] = useState<string | null>(null)
  const [emailIdentifier, setEmailIdentifier] = useState('')
  const [otpIdentifier, setOtpIdentifier] = useState('')
  // Factor subjects (Phase 6): each factor that needs to know WHOSE ceremony
  // this is carries its own identifier input — an email, a mobile number, or
  // the account UUID (resolved through the credential chain). There is no
  // global username any more.
  const [passkeyIdentifier, setPasskeyIdentifier] = useState('')
  const [totpIdentifier, setTotpIdentifier] = useState('')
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
  // ALTCHA captcha (tenant opt-in, advertised via discovery's
  // janux_captcha_enabled): ONE solve gates every message-dispatching
  // ceremony below — email link, SMS OTP, TOTP onboarding. The payload is
  // reusable across requests until the challenge expires, so it lives in App
  // state and survives phase changes. `captchaResetKey` remounts the widget
  // (fresh challenge) after the server rejects a payload.
  const [captchaPayload, setCaptchaPayload] = useState<string | null>(null)
  const [captchaResetKey, setCaptchaResetKey] = useState(0)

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
          setNotice(t('login.emailAdded'))
          setPhase('done')
        })
        .catch((e: Error) => setError(e.message))
        .finally(() => {
          // P2-15: the one-shot token is spent (or failed) — strip it from
          // the URL so refresh/back never retries a dead link (the
          // social-code path already does this). Other params (e.g. the
          // OIDC resume context) stay.
          const rest = new URLSearchParams(window.location.search)
          rest.delete('token')
          const qs = rest.toString()
          window.history.replaceState(null, '', qs ? `?${qs}` : window.location.pathname)
          setBusy(false)
        })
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
            cookie: SESSION_COOKIE,
          })
            .then((data) => finish(sessionJwt(data)))
            .catch((e: Error) => setError(e.message))
            // P2-15: the one-shot token is spent (or failed) — strip it
            // from the URL so refresh/back never retries a dead link (the
            // social-code path already does this). Other params (e.g. the
            // OIDC resume context) stay.
            .finally(() => {
              const rest = new URLSearchParams(window.location.search)
              rest.delete('token')
              const qs = rest.toString()
              window.history.replaceState(null, '', qs ? `?${qs}` : window.location.pathname)
              setBusy(false)
            }),
        )
      return
    }
    fetchDiscovery()
      .then((d) => {
        // Tier-A discovery: an unprovisioned host still gets a document,
        // but with no factors nothing can authenticate — say so instead
        // of rendering a dead login form.
        if (d.janux_provisioned === false) setLoadError(t('login.notProvisioned'))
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
  // Tenant captcha opt-in (discovery). When on, the gated request ceremonies
  // below refuse to submit without a solved payload.
  const captchaEnabled = discovery?.janux_captcha_enabled === true

  // A captcha rejection from the server (expired challenge, failed
  // verification) clears the payload and remounts the widget so the user
  // solves again. Other errors leave the solve intact — the payload is
  // reusable across requests.
  const handleCaptchaRejection = (e: unknown) => {
    if (/captcha/i.test((e as Error).message ?? '')) {
      setCaptchaPayload(null)
      setCaptchaResetKey((k) => k + 1)
    }
  }

  // Every factor signs a user up OR in — the server decides from the
  // credential (an existing binding signs in; an unbound one provisions a
  // nameless account). The page therefore renders one section, not the old
  // "sign up vs sign in only" split.
  const showFactors =
    Boolean(emailFactor) ||
    Boolean(otpFactor) ||
    Boolean(socialFactor && socialProviders.length > 0) ||
    Boolean(passkeyFactor) ||
    Boolean(totpFactor)

  const submitEmail = async () => {
    if (!emailFactor?.request || !emailIdentifier.trim()) return
    if (captchaEnabled && !captchaPayload) {
      setError(t('login.captchaRequired'))
      return
    }
    setBusy(true)
    setError(null)
    try {
      // G-25: carry the parked return context (OIDC client_id/state or a
      // plain redirect_uri) so the emailed link can resume it after verify.
      // Credential-first: the email IS the identifier — no name rides along.
      const body: Record<string, string> = {
        email: emailIdentifier.trim(),
        // #6: the SPA's active locale — request-time only; the server
        // validates it against the locale index and nothing is persisted.
        lang: i18n.language,
      }
      if (captchaEnabled && captchaPayload) body.captcha = captchaPayload
      const clientId = params.get('client_id')
      const state = params.get('state')
      const redirectUri = params.get('redirect_uri')
      if (clientId) body.client_id = clientId
      if (state) body.state = state
      if (redirectUri) body.redirect_uri = redirectUri
      await postJson(emailFactor.request, body)
      setPhase('email-sent')
    } catch (e) {
      handleCaptchaRejection(e)
      setError((e as Error).message)
    } finally {
      setBusy(false)
    }
  }

  const submitOtpRequest = async () => {
    if (!otpFactor?.request || !otpIdentifier.trim()) return
    if (captchaEnabled && !captchaPayload) {
      setError(t('login.captchaRequired'))
      return
    }
    setBusy(true)
    setError(null)
    try {
      const body: Record<string, string> = { mobile: otpIdentifier.trim() }
      if (captchaEnabled && captchaPayload) body.captcha = captchaPayload
      const data = await postJson(otpFactor.request, body)
      if (!data.jwt) throw new Error(t('login.otpNoToken'))
      setOtpToken(data.jwt)
      setPhase('otp-code')
    } catch (e) {
      handleCaptchaRejection(e)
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
    if (!passkeyFactor?.request || !passkeyFactor?.verify || !passkeyIdentifier.trim())
      return
    setBusy(true)
    setError(null)
    try {
      // The identifier scopes the challenge (any credential of the account);
      // Phase 9 makes this fully identifier-free (discoverable).
      const jwt = await passkeyCeremony(
        passkeyFactor.request,
        passkeyFactor.verify,
        passkeyIdentifier.trim(),
      )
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
  // the typed identifier (email, mobile, or account UUID) anchors the code to
  // the account (VerifyTotpRequest `user`, resolved through the chain). For a
  // brand-new account the secret does not exist yet, so sign-up runs `onboard`
  // first to obtain it (UUID-anchored — no identifier needed).
  const submitTotp = async (codeArg?: string) => {
    if (!totpFactor?.verify) return
    const finalCode = (codeArg ?? totpCode).trim()
    if (!totpIdentifier.trim() || !finalCode) return
    setBusy(true)
    setError(null)
    try {
      const data = await postJson(totpFactor.verify, {
        user: totpIdentifier.trim(),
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

  // TOTP sign-up: UUID-anchored. `onboard` mints the secret and returns the
  // one-shot token plus the QR/URI to scan; `verify` then provisions the
  // NAMELESS account — no identifier is needed, the account is anchored by the
  // credential it is about to prove.
  const startTotpOnboard = async () => {
    if (!totpFactor?.onboard) return
    if (captchaEnabled && !captchaPayload) {
      setError(t('login.captchaRequired'))
      return
    }
    setBusy(true)
    setError(null)
    try {
      // Onboarding provisions a NEW account, so it carries the captcha
      // payload like every other account-creation path.
      const body: Record<string, string> = {}
      if (captchaEnabled && captchaPayload) body.captcha = captchaPayload
      const data = await postJson(totpFactor.onboard, body)
      const d = data.data as { token?: string; qr?: string; uri?: string } | undefined
      if (!d?.token) throw new Error(t('login.onboardNoSecret'))
      setTotpOnboard({ token: d.token, qr: d.qr ?? '', uri: d.uri ?? '' })
      setTotpCode('')
    } catch (e) {
      handleCaptchaRejection(e)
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

  // Build a social dance URL carrying the parked OIDC return context (G-60).
  // Credential-first: no name rides the dance — the callback decides sign-in
  // vs sign-up purely from the `(provider, subject)` binding.
  const socialUrl = (base: string) => {
    const ctx = new URLSearchParams()
    const clientId = params.get('client_id')
    const state = params.get('state')
    const redirectUri = params.get('redirect_uri')
    if (clientId) ctx.set('client_id', clientId)
    if (state) ctx.set('state', state)
    if (redirectUri) ctx.set('redirect_uri', redirectUri)
    const qs = ctx.toString()
    return qs ? `${base}?${qs}` : base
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
            <Title order={2}>{t('login.title')}</Title>
            <Text c="dimmed" size="sm">
              {t('login.subtitle')}
            </Text>
          </div>

          {error && <Alert color="red">{error}</Alert>}
          {loadError && <Alert color="red">{loadError}</Alert>}
          {busy && phase === 'form' && !landingTokenComplete && !socialCode && (
            <Text c="dimmed">{t('login.working')}</Text>
          )}

          {/* ALTCHA captcha (tenant opt-in): ONE solve gates every
              message-dispatching ceremony below — email link, SMS OTP, TOTP
              onboarding. Rendered while a gated submit is still possible
              (the form and the resend phase; the OTP-code phase verifies an
              already-gated request). The payload lives in App state, so it
              survives the phase change; a server-side rejection remounts the
              widget via the reset key. */}
          {captchaEnabled &&
            !landingTokenComplete &&
            !socialCode &&
            (phase === 'form' || phase === 'email-sent') && (
              <Captcha key={captchaResetKey} onPayload={setCaptchaPayload} />
            )}

          {phase === 'form' && !landingTokenComplete && !socialCode && (
            <>
              {/* Every factor signs a user up OR in — the server decides from
                  the credential (an existing binding signs in; an unbound one
                  provisions a nameless account). Factors stay collapsed behind
                  an accordion; each one that needs to know who it is for
                  carries its own identifier input. */}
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
                        <Text size="sm" fw={600}>{t('login.emailLink')}</Text>
                      </Accordion.Control>
                      <Accordion.Panel>
                        <Stack gap="xs">
                          <TextInput
                            label={t('login.emailAddress')}
                            placeholder={t('login.emailPlaceholder')}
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
                            {t('login.sendLink')}
                          </Button>
                        </Stack>
                      </Accordion.Panel>
                    </Accordion.Item>
                  )}

                  {otpFactor && (
                    <Accordion.Item value="otp">
                      <Accordion.Control>
                        <Text size="sm" fw={600}>{t('login.smsLink')}</Text>
                      </Accordion.Control>
                      <Accordion.Panel>
                        <Stack gap="xs">
                          <TextInput
                            label={t('login.mobileNumber')}
                            placeholder={t('login.mobilePlaceholder')}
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
                            {t('login.sendCode')}
                          </Button>
                        </Stack>
                      </Accordion.Panel>
                    </Accordion.Item>
                  )}

                  {socialProviders.length > 0 && (
                    <Accordion.Item value="social">
                      <Accordion.Control>
                        <Text size="sm" fw={600}>{t('login.socialLink')}</Text>
                      </Accordion.Control>
                      <Accordion.Panel>
                        <Stack gap="xs">
                          {/* Single entry: the server decides sign-in vs sign-up
                              from the `(provider, subject)` binding — an
                              existing binding signs in, an unbound one
                              provisions a nameless account and attaches the
                              credential. No identifier is needed. */}
                          {socialProviders.map((p) => (
                            <Button
                              key={`social-${p.id}`}
                              fullWidth
                              disabled={busy}
                              onClick={() => {
                                window.location.href = socialUrl(p.request)
                              }}
                            >
                              {t('login.continueWith', { name: p.name || p.id })}
                            </Button>
                          ))}
                        </Stack>
                      </Accordion.Panel>
                    </Accordion.Item>
                  )}

                  {/* Passkey: one ceremony — the server returns a login challenge
                      for an existing account and a registration challenge for a
                      new one, so the same button signs up and in. The
                      identifier scopes the challenge (any credential of the
                      account); Phase 9 makes it identifier-free (discoverable). */}
                  {passkeyFactor && (
                    <Accordion.Item value="passkey">
                      <Accordion.Control>
                        <Text size="sm" fw={600}>{t('login.passkey')}</Text>
                      </Accordion.Control>
                      <Accordion.Panel>
                        <Stack gap="xs">
                          <TextInput
                            label={t('login.accountIdentifier')}
                            placeholder={t('login.accountIdentifierPlaceholder')}
                            value={passkeyIdentifier}
                            onChange={(e) => setPasskeyIdentifier(e.currentTarget.value)}
                            disabled={busy}
                            onKeyDown={(e) => {
                              if (e.key === 'Enter') void submitPasskey()
                            }}
                            name="identifier"
                            autoComplete="username webauthn"
                          />
                          <Button fullWidth onClick={submitPasskey} loading={busy}>
                            {t('login.usePasskey')}
                          </Button>
                        </Stack>
                      </Accordion.Panel>
                    </Accordion.Item>
                  )}

                  {/* TOTP: enter a code to sign in; a brand-new account onboards
                      through a scanned QR (create-or-refuse `totp/onboard`). */}
                  {totpFactor && (
                    <Accordion.Item value="totp">
                      <Accordion.Control>
                        <Text size="sm" fw={600}>{t('login.totpLink')}</Text>
                      </Accordion.Control>
                      <Accordion.Panel>
                        <Stack gap="xs">
                          {/* Sign-in needs the identifier (email, mobile, or
                              account UUID — the server resolves it through the
                              chain); onboarding does not (the account is
                              UUID-anchored). */}
                          {!totpOnboard && (
                            <TextInput
                              label={t('login.accountIdentifier')}
                              placeholder={t('login.accountIdentifierPlaceholder')}
                              value={totpIdentifier}
                              onChange={(e) => setTotpIdentifier(e.currentTarget.value)}
                              disabled={busy}
                              name="identifier"
                              autoComplete="username"
                            />
                          )}
                          <TotpInput
                            label={t('login.authenticatorCode')}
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
                                {t('login.verifyCode')}
                              </Button>
                              {totpFactor.onboard && (
                                <Button
                                  fullWidth
                                  onClick={startTotpOnboard}
                                  loading={busy}
                                >
                                  {t('login.setupNewAccount')}
                                </Button>
                              )}
                            </>
                          ) : (
                            <>
                              {totpQrSrc && (
                                <img
                                  src={totpQrSrc}
                                  alt={t('login.qrAlt')}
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
                                {t('login.createAccount')}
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
                                {t('login.cancel')}
                              </Button>
                            </>
                          )}
                        </Stack>
                      </Accordion.Panel>
                    </Accordion.Item>
                  )}
                </Accordion>
              )}

              {!discovery && !loadError && <Text c="dimmed">{t('common.loading')}</Text>}
            </>
          )}

          {phase === 'email-sent' && (
            <>
              <Alert color="green">
                {t('login.emailSent', { email: emailIdentifier })}
              </Alert>
              <Button fullWidth onClick={submitEmail} loading={busy}>
                {t('login.sendAgain')}
              </Button>
            </>
          )}

          {phase === 'otp-code' && (
            <>
              <Alert color="green">{t('login.codePrompt', { mobile: otpIdentifier })}</Alert>
              <TextInput
                label={t('login.code')}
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
                {t('login.verify')}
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
