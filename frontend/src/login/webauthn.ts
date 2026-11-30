import { SESSION_COOKIE } from '../shared/session'

export function base64urlToBytes(value: string): Uint8Array<ArrayBuffer> {
  const padded = value.replace(/-/g, '+').replace(/_/g, '/') + '='.repeat((4 - (value.length % 4)) % 4)
  const binary = atob(padded)
  const bytes = new Uint8Array(binary.length)
  for (let i = 0; i < binary.length; i += 1) bytes[i] = binary.charCodeAt(i)
  return bytes
}

export function bytesToBase64url(value: ArrayBuffer): string {
  const binary = String.fromCharCode(...new Uint8Array(value))
  return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '')
}

// The server's `PasskeyResponse.publicKey` carries the *whole* webauthn-rs
// ChallengeResponse, and that response's OWN `publicKey` field holds the DOM
// options (challenge, user, allowCredentials, …) — i.e. the wire shape is
// `{ publicKey: { publicKey: <options> }, token }`. Reach the options through
// that inner level. Nesting-agnostic on purpose: a server that emits the
// options directly at `publicKey` still satisfies this via the `?? publicKey`
// fall-through, so the read survives a future single-level fix. The generic
// keeps the caller's option type through the unwrap.
export function challengeOptions<T>(
  publicKey: { publicKey?: T } | T | undefined,
): T | undefined {
  const inner = (publicKey as { publicKey?: T } | undefined)?.publicKey
  return inner ?? (publicKey as T | undefined)
}

interface ChallengeResponse {
  publicKey: {
    challenge: string
    rpId?: string
    timeout?: number
    userVerification?: string
    allowCredentials?: { type: string; id: string }[]
    pubKeyCredParams?: unknown[]
    user?: unknown
  }
  token: string
}

export async function passkeyCeremony(
  requestUrl: string,
  verifyUrl: string,
  username: string,
): Promise<string> {
  const challengeRes = await fetch(requestUrl, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(username),
  })
  const challengeData = (await challengeRes.json().catch(() => ({}))) as ChallengeResponse & {
    detail?: string
  }
  if (!challengeRes.ok) {
    throw new Error(challengeData.detail ?? `Passkey challenge failed (${challengeRes.status})`)
  }

  const opts = challengeOptions(challengeData.publicKey)
  if (!opts) {
    throw new Error('Unexpected passkey challenge response')
  }
  if (opts.pubKeyCredParams || opts.user) {
    throw new Error('This account has no passkey yet — sign in another way first')
  }

  const options: PublicKeyCredentialRequestOptions = {
    challenge: base64urlToBytes(opts.challenge),
    rpId: opts.rpId,
    timeout: opts.timeout,
    userVerification: opts.userVerification as UserVerificationRequirement | undefined,
    allowCredentials: (opts.allowCredentials ?? []).map((c) => ({
      type: c.type as PublicKeyCredentialType,
      id: base64urlToBytes(c.id),
    })),
  }

  const credential = (await navigator.credentials.get({
    publicKey: options,
  })) as PublicKeyCredential | null
  if (!credential) throw new Error('Passkey ceremony was cancelled')
  const assertion = credential.response as AuthenticatorAssertionResponse

  const verifyRes = await fetch(verifyUrl, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      username,
      credential: {
        id: credential.id,
        rawId: bytesToBase64url(credential.rawId),
        type: credential.type,
        response: {
          clientDataJSON: bytesToBase64url(assertion.clientDataJSON),
          authenticatorData: bytesToBase64url(assertion.authenticatorData),
          signature: bytesToBase64url(assertion.signature),
          userHandle: assertion.userHandle ? bytesToBase64url(assertion.userHandle) : null,
        },
      },
      token: challengeData.token,
      // G-139: land the session in the HttpOnly cookie, not in JS storage.
      cookie: SESSION_COOKIE,
    }),
  })
  const verifyData = (await verifyRes.json().catch(() => ({}))) as {
    ok?: boolean
    data?: string
    detail?: string
  }
  if (!verifyRes.ok || verifyData.ok === false || !verifyData.data) {
    throw new Error(verifyData.detail ?? 'Passkey verification failed')
  }
  return verifyData.data
}
