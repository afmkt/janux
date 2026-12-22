import { useEffect, useRef } from 'react'

// The ALTCHA web component is registered by `import 'altcha'` in main.tsx;
// the JSX typing comes from `altcha/types/react` (imported there too).

interface StateChangeDetail {
  payload?: string | null
  state?: string
}

interface CaptchaProps {
  /**
   * Reports the solved payload, or `null` whenever the widget leaves the
   * verified state (expiry, error, reset) — the caller must treat only a
   * non-null value as "a human proved themselves".
   */
  onPayload: (payload: string | null) => void
}

/** The challenge dispenser endpoint (see src/captcha.rs). */
const CHALLENGE_URL = '/api/v1/auth/captcha/challenge'

/**
 * The ALTCHA proof-of-work captcha widget.
 *
 * Renders the `<altcha-widget>` custom element and mirrors its verification
 * state into the parent via `onPayload`. The widget solves a server-issued
 * PoW challenge in a Web Worker when the user ticks the checkbox; the solved
 * payload rides along in the sign-in/sign-up request body (`captcha` field)
 * and is verified server-side.
 *
 * To force a fresh challenge after a server-side rejection, remount this
 * component with a new `key` at the call site (the payload callback then
 * re-reports from the fresh instance).
 */
export function Captcha({ onPayload }: CaptchaProps) {
  const ref = useRef<HTMLElement>(null)

  useEffect(() => {
    const el = ref.current
    if (!el) return
    const onChange = (ev: Event) => {
      const detail = (ev as CustomEvent<StateChangeDetail>).detail
      // Only the verified state carries a submittable payload; verifying /
      // error / expired all clear it so a stale solve can never be reused.
      onPayload(detail?.state === 'verified' ? (detail?.payload ?? null) : null)
    }
    el.addEventListener('statechange', onChange)
    return () => el.removeEventListener('statechange', onChange)
  }, [onPayload])

  return <altcha-widget ref={ref} challenge={CHALLENGE_URL} />
}