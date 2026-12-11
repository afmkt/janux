import { useEffect, useState } from 'react'
import { ThemeProvider } from '../shared/providers'
import { linkBrandingCss } from '../shared/page/branding-link'
import { renderPage } from '../shared/page/renderer'
import { templates } from '../shared/page/templates'
import type { PageEnvelope } from '../shared/page/schema'

// The page-builder production renderer, mounted on a "sit-alongside" route
// (docs/page-builder.md §6, M8). The server serves this one SPA for every composed
// route (`/login1`, `/admin1`); it derives the page name from its own path,
// fetches the tenant's stored page JSON from the public `/page/get` read, links the
// per-tenant branding stylesheet, and renders the page through the shared library.
//
// §6 dependency 2 — the safety net — is the whole point of the mount: on any
// missing or malformed JSON the renderer falls back to the bundled template, so a
// mounted page can never break the surface it sits alongside.
//
// CSP (§2): the composed page runs under the hosted pages' strict CSP. The page
// JSON arrives over a same-origin fetch (`connect-src 'self'`) and the branding
// over a same-origin external stylesheet (`style-src 'self'`) — never a runtime
// <style> or an inline script, both of which that CSP blocks.

// Composed route → page name. The server serves one `composed.html` for every
// composed route, so the SPA derives which page it is from its own path. Adding a
// page = a new route (router.rs `pages()`) + a template (templates.ts) + a line here.
const COMPOSED_ROUTE: Record<string, string> = {
  '/login1': 'login',
  '/admin1': 'admin',
}

const PAGE_GET = '/page/get'

/** The tenant's stored page envelope for `name`, or `null` when none is stored or
 *  the read fails. The composed page is public, so this is an unauthenticated
 *  same-origin fetch; a 404 (no stored page) or any error leaves it `null` and
 *  the renderer falls back to the bundled template. */
function useStoredPage(name: string): PageEnvelope | null {
  const [env, setEnv] = useState<PageEnvelope | null>(null)
  useEffect(() => {
    let cancelled = false
    fetch(`${PAGE_GET}?name=${encodeURIComponent(name)}`)
      .then((res) => (res.ok ? res.json() : null))
      .then((body: { data?: PageEnvelope } | null) => {
        if (!cancelled) setEnv(body?.data ?? null)
      })
      .catch(() => {
        if (!cancelled) setEnv(null)
      })
    return () => {
      cancelled = true
    }
  }, [name])
  return env
}

export function ComposedPage() {
  // The page name is fixed for the life of the page (derived from the route), so
  // it is read once, not a dependency the fetch effect re-runs on.
  const name = COMPOSED_ROUTE[window.location.pathname] ?? 'login'
  const env = useStoredPage(name)

  // The per-tenant branding as a CSP-safe external stylesheet (M8, §8): layered
  // after the static theme.css so the tenant's tokens win the cascade.
  useEffect(() => linkBrandingCss(name), [name])

  // The fallback is the page's own template; renderPage degrades a missing or
  // malformed envelope to it (and to its own "unavailable" box if no template).
  return <ThemeProvider>{renderPage(env, { fallback: templates[name] })}</ThemeProvider>
}
