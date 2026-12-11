import type { PageEnvelope } from '../shared/page/schema'

// The page-builder API client (M7, docs/page-builder.md §5). The editor runs
// same-origin, so the HttpOnly session cookie (G-139) attaches to every request
// automatically — the editor holds no token — and the editor CSP's `connect-src
// 'self'` admits these same-origin calls. The routes are admin-gated server-side
// (protect_admin), so an unauthenticated or non-admin call 401s/403s.

const API = '/api/v1/admin'

/** Load a tenant's stored page. Returns `null` when no page is stored for
 *  `name` (a 404) — the editor then seeds its template (the fallback, §6
 *  dependency 2). A non-404 failure throws. */
export async function loadPage(name: string): Promise<PageEnvelope | null> {
  const res = await fetch(`${API}/page/get?name=${encodeURIComponent(name)}`)
  if (res.status === 404) return null
  if (!res.ok) throw new Error(`load failed: ${res.status}`)
  const body = (await res.json()) as { data?: PageEnvelope }
  return body.data ?? null
}

/** Save (upsert) a tenant's page JSON. The server schema-validates the envelope
 *  on save (§5); a bad shape or stale schema is a 422, which we surface. */
export async function savePage(name: string, envelope: PageEnvelope): Promise<void> {
  const res = await fetch(`${API}/page/save`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ name, envelope }),
  })
  if (!res.ok) throw new Error(`save failed: ${res.status}`)
}
