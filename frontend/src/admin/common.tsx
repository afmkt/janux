import { createContext, useCallback, useContext, useEffect, useRef, useState } from 'react'
import { openapiVerifySessionInfo } from '../api'
import {
  envelope,
  fetchAllPages,
  isUnauthorized,
  problemText,
  sessionExpired,
  type PageCallResult,
  type PageWalk,
} from './api'

// A bare API result as the generated SDK returns it. `data`/`error` carry the
// decoded body; `response` (when present) exposes the HTTP status and `ok` flag.
// The call epilogue below is the single place that knows how to read that.
export interface RunResult {
  ok: boolean
  data: unknown
}

// ─── Session identity ─────────────────────────────────────────────────────────
// G-155/G-162: whoami is the one call that reports the actor's roles + proven
// factors. Every authenticated console panel needs it, but it is a single read
// on the per-IP 6/min auth limiter (router.rs `auth` subtree). Fetching it once
// and sharing the result through a context keeps the console from tripping that
// limiter: each panel used to call `useWhoami` on its own mount, so opening a
// section fired 3–5 concurrent `auth/session` reads and the page 429'd itself
// within seconds. `WhoamiProvider` fetches on mount; `refresh` re-fetches after a
// credential change (e.g. TOTP enrollment re-mints the session) and every
// consumer updates from the shared value.
export interface SessionMe {
  username: string
  /** The account's UUID — the `sub` of the session. */
  user: string
  roles: string[]
  mfa: string[]
  /** Login factors the account holds right now (D9 nudge inventory). */
  factor_count: number
  /** `factor_count < 2` — surface the non-blocking second-factor reminder. */
  needs_second_factor: boolean
}

export async function whoami(): Promise<SessionMe | null> {
  const { data, response } = await openapiVerifySessionInfo()
  if (!response?.ok) return null
  const info = envelope<SessionMe>(data).data
  return info?.username ? info : null
}

export interface WhoamiContextValue {
  me: SessionMe | null
  refresh: () => void
}

// One `auth/session` fetch for the whole authenticated tree. The provider
// (`./whoami.tsx`) mounts at the top of the console and writes this value; every
// `useWhoami` below it shares it instead of issuing its own read.
export const WhoamiContext = createContext<WhoamiContextValue | null>(null)

// Reads the shared session. The console mounts one `WhoamiProvider`, so this is
// always supplied in-tree; a bare call surfaces a wiring bug loudly rather than
// firing a private `auth/session` read that would re-trip the per-IP limiter.
export function useWhoami(): WhoamiContextValue {
  const shared = useContext(WhoamiContext)
  if (!shared) throw new Error('useWhoami must be used inside a <WhoamiProvider>')
  return shared
}

/**
 * An admin-tier session. `protect_admin` — the guard on every `/api/v1/admin/*`
 * route — admits only the literal `admin` role, so this is exactly when the
 * console may act on another user's account or keys. A non-admin is confined to
 * its own account; the per-user dropdowns stay disabled for it.
 */
export function isAdmin(me: SessionMe | null): boolean {
  return me?.roles.includes('admin') ?? false
}

// ─── The call epilogue, centralised ───────────────────────────────────────────
// Every admin API call used to hand-roll this same block (~37 copies):
//
//   setBusy(true); setError(null)
//   const { data, error: err, response } = await fn()
//   setBusy(false)
//   if (isUnauthorized(response?.status)) return sessionExpired()
//   if (!response?.ok) setError(problemText(err, response?.status))
//
// `run` performs it once and returns { ok, data }. On a 401 it redirects to
// sign-in (sessionExpired) and reports not-ok; on any other non-2xx it routes
// the RFC 7807 problem text into the shared error state.
export function useApi() {
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const run = useCallback(
     async (fn: () => Promise<PageCallResult>): Promise<RunResult> => {
      setBusy(true)
      setError(null)
      try {
        const { data, error: err, response } = await fn()
        if (isUnauthorized(response?.status)) {
          sessionExpired()
          return { ok: false, data: undefined }
         }
        if (!response?.ok) {
          setError(problemText(err, response?.status))
          return { ok: false, data: undefined }
         }
        return { ok: true, data }
       } finally {
        setBusy(false)
       }
      },
      [setBusy, setError],
    )
  return { busy, error, run, setError, setBusy }
}

// ─── A paged CRUD resource ────────────────────────────────────────────────────
// The eight list tabs (users, roles, policies, domains, clients, providers,
// keys, tenants) each repeated the same scaffold: a list, a load that walks
// every page, and a busy/error pair. `useCrud` owns that; a tab supplies only
// its fetch and keeps its own form fields + action buttons.
export function useCrud<T>(fetchPage: (query: { limit: number; offset: number }) => Promise<PageCallResult>) {
  const { busy, error, run, setError, setBusy } = useApi()
  const [items, setItems] = useState<T[]>([])
  // Every call site passes `fetchPage` as an inline arrow, so it is a fresh
  // reference on every render. Holding it in a ref (kept current in an effect,
  // per `react-hooks/refs`) keeps `load` referentially stable, so the mount
  // effect fires the page walk once instead of on every render. The old version
  // listed `fetchPage` in `load`'s deps, which made `load` fresh every render;
  // `useMount` (dep `[fn]`) then re-ran on every render, and because `load` calls
  // `setBusy`/`setItems` each run re-rendered the component and scheduled another
  // walk — an unbounded loop that 429'd the whole page on the per-IP admin
  // limiter. `load` is deferred one microtask, so the ref is current by the time
  // it reads.
  const fetchPageRef = useRef(fetchPage)
  useEffect(() => {
    fetchPageRef.current = fetchPage
  }, [fetchPage])
  const load = useCallback(async () => {
    setBusy(true)
    setError(null)
    try {
      const r: PageWalk<T> = await fetchAllPages<T>((query) => fetchPageRef.current(query))
      if (r.unauthorized) {
        sessionExpired()
        return
       }
      if (r.errorText) {
        setError(r.errorText)
        return
       }
      setItems(r.items)
     } finally {
      setBusy(false)
     }
    }, [setBusy, setError])
  useMount(load)
  return { items, busy, error, setError, run, load }
}

// Fetch-on-mount, deferred one microtask. The project's
// `react-hooks/set-state-in-effect` rule forbids calling a setState-reaching
// function directly in an effect body; `Promise.resolve().then(fn)` is the
// exempt, codebase-standard form. Centralized here so the idiom is written
// once instead of repeating `Promise.resolve().then(load)` at call sites.
export function useMount(fn: () => void) {
  useEffect(() => {
    void Promise.resolve().then(fn)
        }, [fn])
}

// Row shapes shared between more than one tab.
export interface RoleRow {
  name: string
  level: number
  builtin: boolean
}
