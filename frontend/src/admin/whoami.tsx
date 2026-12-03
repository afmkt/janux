import { useCallback, useEffect, useState, type ReactNode } from 'react'
import { WhoamiContext, whoami, type SessionMe } from './common'

// The single owner of the console's `auth/session` read. Mount one at the top of
// the authenticated tree; every `useWhoami` below it shares this value, so the
// per-IP 6/min auth limiter (router.rs `auth` subtree) is hit once per console
// load instead of once per panel. `refresh` re-fetches after a credential change
// re-mints the session (e.g. TOTP enrollment), and every consumer updates.
//
// Kept in its own file: `react-refresh/only-export-components` wants a
// component-only module so the provider's HMR boundary stays clean, while the
// context object and `useWhoami` hook live with the rest of the whoami domain in
// ./common.
export function WhoamiProvider({ children }: { children: ReactNode }) {
  const [me, setMe] = useState<SessionMe | null>(null)
  const refresh = useCallback(() => {
    void whoami().then(setMe)
  }, [])
  useEffect(() => {
    refresh()
  }, [refresh])
  return <WhoamiContext.Provider value={{ me, refresh }}>{children}</WhoamiContext.Provider>
}

export default WhoamiProvider
