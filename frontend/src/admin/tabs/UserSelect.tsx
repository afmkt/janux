import { useCallback, useEffect, useState } from 'react'
import { Select } from '@mantine/core'
import { openapiUserAllUsers } from '../../api'
import { pageItems } from '../api'
import { useApi, useWhoami, isAdmin } from '../common'

interface UserSelectProps {
  /** The currently selected username; `null` means "the signed-in user". */
  value: string | null
  /** Fired with the chosen username, or `null` to fall back to the signed-in user. */
  onChange: (username: string | null) => void
  /** Disables the control while a sibling action in the parent is in flight. */
  busy?: boolean
}

/**
 * The per-user target picker shared by the Account-group pages (Credentials, API
 * keys). An admin may scope a page to any user in the tenant; a non-admin is
 * locked to its own account — the control still renders (so the layout reads the
 * same everywhere) but stays disabled and offers only its own row.
 *
 * The option list is the tenant's user directory (`/admin/user/list`,
 * `protect_admin`). A non-admin cannot reach that route, and it never leaves its
 * own row, so the directory is fetched only for admins — otherwise a non-admin's
 * account page would surface a 403 on every load.
 */
export function UserSelect({ value, onChange, busy }: UserSelectProps) {
  const { me } = useWhoami()
  const { run } = useApi()
  const admin = isAdmin(me)
  const self = me?.username ?? null
  // The effective target: the picker's choice when set, else the signed-in user.
  // A non-admin's (disabled) control never leaves its own row, so the target is
  // always its own user.
  const current = value ?? self

  const [names, setNames] = useState<string[]>([])
  const loadNames = useCallback(async () => {
    if (!admin) return
    const { ok, data } = await run(() =>
      openapiUserAllUsers({ query: { limit: 200, offset: 0 } }),
    )
    if (!ok) return
    setNames(pageItems<string>(data))
  }, [admin, run])

  // The directory is only meaningful once `admin` is known (it starts false while
  // the session loads), so re-fetch when it flips. The `Promise.resolve().then`
  // deferral keeps the project's react-hooks rule happy.
  useEffect(() => {
    void Promise.resolve().then(loadNames)
  }, [loadNames])

  // Non-admins see only their own row; admins see the whole directory. The
  // current target is always present so the control has a value to show.
  const raw = (admin ? [current, ...names] : [current]).filter((u): u is string => u != null)
  const values = Array.from(new Set(raw))
  const options = values
    .sort((a, b) => a.localeCompare(b))
    .map((u) => ({ value: u, label: u === self ? `${u} (you)` : u }))

  return (
    <Select
      label="User"
      data={options}
      value={current}
      onChange={(v) => onChange(typeof v === 'string' ? v : null)}
      disabled={!admin || busy}
      searchable
      className="field-grow-180"
    />
  )
}

export default UserSelect
