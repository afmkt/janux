import { useEffect, useState } from 'react'
import {
  Accordion,
  Alert,
  Avatar,
  Badge,
  Button,
  Container,
  Group,
  Menu,
  Stack,
  Text,
  Title,
} from '@mantine/core'
import { useMediaQuery } from '@mantine/hooks'
import '@mantine/core/styles.css'
import { useTranslation } from 'react-i18next'
import { BrandName } from '../shared/Brand'
import { LanguageSwitcher } from '../shared/LanguageSwitcher'
import { setSignalHandler, setupAuth, type AuthSignal } from './api'
import { clearSession, hasSession, markSession } from '../shared/session'
import { fetchDiscovery } from '../login/api'
import { openapiVerifySessionInfo } from '../api'
import { ColorSchemeToggle, ThemeProvider } from '../shared/providers'
import { isAdmin, useWhoami, type SessionMe } from './common'
import { WhoamiProvider } from './whoami'
import { ErrorBoundary } from './ErrorBoundary'
import SignalPanel from './tabs/SignalPanel'
import UsersTab from './tabs/UsersTab'
import RolesTab from './tabs/RolesTab'
import GroupsTab from './tabs/GroupsTab'
import PoliciesTab from './tabs/PoliciesTab'
import SecurityTab from './tabs/SecurityTab'
import ClientsTab from './tabs/ClientsTab'
import ProvidersTab from './tabs/ProvidersTab'
import ProvisioningTab from './tabs/ProvisioningTab'
import KeysTab from './tabs/KeysTab'
import TenantsSection from './tabs/TenantsSection'
import MetricsTab from './tabs/MetricsTab'
import AccountTab from './tabs/AccountTab'

// ─── Information architecture ─────────────────────────────────────────────────
// The console groups its panels by *intent* so an operator scans a short tree
// instead of a 12-item strip. Each panel still lives in its own file under
// ./tabs and is mounted only when its section is active (the <SectionContent>
// switch below, the same lazy-mount behavior the old Mantine <Tabs> had — no
// panel fetches until it is shown). `account` is self-service; it is its own
// top-level nav group, so it sits one click from the tree instead of the menu.
//
// Users is a *directory*: `#users` lists people; `#users/<name>` is the
// dedicated single-user surface where roles, credentials, status, and (for
// self) API-key mint all live. Person-centric actions no longer scatter across
// parallel tabs or a six-button table row.
type Section =
  | 'users'
  | 'roles'
  | 'groups'
  | 'policies'
  | 'security'
  | 'tenants'
  | 'providers'
  | 'provisioning'
  | 'keys'
  | 'clients'
  | 'metrics'
  | 'account'

interface NavEntry {
  section: Section
  labelKey: string
  groupKey: string
}

// Labels/groups are i18n keys (admin.nav.* / admin.group.*) so the shell
// chrome follows the LanguageSwitcher; the tab panels are translated too
// (each panel owns an `admin.<panel>.*` key namespace in the locale files).
const NAV: NavEntry[] = [
  { section: 'users', labelKey: 'admin.nav.users', groupKey: 'admin.group.identity' },
  { section: 'roles', labelKey: 'admin.nav.roles', groupKey: 'admin.group.identity' },
  // Groups sit beside Roles: groups carry roles, so the two are scanned together.
  { section: 'groups', labelKey: 'admin.nav.groups', groupKey: 'admin.group.identity' },
  { section: 'policies', labelKey: 'admin.nav.policies', groupKey: 'admin.group.identity' },
  { section: 'security', labelKey: 'admin.nav.security', groupKey: 'admin.group.identity' },
  { section: 'tenants', labelKey: 'admin.nav.domains', groupKey: 'admin.group.tenants' },
  { section: 'providers', labelKey: 'admin.nav.providers', groupKey: 'admin.group.oauth' },
  { section: 'provisioning', labelKey: 'admin.nav.provisioning', groupKey: 'admin.group.oauth' },
  { section: 'clients', labelKey: 'admin.nav.clients', groupKey: 'admin.group.oauth' },
  { section: 'keys', labelKey: 'admin.nav.keys', groupKey: 'admin.group.setup' },
  { section: 'metrics', labelKey: 'admin.nav.metrics', groupKey: 'admin.group.setup' },
  { section: 'account', labelKey: 'admin.nav.account', groupKey: 'admin.group.account' },
]

const GROUPS = [
  'admin.group.account',
  'admin.group.identity',
  'admin.group.tenants',
  'admin.group.oauth',
  'admin.group.setup',
]

// The nav group that holds a section — the accordion keeps the group of the
// active section open so the current panel is always visible.
const groupFor = (section: Section): string | undefined =>
  NAV.find((n) => n.section === section)?.groupKey

interface RouteState {
  section: Section
  /** When section === 'users', optional username for the detail page. */
  user: string | null
}

// Hash routing:
//   #users           → user directory
//   #users/alice     → dedicated page for alice
//   #roles, #account → top-level sections
// A hash keeps deep-links and back/forward working without a new server route
// — the catch-all serves admin.html and the hash never reaches janux.
// Empty/unknown hashes land on `account` — the one section every role may
// see, so no session 403s on arrival.
function routeFromHash(): RouteState {
  const raw = window.location.hash.replace(/^#/, '')
  if (!raw) return { section: 'account', user: null }

  // #users/<name> — name is path-segment encoded
  if (raw === 'users' || raw.startsWith('users/')) {
    const rest = raw.slice('users'.length)
    if (!rest) return { section: 'users', user: null }
    // rest is "/alice" or "/alice/extra" — take the first segment
    const name = decodeURIComponent(rest.replace(/^\//, '').split('/')[0] ?? '')
    return { section: 'users', user: name || null }
  }

  if (NAV.some((n) => n.section === raw)) {
    return { section: raw as Section, user: null }
  }
  return { section: 'account', user: null }
}

function hashFor(section: Section, user: string | null = null): string {
  if (section === 'users' && user) return `users/${encodeURIComponent(user)}`
  return section
}

function SectionContent({
  section,
  user,
  onSelectUser,
}: {
  section: Section
  user: string | null
  onSelectUser: (username: string | null) => void
}) {
  switch (section) {
    case 'roles':
      return <RolesTab />
    case 'groups':
      return <GroupsTab />
    case 'policies':
      return <PoliciesTab />
    case 'security':
      return <SecurityTab />
    case 'tenants':
      return <TenantsSection />
    case 'providers':
      return <ProvidersTab />
    case 'provisioning':
      return <ProvisioningTab />
    case 'keys':
      return <KeysTab />
    case 'clients':
      return <ClientsTab />
    case 'metrics':
      return <MetricsTab />
    case 'account':
      return <AccountTab />
    case 'users':
    default:
      return <UsersTab selectedUser={user} onSelectUser={onSelectUser} />
  }
}

// The navigation is a collapsible accordion: each intent group is a control that
// expands its panel of sections, so an operator collapses the groups they are not
// in and scans a short tree instead of a 12-item strip. Only the group holding
// the active section is open (`openGroup`, single-open), which the parent keeps
// in step with the route so deep-links and back/forward land on the visible panel.
function Sidebar({
  section,
  openGroup,
  onToggleGroup,
  onNavigate,
  items,
}: {
  section: Section
  openGroup: string | null
  onToggleGroup: (group: string | null) => void
  onNavigate: (section: Section) => void
  /** Nav entries the current session may open — admins see everything,
   *  everyone else only the self-service `account` panel. */
  items: NavEntry[]
}) {
  const { t } = useTranslation()
  return (
    <Accordion
      variant="separator"
      chevronPosition="right"
      value={openGroup}
      onChange={onToggleGroup}
    >
      {GROUPS.map((group) => {
        const groupItems = items.filter((n) => n.groupKey === group)
        if (groupItems.length === 0) return null
        return (
          <Accordion.Item key={group} value={group}>
            <Accordion.Control>
              <Text size="xs" fw={700} c="dimmed" tt="uppercase" lh="1.5">
                {t(group)}
              </Text>
            </Accordion.Control>
            <Accordion.Panel>
              <Stack gap="xs" pt="xs">
                {groupItems.map((item) => (
                  <Button
                    key={item.section}
                    fullWidth
                    variant={section === item.section ? 'filled' : 'subtle'}
                    onClick={() => onNavigate(item.section)}
                  >
                    {t(item.labelKey)}
                  </Button>
                ))}
              </Stack>
            </Accordion.Panel>
          </Accordion.Item>
        )
      })}
    </Accordion>
  )
}

function UserMenu({ me }: { me: SessionMe | null }) {
  const { t } = useTranslation()
  const signOut = () => {
    clearSession()
    window.location.assign('/login')
  }
  return (
    <Menu shadow="md" position="bottom-end" withinPortal>
      <Menu.Target>
        <Button
          variant="subtle"
          size="compact"
          leftSection={<Avatar size={28} name={me?.username} />}
          aria-label={t('admin.accountMenu')}
        >
          {me ? me.username : t('common.loading')}
        </Button>
      </Menu.Target>
      <Menu.Dropdown>
        <Text fw={600}>{me ? me.username : t('admin.signedOut')}</Text>
        {me?.roles?.length ? (
          <Group gap="xs" mt="xs" wrap="wrap">
            {me.roles.map((role) => (
              <Badge key={role} variant="light" size="sm">
                {role}
              </Badge>
            ))}
          </Group>
        ) : null}
        {me?.mfa?.length ? (
          <Text size="xs" c="dimmed" mt="xs">
            {t('admin.mfa')}: {me.mfa.join(', ')}
          </Text>
        ) : null}
        <Menu.Divider />
        <Menu.Item color="red" onClick={signOut}>
          {t('admin.signOut')}
        </Menu.Item>
      </Menu.Dropdown>
    </Menu>
  )
}

// The console frame is a hand-rolled flex layout (header + sidebar + main, see
// index.css) rather than Mantine's <AppShell>: AppShell injects its fixed-panel
// offsets as a runtime <style> tag, which the server's `style-src 'self'` CSP
// blocks — leaving the main content un-offset under the fixed navbar and the
// sidebar overlapping it. A static, bundle-shipped layout reproduces the same
// frame (and the mobile overlay) without any runtime-injected style.
function Console() {
  const { t } = useTranslation()
  const [route, setRoute] = useState<RouteState>(routeFromHash)
  const [opened, setOpened] = useState(false)
  const [signal, setSignal] = useState<AuthSignal | null>(null)
  const [openGroup, setOpenGroup] = useState<string | null>(
    () => groupFor(route.section) ?? null,
  )
  // A social-link dance returns to /admin carrying `?social_linked=<id>` or
  // `?social_link_failed=<id>`; capture the result once (like the login URL
  // error) so it renders as a one-shot banner on the account tab. The marker
  // only carries the provider's routing UUID — resolve the operator-chosen
  // label ("janux-a") from discovery so the banner reads a name, not a UUID.
  const [linkMarker, setLinkMarker] = useState<{ color: string; id: string; linked: boolean } | null>(
    () => {
      const p = new URLSearchParams(window.location.search)
      const linked = p.get('social_linked')
      const failed = p.get('social_link_failed')
      if (linked) return { color: 'green', id: linked, linked: true }
      if (failed) return { color: 'red', id: failed, linked: false }
      return null
    },
  )
  const [linkLabel, setLinkLabel] = useState<string | null>(null)
  useEffect(() => {
    if (!linkMarker) return
    let live = true
    void fetchDiscovery()
      .then((d) => {
        const p = (d.janux_factors?.social?.providers ?? []).find((x) => x.id === linkMarker.id)
        if (live) setLinkLabel(p?.name || linkMarker.id)
      })
      .catch(() => {
        if (live) setLinkLabel(linkMarker.id)
      })
    return () => {
      live = false
    }
  }, [linkMarker])
  const linkNotice: { color: string; text: string } | null = linkMarker
    ? {
        color: linkMarker.color,
        text: linkMarker.linked
          ? t('admin.socialLinked', { name: linkLabel ?? linkMarker.id })
          : t('admin.socialLinkFailed', { name: linkLabel ?? linkMarker.id }),
      }
    : null
  const { me } = useWhoami()
  const mobile = useMediaQuery('(max-width: 767px)')

  // G-155: the api client interceptor funnels X-MFA-Required / X-Reauth-Required
  // 403s into this state; the SignalPanel below makes them actionable.
  useEffect(() => {
    setSignalHandler(setSignal)
    return () => setSignalHandler(null)
  }, [])

  // Keep the section — and the accordion group holding it — in sync with the URL
  // so back/forward and deep-links land on the visible panel.
  useEffect(() => {
    const onHash = () => {
      const next = routeFromHash()
      setRoute(next)
      const g = groupFor(next.section)
      if (g) setOpenGroup(g)
    }
    window.addEventListener('hashchange', onHash)
    return () => window.removeEventListener('hashchange', onHash)
  }, [])

  // Strip the one-shot result marker and land on the account tab, where the
  // "Connect" action lives. Runs once, only when a marker was captured.
  useEffect(() => {
    if (!linkNotice) return
    const p = new URLSearchParams(window.location.search)
    p.delete('social_linked')
    p.delete('social_link_failed')
    const qs = p.toString()
    window.history.replaceState(null, '', qs ? `?${qs}` : window.location.pathname)
    window.location.hash = hashFor('account')
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [])

  const navigate = (next: Section) => {
    window.location.hash = hashFor(next)
    setRoute({ section: next, user: null })
    const g = groupFor(next)
    if (g) setOpenGroup(g)
    // Closing the mobile overlay after a tap keeps the content unobscured.
    setOpened(false)
  }

  // Every section except `account` sits behind the server's `protect_admin`
  // guard. The default landing (empty hash) is now `account` for every role,
  // but a non-admin can still deep-link into an admin section — bounce them
  // back to their own account page instead of a 403. The hashchange listener
  // above turns the new hash into route/accordion state.
  useEffect(() => {
    if (!me || isAdmin(me)) return
    if (route.section !== 'account') window.location.hash = hashFor('account')
  }, [me, route.section])

  // While whoami is in flight the role is unknown, so keep the full nav to
  // avoid a flash; once resolved, a non-admin only gets the Account group.
  const navItems = me === null || isAdmin(me) ? NAV : NAV.filter((n) => n.section === 'account')

  const selectUser = (username: string | null) => {
    window.location.hash = hashFor('users', username)
    setRoute({ section: 'users', user: username })
    // A user detail lives under Users (Identity); open its group so the path shows.
    if (username) setOpenGroup('admin.group.identity')
  }

  const active = NAV.find((n) => n.section === route.section)
  const subtitle = route.section === 'users' && route.user
    ? `${t('admin.group.identity')} / ${t('admin.nav.users')} / ${route.user}`
    : active
      ? `${t(active.groupKey)} / ${t(active.labelKey)}`
      : ''

  return (
    <div className="shell">
      <header className="shell-header">
        <Group gap="xs">
          {mobile && (
            <Button
              variant="subtle"
              size="compact"
              color="gray"
              onClick={() => setOpened((o) => !o)}
              aria-label={t('admin.toggleNavigation')}
            >
              ☰
            </Button>
          )}
          <Avatar src="/favicon.svg" size={30} radius="md" />
          <BrandName />
          <Badge variant="subtle" color="gray">
            {t('admin.badge')}
          </Badge>
        </Group>
        <Group gap="xs">
          <LanguageSwitcher />
          <ColorSchemeToggle />
          <UserMenu me={me} />
        </Group>
      </header>

      <div className="shell-body">
        <aside
          className={mobile && opened ? 'shell-nav shell-nav--open' : 'shell-nav'}
          aria-label={t('admin.navigation')}
        >
          <Sidebar
            section={route.section}
            openGroup={openGroup}
            onToggleGroup={setOpenGroup}
            onNavigate={navigate}
            items={navItems}
          />
        </aside>

        {mobile && opened && (
          <div
            className="shell-backdrop"
            onClick={() => setOpened(false)}
            aria-hidden
          />
        )}

        <main className="shell-main">
          <Stack gap="md">
            <div>
              <Title order={2} mb="xs">
                {t('admin.title')}
              </Title>
              <Text c="dimmed" size="sm">
                {subtitle}
              </Text>
            </div>
            {linkNotice && (
              <Alert
                color={linkNotice.color}
                title={t('admin.socialProvider')}
                withCloseButton
                onClose={() => setLinkMarker(null)}
              >
                {linkNotice.text}
              </Alert>
            )}
            {signal && <SignalPanel kind={signal} onDone={() => setSignal(null)} />}
            {/* Inline render guard: a panel that throws mid-render shows the
                notice in the main area instead of unmounting the whole console
                (the old blank-screen failure mode). The reset key is the route,
                so navigating away recovers without a reload. */}
            <ErrorBoundary resetKey={`${route.section}:${route.user ?? ''}`}>
              <SectionContent
                section={route.section}
                user={route.user}
                onSelectUser={selectUser}
              />
            </ErrorBoundary>
          </Stack>
        </main>
      </div>
    </div>
  )
}

// Unauthenticated: the session marker is absent, so we render a short notice and
// bounce to sign-in carrying a redirect_uri back to the console. The effect does
// the navigation; the visible text covers the brief window before it fires so a
// no-session load never looks like a dead page.
function RedirectToLogin() {
  const { t } = useTranslation()
  useEffect(() => {
    window.location.href = '/login?redirect_uri=%2Fadmin'
  }, [])
  return (
    <Container size="xs" py="xl">
      <Text c="dimmed">{t('admin.redirecting')}</Text>
    </Container>
  )
}

// The session's source of truth is the browser-wide HttpOnly cookie; the
// per-tab sessionStorage marker is only a hint. A tab that never ran
// `markSession()` — a new tab, or a social-link dance that completed in the
// mail tab and lands here carrying a valid cookie — must not be bounced to
// sign-in over a missing hint, so with no marker probe the server once and
// let it decide (the probe is the same single `auth/session` read the console
// makes on every load; the per-IP limiter sees no extra traffic).
function App() {
  const { t } = useTranslation()
  const [stage, setStage] = useState<'authed' | 'anon' | 'checking'>(() =>
    hasSession() ? 'authed' : 'checking',
  )

  useEffect(() => {
    if (stage !== 'checking') return
    let live = true
    void openapiVerifySessionInfo()
      .then(({ response }) => {
        if (!live) return
        if (response?.ok) {
          markSession()
          setStage('authed')
        } else {
          setStage('anon')
        }
      })
      .catch(() => {
        if (live) setStage('anon')
      })
    return () => {
      live = false
    }
  }, [stage])

  return (
    <ThemeProvider>
      {stage === 'authed' ? (
        <AuthenticatedConsole />
      ) : stage === 'checking' ? (
        <Container size="xs" py="xl">
          <Text c="dimmed">{t('admin.checkingSession')}</Text>
        </Container>
      ) : (
        <RedirectToLogin />
      )}
    </ThemeProvider>
  )
}

// The authenticated tree. `setupAuth()` installs the 403-signal interceptor
// and the session-rotation interval, and no-ops without the marker — so it
// runs here at render time (before the children's effects issue their first
// call), after the gate has confirmed a session and set the marker. The
// module-level guard keeps a StrictMode double-mount (dev) from installing
// the process-wide listeners twice.
let authInstalled = false

function AuthenticatedConsole() {
  useState(() => {
    if (!authInstalled) authInstalled = setupAuth()
  })
  return (
    <WhoamiProvider>
      <Console />
    </WhoamiProvider>
  )
}

export default App
