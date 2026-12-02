import { useCallback, useEffect, useState } from 'react'
import {
  Alert,
  Badge,
  Button,
  Code,
  Group,
  Modal,
  MultiSelect,
  Select,
  Stack,
  Table,
  Text,
  TextInput,
  Title,
} from '@mantine/core'
import {
  openapiUserUserRoles,
  type OpenapiApikeyApiKeyEntry,
} from '../../api'
import { envelope, pageItems } from '../api'
import { ErrorAlert } from '../ErrorAlert'
import { useApi, useMount, useWhoami, isAdmin } from '../common'
import { apikeySurface, type ApikeyMintRequest } from './apikeyApi'
import { UserSelect } from './UserSelect'

/** Lifetime presets for API-key mint (seconds). Clamped server-side to [1h, 1y]. */
const LIFETIME_OPTIONS = [
  { value: '3600', label: '1 hour' },
  { value: '86400', label: '1 day' },
  { value: '604800', label: '7 days' },
  { value: '2592000', label: '30 days' },
  { value: '31536000', label: '1 year' },
]

/** Render an ISO timestamp for a table cell; fall back to the raw string. */
function formatTimestamp(iso: string): string {
  const d = new Date(iso)
  if (Number.isNaN(d.getTime())) return iso
  return d.toISOString().replace('T', ' ').replace(/(\.\d+)?Z$/, ' UTC')
}

interface ApiKeySectionProps {
  /**
   * When set (the section is embedded in a user's detail page) the section acts
   * on that user and shows no picker. When omitted (the top-level Account page)
   * the picker scopes it: an admin may name any user, a non-admin is locked to
   * its own account.
   */
  user?: string
}

/**
 * The API-key surface: mint a long-lived `api_key+jwt` and manage a user's keys
 * (list, revoke). Shared by the Account page and a user's own detail page so the
 * mint + management UI lives here once. The token itself is shown only once, at
 * mint time; after that the registry id is the only handle, which is what
 * revoke keys off.
 *
 * An admin acts on the picker's target through the admin endpoints (which accept
 * a `name`); a non-admin is confined to its own keys through the self-service
 * endpoints. A minted key carries only a subset of the *target* user's roles, so
 * it can act no wider than that user.
 */
export function ApiKeySection({ user }: ApiKeySectionProps = {}) {
  const { me } = useWhoami()
  const { busy, error, run, setError } = useApi()
  const admin = isAdmin(me)
  const [notice, setNotice] = useState<string | null>(null)

  // mint form
  const [label, setLabel] = useState('')
  const [lifetime, setLifetime] = useState<string | null>('86400')
  const [keyRoles, setKeyRoles] = useState<string[]>([])
  const [mintedToken, setMintedToken] = useState<string | null>(null)
  const [mintedExpires, setMintedExpires] = useState<number | null>(null)

  // The target user this section acts on. Embedded (`user` prop) fixes it;
  // top-level, the picker scopes it. A non-admin is always its own user.
  const [selected, setSelected] = useState<string | null>(null)
  const embedded = user !== undefined
  const target = user ?? selected ?? me?.username ?? null

  // The managed key list
  const [keys, setKeys] = useState<OpenapiApikeyApiKeyEntry[]>([])
  // Roles the target user holds — the mint may carry only a subset of these, so
  // the picker offers them for a non-self target (fetched; the server rejects
  // any role the target does not hold).
  const [targetRoles, setTargetRoles] = useState<string[]>([])

  const isSelfTarget = !admin || target === me?.username
  const roleSource = isSelfTarget ? (me?.roles ?? []) : targetRoles
  const keyRoleOptions = roleSource.map((r) => ({ value: r, label: r }))

  const load = useCallback(async () => {
    const { ok, data } = await run(() => apikeySurface(admin, target ?? '').list())
    if (!ok) return
    setKeys(pageItems<OpenapiApikeyApiKeyEntry>(data))
  }, [run, admin, target])

  useMount(load)

  // Fetch the target user's roles so the mint picker offers a valid subset when
  // an admin acts on someone other than itself.
  useEffect(() => {
    if (isSelfTarget || !target) return
    let alive = true
    void run(() => openapiUserUserRoles({ query: { user: target } })).then(({ ok, data }) => {
      if (!alive || !ok) return
      setTargetRoles(envelope<string[]>(data).data ?? [])
    })
    return () => {
      alive = false
    }
  }, [isSelfTarget, target, run])

  const mintApiKey = async () => {
    setNotice(null)
    setMintedToken(null)
    const secs = lifetime ? Number(lifetime) : undefined
    const body: ApikeyMintRequest = {
      lifetime_seconds: secs && secs > 0 ? secs : null,
      roles: keyRoles.length > 0 ? keyRoles : null,
      label: label.trim() || null,
    }
    const { ok, data } = await run(() => apikeySurface(admin, target ?? '').mint(body))
    if (!ok) return
    const payload = envelope<{
      id: string
      access_token: string
      expires_in: number
      typ: string
    }>(data).data
    if (!payload?.access_token) {
      setError('Mint succeeded but no token was returned')
      return
    }
    setMintedToken(payload.access_token)
    setMintedExpires(payload.expires_in)
    setLabel('')
    void load()
  }

  const copyToken = async () => {
    if (!mintedToken) return
    try {
      await navigator.clipboard.writeText(mintedToken)
      setNotice('API key copied to clipboard.')
    } catch {
      setError('Could not copy — select the token and copy manually.')
    }
  }

  const revokeKey = async (key: OpenapiApikeyApiKeyEntry) => {
    const keyLabel = key.label.trim() || key.id.slice(0, 8)
    if (!window.confirm(`Revoke API key "${keyLabel}"? It stops working at once and cannot be undone.`))
      return
    setNotice(null)
    const { ok } = await run(() => apikeySurface(admin, target ?? '').revoke(key.id))
    if (!ok) return
    setNotice(`Revoked API key "${keyLabel}".`)
    void load()
  }

  return (
    <Stack gap="md">
      <ErrorAlert error={error} />
      {notice && (
        <Alert color="green" withCloseButton onClose={() => setNotice(null)}>
          {notice}
        </Alert>
      )}

      {!embedded && (
        <Group align="flex-end" wrap="wrap">
          <UserSelect value={selected} onChange={setSelected} busy={busy} />
        </Group>
      )}

      <Title order={4}>API keys{!isSelfTarget && target ? ` for ${target}` : ''}</Title>
      <Text size="sm" c="dimmed">
        {admin && !isSelfTarget
          ? 'You are managing this user\u2019s API keys as an admin. '
          : ''}
        Mint a long-lived <Code>api_key+jwt</Code> for automation. The token is shown once; store it
        securely. Keys cannot refresh or mint further keys.
      </Text>
      <Group align="flex-end" wrap="wrap">
        <TextInput
          label="Label (optional)"
          placeholder="ci-bot"
          value={label}
          onChange={(e) => setLabel(e.currentTarget.value)}
          disabled={busy}
          className="field-min-140"
        />
        <Select
          label="Lifetime"
          data={LIFETIME_OPTIONS}
          value={lifetime}
          onChange={setLifetime}
          disabled={busy}
          className="field-min-140"
        />
        <MultiSelect
          label="Roles (optional subset)"
          placeholder={isSelfTarget ? 'All session roles' : 'All of the user\u2019s roles'}
          data={keyRoleOptions}
          value={keyRoles}
          onChange={setKeyRoles}
          disabled={busy || (admin && !isSelfTarget && targetRoles.length === 0)}
          clearable
          className="field-grow-200"
        />
        <Button onClick={mintApiKey} loading={busy} disabled={!target}>
          Mint API key
        </Button>
      </Group>
      <Text size="xs" c="dimmed">
        {isSelfTarget
          ? 'Leaving roles empty copies your full session role set. Requested roles must be a subset — escalation is rejected.'
          : 'Leaving roles empty copies the target\u2019s full role set. Requested roles must be a subset of the target\u2019s roles — escalation is rejected.'}
      </Text>

      <Title order={4} mt="lg">
        Existing keys
      </Title>
      {keys.length === 0 ? (
        <Text size="sm" c="dimmed">
          No API keys yet.
        </Text>
      ) : (
        <Table>
          <Table.Thead>
            <Table.Tr>
              <Table.Th>Label</Table.Th>
              <Table.Th>Roles</Table.Th>
              <Table.Th>Created</Table.Th>
              <Table.Th>Expires</Table.Th>
              <Table.Th>Status</Table.Th>
              <Table.Th>Actions</Table.Th>
            </Table.Tr>
          </Table.Thead>
          <Table.Tbody>
            {keys.map((k) => (
              <Table.Tr key={k.id}>
                <Table.Td>
                  {k.label ? (
                    k.label
                  ) : (
                    <Text c="dimmed" size="xs">
                      (unnamed)
                    </Text>
                  )}
                </Table.Td>
                <Table.Td>
                  <Group gap="xs" wrap="wrap">
                    {k.roles.length === 0 ? (
                      <Text size="xs" c="dimmed">
                        (full session set)
                      </Text>
                    ) : (
                      k.roles.map((r) => (
                        <Badge key={r} size="sm" variant="light">
                          {r}
                        </Badge>
                      ))
                    )}
                  </Group>
                </Table.Td>
                <Table.Td>{formatTimestamp(k.created_at)}</Table.Td>
                <Table.Td>{formatTimestamp(k.expires_at)}</Table.Td>
                <Table.Td>
                  {k.revoked ? (
                    <Badge color="red" variant="light">
                      revoked
                    </Badge>
                  ) : (
                    <Badge color="green" variant="light">
                      active
                    </Badge>
                  )}
                </Table.Td>
                <Table.Td>
                  {!k.revoked && (
                    <Button
                      size="xs"
                      color="red"
                      variant="default"
                      disabled={busy}
                      onClick={() => revokeKey(k)}
                    >
                      Revoke
                    </Button>
                  )}
                </Table.Td>
              </Table.Tr>
            ))}
          </Table.Tbody>
        </Table>
      )}

      <Modal
        opened={!!mintedToken}
        onClose={() => {
          setMintedToken(null)
          setMintedExpires(null)
        }}
        title="API key minted"
        size="lg"
      >
        <Stack gap="md">
          <Alert color="yellow">
            Copy this token now — it will not be shown again. Treat it like a password.
          </Alert>
          {mintedExpires != null && (
            <Text size="sm" c="dimmed">
              Effective lifetime: {mintedExpires} seconds
            </Text>
          )}
          <Code block className="code-block">
            {mintedToken}
          </Code>
          <Group>
            <Button onClick={copyToken}>Copy to clipboard</Button>
            <Button
              variant="default"
              onClick={() => {
                setMintedToken(null)
                setMintedExpires(null)
              }}
            >
              Done
            </Button>
          </Group>
        </Stack>
      </Modal>
    </Stack>
  )
}

export default ApiKeySection
