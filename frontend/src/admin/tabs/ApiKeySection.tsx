import { useCallback, useEffect, useState } from 'react'
import { useTranslation } from 'react-i18next'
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

/** Lifetime presets for API-key mint (seconds). Clamped server-side to [1h, 1y]. */
const LIFETIME_OPTIONS = [
  { value: '3600', labelKey: 'admin.apikeys.lifetime1h' },
  { value: '86400', labelKey: 'admin.apikeys.lifetime1d' },
  { value: '604800', labelKey: 'admin.apikeys.lifetime7d' },
  { value: '2592000', labelKey: 'admin.apikeys.lifetime30d' },
  { value: '31536000', labelKey: 'admin.apikeys.lifetime1y' },
]

/** Render an ISO timestamp for a table cell; fall back to the raw string. */
function formatTimestamp(iso: string): string {
  const d = new Date(iso)
  if (Number.isNaN(d.getTime())) return iso
  return d.toISOString().replace('T', ' ').replace(/(\.\d+)?Z$/, ' UTC')
}

interface ApiKeySectionProps {
  /**
   * When set, the section acts on that user (the admin user-detail page);
   * when omitted it acts on the signed-in user (the Account page). There is
   * no picker — managing another user is reached through their detail page.
   */
  user?: string
}

/**
 * The API-key surface: mint a long-lived `api_key+jwt` and manage a user's keys
 * (list, revoke). Shared by the Account page and a user's detail page so the
 * mint + management UI lives here once. The token itself is shown only once, at
 * mint time; after that the registry id is the only handle, which is what
 * revoke keys off.
 *
 * An admin acting on another user (the `user` prop) goes through the admin
 * endpoints (which accept a `name`); otherwise the self-service endpoints
 * confine the caller to its own keys. A minted key carries only a subset of
 * the *target* user's roles, so it can act no wider than that user.
 */
export function ApiKeySection({ user }: ApiKeySectionProps = {}) {
  const { t } = useTranslation()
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

  // The target user this section acts on: the `user` prop when set (another
  // user's detail page), else the signed-in user. A non-admin is always its
  // own user.
  const target = user ?? me?.username ?? null

  // The managed key list
  const [keys, setKeys] = useState<OpenapiApikeyApiKeyEntry[]>([])
  // Roles the target user holds — the mint may carry only a subset of these, so
  // the picker offers them for a non-self target (fetched; the server rejects
  // any role the target does not hold).
  const [targetRoles, setTargetRoles] = useState<string[]>([])

  const isSelfTarget = !admin || target === me?.username
  const roleSource = isSelfTarget ? (me?.roles ?? []) : targetRoles
  const keyRoleOptions = roleSource.map((r) => ({ value: r, label: r }))
  const lifetimeOptions = LIFETIME_OPTIONS.map((o) => ({
    value: o.value,
    label: t(o.labelKey),
  }))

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
    void run(() => openapiUserUserRoles({ query: { identifier: target } })).then(({ ok, data }) => {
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
      label: label.trim(),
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
      setError(t('admin.apikeys.mintNoToken'))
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
      setNotice(t('admin.apikeys.copiedNotice'))
    } catch {
      setError(t('admin.apikeys.copyFailed'))
    }
  }

  const revokeKey = async (key: OpenapiApikeyApiKeyEntry) => {
    const keyLabel = key.label.trim() || key.id.slice(0, 8)
    if (!window.confirm(t('admin.apikeys.revokeConfirm', { keyLabel })))
      return
    setNotice(null)
    const { ok } = await run(() => apikeySurface(admin, target ?? '').revoke(key.id))
    if (!ok) return
    setNotice(t('admin.apikeys.revokedNotice', { keyLabel }))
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

      <Title order={4}>
        {!isSelfTarget && target
          ? t('admin.apikeys.titleFor', { user: target })
          : t('admin.apikeys.title')}
      </Title>
      <Text size="sm" c="dimmed">
        {admin && !isSelfTarget ? `${t('admin.apikeys.adminNote')} ` : ''}
        {t('admin.apikeys.mintIntro')} <Code>api_key+jwt</Code>{' '}
        {t('admin.apikeys.mintOutro')}
      </Text>
      <Group align="flex-end" wrap="wrap">
        <TextInput
          label={t('admin.apikeys.label')}
          placeholder="ci-bot"
          description={t('admin.apikeys.labelDescription')}
          value={label}
          onChange={(e) => setLabel(e.currentTarget.value)}
          disabled={busy}
          className="field-min-140"
        />
        <Select
          label={t('admin.apikeys.lifetime')}
          data={lifetimeOptions}
          value={lifetime}
          onChange={setLifetime}
          disabled={busy}
          className="field-min-140"
        />
        <MultiSelect
          label={t('admin.apikeys.rolesLabel')}
          placeholder={
            isSelfTarget
              ? t('admin.apikeys.rolesPlaceholderSelf')
              : t('admin.apikeys.rolesPlaceholderTarget')
          }
          data={keyRoleOptions}
          value={keyRoles}
          onChange={setKeyRoles}
          disabled={busy || (admin && !isSelfTarget && targetRoles.length === 0)}
          clearable
          className="field-grow-200"
        />
        <Button
          onClick={mintApiKey}
          loading={busy}
          disabled={!target || !label.trim()}
        >
          {t('admin.apikeys.mint')}
        </Button>
      </Group>
      <Text size="xs" c="dimmed">
        {isSelfTarget
          ? t('admin.apikeys.rolesHintSelf')
          : t('admin.apikeys.rolesHintTarget')}
      </Text>

      <Title order={4} mt="lg">
        {t('admin.apikeys.existingKeys')}
      </Title>
      {keys.length === 0 ? (
        <Text size="sm" c="dimmed">
          {t('admin.apikeys.noKeys')}
        </Text>
      ) : (
        <Table>
          <Table.Thead>
            <Table.Tr>
              <Table.Th>{t('admin.apikeys.label')}</Table.Th>
              <Table.Th>{t('admin.apikeys.roles')}</Table.Th>
              <Table.Th>{t('admin.apikeys.created')}</Table.Th>
              <Table.Th>{t('admin.apikeys.expires')}</Table.Th>
              <Table.Th>{t('admin.common.status')}</Table.Th>
              <Table.Th>{t('admin.common.actions')}</Table.Th>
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
                      {t('admin.apikeys.unnamed')}
                    </Text>
                  )}
                </Table.Td>
                <Table.Td>
                  <Group gap="xs" wrap="wrap">
                    {k.roles.length === 0 ? (
                      <Text size="xs" c="dimmed">
                        {t('admin.apikeys.fullSessionSet')}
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
                      {t('admin.apikeys.revoked')}
                    </Badge>
                  ) : (
                    <Badge color="green" variant="light">
                      {t('admin.apikeys.active')}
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
                      {t('admin.apikeys.revoke')}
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
        title={t('admin.apikeys.mintedTitle')}
        size="lg"
      >
        <Stack gap="md">
          <Alert color="yellow">
            {t('admin.apikeys.copyWarning')}
          </Alert>
          {mintedExpires != null && (
            <Text size="sm" c="dimmed">
              {t('admin.apikeys.effectiveLifetime', { seconds: mintedExpires })}
            </Text>
          )}
          <Code block className="code-block">
            {mintedToken}
          </Code>
          <Group>
            <Button onClick={copyToken}>{t('admin.apikeys.copyToClipboard')}</Button>
            <Button
              variant="default"
              onClick={() => {
                setMintedToken(null)
                setMintedExpires(null)
              }}
            >
              {t('admin.apikeys.done')}
            </Button>
          </Group>
        </Stack>
      </Modal>
    </Stack>
  )
}

export default ApiKeySection