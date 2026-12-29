import { useState } from 'react'
import { useTranslation } from 'react-i18next'
import {
  Alert,
  Button,
  Code,
  Group,
  Modal,
  MultiSelect,
  SegmentedControl,
  Stack,
  Table,
  Text,
  TextInput,
  Title,
} from '@mantine/core'
import {
  openapiOidcExtSelfDeleteClient,
  openapiOidcExtSelfListClients,
  openapiOidcExtSelfRegisterClient,
  openapiOidcExtSelfUpdateClient,
} from '../../api'
import { envelope } from '../api'
import { ErrorAlert } from '../ErrorAlert'
import { useCrud } from '../common'

/** Row shape of the self-service client listing (the admin list DTO). */
interface MyClientRow {
  id: string
  redirect_uris: string
  grant_types: string
  response_types: string
  token_endpoint_auth_method: string
  scope: string
  owner?: string | null
  client_name?: string | null
  active: boolean
  created_at: string
}

// Which client type the registration form creates. The server pins self-service
// clients to whatever the body says (defaulting to public when omitted), so the
// switch is honest: public → auth method "none", confidential → a generated
// secret revealed once in the confirmation dialog.
type ClientType = 'public' | 'confidential'

// Optional grants offered at registration. `authorization_code` is implicit
// and always sent — the server requires it for a self-service client. The
// machine grant (`client_credentials`) is deliberately NOT offered on either
// type: self-service clients never mint service identities (admin/DCR surface).
const GRANT_OPTIONS = [
  { value: 'refresh_token', label: 'refresh_token' },
  { value: 'device_code', label: 'device_code' },
]

/** Render an ISO timestamp for a table cell; fall back to the raw string. */
function formatTimestamp(iso: string): string {
  const d = new Date(iso)
  if (Number.isNaN(d.getTime())) return iso
  return d.toISOString().replace('T', ' ').replace(/(\.\d+)?Z$/, ' UTC')
}

/**
 * The self-service OAuth2 client surface on the Account page: a signed-in
 * user registers their OWN clients — public (PKCE, no secret) or confidential
 * (generated secret, revealed once) — and manages (list / edit / delete) them
 * here, no admin involved. The server scopes every route to the session's user
 * (`owner_user_id`), applies the DCR metadata constraints (no machine grants,
 * known scope vocabulary, https/loopback redirects), and gates registration
 * behind a per-tenant opt-in plus a per-user quota; when the opt-in is off the
 * register call surfaces that 403 through ErrorAlert.
 */
export function OAuth2ClientSection() {
  const { t } = useTranslation()
  const { items: clients, error, busy, run, load } = useCrud<MyClientRow>((query) =>
    openapiOidcExtSelfListClients({ query }),
  )

  // registration form
  const [clientType, setClientType] = useState<ClientType>('public')
  const [clientName, setClientName] = useState('')
  const [redirectUris, setRedirectUris] = useState('')
  const [grants, setGrants] = useState<string[]>([])

  // edit overlay: the update endpoint replaces the metadata + URI set, so
  // the modal is prefilled from the row it edits.
  const [editClient, setEditClient] = useState<MyClientRow | null>(null)
  const [editName, setEditName] = useState('')
  const [editUris, setEditUris] = useState('')

  // Post-registration reveal: the register endpoint RETURNS the generated
  // client_id (and, for confidential clients, the plaintext secret ONCE — it
  // is stored as an Argon2id hash and never returned again). Both are the
  // values the registrant must carry into their app config, so surface them
  // here; the id stays visible in the table and Edit modal forever, the secret
  // does not.
  const [registeredId, setRegisteredId] = useState<string | null>(null)
  const [registeredSecret, setRegisteredSecret] = useState<string | null>(null)
  const [copied, setCopied] = useState<'id' | 'secret' | null>(null)

  const copyValue = async (which: 'id' | 'secret') => {
    const value = which === 'id' ? registeredId : registeredSecret
    if (!value) return
    try {
      await navigator.clipboard.writeText(value)
      setCopied(which)
      window.setTimeout(() => setCopied(null), 1500)
    } catch {
      // non-secure context: the value stays visible in the block for manual copy
    }
  }

  const register = async () => {
    const uris = redirectUris.trim()
    if (!uris) return
    const { ok, data } = await run(() =>
      openapiOidcExtSelfRegisterClient({
        body: {
          redirect_uris: uris.split(/\s+/),
          grant_types: ['authorization_code', ...grants],
          client_name: clientName.trim() || null,
          token_endpoint_auth_method:
            clientType === 'public' ? 'none' : 'client_secret_basic',
        },
      }),
    )
    if (!ok) return
    // Older server binaries return the bare client_id string; newer ones
    // return {client_id, client_secret}. Accept both so the reveal dialog
    // survives a frontend deployed ahead of the backend image rebuild.
    const raw = envelope<unknown>(data).data
    const registered =
      typeof raw === 'string'
        ? { client_id: raw, client_secret: null }
        : (raw as { client_id: string; client_secret?: string | null } | null)
    setRegisteredId(registered?.client_id ?? null)
    setRegisteredSecret(registered?.client_secret ?? null)
    setClientName('')
    setRedirectUris('')
    setGrants([])
    void load()
  }

  const openEdit = (c: MyClientRow) => {
    setEditClient(c)
    setEditName(c.client_name ?? '')
    setEditUris(c.redirect_uris)
  }

  const submitEdit = async () => {
    if (!editClient) return
    const uris = editUris.trim()
    if (!uris) return
    const { ok } = await run(() =>
      openapiOidcExtSelfUpdateClient({
        body: {
          client_id: editClient.id,
          redirect_uris: uris.split(/\s+/),
          client_name: editName.trim() || null,
        },
      }),
    )
    if (!ok) return
    setEditClient(null)
    void load()
  }

  const remove = async (c: MyClientRow) => {
    if (!window.confirm(t('admin.oauth2.confirmDelete', { name: c.client_name || c.id })))
      return
    const { ok } = await run(() =>
      openapiOidcExtSelfDeleteClient({ body: { client_id: c.id } }),
    )
    if (!ok) return
    void load()
  }

  const publicClient = clientType === 'public'

  return (
    <Stack gap="md">
      <Title order={4}>{t('admin.oauth2.title')}</Title>
      <Text size="sm" c="dimmed">
        {t('admin.oauth2.intro')}
      </Text>
      <Text size="sm" c="dimmed">
        {t('admin.oauth2.typeInfo')}
      </Text>
      <ErrorAlert error={error} />

      <Stack gap="xs">
        <SegmentedControl
          value={clientType}
          onChange={(v) => setClientType(v as ClientType)}
          disabled={busy}
          data={[
            { value: 'public', label: t('admin.oauth2.publicClient') },
            { value: 'confidential', label: t('admin.oauth2.confidentialClient') },
          ]}
        />
        {publicClient ? (
          <Text size="xs" c="dimmed">
            {t('admin.oauth2.publicHint')}
          </Text>
        ) : (
          <Text size="xs" c="dimmed">
            {t('admin.oauth2.confidentialHint')}
          </Text>
        )}
      </Stack>

      <Group align="flex-end" wrap="wrap">
        <TextInput
          label={t('admin.oauth2.clientNameOptional')}
          placeholder={t('admin.oauth2.clientNamePlaceholder')}
          value={clientName}
          onChange={(e) => setClientName(e.currentTarget.value)}
          disabled={busy}
          className="field-min-140"
        />
        <TextInput
          label={t('admin.oauth2.redirectUris')}
          placeholder="https://my-app.example.com/callback"
          value={redirectUris}
          onChange={(e) => setRedirectUris(e.currentTarget.value)}
          disabled={busy}
          className="field-grow-200"
        />
        <MultiSelect
          label={t('admin.oauth2.extraGrants')}
          placeholder="authorization_code + …"
          data={GRANT_OPTIONS}
          value={grants}
          onChange={(v) => setGrants(v ?? [])}
          disabled={busy}
          clearable
          className="field-min-140"
        />
        <Button
          onClick={register}
          loading={busy}
          disabled={!redirectUris.trim()}
        >
          {publicClient ? t('admin.oauth2.registerPublic') : t('admin.oauth2.registerConfidential')}
        </Button>
      </Group>
      {clients.length === 0 ? (
        <Text size="sm" c="dimmed">
          {t('admin.oauth2.empty')}
        </Text>
      ) : (
        <Table>
          <Table.Thead>
            <Table.Tr>
              <Table.Th>{t('admin.common.name')}</Table.Th>
              <Table.Th>{t('admin.oauth2.clientId')}</Table.Th>
              <Table.Th>{t('admin.oauth2.type')}</Table.Th>
              <Table.Th>{t('admin.oauth2.redirectUrisLabel')}</Table.Th>
              <Table.Th>{t('admin.oauth2.grants')}</Table.Th>
              <Table.Th>{t('admin.oauth2.created')}</Table.Th>
              <Table.Th>{t('admin.common.actions')}</Table.Th>
            </Table.Tr>
          </Table.Thead>
          <Table.Tbody>
            {clients.map((c) => (
              <Table.Tr key={c.id}>
                <Table.Td>{c.client_name || <Text c="dimmed">—</Text>}</Table.Td>
                <Table.Td>
                  {/* Full id, untruncated: same as the admin ClientsTab's
                      Client column — an 8-char stub forces the operator into
                      Edit just to read what identifies the client. */}
                  <Text size="xs" ff="monospace">
                    {c.id}
                  </Text>
                </Table.Td>
                <Table.Td>
                  <Text size="xs" c="dimmed">
                    {c.token_endpoint_auth_method === 'none'
                      ? t('admin.oauth2.typePublic')
                      : t('admin.oauth2.typeConfidential')}
                  </Text>
                </Table.Td>
                <Table.Td>
                  <Text size="xs">{c.redirect_uris}</Text>
                </Table.Td>
                <Table.Td>
                  <Text size="xs">{c.grant_types}</Text>
                </Table.Td>
                <Table.Td>
                  <Text size="xs">{formatTimestamp(c.created_at)}</Text>
                </Table.Td>
                <Table.Td>
                  <Group gap="xs">
                    <Button
                      size="xs"
                      variant="default"
                      disabled={busy}
                      onClick={() => openEdit(c)}
                    >
                      {t('admin.oauth2.edit')}
                    </Button>
                    <Button
                      size="xs"
                      color="red"
                      variant="default"
                      disabled={busy}
                      onClick={() => void remove(c)}
                    >
                      {t('admin.common.delete')}
                    </Button>
                  </Group>
                </Table.Td>
              </Table.Tr>
            ))}
          </Table.Tbody>
        </Table>
      )}

      <Modal
        opened={!!editClient}
        onClose={() => setEditClient(null)}
        title={t('admin.oauth2.editTitle')}
        size="lg"
      >
        {editClient && (
          <Stack gap="md">
            <Text size="xs" c="dimmed">
              {t('admin.oauth2.clientId')} <Text span ff="monospace">{editClient.id}</Text>
            </Text>
            <TextInput
              label={t('admin.oauth2.clientName')}
              value={editName}
              onChange={(e) => setEditName(e.currentTarget.value)}
              disabled={busy}
            />
            <TextInput
              label={t('admin.oauth2.redirectUrisEdit')}
              value={editUris}
              onChange={(e) => setEditUris(e.currentTarget.value)}
              disabled={busy}
            />
            <Group>
              <Button onClick={submitEdit} loading={busy} disabled={!editUris.trim()}>
                {t('admin.common.save')}
              </Button>
              <Button variant="default" onClick={() => setEditClient(null)}>
                {t('admin.common.cancel')}
              </Button>
            </Group>
          </Stack>
        )}
      </Modal>

      <Modal
        opened={!!registeredId}
        onClose={() => {
          setRegisteredId(null)
          setRegisteredSecret(null)
        }}
        title={
          registeredSecret
            ? t('admin.oauth2.confidentialRegistered')
            : t('admin.oauth2.publicRegistered')
        }
        size="lg"
      >
        {registeredId && (
          <Stack gap="md">
            {registeredSecret && (
              <Alert color="yellow">
                {t('admin.oauth2.secretWarning')}
              </Alert>
            )}
            <Text size="sm">
              {t('admin.oauth2.idHint')}
            </Text>
            <div>
              <Text size="xs" fw={500} mb={4}>
                {t('admin.oauth2.clientId')}
              </Text>
              <Code block className="code-block">
                {registeredId}
              </Code>
              <Button
                size="xs"
                variant="subtle"
                mt={4}
                onClick={() => copyValue('id')}
              >
                {copied === 'id' ? t('admin.oauth2.copied') : t('admin.oauth2.copyClientId')}
              </Button>
            </div>
            {registeredSecret && (
              <div>
                <Text size="xs" fw={500} mb={4}>
                  {t('admin.oauth2.clientSecret')}
                </Text>
                <Code block className="code-block">
                  {registeredSecret}
                </Code>
                <Button
                  size="xs"
                  variant="subtle"
                  mt={4}
                  onClick={() => copyValue('secret')}
                >
                  {copied === 'secret' ? t('admin.oauth2.copied') : t('admin.oauth2.copySecret')}
                </Button>
              </div>
            )}
            <Group>
              <Button
                onClick={() => {
                  setRegisteredId(null)
                  setRegisteredSecret(null)
                }}
              >
                {t('admin.oauth2.done')}
              </Button>
            </Group>
          </Stack>
        )}
      </Modal>
    </Stack>
  )
}

export default OAuth2ClientSection