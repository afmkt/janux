import { useState } from 'react'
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
    if (
      !window.confirm(
        `Delete OAuth2 client "${c.client_name || c.id}"? Its outstanding tokens stop working at once.`,
      )
    )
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
      <Title order={4}>My OAuth2 clients</Title>
      <Text size="sm" c="dimmed">
        Register OAuth2 clients for your own apps — PUBLIC (PKCE, no secret) or
        CONFIDENTIAL (generated client secret) — and manage them here. Clients
        registered here belong to your account — only you can manage them from
        this page. Registration must be enabled by an administrator for this
        tenant.
      </Text>
      <Text size="sm" c="dimmed">
        The type decides the security model: public clients are the standard
        shape for SPAs, mobile and desktop apps (RFC 8252, OAuth 2.1) and can
        never gain a secret later; confidential clients authenticate at /token
        with a generated secret, shown ONCE below. The machine-to-machine
        (client_credentials) grant stays admin-only on every self-service
        client — create one in Admin console → OAuth → OAuth2 clients when you
        need it.
      </Text>
      <ErrorAlert error={error} />

      <Stack gap="xs">
        <SegmentedControl
          value={clientType}
          onChange={(v) => setClientType(v as ClientType)}
          disabled={busy}
          data={[
            { value: 'public', label: 'Public client (no secret)' },
            { value: 'confidential', label: 'Confidential client (secret)' },
          ]}
        />
        {publicClient ? (
          <Text size="xs" c="dimmed">
            Public client: authorization-code flow with PKCE (S256) and user
            consent; /token takes only the client_id. Configure your client
            library in public-client mode (token auth method `none`).
          </Text>
        ) : (
          <Text size="xs" c="dimmed">
            Confidential client: the server generates the secret and shows it
            once in the confirmation; send it via the Authorization: Basic
            header (client_secret_basic). Stored as an Argon2id hash — never
            shown again.
          </Text>
        )}
      </Stack>

      <Group align="flex-end" wrap="wrap">
        <TextInput
          label="Client name (optional)"
          placeholder="my-app"
          value={clientName}
          onChange={(e) => setClientName(e.currentTarget.value)}
          disabled={busy}
          className="field-min-140"
        />
        <TextInput
          label="Redirect URIs (space-separated)"
          placeholder="https://my-app.example.com/callback"
          value={redirectUris}
          onChange={(e) => setRedirectUris(e.currentTarget.value)}
          disabled={busy}
          className="field-grow-200"
        />
        <MultiSelect
          label="Extra grants"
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
          Register {publicClient ? 'public' : 'confidential'} client
        </Button>
      </Group>
      {clients.length === 0 ? (
        <Text size="sm" c="dimmed">
          You have no OAuth2 clients yet.
        </Text>
      ) : (
        <Table>
          <Table.Thead>
            <Table.Tr>
              <Table.Th>Name</Table.Th>
              <Table.Th>Client ID</Table.Th>
              <Table.Th>Type</Table.Th>
              <Table.Th>Redirect URIs</Table.Th>
              <Table.Th>Grants</Table.Th>
              <Table.Th>Created</Table.Th>
              <Table.Th>Actions</Table.Th>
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
                      ? 'public'
                      : 'confidential'}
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
                      Edit
                    </Button>
                    <Button
                      size="xs"
                      color="red"
                      variant="default"
                      disabled={busy}
                      onClick={() => void remove(c)}
                    >
                      Delete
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
        title="Edit OAuth2 client"
        size="lg"
      >
        {editClient && (
          <Stack gap="md">
            <Text size="xs" c="dimmed">
              Client ID <Text span ff="monospace">{editClient.id}</Text>
            </Text>
            <TextInput
              label="Client name"
              value={editName}
              onChange={(e) => setEditName(e.currentTarget.value)}
              disabled={busy}
            />
            <TextInput
              label="Redirect URIs (space-separated — replaces the current set)"
              value={editUris}
              onChange={(e) => setEditUris(e.currentTarget.value)}
              disabled={busy}
            />
            <Group>
              <Button onClick={submitEdit} loading={busy} disabled={!editUris.trim()}>
                Save
              </Button>
              <Button variant="default" onClick={() => setEditClient(null)}>
                Cancel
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
          registeredSecret ? 'Confidential client registered' : 'Public client registered'
        }
        size="lg"
      >
        {registeredId && (
          <Stack gap="md">
            {registeredSecret && (
              <Alert color="yellow">
                Copy the secret now — Janux stores only its hash and cannot show
                it again. Treat it like a password.
              </Alert>
            )}
            <Text size="sm">
              This id identifies the client at /authorize, /token and the
              consent screen — copy it into your app&rsquo;s config now, or find
              it again in the table below (Edit shows it in full).
            </Text>
            <div>
              <Text size="xs" fw={500} mb={4}>
                Client ID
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
                {copied === 'id' ? 'Copied' : 'Copy client ID'}
              </Button>
            </div>
            {registeredSecret && (
              <div>
                <Text size="xs" fw={500} mb={4}>
                  Client secret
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
                  {copied === 'secret' ? 'Copied' : 'Copy secret'}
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
                Done
              </Button>
            </Group>
          </Stack>
        )}
      </Modal>
    </Stack>
  )
}

export default OAuth2ClientSection