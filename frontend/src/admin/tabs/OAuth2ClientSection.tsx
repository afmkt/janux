import { useState } from 'react'
import {
  Button,
  Group,
  Modal,
  MultiSelect,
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

// Optional grants offered at registration. `authorization_code` is implicit
// and always sent — the server requires it for a self-service client. The
// machine grant (`client_credentials`) is deliberately NOT offered: these
// clients are public and can never mint a service identity.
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
 * user registers their OWN public clients and manages (list / edit / delete)
 * them here — no admin involved. The server scopes every route to the
 * session's user (`owner_user_id`), forces public-client constraints, and
 * gates registration behind a per-tenant opt-in plus a per-user quota; when
 * the opt-in is off the register call surfaces that 403 through ErrorAlert.
 */
export function OAuth2ClientSection() {
  const { items: clients, error, busy, run, load } = useCrud<MyClientRow>((query) =>
    openapiOidcExtSelfListClients({ query }),
  )

  // registration form
  const [clientName, setClientName] = useState('')
  const [redirectUris, setRedirectUris] = useState('')
  const [grants, setGrants] = useState<string[]>([])

  // edit overlay: the update endpoint replaces the metadata + URI set, so
  // the modal is prefilled from the row it edits.
  const [editClient, setEditClient] = useState<MyClientRow | null>(null)
  const [editName, setEditName] = useState('')
  const [editUris, setEditUris] = useState('')

  const register = async () => {
    const uris = redirectUris.trim()
    if (!uris) return
    const { ok } = await run(() =>
      openapiOidcExtSelfRegisterClient({
        body: {
          redirect_uris: uris.split(/\s+/),
          grant_types: ['authorization_code', ...grants],
          client_name: clientName.trim() || null,
        },
      }),
    )
    if (!ok) return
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

  return (
    <Stack gap="md">
      <Title order={4}>My OAuth2 clients</Title>
      <Text size="sm" c="dimmed">
        Register public OAuth2 clients for your own apps. Clients registered
        here belong to your account — only you can manage them from this page.
        They run the authorization-code flow with user consent, carry no
        secret, and cannot use machine grants. Registration must be enabled
        by an administrator for this tenant.
      </Text>
      <ErrorAlert error={error} />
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
        <Button onClick={register} loading={busy} disabled={!redirectUris.trim()}>
          Register client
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
                  <Text size="xs" ff="monospace">
                    {c.id.slice(0, 8)}…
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
    </Stack>
  )
}

export default OAuth2ClientSection