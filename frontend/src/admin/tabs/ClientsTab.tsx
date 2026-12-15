import { useCallback, useState } from 'react'
import {
  Accordion,
  Alert,
  Badge,
  Button,
  Code,
  Group,
  Modal,
  Select,
  Stack,
  Switch,
  Table,
  Text,
  TextInput,
  Title,
} from '@mantine/core'
import {
  openapiIdpDeleteOauth2Client,
  openapiIdpListOauth2Clients,
  openapiIdpNewOauth2Client,
  openapiOidcExtOidcConfig,
  openapiOidcExtSetClientMeta,
  openapiOidcExtSetOidcConfig,
  type OpenapiOidcExtOidcTenantConfig,
} from '../../api'
import { envelope } from '../api'
import { ErrorAlert } from '../ErrorAlert'
import { useCrud, useMount } from '../common'
import ClientForm, { type ClientFormValues } from './ClientForm'

interface ClientRow {
  id: string
  redirect_uris: string
  grant_types: string
  response_types: string
  token_endpoint_auth_method: string
  scope: string
  domain_id: string
  active: boolean
}

// The just-created client's plaintext credentials, surfaced once for copying
// (the server keeps only the Argon2id hash). `metaWarning` is set when the
// create succeeded but the chained metadata call did not.
interface CreatedCreds {
  id: string
  secret: string
  metaWarning: string | null
}

function ClientsTab() {
  const { items: clients, error, busy, run, load } = useCrud<ClientRow>((query) =>
    openapiIdpListOauth2Clients({ query }),
  )
  // The create surface lives in a collapsible section above the list: open it
  // to register a client, closed to browse the directory.
  const [createOpen, setCreateOpen] = useState(false)
  const [createdCreds, setCreatedCreds] = useState<CreatedCreds | null>(null)
  const [copied, setCopied] = useState<'id' | 'secret' | null>(null)

  // Existing-client metadata form (G-163): the list DTO carries none of these
  // back, so this overlay writes only the fields the operator filled in.
  const [metaClientId, setMetaClientId] = useState('')
  const [metaClientName, setMetaClientName] = useState('')
  const [metaLogoutUri, setMetaLogoutUri] = useState('')
  const [metaPostLogoutUris, setMetaPostLogoutUris] = useState('')

  // Tenant Dynamic Client Registration switch (G-163, formerly the standalone
  // "Dynamic" page): on, any caller may self-register an OAuth2 client via
  // RFC 7591 with no admin involvement.
  const [dcrEnabled, setDcrEnabled] = useState<boolean | null>(null)
  const [dcrNotice, setDcrNotice] = useState<string | null>(null)

  const loadOidcConfig = useCallback(async () => {
    const { ok, data } = await run(() => openapiOidcExtOidcConfig())
    if (!ok) return
    setDcrEnabled(envelope<OpenapiOidcExtOidcTenantConfig>(data).data?.dcr_enabled ?? false)
  }, [run])

  useMount(loadOidcConfig)

  const saveDcr = async (dcr_enabled: boolean) => {
    if (dcr_enabled === dcrEnabled) return
    setDcrNotice(null)
    const { ok } = await run(() => openapiOidcExtSetOidcConfig({ body: { dcr_enabled } }))
    if (!ok) return
    setDcrEnabled(dcr_enabled)
    setDcrNotice(`Dynamic client registration is now ${dcr_enabled ? 'enabled' : 'disabled'}.`)
  }

  // Existing scopes already registered on the loaded clients — offered as
  // dropdown suggestions; the operator may also type a new scope (TagsInput
  // accepts the typed value on submit/blur). The stored value is space-joined
  // to match the whitespace-split convention the store expects.
  const scopeOptions = Array.from(
    new Set(clients.flatMap((c) => c.scope.split(/\s+/).filter(Boolean))),
  )

  const create = async (values: ClientFormValues) => {
    const id = values.client_id
    const sec = values.secret
    const { ok } = await run(() =>
      openapiIdpNewOauth2Client({
        body: {
          client_id: id,
          secret: sec,
          redirect_uris: values.redirect_uris.trim(),
          grant_types: values.grant_types.join(' '),
          // Only the `code` response type is implemented server-side, so it is
          // pinned here rather than surfaced as a one-option picker.
          response_types: 'code',
          token_endpoint_auth_method: values.token_endpoint_auth_method,
          default_scopes: values.default_scopes.join(' '),
        },
      }),
    )
    if (!ok) return
    // The create endpoint does not accept the extended metadata; chain the
    // meta endpoint when any of those fields was supplied. A meta failure
    // leaves the client created, so the credentials are still revealed once
    // (with a warning) rather than lost — the metadata can be re-set from the
    // "Set extended metadata" form below.
    let metaWarning: string | null = null
    const meta: {
      client_id: string
      client_name?: string
      backchannel_logout_uri?: string
      post_logout_redirect_uris?: string[]
    } = { client_id: id }
    if (values.client_name.trim()) meta.client_name = values.client_name.trim()
    if (values.backchannel_logout_uri.trim())
      meta.backchannel_logout_uri = values.backchannel_logout_uri.trim()
    const postLogout = values.post_logout_redirect_uris.trim()
    if (postLogout) meta.post_logout_redirect_uris = postLogout.split(/\s+/)
    if (Object.keys(meta).length > 1) {
      const { ok: metaOk } = await run(() => openapiOidcExtSetClientMeta({ body: meta }))
      if (!metaOk)
        metaWarning =
          'The client was created, but its extended metadata was not saved — re-set it from the form below.'
    }
    setCreatedCreds({ id, secret: sec, metaWarning })
    setCreateOpen(false)
    void load()
  }

  const remove = async (id: string) => {
    if (!window.confirm(`Delete OAuth2 client "${id}"? Its outstanding machine tokens are revoked.`)) return
    const { ok } = await run(() => openapiIdpDeleteOauth2Client({ body: { client_id: id } }))
    if (!ok) return
    void load()
  }

  // G-163: extended OIDC metadata (client_name / back-channel logout / post-
  // logout redirect URIs) had no UI -- the oauth2client/meta endpoint was
  // admin-API-only. The meta endpoint MERGES supplied fields onto the stored
  // row, so an empty field is OMITTED (leaving the stored value intact) instead
  // of sent as "" which would clobber it. post_logout_redirect_uris is
  // space-separated, matching the redirect-URI idiom.
  const submitMeta = async () => {
    if (!metaClientId.trim()) return
    const body: {
      client_id: string
      client_name?: string
      backchannel_logout_uri?: string
      post_logout_redirect_uris?: string[]
    } = { client_id: metaClientId.trim() }
    if (metaClientName.trim()) body.client_name = metaClientName.trim()
    if (metaLogoutUri.trim()) body.backchannel_logout_uri = metaLogoutUri.trim()
    const uris = metaPostLogoutUris.trim()
    if (uris) body.post_logout_redirect_uris = uris.split(/\s+/)
    const { ok } = await run(() => openapiOidcExtSetClientMeta({ body }))
    if (!ok) return
    setMetaClientId('')
    setMetaClientName('')
    setMetaLogoutUri('')
    setMetaPostLogoutUris('')
  }

  // Copy one of the just-created credentials. The async clipboard API needs a
  // secure context (https or localhost); on failure the value stays visible in
  // the dialog for manual selection.
  const copyCred = async (which: 'id' | 'secret') => {
    if (!createdCreds) return
    const value = which === 'id' ? createdCreds.id : createdCreds.secret
    try {
      await navigator.clipboard.writeText(value)
      setCopied(which)
      window.setTimeout(() => setCopied(null), 1500)
    } catch {
      // non-secure context: the value stays visible for manual copy
    }
  }

  const closeCreated = () => {
    setCreatedCreds(null)
    setCopied(null)
  }

  return (
    <Stack gap="md">
      <ErrorAlert error={error} />
      <Accordion
        variant="contained"
        chevronPosition="left"
        value={createOpen ? 'create' : null}
        onChange={(v) => setCreateOpen(v === 'create')}
      >
        <Accordion.Item value="create">
          <Accordion.Control>
            <Text fw={600} c="grape">Create client</Text>
          </Accordion.Control>
          <Accordion.Panel>
            <ClientForm
              busy={busy}
              scopeOptions={scopeOptions}
              onSubmit={create}
              onCancel={() => setCreateOpen(false)}
            />
          </Accordion.Panel>
        </Accordion.Item>
      </Accordion>
      <Table>
        <Table.Thead>
          <Table.Tr>
            <Table.Th>Client</Table.Th>
            <Table.Th>Scopes</Table.Th>
            <Table.Th>Grants</Table.Th>
            <Table.Th>Auth</Table.Th>
            <Table.Th>Active</Table.Th>
            <Table.Th>Actions</Table.Th>
          </Table.Tr>
        </Table.Thead>
        <Table.Tbody>
          {clients.length === 0 && !busy && !error && (
            <Table.Tr>
              <Table.Td colSpan={6}>
                <Text c="dimmed" size="sm" ta="center" py="lg">
                  No registered clients yet &mdash; open the &ldquo;Create client&rdquo;
                  section above to register one.
                </Text>
              </Table.Td>
            </Table.Tr>
          )}
          {clients.map((c) => (
            <Table.Tr key={c.id}>
              <Table.Td>{c.id}</Table.Td>
              <Table.Td>{c.scope}</Table.Td>
              <Table.Td>{c.grant_types}</Table.Td>
              <Table.Td>{c.token_endpoint_auth_method}</Table.Td>
              <Table.Td>
                {c.active ? <Badge color="green">active</Badge> : <Badge>inactive</Badge>}
              </Table.Td>
              <Table.Td>
                <Button size="xs" color="red" variant="default" disabled={busy} onClick={() => remove(c.id)}>
                  Delete
                </Button>
              </Table.Td>
            </Table.Tr>
          ))}
        </Table.Tbody>
      </Table>

      <Title order={4}>Set extended metadata</Title>
      <Text size="xs" c="dimmed">
        Merges the supplied fields onto a client's stored metadata (client name,
        back-channel logout, post-logout redirects). Empty fields leave the stored
        value intact.
      </Text>
      <Group align="flex-end">
        <Select
          label="Client"
          data={clients.map((c) => c.id)}
          value={metaClientId}
          onChange={(v) => setMetaClientId(v ?? '')}
          disabled={busy}
          searchable
          clearable
          placeholder="client_id"
        />
        <TextInput
          label="Client name"
          value={metaClientName}
          onChange={(e) => setMetaClientName(e.currentTarget.value)}
          disabled={busy}
        />
        <TextInput
          label="Back-channel logout URI (https)"
          value={metaLogoutUri}
          onChange={(e) => setMetaLogoutUri(e.currentTarget.value)}
          disabled={busy}
        />
        <TextInput
          label="Post-logout redirect URIs (space-separated)"
          value={metaPostLogoutUris}
          onChange={(e) => setMetaPostLogoutUris(e.currentTarget.value)}
          disabled={busy}
        />
        <Button onClick={submitMeta} loading={busy} disabled={!metaClientId.trim()}>
          Save metadata
        </Button>
      </Group>

      <Title order={4}>Dynamic client registration</Title>
      <Text size="xs" c="dimmed">
        Dynamic Client Registration (RFC 7591/7592): when on, any caller may
        self-register a new OAuth2 client with no admin involvement. This is an
        open surface -- enable it only for trusted networks.
      </Text>
      {dcrNotice && <Alert color="green" withCloseButton onClose={() => setDcrNotice(null)}>{dcrNotice}</Alert>}
      <Group align="center">
        <Switch
          label="Dynamic Client Registration"
          labelPosition="left"
          checked={dcrEnabled ?? false}
          onChange={(e) => void saveDcr(e.currentTarget.checked)}
          disabled={busy || dcrEnabled === null}
        />
      </Group>
      <Text size="xs" c="dimmed">
        {dcrEnabled
          ? 'Enabled -- self-service client registration is open for this tenant.'
          : 'Disabled -- new clients must be created by an admin.'}
      </Text>

      <Modal
        opened={!!createdCreds}
        onClose={closeCreated}
        title="OAuth2 client created"
        size="lg"
      >
        {createdCreds && (
          <Stack gap="md">
            <Alert color="yellow">
              Copy these now — the secret is stored only as a hash and cannot be
              shown again. Treat it like a password.
            </Alert>
            {createdCreds.metaWarning && (
              <Alert color="orange">{createdCreds.metaWarning}</Alert>
            )}
            <div>
              <Text size="xs" fw={500} mb={4}>
                Client ID
              </Text>
              <Code block className="code-block">
                {createdCreds.id}
              </Code>
              <Button size="xs" variant="subtle" mt={4} onClick={() => copyCred('id')}>
                {copied === 'id' ? 'Copied' : 'Copy client ID'}
              </Button>
            </div>
            <div>
              <Text size="xs" fw={500} mb={4}>
                Secret
              </Text>
              <Code block className="code-block">
                {createdCreds.secret}
              </Code>
              <Button size="xs" variant="subtle" mt={4} onClick={() => copyCred('secret')}>
                {copied === 'secret' ? 'Copied' : 'Copy secret'}
              </Button>
            </div>
            <Group>
              <Button onClick={closeCreated}>Done</Button>
            </Group>
          </Stack>
        )}
      </Modal>
    </Stack>
  )
}

export default ClientsTab