import { useCallback, useState } from 'react'
import { useTranslation } from 'react-i18next'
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
  owner?: string | null
  client_name?: string | null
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
  const { t } = useTranslation()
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
  // CORS knobs for the meta form. Derive is tri-state ('auto' = leave the
  // stored value alone) because the meta endpoint merges omitted fields, so a
  // plain Switch could not express "don't change". Origins are space-separated
  // like post_logout_redirect_uris (each an origin, or `*`).
  const [metaCorsDerive, setMetaCorsDerive] = useState('auto')
  const [metaCorsOrigins, setMetaCorsOrigins] = useState('')

  // Tenant OIDC feature switches (G-163, formerly the standalone "Dynamic"
  // page):
  //  - DCR (RFC 7591): on, ANY caller may self-register an OAuth2 client via
  //    the unauthenticated protocol endpoint.
  //  - Self-service clients: on, signed-in users may register and manage
  //    their OWN public clients from the Account page (session-gated, owned,
  //    quota-capped). Separate switches: an operator may open one, both, or
  //    neither.
  const [dcrEnabled, setDcrEnabled] = useState<boolean | null>(null)
  const [selfServiceEnabled, setSelfServiceEnabled] = useState<boolean | null>(null)
  const [oidcNotice, setOidcNotice] = useState<string | null>(null)

  const loadOidcConfig = useCallback(async () => {
    const { ok, data } = await run(() => openapiOidcExtOidcConfig())
    if (!ok) return
    const cfg = envelope<OpenapiOidcExtOidcTenantConfig>(data).data
    setDcrEnabled(cfg?.dcr_enabled ?? false)
    setSelfServiceEnabled(cfg?.self_service_clients_enabled ?? false)
  }, [run])

  useMount(loadOidcConfig)

  // The config endpoint REPLACES the whole document, so each save sends the
  // current value of the other switch alongside the change (read-modify-
  // write) — a partial body can never silently flip a switch off.
  const saveDcr = async (dcr_enabled: boolean) => {
    if (dcr_enabled === dcrEnabled) return
    setOidcNotice(null)
    const { ok } = await run(() =>
      openapiOidcExtSetOidcConfig({
        body: { dcr_enabled, self_service_clients_enabled: selfServiceEnabled ?? false },
      }),
    )
    if (!ok) return
    setDcrEnabled(dcr_enabled)
    setOidcNotice(
      dcr_enabled
        ? t('admin.clients.noticeDcrEnabled')
        : t('admin.clients.noticeDcrDisabled'),
    )
  }

  const saveSelfService = async (self_service_clients_enabled: boolean) => {
    if (self_service_clients_enabled === selfServiceEnabled) return
    setOidcNotice(null)
    const { ok } = await run(() =>
      openapiOidcExtSetOidcConfig({
        body: { dcr_enabled: dcrEnabled ?? false, self_service_clients_enabled },
      }),
    )
    if (!ok) return
    setSelfServiceEnabled(self_service_clients_enabled)
    setOidcNotice(
      self_service_clients_enabled
        ? t('admin.clients.noticeSelfServiceEnabled')
        : t('admin.clients.noticeSelfServiceDisabled'),
    )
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
        metaWarning = t('admin.clients.metaWarning')
    }
    setCreatedCreds({ id, secret: sec, metaWarning })
    setCreateOpen(false)
    void load()
  }

  const remove = async (id: string) => {
    if (!window.confirm(t('admin.clients.confirmDelete', { id }))) return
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
      cors_derive_from_redirect_uris?: boolean
      cors_origins?: string[]
    } = { client_id: metaClientId.trim() }
    if (metaClientName.trim()) body.client_name = metaClientName.trim()
    if (metaLogoutUri.trim()) body.backchannel_logout_uri = metaLogoutUri.trim()
    const uris = metaPostLogoutUris.trim()
    if (uris) body.post_logout_redirect_uris = uris.split(/\s+/)
    // CORS: send only what the operator set. The meta endpoint merges, so an
    // omitted derive leaves the stored toggle intact; 'auto' means unchanged.
    if (metaCorsDerive === 'true') body.cors_derive_from_redirect_uris = true
    else if (metaCorsDerive === 'false') body.cors_derive_from_redirect_uris = false
    const corsOrigins = metaCorsOrigins.trim()
    if (corsOrigins) body.cors_origins = corsOrigins.split(/\s+/)
    const { ok } = await run(() => openapiOidcExtSetClientMeta({ body }))
    if (!ok) return
    setMetaClientId('')
    setMetaClientName('')
    setMetaLogoutUri('')
    setMetaPostLogoutUris('')
    setMetaCorsDerive('auto')
    setMetaCorsOrigins('')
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
            <Text fw={600} c="grape">{t('admin.clients.createClient')}</Text>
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
            <Table.Th>{t('admin.common.name')}</Table.Th>
            <Table.Th>{t('admin.clients.colClient')}</Table.Th>
            <Table.Th>{t('admin.clients.colOwner')}</Table.Th>
            <Table.Th>{t('admin.clients.colScopes')}</Table.Th>
            <Table.Th>{t('admin.clients.colGrants')}</Table.Th>
            <Table.Th>{t('admin.clients.colAuth')}</Table.Th>
            <Table.Th>{t('admin.clients.colActive')}</Table.Th>
            <Table.Th>{t('admin.common.actions')}</Table.Th>
          </Table.Tr>
        </Table.Thead>
        <Table.Tbody>
          {clients.length === 0 && !busy && !error && (
            <Table.Tr>
              <Table.Td colSpan={8}>
                <Text c="dimmed" size="sm" ta="center" py="lg">
                  {t('admin.clients.emptyState')}
                </Text>
              </Table.Td>
            </Table.Tr>
          )}
          {clients.map((c) => (
            <Table.Tr key={c.id}>
              <Table.Td>{c.client_name || <Text c="dimmed">&mdash;</Text>}</Table.Td>
              <Table.Td>{c.id}</Table.Td>
              <Table.Td>
                {c.owner ? (
                  c.owner
                ) : (
                  <Text c="dimmed" size="xs">
                    {t('admin.clients.ownerTenant')}
                  </Text>
                )}
              </Table.Td>
              <Table.Td>{c.scope}</Table.Td>
              <Table.Td>{c.grant_types}</Table.Td>
              <Table.Td>{c.token_endpoint_auth_method}</Table.Td>
              <Table.Td>
                {c.active ? <Badge color="green">{t('admin.clients.badgeActive')}</Badge> : <Badge>{t('admin.clients.badgeInactive')}</Badge>}
              </Table.Td>
              <Table.Td>
                <Button size="xs" color="red" variant="default" disabled={busy} onClick={() => remove(c.id)}>
                  {t('admin.common.delete')}
                </Button>
              </Table.Td>
            </Table.Tr>
          ))}
        </Table.Tbody>
      </Table>

      <Title order={4}>{t('admin.clients.setMetadataTitle')}</Title>
      <Text size="xs" c="dimmed">
        {t('admin.clients.setMetadataHelp')}
      </Text>
      <Group align="flex-end">
        <Select
          label={t('admin.clients.colClient')}
          data={clients.map((c) => c.id)}
          value={metaClientId}
          onChange={(v) => setMetaClientId(v ?? '')}
          disabled={busy}
          searchable
          clearable
          placeholder="client_id"
        />
        <TextInput
          label={t('admin.clients.clientName')}
          value={metaClientName}
          onChange={(e) => setMetaClientName(e.currentTarget.value)}
          disabled={busy}
        />
        <TextInput
          label={t('admin.clients.logoutUri')}
          value={metaLogoutUri}
          onChange={(e) => setMetaLogoutUri(e.currentTarget.value)}
          disabled={busy}
        />
        <TextInput
          label={t('admin.clients.postLogoutUris')}
          value={metaPostLogoutUris}
          onChange={(e) => setMetaPostLogoutUris(e.currentTarget.value)}
          disabled={busy}
        />
        <Select
          label={t('admin.clients.corsDerive')}
          data={[
            { value: 'auto', label: t('admin.clients.corsDeriveUnchanged') },
            { value: 'true', label: t('admin.clients.corsDeriveOn') },
            { value: 'false', label: t('admin.clients.corsDeriveOff') },
          ]}
          value={metaCorsDerive}
          onChange={(v) => setMetaCorsDerive(v ?? 'auto')}
          disabled={busy}
          allowDeselect={false}
        />
        <TextInput
          label={t('admin.clients.corsOrigins')}
          placeholder="https://app.example.com"
          value={metaCorsOrigins}
          onChange={(e) => setMetaCorsOrigins(e.currentTarget.value)}
          disabled={busy}
        />
        <Button onClick={submitMeta} loading={busy} disabled={!metaClientId.trim()}>
          {t('admin.clients.saveMetadata')}
        </Button>
      </Group>

      <Title order={4}>{t('admin.clients.registrationTitle')}</Title>
      <Text size="xs" c="dimmed">
        {t('admin.clients.registrationHelp')}
      </Text>
      {oidcNotice && <Alert color="green" withCloseButton onClose={() => setOidcNotice(null)}>{oidcNotice}</Alert>}
      <Stack gap="xs">
        <Switch
          label={t('admin.clients.dcrLabel')}
          labelPosition="left"
          checked={dcrEnabled ?? false}
          onChange={(e) => void saveDcr(e.currentTarget.checked)}
          disabled={busy || dcrEnabled === null}
        />
        <Text size="xs" c="dimmed">
          {dcrEnabled ? t('admin.clients.dcrOnHelp') : t('admin.clients.dcrOffHelp')}
        </Text>
        <Switch
          label={t('admin.clients.selfServiceLabel')}
          labelPosition="left"
          checked={selfServiceEnabled ?? false}
          onChange={(e) => void saveSelfService(e.currentTarget.checked)}
          disabled={busy || selfServiceEnabled === null}
        />
        <Text size="xs" c="dimmed">
          {selfServiceEnabled
            ? t('admin.clients.selfServiceOnHelp')
            : t('admin.clients.selfServiceOffHelp')}
        </Text>
      </Stack>

      <Modal
        opened={!!createdCreds}
        onClose={closeCreated}
        title={t('admin.clients.createdTitle')}
        size="lg"
      >
        {createdCreds && (
          <Stack gap="md">
            <Alert color="yellow">
              {t('admin.clients.createdWarning')}
            </Alert>
            {createdCreds.metaWarning && (
              <Alert color="orange">{createdCreds.metaWarning}</Alert>
            )}
            <div>
              <Text size="xs" fw={500} mb={4}>
                {t('admin.clients.clientIdLabel')}
              </Text>
              <Code block className="code-block">
                {createdCreds.id}
              </Code>
              <Button size="xs" variant="subtle" mt={4} onClick={() => copyCred('id')}>
                {copied === 'id' ? t('admin.clients.copied') : t('admin.clients.copyClientId')}
              </Button>
            </div>
            <div>
              <Text size="xs" fw={500} mb={4}>
                {t('admin.clients.secretLabel')}
              </Text>
              <Code block className="code-block">
                {createdCreds.secret}
              </Code>
              <Button size="xs" variant="subtle" mt={4} onClick={() => copyCred('secret')}>
                {copied === 'secret' ? t('admin.clients.copied') : t('admin.clients.copySecret')}
              </Button>
            </div>
            <Group>
              <Button onClick={closeCreated}>{t('admin.clients.done')}</Button>
            </Group>
          </Stack>
        )}
      </Modal>
    </Stack>
  )
}

export default ClientsTab