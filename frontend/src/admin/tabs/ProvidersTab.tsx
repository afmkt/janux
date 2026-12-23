import { useCallback, useEffect, useRef, useState } from 'react'
import {
  Autocomplete,
  Button,
  Code,
  Group,
  Paper,
  PasswordInput,
  Stack,
  Table,
  Text,
  TextInput,
  type ComboboxItem,
  type OptionsFilter,
} from '@mantine/core'
import {
  openapiSocialAddProvider,
  openapiSocialAllProviders,
  openapiSocialDcrRegister,
  openapiSocialProviderSnippet,
  openapiSocialRemoveProvider,
  openapiSocialSocialPresets,
  type OpenapiConfigProviderPreset,
} from '../../api'
import { envelope } from '../api'
import { ErrorAlert } from '../ErrorAlert'
import { useApi, useCrud, useMount } from '../common'

interface ProviderRow {
  id: string
  name: string
  client_id: string
  issuer_url: string
  redirect_uri: string
  scopes: string[]
}

function ProvidersTab() {
  const { items: providers, error, busy, run, load } = useCrud<ProviderRow>((query) =>
    openapiSocialAllProviders({ query }),
  )
  const [name, setName] = useState('')
  const [issuerUrl, setIssuerUrl] = useState('')
  const [clientId, setClientId] = useState('')
  const [clientSecret, setClientSecret] = useState('')
  const [redirectUri, setRedirectUri] = useState('')
  const [copied, setCopied] = useState(false)
  const [snippet, setSnippet] = useState<string | null>(null)
  const [snippetCopied, setSnippetCopied] = useState(false)
  const snippetReq = useRef(0)

  // All five required fields filled: gates the live snippet fetch and the
  // snippet box, replacing the create guard's inline trim conjunction.
  const complete =
    name.trim() !== '' &&
    issuerUrl.trim() !== '' &&
    clientId.trim() !== '' &&
    clientSecret.trim() !== '' &&
    redirectUri.trim() !== ''

  // Preset issuers the operator can pick from, seeded via janux.toml
  // `[seed.social]`; a tenant with none shows free text only.
  const { run: runPresets, error: presetError } = useApi()
  const [presets, setPresets] = useState<OpenapiConfigProviderPreset[]>([])
  const loadPresets = useCallback(async () => {
    const { ok, data } = await runPresets(() => openapiSocialSocialPresets())
    if (!ok) return
    setPresets(envelope<OpenapiConfigProviderPreset[]>(data).data ?? [])
  }, [runPresets])
  useMount(loadPresets)

  // Dedupe by issuer_url: Mantine requires unique option values, and a repeated
  // issuer in the operator's config would otherwise throw at render.
  //
  // Mantine's v9 Autocomplete fills the input with the option *label* when an
  // item is chosen (not its value), so the label carries the issuer URL — what
  // the field must hold — while the friendly preset name is kept for the
  // dropdown display and for name-based filtering.
  const presetOptions = presets
    .filter((p, i) => i === presets.findIndex((q) => q.issuer_url === p.issuer_url))
    .map((p) => ({ value: p.issuer_url, label: p.issuer_url }))
  const presetNames = new Map(presets.map((p) => [p.issuer_url, p.name] as const))

  // An OAuth2-only preset (e.g. GitHub) carries its authorize/token/user
  // endpoints — it publishes no /.well-known/openid-configuration, so those come
  // from the preset instead of discovery. Selecting it pre-fills the create
  // body's oauth2 block; the operator still supplies client_id, client_secret
  // and redirect_uri. A plain OIDC preset (Google/…) leaves this null, so the
  // create body is unchanged and discovery proceeds as before.
  const selectedPreset = presets.find((p) => p.issuer_url === issuerUrl.trim())
  const presetOAuth2 = selectedPreset?.oauth2 ?? null

  // Match the operator's typing against the preset name (what they search by),
  // falling back to the URL. Mantine feeds the field's current value back as the
  // dropdown search, and a *selected* preset leaves its full URL there — so a URL
  // must not hide the other options: when the search is a URL, show everything so
  // the operator can switch to a different provider. Only a typed name narrows.
  // Our options are always flat, so the group case can't occur.
  const filterPresets: OptionsFilter = ({ options, search }) => {
    const q = search.trim().toLowerCase()
    if (!q || q.startsWith('http')) return options
    const items = options as ComboboxItem[]
    return items.filter((o) => {
      const name = presetNames.get(o.value)?.toLowerCase()
      return o.label.toLowerCase().includes(q) || (name ? name.includes(q) : false)
    })
  }

  // The social callback path embeds the provider id (`social/{id}/verify`), so
  // the URL is per-provider: it is concrete only once a name is entered, then it
  // tracks the typed name live. The host is this admin page's origin — one of
  // the tenant's domains — because the upstream IdP validates redirect_uri
  // against the value registered there. No name yet means no URL to show.
  const suggestedRedirect = name.trim()
    ? `${window.location.origin}/api/v1/auth/social/${name.trim()}/verify`
    : null

  // The operator pastes this into the upstream IdP's dashboard, so it's a
  // copyable chip. The async clipboard API needs a secure context (https or
  // localhost); on failure the value stays visible in the chip for manual copy.
  const copySuggested = async () => {
    if (!suggestedRedirect) return
    try {
      await navigator.clipboard.writeText(suggestedRedirect)
      setCopied(true)
      window.setTimeout(() => setCopied(false), 1500)
    } catch {
      // non-secure context: the chip still shows the URL for manual selection
    }
  }

  // "Use URL" copies the derived callback URL into the Redirect URI field —
  // the value the operator would otherwise type or paste by hand.
  const useSuggested = () => {
    if (!suggestedRedirect) return
    setRedirectUri(suggestedRedirect)
  }

  // Live janux.toml snippet for the form being typed: rendered server-side
  // from the seeder's own SocialProviderDTO, so it can never drift from the
  // [seed.social] schema. Debounced 300 ms; stale responses are dropped via
  // the request counter; only complete forms are sent. Failures stay silent —
  // Create surfaces real errors. The snippet carries the client_secret: its
  // destination is the operator's own config file, and the server never logs
  // request bodies on this route.
  useEffect(() => {
    if (!complete) return
    const id = ++snippetReq.current
    const t = window.setTimeout(async () => {
      const { data, response } = await openapiSocialProviderSnippet({
        body: {
          name: name.trim(),
          issuer_url: issuerUrl.trim(),
          client_id: clientId.trim(),
          client_secret: clientSecret.trim(),
          redirect_uri: redirectUri.trim(),
          ...(presetOAuth2 ? { oauth2: presetOAuth2 } : {}),
        },
      })
      if (id !== snippetReq.current || !response?.ok) return
      setSnippet(envelope<string>(data).data ?? null)
    }, 300)
    return () => window.clearTimeout(t)
  }, [name, issuerUrl, clientId, clientSecret, redirectUri, presetOAuth2, complete])

  // The snippet is paste-ready janux.toml; clipboard failures (non-secure
  // context) leave the box visible for manual copy, as with the redirect URL.
  const copySnippet = async () => {
    if (!snippet) return
    try {
      await navigator.clipboard.writeText(snippet)
      setSnippetCopied(true)
      window.setTimeout(() => setSnippetCopied(false), 1500)
    } catch {
      // non-secure context: the snippet stays visible for manual selection
    }
  }

  const create = async () => {
    if (!complete) return
    const { ok } = await run(() =>
      openapiSocialAddProvider({
        body: {
          name: name.trim(),
          issuer_url: issuerUrl.trim(),
          client_id: clientId.trim(),
          client_secret: clientSecret.trim(),
          redirect_uri: redirectUri.trim(),
          ...(presetOAuth2 ? { oauth2: presetOAuth2 } : {}),
        },
      }),
    )
    if (!ok) return
    setName('')
    setIssuerUrl('')
    setClientId('')
    setClientSecret('')
    setRedirectUri('')
    void load()
  }

  const remove = async (id: string, name: string) => {
    if (!window.confirm(`Remove social provider "${name}"?`)) return
    const { ok } = await run(() => openapiSocialRemoveProvider({ body: { id } }))
    if (!ok) return
    void load()
  }

  // ── DCR segment (RFC 7591) ────────────────────────────────────────────
  // A separate path to the SAME SocialProvider row: the IdP issues the
  // credentials through dynamic client registration, so there is nothing to
  // paste here. Most IdPs (Okta, Entra, Google…) publish no registration
  // endpoint — the server answers with an actionable message pointing at the
  // manual form above.
  const [dcrIssuerUrl, setDcrIssuerUrl] = useState('')
  const [dcrName, setDcrName] = useState('')
  const [dcrRedirectUri, setDcrRedirectUri] = useState('')
  const [dcrCopied, setDcrCopied] = useState(false)
  const { run: runDcr, error: dcrError, busy: dcrBusy } = useApi()

  // The callback is a FIXED slug — the verify handler resolves the provider
  // from `state`, not the path — so unlike the name-dependent suggestion
  // above, this one is always showable. Keep in sync with the server's
  // DCR_CALLBACK_PATH (src/social.rs).
  const dcrSuggestedRedirect = `${window.location.origin}/api/v1/auth/social/dcr/verify`

  const copyDcrSuggested = async () => {
    try {
      await navigator.clipboard.writeText(dcrSuggestedRedirect)
      setDcrCopied(true)
      window.setTimeout(() => setDcrCopied(false), 1500)
    } catch {
      // non-secure context: the chip still shows the URL for manual selection
    }
  }

  const dcrRegister = async () => {
    if (dcrIssuerUrl.trim() === '') return
    const { ok } = await runDcr(() =>
      openapiSocialDcrRegister({
        body: {
          issuer_url: dcrIssuerUrl.trim(),
          ...(dcrName.trim() !== '' ? { name: dcrName.trim() } : {}),
          ...(dcrRedirectUri.trim() !== '' ? { redirect_uri: dcrRedirectUri.trim() } : {}),
        },
      }),
    )
    if (!ok) return
    setDcrIssuerUrl('')
    setDcrName('')
    setDcrRedirectUri('')
    void load()
  }

  return (
    <Stack gap="md">
      <ErrorAlert error={error || presetError} />
      <Group align="flex-end">
        <TextInput
          label="Name"
          placeholder="Provider name"
          value={name}
          onChange={(e) => setName(e.currentTarget.value)}
          className="field-grow-180"
          disabled={busy}
        />
        <Autocomplete
          label="Issuer URL"
          placeholder="Pick a preset or type an OIDC discovery URL"
          description="Pick a known issuer, or type any that publishes /.well-known/openid-configuration"
          data={presetOptions}
          value={issuerUrl}
          onChange={(v) => setIssuerUrl(v)}
          renderOption={({ option }) => presetNames.get(option.value) ?? option.value}
          filter={filterPresets}
          clearable
          onClear={() => setIssuerUrl('')}
          className="field-grow-180"
          disabled={busy}
        />
      </Group>
      <Group align="flex-end">
        <TextInput
          label="Client ID"
          value={clientId}
          onChange={(e) => setClientId(e.currentTarget.value)}
          className="field-grow-180"
          disabled={busy}
        />
        <PasswordInput
          label="Client secret"
          value={clientSecret}
          onChange={(e) => setClientSecret(e.currentTarget.value)}
          className="field-grow-180"
          disabled={busy}
        />
      </Group>
      {presetOAuth2 ? (
        <Text size="xs" c="dimmed">
          OAuth2-only preset ({selectedPreset?.name ?? selectedPreset?.issuer_url}):
          authorize/token/user endpoints come from the preset — no
          /.well-known/openid-configuration discovery. Only client_id,
          client_secret and redirect_uri are needed.
        </Text>
      ) : null}
      {suggestedRedirect ? (
        <Group align="center" gap="xs" wrap="wrap">
          <Code block className="url-suggest">
            {suggestedRedirect}
          </Code>
          <Button
            size="xs"
            variant="subtle"
            onClick={copySuggested}
            disabled={busy}
          >
            {copied ? 'Copied' : 'Copy URL'}
          </Button>
          <Button
            size="xs"
            variant="subtle"
            onClick={useSuggested}
            disabled={busy}
          >
            Use URL
          </Button>
        </Group>
      ) : (
        <Text size="xs" c="dimmed">
          Enter a name to generate the redirect URI — it embeds the provider
          name in the callback path, so it can't be shown until one is entered.
        </Text>
      )}
      <Group align="flex-end">
        <TextInput
          label="Redirect URI"
          placeholder="https://auth.example.com/api/v1/auth/social/github/verify"
          description="janux's callback the IdP must redirect to; host must be one of this tenant's domains"
          value={redirectUri}
          onChange={(e) => setRedirectUri(e.currentTarget.value)}
          className="field-grow-180"
          disabled={busy}
        />
        <Button onClick={create} loading={busy}>
          Create
        </Button>
      </Group>
      {snippet && complete ? (
        <Stack gap="xs">
          <Group justify="space-between">
            <Text size="xs" c="dimmed">
              janux.toml seed snippet — add it to your config to persist this
              provider across restarts
            </Text>
            <Button size="xs" variant="subtle" onClick={copySnippet}>
              {snippetCopied ? 'Copied' : 'Copy'}
            </Button>
          </Group>
          <Code block>{snippet}</Code>
        </Stack>
      ) : null}
      <Paper withBorder radius="sm" p="md">
        <Stack gap="sm">
          <Text size="sm" fw={600}>
            Register via Dynamic Client Registration
          </Text>
          <Text size="xs" c="dimmed">
            For IdPs that publish a registration endpoint (Keycloak,
            Zitadel, …), janux registers itself and receives the client
            credentials automatically — nothing to paste. IdPs without one
            (Okta, Entra, Google, …) answer with a message pointing at the
            manual form above.
          </Text>
          <ErrorAlert error={dcrError} />
          <Group align="flex-end">
            <TextInput
              label="Issuer URL"
              placeholder="https://idp.example.com"
              description="Must publish /.well-known/openid-configuration with a registration_endpoint"
              value={dcrIssuerUrl}
              onChange={(e) => setDcrIssuerUrl(e.currentTarget.value)}
              className="field-grow-180"
              disabled={dcrBusy}
            />
            <TextInput
              label="Name"
              placeholder="Provider name (defaults to the issuer host)"
              value={dcrName}
              onChange={(e) => setDcrName(e.currentTarget.value)}
              className="field-grow-180"
              disabled={dcrBusy}
            />
          </Group>
          <Group align="center" gap="xs" wrap="wrap">
            <Code block className="url-suggest">
              {dcrSuggestedRedirect}
            </Code>
            <Button
              size="xs"
              variant="subtle"
              onClick={copyDcrSuggested}
              disabled={dcrBusy}
            >
              {dcrCopied ? 'Copied' : 'Copy URL'}
            </Button>
            <Button
              size="xs"
              variant="subtle"
              onClick={() => setDcrRedirectUri(dcrSuggestedRedirect)}
              disabled={dcrBusy}
            >
              Use URL
            </Button>
          </Group>
          <Group align="flex-end">
            <TextInput
              label="Redirect URI"
              placeholder="Leave empty to use the suggested callback"
              description="janux's callback, registered at the IdP; host must be one of this tenant's domains"
              value={dcrRedirectUri}
              onChange={(e) => setDcrRedirectUri(e.currentTarget.value)}
              className="field-grow-180"
              disabled={dcrBusy}
            />
            <Button
              onClick={dcrRegister}
              loading={dcrBusy}
              disabled={dcrIssuerUrl.trim() === ''}
            >
              Register
            </Button>
          </Group>
        </Stack>
      </Paper>
      <Table>
        <Table.Thead>
          <Table.Tr>
            <Table.Th>Provider</Table.Th>
            <Table.Th>Issuer</Table.Th>
            <Table.Th>Redirect</Table.Th>
            <Table.Th>Actions</Table.Th>
          </Table.Tr>
        </Table.Thead>
        <Table.Tbody>
          {providers.map((p) => (
            <Table.Tr key={p.id}>
              <Table.Td>
                {/* Conditional: an older server binary (pre-`name` wire DTO)
                    sends no name — fall back to the uuid-only cell rather
                    than rendering an empty line. */}
                {p.name ? <Text size="sm">{p.name}</Text> : null}
                <Text size="xs" c="dimmed">
                  {p.id}
                </Text>
              </Table.Td>
              <Table.Td>{p.issuer_url}</Table.Td>
              <Table.Td>{p.redirect_uri}</Table.Td>
              <Table.Td>
                <Button
                  size="xs"
                  color="red"
                  variant="default"
                  disabled={busy}
                  onClick={() => remove(p.id, p.name)}
                >
                  Delete
                </Button>
              </Table.Td>
            </Table.Tr>
          ))}
        </Table.Tbody>
      </Table>
    </Stack>
  )
}

export default ProvidersTab
