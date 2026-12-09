import { useCallback, useState } from 'react'
import {
  Autocomplete,
  Button,
  Code,
  Group,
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
  openapiSocialRemoveProvider,
  openapiSocialSocialPresets,
  type OpenapiConfigProviderPreset,
} from '../../api'
import { envelope } from '../api'
import { ErrorAlert } from '../ErrorAlert'
import { useApi, useCrud, useMount } from '../common'

interface ProviderRow {
  id: string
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

  const create = async () => {
    if (!name.trim() || !issuerUrl.trim() || !clientId.trim() || !clientSecret.trim() || !redirectUri.trim()) return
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

  const remove = async (n: string) => {
    if (!window.confirm(`Remove social provider "${n}"?`)) return
    const { ok } = await run(() => openapiSocialRemoveProvider({ body: { name: n } }))
    if (!ok) return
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
              <Table.Td>{p.id}</Table.Td>
              <Table.Td>{p.issuer_url}</Table.Td>
              <Table.Td>{p.redirect_uri}</Table.Td>
              <Table.Td>
                <Button
                  size="xs"
                  color="red"
                  variant="default"
                  disabled={busy}
                  onClick={() => remove(p.id)}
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
