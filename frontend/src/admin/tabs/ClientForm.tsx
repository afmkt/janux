import { useEffect, useRef, useState } from 'react'
import { Trans, useTranslation } from 'react-i18next'
import {
  Alert,
  Button,
  Code,
  Group,
  MultiSelect,
  PasswordInput,
  SegmentedControl,
  Select,
  Stack,
  TagsInput,
  Text,
  TextInput,
  Title,
} from '@mantine/core'
import { openapiIdpOauth2ClientSnippet } from '../../api'
import { envelope } from '../api'

// Cryptographically random hex credentials for the create form. The server
// stores the secret only as an Argon2id hash, so the plaintext exists solely
// here until the operator copies it — minting it with a CSPRNG removes weak,
// hand-typed secrets. `getRandomValues` is available in every context (unlike
// `randomUUID` / the clipboard API, which need a secure context), so generation
// works even where the copy button falls back to manual selection.
// 16 bytes ≈ 128 bits for the opaque client id; 32 bytes ≈ 256 bits for the
// secret.
function randomHex(bytes: number): string {
  const buf = crypto.getRandomValues(new Uint8Array(bytes))
  return Array.from(buf, (b) => b.toString(16).padStart(2, '0')).join('')
}

// Grant types the token endpoint implements at all (mirrors discovery
// `grant_types_supported`). The chosen set is space-joined on submit to match
// the whitespace-split convention the store expects. client_credentials is
// offered only for confidential clients — a public client has no secret to
// authenticate with, and the server refuses the grant for auth method "none".
const GRANT_TYPE_OPTIONS = [
  { value: 'authorization_code', label: 'authorization_code' },
  { value: 'refresh_token', label: 'refresh_token' },
  { value: 'client_credentials', label: 'client_credentials' },
  { value: 'urn:ietf:params:oauth:grant-type:device_code', label: 'device_code' },
]

// Secret delivery methods — shown only for confidential clients; a public
// client's auth method is fixed to "none" and needs no secret at all. Labels
// are built in the component so they can be translated; values are protocol
// identifiers submitted as-is.
const AUTH_METHOD_VALUES = ['client_secret_post', 'client_secret_basic'] as const

// The two client types, as the operator picks them FIRST: the type decides
// whether a secret exists and which grants are possible, so the form leads with
// it instead of burying it inside a protocol-level select.
type ClientType = 'public' | 'confidential'

// The raw form values, handed to the parent which formats them for the create
// (space-joined grant types / scopes) and meta (string[] post-logout URIs)
// endpoints. Redirect URIs stay a raw space-separated string — the create
// endpoint takes it verbatim.
export interface ClientFormValues {
  client_id: string
  secret: string
  client_name: string
  redirect_uris: string
  grant_types: string[]
  token_endpoint_auth_method: string
  default_scopes: string[]
  backchannel_logout_uri: string
  post_logout_redirect_uris: string
}

interface ClientFormProps {
  busy: boolean
  /** Existing scopes across loaded clients, offered as TagsInput suggestions. */
  scopeOptions: string[]
  onSubmit: (values: ClientFormValues) => void
  onCancel: () => void
}

// A dimmed help line under a control: what the setting is, when to set it, and
// what it changes. Kept as visible text (not a tooltip) so the impact is legible
// without hover.
function FieldHelp({ children }: { children: React.ReactNode }) {
  return (
    <Text size="xs" c="dimmed" mt={4}>
      {children}
    </Text>
  )
}

/**
 * The client create surface. It leads with the one decision that shapes
 * everything else — PUBLIC vs CONFIDENTIAL client — and only then shows the
 * fields that decision implies: a secret (and its delivery method) exists for
 * confidential clients only; machine grants are confidential-only; public
 * clients are protected by PKCE instead. Client ID and Secret are pre-filled
 * with generated values (editable, with a Regenerate control); every setting
 * carries a short description of its impact. The parent owns submission — this
 * component only collects values and calls `onSubmit`.
 */
function ClientForm({ busy, scopeOptions, onSubmit, onCancel }: ClientFormProps) {
  const { t } = useTranslation()
  const [clientType, setClientType] = useState<ClientType>('confidential')
  const [clientId, setClientId] = useState(() => randomHex(16))
  const [secret, setSecret] = useState(() => randomHex(32))
  const [clientName, setClientName] = useState('')
  const [redirectUris, setRedirectUris] = useState('')
  const [grantTypes, setGrantTypes] = useState<string[]>(['authorization_code', 'refresh_token'])
  const [authMethod, setAuthMethod] = useState('client_secret_post')
  const [scopes, setScopes] = useState<string[]>(['openid', 'email', 'profile'])
  const [backchannelLogoutUri, setBackchannelLogoutUri] = useState('')
  const [postLogoutRedirectUris, setPostLogoutRedirectUris] = useState('')

  const publicClient = clientType === 'public'

  // Switching type keeps the form self-consistent: a public client cannot hold
  // client_credentials (no secret to authenticate it), and a confidential one
  // must not keep the public auth method "none" (no secret would be checked).
  const switchType = (value: string) => {
    const next = value as ClientType
    setClientType(next)
    if (next === 'public') {
      setGrantTypes((g) => g.filter((x) => x !== 'client_credentials'))
    } else if (authMethod === 'none') {
      setAuthMethod('client_secret_basic')
    }
  }

  const grantOptions = publicClient
    ? GRANT_TYPE_OPTIONS.filter((g) => g.value !== 'client_credentials')
    : GRANT_TYPE_OPTIONS

  const authMethodOptions = AUTH_METHOD_VALUES.map((value) => ({
    value,
    label:
      value === 'client_secret_post'
        ? t('admin.clientForm.authMethodPost')
        : t('admin.clientForm.authMethodBasic'),
  }))

  // Live janux.toml snippet for the form being typed: rendered server-side
  // from the seeder's own OAuth2ClientSeedDTO, so it can never drift from the
  // [[seed.oauth2_clients]] schema. The create form is the only place a
  // secret can appear in a snippet at all — stored secrets are Argon2id
  // hashes and unrecoverable — which is where the operator captures the
  // plaintext secret into their config. Public clients seed with an empty
  // secret (the seed schema allows it only for auth method "none").
  const [snippet, setSnippet] = useState<string | null>(null)
  const [snippetCopied, setSnippetCopied] = useState(false)
  const snippetReq = useRef(0)

  const regenerate = () => {
    setClientId(randomHex(16))
    if (!publicClient) setSecret(randomHex(32))
  }

  const canSubmit = clientId.trim() !== '' && (publicClient || secret.trim() !== '')

  const submit = () => {
    if (!canSubmit) return
    onSubmit({
      client_id: clientId.trim(),
      secret: publicClient ? '' : secret.trim(),
      client_name: clientName,
      redirect_uris: redirectUris,
      grant_types: grantTypes,
      token_endpoint_auth_method: publicClient ? 'none' : authMethod,
      default_scopes: scopes,
      backchannel_logout_uri: backchannelLogoutUri,
      post_logout_redirect_uris: postLogoutRedirectUris,
    })
  }

  // Debounced 300 ms; stale responses are dropped via the request counter;
  // only submittable forms are sent. Failures stay silent — Create surfaces
  // real errors. The snippet carries the secret: its destination is the
  // operator's own config file, and the server never logs request bodies on
  // this route. The body mirrors what Create sends (response types pinned to
  // `code`), so the snippet seeds exactly the client the form makes.
  useEffect(() => {
    if (!canSubmit) return
    const id = ++snippetReq.current
    const timer = window.setTimeout(async () => {
      const { data, response } = await openapiIdpOauth2ClientSnippet({
        body: {
          client_id: clientId.trim(),
          secret: publicClient ? '' : secret.trim(),
          redirect_uris: redirectUris.trim(),
          grant_types: grantTypes.join(' '),
          response_types: 'code',
          token_endpoint_auth_method: publicClient ? 'none' : authMethod,
          default_scopes: scopes.join(' '),
        },
      })
      if (id !== snippetReq.current || !response?.ok) return
      setSnippet(envelope<string>(data).data ?? null)
    }, 300)
    return () => window.clearTimeout(timer)
  }, [canSubmit, clientId, secret, redirectUris, grantTypes, authMethod, scopes, publicClient])

  // The snippet is paste-ready janux.toml; clipboard failures (non-secure
  // context) leave the box visible for manual copy.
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

  return (
    <Stack gap="md">
      <Title order={4}>{t('admin.clientForm.title')}</Title>
      <Text size="sm" c="dimmed">
        {t('admin.clientForm.intro')}
      </Text>

      <SegmentedControl
        value={clientType}
        onChange={switchType}
        disabled={busy}
        data={[
          { value: 'public', label: t('admin.clientForm.typePublic') },
          { value: 'confidential', label: t('admin.clientForm.typeConfidential') },
        ]}
      />

      {publicClient ? (
        <Alert color="blue" variant="light">
          <Trans
            i18nKey="admin.clientForm.publicClientHelp"
            components={{ b: <b /> }}
          />
        </Alert>
      ) : (
        <Alert color="grape" variant="light">
          <Trans
            i18nKey="admin.clientForm.confidentialClientHelp"
            components={{ b: <b /> }}
          />
        </Alert>
      )}

      <div>
        <TextInput
          label={t('admin.clientForm.clientIdLabel')}
          value={clientId}
          onChange={(e) => setClientId(e.currentTarget.value)}
          disabled={busy}
        />
        <Group gap="xs" mt={4} wrap="wrap">
          <Button size="xs" variant="default" onClick={regenerate} disabled={busy}>
            {publicClient
              ? t('admin.clientForm.regenerateId')
              : t('admin.clientForm.regenerateIdAndSecret')}
          </Button>
          <FieldHelp>
            {t('admin.clientForm.clientIdHelp')}
          </FieldHelp>
        </Group>
      </div>

      {publicClient ? null : (
        <div>
          <PasswordInput
            label={t('admin.clientForm.secretLabel')}
            value={secret}
            onChange={(e) => setSecret(e.currentTarget.value)}
            disabled={busy}
          />
          <FieldHelp>
            {t('admin.clientForm.secretHelp')}
          </FieldHelp>
        </div>
      )}

      <div>
        <TextInput
          label={t('admin.clientForm.clientNameLabel')}
          value={clientName}
          onChange={(e) => setClientName(e.currentTarget.value)}
          disabled={busy}
        />
        <FieldHelp>
          {t('admin.clientForm.clientNameHelp')}
        </FieldHelp>
      </div>

      <div>
        <TextInput
          label={t('admin.clientForm.redirectUrisLabel')}
          value={redirectUris}
          onChange={(e) => setRedirectUris(e.currentTarget.value)}
          disabled={busy}
        />
        <FieldHelp>
          {t('admin.clientForm.redirectUrisHelp')}
        </FieldHelp>
      </div>

      <div>
        <MultiSelect
          label={t('admin.clientForm.grantTypesLabel')}
          data={grantOptions}
          value={grantTypes}
          onChange={(v) => setGrantTypes(v ?? [])}
          clearable
          placeholder={t('admin.clientForm.grantTypesPlaceholder')}
          disabled={busy}
        />
        <Stack gap={2} mt={4}>
          <Text size="xs" c="dimmed">
            <b>authorization_code</b> {t('admin.clientForm.grantAuthCodeHelp')}
          </Text>
          <Text size="xs" c="dimmed">
            <b>refresh_token</b> {t('admin.clientForm.grantRefreshTokenHelp')}
          </Text>
          {publicClient ? null : (
            <Text size="xs" c="dimmed">
              <b>client_credentials</b> {t('admin.clientForm.grantClientCredentialsHelp')}
            </Text>
          )}
          {publicClient ? (
            <Text size="xs" c="dimmed">
              <b>client_credentials</b> {t('admin.clientForm.grantClientCredentialsPublicHelp')}
            </Text>
          ) : null}
          <Text size="xs" c="dimmed">
            <b>device_code</b> {t('admin.clientForm.grantDeviceCodeHelp')}
          </Text>
        </Stack>
      </div>

      {publicClient ? (
        <div>
          <Text size="sm">
            {t('admin.clientForm.tokenAuthNoneLabel')} <b>none</b> {t('admin.clientForm.tokenAuthNoneFixed')}
          </Text>
          <FieldHelp>
            {t('admin.clientForm.tokenAuthNoneHelp')}
          </FieldHelp>
        </div>
      ) : (
        <div>
          <Select
            label={t('admin.clientForm.secretDeliveryLabel')}
            data={authMethodOptions}
            value={authMethod}
            onChange={(v) => setAuthMethod(v ?? 'client_secret_basic')}
            disabled={busy}
          />
          <Stack gap={2} mt={4}>
            <Text size="xs" c="dimmed">
              <b>client_secret_post</b> {t('admin.clientForm.authMethodPostHelp')}
            </Text>
            <Text size="xs" c="dimmed">
              <b>client_secret_basic</b> {t('admin.clientForm.authMethodBasicHelp')}
            </Text>
          </Stack>
        </div>
      )}

      <div>
        <TagsInput
          label={t('admin.clientForm.defaultScopesLabel')}
          value={scopes}
          onChange={setScopes}
          data={scopeOptions}
          clearable
          placeholder={t('admin.clientForm.addScopePlaceholder')}
          disabled={busy}
        />
        <FieldHelp>
          {publicClient
            ? t('admin.clientForm.scopesHelpPublic')
            : t('admin.clientForm.scopesHelp')}
        </FieldHelp>
      </div>

      <div>
        <TextInput
          label={t('admin.clientForm.backchannelLogoutLabel')}
          value={backchannelLogoutUri}
          onChange={(e) => setBackchannelLogoutUri(e.currentTarget.value)}
          disabled={busy}
        />
        <FieldHelp>
          {t('admin.clientForm.backchannelLogoutHelp')}
        </FieldHelp>
      </div>

      <div>
        <TextInput
          label={t('admin.clientForm.postLogoutLabel')}
          value={postLogoutRedirectUris}
          onChange={(e) => setPostLogoutRedirectUris(e.currentTarget.value)}
          disabled={busy}
        />
        <FieldHelp>
          {t('admin.clientForm.postLogoutHelp')}
        </FieldHelp>
      </div>

      <Group>
        <Button onClick={submit} loading={busy} disabled={!canSubmit}>
          {publicClient
            ? t('admin.clientForm.createPublicClient')
            : t('admin.clientForm.createConfidentialClient')}
        </Button>
        <Button variant="default" onClick={onCancel} disabled={busy}>
          {t('admin.common.cancel')}
        </Button>
      </Group>
      {snippet && canSubmit ? (
        <Stack gap="xs">
          <Group justify="space-between">
            <Text size="xs" c="dimmed">
              {t('admin.clientForm.snippetHelp')}
            </Text>
            <Button size="xs" variant="subtle" onClick={copySnippet}>
              {snippetCopied ? t('admin.clientForm.copied') : t('admin.clientForm.copy')}
            </Button>
          </Group>
          <Code block>{snippet}</Code>
        </Stack>
      ) : null}
    </Stack>
  )
}

export default ClientForm