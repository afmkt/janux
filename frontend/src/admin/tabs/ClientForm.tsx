import { useEffect, useRef, useState } from 'react'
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
// client's auth method is fixed to "none" and needs no secret at all.
const AUTH_METHOD_OPTIONS = [
  {
    value: 'client_secret_post',
    label: 'client_secret_post — secret in request body',
  },
  {
    value: 'client_secret_basic',
    label: 'client_secret_basic — secret in Basic header (usual choice)',
  },
]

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
    const t = window.setTimeout(async () => {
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
    return () => window.clearTimeout(t)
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
      <Title order={4}>Create OAuth2 client</Title>
      <Text size="sm" c="dimmed">
        Start with the client TYPE — it decides whether a secret exists at all and which grants
        are possible. Every field below follows from that choice, and its help text says what
        changes.
      </Text>

      <SegmentedControl
        value={clientType}
        onChange={switchType}
        disabled={busy}
        data={[
          { value: 'public', label: 'Public client (no secret)' },
          { value: 'confidential', label: 'Confidential client (secret)' },
        ]}
      />

      {publicClient ? (
        <Alert color="blue" variant="light">
          <b>Public client</b> — SPAs, mobile, desktop and CLI apps that cannot keep a secret.
          No secret exists: /token accepts only the client_id, and PKCE (S256 — the only method
          Janux advertises) protects the flow instead. Machine grants (client_credentials) are
          impossible; user-facing flows (authorization_code, refresh_token, device_code) work.
        </Alert>
      ) : (
        <Alert color="grape" variant="light">
          <b>Confidential client</b> — server-side apps that can keep a secret. The secret
          authenticates the app at /token (delivery method below); Janux stores only its Argon2id
          hash, so it can never be shown again. With the scim scope, the client_credentials grant
          adds machine-to-machine access (SCIM provisioning / automation).
        </Alert>
      )}

      <div>
        <TextInput
          label="Client ID"
          value={clientId}
          onChange={(e) => setClientId(e.currentTarget.value)}
          disabled={busy}
        />
        <Group gap="xs" mt={4} wrap="wrap">
          <Button size="xs" variant="default" onClick={regenerate} disabled={busy}>
            Regenerate ID{publicClient ? '' : ' & secret'}
          </Button>
          <FieldHelp>
            An opaque unique identifier for this client (RFC 6749 §2). The app presents it at
            /authorize and /token. Pre-filled with a random value — regenerate or replace it;
            it must be unique across clients.
          </FieldHelp>
        </Group>
      </div>

      {publicClient ? null : (
        <div>
          <PasswordInput
            label="Secret"
            value={secret}
            onChange={(e) => setSecret(e.currentTarget.value)}
            disabled={busy}
          />
          <FieldHelp>
            The client&rsquo;s password, sent at /token by confidential clients. Janux stores
            only an Argon2id hash, so it can never be shown or recovered — copy it from the
            confirmation.
          </FieldHelp>
        </div>
      )}

      <div>
        <TextInput
          label="Client name (optional)"
          value={clientName}
          onChange={(e) => setClientName(e.currentTarget.value)}
          disabled={busy}
        />
        <FieldHelp>
          A human-readable label for this client (RFC 7591 client_name), stored with its
          metadata. Up to 200 characters.
        </FieldHelp>
      </div>

      <div>
        <TextInput
          label="Redirect URIs (space-separated)"
          value={redirectUris}
          onChange={(e) => setRedirectUris(e.currentTarget.value)}
          disabled={busy}
        />
        <FieldHelp>
          Where /authorize returns the authorization code after the user approves; the app
          must redirect to one of these exact URIs. https is required (plain http is allowed
          only for loopback native apps) and fragments are not permitted.
        </FieldHelp>
      </div>

      <div>
        <MultiSelect
          label="Grant types"
          data={grantOptions}
          value={grantTypes}
          onChange={(v) => setGrantTypes(v ?? [])}
          clearable
          placeholder="Select grant types"
          disabled={busy}
        />
        <Stack gap={2} mt={4}>
          <Text size="xs" c="dimmed">
            <b>authorization_code</b> — users sign in through Janux; the app redirects to
            /authorize and receives a code. The standard web/app login flow.
          </Text>
          <Text size="xs" c="dimmed">
            <b>refresh_token</b> — lets the app obtain a fresh access token when one expires;
            pair it with authorization_code.
          </Text>
          {publicClient ? null : (
            <Text size="xs" c="dimmed">
              <b>client_credentials</b> — machine-to-machine access with no user; requires a
              confidential client and the scim scope (SCIM provisioning / automation).
            </Text>
          )}
          {publicClient ? (
            <Text size="xs" c="dimmed">
              <b>client_credentials</b> — unavailable for public clients: there is no secret to
              authenticate a machine flow with, and the token endpoint refuses it.
            </Text>
          ) : null}
          <Text size="xs" c="dimmed">
            <b>device_code</b> — devices without a good browser (TV, CLI); the user enters a
            code on the device-login page.
          </Text>
        </Stack>
      </div>

      {publicClient ? (
        <div>
          <Text size="sm">
            Token endpoint auth: <b>none</b> (fixed for public clients)
          </Text>
          <FieldHelp>
            /token takes no secret for public clients — the client_id alone identifies the app,
            and PKCE (S256) proves the caller is the app that started the flow.
          </FieldHelp>
        </div>
      ) : (
        <div>
          <Select
            label="Secret delivery at /token"
            data={AUTH_METHOD_OPTIONS}
            value={authMethod}
            onChange={(v) => setAuthMethod(v ?? 'client_secret_basic')}
            disabled={busy}
          />
          <Stack gap={2} mt={4}>
            <Text size="xs" c="dimmed">
              <b>client_secret_post</b> — the app sends client_id and secret in the request body.
            </Text>
            <Text size="xs" c="dimmed">
              <b>client_secret_basic</b> — the app sends them in the Authorization: Basic header
              (the usual choice for confidential clients).
            </Text>
          </Stack>
        </div>
      )}

      <div>
        <TagsInput
          label="Default scopes"
          value={scopes}
          onChange={setScopes}
          data={scopeOptions}
          clearable
          placeholder="Add a scope"
          disabled={busy}
        />
        <FieldHelp>
          Scopes requested when the app does not specify any. openid, email and profile
          describe the user&rsquo;s identity; scim is a machine scope used by
          client_credentials{publicClient ? ' — unavailable for public clients' : ''}.
        </FieldHelp>
      </div>

      <div>
        <TextInput
          label="Back-channel logout URI (https, optional)"
          value={backchannelLogoutUri}
          onChange={(e) => setBackchannelLogoutUri(e.currentTarget.value)}
          disabled={busy}
        />
        <FieldHelp>
          Where Janux posts a signed logout token when the user signs out, so this client can
          end its own session (Back-Channel Logout). Must be https.
        </FieldHelp>
      </div>

      <div>
        <TextInput
          label="Post-logout redirect URIs (space-separated, optional)"
          value={postLogoutRedirectUris}
          onChange={(e) => setPostLogoutRedirectUris(e.currentTarget.value)}
          disabled={busy}
        />
        <FieldHelp>
          Where the user&rsquo;s browser is sent after a logout (RP-Initiated Logout).
        </FieldHelp>
      </div>

      <Group>
        <Button onClick={submit} loading={busy} disabled={!canSubmit}>
          Create {publicClient ? 'public' : 'confidential'} client
        </Button>
        <Button variant="default" onClick={onCancel} disabled={busy}>
          Cancel
        </Button>
      </Group>
      {snippet && canSubmit ? (
        <Stack gap="xs">
          <Group justify="space-between">
            <Text size="xs" c="dimmed">
              janux.toml seed snippet — add it inside the [seed] table of your config to
              persist this client across restarts
            </Text>
            <Button size="xs" variant="subtle" onClick={copySnippet}>
              {snippetCopied ? 'Copied' : 'Copy'}
            </Button>
          </Group>
          <Code block>{snippet}</Code>
        </Stack>
      ) : null}
    </Stack>
  )
}

export default ClientForm