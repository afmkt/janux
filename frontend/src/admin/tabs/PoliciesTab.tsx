import { useCallback, useEffect, useRef, useState } from 'react'
import { useTranslation } from 'react-i18next'
import {
  Badge,
  Button,
  Checkbox,
  Code,
  Group,
  Select,
  Stack,
  Table,
  Text,
  TextInput,
} from '@mantine/core'
import {
  openapiPolicyAddPolicy,
  openapiPolicyAllPolicies,
  openapiPolicyDeletePolicy,
  openapiPolicySnippet,
  openapiRoleAllRoles,
  type OpenapiDbHttpMethod,
  type OpenapiPolicyResolverSourceResolver,
  type OpenapiPolicyResolverTargetResolver,
} from '../../api'
import { envelope, fetchAllPages, sessionExpired } from '../api'
import { ErrorAlert } from '../ErrorAlert'
import { useApi, useMount, type RoleRow } from '../common'

interface PolicyRow {
  id?: string | null
  resource: string
  domain: string
  role: string
  action?: OpenapiDbHttpMethod | null
  source: OpenapiPolicyResolverSourceResolver
  target: OpenapiPolicyResolverTargetResolver
  mfa: boolean
  allowed: boolean
}

function PoliciesTab() {
  const { t } = useTranslation()
  const { busy, error, run, setError } = useApi()
  const [policies, setPolicies] = useState<PolicyRow[]>([])
  const [roleNames, setRoleNames] = useState<string[]>([])
  const [resource, setResource] = useState('')
  const [role, setRole] = useState<string | null>(null)
  const [action, setAction] = useState<string | null>(null)
  const [source, setSource] = useState<OpenapiPolicyResolverSourceResolver>('Nothing')
  const [target, setTarget] = useState('"Nothing"')
  const [mfa, setMfa] = useState(false)
  // G-163: deny policies are first-class server-side (a deny outranks
  // every allow) — the UI could neither create nor see them before.
  const [allowed, setAllowed] = useState(true)

  // Live janux.toml snippet for the form being typed: rendered server-side
  // from the seeder's own PolicyDTO, so it can never drift from the [seed]
  // schema. Debounced 300 ms; stale responses are dropped via the request
  // counter. Failures stay silent — Create surfaces real errors.
  const [snippet, setSnippet] = useState<string | null>(null)
  const [snippetCopied, setSnippetCopied] = useState(false)
  const snippetReq = useRef(0)

  // Policies and the role dropdown load in parallel; a 403/401 on either
  // still routes through the shared handlers below.
  const load = useCallback(async () => {
    setError(null)
    const [pol, rol] = await Promise.all([
      fetchAllPages<PolicyRow>((query) => openapiPolicyAllPolicies({ query })),
      fetchAllPages<RoleRow>((query) => openapiRoleAllRoles({ query })),
    ])
    if (pol.unauthorized || rol.unauthorized) return sessionExpired()
    if (pol.errorText) return setError(pol.errorText)
    setPolicies(pol.items)
    if (!rol.errorText) {
      setRoleNames(rol.items.map((r) => r.name))
    }
  }, [setError])

  useMount(load)

  const create = async () => {
    if (!resource.trim() || !role) return
    let parsedTarget: OpenapiPolicyResolverTargetResolver
    try {
      parsedTarget = JSON.parse(target) as OpenapiPolicyResolverTargetResolver
    } catch {
      setError(t('admin.policies.invalidTarget'))
      return
    }
    const { ok } = await run(() =>
      openapiPolicyAddPolicy({
        body: {
          resource: resource.trim(),
          domain: '',
          role,
          action: (action ?? null) as OpenapiDbHttpMethod | null,
          source,
          target: parsedTarget,
          mfa,
          allowed,
        },
      }),
    )
    if (!ok) return
    setResource('')
    void load()
  }

  // Render-scope gate: while the JSON target box is unparseable (or no role
  // is picked) the box is hidden rather than synchronously cleared inside the
  // effect — Create fails on the same conditions anyway.
  const targetValid = (() => {
    try {
      JSON.parse(target)
      return true
    } catch {
      return false
    }
  })()

  useEffect(() => {
    if (!role) return
    let parsedTarget: OpenapiPolicyResolverTargetResolver
    try {
      parsedTarget = JSON.parse(target) as OpenapiPolicyResolverTargetResolver
    } catch {
      return
    }
    const id = ++snippetReq.current
    const timer = window.setTimeout(async () => {
      const { data, response } = await openapiPolicySnippet({
        body: {
          resource: resource.trim(),
          domain: '',
          role,
          action: (action ?? null) as OpenapiDbHttpMethod | null,
          source,
          target: parsedTarget,
          mfa,
          allowed,
        },
      })
      if (id !== snippetReq.current || !response?.ok) return
      setSnippet(envelope<string>(data).data ?? null)
    }, 300)
    return () => window.clearTimeout(timer)
  }, [resource, role, action, source, target, mfa, allowed])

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

  const remove = async (p: PolicyRow) => {
    // G-156: destructive admin actions confirm first.
    if (!window.confirm(t('admin.policies.deleteConfirm', { resource: p.resource, role: p.role }))) return
    const { ok } = await run(() =>
      openapiPolicyDeletePolicy({
        body: { resource: p.resource, action: p.action ?? null, role: p.role },
      }),
    )
    if (!ok) return
    void load()
  }

  return (
    <Stack gap="md">
      <ErrorAlert error={error} />
      <Group align="flex-end">
        <TextInput
          label={t('admin.policies.resource')}
          placeholder="/api/v1/..."
          value={resource}
          onChange={(e) => setResource(e.currentTarget.value)}
          disabled={busy}
        />
        <Select
          label={t('admin.policies.role')}
          data={roleNames}
          value={role}
          onChange={setRole}
          disabled={busy}
          searchable
        />
        <Select
          label={t('admin.policies.method')}
          data={[
            'GET',
            'HEAD',
            'POST',
            'PUT',
            'DELETE',
            'CONNECT',
            'OPTIONS',
            'TRACE',
            'PATCH',
          ]}
          value={action}
          onChange={setAction}
          disabled={busy}
          clearable
          searchable
          placeholder={t('admin.policies.methodAll')}
        />
        <Select
          label={t('admin.policies.source')}
          data={['Nothing', 'User', 'Domain', 'Role']}
          value={source}
          onChange={(v) => setSource((v ?? 'Nothing') as OpenapiPolicyResolverSourceResolver)}
          disabled={busy}
        />
        <TextInput
          label={t('admin.policies.targetJson')}
          placeholder='"Nothing"'
          value={target}
          onChange={(e) => setTarget(e.currentTarget.value)}
          disabled={busy}
        />
        <Checkbox
          label="MFA"
          checked={mfa}
          onChange={(e) => setMfa(e.currentTarget.checked)}
          disabled={busy}
        />
        <Select
          label={t('admin.policies.effect')}
          data={[
            { value: 'allow', label: t('admin.policies.allow') },
            { value: 'deny', label: t('admin.policies.deny') },
          ]}
          value={allowed ? 'allow' : 'deny'}
          onChange={(v) => setAllowed(v !== 'deny')}
          disabled={busy}
          allowDeselect={false}
        />
        <Button onClick={create} loading={busy}>
          {t('admin.common.create')}
        </Button>
      </Group>
      {snippet && role && targetValid ? (
        <Stack gap="xs">
          <Group justify="space-between">
            <Text size="xs" c="dimmed">
              {t('admin.policies.snippetDescription')}
            </Text>
            <Button size="xs" variant="subtle" onClick={copySnippet}>
              {snippetCopied ? t('admin.policies.copied') : t('admin.policies.copy')}
            </Button>
          </Group>
          <Code block>{snippet}</Code>
        </Stack>
      ) : null}
      <Table>
        <Table.Thead>
          <Table.Tr>
            <Table.Th>{t('admin.policies.resource')}</Table.Th>
            <Table.Th>{t('admin.policies.role')}</Table.Th>
            <Table.Th>{t('admin.policies.method')}</Table.Th>
            <Table.Th>{t('admin.policies.source')}</Table.Th>
            <Table.Th>MFA</Table.Th>
            <Table.Th>{t('admin.policies.effect')}</Table.Th>
            <Table.Th>{t('admin.common.actions')}</Table.Th>
          </Table.Tr>
        </Table.Thead>
        <Table.Tbody>
          {policies.map((p, i) => (
            <Table.Tr key={p.id ?? `${p.resource}-${p.role}-${i}`}>
              <Table.Td>{p.resource}</Table.Td>
              <Table.Td>{p.role}</Table.Td>
              <Table.Td>{p.action ?? t('admin.policies.methodAll')}</Table.Td>
              <Table.Td>{p.source}</Table.Td>
              <Table.Td>{p.mfa ? t('admin.policies.mfaYes') : ''}</Table.Td>
              <Table.Td>
                <Badge color={p.allowed ? 'green' : 'red'} variant="light">
                  {p.allowed ? t('admin.policies.allow') : t('admin.policies.deny')}
                </Badge>
              </Table.Td>
              <Table.Td>
                <Button size="xs" color="red" variant="default" disabled={busy} onClick={() => remove(p)}>
                  {t('admin.common.delete')}
                </Button>
              </Table.Td>
            </Table.Tr>
          ))}
        </Table.Tbody>
      </Table>
    </Stack>
  )
}

export default PoliciesTab
