import { useCallback, useState } from 'react'
import {
  Badge,
  Button,
  Group,
  Paper,
  PasswordInput,
  Stack,
  Switch,
  Table,
  Text,
  TextInput,
} from '@mantine/core'
import {
  openapiProvisionCreateTarget,
  openapiProvisionDeleteTarget,
  openapiProvisionProvisioningStatus,
  openapiProvisionSetTargetEnabled,
  openapiProvisionSyncProvisioning,
  openapiProvisionTestTarget,
  openapiProvisionUpdateTargetSecret,
  type OpenapiProvisionScimTargetStatus,
} from '../../api'
import { envelope } from '../api'
import { ErrorAlert } from '../ErrorAlert'
import { useApi, useMount } from '../common'

// Outbound SCIM provisioning (provision.rs): janux as the SOURCE — user
// lifecycle changes are pushed to these targets through the transactional
// outbox. The lifecycle per target is deliberate: create (disabled) → Test
// → Enable (which backfills every user). The secret is write-only — the
// server never returns it, so the form clears on success.
function ProvisioningTab() {
  const { busy, error, run } = useApi()
  const [statuses, setStatuses] = useState<OpenapiProvisionScimTargetStatus[]>([])
  const [notice, setNotice] = useState<string | null>(null)

  // Create form
  const [name, setName] = useState('')
  const [baseUrl, setBaseUrl] = useState('')
  const [secret, setSecret] = useState('')

  const load = useCallback(async () => {
    const { data, response } = await openapiProvisionProvisioningStatus()
    if (!response?.ok) return
    setStatuses(envelope<OpenapiProvisionScimTargetStatus[]>(data).data ?? [])
  }, [])
  useMount(load)

  const flash = (msg: string) => {
    setNotice(msg)
    window.setTimeout(() => setNotice(null), 2500)
  }

  const create = async () => {
    if (name.trim() === '' || baseUrl.trim() === '' || secret.trim() === '') return
    const { ok } = await run(() =>
      openapiProvisionCreateTarget({
        body: {
          name: name.trim(),
          base_url: baseUrl.trim(),
          auth_secret: secret,
        },
      }),
    )
    if (!ok) return
    setName('')
    setBaseUrl('')
    setSecret('')
    flash('Target created — test it, then enable to start syncing')
    void load()
  }

  const toggle = async (id: string, enabled: boolean) => {
    const { ok } = await run(() =>
      openapiProvisionSetTargetEnabled({ body: { id, enabled } }),
    )
    if (!ok) return
    if (enabled) flash('Enabled — backfill queued')
    void load()
  }

  const test = async (id: string) => {
    const { ok } = await run(() => openapiProvisionTestTarget({ body: { id } }))
    if (ok) flash('Target reachable (ServiceProviderConfig OK)')
    void load()
  }

  const sync = async (id: string) => {
    const { ok } = await run(() =>
      openapiProvisionSyncProvisioning({ body: { id } }),
    )
    if (ok) flash('Worker woken — retries are due now')
    void load()
  }

  // Token rotation: the row's action cell swaps to a secret input while
  // `rotatingId` matches. The server re-encrypts the new token, clears the
  // circuit breaker, and never echoes the value back.
  const [rotatingId, setRotatingId] = useState<string | null>(null)
  const [rotatingSecret, setRotatingSecret] = useState('')

  const startRotate = (id: string) => {
    setRotatingId(id)
    setRotatingSecret('')
  }

  const cancelRotate = () => {
    setRotatingId(null)
    setRotatingSecret('')
  }

  const rotate = async (id: string) => {
    if (rotatingSecret.trim() === '') return
    const { ok } = await run(() =>
      openapiProvisionUpdateTargetSecret({
        body: { id, auth_secret: rotatingSecret.trim() },
      }),
    )
    if (!ok) return
    cancelRotate()
    flash('Token rotated — circuit breaker cleared')
    void load()
  }

  const remove = async (id: string, name: string) => {
    if (
      !window.confirm(
        `Delete SCIM target "${name}"? Users already provisioned there are NOT deleted on the target side — removal stops future sync.`,
      )
    )
      return
    const { ok } = await run(() => openapiProvisionDeleteTarget({ body: { id } }))
    if (!ok) return
    void load()
  }

  return (
    <Stack gap="md">
      <Text size="sm" c="dimmed">
        Outbound SCIM provisioning — janux pushes user lifecycle changes to
        these targets through a transactional outbox. Per target: create
        (disabled) → Test → Enable; enabling backfills every user.
      </Text>
      <ErrorAlert error={error} />
      {notice ? (
        <Text size="sm" c="teal">
          {notice}
        </Text>
      ) : null}
      <Paper withBorder radius="sm" p="md">
        <Stack gap="sm">
          <Text size="sm" fw={600}>
            Add a provisioning target
          </Text>
          <Group align="flex-end">
            <TextInput
              label="Name"
              placeholder="Target label"
              value={name}
              onChange={(e) => setName(e.currentTarget.value)}
              className="field-grow-180"
              disabled={busy}
            />
            <TextInput
              label="Base URL"
              placeholder="https://api.example.com/scim/v2"
              description="janux appends /Users — a path is fine"
              value={baseUrl}
              onChange={(e) => setBaseUrl(e.currentTarget.value)}
              className="field-grow-180"
              disabled={busy}
            />
            <PasswordInput
              label="Bearer token"
              description="stored encrypted, never returned"
              value={secret}
              onChange={(e) => setSecret(e.currentTarget.value)}
              className="field-grow-180"
              disabled={busy}
            />
            <Button onClick={create} loading={busy} disabled={busy || name.trim() === '' || baseUrl.trim() === '' || secret.trim() === ''}>
              Create
            </Button>
          </Group>
        </Stack>
      </Paper>
      <Table>
        <Table.Thead>
          <Table.Tr>
            <Table.Th>Target</Table.Th>
            <Table.Th>State</Table.Th>
            <Table.Th>Queue</Table.Th>
            <Table.Th>Bindings</Table.Th>
            <Table.Th>Last sync</Table.Th>
            <Table.Th>Actions</Table.Th>
          </Table.Tr>
        </Table.Thead>
        <Table.Tbody>
          {statuses.map((t) => (
            <Table.Tr key={t.id}>
              <Table.Td>
                <Text size="sm">{t.name}</Text>
                <Text size="xs" c="dimmed">
                  {t.base_url}
                </Text>
              </Table.Td>
              <Table.Td>
                <Group gap="xs" wrap="wrap">
                  <Switch
                    size="xs"
                    checked={t.enabled}
                    disabled={busy}
                    onChange={(e) => void toggle(t.id, e.currentTarget.checked)}
                    aria-label={`Enable ${t.name}`}
                  />
                  {t.paused ? (
                    <Badge size="sm" color="red">
                      paused
                    </Badge>
                  ) : null}
                  {t.last_error ? (
                    <Text size="xs" c="red" maw={220}>
                      {t.last_error}
                    </Text>
                  ) : null}
                </Group>
              </Table.Td>
              <Table.Td>
                <Text size="sm">{t.pending_events} pending</Text>
                {t.failed_events > 0 ? (
                  <Badge size="sm" color="orange">
                    {t.failed_events} failing
                  </Badge>
                ) : null}
              </Table.Td>
              <Table.Td>
                <Text size="sm">{t.bindings}</Text>
              </Table.Td>
              <Table.Td>
                <Text size="xs" c="dimmed">
                  {t.last_sync_at
                    ? new Date(t.last_sync_at).toLocaleString()
                    : '—'}
                </Text>
              </Table.Td>
              <Table.Td>
                {rotatingId === t.id ? (
                  <Group gap="xs" wrap="wrap">
                    <PasswordInput
                      placeholder="New bearer token"
                      aria-label={`New bearer token for ${t.name}`}
                      value={rotatingSecret}
                      onChange={(e) => setRotatingSecret(e.currentTarget.value)}
                      style={{ width: 220 }}
                      disabled={busy}
                    />
                    <Button
                      size="xs"
                      loading={busy}
                      disabled={busy || rotatingSecret.trim() === ''}
                      onClick={() => void rotate(t.id)}
                    >
                      Save
                    </Button>
                    <Button
                      size="xs"
                      variant="subtle"
                      disabled={busy}
                      onClick={cancelRotate}
                    >
                      Cancel
                    </Button>
                  </Group>
                ) : (
                  <Group gap="xs">
                    <Button
                      size="xs"
                      variant="default"
                      disabled={busy}
                      onClick={() => void test(t.id)}
                    >
                      Test
                    </Button>
                    <Button
                      size="xs"
                      variant="default"
                      disabled={busy}
                      onClick={() => void sync(t.id)}
                    >
                      Sync
                    </Button>
                    <Button
                      size="xs"
                      variant="default"
                      disabled={busy}
                      onClick={() => startRotate(t.id)}
                    >
                      Rotate
                    </Button>
                    <Button
                      size="xs"
                      color="red"
                      variant="default"
                      disabled={busy}
                      onClick={() => void remove(t.id, t.name)}
                    >
                      Delete
                    </Button>
                  </Group>
                )}
              </Table.Td>
            </Table.Tr>
          ))}
        </Table.Tbody>
      </Table>
    </Stack>
  )
}

export default ProvisioningTab