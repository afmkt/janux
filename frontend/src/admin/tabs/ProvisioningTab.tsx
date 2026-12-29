import { useCallback, useState } from 'react'
import { useTranslation } from 'react-i18next'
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
  const { t } = useTranslation()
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
    flash(t('admin.provisioning.createdFlash'))
    void load()
  }

  const toggle = async (id: string, enabled: boolean) => {
    const { ok } = await run(() =>
      openapiProvisionSetTargetEnabled({ body: { id, enabled } }),
    )
    if (!ok) return
    if (enabled) flash(t('admin.provisioning.enabledFlash'))
    void load()
  }

  const test = async (id: string) => {
    const { ok } = await run(() => openapiProvisionTestTarget({ body: { id } }))
    if (ok) flash(t('admin.provisioning.testOkFlash'))
    void load()
  }

  const sync = async (id: string) => {
    const { ok } = await run(() =>
      openapiProvisionSyncProvisioning({ body: { id } }),
    )
    if (ok) flash(t('admin.provisioning.syncFlash'))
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
    flash(t('admin.provisioning.rotatedFlash'))
    void load()
  }

  const remove = async (id: string, name: string) => {
    if (
      !window.confirm(
        t('admin.provisioning.deleteConfirm', { name }),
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
        {t('admin.provisioning.introDescription')}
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
            {t('admin.provisioning.addTitle')}
          </Text>
          <Group align="flex-end">
            <TextInput
              label={t('admin.common.name')}
              placeholder={t('admin.provisioning.targetLabelPlaceholder')}
              value={name}
              onChange={(e) => setName(e.currentTarget.value)}
              className="field-grow-180"
              disabled={busy}
            />
            <TextInput
              label={t('admin.provisioning.baseUrlLabel')}
              placeholder="https://api.example.com/scim/v2"
              description={t('admin.provisioning.baseUrlDescription')}
              value={baseUrl}
              onChange={(e) => setBaseUrl(e.currentTarget.value)}
              className="field-grow-180"
              disabled={busy}
            />
            <PasswordInput
              label={t('admin.provisioning.bearerTokenLabel')}
              description={t('admin.provisioning.bearerTokenDescription')}
              value={secret}
              onChange={(e) => setSecret(e.currentTarget.value)}
              className="field-grow-180"
              disabled={busy}
            />
            <Button onClick={create} loading={busy} disabled={busy || name.trim() === '' || baseUrl.trim() === '' || secret.trim() === ''}>
              {t('admin.common.create')}
            </Button>
          </Group>
        </Stack>
      </Paper>
      <Table>
        <Table.Thead>
          <Table.Tr>
            <Table.Th>{t('admin.provisioning.targetColumn')}</Table.Th>
            <Table.Th>{t('admin.provisioning.stateColumn')}</Table.Th>
            <Table.Th>{t('admin.provisioning.queueColumn')}</Table.Th>
            <Table.Th>{t('admin.provisioning.bindingsColumn')}</Table.Th>
            <Table.Th>{t('admin.provisioning.lastSyncColumn')}</Table.Th>
            <Table.Th>{t('admin.common.actions')}</Table.Th>
          </Table.Tr>
        </Table.Thead>
        <Table.Tbody>
          {statuses.map((s) => (
            <Table.Tr key={s.id}>
              <Table.Td>
                <Text size="sm">{s.name}</Text>
                <Text size="xs" c="dimmed">
                  {s.base_url}
                </Text>
              </Table.Td>
              <Table.Td>
                <Group gap="xs" wrap="wrap">
                  <Switch
                    size="xs"
                    checked={s.enabled}
                    disabled={busy}
                    onChange={(e) => void toggle(s.id, e.currentTarget.checked)}
                    aria-label={t('admin.provisioning.enableTarget', { name: s.name })}
                  />
                  {s.paused ? (
                    <Badge size="sm" color="red">
                      {t('admin.provisioning.paused')}
                    </Badge>
                  ) : null}
                  {s.last_error ? (
                    <Text size="xs" c="red" maw={220}>
                      {s.last_error}
                    </Text>
                  ) : null}
                </Group>
              </Table.Td>
              <Table.Td>
                <Text size="sm">{t('admin.provisioning.pendingEvents', { n: s.pending_events })}</Text>
                {s.failed_events > 0 ? (
                  <Badge size="sm" color="orange">
                    {t('admin.provisioning.failingEvents', { n: s.failed_events })}
                  </Badge>
                ) : null}
              </Table.Td>
              <Table.Td>
                <Text size="sm">{s.bindings}</Text>
              </Table.Td>
              <Table.Td>
                <Text size="xs" c="dimmed">
                  {s.last_sync_at
                    ? new Date(s.last_sync_at).toLocaleString()
                    : '—'}
                </Text>
              </Table.Td>
              <Table.Td>
                {rotatingId === s.id ? (
                  <Group gap="xs" wrap="wrap">
                    <PasswordInput
                      placeholder={t('admin.provisioning.newTokenPlaceholder')}
                      aria-label={t('admin.provisioning.newTokenFor', { name: s.name })}
                      value={rotatingSecret}
                      onChange={(e) => setRotatingSecret(e.currentTarget.value)}
                      style={{ width: 220 }}
                      disabled={busy}
                    />
                    <Button
                      size="xs"
                      loading={busy}
                      disabled={busy || rotatingSecret.trim() === ''}
                      onClick={() => void rotate(s.id)}
                    >
                      {t('admin.common.save')}
                    </Button>
                    <Button
                      size="xs"
                      variant="subtle"
                      disabled={busy}
                      onClick={cancelRotate}
                    >
                      {t('admin.common.cancel')}
                    </Button>
                  </Group>
                ) : (
                  <Group gap="xs">
                    <Button
                      size="xs"
                      variant="default"
                      disabled={busy}
                      onClick={() => void test(s.id)}
                    >
                      {t('admin.provisioning.test')}
                    </Button>
                    <Button
                      size="xs"
                      variant="default"
                      disabled={busy}
                      onClick={() => void sync(s.id)}
                    >
                      {t('admin.provisioning.sync')}
                    </Button>
                    <Button
                      size="xs"
                      variant="default"
                      disabled={busy}
                      onClick={() => startRotate(s.id)}
                    >
                      {t('admin.provisioning.rotate')}
                    </Button>
                    <Button
                      size="xs"
                      color="red"
                      variant="default"
                      disabled={busy}
                      onClick={() => void remove(s.id, s.name)}
                    >
                      {t('admin.common.delete')}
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