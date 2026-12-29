import { useState } from 'react'
import { useTranslation } from 'react-i18next'
import { Badge, Button, Group, Paper, Stack, Table, Text, TextInput } from '@mantine/core'
import {
  openapiAdminAddDomain,
  openapiAdminAllDomains,
  openapiAdminDeleteDomain,
  openapiAdminDomainChallenge,
  openapiAdminDomainVerify,
} from '../../api'
import { envelope } from '../api'
import { ErrorAlert } from '../ErrorAlert'
import { useCrud } from '../common'

/** One listed domain: `verified: false` = pending DNS challenge, not routed. */
interface DomainRow {
  id: string
  verified: boolean
}

/** The DNS TXT record a pending domain must publish to be verified. */
interface ChallengeRecord {
  name: string
  kind: string
  value: string
}

interface AddDomainResponse {
  domain: string
  state: string
  challenge: ChallengeRecord | null
}

function DomainsTab() {
  const { t } = useTranslation()
  const { items: domains, error, busy, run, load, setError } = useCrud<DomainRow>((query) =>
    openapiAdminAllDomains({ query }),
  )
  const [tenant, setTenant] = useState('')
  const [domain, setDomain] = useState('')
  // The open challenge panel: which domain's record to publish + the record.
  const [challengeFor, setChallengeFor] = useState<string | null>(null)
  const [challenge, setChallenge] = useState<ChallengeRecord | null>(null)
  const [copied, setCopied] = useState(false)

  const create = async () => {
    if (!tenant.trim() || !domain.trim()) return
    const { ok, data } = await run(() =>
      openapiAdminAddDomain({ body: { tenant: tenant.trim(), domain: domain.trim() } }),
    )
    if (!ok) return
    setDomain('')
    void load()
    // A subdomain of a verified domain is live immediately; anything else
    // comes back pending with the TXT record to publish.
    const res = envelope<AddDomainResponse>(data).data
    if (res?.challenge) {
      setChallengeFor(res.domain)
      setChallenge(res.challenge)
    } else {
      setChallengeFor(null)
      setChallenge(null)
    }
  }

  /** Show (or re-show) a pending domain's challenge record. */
  const showRecord = async (d: string) => {
    const { ok, data } = await run(() => openapiAdminDomainChallenge({ body: { domain: d } }))
    if (!ok) return
    setChallengeFor(d)
    setChallenge(envelope<ChallengeRecord>(data).data ?? null)
  }

  /** Check the published TXT record; on a match the domain goes live. */
  const verify = async (d: string) => {
    const { ok } = await run(() => openapiAdminDomainVerify({ body: { domain: d } }))
    if (!ok) return
    setChallengeFor(null)
    setChallenge(null)
    void load()
  }

  const copyValue = async () => {
    if (!challenge) return
    await navigator.clipboard.writeText(challenge.value)
    setCopied(true)
    setTimeout(() => setCopied(false), 1500)
  }

  const remove = async (d: string) => {
    if (!window.confirm(t('admin.domains.removeConfirm', { domain: d }))) return
    if (!tenant.trim()) {
      setError(t('admin.domains.enterTenantError'))
      return
    }
    const { ok } = await run(() =>
      openapiAdminDeleteDomain({ body: { tenant: tenant.trim(), domain: d } }),
    )
    if (!ok) return
    if (challengeFor === d) {
      setChallengeFor(null)
      setChallenge(null)
    }
    void load()
  }

  return (
    <Stack gap="md">
      <ErrorAlert error={error} />
      <Group>
        <TextInput
          label={t('admin.domains.tenant')}
          placeholder={t('admin.domains.tenantPlaceholder')}
          value={tenant}
          onChange={(e) => setTenant(e.currentTarget.value)}
          disabled={busy}
        />
        <TextInput
          label={t('admin.domains.newDomain')}
          placeholder={t('admin.domains.domainPlaceholder')}
          value={domain}
          onChange={(e) => setDomain(e.currentTarget.value)}
          disabled={busy}
        />
        <Button onClick={create} loading={busy} mt="lg">
          {t('admin.common.create')}
        </Button>
      </Group>
      <Text size="sm" c="dim">
        {t('admin.domains.subtitle')}
      </Text>
      {challenge && challengeFor && (
        <Paper withBorder p="md">
          <Stack gap="xs">
            <Text fw={600}>
              {t('admin.domains.challengeTitle', { domain: challengeFor })}
            </Text>
            <Text size="sm" c="dim">
              {t('admin.domains.challengeHelp', { kind: challenge.kind })}
            </Text>
            <Group grow>
              <TextInput label={t('admin.domains.kindName', { kind: challenge.kind })} value={challenge.name} readOnly />
              <TextInput label={t('admin.domains.kindValue', { kind: challenge.kind })} value={challenge.value} readOnly />
            </Group>
            <Group>
              <Button size="xs" variant="default" onClick={copyValue}>
                {copied ? t('admin.domains.copied') : t('admin.domains.copyValue')}
              </Button>
              <Button size="xs" onClick={() => verify(challengeFor)} loading={busy}>
                {t('admin.domains.verifyNow')}
              </Button>
              <Button
                size="xs"
                variant="subtle"
                onClick={() => {
                  setChallengeFor(null)
                  setChallenge(null)
                }}
              >
                {t('admin.common.close')}
              </Button>
            </Group>
          </Stack>
        </Paper>
      )}
      <Table>
        <Table.Thead>
          <Table.Tr>
            <Table.Th>{t('admin.domains.domain')}</Table.Th>
            <Table.Th>{t('admin.domains.state')}</Table.Th>
            <Table.Th>{t('admin.common.actions')}</Table.Th>
          </Table.Tr>
        </Table.Thead>
        <Table.Tbody>
          {domains.map((d) => (
            <Table.Tr key={d.id}>
              <Table.Td>{d.id}</Table.Td>
              <Table.Td>
                {d.verified ? (
                  <Badge color="green">{t('admin.domains.verified')}</Badge>
                ) : (
                  <Badge color="yellow">{t('admin.domains.pending')}</Badge>
                )}
              </Table.Td>
              <Table.Td>
                <Group gap="xs">
                  {!d.verified && (
                    <>
                      <Button size="xs" variant="default" disabled={busy} onClick={() => showRecord(d.id)}>
                        {t('admin.domains.record')}
                      </Button>
                      <Button size="xs" disabled={busy} onClick={() => verify(d.id)}>
                        {t('admin.domains.verify')}
                      </Button>
                    </>
                  )}
                  <Button size="xs" color="red" variant="default" disabled={busy} onClick={() => remove(d.id)}>
                    {t('admin.common.delete')}
                  </Button>
                </Group>
              </Table.Td>
            </Table.Tr>
          ))}
        </Table.Tbody>
      </Table>
    </Stack>
  )
}

export default DomainsTab