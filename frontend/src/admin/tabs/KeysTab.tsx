import { useState } from 'react'
import { useTranslation } from 'react-i18next'
import { Button, Group, Select, Stack, Table, TextInput } from '@mantine/core'
import {
  openapiKeyAddKey,
  openapiKeyAllKeys,
  openapiKeyDeleteKey,
  openapiKeyJwks,
  openapiKeyRetireKey,
  openapiAdminAllDomains,
} from '../../api'
import { envelope } from '../api'
import { ErrorAlert } from '../ErrorAlert'
import { useCrud } from '../common'

interface KeyRow {
  domain: string
  name: string
  public: string
  retired: boolean
}

interface JwkSet {
  keys: unknown[]
}

/** One row of `domain/list` — the endpoint returns `{ id, verified }`
 *  objects (the Domains tab renders the same shape), not bare strings. */
interface DomainRow {
  id: string
  verified: boolean
}

function KeysTab() {
  const { t } = useTranslation()
  const { items: keys, error, busy, run, load, setError } = useCrud<KeyRow>((query) =>
    openapiKeyAllKeys({ query }),
      )
  // The Domain field offers the tenant's own domain names — the same
  // tenant-scoped list the Domains tab manages — instead of free text, so a
  // key can only be issued for a domain the tenant actually owns. The list
  // rows are `{ id, verified }` objects; Mantine's <Select> requires options
  // with a `value` property (passing the raw rows throws and blanks the page),
  // so reduce them to their ids here.
  const { items: domains, busy: domainsBusy } = useCrud<DomainRow>((query) =>
    openapiAdminAllDomains({ query }),
      )
  const [domain, setDomain] = useState<string | null>(null)
  const [name, setName] = useState('')
  // The row whose public key was copied most recently; the button label
  // flashes "Copied" for a moment (same pattern as the credential copies).
  const [copied, setCopied] = useState<string | null>(null)

  const create = async () => {
    if (!domain || !name.trim()) return
    const { ok } = await run(() =>
      openapiKeyAddKey({ body: { domain, name: name.trim() } }),
        )
    if (!ok) return
    setName('')
    void load()
        }

  const retire = async (keyName: string) => {
    const { ok } = await run(() => openapiKeyRetireKey({ body: { name: keyName } }))
    if (!ok) return
    void load()
        }

  const remove = async (keyName: string) => {
    if (!window.confirm(t('admin.keys.confirmDelete', { name: keyName }))) return
    const { ok } = await run(() => openapiKeyDeleteKey({ body: { name: keyName } }))
    if (!ok) return
    void load()
        }

  // Copy the key's public PEM to the clipboard. The async clipboard API needs
  // a secure context (https or localhost); a blocked copy surfaces as an
  // error instead of failing silently.
  const copyPublicKey = async (keyName: string, pem: string) => {
    try {
      await navigator.clipboard.writeText(pem)
      setCopied(keyName)
      window.setTimeout(() => setCopied(null), 1500)
    } catch {
      setError(t('admin.keys.copyBlocked'))
    }
  }

  // Download the tenant's JWKS (all its keys, retired included) as jwks.json.
  // The server scopes the set to the authenticated tenant; the file is built
  // from the SDK response so the console needs no separate raw download route.
  const downloadJwks = async () => {
    const { ok, data } = await run(() => openapiKeyJwks())
    if (!ok) return
    const jwks = envelope<JwkSet>(data).data
    if (!jwks) {
      setError(t('admin.keys.downloadError'))
      return
    }
    const blob = new Blob([`${JSON.stringify(jwks, null, 2)}\n`], {
      type: 'application/json',
    })
    const url = URL.createObjectURL(blob)
    const link = document.createElement('a')
    link.href = url
    link.download = 'jwks.json'
    document.body.appendChild(link)
    link.click()
    link.remove()
    window.setTimeout(() => URL.revokeObjectURL(url), 1000)
  }

  return (
         <Stack gap="md">
           <ErrorAlert error={error} />
           <Group>
             <Select
              label={t('admin.keys.domain')}
              placeholder={t('admin.keys.selectDomainPlaceholder')}
              data={domains.map((d) => d.id)}
              value={domain}
              onChange={setDomain}
              disabled={busy || domainsBusy}
              searchable
              className="field-grow-180"
               />
             <TextInput
              label={t('admin.keys.keyNameLabel')}
              value={name}
              onChange={(e) => setName(e.currentTarget.value)}
              disabled={busy}
               />
             <Button onClick={create} loading={busy} disabled={!domain} mt="lg">
              {t('admin.common.create')}
             </Button>
             <Button
              variant="default"
              onClick={() => void downloadJwks()}
              disabled={busy}
              mt="lg"
             >
              {t('admin.keys.downloadJwks')}
             </Button>
           </Group>
           <Table>
             <Table.Thead>
               <Table.Tr>
                 <Table.Th>{t('admin.common.name')}</Table.Th>
                 <Table.Th>{t('admin.keys.domain')}</Table.Th>
                 <Table.Th>{t('admin.common.status')}</Table.Th>
                 <Table.Th>{t('admin.common.actions')}</Table.Th>
               </Table.Tr>
             </Table.Thead>
             <Table.Tbody>
               {keys.map((k) => (
                 <Table.Tr key={`${k.domain}-${k.name}`}>
                   <Table.Td>{k.name}</Table.Td>
                   <Table.Td>{k.domain}</Table.Td>
                   <Table.Td>{k.retired ? t('admin.keys.retired') : t('admin.keys.signing')}</Table.Td>
                   <Table.Td>
                     <Group gap="xs">
                       <Button
                        size="xs"
                        variant="default"
                        onClick={() => copyPublicKey(k.name, k.public)}
                       >
                        {copied === k.name ? t('admin.keys.copied') : t('admin.keys.copyPublicKey')}
                       </Button>
                       {/* G-97 lifecycle: retire stops signing but keeps verifying
                          outstanding tokens; only a retired key can be deleted. */}
                       {k.retired ? (
                         <Button size="xs" color="red" variant="default" disabled={busy} onClick={() => remove(k.name)}>
                          {t('admin.common.delete')}
                         </Button>
                          ) : (
                         <Button size="xs" color="orange" variant="default" disabled={busy} onClick={() => retire(k.name)}>
                          {t('admin.keys.retire')}
                         </Button>
                          )}
                     </Group>
                   </Table.Td>
                 </Table.Tr>
               ))}
             </Table.Tbody>
           </Table>
          </Stack>
        )
}

export default KeysTab