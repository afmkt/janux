import { useState } from 'react'
import { Button, Group, Select, Stack, Table, TextInput } from '@mantine/core'
import {
  openapiKeyAddKey,
  openapiKeyAllKeys,
  openapiKeyDeleteKey,
  openapiKeyRetireKey,
  openapiAdminAllDomains,
} from '../../api'
import { ErrorAlert } from '../ErrorAlert'
import { useCrud } from '../common'

interface KeyRow {
  domain: string
  name: string
  public: string
  retired: boolean
}

function KeysTab() {
  const { items: keys, error, busy, run, load, setError } = useCrud<KeyRow>((query) =>
    openapiKeyAllKeys({ query }),
      )
  // The Domain field offers the tenant's own domain names — the same
  // tenant-scoped list the Domains tab manages — instead of free text, so a
  // key can only be issued for a domain the tenant actually owns.
  const { items: domains, busy: domainsBusy } = useCrud<string>((query) =>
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
    if (!window.confirm(`Delete retired key "${keyName}"? Any token still signed by it stops verifying.`)) return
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
      setError('Could not copy the public key — clipboard access was blocked by the browser.')
    }
  }

  return (
         <Stack gap="md">
           <ErrorAlert error={error} />
           <Group>
             <Select
              label="Domain"
              placeholder="Select a domain"
              data={domains}
              value={domain}
              onChange={setDomain}
              disabled={busy || domainsBusy}
              searchable
              className="field-grow-180"
               />
             <TextInput
              label="Key name"
              value={name}
              onChange={(e) => setName(e.currentTarget.value)}
              disabled={busy}
               />
             <Button onClick={create} loading={busy} disabled={!domain} mt="lg">
              Create
             </Button>
           </Group>
           <Table>
             <Table.Thead>
               <Table.Tr>
                 <Table.Th>Name</Table.Th>
                 <Table.Th>Domain</Table.Th>
                 <Table.Th>Status</Table.Th>
                 <Table.Th>Actions</Table.Th>
               </Table.Tr>
             </Table.Thead>
             <Table.Tbody>
               {keys.map((k) => (
                 <Table.Tr key={`${k.domain}-${k.name}`}>
                   <Table.Td>{k.name}</Table.Td>
                   <Table.Td>{k.domain}</Table.Td>
                   <Table.Td>{k.retired ? 'Retired' : 'Signing'}</Table.Td>
                   <Table.Td>
                     <Group gap="xs">
                       <Button
                        size="xs"
                        variant="default"
                        onClick={() => copyPublicKey(k.name, k.public)}
                       >
                        {copied === k.name ? 'Copied' : 'Copy public key'}
                       </Button>
                       {/* G-97 lifecycle: retire stops signing but keeps verifying
                          outstanding tokens; only a retired key can be deleted. */}
                       {k.retired ? (
                         <Button size="xs" color="red" variant="default" disabled={busy} onClick={() => remove(k.name)}>
                          Delete
                         </Button>
                          ) : (
                         <Button size="xs" color="orange" variant="default" disabled={busy} onClick={() => retire(k.name)}>
                          Retire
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