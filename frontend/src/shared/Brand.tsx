import { useEffect, useState } from 'react'
import { Group, Image, Text } from '@mantine/core'

/**
 * Shell chrome for the brand identity: renders the `/brand.json` manifest
 * (the shipped default slot — it ALWAYS resolves, embedded default or the
 * operator's fork, see docs/frontend-customization.md) as logo + product name.
 *
 * Collapse-when-empty rule: a failed fetch, or a manifest declaring neither
 * `name` nor `logo`, renders NOTHING — the neutral UI is never broken, it is
 * simply absent. A declared logo whose file 404s also collapses (never a
 * broken image): the manifest is the switch, the file is optional.
 */

interface BrandManifest {
  name?: string
  logo?: string
}

// Module-level cache: one fetch per page load, shared by every mount on it.
let manifestPromise: Promise<BrandManifest | null> | null = null

function loadManifest(): Promise<BrandManifest | null> {
  manifestPromise ??= fetch('/brand.json')
    .then((res) => (res.ok ? res.json() : null))
    .then((json: unknown) =>
      json && typeof json === 'object' && !Array.isArray(json)
        ? (json as BrandManifest)
        : null,
    )
    .catch(() => null)
  return manifestPromise
}

function useBrand(): BrandManifest | null {
  const [brand, setBrand] = useState<BrandManifest | null>(null)
  useEffect(() => {
    let active = true
    loadManifest().then((b) => {
      if (active) setBrand(b)
    })
    return () => {
      active = false
    }
  }, [])
  return brand
}

/** Manifest value → site-root path: "logo.svg" and "/logo.svg" both work. */
const logoSrc = (logo: string) => (logo.startsWith('/') ? logo : `/${logo}`)

/**
 * Logo + name — for pages with no existing product chrome (the ceremony
 * pages). Mounted above the page title; the small bottom margin separates
 * it from the heading.
 */
export function BrandMount() {
  const brand = useBrand()
  const [logoFailed, setLogoFailed] = useState(false)
  if (!brand || (!brand.name && !brand.logo)) return null
  return (
    <Group gap="xs" wrap="nowrap">
      {brand.logo && !logoFailed && (
        <Image
          src={logoSrc(brand.logo)}
          alt=""
          h={24}
          fit="contain"
          onError={() => setLogoFailed(true)}
        />
      )}
      {brand.name && <Text fw={600}>{brand.name}</Text>}
    </Group>
  )
}

/**
 * Name only — for the admin shell, where the favicon Avatar already provides
 * the icon slot (a dist file overridable through the chain like any other).
 * Carries the admin header's typographic scale (fw 700 / lg / lh 1).
 */
export function BrandName() {
  const brand = useBrand()
  if (!brand?.name) return null
  return (
    <Text fw={700} size="lg" lh={1}>
      {brand.name}
    </Text>
  )
}