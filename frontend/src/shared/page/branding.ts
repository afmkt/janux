// Branding tokens — the per-tenant visual knobs that make a page read as the
// tenant's product instead of a Mantine default (docs/page-builder.md §1.3, §8):
// color, logo, font, radius. They are delivered CSP-safely as static CSS
// variables on :root — never runtime-injected (§2): the registry primitives
// reference var(--janux-*), and components.css declares the defaults.
//
// M4 ships one default set, applied globally per build. Per-tenant delivery — a
// server-rendered stylesheet that overrides these :root variables — targets this
// same contract in a later milestone; the editor (M5) is what edits it.
export interface Branding {
  /** Accent color — any CSS color value. → --janux-primary. */
  primaryColor?: string
  /** Logo image URL — the Logo primitive's default `src`. */
  logo?: string
  /** Font stack. → --janux-font. */
  font?: string
  /** Corner radius in px. → --janux-radius. */
  radius?: number
}

/** The default branding — the values components.css declares on :root and the
 *  renderer uses when a page carries no branding. Colors/fonts reference the
 *  shared Mantine theme so they track it; a per-tenant override replaces them
 *  with literal values. */
export const defaultBranding: Branding = {
  primaryColor: 'var(--mantine-primary-color-filled)',
  logo: '/favicon.svg',
  font: 'var(--mantine-font-family)',
  radius: 8,
}

function isPlainObject(v: unknown): v is Record<string, unknown> {
  return typeof v === 'object' && v !== null && !Array.isArray(v)
}

/** Structural check that `v` is a branding token set. Unknown keys are allowed
 *  (forward-compat); each present key must have its expected shape. */
export function isBranding(v: unknown): v is Branding {
  if (!isPlainObject(v)) return false
  if (v.primaryColor !== undefined && typeof v.primaryColor !== 'string') return false
  if (v.logo !== undefined && typeof v.logo !== 'string') return false
  if (v.font !== undefined && typeof v.font !== 'string') return false
  if (v.radius !== undefined && (typeof v.radius !== 'number' || !Number.isFinite(v.radius)))
    return false
  return true
}
