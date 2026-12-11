import type { ReactNode } from 'react'
import { signOut } from './actions'
import { defaultBranding } from './branding'
import './components.css'

// Component library — the vocabulary the page-builder editor composes and the
// production renderer renders (docs/page-builder.md §4 #2). Each entry maps a
// page-node `type` to a `render(props, children)`: the renderer (M1.3) walks the
// page tree, pre-rendering children, and calls it. Behavior-bearing components
// (e.g. SignOut) also carry a `preview` — a static affordance for the editor
// canvas, where a live action can't run (§6).
//
// CSP-safety (§2): the hosted CSP is `style-src 'self'` with no `unsafe-inline`,
// which blocks inline `style` attributes as well as runtime <style>. So every
// primitive styles itself with a static class (components.css), never an inline
// style. Per-instance values the CSP forbids (gap / align / size) snap to a
// bounded preset of classes — the editor offers those presets (M5).

/** A page node's props — untyped until the component narrows them, because they
 *  arrive as JSON from the stored envelope. */
export type ComponentProps = Record<string, unknown>

/** One registry entry. `render` produces the node's subtree (children are the
 *  already-rendered child nodes, null for a leaf); `label` is the editor palette
 *  name (M5). Behavior-bearing components add `preview` (§6); presentational ones
 *  omit it, so their `render` serves both the canvas and production. */
export interface ComponentDef {
  type: string
  label?: string
  render: (props: ComponentProps, children: ReactNode) => ReactNode
  /** Editor-canvas render for a behavior-bearing component: a static affordance
   *  with no live behavior. Presentational components omit it. */
  preview?: (props: ComponentProps, children: ReactNode) => ReactNode
}

// Props arrive as JSON, so coerce before use: a bad value falls back to a safe
// default rather than throwing, so a malformed composition degrades gracefully.
const asStr = (v: unknown, fallback = ''): string =>
  typeof v === 'string' ? v : fallback
const asNum = (v: unknown, fallback = 0): number =>
  typeof v === 'number' && Number.isFinite(v) ? v : fallback

// Bounded presets for the per-instance values the strict CSP can't express inline.
// `snap` rounds an arbitrary stored value to the nearest preset so any value the
// editor or a tenant JSON supplies still lands on a shipped class.
const GAPS = [4, 8, 16, 24] as const
const SIZES = [4, 8, 16, 24, 32] as const
const ALIGNS = ['stretch', 'center', 'start'] as const

function snap(presets: readonly number[], v: number): number {
  return presets.reduce((best, p) => (Math.abs(p - v) < Math.abs(best - v) ? p : best), presets[0])
}

const alignClass = (v: unknown): string => {
  const a = asStr(v, 'stretch')
  return `jx-align-${(ALIGNS as readonly string[]).includes(a) ? a : 'stretch'}`
}

// A heading node's `level` clamps to 1..3; the tuple returns the tag as a
// literal so <Tag> type-checks without a cast (React 19's ElementType is not a
// plain string).
const HEADING_TAGS = ['h1', 'h2', 'h3'] as const

export const registry: Record<string, ComponentDef> = {
  Stack: {
    type: 'Stack',
    label: 'Stack',
    render: (props, children) => (
      <div className={`jx-stack jx-gap-${snap(GAPS, asNum(props.gap, 8))} ${alignClass(props.align)}`}>
        {children}
      </div>
    ),
  },
  Card: {
    type: 'Card',
    label: 'Card',
    render: (_props, children) => <div className="jx-card">{children}</div>,
  },
  Heading: {
    type: 'Heading',
    label: 'Heading',
    render: (props) => {
      const level = Math.min(3, Math.max(1, asNum(props.level, 2)))
      const Tag = HEADING_TAGS[level - 1]
      return <Tag className={`jx-h${level}`}>{asStr(props.text)}</Tag>
    },
  },
  Text: {
    type: 'Text',
    label: 'Text',
    render: (props) => <p className="jx-text">{asStr(props.text)}</p>,
  },
  Button: {
    type: 'Button',
    label: 'Button',
    // Presentational chrome only — no onClick. Behavior lives in dedicated
    // components (e.g. SignOut), never in this primitive.
    render: (props) => (
      <button type="button" className="jx-button">
        {asStr(props.label)}
      </button>
    ),
  },
  Logo: {
    type: 'Logo',
    label: 'Logo',
    render: (props) => {
      const src = asStr(props.src, defaultBranding.logo ?? '')
      return src ? <img className="jx-logo" src={src} alt={asStr(props.alt, '')} /> : null
    },
  },
  Spacer: {
    type: 'Spacer',
    label: 'Spacer',
    render: (props) => <div className={`jx-spacer-${snap(SIZES, asNum(props.size, 8))}`} />,
  },
  // ── Behavior-bearing ────────────────────────────────────────────────
  // The action is baked in: the operator sets the label token only; the sign-out
  // behavior cannot be rewired. `render` is the live action; `preview` is the
  // static affordance the editor canvas shows (a sign-out can't run in the canvas,
  // §6).
  SignOut: {
    type: 'SignOut',
    label: 'Sign out',
    render: (props) => (
      <button type="button" className="jx-button" onClick={signOut}>
        {asStr(props.label, 'Sign out')}
      </button>
    ),
    preview: (props) => (
      <button type="button" className="jx-button">
        {asStr(props.label, 'Sign out')}
      </button>
    ),
  },
}
