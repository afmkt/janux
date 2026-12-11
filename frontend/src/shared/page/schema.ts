// Page JSON schema — the data contract shared by the page-builder editor and the
// production renderer (docs/page-builder.md §4 #1). A page is a tree of nodes;
// each node names a component by `type` and carries its `props`; children are
// nested nodes. This module owns the shape and a runtime *structural* guard.
// Per-component prop validation lives with the component registry (M1.2) and the
// renderer (M1.3); this guard only confirms the tree shape the renderer can walk.

import { isBranding, type Branding } from './branding'

/** Current page-JSON schema version. Bump on an incompatible change; the guard
 *  rejects envelopes that don't match, and the renderer falls back on a mismatch. */
export const SCHEMA_VERSION = 1 as const

/** One node in a page tree. `type` names the component in the registry; `props`
 *  and `children` are both optional, so a leaf node is just `{ type }`. */
export interface PageNode {
  type: string
  props?: Record<string, unknown>
  children?: PageNode[]
}

/** The versioned envelope a tenant's stored page is wrapped in. */
export interface PageEnvelope {
  schema: typeof SCHEMA_VERSION
  page: PageNode
  /** The per-tenant branding tokens (docs/page-builder.md §3, §8). Optional: the
   *  renderer / CSS route fall back to the shipped defaults when absent. Carried
   *  inside the envelope so composition + branding are one artifact; it is
   *  additive (no schema bump) so pre-`branding` envelopes still parse. */
  branding?: Branding
}

function isPlainObject(v: unknown): v is Record<string, unknown> {
  return typeof v === 'object' && v !== null && !Array.isArray(v)
}

/** Structural check that `v` is a well-formed page node, recursively. It does
 *  NOT validate each component's props — that is the registry's job (M1.2) — it
 *  only confirms the tree shape the renderer can walk. */
export function isPageNode(v: unknown): v is PageNode {
  if (!isPlainObject(v)) return false
  if (typeof v.type !== 'string') return false
  if (v.props !== undefined && !isPlainObject(v.props)) return false
  if (
    v.children !== undefined &&
    (!Array.isArray(v.children) || !v.children.every(isPageNode))
  ) {
    return false
  }
  return true
}

/** Structural check that `v` is a versioned page envelope for the current schema
 *  version. A present `branding` must itself be a valid token set. */
export function isPageEnvelope(v: unknown): v is PageEnvelope {
  if (!isPlainObject(v) || v.schema !== SCHEMA_VERSION || !isPageNode(v.page)) return false
  // Branding is optional; when present it must be a valid token set, else the
  // envelope is malformed and the renderer falls back to its template.
  if (v.branding !== undefined && !isBranding(v.branding)) return false
  return true
}
