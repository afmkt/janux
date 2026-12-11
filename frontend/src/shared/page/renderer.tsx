import type { ReactNode } from 'react'
import { isPageEnvelope, type PageEnvelope, type PageNode } from './schema'
import { registry } from './registry'
import { Placeholder } from './placeholder'

// Renderer — turns a page JSON tree into a React tree through the M1.2 registry
// (docs/page-builder.md §4 #3). The served pages mount this in M7; for now it is
// a pure function, verifiable in jsdom.
//
// Fallbacks:
//   * node-level — an unregistered `type` degrades per `RenderOptions.missing`:
//     'placeholder' (default) shows a visible box; 'silent' drops the node and
//     keeps rendering its siblings.
//   * envelope-level — an invalid envelope renders the caller-supplied `fallback`
//     (the page's default template, §3 artifact 2) or, if none, a minimal
//     "unavailable" placeholder.
//
// Preview mode (`RenderOptions.preview`) is for the editor canvas (§6): a
// behavior-bearing component renders its static `preview` instead of its live
// `render`, so a ceremony can't run where it shouldn't.

export type MissingMode = 'placeholder' | 'silent'
export interface RenderOptions {
  /** How to handle a node whose `type` is not in the registry. Default
   *  'placeholder' (visible); 'silent' skips the node. */
  missing?: MissingMode
  /** Rendered instead of the "unavailable" placeholder when the envelope is
   *  invalid — the page's default template (§3 artifact 2). The caller picks it
   *  by page name, keeping the renderer page-agnostic (§4 #5). */
  fallback?: PageEnvelope
  /** Editor-canvas mode (§6): behavior components render their static `preview`
   *  (a live ceremony can't run in the canvas). Default false (production). */
  preview?: boolean
}

/** Walk one node through the registry, pre-rendering children. In preview mode a
 *  behavior component uses its `preview`; otherwise its `render`. An unregistered
 *  `type` degrades per `opts.missing` (placeholder by default). */
export function renderNode(node: PageNode, opts: RenderOptions = {}): ReactNode {
  const def = registry[node.type]
  if (!def) {
    return opts.missing === 'silent'
      ? null
      : <Placeholder message={`Missing component: ${node.type}`} />
  }
  const render = opts.preview ? (def.preview ?? def.render) : def.render
  const children = node.children ? node.children.map((child) => renderNode(child, opts)) : null
  return render(node.props ?? {}, children)
}

/** Render a stored page envelope. Validates the whole envelope first; on any
 *  structural problem it renders the caller's `fallback` template (or the minimal
 *  "unavailable" placeholder when none is given). */
export function renderPage(env: unknown, opts: RenderOptions = {}): ReactNode {
  if (!isPageEnvelope(env)) {
    if (opts.fallback) return renderNode(opts.fallback.page, opts)
    return <Placeholder message="This page is unavailable" />
  }
  return renderNode(env.page, opts)
}
