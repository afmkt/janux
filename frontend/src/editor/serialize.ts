import { SCHEMA_VERSION, type PageEnvelope, type PageNode } from '../shared/page/schema'

// Editor ↔ page-JSON bridge — the *save* half of the round-trip
// (docs/page-builder.md §5 storage; milestone M6). The *load* half already exists:
// craftNode (craft.tsx) seeds a canvas from a page-JSON node. Together they close
// the loop — craft.js tree → PageEnvelope → craft.js tree — so the editor can
// export the JSON the production renderer (M7) consumes and reload a stored page.
//
// craft.js serializes its live tree (query.getSerializedNodes) to a flat map in
// which each node carries { type, props, nodes, parent, …internals }. `type` is
// the resolver key — a bare string, or { resolvedName } when a component was
// passed as the node's `is` (our seed passes components, not strings). `props`
// hold only the operator's tokens: craft.js keeps its own bookkeeping out of
// props. This module reduces that flat tree to the renderer's PageNode shape,
// dropping craft internals the renderer never reads.

// The slice of a craft.js-serialized node this bridge reads (a structural subset;
// the live node carries more fields we ignore).
export type SerializedNode = {
  type: string | { resolvedName: string }
  props?: Record<string, unknown>
  nodes?: string[]
  parent?: string | null
}
export type SerializedTree = Record<string, SerializedNode>

// Reduce one serialized node (and its descendants) to a PageNode. The `type` is the
// node's resolver key — a bare string, or its { resolvedName } when craft.js stored a
// component reference as `is` (our seed passes components, not strings). `props` are
// always carried (the template writes an empty `{}` too, §3 artifact 2); `children`
// only when present, so a leaf is `{ type, props }`.
function toPageNode(tree: SerializedTree, id: string): PageNode {
  const node = tree[id]
  const type = typeof node.type === 'string' ? node.type : node.type.resolvedName
  const children = node.nodes?.map((child) => toPageNode(tree, child))
  return {
    type,
    props: node.props ?? {},
    ...(children && children.length ? { children } : {}),
  }
}

// The page-level root: craft.js's ROOT (the RootCanvas wrapper — editor chrome, not
// page content) is the node with no parent; the page is its single child (the
// single-root template model, §3 artifact 2).
function pageRootId(tree: SerializedTree): string | undefined {
  for (const [id, node] of Object.entries(tree)) {
    if (!node.parent) return id
  }
  return undefined
}

/** Serialize craft.js's live tree (query.getSerializedNodes) into the renderer's
 *  versioned envelope. The page root is the ROOT canvas's single child; an empty
 *  canvas (no child yet) serializes to an empty Stack the operator can build in. */
export function serializePage(tree: SerializedTree): PageEnvelope {
  const rootId = pageRootId(tree)
  const firstChild = rootId ? tree[rootId].nodes?.[0] : undefined
  const page: PageNode = firstChild
    ? toPageNode(tree, firstChild)
    : { type: 'Stack', props: {} }
  return { schema: SCHEMA_VERSION, page }
}
