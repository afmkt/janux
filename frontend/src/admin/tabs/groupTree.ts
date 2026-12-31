// Pure helpers for the Groups tab's tree view. The wire shape mirrors
// `GroupEntry` from `group/list`; everything here is deterministic and
// side-effect-free so the tree logic is unit-testable without a DOM.

export interface GroupNode {
  id: string
  name: string
  parent_id: string | null
  created_at: string
}

/**
 * Children keyed by parent id; the `null` bucket holds roots. A group whose
 * `parent_id` doesn't resolve (dangling — the validator flags it) also buckets
 * to `null`, so a hand-corrupted tree never hides a group. Sibling order =
 * input (list) order: `group/list` is id-ordered, hence stable.
 */
export function buildTree(groups: GroupNode[]): Map<string | null, GroupNode[]> {
  const known = new Set(groups.map((g) => g.id))
  const children = new Map<string | null, GroupNode[]>()
  for (const g of groups) {
    const key = g.parent_id !== null && known.has(g.parent_id) ? g.parent_id : null
    const bucket = children.get(key)
    if (bucket) bucket.push(g)
    else children.set(key, [g])
  }
  return children
}

/**
 * Flattened visible rows: DFS pre-order from the roots, skipping the children
 * of collapsed ids. The collapsed node itself still renders — collapsing hides
 * its subtree, not the group.
 */
export function treeRows(
  groups: GroupNode[],
  collapsed: ReadonlySet<string>,
): Array<{ group: GroupNode; depth: number; hasChildren: boolean }> {
  const children = buildTree(groups)
  const rows: Array<{ group: GroupNode; depth: number; hasChildren: boolean }> = []
  const walk = (node: GroupNode, depth: number): void => {
    const kids = children.get(node.id) ?? []
    rows.push({ group: node, depth, hasChildren: kids.length > 0 })
    if (collapsed.has(node.id)) return
    for (const kid of kids) walk(kid, depth + 1)
  }
  for (const root of children.get(null) ?? []) walk(root, 0)
  return rows
}

/**
 * Root→leaf names for `id`, "/"-joinable — the breadcrumb / JWT paths-claim
 * shape. A hand-corrupted cycle or a dangling parent ends the walk; the
 * visited set guarantees termination no matter what the data holds.
 */
export function pathNames(groups: GroupNode[], id: string): string[] {
  const byId = new Map(groups.map((g) => [g.id, g]))
  const names: string[] = []
  const seen = new Set<string>()
  let cur: string | null = id
  while (cur !== null && !seen.has(cur)) {
    seen.add(cur)
    const node = byId.get(cur)
    if (!node) break // dangling chain: keep what resolved
    names.unshift(node.name)
    cur = node.parent_id
  }
  return names
}

/**
 * `id` plus every descendant id — the move picker's exclusion set, so a move
 * can never target the group's own subtree (the server 403s cycles regardless;
 * the picker just makes the round-trip pointless-free).
 */
export function subtreeIds(groups: GroupNode[], id: string): Set<string> {
  const children = buildTree(groups)
  const out = new Set<string>([id])
  const stack = [id]
  while (stack.length > 0) {
    const cur = stack.pop()
    if (cur === undefined) break
    for (const kid of children.get(cur) ?? []) {
      if (!out.has(kid.id)) {
        out.add(kid.id)
        stack.push(kid.id)
      }
    }
  }
  return out
}

/**
 * Resolve a group id to its name when the tree knows it — the validate
 * alert's way of pointing at a group by the name the operator sees, instead
 * of the raw uuid the Cycle/Ceiling violation details embed. Unknown or
 * missing id → null.
 */
export function groupName(groups: GroupNode[], id: string | null): string | null {
  return groups.find((g) => g.id === id)?.name ?? null
}