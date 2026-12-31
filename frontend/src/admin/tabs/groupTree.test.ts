import { describe, expect, it } from 'vitest'
import { buildTree, treeRows, pathNames, subtreeIds, groupName, type GroupNode } from './groupTree'

const g = (
  id: string,
  name: string,
  parent_id: string | null,
): GroupNode => ({ id, name, parent_id, created_at: '' })

// Company > Engineering > Backend, sibling Company > Sales, plus a group whose
// parent no longer exists (dangling — the validator flags it, the tree shows it).
const fixture = [
  g('c', 'Company', null),
  g('e', 'Engineering', 'c'),
  g('b', 'Backend', 'e'),
  g('s', 'Sales', 'c'),
  g('o', 'Orphaned', 'gone'),
]

describe('buildTree', () => {
  it('buckets roots and nests children, keeping input order among siblings', () => {
    const t = buildTree(fixture)
    // REVIEW-FOCUS #3: dangling parent → root, so the group never vanishes.
    expect((t.get(null) ?? []).map((x) => x.id)).toEqual(['c', 'o'])
    expect((t.get('c') ?? []).map((x) => x.id)).toEqual(['e', 's'])
    expect((t.get('e') ?? []).map((x) => x.id)).toEqual(['b'])
  })
})

describe('treeRows', () => {
  it('emits DFS pre-order rows with depth and hasChildren', () => {
    expect(treeRows(fixture, new Set<string>()).map((r) => [r.group.id, r.depth, r.hasChildren])).toEqual([
      ['c', 0, true],
      ['e', 1, true],
      ['b', 2, false],
      ['s', 1, false],
      ['o', 0, false],
    ])
  })

  it('hides the subtree of a collapsed node but keeps the node', () => {
    // Collapsing Engineering hides Backend; Engineering itself still renders.
    expect(treeRows(fixture, new Set(['e'])).map((r) => r.group.id)).toEqual(['c', 'e', 's', 'o'])
  })
})

describe('pathNames', () => {
  it('walks root→leaf names', () => {
    expect(pathNames(fixture, 'b')).toEqual(['Company', 'Engineering', 'Backend'])
    expect(pathNames(fixture, 'c')).toEqual(['Company'])
  })

  it('returns [] for an unknown id', () => {
    expect(pathNames(fixture, 'nope')).toEqual([])
  })

  it('stops at a dangling parent, keeping what resolved', () => {
    expect(pathNames(fixture, 'o')).toEqual(['Orphaned'])
  })

  it('terminates on a hand-corrupted cycle', () => {
    // REVIEW-FOCUS #2: a manual DB edit can close a parent chain; the walk
    // must stop, never hang the render.
    const cyc = [g('a', 'A', 'b'), g('b', 'B', 'a')]
    expect(() => pathNames(cyc, 'a')).not.toThrow()
    expect(pathNames(cyc, 'a').length).toBeLessThanOrEqual(2)
  })
})

describe('subtreeIds', () => {
  it('collects the group and all descendants, excluding siblings and ancestors', () => {
    expect([...subtreeIds(fixture, 'e')].sort()).toEqual(['b', 'e'])
    expect([...subtreeIds(fixture, 'c')].sort()).toEqual(['b', 'c', 'e', 's'])
    expect([...subtreeIds(fixture, 'b')]).toEqual(['b'])
  })
})

describe('groupName', () => {
  it('resolves a known group id to its name', () => {
    expect(groupName(fixture, 'b')).toBe('Backend')
    expect(groupName(fixture, 'o')).toBe('Orphaned')
  })

  it('returns null for unknown or missing ids', () => {
    expect(groupName(fixture, 'nope')).toBeNull()
    expect(groupName(fixture, null)).toBeNull()
  })
})