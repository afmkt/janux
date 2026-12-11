// @vitest-environment jsdom
import { useEffect } from 'react'
import { afterEach, describe, expect, it } from 'vitest'
import { cleanup, render } from '@testing-library/react'
import { Editor, Element, Frame, useEditor } from '@craftjs/core'
import { craftResolver, craftNode } from './craft'
import { RootCanvas } from './root-canvas'
import { serializePage, type SerializedTree } from './serialize'
import { loginTemplate } from '../shared/page/templates'
import type { PageNode } from '../shared/page/schema'

// M6 proof: the serialize/deserialize bridge round-trips — craft.js tree →
// PageEnvelope → craft.js tree (docs/page-builder.md §5, §6 dep 1). The load half
// is craftNode (seeds a canvas from a page node); the save half is serializePage.
//
// Capture the live serialized tree from an effect (never during render): a component
// rendered as a sibling of <Frame> can read the editor's query once the tree
// craft.js built on mount has committed.
function Capture({ onReady }: { onReady: (tree: SerializedTree) => void }) {
  const { query } = useEditor()
  useEffect(() => {
    onReady(query.getSerializedNodes())
  }, [query, onReady])
  return null
}

// Seed a fresh editor from a page node, let craft.js hydrate it, and return its
// live serialized tree.
function seed(page: PageNode): SerializedTree {
  let tree: SerializedTree | undefined
  render(
    <Editor resolver={craftResolver}>
      <Frame>
        <Element is={RootCanvas} canvas>
          {craftNode(page)}
        </Element>
      </Frame>
      <Capture onReady={(next) => (tree = next)} />
    </Editor>,
  )
  return tree ?? {}
}

afterEach(() => cleanup())

describe('serialize ↔ deserialize round-trip', () => {
  it('serializes the seeded login template back to an equal envelope', () => {
    expect(serializePage(seed(loginTemplate.page))).toEqual(loginTemplate)
  })

  it('re-serializes a loaded (parsed-JSON) envelope to the same tree', () => {
    // Simulate a stored page: drop to a JSON string and parse it back (the load
    // half, §5), seed a fresh canvas, and re-serialize. The tree is unchanged.
    const stored = JSON.parse(JSON.stringify(loginTemplate)) as typeof loginTemplate
    expect(serializePage(seed(stored.page))).toEqual(stored)
  })
})
