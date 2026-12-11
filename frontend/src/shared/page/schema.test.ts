import { describe, expect, it } from 'vitest'
import { SCHEMA_VERSION, isPageEnvelope, isPageNode } from './schema'

describe('isPageNode', () => {
  it('accepts a bare node (just a type)', () => {
    expect(isPageNode({ type: 'Heading' })).toBe(true)
  })

  it('accepts a node with props and children', () => {
    expect(
      isPageNode({
        type: 'Stack',
        props: { gap: 8 },
        children: [{ type: 'Text', props: { value: 'hi' } }],
      }),
    ).toBe(true)
  })

  it('rejects a non-string type', () => {
    expect(isPageNode({ type: 5 })).toBe(false)
  })

  it('rejects a non-object props', () => {
    expect(isPageNode({ type: 'Text', props: 'oops' })).toBe(false)
  })

  it('rejects non-array children', () => {
    expect(isPageNode({ type: 'Stack', children: 'nope' })).toBe(false)
  })

  it('rejects a bad nested child', () => {
    expect(isPageNode({ type: 'Stack', children: [{ type: 'Text' }, { type: 7 }] })).toBe(false)
  })

  it('rejects non-objects', () => {
    expect(isPageNode('x')).toBe(false)
    expect(isPageNode(null)).toBe(false)
    expect(isPageNode([1, 2])).toBe(false)
  })
})

describe('isPageEnvelope', () => {
  it('accepts a valid envelope', () => {
    expect(isPageEnvelope({ schema: SCHEMA_VERSION, page: { type: 'Login' } })).toBe(true)
  })

  it('rejects a wrong schema version', () => {
    expect(isPageEnvelope({ schema: 2, page: { type: 'Login' } })).toBe(false)
  })

  it('rejects a missing page', () => {
    expect(isPageEnvelope({ schema: SCHEMA_VERSION })).toBe(false)
  })

  it('rejects a page that is not a node', () => {
    expect(isPageEnvelope({ schema: SCHEMA_VERSION, page: { type: 5 } })).toBe(false)
  })

  // Branding (§3, §8) is optional; when present it must be a valid token set,
  // else the envelope is malformed and the renderer falls back to its template.
  it('accepts an envelope with valid branding', () => {
    expect(
      isPageEnvelope({
        schema: SCHEMA_VERSION,
        page: { type: 'Card' },
        branding: { primaryColor: '#000', radius: 8 },
      }),
    ).toBe(true)
  })

  it('rejects an envelope with malformed branding', () => {
    expect(
      isPageEnvelope({
        schema: SCHEMA_VERSION,
        page: { type: 'Card' },
        branding: { radius: 'oops' },
      }),
    ).toBe(false)
  })
})
