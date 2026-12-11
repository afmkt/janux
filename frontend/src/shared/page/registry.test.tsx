// @vitest-environment jsdom
import { afterEach, describe, expect, it } from 'vitest'
import { cleanup, render, screen } from '@testing-library/react'
import type { ReactNode } from 'react'
import { registry } from './registry'

// Mirror of the renderer walk, for the presentational-primitive tests only
// (behavior/preview is covered against the real renderer in renderer.test.tsx):
// look up the registry, fall back to null on a missing type, pre-render children.
function Node({
  type,
  props = {},
  children,
}: {
  type: string
  props?: Record<string, unknown>
  children?: ReactNode
}) {
  const def = registry[type]
  if (!def) return null
  return def.render(props, children)
}

afterEach(() => cleanup())

describe('registry', () => {
  it('exposes the registry entries (primitives + behavior)', () => {
    expect(Object.keys(registry).sort()).toEqual([
      'Button',
      'Card',
      'Heading',
      'Logo',
      'SignOut',
      'Spacer',
      'Stack',
      'Text',
    ])
  })

  it('Text renders its text', () => {
    render(<Node type="Text" props={{ text: 'Hello' }} />)
    expect(screen.getByText('Hello')).toBeTruthy()
  })

  it('Button is presentational: label and type=button, no handler', () => {
    render(<Node type="Button" props={{ label: 'Sign in' }} />)
    const btn = screen.getByRole('button') as HTMLButtonElement
    expect(btn.textContent).toBe('Sign in')
    expect(btn.getAttribute('type')).toBe('button')
  })

  it('Heading picks the level', () => {
    render(<Node type="Heading" props={{ text: 'Title', level: 1 }} />)
    const h = screen.getByRole('heading')
    expect(h.tagName).toBe('H1')
    expect(h.textContent).toBe('Title')
  })

  it('Stack composes its children', () => {
    render(
      <Node type="Stack" props={{ gap: 4 }}>
        <Node type="Text" props={{ text: 'a' }} />
        <Node type="Text" props={{ text: 'b' }} />
      </Node>,
    )
    expect(screen.getByText('a')).toBeTruthy()
    expect(screen.getByText('b')).toBeTruthy()
  })

  it('Logo renders an image only when src is present', () => {
    render(<Node type="Logo" props={{ src: '/logo.svg', alt: 'Brand' }} />)
    expect(screen.getByRole('img').getAttribute('src')).toBe('/logo.svg')
  })

  it('an unknown type falls back to nothing', () => {
    render(<Node type="Nope" />)
    expect(document.body.textContent).toBe('')
  })

  it('primitives are CSP-safe: no inline style, values snap to preset classes (§2)', () => {
    const { container } = render(
      <Node type="Stack" props={{ gap: 10, align: 'center' }}>
        <Node type="Card">
          <Node type="Text" props={{ text: 'hi' }} />
          <Node type="Spacer" props={{ size: 20 }} />
        </Node>
      </Node>,
    )
    // No element carries an inline style attribute — the strict CSP blocks
    // those, so styling lives entirely in static classes.
    expect(container.querySelectorAll('[style]')).toHaveLength(0)
    // Arbitrary values snap to the nearest shipped preset class.
    const stack = container.querySelector('.jx-stack')
    expect(stack?.className).toContain('jx-gap-8') // 10 → 8
    expect(stack?.className).toContain('jx-align-center')
    expect(container.querySelector('.jx-spacer-16')).toBeTruthy() // 20 → 16
  })
})
