// @vitest-environment jsdom
import { afterEach, describe, expect, it, vi } from 'vitest'
import { cleanup, fireEvent, render, screen } from '@testing-library/react'
import type { ReactNode } from 'react'
import { hasSession, markSession } from '../session'
import { renderNode, renderPage } from './renderer'
import { loginTemplate } from './templates'

// renderPage/renderNode return a ReactNode; testing-library's render wants an
// element, so wrap it in a fragment.
function Host({ children }: { children: ReactNode }) {
  return <>{children}</>
}

afterEach(() => {
  cleanup()
  vi.unstubAllGlobals()
})

describe('renderPage', () => {
  it('renders a valid composition', () => {
    render(<Host>{renderPage(loginTemplate)}</Host>)
    expect(screen.getByRole('heading').textContent).toBe('Sign in')
    expect(screen.getByRole('button').textContent).toBe('Sign in')
    expect(screen.getByText('Sign in to continue.')).toBeTruthy()
    expect(screen.getByRole('img').getAttribute('alt')).toBe('Janux')
  })

  it('shows a visible placeholder for an unregistered type (default mode)', () => {
    render(<Host>{renderPage({ schema: 1, page: { type: 'Nope' } })}</Host>)
    expect(screen.getByText('Missing component: Nope')).toBeTruthy()
  })

  it('skips the node in silent mode', () => {
    render(<Host>{renderPage({ schema: 1, page: { type: 'Nope' } }, { missing: 'silent' })}</Host>)
    expect(screen.queryByText(/Missing component/)).toBeNull()
  })

  it('falls back to unavailable on an invalid envelope with no fallback', () => {
    render(<Host>{renderPage({ schema: 999, page: { type: 'Text' } })}</Host>)
    expect(screen.getByText(/unavailable/i)).toBeTruthy()
  })

  it('renders the fallback template on an invalid envelope', () => {
    render(
      <Host>
        {renderPage({ schema: 999, page: { type: 'Text' } }, { fallback: loginTemplate })}
      </Host>,
    )
    expect(screen.getByRole('heading').textContent).toBe('Sign in')
  })

  // The "editor preview == end user" guarantee (§6 dep 1): a rendered
  // composition carries no inline style, so the strict production CSP and the
  // editor's relaxed CSP render it identically.
  it('a rendered composition is CSP-safe: no inline style (§2)', () => {
    const { container } = render(<Host>{renderPage(loginTemplate)}</Host>)
    expect(container.querySelectorAll('[style]')).toHaveLength(0)
  })
})

describe('behavior components (preview mode)', () => {
  // jsdom cannot navigate, so for the production click we stub `location` to a
  // mock: the session clear is the observable behavior, and the redirect target
  // is asserted on the mock instead of a real navigation.
  it('Sign out: production render clears the session and redirects on click', () => {
    markSession()
    const assign = vi.fn()
    vi.stubGlobal('location', { ...window.location, assign })
    render(<Host>{renderNode({ type: 'SignOut', props: { label: 'Log out' } })}</Host>)
    fireEvent.click(screen.getByRole('button'))
    expect(hasSession()).toBe(false)
    expect(assign).toHaveBeenCalledWith('/login')
  })

  it('Sign out: preview render does not run the behavior', () => {
    markSession()
    render(<Host>{renderNode({ type: 'SignOut' }, { preview: true })}</Host>)
    fireEvent.click(screen.getByRole('button'))
    expect(hasSession()).toBe(true)
  })

  it('a presentational component renders the same in both modes', () => {
    render(<Host>{renderNode({ type: 'Text', props: { text: 'Hi' } })}</Host>)
    expect(screen.getByText('Hi')).toBeTruthy()
    cleanup()
    render(<Host>{renderNode({ type: 'Text', props: { text: 'Hi' } }, { preview: true })}</Host>)
    expect(screen.getByText('Hi')).toBeTruthy()
  })
})
