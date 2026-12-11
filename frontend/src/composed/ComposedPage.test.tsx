// @vitest-environment jsdom
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { cleanup, render, screen } from '@testing-library/react'
import { ComposedPage } from './ComposedPage'

// M8 mount safety net (docs/page-builder.md §6 dependency 2): on any missing or
// malformed JSON the composed renderer falls back to the bundled template, so a
// mounted page can never break the surface it sits alongside. The fetch is the
// public /page/get read; a 404 (no page stored) or a thrown request both leave
// the renderer on the template.

// MantineProvider's color-scheme hook reads window.matchMedia, which jsdom lacks;
// stub a no-op so the ThemeProvider (which ComposedPage wraps) mounts.
beforeEach(() => {
  vi.stubGlobal(
    'matchMedia',
    (media: string) =>
      ({
        matches: false,
        media,
        onchange: null,
        addEventListener: () => {},
        removeEventListener: () => {},
        addListener: () => {},
        removeListener: () => {},
        dispatchEvent: () => false,
      }) as unknown as MediaQueryList,
  )
})

afterEach(() => {
  cleanup()
  vi.unstubAllGlobals()
  window.history.replaceState({}, '', '/')
})

function stubRead(res: { ok: boolean; json: () => Promise<unknown> }) {
  vi.stubGlobal(
    'fetch',
    vi.fn(() =>
      Promise.resolve({ ok: res.ok, json: res.json } as unknown as Response),
    ),
  )
}

describe('ComposedPage (M8 mount)', () => {
  it('falls back to the template when no page is stored (404)', async () => {
    window.history.replaceState({}, '', '/login1')
    stubRead({ ok: false, json: async () => ({}) })
    render(<ComposedPage />)
    expect(await screen.findByRole('heading', { name: 'Sign in' })).toBeTruthy()
  })

  it('renders the tenant’s stored page when present', async () => {
    window.history.replaceState({}, '', '/login1')
    stubRead({
      ok: true,
      json: async () => ({
        ok: true,
        data: {
          schema: 1,
          page: {
            type: 'Card',
            props: {},
            children: [{ type: 'Heading', props: { text: 'Custom login', level: 2 } }],
          },
        },
      }),
    })
    render(<ComposedPage />)
    expect(await screen.findByText('Custom login')).toBeTruthy()
  })

  it('falls back to the template when the read throws', async () => {
    window.history.replaceState({}, '', '/login1')
    vi.stubGlobal('fetch', vi.fn(() => Promise.reject(new Error('network'))))
    render(<ComposedPage />)
    expect(await screen.findByRole('heading', { name: 'Sign in' })).toBeTruthy()
  })

  it('derives the page from the route: /admin1 → the admin template', async () => {
    window.history.replaceState({}, '', '/admin1')
    stubRead({ ok: false, json: async () => ({}) })
    render(<ComposedPage />)
    expect(await screen.findByText('Admin')).toBeTruthy()
  })
})
