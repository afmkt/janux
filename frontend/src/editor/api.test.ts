import { afterEach, describe, expect, it, vi } from 'vitest'
import { loadPage, savePage } from './api'
import type { PageEnvelope } from '../shared/page/schema'

const envelope: PageEnvelope = {
  schema: 1,
  page: {
    type: 'Card',
    props: {},
    children: [{ type: 'Heading', props: { text: 'Hi' } }],
  },
}

type Call = { url: string; init?: RequestInit }

// Route `fetch` through a fake that records each call and returns a canned body,
// so the client's URL/shape/status handling is testable without a server.
function mockFetch(
  handler: (url: string, init?: RequestInit) => { status: number; body?: unknown },
): { fn: ReturnType<typeof vi.fn>; calls: Call[] } {
  const calls: Call[] = []
  const fn = vi.fn(async (url: string, init?: RequestInit) => {
    calls.push({ url, init })
    const r = handler(url, init)
    return {
      status: r.status,
      ok: r.status >= 200 && r.status < 300,
      json: async () => r.body,
    } as unknown as Response
  })
  vi.stubGlobal('fetch', fn)
  return { fn, calls }
}

afterEach(() => vi.unstubAllGlobals())

describe('loadPage', () => {
  it('returns the envelope from a 200', async () => {
    const { fn } = mockFetch(() => ({ status: 200, body: { ok: true, data: envelope } }))
    expect(await loadPage('login')).toEqual(envelope)
    expect(fn).toHaveBeenCalledWith('/api/v1/admin/page/get?name=login')
  })

  it('returns null on a 404 (no page stored yet)', async () => {
    mockFetch(() => ({ status: 404 }))
    expect(await loadPage('login')).toBeNull()
  })

  it('throws on a non-ok, non-404 status', async () => {
    mockFetch(() => ({ status: 500 }))
    await expect(loadPage('login')).rejects.toThrow(/load failed: 500/)
  })
})

describe('savePage', () => {
  it('POSTs {name, envelope} to /page/save', async () => {
    const { calls } = mockFetch(() => ({ status: 200 }))
    await savePage('login', envelope)
    expect(calls[0].url).toBe('/api/v1/admin/page/save')
    expect(JSON.parse(calls[0].init!.body as string)).toEqual({ name: 'login', envelope })
  })

  it('throws on a failed save (e.g. a stale schema 422)', async () => {
    mockFetch(() => ({ status: 422 }))
    await expect(savePage('login', envelope)).rejects.toThrow(/save failed: 422/)
  })
})
