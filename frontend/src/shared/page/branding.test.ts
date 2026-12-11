import { describe, expect, it } from 'vitest'
import { defaultBranding, isBranding } from './branding'

describe('isBranding', () => {
  it('accepts the default branding', () => {
    expect(isBranding(defaultBranding)).toBe(true)
  })

  it('accepts an empty set (every token optional)', () => {
    expect(isBranding({})).toBe(true)
  })

  it('accepts a full literal set', () => {
    expect(
      isBranding({
        primaryColor: '#8f37b1',
        logo: '/logo.svg',
        font: 'Inter, sans-serif',
        radius: 4,
      }),
    ).toBe(true)
  })

  it('ignores unknown keys (forward-compat)', () => {
    expect(isBranding({ primaryColor: '#000', shadow: 'none' })).toBe(true)
  })

  it('rejects a non-string primaryColor', () => {
    expect(isBranding({ primaryColor: 5 })).toBe(false)
  })

  it('rejects a non-string font', () => {
    expect(isBranding({ font: 5 })).toBe(false)
  })

  it('rejects a non-string logo', () => {
    expect(isBranding({ logo: 5 })).toBe(false)
  })

  it('rejects a non-finite radius', () => {
    expect(isBranding({ radius: Number.NaN })).toBe(false)
    expect(isBranding({ radius: Number.POSITIVE_INFINITY })).toBe(false)
  })

  it('rejects non-objects', () => {
    expect(isBranding('x')).toBe(false)
    expect(isBranding(null)).toBe(false)
    expect(isBranding([1, 2])).toBe(false)
  })
})
