// @vitest-environment jsdom
import { afterEach, describe, expect, it } from 'vitest'
import { cleanup, render, screen } from '@testing-library/react'
import App from './App'

// M5 proof: the editor canvas renders the seeded template through the craft.js
// bridge + the shared registry — "editor preview == what the operator sees"
// (§3 artifact 3, §6 dep 1). We assert the loginTemplate's content appears in
// the rendered canvas, i.e. the template → craft.js nodes → registry path works.

afterEach(() => cleanup())

describe('editor canvas', () => {
  it('renders the seeded login template', () => {
    render(<App />)
    expect(screen.getByRole('heading').textContent).toBe('Sign in')
    expect(screen.getByText('Sign in to continue.')).toBeTruthy()
    expect(screen.getByRole('button', { name: 'Sign in' })).toBeTruthy()
    expect(screen.getByAltText('Janux')).toBeTruthy()
  })

  it('exposes one palette entry per library component', () => {
    render(<App />)
    // The palette lists every registry component (Stack, Card, Heading, Text,
    // Button, Logo, Spacer, SignOut) as a draggable the operator can add.
    for (const label of ['Stack', 'Card', 'Heading', 'Text', 'Button', 'Logo', 'Spacer', 'Sign out']) {
      expect(screen.getByRole('button', { name: label })).toBeTruthy()
    }
  })
})
