import { createElement, type ReactNode } from 'react'
import { useNode } from '@craftjs/core'
import type { Crafted } from './craft'

// The page-level canvas: the outer drop target the operator drops into. It is a
// craft.js node (so it can receive drops) but editor chrome, not a composed page
// piece — its inline style is editor UI, which the editor's relaxed CSP allows.
// Lives in its own file so the bridge (craft.tsx) keeps only non-component
// exports, satisfying react-refresh/only-export-components.
export const RootCanvas: Crafted = ({ children }: { children?: ReactNode }) => {
  const {
    connectors: { connect, drag },
  } = useNode()
  return createElement(
    'div',
    {
      ref: (ref: HTMLElement | null) => {
        if (ref) connect(drag(ref))
      },
      style: {
        minHeight: '60vh',
        margin: 24,
        border: '2px dashed #ccc',
        borderRadius: 8,
        display: 'flex',
        alignItems: 'center',
        justifyContent: 'center',
        color: '#999',
        fontFamily: 'system-ui, sans-serif',
      } as React.CSSProperties,
    },
    children ?? 'Empty page',
  )
}
RootCanvas.craft = {
  displayName: 'Root',
  isCanvas: true,
  rules: {
    canDrag: () => false,
    canMoveOut: () => false,
    canMoveIn: () => true,
    canDrop: () => true,
  },
}
