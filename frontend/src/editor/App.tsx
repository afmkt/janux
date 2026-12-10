import { Editor, Element, Frame, useNode } from '@craftjs/core'
import type { ReactNode } from 'react'

// The editor root canvas — the smallest droppable region that makes the
// craft.js editor a real surface. This is editor scaffolding, not the component
// library: a plain container wired to craft.js's connectors so the frame is a
// live drop target. The library's components take over as the vocabulary lands.
function RootCanvas({ children }: { children?: ReactNode }) {
  const {
    connectors: { connect, drag },
  } = useNode()
  return (
    <div
      ref={(ref) => {
        if (ref) connect(drag(ref))
      }}
      style={{
        minHeight: '60vh',
        margin: 24,
        border: '2px dashed #ccc',
        borderRadius: 8,
        display: 'flex',
        alignItems: 'center',
        justifyContent: 'center',
        color: '#999',
        fontFamily: 'system-ui, sans-serif',
      }}
    >
      {children ?? 'Empty page'}
    </div>
  )
}

const resolver = { RootCanvas }

// The page-agnostic editor shell (docs/page-builder.md §4 #5): one editor for
// every page type. Empty for now — the component library and page templates are
// later milestones; this is the surface they get composed in.
export default function App() {
  return (
    <Editor resolver={resolver}>
      <Frame>
        <Element is={RootCanvas} canvas />
      </Frame>
    </Editor>
  )
}