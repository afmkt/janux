import { useState } from 'react'
import { Editor, Element, Frame, useEditor } from '@craftjs/core'
import { registry } from '../shared/page/registry'
import { loginTemplate } from '../shared/page/templates'
import { type PageEnvelope } from '../shared/page/schema'
import { craftResolver, craftNode } from './craft'
import { RootCanvas } from './root-canvas'
import { serializePage } from './serialize'
import { loadPage, savePage } from './api'

// The page-agnostic editor shell (docs/page-builder.md §4 #5): one editor for
// every page type. It composes the shared component library (registry) via the
// craft.js bridge (craft.tsx) and seeds the canvas from a template. The Save/Load
// panel talks to the tenant Config store over the page-builder API (M7, §5):
// Save upserts the composed page, Load pulls it back (or falls to the template).
// The production mount (M8) renders the stored JSON for end users.

// A panel button. Editor chrome (inline style is allowed under the editor's relaxed
// CSP — §2 / §4 #4 — unlike the library components, which must be CSP-safe).
const btn: React.CSSProperties = {
  padding: '6px 12px',
  border: '1px solid #ccc',
  borderRadius: 4,
  background: '#fff',
  cursor: 'pointer',
  fontSize: 13,
}

// The operator's palette: one draggable per library component. Dropping one into the
// canvas creates a new node of that type (craft.js's `create` connector).
function Palette() {
  const {
    connectors: { create },
  } = useEditor()
  return (
    <div
      style={{
        width: 180,
        padding: 12,
        borderRight: '1px solid #ddd',
        fontFamily: 'system-ui, sans-serif',
      }}
    >
      <div style={{ fontSize: 12, fontWeight: 600, marginBottom: 8, color: '#666' }}>
        Components
      </div>
      {Object.values(registry).map((def) => (
        <button
          key={def.type}
          // create(el, userElement): register this element as a drag source that
          // spawns a fresh node of the component on drop.
          ref={(ref) => {
            if (ref) create(ref, () => <Element is={def.type} />)
          }}
          style={{
            display: 'block',
            width: '100%',
            textAlign: 'left',
            marginBottom: 6,
            border: '1px solid #ccc',
            borderRadius: 4,
            background: '#fff',
            cursor: 'grab',
            fontSize: 13,
          }}
        >
          {def.label ?? def.type}
        </button>
      ))}
    </div>
  )
}

// The Save button. It reads the live tree through the editor's `query` and hands the
// emitted envelope up to the shell, which persists it via the API. Lives inside
// <Editor> so useEditor() sees the live tree.
function SaveBar({ onSave }: { onSave: (env: PageEnvelope) => void }) {
  const { query } = useEditor()
  return (
    <button style={btn} onClick={() => onSave(serializePage(query.getSerializedNodes()))}>
      Save
    </button>
  )
}

export default function App() {
  // name: the page being edited, from `?name=` (default login). It is the storage
  // key the API reads/writes (§5) and keeps the editor page-agnostic (§4 #5).
  const [name] = useState(
    () => new URLSearchParams(window.location.search).get('name') ?? 'login',
  )
  // env: the page the canvas currently shows. json: its export text (a copy the
  // operator keeps, §5). editorKey: bumping it remounts the editor, re-seeding the
  // canvas from a loaded page (craftNode seeds the tree).
  const [env, setEnv] = useState<PageEnvelope>(loginTemplate)
  const [json, setJson] = useState(() => JSON.stringify(env, null, 2))
  const [editorKey, setEditorKey] = useState(0)
  const [status, setStatus] = useState('')

  // Save: persist the freshly serialized live tree to the tenant Config store.
  const save = async (next: PageEnvelope) => {
    try {
      await savePage(name, next)
      setEnv(next)
      setJson(JSON.stringify(next, null, 2))
      setStatus(`Saved ${name}`)
    } catch (e) {
      setStatus(`Save failed: ${(e as Error).message}`)
    }
  }

  // Load: pull the stored page and re-seed the canvas by remounting. A 404 (no page
  // stored yet) keeps the template — the fallback the renderer also takes (§6 dep 2).
  const load = async () => {
    try {
      const loaded = await loadPage(name)
      if (!loaded) {
        setStatus(`No stored ${name} page — showing template`)
        return
      }
      setEnv(loaded)
      setJson(JSON.stringify(loaded, null, 2))
      setEditorKey((k) => k + 1)
      setStatus(`Loaded ${name}`)
    } catch (e) {
      setStatus(`Load failed: ${(e as Error).message}`)
    }
  }

  return (
    <Editor key={editorKey} resolver={craftResolver}>
      <div style={{ display: 'flex', height: '100vh' }}>
        <Palette />
        <Frame>
          <Element is={RootCanvas} canvas>
            {craftNode(env.page)}
          </Element>
        </Frame>
        <div
          style={{
            width: 320,
            padding: 12,
            borderLeft: '1px solid #ddd',
            fontFamily: 'system-ui, sans-serif',
            display: 'flex',
            flexDirection: 'column',
            gap: 8,
          }}
        >
          <div style={{ fontSize: 12, color: '#666' }}>Page: {name}</div>
          <div style={{ display: 'flex', gap: 8 }}>
            <SaveBar onSave={save} />
            <button style={btn} onClick={() => void load()}>
              Load
            </button>
          </div>
          <textarea
            value={json}
            readOnly
            spellCheck={false}
            aria-label="page JSON export"
            style={{
              flex: 1,
              resize: 'none',
              fontFamily: 'ui-monospace, monospace',
              fontSize: 12,
              border: '1px solid #ccc',
              borderRadius: 4,
              padding: 8,
            }}
          />
          {status && <div style={{ fontSize: 12, color: '#333' }}>{status}</div>}
        </div>
      </div>
    </Editor>
  )
}
