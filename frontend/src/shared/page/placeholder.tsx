import type { ReactNode } from 'react'
import './components.css'

// The renderer's fallback UI: a dashed box shown where a node can't be rendered —
// an unregistered component type (node-level) or an unavailable page
// (envelope-level). It lives in its own module so the renderer file keeps only
// its non-component API (renderNode / renderPage), satisfying
// react-refresh/only-export-components.
//
// Styled by the static `.jx-missing` class (components.css), never an inline
// style: the hosted CSP blocks inline `style` attributes (§2).
export function Placeholder({ message }: { message: string }): ReactNode {
  return <div className="jx-missing">{message}</div>
}
