import { StrictMode } from 'react'
import { createRoot } from 'react-dom/client'
import { initI18n } from '../shared/i18n'
import './index.css'
import App from './App.tsx'
import { ErrorBoundary } from './ErrorBoundary'

// Gate first paint on i18n init: the locale files are same-origin fetches
// (index + resources), and rendering translated keys before init would flash
// raw keys. initI18n never rejects — a failed fetch degrades to raw keys,
// not a blank page.
initI18n().finally(() => {
  createRoot(document.getElementById('root')!).render(
    <StrictMode>
      {/* Final net: anything below that still escapes the inline panel guard
          (app shell, session gate, console chrome) lands here — a rendered
          error notice, never an unmounted blank page. */}
      <ErrorBoundary>
        <App />
      </ErrorBoundary>
    </StrictMode>,
  )
})
