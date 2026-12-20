import { StrictMode } from 'react'
import { createRoot } from 'react-dom/client'
import { initI18n } from '../shared/i18n'
import './index.css'
import App from './App.tsx'

// Gate first paint on i18n init: the locale files are same-origin fetches
// (index + resources), and rendering translated keys before init would flash
// raw keys. initI18n never rejects — a failed fetch degrades to raw keys,
// not a blank page.
initI18n().finally(() => {
  createRoot(document.getElementById('root')!).render(
    <StrictMode>
      <App />
    </StrictMode>,
  )
})
