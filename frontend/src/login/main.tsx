import { StrictMode } from 'react'
import { createRoot } from 'react-dom/client'
// ALTCHA captcha web component — the CSP-safe "external" build: no blob:
// workers (the hosted-page CSP has no worker-src blob:) and no runtime
// <style> injection (style-src 'self'). Styles ship as a same-origin bundle;
// the PoW worker is registered below for the algorithm the server issues
// (PBKDF2/SHA-256, see src/captcha.rs). The type-only import augments React's
// JSX intrinsics for <altcha-widget> and declares the $altcha global.
import 'altcha/external'
import 'altcha/altcha.css'
import type {} from 'altcha/types/react'
import Pbkdf2Worker from 'altcha/workers/pbkdf2?worker'
import { initI18n } from '../shared/i18n'
import './index.css'
import App from './App.tsx'

$altcha.algorithms.set('PBKDF2/SHA-256', () => new Pbkdf2Worker())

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
