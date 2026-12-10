import { createRoot } from 'react-dom/client'
import './index.css'
import App from './App.tsx'

// Rendered without <StrictMode> (the other SPAs wrap in it): craft.js mounts a
// single stateful editor whose DOM connectors attach through ref callbacks, and
// StrictMode's development-only double-mount would re-run those connectors.
createRoot(document.getElementById('root')!).render(<App />)