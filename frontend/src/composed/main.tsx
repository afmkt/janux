import { StrictMode } from 'react'
import { createRoot } from 'react-dom/client'
import './index.css'
import { ComposedPage } from './ComposedPage'

createRoot(document.getElementById('root')!).render(
  <StrictMode>
    <ComposedPage />
  </StrictMode>,
)
