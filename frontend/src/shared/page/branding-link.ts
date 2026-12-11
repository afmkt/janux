// The per-tenant branding as a CSP-safe external stylesheet (docs/page-builder.md
// §8, M8) — the delivery that replaces the global static `theme.css` for branding.
//
// The stylesheet is appended at runtime rather than baked into the HTML so it is
// same-origin (`style-src 'self'` admits an external `<link>`, unlike a runtime
// `<style>`, which the hosted CSP blocks) and so it layers *after* the static
// theme.css, where it wins the cascade. It is used by the composed renderer
// (ComposedPage) and the existing admin console (admin/App.tsx) alike.
//
// Returns the effect cleanup that removes the link on unmount.
export function linkBrandingCss(name: string): () => void {
  const link = document.createElement('link')
  link.rel = 'stylesheet'
  link.href = `/page/css?name=${encodeURIComponent(name)}`
  document.head.appendChild(link)
  return () => {
    document.head.removeChild(link)
  }
}
