import { clearSession } from '../session'

// Baked-in behaviors — the "verbs" the behavior-bearing components run
// (docs/page-builder.md §3). The operator composes the component (placing it,
// setting its label token) but cannot rewire the action: that is what makes a
// component *behavior-bearing*. Each verb is self-contained — no discovery, no
// ceremony — so it is safe to bake in and to preview as a static affordance.

/** Sign the operator out: clear the local session marker and return to /login. */
export function signOut(): void {
  clearSession()
  window.location.assign('/login')
}
