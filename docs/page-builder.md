# Tenant page builder — design (not implemented)

> **Status:** design record only — no code has been written. The build is future
> work. This document captures the converged direction, the constraints that shape
> it, and the decisions still open, so implementation can start from a clear
> picture instead of re-opening the reasoning.

Make the Janux auth frontend **JSON-driven and tenant-editable**. Janux ships a
component library and a set of standard page templates; a tenant's operator
assembles their own pages in a visual editor built on
[craft.js](https://craft.js.org/); the editor emits a page JSON that Janux stores
per tenant and renders. Branding (color, logo, font, radius) and page layout
become data an operator changes — not a code change Janux has to ship.

The premise that makes this safe: **the security boundary is the API, not the
frontend.** Janux enforces security at the API (OIDC protocol, session validation,
role checks, rate limiting); the frontend is a client over it. Letting a tenant
compose its own pages therefore does not weaken Janux's security model.

---

## 1. Why this shape

The direction converged through the framings below, recorded so the reasoning is
not re-litigated at build time.

1. **A content editor for the whole frontend (Puck).** Rejected. A content canvas
   edits *content*, while the auth frontend is an interactive *application* — a
   state machine (WebAuthn / OTP / magic-link phases). A content editor cannot
   express that behavior, and the strict CSP (§2) blocks its runtime styles.
2. **A theme config (JSON tokens) only.** Viable, and still the right foundation
   for *branding* — but too narrow: it covers color / font / logo, not page
   composition.
3. **Adopted — a craft.js visual page builder.** craft.js is a framework for
   building drag-and-drop *page editors*: exactly the "build an editor on top"
   use case. Janux provides the components; the editor composes them; the output
   is JSON. The theme config is subsumed, not discarded — branding tokens are one
   of the things the page JSON carries.

---

## 2. Constraints

These shape every decision below.

- **Strict CSP.** Hosted pages are served under `style-src 'self'` /
  `script-src 'self'` with no `unsafe-inline` / `unsafe-eval` (`src/pages.rs`,
  asserted by a test). Runtime `<style>` injection and inline styles are blocked —
  which is why Mantine's theme variables ship as a static `theme.css` today. A
  craft.js **editor** leans on runtime styles, so it cannot run as a Janux-served
  route without relaxing that CSP.
- **Auth behavior stays code.** The WebAuthn ceremony, the OTP / magic-link phase
  machine, and the API orchestration are hand-written React. Operators *compose*
  these components; they do not rewrite them. "JSON-driven" means the page
  *composition* is JSON, not the behavior.
- **Existing theming is shared.** All four SPAs (login, admin, consent, device)
  already share one `ThemeProvider` (`frontend/src/shared/theme.ts` +
  `theme.css` + `providers.tsx`). A per-tenant theme lands there.
- **Multi-tenancy is by domain.** Janux already resolves a tenant from the request
  `Host`; per-tenant page JSON follows the same resolution.

---

## 3. Architecture

```mermaid
flowchart TD
  lib["Janux component library<br/>+ page templates"] --> ed["Editor (craft.js)<br/>operator assembles a page"]
  ed -->|emits| json["Page JSON<br/>(per tenant)"]
  json --> srv["Janux server<br/>serves per domain"]
  srv --> fe["SPAs render<br/>the page JSON"]
```

Three pieces, in dependency order:

1. **Component library** — the "user components" craft.js resolves: auth-flow
   components (login form, OTP, passkey), layout primitives, and the standard page
   templates. Hand-written React; the editor and the renderer both consume it, so
   the editor's preview is exactly what end users get.
2. **Editor** — a craft.js app where an operator drags the library into a page and
   tunes its tokens. The bulk of the new work.
3. **Renderer** — the SPAs load a tenant's page JSON and render it through the same
   library. Branding tokens are applied as CSP-safe, server-rendered per-tenant CSS
   (an external stylesheet), not runtime injection.

---

## 4. Decisions

The direction is settled (craft.js page builder, §1). The scoping calls below are
**proposed defaults**, not yet confirmed — each changes the build:

| # | Decision | Proposed default | Alternative |
|---|----------|------------------|-------------|
| 1 | Who runs the editor | Tenant operators, self-service | Janux ops on their behalf |
| 2 | What is editable | Composition + tokens + content | Composition only |
| 3 | Consent page | **Fixed** (not editable) | Editable |
| 4 | Where the editor lives | Separate app, own CSP | A Janux route (requires CSP relaxation) |
| 5 | Relationship to current SPAs | Replace, over time | Sit alongside |

The two that carry weight:

- **Consent page fixed.** It is the one surface where a misleading page is a live
  phishing risk — it is what stops a user approving a malicious client. Keeping it
  out of the editable surface removes that risk regardless of the API boundary.
- **Editor as a separate app.** The strict CSP blocks an embedded editor's runtime
  styles; a separate origin with its own CSP avoids relaxing Janux's page security
  to host the editor.

---

## 5. Non-goals

- Not a general content CMS or marketing-page tool — the editable surface is the
  auth / admin pages.
- Not rewriting the auth behavior — operators compose components, they do not
  replace the state machine.
- Not weakening the hosted-page CSP to host the editor.

---

## 6. Open questions for build time

- **Storage + versioning** of per-tenant page JSON: where it lives, how it is
  migrated, how a bad page is rolled back.
- **Component inventory** to ship first: which auth-flow + layout components
  become "user components".
- **Render-time validation / sandboxing**: what a malformed or malicious page can
  do, and how the renderer contains it.
- **Branding token delivery**: whether tokens ride the existing `theme.css`
  mechanism or a new server-rendered per-tenant stylesheet.