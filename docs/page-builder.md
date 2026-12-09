# Tenant page builder — design (not implemented)

> **Status:** design record only — no code has been written. The build is future
> work. This document captures the converged direction, the constraints that shape
> it, the decisions now settled (marked in §4), and the questions still open, so
> implementation can start from a clear picture instead of re-opening the
> reasoning.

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
  lib["Component library — the vocabulary<br/>(behavior + layout components, code)"] --> ed["Editor (craft.js)<br/>page-agnostic; operator composes a page"]
  tmpl["Page templates — the sentences<br/>(default compositions = page JSON, data)"] -->|initial canvas| ed
  tmpl -.->|fallback when no stored JSON| fe
  ed -->|emits| json["Page JSON<br/>(per tenant + domain)"]
  json --> srv["Janux server<br/>serves per domain"]
  srv --> fe["SPAs render<br/>the page JSON"]
```

Four artifacts:

1. **Component library** — the *vocabulary*: the code the editor composes with.
   Auth-flow components (login form, OTP, passkey) that encapsulate behavior, and
   layout / branding primitives that do not. Hand-written React; the editor and
   the renderer both consume it, so the editor's preview is exactly what end users
   get. The library is page-type-agnostic — it does not know what a "login" or
   "admin" page is.

2. **Page templates** — the *sentences*: curated default compositions (page JSON)
   shipped as the starting point for each page type. A template is **data, not
   code** — an instance of the page JSON format. One artifact, two roles: the
   editor's initial canvas, and the renderer's fallback when no tenant JSON is
   stored (§5). An earlier draft listed templates inside the component library;
   that would re-introduce page-specificity into a page-agnostic editor (§4) and
   is corrected here.

3. **Editor** — a craft.js app where an operator drags the library into a page and
   tunes its tokens. The bulk of the new work. Page-agnostic: one editor for every
   page type; "login-ness" / "admin-ness" lives in the template and the storage
   key, not in the editor.

4. **Renderer** — the SPAs load a tenant's page JSON and render it through the same
   library. Branding tokens are applied as CSP-safe, server-rendered per-tenant CSS
   (an external stylesheet), not runtime injection. With no stored JSON — or a
   malformed one — the renderer falls back to the page template.

The library / template line, as a per-piece rule:

- **Auth behavior** — state machines, API orchestration → core code, never exposed.
  JSON cannot express it.
- **Behavior-bearing components** — login form, OTP, passkey → library. They
  encapsulate a behavior unit; the editor sets their content tokens but cannot
  rewire them.
- **Presentational primitives** — layout, branding, form chrome → library. The
  freely-draggable palette.
- **One-off structure** that only makes sense in one arrangement → template
  composition. Arrange existing primitives; do not mint a component for it.

The test: *"Would a second page or a second tenant place this piece
independently?"* Yes → library. No, and it has no behavior → compose it inline in
the template. Behavior goes to the library regardless of the test. Keep the
template thin: structure accumulating in a template means a missing component
(extract it) or over-engineering (a template is a few dozen lines of JSON
arranging primitives, not a framework).

---

## 4. Decisions

The direction is settled (craft.js page builder, §1). The scoping calls below are
now **partly confirmed** — confirmations are marked, the rest remain proposed
defaults. Each changes the build:

| # | Decision | Resolution | Status |
|---|----------|------------|--------|
| 1 | Who runs the editor | Tenant operators, self-service — the admin nav links to the editor | Confirmed |
| 2 | What is editable | Composition + tokens + content (alt: composition only) | Proposed |
| 3 | Consent page | **Fixed** — not in the editable surface (the editable list is login + admin) | Confirmed |
| 4 | Where the editor lives | **A separate route** — own HTML entry + own CSP, linked from the admin nav; not an embedded admin section, not a separate origin | Confirmed |
| 5 | Editor page-awareness | **Page-agnostic** — one editor for every page type; "login-ness" / "admin-ness" lives in the template + storage key | Confirmed |
| 6 | Page JSON storage | Tenant Config store, `page.<domain>.<name>` key (§5) | Proposed |
| 7 | Rollout order | **Editor-first** — build library + templates + editor, build pages in the editor, then mount (§6) | Confirmed |
| 8 | Relationship to current SPAs | Replace, over time (alt: sit alongside) | Proposed |

The ones that carry weight:

- **Consent page fixed.** It is the one surface where a misleading page is a live
  phishing risk — it is what stops a user approving a malicious client. Keeping it
  out of the editable surface removes that risk regardless of the API boundary.
- **Editor as a separate route.** The strict CSP blocks an embedded editor's
  runtime styles. CSP is per-response, so a distinct route can carry its own
  relaxed CSP without relaxing Janux's login / consent / device pages. It is not a
  section inside the admin bundle (that would force relaxing the admin console's
  CSP — the highest-privilege session) and not a separate origin / service (no
  CORS or cookie pain; same origin).
- **Editor is page-agnostic.** From the editor's perspective there is no difference
  between a login page, an admin page, or any other page. "Login-ness" is data (a
  template + a storage key), not editor logic. This is what forces the page
  template to be data rather than code (§3).

---

## 5. Storage and versioning

Page JSON lives in the **tenant Config store** (`src/config.rs` — the `Config`
model on `Tenant`, a per-tenant DB), the same migration-free pattern as
`pages.<domain>` and `session.*.<domain>`. Key: `page.<domain>.<name>` (e.g.
`page.localhost.login`). Value: a versioned envelope — `{"schema": 1, "page":
{...}}` — so the inner shape can change later without a key change; the renderer
validates the schema first and falls back on mismatch.

- Per-tenant isolation falls out for free; no new table, no migration surface.
- **Rollback (v1):** one key, overwritten on save; rollback = re-save the default
  or import a previous export. The editor offers **export / import** so operators
  keep their own copy (matching the pages_dir philosophy: operator edits live in
  version control, not in place). A `.prev` key or history table is a later
  convenience if one-click rollback proves wanted.
- **Rejected:** a new `Page` table (more code, no gain at this scale — revisit if
  draft / published / audit is ever wanted); the filesystem (the editor writes via
  API; FS writes conflict with the config-file-only premise and container
  deploys).
- **Naming caveat:** `page.<domain>.<name>` sits one character from the existing
  `pages.<domain>` (override-dir) key. Distinct enough for `config_list` prefixes,
  but confusing to a human — pick the namespace deliberately (`pagedata.` is the
  collision-avoiding alternative).

**No page-JSON seeding in v1.** The editor is the only write path. Seeding is
declarative / upsert-only (boot re-applies it) while editor state is mutable, so a
seed that upserts page JSON would clobber operator edits on every restart.
Seed-if-absent (provision a default, the editor takes over after) is a cheap later
convenience for provisioning branded tenants at scale.

**pages_dir precedence.** If a domain has a `pages_dir` override for a file, that
file wins and page JSON is not consulted — the override replaces the whole bundle,
including the renderer. Page JSON only composes *within* the embedded SPA. Avoid a
three-way precedence.

**The editor API creates a privilege boundary `pages.rs` deliberately avoided.**
Its header notes overrides are config-file-only so "no upload API (and no new
privilege boundary) exists." Self-service is the point (§4 #1), so this is
justified — but make it deliberate:

- *Who:* tenant `admin` role for its own domains; `root` cross-tenant.
- *What:* JSON is schema-validated on save (unknown component types rejected) and
  can only compose library components — never arbitrary HTML / script. The worst
  case is a misleading-but-functional composition, the same risk class as today's
  pages_dir overrides, with the CSP still applied at render.
- The consent page stays fixed (§4 #3): the editor's page list simply does not
  offer it.

---

## 6. Rollout

**Editor-first**, then mount:

1. Build the **component library + page templates + editor**.
2. **Gradually build** the login / admin (and other) pages in the editor.
3. **Mount** the built pages onto the official router.

There is no chicken-and-egg: the editor's canvas is a self-sufficient renderer for
composition and branding (it renders the library standalone), so the editor does
not depend on the production renderer. The production renderer is the last piece,
added at mount.

Two dependencies this order leans on:

1. **The canvas must be a faithful renderer.** "Editor preview == what end users
   get" has to hold for composition and branding, or pages are built against a
   lie. The editor-first order depends on this hardest.
2. **The fallback is the safety net, and it is order-independent.** The moment a
   page is mounted at `/login`, a missing or malformed JSON must never break
   login. Design that in from the start — the mount step is exactly when it matters
   most.

One caveat the order surfaces: **behavior-bearing components cannot run a live
WebAuthn / OTP ceremony in the canvas.** They need a preview mode (a static or
mocked render) distinct from their production render. That affects what a
"component" even is — budget for it when defining the component contract.

Where a nudge remains: validate the component contract against a *real* renderer as
early as possible, not at mount. If the canvas is faithful (dependency 1), that is
largely satisfied.

---

## 7. Non-goals

- Not a general content CMS or marketing-page tool — the editable surface is the
  auth / admin pages.
- Not rewriting the auth behavior — operators compose components, they do not
  replace the state machine.
- Not weakening the hosted-page CSP to host the editor.

---

## 8. Open questions for build time

Still open:

- **Component inventory** to ship first: which auth-flow + layout components
  become "user components".
- **Branding token delivery**: whether tokens ride the existing `theme.css`
  mechanism or a new server-rendered per-tenant stylesheet. It must stay CSP-safe
  (static CSS, not runtime injection).

Resolved since the first draft (see §5): **storage + versioning** and **render-time
validation / sandboxing** — schema-validated save, library-only components,
fallback-on-load. What a malicious *composition* can still do is bounded by the
CSP; revisit if the editable surface grows.