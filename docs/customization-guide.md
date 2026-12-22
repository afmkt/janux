# Hosted-page customization — operator guide

How to rebrand janux's hosted pages (login, consent, device, admin, editor),
their transactional email, and their UI languages — with a text editor, a TOML
file, and one CLI command. No npm, no frontend build step, and no restart for
file edits.

[`customization.md`](customization.md) is the design document (resolution
chain, slot model, rationale). This guide is the operations companion: what to
do, in what order, and what to do when it misbehaves. Config-level semantics
(`pages_dir`, the mail `template` key) are summarized in
[`config.md`](config.md#configuration-file-based).

**The promise:** janux serves a complete, brand-neutral default UI from the
binary. Everything described here is an *override layer* — delete your files
(or the `pages_dir` declaration) and you are back to the shipped default,
never a broken page.

## What you can customize

| Slot file | Controls | Where it's consumed |
|---|---|---|
| `brand.css` | colors, fonts — one token (`--janux-primary`) re-themes pages **and** email | `<link href="/brand.css">` in every page; token-scanned for email |
| `brand.json` | product name + logo reference in the page chrome | fetched by the shell at boot |
| `logo.svg` / `logo.png` | the logo asset itself | page chrome `<img>`, email `{{ brand.logo_url }}` |
| `i18n/<locale>.json` | UI strings per language, plus email subjects | SPA fetch at boot; email subject lookup |
| `email-template.html` (+ `email-template.<lang>.html`) | email body template | Tera render at send time |
| `favicon.svg` | browser-tab icon | static asset chain |
| any other frontend file | full escape hatch — see [Overriding arbitrary files](#overriding-arbitrary-files) | static catch-all |

Every slot can live at the **tenant root** (applies to all of the tenant's
domains) or in a **per-domain subdir** (applies to one domain, overriding the
root file by name).

**Not in v1:** runtime/admin-API branding (everything is file-based),
database-backed per-organization themes, CID/base64 logo attachments in email,
persisted per-user language choice, translated admin console or editor
(language phase 1 covers the login/consent/device ceremony pages only).

## Mental model

Three facts make everything else simple:

1. **One override chain.** Every file janux serves — pages, slots, email
   templates — resolves per request:

   ```
   {pages_dir}/{domain-id}/{file}  →  {pages_dir}/{file}  →  embedded default  →  404
   ```

   First hit wins, per *file*. You keep only the files you actually override;
   everything else falls through to the binary.

2. **Files are read per request.** Editing `brand.css` on disk changes the
   next page load — no restart, no rebuild, no cache purge (slot files are
   served `Cache-Control: no-cache`). Restarting janux is only needed for
   `janux.toml` changes: `pages_dir` itself, the mail `template` name, mail
   backends.

3. **Overrides never brick the UI.** A missing file falls through to the
   embedded default; a stale fork after an upgrade degrades to janux defaults
   for anything it doesn't know (see [Upgrading](#upgrading-janux)). Branding
   failures are warnings, never broken pages — with one deliberate exception:
   an email template with a Tera *syntax* error fails the boot
   ([Email](#email)).

## Quickstart: rebrand in ten minutes

Goal: change the primary color, set a product name and logo, for every domain
of one tenant.

1. **Dump the scaffold** (janux must be installed; the server need not run):

   ```console
   $ janux dump-frontend ./pages
   Dumped 26 frontend files to ./pages (janux 0.1.0, marker .janux-version)
   ```

   This writes the embedded frontend — HTML entries, hashed bundles, and the
   readable slot defaults (`brand.css`, `brand.json`, `i18n/en.json`,
   `email-template.html`, `favicon.svg`) — plus a `.janux-version` marker stamping the
   binary version that produced them.

2. **Prune to what you override.** The chain falls back per file, so a
   minimal tree serves the embedded UI for everything you delete:

   ```console
   $ rm -rf ./pages/assets
   $ rm ./pages/login.html ./pages/consent.html ./pages/device.html \
        ./pages/admin.html ./pages/editor.html
   ```

   Keep `brand.css`, `brand.json`, `email-template.html`, `i18n/`. (Deleting the HTML
   entries is optional — they only matter if you intend to override them.)

3. **Edit the theme.** In `pages/brand.css`, change one line:

   ```css
   --janux-primary: #0f766e;   /* was #be4bdb (grape) */
   ```

4. **Set the identity.** In `pages/brand.json`:

   ```json
   {
     "name": "Acme ID",
     "logo": "logo.svg"
   }
   ```

   and drop your `logo.svg` next to it.

5. **Declare the root** in `janux.toml` (tenant level — one root per tenant):

   ```toml
   [[seed]]
   name = "acme"
   pages_dir = "/srv/janux/pages"
   domains = [{ id = "auth.acme.test", cors = [] }]
   ```

6. **Restart janux, reload the page.** Done — pages and email are rebranded.
   The email body picks up `--janux-primary` automatically (janux scans your
   `brand.css` for `--janux-*` tokens at send time); the name and logo come
   from `brand.json`.

Verify: open `/login` (theme + chrome), `curl -H 'Host: auth.acme.test'
http://localhost:8080/brand.css` (your fork is served), trigger a magic link
and check the inbox (email branding + subject).

## The override tree

```
pages/                        ← pages_dir (tenant root)
  brand.css                   # tenant-wide theme — inherited by every domain
  brand.json                  # tenant-wide identity
  logo.svg
  email-template.html                 # tenant-wide email body
  i18n/                       # RESERVED name — locale files live here,
    en.json                     # never treat i18n/ as a domain dir
    de.json
  app.acme.test/              # per-domain overrides
    brand.css                 # beats the root brand.css FOR THIS DOMAIN ONLY
    brand.json
  www.acme.test/              # (absent) — inherits the root wholesale
```

Rules that matter in practice:

- **Subdir names must equal domain ids exactly** — case-sensitive. A subdir
  named `App.Acme.Test` under domain `app.acme.test` is invisible on the
  Linux/Docker deploy target, and janux says so: a boot `WARN` names every
  subdir matching no registered domain id ("orphaned"). Rename or remove them.
- **A domain without a subdir is the normal state**, not a misconfiguration —
  janux never warns about it, and never fails.
- **Root-level files are inherited** by every domain; per-domain files override
  the same-named root file, nothing else.
- Hidden dirs (`.git/`, `.DS_Store` dirs) are ignored by the orphan scan;
  root-level files are never orphans.
- The tree is confined: request paths cannot escape `pages_dir` (percent-decoded
  and component-checked before any disk lookup).

## Theming: `brand.css`

The dumped `brand.css` is a **complete, documented fork-starter** — not a
placeholder. It carries the whole default theme: brand tokens, the Mantine
palette mappings, and dark-scheme derivations. Your workflow is to edit inside
it, not to write a theme from scratch.

### The one knob

```css
:root, :host {
  --janux-primary: #be4bdb;      /* brand color (Mantine grape-6 default) */
  --janux-on-primary: #ffffff;   /* text color on brand surfaces */
  --janux-font: 'Inter', system-ui, -apple-system, ...;
  ...
}
```

`--janux-primary` is the single theming knob: every primary surface (filled
buttons, links, light-variant tints, dark-scheme anchor) is mapped from it via
`color-mix()`, and the same token is scanned into email at send time. One line,
pages and email rebrand together.

`--janux-on-primary` exists because janux cannot compute contrast: if you pick
a light primary, set this to a dark text color yourself, or your CTA buttons
will be white-on-white.

### What the rest of the file is

- **The `--mantine-*` mappings** resolve the theme through Mantine's palette
  variables (which ship as literals in the hashed bundles). Leave them alone in
  the common case; a fork may re-point them at any palette.
- **The numbered scale** (`--mantine-primary-color-0..9`) references the grape
  palette for decorative tints. If your brand color is not a palette color and
  you want full-scale control, re-point these in your fork.
- **The dark-scheme block** derives dark-mode variants from the same token via
  `color-mix()` — a token change carries over automatically.

### Fonts

`--janux-font` is a font *stack*, and it must degrade to `system-ui`: webfonts
do not survive email clients, and janux serves under a strict CSP
(`font-src 'self'`) — you cannot hotlink Google Fonts. To use a real webfont on
pages, self-host it as an override asset:

```
pages/fonts/inter-var.woff2
```

```css
/* brand.css — relative to /brand.css, so /fonts/... resolves at the site root */
@font-face {
  font-family: 'Inter';
  src: url(/fonts/inter-var.woff2) format('woff2');
}
--janux-font: 'Inter', system-ui, sans-serif;
```

Email will fall back to the stack's system fonts — expected and fine.

### Constraints (CSP)

janux serves hosted pages under a strict Content-Security-Policy
(`style-src 'self'`, no inline scripts or styles — the login page is the most
phishing-sensitive surface there is), and **overrides get the same headers**.
Consequences:

- Theme through variables in `brand.css`. Inline `<style>` blocks or
  `<script>` in an overridden HTML file will be blocked by the browser.
- No external stylesheets, fonts, or images from other origins.
- `brand.css` is linked **last** in every page's `<head>` (deliberately — it
  must win over the bundled Mantine defaults). If you override an HTML entry
  wholesale, keep that `<link rel="stylesheet" href="/brand.css">` tag last.

## The captcha widget contract

When a tenant flips `captcha_enabled`, `/login` renders the ALTCHA
proof-of-work widget. Two override surfaces can silently break it — neither can
break the *gate*: verification is server-side (`src/captcha.rs`), so a broken
widget with the flag ON locks sign-in rather than bypassing it.

- **Do not touch `.altcha*` / `--altcha-*` in `brand.css`.** The widget's
  checkbox is an `appearance:none` input whose box is drawn entirely by the
  bundled `.altcha-*` rules and `--altcha-*` custom properties. `brand.css` is
  linked last and wins the cascade, so a rule that hides, restyles or invalidates
  any of them — or a blanket reset like `input { appearance: none; border: 0;
  background: none }` — produces the classic symptom: "I'm not a robot" and the
  ALTCHA logo on screen, an invisible checkbox, nothing to click. The shipped
  default `brand.css` contains no such rules; theme through `--janux-*` only.
- **A wholesale HTML override owns the bundle tags.** If you override
  `login.html`, keep the dumped hashed `<script>` / `<link>` tags verbatim (with
  `/brand.css` last). The chain falls back per *file*, so an override tree
  mixing one build's HTML with another build's `assets/` 404s the bundle and the
  widget (with the whole SPA) never renders; inline `<script>` is CSP-blocked
  anyway. Pruning `assets/` from the tree (as the Quickstart does) is safe only
  while the HTML entries stay the embedded ones.

The shipped build is guarded by the browser e2e suite:
`frontend/e2e/captcha.spec.ts` fails if the checkbox does not draw, so a
bundler change that makes it invisible again — e.g. a CSS feature downgrade
mangling the widget's `light-dark()` palette — cannot pass CI unnoticed.

## Identity: `brand.json` + logo

```json
{
  "name": "Acme ID",
  "logo": "logo.svg"
}
```

- `name` — product name, rendered in the page chrome above the title (all five
  SPAs; the admin console shows the name only) and in email
  (`{{ brand.name }}`, "Sent by …").
- `logo` — a path relative to the site root (`logo.svg` and `/logo.svg` both
  work). The file rides the same chain as everything else: root or per-domain.
- **Collapse-when-empty:** a manifest with neither key renders nothing; a
  declared logo whose file 404s also collapses (never a broken image). The
  shipped default is `{ "name": "Janux" }` with no logo key — the neutral UI
  is complete content, not an absent state.
- Prefer SVG; PNG works (same-origin serving, `img-src 'self' data:`).
- **In email**, the logo becomes an absolute URL derived from the magic link's
  origin (`https://auth.acme.test/logo.svg`). Gmail/Outlook block remote
  images by default — recipients may see an empty img box until they "load
  images". janux does not inline/attach logos (CID machinery is out of scope).

Per-domain identity works like everything else: `pages/app.acme.test/brand.json`
rebrands just that domain; the root manifest covers the rest.

## Email

### Template resolution

The mail backend's `template` key names the body template:

```toml
[seed.smtp]
host = "smtp.example.com"
port = 587
from = "noreply@acme.test"
template = "email-template.html"
verify_url = "https://auth.acme.test/login"
tls = "required"    # plain | opportunistic | required (default) | implicit (SMTPS, :465)
```

The name resolves through the same chain as every slot, per send:

```
{pages_dir}/{domain-id}/email-template.html → {pages_dir}/email-template.html → embedded email-template.html
```

Email is **domain-scoped** while mail *delivery* (relay, `from`) stays
tenant-level: a `www`-branded email never links into `app`'s pages, because
both template and brand resolve for the same domain.

### Customizing the body

Fork the dumped `email-template.html` and edit it. It is Tera; the context is:

| Variable | Value |
|---|---|
| `{{ link }}` | the magic link — **must appear in the output** (see below) |
| `{{ subject }}` | the resolved subject line |
| `{{ from }}` / `{{ to }}` | sender / recipient |
| `{{ brand.primary }}` | `--janux-primary` |
| `{{ brand.on_primary }}` | `--janux-on-primary` |
| `{{ brand.font }}` | `--janux-font` (a stack, degrading to system fonts) |
| `{{ brand.name }}` | `brand.json` name |
| `{{ brand.logo_url }}` | absolute logo URL — only set when the manifest declares a logo |

Any `--janux-*` token you add to `brand.css` shows up here automatically as
`{{ brand.<snake_case> }}` (`--janux-accent` → `{{ brand.accent }}`) — the scan
is generic, no code change needed. Two scan caveats: only **literal** values
are extracted (`#0f766e` yes; `var(...)`/`color-mix(...)` no — those are page-
side CSS concepts email clients can't consume), and the shipped template keeps
its own layout (card greys, spacing) template-owned; tokens own brand accents.

Keep the template's two CTA branches if you fork it — one HTML anchor and one
Outlook VML `v:roundrect`; Outlook ignores CSS `background-color` on anchors
and needs the `fillcolor`/`strokecolor` attributes.

### Validation: one hard failure, one warning

- **Tera syntax error → boot fails**, fail-closed (like `cookie_scope`): the
  shipped template and every tenant's configured template are parsed through
  each domain's chain at boot. Fix the template or boot stops.
- **Rendered output missing `{{ link }}` → WARN + send.** A heuristic must not
  brick a send, but a link-less magic-link email is visible damage, so janux
  logs it loudly: check your template references `{{ link }}`.

### Email language

Subjects are flat strings from the locale files
(`email.subjectLogin` / `email.subjectConfirm` — see
[Languages](#languages-i18n)); the body forks whole template **variants**:
`email-template.de.html` → `email-template.html` → embedded, through the same chain. The
language for a send is the SPA's active locale (sent with the request), falling
back to the browser's `Accept-Language`, validated against the locales you
actually ship (file presence). Nothing is persisted. So a German user with
`pages/i18n/de.json` and `pages/email-template.de.html` gets a German subject and a
German body; a domain shipping neither gets the English defaults.

## Languages: i18n

Phase 1 covers the **ceremony pages** (login, consent, device). The admin
console and editor stay English.

### Adding a language = dropping a file

```
pages/i18n/de.json      # German for every domain of the tenant
```

That's it — no config key, no restart, no allow-list. janux generates
`/i18n/index.json` per request (domain subdir ∪ tenant root ∪ embedded), and
the language dropdown offers exactly the locales whose files exist. Remove the
file and the language disappears the same way. English (`i18n/en.json`) always
ships embedded.

File naming is BCP-47: `de`, `de-DE`, `zh-Hans` — language (and optional
script/region) tags, not country codes.

### File format

Flat `key → string` JSON. The complete key list is the dumped `i18n/en.json`
— copy it, translate the values, keep the keys:

```json
{
  "login.title": "Anmelden",
  "login.subtitle": "Melden Sie sich an oder erstellen Sie ein Konto.",
  "email.subjectLogin": "Janux-Anmeldung"
}
```

- **Partial files are fine**: every missing key falls back to English, per
  key. Translate what you have; the rest degrades gracefully.
- **Keep the placeholders**: `{{name}}`, `{{email}}`, `{{mobile}}`,
  `{{status}}`, `{{client}}` are interpolated at runtime — a key that drops
  its placeholder silently loses the value.
- `email.subjectLogin` / `email.subjectConfirm` are the email subject lines
  (see [Email language](#email-language)).

### Runtime behavior

- Every page load negotiates from the browser's preferred languages
  (`navigator.languages`) against the available set — exact tag first, then
  language subtag (`zh-Hans-CN` → `zh-Hans` → `zh` → `en`).
- The dropdown appears when two or more locales exist, labelled with native
  names. The pick is **transient**: nothing is persisted (no cookie, no
  localStorage). Consequence: a pick does not survive navigation between the
  separate SPA documents (login → consent) or an email link's new tab — the
  landing page re-negotiates from the browser. As long as users keep their
  browser language, the whole ceremony is coherent.
- `lang`/`dir` attributes are kept in sync — right-to-left languages work.

## Overriding arbitrary files

The escape hatch: **any** file under `pages_dir` overrides the embedded
frontend at the same path (the static catch-all serves it through the chain).
This is how you replace an HTML entry, `favicon.svg`, or anything else.

Treat it as the power-user's accepted fragility:

- HTML entries reference **content-hashed bundles** (`assets/login-abc123.js`)
  that change on every janux build. An HTML override pins bundle names — after
  an upgrade the pin is stale unless you override the bundles too (which the
  `.janux-version` marker exists to help you notice). Prefer slot files over
  HTML overrides; the slots cover theme, identity, language and email without
  touching structure.
- If you do override an HTML entry: keep the `<link rel="stylesheet"
  href="/brand.css">` tag **last** in `<head>`, and remember the CSP — no
  inline scripts or styles.
- `favicon.svg` is not on the `no-cache` list (only `brand.css`, `brand.json`,
  `logo.svg/png`, `i18n/*.json` and HTML are) — after replacing it, a hard
  reload may be needed to see the change.
- A missing *arbitrary* file still 404s — the chain only guarantees resolution
  for files that exist in some tier.

## Upgrading janux

Your slot files are **override layers over a stable contract**, not copies of
build artifacts: they survive upgrades untouched. The contract evolves
additively — new tokens, new locale keys, new pages — and a stale fork
degrades softly:

| janux adds… | your stale fork… |
|---|---|
| a new `--janux-*` token | the new element renders in janux's default (bundled `var()` fallback) — not-yet-branded, not broken |
| new UI strings | missing keys fall back to English |
| a new page | the embedded UI serves it; override when you care |

The upgrade ritual (the boot drift check tells you when it's due):

1. Upgrade the binary. If your scaffold was dumped by a different version,
   boot logs `WARN … dumped by a different janux version`.
2. Dump fresh defaults into a **new** directory:
   `janux dump-frontend ./pages-new`.
3. Diff against your tree: `diff -r ./pages ./pages-new` — the new
   `brand.css` shows new tokens/mappings, the new `i18n/en.json` shows new
   keys.
4. Merge the deltas into your forked slot files (line-picking, not
   archaeology), then point `pages_dir` back (or in place) and restart.

Put `pages_dir` under version control with the rest of your ops config — the
merge workflow is only as good as the history behind it.

## Docker deployment

Mount your tree into the container and declare the *in-container* path:

```yaml
# compose.yml
services:
  auth:
    image: ghcr.example/janux:latest
    volumes:
      - ./pages:/app/pages:ro        # read-only is enough — janux never writes
      - ./janux.toml:/app/janux.toml:ro
```

```toml
[[seed]]
name = "acme"
pages_dir = "/app/pages"
```

Run `janux dump-frontend` on the host (or via `docker run --rm -v "$PWD/pages:/out"
<image> janux dump-frontend /out`) and edit on the host. The
[`examples/`](../examples) stack shows the shape: it bind-mounts the built
frontend at `/app/pages-override` and declares that as `pages_dir`.

Restart is needed for `janux.toml` changes (including `pages_dir` itself and
the mail `template` name); plain file edits inside the tree are live.

## Security model

- **Trust boundary = config access.** Overrides are file-based only: there is
  no upload API, no branding admin endpoint. Whoever can edit `janux.toml` and
  the `pages_dir` tree already holds the server's keys — janux adds no new
  privilege boundary.
- **Overrides get the same security headers** as the embedded frontend: strict
  CSP, frame denial, nosniff, HSTS. A scaffold that reintroduces inline
  scripts or styles is blocked by the browser — that is the point.
- **Paths are confined** under the root: percent-decoded, `..`-rejecting,
  component-checked before any disk lookup.
- Tenants created at runtime (`admin/tenant/create`) have no file entry,
  therefore no `pages_dir` — they get the embedded UI, unchanged.
- The login ceremony stays compiled and CSP-locked: files drive data, tokens
  and text — never rendering structure.

## Troubleshooting

| Symptom | Cause | Fix |
|---|---|---|
| Theme/name/logo changes don't show | `pages_dir` not declared, or wrong path (container path vs host path) | Check the boot logs for the warnings below; `curl -H 'Host: <domain>' http://host/brand.css` — is your fork served? |
| `WARN … pages_dir root does not exist` | Path typo, or not mounted yet in Docker | Fix the path or the mount; janux serves the embedded UI until then |
| `WARN … dumped by a different janux version` | Scaffold predates the running binary | [Upgrade ritual](#upgrading-janux): re-dump fresh, diff, merge |
| `WARN … has no .janux-version marker` | Tree not produced by `dump-frontend` | Fine if intentional; drift detection just can't help you |
| `WARN … subdir(s) match no registered domain id` | Typo, case mismatch (`App.Test` vs `app.test`), or leftover from a deleted domain — those files are never served | Rename the subdir to the exact domain id, or remove it |
| Boot fails: `invalid email template at domain …` | Tera syntax error in the resolved template | Fix the template; janux is fail-closed here by design |
| `WARN … rendered email template does not contain the magic link` | Template fork dropped `{{ link }}` (or hides it in an untaken branch) | Recipients would get a link-less email — restore `{{ link }}` in the template |
| German (etc.) not offered in the dropdown | File missing or misnamed (`i18n/German.json`?) | Name it `i18n/de.json` (BCP-47); check `curl http://host/i18n/index.json` lists it |
| Some strings still English | Your locale file is partial, or the key is new since your fork | By design (per-key fallback); diff against the fresh `i18n/en.json` after upgrades |
| Language pick lost after navigating login → consent | Nothing is persisted — each page re-negotiates from the browser | Expected; keep users on their browser language, or revisit persistence if it ever matters |
| Logo missing in email but fine on pages | Gmail/Outlook block remote images by default | Expected caveat; "load images" reveals it — janux doesn't attach logos |
| Favicon override invisible | `favicon.svg` is browser-cached (not on the no-cache list) | Hard reload; consider a cache-busting filename |
| Page unstyled / theme gone after editing `brand.css` | CSS syntax error in your fork (the whole sheet is replaced, not merged) | Validate the file; the chain replaced the default wholesale — a broken fork means no theme at all |
| Checkbox invisible on `/login` with captcha enabled — only "I'm not a robot" and the ALTCHA logo show | `brand.css` touches `.altcha*` / `--altcha-*`, or the override tree mixes one build's HTML with another's `assets/` | Theme through `--janux-*` only; keep dumped bundle tags in HTML overrides — see [The captcha widget contract](#the-captcha-widget-contract) |

Boot warnings are `WARN`-level log lines; in the examples stack:
`docker compose logs auth | grep -i WARN`.

## Reference

| Thing | Where |
|---|---|
| Slot defaults (theme sheet, manifest, locale keys, email template) | `frontend/public/` — dumped by `janux dump-frontend` |
| `pages_dir` config semantics | [`config.md`](config.md#configuration-file-based) |
| Design rationale (chain, slots, rejected alternatives) | [`customization.md`](customization.md) |
| Chain serving, drift/orphan checks, caching | `src/pages.rs` |
| Boot map + warnings | `src/server.rs` (`load_pages_dirs`) |
| Email render, brand scan, template chain, validation | `src/email.rs` |
| Locale index route | `src/router.rs` (`GET /i18n/index.json`) |
| Shell chrome (brand mount, language switcher) | `frontend/src/shared/Brand.tsx`, `LanguageSwitcher.tsx` |
| Docker example | `examples/oauth2-provider-client/compose.yml`, `examples/oauth2-provider-client/janux.example.toml` |