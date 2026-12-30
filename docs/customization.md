# Hosted-page customization: theming, branding, i18n, email templates

> **Operator?** This is the design document — the rationale, the settled
> decisions, and the handoff notes for future sessions. For the how-to
> (scaffold, theming, identity, email, languages, upgrades, troubleshooting)
> see the operations guide: [`customization-guide.md`](customization-guide.md).

**Status: design settled in discussion (2026-12-20). Implementation COMPLETE
for the settled scope — phases 1–7 landed (overnight + morning session):
1. Serving mechanics — tenant-level `pages_dir` root + per-domain subdirs, the
   `{root}/{domain-id}/{rel}` → `{root}/{rel}` → embedded chain, eager boot
   mapping, root-level `check_drift`, orphan-subdir boot WARN (#11(b)),
   `cache_control` extended to mutable slot files, `DomainDTO.pages_dir`
   removed (clean break).
2. Build contract — shipped `brand.css` default theme (token contract, emitted
   unminified via `public/`) + `brand.json` neutral manifest; `/brand.css`
   link hook in all five HTML entries moved LAST in `<head>` by the
   `brand-css-last` Vite plugin (functionally required: the Mantine core
   bundle defines conflicting blue defaults, last-wins is what makes the
   mapping hold); `dump-frontend` pulls the embedded dist — email templates
   merged into it (`frontend/public/email-template.html` rides the build like
   `brand.css`), so ONE embed feeds the whole scaffold.
3. Shell chrome — `BrandMount`/`BrandName` (collapse-when-empty, manifest-
   driven) across all five SPAs; the admin "Janux" hardcode is gone.
4. Token consolidation — the `--mantine-primary-color-*` mappings are now
   TOKEN-DRIVEN (`--janux-primary` is the single knob, verified by screenshot:
   default renders grape-identical, a one-token fork re-brands everything);
   `theme.ts` documented as the JS-side half, brand.css the CSS-side truth.
5. Email — `email-template.html` tokenized (grape-canonical per #3; hardcoded indigo
   gone), brand context (`--janux-*` scan + `brand.json` identity + absolute
   `logo_url`) injected per send through the same chain (`read_chain` /
   `read_template`); the legacy hardcoded `email-template.html` fallback quirk fixed.
   Verified live: a real request renders the tokenized email (screenshot).
6. i18n (phase 1 surface: login/consent/device) — `initI18n` gates first
   paint; `/i18n/index.json` generated per request from the chain + embed
   (`pages::locale_index`; file presence = availability, #9); `en.json`
   shipped as the stable-path artifact with every extracted key; flat dotted
   keys (`keySeparator`/`nsSeparator` off); browser-locale negotiation with
   BCP-47 granularity, nothing persisted; `LanguageSwitcher` (native names via
   `Intl.DisplayNames`, hidden below two locales); `lang`/`dir` kept in sync
   (RTL for free). Verified live: a `de-DE` browser renders German with
   per-key English fallback from a partial override file. `i18n/` is a
   RESERVED subdir in the orphan scan (not a domain dir).
7. Email side (#6/#7 derived once the UI settled) — request-time `lang`
   signal (`email/request` + `email/add` carry the SPA's active locale;
   `Accept-Language` fallback; validated against `locale_index` — the same
   availability source as the dropdown; nothing persisted); body language =
   **template variants** (`email-template.de.html` → `email-template.html` through the same
   chain — email copy is markup-bound, so it forks whole templates instead of
   flattening into locale keys); subjects = flat strings from the locale
   files (`email.subjectLogin`/`subjectConfirm`, seeded from `en.json`);
   #7 split by error class: Tera syntax → fail boot, missing `{{ link }}` →
   WARN + send. Verified live: a `lang: de` request renders a German subject
   and a German variant body with brand tokens intact.
   Lib tests (469) + clippy + vitest (39) + Playwright e2e (13) green.**
Rev 2 adds [Build contract](#build-contract) and [Bootstrap and sync](#bootstrap-and-sync),
and resolves open issues #8 and #10. Rev 3 resolves #1–#5: clean-break
migration, operator-written `brand.json`, grape as the canonical brand,
ceremony-pages-only i18n phase 1, react-i18next. Rev 4 resolves #12 (v1 token
list, expansion designed for) and postpones #6/#7 (email-side decisions,
revisited after the UI side). Rev 5 resolves #9 (file presence = locale
availability; browser locale the sole default; selection not persisted) and
dissolves #11(a) under the uniformity principle: every slot ships an embedded
default with real content — one rendering mechanism, the chain always
resolves. Rev 6 resolves #11(b): boot-time **warn** for orphaned override
subdirs (a subdir matching no registered domain id), **silence** for domains
without subdirs (the normal, supported state), and **never fail** — janux must
be fully usable without branding. Rev 7 (2026-12-20) derives and implements
the email side once the UI settled: #6 (request-time `lang` signal validated
against the locale index, template language variants, locale-file subjects)
and #7 (boot-time syntax validation + send-time link warn) — the provisional
leanings held, plus one derivation: email copy is markup-bound, so it forks
whole template variants instead of flattening into locale keys (the opposite
derivation from UI strings, which ARE flat). **All twelve issues closed or
postponed-by-design; none open.**
This document is the handoff for future sessions. Decisions carry a status
marker:

- **[settled]** — agreed in design discussion; do not re-litigate without new information
- **[leaning]** — recommended direction, confirm at implementation time
- **[open]** — undecided; collected in [Open issues](#open-issues) with enough
  context to resume cold

## Problem

janux serves one embedded frontend (rust_embed over `frontend/dist`,
`src/pages.rs:43`) to every tenant and domain. Three gaps make real-world
customization impractical today:

1. **No theming/branding knobs.** The brand theme is two source files
   (`frontend/src/shared/theme.ts` — `primaryColor: 'grape'` is "the one knob
   to rebrand" — and the static `theme.css` that exists because the strict CSP
   blocks Mantine's runtime style injection). An operator customizing the UI
   through the existing `pages_dir` override must edit **minified, content-hashed
   build artifacts**: fragile, unreadable, and pinned across janux upgrades
   (an HTML override references bundle names that change every build — the
   `.janux-version` drift marker exists precisely because of this). And
   `dump-frontend` — the operator's only starting point today — emits HTML
   entries and hashed bundles: no readable theme file exists in the shipped
   artifact, and the minifier strips documentation from the bundles
   (verified: zero comments in `dist/assets/providers-*.css`). See
   [Build contract](#build-contract).
2. **No i18n.** No i18n dependency in `frontend/package.json`, every string
   hardcoded in the five SPAs (e.g. `ERROR_TEXT` in `frontend/src/login/App.tsx:27`),
   `lang="en"` baked into all five HTML entries, no language switcher, no shared
   page chrome at all.
3. **Email templates are decorative.** The `template` field in `[seed.smtp]` is a
   disk-first path with an embedded fallback (`src/email.rs:311-318`), but:
   - the examples' `template = "verify.html"` resolves to `/app/verify.html`,
     which does not exist → silently falls back to the embedded template;
   - the fallback hardcodes `verify.html` regardless of the configured name;
   - the Tera context is four placeholders (`link`, `subject`, `from`, `to`) —
     nothing brand-related;
   - subjects are hardcoded server-side (`"Janux login"` `src/email.rs:434`,
     `"Confirm your email"` `src/email.rs:1142`);
   - the shipped template hardcodes indigo `#4f46e5` and "Janux Auth"
     (`template/email/verify.html:45,49,72,78,98`) — **off-brand with the
     pages**, whose theme is grape;
   - no boot-time validation (a Tera syntax error surfaces at send time,
     against janux's fail-closed-at-boot philosophy, e.g. `cookie_scope`);
   - undocumented in `docs/config.md`.

The `pages_dir` plumbing itself is sound (file-based, per-request reads,
per-file fallback, confined paths) — what's missing is the **surface**: a
convention of well-named slot files instead of "dump the dist and figure it
out."

## Fairness test (design goal)

> Can an operator who can edit TOML and CSS, but never runs npm, accomplish
> branding + language + email customization?

With the slot model below: yes. With today's full-dist override: barely.
Everything else in this document serves this test.

## Current state (grounded inventory)

| Fact | Where |
|---|---|
| `pages_dir` is per-domain on `domains = [...]` entries, file-based, never stored | `src/domain.rs:23-27`, `docs/config.md` (§ Configuration (file-based)), `examples/oauth2-provider-client/config/janux.toml:19` |
| Boot map `domain → PathBuf`, canonicalized, drift-checked | `src/server.rs:462,509-528` |
| Two-tier per-file serve: disk (confined) → embedded → 404; per-request reads = hot reload | `src/pages.rs:133`, `:98` |
| `Cache-Control: no-cache` only for `.html`; everything else gets no directive | `src/pages.rs:124-127` |
| Strict CSP (`style-src 'self'`, no inline anything) on all hosted responses; overrides get the same headers | `src/pages.rs:205-246` |
| Full Mantine color scales exist as literals in the built bundle (`--mantine-color-blue-6:#228be6` etc. in `dist/assets/providers-*.css`) → re-theming by remapping variables is viable | verified in build output |
| Five Vite entries; hashed bundles; shared seam is `frontend/src/shared/providers.tsx` (ThemeProvider) — but no shared visual chrome | `frontend/vite.config.ts:16-23` |
| Magic-link landing ORIGIN follows the requesting domain's issuer | `src/email.rs:349-384` |
| `prepare_magic_link` already receives `domain: &str` where `render_email` is called | `src/email.rs:411-420` |
| `ServerState.mail` is already a domain-keyed map | `src/server.rs:470` |
| Email render: per-send Tera, template disk-first/embedded-fallback | `src/email.rs:311-331` |
| Email templates live in their own `rust_embed` (`template/email/`); `dump_frontend` iterates only the frontend `Assets` embed | `src/email.rs:307-309`, `src/pages.rs:63-84` |
| Build emits hashed bundles for all JS/CSS; stable-path files survive verbatim via `frontend/public/` (favicon.svg, icons.svg appear unhashed in dump output); the minifier strips every comment from bundled CSS (verified: zero in `providers-*.css`) | verified against `frontend/dist` + a `dump-frontend` run |
| Per-entry CSS is thin and variable-driven (`var(--mantine-color-body, #fff)` in admin, `body{margin:0}` in login) — runtime overrides can reach it; JSX-pinned Mantine `color` props are the exception (audit needed) | `frontend/src/admin/index.css:27`, `frontend/src/login/index.css` |

## Settled design

### One subsystem, not three

Theming, branding, i18n and email are **one "hosted-page customization"
subsystem**: the same directory, the same resolution chain, the same file-based
lifecycle, one shared shell component in the frontend. They share a config
vocabulary; their renderers necessarily differ (CSS variables for pages, Tera +
inline styles for email — email clients support neither external CSS nor JS).

### Directory layout: tenant-level root, per-domain subdirs **[settled]**

`pages_dir` moves from per-domain to **tenant-level**; it is always a root, and
subdirectories are keyed by domain id:

```toml
[[seed]]
name = "acme"
pages_dir = "/app/pages"
domains = [{ id = "app.acme.test", cors = [] }, { id = "www.acme.test", cors = [] }]
```

```
pages/
  brand.css            # tenant-wide defaults, inherited by every domain
  brand.json
  email-template.html
  i18n/
    de.json
  app.acme.test/
    brand.css          # overrides the root's file for this domain only
  www.acme.test/       # absent subdir = fully inherits the root
```

Tenant-level root gives forced semantics (no root-vs-leaf guessing) and matches
janux's existing config shape (tenant-level `[seed.smtp]` beside per-domain
`domains` entries). A single-root `pages_root` sugar knob (janux auto-appends
the domain id) is **deferred** — the layout above needs no new resolution code.
The move is a **clean break** (Open issue #1 resolved): janux is under
development, nothing is deployed, nothing migrates — the per-domain
`pages_dir` field is removed, not kept as a dual knob with precedence rules.
One shape, one semantics.

### Resolution: one three-tier chain for every file **[settled]**

```
{root}/{domain-id}/{rel}  →  {root}/{rel}  →  embedded asset  →  404
```

This extends the existing two-tier chain in `pages::serve` (`src/pages.rs:133`)
by one tier; every slot and every arbitrary override file rides it:

- **Sharing works**: a domain with no subdir inherits the tenant root wholesale
  (no duplication, no symlinks).
- **The escape hatch survives**: the chain is per *file*, not per slot — any
  file in the chain overrides the embedded asset, exactly as today. Slots are
  additive convention layered on the mechanism, never a replacement.
- **Upgrade-proof by construction**: slot files contain no content hashes;
  `brand.css`/`i18n/*.json`/`email-template.html` survive janux upgrades untouched. The
  only remaining drift is the i18n *key set* growing, which degrades to English
  fallback (see [Bootstrap and sync](#bootstrap-and-sync)).
- Cost: at most one extra `stat()` per request on a miss.

### Slot catalog

| Slot | Controls | Default when uncustomized | Consumer |
|---|---|---|---|
| `brand.css` | colors, fonts, radius via documented variables — the single theming entry | the complete real grape theme (shipped with real content — not a placeholder) | `<link href="/brand.css">` in the five HTML entries; extracted for email tokens |
| `brand.json` | product name, logo reference (later: favicon, support link) | neutral manifest `{ "name": "Janux" }` — the shell always renders from a manifest that always resolves | shell fetch at boot |
| `logo.svg` (or `.png`) | the logo asset | no `logo` key in the manifest → no logo rendered (never a broken img) | `<img>` in shell, `{{ logo_url }}` in email |
| `i18n/<locale>.json` | all extracted UI strings, per language | `en.json` always embedded; the dropdown lists exactly the files that exist | SPA fetch via i18n runtime |
| `email-template.html` | email body | embedded tokenized `email-template.html` | Tera render at send time |
| any other dist file | arbitrary override (escape hatch) | embedded asset (a missing *arbitrary* file still 404s — it is not a slot) | static catch-all |

Brand-neutrality is a hard principle: **the neutral embedded UI is always
complete** — and under the uniformity principle, neutrality is *shipped
content*: the default `brand.css`/`brand.json` **are** the neutral design, not
an absent state. The fallback tier is not a degraded experience.

The table lists **operator slots** — runtime inputs that never pass through the
frontend build. The *defaults* they override are **stable-path build outputs**
— see [Build contract](#build-contract) for what the build must emit and
[Bootstrap and sync](#bootstrap-and-sync) for how operators get and keep them.

**Uniformity principle (settled, rev 5):** every slot file ships as a
**stable-path build output with real default content**, and the chain always
resolves every one of them — there are no missing states for operator-facing
slots, hence no 404 special-cases in `serve()`, and **one rendering mechanism
for everything**: if one slot works, all slots work. A slot that cannot have a
meaningful default *asset* (logo) is expressed as an absent key in an
always-present manifest (`brand.json` without a `logo` key), never as a missing
file. Consequence for `brand.css`: it absorbs the default-theme-sheet role —
the shipped file **is** the complete default theme, and operator files are
forks of it.

### Build contract

**[settled]** Principle: **every operator-facing contract surface is a
stable-path build output or a runtime input — nothing lives only inside hashed
bundles.**

Grounding (all verified):

- a `dump-frontend` run emits HTML entries + hashed `assets/` +
  `favicon.svg`/`icons.svg` and nothing readable: `theme.ts` compiles into a
  hashed JS bundle; `theme.css` is imported by `providers.tsx` and compiles
  into hashed `providers-*.css`.
- the minifier strips documentation: the built CSS carries zero comments;
  `theme.css`'s header exists only in source.
- the build already has a stable-path mechanism: `frontend/public/` is copied
  verbatim (unhashed) — favicon.svg and icons.svg prove it.

What the build must emit (all land in `dist/` → embedded by `rust_embed`; no
server machinery changes):

| Artifact | Stable path | Notes |
|---|---|---|
| Default theme slot | `dist/brand.css` | the **complete real default theme** (grape): `--janux-*` tokens with literal defaults + the `--mantine-*` mappings, with documentation comments — the operator-facing contract document. Emitted unminified (verbatim `public/` copy or a comment-preserving build step), replacing today's `providers.tsx` import. There is no separate `theme.css` artifact |
| Default brand manifest | `dist/brand.json` | neutral identity: `{ "name": "Janux" }` (no `logo` key) — the shell always renders from an always-resolving manifest; operator forks add `logo` |
| Default locale + key list | `dist/i18n/en.json` | every extracted key — the embedded English default is a file, not in-code strings; discoverable, overridable, diffable. The dropdown lists exactly the locale files that exist (Open issue #9 resolved) |
| Tokenized email template | `dist/email-template.html` (verbatim `frontend/public/email-template.html` copy) | rides the frontend build — ONE embed serves pages and the email template; becomes the dumpable reference implementation |

HTML head cascade order (explicit, in the source entries):

1. hashed component CSS (the Vite bundles — Mantine component styles + janux
   shell styles; token consumption sites use `var(--janux-*, <default>)`
   fallbacks so even a partial fork degrades to defaults instead of breaking)
2. `/brand.css` — **the single theming entry**, stable, chain-resolved,
   always resolving (shipped complete default, or the operator's fork)

One theming link, always a 200. The #11(a) console-noise case dissolves: there
is no missing state to 404 on.

### Bootstrap and sync

**[settled]**

**Bootstrap — where the operator's first files come from.** Slot files are not
shipped *as the operator's files*; they ship *as janux's defaults at stable
paths*, and the dump command converts defaults into the operator's starting
copy:

1. the build emits the readable defaults (Build contract above);
2. `janux dump-frontend ./dir` already writes every embedded asset stamped
   with `.janux-version` (`src/pages.rs:63-84`) — once stable contract files
   exist in `dist/`, the existing dump hands the operator a readable scaffold
   as-is; the prune philosophy applies: keep what you override, drop the
   hashed bundles;
3. the version marker guarantees the scaffold matches the running binary —
   bootstrap cannot drift on day one. Docs are the secondary source; the dump
   is primary because it is version-matched: *docs drift; dumps don't.*

The operator's `brand.css` starts as a complete fork of the shipped default
theme — they edit inside it, mappings and all. The "pull from both embeds" gap
is resolved by MERGER (rev 8): the email template moved into the frontend
(`frontend/public/email-template.html`, copied verbatim into `dist/` like `brand.css`),
so the ONE `Assets` embed carries every slot and `dump_frontend` covers all of
them in one pass — pages and email share one loading path. The remaining gap:
the dumped files must keep their documentation comments (the emission is
unminified by design).

**Sync — one file, replacement semantics, fork + diff (rev 5).** Slot files are
not copies of the files that drive the built-in UI; they are **override layers
over a stable contract** (variable names, documented `[data-janux-*]` hooks,
locale keys). Hashed bundles churn underneath freely. Because the chain
replaces files wholesale and `brand.css` is the single theming entry, an
operator's `brand.css` **replaces** the shipped default — replacement
semantics, by design (the uniformity principle: one rendering mechanism). The
fork workflow keeps the burden small:

- `dump-frontend` hands over the complete shipped default as the starting
  file; the operator edits inside it (values change, mappings stay) — the
  fork is complete by construction;
- upgrades run the diff workflow below; contract changes are additive, so the
  merge is line-picking, not archaeology;
- bundle-side `var(--janux-*, <default>)` fallbacks mean a stale fork on a
  new version degrades to janux defaults for new tokens instead of rendering
  unstyled.

(A delta-over-a-separate-baseline model — the operator's file setting only
changed tokens over a non-replaceable shipped sheet — was considered and set
aside in rev 5: it requires a second always-linked theming file, which
violates one-rendering-mechanism. The diff workflow plus `var()` fallbacks
recover most of its upgrade ergonomics.)

**Drift fails soft, by construction** — staleness yields partial theming, never
a broken page:

| Frontend evolves… | the operator's stale slot does… |
|---|---|
| adds a token (v2.0 styles a new element) | the element renders in the bundle's `var()` fallback (a janux default) — not-yet-branded, not broken |
| removes/renames a token | the operator's declaration is a dead CSS rule — harmless no-op |
| adds strings | missing keys fall back to English per the locale chain |
| ships a new page/resource | the embedded UI serves it; the operator overrides when they care |

Contrast the status quo: overriding hashed bundles by name makes staleness a
*broken reference*.

**The contract evolves like an API.** Additive changes (new tokens, keys,
hooks) are non-breaking — defaults fill the gaps. Expansion is a designed-for,
zero-code event: the Tera context is built from a generic `--janux-*` scan
(kebab → snake_case keys), so one new line in the default sheet becomes
simultaneously a page CSS variable and an email `{{ brand.x }}` placeholder —
no renderer change (Open issue #12 resolved on this basis). Removals/renames
are breaking: major version + changelog. The emitted default sheet *is* the
contract document, diffable. Layout redesigns are free as long as documented
hooks survive; breaking a hook is a major-version event. The arbitrary-file
escape hatch stays explicitly fragile across versions (the power user's
accepted trade, covered by `.janux-version`).

**Upgrade workflow (formalizing existing mechanisms):**

1. boot drift check (`check_drift`, `src/pages.rs:288`) warns when scaffold
   and binary versions disagree;
2. re-dump into a fresh dir, `diff -r` against the operator's dir — the new
   default `brand.css` shows new tokens/mappings, the new `en.json` shows new
   keys; merge the deltas into the forked slot files. (The current drift
   warning already advises exactly this: "re-run `janux dump-frontend` into a
   fresh dir and re-apply your edits.")
3. optional nicety: a `janux i18n-report` diffing operator locales against
   embedded `en.json` (missing/unused keys); raw `diff` covers it.

In one line: **the operator never tracks the frontend — they track the
contract's changelog and diff the defaults.**

### Brand model **[settled]**

- **`brand.css` token contract**: email-bound tokens live under a `--janux-*`
  namespace with *literal* values (`--janux-primary: #be4bdb;` — grape, the
  canonical default per Open issue #3). The operator
  maps Mantine's variables onto them for the pages
  (`--mantine-primary-color-filled: var(--janux-primary)`). The namespace keeps
  extraction unambiguous: janux scans `:root` custom properties for `--janux-*`
  literals — no CSS parser, no guessing among `--mantine-*` mappings.
- **`brand.json` manifest** for non-CSS identity: `{ "name": "Acme",
  "logo": "logo.svg" }`. Name and logo are branded together in practice; one
  concept covers both and extends later without new machinery. The logo file
  itself needs no special serving — `/logo.svg` rides the existing static
  catch-all and the chain like any file, and the shell only fetches it when the
  manifest declares it (no 404 noise on neutral domains). Prefer SVG; PNG is
  fine (same-origin serve, `img-src 'self'`).
- **Shared surface with email is deliberately small** — email cannot consume
  the full page-level visual contract:
  - *No color schemes*: tokens are scheme-neutral (one primary, not
    light/dark variants); email clients treat `prefers-color-scheme`
    unreliably. Pages keep full CSS expressiveness.
  - *Fonts degrade*: `--janux-font` is documented as "a stack that degrades to
    system-ui", not a webfont URL.
  - *Logo is best-effort*: `{{ logo_url }}` placeholder in email; remote-image
    blocking (Gmail/Outlook) is the operator's caveat. CID/base64 machinery is
    out of scope.
- **One derived token earns its place**: `--janux-on-primary` (text color on
  brand surfaces, default `#ffffff`; the generic scan surfaces it in email as
  `{{ brand.on_primary }}`). A light primary + white text is an a11y trap;
  janux can't compute contrast in Tera, so it's an overridable token, not a
  hardcode.
- v1 token set (Open issue #12 resolved): `--janux-primary` (default
  `#be4bdb`), `--janux-font`, `--janux-on-primary`, plus manifest keys
  `brand.name` / `brand.logo` (email: `{{ brand.name }}`, `{{ logo_url }}`).
  Background/text colors (`#f4f4f7`/`#1e1b4b`/`#374151`, currently hardcoded
  in `email-template.html`) stay template-owned and graduate to tokens only when
  asked.
- **Missing token → neutral default + boot warning, never a hard fail.**
  Branding must not brick a send or a boot (drift-warning precedent).

### Email: same scope as branding, scalar Tera tokens **[settled]**

- **Domain scope, not tenant scope** — three grounded facts make this more than
  symmetry: `prepare_magic_link` already has `domain` in scope where
  `render_email` is called (`src/email.rs:411-420`); the magic link's landing
  origin already follows the requesting domain's issuer (`src/email.rs:349-384`);
  `ServerState.mail` is already domain-keyed (`src/server.rs:470`). Tenant-scoped
  email + domain-scoped branding would produce a `www`-branded email linking to
  `app`'s page. SMTP *identity* (relay, `from`) stays tenant-level via
  `[seed.smtp]`; the template *body* follows branding's scope.
- **`email-template.html` is just another chain-resolved file**:
  `{root}/{domain}/email-template.html → {root}/email-template.html → embedded`. Template tier and
  brand tier resolve **independently** through the chain — no coupling between
  which template you got and which brand you got.
- **Scalar tokens, not composite style snippets**:
  1. Brand owns color/font/name; the template owns layout. A "button style
     snippet" leaks layout into branding and breaks custom templates that want
     a different shape.
  2. The Outlook branch can't consume CSS snippets at all — `email-template.html`'s CTA
     exists twice: HTML anchor (`background-color:…`) and MSO VML `v:roundrect`
     (`fillcolor=… strokecolor=…`, attributes not CSS). Scalars serve both
     branches; snippet strings can't.
  3. Custom templates compose scalars anywhere; fixed snippets fix placement.
- **Template-embedded defaults, seeded server-side** — implemented as
  `BrandContext::seeded()`: the neutral defaults (primary `#be4bdb`,
  on-primary `#ffffff`, system font stack, name `Janux`) live in the render
  context, so templates carry bare `{{ brand.primary }}` references and render
  standalone with no brand files at all. (The design sketch used Tera's
  `default(value="…")` filter; seeded context was chosen because a
  double-quoted Tera string literal collides with the double quotes of an HTML
  `style` attribute, and one server-side seed beats per-use-site filters.)
  Scanned `--janux-*` tokens override the seeds; an operator's template fork
  overrides nothing server-side — the chain picks THEIR template, the chain
  picks THEIR brand, independently.

  ```html
  <v:roundrect ... fillcolor="{{ brand.primary }}" ...>
  <a href="{{ link }}" style="... background-color:{{ brand.primary }}; ...">
  {% if brand.logo_url %}<img src="{{ brand.logo_url }}" ...>{% endif %}
  ```
- **Language (#6, resolved)** — the template chain is language-aware
  (`read_template_lang`: `email-template.<lang>.html` → `email-template.html` → embedded last
  resort, through the same override chain); the send-time `lang` signal,
  `Accept-Language` fallback, locale-file subjects and boot/send validation
  are specified in Open issues #6/#7 (resolved). Email copy forks whole
  template variants per language — it is markup-bound, unlike the flat UI
  strings that live in the locale files.
- **The shipped `email-template.html` gets tokenized itself** (its five hardcoded
  `#4f46e5`s become the canonical grape defaults — Open issue #3 resolved:
  the UI theme is canonical, email branding follows the pages, the adoption
  burden sits on the email side): it becomes the reference implementation
  operators copy. Sequencing consequence: the template is structured against
  the *established* `--janux-*` token contract, so email tokenization lands
  **after** the UI-side token work (Build contract → Frontend work), never
  before.
- **Formalize the existing mechanism** rather than build new: keep disk-first /
  embedded-fallback / per-send Tera; fix the hardcoded `email-template.html` fallback;
  document `template`/slot resolution in `docs/config.md`; add boot-time
  validation (render once with a dummy context, fail-closed like `cookie_scope`)
  — with the `{{ link }}` question below (Open issues #7).
- **Rejected for v1**: the juice/MJML model (operator writes a `<style>` block
  with variables, janux inlines everything at render). Genuinely nicer authoring
  for CSS-thinking operators, but a machinery leap — CSS parsing, `var()`
  resolution, cascade/specificity, per-client quirks. Scalars already deliver
  the 90% case (one color change lands everywhere).

### i18n **[settled]**

- **Locale files are stable-path JSON**: `i18n/<locale>.json` (BCP-47 tags —
  `de-DE`, `zh-Hans` — *not* country codes like "cn"), flat key→string, fetched
  by the SPA at boot. Per-key fallback chain: requested locale → embedded
  English → raw key. The embedded English default is itself a stable-path
  build output (`i18n/en.json`, emitted by extraction — not in-code strings),
  so the key list is discoverable, overridable through the chain, and diffable
  across versions ([Bootstrap and sync](#bootstrap-and-sync)).
- **Serving is free**: files in `dist/` are embedded and overridable through the
  existing `{*path}` catch-all and the chain (`src/router.rs:31`). One required
  tweak: `cache_control` (`src/pages.rs:124`) exempts `.html` only — slot files
  (`brand.css`, `brand.json`, `i18n/*.json`) are unhashed and mutable, so they
  need the same `no-cache` treatment or iteration serves stale.
- **Implementation (landed)**: `GET /i18n/index.json` is a generated route
  (`pages::locale_index`: domain subdir ∪ tenant root  embedded `i18n/*.json`,
  `no-cache`) pushed BEFORE the static catch-all; `i18n/` is in
  `pages::RESERVED_SUBDIRS` so the orphan-subdir scan never flags it. The SPA
  fetches the index, negotiates `navigator.languages` against it (exact tag,
  then language subtag, then `en`), loads `en` + the negotiated locale, and
  renders gated on init (`.finally`, never rejects). Switching language loads
  the locale file on demand and changes — no persistence. `i18n/en.json` lives
  in `frontend/public/i18n/` (verbatim `public/` copy, like the brand slots).
- **CSP-clean by construction**: same-origin JSON fetch and text-content
  swapping are untouched by `style-src`/`script-src`. (Contrast: runtime-JS
  *theming* via injected `<style>` would be blocked — which is why the brand
  hook must be a stylesheet link, applied before first paint, no FOUC.)
- **The browser's preferred locale is the only source of truth (rev 5, #9
  resolved)**: on every page load the SPA matches `navigator.languages`
  against the generated locale index with BCP-47 granularity fallback
  (`zh-Hans-CN` → `zh-Hans` → `zh` → `en`; i18next's `supportedLngs`/
  `fallbackLng` + `i18next-browser-languageDetector` cover this out of the
  box). The dropdown (Mantine Select in the shared shell chrome) is a
  transient pick — React state for the current document, nothing else. The app
  sets `document.documentElement.lang`/`dir` at runtime — correct
  screen-reader behavior and **RTL for free**, retiring the hardcoded
  `lang="en"`.
- **No persistence of the selection — and the one consequence it carries
  (rev 5)**: no `localStorage`, no cookie; each browser follows its own
  preferred locale, every load. The five SPAs are separate documents, so a
  dropdown pick does not survive navigation (login → consent) or the email
  link's new tab — a landing page re-negotiates from the browser. As long as
  users keep the browser-negotiated language the whole ceremony is coherent;
  the mismatch is only visible when someone actively picks a language that
  differs from their browser's. If that ever matters, the revisit path is
  persisting explicit picks only (the negotiated default still not persisted) —
  one `localStorage` line, no architecture change.
- **Language ≠ nation**: the dropdown is keyed by locale (copy and date formats
  differ per locale), not a country picker.
- **One language signal drives both surfaces**: the locale the user picked in
  the dropdown should also select the email template — sent with the
  `email/request` call (dropdown intent beats browser heuristic; `Accept-Language`
  is the fallback). Email template resolution mirrors the chain:
  `{base}.{lang}.html → {base}.html → embedded`. **Subjects must move** from
  the hardcoded strings to a per-locale source (embedded defaults + config
  override) — they can't be extracted from HTML reliably. No server-side storage
  needed for v1 (see Open issues #6).
- **Extraction is the real cost**, not the serving: every string in the SPAs
  becomes a key. **Phase 1 covers the ceremony pages** (login/consent/device —
  Open issue #4 resolved); the admin console followed (2026-12-29: every tab
  panel translated, each owning an `admin.<panel>.*` key namespace, so the
  LanguageSwitcher covers the whole console). The editor is deferred — it is
  the remaining bulk of the string surface.
- **Runtime: react-i18next** (Open issue #5 resolved): dependency weight per
  SPA is accepted; staying in the React ecosystem pays long-term —
  interpolation, plurals, devtools, and a new maintainer inherits a known
  standard instead of a bespoke `t()`.

### Frontend work (the convention is cheap; the consumers are the project)

The emission side (stable-path defaults, cascade order) is specified in
[Build contract](#build-contract); the consumption side:

1. `<link rel="stylesheet" href="/brand.css">` added to the five HTML entries
   (source templates in `frontend/*.html`) — the stable hook. It always
   resolves: the shipped default `brand.css` (Build contract) means no 404 and
   no empty-200 special case in `serve()` (rev 5 uniformity principle).
2. **Shared shell chrome** — the first shared visual component across the five
   SPAs (mounted via the `providers.tsx` seam): collapsible brand mount
   (logo + product name from `brand.json`, rendering *nothing* when absent —
   the collapse-when-empty rule), and the language dropdown. Admin console
   included: white-labeling the console is as common as login, and "Janux" is
   hardcoded there today (`frontend/src/admin/App.tsx:395`).
3. **i18n wiring**: extraction to keys — emitting `i18n/en.json` as the
   stable-path build output (the embedded English default) — runtime init,
   locale fetch with the fallback chain, `lang`/`dir` handling.
4. **Token consolidation**: one source for the `--janux-*` → Mantine mapping,
   replacing the manual `theme.ts` ↔ `theme.css` sync; plus an audit of
   JSX-pinned Mantine `color` props (a component pinning a color won't follow
   variable overrides — grep-and-fix, not an architecture problem).
5. Tokenized `email-template.html` (see email section) — frontend-adjacent, server-side
   template.

Sizing (for planning):

| Work item | Nature | Size |
|---|---|---|
| Stable-path emission (theme sheet, `en.json`, dump pulls both embeds) | pipeline extension | moderate |
| `<link>` hooks + head order in the five entries | additive | trivial |
| Shared shell chrome (brand mount + dropdown) | new component, five adoptions | moderate |
| `brand.json` fetch + logo render in shell | additive | small |
| Token consolidation + JSX color-prop audit | consolidation | moderate |
| i18n: runtime + extraction across the SPAs | mechanical, broad | **large — the tail** |

### Serving mechanics changes (small, all in existing patterns)

- `pages::serve` resolution gains the `{root}/{domain-id}/` tier (one extra
  confined lookup before the current disk tier).
- `load_pages_dirs` (`src/server.rs:509`) maps each of the tenant's domains to
  `{root}/{id}`; eager mapping is fine — a missing subdir is harmless under
  per-file fallback.
- `check_drift` (`src/pages.rs:288`) retargets its "does not exist" warning to
  the **root**; an absent per-domain subdir is the normal state for an unthemed
  domain, not a misconfiguration. The `.janux-version` marker stays meaningful
  for the full-dist escape hatch.
- `cache_control` exemption extends from `.html` to the mutable slot files.
- **Subdir names must equal domain ids exactly** — `get_domain` returns the
  router-table key (port-stripped, case-sensitive exact match), so
  `App.Acme.Test/` under domain id `app.acme.test` silently misses on
  case-sensitive filesystems. **Settled (rev 6, #11(b)): boot-time warn,
  never fail — and the direction matters.** Warn about *orphaned* subdirs: an
  override subdir matching no registered domain id (typo, case mismatch,
  leftover from a deleted domain) means the operator's files are silently
  inert — that is what must be surfaced, naming the subdir in the boot
  warning. Stay **silent** about the inverse — a domain with no subdir
  override — because that is the normal, supported state (see the
  `check_drift` bullet above): janux must be fully usable without branding,
  so a missing override is never a misconfiguration and never a boot failure.
- **Stays file-based-only**: runtime-created tenants (`admin/tenant/create`)
  still get the embedded frontend — unchanged trust story ("whoever can edit
  the config already holds the keys"; no upload API, no new privilege
  boundary).

## Non-goals (v1)

- Runtime/database-backed branding or admin-API theming (Zitadel-style).
- Full CSS inlining for email (juice/MJML model).
- Logo CID/base64 attachment machinery for email.
- `pages_root` auto-resolution sugar.
- `allowed_languages` / `default_language` config — rejected, not deferred
  (#9 resolved: file presence is the allow-list; browser locale the sole
  default; selection not persisted).
- i18n for the editor (the admin console was translated 2026-12-29; phase 1
  = ceremony pages only, Open issue #4 resolved).
- Persisted per-user language preference (Open issues #6).
- Email localization beyond the `{base}.{lang}.html` chain + subject source.

## Rejected alternatives

| Alternative | Why not |
|---|---|
| Second full frontend build per theme (`frontend-b/`) | Operator needs npm/toolchain — fails the fairness test; this was rejected at the first design round |
| Per-domain flat `pages_dir` only (status quo) | No sharing without duplication; forces full-dist dumps for what should be one CSS file; editing minified bundles |
| Composite style snippets (`{{ brand.cta_styles }}`) | Layout leaks into branding; Outlook VML branch needs attribute-format styles; custom templates lose placement freedom |
| `[seed.branding]` TOML knob feeding both renderers | Config surface alongside file slots, against the chosen direction; TOML is a poor home for a visual contract |
| `brand.json` generated by janux from slot presence | Magic; operator-written is explicit and file-based (Open issue #2 resolved) |
| Build-time-only i18n library bundling all locales | Fixed language set; operators can't add translations without a rebuild; hashed bundles can't be cleanly overridden |
| Server-rendered pages per locale | janux's pages are client-rendered SPAs; doesn't fit |
| Structure-from-files rendering (layouts driven by operator-editable manifests / a template engine) | Dissolves the security boundary that makes file overrides safe — the login flow stays compiled and CSP-locked; operators get named files as *data inputs*, never as *rendering instructions*. Fails the fairness test (schema authoring is harder than CSS/JSON). The escape hatch already covers structural power users. Boundary: **files drive data, tokens and text; bundles drive structure and logic** |
| Unifying the five Vite entries into one routed SPA | Major refactoring with no customization benefit; separate HTML documents keep the CSP story simple and the bundles small |

## Comparative rationale (why this design, briefly)

- **Zitadel** (closest analogue: open source, multi-tenant): per-org branding
  via admin console + Settings-V2 locale merging — easier for the 90% case but
  lives in DB/API state; deep customization means forking their MIT Next.js
  login app ("a fork becomes an application that your team must build, test,
  secure, monitor, and update"). janux keeps everything in files.
- **Keycloak**: structured theme inheritance (override only changed templates,
  per realm, dev hot-reload) — but Freemarker knowledge + JAR packaging for
  prod. janux's slot model offers the override-only-changed-files property
  without the packaging.
- **SuperTokens/Okta**: no hosted page at all (UI is a component in your app) —
  a different paradigm; janux chose redirect-based hosted pages, so
  customization must live server-served.
- What janux keeps that others don't: single binary, no extra deployment for
  customization, zero toolchain for the operator, per-file fallback, per-request
  hot reload, CSP-consistent headers on overrides, and slot files that are
  upgrade-proof by construction (a durability story better than Keycloak's,
  whose templates are stable APIs but whose theme JARs still need repackaging).

## Open issues

Numbered for reference; each lists what must be decided and any dependencies.

1. ~~**Migration of `pages_dir` shape.**~~ **Resolved (2026-12-20): clean
   break.** janux is under development — nothing is deployed, nothing to
   migrate. The per-domain `pages_dir` field is removed in favor of the
   tenant-level root; no dual knob, no precedence rules. (The examples get
   updated with the implementation.)
2. ~~**`brand.json` authorship.**~~ **Resolved (2026-12-20): operator-written.**
   It is one of the operator's slot files like the rest — explicit,
   file-based, consistent with the trust story. janux never generates it; the
   dump emits a documented example (Build contract).
3. ~~**Canonical default brand.**~~ **Resolved (2026-12-20): grape — the UI
   theme is canonical.** Email branding follows the pages: the adoption
   burden sits on the email side, not the UI side. Consequences: the
   tokenized `email-template.html` defaults become the grape values from the default
   theme sheet (grape-6 `#be4bdb`, replacing the hardcoded `#4f46e5`), and
   email template structuring is sequenced **after** the UI-side token
   contract exists — tokens first, template consumes them.
4. ~~**i18n phase-1 surface.**~~ **Resolved (2026-12-20): ceremony pages only**
   (login/consent/device). Admin console and editor deferred to a later phase.
5. ~~**i18n runtime.**~~ **Resolved (2026-12-20): react-i18next.** Dependency
   weight across the SPAs is accepted; the React-ecosystem standard pays
   long-term (interpolation, plurals, devtools; a new maintainer doesn't have
   to dig into a bespoke JSON mechanism — they inherit a known library
   instead of a hand-rolled `t()`).
6. ~~**Email language signal.**~~ **Resolved (rev 7): implemented as the
   provisional leaning, derived once the UI side settled.** Request-time
   only: `email/request` + `email/add` carry an optional `lang` (the SPA
   sends its active locale); `Accept-Language`'s first tag is the fallback;
   both are validated against `pages::locale_index` (file presence — the
   same availability source as the dropdown; subtag granularity; the
   canonical file tag is returned so variants name after the file); nothing
   is persisted. Body language = template VARIANTS (`email-template.de.html` →
   `email-template.html` through the same chain): email copy is markup-bound ("…
   expire in `<strong>15 minutes</strong>`…"), so it forks whole templates
   instead of flattening into locale keys. Subjects ARE flat strings and do
   come from the locale files (`email.subjectLogin`/`subjectConfirm`, seeded
   from `en.json`, hardcoded last resort). Verified live: a `lang: de`
   request renders the German subject + German variant body.
7. ~~**Custom email template validation.**~~ **Resolved (rev 7): split by
   error class, exactly as the provisional leaning said.** Tera SYNTAX error
   → fail boot, fail-closed like `cookie_scope` (`validate_template` parses
   the shipped template + each tenant's configured template through its
   domain's chain at boot). Missing `{{ link }}` in the rendered output →
   **WARN + send**: a heuristic must not brick a boot (conditionally rendered
   CTA branches can false-positive), and a link-less magic-link email is
   visible damage either way — the warning makes it loud instead of silent.
   Note `{{ nope }}` is a VALID Tera expression (fails at render, not
   parse): missing variables stay send-time errors, the existing render
   path's job.
8. ~~**`dump-frontend` evolution.**~~ **Resolved in discussion — see
   [Bootstrap and sync](#bootstrap-and-sync) and [Build contract](#build-contract).**
   The dump bootstraps the operator scaffold from the bundled stable defaults;
   the "pull from both embeds" requirement is resolved by MERGER (rev 8): the
   email template merged into the frontend build (`frontend/public/email-template.html`
   → `dist/email-template.html`), the second `template/email` embed is gone, and ONE
   embed feeds both the pages and the template slot.
   Residual minor decision: command shape — extend `dump-frontend` (stable
   contract files now flow through it naturally; the operator prunes) vs a
   sibling `dump-slots` emitting only the contract files. **[leaning]**:
   extend `dump-frontend` first — zero new surface; a slots-only dump is a
   later nicety.
9. ~~**`allowed_languages` / `default_language` config.**~~ **Resolved
   (2026-12-20, rev 5): both knobs rejected — there is no config at all.**
   Locale availability = file presence: the generated index lists exactly the
   locales with an `i18n/*.json` present (en + zh files → English and Chinese
   offered; adding German = dropping `i18n/de.json` — no restart, no config
   edit, the per-request scan picks it up). No `allowed_languages`: file
   presence *is* the allow-list (offering French without an `fr.json` would
   render an English UI under a French flag). No `default_language`, and the
   **selection is not persisted**: the browser's preferred locale is the
   single source of truth, negotiated client-side on every page load. See the
   i18n section.
10. ~~**i18n key drift.**~~ **Resolved in discussion — see
     [Bootstrap and sync](#bootstrap-and-sync).** The key list *is*
     `i18n/en.json` — a stable-path, diffable artifact; missing keys fall back
     to English; the upgrade workflow is drift-check → re-dump → `diff -r` →
     merge deltas. Residual nicety (not a decision): optional `janux
     i18n-report` for missing/unused keys per locale.
11. ~~**Hook 404 behavior + subdir validation.**~~ **Resolved (rev 5–6).**
    (a) *Dissolved by the uniformity principle (rev 5)*: every slot ships an
    embedded default with real content, so `/brand.css` always resolves to a
    200 — there is no missing state to special-case in `serve()`, and the
    console-noise question disappears with it. `brand.json` likewise always
    resolves (neutral manifest); the shell's no-brand rendering is the default
    manifest's content, not a fetch failure. (b) *Resolved (rev 6): boot-time
    **warn**, never fail — and the direction matters.* Warn about
    **orphaned override subdirs**: a subdir under a tenant root matching no
    registered domain id (typo, case mismatch, leftover from a deleted
    domain) — the operator's override files are silently inert, and that is
    exactly what must be surfaced, naming the subdir in the boot warning. Stay
    **silent** about the inverse — a domain with no subdir override — because
    that is the normal, supported state: janux must be fully usable without
    branding (work with zero subdirs), so a missing override is never a
    misconfiguration, and **failing the boot is ruled out**. The exact-match
    rule makes the `App.Acme.Test/` vs `app.acme.test` case an instance of
    the orphan case.
12. ~~**Final v1 token list.**~~ **Resolved (2026-12-20).** v1 set confirmed:
    `--janux-primary` (default `#be4bdb`), `--janux-font`, `--janux-on-primary`
    (surfaces as `{{ brand.on_primary }}`, default `#ffffff`), plus manifest
    `brand.name` / `brand.logo`. Email surface colors (card bg, text, footer
    greys) stay **template-owned** — tokens own brand accents, templates own
    surfaces/layout; the greys graduate to tokens only when asked. Expansion
    is expected and designed for: the Tera context is built from a generic
    `--janux-*` scan, so adding a token is one line in the default sheet —
    zero code changes (see "contract evolves like an API" below).

### Suggested pickup order (for a future session)

#1 and #3 are resolved, so nothing blocks the start. Serving mechanics
(chain tier, `load_pages_dirs`, `check_drift`, `cache_control`, validation) →
build contract (stable-path emission, dump pulling both embeds) → frontend
hooks + shell chrome → brand slots: establish the token contract (default
sheet, `--janux-*` mapping, consolidation) → email tokenization (template
structured against the established tokens — after the UI side, per #3) → i18n
extraction last (the largest single chunk; #4/#5 resolved: ceremony pages,
react-i18next).

## Reference index

| Topic | Location |
|---|---|
| Per-file serve, two-tier resolution, confine, CSP, cache-control, drift marker | `src/pages.rs` (`:98`, `:124`, `:133`, `:205`, `:288`, `:51`, `:63`) |
| Boot map + tenant-root loading | `src/server.rs:462,509-528` |
| Domain-keyed mail map | `src/server.rs:470` |
| Static catch-all + override resolution at request time | `src/router.rs:10-42` |
| Email render, template resolution, magic-link origin, domain in scope, hardcoded subjects | `src/email.rs:311-331,349-384,411-420,434,1142` |
| Shipped email template (hardcoded indigo, "Janux Auth", VML branch) | `template/email/verify.html:45,49,72,78,98` |
| `pages_dir` config field (currently per-domain) | `src/domain.rs:23-27`, `docs/config.md` (§ Configuration (file-based)) |
| Brand theme (grape, single knob) + shipped default theme slot | `frontend/src/shared/theme.ts:10`, `frontend/public/brand.css` (replaced the former `src/shared/theme.css`) |
| Shared SPA seam (ThemeProvider) | `frontend/src/shared/providers.tsx` |
| Hardcoded strings / "Janux" in admin shell | `frontend/src/login/App.tsx:27-42`, `frontend/src/admin/App.tsx:395` |
| Vite entries | `frontend/vite.config.ts:16-23` |
| Examples using per-domain `pages_dir` + dist mount | `examples/oauth2-provider-client/config/janux.toml:19`, `examples/oauth2-provider-client/compose.yml:54`, `examples/oauth2-provider-client/config-b/janux.toml:60` |
| Email templates' second embed (separate from frontend dist) | `src/email.rs:307-309` |
| `dump_frontend` iterates the frontend `Assets` embed only | `src/pages.rs:63-84` |
| Stable-path precedent: `public/` assets survive the build verbatim | `frontend/public/favicon.svg`, `frontend/public/icons.svg` |
| Theme import + `withCssVariables={false}` (the CSP-forced static CSS) | `frontend/src/shared/providers.tsx:4,29` |