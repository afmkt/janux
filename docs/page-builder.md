# Tenant page builder — design v2 (for peer review)

> **Status:** design record for peer review — no code written yet.
> This document supersedes the original page-builder design (v1): that
> implementation was built and then removed because it hand-rolled the
> component vocabulary, serializer, and renderer that open standards now
> define. This rewrite is the redesigned direction.
> **Rev 2** changes the storage model: page artifacts are no longer held in
> the tenant Config store behind an admin-gated API. They are **offline file
> artifacts** written by a standalone editor tool into the existing per-domain
> frontend override dir (`pages_dir`). Rev 2 also moves the design copilot
> from a janux-served endpoint into the editor tool itself.
> Sections marked **[review]** contain decisions the draft wants challenged
> or confirmed before implementation starts.

Make janux's auth frontends JSON-driven and tunable by the operator. Janux
ships a component catalog and page templates; the operator composes pages with
a visual editor (craft.js-based); the editor writes page artifacts **as files**
into the domain's frontend override dir; janux serves them through its existing
per-file override machinery and renders them with its embedded SPA. Branding
and layout are data, not code. An optional AI design copilot assists inside the
editor tool.

Two premises frame the design:

1. **The API is the security boundary.** Auth behavior — the OIDC flows, the
   WebAuthn/OTP state machines — stays code. Pages are composed from
   janux-provided components; composition can change what a page looks like,
   never what it may do.
2. **Composition is operator-controlled files.** Artifacts live in the same
   place and carry the same trust as the config file that points at the
   override dir: whoever can write an artifact already holds the keys and the
   machine. There is no runtime tenant state and no upload path.

The copilot proposes edits; a human accepts them. The copilot never acts at
request time and never touches janux.

## 1. What changed from v1

v1 was removed because it invented, by hand, what open standards now define:
a component vocabulary (its 14-node block tree), a serializer, and a renderer.
v2 keeps v1's product framing and replaces its internals with protocol-aligned
pieces:

| Concern | v1 (removed) | v2 |
| --- | --- | --- |
| What a page is | bespoke `page.json` envelope + block tree | A2UI-shaped page document, rendered from a component catalog |
| Who edits pages | admin-console editor route, tenant self-service | operator, via a **standalone editor tool** (not served by janux) |
| Where artifacts live | tenant Config store keys `pagedata.<domain>.<name>` | **files in the domain's `pages_dir`**, under git |
| How an agent drives a UI | proposed server-side agent endpoint | **copilot inside the editor tool**, AG-UI events, operator's LLM creds |
| Approval of agent edits | interrupt-gated runtime publish | human review of the editor diff; publish = git commit / PR |
| Versioning | overwrite-on-save + export/import | git: diff, revert, branch, promote |

Two things survive from v1 unchanged and still matter: **consent is never
editable**, and **auth behavior stays code**. v1's security section had to
*justify* the admin-gated save API as an accepted privilege boundary; rev 2
deletes that boundary instead of defending it — see §3 and §6.

## 2. Goals / non-goals

**Goals**

- **G1 — operator-editable pages.** The operator can restyle and recompose
  janux's auth pages without touching janux code, using composition and
  branding tokens as data, applied through janux's existing frontend-override
  mechanism.
- **G2 — one catalog, four roles.** The component catalog drives the editor
  palette, constrains the copilot, resolves the renderer, and gates
  validation. One source of truth, four consumers.
- **G3 — optional design copilot.** An AG-UI-aligned assistant inside the
  editor tool proposes page edits a human accepts. Phase 2; janux proper never
  talks to an LLM.
- **G4 — protocol alignment without coupling.** Follow A2UI and AG-UI where
  they exist; wrap, don't fork, where they don't (§9 Q1/Q2).
- **G5 — zero new server surface.** Artifacts ride the existing static-file
  machinery; janux gains no new route, no new API, no new privilege boundary.

**Non-goals**

- A request-time agent UI (the copilot is a design-time tool; see §6).
- Rewriting auth behavior — components are opaque, catalog-defined entries;
  composition cannot make a page do something janux did not ship.
- Weakening the hosted pages' CSP.
- A general CMS. Pages are auth screens: a fixed set, fixed routes, fixed
  behavior.
- **No server-side page storage or upload API.** Page composition is files in
  the override dir, not runtime state in the Config store.

## 3. Constraints

- **Strict CSP on hosted pages stays.** The *rendered* pages remain janux's
  embedded SPA under the strict CSP constant (`src/pages.rs`), and artifacts
  are data files the SPA fetches and renders — they add no markup of their own
  to janux's surface. The editor tool is **not served by janux**, so its own
  CSP (craft.js injects runtime styles) is the tool's problem, not janux's.
  This voids v1's "separate route with relaxed CSP" decision.
- **Auth behavior stays code.** The catalog's auth components are opaque
  wrappers over janux's existing flow logic. A page document can place, hide,
  and theme them; it cannot rewire them.
- **Multi-tenancy by domain.** Each domain has its own override dir (existing
  `pages_dir` seed config, key `pages.<domain>`); artifacts are isolated per
  domain by construction. An unregistered host never reaches disk — it gets
  the embedded frontend (`src/router.rs` `override_dir`).
- **Theming is shared.** Brand tokens resolve into the SPA's existing
  ThemeProvider path, not a per-page stylesheet. CSP-safe delivery is an open
  question (§9 Q6).
- **Config-file-only premise.** Janux self-hosts on declarative config; the
  override mechanism is config-file-only *by design* (`src/pages.rs`:
  "whoever can edit the config already holds the encryption keys, so no upload
  API (and no new privilege boundary) exists"). Artifact storage must not
  create runtime-mutable tenant state that contradicts that premise.
- **Operators may lack — or not want — source access.** A tenant operator may
  have no access to janux's source, the host filesystem, or git, and may not
  want any of them. No workflow may require them: the editor is a distributed
  tool, artifacts hand off as plain files, and git-backed versioning is a
  deployer concern (§5).
- **Self-hostable; no mandated cloud LLM.** Janux must run with no LLM
  configured. The copilot is optional and runs in the editor tool with the
  operator's own credentials; janux never calls a model.
- **A2UI is nascent.** v1.0, moving fast. Stay aligned where alignment is
  cheap (page-document shape, catalog concept, static-payload mode); wrap
  where it isn't (§9 Q1/Q2).

## 4. Architecture

```mermaid
flowchart LR
  subgraph tool["Standalone editor tool (operator's machine — not a janux route)"]
    canvas["craft.js canvas<br/>palette from catalog"]
    cop["Copilot panel (phase 2)<br/>AG-UI + operator LLM creds"]
    gate["Catalog validation gate<br/>(same gate for human and agent edits)"]
    persist["Artifact write<br/>File System Access API / download"]
  end
  cat["catalog.json<br/>A2UI basic + janux-auth extension<br/>shipped in frontend dist"]
  repo[("per-domain pages_dir<br/>pagedata/&lt;name&gt;.json<br/>under git")]
  subgraph srv["janux server — existing machinery only"]
    serve["catch-all static_asset<br/>per-file: disk override → embedded → 404<br/>ETag/304, security headers, confine"]
    rend["embedded SPA renderer<br/>fetch artifact → validate → render<br/>404 / malformed → embedded template"]
  end
  cat -->|palette| canvas
  cat -->|constraints| cop
  cat -->|resolution table| rend
  cop -->|proposed edits → human accept| canvas
  canvas --> gate --> persist --> repo
  cat -->|embedded copy| rend
  repo -->|served as static file| serve --> rend
```

**Four artifacts:**

1. **Catalog** (`catalog.json`) — unchanged from rev 1: the A2UI basic catalog
   plus a `janux-auth` extension defining janux's auth components. It feeds
   three consumers: the editor's palette, the copilot's constraint set, and the
   renderer's resolution table. It ships as part of the frontend build
   output, so janux embeds its copy in the SPA build *and* `janux
   dump-frontend` exports it with the scaffold (§8 phase 1); the editor reads
   it from the dump dir it opens. Both sides author against the same shared
   workspace package.
2. **Page document** — a file at `<pages_dir>/pagedata/<name>.json`. The file
   content is the storage envelope (`{"schema": 1, ...}`) wrapping an
   A2UI-conformant page document (§5, §9 Q1). `<name>` matches the route it
   restyles (`login`, `device`, ...); the pairing is convention, not registry —
   the editor stays page-agnostic.
3. **Editor** — a standalone craft.js app, not a janux route and not in
   janux's build. It shares the catalog and component library with the
   embedded SPA via a workspace package. It opens the operator's dump dir —
   the `pages_dir` itself: reads `catalog.json` from there for the palette,
   and persists artifacts to `<dir>/pagedata/` through the File System Access
   API (localhost tool, one-time directory grant) or download-and-copy. Git
   is the deployer's concern (§5).
4. **Renderer** — a catalog-driven resolver in the embedded SPA. At page load
   it fetches the route's artifact; on 404 or schema/validation failure it
   renders the embedded template. The fallback is the same "load-time fallback"
   v1 specified, now entirely client-side.

**Serving facts (verified in code, `src/router.rs` + `src/pages.rs`):**
`frontend()` is a catch-all (`Router::with_path("{*path}")`) whose handler
resolves *per file*: disk override under the domain's `pages_dir` first,
embedded asset second, 404 last. `prepare()` sets the content type via
`mime_guess` (`.json` → `application/json` needs no change), an ETag (disk
files: mtime+size), and the G-112 security headers on both tiers; paths pass
through `confine` (percent-decode, reject `..`, component-wise prefix check).
The domain→dir mapping loads at boot; file *contents* are read per request, so
an edited artifact is visible on the next reload with no restart. The only
likely code change in all of this is one line: `cache_control()` marks `.html`
`no-cache` and everything else uncached — add `pagedata/*` to the no-cache
case (§8 phase 1).

## 5. Storage and versioning

**Location.** `<pages_dir>/pagedata/<name>.json`, inside the domain's existing
frontend-override dir (seed config key `pages.<domain>`, `src/server.rs`
`load_pages_dirs`). Per-domain dirs give tenant isolation for free; the
declarative seed semantics carry over unchanged — removing `pages_dir` from
the seed removes the dir mapping (`src/domain.rs`).

**Format.** The file content is the storage envelope: `{"schema": 1, "catalog":
"<version>", "page": {...A2UI-conformant document...}}`. The envelope pins the
storage schema and the catalog version the document was authored against; the
inner document is what A2UI tooling reads. Keeping the wrapper as *file*
content rather than a store value costs nothing and preserves rev 1's
forward-compatibility argument (§9 Q1).

**Versioning, rollback, promotion — git, deployer-side.** Artifacts are plain
files; whoever holds host access keeps them in git and promotes
dev→staging→prod by merging. The authoring operator never needs git (§3):
the editor keeps local history (undo + timestamped snapshots), and an artifact
is a single file that can be handed off by any means. v1's weak
story (one Config-store key, overwritten on save; rollback = re-save defaults
or import an export) and its export/import machinery both disappear. The
`.janux-version` drift-marker pattern that `janux dump-frontend` already uses
for scaffolds is the precedent: stamped, checked at boot, warned on drift —
here the artifact's own `schema`/`catalog` fields play that role, checked by
the renderer at load time.

**No seeding, no store, no clobber.** Rev 1 flagged a real conflict: seeding
is declarative/upsert-only while editor state is mutable, so seeds would
clobber operator edits on restart. Offline artifacts have no seeds and no
second copy of truth — the file *is* the state.

**Precedence collapses to what already exists.** Rev 1 worried about a
three-way precedence (override dir vs page JSON vs embedded). Artifacts *are*
override files, so resolution is the existing two-step per-file chain:
override → embedded → 404 → renderer falls back to the embedded template.
There is no new precedence rule to specify.

**Validation.** Three gates, none of them a server API: (1) the editor
validates against the catalog before writing — the same gate for human and
copilot edits; (2) the renderer validates at load and falls back to the
embedded template on malformed or unknown-component documents; (3) optionally,
a CI check validates the artifact set against the catalog before deploy. The
trust argument is the config-file argument, split across roles: *authoring* an
artifact grants no privilege at all — it produces a file — while *writing* one
into a live `pages_dir` requires filesystem access, which already implies
operator trust (§3). A remote author cannot affect a running janux until
someone with host access deploys their artifact.

**Inherited caveats.** `pages_dir` is a local path: multi-replica deployments
need a shared volume or per-host sync. That constraint exists today for
overrides; artifacts inherit it, they do not add to it.

## 6. Security model

The attack surface shrinks to what already exists. Removed relative to rev 1:
the upload API and its privilege boundary, the admin gate/rate-limit/audit
hoops around saves, the relaxed-CSP editor route, and the server-side agent
endpoint. What remains:

- **The only threat: misleading-but-functional composition.** An operator (or
  a copilot whose output they accepted) can make a login page *look* like
  something else. This is the same threat class as today's `pages_dir`
  overrides, bounded by the catalog allowlist (only janux-shipped components,
  opaque behavior), strict CSP at render time (artifacts are data the SPA
  fetches, not markup janux serves), and the fact that composition cannot
  change what a page *does*.
- **No new privilege boundary.** Writing an artifact requires filesystem
  access, which already implies holding the keys and the machine — the
  config-file trust argument `src/pages.rs` documents verbatim ("no upload API
  (and no new privilege boundary) exists"). The trust model is identical to
  editing the config, so no new gate is needed or warranted.
- **Consent is never in the artifact surface.** The editor does not generate,
  list, or open consent artifacts. Two rationales stack: phishing (a fake
  consent page harvests credentials with janux's blessing) and LLM deception
  (a copilot that can edit consent is a prompt-injection target *par
  excellence*). Note: an operator *can* override consent HTML via `pages_dir`
  today — that is existing operator power over their own deployment,
  unchanged. The point is the editor tool and copilot never compose it.
- **The agent never touches janux.** The phase-2 copilot runs in the editor
  tool with the operator's LLM credentials; its output is an edit proposal
  passing the same offline catalog gate as a human edit. It cannot rewire
  behavior, exceed the catalog, touch consent, publish unreviewed, or run at
  request time.
- **Audit = git history.** Publish is a commit; review is a PR. Attributable,
  diffable, revertible — arguably stronger than runtime audit logs, and the
  same machinery operators already use for config.
- **AG-UI interrupts survive as in-editor UX.** Propose → review diff → accept
  → write is the human-in-the-loop pattern; the interrupt gates the *file
  write*, not a server publish.

Residual risk is process risk: an operator blindly accepting copilot output.
Mitigation is diff review before write and PR review before deploy — the same
posture as reviewing any generated code.

## 7. Decisions made

| # | Decision | Status |
| --- | --- | --- |
| 1 | Who edits pages: **the operator, via a standalone offline tool** — not browser self-service from the admin nav; self-service deferred to the upload/deploy path (§8 phase 3) | resolved by deferral |
| 2 | What is editable: composition + branding tokens + content; never behavior | carried from v1 |
| 3 | Consent is fixed: never in the editor's artifact surface | carried + strengthened (§6) |
| 4 | Editor location: **standalone tool, not a janux route** — voids v1's relaxed-CSP route | resolved by rev 2 |
| 5 | Page-agnostic editor: "login-ness" is the artifact name paired with the embedded template, not editor logic | carried from v1 |
| 6 | Storage: **file artifacts in the domain's `pages_dir`** — no Config-store keys, no save API | [review] rev 2 |
| 7 | Format: envelope as file content wrapping an A2UI-conformant inner document | [review] Q1 |
| 8 | Renderer: catalog-driven resolver in the embedded SPA; 404/malformed → embedded template | [review] Q2 |
| 9 | Copilot: design-time only, inside the editor tool | [review] Q3 — is it wanted at all |
| 10 | LLM hosting: operator's credentials in the editor tool; no server-side agent | resolved by rev 2 |
| 11 | Rollout: catalog + renderer first, artifacts and editor after (§8) | carried from v1 |
| 12 | Every phase stands alone; phase 1 ships without any copilot | carried from v1 |

## 8. Phasing

**Phase 1 — offline artifacts, no agent.**

- `catalog.json` (basic + `janux-auth` extension) as a shared workspace
  package, shipped as part of the frontend build output (`frontend/public/`,
  which vite copies into dist) so `janux dump-frontend <dir>` exports it with
  the scaffold — stamped `.janux-version`, drift-warned by the existing
  `check_drift` (§10). The editor reads the catalog from the dump dir it
  opens: no new distribution channel, and the catalog always matches the
  binary that produced the dir. The dump dir is handoff-able (deployer
  dumps, author receives the dir), which also serves the no-source-access
  operator (§3). A catalog bundled with the editor is fine as a no-janux
  demo fallback, not the production path; a scaffold pruned past
  `catalog.json` just needs a re-dump.
- Artifact format: envelope + A2UI-conformant inner document; file layout
  `pagedata/<name>.json` under the domain's `pages_dir`.
- Standalone editor app: craft.js canvas, catalog-driven palette, validation
  gate, artifact write via File System Access API (download-and-copy fallback).
- Renderer: fetch artifact → validate → render, else embedded template.
- Server: confirm the catch-all serves `.json` end-to-end (content type is
  already handled by `mime_guess`; add `pagedata/*` to `cache_control()`'s
  no-cache case — the only expected code change) and that the SPA's fetch
  works under CSP `connect-src 'self'` (same-origin, so it should).
- **Gate:** an operator restyles a page end-to-end with zero janux code
  changes; rollback is `git revert`.

**Phase 2 — in-editor copilot.**

- AG-UI client (official TypeScript) inside the editor tool; operator's LLM
  credentials; no janux server involvement.
- Tools are editor operations: `insertComponent`, `updateProps`,
  `setBrandingTokens`, `applyTemplate`.
- Propose → diff review → accept → write; the interrupt gates the write (§6).
- **Gate:** a copilot session produces a reviewable diff; nothing reaches disk
  without explicit accept.

**Phase 3 — parked.**

- **Artifact upload/deploy path** — the designated remedy if browser
  self-service is ever wanted (Q4): an admin uploads an artifact bundle and a
  deploy step extracts it into `pages_dir/pagedata/`. Safe only under
  constraints: extraction confined strictly to `pagedata/*.json` — no `..`, no
  symlinks, never html/js/bundle overrides, because an overridden served
  bundle is script under janux's own origin (`script-src 'self'` trusts it),
  exactly the escalation `pages.rs`'s no-upload-API rule exists to prevent;
  catalog validation at deploy time; auth + audit on the upload step;
  size/count limits; consent artifacts rejected. Two shapes: a janux-served
  endpoint (a new bounded surface — reopens §6's privilege-boundary argument)
  or an external tool/CI step (zero janux surface; self-service then depends
  on who may invoke the tool). For operators with no host access (§3) this is
  the only direct path; phase 1 still serves them via handoff — the author
  downloads the artifact, the deployer places it.
- MCP template exposure: an agent authors artifacts in a repo and opens a PR.
  The offline model makes this natural (artifacts are files), but there is no
  demand signal yet.
- Static A2UI payloads for admin surfaces (same renderer machinery, different
  routes).

Each phase ships alone (decision 12). Phase 1 has no LLM or agent-framework
dependency at all.

## 9. Open questions

- **Q1 — align vs convert.** Should the artifact file be natively A2UI (a
  conformant page document at top level), or envelope-wrapped (draft position:
  `{"schema": 1, ...}` wrapper guards the storage format; the inner document
  is what A2UI tooling reads)? If A2UI's static-payload mode stabilizes, native
  files win on tool interop.
- **Q2 — renderer: adopt vs align.** Vendor an A2UI renderer into the SPA, or
  keep janux's catalog-driven resolver and align on document shape only? Rev 2
  tilts toward *align*: artifacts are files, so any A2UI-capable tool can read
  them regardless of what janux's renderer does.
- **Q3 — is the copilot wanted at all?** Phase 1 stands alone. If the answer
  is no, phase 2 and decision 10 vanish. The draft keeps it because the v1
  product framing included an AI assistant; the offline model makes it cheaper
  but not necessary.
- **Q4 — operator model (resolved by deferral).** Rev 2 ships without browser
  self-service; janux's config-file-only philosophy already presumes technical
  operators. If non-technical tenant self-service is ever wanted, the
  designated remedy is the upload/deploy path (§8 phase 3) — which, if it
  lands in janux, reopens the privilege-boundary argument §6 closed.
- **Q5 — editor distribution.** Must run without source access (§3), which
  rules out "workspace app in the janux repo": standalone npm package,
  `npx` one-shot, or a separately hosted web app (the latter would ride the
  §8 phase-3 upload path for persistence)? Affects phase-1 packaging and how
  the component library is shared with the SPA — not catalog acquisition:
  `dump-frontend` exports the catalog from the binary itself (§8 phase 1).
- **Q6 — branding-token delivery (carried from v1).** Tokens resolve into the
  ThemeProvider path; however they physically reach the page (CSS custom
  properties via the existing theme mechanism vs a per-tenant stylesheet) must
  stay CSP-safe under `style-src 'self'`. The offline model adds a third
  option: the operator ships a CSS file override via `pages_dir`, which is
  'self'-safe by construction.
- **Q7 — component inventory (carried from v1).** Which janux auth components
  enter the `janux-auth` catalog extension, and at what granularity (whole page
  sections vs individual controls)?

## 10. Protocol and code facts

**A2UI** (verified against the spec/docs at time of writing): v1.0. Messages:
`updateComponents`, `updateDataModel`, `action`. `catalog.json` defines
components, with an extension mechanism for domain-specific ones. Static
payload mode is sanctioned (an agent ships a component list; no runtime agent
loop required). Transports are pluggable; reference web renderers exist.

**AG-UI**: ~31 event types across 8 families. `STATE_SNAPSHOT`/`STATE_DELTA`
for shared state; `MESSAGES_SNAPSHOT` for conversation state. Frontend-defined
tools (the client exposes tools the agent may call). Interrupts for
human-in-the-loop. SSE transport. Official TypeScript client; **no official
Rust SDK** — moot for an in-editor copilot (TypeScript), but it would matter
if an agent ever moved server-side.

**Janux invariants (verified in code):**

- Strict CSP on hosted pages, asserted by a test in `src/pages.rs`. Artifacts
  are data the SPA fetches — they add no markup to janux's served surface.
- `src/router.rs`: `frontend()` is a catch-all (`{*path}`) → `static_asset` →
  `serve_page`; the named handlers (`login_page`, `consent_page`,
  `device_login_page`, `admin_page`) all funnel into the same `pages::serve`.
  `override_dir` resolves through the trusted-host chain — an unregistered host
  never reaches disk; it gets the embedded frontend.
- `src/pages.rs`: per-file resolution (disk override → embedded → 404);
  `confine` for path-traversal defense; `prepare` sets content type
  (`mime_guess`), ETag, and G-112 security headers on both tiers; disk ETag =
  mtime+size; `cache_control` is `no-cache` for `.html` only; boot warning when
  `pages_dir` is missing ("every request falls back to the embedded frontend").
  Module philosophy, verbatim: overrides are config-file-only by design —
  "whoever can edit the config already holds the encryption keys, so no upload
  API (and no new privilege boundary) exists."
- `src/server.rs`: `pages_dirs` DashMap loaded at boot (`load_pages_dirs`);
  seed key `pages.<domain>`. `src/domain.rs`: omitting `pages_dir` from the
  seed removes a previously seeded key (declarative).
- `src/pages.rs`: `dump_frontend` writes *every* embedded asset (anything in
  `frontend/dist`; `frontend/public/` lands there under the standard vite
  copy) into a dir and stamps `.janux-version` with `CARGO_PKG_VERSION`;
  existing files are overwritten — scaffold refresh. `check_drift`, run at
  boot per configured dir, warns when the marker mismatches the running
  version or is absent. Wired as `janux dump-frontend <dir>` (`src/main.rs`).
  Consequence: anything added to the frontend build output — `catalog.json`
  included — rides the dump with zero new code.
- Config seeding is declarative; API mutations pass audit hoops. Relevant to
  any future janux-served surface — rev 2 adds none.