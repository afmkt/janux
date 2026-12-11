import { useMemo, useState } from "react";
import {
  EnvelopeSchema,
  FORBIDDEN_PAGE_NAMES,
  isContainer,
  isForbiddenPageName,
  validateArtifact,
  validateCatalog,
  type Catalog,
  type ComponentDef,
  type ComponentSpec,
  type PageDocument,
  type PropSchemaT,
  type ValidationIssue,
} from "../pages-kit/src/index";
import {
  FileModeFS,
  isValidPageName,
  loadFilesMode,
  loadWorkspace,
  makeDirectoryFS,
  pickDirectory,
  supportsDirectoryMode,
  type EditorFS,
  type PageEntry,
} from "./fs.js";
import { Preview } from "./preview.js";

const PAGE_NAME_HINT = "lowercase letters, digits, dashes; must start with a letter";

function starterDocument(catalog: Catalog): unknown {
  return {
    schema: 1,
    catalog: catalog.version,
    page: {
      root: "root",
      components: [{ id: "root", component: "Stack", children: [] }],
    },
  };
}

function newComponentId(comps: ComponentSpec[]): string {
  const used = new Set(comps.map((c) => c.id));
  let i = 1;
  while (used.has(`c${i}`)) i += 1;
  return `c${i}`;
}

function findParent(comps: ComponentSpec[], id: string): ComponentSpec | undefined {
  return comps.find((c) => c.children?.includes(id));
}

export function App() {
  const [fs, setFs] = useState<EditorFS | null>(null);
  const [catalog, setCatalog] = useState<Catalog | null>(null);
  const [catalogIssues, setCatalogIssues] = useState<ValidationIssue[]>([]);
  const [pages, setPages] = useState<PageEntry[]>([]);
  const [selected, setSelected] = useState<string | null>(null);
  const [draft, setDraft] = useState<unknown>(null);
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [dirty, setDirty] = useState(false);
  const [status, setStatus] = useState<{ kind: "error" | "ok"; text: string } | null>(null);

  // file-mode pending picks
  const [pendingCatalog, setPendingCatalog] = useState<File | null>(null);
  const [pendingPages, setPendingPages] = useState<File[]>([]);

  const pageValid = useMemo(() => {
    const map = new Map<string, boolean>();
    if (!catalog) return map;
    for (const p of pages) {
      map.set(p.name, validateArtifact(p.raw, catalog).ok);
    }
    return map;
  }, [pages, catalog]);

  const issues = useMemo<ValidationIssue[] | null>(() => {
    if (!catalog || draft === null) return null;
    const r = validateArtifact(draft, catalog);
    return r.ok ? [] : r.issues;
  }, [draft, catalog]);

  const selectedPage = useMemo(() => {
    if (draft === null) return null;
    const r = EnvelopeSchema.safeParse(draft);
    return r.success ? r.data.page : null;
  }, [draft]);
  const selectedSpec = selectedPage?.components.find((c) => c.id === selectedId) ?? null;

  function applyCatalog(raw: unknown): Catalog | null {
    const r = validateCatalog(raw);
    if (!r.ok) {
      setCatalog(null);
      setCatalogIssues(r.issues);
      setStatus({ kind: "error", text: `catalog invalid: ${r.issues[0]?.message ?? "?"}` });
      return null;
    }
    setCatalog(r.value);
    setCatalogIssues([]);
    return r.value;
  }

  function selectPage(name: string, raw: unknown) {
    setSelected(name);
    setDraft(structuredClone(raw));
    setSelectedId(null);
    setDirty(false);
    setStatus(null);
  }

  async function openDirectory() {
    try {
      const dir = await pickDirectory();
      const ws = await loadWorkspace(dir);
      const cat = applyCatalog(ws.catalogRaw);
      if (!cat) return;
      setFs(makeDirectoryFS(dir));
      setPages(ws.pages);
      setStatus(null);
      if (ws.pages.length > 0) selectPage(ws.pages[0]!.name, ws.pages[0]!.raw);
    } catch (err) {
      if (err instanceof DOMException && err.name === "AbortError") return;
      setStatus({ kind: "error", text: err instanceof Error ? err.message : String(err) });
    }
  }

  async function openFiles() {
    if (!pendingCatalog) return;
    try {
      const ws = await loadFilesMode(pendingCatalog, pendingPages);
      const cat = applyCatalog(ws.catalogRaw);
      if (!cat) return;
      setFs(new FileModeFS());
      setPages(ws.pages);
      setPendingCatalog(null);
      setPendingPages([]);
      setStatus({ kind: "ok", text: "file mode: Save downloads the artifact — copy it back into the pages directory." });
      if (ws.pages.length > 0) selectPage(ws.pages[0]!.name, ws.pages[0]!.raw);
    } catch (err) {
      setStatus({ kind: "error", text: err instanceof Error ? err.message : String(err) });
    }
  }

  function mutatePage(fn: (page: PageDocument) => PageDocument) {
    setDraft((d: unknown) => {
      if (d === null) return d;
      const r = EnvelopeSchema.safeParse(d);
      if (!r.success) return d;
      return { ...r.data, page: fn(r.data.page) };
    });
    setDirty(true);
  }

  function addComponent(componentName: string) {
    if (!selectedPage || !catalog) return;
    const def = catalog.components[componentName];
    if (!def) return;
    // The add-child control only renders on container rows, but re-check the
    // parent here so a stale selection can never create an orphan.
    const parentId = selectedSpec?.id ?? selectedPage.root;
    const parent = selectedPage.components.find((c) => c.id === parentId);
    if (!parent || !isContainer(catalog.components[parent.component])) return;
    const id = newComponentId(selectedPage.components);
    const child: ComponentSpec = isContainer(def)
      ? { id, component: componentName, children: [] }
      : { id, component: componentName };
    mutatePage((page) => ({
      ...page,
      components: [
        ...page.components.map((c) =>
          c.id === parentId ? { ...c, children: [...(c.children ?? []), id] } : c,
        ),
        child,
      ],
    }));
    setSelectedId(id);
  }

  function deleteComponent(id: string) {
    if (!selectedPage || id === selectedPage.root) return;
    mutatePage((page) => ({
      ...page,
      components: page.components
        .filter((c) => c.id !== id)
        .map((c) => (c.children?.includes(id) ? { ...c, children: c.children.filter((x) => x !== id) } : c)),
    }));
    if (selectedId === id) setSelectedId(null);
  }

  function moveComponent(id: string, delta: -1 | 1) {
    if (!selectedPage) return;
    mutatePage((page) => {
      const parent = findParent(page.components, id);
      if (!parent?.children) return page;
      const idx = parent.children.indexOf(id);
      const target = idx + delta;
      if (target < 0 || target >= parent.children.length) return page;
      const siblings = [...parent.children];
      [siblings[idx], siblings[target]] = [siblings[target]!, siblings[idx]!];
      return {
        ...page,
        components: page.components.map((c) => (c.id === parent.id ? { ...c, children: siblings } : c)),
      };
    });
  }

  function setProp(id: string, key: string, value: unknown) {
    mutatePage((page) => ({
      ...page,
      components: page.components.map((c) => {
        if (c.id !== id) return c;
        const next: Record<string, unknown> = { ...c };
        if (value === undefined) delete next[key];
        else next[key] = value;
        // ComponentSpec carries a passthrough index signature; this cast back
        // is the structural-identity exception (same shape, different index view).
        return next as ComponentSpec;
      }),
    }));
  }

  async function addPage() {
    const input = document.getElementById("new-page-name") as HTMLInputElement | null;
    const name = input?.value.trim() ?? "";
    if (!catalog) return;
    if (!isValidPageName(name)) {
      setStatus({ kind: "error", text: `invalid page name "${name}" (${PAGE_NAME_HINT})` });
      return;
    }
    if (isForbiddenPageName(name)) {
      setStatus({ kind: "error", text: `"${name}" is reserved (forbidden: ${FORBIDDEN_PAGE_NAMES.join(", ")})` });
      return;
    }
    if (pages.some((p) => p.name === name)) {
      setStatus({ kind: "error", text: `page "${name}" already exists` });
      return;
    }
    const raw = starterDocument(catalog);
    if (fs?.mode === "directory") {
      try {
        await fs.savePage(name, raw);
      } catch (err) {
        setStatus({ kind: "error", text: err instanceof Error ? err.message : String(err) });
        return;
      }
    }
    setPages((ps) => [...ps, { name, raw }].sort((a, b) => a.name.localeCompare(b.name)));
    selectPage(name, raw);
    if (input) input.value = "";
    setStatus({
      kind: "ok",
      text: fs?.mode === "directory" ? `created ${name}.json in pagedata/` : `created "${name}" in memory — Save downloads it`,
    });
  }

  async function save() {
    if (!fs || !catalog || selected === null || draft === null) return;
    const r = validateArtifact(draft, catalog);
    if (!r.ok) {
      setStatus({ kind: "error", text: `not saved: ${r.issues.length} validation issue(s)` });
      return;
    }
    try {
      await fs.savePage(selected, draft);
      setPages((ps) => ps.map((p) => (p.name === selected ? { ...p, raw: structuredClone(draft) } : p)));
      setDirty(false);
      setStatus({
        kind: "ok",
        text: fs.mode === "directory" ? `saved ${selected}.json` : `downloaded ${selected}.json (copy it back into pagedata/)`,
      });
    } catch (err) {
      setStatus({ kind: "error", text: err instanceof Error ? err.message : String(err) });
    }
  }

  if (!fs || !catalog) {
    return (
      <>
        <Header status={status} dirty={false} onSave={undefined} catalog={null} fsLabel={null} />
        <div className="open-screen">
          <h2>Open a pages directory</h2>
          <p className="hint">
            The editor works on the dump-dir layout: <code>catalog.json</code> plus{" "}
            <code>pagedata/*.json</code>. In dev, open the repo's <code>dev-pages/</code> directory
            directly — no export needed.
          </p>
          {supportsDirectoryMode() && (
            <button className="primary" onClick={() => void openDirectory()}>
              Open directory…
            </button>
          )}
          <p className="hint">
            {supportsDirectoryMode()
              ? "Or use file mode (works in every browser):"
              : "Directory picking needs Chromium; use file mode: pick catalog.json and page files, then Save downloads edited artifacts to copy back."}
          </p>
          <div className="file-inputs">
            <label>
              catalog.json{" "}
              <input
                type="file"
                accept=".json"
                onChange={(e) => setPendingCatalog(e.target.files?.[0] ?? null)}
              />
            </label>
            <label>
              page files{" "}
              <input
                type="file"
                accept=".json"
                multiple
                onChange={(e) => setPendingPages(Array.from(e.target.files ?? []))}
              />
            </label>
            <button onClick={() => void openFiles()} disabled={!pendingCatalog}>
              Open files
            </button>
          </div>
          {catalogIssues.length > 0 && (
            <div className="issues">
              {catalogIssues.map((i, n) => (
                <div className="issue" key={n}>
                  <span className="path">{i.path}</span>: {i.message}
                </div>
              ))}
            </div>
          )}
        </div>
      </>
    );
  }

  return (
    <>
      <Header status={status} dirty={dirty} onSave={() => void save()} catalog={catalog} fsLabel={fs.label} />
      <div className="app-main">
        <nav className="sidebar">
          <h2>Pages</h2>
          <ul className="page-list">
            {pages.map((p) => (
              <li
                key={p.name}
                className={p.name === selected ? "selected" : ""}
                onClick={() => selectPage(p.name, p.raw)}
              >
                {p.name}
                {pageValid.get(p.name) === false && <span className="badge-invalid" title="invalid">⚠</span>}
              </li>
            ))}
            {pages.length === 0 && <li className="status">no pages yet</li>}
          </ul>
          <div className="new-page">
            <input id="new-page-name" placeholder={`new page (${PAGE_NAME_HINT})`} />
            <button onClick={() => void addPage()}>Add</button>
          </div>
        </nav>

        <section className="pane">
          <h2>Structure</h2>
          <div className="pane-body">
            {selectedPage ? (
              <ComponentTree
                page={selectedPage}
                catalog={catalog}
                selectedId={selectedId}
                onSelect={setSelectedId}
                onAdd={addComponent}
                onDelete={deleteComponent}
                onMove={moveComponent}
              />
            ) : (
              <p className="status">select a page</p>
            )}
          </div>
          {selectedSpec && catalog && (
            <div className="prop-panel">
              <h2>
                {selectedSpec.component} <span className="comp-id">#{selectedSpec.id}</span>
              </h2>
              <PropEditor
                def={catalog.components[selectedSpec.component]}
                spec={selectedSpec}
                onSet={(k, v) => setProp(selectedSpec.id, k, v)}
              />
            </div>
          )}
          <div className="issues">
            <h2>Validation</h2>
            {issues === null && <p className="status">—</p>}
            {issues !== null && issues.length === 0 && <p className="issues-clean">✓ valid against catalog v{catalog.version}</p>}
            {issues?.map((i, n) => (
              <div className="issue" key={n}>
                <span className="path">{i.path}</span>: {i.message}
              </div>
            ))}
          </div>
        </section>

        <section className="pane">
          <h2>Preview</h2>
          <div className="pane-body">
            {selectedPage ? (
              <Preview page={selectedPage} />
            ) : (
              <p className="status">select a page</p>
            )}
          </div>
        </section>
      </div>
    </>
  );
}

function Header(props: {
  status: { kind: "error" | "ok"; text: string } | null;
  dirty: boolean;
  onSave: (() => void) | undefined;
  catalog: Catalog | null;
  fsLabel: string | null;
}) {
  const { status, dirty, onSave, catalog, fsLabel } = props;
  return (
    <header className="app-header">
      <h1>janux pages</h1>
      <span className="status">
        {fsLabel ?? "no directory"}
        {catalog && ` · catalog ${catalog.catalogId} v${catalog.version}`}
        {dirty && <span className="dirty-dot"> · unsaved changes</span>}
      </span>
      <span className="spacer" />
      {status && <span className={`status ${status.kind}`}>{status.text}</span>}
      {onSave && (
        <button className="primary" onClick={onSave}>
          Save
        </button>
      )}
    </header>
  );
}

function ComponentTree(props: {
  page: PageDocument;
  catalog: Catalog;
  selectedId: string | null;
  onSelect: (id: string) => void;
  onAdd: (componentName: string) => void;
  onDelete: (id: string) => void;
  onMove: (id: string, delta: -1 | 1) => void;
}) {
  const { page, catalog, selectedId, onSelect, onAdd, onDelete, onMove } = props;
  const byId = new Map(page.components.map((c) => [c.id, c]));

  function node(spec: ComponentSpec, parentId: string | null) {
    const def = catalog.components[spec.component];
    const container = isContainer(def);
    const names = Object.keys(catalog.components);
    return (
      <li key={spec.id}>
        <div className={`tree-row${spec.id === selectedId ? " selected" : ""}`} onClick={() => onSelect(spec.id)}>
          <span className="comp-name">{def?.title ?? spec.component}</span>
          <span className="comp-id">#{spec.id}</span>
          <span className="tree-actions" onClick={(e) => e.stopPropagation()}>
            {parentId !== null && (
              <>
                <button title="move up" onClick={() => onMove(spec.id, -1)}>▲</button>
                <button title="move down" onClick={() => onMove(spec.id, 1)}>▼</button>
                {spec.id !== page.root && (
                  <button title="delete" onClick={() => onDelete(spec.id)}>✕</button>
                )}
              </>
            )}
            {container && (
              <select
                value=""
                title="add child"
                onChange={(e) => {
                  if (e.target.value) onAdd(e.target.value);
                }}
              >
                <option value="">＋</option>
                {names.map((n) => (
                  <option key={n} value={n}>{catalog.components[n]?.title ?? n}</option>
                ))}
              </select>
            )}
          </span>
        </div>
        {container && (spec.children ?? []).length > 0 && (
          <ul>
            {(spec.children ?? []).map((cid) => {
              const child = byId.get(cid);
              return child ? node(child, spec.id) : (
                <li key={cid} className="status">missing child "{cid}"</li>
              );
            })}
          </ul>
        )}
      </li>
    );
  }

  const root = byId.get(page.root);
  if (!root) return <p className="status">root "{page.root}" not found</p>;
  return (
    <ul className="tree">
      {node(root, null)}
    </ul>
  );
}

function PropEditor(props: {
  def: ComponentDef | undefined;
  spec: ComponentSpec;
  onSet: (key: string, value: unknown) => void;
}) {
  const { def, spec, onSet } = props;
  if (!def) return <p className="status">component not in catalog</p>;

  const rows = Object.entries(def.properties).filter(([k]) => k !== "component" && k !== "children");
  if (rows.length === 0) return <p className="status">no editable properties</p>;

  return (
    <div>
      {rows.map(([key, schema]) => (
        <div className="prop-row" key={key}>
          <label htmlFor={`prop-${key}`}>{schema.title ?? key}</label>
          <PropField
            id={`prop-${key}`}
            schema={schema}
            value={spec[key]}
            defaultValue={schema.default}
            onChange={(v) => onSet(key, v)}
          />
          {schema.description && <div className="prop-hint">{schema.description}</div>}
        </div>
      ))}
    </div>
  );
}

function PropField(props: {
  id: string;
  schema: PropSchemaT;
  value: unknown;
  defaultValue: unknown;
  onChange: (value: unknown) => void;
}) {
  const { id, schema, value, defaultValue, onChange } = props;
  const effective = value !== undefined ? value : defaultValue;

  if (schema.enum) {
    return (
      <select
        id={id}
        value={effective === undefined ? "" : String(effective)}
        onChange={(e) => {
          const raw = e.target.value;
          if (raw === "") return onChange(undefined);
          const match = schema.enum?.find((v) => String(v) === raw);
          onChange(match ?? raw);
        }}
      >
        <option value="">(default)</option>
        {schema.enum.map((v) => (
          <option key={String(v)} value={String(v)}>{String(v)}</option>
        ))}
      </select>
    );
  }

  if (schema.type === "boolean") {
    return (
      <input
        id={id}
        type="checkbox"
        checked={effective === true}
        onChange={(e) => onChange(e.target.checked ? true : undefined)}
      />
    );
  }

  if (schema.type === "integer" || schema.type === "number") {
    return (
      <input
        id={id}
        type="number"
        value={typeof effective === "number" ? effective : ""}
        onChange={(e) => {
          const text = e.target.value;
          if (text === "") return onChange(undefined);
          const n = Number(text);
          onChange(Number.isNaN(n) ? undefined : n);
        }}
      />
    );
  }

  if (schema.type === "array") {
    return <span className="readonly-val">array props: edit via the structure tree (v0)</span>;
  }

  return (
    <input
      id={id}
      type="text"
      value={typeof effective === "string" ? effective : effective === undefined ? "" : String(effective)}
      onChange={(e) => onChange(e.target.value === "" ? undefined : e.target.value)}
    />
  );
}