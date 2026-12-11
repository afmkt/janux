/**
 * Filesystem abstraction for the editor.
 *
 * Directory mode (Chromium): open the pages directory (dev-pages layout:
 * catalog.json + pagedata/*.json), list pages, save in place.
 *
 * File mode (Firefox/Safari fallback): pick catalog.json and page files via
 * <input type="file">; "save" downloads the artifact — the operator copies it
 * back into the directory. This is documented in the UI, not hidden.
 */

export interface PageEntry {
  name: string;
  raw: unknown;
}

export interface LoadedWorkspace {
  catalogRaw: unknown;
  pages: PageEntry[];
}

export interface EditorFS {
  readonly mode: "directory" | "file";
  readonly label: string;
  /** Persist a page artifact (directory: in place; file: download). */
  savePage(name: string, raw: unknown): Promise<void>;
}

const PAGE_NAME_RE = /^[a-z][a-z0-9-]{0,63}$/;

export function isValidPageName(name: string): boolean {
  return PAGE_NAME_RE.test(name);
}

export async function readJsonFile(file: File): Promise<unknown> {
  return JSON.parse(await file.text());
}

// ---------------------------------------------------------------------------
// Directory mode
// ---------------------------------------------------------------------------

interface DirHandle {
  kind: "directory";
  handle: FileSystemDirectoryHandle;
  label: string;
}

export function supportsDirectoryMode(): boolean {
  return "showDirectoryPicker" in window;
}

export async function pickDirectory(): Promise<DirHandle> {
  if (!("showDirectoryPicker" in window)) {
    throw new Error("this browser has no directory picker (use file mode)");
  }
  // lib.dom does not declare the File System Access API picker; the `in`
  // guard above proves presence, so a named cast here is the documented
  // "know more than the compiler" exception.
  const picker = window.showDirectoryPicker as (
    options?: { id?: string; mode?: string },
  ) => Promise<FileSystemDirectoryHandle>;
  const handle = await picker({ id: "janux-pages-dir", mode: "readwrite" });
  return { kind: "directory", handle, label: handle.name };
}

export async function loadWorkspace(dir: DirHandle): Promise<LoadedWorkspace> {
  const catalogRaw = await readJsonEntry(dir.handle, "catalog.json");
  let dirHandle: FileSystemDirectoryHandle;
  try {
    dirHandle = await dir.handle.getDirectoryHandle("pagedata", { create: false });
  } catch {
    dirHandle = await dir.handle.getDirectoryHandle("pagedata", { create: true });
  }
  const pages: PageEntry[] = [];
  // eslint-disable-next-line prefer-const
  for await (const [name, handle] of dirHandle.entries()) {
    if (handle.kind !== "file" || !name.endsWith(".json")) continue;
    try {
      const f = await handle.getFile();
      pages.push({ name: name.replace(/\.json$/, ""), raw: await readJsonFile(f) });
    } catch {
      pages.push({ name: name.replace(/\.json$/, ""), raw: { __error: `unreadable: ${name}` } });
    }
  }
  pages.sort((a, b) => a.name.localeCompare(b.name));
  return { catalogRaw, pages };
}

async function readJsonEntry(root: FileSystemDirectoryHandle, name: string): Promise<unknown> {
  const fileHandle = await root.getFileHandle(name);
  const file = await fileHandle.getFile();
  return readJsonFile(file);
}

export function makeDirectoryFS(dir: DirHandle): EditorFS {
  return {
    mode: "directory",
    label: dir.label,
    async savePage(name: string, raw: unknown) {
      if (!isValidPageName(name)) throw new Error(`invalid page name: ${name}`);
      const dataDir = await dir.handle.getDirectoryHandle("pagedata", { create: true });
      const fileHandle = await dataDir.getFileHandle(`${name}.json`, { create: true });
      const writable = await fileHandle.createWritable();
      await writable.write(JSON.stringify(raw, null, 2) + "\n");
      await writable.close();
    },
  };
}

// ---------------------------------------------------------------------------
// File mode
// ---------------------------------------------------------------------------

export class FileModeFS implements EditorFS {
  readonly mode = "file" as const;
  readonly label = "file mode (save = download)";

  async savePage(name: string, raw: unknown): Promise<void> {
    if (!isValidPageName(name)) throw new Error(`invalid page name: ${name}`);
    const blob = new Blob([JSON.stringify(raw, null, 2) + "\n"], { type: "application/json" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `${name}.json`;
    a.click();
    URL.revokeObjectURL(url);
  }
}

export async function loadFilesMode(
  catalogFile: File,
  pageFiles: File[],
): Promise<LoadedWorkspace> {
  const catalogRaw = await readJsonFile(catalogFile);
  const pages: PageEntry[] = [];
  for (const f of pageFiles) {
    const name = f.name.replace(/\.json$/, "");
    try {
      pages.push({ name, raw: await readJsonFile(f) });
    } catch (err) {
      pages.push({ name, raw: { __error: `invalid JSON: ${err instanceof Error ? err.message : String(err)}` } });
    }
  }
  pages.sort((a, b) => a.name.localeCompare(b.name));
  return { catalogRaw, pages };
}