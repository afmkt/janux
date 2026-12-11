#!/usr/bin/env node
import { readFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { validateCatalog, validateArtifact, type Catalog } from "./index.js";

const USAGE = `Usage: pages-kit validate <file.json ...> [--catalog <catalog.json>]

Validates page artifacts against a catalog.
Catalog discovery (without --catalog): <file's dir>/catalog.json, then
<file's dir>/../catalog.json.`;

function parseArgs(argv: string[]): { files: string[]; catalogPath?: string } {
  const files: string[] = [];
  let catalogPath: string | undefined;
  if (argv[0] === "validate") argv = argv.slice(1);
  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i] as string;
    if (arg === "--catalog") {
      catalogPath = argv[++i];
      if (!catalogPath) throw new Error("--catalog requires a path");
    } else if (arg === "-h" || arg === "--help") {
      console.log(USAGE);
      process.exit(0);
    } else if (arg.startsWith("-")) {
      throw new Error(`unknown option: ${arg}`);
    } else {
      files.push(arg);
    }
  }
  return { files, catalogPath };
}

function discoverCatalogPath(filePath: string): string | undefined {
  const dir = dirname(resolve(filePath));
  const candidates = [resolve(dir, "catalog.json"), resolve(dir, "..", "catalog.json")];
  for (const c of candidates) {
    try {
      readFileSync(c);
      return c;
    } catch {
      // try next
    }
  }
  return undefined;
}

function loadJson(path: string): { ok: true; value: unknown } | { ok: false; error: string } {
  try {
    const text = readFileSync(path, "utf8");
    return { ok: true, value: JSON.parse(text) };
  } catch (err) {
    return { ok: false, error: err instanceof Error ? err.message : String(err) };
  }
}

function main(): void {
  let args: { files: string[]; catalogPath?: string };
  try {
    args = parseArgs(process.argv.slice(2));
  } catch (err) {
    console.error(err instanceof Error ? err.message : String(err));
    console.error(USAGE);
    process.exit(2);
  }
  if (args.files.length === 0) {
    console.error(USAGE);
    process.exit(2);
  }

  const catalogs = new Map<string, Catalog | null>();
  let failed = false;

  for (const file of args.files) {
    const catalogPath = args.catalogPath ?? discoverCatalogPath(file);
    if (!catalogPath) {
      console.error(`${file}: cannot find catalog.json (looked next to the file and in its parent dir)`);
      failed = true;
      continue;
    }

    let catalog = catalogs.get(catalogPath);
    if (catalog === undefined) {
      const rawCatalog = loadJson(catalogPath);
      if (!rawCatalog.ok) {
        console.error(`${file}: cannot read catalog ${catalogPath}: ${rawCatalog.error}`);
        catalogs.set(catalogPath, null);
        failed = true;
        continue;
      }
      const result = validateCatalog(rawCatalog.value);
      if (!result.ok) {
        console.error(`${file}: catalog ${catalogPath} is invalid:`);
        for (const issue of result.issues) console.error(`  ${issue.path || "<root>"}: ${issue.message}`);
        catalogs.set(catalogPath, null);
        failed = true;
        continue;
      }
      catalog = result.value;
      catalogs.set(catalogPath, catalog);
    }
    if (catalog === null) {
      failed = true;
      continue;
    }

    const rawFile = loadJson(file);
    if (!rawFile.ok) {
      console.error(`${file}: ${rawFile.error}`);
      failed = true;
      continue;
    }

    const result = validateArtifact(rawFile.value, catalog);
    if (result.ok) {
      console.log(`${file}: OK (${result.value.components.length} components, catalog v${catalog.version})`);
    } else {
      failed = true;
      console.error(`${file}: INVALID (${result.issues.length} issue${result.issues.length === 1 ? "" : "s"})`);
      for (const issue of result.issues) {
        console.error(`  ${issue.path || "<root>"}: ${issue.message}`);
      }
    }
  }

  process.exit(failed ? 1 : 0);
}

main();