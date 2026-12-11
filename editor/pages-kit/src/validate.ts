import type { z } from "zod";
import type { Catalog, ComponentDef, PropSchemaT } from "./catalog.js";
import { CatalogSchema, isContainer } from "./catalog.js";
import { EnvelopeSchema, type ComponentSpec, type PageDocument } from "./envelope.js";

export interface ValidationIssue {
  /** Dotted path into the document, e.g. `page.components[2].children[0]`. */
  path: string;
  message: string;
}

export type ValidationResult<T> = { ok: true; value: T } | { ok: false; issues: ValidationIssue[] };

function zodIssues(err: z.ZodError): ValidationIssue[] {
  return err.issues.map((i) => ({
    path: i.path.join("."),
    message: i.message,
  }));
}

export function validateCatalog(raw: unknown): ValidationResult<Catalog> {
  const parsed = CatalogSchema.safeParse(raw);
  if (!parsed.success) return { ok: false, issues: zodIssues(parsed.error) };
  const catalog = parsed.data;
  const issues: ValidationIssue[] = [];

  for (const [name, def] of Object.entries(catalog.components)) {
    const comp = def.properties["component"];
    if (comp === undefined) {
      issues.push({
        path: `components.${name}.properties.component`,
        message: `component "${name}" is missing the "component" discriminator property`,
      });
    } else if (comp.const !== name) {
      issues.push({
        path: `components.${name}.properties.component.const`,
        message: `discriminator const is ${JSON.stringify(comp.const)}, expected "${name}"`,
      });
    }
    for (const [propName, prop] of Object.entries(def.properties)) {
      if (prop.type === undefined && prop.const === undefined && prop.enum === undefined) {
        issues.push({
          path: `components.${name}.properties.${propName}`,
          message: "property has no interpretable type, const, or enum; the v0 validator cannot check it",
        });
      }
    }
    for (const req of def.required) {
      if (def.properties[req] === undefined) {
        issues.push({
          path: `components.${name}.required`,
          message: `required property "${req}" is not declared in properties`,
        });
      }
    }
  }

  if (issues.length > 0) return { ok: false, issues };
  return { ok: true, value: catalog };
}

function checkValue(
  path: string,
  schema: PropSchemaT,
  value: unknown,
  issues: ValidationIssue[],
): void {
  if (schema.const !== undefined && value !== schema.const) {
    issues.push({ path, message: `must equal ${JSON.stringify(schema.const)}` });
    return;
  }
  if (schema.enum !== undefined && !schema.enum.some((v) => v === value)) {
    issues.push({
      path,
      message: `must be one of ${schema.enum.map((v) => JSON.stringify(v)).join(", ")}`,
    });
    return;
  }
  switch (schema.type) {
    case "string":
      if (typeof value !== "string") issues.push({ path, message: "must be a string" });
      break;
    case "integer":
      if (!Number.isInteger(value)) issues.push({ path, message: "must be an integer" });
      break;
    case "number":
      if (typeof value !== "number" || !Number.isFinite(value))
        issues.push({ path, message: "must be a number" });
      break;
    case "boolean":
      if (typeof value !== "boolean") issues.push({ path, message: "must be a boolean" });
      break;
    case "array": {
      if (!Array.isArray(value)) {
        issues.push({ path, message: "must be an array" });
        break;
      }
      const itemType = schema.items?.type;
      if (itemType === "string" || itemType === undefined) {
        value.forEach((item, i) => {
          if (typeof item !== "string")
            issues.push({ path: `${path}[${i}]`, message: "array items must be strings" });
        });
      }
      break;
    }
    default:
      // No declared type: enum/const checks above are all we can enforce.
      break;
  }
}

const RESERVED_PROPS: Record<string, true> = { id: true, component: true, children: true };

function validateComponent(
  spec: ComponentSpec,
  index: number,
  def: ComponentDef,
  idSet: Set<string>,
  issues: ValidationIssue[],
): void {
  const base = `page.components[${index}]`;
  const compProp = def.properties["component"];
  if (compProp !== undefined && compProp.const !== undefined && spec.component !== compProp.const) {
    issues.push({ path: `${base}.component`, message: `expected "${compProp.const}"` });
  }

  for (const key of Object.keys(spec)) {
    if (key in RESERVED_PROPS) continue;
    const prop = def.properties[key];
    if (prop === undefined) {
      issues.push({
        path: `${base}.${key}`,
        message: `unknown property "${key}" for component "${spec.component}" (catalog is the allowlist)`,
      });
    }
  }

  for (const [key, prop] of Object.entries(def.properties)) {
    if (key in RESERVED_PROPS && key !== "children") continue;
    if (key === "component") continue; // validated via spec.component
    if (key === "children") continue; // validated separately
    if (!(key in spec)) continue;
    const value = (spec as Record<string, unknown>)[key];
    if (value === undefined) continue; // absent is fine unless required below
    checkValue(`${base}.${key}`, prop, value, issues);
  }

  for (const req of def.required) {
    if (req === "component") continue;
    const present = req === "children" ? spec.children !== undefined : req in spec;
    if (!present) {
      issues.push({ path: `${base}.${req}`, message: `required property "${req}" is missing` });
    }
  }

  if (spec.children !== undefined) {
    if (!isContainer(def)) {
      issues.push({
        path: `${base}.children`,
        message: `component "${spec.component}" does not accept children`,
      });
    }
    spec.children.forEach((childId, i) => {
      if (!idSet.has(childId)) {
        issues.push({
          path: `${base}.children[${i}]`,
          message: `references unknown component id "${childId}"`,
        });
      }
    });
  }
}

/** DFS for cycles + reachability from root. */
function checkGraph(
  root: string,
  byId: Map<string, ComponentSpec>,
  issues: ValidationIssue[],
): void {
  const WHITE = 0, GRAY = 1, BLACK = 2;
  const color = new Map<string, number>();
  const cycleReported = new Set<string>();

  const dfs = (id: string, stackPath: string): boolean => {
    const state = color.get(id) ?? WHITE;
    if (state === GRAY) {
      if (!cycleReported.has(id)) {
        cycleReported.add(id);
        issues.push({
          path: `page.components`,
          message: `cycle detected in component tree at "${id}" (${stackPath}${id})`,
        });
      }
      return false;
    }
    if (state === BLACK) return true;
    color.set(id, GRAY);
    const spec = byId.get(id);
    const ok = (spec?.children ?? []).every((child) => dfs(child, `${stackPath}${id} -> `));
    color.set(id, BLACK);
    return ok;
  };

  const rootAcyclic = dfs(root, "");

  // Reachability: BFS from root over children.
  const reachable = new Set<string>();
  if (rootAcyclic) {
    const queue = [root];
    reachable.add(root);
    while (queue.length > 0) {
      const id = queue.shift() as string;
      for (const child of byId.get(id)?.children ?? []) {
        if (!reachable.has(child)) {
          reachable.add(child);
          queue.push(child);
        }
      }
    }
  } else {
    // Cycles present; be conservative: only flag components outside the
    // root-reachable closure if we can compute one at all.
    const queue = [root];
    reachable.add(root);
    while (queue.length > 0) {
      const id = queue.shift() as string;
      for (const child of byId.get(id)?.children ?? []) {
        if (!reachable.has(child)) {
          reachable.add(child);
          queue.push(child);
        }
      }
    }
  }

  for (const id of byId.keys()) {
    if (!reachable.has(id)) {
      issues.push({
        path: `page.components`,
        message: `component "${id}" is not reachable from root "${root}" (orphan)`,
      });
    }
  }
}

export function validateArtifact(raw: unknown, catalog: Catalog): ValidationResult<PageDocument> {
  const parsed = EnvelopeSchema.safeParse(raw);
  if (!parsed.success) return { ok: false, issues: zodIssues(parsed.error) };
  const envelope = parsed.data;
  const issues: ValidationIssue[] = [];

  if (envelope.catalog !== catalog.version) {
    issues.push({
      path: "catalog",
      message: `authored against catalog version ${envelope.catalog}; directory has version ${catalog.version}`,
    });
  }

  const page = envelope.page;
  const byId = new Map<string, ComponentSpec>();
  page.components.forEach((spec, i) => {
    if (byId.has(spec.id)) {
      issues.push({ path: `page.components[${i}].id`, message: `duplicate component id "${spec.id}"` });
    } else {
      byId.set(spec.id, spec);
    }
  });
  const idSet = new Set(byId.keys());

  if (!idSet.has(page.root)) {
    issues.push({ path: "page.root", message: `root id "${page.root}" does not match any component id` });
  }

  page.components.forEach((spec, i) => {
    const def = catalog.components[spec.component];
    if (def === undefined) {
      issues.push({
        path: `page.components[${i}].component`,
        message: `unknown component "${spec.component}" (not in catalog "${catalog.catalogId}" v${catalog.version})`,
      });
      return;
    }
    validateComponent(spec, i, def, idSet, issues);
  });

  if (idSet.has(page.root)) {
    checkGraph(page.root, byId, issues);
  }

  if (issues.length > 0) return { ok: false, issues };
  return { ok: true, value: page };
}