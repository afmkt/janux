import { z } from "zod";

/**
 * A component property, described as a JSON Schema fragment.
 * Only the subset the v0 editor/validator understands is interpreted:
 * type, const, enum, default, items.type. Unknown keywords are preserved
 * (passthrough) so catalogs can carry annotations the v0 tooling ignores.
 */
export const PropSchema = z
  .object({
    type: z.enum(["string", "integer", "number", "boolean", "array"]).optional(),
    const: z.unknown().optional(),
    enum: z.array(z.unknown()).optional(),
    default: z.unknown().optional(),
    title: z.string().optional(),
    description: z.string().optional(),
    items: z.object({ type: z.string().optional() }).passthrough().optional(),
  })
  .passthrough();
export type PropSchemaT = z.infer<typeof PropSchema>;

export const ComponentSchema = z
  .object({
    title: z.string().optional(),
    description: z.string().optional(),
    properties: z.record(z.string(), PropSchema),
    required: z.array(z.string()).default([]),
  })
  .passthrough();
export type ComponentDef = z.infer<typeof ComponentSchema>;

export const CatalogSchema = z.object({
  catalogId: z.string().min(1),
  version: z.string().min(1),
  title: z.string().optional(),
  components: z.record(z.string(), ComponentSchema),
});
export type Catalog = z.infer<typeof CatalogSchema>;

/** True when the catalog declares a `children` slot for this component. */
export function isContainer(def: { properties: Record<string, PropSchemaT> } | undefined): boolean {
  const children = def?.properties["children"];
  return children !== undefined && children.type === "array";
}