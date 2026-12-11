import { z } from "zod";

export const SCHEMA_VERSION = 1;

/** One component in the flat page-document list. Props are inlined. */
export const ComponentSpecSchema = z
  .object({
    id: z.string().min(1),
    component: z.string().min(1),
    children: z.array(z.string()).optional(),
  })
  .passthrough();
export type ComponentSpec = z.infer<typeof ComponentSpecSchema>;

export const PageDocumentSchema = z.object({
  root: z.string().min(1),
  components: z.array(ComponentSpecSchema).min(1),
});
export type PageDocument = z.infer<typeof PageDocumentSchema>;

export const EnvelopeSchema = z.object({
  schema: z.literal(SCHEMA_VERSION),
  catalog: z.string().min(1),
  page: PageDocumentSchema,
});
export type Envelope = z.infer<typeof EnvelopeSchema>;

/**
 * Page names the editor must refuse (consent flows are code-owned, never
 * author-editable). Enforced in the editor surface; exported so agents and
 * CI gates can share the rule.
 */
export const FORBIDDEN_PAGE_NAMES: readonly string[] = ["consent"];

export function isForbiddenPageName(name: string): boolean {
  const lower = name.toLowerCase();
  return FORBIDDEN_PAGE_NAMES.some((p) => new RegExp(`^${p}([.-]|$)`, "i").test(lower));
}