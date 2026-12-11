export {
  CatalogSchema,
  ComponentSchema,
  PropSchema,
  isContainer,
  type Catalog,
  type ComponentDef,
  type PropSchemaT,
} from "./catalog.js";

export {
  SCHEMA_VERSION,
  EnvelopeSchema,
  PageDocumentSchema,
  ComponentSpecSchema,
  FORBIDDEN_PAGE_NAMES,
  isForbiddenPageName,
  type Envelope,
  type PageDocument,
  type ComponentSpec,
} from "./envelope.js";

export {
  validateCatalog,
  validateArtifact,
  type ValidationIssue,
  type ValidationResult,
} from "./validate.js";