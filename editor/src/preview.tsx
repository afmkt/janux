import type { ComponentSpec, PageDocument } from "../pages-kit/src/index";
import type { ReactNode } from "react";

const GAP_PX: Record<string, number> = { sm: 8, md: 16, lg: 24 };

/**
 * Live preview: walks the flat component list from root.
 * Guards against cycles (the validator flags them; preview must not hang).
 * `janux-login-form` renders a clearly-labeled non-functional mock —
 * real auth UI is code-owned and never rendered from documents.
 */
export function Preview({ page }: { page: PageDocument }) {
  const byId = new Map(page.components.map((c) => [c.id, c]));
  const root = byId.get(page.root);

  if (!root) {
    return <div className="preview-empty">root "{page.root}" not found</div>;
  }

  function render(spec: ComponentSpec, seen: Set<string>): ReactNode {
    if (seen.has(spec.id)) {
      return <div className="preview-cycle">cycle at "{spec.id}"</div>;
    }
    const next = new Set(seen).add(spec.id);
    const children = (spec.children ?? [])
      .map((id) => byId.get(id))
      .filter((c): c is ComponentSpec => c !== undefined)
      .map((c) => render(c, next));

    switch (spec.component) {
      case "Heading": {
        const level = typeof spec.level === "number" ? Math.min(6, Math.max(1, spec.level)) : 2;
        const Tag = `h${level}` as "h1";
        return <Tag>{String(spec.text ?? "")}</Tag>;
      }
      case "Text":
        return <p>{String(spec.text ?? "")}</p>;
      case "Stack": {
        const gap = typeof spec.gap === "string" ? (GAP_PX[spec.gap] ?? 16) : 16;
        return (
          <div className="preview-stack" style={{ gap: `${gap}px` }}>
            {children}
          </div>
        );
      }
      case "janux-login-form":
        return (
          <div className="preview-loginform">
            <div className="preview-loginform-badge">preview only — not a real form</div>
            {typeof spec.title === "string" && <div className="preview-loginform-title">{spec.title}</div>}
            {typeof spec.subtitle === "string" && <div className="preview-loginform-subtitle">{spec.subtitle}</div>}
            <input type="email" placeholder="you@example.com" disabled />
            <button type="button" disabled>
              {typeof spec.submitLabel === "string" ? spec.submitLabel : "Sign in"}
            </button>
          </div>
        );
      default:
        return (
          <div className="preview-unknown">
            unknown component "{spec.component}" (id {spec.id})
          </div>
        );
    }
  }

  return <div className="preview">{render(root, new Set())}</div>;
}