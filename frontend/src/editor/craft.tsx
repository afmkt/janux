import { createElement, type ReactNode } from 'react'
import { Element, useNode } from '@craftjs/core'
import { registry, type ComponentDef } from '../shared/page/registry'
import type { PageNode } from '../shared/page/schema'
import { RootCanvas } from './root-canvas'

// Editor bridge — the page-agnostic component library (registry) as craft.js
// nodes the operator composes (docs/page-builder.md §3 artifact 3, §4 #4). The
// canvas renders each component in *preview* mode: its `preview` when present,
// else `render` — so a behavior-bearing component (SignOut) shows a static
// affordance and its live action can't fire in the canvas (§6). The editor runs
// under a relaxed CSP; the production renderer (M7) renders the same components
// under the strict CSP.
//
// This file exports only non-components (the `craftNode` seeder and the
// `craftResolver` table); the `RootCanvas` component lives in root-canvas.tsx so
// the module keeps react-refresh/only-export-components happy.

// Container primitives accept drops (children); leaves don't.
const CANVAS_TYPES: Record<string, true> = {
  Stack: true,
  Card: true,
}

// A craft.js-resolved component carrying its `.craft` config. `CraftProps` is the
// loose shape craft.js feeds a node's stored props plus its rendered children.
type CraftProps = Record<string, unknown> & { children?: ReactNode }
export type Crafted = React.ComponentType<CraftProps> & {
  craft?: {
    displayName?: string
    isCanvas?: boolean
    rules?: {
      canDrag: () => boolean
      canDrop: () => boolean
      canMoveIn: () => boolean
      canMoveOut: () => boolean
    }
  }
}

/** Wrap one library component as a craft.js element: a connected (draggable +
 *  drop-target) div that renders the component's preview. A node's stored props
 *  arrive as craft.js props; containers are canvases. */
function craft(def: ComponentDef): Crafted {
  const useRender = def.preview ?? def.render
  const Comp = ((props: CraftProps) => {
    const {
      connectors: { connect, drag },
    } = useNode()
    const { children, ...rest } = props
    return createElement(
      'div',
      {
        ref: (ref: HTMLElement | null) => {
          if (ref) connect(drag(ref))
        },
      },
      useRender(rest as Record<string, unknown>, children ?? null),
    )
  }) as Crafted
  Comp.craft = {
    displayName: def.label ?? def.type,
    isCanvas: CANVAS_TYPES[def.type] === true,
    rules: {
      canDrag: () => true,
      canMoveOut: () => true,
      canMoveIn: () => CANVAS_TYPES[def.type] === true,
      canDrop: () => CANVAS_TYPES[def.type] === true,
    },
  }
  return Comp
}

/** Recursively build a craft.js element tree from a page-JSON node, seeding the
 *  canvas from a template (§3 artifact 2). `canvas` marks a node a drop target
 *  when it carries children. A plain function — not a JSX component — so craft.js
 *  sees the resolvable `<Element>` nodes it returns rather than a wrapper it
 *  can't resolve. */
export function craftNode(node: PageNode, key?: React.Key): ReactNode {
  const children = node.children?.map((c, i) => craftNode(c, i))
  return createElement(
    Element,
    {
      key,
      // craft.js resolves a component `is` by matching it to a resolver entry;
      // the registry's `type` string is the resolver key, so pass the component.
      is: craftResolver[node.type] ?? node.type,
      canvas: node.children?.length ? true : undefined,
      ...(node.props ?? {}),
    } as Record<string, unknown>,
    children,
  )
}

/** The craft.js resolver: every library component, plus the page-level canvas.
 *  This is what the `<Editor>` composes against. */
export const craftResolver: Record<string, Crafted> = {
  RootCanvas,
  ...Object.fromEntries(Object.values(registry).map((def) => [def.type, craft(def)])),
}
