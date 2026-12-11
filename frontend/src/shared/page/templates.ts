import type { PageEnvelope } from './schema'

// Default page templates — the curated starting compositions
// (docs/page-builder.md §3 artifact 2). A template is data: an instance of the
// page JSON format. It has two roles: the editor's initial canvas (M5) and the
// renderer's fallback when a tenant has stored no JSON, or a malformed one (§5,
// §6 dependency 2 — the safety net).
//
// The current vocabulary is the 6 presentational primitives, so the login default
// is a branded frame. The "Sign in" button is presentational; the magic-link /
// OTP / passkey ceremony a click would start is the behavior-bearing component
// that lands in M3.
export const loginTemplate: PageEnvelope = {
  schema: 1,
  page: {
    type: 'Card',
    props: {},
    children: [
      {
        type: 'Stack',
        props: { gap: 16 },
        children: [
          { type: 'Logo', props: { src: '/favicon.svg', alt: 'Janux' } },
          { type: 'Heading', props: { text: 'Sign in', level: 2 } },
          { type: 'Text', props: { text: 'Sign in to continue.' } },
          { type: 'Spacer', props: { size: 8 } },
          { type: 'Button', props: { label: 'Sign in' } },
        ],
      },
    ],
  },
}

// The admin default composition (docs/page-builder.md §4 #3 lists admin as the
// second editable page). Same branded-frame shape as the login default; the
// admin console's interactive shell is a later mount (M3+), so this is the
// frame it will render around.
export const adminTemplate: PageEnvelope = {
  schema: 1,
  page: {
    type: 'Card',
    props: {},
    children: [
      {
        type: 'Stack',
        props: { gap: 16 },
        children: [
          { type: 'Logo', props: { src: '/favicon.svg', alt: 'Janux' } },
          { type: 'Heading', props: { text: 'Admin', level: 2 } },
          { type: 'Text', props: { text: 'Sign in to manage your Janux instance.' } },
          { type: 'Spacer', props: { size: 8 } },
          { type: 'Button', props: { label: 'Sign in' } },
        ],
      },
    ],
  },
}

// The default composition per editable page name. §4 #3 keeps consent fixed, so it
// is not offered. The editor's initial canvas and the renderer's fallback both
// pull from here.
export const templates: Record<string, PageEnvelope> = {
  login: loginTemplate,
  admin: adminTemplate,
}
