import { type ReactNode } from 'react'
import { Button, MantineProvider, useMantineColorScheme } from '@mantine/core'
import '@mantine/core/styles.css'
import { mantineTheme } from './theme'

// The shared Mantine entry point for every Janux SPA. Wrapping the provider here
// (instead of dropping a bare <MantineProvider> in each App) is the one place to
// change the brand theme or the default color scheme and have it land everywhere.
//
// `withCssVariables={false}` / `withGlobalClasses={false}` stop Mantine from
// injecting its theme CSS variables and responsive helpers as runtime
// `<style data-mantine-styles>` tags. Those tags are blocked by the server's
// `style-src 'self'` CSP (no `unsafe-inline`), so the equivalent CSS is shipped
// statically: `/brand.css` — the shipped default theme slot
// (`frontend/public/brand.css`, linked from every HTML entry and moved last in
// `<head>` by the `brand-css-last` plugin in vite.config.ts) — carries the
// theme's `:root` variables, and the responsive helper classes are unused by
// the app. Re-enabling either reverts to the runtime `<style>` injection and
// the CSP will block it again.
//
// Mantine 9 manages the color scheme through a storage-backed manager
// (localStorage by default), so there is no controlled `colorScheme` prop: the
// value is read on mount and `useMantineColorScheme` below flips it. A brief
// light-first paint can occur on reload because the initial apply is client-side;
// an inline boot script is off the table under the served CSP (script-src 'self').
export function ThemeProvider({ children }: { children: ReactNode }) {
  return (
    <MantineProvider
      theme={mantineTheme}
      defaultColorScheme="auto"
      withCssVariables={false}
      withGlobalClasses={false}
    >
      {children}
    </MantineProvider>
  )
}

// A compact scheme switch for a shell's right-hand cluster. The label reads the
// scheme the click switches *to*, so it doubles as the affordance.
export function ColorSchemeToggle() {
  const { colorScheme, toggleColorScheme } = useMantineColorScheme()
  return (
    <Button
      variant="subtle"
      size="compact"
      onClick={toggleColorScheme}
      aria-label="Toggle color scheme"
    >
      {colorScheme === 'dark' ? 'Light' : 'Dark'}
    </Button>
  )
}
