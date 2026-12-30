import type { MantineThemeOverride } from '@mantine/core'

// The one brand theme shared by all four Janux SPAs (admin, login, consent,
// device) so the console and the auth ceremony read as a single product instead
// of four bare Mantine defaults. Mantine 9's neutral base is fine; we only pin
// the accent, a slightly tighter radius, and a modern font stack so the shell
// feels intentional rather than framework-generated.
//
// CSS-SIDE BRAND TRUTH LIVES IN `public/brand.css` (the shipped `brand.css`
// slot): the `--janux-*` tokens there and the `--mantine-primary-color-*`
// mappings built on them are what actually render — components whose color
// resolves to `primaryColor` consume the primary-variable abstraction that
// `brand.css` defines. The fields below are Mantine's JS-side runtime config
// (radius, the default color NAME components resolve through); retheming is
// done by editing `--janux-primary` in the brand slot, not here. See
// docs/frontend-customization.md (Build contract / Brand model).
export const mantineTheme: MantineThemeOverride = {
  primaryColor: 'grape',
  primaryShade: 6,
  defaultRadius: 8,
  fontFamily:
    "'Inter', system-ui, -apple-system, 'Segoe UI', Roboto, 'Helvetica Neue', Arial, sans-serif",
  headings: {
    fontFamily:
      "'Inter', system-ui, -apple-system, 'Segoe UI', Roboto, 'Helvetica Neue', Arial, sans-serif",
  },
}
