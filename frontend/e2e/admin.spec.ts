import { test, expect, type Page } from '@playwright/test'
import { readState, latestMagicLink } from './support/harness'

// Admin SPA (`/admin`) — the root-only console. Two paths are genuinely
// covered (G-165): the unauthenticated guard bounces to login; and the magic-
// link login followed by a real console render drives the protect/policy +
// admin-openapi stack through a browser.

const ADMIN = { name: 'admin', email: 'admin@example.com' }

// Complete a magic-link login in `page` — the same click-through the login SPA
// test drives, ending on the admin console (post-auth routes straight to
// /admin; the intermediate "Signed in." acknowledgement page is gone).
async function signIn(page: Page): Promise<void> {
   const { baseURL, mockUrl } = readState()
   await page.goto(`${baseURL}/login`)
      // The email factor is collapsed behind an accordion — open it first.
   await page.getByRole('button', { name: /Email link/i }).click()
   await page.getByLabel(/Email address/i).fill(ADMIN.email)
   await page.getByRole('button', { name: /^Send link$/i }).click()
   await expect(page.getByText(/Check your inbox/i)).toBeVisible()
   const link = await latestMagicLink(mockUrl)
   expect(link).toContain('token=')
   await page.goto(`${baseURL}/login?${link}`)
   // G-165: post-auth routes straight to the admin console — no intermediate
   // "Signed in." screen — so a completed login lands on the console itself.
   await expect(page).toHaveURL(/\/admin/)
   await expect(page.getByRole('heading', { name: /Admin console/i })).toBeVisible()
   // The console header carries the shared language selector (like the
   // ceremony pages) — visible whenever ≥2 locale files ship. Target the
   // combobox by role: Mantine stamps aria-label="Language" on both the
   // input and its options dropdown, so getByLabel matches two elements.
   await expect(page.getByRole('combobox', { name: 'Language' })).toBeVisible()
}

test.describe('admin SPA', () => {
   test('bounces an unauthenticated visitor to login', async ({ page }) => {
      const { baseURL } = readState()
      await page.goto(`${baseURL}/admin`)
      // No session yet: the probe confirms the 401 and the guard redirects to
      // /login carrying a redirect_uri.
      await expect(page).toHaveURL(new RegExp('/admin|/login\\?.*redirect_uri='))
      // The login page is the always-rendered "Sign in" heading (the same
      // signal the consent-redirect and login specs use); the factor controls
      // sit behind collapsed accordion items, so the heading is the stable
      // target by the time the bounce settles.
      await expect(page.getByRole('heading', { name: /Sign in/i })).toBeVisible()
      // It must have ended up on the login route.
      await expect(new URL(page.url()).pathname).toBe('/login')
      })

   test('reaches the console from a cookie-only tab that never set the marker', async ({
      page,
      context,
      browser,
    }) => {
      const { baseURL, mockUrl } = readState()
      // Sign in as the non-admin `user`, not `admin`: the suite shares one
      // server and the per-recipient email budget (3 sends / 60 s) is a
      // server-side constant — the neighbouring console tests already spend
      // the admin mailbox, and this test must not push the suite past 429.
      await page.goto(`${baseURL}/login`)
            await page.getByRole('button', { name: /Email link/i }).click()
      await page.getByLabel(/Email address/i).fill('user@example.com')
      await page.getByRole('button', { name: /^Send link$/i }).click()
      await expect(page.getByText(/Check your inbox/i)).toBeVisible()
      const link = await latestMagicLink(mockUrl, 10_000, 'user@example.com')
      await page.goto(`${baseURL}/login?${link}`)
      await expect(page).toHaveURL(/\/admin/)
      // The session's source of truth is the browser-wide HttpOnly cookie;
      // the per-tab sessionStorage marker is only a hint. A real second tab
      // starts with empty sessionStorage (Playwright pages within one context
      // share it, so reproduce the state faithfully instead): a fresh browser
      // context carrying the session cookie — exactly what a social-link
      // dance landing looks like when the magic link was clicked from the
      // mail tab. The old marker-only gate bounced this state to /login; the
      // gate must now probe the server once and render the console.
      const fresh = await browser.newContext()
      await fresh.addCookies(await context.cookies(baseURL))
      const p2 = await fresh.newPage()
      await p2.goto(`${baseURL}/admin`)
      await expect(p2.getByRole('heading', { name: /Admin console/i })).toBeVisible()
      await expect(new URL(p2.url()).pathname).toBe('/admin')
      await fresh.close()
    })

   test('renders the console after a magic-link login', async ({ page }) => {
      const { baseURL } = readState()
      await signIn(page)
       // Same-tab navigation keeps the session marker + HttpOnly cookie, so the
       // console renders and its admin APIs authorize against the live server.
      await page.goto(`${baseURL}/admin`)
      await expect(page.getByRole('heading', { name: /Admin console/i })).toBeVisible()
      // The default landing (empty hash) is the account page for every role.
      await expect(page.getByText(/^My account$/).first()).toBeVisible()
      // The two-factor nudge (credential-first D9): the magic-link login
      // leaves the account with exactly ONE factor — its verified email —
      // so the non-blocking anti-lockout reminder must surface, and its
      // dismissal must stick across a reload.
      const nudge = page.getByText(/Add a second sign-in method/i)
      await expect(nudge).toBeVisible()
      await expect(page.getByText(/sign in with 1 method/)).toBeVisible()
      await page.getByRole('button', { name: /^dismiss$/i }).click()
      await expect(nudge).toHaveCount(0)
      await page.reload()
      await expect(nudge).toHaveCount(0)
      // An admin can still open the users directory; it loads the seeded admin
      // from the real API — assert the row itself (not a bare /admin/ match,
      // which also hits the "First admin" label and the roles column).
      await page.goto(`${baseURL}/admin#users`)
      await expect(page.getByRole('row', { name: /admin/i }).first()).toBeVisible({
         timeout: 15_000,
         })
       })

   test('opens the Signing keys panel without blanking the console', async ({ page }) => {
    // Regression: the domain dropdown consumed `domain/list` rows as bare
    // strings after the endpoint grew a `{ id, verified }` envelope; Mantine's
    // <Select> threw "Each option must have value property" during render and
    // the uncaught error unmounted the whole tree — header and nav included.
    const { baseURL } = readState()
    await signIn(page)
    await page.goto(`${baseURL}/admin#keys`)
    // The console chrome must survive the section mount…
    await expect(page.getByRole('heading', { name: /Admin console/i })).toBeVisible()
    // …and the keys panel itself must render its form + table.
    await expect(page.getByText(/^Setup \/ Signing keys$/)).toBeVisible()
    await expect(page.getByText('Domain', { exact: true }).first()).toBeVisible()
    await expect(page.getByRole('button', { name: /^Create$/i })).toBeVisible()
    await expect(page.getByRole('button', { name: /Download jwks\.json/i })).toBeVisible()
  })

  test('lands a non-admin on the account page', async ({ page }) => {
      const { baseURL, mockUrl } = readState()
      await page.goto(`${baseURL}/login`)
            // The email factor is collapsed behind an accordion — open it first.
      await page.getByRole('button', { name: /Email link/i }).click()
      await page.getByLabel(/Email address/i).fill('user@example.com')
      await page.getByRole('button', { name: /^Send link$/i }).click()
      await expect(page.getByText(/Check your inbox/i)).toBeVisible()
      // The mock keeps only the last link — narrow to this ceremony's mail so
      // an earlier test's admin link cannot leak in.
      const link = await latestMagicLink(mockUrl, 10_000, 'user@example.com')
      await page.goto(`${baseURL}/login?${link}`)
      // Post-auth routes to /admin, whose default landing is the account page
      // for every role — a non-admin session must never hit a protect_admin
      // 403 on arrival (the role guard bounces deep links into admin sections).
      await expect(page).toHaveURL(/\/admin/)
      await expect(page.getByRole('heading', { name: /Admin console/i })).toBeVisible()
      await expect(page.getByText(/^My account$/).first()).toBeVisible()
      // The admin-only Users directory must not render for this session.
      await expect(page.getByText(/^Users$/)).toHaveCount(0)
   })

})
