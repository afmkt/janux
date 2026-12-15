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
   await page.getByLabel(/Username/i).fill(ADMIN.name)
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
}

test.describe('admin SPA', () => {
   test('bounces an unauthenticated visitor to login', async ({ page }) => {
      const { baseURL } = readState()
      await page.goto(`${baseURL}/admin`)
      // No session yet: the guard redirects to /login carrying a redirect_uri.
      await expect(page).toHaveURL(new RegExp('/admin|/login\\?.*redirect_uri='))
      // The login page is the always-rendered "Sign in" heading (the same
      // signal the consent-redirect and login specs use); the factor controls
      // sit behind collapsed accordion items, so the heading is the stable
      // target by the time the bounce settles.
      await expect(page.getByRole('heading', { name: /Sign in/i })).toBeVisible()
      // It must have ended up on the login route.
      await expect(new URL(page.url()).pathname).toBe('/login')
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
      // An admin can still open the users directory; it loads the seeded admin
      // from the real API — assert the row itself (not a bare /admin/ match,
      // which also hits the "First admin" label and the roles column).
      await page.goto(`${baseURL}/admin#users`)
      await expect(page.getByRole('row', { name: /admin/i }).first()).toBeVisible({
         timeout: 15_000,
         })
       })

   test('lands a non-admin on the account page', async ({ page }) => {
      const { baseURL, mockUrl } = readState()
      await page.goto(`${baseURL}/login`)
      await page.getByLabel(/Username/i).fill('user')
      // The email factor is collapsed behind an accordion — open it first.
      await page.getByRole('button', { name: /Email link/i }).click()
      await page.getByLabel(/Email address/i).fill('user@example.com')
      await page.getByRole('button', { name: /^Send link$/i }).click()
      await expect(page.getByText(/Check your inbox/i)).toBeVisible()
      // The mock keeps only the last link — narrow to this ceremony's mail so
      // an earlier test's admin link cannot leak in.
      const link = await latestMagicLink(mockUrl, 10_000, 'user')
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
