import { test, expect } from '@playwright/test'
import { readState, latestMagicLink } from './support/harness'

// Login SPA (`/login`) — the front door: email magic-link, MFA, OTP, password,
// passkey, social. This spec drives a *real* browser through the genuine
// magic-link flow against the real janux backend (G-165).
//
// The form is FACTOR-FIRST (credential-first phase 6): there is no username
// field — the "Email link" accordion reveals an email field with a "Send
// link" button beneath it; submitting POSTs to /api/v1/auth/email/request
// (the email IS the identifier) and the server drops a verification link onto
// the wire — captured here by the mock Resend endpoint, then followed
// in-browser exactly as a user would click the email.

// The suite shares one server and the per-recipient magic-link budget is
// 3 sends / 60 s — admin.spec's two sign-ins plus clients.spec already spend
// admin@example.com's window, so this spec signs in as the harness's dedicated
// `loginuser` identity (see harness.ts) instead of 429-ing on the fourth send.
const ADMIN = { name: 'loginuser', email: 'loginuser@example.com' }

test.describe('login SPA', () => {
  test('renders the sign-in form with a link factor', async ({ page }) => {
    const { baseURL } = readState()
    await page.goto(`${baseURL}/login`)
    const h = page.getByRole('heading', { name: /Sign in/i })
    await expect(h).toBeVisible()
    // No username any more — the email factor is collapsed until clicked,
    // then reveals the email field + "Send link".
    const emailControl = page.getByRole('button', { name: /Email link/i })
    await expect(emailControl).toBeVisible()
    await emailControl.click()
    await expect(page.getByLabel(/Email address/i)).toBeVisible()
    await expect(page.getByRole('button', { name: /^Send link$/i })).toBeVisible()
  })

   test('guards an empty identifier before any request goes out', async ({
      page,
    }) => {
      const { baseURL } = readState()
      const requests: string[] = []
      page.on('request', (r) => {
         if (r.url().includes('/email/request')) requests.push(r.url())
       })
      await page.goto(`${baseURL}/login`)
      // The email IS the identifier — with it empty, "Send link" must not
      // fire any request. Open the collapsed email factor first.
      await page.getByRole('button', { name: /Email link/i }).click()
      await expect(page.getByLabel(/Email address/i)).toBeVisible()
      // Click "Send link" with an empty identifier — it must guard, not send.
      await page.getByRole('button', { name: /^Send link$/i }).click()
      // No request should have been made.
      await new Promise((r) => setTimeout(r, 200))
      expect(requests).toEqual([])
    })

   test('completes a magic link and lands signed-in', async ({ page }) => {
      const { baseURL, mockUrl } = readState()
      // 1. Open the email factor and enter the identifier (the email IS it).
      await page.goto(`${baseURL}/login`)
      await page.getByRole('button', { name: /Email link/i }).click()
      await page.getByLabel(/Email address/i).fill(ADMIN.email)

       // 2. Enter in the email input fires the real POST
      //    /api/v1/auth/email/request (the click path is covered by admin.spec).
      await page.getByLabel(/Email address/i).press('Enter')
      await expect(page.getByText(/Check your inbox/i)).toBeVisible()

       // 3. Pull the genuine ceremony link out of the captured email and follow
       //    it in the browser, exactly as a user would click it.
      const link = await latestMagicLink(mockUrl)
      expect(link).toContain('token=')
      await page.goto(`${baseURL}/login?${link}`)

       // 4. The landing auto-POSTs to /api/v1/auth/email/verify, the server sets
       //    the session cookie, and the app routes straight to the admin console —
       //    no intermediate "signed in — click continue" screen.
      await expect(page).toHaveURL(/\/admin/)
      await expect(page.getByRole('heading', { name: /Admin console/i })).toBeVisible()
      await expect(page.getByLabel(/Email address/i)).not.toBeVisible()
    })
})
