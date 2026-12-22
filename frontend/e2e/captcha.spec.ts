import { test, expect, type Page } from '@playwright/test'
import { readState, latestMagicLink } from './support/harness'

// The tenant CAPTCHA opt-in (ALTCHA proof-of-work), driven end to end through
// the real stack: the admin console's Security switch flips the tenant flag,
// discovery advertises it, the login page renders the widget, the widget's Web
// Worker solves a server-issued challenge, and the solved payload passes the
// server-side gate on `email/request` — the one ceremony that dispatches a
// message and must never become a flooding tool.
//
// The switch is flipped back OFF in a `finally` so a failure mid-test cannot
// leak the gate into the neighbouring specs (the suite shares one server and
// runs serially).

// The suite's shared magic-link mailbox budget is 3 sends / 60 s per
// RECIPIENT, and admin@example.com is already spent by admin.spec /
// clients.spec / login.spec — so this spec signs in as the harness's
// dedicated `secadmin` identity (see harness.ts) instead.
const ADMIN = { name: 'secadmin', email: 'secadmin@example.com' }

// Complete a magic-link login in `page`, ending on the admin console — the
// same click-through admin.spec.ts uses.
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
  await expect(page).toHaveURL(/\/admin/)
  await expect(page.getByRole('heading', { name: /Admin console/i })).toBeVisible()
}

test.describe('captcha (tenant opt-in)', () => {
  test('the login widget gates the email-link ceremony end to end', async ({
    page,
    browser,
  }) => {
    const { baseURL, mockUrl } = readState()

    // Sign in first — the flag is still OFF, so this login has no widget.
    await signIn(page)

    // Flip the tenant switch ON from the admin console (this also exercises
    // the Security section itself). The switch stays disabled until the
    // config GET resolves — wait for it instead of racing the load. The
    // checkbox is React-controlled and the save is an async POST, so assert
    // the success notice rather than the checkbox state (check() would see
    // the not-yet-flipped controlled value mid-flight).
    await page.goto(`${baseURL}/admin#security`)
    const toggle = page.getByRole('switch', { name: /Require CAPTCHA/i })
    await expect(toggle).toBeVisible()
    await expect(toggle).toBeEnabled({ timeout: 15_000 })
    await toggle.click()
    await expect(page.getByText(/CAPTCHA is now enabled/i)).toBeVisible({
      timeout: 15_000,
    })

    try {
      // A fresh, sessionless context sees the public login page.
      const ctx = await browser.newContext()
      const login = await ctx.newPage()
      await login.goto(`${baseURL}/login`)

      // Discovery advertised the opt-in: the widget is on the page.
      const widget = login.locator('altcha-widget')
      await expect(widget).toBeVisible()

      // Without a solve, the gated ceremony refuses client-side.
      await login.getByRole('button', { name: /Email link/i }).click()
      await login.getByLabel(/Email address/i).fill('captcha-e2e@example.com')
      await login.getByRole('button', { name: /^Send link$/i }).click()
      await expect(
        login.getByText(/complete the human verification/i),
      ).toBeVisible()

      // Regression guard: the checkbox is an appearance:none input whose box
      // is drawn entirely from the --altcha-* custom properties in the built
      // CSS. If a bundler transform breaks those variables (e.g. a light-dark()
      // polyfill downgrade leaving invalid concatenated colors), the input
      // stays clickable but INVISIBLE — the page reads as "nothing to click"
      // while a blind label click would still pass. Assert the box draws.
      await expect(
        widget.locator('input[type="checkbox"]'),
      ).toHaveCSS('border-top-style', 'solid')

      // Solve: tick the widget — the PoW runs in its Web Worker against the
      // challenge the server dispensed, then the state settles on verified.
      await widget.locator('label').first().click()
      await expect(widget.locator('[data-state="verified"]')).toBeVisible({
        timeout: 90_000,
      })

      // The same submit now carries the payload and the server lets it
      // through to the mailer.
      await login.getByRole('button', { name: /^Send link$/i }).click()
      await expect(login.getByText(/Check your inbox/i)).toBeVisible()
      const link = await latestMagicLink(mockUrl)
      expect(link).toContain('token=')
      await ctx.close()
    } finally {
      // Restore: flip the switch back OFF (the admin page still holds the
      // session), so the shared server is left as we found it.
      await page.goto(`${baseURL}/admin#security`)
      const restore = page.getByRole('switch', { name: /Require CAPTCHA/i })
      await expect(restore).toBeEnabled({ timeout: 15_000 })
      await expect(restore).toBeChecked({ timeout: 10_000 })
      await restore.click()
      await expect(page.getByText(/CAPTCHA is now disabled/i)).toBeVisible({
        timeout: 15_000,
      })
    }
  })
})