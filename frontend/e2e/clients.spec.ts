import { test, expect, type Page } from '@playwright/test'
import { readState, latestMagicLink } from './support/harness'

// Admin "OAuth2 clients" tab — the directory + collapsible create section: the
// list renders under a "Create client" accordion whose panel holds the create
// form (Client ID / Secret pre-filled with generated values, Regenerate
// re-rolls them); submitting reveals the credentials once in a modal. Drives
// the real janux server + magic-link login the same way admin.spec.ts does.

const ADMIN = { name: 'admin', email: 'admin@example.com' }

// Complete a magic-link login in `page`, ending on the admin console — the same
// click-through admin.spec.ts uses.
async function signIn(page: Page): Promise<void> {
  const { baseURL, mockUrl } = readState()
  await page.goto(`${baseURL}/login`)
  await page.getByLabel(/Username/i).fill(ADMIN.name)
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

test.describe('OAuth2 clients tab', () => {
  test('lists clients and creates one through the collapsible section', async ({ page }) => {
    const { baseURL } = readState()
    await signIn(page)
    await page.goto(`${baseURL}/admin#clients`)

    // The directory renders with the Create section (accordion control).
    const createButton = page.getByRole('button', { name: 'Create client' })
    await expect(createButton).toBeVisible({ timeout: 15_000 })

    // A fresh directory shows the empty-state hint pointing at the section.
    await expect(page.getByText(/No registered clients yet/i)).toBeVisible()

    // Open the collapsible create section.
    await createButton.click()
    await expect(page.getByRole('heading', { name: /Create OAuth2 client/i })).toBeVisible()

    // Client ID and Secret are pre-filled with generated (non-empty) values.
    const clientId = page.getByLabel(/^Client ID$/)
    const secret = page.getByLabel(/^Secret$/)
    await expect(clientId).not.toHaveValue('')
    await expect(secret).not.toHaveValue('')
    const firstId = await clientId.inputValue()

    // Regenerate re-rolls the Client ID.
    await page.getByRole('button', { name: /Regenerate/ }).click()
    await expect(clientId).not.toHaveValue(firstId)

    // Supply a loopback redirect URI + a client name, then create. The list
    // stays rendered while the panel is open, and its "Set extended metadata"
    // section carries same-named labels/buttons, so every interaction is scoped
    // to the open panel (role=region).
    const panel = page.getByRole('region')
    await panel.getByLabel(/^Redirect URIs/).fill('http://localhost:3000/callback')
    await panel.getByLabel(/^Client name/).fill('E2E Test Client')
    await panel.getByRole('button', { name: 'Create client' }).click()

    // The credentials are revealed once, with per-field copy buttons. (The
    // clipboard write itself is not exercised — headless Chromium may not grant
    // clipboard-write — only that the reveal + controls render.)
    await expect(page.getByText('OAuth2 client created')).toBeVisible()
    await expect(page.getByRole('button', { name: 'Copy client ID' })).toBeVisible()
    await expect(page.getByRole('button', { name: 'Copy secret' })).toBeVisible()
  })
})