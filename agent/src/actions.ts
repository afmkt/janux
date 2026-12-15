// Executes one LLM-chosen action against the live page. Failures throw with a
// message that goes back to the LLM as the next observation.
import type { Page } from 'playwright'
import type { Action } from './llm.js'

const TIMEOUT = 5000

export async function runAction(page: Page, a: Action): Promise<void> {
   switch (a.action) {
      case 'navigate':
         if (!a.url) throw new Error('navigate needs "url"')
         await page.goto(a.url, { waitUntil: 'domcontentloaded' })
         return
      case 'click':
         if (!a.selector) throw new Error('click needs "selector"')
         await page.locator(a.selector).first().click({ timeout: TIMEOUT })
         return
      case 'fill':
         if (!a.selector) throw new Error('fill needs "selector"')
         await page.locator(a.selector).first().fill(a.value ?? '', { timeout: TIMEOUT })
         return
      case 'press':
         await page.keyboard.press(a.key ?? 'Enter')
         return
      case 'wait':
         await page.waitForTimeout(Math.min(a.ms ?? 500, 10_000))
         return
      case 'done':
         return
      default:
         throw new Error(`unknown action: ${JSON.stringify(a)}`)
   }
}