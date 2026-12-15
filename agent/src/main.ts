// janux-agent: headed-browser agent loop.
//
//   npx tsx src/main.ts http://localhost:8080
//
// Prompts for a task, then loops: screenshot + ARIA snapshot saved as the
// scenario anchor → LLM picks the next action → execute → repeat until done.
import { chromium } from 'playwright'
import { createInterface } from 'node:readline/promises'
import { mkdirSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
import { loadConfig } from './config.js'
import { askLlm, SYSTEM_PROMPT, type ChatMessage } from './llm.js'
import { runAction } from './actions.js'

const MAX_SNAPSHOT_CHARS = 6000

async function main(): Promise<void> {
   const url = process.argv[2]
   if (!url) {
      console.error('usage: npx tsx src/main.ts <janux-url>   e.g. http://localhost:8080')
      process.exit(2)
   }
   const config = loadConfig()

   const rl = createInterface({ input: process.stdin, output: process.stdout })
   const task = (await rl.question('task: ')).trim()
   rl.close()
   if (!task) process.exit(2)

   // Every run gets its own scenario dir: step-NNN.png + step-NNN.aria.txt.
   const scenarioDir = join('scenarios', new Date().toISOString().replace(/[:.]/g, '-'))
   mkdirSync(scenarioDir, { recursive: true })

   const browser = await chromium.launch({ headless: false })
   const page = await browser.newPage()
   page.on('dialog', d => void d.accept().catch(() => {}))
   await page.goto(url, { waitUntil: 'domcontentloaded' })
   console.log(`janux at ${page.url()} → scenario ${scenarioDir}`)

   const history: ChatMessage[] = [
      { role: 'system', content: SYSTEM_PROMPT },
      { role: 'user', content: `Task: ${task}` },
   ]

   try {
      for (let step = 1; step <= config.maxSteps; step++) {
         const prefix = join(scenarioDir, `step-${String(step).padStart(3, '0')}`)
         await page.screenshot({ path: `${prefix}.png` })
         const aria = await page.locator('body').ariaSnapshot()
         writeFileSync(`${prefix}.aria.txt`, `url: ${page.url()}\ntitle: ${await page.title()}\n\n${aria}`)

         const view = aria.length > MAX_SNAPSHOT_CHARS
            ? aria.slice(0, MAX_SNAPSHOT_CHARS) + '\n…[truncated]'
            : aria
         history.push({
            role: 'user',
            content: `Step ${step} anchor (screenshot: ${prefix}.png):\nurl: ${page.url()}\n\n${view}`,
         })

         const action = await askLlm(config, history)
         history.push({ role: 'assistant', content: JSON.stringify(action) })
         console.log(`step ${step}: ${JSON.stringify(action)}`)
         if (action.action === 'done') {
            console.log(`done: ${action.summary ?? '(no summary)'}`)
            break
         }
         try {
            await runAction(page, action)
            await page.waitForTimeout(300) // let the new state settle before snapshotting
         } catch (err) {
            const msg = err instanceof Error ? err.message : String(err)
            console.error(`step ${step} failed: ${msg}`)
            history.push({ role: 'user', content: `Action failed: ${msg}. Choose a different next step, or done if stuck.` })
         }
      }
   } finally {
      await browser.close()
   }
}

main().catch(err => {
   console.error(err instanceof Error ? err.message : err)
   process.exit(1)
})