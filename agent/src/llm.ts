// Minimal OpenAI-compatible chat-completions client via plain fetch — no SDK.
// The LLM answers each turn with exactly one JSON action; parseAction is
// lenient about surrounding prose/code fences.
import type { Config } from './config.js'

export interface ChatMessage {
   role: 'system' | 'user' | 'assistant'
   content: string
}

export interface Action {
   action: 'navigate' | 'click' | 'fill' | 'press' | 'wait' | 'done'
   url?: string
   selector?: string
   value?: string
   key?: string
   ms?: number
   summary?: string
}

export const SYSTEM_PROMPT = `You drive a real browser against Janux (a web identity/admin UI). Each turn you get the task and the current page as an ARIA snapshot anchor (a screenshot is saved alongside it). Reply with ONE action as strict JSON, no prose:

{"action":"navigate","url":"..."}
{"action":"click","selector":"..."}
{"action":"fill","selector":"...","value":"..."}
{"action":"press","key":"Enter"}
{"action":"wait","ms":1000}
{"action":"done","summary":"..."}

Rules:
- Pick selectors from the anchor's ARIA names, e.g. button:has-text("Sign in") or [aria-label="Email"].
- One action per turn; the next turn shows the new anchor after your action ran.
- Janux login uses magic links: if you see a verification/ceremony page or a link, follow it.
- If the task is complete, return done. If an action failed 3 times in a row, return done with a summary of the blocker.`

export async function askLlm(config: Config, history: ChatMessage[]): Promise<Action> {
   const res = await fetch(`${config.baseUrl}/chat/completions`, {
      method: 'POST',
      headers: {
         'content-type': 'application/json',
         authorization: `Bearer ${config.apiKey}`,
      },
      body: JSON.stringify({ model: config.model, messages: history }),
   })
   if (!res.ok) throw new Error(`LLM ${res.status}: ${(await res.text()).slice(0, 300)}`)
   const data = (await res.json()) as { choices?: { message?: { content?: string } }[] }
   const text = data.choices?.[0]?.message?.content ?? ''
   return parseAction(text)
}

function parseAction(text: string): Action {
   const match = text.match(/\{[\s\S]*\}/)
   if (!match) throw new Error(`LLM returned no JSON: ${text.slice(0, 200)}`)
   const action = JSON.parse(match[0]) as Action
   if (!action.action) throw new Error(`LLM JSON has no action: ${text.slice(0, 200)}`)
   return action
}