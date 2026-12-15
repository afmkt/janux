// LLM settings live in agent/config.json (see config.example.json).
// The API key is never stored in the file: `apiKeyEnv` names the env var
// that holds it (an `apiKey` field is accepted as a fallback for local use).
import { readFileSync } from 'node:fs'
import { resolve } from 'node:path'

export interface Config {
   baseUrl: string
   model: string
   apiKey: string
   maxSteps: number
}

export function loadConfig(): Config {
   // Resolve relative to the agent/ dir, not the caller's cwd.
   const path = resolve(import.meta.dirname, '..', 'config.json')
   let raw: Record<string, unknown>
   try {
      raw = JSON.parse(readFileSync(path, 'utf8'))
   } catch {
      throw new Error(`cannot read ${path} — copy config.example.json to config.json`)
   }
   const apiKeyEnv = (raw.apiKeyEnv as string) ?? 'OPENAI_API_KEY'
   const apiKey = process.env[apiKeyEnv] ?? (raw.apiKey as string | undefined) ?? ''
   if (!apiKey) throw new Error(`no API key: set the ${apiKeyEnv} env var`)
   return {
      baseUrl: (raw.baseUrl as string) ?? 'https://api.openai.com/v1',
      model: (raw.model as string) ?? 'gpt-5-mini',
      apiKey,
      maxSteps: (raw.maxSteps as number) ?? 50,
   }
}