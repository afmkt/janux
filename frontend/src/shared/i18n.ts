import i18n, { type InitOptions } from 'i18next'
import { initReactI18next } from 'react-i18next'

/**
 * i18n runtime for the ceremony SPAs (phase 1 surface: login / consent /
 * device — docs/frontend-customization.md).
 *
 * The settled contract (#9, #5 resolved):
 * - availability = file presence: `/i18n/index.json` (generated server-side)
 *   lists exactly the locales whose `i18n.<locale>.json` exist (chain dirs +
 *   the shipped embed). No `allowed_languages` config — dropping a file adds
 *   the language with no restart and no config edit.
 * - default = the browser's preferred locale, matched against the available
 *   set with BCP-47 granularity; NOTHING is persisted — each page load
 *   re-negotiates from `navigator.languages`.
 * - resources are flat key→string JSON files fetched at stable paths;
 *   `keySeparator`/`nsSeparator` off so the dotted flat keys look up literally.
 */

let locales: string[] = ['en']

/** Locale tags available after init (generated index, embedded `en` floor). */
export function availableLocales(): string[] {
  return locales
}

async function fetchJson<T>(url: string): Promise<T | null> {
  try {
    const res = await fetch(url)
    if (!res.ok) return null
    return (await res.json()) as T
  } catch {
    return null
  }
}

/**
 * Best match for the browser's preferred languages against the available
 * locales: exact BCP-47 tag first, then language-subtag granularity
 * (`zh-Hans-CN` → `zh-Hans` → `zh`), fallback `en`.
 */
export function matchLocale(preferred: string[], available: string[], fallback = 'en'): string {
  const norm = (s: string) => s.toLowerCase()
  for (const nav of preferred) {
    const n = norm(nav.trim())
    if (!n) continue
    const exact = available.find((a) => norm(a) === n)
    if (exact) return exact
    const lang = n.split('-')[0]
    const partial = available.find(
      (a) => norm(a) === lang || norm(a).split('-')[0] === lang,
    )
    if (partial) return partial
  }
  return fallback
}

async function loadResources(lng: string): Promise<Record<string, string>> {
  return (await fetchJson<Record<string, string>>(`/i18n/${lng}.json`)) ?? {}
}

/** Init i18next: fetch the index, negotiate the language, load resources.
 *  Never rejects — a failed fetch degrades to raw keys, not a blank page. */
export async function initI18n(): Promise<void> {
  const index = await fetchJson<{ locales?: unknown }>('/i18n/index.json')
  locales = Array.isArray(index?.locales)
    ? index.locales.filter((l): l is string => typeof l === 'string' && l.length > 0)
    : []
  if (!locales.includes('en')) locales = ['en', ...locales]
  const preferred = navigator.languages?.length ? [...navigator.languages] : [navigator.language]
  const lng = matchLocale(preferred, locales)
  const resources: Record<string, { translation: Record<string, string> }> = {
    en: { translation: await loadResources('en') },
  }
  if (lng !== 'en') resources[lng] = { translation: await loadResources(lng) }
  const options: InitOptions = {
    lng,
    fallbackLng: 'en',
    supportedLngs: locales,
    resources,
    // Flat dotted keys: look them up literally, no nesting, no namespaces.
    keySeparator: false,
    nsSeparator: false,
    interpolation: { escapeValue: false },
  }
  try {
    await i18n.use(initReactI18next).init(options)
  } catch {
    await i18n.use(initReactI18next).init({ ...options, supportedLngs: ['en'] })
  }
  applyDocumentLanguage(i18n.language)
  i18n.on('languageChanged', applyDocumentLanguage)
}

/** Switch language: load the locale file on demand, then change. Nothing is
 *  persisted — the next load re-negotiates from the browser (settled, #9). */
export async function switchLanguage(lng: string): Promise<void> {
  if (lng === i18n.language) return
  if (!i18n.hasResourceBundle(lng, 'translation')) {
    const res = await loadResources(lng)
    i18n.addResourceBundle(lng, 'translation', res, true, true)
  }
  await i18n.changeLanguage(lng)
}

const RTL_PREFIXES = ['ar', 'he', 'fa', 'ur']

/** Keep `<html lang/dir>` in sync — screen-reader correctness and RTL for
 *  free; retires the hardcoded lang="en" in the HTML entries. */
function applyDocumentLanguage(lng: string): void {
  document.documentElement.lang = lng
  document.documentElement.dir = RTL_PREFIXES.some((r) => lng.startsWith(r)) ? 'rtl' : 'ltr'
}