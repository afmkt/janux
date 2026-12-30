import { Select } from '@mantine/core'
import { useTranslation } from 'react-i18next'
import { availableLocales, switchLanguage } from './i18n'

/**
 * Language dropdown for the shell chrome: offers exactly the locales the
 * index reported (file presence = availability), labelled with their native
 * names via `Intl.DisplayNames`. Hidden below two locales — nothing to
 * choose. The pick is transient by design: no persistence, the next load
 * re-negotiates from the browser (docs/frontend-customization.md, #9).
 */
export function LanguageSwitcher() {
  const { i18n } = useTranslation()
  const locales = availableLocales()
  if (locales.length < 2) return null
  return (
    <Select
      size="xs"
      variant="subtle"
      w={120}
      aria-label="Language"
      data={locales.map((code) => ({ value: code, label: nativeName(code, i18n.language) }))}
      value={i18n.language}
      onChange={(value) => {
        if (value) void switchLanguage(value)
      }}
    />
  )
}

/** Native name of a locale tag in the current UI language, code as fallback. */
function nativeName(code: string, uiLanguage: string): string {
  try {
    return (
      new Intl.DisplayNames([uiLanguage], { type: 'language' }).of(code) ?? code
    )
  } catch {
    return code
  }
}