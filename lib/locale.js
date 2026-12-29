/**
 * Locale resolution for strings produced on the Host.
 *
 * The browser half translates through `ctx.locale`, which already follows the
 * language selected in Settings → General. The Host half has no `ctx.locale`, so
 * it resolves the same language here:
 *   1. `config.locale` when explicitly pinned to a language (default `auto`).
 *   2. DSH's own `locale` entry `preference` (Settings → General → Language),
 *      read live from the Loader entry's volatile config without touching disk.
 *   3. The active locale most recently reported by a connected Web page, which
 *      covers the provisional browser language before any preference is saved.
 *   4. The Host process locale environment (`LC_ALL`, `LC_MESSAGES`, `LANG`).
 *   5. English (`en`).
 *
 * Every candidate walks its language-prefix chain (for example `zh-CN` → `zh`)
 * and falls back to `en`, matching DSH's built-in language fallback chain.
 *
 * @module dsh-sudo-approve/lib/locale
 */

export const DEFAULT_LOCALE = 'en'
export const SUPPORTED_LOCALES = Object.freeze(['en', 'zh'])

/** BCP 47-style language tags accepted from config, URLs, or the environment. */
export const LOCALE_TAG_PATTERN = /^[A-Za-z]{2,8}(?:-[A-Za-z0-9]{1,8})*$/

/** Whether a value is a well-formed, bounded locale tag. */
export function isLocaleTag(value) {
  return typeof value === 'string' && value.length > 0 && value.length <= 64 && LOCALE_TAG_PATTERN.test(value)
}

/**
 * Normalize a locale string (including POSIX forms like `zh_CN.UTF-8`).
 * @param value - raw locale string.
 * @returns a clean BCP 47-style tag, or undefined when unusable.
 */
export function normalizeTag(value) {
  if (typeof value !== 'string') return undefined
  let tag = value.trim()
  if (tag === '' || tag === 'C' || tag === 'POSIX') return undefined
  const at = tag.indexOf('@')
  if (at !== -1) tag = tag.slice(0, at)
  const dot = tag.indexOf('.')
  if (dot !== -1) tag = tag.slice(0, dot)
  tag = tag.replace(/_/g, '-')
  return isLocaleTag(tag) ? tag : undefined
}

/**
 * Pick the supported dictionary locale for a language tag.
 * @param value - requested language tag.
 * @param supported - dictionary locales available (must include `en`).
 * @returns the matching entry in `supported`, or `en`.
 */
export function resolveSupported(value, supported = SUPPORTED_LOCALES) {
  const list = Array.isArray(supported) && supported.length > 0 ? supported : SUPPORTED_LOCALES
  const fallback = list.includes(DEFAULT_LOCALE) ? DEFAULT_LOCALE : list[0]
  const tag = normalizeTag(value)
  if (tag === undefined) return fallback
  const parts = tag.toLowerCase().split('-')
  for (let end = parts.length; end >= 1; end -= 1) {
    const prefix = parts.slice(0, end).join('-')
    const exact = list.find((id) => id.toLowerCase() === prefix)
    if (exact !== undefined) return exact
  }
  return fallback
}

/** Unwrap a Cordis volatile reference or plain value. */
function unwrap(value) {
  if (value !== null && typeof value === 'object' && typeof value.get === 'function') return value.get()
  return value
}

/** Is this Loader entry the DSH client-locale Host plugin? */
function isLocaleEntry(entry) {
  const options = entry?.options
  return options?.name === '@deepseek-ai/dsh-client-locale' || options?.id === 'locale'
}

/** Read `locale.preference` from the Loader entry's live config in memory. */
function readLocaleEntryPreference(entry) {
  try {
    if (entry?.options?.disabled === true) return undefined
    const effective = entry?.fiber?.effectiveConfig
    const candidate = unwrap(effective)?.preference ?? unwrap(effective?.preference) ?? entry?.options?.config?.preference
    const value = unwrap(candidate)
    return typeof value === 'string' && value.trim() !== '' ? value : undefined
  } catch {
    return undefined
  }
}

/**
 * Create the live locale accessor shared by every Host module.
 * @param deps - plugin `ctx`, config accessor, and optional environment override.
 */
export function createLocaleResolver(deps) {
  const { ctx, config, env = process.env } = deps
  const cache = { entry: undefined }
  let clientLocale

  /** Find the `locale` Loader entry without calling `configEditor.configuration()`. */
  function findLocaleEntry() {
    if (cache.entry !== undefined && isLocaleEntry(cache.entry)) {
      // The Loader reuses its Entry objects across config updates; re-scan only
      // if the cached object was detached and left without a fiber.
      if (cache.entry.fiber !== undefined) return cache.entry
    }
    const loader = typeof ctx?.get === 'function' ? ctx.get('loader') : undefined
    if (loader === undefined || typeof loader.entries !== 'function') return undefined
    let all
    try {
      all = [...loader.entries()]
    } catch {
      return undefined
    }
    const match =
      all.find((entry) => entry?.options?.name === '@deepseek-ai/dsh-client-locale') ??
      all.find((entry) => entry?.options?.id === 'locale')
    cache.entry = match
    return match
  }

  /** Settings → General → Language (`locale.preference`). */
  function settingsPreference() {
    const entry = findLocaleEntry()
    return entry === undefined ? undefined : readLocaleEntryPreference(entry)
  }

  /** Optional `locale` setting on this plugin itself (`auto` means follow DSH). */
  function configOverride() {
    try {
      const value = config?.().locale
      if (typeof value !== 'string' || value === '' || value.toLowerCase() === 'auto') return undefined
      return normalizeTag(value)
    } catch {
      return undefined
    }
  }

  /** Environment locale, used only when neither config nor Settings nor page says. */
  function envLocale() {
    for (const key of ['LC_ALL', 'LC_MESSAGES', 'LANG']) {
      const tag = normalizeTag(env?.[key])
      if (tag !== undefined) return tag
    }
    return undefined
  }

  return {
    /** The resolved dictionary locale (`en` or `zh`), read live at call time. */
    locale() {
      const override = configOverride()
      if (override !== undefined) return resolveSupported(override)
      const preference = settingsPreference()
      if (preference !== undefined) return resolveSupported(preference)
      if (clientLocale !== undefined) return resolveSupported(clientLocale)
      const fromEnv = envLocale()
      if (fromEnv !== undefined) return resolveSupported(fromEnv)
      return DEFAULT_LOCALE
    },
    /**
     * Record the active locale reported by a polling browser page.
     * @param tag - the page's `ctx.locale.getSnapshot().active` value.
     */
    noteClientLocale(tag) {
      const normalized = normalizeTag(tag)
      if (normalized !== undefined) clientLocale = normalized
    },
    /** Exposed for tests and diagnostics. */
    settingsPreference,
  }
}
