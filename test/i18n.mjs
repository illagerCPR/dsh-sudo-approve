// Localization harness — verifies that both Chinese and English persist and
// that every Host and Client string surface selects its language from the
// locale chosen in Settings (`locale.preference`), with config/page fallbacks.
import { existsSync, mkdtempSync, readFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { fileURLToPath } from 'node:url'
import { fakeSubagents } from './fake-subagents.mjs'

const root = fileURLToPath(new URL('..', import.meta.url))
const home = mkdtempSync(join(tmpdir(), 'dsa-i18n-home-'))
process.env.DSH_HOME = home
process.env.XDG_RUNTIME_DIR = mkdtempSync(join(tmpdir(), 'dsa-i18n-run-'))

const results = []
const disposers = []
const check = (name, ok, extra = '') => {
  results.push({ name, ok })
  console.log(`${ok ? 'PASS' : 'FAIL'}  ${name}${extra === '' ? '' : `  [${extra}]`}`)
}

const { resolveSupported, isLocaleTag, createLocaleResolver } = await import(`${root}/lib/locale.js`)
const { MESSAGES, MESSAGES_ZH, MESSAGES_BY_LOCALE, messagesFor, createLocalizedMessages } = await import(
  `${root}/lib/messages.js`
)
const { describeMissing, nativeTextFor } = await import(`${root}/lib/native-dialog.js`)
const { analyzeCommand } = await import(`${root}/lib/analysis.js`)

// --- L: locale tag normalization and priority --------------------------------
{
  check('L1 zh tags resolve to zh', resolveSupported('zh') === 'zh' && resolveSupported('zh-CN') === 'zh' && resolveSupported('zh-Hans-CN') === 'zh')
  check('L2 en and POSIX tags normalize', resolveSupported('en-US') === 'en' && resolveSupported('zh_CN.UTF-8') === 'zh')
  check('L3 unsupported languages fall back to English', resolveSupported('ja') === 'en' && resolveSupported('fr-FR') === 'en' && resolveSupported(undefined) === 'en')
  check('L4 non-language strings are rejected as tags', !isLocaleTag('') && !isLocaleTag('zh; rm -rf') && !isLocaleTag('C') && isLocaleTag('zh-Hant-TW'))

  let preference = 'zh'
  let clientReported
  let pluginLocale = 'auto'
  const entry = {
    options: { id: 'locale', name: '@deepseek-ai/dsh-client-locale' },
    fiber: { effectiveConfig: { preference: { get: () => preference } } },
  }
  const ctx = { get: (name) => (name === 'loader' ? { entries: () => [entry] } : undefined) }
  const resolver = createLocaleResolver({ ctx, config: () => ({ locale: pluginLocale }), env: { LANG: 'C.UTF-8' } })

  check('L5 Settings locale.preference selects Chinese first', resolver.locale() === 'zh')
  preference = 'en'
  check('L6 live preference update is seen without reload', resolver.locale() === 'en')
  preference = undefined
  resolver.noteClientLocale('zh-CN')
  check('L7 page-reported locale is used when no preference is stored', resolver.locale() === 'zh')
  preference = 'en'
  check('L8 explicit Settings preference beats page-reported locale', resolver.locale() === 'en')
  pluginLocale = 'zh'
  check('L9 pinned plugin config locale overrides Settings when not auto', resolver.locale() === 'zh')
  pluginLocale = 'auto'
  check('L10 returning config to auto restores Settings preference', resolver.locale() === 'en')

  clientReported = createLocaleResolver({ ctx: { get: () => undefined }, config: () => ({ locale: 'auto' }), env: { LANG: 'zh_CN.UTF-8' } })
  check('L11 POSIX environment locale works when nothing else is set', clientReported.locale() === 'zh')
}

// --- M: message dictionaries persist side by side ----------------------------
{
  const enKeys = Object.keys(MESSAGES_BY_LOCALE.en).sort()
  const zhKeys = Object.keys(MESSAGES_BY_LOCALE.zh).sort()
  check('M1 English and Chinese message dictionaries have identical keys', JSON.stringify(enKeys) === JSON.stringify(zhKeys) && enKeys.length > 20, `${enKeys.length} keys`)
  check('M2 default MESSAGES stays English and zh dictionary is Chinese', MESSAGES.noClient.includes('no connected browser page') && MESSAGES_ZH.noClient.includes('浏览器页面'))
  check('M3 messagesFor follows locale', messagesFor('zh-CN').timeout(10).includes('10 秒内') && messagesFor('en').timeout(10).includes('within 10 seconds'))

  let current = 'en'
  const proxy = createLocalizedMessages(() => current)
  const enText = proxy.rejected('no')
  current = 'zh'
  const zhText = proxy.rejected('不用')
  check('M4 localized proxy switches strings and functions live', enText === 'sudo approval: the user refused to run this sudo command. Rejection reason: no' && zhText === 'sudo 审批：用户拒绝执行该 sudo 命令。拒绝理由：不用', zhText)
}

// --- N: native dialog strings and truncation note ----------------------------
{
  check(
    'N1 describeMissing localizes phrases and separators',
    describeMissing(['ssh', 'display'], 'zh').includes('；') &&
      describeMissing(['ssh'], 'zh').includes('宿主是通过 SSH 启动的') &&
      describeMissing(['ssh', 'display'], 'en').includes('SSH') &&
      describeMissing(['ssh', 'display'], 'en').includes(', ') &&
      !describeMissing(['ssh', 'display'], 'en').includes('宿主'),
  )
  check('N2 native dialog labels and body templates exist in both languages', nativeTextFor('zh').title === '需要 sudo 授权' && nativeTextFor('en').title === 'sudo approval required' && nativeTextFor('zh').okLabel === '允许并执行')
  const longCommand = `sudo echo ${'x'.repeat(500)}`
  const zhNote = analyzeCommand(longCommand, 'zh').items.find((item) => item.note)?.text ?? ''
  const enNote = analyzeCommand(longCommand).items.find((item) => item.note)?.text ?? ''
  check('N3 analysis truncation note localizes', zhNote.includes('仅显示前 60 行') && enNote.includes('first 60 lines'), zhNote)
}

// --- E: end-to-end Host flow driven by locale.preference ---------------------
const mod = await import(`${root}/index.js`)

function makeHost(loader) {
  const handlers = new Map()
  const routes = new Map()
  const contexts = []
  const roots = [{ id: 'session-x' }]
  const connection = { allowsRemoteAuthorities: false, fetch: { register: (route) => routes.set(route.path, route) } }
  const systemPrompt = { context: (spec) => contexts.push(spec), getContextOrder: () => 100 }
  const shell = { resolve: (request) => ({ command: request.command, workdir: '/tmp', timeoutMs: 1000 }) }
  const get = (name) => {
    if (name === 'shell') return shell
    if (name === 'agents') return { list: () => roots }
    if (name === 'subagents') return fakeSubagents(roots)
    if (name === 'sandboxPolicy') return { resolve: () => ({ mode: 'danger-full-access' }) }
    if (name === 'connection') return connection
    if (name === 'systemPrompt') return systemPrompt
    if (name === 'loader') return loader
    if (name === 'tools') return { get: () => undefined }
    return undefined
  }
  const ctx = {
    on: (name, fn) => handlers.set(name, fn),
    effect: (fn) => {
      const dispose = fn()
      if (typeof dispose === 'function') disposers.push(dispose)
      return dispose
    },
    get,
    inject: (_services, cb) => {
      cb({ get, systemPrompt, shell, connection })
      return { dispose: () => {} }
    },
  }
  return { ctx, handlers, routes, contexts }
}

{
  let preference = 'en'
  const localeEntry = {
    options: { id: 'locale', name: '@deepseek-ai/dsh-client-locale' },
    fiber: { effectiveConfig: { preference: { get: () => preference } } },
  }
  const host = makeHost({ entries: () => [localeEntry] })
  mod.apply(host.ctx, { passwordDialog: 'browser' })
  const pre = host.handlers.get('tools/pre-execute')
  const agent = { id: 'session-x', session: { cwd: '/tmp' } }
  const call = (command) => ({ name: 'bash', callId: `c${Math.random().toString(16).slice(2)}`, agent, arguments: { command } })
  const pendingRoute = host.routes.get('/api/sudo-approve/pending')
  const respondRoute = host.routes.get('/api/sudo-approve/respond')
  const configRoute = host.routes.get('/api/sudo-approve/config')

  // Without a polling page, browser-mode sudo is refused with noClient.
  const enNoClient = await pre(call('sudo id'), () => 'dispatched')
  preference = 'zh'
  const zhNoClient = await pre(call('sudo id'), () => 'dispatched')
  check(
    'E1 gate refusals follow Settings locale live',
    enNoClient?.reason === messagesFor('en').noClient && zhNoClient?.reason === messagesFor('zh').noClient,
    zhNoClient?.reason ?? '',
  )

  // Runtime prompt context follows the same setting on each render.
  preference = 'en'
  const enPrompt = host.contexts[0].text({ agent })
  preference = 'zh-CN'
  const zhPrompt = host.contexts[0].text({ agent })
  check(
    'E2 injected sudo prompt localizes on every render',
    enPrompt.includes('a foreground `bash` call') && !enPrompt.includes('在前台') && zhPrompt.includes('在前台') && zhPrompt.includes('系统对话框') === false,
    zhPrompt.slice(0, 30),
  )

  // Settings snapshot reports the active locale and read-only locale value.
  const snapZh = (await (await configRoute.fetch(new Request('http://127.0.0.1/api/sudo-approve/config'))).json()).value
  preference = 'en'
  const snapEn = (await (await configRoute.fetch(new Request('http://127.0.0.1/api/sudo-approve/config'))).json()).value
  check(
    'E3 /config reports activeLocale and keeps locale file-only',
    snapZh.activeLocale === 'zh' && snapEn.activeLocale === 'en' && snapEn.values.locale === 'auto' && snapEn.readOnly.includes('locale'),
  )

  // Page-reported locale is used when no explicit preference is stored.
  preference = undefined
  await pendingRoute.fetch(new Request('http://127.0.0.1/api/sudo-approve/pending?state=visible&interaction=1&locale=zh'))
  const afterPageZh = (await (await configRoute.fetch(new Request('http://127.0.0.1/api/sudo-approve/config'))).json()).value
  check('E4 polling page reports its locale for Host strings', afterPageZh.activeLocale === 'zh')
  preference = 'zh'
  await pendingRoute.fetch(new Request('http://127.0.0.1/api/sudo-approve/pending?state=visible&interaction=1'))
  const postLocale = await (
    await configRoute.fetch(
      new Request('http://127.0.0.1/api/sudo-approve/config', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ patch: { locale: 'en' } }),
      }),
    )
  ).json()
  check('E5 settings route refuses to rewrite file-only locale config', postLocale.ok === false)

  // Full panel reject roundtrip in Chinese.
  const pendingPromise = pre(call('sudo echo hello'), () => 'dispatched')
  const opened = (await (await pendingRoute.fetch(new Request('http://127.0.0.1/api/sudo-approve/pending?state=visible&interaction=1'))).json()).value
  const openId = opened.requests[0]?.id
  await respondRoute.fetch(
    new Request('http://127.0.0.1/api/sudo-approve/respond', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ id: openId, decision: 'reject', reason: '不用执行', interaction: true }),
    }),
  )
  const rejectedZh = await pendingPromise
  check(
    'E6 browser rejection produces Chinese refusal with the user reason',
    rejectedZh?.kind === 'deny' && rejectedZh.reason === 'sudo 审批：用户拒绝执行该 sudo 命令。拒绝理由：不用执行',
    rejectedZh?.reason ?? '',
  )

  // Stale answer route fallback message localizes too.
  preference = 'zh'
  const staleZh = await (
    await respondRoute.fetch(
      new Request('http://127.0.0.1/api/sudo-approve/respond', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ id: 'missing', decision: 'reject' }),
      }),
    )
  ).json()
  preference = 'en'
  const staleEn = await (
    await respondRoute.fetch(
      new Request('http://127.0.0.1/api/sudo-approve/respond', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ id: 'missing', decision: 'reject' }),
      }),
    )
  ).json()
  check(
    'E7 route fallback messages localize by Settings locale',
    staleZh.error?.code === 'sudo-approve/stale' && staleZh.error.message === '该请求已不在等待确认' && staleEn.error.message === 'this request is no longer pending',
  )
}

// --- C: Client dictionaries and live locale switching ------------------------
{
  const src = readFileSync(`${root}/client.js`, 'utf8')
  let factory
  const previousWindow = globalThis.window
  const previousDocument = globalThis.document
  const previousFetch = globalThis.fetch
  const fetchedUrls = []
  const intervals = []

  globalThis.window = {
    __ModuleLoader__: { load: (mod) => { factory = mod.factory } },
    setInterval: (fn) => { intervals.push(fn); return intervals.length },
    clearInterval: () => {},
  }
  globalThis.document = {
    visibilityState: 'visible',
    addEventListener: () => {},
    removeEventListener: () => {},
    createElement: () => ({ textContent: '', dataset: {}, remove() {} }),
    head: { append: () => {} },
  }

  const states = []
  const effects = []
  let hookAt = 0
  const StatefulReact = {
    createElement: (type, props, ...children) => ({ type, props, children }),
    useState: (initial) => {
      const at = hookAt++
      if (!(at in states)) states[at] = typeof initial === 'function' ? initial() : initial
      const setState = (next) => {
        states[at] = typeof next === 'function' ? next(states[at]) : next
      }
      return [states[at], setState]
    },
    useCallback: (fn) => fn,
    useEffect: (fn) => { effects.push(fn) },
    useRef: (value) => ({ current: value }),
  }

  try {
    // eslint-disable-next-line no-eval
    eval(src)
    const mod = factory((name) => {
      if (name === 'react') return StatefulReact
      throw new Error(`unexpected require(${name})`)
    })

    let active = 'en'
    let dicts
    const translate = (key, params) => {
      const table = active === 'zh' ? dicts.zh : dicts.en
      let text = table?.[key] ?? key
      if (params !== undefined) {
        for (const [name, value] of Object.entries(params)) text = text.replaceAll(`{${name}}`, String(value))
      }
      return text
    }

    const registrations = []
    const ctx = {
      effect: (fn) => {
        fn()
        return () => {}
      },
      get: () => undefined,
      inject: (_services, cb) => { cb() },
      locale: {
        register: (ns, dictionaries) => { dicts = dictionaries; return () => {} },
        bind: () => translate,
        getSnapshot: () => ({ active, revision: 1 }),
      },
      uiSession: { registerPendingInteraction: () => () => 0 },
      slots: {
        inject: (_name, cb) => cb(),
        register: (spec, component) => {
          registrations.push({ spec, component })
          return () => {}
        },
      },
    }

    globalThis.fetch = async (url) => {
      fetchedUrls.push(String(url))
      return {
        ok: true,
        status: 200,
        json: async () => ({
          ok: true,
          value: {
            build: 29,
            store: '/tmp/store.json',
            activeLocale: 'zh',
            values: { enabled: true, remember: 'never', passwordDialog: 'auto', allowRemoteDeployment: false },
            limits: { timeoutMs: [5000, 900000], presenceWindowMs: [2000, 30000] },
            dialog: { mode: 'native', missing: ['ssh', 'display'] },
            coverage: { available: true, total: 3, uncovered: [] },
          },
        }),
      }
    }

    mod.apply(ctx)

    check('C1 client registers separate zh and en dictionaries with identical keys',
      dicts !== undefined && JSON.stringify(Object.keys(dicts.en).sort()) === JSON.stringify(Object.keys(dicts.zh).sort()) && dicts.zh.title !== dicts.en.title)
    check('C2 Chinese client dictionary is Chinese and English is Han-free',
      Object.values(dicts.zh).some((v) => /\p{Script=Han}/u.test(v)) &&
        Object.entries(dicts.en).filter(([key]) => key !== 'langNameZh').every(([, value]) => !/\p{Script=Han}/u.test(value)))

    const settingsSpec = registrations.find((entry) => entry.spec.name === 'settings.section')
    check('C3 settings section declares locale namespace and localized thunk label',
      settingsSpec?.spec.locale === 'dsh-sudo-approve' && settingsSpec.spec.label() === 'sudo approval')
    active = 'zh'
    check('C4 settings label follows locale switch without re-registration', settingsSpec.spec.label() === 'sudo 授权')

    const composer = registrations.find((entry) => entry.spec.name === 'conversation.composer')
    active = 'en'
    const enPanel = JSON.stringify(composer.component({ matched: { key: 'p1', snapshot: { id: 'p1', sessionId: 's1', items: [{ text: 'sudo id', sudo: true }], dialog: 'browser', passwordRequired: true, code: 'ABC234', expiresAt: Date.now() + 60000 } } }))
    active = 'zh'
    const zhPanel = JSON.stringify(composer.component({ matched: { key: 'p2', snapshot: { id: 'p2', sessionId: 's1', items: [{ text: 'sudo id', sudo: true }], dialog: 'browser', passwordRequired: true, code: 'ABC234', expiresAt: Date.now() + 60000 } } }))
    check('C5 approval panel renders in English or Chinese by active locale',
      enPanel.includes('sudo approval required') && enPanel.includes('Allow and run') && !enPanel.includes('允许并执行') &&
      zhPanel.includes('需要 sudo 授权') && zhPanel.includes('允许并执行'), '')

    // Mount the settings section once and flush its initial config load.
    hookAt = 0
    effects.length = 0
    settingsSpec.component()
    for (const fn of effects.splice(0)) fn()
    await new Promise((resolve) => setImmediate(resolve))
    await new Promise((resolve) => setImmediate(resolve))
    active = 'zh'
    hookAt = 0
    effects.length = 0
    const zhSettings = JSON.stringify(settingsSpec.component())
    active = 'en'
    hookAt = 0
    effects.length = 0
    const enSettings = JSON.stringify(settingsSpec.component())
    check('C6 settings page shows localized Language row and active language',
      zhSettings.includes('"key":"language"') && zhSettings.includes('语言') && zhSettings.includes('中文 (zh)') &&
      enSettings.includes('"key":"language"') && enSettings.includes('Language') && !enSettings.includes('语言'),
      '')

    active = 'zh'
    for (const fn of intervals) fn()
    await new Promise((resolve) => setImmediate(resolve))
    const zhPollUrl = fetchedUrls.find((u) => u.includes('/pending?') && u.includes('locale=zh')) ?? ''
    check('C7 pending poll reports active client locale to Host', zhPollUrl !== '', zhPollUrl)
  } finally {
    globalThis.window = previousWindow
    globalThis.document = previousDocument
    globalThis.fetch = previousFetch
  }
}

// --- D: Locale JSON metadata and separate documents --------------------------
{
  const enMeta = JSON.parse(readFileSync(`${root}/locale/en.json`, 'utf8'))
  const zhMeta = JSON.parse(readFileSync(`${root}/locale/zh.json`, 'utf8'))
  check(
    'D1 locale metadata files carry separate English and Chinese titles and details',
    enMeta.meta.title === 'sudo approval' && !/\p{Script=Han}/u.test(enMeta.meta.title) &&
      zhMeta.meta.title === 'sudo 授权' && /\p{Script=Han}/u.test(zhMeta.meta.description) &&
      enMeta.meta.detail === 'README.md' && zhMeta.meta.detail === 'README.zh.md',
  )
  check('D2 meta.detail targets exist in package root', existsSync(join(root, enMeta.meta.detail)) && existsSync(join(root, zhMeta.meta.detail)))

  const readmeEn = readFileSync(join(root, 'README.md'), 'utf8')
  const readmeZh = readFileSync(join(root, 'README.zh.md'), 'utf8')
  const secEn = readFileSync(join(root, 'SECURITY.md'), 'utf8')
  const secZh = readFileSync(join(root, 'SECURITY.zh.md'), 'utf8')
  check('D3 README.md is pure English and links to README.zh.md', !/\p{Script=Han}/u.test(readmeEn.replace('[中文](README.zh.md)', '')) && readmeEn.includes('(README.zh.md)') && readmeEn.includes('## Localization'))
  check('D4 README.zh.md is Chinese, cross-linked and links Chinese SECURITY', /\p{Script=Han}/u.test(readmeZh) && readmeZh.includes('(README.md)') && readmeZh.includes('(./SECURITY.zh.md)') && readmeZh.includes('## 本地化'))
  check('D5 SECURITY.md and SECURITY.zh.md exist and cross-link', secEn.includes('(SECURITY.zh.md)') && secZh.includes('(SECURITY.md)') && !/\p{Script=Han}/u.test(secEn.replace('[中文](SECURITY.zh.md)', '')))

  const manifest = JSON.parse(readFileSync(join(root, 'package.json'), 'utf8'))
  check(
    'D6 package.json packs both READMEs and both SECURITY documents',
    ['README.md', 'README.zh.md', 'SECURITY.md', 'SECURITY.zh.md'].every((file) => manifest.files.includes(file)),
  )
}

for (const dispose of disposers) {
  try {
    dispose()
  } catch {
    // best effort
  }
}

const failed = results.filter((result) => !result.ok)
console.log(`\n${results.length - failed.length}/${results.length} checks matched`)
if (failed.length > 0) process.exitCode = 1
