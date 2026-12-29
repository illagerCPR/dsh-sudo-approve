/**
 * What the model is told about sudo in this deployment.
 *
 * The surface variants are never shipped together: a model that receives both
 * instructions ("just call bash" and "call bash through run_code") follows the
 * wrong one half the time, and one that is told to approve in the page when the
 * page cannot approve at all is worse off than being told nothing.
 *
 * Both Chinese and English variants persist here and are chosen by the active
 * locale each time the runtime context is rendered.
 *
 * @module dsh-sudo-approve/lib/prompt
 */

import { isRootAgent, presentsPtc, sandboxModeOf } from './agents.js'
import { resolveSupported } from './locale.js'

/** Cap the Web panel reports. */
const PANEL_LINES = 60
/** Cap on one displayed line, the same on both surfaces. */
const PANEL_WIDTH = 400

const PROMPT_TEXT_BY_LOCALE = Object.freeze({
  en: Object.freeze({
    panelNoun: 'panel',
    dialogNoun: 'dialog',
    panelWhere: 'in the GUI',
    dialogWhere: 'in a system dialog on the host’s own screen',
    pageIntro:
      '`sudo` is available here: a foreground `bash` call that invokes `sudo` or `sudoedit` shows the user the command in the GUI and asks for their password before it runs.',
    dialogIntro:
      '`sudo` is available here: a foreground `bash` call that invokes `sudo` or `sudoedit` shows the user the command in a system dialog on the host’s own screen and asks for their login password there before it runs; the browser page plays no part in that approval.',
    rules(lines, width, noun) {
      return [
        'Write it plainly (`sudo <command>`) — the approved call authenticates by itself, so never pass a password, pipe one in, or add `-n`/`-S`/askpass flags; `sudo -n` always fails here.',
        `Keep the whole command short: the ${noun} shows at most ${lines} lines and ${width} characters per line, and a command that would not fit is refused outright instead of being approved blind — split it into several shorter commands. Do not move part of it into a script file and call that instead: a file the ${noun} cannot show is a file the user never approved.`,
        'One approval covers the whole command string, so keep sudo lines few and short. A rejection may quote the user’s reason: do not retry the same command unchanged.',
        'Approvals are handled one at a time in arrival order: a parallel sudo call waits in line instead of failing, but each wait delays the command behind it, so keep sudo calls sequential and few. `sudo -k`, `-K`, `-V` and `-h` alone need no approval; sudo is unavailable in subagents and background jobs.',
      ]
    },
    ptcLead(where) {
      return `\`sudo\` is available here through \`run_code\`: a \`tools.bash\` call whose command invokes \`sudo\` or \`sudoedit\` shows the user the command ${where} and asks for their password while the program waits.`
    },
    ptcBudget(budgetSeconds) {
      const span = budgetSeconds === undefined ? 'fixed elapsed budget' : `${budgetSeconds} second elapsed budget`
      return `That wait, and the command itself, are charged to the program’s ${span}, so put the sudo call near the start of a short program; a request whose program has too little time left is refused before any panel opens, or gives up while still waiting in line, and the answer is to rerun that sudo call in its own small program.`
    },
  }),
  zh: Object.freeze({
    panelNoun: '面板',
    dialogNoun: '对话框',
    panelWhere: '在网页界面中',
    dialogWhere: '在宿主屏幕上的系统对话框里',
    pageIntro:
      '这里可以使用 `sudo`：在前台发起调用 `sudo` 或 `sudoedit` 的 `bash` 调用时，网页界面会向用户显示命令并在执行前索要密码。',
    dialogIntro:
      '这里可以使用 `sudo`：在前台发起调用 `sudo` 或 `sudoedit` 的 `bash` 调用时，宿主屏幕上的系统对话框会向用户显示命令并在执行前索要登录密码；浏览器页面不参与这次批准。',
    rules(lines, width, noun) {
      return [
        '直接写普通命令（`sudo <命令>`）——批准后调用会自行完成认证，绝不要传入密码、管道输入密码，或添加 `-n`/`-S`/askpass 参数；在这里 `sudo -n` 必定失败。',
        `整条命令保持简短：${noun}最多完整显示 ${lines} 行、每行 ${width} 个字符，放不下的命令会被直接拒绝而不是盲批——拆成几条更短的命令执行。不要把其中一部分藏进脚本文件再调用：${noun}看不到的文件用户就没有批准。`,
        '一次批准覆盖整条命令字符串，所以 sudo 行要少而短。拒绝原因可能引用用户给出的理由：不要原样重试同一条命令。',
        '批准按到达顺序逐个处理：并行的 sudo 调用会排队而不是直接失败，但每次排队都会推迟后面的命令，所以 sudo 调用要串行且少发。单独使用 `sudo -k`、`-K`、`-V`、`-h` 不需要批准；子智能体和后台任务中无法使用 sudo。',
      ]
    },
    ptcLead(where) {
      return `这里可以通过 \`run_code\` 使用 \`sudo\`：当 \`tools.bash\` 调用的命令包含 \`sudo\` 或 \`sudoedit\` 时，程序等待期间会在${where}向用户显示命令并索要密码。`
    },
    ptcBudget(budgetSeconds) {
      const span = budgetSeconds === undefined ? '固定的总执行预算' : `固定 ${budgetSeconds} 秒的总执行预算`
      return `这段等待和命令本身都计入该程序的${span}，所以请把 sudo 调用放在简短程序的开头；程序剩余时间不足的请求会在任何面板弹出前被拒绝，或在排队途中放弃，解决办法是在单独的小程序里重新发起这条 sudo 调用。`
    },
  }),
})

/** Prompt strings for a locale tag (`zh` / `en` with `en` fallback). */
export function promptTextFor(locale) {
  return PROMPT_TEXT_BY_LOCALE[resolveSupported(locale)]
}

/**
 * @param deps - context, plugin name, config accessor, the PTC budget helper,
 *   the approval-surface resolver and the live locale accessor.
 */
export function installPrompt(deps) {
  const { ctx, name, config, ptc, surfaceOf } = deps
  const localeOf = typeof deps.locale === 'function' ? deps.locale : () => 'en'

  /** The shared rules, specialised for the surface the user will actually see. */
  const rulesFor = (strings, lines, noun) => strings.rules(lines, PANEL_WIDTH, noun)

  /** The paragraph for the Web page asking for the password. */
  const pageContext = (strings) =>
    [
      strings.pageIntro,
      rulesFor(strings, PANEL_LINES, strings.panelNoun).join(' '),
    ].join(' ')

  /**
   * The paragraph for the host's own dialog. The page is not an approval surface
   * in this mode, so the model must not be told to watch for one.
   */
  const dialogContext = (strings) =>
    [
      strings.dialogIntro,
      rulesFor(strings, surfaceOf().maxLines, strings.dialogNoun).join(' '),
    ].join(' ')

  /**
   * The paragraph for a PTC presentation, where reaching `bash` costs a nested
   * sub-dispatch and the approval wait is charged to the program budget.
   * @param strings - localized prompt strings.
   * @param surface - `native` or `browser`.
   * @returns the paragraph for this deployment.
   */
  function ptcContext(strings, surface) {
    const budget = ptc.budgetMs()
    const budgetSeconds = budget === undefined ? undefined : Math.round(budget / 1000)
    const where = surface === 'native' ? strings.dialogWhere : strings.panelWhere
    return [
      strings.ptcLead(where),
      strings.ptcBudget(budgetSeconds),
      rulesFor(strings, surfaceOf().maxLines, surface === 'native' ? strings.dialogNoun : strings.panelNoun).join(' '),
    ].join(' ')
  }

  ctx.effect(() => {
    const scope = ctx.inject(['systemPrompt'], (child) => {
      const prompt = child.systemPrompt
      if (prompt === undefined || typeof prompt.context !== 'function') return
      const anchor = typeof prompt.getContextOrder === 'function' ? prompt.getContextOrder('APPROVAL_POLICY') : undefined
      prompt.context({
        name: `${name}:availability`,
        // Right after the approval-policy line it qualifies.
        order: Number.isFinite(anchor) ? anchor + 1 : 116,
        text: (context) => {
          const agent = context?.agent
          if (agent === undefined || !config().enabled) return ''
          // The gate only runs for the root agent in a full-access session.
          if (!isRootAgent(ctx, agent)) return ''
          const mode = sandboxModeOf(ctx, agent)
          if (mode !== undefined && mode !== 'danger-full-access') return ''
          // Every variant carries the shared rules; only the surface differs.
          const strings = promptTextFor(localeOf())
          const surface = surfaceOf().mode
          if (surface === 'native') return presentsPtc(ctx, agent) ? ptcContext(strings, 'native') : dialogContext(strings)
          return presentsPtc(ctx, agent) ? ptcContext(strings, 'browser') : pageContext(strings)
        },
      })
    })
    return () => {
      scope?.dispose?.()
    }
  }, `${name}: context`)
}
