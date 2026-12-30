/**
 * Model-facing refusal texts and Host route fallback messages.
 *
 * The model receives refusal texts as the pre-execute denial reason, so they are
 * written for an agent that must react sensibly rather than for a human reading
 * a log. Both Chinese and English dictionaries live side by side and are
 * selected by the active locale at call time (see `lib/locale.js`).
 *
 * @module dsh-sudo-approve/lib/messages
 */

import { resolveSupported } from './locale.js'

const EN = {
  noAgent: 'sudo approval: could not determine the agent session that made this call, so execution was refused.',
  subagent: 'sudo approval: subagents cannot request sudo; only the main session can run sudo commands directly. Have the main session run this command.',
  background: 'sudo approval: sudo calls with run_in_background are not supported; run it in the foreground instead (you will need to confirm it with the button).',
  sandbox: (mode) => `sudo approval: this session is in the ${mode} sandbox, where root cannot be obtained. Switch the session permission to danger-full-access and try again.`,
  remoteHost: 'sudo approval: this call was routed to a non-local execution host. Password checks and temporary credentials are valid only on the host itself, so execution was refused. Run the sudo command in a session on the host.',
  remote: 'sudo approval: this deployment accepts browser connections from non-loopback addresses, so the plugin refuses to receive passwords over a plaintext network path (allowRemoteDeployment=false); execution was refused.',
  noClient: 'sudo approval: no connected browser page is available to show the confirmation panel, so execution was refused. Open the page and try again.',
  queueFull: (limit) => `sudo approval: there are already ${limit} requests waiting for confirmation, so the queue is full and execution was refused. Wait for the earlier requests to finish and try again.`,
  budget: (seconds) => `sudo approval: the run_code program has only ${seconds} seconds of its execution budget left, not enough to complete confirmation, so execution was refused. Put the sudo call at the start of the program, or run it alone in a short program (run parallel sudo calls sequentially).`,
  budgetQueued: (seconds) => `sudo approval: by the time this request reached the panel, the run_code program's ${seconds}-second execution budget had run out, so execution was refused. Put the sudo call at the start of the program, or run it alone in a short program (run parallel sudo calls sequentially).`,
  rejected: (reason) => (reason === undefined || reason === '' ? 'sudo approval: the user refused to run this sudo command.' : `sudo approval: the user refused to run this sudo command. Rejection reason: ${reason}`),
  timeout: (seconds) => `sudo approval: no confirmation was received within ${seconds} seconds, so execution was refused.`,
  invalidPassword: 'sudo approval: the password check failed.',
  /** `pam_faillock` locked the account: the password is not the problem. */
  lockedOut:
    'sudo approval: the account is locked by pam_faillock (the consecutive failure limit was reached); the password itself is not wrong. Run faillock --reset to unlock it, then make the sudo call again.',
  internal: (detail) => `sudo approval plugin internal error; execution was refused: ${detail}`,
  /** The surface may not show everything, so it refuses instead of hiding a tail. */
  truncated: (lines, width, native = false, rowCap = 0) =>
    `sudo approval: this command exceeds what the ${native ? 'system dialog' : 'panel'} can display in full (at most ${lines} lines, ${width} characters per line${native && rowCap > 0 ? `, or ${rowCap} display rows after wrapping by display width` : ''}). To prevent you from approving content you cannot see, execution was refused. Split the command into several shorter commands and run them separately; do not hide content that needs authorization in a script file and call that — the ${native ? 'dialog' : 'panel'} cannot see it either.${native ? ' The system dialog has no scroll bar, so this limit is smaller than the web page limit; for long commands, set passwordDialog to browser.' : ''}`,
  /** `passwordDialog: native` was configured but this deployment cannot show one. */
  nativeUnavailable: (detail) =>
    `sudo approval: the configuration requires a system dialog for passwords (passwordDialog=native), but this deployment does not meet the conditions: ${detail}. To avoid waiting for authorization on a surface you cannot see, execution was refused. Set passwordDialog to auto or browser, or satisfy the conditions above.`,
  /** The approval record does not describe the call that is about to run. */
  mismatch: 'sudo approval: the approval record does not match this call (the session, call, or command content has changed), so execution was refused. Make the sudo call again.',
  /** `credential: timestamp` was configured but the cache cannot be reused here. */
  credential:
    'sudo approval: the configuration requires delivering the password through the sudo timestamp cache, but this machine\'s sudo cache cannot be reused by later commands (without a tty, sudo accounts per tty/session), so execution was refused. Set credential back to auto or askpass.',
  /** No per-spawn executor hook could be wrapped to deliver the shim. */
  shimUnavailable:
    'sudo approval: this deployment exposes no writable per-spawn executor hook for the password shim, so execution was refused without asking for a password. Update DSH or the shell executor to a version that provides one.',
  /** Creating the temporary shim directory failed. */
  shimFailed: (detail) =>
    `sudo approval: the temporary password shim could not be created, so execution was refused: ${detail}`,
  /** The approved call finished without any spawn receiving the shim. */
  shimUndelivered:
    'sudo approval: the approved call finished without the password shim reaching any spawned process (the executor bypassed the delivery hook), so the result is reported as a failure. No password was delivered; check the DSH shell executor and retry.',
  /** Detail used when spawning the chosen native dialog backend fails. */
  dialogStartFailed: 'could not start the system dialog (zenity / kdialog failed to open)',
  // HTTP route error payloads (the page maps `code`, `message` is the fallback).
  badRequestId: 'id and decision are required',
  staleError: 'this request is no longer pending',
  busyError: 'this request is being resolved',
  nativeDialogError: 'this approval is answered in the system dialog',
  noInteractionError: 'approval requires a user gesture reported before it',
  passwordRequiredError: 'password is required',
  badJsonError: 'body is not JSON',
  noEditableSettingError: 'no editable setting',
}

const ZH = {
  noAgent: 'sudo 审批：无法确定发起该调用的智能体会话，已拒绝执行。',
  subagent: 'sudo 审批：子智能体不能申请 sudo，只有主会话可以直接执行 sudo 命令。请让主会话运行该命令。',
  background: 'sudo 审批：不支持 run_in_background 的 sudo 调用，请改为前台执行（需要你在按钮上确认）。',
  sandbox: (mode) => `sudo 审批：当前会话处于 ${mode} 沙箱，沙箱内无法获取 root。请先把会话权限切换到 danger-full-access 再重试。`,
  remoteHost: 'sudo 审批：该调用被定向到非本机的执行主机，密码校验与临时凭据只对宿主本机有效，已拒绝执行。请在宿主本机的会话里运行 sudo 命令。',
  remote: 'sudo 审批：本部署接受非回环地址的浏览器连接，插件拒绝在明文网络路径上接收密码（配置项 allowRemoteDeployment=false），已拒绝执行。',
  noClient: 'sudo 审批：当前没有已连接的浏览器页面可以弹出确认面板，已拒绝执行。请在页面打开后重试。',
  queueFull: (limit) => `sudo 审批：排在前面等待确认的请求已有 ${limit} 笔，队列已满，已拒绝执行。请等前面的请求处理完再发。`,
  budget: (seconds) => `sudo 审批：所处 run_code 程序的 ${seconds} 秒执行预算已不足以完成确认，已拒绝执行。请把 sudo 调用放到程序开头，或单独放进一个简短的程序重试（并行发起的 sudo 请改为串行）。`,
  budgetQueued: (seconds) => `sudo 审批：等它轮到面板时，所处 run_code 程序的 ${seconds} 秒执行预算已经用完，已拒绝执行。请把 sudo 调用放到程序开头，或单独放进一个简短的程序重试（并行发起的 sudo 请改为串行）。`,
  rejected: (reason) => (reason === undefined || reason === '' ? 'sudo 审批：用户拒绝执行该 sudo 命令。' : `sudo 审批：用户拒绝执行该 sudo 命令。拒绝理由：${reason}`),
  timeout: (seconds) => `sudo 审批：${seconds} 秒内没有收到确认，已拒绝执行。`,
  invalidPassword: 'sudo 审批：密码校验未通过。',
  /** `pam_faillock` locked the account: the password is not the problem. */
  lockedOut:
    'sudo 审批：账户已被 pam_faillock 锁定（连续失败次数达到上限），密码本身没有错。请先运行 faillock --reset 解锁，再重新发起 sudo 调用。',
  internal: (detail) => `sudo 审批插件内部错误，已拒绝执行：${detail}`,
  /** The surface may not show everything, so it refuses instead of hiding a tail. */
  truncated: (lines, width, native = false, rowCap = 0) =>
    `sudo 审批：该命令超出${native ? '系统对话框' : '面板'}可完整显示的长度（最多 ${lines} 行、单行 ${width} 字符${native && rowCap > 0 ? `，按显示宽度折行后最多 ${rowCap} 显示行` : ''}），为避免你批准看不见的内容，已拒绝执行。请把命令拆成更短的几条分别执行；不要把需要授权的内容藏进脚本文件再调用——那样${native ? '对话框' : '面板'}同样看不到它。${native ? '系统对话框没有滚动条，所以这个上限比网页更小；需要长命令时把 passwordDialog 改成 browser。' : ''}`,
  /** `passwordDialog: native` was configured but this deployment cannot show one. */
  nativeUnavailable: (detail) =>
    `sudo 审批：配置要求用系统对话框接收密码（passwordDialog=native），但本部署不满足条件：${detail}。为避免在你看不到的界面上等待授权，已拒绝执行。请把 passwordDialog 改成 auto 或 browser，或先满足上面的条件。`,
  /** The approval record does not describe the call that is about to run. */
  mismatch: 'sudo 审批：批准记录与本次调用不匹配（会话、调用或命令内容已变化），已拒绝执行。请重新发起一次 sudo 调用。',
  /** `credential: timestamp` was configured but the cache cannot be reused here. */
  credential:
    'sudo 审批：配置要求用 sudo 时间戳缓存交付密码，但本机的 sudo 缓存无法被后续命令复用（无 tty 时按 tty/session 记账），已拒绝执行。请把 credential 改回 auto 或 askpass。',
  /** No per-spawn executor hook could be wrapped to deliver the shim. */
  shimUnavailable:
    'sudo 审批：本部署没有可写的按次执行器接缝来投递密码 shim，已在未索取密码的情况下拒绝执行。请升级 DSH 或 shell executor 到提供该接缝的版本。',
  /** Creating the temporary shim directory failed. */
  shimFailed: (detail) =>
    `sudo 审批：无法创建临时密码 shim，已拒绝执行：${detail}`,
  /** The approved call finished without any spawn receiving the shim. */
  shimUndelivered:
    'sudo 审批：本次批准的执行结束时，密码 shim 没有送达任何被启动的进程（执行器绕过了投递接缝），因此结果按失败报告。密码未交付，请检查 DSH shell executor 后重试。',
  /** Detail used when spawning the chosen native dialog backend fails. */
  dialogStartFailed: '系统对话框无法启动（zenity / kdialog 打开失败）',
  // HTTP route error payloads (the page maps `code`, `message` is the fallback).
  badRequestId: '缺少 id 或 decision',
  staleError: '该请求已不在等待确认',
  busyError: '该请求正在处理中',
  nativeDialogError: '本次授权需在系统对话框中完成',
  noInteractionError: '批准前需要先上报页面上的真实操作',
  passwordRequiredError: '需要输入密码',
  badJsonError: '请求体不是有效的 JSON',
  noEditableSettingError: '没有可修改的设置项',
}

/** English dictionary (also the default for callers without a locale). */
export const MESSAGES = Object.freeze(EN)
/** Simplified Chinese dictionary. */
export const MESSAGES_ZH = Object.freeze(ZH)
/** Complete dictionaries keyed by supported locale id. */
export const MESSAGES_BY_LOCALE = Object.freeze({ en: MESSAGES, zh: MESSAGES_ZH })

/** Messages for a locale tag, following the `zh` / `en` fallback chain. */
export function messagesFor(locale) {
  return MESSAGES_BY_LOCALE[resolveSupported(locale)]
}

/**
 * A `MESSAGES`-shaped proxy that reads `localeOf()` on every property access, so
 * existing `messages.noClient` / `messages.sandbox(mode)` call sites switch
 * language immediately when the setting changes.
 */
export function createLocalizedMessages(localeOf) {
  const read = () => messagesFor(typeof localeOf === 'function' ? localeOf() : undefined)
  return new Proxy(
    {},
    {
      get: (_target, prop) => {
        if (prop === Symbol.toStringTag) return 'LocalizedMessages'
        const messages = read()
        return Reflect.get(messages, prop)
      },
      has: (_target, prop) => Reflect.has(read(), prop),
      ownKeys: () => Reflect.ownKeys(read()),
      getOwnPropertyDescriptor: (_target, prop) => {
        const descriptor = Object.getOwnPropertyDescriptor(read(), prop)
        return descriptor === undefined ? undefined : { ...descriptor, configurable: true }
      },
    },
  )
}
