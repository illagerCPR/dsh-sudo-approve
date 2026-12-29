/**
 * Model-facing refusal texts.
 *
 * The model receives these as the pre-execute denial reason, so they are written
 * for an agent that must react sensibly rather than for a human reading a log.
 * @module dsh-sudo-approve/lib/messages
 */

export const MESSAGES = Object.freeze({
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
})
