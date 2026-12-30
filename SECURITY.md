# Security Policy

English | [中文](SECURITY.zh.md)

This document describes the security model, supported versions, vulnerability reporting process, and known limitations of `dsh-sudo-approve`. It is an approval gate that lets you see and confirm sudo commands, not a permission boundary.

## Supported versions

| Version | Receives security updates |
| --- | --- |
| 1.0.x | ✅ |
| < 1.0.0 | ❌ |

Requires DSH `>=0.2.1-rc.3 <0.5.0-0` (currently adapted for the 0.4.0 series). Compatibility paths for older DSH versions are kept on a best-effort basis; security fixes are released only in the latest 1.0.x.

## Reporting a vulnerability

Please do not disclose vulnerability details in a public issue. Report them through GitHub's private vulnerability reporting:

<https://github.com/illagerCPR/dsh-sudo-approve/security/advisories/new>

Please include as much of the following as possible:

- affected plugin version, DSH version, and operating system;
- reproduction steps or a minimal PoC;
- impact (for example, whether the approval can be bypassed, the password read, or authorization expanded);
- relevant excerpts from `~/.dsh/logs/dsh-sudo-approve.log` (remove passwords and sensitive commands first).

We usually acknowledge reports within 3 business days; fixes or mitigations are coordinated with the reporter and published through a GitHub Security Advisory. After a fix is released it is credited in the Release Notes unless the reporter asks to remain anonymous.

## Security model

### Scope

Against the following attacker models, this plugin guarantees that an agent cannot use it to complete a sudo privilege escalation without the user personally providing their login password.

- a prompt-injected or misbehaving model;
- other sessions, subagents, and background jobs;
- processes running as the current system user;
- third-party plugin front ends, browser extensions, or same-origin scripts that can execute scripts in the DSH page.

The following are out of scope: anyone who already has the login password, processes that can run as root, and other system users.

### Key premise

**The page and the model have the same privileges.** DSH's `/api` session credential is signed by the key in `~/.dsh/.credentials.yaml`. The agent and the user are the same system user, so the agent can read that key and sign valid cookies itself. The browser page is not a trust boundary against the model; the only real approval credentials are **the password the user enters** and **the user's own confirmation on the host screen**. Security switches are therefore accepted only from configuration files.

### Three invariants

1. The command text the user sees = the command text `bash` actually parses (line continuations are folded; this does not cover content expanded at runtime by `source`, `eval`, script files, and so on);
2. One approval applies only to that command line and does not spill over to other sessions or processes;
3. Anything that cannot be confirmed is refused (fail-closed).

## Approval behavior and boundaries

- Only foreground `bash` tool calls from the main session (root agent) are intercepted, and only when the command contains a `sudo` / `sudoedit` token. Subagents, `run_in_background`, sessions without `danger-full-access`, and calls routed to a non-local execution host are refused with a reason.
- Approval coverage is determined by `toolNames` (default: `bash` only) and `arguments.command`. Other tools that can execute commands and PTC `run_code` programs are not intercepted by this plugin; the settings page lists detected suspicious channels read-only under "Approval coverage".
- Not shown means not approved: when a command exceeds the display limits (web panel: 60 lines, 400 characters per line; system dialog: 24 lines, or 30 display rows after wrapping by display width), it is refused outright; there is no approval after partial display.
- `passwordDialog: auto` uses the host system dialog when "local graphical session, loopback-only bind, not launched over SSH, no remote authority trust, trusted zenity / kdialog present" all hold; the web page then shows queued commands read-only and cannot approve them. When the conditions do not hold it falls back to the web panel. Forcing `native` without the conditions refuses execution instead of silently degrading.
- The password is submitted only to the DSH Host process and never enters the model context, session log, or ordinary logs. In web panel mode the password exists briefly in the page DOM and same-origin scripts can read it; in system dialog mode there is no password input in the page.
- Web panel mode works on every platform; system dialog mode depends on a graphical session and, on Linux, on a trusted `zenity` or `kdialog`.
- The askpass shim is delivered only to the spawn of the approved call, through the executor's per-spawn hook (falling back to the shell service's `resolve` when needed). The process-wide `PATH` is never modified. If no per-spawn hook can be installed and no usable sudo timestamp cache exists, approval is refused before asking for a password; if an approved call finishes without consuming the shim, its result is reported as a failure.

## Known limitations and residual risks

1. **Command-text detection can be bypassed.** Command substitution, quote splicing, script files, `source` / `eval`, and similar forms that hide `sudo` until runtime cannot be intercepted. Without a terminal sudo usually cannot ask for a password, but if a timestamp cache is still valid these forms may escalate directly.
2. **Credentials are readable while the command runs.** The askpass temporary file is readable only by the current user, and the approved command itself can read it; it is deleted as soon as the command ends, and leftovers after an abnormal host exit are cleaned up at the next startup.
3. **The page's self-report is not proof.** "In the foreground" and "has a gesture" are reported by the page. The server ensures an approval request cannot carry its own gesture evidence, but a script already able to drive the page can still forge those claims.
4. **`remember: session` turns off the password step.** Once the password is entered, later approvals in that session need no password, only a page confirmation. The default is `never`, and keeping it is recommended.
5. **sudo timestamp cache.** The plugin runs `sudo -k` at the start of approval and at the end of the command; but a tty-less `sudo -k` only invalidates the host's own cache bookkeeping and cannot invalidate a cache the user obtained in an interactive terminal. The cache window is riskier under `timestamp_type=global`.
6. **Same system user means same privileges.** Processes running as the current user can already read the home directory, the DSH credential store, and plugin configuration; they are out of scope.
7. **The model can imitate the system password window.** The same user can launch `zenity` / `kdialog` and pop up a nearly identical window. Verify the complete command and the 6-character check code in the window; never enter a password in a window that only asks for it without showing the command. The check code can be copied by anything able to read the pending route; it only raises the cost of impersonation and is not a security boundary.
8. **The PTC program channel is outside approval.** A `run_code` program can create processes itself without passing through `tools/pre-execute`, with no approval or audit; calls to `tools.bash` inside the program are still approved. The settings page lists this channel separately.
9. **The message when forcing `native` with remote deployment** may point at the remote deployment switch. The correct move is to keep `allowRemoteDeployment: false`, not to enable it just to use the system dialog.

## Configuration and audit

- Configuration sources: `~/.dsh/dsh-sudo-approve.json` takes precedence over the plugin entry in DSH configuration (`config` in `cordis.patch.yml`).
- Security settings changeable only through configuration files: `enabled`, `remember`, `credential`, `allowRemoteDeployment`, `passwordDialog`, `sudoPath`, `toolNames`. The settings page can adjust only `timeoutMs` and `presenceWindowMs`.
- Defaults: `enabled: true`, `remember: never`, `credential: auto`, `timeoutMs: 120000`, `presenceWindowMs: 15000`, `allowRemoteDeployment: false`, `passwordDialog: auto`.
- Audit log: `~/.dsh/logs/dsh-sudo-approve.log` (readable only by the owner), one JSON object per line, recording request / queued / approved / rejected / timeout / execute / finished, session and call ids, the 6-character check code, command digest (first 16 hex characters of SHA-256), line counts, and credential delivery mode; **passwords and full command lines are never recorded**.
- At startup it also writes `loaded` (build, password input method, trusted sudo and dialog paths) and `coverage` (tool coverage self-check results).

## Security updates

Security fixes are published as new npm versions and noted in GitHub Releases. Always use the `latest` tag and enable dependency update notifications.
