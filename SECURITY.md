# Security notes

English | [中文](SECURITY.zh.md)

This document records the threat model of `dsh-sudo-approve`, the issues that have been fixed, and the residual risks that still exist. Its goal is to let users judge "what this gate can stop and what it cannot stop", rather than claiming that it is a permission boundary.

## Threat model

- **Attackers**: a prompt-injected model, other sessions/subagents/background jobs, any process running as your user, and anything that can execute scripts in the DSH page (third-party plugin front ends, browser extensions, same-origin scripts).
- **Out of scope**: anyone who already has your login password, processes that can run as root, and other system users.

**Key premise: the page and the model have the same privileges.** The session cookie that DSH issues for `/api` routes is signed by a signing key stored in `~/.dsh/.credentials.yaml` (readable and writable only by you) - the same user as the agent's bash, so the model can read it and can therefore sign valid cookies to call this plugin's routes directly. The "page" is thus not a boundary that defends against the model: the only credentials actually left for this gate are **your password** and the click you make yourself.

## Three design invariants

1. What the user sees = the exact command that bash will actually parse (continuation lines already folded);
2. One approval applies only to **that single command** and does not spill over to other sessions or processes;
3. Any uncertain situation is always denied; nothing is ever silently allowed.

Invariant 1 covers only the command text itself: a command can `source` a file, use `eval "$(cat …)"`, feed a script to `bash`, or invoke code elsewhere via `xargs`/`find -exec`, and none of that content appears in the panel. What you approve is "this text", not all of its transitive effects.

## Fixed

build 12:

| Issue | Previously | Now |
| --- | --- | --- |
| Credential spillover | The plugin added a temporary `sudo` to the **host process's global** `PATH`, so all sessions, subagents, and background jobs could inherit it while the command ran | The temporary credential is injected only into **that spawn's** environment (wrapping the spec produced by `shell.resolve`); the process-global environment is no longer modified. If the host refuses wrapping, it falls back to the old global approach and records `shim-global` in the audit log |
| What you see is not what runs | The panel displayed only the first 60 lines / 400 characters per line, while the truncated part still ran | Overlong commands are **denied outright**, and the model is told to split them |
| Security switches could be changed from the page | Any page script with the cookie could POST `enabled:false` and silently turn off approvals | `enabled`/`remember`/`credential`/`allowRemoteDeployment`/`sudoPath` are now **file-only**; the web UI can change only the timeouts and the presence window |
| Background tabs counted as "someone watching" | Any polling page was treated as presence | The page must report that it is **in the foreground** |
| Approval and call could be mismatched | `armed` was indexed only by `callId`, which could collide across sessions | The key is now `session:call`, and the command digest is compared; any mismatch is denied outright |
| The sudo path could be hijacked | `sudo` was found by searching `PATH`, so the password went to the first match | Only binaries owned by root and not group/world-writable are accepted (judged on the real file after `realpath`) |
| Plaintext left behind by a crash | If the host was force-killed, password files remained in the temporary directory | Stale residue directories older than one minute are cleaned up at startup |

build 13:

| Issue | Previously | Now |
| --- | --- | --- |
| An approval could prove itself | `/respond` first recorded `interaction=1` for the current request as the "latest gesture", then checked whether there had been a "recent gesture" - the predicate was always true, so that check never took effect | A gesture is **snapshotted first** when the request arrives, then recorded; an approval can no longer supply its own evidence (the client reports a gesture separately before approving, and the server enforces the order) |
| "Restore defaults" could roll back security switches | Reset deleted the entire storage file, reverting `enabled`/`credential`/`remember` to their install-time defaults | Reset clears only the two timing items the page can change; the security keys are preserved as-is, and the preserved key list is written to the audit log |
| Timestamp cache left behind after approval | Only the `timestamp` delivery path cleared the cache; the askpass path did not - the cache left by one approval could be reused by a later sudo | Both delivery paths run `sudo -k` when the command finishes |
| Continuation lines could break up the word sudo | `su\` + newline + `do` was joined into `sudo` before execution even though the original text did not contain that word | Scanning and the panel both use the **continuation-folded** text |

build 14:

| Issue | Previously | Now |
| --- | --- | --- |
| The command might be unreadable at release time | `tools/execute` skipped the digest comparison when it could not get the command text and executed directly by call id | If the command text cannot be read, that counts as a mismatch: the request is denied and `armed-mismatch reason:no-command` is recorded |
| The page could extend its own presence window | The page could set `presenceWindowMs` to 300 seconds, effectively keeping the "someone watching" judgment alive after the tab was closed | The web UI can set only 2-30 seconds; wider windows can be set only in the config file |
| The password field was treated as a login form | `autocomplete="current-password"` made browsers and password managers save or autofill the system login password as site credentials | Changed to `autocomplete="off"` (best effort; residual risk 7 still applies) |

## build 16: the password moved out of the browser (P3 implemented)

A new `passwordDialog: auto | native | browser` option was added (config file only). In `native` mode, the entire approval happens in a system dialog on the host desktop: the command, password field, and OK/Cancel are all in the popup, the web page shows only the queued command, and `/respond` for that request always returns 409. The path of "the model signs a cookie and approves by itself" therefore does not exist in native mode - at most the model can make a dialog pop up, but it cannot click the button.

- Eligibility is sampled at startup from four signals: no remote authority trust, loopback-only binding, not started over SSH (`SSH_CONNECTION`/`SSH_TTY` both empty), and an available display session (on Linux this also requires a trusted `zenity` or `kdialog` in a system location; this condition was tightened in build 17, see the next section). Any ambiguity on any one of them means ineligible.
- `auto`: use the dialog when eligible, otherwise fall back to the web page; `browser`: always use the web page.
- `native`: when the conditions are not met, **deny execution and state which signal is missing**; do not silently fall back to the web page.
- The system dialog has no scrollbar and does not wrap automatically (since build 23 the host wraps by display width, see below), so native mode's line limit is **24** (the web page remains 60); anything longer is denied outright - better to deny than to let you approve a command that does not fit on one screen.
- In native mode `remember: session` has no effect: the password is entered in the dialog every time. The whole point of this mode is that "there is a person in front of the screen".
- A wrong password reopens the dialog (with a retry notice each time, up to 3 attempts), consistent with the web panel's in-place retry; if the request is canceled, times out, or aborts, the dialog is closed as well, so no window is left behind that can still return a password.

Still not eliminated: script files / `eval` / `source` and similar constructs whose content is invisible (regardless of mode); and the ability to "make a dialog pop up" itself - the model can trigger dialogs repeatedly, which is annoying but does not escalate privileges.

## build 17: check whether the password recipient is trustworthy first (audit P0-1 / P1-1)

Build 16 moved the password into a system dialog but still looked up the dialog program through `PATH`: it walked `PATH` and required only `X_OK`. The host's `PATH` starts with `~/.local/bin` - **a directory the model itself can write**. Placing a script named `zenity` there was enough for it to take the real program's place at the next approval and capture the user's input verbatim: no privilege escalation, no check to bypass, and the password obtained is the real one.

- Binaries are now searched in fixed locations: `zenity` and `kdialog` under `/usr/bin` and `/usr/local/bin`. After `realpath`, it must be owned by root, not group/world-writable, and executable, **and every directory from `/` down to it must also be owned by root and not group/world-writable** - checking only the file itself would still let a same-named file in a writable directory replace it.
- `sudo` and `sudoedit` use the same rules (`lib/trusted.js`): they receive the same password, so there should not be two standards.
- When no trusted dialog is found, behavior is unchanged: `auto` falls back to the web page, and forced `native` denies and states which condition is missing.
- `zenity`'s text label goes through `gtk_label_set_markup` by default (the call is visible in the binary, and `--no-markup` is its switch), so a command containing `<span foreground="#ffffff">` can draw itself in the same color as the background - it looks like a blank line, yet the whole command still executes. `--no-markup` is now passed, so the command is shown literally; `kdialog` has no such switch, so its text is XML-escaped before being passed.

Measured locally: after putting a fake `zenity` at the front of `PATH`, `command -v zenity` hit the fake (`/tmp/dsa-fake-bin-*/zenity`), while the plugin still resolved to `/usr/bin/zenity`; a candidate in a user-owned directory was rejected (`undefined`); a symlink under `/tmp` pointing to the real binary was judged by its target (accepted, returning `/usr/bin/zenity`).

**Unverified here**: there is no local fixture for the directory-chain check (this machine has no ready-made sample of "a root-owned executable sitting in a writable directory", and creating one requires privilege escalation), so only the ownership and permissions of `/usr/bin` and `/usr/local/bin` were checked; whether the text actually rendered Pango markup in `--password` mode was not verified with a real window screenshot at the time - only a control experiment showed that the combination accepts `--no-markup` (an unknown option returns `rc=255` with `This option is not available`); the `kdialog` branch was also untested at the time (not installed), since that escaping was a static treatment of Qt rich text, and build 22 added the screenshot check.

## build 18: write out "what is covered" (N6)

What an approval covers is determined by two hard-coded facts: the tool name is in the allowlist (`toolNames`, by default only `bash`), and the command line is in `arguments.command`. If the host has another tool that can execute commands (an `exec` registered by another plugin, a `shell` provided by an MCP server, a shell tool under a different name), those calls are **neither intercepted nor audited** - silent under-coverage looks exactly like safety, and that is the worst property an approval gate can have.

The tool list is a host service, and it has three kinds of "not ready yet"; it took three runs after build 18 shipped to see each one clearly:

1. The service itself is not up yet - `ctx.get('tools')` is `undefined`;
2. The service is up, but the tool plugins have not registered yet - the list is **empty**;
3. The list has started to fill, but **does not contain `bash` yet** - the view is populated one entry at a time.

I wrote the first two off as "answers" at one point or another (first `available:false`, later `covered:[]`), and almost missed the third: the list was non-empty at that point, so I treated it as final. What the three mistakes had in common was writing "don't know" as "checked".

There is a fourth layer, and it is the most critical: **`bash` is not in the global view at all**. Besides global registration, tools are also attached to an agent's assembly; the local shell tool is the latter kind - looking only at the global view, that list (33 tools) would never include the very tool being gated, so "no other command-executing tool was found" would always be an empty statement. So the plugin now reads the **union**: the global view + each live session's own view (enumerating an agent's tools at runtime works the same way).

There is only one criterion: **the tool that this gate claims to cover must be visible in the union for the read to be complete** (`final`). Before that it is `partial`: the same line is written, but marked `final:false` and carrying the view count and total tool count. Each phase writes at most one line, so the log shows how the views filled up without being flooded by retries. Reads happen when the service appears (`ctx.inject(['tools'])`), 2 seconds and 8 seconds after startup, thereafter via a 30-second lifecycle loop, and again whenever the settings page is opened. Before `final`, the page shows "the tool list is not ready yet"; after that it shows the conclusion with the total list count.

- **Report only, do not deny**: not a single line of decision behavior changed. The report is meant to show the operator where this gate's boundary is, not to pretend it has none.
- Signals recognized: a parameter named `command` / `cmd` / `shell` / `exec` / `executable` / `argv`, or a tool name containing words like `bash` / `shell` / `terminal` / `exec` / `cmd`.
- Deliberately not recognized: `script` / `code` - those are JS / Python payloads, not command lines; recognizing them would misreport orchestration tools (`workflow`) as shells, and once false positives pile up, this warning gets ignored as noise.
- When the tool list cannot be read (old host, service unavailable, not ready at that moment, empty list), **no audit line is written**, and the page shows "the tool list is not ready yet". Recording "don't know" as a normal conclusion line reads like "checked".
- What is read is the **union**: the global view + each live session's view. With no sessions at all, only the global part is visible, so the report is necessarily `partial` in that case and the page says "not ready yet" - which is exactly what "do not write checked" means. The union can still miss tools that are not attached to any live session, so it is visibility, not proof of coverage.
- Reporting a tool does not mean a password can be delivered to it: the shim is injected only into the one `bash` spawn. Actually running sudo through another tool would either fail (no one to ask for a password without a tty) or require a separate delivery path - which is not something "add the name to the allowlist" can solve.
- The locally measured list contains 105 tools; the only one with a `command` parameter is `bash`; `workflow` takes a `script` parameter (orchestrating subagents), so it is deliberately not reported. Locally, this line therefore shows "bash only (105 tools in the list; no other command-executing tool found)".

## build 19: the window and the page share one check code

Residual risk 8 makes it clear: the model can launch its own `zenity --password`, and the window looks the same as the real approval window. Style cannot stop that; what can stop it is the **content** - but the content lacked a credential proving that "this window belongs to this request". A digest is one candidate, but it is computed from the command, so the model can compute it too.

So every request now carries a 6-character **check code**: generated randomly when the request is created, with the easily confused characters `I`/`L`/`O`/`0`/`1` removed from the alphabet; written to the `request` audit line, the web panel's snapshot, and the body of the system dialog. The web panel shows "check code XXXXXX"; `native` mode says "the system dialog will show the same check code; if it does not match, do not enter the password"; `browser` mode explains that this mode never opens a system dialog, so any system window asking for a password is not this plugin.

What it proves, and what it does not:

- Effective against **blind impersonation**: a window that has not read the pending route does not get this code and cannot derive it from the command;
- Not effective against **anything that can read the pending route**: that route requires only the session cookie, and the signing key has the same privileges as the model (see "Threat model"), so the model can read the check code and copy it. Its purpose is to turn "throw up a fake window on a whim" from zero cost into one extra step, and to give the operator a clear, verifiable fact; **the credentials for the approval itself are still the password and your own click**.
- The code is not persisted outside the log and is discarded as soon as the request settles; it contains no secret, so writing it to the audit line is safe.

## build 20: report the PTC program channel too

Build 18's coverage self-check recognizes only "tool name + command-line parameter". That is right for ordinary tools but insufficient for PTC presentation: `run_code`'s parameter is `code` (a program), which by design is not in the heuristic - yet that program executes in a Node process, its runtime documentation states that it can `await import(...)`, and the sandbox constrains only file access.

When the session is `danger-full-access`, a program can directly `await import('node:child_process')` and start a process, including `sudo`, and it **does not go through `tools/pre-execute`**: no dialog, no audit, and no shim. A `tools.bash(...)` call inside the program is still stopped by the same gate - these are two different paths, and the coverage self-check sees only the former.

So the self-check reports the transport separately: when `run_code` appears in the union, the report carries `programs: ["run_code"]`, the settings page adds a "PTC program channel" line beneath the coverage line (stating that programs can start processes directly without approval), and the `coverage` audit line also carries `programs`. Behavior still changed in no line at all: PTC sessions are not denied, and the plugin does not pretend to stop spawns from programs. To genuinely tighten this, either the sandbox must also restrict process capabilities, or PTC must not be enabled under `danger-full-access`. The local profile currently has no orchestration PTC runtime, so this is a "before you enable it" notice.

## build 21: zenity's password dialog could not show the command at all (P0)

After the check code was added to the dialog, the operator replied "I couldn't see it in the dialog". Screenshot-by-screenshot verification against real zenity 4.2.1 on a virtual display showed the cause was neither position nor clipping:

- `zenity --help-password` offers only `--password` / `--username`, **not `--text`**. The text passed in was silently discarded. That is, from the introduction of native mode in build 16, the dialog had been asking for "the password for this command" while **never showing the command, digest, or check code** - so the invariant "what the user sees = the command bash will actually execute" was broken in native mode.
- On the same machine, the `--entry` dialog renders `--text`; with `--hide-text` the input remains masked. Exit codes are unchanged: cancel/close 1, timeout 5, empty input returns an empty string.
- The zenity branch now uses `--entry --hide-text --text=…`: the command, check code, and digest are shown above the password field (7 lines fully visible at width 760; `<b>` is shown literally with no markup injection, and `--no-markup` is retained). The kdialog branch already had a text parameter and is unchanged.

Why this went unnoticed for so long: the test harness asserted on **the argv passed to the binary**, and that argv did contain the text - it was the binary that dropped it. The lesson: verifying a GUI surface requires seeing the rendered result; matching arguments do not mean the user can see them. During this period (builds 16-20), approvers in native mode could learn the command content only from the read-only web panel; if the page was out of sight, they were entering the password without seeing the command.

## build 22: denial reasons also return to the window; kdialog line breaks

Denial on the web page is two-step: clicking "Deny" reveals an optional reason field, then you click "Confirm denial". A system dialog can be only one window with two buttons and one meaning, and it cannot hold a second field - actually squeezing one in (`--forms` with both password and reason) would make the meaning of "OK" depend on which field the user filled in, which is the one ambiguity an approval window must never have. So instead: after clicking "Deny", a second window immediately opens asking for a reason, with "Submit reason" / "Skip" buttons.

What does not change: **the denial decision is never altered by this window**. Skipping, Esc, closing the window, timeout, or failure to launch the dialog are all equivalent to "denial without a reason", exactly as in build 21 and earlier.

- The reason goes through the same `normalizeReason` as the web page: control characters folded to spaces, collapsed to one line, capped at 200 characters (truncation adds `…`).
- The reason window does **not** add `--hide-text`: it is a plaintext input and must never look like a password field; the password is entered only in the first window.
- Its duration is deducted from the remaining budget (capped at 60 seconds); if fewer than 3 seconds remain, it is not asked - better to have no reason than to turn an already-decided denial into a "timeout" just to ask for one.
- Three automatic denials do not ask for a reason: 3 consecutive wrong passwords, dialog timeout, and dialog launch failure - each already has its own reason.
- The reason travels the same route as in web mode: it enters `MESSAGES.rejected`, the model sees "denial reason: ...", and the audit `rejected` line also carries `reason`.

The kdialog branch was checked in the same round (25.12.3; it had not been installed locally before, only handled statically):

- `kdialog --password <text>` **does** render the text (unlike zenity); the escaped `&amp;` / `&lt;` / `&gt;` render back as the original characters, confirmed by screenshot.
- But it is Qt rich text, and it **folds literal newlines into spaces**: a 3-line command displays as one paragraph, hiding the boundary between commands. Now each line is escaped and joined with `<br/>`, restoring one command per line.
- `--ok-label` / `--cancel-label` **have no effect** on password and input dialogs (`--help` lists both options, but they apply only to yes/no-style dialogs), so the kdialog buttons are the system defaults, "OK/Cancel". The prompt text already states that clicking "OK" means allow and execute.
- kdialog has no `--timeout`, so waiting is still bounded by the caller's timer.

**Unverified here**: kdialog's cancel exit code was inferred only from the KDialog convention (1), without actually clicking with a synthetic key event - this machine has no xdotool/xte; the test harness covered the same branch with a fake binary. The code treats every non-zero exit code as "cancel/skip", so even if it used a different non-zero value it would not be read as input.

## build 23: a single long command line pushes the window off screen

zenity's text area does not wrap: the window expands to the longest line, and `--width=760` is only a minimum width. Build 22 and earlier put the command verbatim into the dialog, so a "one long line" turned directly into a window wider than the screen - **the buttons move off screen**, while that is exactly what is waiting for your click.

Measured under headless X (Xvfb, forcing GTK onto X11) with zenity 4.2.1:

| Text | Window |
| --- | --- |
| Short text | 760 × 266 |
| 300-character single line | **2074** × 266 |
| 88 `M`s | 1035 × 266 |
| 4 lines × 80 characters | 760 × 324 |

Width grows linearly with the longest line, about 6.9 px/character for ordinary commands. The local audit log has a 382-character single-line `ssh arch '…'` on 2026-10-30; at the same ratio that window would be about 2600 px - wider than a 1920 px screen.

The fix is to **wrap on the host side**, not to rely on the dialog:

- The text is wrapped to 80 columns by **display width** (CJK / full-width / emoji count as 2 columns), continuation lines start with `↳ `, and the text states "lines beginning with ↳ are wrapped continuations of the previous line; the command content is unchanged" - wrapping changes only layout, deletes not a single character, and reorders nothing, so the invariant "what you see = what actually runs" still holds.
- 80 columns was chosen for the worst case: 80 of the widest `M`s take about 949 px in a 760 px dialog, while ordinary command text is far below 760, so the window no longer grows with the command. Check: the same 306-character command wrapped yields a **760 × 459** window.
- Wrapping turns "line count" into "height", so native mode adds a **displayed-line** cap of 30 lines: a 24-line × 400-character command wraps to 120 lines, taller than the screen, and is likewise denied outright, with `rows` and `rowCap` written to the audit `denied` line.
- Unchanged: a single line is still capped at 400 characters (anything longer is denied outright rather than wrapped into something whose tail you cannot see), and the command line count is still 24.

**Unverified here**: geometry was measured only for zenity 4.2.1; the wrapping logic for kdialog goes through the same `dialogText`, but its window width is decided by Qt itself, kdialog is not installed locally, and it was not measured.

## build 26: a wrapped program's `-h` was treated as sudo's `-h` (issue #1)

The shim used `for arg do` to iterate over **all** arguments looking for a "password-free metadata form", so any command passing a bare `-h` to the wrapped program (`df -h`, `free -h`, `dumpe2fs -h`, `ls -h`) was judged to be `sudo -h`, and `-A` was dropped. The consequences are not as mild as "the command fails":

1. Real sudo has no askpass helper, so PAM never receives a password;
2. This appears as an **ordinary authentication failure**, so it counts toward `pam_faillock`;
3. With the default `deny=3`, three failures lock the account - and on machines whose `system-auth` includes faillock, SSH is locked out along with it.

Meanwhile, the audit log recorded `credential: askpass` and `finished`, making everything look normal: `-A` had never actually been added, while the plugin believed delivery had succeeded.

The fix is to **look only at `$1`**, aligned with the `METADATA_ONLY_SUDO` criterion in `analysis.js` (which already required the flag to immediately follow `sudo` and end the line). But the issue's suggested plain `case "$1"` is not enough: sudo-rs rejects `--reset-timestamp` together with `--askpass`, so a "metadata flag + command" form such as `sudo -k ls` that dropped `-A` would degrade to `sudo: A terminal is required to authenticate`. Pass-through therefore also requires `$#` to be 1 - only the **standalone** metadata form does not need `-A`.

| Command | Before fix | After fix |
| --- | --- | --- |
| `sudo df -h` | `df -h` (drops `-A`) | `-A df -h` |
| `sudo dumpe2fs -h /dev/sda` | `dumpe2fs -h /dev/sda` (drops `-A`) | `-A dumpe2fs -h /dev/sda` |
| `sudo -k` | `-k` | `-k` |
| `sudo -k ls` | `-k ls` (drops `-A`) | `-A -k ls` |

**Secondary problem: lockout was reported as "incorrect password".** `pam_faillock`'s `preauth` rejects **before verifying the password**, so every password fails while locked, including the correct one. The plugin used to read this as "wrong password" and show "password incorrect 3 times in a row" - the user keeps retrying, and every retry extends the lockout. Measured locally: when locked, `sudo -k -S -v` prints only `sudo: Authentication failed, try again.`, **word-for-word identical** to a genuine wrong password, so stderr alone cannot distinguish them.

`authenticate()` now returns `{ ok, reason }`, where `reason` is `locked` / `wrong-password` / `unknown`:

- **Before verification**, read the count from `faillock --user` (`deny` is read from `/etc/security/faillock.conf`, default 3). If it is already locked, do not hit PAM again - **no new failure is recorded**, which is the key point: the old retry loop was itself extending the lockout.
- If verification fails, first check sudo's stderr for PAM's lockout wording (present only when `preauth` has no `silent`), then check the count again.
- When neither signal is available, return `unknown` and **do not** treat it as "wrong password" - better to leave the message open to the possibility of a lockout than to call a lockout a wrong password.

Both interfaces changed: on `locked`, the native dialog denies outright and states "the password itself is not wrong; run `faillock --reset` first", and does not reopen the password field; the web panel returns `sudo-approve/locked-out` (HTTP 423) and **keeps the entered password** - retyping a correct password would only record another failure. The request itself is not settled, so the same panel remains usable after unlocking.

**Unverified here**: on this machine (Ubuntu 26.04 / sudo-rs 0.2.13) `/var/run/faillock` does not exist, so `faillock --user` cannot read a tally; the `locked` branch has therefore been verified only with a fake sudo and a fake probe, and **has never been exercised on a machine with a real lockout**. The environment in the issue is Arch + sudo 1.9.17p2 + `pam_faillock` in `system-auth`, where the readability of the tally has not been measured. The `faillock` binary is resolved from fixed paths (`/usr/sbin`, `/sbin`, `/usr/bin`, `/bin`) by `lib/trusted` rules, not through `PATH`.

## build 28: adapting to DSH 0.3 (root tool registry and execution host)

DSH 0.3 removed `tools.schemas()` and `tools.selectExecutor()`, and renamed the tool execution environment to the execution host (`exec.host`). These changes do not alter the approval model, but three interfaces and one new channel need to be handled:

- **Coverage self-check** now reads `tools.getAll(scope)` (the root-registry entries selected by each live Agent, keeping the old `schemas(scope)` fallback). In 0.3, `run_code` is an entry in the PTC root registry and can be recognized directly via `tools.get('run_code', scope)`; the 0.2.2 `selectExecutor().describe()` path is retained.
- **PTC budgets**: `ToolExecution.parent` changed from a bare token to `{ token, host }`; nested calls use `parent.token` to reconcile with the `run_code` program's start time, and old bare tokens remain supported.
- **Non-local execution hosts**: in 0.3, bash can be routed to a remote execution host. When `exec.host` is non-empty, the plugin denies directly before showing the panel and records `denied reason:"exec-host"` - local password verification and the temporary shim are valid only on the host machine, and the plugin cannot pretend to have approved remote sudo.
- The client runs on React 19 (React comes from the module table, with no removed APIs used); slot registration and style tokens are unchanged; `engines.dsh` is relaxed to `>=0.2.1-rc.3 <0.4.0-0`.

**Unverified here**: real-machine sudo acceptance of DSH 0.3 PTC sessions still depends on live PTC runtime orchestration; under the PTC root registry the coverage self-check sees only the `run_code` entry, not the full list of program bindings (since DSH 0.3, `ctx.tools` does not expose the PTC binding list).

## Current residual risks (deliberately accepted)

1. **Text recognition can still be bypassed**. Quotation concatenation (`s""udo`), command substitution (`$(printf …)`), writing the command into a script file and running `bash` on it, `source`/`eval`, and similar forms in which the word never appears at all cannot be stopped by the plugin. On this machine sudo cannot ask for a password without a terminal, so such commands usually fail outright; but if the timestamp cache is still valid, or the same command already contains an approved sudo line (the same process tree shares the cache and the temporary `sudo`), they can succeed.
2. **The credential can be read while the command runs**. sudo must read the password from a temporary file, readable only by you and deleted when the command finishes; but the approved command itself runs as you and can read it. This is the inherent cost of "approval is authorization".
3. **The page's own report is not proof**. "In the foreground" and "a gesture happened" are both reported by the page itself. The **order** of gestures has been fixed (an approval can no longer carry its own evidence), but the content is still the page's word, and cannot stop a script that is already able to drive the page.
4. **`remember: session` is equivalent to turning off the password step**. Once the password is remembered for the session, "approval" no longer needs a password entry; and approval only requires a request that the page can send. Combined with "the page and the model have the same privileges", this means: after you have entered the password once, anything that can drive the page (or sign cookies) can approve subsequent commands without you lifting a finger. The default is `never`; if you use it, treat it as "this gate has only the friction of one click left".
5. **The sudo cache window**. Under the default `timestamp_type=tty`, terminal-less processes do not share the timestamp cache (measured locally), so there is no spillover of "one approval buys 15 minutes without a password"; the plugin runs `sudo -k` once at the start of approval and once after the command ends, but a terminal-less `sudo -k` invalidates only the **host's own** record and cannot invalidate the record you have already obtained in an interactive terminal. In an environment with `timestamp_type=global`, this window reappears.
6. **Same user means same privileges**. Any process running as you can already read your home directory, read DSH's credential store, and modify the plugin configuration directly. The plugin does not attempt to defend against this.
7. **Scripts in the page can read the password plaintext itself** (`browser` mode only). The password is typed into a web input field, so same-origin scripts (any installed plugin's front end, extensions, developer tools) can read the value directly from the DOM while it is being entered. In `native` mode there is no password field in the page, so this item disappears; but the dialog puts the command text into `zenity`'s argv, which `ps` can see for the same user.
8. **The model can pop up its own look-alike password window** (`native` mode only). It can simply run `zenity --password` in bash: the window the user sees is nearly identical to the real approval window, and the password entered goes straight into the model's context. This is not a defect that can be fixed - the same user can start the same program (residual risk 6). What can be verified is the content: the real approval window always lists **the entire command to be executed**, the digest, and the 6-character check code, and that command has just been initiated in the conversation; if the web panel is showing at the same time, the check codes on both sides match. Never enter a password into a window that only asks for a password and does not list the command. Anything that can read the pending route (including the model) can copy the check code and impersonate the window (see the build 19 section), so this code raises the cost, not the boundary.
9. **With forced `native` + a remote deployment, the denial reason points at a different switch**. In this case the message says "this deployment accepts browser connections from non-loopback addresses (`allowRemoteDeployment=false`)", whereas what actually disqualifies it is the dialog eligibility required by `passwordDialog: native` (no remote trust is itself one of the conditions). The judgment is safe (deny, fail-closed), but it reads too easily as "just turn on `allowRemoteDeployment`" - do not.
10. **Processes started by programs themselves are outside approval in PTC mode** (`danger-full-access`). A `run_code` program can `await import('node:child_process')` to start a process on its own, bypassing approval and leaving no audit record; `tools.bash(...)` calls inside the program are still intercepted. The local setup has not yet orchestrated a PTC runtime, so this item does not yet apply; once enabled, the settings page lists this channel separately. Tightening it can only come from the sandbox also restricting process capabilities.

## Code locations

The invariants are spread across several modules; before changing one of them, look here first rather than establishing a separate rule in another file.

| File | What it is responsible for |
|---|---|
| `lib/analysis.js` | What the panel displays: continuation folding, line-by-line scanning, `sudo` tokens, truncation decisions, command digest |
| `lib/gate.js` | Panel and queue, presence/gesture judgment, check code generation and distribution, all denial branches of `decide`, issuance and re-checking of `armed` |
| `lib/shim.js` | Generation/cleanup of the PATH shim and askpass helper, and the `shell.resolve` wrapper that injects PATH into a single spawn. The shim looks only at `$1` and requires `$#` to be 1 before passing through the metadata form (build 26) |
| `lib/sudo-auth.js` | Password verification (`authenticate` distinguishes lockout from wrong password), timestamp cache probing and clearing, one-time credential delivery (both paths run `sudo -k`) |
| `lib/lockout.js` | Lockout determination: `faillock --user` counting, `deny` reading, PAM lockout wording on sudo's stderr |
| `lib/config.js` | Config parsing and override file; which keys the web page can change and which are file-only |
| `lib/routes.js` | Three Fetch routes; "the gesture snapshot precedes `notePresence`" lives here |
| `lib/prompt.js` | Tells the model how to invoke sudo (choose one of two forms: native / PTC) |
| `lib/ptc.js` | Budget accounting and nested wait durations for `run_code` programs |
| `lib/native-dialog.js` | System dialog: eligibility sampling, popup (zenity uses `--entry --hide-text`; `--password` does not show text), retries, line limit, wrapping by display width and displayed-line cap, check code, `--no-markup` / XML escaping + `<br/>`, reason window after denial |
| `lib/coverage.js` | Coverage self-check: compares the host tool list with the allowlist and reports suspicious uncovered tools and the PTC program channel (report only, do not deny) |
| `lib/trusted.js` | Trusted binary resolution: fixed candidates, `realpath`, ownership and permissions, parent directory chain. Shared by `sudo` / `sudoedit` / dialogs |
| `index.js` | Assembly: create modules, pass dependencies, register hooks. **`AsyncLocalStorage` has exactly one instance, here** |

## Audit

Every request writes a JSON line to `~/.dsh/logs/dsh-sudo-approve.log` (readable and writable only by you), containing: request/queued/approved/denied/timed out/executing/finished, session and call ids, the 6-character check code on the `request` line, command digest (first 16 characters of SHA-256), command line count, and credential delivery method (`askpass` / `timestamp`). The approval line carries `memo: true` when it reuses a session-remembered password, to distinguish after the fact "which approval did not enter a password"; the `rejected` line carries `reason` when the user filled in one (same criterion for the web page and the native dialog). **The log contains neither the password nor the full command line.**

At startup there are two more lines: `loaded` (build, password input endpoint `dialog`, resolved `dialogBinary`) and `coverage` (`final`, number of views read `views`, total tool count `tools` in the union, tools matched by the allowlist, suspicious uncovered tools with their reasons; under PTC presentation there is also `programs: ["run_code"]` - its programs can start processes directly without approval; while views are filling, a `final:false` line may arrive first). The coverage self-check applies only the `bash`-line criterion: an empty `uncovered` means only "no other command-executing tool was found", not that approval semantically covers everything.

## Reporting issues

If you find behavior that does not match this document, please submit an issue with a panel screenshot and the corresponding time range from `~/.dsh/logs/dsh-sudo-approve.log`.
