# dsh-sudo-approve

English | [中文](README.zh.md)

Let agents in DSH execute `sudo` commands, but every time you must personally enter your password to confirm.

## What problem it solves

DSH's bash tool has no terminal, so when an agent executes `sudo` directly it only gets the message "A terminal is required to authenticate". This plugin moves the confirmation step into the browser: as soon as the agent is about to execute sudo, the chat input box is replaced by an approval panel listing all the commands it intends to execute; after you check them, you enter your login password and click "Allow and run", and only then does the command actually run.

## Installation

```sh
dsh plugin add dsh-sudo-approve
```

This command installs the plugin into DSH's profile (default `web`). Restart the Host after installation. After restarting, a line containing `loaded` (with `build` and `dialog` fields) appears in `~/.dsh/logs/dsh-sudo-approve.log`; only when you see it is the plugin really loaded.

Environment requirements: Node ≥ 22.14, and a DSH version matching `>=0.2.1-rc.3 <0.4.0-0 || >=0.4.0-rc.2 <0.5.0-0` (covers DSH 0.2.1-rc.3, the 0.3.x series, and 0.4.x including 0.4.0-rc.2). Entering the password in the browser works on any platform; the system dialog mode requires a local graphical session, and on Linux also a trusted `zenity` or `kdialog` (Debian / Ubuntu: `apt install zenity`).

If at startup no **trusted** sudo can be found (requiring that it and every directory above it belong to root and are not writable by group or others), the plugin remains **inactive**: it intercepts no commands, the settings page does not show that set of switches, and instead it directly states which step failed and which item to change. A typical example is `/usr/bin` changed to 777: in such a directory an ordinary user can replace sudo itself, and the plugin will not give it the password. The audit log has a corresponding `inactive` line.

## Usage flow

1. The agent issues a command containing sudo, and the input box becomes a "sudo approval required" panel.
2. Check the command list: lines starting with `#` are commands that will be elevated; `$` marks ordinary commands.
3. Enter your login password and click "Allow and run"; if you do not want it to run, click "Reject" (or press Esc). When rejecting, you can first enter a reason, which will be passed on to the agent; leaving it blank is fine too.
4. If the password is wrong, the panel says so, the command does not run, and you can enter it again.
5. The panel waits 120 seconds by default; with no action it automatically rejects and reports the result back to the agent.
6. The button at the upper-right corner of the panel can collapse it: once collapsed, only a status bar (title and countdown) remains, roughly the height of the chat box, making it convenient to look back at the conversation; click it again to expand and continue.

**Another input method**: if the host has a local graphical session (which is the case with the default `auto`), the password is instead entered in the **system dialog** - the window appears on the host desktop and contains the commands, the password field, and OK/Cancel, while the web page only shows the queued commands and does not participate in approval. In this case there is no password field on the web page, and clicking anything on the page cannot replace what you do in the dialog. The dialog and the web page display the same 6-digit **check code**; only when both match does the window come from this plugin.

After rejecting in the dialog (clicking "Reject", or pressing Esc / simply closing that window), **another window immediately pops up** on the screen asking for a reason: if you fill it in, it is passed on to the agent; clicking "Skip" (or pressing Esc, closing the window, or leaving it until it times out) is the same as leaving it blank, and it is still a rejection. The reason is limited to 200 characters, with the excess truncated; it appears in the rejection line of the audit log, just as in web mode. It corresponds exactly to the web step "Reject -> enter reason -> confirm rejection", just moved into a window. The password is entered only in the first window; the reason window never masks the input.

## Behavior rules

- Only intercepts bash calls from the main session. Subagents, background tasks (`run_in_background`), sudo running in sandboxed sessions, and sudo calls directed to a non-local execution host (Execution Host) are rejected outright with a reason: password verification and temporary credentials are valid only on the local host, and the plugin will not use them on target machines it cannot see.
- Detection is "the word `sudo` / `sudoedit` appears in the command", regardless of where it is written: `/usr/bin/sudo`, `exec sudo ...`, `env sudo ...`, `xargs sudo ...`, and `bash -c "sudo ..."` all bring up the panel; comment lines starting with `#` do not count.
- Before detection, the shell's **line continuations** are folded away (a `\` + newline would be removed at execution time anyway), so split spellings such as `su\` + newline + `do` also bring up the panel; the panel also shows the folded actual command.
- Better to confirm once too many than to let one through: commands that merely **mention** sudo (for example `grep sudo log`, `echo "sudo usage"`) also bring up the panel once. Only forms that need no authentication, such as `sudo -k`, `-K`, `-V`, and `-h`, are let through directly.
- **If it cannot be seen in full, it is not approved**: the web panel displays at most 60 full lines, up to 400 characters per line; the system dialog has neither scrollbars nor automatic line wrapping (the window expands to the longest line), so in addition to the **24-line** limit, that mode also wraps overly long lines by display width (continuation lines start with `↳`, and not a single character of the command content is altered), and the total after wrapping must not exceed **30 display lines**. Anything beyond that skips the panel and is rejected outright, with the agent asked to rewrite it - because a single approval covers the entire command, and the part you could not see must not run along with it.
- In system dialog mode **the web page cannot approve**: the page only displays the queued commands read-only, and approval requests are always rejected; `remember: session` has no effect in this mode, and each time a dialog pops up again asking for the password.
- Each request carries a 6-digit check code, and the web panel and system dialog show the same one; compare it before entering your password, and do not enter it if they do not match. In `browser` mode the host never opens a system dialog at all, so any system window asking for a password is not from this plugin.
- In web panel mode, if there is currently no connected browser page, or the page is in a background tab (it has not reported itself as being in the foreground), the request is rejected immediately and is not silently allowed through. System dialog mode does not need a page: someone sitting in front of the host screen is what makes a dialog clickable.
- Approval must come after a page action: the panel first reports your click/key press to the host, and the host only recognizes a gesture already reported **before this approval**; the request itself cannot act as its own witness. Hidden pages or scripted requests are rejected.
- The panel appears only in the session that initiated the request. If the request belongs to another session, a notice appears below the input box of the current session ("N sudo approval waiting in another session" + "Open"); clicking it jumps straight to that session. This is the only thing that appears across sessions; the panel itself does not.
- The panel displays one request at a time, and the other requests issued in parallel are **queued**: after the previous one is settled (allowed, rejected, or timed out), the next one appears in the panel immediately without needing to be resubmitted, and the panel title indicates how many more are waiting. The queue holds at most 4 requests; any beyond that are rejected outright. When two approved commands run at the same time, each holds its own temporary credentials and they do not affect each other.
- When a session runs in PTC mode (tools can only be called from a `run_code` program), sudo calls inside the program also bring up the panel; however, the approval wait counts against the program's own execution budget: the panel closes before the budget is exhausted, and requests without enough remaining time are rejected outright without showing the panel; a request queued behind others may also be abandoned when the budget runs out. Put sudo at the start of a short program, and do not start two sudo calls at the same time. Note that this only covers **tool calls** inside the program: the program itself can start processes directly (for example by importing a subprocess module), and that part does not go through the panel; the settings page lists it separately.
- Credentials are handed only to **this one command**: they take effect through the environment variables of that execution, and other sessions, subagents, and background jobs running on your machine at the same time cannot get them. The command can reuse this credential internally (for example, `sudo a && sudo b` needs to be confirmed only once).
- A command that runs for more than 60 seconds is promoted by the bash tool to a background job that returns the result to the agent first; by then the temporary credential for this call has already been reclaimed: the sudo lines at the start of the command are unaffected, but calling sudo **later** will fail. So put sudo at the very start of the command, not after a long-running task.
- This works by temporarily providing a same-named `sudo` for this one command, so write a **bare** `sudo` in commands. Writing the absolute path `/usr/bin/sudo ...` also brings up the panel (and still asks for your authorization), but it bypasses interception and cannot get the password, so at execution time it still fails with "a terminal is required".
- Each approval invalidates sudo's timestamp cache **both before it starts and after the command ends**, and authentication goes through real password verification, so forms such as `sudo -n` (which disallows any interaction) fail outright. Write ordinary `sudo` and let the plugin handle authentication for you. Note: `sudo -k` without a terminal only affects the host's own bookkeeping and does not invalidate a cache you already obtained in a terminal.
- The password is submitted only to the DSH host process; it does not enter conversation content, session records, or ordinary logs.
- A wrong password prompts again; but if the account has already been locked by `pam_faillock` (consecutive failures reaching the limit), the plugin explicitly tells you "it is a lockout, not a wrong password" and suggests running `faillock --reset` to unlock. While locked, it will not attempt authentication again - because each attempt would extend the lockout further.
- When the session permission is `danger-full-access`, the plugin injects a short description into the agent (sudo is available, write plain sudo directly, `-n` will fail, one confirmation covers the entire command, do not retry unchanged after rejection, the panel confirms sequentially so serial use is still recommended) so it does not have to probe repeatedly; in PTC mode this text is replaced with the corresponding phrasing and budget reminder.

## Configuration

There are two ways to change it: edit the plugin entry in the DSH configuration (`config` in `cordis.patch.yml`), or hand-write `~/.dsh/dsh-sudo-approve.json` (readable and writable only by you). The latter takes precedence over the former; the settings page's "Restore timing defaults" only clears those two timing items in it, while security-related keys are preserved as-is.

| Config item | Default | Can be changed on the settings page |
| --- | --- | --- |
| `enabled` | `true` | No (read-only display) |
| `remember` | `never` | No (read-only display); `never` asks for the password every time, `session` remembers the password for this session and afterwards only confirmation is needed - **this is equivalent to turning off the password step**, see below |
| `credential` | `auto` | No; `auto` first checks whether it can borrow sudo's own timestamp cache, and only prepares temporary credentials if it cannot; it can also be fixed to `askpass` or `timestamp` |
| `timeoutMs` | `120000` | Yes; how long the panel waits, and a timeout is treated as rejection |
| `presenceWindowMs` | `15000` | Yes; how long without polling from a foreground page counts as "no connected page". On the web page it can only be set to 2-30 seconds (narrowing only); for a wider window, edit the config file (maximum 300 seconds) |
| `allowRemoteDeployment` | `false` | No (read-only display); whether to accept passwords in deployments accessible via non-loopback addresses |
| `sudoPath` | empty | No; manually specify the absolute path of sudo (for when sudo is not in the default location). If the specified path fails the check, the plugin stays inactive and **does not** fall back to the default location. By default only binaries owned by root and not group/world-writable are accepted |
| `passwordDialog` | `auto` | No (read-only display); `auto` uses the **system dialog** to collect the password when the host has a graphical session, is bound to loopback, and was not started via SSH, otherwise it falls back to the web panel; `native` forces the dialog (if the conditions are not met, it rejects execution and states which condition is missing); `browser` forces web input |
| `locale` | `auto` | No (read-only display); `auto` follows **Settings → General → Language** (`locale.preference`) for the native system dialog, refusal messages, truncation notice, and the injected sudo prompt; pin to `zh` or `en` to force a language |

**Security-related switches can only be changed in the file**: the settings page can only change "Panel timeout" and "Page presence window". If `enabled`, `remember`, `credential`, `allowRemoteDeployment`, and `passwordDialog` could also be changed on the web page, any script running in the page (including third-party plugin frontends) could reshape the gate to its liking with one click, so they are fixed in the configuration.

## Settings page

Open DSH settings; near the bottom of the left navigation there is a "sudo approval" page: you can adjust the "Panel timeout" and "Page presence window" (in seconds), while the remaining security items are shown read-only with the note "Read-only: change it in the config file".

When the plugin is not enabled, this page shows only the reason and the fix: which check failed, which path it is, what the current permissions are (for example, "a directory above it can be rewritten by non-root (777)"), and where the audit log is. It does not show the switches, and it also states that nothing will be intercepted at that time.

The "Restore timing defaults" button at the bottom of the panel only resets these two timing items to their installation defaults and does not touch security switches such as `enabled` / `remember` / `credential` - those can only be decided by the configuration file.

There is also a read-only row, "Tools under approval": it lists tools in the host that **can execute commands but are outside approval**. Normally this row says "bash only (of the N tools in the list, none other runs commands)"; if another plugin or MCP server capable of running a shell is installed, its name appears here - that means those calls will not be intercepted and will not leave audit records, so decide accordingly whether to keep it. Right after startup, when there are no sessions yet, this row shows "the tool list is not ready yet", and a little later or after one refresh it becomes a definitive conclusion.

If the host has any sessions in PTC mode, one more row, "PTC program channel", appears below this row: programs written by the model can themselves start processes, and these calls do not go through the approval panel and leave no audit records. Use this to decide whether to run sudo in such sessions.

Changes take effect immediately for **newly initiated** requests; requests already waiting are still handled according to the settings they started with.

## Localization

Both **English** and **Simplified Chinese** strings are kept side by side in the source and resources — neither language replaces or deletes the other.

- **How the language is chosen**: by the locale selected in **Settings → General → Language** (`locale.preference` on the Host, `ctx.locale` in the browser). `en` and `zh` dictionaries are shipped in full; other locales follow their language-prefix and DSH fallback chain down to English (for example `zh-CN` → `zh`, `en-GB` → `en`, `ja` → `en`). Before an explicit preference is saved, the browser's active locale is used for the web UI and reported to the Host.
- **What is localized**:
  - The web approval panel, cross-session dock notice, section label, and plugin settings page (`client.js`, through `ctx.locale` with `zh` and `en` dictionaries). Switching the language in Settings updates the rendered page live without a reload.
  - Plugin Manager / Settings title and description (`locale/en.json`, `locale/zh.json`).
  - The bundle detail document (`meta.detail` points to `README.md` in `locale/en.json` and to `README.zh.md` in `locale/zh.json`).
  - The host **system dialog**: window title, body text, continuation hint, check-code and digest lines, OK/Reject labels, wrong/empty password notices, lockout reason, and the follow-up rejection-reason window (`lib/native-dialog.js`).
  - The refusal reasons returned to the agent and internal denial texts (`lib/messages.js`), the extra truncation line (`lib/analysis.js`), HTTP route fallback error messages (`lib/routes.js`), and the `sudo` availability paragraph injected into the model's runtime context (`lib/prompt.js`).
- **Optional override**: set `locale: zh` or `locale: en` in the plugin entry's `config` (`cordis.patch.yml`) to pin Host-produced strings to one language. Leave it `auto` (the default) to follow Settings → General → Language. The settings page shows a read-only **Language** row with the active language.
- **Separate documents**: English [README.md](./README.md) / [SECURITY.md](./SECURITY.md) and Chinese [README.zh.md](./README.zh.md) / [SECURITY.zh.md](./SECURITY.zh.md) are maintained as separate files rather than mixed into one page.

## Security boundaries

This is a prompt gate that lets you see and nod to every privilege escalation, **not** a permission boundary. Known and intentionally accepted limitations:

- Recognition relies on the `sudo` string in the command text. Deliberate splitting and concatenation (`s=su; ${s}do ...`, `s""udo`), encoding a command and then executing it, writing a script first and then running it, `source`/`eval`-ing text from elsewhere, and similar forms in which the word never appears at all cannot be stopped by the plugin - what can stop them is sudo's own password prompt and timestamp cache policy, and on this machine sudo cannot ask for a password without a terminal, so such commands usually fail outright rather than elevating successfully. (`\` line-continuation joining is no longer among them: it is folded before detection.)
- Approved commands run as **you**, so while running they can read their own temporary credentials and do anything you can do. Only approve commands you truly want it to execute.
- Temporary credentials exist as temporary files readable only by you until the command ends (sudo needs to read the password from them), and are deleted immediately when the command ends; if the host process is killed forcibly, leftover temporary directories are cleaned up at the next startup.
- By default, accepting passwords in deployments accessible from non-local addresses is refused: transmitting passwords over plaintext network paths is unsafe. Turn on `allowRemoteDeployment` only if you really need it.
- The page reports "in the foreground" and "has a gesture" itself; this blocks background tabs and headless polling, but not a script that can already drive the page. Moreover, DSH's session cookie signing key belongs to the same user as the agent and is stored on the local disk, so the model can read it - therefore **the page is not a boundary against the model**; the only real credentials of this gate are your password and the click you made yourself. Security switches therefore come only from the configuration file.
- `remember: session` is equivalent to turning off the password step: after the password is entered once, later approvals do not need it. The default is `never`, and it is recommended to keep it.
- The plugin cannot control "other windows also asking for passwords": any program that can run on this machine (including the agent itself) can pop up an almost identical password box. Judge by content, not style - a genuine authorization window always lists **the entire command to be executed** and the digest, and that command has just been initiated in the conversation; when the web panel is also visible on screen, both should show the same 6-digit check code. Never enter a password in any window that only asks for a password and does not show the command.
- Privilege escalation is not available inside sandboxed sessions; the session permission must be set to `danger-full-access` to use sudo.
- When the password is typed into the web input box, same-origin scripts can read the plaintext in the DOM during entry. The plugin guarantees it does not enter the conversation, session records, or logs, but cannot guarantee it does not enter the page. `passwordDialog: native` (which `auto` defaults to in a local graphical session) moves the password into the host system dialog, where it is not present in the web page at all, and this issue disappears; the cost is an additional dependency on a graphical session and `zenity`/`kdialog`, and the command text in the dialog is passed via argv, visible to `ps` from the same user.

For a more complete analysis and fixed and unfixed issues, see [SECURITY.md](./SECURITY.md).

## License

See [LICENSE](./LICENSE).
