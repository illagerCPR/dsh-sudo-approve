/**
 * The PATH shim that teaches one spawn how to reach the password.
 *
 * Nothing global is mutated when scoped delivery is available: a private
 * directory holds a `sudo`/`sudoedit` wrapper that adds `-A` plus an askpass
 * helper, and the directory is named only in the `PATH` of the one spawn it was
 * built for. The wrapper prefers the executor's own `executeArgv` seam, which
 * every subclass in the class hierarchy reaches (including executors composed
 * inside an isolated group); the shell service's `resolve` remains a fallback
 * for older or custom implementations. The scope handed in here is the same
 * AsyncLocalStorage instance the `tools/execute` hook opens, which is what keeps
 * two concurrent approvals from seeing each other's shim.
 * @module dsh-sudo-approve/lib/shim
 */

import { readdirSync, rmSync, statSync } from 'node:fs'
import { chmod, mkdir, mkdtemp, rm, writeFile } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { errorText, isPlainObject } from './util.js'

/**
 * Generated `sudo` shim. It exists only while an approved command runs and only
 * adds `-A`; forms that never authenticate are forwarded untouched. The askpass
 * helper travels in the shim's own environment instead of the Host's, so
 * concurrent installs cannot take the password source away from each other.
 *
 * Only `$1` is inspected, never the whole argv. The earlier `for arg do` loop
 * scanned every argument, so a wrapped program's own `-h` — `df -h`, `free -h`,
 * `dumpe2fs -h` — was mistaken for sudo's and `-A` was dropped. sudo then had no
 * askpass helper, PAM received no password, and because that surfaces as an
 * ordinary authentication failure it counted against `pam_faillock`: three such
 * calls reached the default `deny=3` and locked the account out of sudo (and, on
 * a `system-auth` that includes faillock, out of SSH too).
 *
 * `$1` is the only position where sudo's own option can sit, and it is the same
 * rule `analysis.js` applies when it decides a form needs no password. The
 * passthrough is still needed for the timestamp flags: sudo-rs refuses
 * `--reset-timestamp` together with `--askpass`, so a bare `sudo -k` inside a
 * compound command would fail if the shim added `-A` to it. That refusal only
 * applies when no command follows, which is why the passthrough also requires
 * `$#` to be 1 — `sudo -k ls` does authenticate, and does take `-A`.
 */
const SUDO_SHIM = `#!/bin/sh
if [ "$#" -eq 1 ]; then
  case "$1" in
    -k|-K|-V|-h|--reset-timestamp|--remove-timestamp|--version|--help)
      exec "@SUDO@" "$@" ;;
  esac
fi
SUDO_ASKPASS="@ASKPASS@" exec "@SUDO@" -A "$@"
`

/**
 * @param deps - plugin name, the approval scope, the Host PATH and the trusted
 *   sudo paths this deployment resolved.
 */
export function createShim(deps) {
  const { name, scope, basePath, realSudo, realSudoedit, audit } = deps

  /** Shim installs that still own a directory; cleaned on unload or exit. */
  const liveRuns = new Set()
  /**
   * How the shim is attached to one spawn. `execute-argv` wraps the executor
   * method every subclass calls; the resolve modes cover implementations that
   * do not expose that seam. `none` means no per-spawn hook exists, so an
   * approval is refused instead of falling back to the process environment.
   */
  let deliveryMode = 'none'

  /**
   * Put one PATH shim and askpass helper in a private directory.
   * @param secret - the validated password.
   * @returns the run record the scope carries.
   */
  async function materialize(secret) {
    const root = await mkdtemp(join(process.env.XDG_RUNTIME_DIR || tmpdir(), `${name}-`))
    const run = { root, delivery: deliveryMode, claimed: false }
    try {
      await chmod(root, 0o700)
      const bin = join(root, 'bin')
      await mkdir(bin, { mode: 0o700 })
      const passwordFile = join(root, 'askpass.txt')
      await writeFile(passwordFile, secret, { mode: 0o600 })
      await chmod(passwordFile, 0o600)
      const askpass = join(root, 'askpass.sh')
      await writeFile(askpass, `#!/bin/sh\nexec cat "${passwordFile}"\n`, { mode: 0o700 })
      await chmod(askpass, 0o700)
      const shim = (target) => SUDO_SHIM.replaceAll('@SUDO@', target).replaceAll('@ASKPASS@', askpass)
      await writeFile(join(bin, 'sudo'), shim(realSudo.path), { mode: 0o700 })
      await chmod(join(bin, 'sudo'), 0o700)
      if (realSudoedit !== undefined) {
        await writeFile(join(bin, 'sudoedit'), shim(realSudoedit.path), { mode: 0o700 })
        await chmod(join(bin, 'sudoedit'), 0o700)
      }
      run.bin = bin
      run.askpass = askpass
      liveRuns.add(run)
      return run
    } catch (error) {
      await dematerialize(run)
      throw error
    }
  }

  /** Delete one shim directory and forget it. */
  async function dematerialize(run) {
    if (run === undefined) return
    liveRuns.delete(run)
    if (run.root === undefined) return
    await rm(run.root, { recursive: true, force: true }).catch(() => {})
  }

  /** Synchronous last-resort cleanup for process exit and plugin unload. */
  function hardCleanup() {
    const runs = [...liveRuns]
    liveRuns.clear()
    for (const run of runs) {
      try {
        rmSync(run.root, { recursive: true, force: true })
      } catch {
        // ignore
      }
    }
  }

  /**
   * Delete shim directories a crashed Host left behind. They hold a plaintext
   * password, so a stale one must not survive the next start; the age guard
   * keeps a concurrently starting Host's fresh directory untouched.
   */
  function sweepStaleRuns() {
    const parent = process.env.XDG_RUNTIME_DIR || tmpdir()
    let entries
    try {
      entries = readdirSync(parent)
    } catch {
      return
    }
    for (const entry of entries) {
      if (!entry.startsWith(`${name}-`)) continue
      const target = join(parent, entry)
      try {
        const stat = statSync(target)
        if (!stat.isDirectory()) continue
        if (Date.now() - stat.mtimeMs < 60_000) continue
        rmSync(target, { recursive: true, force: true })
        audit({ event: 'stale-cleanup', path: target })
      } catch {
        // best effort
      }
    }
  }

  /**
   * Find the highest prototype in the service's chain that defines
   * `executeArgv`. Patching the base implementation catches subclasses that
   * call `super.executeArgv()`, including executors inside an isolated group
   * that never goes through the root service's `resolve`.
   */
  function executeArgvOwner(service) {
    let owner = service
    let found
    const seen = new Set()
    while (owner !== null && owner !== Object.prototype && !seen.has(owner)) {
      seen.add(owner)
      const descriptor = Object.getOwnPropertyDescriptor(owner, 'executeArgv')
      if (descriptor !== undefined && typeof descriptor.value === 'function') {
        found = { owner, descriptor }
      }
      owner = Object.getPrototypeOf(owner)
    }
    return found
  }

  /**
   * Wrap the executor's `executeArgv` method: the one per-spawn seam reached by
   * its subclasses. The wrapper adds the shim directory to `spec.env.PATH` for
   * exactly the first spawn of an authorized call and restores the original
   * method when the plugin unloads. A missing or invalid spec fails closed
   * instead of letting the approved command run without its shim.
   */
  function installExecuteArgvSeam(service) {
    const found = executeArgvOwner(service)
    if (found === undefined) throw new Error('no executeArgv on the executor prototype chain')
    const { owner, descriptor } = found
    if (descriptor.writable !== true) throw new Error('executeArgv is not writable')
    const original = descriptor.value
    const patched = function executeArgv(spec, ...args) {
      const run = scope.getStore()
      if (run === undefined || run.claimed === true) return original.call(this, spec, ...args)
      if (!isPlainObject(spec) || typeof run.bin !== 'string') {
        throw new Error('dsh-sudo-approve: approved execution has no usable password shim')
      }
      run.claimed = true
      const env = isPlainObject(spec.env) ? spec.env : {}
      const inherited = typeof env.PATH === 'string' ? env.PATH : basePath
      const path = typeof env.PATH === 'string' && env.PATH.split(':').includes(run.bin)
        ? env.PATH
        : `${run.bin}:${inherited}`
      return original.call(this, { ...spec, env: { ...env, PATH: path } }, ...args)
    }
    owner.executeArgv = patched
    if (owner.executeArgv !== patched) {
      owner.executeArgv = original
      throw new Error('executeArgv refused the write')
    }
    return () => {
      owner.executeArgv = original
    }
  }

  /**
   * Teach the shell service to deliver a shim to one spawn.
   *
   * Wrapping the executor's `executeArgv` reaches the instance actually running
   * the approved command even when the composition isolated its `shell` service
   * in a preset group. If that seam is missing, the shell service's `resolve`
   * is wrapped instead so older or custom executors keep working. When neither
   * is available the plugin stays inactive for delivery and the gate refuses
   * approvals: a process-wide `PATH` fallback would leak the shim to unrelated
   * commands. The approval travels in an AsyncLocalStorage store set by the
   * `tools/execute` hook and is consumed by one spawn.
   * @param ctx - the plugin context.
   */
  function installScoped(ctx) {
    ctx.effect(() => {
      let restore
      const child = ctx.inject(['shell'], (inner) => {
        restore?.()
        restore = undefined
        deliveryMode = 'none'
        const service = inner.get('shell')
        if (service === undefined) {
          audit({ event: 'shim-unavailable', reason: 'shell-missing' })
          return
        }

        let executeError
        try {
          const undo = installExecuteArgvSeam(service)
          restore = () => {
            undo()
            deliveryMode = 'none'
          }
          deliveryMode = 'execute-argv'
          audit({ event: 'shim-scope', mode: 'execute-argv' })
          return
        } catch (error) {
          executeError = error
        }

        if (typeof service.resolve !== 'function') {
          audit({
            event: 'shim-unavailable',
            reason: 'shell-not-wrappable',
            message: errorText(executeError),
            resolve: 'missing',
          })
          return
        }
        const original = service.resolve
        /** Counts calls that reached the wrapper; identity cannot be used, see below. */
        const hits = { count: 0 }
        const patched = function resolve(request) {
          hits.count += 1
          const spec = original.call(service, request)
          const run = scope.getStore()
          if (run === undefined || typeof run.bin !== 'string') return spec
          const inherited = isPlainObject(spec.env) && typeof spec.env.PATH === 'string' ? spec.env.PATH : basePath
          return {
            ...spec,
            env: { ...(isPlainObject(spec.env) ? spec.env : {}), PATH: `${run.bin}:${inherited}` },
          }
        }
        /**
         * Whether the write actually reaches callers. Cordis hands out a fresh
         * proxy for every method read (per-context shadowing), so comparing
         * `service.resolve` against `patched` always reports a mismatch even when
         * the assignment worked — the wrapper has to be observed instead. The
         * probe only builds a spec; nothing is spawned.
         */
        const reaches = () => {
          const before = hits.count
          try {
            service.resolve({ command: 'true', workdir: process.cwd() })
          } catch {
            return false
          }
          return hits.count > before
        }

        try {
          service.resolve = patched
          if (!reaches()) throw new Error('service instance refused the write')
          restore = () => {
            try {
              delete service.resolve
            } catch {
              service.resolve = original
            }
            deliveryMode = 'none'
          }
          deliveryMode = 'resolve-instance'
          audit({ event: 'shim-scope', mode: 'instance' })
          return
        } catch {
          // Fall through: patch the class method instead of the instance.
        }

        try {
          const proto = Object.getPrototypeOf(service)
          if (proto === null || typeof proto.resolve !== 'function') throw new Error('no writable resolve on the prototype')
          const previous = proto.resolve
          proto.resolve = patched
          if (!reaches()) {
            proto.resolve = previous
            throw new Error('prototype refused the write')
          }
          restore = () => {
            proto.resolve = previous
            deliveryMode = 'none'
          }
          deliveryMode = 'resolve-prototype'
          audit({ event: 'shim-scope', mode: 'prototype' })
        } catch (error) {
          audit({
            event: 'shim-unavailable',
            reason: 'shell-not-wrappable',
            message: errorText(error),
            executeArgv: errorText(executeError),
          })
        }
      })
      return () => {
        restore?.()
        child?.dispose?.()
      }
    }, `${name}: scoped shim`)
  }

  return {
    installScoped,
    materialize,
    dematerialize,
    hardCleanup,
    sweepStaleRuns,
    /** Whether a per-spawn delivery seam is installed. */
    isScoped: () => deliveryMode !== 'none',
  }
}
