// Executor delivery harness — issue #2: an isolated execution group's bash
// executor must receive the per-spawn PATH shim through the executor seam,
// while every other spawn and every failure path stays untouched or closed.
import { chmodSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { fileURLToPath } from 'node:url'
import { AsyncLocalStorage } from 'node:async_hooks'

const root = fileURLToPath(new URL('..', import.meta.url))

process.env.LANG = 'en_US.UTF-8'
delete process.env.LC_ALL
delete process.env.LC_MESSAGES
process.env.XDG_RUNTIME_DIR = mkdtempSync(join(tmpdir(), 'dsa-delivery-run-'))

const results = []
const check = (name, ok, extra = '') => {
  results.push({ name, ok })
  console.log(`${ok ? 'PASS' : 'FAIL'}  ${name}${extra === '' ? '' : `  [${extra}]`}`)
}

const { createShim } = await import(`${root}/lib/shim.js`)
const { createGate } = await import(`${root}/lib/gate.js`)
const { createSudoAuth } = await import(`${root}/lib/sudo-auth.js`)
const { messagesFor } = await import(`${root}/lib/messages.js`)

const messages = messagesFor('en')

/** Install a shim over a fake shell service and return its handles. */
function installWithShell(shell) {
  const audits = []
  const effects = []
  const scope = new AsyncLocalStorage()
  const shim = createShim({
    name: 'dsh-sudo-approve',
    scope,
    basePath: '/usr/bin:/bin',
    realSudo: { path: '/usr/bin/sudo' },
    realSudoedit: undefined,
    audit: (event) => audits.push(event),
  })
  const ctx = {
    effect: (fn) => {
      const dispose = fn()
      effects.push(typeof dispose === 'function' ? dispose : () => {})
      return dispose
    },
    inject: (_services, callback) => {
      callback({ get: (name) => (name === 'shell' ? shell : undefined) })
      return { dispose: () => {} }
    },
  }
  shim.installScoped(ctx)
  return {
    shim,
    scope,
    audits,
    dispose: () => {
      for (const fn of effects.splice(0)) fn()
    },
  }
}

/** The shape of the official local bash executor: subclasses reach executeArgv. */
class BaseShell {
  constructor() {
    this.calls = []
  }

  resolve(request) {
    return { command: request.command, workdir: '/tmp', timeoutMs: 1000 }
  }

  execute(spec) {
    return this.executeArgv(spec, ['bash', '-c', spec.command])
  }

  executeArgv(spec, argv) {
    const record = { spec, argv }
    this.calls.push(record)
    return record
  }
}

/** A mapped executor composed inside an isolated group: same class prototype. */
class IsolatedShell extends BaseShell {
  execute(spec) {
    return this.executeArgv(spec, ['isolated', spec.command])
  }
}

// --- A: executeArgv seam covers the isolated executor ----------------------
{
  const rootShell = new BaseShell()
  const isolated = new IsolatedShell()
  const original = BaseShell.prototype.executeArgv
  const { shim, scope, audits, dispose } = installWithShell(rootShell)

  check('A1 the executeArgv seam counts as scoped delivery', shim.isScoped() === true)
  check(
    'A2 the install audit names the executor seam',
    audits.some((event) => event.event === 'shim-scope' && event.mode === 'execute-argv'),
  )

  const spec = () => ({
    command: 'sudo id',
    workdir: '/tmp',
    timeoutMs: 1000,
    env: { PATH: '/usr/bin:/bin', KEEP: 'yes' },
  })
  const outside = isolated.execute(spec())
  check('A3 an unapproved spawn keeps its PATH', outside.spec.env.PATH === '/usr/bin:/bin', outside.spec.env.PATH)

  const run = await shim.materialize('hunter2')
  let first
  let second
  scope.run(run, () => {
    first = isolated.execute(spec())
    second = isolated.execute(spec())
  })
  check(
    'A4 the isolated executor receives this run’s shim',
    first.spec.env.PATH === `${run.bin}:/usr/bin:/bin`,
    first.spec.env.PATH,
  )
  check('A5 the existing environment is preserved', first.spec.env.KEEP === 'yes')
  check('A6 the run is claimed by its first spawn', run.claimed === true)
  check('A7 a second spawn in the same approval gets no shim', second.spec.env.PATH === '/usr/bin:/bin', second.spec.env.PATH)

  const run2 = await shim.materialize('hunter2')
  const resolved = rootShell.resolve({ command: 'sudo id' })
  let rootCall
  scope.run(run2, () => {
    rootCall = rootShell.execute(resolved)
  })
  check(
    'A8 the root executor is covered by the same seam',
    rootCall.spec.env.PATH === `${run2.bin}:/usr/bin:/bin`,
    rootCall.spec.env.PATH,
  )

  const run3 = await shim.materialize('hunter2')
  let rejected = false
  scope.run(run3, () => {
    try {
      isolated.executeArgv(null, [])
    } catch {
      rejected = true
    }
  })
  check('A9 an invalid spec fails closed without consuming the claim', rejected && run3.claimed === false)
  let recovered
  scope.run(run3, () => {
    recovered = isolated.execute({ command: 'sudo id', workdir: '/tmp', timeoutMs: 1000 })
  })
  check(
    'A10 a valid spawn after the rejected one still gets the shim',
    recovered.spec.env.PATH === `${run3.bin}:/usr/bin:/bin`,
    recovered.spec.env.PATH,
  )

  const concurrentA = new IsolatedShell()
  const concurrentB = new IsolatedShell()
  const runA = await shim.materialize('hunter2')
  const runB = await shim.materialize('hunter2')
  let resultA
  let resultB
  await Promise.all([
    scope.run(runA, async () => {
      await new Promise((resolve) => setImmediate(resolve))
      resultA = concurrentA.execute(spec())
    }),
    scope.run(runB, async () => {
      await new Promise((resolve) => setImmediate(resolve))
      resultB = concurrentB.execute(spec())
    }),
  ])
  check(
    'A11 concurrent approvals keep their own shim',
    resultA.spec.env.PATH === `${runA.bin}:/usr/bin:/bin` && resultB.spec.env.PATH === `${runB.bin}:/usr/bin:/bin`,
  )

  await shim.dematerialize(runA)
  await shim.dematerialize(runB)
  await shim.dematerialize(run)
  await shim.dematerialize(run2)
  await shim.dematerialize(run3)
  dispose()
  check('A12 unloading restores the executor method', BaseShell.prototype.executeArgv === original)
  check('A13 no delivery seam remains after unload', shim.isScoped() === false)
  const run4 = await shim.materialize('hunter2')
  let afterUnload
  scope.run(run4, () => {
    afterUnload = isolated.execute({ command: 'sudo id', workdir: '/tmp', timeoutMs: 1000, env: { PATH: '/usr/bin:/bin' } })
  })
  check('A14 the restored executor ignores the store', afterUnload.spec.env.PATH === '/usr/bin:/bin' && run4.claimed === false)
  await shim.dematerialize(run4)
}

// --- B: the resolve fallback still works without executeArgv ---------------
{
  const service = {
    resolve(request) {
      return { command: request.command, workdir: '/tmp', timeoutMs: 1000, env: { PATH: '/usr/bin:/bin' } }
    },
  }
  const { shim, scope, audits, dispose } = installWithShell(service)
  check('B1 the resolve fallback is installed when executeArgv is absent', shim.isScoped() === true)
  check(
    'B2 the fallback keeps its legacy instance audit',
    audits.some((event) => event.event === 'shim-scope' && event.mode === 'instance'),
  )
  const run = await shim.materialize('hunter2')
  const outside = service.resolve({ command: 'sudo id' })
  const inside = scope.run(run, () => service.resolve({ command: 'sudo id' }))
  check('B3 an unapproved resolve is unchanged', outside.env.PATH === '/usr/bin:/bin', outside.env.PATH)
  check('B4 an approved resolve carries the shim', inside.env.PATH === `${run.bin}:/usr/bin:/bin`, inside.env.PATH)
  await shim.dematerialize(run)
  dispose()
}

// --- C: no seam means no delivery, no global PATH, and gate refusal --------
{
  const before = process.env.PATH
  const { shim, audits, dispose } = installWithShell({})
  check('C1 a service with no hooks leaves delivery unscoped', shim.isScoped() === false)
  check(
    'C2 no process-wide PATH fallback is installed or audited',
    process.env.PATH === before &&
      audits.some((event) => event.event === 'shim-unavailable') &&
      !audits.some((event) => event.event === 'shim-global'),
  )
  const run = await shim.materialize('hunter2')
  check('C3 materialize no longer mutates the Host PATH', process.env.PATH === before)
  await shim.dematerialize(run)
  dispose()
}
{
  const audits = []
  const gate = createGate({
    ctx: {},
    config: () => ({ enabled: true, toolNames: new Set(['bash']) }),
    audit: (event) => audits.push(event),
    remembered: new Map(),
    ptc: undefined,
    surfaceOf: () => ({ mode: 'browser' }),
    nativeDialog: undefined,
    messages,
    delivery: () => false,
  })
  const exec = (command, callId) => ({
    name: 'bash',
    callId,
    arguments: { command },
    agent: { id: 'session-x', session: { cwd: '/tmp' } },
  })
  const verdict = await gate.check(exec('sudo id', 'call-c1'))
  check('C4 the gate refuses before asking for a password', verdict?.kind === 'deny' && verdict.reason === messages.shimUnavailable)
  check(
    'C5 the refusal is audited as shim-unavailable',
    audits.some((event) => event.event === 'denied' && event.reason === 'shim-unavailable'),
  )
  const plain = await gate.check(exec('echo hello', 'call-c2'))
  check('C6 non-sudo commands are still untouched', plain === undefined)
  const asyncGate = createGate({
    ctx: {},
    config: () => ({ enabled: true, toolNames: new Set(['bash']) }),
    audit: () => {},
    remembered: new Map(),
    ptc: undefined,
    surfaceOf: () => ({ mode: 'browser' }),
    nativeDialog: undefined,
    messages,
    delivery: () => Promise.resolve(false),
  })
  const asyncVerdict = await asyncGate.check(exec('sudo id', 'call-c3'))
  check(
    'C7 an asynchronous delivery probe is awaited before refusing',
    asyncVerdict?.kind === 'deny' && asyncVerdict.reason === messages.shimUnavailable,
  )
}

// --- D: the dispatch fails closed on creation and delivery failures --------
{
  const fakeDir = mkdtempSync(join(tmpdir(), 'dsa-delivery-auth-'))
  const fakeSudo = join(fakeDir, 'sudo')
  writeFileSync(fakeSudo, '#!/bin/sh\nexit 0\n')
  chmodSync(fakeSudo, 0o755)

  const authWith = (shim) => {
    const audits = []
    const auth = createSudoAuth({
      realSudo: { path: fakeSudo },
      basePath: '/usr/bin:/bin',
      scope: new AsyncLocalStorage(),
      config: () => ({ credential: 'askpass' }),
      audit: (event) => audits.push(event),
      shim,
      lockout: undefined,
      messages,
    })
    return { auth, audits }
  }
  const exec = { callId: 'delivery-call' }

  {
    const calls = { materialize: 0, next: 0 }
    const { auth, audits } = authWith({
      isScoped: () => false,
      materialize: async () => {
        calls.materialize += 1
        return {}
      },
      dematerialize: async () => {},
    })
    let error
    try {
      await auth.dispatchWithSecret(exec, 'secret', async () => {
        calls.next += 1
        return 'dispatched'
      })
    } catch (caught) {
      error = caught
    }
    check(
      'D1 dispatch refuses before materialize or next when unscoped',
      error?.message === messages.shimUnavailable && calls.materialize === 0 && calls.next === 0,
      error?.message,
    )
    check('D2 the dispatch refusal is audited', audits.some((event) => event.event === 'denied' && event.reason === 'shim-unavailable'))
  }

  {
    let nextCalled = false
    const { auth, audits } = authWith({
      isScoped: () => true,
      materialize: async () => {
        throw new Error('disk full')
      },
      dematerialize: async () => {},
    })
    let error
    try {
      await auth.dispatchWithSecret(exec, 'secret', async () => {
        nextCalled = true
        return 'dispatched'
      })
    } catch (caught) {
      error = caught
    }
    check(
      'D3 a materialize failure refuses instead of running the command',
      error?.message === messages.shimFailed('disk full') && nextCalled === false,
      error?.message,
    )
    check('D4 the creation failure is audited', audits.some((event) => event.event === 'shim-error' && event.message === 'disk full'))
  }

  {
    let nextCalled = false
    let dematerialized = 0
    const run = { root: '/nonexistent', bin: '/tmp/shim/bin', delivery: 'none', claimed: false }
    const { auth, audits } = authWith({
      isScoped: () => true,
      materialize: async () => run,
      dematerialize: async () => {
        dematerialized += 1
      },
    })
    let error
    try {
      await auth.dispatchWithSecret(exec, 'secret', async () => {
        nextCalled = true
        return 'dispatched'
      })
    } catch (caught) {
      error = caught
    }
    check(
      'D14 a delivery seam that vanished before materialize refuses the run',
      error?.message === messages.shimUnavailable && nextCalled === false && dematerialized === 1,
      error?.message,
    )
    check(
      'D15 the vanished delivery is audited as shim-unavailable',
      audits.some((event) => event.event === 'denied' && event.reason === 'shim-unavailable'),
    )
  }

  {
    let dematerialized = 0
    const run = { root: '/nonexistent', bin: '/tmp/shim/bin', delivery: 'execute-argv', claimed: false }
    const { auth, audits } = authWith({
      isScoped: () => true,
      materialize: async () => run,
      dematerialize: async () => {
        dematerialized += 1
      },
    })
    let error
    try {
      await auth.dispatchWithSecret(exec, 'secret', async () => 'dispatched')
    } catch (caught) {
      error = caught
    }
    check('D5 execute-argv with no claiming spawn reports failure', error?.message === messages.shimUndelivered, error?.message)
    check(
      'D6 the undelivered run is audited and cleaned up',
      dematerialized === 1 &&
        audits.some((event) => event.event === 'shim-undelivered') &&
        audits.some((event) => event.event === 'finished'),
    )
  }

  {
    const run = { root: '/nonexistent', bin: '/tmp/shim/bin', delivery: 'resolve-instance', claimed: false }
    const { auth, audits } = authWith({
      isScoped: () => true,
      materialize: async () => run,
      dematerialize: async () => {},
    })
    const result = await auth.dispatchWithSecret(exec, 'secret', async () => 'dispatched')
    check('D7 the resolve fallback is not held to the unclaimable spawn flag', result === 'dispatched')
    check('D8 no false undelivered audit appears for the fallback', !audits.some((event) => event.event === 'shim-undelivered'))
  }

  {
    const run = { root: '/nonexistent', bin: '/tmp/shim/bin', delivery: 'execute-argv', claimed: false }
    const { auth, audits } = authWith({
      isScoped: () => true,
      materialize: async () => run,
      dematerialize: async () => {},
    })
    const toolError = { isError: true, content: 'tool failed before spawning' }
    const result = await auth.dispatchWithSecret(exec, 'secret', async () => toolError)
    check('D9 a tool failure without a spawn keeps its original error', result === toolError)
    check(
      'D10 the undelivered spawn is still audited as a tool error',
      audits.some((event) => event.event === 'shim-undelivered' && event.toolError === true),
    )
  }

  {
    const run = { root: '/nonexistent', bin: '/tmp/shim/bin', delivery: 'execute-argv', claimed: true }
    const { auth, audits } = authWith({
      isScoped: () => true,
      materialize: async () => run,
      dematerialize: async () => {},
    })
    const result = await auth.dispatchWithSecret(exec, 'secret', async () => 'dispatched')
    check('D11 a claimed run returns the command result', result === 'dispatched')
    check(
      'D12 the delivery mode is recorded on execute',
      audits.some((event) => event.event === 'execute' && event.delivery === 'execute-argv'),
    )
    check('D13 no undelivered audit appears for a claimed run', !audits.some((event) => event.event === 'shim-undelivered'))
  }

  rmSync(fakeDir, { recursive: true, force: true })
}

rmSync(process.env.XDG_RUNTIME_DIR, { recursive: true, force: true })

const failed = results.filter((result) => !result.ok)
console.log(`\n${results.length - failed.length}/${results.length} checks matched`)
if (failed.length > 0) process.exitCode = 1
