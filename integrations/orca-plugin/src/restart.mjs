// Stop, resume and launch. Every launch is proven by a new sandbox or its terminal is closed.
import { homedir } from 'node:os'
import { posix, win32 } from 'node:path'
import { toGshellAgent, wrapperName } from './ids.mjs'
import { assertWrapperOverride, isWrapperOverride } from './overrides.mjs'

const quotePosix = (value) => `'${value.replaceAll("'", `'\\''`)}'`
function quoteWindows(value) {
  if (/["&|<>%^\r\n]/.test(value)) throw new Error('unsafe characters in Windows wrapper path')
  return `"${value}"`
}

export function processAlive(pid) {
  try {
    process.kill(pid, 0)
    return true
  } catch (error) {
    return error.code !== 'ESRCH'
  }
}

export function createRestarter({
  gshell,
  host,
  readOverrides,
  sleep,
  paneKeyForTerminal = () => null,
  isAlive = processAlive,
  home = homedir(),
  env = process.env,
  platform = process.platform,
  timing = () => ({ confirmMs: 45_000, exitMs: 15_000, stepMs: 1000, resumeTries: 5 })
}) {
  /** Without terminal.close a launch could not be undone, so none is made. */
  function assertCanClose() {
    if (!host.has('terminal.close')) throw new Error('This Orca cannot close terminals, so nothing is launched')
  }

  async function stopAndWait(id) {
    const { exitMs, stepMs } = await timing()
    const before = (await gshell.ps()).find((r) => r.id === id)
    if (!before) throw new Error(`${id} no longer exists`)
    await gshell.stop(id)
    for (let waited = 0; waited <= exitMs; waited += stepMs) {
      const now = (await gshell.ps()).find((r) => r.id === id)
      // On Windows, sandbox PIDs belong to WSL2 and cannot be probed on the host.
      const hostAlive = platform !== 'win32' && before.pid && isAlive(before.pid)
      if ((!now || now.status !== 'running') && !hostAlive) return
      await sleep(stepMs)
    }
    throw new Error(`${id} did not exit after stop`)
  }

  async function findNewSandbox({ before, agent, workspaceId, terminalId }) {
    const paneKey = paneKeyForTerminal(terminalId)
    const found = (await gshell.ps()).filter(
      (r) =>
        !before.has(r.id) &&
        r.status === 'running' &&
        r.pid !== null &&
        r.agent === toGshellAgent(agent) &&
        r.orca?.paneKey &&
        (r.orca.workspaceId === workspaceId || r.orca.worktreeId === workspaceId) &&
        (!paneKey || r.orca.paneKey === paneKey)
    )
    // Two candidates means the new one cannot be attributed to this terminal.
    return found.length === 1 ? found[0] : null
  }

  async function closeUnconfirmed(terminalId) {
    try {
      await host.call('terminal.close', { terminalId })
    } catch {
      const error = new Error(
        `DANGER: no sandbox appeared for terminal ${terminalId} and Orca refused to close it. ` +
          'It may be running an UNSANDBOXED agent. Close that terminal by hand now.'
      )
      error.unsafe = true
      throw error
    }
    throw new Error('No new sandbox appeared, so the new terminal was closed')
  }

  async function confirm(target) {
    const { confirmMs, stepMs } = await timing()
    for (let waited = 0; waited <= confirmMs; waited += stepMs) {
      // A failing gshell ps proves nothing; keep trying, then fail closed.
      const sandbox = await findNewSandbox(target).catch(() => null)
      if (sandbox) return { sandboxId: sandbox.id, terminalId: target.terminalId }
      await sleep(stepMs)
    }
    return closeUnconfirmed(target.terminalId)
  }

  async function resume({ agent, workspaceId, sessionId }) {
    assertCanClose()
    assertWrapperOverride(await readOverrides(), agent, platform)
    const { resumeTries, stepMs } = await timing()
    const before = new Set((await gshell.ps()).map((r) => r.id))
    for (let attempt = 1; attempt <= resumeTries; attempt++) {
      const result = await host.call('agent.resume', { workspaceId, agent, sessionId })
      // started:false names a terminal that already runs the session; it is not ours to close.
      if (result.started) {
        return confirm({ before, agent, workspaceId, terminalId: result.terminalId })
      }
      if (attempt < resumeTries) await sleep(stepMs)
    }
    throw new Error(`Orca says session ${sessionId} is already running; close its terminal and resume it`)
  }

  async function launchFresh({ agent, workspaceId }) {
    const before = new Set((await gshell.ps()).map((r) => r.id))
    let command
    if (platform === 'win32') {
      const overrides = await readOverrides().catch(() => null)
      const fallback = win32.join(
        env.LOCALAPPDATA || win32.join(home, 'AppData', 'Local'),
        'gwshell',
        'bin',
        wrapperName(agent, 'win32')
      )
      const target = isWrapperOverride(overrides, agent, 'win32') ? overrides[agent] : fallback
      command = quoteWindows(target)
    } else {
      command = quotePosix(posix.join(home, '.local', 'bin', wrapperName(agent, platform)))
    }
    const { terminalId } = await host.call('terminal.create', {
      workspaceId,
      title: `${agent} (sandboxed)`,
      command
    })
    return confirm({ before, agent, workspaceId, terminalId })
  }

  return {
    stopAndWait,
    resume,
    async restart(sandboxId, link) {
      // Everything that can be refused is checked before anything is stopped.
      if (!link?.linked || !link.sessionId) throw new Error('No Orca session to resume; only Stop is available')
      assertCanClose()
      assertWrapperOverride(await readOverrides(), link.agent, platform)
      await stopAndWait(sandboxId)
      try {
        return await resume(link)
      } catch (error) {
        error.message = `${sandboxId} was stopped; session ${link.sessionId} was not resumed. ${error.message}`
        throw error
      }
    },
    async startFresh(sandboxId, link) {
      if (!link?.linked) throw new Error('No Orca session linked; only Stop is available')
      assertCanClose()
      await stopAndWait(sandboxId)
      return launchFresh(link)
    }
  }
}
