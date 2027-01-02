// Orca entry point: request handlers, one operation at a time, status bar and events.
import { homedir } from 'node:os'
import { posix, win32 } from 'node:path'
import { run as realRun } from './exec.mjs'
import { createGshell, isNativeChat } from './gshell.mjs'
import { assertSandboxId } from './ids.mjs'
import { isWrapperOverride, readOverrides as realReadOverrides, settingsDbPath } from './overrides.mjs'
import { createRestarter } from './restart.mjs'
import { createService } from './service.mjs'
import { isWorkspaceContext, learnLink, resolveSessions, resolveWorktreeTabs } from './sessions.mjs'

const STATUS_BAR_MS = 30_000
const LINKS = 'links'
const PENDING = 'pendingResume'
const wait = (ms) => new Promise((resolve) => setTimeout(resolve, ms))

export function createController(orca, deps = {}) {
  const run = deps.run ?? realRun
  const sleep = deps.sleep ?? wait
  const platform = deps.platform ?? process.platform
  const env = deps.env ?? process.env
  const home = deps.home ?? homedir()
  const readOverrides = deps.readOverrides ?? (() => realReadOverrides(settingsDbPath(env, platform, home)))

  const setting = async (key) => orca.settings.get(key).catch(() => undefined)
  async function binary() {
    const path = await setting('gshellPath')
    if (platform === 'win32') {
      if (
        typeof path === 'string' &&
        /^[A-Za-z]:\\[A-Za-z0-9 _@.+()\\-]+$/.test(path) &&
        path.split('\\').every((seg) => seg !== '..') &&
        ['gwshell.exe', 'gwshell'].includes(win32.basename(path).toLowerCase())
      ) {
        return path
      }
      return win32.join(env.LOCALAPPDATA || win32.join(home, 'AppData', 'Local'), 'gwshell', 'bin', 'gwshell.exe')
    }
    if (typeof path === 'string' && posix.isAbsolute(path) && posix.basename(path) === 'gshell') return path
    return posix.join(home, '.local', 'bin', 'gshell')
  }

  let links = {}
  const loaded = orca.storage.get(LINKS).then(
    (stored) => {
      if (stored && typeof stored === 'object') links = { ...stored, ...links }
    },
    () => orca.log('could not load saved terminal links')
  )

  const gshell = createGshell({ run, bin: binary })
  const service = createService({
    run,
    gshell,
    sleep,
    bin: binary,
    home,
    env,
    fileExists: deps.fileExists,
    platform
  })
  const restarter = createRestarter({
    gshell,
    host: orca.host,
    readOverrides,
    sleep,
    home,
    env,
    platform,
    isAlive: deps.isAlive,
    timing: deps.timing,
    paneKeyForTerminal: (terminalId) =>
      Object.keys(links).find((key) => links[key].terminalId === terminalId) ?? null
  })

  let busy = null
  let current = Promise.resolve()
  let lastResult = null
  let focusedContext = null

  async function readFocusedContext() {
    if (typeof orca.host.has === 'function' && !orca.host.has('workspace.readContext')) {
      return focusedContext
    }
    try {
      const raw = await orca.host.call('workspace.readContext')
      if (raw === null) {
        focusedContext = null
        return null
      }
      if (isWorkspaceContext(raw)) {
        focusedContext = raw
        return raw
      }
    } catch {
      // Fall back to the last context delivered by workspace.changed.
    }
    return focusedContext
  }

  async function readPersistentSessions() {
    if (typeof gshell.sessionLs !== 'function') return new Map()
    return gshell.sessionLs().catch(() => new Map())
  }

  async function snapshot() {
    await loaded
    const [records, context, persistentSessions] = await Promise.all([
      gshell.ps(),
      readFocusedContext(),
      readPersistentSessions()
    ])
    const needsOrca = records.some((r) => r.status === 'running' && r.orca && !isNativeChat(r))
    let workspaces = []
    const agentsByWorkspace = new Map()
    if (needsOrca || context?.workspaceId) {
      const wsRes = await orca.host.call('workspace.list').catch(() => null)
      workspaces = Array.isArray(wsRes?.workspaces) ? wsRes.workspaces : []
      const labels = new Set()
      if (needsOrca) {
        for (const r of records) {
          if (r.orca?.workspaceId) labels.add(r.orca.workspaceId)
          if (r.orca?.worktreeId) labels.add(r.orca.worktreeId)
        }
        for (const link of Object.values(links)) {
          if (link.workspaceId) labels.add(link.workspaceId)
        }
      }
      if (context?.workspaceId) labels.add(context.workspaceId)
      for (const w of workspaces.filter((w) => labels.has(w.id))) {
        const res = await orca.host.call('agents.list', { workspaceId: w.id }).catch(() => null)
        if (Array.isArray(res?.agents)) agentsByWorkspace.set(w.id, res.agents)
      }
    }
    const sessions = resolveSessions(records, { links, workspaces, agentsByWorkspace })
    return { records, workspaces, sessions, persistentSessions, agentsByWorkspace, context }
  }

  async function state() {
    const serviceState = await service
      .status()
      .catch((error) => ({ supported: true, installed: false, active: false, pid: null, version: null, error: error.message }))
    const base = {
      service: serviceState,
      busy,
      lastResult,
      pendingResume: (await orca.storage.get(PENDING)) ?? [],
      pollSeconds: Math.max(2, Number(await setting('pollSeconds')) || 5)
    }
    try {
      const { records, workspaces, sessions, persistentSessions, agentsByWorkspace, context } = await snapshot()
      const overrides = await readOverrides().catch(() => null)
      const currentWorktree = resolveWorktreeTabs({
        context,
        records,
        workspaces,
        agents: context?.workspaceId ? (agentsByWorkspace.get(context.workspaceId) ?? []) : [],
        sessions,
        persistentSessions,
        links,
        overrides,
        platform,
        isWrapperOverride
      })
      const rows = records.filter((r) => !isNativeChat(r)).map((r) => {
        const link = sessions.get(r.id)
        const linked = Boolean(link?.linked)
        const sessionKey = persistentSessions.get(r.id) ?? null
        return {
          id: r.id,
          agent: r.agent,
          name: workspaces.find((w) => w.id === link?.workspaceId)?.name ?? r.name ?? r.folder,
          status: r.status,
          createdAt: r.createdAt,
          gshellVersion: r.gshellVersion,
          outdated: r.outdated,
          outdatedReason: r.outdatedReason,
          features: r.features,
          linked,
          reason: link?.reason ?? null,
          sessionKey,
          canRestart:
            Boolean(sessionKey) ||
            (linked && Boolean(link.sessionId) && isWrapperOverride(overrides, link.agent, platform)),
          canStartFresh: linked
        }
      })
      const outdatedIds = rows
        .filter((r) => r.status === 'running' && r.outdated)
        .map((r) => r.id)
      const resumableOutdatedIds = rows
        .filter((r) => r.status === 'running' && r.outdated && r.canRestart)
        .map((r) => r.id)
      return {
        ...base,
        sandboxes: rows,
        currentWorktree,
        runningIds: records.filter((r) => r.status === 'running').map((r) => r.id),
        inactiveCount: records.filter((r) => r.status !== 'running').length,
        outdatedIds,
        resumableOutdatedIds,
        nativeChatRunning: records.filter((r) => isNativeChat(r) && r.status === 'running').length,
        error: null
      }
    } catch (error) {
      return {
        ...base,
        sandboxes: [],
        currentWorktree: null,
        runningIds: [],
        inactiveCount: 0,
        outdatedIds: [],
        resumableOutdatedIds: [],
        nativeChatRunning: 0,
        error: error.message
      }
    }
  }

  async function updateStatusBar() {
    try {
      const unit = await service.status().catch(() => ({ supported: true, active: false }))
      const records = await gshell.ps().catch(() => null)
      const count = records?.filter((r) => r.status === 'running').length
      const down = unit.supported ? !unit.active : records === null
      await orca.host.call('statusBar.update', {
        id: 'gvisor',
        text: `gVisor: ${count ?? '?'}`,
        tone: down ? 'warning' : 'neutral',
        tooltip: down ? 'gshelld service is down' : 'Running gVisor sandboxes'
      })
    } catch {
      orca.log('status bar update failed')
    }
  }

  async function notify(title, body) {
    await orca.host.call('notifications.show', { title, body }).catch(() => orca.log(`${title}: ${body}`))
  }

  /** Starts `work` in the background; the panel hears `state.changed` when it ends. */
  function operate(label, work) {
    if (busy) throw Object.assign(new Error(`Busy: ${busy}`), { code: 'conflict' })
    busy = label
    lastResult = null
    current = (async () => {
      try {
        const detail = await work()
        lastResult = { ok: detail?.ok ?? true, label, message: detail?.message ?? `${label}: done` }
      } catch (error) {
        lastResult = { ok: false, unsafe: Boolean(error.unsafe), label, message: error.message }
        orca.log(`${label}: ${error.message}`)
        await notify(error.unsafe ? 'UNSANDBOXED AGENT MAY BE RUNNING' : `gVisor: ${label} failed`, error.message)
      } finally {
        busy = null
        orca.panels.post('state.changed', {})
        await updateStatusBar()
      }
    })()
    orca.panels.post('state.changed', {})
    return { accepted: true }
  }

  async function linkFor(id) {
    return (await snapshot()).sessions.get(id)
  }

  /** The person confirmed a specific list; refuse if the running set changed since. */
  async function confirmedSnapshot(expected) {
    const snap = await snapshot()
    const running = snap.records.filter((r) => r.status === 'running')
    const same =
      Array.isArray(expected) &&
      expected.length === running.length &&
      running.every((r) => expected.includes(r.id))
    if (!same) throw new Error('The running sandboxes changed; review the list and confirm again')
    return { ...snap, running }
  }

  async function resumeSaved() {
    let pending = (await orca.storage.get(PENDING)) ?? []
    const lines = []
    let failed = 0
    for (const item of [...pending]) {
      try {
        // An interrupted run may have saved a sandbox it never got to stop.
        const still = (await gshell.ps()).some((r) => r.id === item.sandboxId && r.status === 'running')
        if (still) lines.push(`${item.sandboxId}: still running, left as it is`)
        else lines.push(`${item.sandboxId}: resumed as ${(await restarter.resume(item)).sandboxId}`)
        pending = pending.filter((p) => p.sandboxId !== item.sandboxId)
        await orca.storage.set(PENDING, pending)
      } catch (error) {
        // An unclosable terminal stops the whole run.
        if (error.unsafe) throw error
        failed++
        lines.push(`${item.sandboxId}: NOT resumed (session ${item.sessionId}): ${error.message}`)
      }
    }
    return { ok: failed === 0, message: lines.join('\n') || 'Nothing to resume' }
  }

  async function stopRunning(running) {
    for (const r of running.filter((r) => !isNativeChat(r))) await restarter.stopAndWait(r.id)
  }

  const actions = {
    'sandbox.stop': ({ id }) => {
      assertSandboxId(id)
      return operate(`Stop ${id}`, async () => {
        const record = (await gshell.ps()).find((r) => r.id === id)
        if (record && isNativeChat(record)) throw new Error('Native chat sandboxes are not managed here')
        await restarter.stopAndWait(id)
      })
    },
    'sandbox.recreate': ({ id }) => {
      assertSandboxId(id)
      return operate(`Recreate ${id}`, async () => {
        await restarter.stopAndWait(id)
        return { message: `Stopped ${id}; the next message or command will start a fresh sandbox` }
      })
    },
    'sandbox.restart': ({ id }) => {
      assertSandboxId(id)
      return operate(`Restart ${id}`, async () => {
        const persistentSessions = await readPersistentSessions()
        const sessionKey = persistentSessions.get(id) ?? null
        if (sessionKey && typeof gshell.sessionRestart === 'function') {
          await gshell.sessionRestart(sessionKey)
          return { message: `Restarted persistent session ${sessionKey} (${id})` }
        }
        const result = await restarter.restart(id, await linkFor(id))
        return { message: `${id} resumed as ${result.sandboxId}` }
      })
    },
    'sandbox.fresh': ({ id }) => {
      assertSandboxId(id)
      return operate(`Start fresh ${id}`, async () => {
        const result = await restarter.startFresh(id, await linkFor(id))
        return { message: `${id} replaced by ${result.sandboxId}` }
      })
    },
    clean: () =>
      operate('Clean up exited/stopped', async () => {
        const nowSecs = Date.now() / 1000
        if (
          (await gshell.ps()).some(
            (r) =>
              r.status === 'running' &&
              r.pid === null &&
              r.createdAt !== null &&
              nowSecs - r.createdAt < 60
          )
        ) {
          throw new Error('A sandbox is still starting; try again shortly')
        }
        const report = await gshell.clean()
        if (report && report.cleaned === 0 && report.staleSessionsCleaned === 0) {
          return { message: 'No exited or stopped sandboxes to clean.' }
        }
        if (report) {
          const stalePart =
            report.staleSessionsCleaned > 0
              ? ` and ${report.staleSessionsCleaned} stale session(s)`
              : ''
          return {
            message: `Removed ${report.cleaned} exited/stopped sandbox(es)${stalePart} (${report.skipped} active kept).`
          }
        }
        return { message: 'Cleaned up exited and stopped sandboxes.' }
      }),
    'service.start': () => operate('Start service', () => service.start()),
    'service.reload': () =>
      operate('Reload policy', async () => {
        const msg = String((await gshell.daemonReload()) ?? '').trim()
        return { message: msg || 'Policy reloaded live' }
      }),
    'service.stop': ({ expected }) =>
      operate('Stop service', async () => {
        const { running } = await confirmedSnapshot(expected)
        await stopRunning(running)
        await service.stop()
      }),
    'service.restart': ({ expected }) =>
      operate('Restart service', async () => {
        const { running, sessions } = await confirmedSnapshot(expected)
        const overrides = await readOverrides().catch(() => null)
        const resumable = []
        const skipped = []
        for (const r of running.filter((r) => !isNativeChat(r))) {
          const link = sessions.get(r.id)
          if (link?.linked && link.sessionId && isWrapperOverride(overrides, link.agent, platform)) {
            const { agent, workspaceId, sessionId } = link
            resumable.push({ sandboxId: r.id, agent, workspaceId, sessionId })
          } else skipped.push(`${r.id}: stopped, not resumable`)
        }
        // Keep entries from an interrupted run; saved before anything is stopped.
        const older = (await orca.storage.get(PENDING)) ?? []
        const ids = new Set(resumable.map((r) => r.sessionId))
        await orca.storage.set(PENDING, [...older.filter((o) => !ids.has(o.sessionId)), ...resumable])
        await stopRunning(running)
        await service.restart()
        const result = await resumeSaved()
        return { ok: result.ok, message: [result.message, ...skipped].join('\n') }
      }),
    'sandboxes.upgrade': ({ expected }) =>
      operate('Upgrade outdated sandboxes', async () => {
        const snap = await snapshot()
        const outdated = snap.records.filter(
          (r) => r.status === 'running' && !isNativeChat(r) && r.outdated
        )
        const same =
          Array.isArray(expected) &&
          expected.length === outdated.length &&
          outdated.every((r) => expected.includes(r.id))
        if (!same) throw new Error('The outdated sandboxes changed; review the list and confirm again')
        const overrides = await readOverrides().catch(() => null)
        const resumable = []
        const skipped = []
        for (const r of outdated) {
          const link = snap.sessions.get(r.id)
          if (link?.linked && link.sessionId && isWrapperOverride(overrides, link.agent, platform)) {
            const { agent, workspaceId, sessionId } = link
            resumable.push({ sandboxId: r.id, agent, workspaceId, sessionId })
          } else {
            skipped.push(`${r.id}: left running (not resumable in Orca)`)
          }
        }
        if (resumable.length === 0) {
          return { ok: true, message: skipped.join('\n') || 'No resumable outdated sandboxes to upgrade' }
        }
        const older = (await orca.storage.get(PENDING)) ?? []
        const ids = new Set(resumable.map((r) => r.sessionId))
        let pending = [...older.filter((o) => !ids.has(o.sessionId)), ...resumable]
        await orca.storage.set(PENDING, pending)
        const lines = []
        let failed = 0
        for (const item of resumable) {
          try {
            await restarter.stopAndWait(item.sandboxId)
            const resumed = await restarter.resume(item)
            lines.push(`${item.sandboxId}: upgraded to ${resumed.sandboxId}`)
            pending = pending.filter((p) => p.sandboxId !== item.sandboxId)
            await orca.storage.set(PENDING, pending)
          } catch (error) {
            if (error.unsafe) throw error
            failed++
            lines.push(`${item.sandboxId}: NOT resumed (session ${item.sessionId}): ${error.message}`)
          }
        }
        return { ok: failed === 0, message: [...lines, ...skipped].join('\n') }
      }),
    'resume.remaining': () =>
      operate('Resume remaining', async () => {
        await service.healthCheck()
        return resumeSaved()
      }),
    'resume.discard': () => operate('Discard resume list', () => orca.storage.delete(PENDING))
  }

  return {
    state,
    actions,
    updateStatusBar,
    async focus({ id }) {
      assertSandboxId(id)
      const link = await linkFor(id)
      if (!link?.linked) throw new Error('No Orca terminal linked')
      return orca.host.call('terminal.focus', { terminalId: link.terminalId })
    },
    async focusTerminal({ terminalId }) {
      if (typeof terminalId !== 'string' || terminalId.length === 0 || terminalId.length > 128) {
        throw new Error('Invalid terminal id')
      }
      return orca.host.call('terminal.focus', { terminalId })
    },
    setFocusedContext(ctx) {
      focusedContext = isWorkspaceContext(ctx) ? ctx : null
      orca.panels.post('state.changed', {})
    },
    async learn(event) {
      await loaded
      const next = learnLink(links, event)
      if (next === links) return
      const changed = JSON.stringify(next[event.paneKey]) !== JSON.stringify(links[event.paneKey])
      links = next
      if (changed) {
        await orca.storage.set(LINKS, links)
        orca.panels.post('state.changed', {})
      }
    },
    /** Palette stop and restart cannot show a list, so they run only when nothing is running. */
    async serviceCommand(name) {
      if (name !== 'start') {
        const running = (await gshell.ps().catch(() => [])).filter((r) => r.status === 'running')
        if (running.length > 0) {
          return `${running.length} sandbox(es) are running. Open the gVisor Sandboxes panel to confirm.`
        }
      }
      actions[`service.${name}`]({ expected: [] })
      await current
      return lastResult?.message
    },
    idle: () => current
  }
}

export default function activate(orca) {
  const controller = createController(orca)

  orca.panels.handle('state', () => controller.state())
  orca.panels.handle('sandbox.focus', (input) => controller.focus(input ?? {}))
  orca.panels.handle('terminal.focus', (input) => controller.focusTerminal(input ?? {}))
  for (const [name, action] of Object.entries(controller.actions)) {
    orca.panels.handle(name, (input) => action(input ?? {}))
  }

  orca.events.on('agent.status.changed', (event) => controller.learn(event))
  orca.events.on('workspace.changed', (event) => controller.setFocusedContext(event?.context ?? null))
  orca.commands.register('gvisor-sandboxes.refresh', async () => {
    await controller.updateStatusBar()
    orca.panels.post('state.changed', {})
    return 'Refreshed'
  })
  orca.commands.register('gvisor-sandboxes.reload-policy', async () => {
    controller.actions['service.reload']({})
    await controller.idle()
    return (await controller.state()).lastResult?.message
  })
  orca.commands.register('gvisor-sandboxes.upgrade-sandboxes', async () => {
    const st = await controller.state()
    if (st.outdatedIds.length === 0) return 'All running sandboxes are up to date.'
    return `${st.outdatedIds.length} outdated sandbox(es) running. Open the gVisor Sandboxes panel to review and upgrade.`
  })
  orca.commands.register('gvisor-sandboxes.clean', async () => {
    controller.actions.clean({})
    await controller.idle()
    return (await controller.state()).lastResult?.message
  })
  for (const name of ['start', 'stop', 'restart']) {
    orca.commands.register(`gvisor-sandboxes.service-${name}`, () => controller.serviceCommand(name))
  }

  void controller.updateStatusBar()
  const timer = setInterval(() => void controller.updateStatusBar(), STATUS_BAR_MS)
  timer.unref?.()
  stopTimer = () => clearInterval(timer)
}

let stopTimer = () => {}
export function deactivate() {
  stopTimer()
}
