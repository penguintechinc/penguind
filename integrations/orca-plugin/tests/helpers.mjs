// Stubs for gshell, systemctl and the Orca host. Nothing here touches the real ones.
import { createController } from '../src/worker.mjs'

export const WRAP = '/home/u/.local/bin/gshell-wrap-'
export const OVERRIDES = {
  claude: `${WRAP}claude`,
  codex: `${WRAP}codex`,
  antigravity: `${WRAP}agy`
}

export const sandbox = (n, extra = {}) => ({
  sandbox_id: `gs-${String(n).padStart(12, '0')}`,
  name: null,
  pid: 1000 + n,
  workdir: '/home/u/project',
  policy_path: '/home/u/.config/gshell/agent-policy.yaml',
  egress_uds: '/run/secret/egress.sock',
  egress_tcp: '127.0.0.1:9999',
  hmac_secret_redacted: 'abcd****',
  created_at_secs: 1,
  status: 'running',
  agent: 'claude',
  orca: { pane_key: `pane-${n}`, workspace_id: 'ws1', worktree_id: 'ws1', tab_id: 't' },
  ...extra
})

/**
 * @param options launches: whether resume/create produce a sandbox; closes: whether
 * terminal.close works; started: agent.resume's answer.
 */
export function fixture({
  sandboxes = [sandbox(1)],
  persistentSessions = [],
  agents,
  overrides = OVERRIDES,
  launches = true,
  closes = true,
  started = true,
  context = null,
  workspaces = [{ id: 'ws1', name: 'my-feature', branch: 'main', path: '/home/u/project', hostId: 'local' }]
} = {}) {
  const world = {
    sandboxes,
    log: [],
    storage: {},
    context,
    workspaces,
    unit: { active: true, pid: 50 },
    daemonPid: 50,
    next: 100
  }
  agents ??= [{ terminalId: 'term-1', agent: 'claude', state: 'done', sessionId: 'sess-1' }]

  const launch = (agent) => {
    const n = world.next++
    const terminalId = `term-${n}`
    if (launches) world.sandboxes.push(sandbox(n, { agent }))
    return terminalId
  }

  const host = {
    has: () => true,
    async call(method, params) {
      world.log.push([method, params])
      if (method === 'workspace.readContext') return world.context
      if (method === 'workspace.list') return { workspaces: world.workspaces }
      if (method === 'agents.list') return { agents }
      if (method === 'agent.resume') {
        if (!started) return { terminalId: 'term-existing', started: false }
        return { terminalId: launch(params.agent === 'antigravity' ? 'agy' : params.agent), started: true }
      }
      if (method === 'terminal.create') return { terminalId: launch(params.command.match(/gshell-wrap-(\w+)/)[1]) }
      if (method === 'terminal.close' && !closes) throw new Error('action_failed')
      return {}
    }
  }

  async function run(file, args) {
    world.log.push([file.split('/').pop(), ...args])
    if (file === 'systemctl') {
      const verb = args[1]
      if (verb === 'show') {
        return `LoadState=loaded\nActiveState=${world.unit.active ? 'active' : 'inactive'}\nMainPID=${world.unit.pid}\n`
      }
      world.unit = verb === 'stop' ? { active: false, pid: 0 } : { active: true, pid: 60 }
      if (verb !== 'stop') world.daemonPid = 60
      return ''
    }
    if (args[0] === 'ps') return JSON.stringify(world.sandboxes)
    if (args[0] === 'session' && args[1] === 'ls') return JSON.stringify(persistentSessions)
    if (args[0] === 'session' && args[1] === 'restart') return ''
    if (args[0] === 'stop') {
      Object.assign(world.sandboxes.find((s) => s.sandbox_id === args[1]), { status: 'stopped', pid: null })
      return ''
    }
    if (args[0] === 'clean') {
      const examined = world.sandboxes.length
      const kept = world.sandboxes.filter((s) => s.status === 'running')
      const cleaned = examined - kept.length
      world.sandboxes.splice(0, world.sandboxes.length, ...kept)
      return JSON.stringify({
        examined,
        cleaned,
        skipped: kept.length,
        stale_sessions_cleaned: 0
      })
    }
    if (args[0] === 'daemon' && args[1] === 'status') {
      return `gshelld running: pid=${world.daemonPid} version=0.1.0 active_sandboxes=1 exe=/x/gshelld socket=/run/secret/control.sock`
    }
    if (args[0] === 'daemon' && args[1] === 'reload') {
      return 'reloaded config_changed=false policies_reloaded=1 policies_failed=0'
    }
    return ''
  }

  const posts = []
  const orca = {
    host,
    storage: {
      get: async (k) => world.storage[k] ?? null,
      set: async (k, v) => void (world.storage[k] = structuredClone(v)),
      delete: async (k) => void delete world.storage[k]
    },
    settings: { get: async () => undefined },
    panels: { post: (event) => posts.push(event) },
    log: () => {}
  }
  const controller = createController(orca, {
    run,
    sleep: async () => {},
    readOverrides: async () => overrides,
    home: '/home/u',
    platform: 'linux',
    isAlive: () => false,
    timing: () => ({ confirmMs: 3, exitMs: 3, stepMs: 1, resumeTries: 2 })
  })

  const did = (name) => world.log.filter((e) => e[0] === name || e.slice(0, 2).join(' ') === name || e.slice(0, 3).join(' ') === name)
  async function perform(action, input) {
    controller.actions[action](input ?? {})
    await controller.idle()
    return (await controller.state()).lastResult
  }
  return { world, controller, did, perform, posts }
}

export const ID = sandbox(1).sandbox_id
