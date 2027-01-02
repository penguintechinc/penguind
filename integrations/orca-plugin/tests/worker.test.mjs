import assert from 'node:assert/strict'
import { test } from 'node:test'
import { createController } from '../src/worker.mjs'
import {
  DEFAULT_LAUNCHD_LABEL,
  DEFAULT_UNIT,
  LAUNCHD_LABEL,
  LEGACY_LAUNCHD_LABEL,
  LEGACY_UNIT,
  UNIT,
  createService,
  launchdPlistPath
} from '../src/service.mjs'
import { fixture, sandbox, ID, OVERRIDES } from './helpers.mjs'

test('restart stops, resumes and confirms the new sandbox', async () => {
  const f = fixture()
  const result = await f.perform('sandbox.restart', { id: ID })
  assert.ok(result.ok, result.message)
  assert.match(result.message, /resumed as gs-000000000100/)
  assert.equal(f.did('agent.resume')[0][1].sessionId, 'sess-1')
  assert.equal(f.did('terminal.close').length, 0)
})

test('nothing is stopped when the override is missing or the session is ambiguous', async () => {
  const two = [1, 2].map((n) => ({ terminalId: `term-${n}`, agent: 'claude', sessionId: `s${n}` }))
  for (const options of [{ overrides: {} }, { agents: two }]) {
    const f = fixture(options)
    assert.equal((await f.perform('sandbox.restart', { id: ID })).ok, false)
    assert.equal(f.did('gshell stop').length, 0)
  }
})

test('a resume with no new sandbox closes that terminal', async () => {
  const f = fixture({ launches: false })
  const result = await f.perform('sandbox.restart', { id: ID })
  assert.equal(result.ok, false)
  assert.equal(result.unsafe, false)
  assert.match(result.message, /closed/)
  assert.deepEqual(f.did('terminal.close')[0][1], { terminalId: 'term-100' })
})

test('a terminal that cannot be closed is reported loudly', async () => {
  const f = fixture({ launches: false, closes: false })
  const result = await f.perform('sandbox.restart', { id: ID })
  assert.equal(result.unsafe, true)
  assert.match(result.message, /UNSANDBOXED/)
  assert.equal(f.did('notifications.show')[0][1].title, 'UNSANDBOXED AGENT MAY BE RUNNING')
})

test('a session already running is never closed', async () => {
  const f = fixture({ started: false })
  assert.equal((await f.perform('sandbox.restart', { id: ID })).ok, false)
  assert.equal(f.did('agent.resume').length, 2)
  assert.equal(f.did('terminal.close').length, 0)
})

test('start fresh runs the quoted wrapper and fails closed', async () => {
  const ok = fixture({ sandboxes: [sandbox(1, { agent: 'agy' })], agents: [{ terminalId: 'term-1', agent: 'antigravity' }] })
  assert.ok((await ok.perform('sandbox.fresh', { id: ID })).ok)
  assert.equal(ok.did('terminal.create')[0][1].command, "'/home/u/.local/bin/gshell-wrap-agy'")
  const bad = fixture({ launches: false })
  assert.equal((await bad.perform('sandbox.fresh', { id: ID })).ok, false)
  assert.equal(bad.did('terminal.close').length, 1)
})

test('one operation at a time, and bad ids are refused', async () => {
  const f = fixture()
  assert.throws(() => f.controller.actions['sandbox.stop']({ id: '--all' }))
  f.controller.actions['sandbox.stop']({ id: ID })
  assert.throws(() => f.controller.actions.clean(), /Busy/)
  await f.controller.idle()
})

test('state has rows without secrets or socket paths', async () => {
  const chat = sandbox(2, { orca: { pane_key: null } })
  const state = await fixture({ sandboxes: [sandbox(1), chat] }).controller.state()
  assert.equal(state.sandboxes.length, 1)
  assert.equal(state.nativeChatRunning, 1)
  assert.ok(state.sandboxes[0].canRestart)
  assert.ok(!/sock|hmac|abcd/.test(JSON.stringify(state)))
})

test('service restart needs the confirmed list', async () => {
  const f = fixture()
  assert.equal((await f.perform('service.restart', { expected: [] })).ok, false)
  assert.equal(f.did('gshell stop').length, 0)
  assert.equal(f.did('systemctl --user restart').length, 0)
})

test('service restart stops, restarts, then resumes', async () => {
  const f = fixture()
  const result = await f.perform('service.restart', { expected: [ID] })
  assert.ok(result.ok, result.message)
  assert.deepEqual(f.world.storage.pendingResume, [])
  const order = f.world.log.map((e) => e.join(' ')).join('\n')
  assert.ok(order.indexOf(`gshell stop ${ID}`) < order.indexOf('--user restart'))
  assert.ok(order.indexOf('--user restart') < order.indexOf('agent.resume'))
})

test('a partial failure keeps the session for Resume remaining', async () => {
  const sandboxes = [sandbox(1), sandbox(2, { agent: 'codex' }), sandbox(3, { orca: null })]
  const agents = [
    { terminalId: 'term-1', agent: 'claude', sessionId: 's1' },
    { terminalId: 'term-2', agent: 'codex', sessionId: 's2' }
  ]
  const options = { sandboxes, agents, overrides: { ...OVERRIDES } }
  const f = fixture(options)
  const ids = sandboxes.map((s) => s.sandbox_id)
  // The override disappears after the list is built, so only codex fails to resume.
  let reads = 0
  Object.defineProperty(options.overrides, 'codex', {
    get: () => (reads++ === 0 ? OVERRIDES.codex : undefined)
  })
  const result = await f.perform('service.restart', { expected: ids })
  assert.equal(result.ok, false)
  assert.match(result.message, /NOT resumed \(session s2\)/)
  assert.match(result.message, /000000000003: stopped, not resumable/)
  assert.deepEqual(f.world.storage.pendingResume.map((p) => p.sessionId), ['s2'])
})

test('service stop stops sandboxes but leaves native chat', async () => {
  const chat = sandbox(2, { orca: { pane_key: null } })
  const f = fixture({ sandboxes: [sandbox(1), chat] })
  assert.ok((await f.perform('service.stop', { expected: [ID, chat.sandbox_id] })).ok)
  assert.deepEqual(f.did('gshell stop').map((e) => e[2]), [ID])
  assert.equal(f.did('systemctl --user stop').length, 1)
})

test('start retires an unsupervised daemon and checks the unit PID', async () => {
  const f = fixture()
  f.world.unit = { active: false, pid: 0 }
  assert.ok((await f.perform('service.start')).ok)
  assert.equal(f.did('gshell daemon').filter((e) => e[2] === 'stop').length, 1)
})

test('palette stop does not run while sandboxes are running', async () => {
  const f = fixture()
  assert.match(await f.controller.serviceCommand('stop'), /confirm/)
  assert.equal(f.did('systemctl --user stop').length, 0)
})

test('Resume remaining does not resume a sandbox that is still running', async () => {
  const f = fixture()
  f.world.storage.pendingResume = [{ sandboxId: ID, agent: 'claude', workspaceId: 'ws1', sessionId: 's' }]
  assert.ok((await f.perform('resume.remaining')).ok)
  assert.equal(f.did('agent.resume').length, 0)
})

test('windows controller uses gwshell.exe, quotes .cmd wrapper, skips host isAlive, and manages WSL service', async () => {
  const calls = []
  const winWrap = 'C:\\Users\\Alice\\AppData\\Local\\gwshell\\bin\\gwshell-wrap-claude.cmd'
  const sandboxes = [sandbox(1, { workdir: 'C:\\Users\\Alice\\proj' })]
  let aliveChecks = 0
  let svcActive = true
  let svcPid = 55
  const storage = {}
  const host = {
    has: () => true,
    async call(method, params) {
      calls.push([method, params])
      if (method === 'workspace.list') return { workspaces: [{ id: 'ws1', name: 'win-proj', hostId: 'local' }] }
      if (method === 'agents.list') return { agents: [{ terminalId: 'term-1', agent: 'claude', sessionId: 's-win' }] }
      if (method === 'terminal.create') {
        sandboxes.push(sandbox(100, { agent: 'claude', workdir: 'C:\\Users\\Alice\\proj' }))
        return { terminalId: 'term-100' }
      }
      return {}
    }
  }
  async function run(file, args) {
    calls.push([file, ...args])
    if (args[0] === 'ps') return JSON.stringify(sandboxes)
    if (args[0] === 'stop') {
      const target = sandboxes.find((s) => s.sandbox_id === args[1])
      if (target) Object.assign(target, { status: 'stopped', pid: null })
      return ''
    }
    if (args[0] === 'service' && args[1] === 'show') {
      return `LoadState=loaded\nActiveState=${svcActive ? 'active' : 'inactive'}\nMainPID=${svcPid}\n`
    }
    if (args[0] === 'service') {
      svcActive = args[1] !== 'stop'
      svcPid = svcActive ? 77 : 0
      return ''
    }
    if (args[0] === 'daemon' && args[1] === 'status') {
      return `gshelld running: pid=${svcPid} version=0.1.0 active_sandboxes=0`
    }
    return ''
  }
  const orca = {
    host,
    storage: {
      get: async (k) => storage[k] ?? null,
      set: async (k, v) => void (storage[k] = structuredClone(v)),
      delete: async (k) => void delete storage[k]
    },
    settings: { get: async () => undefined },
    panels: { post: () => {} },
    log: () => {}
  }
  const ctrl = createController(orca, {
    run,
    sleep: async () => {},
    readOverrides: async () => ({ claude: winWrap }),
    home: 'C:\\Users\\Alice',
    env: { LOCALAPPDATA: 'C:\\Users\\Alice\\AppData\\Local', APPDATA: 'C:\\Users\\Alice\\AppData\\Roaming' },
    platform: 'win32',
    isAlive: () => {
      aliveChecks++
      return true
    },
    timing: () => ({ confirmMs: 3, exitMs: 3, stepMs: 1, resumeTries: 2 })
  })
  const st = await ctrl.state()
  assert.equal(st.service.supported, true)
  assert.equal(st.service.active, true)
  assert.equal(st.sandboxes[0].canRestart, true)
  assert.equal(st.sandboxes[0].name, 'win-proj')
  assert.ok(calls.some((c) => c[0].endsWith('\\gwshell.exe') && c[1] === 'service' && c[2] === 'show'))

  ctrl.actions['sandbox.fresh']({ id: ID })
  await ctrl.idle()
  assert.equal(aliveChecks, 0)
  const createCall = calls.find((c) => c[0] === 'terminal.create')
  assert.equal(createCall[1].command, `"${winWrap}"`)

  ctrl.actions['service.restart']({ expected: [] })
  await ctrl.idle()
  svcActive = false
  ctrl.actions['service.stop']({ expected: [sandboxes[1].sandbox_id] })
  await ctrl.idle()
  assert.ok(calls.some((c) => c[1] === 'service' && c[2] === 'stop'))
})

test('service exports default and legacy unit/label constants', () => {
  assert.equal(DEFAULT_UNIT, 'penguind-user.service')
  assert.equal(UNIT, DEFAULT_UNIT)
  assert.equal(LEGACY_UNIT, 'penguintech-gshelld.service')
  assert.equal(DEFAULT_LAUNCHD_LABEL, 'io.penguintech.penguind')
  assert.equal(LAUNCHD_LABEL, DEFAULT_LAUNCHD_LABEL)
  assert.equal(LEGACY_LAUNCHD_LABEL, 'io.penguintech.gshelld')
  assert.equal(
    launchdPlistPath('/Users/alice', {}),
    '/Users/alice/Library/LaunchAgents/io.penguintech.penguind.plist'
  )
  assert.equal(
    launchdPlistPath('/Users/alice', {}, LEGACY_LAUNCHD_LABEL),
    '/Users/alice/Library/LaunchAgents/io.penguintech.gshelld.plist'
  )
})

test('linux service uses penguind-user.service when loaded and skips legacy unit', async () => {
  const calls = []
  let active = false
  let pid = 0
  const gshell = {
    daemonStatus: async () => (active ? { running: true, pid, version: '1.0.0' } : { running: false }),
    daemonStop: async () => {}
  }
  const run = async (file, args) => {
    calls.push([file, ...args])
    if (file === 'systemctl' && args[1] === 'show') {
      const target = args[4]
      assert.equal(target, DEFAULT_UNIT)
      return `LoadState=loaded\nActiveState=${active ? 'active' : 'inactive'}\nMainPID=${pid}\n`
    }
    if (file === 'systemctl' && args[1] === 'start') {
      assert.equal(args[2], DEFAULT_UNIT)
      active = true
      pid = 42
    }
    if (file === 'systemctl' && args[1] === 'restart') {
      assert.equal(args[2], DEFAULT_UNIT)
      active = true
      pid = 43
    }
    if (file === 'systemctl' && args[1] === 'stop') {
      assert.equal(args[2], DEFAULT_UNIT)
      active = false
      pid = 0
    }
    return ''
  }
  const svc = createService({ run, gshell, sleep: async () => {}, platform: 'linux', attempts: 2 })
  await svc.start()
  const st = await svc.status()
  assert.equal(st.unit, DEFAULT_UNIT)
  assert.equal(st.active, true)
  assert.equal(st.pid, 42)
  assert.equal(st.version, '1.0.0')
  await svc.restart()
  assert.equal((await svc.status()).pid, 43)
  await svc.stop()
  assert.equal((await svc.status()).active, false)
  assert.ok(!calls.some((c) => c.includes(LEGACY_UNIT)))
})

test('linux service falls back to legacy penguintech-gshelld.service when primary is not loaded', async () => {
  const calls = []
  let active = false
  let pid = 0
  const gshell = {
    daemonStatus: async () => (active ? { running: true, pid, version: '0.9.0' } : { running: false }),
    daemonStop: async () => {
      calls.push(['daemon.stop'])
    }
  }
  const run = async (file, args) => {
    calls.push([file, ...args])
    if (file === 'systemctl' && args[1] === 'show') {
      const target = args[4]
      if (target === DEFAULT_UNIT) return 'LoadState=not-found\nActiveState=inactive\nMainPID=0\n'
      return `LoadState=loaded\nActiveState=${active ? 'active' : 'inactive'}\nMainPID=${pid}\n`
    }
    if (file === 'systemctl' && (args[1] === 'start' || args[1] === 'restart')) {
      active = true
      pid = 99
    }
    if (file === 'systemctl' && args[1] === 'stop') {
      active = false
      pid = 0
    }
    return ''
  }
  const svc = createService({ run, gshell, sleep: async () => {}, platform: 'linux', attempts: 2 })
  await svc.start()
  const st = await svc.status()
  assert.equal(st.unit, LEGACY_UNIT)
  assert.equal(st.installed, true)
  assert.equal(st.active, true)
  assert.equal(st.pid, 99)
  assert.ok(calls.some((c) => c[0] === 'systemctl' && c[2] === 'start' && c[3] === LEGACY_UNIT))
  await svc.restart()
  assert.ok(calls.some((c) => c[0] === 'systemctl' && c[2] === 'restart' && c[3] === LEGACY_UNIT))
  await svc.stop()
  assert.ok(calls.some((c) => c[0] === 'systemctl' && c[2] === 'stop' && c[3] === LEGACY_UNIT))

  // Health check failure names the resolved legacy unit.
  active = true
  pid = 100
  const badSvc = createService({
    run,
    gshell: { daemonStatus: async () => ({ running: true, pid: 999 }) },
    sleep: async () => {},
    platform: 'linux',
    attempts: 1
  })
  await assert.rejects(() => badSvc.healthCheck(), new RegExp(LEGACY_UNIT.replaceAll('.', '\\.')))
})

test('linux service reports default unit when neither primary nor legacy is installed', async () => {
  const run = async () => 'LoadState=not-found\nActiveState=inactive\nMainPID=0\n'
  const svc = createService({
    run,
    gshell: { daemonStatus: async () => ({ running: false }) },
    sleep: async () => {},
    platform: 'linux',
    attempts: 1
  })
  const st = await svc.status()
  assert.equal(st.installed, false)
  assert.equal(st.unit, DEFAULT_UNIT)
  await assert.rejects(() => svc.start(), /penguind-user\.service is not installed/)
})

test('macos launchd service uses io.penguintech.penguind primary plist, retires unsupervised daemon, restarts, and checks PID', async () => {
  const calls = []
  let loadedPid = null
  let daemonRunning = true
  let daemonPid = 22
  const primaryPlist = '/Users/alice/Library/LaunchAgents/io.penguintech.penguind.plist'
  const gshell = {
    daemonStatus: async () => (daemonRunning ? { running: true, pid: daemonPid, version: '0.2.0' } : { running: false }),
    daemonStop: async () => {
      calls.push(['daemon.stop'])
      daemonRunning = false
    }
  }
  const run = async (file, args) => {
    calls.push([file, ...args])
    if (file === 'launchctl' && args[0] === 'list') {
      assert.equal(args[1], DEFAULT_LAUNCHD_LABEL)
      if (loadedPid === null) throw Object.assign(new Error('not loaded'), { exitCode: 113 })
      return `{\n  "Label" = "${DEFAULT_LAUNCHD_LABEL}";\n  "PID" = ${loadedPid};\n}`
    }
    if (file === 'launchctl' && args[0] === 'load') {
      loadedPid = 88
      daemonRunning = true
      daemonPid = 88
      return ''
    }
    if (file === 'launchctl' && args[0] === 'unload') {
      loadedPid = null
      daemonRunning = false
      return ''
    }
    return ''
  }
  const svc = createService({
    run,
    gshell,
    sleep: async () => {},
    home: '/Users/alice',
    env: {},
    fileExists: (p) => p === primaryPlist,
    platform: 'darwin',
    attempts: 3
  })
  await svc.start()
  assert.deepEqual(calls[1], ['daemon.stop'])
  assert.deepEqual(calls[2], ['launchctl', 'load', '-w', primaryPlist])
  const st = await svc.status()
  assert.equal(st.supported, true)
  assert.equal(st.unit, DEFAULT_LAUNCHD_LABEL)
  assert.equal(st.active, true)
  assert.equal(st.pid, 88)
  assert.equal(st.version, '0.2.0')
  await svc.restart()
  assert.ok(calls.some((c) => c[0] === 'launchctl' && c[1] === 'unload' && c[2] === primaryPlist))
})

test('macos launchd service falls back to legacy io.penguintech.gshelld plist when primary is absent', async () => {
  const calls = []
  let loadedPid = null
  let daemonRunning = false
  let daemonPid = null
  const legacyPlist = '/Users/alice/Library/LaunchAgents/io.penguintech.gshelld.plist'
  const gshell = {
    daemonStatus: async () => (daemonRunning ? { running: true, pid: daemonPid, version: '0.1.9' } : { running: false }),
    daemonStop: async () => {}
  }
  const run = async (file, args) => {
    calls.push([file, ...args])
    if (file === 'launchctl' && args[0] === 'list') {
      assert.equal(args[1], LEGACY_LAUNCHD_LABEL)
      if (loadedPid === null) throw Object.assign(new Error('not loaded'), { exitCode: 113 })
      return `{\n  "Label" = "${LEGACY_LAUNCHD_LABEL}";\n  "PID" = ${loadedPid};\n}`
    }
    if (file === 'launchctl' && args[0] === 'load') {
      loadedPid = 77
      daemonRunning = true
      daemonPid = 77
      return ''
    }
    if (file === 'launchctl' && args[0] === 'unload') {
      loadedPid = null
      daemonRunning = false
      return ''
    }
    return ''
  }
  const svc = createService({
    run,
    gshell,
    sleep: async () => {},
    home: '/Users/alice',
    env: {},
    fileExists: (p) => p === legacyPlist,
    platform: 'darwin',
    attempts: 3
  })
  await svc.start()
  assert.deepEqual(calls[1], ['launchctl', 'load', '-w', legacyPlist])
  const st = await svc.status()
  assert.equal(st.unit, LEGACY_LAUNCHD_LABEL)
  assert.equal(st.installed, true)
  assert.equal(st.active, true)
  assert.equal(st.pid, 77)
  await svc.stop()
  assert.deepEqual(calls[calls.length - 1], ['launchctl', 'unload', legacyPlist])

  // Neither plist present reports default label as not installed.
  const missingSvc = createService({
    run,
    gshell,
    sleep: async () => {},
    home: '/Users/alice',
    env: {},
    fileExists: () => false,
    platform: 'darwin',
    attempts: 1
  })
  const missing = await missingSvc.status()
  assert.equal(missing.installed, false)
  assert.equal(missing.unit, DEFAULT_LAUNCHD_LABEL)
  await assert.rejects(() => missingSvc.start(), /io\.penguintech\.penguind is not installed/)
})

test('service.reload calls gshell daemon reload without stopping sandboxes', async () => {
  const f = fixture()
  const result = await f.perform('service.reload')
  assert.equal(result.ok, true)
  assert.match(result.message, /policies_reloaded=1/)
  assert.equal(f.did('gshell daemon reload').length, 1)
  assert.equal(f.did('gshell stop').length, 0)
})

test('sandboxes.upgrade stops and resumes only resumable outdated sandboxes', async () => {
  const outdatedResumable = sandbox(1, { outdated: true, outdated_reason: 'gshell-guest changed' })
  const outdatedUnlinked = sandbox(2, { agent: 'codex', orca: null, outdated: true, outdated_reason: 'legacy' })
  const upToDate = sandbox(3, { agent: 'agy', outdated: false })
  const agents = [
    { terminalId: 'term-1', agent: 'claude', sessionId: 's1' },
    { terminalId: 'term-3', agent: 'antigravity', sessionId: 's3' }
  ]
  const f = fixture({ sandboxes: [outdatedResumable, outdatedUnlinked, upToDate], agents })
  const st = await f.controller.state()
  assert.deepEqual(st.outdatedIds, [outdatedResumable.sandbox_id, outdatedUnlinked.sandbox_id])
  assert.deepEqual(st.resumableOutdatedIds, [outdatedResumable.sandbox_id])

  const stale = await f.perform('sandboxes.upgrade', { expected: [outdatedResumable.sandbox_id] })
  assert.equal(stale.ok, false)
  assert.match(stale.message, /changed/)
  assert.equal(f.did('gshell stop').length, 0)

  const res = await f.perform('sandboxes.upgrade', {
    expected: [outdatedResumable.sandbox_id, outdatedUnlinked.sandbox_id]
  })
  assert.equal(res.ok, true, res.message)
  assert.match(res.message, /upgraded to gs-000000000100/)
  assert.match(res.message, /000000000002: left running/)
  assert.deepEqual(f.did('gshell stop').map((e) => e[2]), [outdatedResumable.sandbox_id])
  assert.deepEqual(f.world.storage.pendingResume, [])
})

test('sandboxes.upgrade keeps failed resumptions in pendingResume', async () => {
  const s1 = sandbox(1, { outdated: true })
  const s2 = sandbox(2, { agent: 'codex', outdated: true })
  const agents = [
    { terminalId: 'term-1', agent: 'claude', sessionId: 's1' },
    { terminalId: 'term-2', agent: 'codex', sessionId: 's2' }
  ]
  const options = { sandboxes: [s1, s2], agents, overrides: { ...OVERRIDES } }
  const f = fixture(options)
  let reads = 0
  Object.defineProperty(options.overrides, 'codex', {
    get: () => (reads++ === 0 ? OVERRIDES.codex : undefined)
  })
  const res = await f.perform('sandboxes.upgrade', { expected: [s1.sandbox_id, s2.sandbox_id] })
  assert.equal(res.ok, false)
  assert.match(res.message, /NOT resumed \(session s2\)/)
  assert.deepEqual(f.world.storage.pendingResume.map((p) => p.sessionId), ['s2'])
})

test('inactiveCount includes exited native chats and clean removes exited and stopped only', async () => {
  const running = sandbox(1, { status: 'running' })
  const exited = sandbox(2, { status: 'exited', pid: null })
  const stopped = sandbox(3, { status: 'stopped', pid: null })
  const exitedChat = sandbox(4, { status: 'exited', pid: null, orca: { pane_key: null } })
  const f = fixture({ sandboxes: [running, exited, stopped, exitedChat] })

  const before = await f.controller.state()
  assert.equal(before.inactiveCount, 3)
  assert.equal(before.nativeChatRunning, 0)

  const res = await f.perform('clean')
  assert.equal(res.ok, true, res.message)
  assert.match(res.message, /Removed 3 exited\/stopped sandbox\(es\) \(1 active kept\)\./)
  assert.deepEqual(f.world.sandboxes.map((s) => s.sandbox_id), [running.sandbox_id])

  const after = await f.controller.state()
  assert.equal(after.inactiveCount, 0)
  const noop = await f.perform('clean')
  assert.equal(noop.ok, true)
  assert.equal(noop.message, 'No exited or stopped sandboxes to clean.')
})

test('clean refuses freshly starting sandboxes but allows abandoned pid:null entries', async () => {
  const nowSecs = Math.floor(Date.now() / 1000)
  const freshStarting = sandbox(1, { status: 'running', pid: null, created_at_secs: nowSecs })
  const stopped = sandbox(2, { status: 'stopped', pid: null })
  const blocked = fixture({ sandboxes: [freshStarting, stopped] })
  const blockedRes = await blocked.perform('clean')
  assert.equal(blockedRes.ok, false)
  assert.match(blockedRes.message, /still starting/)
  assert.equal(blocked.world.sandboxes.length, 2)

  const abandoned = sandbox(3, { status: 'running', pid: null, created_at_secs: nowSecs - 120 })
  const allowed = fixture({ sandboxes: [abandoned, sandbox(4, { status: 'exited', pid: null })] })
  const allowedRes = await allowed.perform('clean')
  assert.equal(allowedRes.ok, true, allowedRes.message)
  assert.match(allowedRes.message, /Removed 1 exited\/stopped sandbox\(es\) \(1 active kept\)\./)
})

test('currentWorktree correlates open tabs, native chat via workdirTag, and hides paths/secrets', async () => {
  const linkedSb = sandbox(1, {
    name: 'claude-main',
    agent: 'claude',
    gshell_version: '0.2.0',
    features: ['git_cred', 'kube_live_seed']
  })
  const nativeChat = sandbox(2, {
    name: 'agy-chat',
    agent: 'agy',
    workdir: '/home/u/project/',
    orca: { pane_key: null, workspace_id: null, worktree_id: null, tab_id: null }
  })
  const exitedSb = sandbox(3, { status: 'exited', pid: null })
  const otherWs = sandbox(4, {
    workdir: '/home/u/other',
    orca: { pane_key: 'pane-4', workspace_id: 'ws2', worktree_id: 'ws2', tab_id: 't4' }
  })
  const context = {
    workspaceId: 'ws1',
    displayName: 'gvisor-sandbox',
    branch: 'PenguinzTech/experiment/gvisor',
    terminals: [
      { id: 'term-1', title: 'Claude tab' },
      { id: 'term-shell', title: 'zsh' }
    ]
  }
  const f = fixture({
    sandboxes: [linkedSb, nativeChat, exitedSb, otherWs],
    agents: [{ terminalId: 'term-1', agent: 'claude', state: 'working', sessionId: 'sess-1' }],
    context
  })

  const st = await f.controller.state()
  const cw = st.currentWorktree
  assert.ok(cw)
  assert.equal(cw.displayName, 'gvisor-sandbox')
  assert.equal(cw.branch, 'PenguinzTech/experiment/gvisor')
  assert.equal(cw.inactiveSandboxes, 1)
  assert.equal(cw.tabs.length, 2)
  assert.equal(cw.tabs[0].sandbox.id, linkedSb.sandbox_id)
  assert.equal(cw.tabs[0].sandbox.name, 'claude-main')
  assert.equal(cw.tabs[0].sandbox.status, 'running')
  assert.equal(cw.tabs[0].sandbox.gshellVersion, '0.2.0')
  assert.deepEqual(cw.tabs[0].sandbox.features, ['git_cred', 'kube_live_seed'])
  assert.equal(cw.tabs[0].sandbox.canRestart, true)
  assert.equal(cw.tabs[1].sandbox, null)
  assert.equal(cw.tabs[1].unattributed, false)
  assert.equal(cw.otherSandboxes.length, 1)
  assert.equal(cw.otherSandboxes[0].id, nativeChat.sandbox_id)
  assert.equal(cw.otherSandboxes[0].isNativeChat, true)

  const serialized = JSON.stringify(st)
  for (const leak of ['hmac', 'abcd', 'sock', 'egress', '9999', 'policy', '/home/u', 'workdirTag']) {
    assert.ok(!serialized.includes(leak), leak)
  }
})

test('currentWorktree marks ambiguous agent tab as unattributed instead of no gVisor', async () => {
  const s1 = sandbox(1, { agent: 'claude', orca: { pane_key: 'p1', workspace_id: 'ws1', worktree_id: 'ws1', tab_id: 'x1' } })
  const s2 = sandbox(2, { agent: 'claude', orca: { pane_key: 'p2', workspace_id: 'ws1', worktree_id: 'ws1', tab_id: 'x2' } })
  const context = {
    workspaceId: 'ws1',
    displayName: 'my-feature',
    branch: 'main',
    terminals: [{ id: 'term-1', title: 'Claude 1' }]
  }
  const f = fixture({
    sandboxes: [s1, s2],
    agents: [{ terminalId: 'term-1', agent: 'claude', state: 'done', sessionId: 's1' }],
    context
  })
  const st = await f.controller.state()
  assert.equal(st.currentWorktree.tabs[0].sandbox, null)
  assert.equal(st.currentWorktree.tabs[0].unattributed, true)
  assert.equal(st.currentWorktree.otherSandboxes.length, 2)
})

test('setFocusedContext posts state.changed and focusTerminal validates terminalId', async () => {
  const f = fixture()
  const nextCtx = {
    workspaceId: 'ws1',
    displayName: 'switched-wt',
    branch: 'feature/x',
    terminals: [{ id: 'term-9', title: 'Shell' }]
  }
  f.world.context = undefined
  f.controller.setFocusedContext(nextCtx)
  assert.equal(f.posts.length, 1)
  const st = await f.controller.state()
  assert.equal(st.currentWorktree.displayName, 'switched-wt')
  assert.equal(st.currentWorktree.tabs[0].terminalId, 'term-9')

  await assert.rejects(f.controller.focusTerminal({ terminalId: '' }), /Invalid/)
  await f.controller.focusTerminal({ terminalId: 'term-9' })
  assert.deepEqual(f.did('terminal.focus')[0][1], { terminalId: 'term-9' })
})

test('persistent session sandboxes expose canRestart and restart via gshell session restart', async () => {
  const s1 = sandbox(1, { agent: 'hermes', workdir: '/home/u/project', orca: null })
  const f = fixture({
    sandboxes: [s1],
    persistentSessions: [{ session_key: 'hermes-ws1', sandbox_id: s1.sandbox_id, status: 'running' }],
    context: { workspaceId: 'ws1', displayName: 'ws1', branch: 'main', terminals: [] }
  })

  const st = await f.controller.state()
  assert.equal(st.sandboxes[0].canRestart, true)
  assert.equal(st.sandboxes[0].sessionKey, 'hermes-ws1')
  assert.equal(st.currentWorktree.otherSandboxes[0].canRestart, true)

  const res = await f.perform('sandbox.restart', { id: s1.sandbox_id })
  assert.equal(res.ok, true)
  assert.ok(f.world.log.some((entry) => entry[1] === 'session' && entry[2] === 'restart' && entry[3] === 'hermes-ws1'))
})

test('sandbox.recreate stops native chat sandbox so next turn starts fresh', async () => {
  const chat = sandbox(2, { agent: 'agy', workdir: '/home/u/project', orca: { pane_key: null } })
  const f = fixture({ sandboxes: [chat] })
  const res = await f.perform('sandbox.recreate', { id: chat.sandbox_id })
  assert.equal(res.ok, true, res.message)
  assert.match(res.message, /fresh sandbox/)
  assert.deepEqual(f.did('gshell stop').map((e) => e[2]), [chat.sandbox_id])
})
