import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { test } from 'node:test'
import { run } from '../src/exec.mjs'
import { parsePs } from '../src/gshell.mjs'
import { assertSandboxId, toGshellAgent, wrapperName } from '../src/ids.mjs'
import { isWrapperOverride, readOverrides, settingsDbPath } from '../src/overrides.mjs'
import { learnLink, resolveSessions, MAX_LINKS } from '../src/sessions.mjs'
import { sandbox, OVERRIDES } from './helpers.mjs'

test('sandbox ids are strict', () => {
  assert.equal(assertSandboxId('gs-0123456789ab'), 'gs-0123456789ab')
  for (const bad of ['gs-123', 'gs-0123456789AB', 'gs-0123456789ab;rm', '--all', undefined]) {
    assert.throws(() => assertSandboxId(bad))
  }
})

test('antigravity maps to the agy wrapper', () => {
  assert.equal(toGshellAgent('antigravity'), 'agy')
  assert.equal(wrapperName('antigravity'), 'gshell-wrap-agy')
  assert.equal(toGshellAgent('constructor'), null)
})

test('secrets, socket and policy paths are dropped', () => {
  const text = JSON.stringify(parsePs(JSON.stringify([sandbox(1), { sandbox_id: 'bad' }])))
  assert.equal(JSON.parse(text).length, 1)
  for (const leak of ['hmac', 'abcd', 'sock', 'egress', '9999', 'policy', '/home/u']) {
    assert.ok(!text.includes(leak), leak)
  }
  assert.throws(() => parsePs('{"secret'), { message: 'gshell ps --json did not return JSON' })
})

test('exec uses no shell and hides stderr and arguments', async () => {
  assert.equal((await run(process.execPath, ['-e', 'process.stdout.write(process.argv[1])', '$HOME;x'])), '$HOME;x')
  await assert.rejects(run(process.execPath, ['-e', 'console.error("/run/x.sock");process.exit(3)']), (e) => {
    assert.match(e.message, /exit 3/)
    assert.ok(!e.message.includes('sock'))
    return true
  })
})

test('only a bare absolute wrapper override is accepted', async () => {
  assert.ok(isWrapperOverride(OVERRIDES, 'claude'))
  assert.ok(isWrapperOverride(OVERRIDES, 'antigravity'))
  const bad = ['', 'claude', 'gshell-wrap-claude', '/bin/gshell-wrap-codex', '/bin/gshell-wrap-claude; x', '/bin/gshell-wrap-claude --x']
  for (const claude of bad) assert.ok(!isWrapperOverride({ claude }, 'claude'), claude)
  assert.ok(!isWrapperOverride(null, 'claude'))
  await assert.rejects(readOverrides('/nonexistent/db'), /could not read/)
})

const workspaces = [{ id: 'ws1', hostId: 'local' }]
const agentRow = (terminalId, sessionId = 's') => ({ terminalId, sessionId, agent: 'claude' })
const resolve = (raw, agents, links = {}) =>
  resolveSessions(parsePs(JSON.stringify(raw)), { links, workspaces, agentsByWorkspace: new Map([['ws1', agents]]) })
const [A, B] = [sandbox(1), sandbox(2)]

test('a unique workspace and agent match links; two candidates never do', () => {
  assert.equal(resolve([A], [agentRow('t1')]).get(A.sandbox_id).terminalId, 't1')
  assert.equal(resolve([A], [agentRow('t1'), agentRow('t2')]).get(A.sandbox_id).linked, false)
  const two = resolve([A, B], [agentRow('t1')])
  assert.deepEqual([...two.values()].map((v) => v.linked), [false, false])
})

test('the pane key decides between two, and claims its terminal', () => {
  const links = learnLink({}, { paneKey: 'pane-2', terminalId: 't2', workspaceListId: 'ws1', sessionId: 's2' })
  const out = resolve([A, B], [agentRow('t1', 's1'), agentRow('t2', 's2')], links)
  assert.equal(out.get(B.sandbox_id).sessionId, 's2')
  assert.equal(out.get(A.sandbox_id).sessionId, 's1')
})

test('stale pane links, shared panes, remote workspaces and native chat do not link', () => {
  const links = learnLink({}, { paneKey: 'pane-1', terminalId: 'gone', workspaceListId: 'ws1' })
  assert.equal(resolve([A], [agentRow('t1')], links).get(A.sandbox_id).linked, false)
  const shared = sandbox(2, { orca: A.orca })
  assert.equal(resolve([A, shared], [agentRow('t1')]).get(A.sandbox_id).linked, false)
  const remote = resolveSessions(parsePs(JSON.stringify([A])), {
    links: {}, workspaces: [{ id: 'ws1', hostId: 'ssh:x' }], agentsByWorkspace: new Map([['ws1', [agentRow('t1')]]])
  })
  assert.equal(remote.get(A.sandbox_id).linked, false)
  const chat = sandbox(3, { orca: { pane_key: null, workspace_id: 'ws1' } })
  assert.equal(resolve([chat], [agentRow('t1')]).size, 0)
})

test('saved links are bounded', () => {
  let links = {}
  for (let i = 0; i < MAX_LINKS + 5; i++) links = learnLink(links, { paneKey: `p${i}` })
  assert.equal(Object.keys(links).length, MAX_LINKS)
})

test('the manifest is complete and its entry points exist', () => {
  const root = new URL('../', import.meta.url)
  const manifest = JSON.parse(readFileSync(new URL('orca-plugin.json', root)))
  for (const key of ['id', 'name', 'version', 'main']) assert.ok(manifest[key], key)
  readFileSync(new URL(manifest.main, root))
  // Without these Orca refuses the calls; terminal:send is what lets a failed launch be closed.
  const granted = manifest.capabilities.map((c) => c.kind)
  for (const kind of ['terminal:send', 'workspace:write', 'agent:launch', 'notifications:show']) {
    assert.ok(granted.includes(kind), kind)
  }
  for (const panel of manifest.contributes.panels) readFileSync(new URL(panel.entry, root))
})

test('windows and macos wrapper names, db paths, and override checks', () => {
  assert.equal(wrapperName('claude', 'win32'), 'gwshell-wrap-claude.cmd')
  assert.equal(wrapperName('antigravity', 'win32'), 'gwshell-wrap-agy.cmd')
  assert.equal(wrapperName('claude', 'darwin'), 'gshell-wrap-claude')

  assert.equal(
    settingsDbPath({ APPDATA: 'C:\\Users\\Alice\\AppData\\Roaming' }, 'win32', 'C:\\Users\\Alice'),
    'C:\\Users\\Alice\\AppData\\Roaming\\Orca\\profiles\\local-default\\profile-state.db'
  )
  assert.equal(
    settingsDbPath({}, 'darwin', '/Users/alice'),
    '/Users/alice/Library/Application Support/Orca/profiles/local-default/profile-state.db'
  )

  const winGood = 'C:\\Users\\Alice\\AppData\\Local\\gwshell\\bin\\gwshell-wrap-claude.cmd'
  const winSpace = 'C:\\Program Files\\My Tools\\gwshell-wrap-agy.cmd'
  assert.ok(isWrapperOverride({ claude: winGood }, 'claude', 'win32'))
  assert.ok(isWrapperOverride({ antigravity: winSpace }, 'antigravity', 'win32'))
  for (const bad of [
    '',
    'C:\\Users\\Alice\\..\\gwshell-wrap-claude.cmd',
    'C:\\bin\\gwshell-wrap-claude.cmd;calc',
    'C:\\bin\\gwshell-wrap-claude.cmd&whoami',
    'C:\\bin\\gwshell-wrap-claude.cmd|more',
    'C:\\bin\\gwshell-wrap-codex.cmd',
    '/home/u/.local/bin/gshell-wrap-claude'
  ]) {
    assert.ok(!isWrapperOverride({ claude: bad }, 'claude', 'win32'), bad)
  }
})

test('parsePs retains outdated metadata while stripping secrets, and new commands exist', () => {
  const parsed = parsePs(
    JSON.stringify([
      sandbox(1, {
        gshell_version: '0.1.0',
        outdated: true,
        outdated_reason: 'gshell-guest changed',
        features: ['kube_live_seed', 'guest_shim']
      })
    ])
  )
  assert.equal(parsed[0].gshellVersion, '0.1.0')
  assert.equal(parsed[0].outdated, true)
  assert.equal(parsed[0].outdatedReason, 'gshell-guest changed')
  assert.deepEqual(parsed[0].features, ['kube_live_seed', 'guest_shim'])
  const raw = JSON.stringify(parsed)
  for (const leak of ['hmac', 'abcd', 'sock', 'egress', '9999', 'policy', '/home/u']) {
    assert.ok(!raw.includes(leak), leak)
  }
  const manifest = JSON.parse(readFileSync(new URL('../orca-plugin.json', import.meta.url)))
  const cmdIds = manifest.contributes.commands.map((c) => c.id)
  assert.ok(cmdIds.includes('gvisor-sandboxes.reload-policy'))
  assert.ok(cmdIds.includes('gvisor-sandboxes.upgrade-sandboxes'))
  assert.ok(cmdIds.includes('gvisor-sandboxes.clean'))
  const eventNames = manifest.contributes.events.map((e) => e.on)
  assert.ok(eventNames.includes('workspace.changed'))
})
