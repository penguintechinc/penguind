// Cross-platform penguind / legacy gshelld service control:
// - Linux:   systemd --user unit penguind-user.service (fallback: penguintech-gshelld.service)
// - macOS:   launchd LaunchAgent io.penguintech.penguind (fallback: io.penguintech.gshelld)
// - Windows: gwshell.exe service <show|start|stop|restart> (forwards into WSL2 systemd --user)
import { existsSync } from 'node:fs'
import { homedir } from 'node:os'
import { posix } from 'node:path'

export const DEFAULT_UNIT = 'penguind-user.service'
export const LEGACY_UNIT = 'penguintech-gshelld.service'
export const UNIT = DEFAULT_UNIT

export const DEFAULT_LAUNCHD_LABEL = 'io.penguintech.penguind'
export const LEGACY_LAUNCHD_LABEL = 'io.penguintech.gshelld'
export const LAUNCHD_LABEL = DEFAULT_LAUNCHD_LABEL

export function launchdPlistPath(home = homedir(), env = process.env, label = LAUNCHD_LABEL) {
  const dir = env.GSHELL_LAUNCHD_DIR || posix.join(home, 'Library', 'LaunchAgents')
  return posix.join(dir, `${label}.plist`)
}

function parseSystemdShow(out) {
  const fields = Object.fromEntries(
    out.split('\n').filter((l) => l.includes('=')).map((l) => l.trim().split('=', 2))
  )
  const pid = Number(fields.MainPID)
  return {
    supported: true,
    installed: fields.LoadState === 'loaded',
    active: fields.ActiveState === 'active',
    pid: pid > 0 ? pid : null
  }
}

export function createService({
  run,
  gshell,
  sleep,
  bin,
  home = homedir(),
  env = process.env,
  fileExists = existsSync,
  platform = process.platform,
  attempts = 20
}) {
  const supported = platform === 'linux' || platform === 'darwin' || platform === 'win32'
  const systemctl = (...args) => run('systemctl', ['--user', ...args], { timeout: 60_000 })
  const launchctl = (...args) => run('launchctl', args, { timeout: 60_000 })
  const winService = async (verb) => run(await bin(), ['service', verb], { timeout: 60_000 })
  let activeLabel = platform === 'darwin' ? DEFAULT_LAUNCHD_LABEL : DEFAULT_UNIT

  async function resolveLinuxUnit() {
    const primary = parseSystemdShow(
      await systemctl('show', '-p', 'LoadState,ActiveState,MainPID', DEFAULT_UNIT)
    )
    if (primary.installed) return { unit: DEFAULT_UNIT, info: primary }
    const legacy = parseSystemdShow(
      await systemctl('show', '-p', 'LoadState,ActiveState,MainPID', LEGACY_UNIT)
    )
    if (legacy.installed) return { unit: LEGACY_UNIT, info: legacy }
    return { unit: DEFAULT_UNIT, info: primary }
  }

  function resolveLaunchdTarget() {
    const defaultPlist = launchdPlistPath(home, env, DEFAULT_LAUNCHD_LABEL)
    if (fileExists(defaultPlist)) {
      return { label: DEFAULT_LAUNCHD_LABEL, plistPath: defaultPlist, installed: true }
    }
    const legacyPlist = launchdPlistPath(home, env, LEGACY_LAUNCHD_LABEL)
    if (fileExists(legacyPlist)) {
      return { label: LEGACY_LAUNCHD_LABEL, plistPath: legacyPlist, installed: true }
    }
    return { label: DEFAULT_LAUNCHD_LABEL, plistPath: defaultPlist, installed: false }
  }

  async function showLaunchd(target) {
    let pid = null
    try {
      const out = await launchctl('list', target.label)
      const match = /"PID"\s*=\s*(\d+)/.exec(out)
      if (match) {
        const parsed = Number(match[1])
        pid = parsed > 0 ? parsed : null
      }
    } catch {
      // Not currently loaded in launchd.
    }
    return { supported: true, installed: target.installed, active: pid !== null, pid, unit: target.label }
  }

  async function show() {
    if (!supported) return { supported: false, installed: false, active: false, pid: null }
    if (platform === 'linux') {
      const resolved = await resolveLinuxUnit()
      activeLabel = resolved.unit
      return { ...resolved.info, unit: resolved.unit }
    }
    if (platform === 'win32') {
      activeLabel = DEFAULT_UNIT
      return { ...parseSystemdShow(await winService('show')), unit: activeLabel }
    }
    const target = resolveLaunchdTarget()
    activeLabel = target.label
    return showLaunchd(target)
  }

  async function status() {
    const unit = await show()
    let version = null
    if (unit.active) version = (await gshell.daemonStatus().catch(() => null))?.version ?? null
    return { ...unit, version }
  }

  /** The daemon answering on the socket must be the service manager's main process. */
  async function healthCheck() {
    let lastLabel = activeLabel
    for (let i = 0; i < attempts; i++) {
      const unit = await show()
      lastLabel = unit.unit ?? activeLabel
      const daemon = await gshell.daemonStatus().catch(() => ({ running: false }))
      if (unit.active && daemon.running && unit.pid !== null && daemon.pid === unit.pid) return
      await sleep(500)
    }
    throw new Error(`${lastLabel} did not pass its health check (daemon PID must match the unit)`)
  }

  function assertSupported() {
    if (!supported) throw new Error('The penguind/gshelld service is not supported on this platform')
  }

  return {
    status,
    healthCheck,
    async start() {
      assertSupported()
      let unitName = DEFAULT_UNIT
      let plistPath = launchdPlistPath(home, env, DEFAULT_LAUNCHD_LABEL)
      let unit
      if (platform === 'linux') {
        const resolved = await resolveLinuxUnit()
        unitName = resolved.unit
        activeLabel = unitName
        unit = resolved.info
      } else if (platform === 'darwin') {
        const target = resolveLaunchdTarget()
        unitName = target.label
        plistPath = target.plistPath
        activeLabel = unitName
        unit = await showLaunchd(target)
      } else {
        unit = await show()
      }
      if (!unit.installed) {
        const fix = platform === 'win32' ? 'run setup-windows.ps1' : 'run make setup'
        throw new Error(`${activeLabel} is not installed (${fix})`)
      }
      // As setup does: retire a daemon that systemd/launchd does not own.
      if (!unit.active && (await gshell.daemonStatus()).running) await gshell.daemonStop()
      if (platform === 'linux') await systemctl('start', unitName)
      else if (platform === 'win32') await winService('start')
      else await launchctl('load', '-w', plistPath)
      await healthCheck()
    },
    async stop() {
      assertSupported()
      if (platform === 'linux') {
        const { unit: unitName } = await resolveLinuxUnit()
        activeLabel = unitName
        await systemctl('stop', unitName)
      } else if (platform === 'win32') {
        await winService('stop')
      } else {
        const target = resolveLaunchdTarget()
        activeLabel = target.label
        await launchctl('unload', target.plistPath)
      }
    },
    async restart() {
      assertSupported()
      if (platform === 'linux') {
        const { unit: unitName } = await resolveLinuxUnit()
        activeLabel = unitName
        await systemctl('restart', unitName)
      } else if (platform === 'win32') {
        await winService('restart')
      } else {
        const target = resolveLaunchdTarget()
        activeLabel = target.label
        await launchctl('unload', target.plistPath).catch(() => {})
        await launchctl('load', '-w', target.plistPath)
      }
      await healthCheck()
    }
  }
}
