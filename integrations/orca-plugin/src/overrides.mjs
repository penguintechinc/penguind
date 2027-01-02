// Reads Orca's agentCmdOverrides (read-only), the same place scripts/setup-orca.sh and
// gvisor-windows-sandbox/scripts/setup-orca-windows.py write.
// A missing override makes agent.resume start the plain, unsandboxed agent.
import { homedir } from 'node:os'
import { posix, win32 } from 'node:path'
import { wrapperName } from './ids.mjs'

const WIN_WRAPPER_RE = /^[A-Za-z]:\\[A-Za-z0-9 _@.+()\\-]+$/
const POSIX_WRAPPER_RE = /^[A-Za-z0-9_@.+/-]+$/

export function settingsDbPath(env = process.env, platform = process.platform, home = homedir()) {
  if (platform === 'win32') {
    const configDir =
      env.ORCA_CONFIG_DIR || win32.join(env.APPDATA || win32.join(home, 'AppData', 'Roaming'), 'Orca')
    return win32.join(configDir, 'profiles', env.ORCA_PROFILE || 'local-default', 'profile-state.db')
  }
  const configDir =
    env.ORCA_CONFIG_DIR ||
    (platform === 'darwin'
      ? posix.join(home, 'Library', 'Application Support', 'Orca')
      : posix.join(home, '.config', 'orca'))
  return posix.join(configDir, 'profiles', env.ORCA_PROFILE || 'local-default', 'profile-state.db')
}

export async function readOverrides(dbPath = settingsDbPath()) {
  try {
    const { DatabaseSync } = await import('node:sqlite')
    const db = new DatabaseSync(dbPath, { readOnly: true })
    try {
      const row = db
        .prepare("SELECT payload FROM profile_state_documents WHERE domain = 'settings'")
        .get()
      return JSON.parse(row.payload).agentCmdOverrides ?? {}
    } finally {
      db.close()
    }
  } catch {
    // Settings hold private values, so no parser or database detail is passed on.
    throw new Error("could not read Orca's agent command overrides")
  }
}

/** Accepts only a bare absolute path to this agent's gshell/gwshell wrapper. */
export function isWrapperOverride(overrides, orcaAgent, platform = process.platform) {
  const value = overrides?.[orcaAgent]
  if (typeof value !== 'string') return false
  if (platform === 'win32') {
    return (
      WIN_WRAPPER_RE.test(value) &&
      value.split('\\').every((seg) => seg !== '..') &&
      win32.basename(value).toLowerCase() === wrapperName(orcaAgent, 'win32').toLowerCase()
    )
  }
  return (
    posix.isAbsolute(value) &&
    POSIX_WRAPPER_RE.test(value) &&
    posix.basename(value) === wrapperName(orcaAgent, platform)
  )
}

export function assertWrapperOverride(overrides, orcaAgent, platform = process.platform) {
  if (!isWrapperOverride(overrides, orcaAgent, platform)) {
    const fix = platform === 'win32' ? 'run setup-windows.ps1' : 'run make orca'
    throw new Error(
      `Orca's command for ${orcaAgent} is not ${wrapperName(orcaAgent, platform)}, so resuming it would run unsandboxed (${fix})`
    )
  }
}
