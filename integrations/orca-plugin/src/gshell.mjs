// The gshell CLI: ps, stop, clean and daemon status. Records are rebuilt from an
// allow list, so secret prefixes and socket, proxy and policy paths never leave here.
import { createHash } from 'node:crypto'
import { posix } from 'node:path'
import { assertSandboxId, assertSessionKey, isSandboxId, isSessionKey } from './ids.mjs'

const text = (v) => (typeof v === 'string' && v.length > 0 ? v : null)

/** Deterministic non-reversible tag for matching sandbox workdirs to local workspace paths. */
export function workdirTag(rawPath) {
  if (typeof rawPath !== 'string') return null
  const trimmed = rawPath.trim()
  if (!trimmed) return null
  let norm = trimmed.replaceAll('\\', '/')
  while (norm.length > 1 && norm.endsWith('/')) norm = norm.slice(0, -1)
  if (/^[A-Za-z]:\//.test(norm) || /^[A-Za-z]:$/.test(norm)) {
    norm = norm[0].toLowerCase() + norm.slice(1)
  }
  return createHash('sha256').update(norm).digest('base64url').slice(0, 16)
}

function toRecord(raw) {
  const labels = raw.orca && typeof raw.orca === 'object' ? raw.orca : null
  return {
    id: raw.sandbox_id,
    name: text(raw.name),
    agent: text(raw.agent),
    pid: Number.isInteger(raw.pid) && raw.pid > 0 ? raw.pid : null,
    status: text(raw.status) ?? 'unknown',
    folder: text(raw.workdir) ? posix.basename(raw.workdir.replaceAll('\\', '/')) : null,
    workdirTag: workdirTag(raw.workdir),
    createdAt: Number.isFinite(raw.created_at_secs) ? raw.created_at_secs : null,
    gshellVersion: text(raw.gshell_version),
    outdated: Boolean(raw.outdated),
    outdatedReason: text(raw.outdated_reason),
    features: Array.isArray(raw.features) ? raw.features.filter((f) => typeof f === 'string') : [],
    orca: labels && {
      paneKey: text(labels.pane_key),
      workspaceId: text(labels.workspace_id),
      worktreeId: text(labels.worktree_id),
      tabId: text(labels.tab_id)
    }
  }
}

export function parsePs(stdout) {
  let data
  try {
    data = JSON.parse(stdout)
  } catch {
    // V8 parse errors quote the input, so use a fixed message.
    throw new Error('gshell ps --json did not return JSON')
  }
  if (!Array.isArray(data)) throw new Error('gshell ps --json did not return a list')
  return data.filter((r) => r && isSandboxId(r.sandbox_id)).map(toRecord)
}

export function parseSessionLs(stdout) {
  let data
  try {
    data = JSON.parse(stdout)
  } catch {
    throw new Error('gshell session ls --json did not return JSON')
  }
  if (!Array.isArray(data)) throw new Error('gshell session ls --json did not return a list')
  const map = new Map()
  for (const item of data) {
    if (
      item &&
      item.status === 'running' &&
      isSandboxId(item.sandbox_id) &&
      isSessionKey(item.session_key)
    ) {
      map.set(item.sandbox_id, item.session_key)
    }
  }
  return map
}

/** An Orca launch without a terminal pane: a native chat session. */
export const isNativeChat = (record) => Boolean(record.orca && !record.orca.paneKey)

export function createGshell({ run, bin }) {
  const call = async (args) => run(await bin(), args)
  return {
    ps: async () => parsePs(await call(['ps', '--json'])),
    sessionLs: async () => parseSessionLs(await call(['session', 'ls', '--json'])),
    sessionRestart: async (key) => void (await call(['session', 'restart', assertSessionKey(key)])),
    stop: async (id) => void (await call(['stop', assertSandboxId(id)])),
    // --all removes every exited, stopped, or dead-PID sandbox record.
    async clean() {
      const out = await call(['clean', '--all', '--json'])
      try {
        const data = JSON.parse(out)
        if (!data || typeof data !== 'object') return null
        return {
          examined: Number(data.examined) || 0,
          cleaned: Number(data.cleaned) || 0,
          skipped: Number(data.skipped) || 0,
          staleSessionsCleaned: Number(data.stale_sessions_cleaned) || 0
        }
      } catch {
        return null
      }
    },
    daemonStop: async () => void (await call(['daemon', 'stop'])),
    daemonReload: async () => call(['daemon', 'reload']),
    async daemonStatus() {
      let out
      try {
        out = await call(['daemon', 'status'])
      } catch (error) {
        if (error.exitCode === 1) return { running: false }
        throw error
      }
      // The line also names the socket and executable; keep only pid and version.
      const pid = /\bpid=(\d+)/.exec(out)
      const version = /\bversion=([0-9A-Za-z.+-]+)/.exec(out)
      return { running: true, pid: pid ? Number(pid[1]) : null, version: version?.[1] ?? null }
    }
  }
}
