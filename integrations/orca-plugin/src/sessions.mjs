// Links a sandbox to an Orca terminal and session. It never chooses between two candidates.
import { toGshellAgent } from './ids.mjs'
import { isNativeChat, workdirTag } from './gshell.mjs'

export const MAX_LINKS = 200

/** Returns a copy of `links` (keyed by pane key) updated from an agent.status.changed event. */
export function learnLink(links, event) {
  if (!event || typeof event.paneKey !== 'string' || !event.paneKey) return links
  const old = links[event.paneKey] ?? {}
  const next = { ...links }
  delete next[event.paneKey]
  next[event.paneKey] = {
    terminalId: event.terminalId ?? old.terminalId ?? null,
    sessionId: event.sessionId ?? old.sessionId ?? null,
    workspaceId: event.workspaceListId ?? event.workspaceId ?? old.workspaceId ?? null
  }
  const keys = Object.keys(next)
  for (const key of keys.slice(0, Math.max(0, keys.length - MAX_LINKS))) delete next[key]
  return next
}

/** The one local workspace whose id is exactly a label of this record, or null. */
export function workspaceFor(record, workspaces) {
  const labels = [record.orca?.workspaceId, record.orca?.worktreeId].filter(Boolean)
  const found = workspaces.filter(
    (w) => labels.includes(w.id) && (w.hostId === null || w.hostId === 'local')
  )
  return found.length === 1 ? found[0] : null
}

const unlinked = (reason) => ({ linked: false, reason })

/**
 * @param records sanitized gshell records
 * @param context { links, workspaces, agentsByWorkspace: Map<workspaceId, agents> }
 * @returns Map<sandboxId, link>; native chat and non-running records are left out
 */
export function resolveSessions(records, { links, workspaces, agentsByWorkspace }) {
  const running = records.filter((r) => r.status === 'running' && !isNativeChat(r))
  const result = new Map()
  const claimed = new Set()
  const paneCounts = new Map()
  for (const r of running) {
    const key = r.orca?.paneKey
    if (key) paneCounts.set(key, (paneCounts.get(key) ?? 0) + 1)
  }
  const local = new Set(
    workspaces.filter((w) => w.hostId === null || w.hostId === 'local').map((w) => w.id)
  )
  const fallback = []

  for (const record of running) {
    const agent = toGshellAgent(record.agent)
    if (!record.orca || !agent) {
      result.set(record.id, unlinked('not linked to Orca'))
      continue
    }
    if (paneCounts.get(record.orca.paneKey) > 1) {
      result.set(record.id, unlinked('two sandboxes share one terminal pane'))
      continue
    }
    const link = Object.hasOwn(links, record.orca.paneKey) ? links[record.orca.paneKey] : null
    if (!link) {
      fallback.push({ record, agent })
      continue
    }
    const workspaceId = local.has(link.workspaceId) ? link.workspaceId : workspaceFor(record, workspaces)?.id
    const entry = (agentsByWorkspace.get(workspaceId) ?? []).find(
      (a) => link.terminalId && a.terminalId === link.terminalId
    )
    if (!workspaceId || !entry || toGshellAgent(entry.agent) !== agent) {
      result.set(record.id, unlinked('its Orca terminal no longer matches'))
      continue
    }
    claimed.add(entry.terminalId)
    result.set(record.id, {
      linked: true,
      workspaceId,
      terminalId: entry.terminalId,
      sessionId: entry.sessionId ?? link.sessionId ?? null,
      agent: entry.agent
    })
  }

  for (const { record, agent } of fallback) {
    const workspace = workspaceFor(record, workspaces)
    if (!workspace) {
      result.set(record.id, unlinked('workspace not found in Orca'))
      continue
    }
    const sandboxes = fallback.filter(
      (f) => f.agent === agent && workspaceFor(f.record, workspaces)?.id === workspace.id
    )
    const entries = (agentsByWorkspace.get(workspace.id) ?? []).filter(
      (a) => toGshellAgent(a.agent) === agent && !claimed.has(a.terminalId)
    )
    if (sandboxes.length !== 1 || entries.length !== 1 || !entries[0].terminalId) {
      result.set(record.id, unlinked('no unambiguous Orca session'))
      continue
    }
    result.set(record.id, {
      linked: true,
      workspaceId: workspace.id,
      terminalId: entries[0].terminalId,
      sessionId: entries[0].sessionId ?? null,
      agent: entries[0].agent
    })
  }
  return result
}

/** Validates an Orca `workspace.readContext` / `workspace.changed` context object. */
export function isWorkspaceContext(value) {
  return Boolean(
    value &&
      typeof value === 'object' &&
      Array.isArray(value.terminals) &&
      (typeof value.displayName === 'string' || typeof value.workspaceId === 'string')
  )
}

function toTabSandbox(record, link, overrides, platform, isWrapperOverride, sessionKey = null) {
  const linked = Boolean(link?.linked)
  const canRestart =
    Boolean(sessionKey) ||
    (linked &&
      Boolean(link.sessionId) &&
      typeof isWrapperOverride === 'function' &&
      isWrapperOverride(overrides, link.agent, platform))
  return {
    id: record.id,
    name: record.name ?? null,
    agent: record.agent ?? null,
    status: record.status,
    pid: record.pid ?? null,
    createdAt: record.createdAt ?? null,
    gshellVersion: record.gshellVersion ?? null,
    outdated: Boolean(record.outdated),
    outdatedReason: record.outdatedReason ?? null,
    features: Array.isArray(record.features) ? record.features : [],
    isNativeChat: isNativeChat(record),
    sessionKey,
    canRestart,
    canStartFresh: linked
  }
}

/**
 * Maps the focused Orca worktree's open terminal tabs to their gVisor sandboxes.
 *
 * Never guesses between ambiguous candidates; unmatched running worktree sandboxes
 * (including native chats and unlinked sandboxes) are returned in `otherSandboxes`.
 */
export function resolveWorktreeTabs({
  context,
  records,
  workspaces = [],
  agents = [],
  sessions = new Map(),
  persistentSessions = new Map(),
  links = {},
  overrides = null,
  platform = process.platform,
  isWrapperOverride
}) {
  if (!isWorkspaceContext(context)) return null
  const wsId = typeof context.workspaceId === 'string' && context.workspaceId ? context.workspaceId : null
  const ws = wsId ? workspaces.find((w) => w.id === wsId) ?? null : null
  const wsPathTag =
    ws && (ws.hostId === null || ws.hostId === 'local') && ws.path ? workdirTag(ws.path) : null

  const belongs = (r) => {
    if (wsId && (r.orca?.workspaceId === wsId || r.orca?.worktreeId === wsId)) return true
    if (wsId && sessions.get(r.id)?.workspaceId === wsId) return true
    if (
      wsId &&
      r.orca?.paneKey &&
      Object.hasOwn(links, r.orca.paneKey) &&
      links[r.orca.paneKey]?.workspaceId === wsId
    ) {
      return true
    }
    if (wsPathTag && r.workdirTag && r.workdirTag === wsPathTag) return true
    return false
  }

  const worktreeRecords = records.filter(belongs)
  const runningWorktree = worktreeRecords.filter((r) => r.status === 'running')
  const inactiveSandboxes = worktreeRecords.length - runningWorktree.length
  const runningNonNative = runningWorktree.filter((r) => !isNativeChat(r))

  const paneCounts = new Map()
  for (const r of records) {
    if (r.status === 'running' && r.orca?.paneKey) {
      paneCounts.set(r.orca.paneKey, (paneCounts.get(r.orca.paneKey) ?? 0) + 1)
    }
  }

  const terminalIds = new Set()
  const terminals = context.terminals.filter((t) => {
    if (!t || typeof t.id !== 'string' || !t.id || terminalIds.has(t.id)) return false
    terminalIds.add(t.id)
    return true
  })

  const matchedByTerminal = new Map()
  const matchedSandboxIds = new Set()

  // Pass 1: exact matches already verified by resolveSessions.
  for (const r of runningNonNative) {
    const link = sessions.get(r.id)
    if (
      link?.linked &&
      link.terminalId &&
      terminalIds.has(link.terminalId) &&
      !matchedByTerminal.has(link.terminalId)
    ) {
      matchedByTerminal.set(link.terminalId, r)
      matchedSandboxIds.add(r.id)
    }
  }

  // Pass 2: unique paneKey links or explicit ORCA_TAB_ID matches on unclaimed terminals.
  for (const r of runningNonNative) {
    if (matchedSandboxIds.has(r.id)) continue
    const paneKey = r.orca?.paneKey
    if (paneKey && paneCounts.get(paneKey) === 1 && Object.hasOwn(links, paneKey)) {
      const tid = links[paneKey]?.terminalId
      if (tid && terminalIds.has(tid) && !matchedByTerminal.has(tid)) {
        matchedByTerminal.set(tid, r)
        matchedSandboxIds.add(r.id)
        continue
      }
    }
    const tabId = r.orca?.tabId
    if (tabId && terminalIds.has(tabId) && !matchedByTerminal.has(tabId)) {
      matchedByTerminal.set(tabId, r)
      matchedSandboxIds.add(r.id)
    }
  }

  // Pass 3: single agent-less sandbox + single agent-less unclaimed terminal.
  const agentByTerminal = new Map()
  for (const a of agents) {
    if (a && typeof a.terminalId === 'string' && a.terminalId) {
      agentByTerminal.set(a.terminalId, a)
    }
  }
  const remainingAgentless = runningNonNative.filter(
    (r) => !matchedSandboxIds.has(r.id) && r.agent === null
  )
  const unclaimedPlainTerminals = terminals.filter(
    (t) => !matchedByTerminal.has(t.id) && !agentByTerminal.has(t.id)
  )
  if (remainingAgentless.length === 1 && unclaimedPlainTerminals.length === 1) {
    matchedByTerminal.set(unclaimedPlainTerminals[0].id, remainingAgentless[0])
    matchedSandboxIds.add(remainingAgentless[0].id)
  }

  const otherSandboxes = runningWorktree
    .filter((r) => !matchedSandboxIds.has(r.id))
    .map((r) =>
      toTabSandbox(
        r,
        sessions.get(r.id),
        overrides,
        platform,
        isWrapperOverride,
        persistentSessions.get(r.id) ?? null
      )
    )
  const otherNonNative = otherSandboxes.filter((s) => !s.isNativeChat)

  const tabs = terminals.map((t) => {
    const agentRow = agentByTerminal.get(t.id) ?? null
    const matched = matchedByTerminal.get(t.id) ?? null
    const sandbox = matched
      ? toTabSandbox(
          matched,
          sessions.get(matched.id),
          overrides,
          platform,
          isWrapperOverride,
          persistentSessions.get(matched.id) ?? null
        )
      : null
    const unattributed =
      !sandbox &&
      otherNonNative.some((s) => {
        if (!agentRow?.agent) return s.agent === null
        return s.agent === null || toGshellAgent(s.agent) === toGshellAgent(agentRow.agent)
      })
    return {
      terminalId: t.id,
      title: typeof t.title === 'string' && t.title ? t.title : agentRow?.title ?? t.id,
      agent: agentRow?.agent ?? sandbox?.agent ?? null,
      agentState: agentRow?.state ?? null,
      sandbox,
      unattributed
    }
  })

  return {
    workspaceId: wsId,
    displayName:
      (typeof context.displayName === 'string' && context.displayName) ||
      ws?.name ||
      'Current worktree',
    branch: (typeof context.branch === 'string' && context.branch) || ws?.branch || null,
    tabs,
    otherSandboxes,
    inactiveSandboxes
  }
}
