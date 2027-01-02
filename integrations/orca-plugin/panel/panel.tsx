// Orca components panel. No build step. All logic lives in src/; this only draws the state.
import {
  atom, Badge, Button, Callout, Card, Heading, plugin, read, Row, Separator, set, Stack, Text,
  type PanelContext, type Tone
} from 'orca'

type Sandbox = {
  id: string
  agent: string | null
  name: string | null
  status: string
  createdAt: number | null
  gshellVersion: string | null
  outdated: boolean
  outdatedReason: string | null
  features: string[]
  linked: boolean
  reason: string | null
  canRestart: boolean
  canStartFresh: boolean
}
type TabSandbox = {
  id: string
  name: string | null
  agent: string | null
  status: string
  pid: number | null
  createdAt: number | null
  gshellVersion: string | null
  outdated: boolean
  outdatedReason: string | null
  features: string[]
  isNativeChat: boolean
  canRestart: boolean
  canStartFresh: boolean
}
type WorktreeTab = {
  terminalId: string
  title: string
  agent: string | null
  agentState: 'working' | 'blocked' | 'waiting' | 'done' | null
  sandbox: TabSandbox | null
  unattributed: boolean
}
type CurrentWorktree = {
  workspaceId: string | null
  displayName: string
  branch: string | null
  tabs: WorktreeTab[]
  otherSandboxes: TabSandbox[]
  inactiveSandboxes: number
}
type State = {
  service: { supported: boolean; active: boolean; pid: number | null; version: string | null; error?: string }
  busy: string | null
  lastResult: { ok: boolean; unsafe?: boolean; message: string } | null
  pendingResume: { sandboxId: string }[]
  pollSeconds: number
  sandboxes: Sandbox[]
  currentWorktree: CurrentWorktree | null
  runningIds: string[]
  inactiveCount: number
  outdatedIds: string[]
  resumableOutdatedIds: string[]
  nativeChatRunning: number
  error: string | null
}

const state = atom<State | null>(null)
const failure = atom<string | null>(null)
const confirming = atom<{ action: 'service.stop' | 'service.restart' | 'sandboxes.upgrade'; expected: string[] } | null>(null)

async function refresh(): Promise<void> {
  try {
    set(state, (await plugin.request('state')) as State)
  } catch (error) {
    set(failure, (error as Error).message)
  }
}

async function send(name: string, input?: Record<string, string | string[]>): Promise<void> {
  set(failure, null)
  set(confirming, null)
  try {
    await plugin.request(name, input)
  } catch (error) {
    set(failure, (error as Error).message)
  }
  await refresh()
}

export function setup(ctx: PanelContext): () => void {
  ctx.subscriptions.push(plugin.on('state.changed', () => void refresh()))
  let elapsed = 0
  // The worker is only polled while the panel is visible.
  const timer = setInterval(() => {
    elapsed += 1
    if (read(ctx.visible) && elapsed >= (read(state)?.pollSeconds ?? 5)) {
      elapsed = 0
      void refresh()
    }
  }, 1000)
  void refresh()
  return () => clearInterval(timer)
}

function age(createdAt: number | null): string {
  if (!createdAt) return ''
  const minutes = Math.max(0, Math.floor((Date.now() / 1000 - createdAt) / 60))
  return minutes < 60 ? `up ${minutes}m` : `up ${Math.floor(minutes / 60)}h`
}

function sandboxStatusTone(status: string): Tone {
  if (status === 'running') return 'success'
  if (status === 'stopped' || status === 'exited') return 'neutral'
  return 'warning'
}

function agentStateTone(state: NonNullable<WorktreeTab['agentState']>): Tone {
  if (state === 'working') return 'accent'
  if (state === 'blocked' || state === 'waiting') return 'warning'
  return 'success'
}

function sandboxDetailsLine(sb: TabSandbox): string {
  const parts = [
    sb.name ? `${sb.name} (${sb.id})` : sb.id,
    sb.status === 'running' ? age(sb.createdAt) : '',
    sb.pid ? `pid ${sb.pid}` : '',
    sb.gshellVersion ? `v${sb.gshellVersion}` : '',
    sb.features.length > 0 ? sb.features.join(', ') : ''
  ].filter(Boolean)
  return `gVisor: ${parts.join(' · ')}`
}

export default function Panel() {
  const view = read(state)
  const problem = read(failure)
  const confirm = read(confirming)
  if (!view) return <Text muted>{problem ?? 'Loading'}</Text>
  const { service, lastResult } = view
  const busy = view.busy !== null
  const running = view.sandboxes.filter((s) => s.status === 'running')
  const orderedSandboxes = [...running, ...view.sandboxes.filter((s) => s.status !== 'running')]
  const ask = (action: 'service.stop' | 'service.restart') =>
    set(confirming, { action, expected: view.runningIds })

  return (
    <Stack gap="md">
      <Row justify="between">
        <Heading>gVisor Sandboxes</Heading>
        <Button variant="ghost" icon="refresh" onPress={refresh}>Refresh</Button>
      </Row>
      {view.busy && <Callout tone="accent" title="Working">{view.busy}</Callout>}
      {problem && <Callout tone="danger" title="Error">{problem}</Callout>}
      {view.error && <Callout tone="warning" title="Sandboxes unavailable">{view.error}</Callout>}
      {lastResult && (
        <Callout
          tone={lastResult.ok ? 'success' : 'danger'}
          title={lastResult.unsafe ? 'UNSANDBOXED AGENT MAY BE RUNNING' : lastResult.ok ? 'Done' : 'Failed'}
        >
          {lastResult.message}
        </Callout>
      )}

      {view.currentWorktree && (() => {
        const cw = view.currentWorktree
        const sandboxedTabs = cw.tabs.filter((t) => t.sandbox !== null).length
        const itemCount = cw.tabs.length + cw.otherSandboxes.length
        return (
          <Card
            title={`Worktree: ${cw.displayName}`}
            description={cw.branch ? `branch ${cw.branch}` : undefined}
          >
            <Stack gap="sm">
              <Row gap="xs" wrap>
                <Badge tone={sandboxedTabs === cw.tabs.length && cw.tabs.length > 0 ? 'success' : 'neutral'}>
                  {sandboxedTabs}/{cw.tabs.length} tab(s) in gVisor
                </Badge>
                {cw.otherSandboxes.length > 0 && (
                  <Badge tone="accent">+{cw.otherSandboxes.length} worktree sandbox(es)</Badge>
                )}
                {cw.inactiveSandboxes > 0 && (
                  <>
                    <Badge tone="neutral">{cw.inactiveSandboxes} exited/stopped</Badge>
                    <Button size="xs" variant="outline" disabled={busy} onPress={() => send('clean')}>
                      Clean up exited/stopped
                    </Button>
                  </>
                )}
              </Row>

              {itemCount === 0 && <Text muted size="sm">No open tabs or running sandboxes in this worktree.</Text>}

              {cw.tabs.map((t, idx) => (
                <Stack key={`tab-${t.terminalId}`} gap="xs">
                  {idx > 0 && <Separator />}
                  <Row justify="between" gap="xs" wrap>
                    <Row gap="xs" wrap>
                      <Text weight="medium" size="sm" truncate>{t.title}</Text>
                      {t.agent && <Badge tone="neutral">{t.agent}</Badge>}
                      {t.agentState && <Badge tone={agentStateTone(t.agentState)}>{t.agentState}</Badge>}
                    </Row>
                    <Row gap="xs" wrap>
                      {t.sandbox ? (
                        <>
                          <Badge tone={sandboxStatusTone(t.sandbox.status)}>{t.sandbox.status}</Badge>
                          {t.sandbox.outdated && <Badge tone="warning">outdated</Badge>}
                        </>
                      ) : t.unattributed ? (
                        <Badge tone="warning">gVisor unlinked</Badge>
                      ) : (
                        <Badge tone={t.agent ? 'warning' : 'neutral'}>no gVisor</Badge>
                      )}
                    </Row>
                  </Row>
                  {t.sandbox && <Text muted size="xs">{sandboxDetailsLine(t.sandbox)}</Text>}
                  <Row gap="xs" wrap>
                    <Button size="xs" variant="ghost" onPress={() => send('terminal.focus', { terminalId: t.terminalId })}>
                      Focus tab
                    </Button>
                    {t.sandbox?.canRestart && (
                      <Button size="xs" disabled={busy} onPress={() => send('sandbox.restart', { id: t.sandbox!.id })}>
                        Restart
                      </Button>
                    )}
                    {t.sandbox?.canStartFresh && !t.sandbox?.canRestart && (
                      <Button size="xs" disabled={busy} onPress={() => send('sandbox.fresh', { id: t.sandbox!.id })}>
                        Start fresh
                      </Button>
                    )}
                    {t.sandbox && (
                      <Button
                        size="xs"
                        tone="danger"
                        variant="outline"
                        disabled={busy}
                        onPress={() => send('sandbox.stop', { id: t.sandbox!.id })}
                      >
                        Stop
                      </Button>
                    )}
                  </Row>
                </Stack>
              ))}

              {cw.otherSandboxes.map((sb, idx) => (
                <Stack key={`other-${sb.id}`} gap="xs">
                  {(cw.tabs.length > 0 || idx > 0) && <Separator />}
                  <Row justify="between" gap="xs" wrap>
                    <Row gap="xs" wrap>
                      <Text weight="medium" size="sm" truncate>{sb.name ?? sb.agent ?? 'shell'}</Text>
                      <Badge tone="neutral">{sb.isNativeChat ? 'native chat' : 'worktree sandbox'}</Badge>
                    </Row>
                    <Row gap="xs" wrap>
                      <Badge tone={sandboxStatusTone(sb.status)}>{sb.status}</Badge>
                      {sb.outdated && <Badge tone="warning">outdated</Badge>}
                    </Row>
                  </Row>
                  <Text muted size="xs">{sandboxDetailsLine(sb)}</Text>
                  {sb.isNativeChat ? (
                    <Row gap="xs" wrap>
                      <Button
                        size="xs"
                        disabled={busy}
                        onPress={() => send('sandbox.recreate', { id: sb.id })}
                      >
                        Recreate
                      </Button>
                    </Row>
                  ) : (
                    <Row gap="xs" wrap>
                      {sb.canRestart && (
                        <Button size="xs" disabled={busy} onPress={() => send('sandbox.restart', { id: sb.id })}>
                          Restart
                        </Button>
                      )}
                      {sb.canStartFresh && !sb.canRestart && (
                        <Button size="xs" disabled={busy} onPress={() => send('sandbox.fresh', { id: sb.id })}>
                          Start fresh
                        </Button>
                      )}
                      <Button
                        size="xs"
                        tone="danger"
                        variant="outline"
                        disabled={busy}
                        onPress={() => send('sandbox.stop', { id: sb.id })}
                      >
                        Stop
                      </Button>
                    </Row>
                  )}
                </Stack>
              ))}
            </Stack>
          </Card>
        )
      })()}

      <Card title="Service: gshelld">
        {!service.supported ? (
          <Text muted>The service is not supported on this platform.</Text>
        ) : (
          <Stack gap="sm">
            <Row gap="xs">
              <Badge tone={service.active ? 'success' : 'warning'}>{service.active ? 'active' : 'inactive'}</Badge>
              <Text muted>{service.pid ? `pid ${service.pid}` : ''} {service.version ?? ''}</Text>
            </Row>
            {service.error && <Text tone="danger">{service.error}</Text>}
            <Row gap="xs" wrap>
              <Button disabled={busy || service.active} onPress={() => send('service.start')}>Start service</Button>
              <Button variant="outline" disabled={busy || !service.active} onPress={() => send('service.reload')}>Reload policy</Button>
              <Button disabled={busy || !service.active} onPress={() => ask('service.stop')}>Stop service</Button>
              <Button disabled={busy || !service.active} onPress={() => ask('service.restart')}>Restart service</Button>
            </Row>
          </Stack>
        )}
      </Card>

      {view.outdatedIds.length > 0 && !confirm && (
        <Callout tone="warning" title={`${view.outdatedIds.length} outdated sandbox(es)`}>
          <Stack gap="xs">
            <Text size="sm">
              {view.resumableOutdatedIds.length} resumable sandbox(es) can be stopped and resumed on the latest gshell-guest build.
            </Text>
            <Row gap="xs">
              <Button
                disabled={busy}
                onPress={() => set(confirming, { action: 'sandboxes.upgrade', expected: view.outdatedIds })}
              >
                Upgrade outdated
              </Button>
            </Row>
          </Stack>
        </Callout>
      )}

      {confirm && (
        <Callout
          tone="warning"
          title={
            confirm.action === 'service.stop'
              ? 'Stop the service?'
              : confirm.action === 'sandboxes.upgrade'
                ? 'Upgrade outdated sandboxes?'
                : 'Restart the service?'
          }
        >
          <Stack gap="xs">
            <Text>
              {confirm.action === 'sandboxes.upgrade'
                ? `${confirm.expected.length} outdated sandbox(es) found.`
                : `${confirm.expected.length} running sandbox(es) are affected.`}
            </Text>
            {(confirm.action === 'sandboxes.upgrade'
              ? running.filter((s) => confirm.expected.includes(s.id))
              : running
            ).map((s) => (
              <Text key={s.id} size="sm">
                {s.id} {s.agent ?? ''} {s.name ?? ''}
                {confirm.action === 'sandboxes.upgrade'
                  ? s.canRestart
                    ? ' - will stop and resume'
                    : ' - left running (not resumable)'
                  : confirm.action === 'service.restart' && !s.canRestart
                    ? ' - will NOT be resumed'
                    : ''}
              </Text>
            ))}
            {confirm.action !== 'sandboxes.upgrade' && view.nativeChatRunning > 0 && (
              <Text tone="warning">{view.nativeChatRunning} native chat sandbox(es) will lose network access.</Text>
            )}
            <Row gap="xs">
              <Button tone="danger" disabled={busy} onPress={() => send(confirm.action, { expected: confirm.expected })}>
                Confirm
              </Button>
              <Button variant="ghost" onPress={() => set(confirming, null)}>Cancel</Button>
            </Row>
          </Stack>
        </Callout>
      )}

      {view.pendingResume.length > 0 && !busy && (
        <Callout tone="warning" title={`${view.pendingResume.length} session(s) not resumed`}>
          <Row gap="xs">
            <Button onPress={() => send('resume.remaining')}>Resume remaining</Button>
            <Button variant="ghost" onPress={() => send('resume.discard')}>Discard</Button>
          </Row>
        </Callout>
      )}

      <Row justify="between" gap="xs" wrap>
        <Text muted size="sm">
          Sandboxes: {running.length} running
          {view.inactiveCount > 0 ? `, ${view.inactiveCount} exited/stopped` : ''}
        </Text>
        <Button
          variant={view.inactiveCount > 0 ? 'outline' : 'ghost'}
          disabled={busy || view.inactiveCount === 0}
          onPress={() => send('clean')}
        >
          {view.inactiveCount > 0
            ? `Clean up exited/stopped (${view.inactiveCount})`
            : 'Clean up exited/stopped'}
        </Button>
      </Row>

      {orderedSandboxes.length === 0 && <Text muted>No sandboxes.</Text>}
      {orderedSandboxes.map((s) => (
        <Card key={s.id} title={`${s.agent ?? 'shell'} ${s.name ?? ''}`}>
          <Stack gap="xs">
            <Row gap="xs">
              <Text muted size="sm">
                {s.id} - {s.status === 'running' ? age(s.createdAt) : s.status}
                {s.status === 'running' && !s.linked ? ` - ${s.reason ?? 'not linked to Orca'}` : ''}
              </Text>
              <Badge tone={sandboxStatusTone(s.status)}>{s.status}</Badge>
              {s.status === 'running' && s.outdated && <Badge tone="warning">outdated</Badge>}
            </Row>
            {s.status === 'running' && (
              <Row gap="xs" wrap>
                {s.canRestart && (
                  <Button disabled={busy} onPress={() => send('sandbox.restart', { id: s.id })}>Restart</Button>
                )}
                {s.canStartFresh && (
                  <Button disabled={busy} onPress={() => send('sandbox.fresh', { id: s.id })}>Start fresh</Button>
                )}
                <Button tone="danger" variant="outline" disabled={busy} onPress={() => send('sandbox.stop', { id: s.id })}>
                  Stop
                </Button>
                {s.linked && (
                  <Button variant="ghost" onPress={() => send('sandbox.focus', { id: s.id })}>Show terminal</Button>
                )}
              </Row>
            )}
          </Stack>
        </Card>
      ))}
    </Stack>
  )
}
