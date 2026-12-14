import type { NetBirdClientHandle, SSOFlow } from '../shared/netbird-types.ts'
import { refreshToken } from '../shared/oauth/refresh.ts'
import { OAuthError } from '../shared/oauth/token.ts'
import type { StoredIdentity } from './identity.ts'
import { grantFor, type Grant, type SessionStore } from './session-store.ts'
import type { AuthResult } from './signin-controller.ts'

const MINUTE = 60_000
// Desktop sessionwatch.WarningLead. Its two-minute fallback is covered by the ongoing countdown.
const LEAD = 10 * MINUTE
const EXPIRED = 'Your session expired. Sign in again to reconnect this device.'

interface SessionDeps {
  client: Pick<NetBirdClientHandle, 'sessionDeadline' | 'extendAuthSession'>
  store: SessionStore
  allowInsecureHttp: boolean
  flow: (device: boolean) => Promise<SSOFlow>
  changed: () => void
  end: (forget: boolean, notice: string) => void
}

interface Active {
  owner: StoredIdentity
  abort: AbortController
  deadline: number | null
  grant?: Grant
  attempted: boolean
  busy: boolean
  generation: number
  silent?: Promise<void>
}

type Renewal = { flow: SSOFlow; result: AuthResult; generation: number; signal: AbortSignal } | { grant: Grant }

export class SessionManager {
  private readonly deps: SessionDeps
  private active?: Active
  private timer?: ReturnType<typeof setTimeout>
  minutes?: number

  constructor(deps: SessionDeps) {
    this.deps = deps
  }

  async start(owner: StoredIdentity, initial?: { flow: SSOFlow; refreshToken?: string }): Promise<void> {
    this.stop()
    const active: Active = { owner, abort: new AbortController(), deadline: null, attempted: false, busy: true, generation: 0 }
    this.active = active
    active.grant = initial ? grantFor(initial.flow, initial.refreshToken) : await this.deps.store.load(owner)
    if (this.active !== active) return
    active.deadline = parseDeadline(this.deps.client.sessionDeadline())
    await this.save(active)
    active.busy = false
    this.schedule(active)
  }

  stop(): void {
    clearTimeout(this.timer)
    this.active?.abort.abort()
    if (this.active) this.active.grant = undefined
    this.active = undefined
    this.minutes = undefined
  }

  private end(forget: boolean, notice: string): void {
    this.stop()
    this.deps.end(forget, notice)
  }

  private save(active: Active): Promise<void> {
    return this.deps.store.save(active.owner, active.deadline, active.grant, active.abort.signal)
  }

  /** Status can change the deadline independently of an extension, including disabling expiry. */
  update(value: string | null): void {
    const active = this.active
    if (!active || active.busy) return
    const next = parseDeadline(value)
    if (next === active.deadline) {
      this.live(active)
      return
    }
    active.deadline = next
    active.attempted = false
    this.schedule(active)
    void this.save(active).catch(() => {
      if (this.active === active) this.end(false, 'Could not save your session. Sign in again.')
    })
  }

  private schedule(active: Active): void {
    if (this.active !== active) return
    clearTimeout(this.timer)
    const remaining = active.deadline === null ? Infinity : active.deadline - Date.now()
    if (remaining <= 0) return this.end(false, EXPIRED)
    const near = remaining <= LEAD
    const silent = near && !active.attempted && !active.busy && active.grant !== undefined
    this.minutes = near && !silent && !active.busy ? Math.ceil(remaining / MINUTE) : undefined
    this.deps.changed()
    if (active.deadline === null) return
    // Keep an expiry timer even while the IdP or management is pending. Cap long browser timers.
    const delay = near ? (remaining % MINUTE || MINUTE) : Math.min(remaining - LEAD, 2 ** 31 - 1)
    this.timer = setTimeout(() => this.schedule(active), delay)
    if (silent && active.grant) active.silent = this.renew(active, { grant: active.grant })
  }

  /** Capture the session before discovery, permission prompts or interactive SSO can yield. */
  beginExtension() {
    const active = this.active
    if (!active || this.minutes === undefined) return
    const generation = active.generation
    return async (flow: SSOFlow, result: AuthResult, signal: AbortSignal): Promise<void> => {
      if (active.silent) await active.silent
      if (signal.aborted || !this.live(active) || active.busy) return
      await this.renew(active, { flow, result, generation, signal })
    }
  }

  private live(active: Active): boolean {
    if (this.active !== active) return false
    if (active.deadline === null || active.deadline > Date.now()) return true
    this.end(false, EXPIRED)
    return false
  }

  private async renew(active: Active, request: Renewal): Promise<void> {
    active.busy = true
    if ('grant' in request) active.attempted = true
    const { owner } = active
    try {
      const flow = 'flow' in request ? request.flow : await this.deps.flow(request.grant.device)
      if (!this.live(active)) return
      if ((flow.useIDToken ? 'id' : 'access') !== owner.kind) return this.end(true, 'The sign-in method changed. Sign in again.')
      // Never send a stored grant to a replacement provider or a storage-supplied URL.
      if ('grant' in request) {
        const { endpoint, clientID, audience } = request.grant
        if (flow.tokenEndpoint !== endpoint || flow.clientID !== clientID || flow.audience !== audience) throw new Error('Provider changed')
      }
      await this.deps.store.check(owner)
      if (!this.live(active) || ('signal' in request && request.signal.aborted)) return
      const result = 'result' in request
        ? request.result
        : await refreshToken(flow, request.grant.token, active.abort.signal, fetch, this.deps.allowInsecureHttp)
      if (!this.live(active)) return
      if (result.subject !== owner.subject) return this.end(true, 'The account changed. Sign in again to register this device.')
      if ('result' in request) {
        if (request.generation !== active.generation || active.deadline === null || active.deadline - Date.now() > LEAD) return
        active.attempted = true
      }
      active.grant = grantFor(flow, result.refreshToken) ?? active.grant
      await this.save(active) // A rotated grant must be durable before its JWT is used.
      if (!this.live(active) || ('signal' in request && request.signal.aborted)) return
      const { deadline } = await this.deps.client.extendAuthSession(result.jwt)
      if (!this.live(active)) return
      // Management already accepted this extension, even if persisting its deadline fails.
      active.generation++
      active.deadline = parseDeadline(deadline)
      // A server issuing very short sessions must not cause a tight refresh loop.
      active.attempted = active.deadline !== null && active.deadline - Date.now() <= LEAD
      await this.save(active)
    } catch (e) {
      if (!this.live(active)) return
      const code = (e as { code?: string } | null)?.code
      if (code === 'account_changed') return this.end(true, 'The account changed. Sign in again to register this device.')
      if (code === 'FailedPrecondition' || code === 'NotFound') return this.end(false, EXPIRED)
      if ('grant' in request && e instanceof OAuthError && e.code === 'idp_error') {
        active.grant = undefined
        try {
          await this.save(active)
        } catch {
          if (this.active === active) this.end(false, 'Could not update your session. Sign in again.')
        }
      }
      if ('result' in request) throw new Error('Session extension failed. Try signing in again.')
    } finally {
      active.silent = undefined
      active.busy = false
      this.schedule(active)
    }
  }
}

function parseDeadline(value: string | null): number | null {
  if (value === null) return null
  const ms = Date.parse(value)
  return Number.isFinite(ms) ? ms : 0
}
