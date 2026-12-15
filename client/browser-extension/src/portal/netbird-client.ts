import { TimeoutError, normalizeError, withTimeout, type NetBirdError, type NetBirdErrorCode } from '../shared/netbird-errors.ts'
import { checkRequestUrl, toResponseView, type ResponseView } from '../shared/netbird-request.ts'
import type {
  NetBirdClientConstructor,
  NetBirdClientHandle,
  NetBirdClientOptions,
  NetBirdIdentity,
  NetBirdStatus,
  ProxyResponse,
} from '../shared/netbird-types.ts'

/** M0 credentials. The value lives only in memory and is never stored or logged. */
export interface Credential {
  kind: 'setupKey' | 'jwt'
  value: string
}

export interface ConnectConfig {
  managementURL: string
  deviceName: string
  /** Optional when `identity` is set: an already registered peer logs in with its keys alone. */
  credential?: Credential
  /** Persisted peer keys; may accompany a JWT or setup key. */
  identity?: NetBirdIdentity
  /** Saved IdP/control endpoints protected from portal HTTP dials. */
  protectedEndpoints?: string[]
}

export type ClientState = 'idle' | 'connecting' | 'connected' | 'stopping' | 'failed'

export type Result<T> = { ok: true; value: T } | { ok: false; error: NetBirdError }

export interface Timeouts {
  create: number
  start: number
  stop: number
  status: number
  request: number
}

// Slightly above Go's own limits (start 30 s, stop 10 s, proxyRequest 30 s: main.go:32-33,
// http.go:18) so Go's more specific error wins when it responds in time.
export const DEFAULT_TIMEOUTS: Timeouts = { create: 15_000, start: 45_000, stop: 15_000, status: 10_000, request: 35_000 }

const fail = (code: NetBirdErrorCode, message: string): { ok: false; error: NetBirdError } => ({
  ok: false,
  error: { code, message },
})

/** Go returns a bare "error: ..." string instead of a promise on some argument errors (main.go:378-380). */
async function settle<T>(value: unknown): Promise<T> {
  if (typeof value === 'string') throw value
  return (await value) as T
}

export class PortalClient {
  private handle: NetBirdClientHandle | undefined
  private stopping: Promise<Result<void>> | undefined
  private current: ClientState = 'idle'
  private readonly ctor: NetBirdClientConstructor
  private readonly onState: (state: ClientState) => void
  private readonly timeouts: Timeouts

  // No parameter properties: Node's type stripping, which runs the tests, rejects them.
  constructor(ctor: NetBirdClientConstructor, onState: (state: ClientState) => void = () => {}, timeouts: Timeouts = DEFAULT_TIMEOUTS) {
    this.ctor = ctor
    this.onState = onState
    this.timeouts = timeouts
  }

  get state(): ClientState {
    return this.current
  }

  sessionDeadline(): string | null {
    return this.handle?.sessionDeadline() ?? null
  }

  async extendAuthSession(jwt: string): Promise<{ deadline: string | null }> {
    if (!this.handle) throw { code: 'FailedPrecondition' }
    try {
      return await withTimeout(this.handle.extendAuthSession(jwt), 35_000, 'Extending session')
    } catch (e) {
      const { code, message } = (e ?? {}) as { code?: unknown; message?: unknown }
      if (code === 'Unauthenticated' && typeof message === 'string' && /already registered by a different user/i.test(message)) {
        throw { code: 'account_changed' }
      }
      throw { code: code === 'FailedPrecondition' || code === 'NotFound' ? code : 'extension_failed' }
    }
  }

  private setState(state: ClientState): void {
    this.current = state
    this.onState(state)
  }

  /** Creates and starts the Go client. The credential is dropped when this returns. */
  async connect(config: ConnectConfig): Promise<Result<void>> {
    if (this.current === 'connecting' || this.current === 'connected' || this.current === 'stopping') {
      return fail('already_started', `Cannot connect while ${this.current}`)
    }
    const managementURL = config.managementURL.trim()
    const { credential, identity, protectedEndpoints } = config
    const secret = credential?.value.trim() ?? ''
    // Go falls back to its built-in default server for an empty URL, which must never happen here.
    if (managementURL === '') return fail('invalid_argument', 'Management URL is not configured')
    if (credential === undefined && identity === undefined) return fail('invalid_argument', 'A credential or a saved identity is required')
    if (credential !== undefined && secret === '') return fail('invalid_argument', 'Enter a setup key or JWT')

    const options: NetBirdClientOptions = {
      managementURL,
      deviceName: config.deviceName,
      ...(credential === undefined ? {} : credential.kind === 'jwt' ? { jwtToken: secret } : { setupKey: secret }),
      ...(identity === undefined ? {} : { identity }),
      ...(protectedEndpoints === undefined || protectedEndpoints.length === 0 ? {} : { protectedEndpoints }),
    }
    // Go errors name fields, not values, but never let a key or token reach the UI.
    const secrets = identity === undefined ? [secret] : [secret, identity.wireguardKey, identity.authKey, identity.sshKey]
    this.setState('connecting')

    let handle: NetBirdClientHandle
    try {
      handle = await withTimeout((async () => new this.ctor(options))(), this.timeouts.create, 'Creating client')
    } catch (e) {
      this.setState('failed')
      return { ok: false, error: normalizeError(e, 'create_failed', secrets) }
    }

    try {
      await withTimeout(settle(handle.start()), this.timeouts.start, 'Starting client')
    } catch (e) {
      this.setState('failed')
      // After our timeout Go may still be starting. Its Stop waits for Start to finish, so this
      // also tears down a client that came up late; the outcome is irrelevant here. A start that
      // Go itself rejected needs no stop, and one would only log "client not started".
      if (e instanceof TimeoutError) {
        void withTimeout(settle(handle.stop()), this.timeouts.stop, 'Stopping client').catch(() => {})
      }
      return { ok: false, error: normalizeError(e, 'start_failed', secrets) }
    }

    this.handle = handle
    this.setState('connected')
    return { ok: true, value: undefined }
  }

  /** Stops the client. Safe to call in any state and more than once. */
  disconnect(): Promise<Result<void>> {
    this.stopping ??= this.stop().finally(() => {
      this.stopping = undefined
    })
    return this.stopping
  }

  private async stop(): Promise<Result<void>> {
    const handle = this.handle
    this.handle = undefined
    if (handle === undefined) {
      if (this.current === 'failed') this.setState('idle')
      return { ok: true, value: undefined }
    }
    this.setState('stopping')
    try {
      await withTimeout(settle(handle.stop()), this.timeouts.stop, 'Stopping client')
      return { ok: true, value: undefined }
    } catch (e) {
      return { ok: false, error: normalizeError(e, 'stop_failed') }
    } finally {
      // Go clears its own handle even when Stop times out (embed.go Stop), so there is nothing to retry.
      this.setState('idle')
    }
  }

  async status(): Promise<Result<NetBirdStatus>> {
    const handle = this.handle
    if (handle === undefined) return fail('not_started', 'Not connected')
    try {
      const status = await withTimeout(settle<NetBirdStatus>(handle.status()), this.timeouts.status, 'Reading status')
      if (typeof status !== 'object' || status === null) return fail('status_failed', 'Unexpected status value')
      return { ok: true, value: status }
    } catch (e) {
      return { ok: false, error: normalizeError(e, 'status_failed') }
    }
  }

  /** GET through the tunnel. Never throws and never hangs past the request timeout. */
  async request(url: string): Promise<Result<ResponseView>> {
    const handle = this.handle
    if (handle === undefined) return fail('not_started', 'Not connected')
    const checked = checkRequestUrl(url)
    if (!checked.ok) return checked
    try {
      const response = await withTimeout(
        settle<ProxyResponse>(handle.proxyRequest({ url: checked.url, method: 'GET' })),
        this.timeouts.request,
        'Request',
      )
      if (typeof response !== 'object' || response === null || typeof response.status !== 'number') {
        return fail('request_failed', 'Unexpected response value')
      }
      return { ok: true, value: toResponseView(response) }
    } catch (e) {
      return { ok: false, error: normalizeError(e, 'request_failed') }
    }
  }
}

/** Timer functions startPolling uses, injectable so tests do not depend on real time. */
export interface Timers {
  setTimeout(fn: () => void, ms: number): unknown
  clearTimeout(handle: unknown): void
}

const realTimers: Timers = {
  setTimeout: (fn, ms) => setTimeout(fn, ms),
  clearTimeout: (handle) => clearTimeout(handle as ReturnType<typeof setTimeout>),
}

/**
 * Calls `poll` now and then `intervalMs` after each result, never overlapping.
 * `poll` must not reject. Returns a function that stops the loop.
 */
export function startPolling<T>(
  poll: () => Promise<T>,
  intervalMs: number,
  onResult: (value: T) => void,
  timers: Timers = realTimers,
): () => void {
  let stopped = false
  let timer: unknown
  const tick = async (): Promise<void> => {
    const value = await poll()
    if (stopped) return
    onResult(value)
    timer = timers.setTimeout(() => void tick(), intervalMs)
  }
  void tick()
  return () => {
    stopped = true
    timers.clearTimeout(timer)
  }
}
