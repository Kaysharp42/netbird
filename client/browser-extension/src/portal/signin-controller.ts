// Drives the sign-in state machine (signin.ts) against its collaborators:
// getSSOFlow and generateIdentity (WASM globals), the PKCE and device flows,
// chrome.permissions, storage and the PortalClient. Everything external is
// injected, so the whole sign-in runs in unit tests. It runs in the portal tab:
// the popup closes when the auth window takes focus.

import { withTimeout } from '../shared/netbird-errors.ts'
import type { GetSSOFlowOptions, SSOFlow } from '../shared/netbird-types.ts'
import type { DeviceCodeInfo } from '../shared/oauth/device.ts'
import { originPattern } from '../shared/settings.ts'
import { DEFAULT_DEVICE_NAME, StorageKey } from '../shared/storage.ts'
import type { PortalConfig } from './config.ts'
import { assessStored, loadStoredIdentity, resolveIdentity, type Availability, type KeyValueStore, type TokenKind } from './identity.ts'
import type { ConnectConfig, Result } from './netbird-client.ts'
import {
  describeClientError,
  describeFailure,
  initialState,
  isBusy,
  isLoginRequired,
  parseSSOFlow,
  reduce,
  requiredOrigins,
  type SignInEvent,
  type SignInState,
} from './signin.ts'

// Go limits getSSOFlow to 30 s (sso_js.go); a little more so Go's own error wins.
const FLOW_FETCH_TIMEOUT_MS = 35_000

/** Token endpoint result the flows return (PkceResult and DeviceResult). */
export interface AuthResult {
  jwt: string
  refreshToken?: string
  expiresIn?: number
  email?: string
  subject: string
}

/** What T1.9 receives after a successful interactive sign-in. In memory only: the controller keeps no copy. */
export interface SessionInfo extends AuthResult {
  tokenKind: TokenKind
  managementURL: string
}

/** Hook for T1.9: persist the refresh token and session deadline, schedule extendAuthSession. */
export type SessionHook = (session: SessionInfo) => void | Promise<void>

export interface ClientPort {
  connect(config: ConnectConfig): Promise<Result<void>>
  disconnect(): Promise<Result<void>>
}

export interface SignInDeps {
  getSSOFlow: (options: GetSSOFlowOptions) => Promise<unknown>
  generateIdentity: () => Promise<unknown>
  runPkce: (flow: SSOFlow, signal: AbortSignal) => Promise<AuthResult>
  runDevice: (flow: SSOFlow, signal: AbortSignal, onCode: (code: DeviceCodeInfo) => void) => Promise<AuthResult>
  permissions: {
    contains(origins: string[]): Promise<boolean>
    request(origins: string[]): Promise<boolean>
  }
  store: KeyValueStore
  client: ClientPort
  /** `__DEV__`: allows http endpoints for a local mock IdP. */
  allowHttp: boolean
  /** chrome.identity.getRedirectURL(), shown to admins when the IdP rejects it. */
  redirectUri: string
  onState: (state: SignInState) => void
  onSession?: SessionHook
}

interface Pending {
  url: string
  flow: SSOFlow
  origins: string[]
  run: AbortController
}

export class SignInController {
  private current: SignInState = initialState
  private config: PortalConfig = { managementURL: undefined, deviceName: DEFAULT_DEVICE_NAME, invalid: undefined }
  private run: AbortController | undefined
  private pending: Pending | undefined
  private readonly deps: SignInDeps

  constructor(deps: SignInDeps) {
    this.deps = deps
  }

  get state(): SignInState {
    return this.current
  }

  private dispatch(event: SignInEvent): boolean {
    const next = reduce(this.current, event)
    if (next === this.current) return false
    this.current = next
    this.deps.onState(next)
    return true
  }

  private async availability(): Promise<Availability> {
    const url = this.config.managementURL
    return url === undefined ? { canReconnect: false } : assessStored(await this.deps.store.get(StorageKey.peerIdentity), url)
  }

  private async refresh(force: boolean): Promise<void> {
    const availability = await this.availability()
    if (!force && isBusy(this.current)) return
    this.dispatch({ type: 'config', managementURL: this.config.managementURL, reason: this.config.invalid, availability })
  }

  /**
   * Applies stored settings. A different management URL (or none) stops
   * anything in progress, including a running client: the identity was wiped
   * for the old server and must not keep a peer alive there (TM-39, TM-41).
   */
  async setConfig(config: PortalConfig): Promise<void> {
    const urlChanged = config.managementURL !== this.config.managementURL
    const hadURL = this.config.managementURL !== undefined
    this.config = config
    if (urlChanged) {
      this.run?.abort()
      this.run = undefined
      this.pending = undefined
      if (hadURL) await this.deps.client.disconnect()
    } else if (this.current.kind !== 'not-configured' && this.current.kind !== 'ready') {
      return
    }
    await this.refresh(urlChanged)
  }

  private fail(run: AbortController, e: unknown): void {
    if (run.signal.aborted) return
    this.dispatch({ type: 'failed', error: { message: describeFailure(e, { redirectUri: this.deps.redirectUri }), retry: 'sign-in' } })
  }

  /** Step one of sign-in, from the "Sign in" click. Stops at "Continue" when host access is missing. */
  async beginSignIn(forceDevice = false): Promise<void> {
    const url = this.config.managementURL
    if (url === undefined) return
    if (!this.dispatch({ type: 'signInRequested' })) return
    const run = new AbortController()
    this.run = run
    try {
      const flow = await this.fetchFlow(url, forceDevice)
      if (run.signal.aborted) return
      const missing = await this.missingOrigins(url, requiredOrigins(flow, this.deps.allowHttp))
      if (run.signal.aborted) return
      if (missing.length > 0) {
        this.pending = { url, flow, origins: missing, run }
        this.dispatch({ type: 'permissionNeeded', origins: missing })
        return
      }
      await this.runFlow(url, flow, run)
    } catch (e) {
      this.fail(run, e)
    }
  }

  private async fetchFlow(url: string, forceDevice: boolean): Promise<SSOFlow> {
    const options: GetSSOFlowOptions = { managementURL: url, forceDevice }
    // The identity goes along whenever it belongs to this server, always with sessionExtend.
    const stored = await loadStoredIdentity(this.deps.store)
    if (stored.ok && stored.value.managementURL === url) {
      options.identity = stored.value.identity
      options.sessionExtend = true
    }
    const raw = await withTimeout(
      Promise.resolve().then(() => this.deps.getSSOFlow(options)),
      FLOW_FETCH_TIMEOUT_MS,
      'Fetching the sign-in configuration',
    )
    return parseSSOFlow(raw)
  }

  private async missingOrigins(url: string, flowOrigins: string[]): Promise<string[]> {
    const wanted = new Set(flowOrigins)
    const mgmt = originPattern(url)
    if (mgmt !== null) wanted.add(mgmt)
    const missing: string[] = []
    for (const pattern of wanted) {
      if (!(await this.deps.permissions.contains([pattern]))) missing.push(pattern)
    }
    return missing
  }

  /** Step two, from the "Continue" click: the permission request must be the first thing that happens. */
  async continueSignIn(): Promise<void> {
    const pending = this.pending
    if (pending === undefined || this.current.kind !== 'awaiting-permission') return
    this.pending = undefined
    // The browser grants permissions only inside a user gesture, which is gone after any await.
    let request: Promise<boolean>
    try {
      request = Promise.resolve(this.deps.permissions.request(pending.origins))
    } catch (e) {
      request = Promise.reject(e)
    }
    try {
      const granted = await request
      if (pending.run.signal.aborted) return
      if (!granted) {
        this.dispatch({ type: 'failed', error: { message: 'Access was not granted, so sign-in cannot continue. Try again and allow access.', retry: 'sign-in' } })
        return
      }
      await this.runFlow(pending.url, pending.flow, pending.run)
    } catch (e) {
      this.fail(pending.run, e)
    }
  }

  private async runFlow(url: string, flow: SSOFlow, run: AbortController): Promise<void> {
    this.dispatch({ type: 'flowStarted', flowKind: flow.kind })
    const result =
      flow.kind === 'pkce'
        ? await this.deps.runPkce(flow, run.signal)
        : await this.deps.runDevice(flow, run.signal, (code) => {
            if (!run.signal.aborted) this.dispatch({ type: 'deviceCode', code })
          })
    if (run.signal.aborted) return
    this.dispatch({ type: 'tokenObtained' })
    await this.startWithToken(url, flow, result, run)
  }

  private async startWithToken(url: string, flow: SSOFlow, result: AuthResult, run: AbortController): Promise<void> {
    const tokenKind: TokenKind = flow.useIDToken ? 'id' : 'access'
    // Wipes a mismatched identity (TM-37) before any client exists.
    const resolved = await resolveIdentity(this.deps.store, this.deps.generateIdentity, {
      managementURL: url,
      kind: tokenKind,
      subject: result.subject,
      email: result.email,
    })
    if (run.signal.aborted) return

    const started = await this.deps.client.connect({
      managementURL: url,
      deviceName: this.config.deviceName,
      credential: { kind: 'jwt', value: result.jwt },
      identity: resolved.identity,
    })
    if (run.signal.aborted) {
      await this.deps.client.disconnect()
      return
    }
    if (!started.ok) {
      this.dispatch({ type: 'failed', error: { message: describeClientError(started.error), retry: 'sign-in' }, notice: resolved.notice })
      return
    }
    this.dispatch({ type: 'connected', email: result.email, notice: resolved.notice })
    try {
      await this.deps.onSession?.({ ...result, tokenKind, managementURL: url })
    } catch {
      // T1.9 owns what happens when persisting the session fails; the client is already connected.
    }
  }

  /** Starts with the saved identity alone. A refused login falls back to sign-in (identity kept). */
  async reconnect(): Promise<void> {
    const url = this.config.managementURL
    if (url === undefined) return
    if (!this.dispatch({ type: 'reconnectRequested' })) return
    const run = new AbortController()
    this.run = run
    try {
      const stored = await loadStoredIdentity(this.deps.store)
      if (run.signal.aborted) return
      if (!stored.ok || stored.value.managementURL !== url) {
        this.dispatch({ type: 'needsSignIn', notice: 'The saved device identity cannot be used with this server. Sign in again.' })
        return
      }
      const result = await this.deps.client.connect({ managementURL: url, deviceName: this.config.deviceName, identity: stored.value.identity })
      if (run.signal.aborted) {
        await this.deps.client.disconnect()
        return
      }
      if (result.ok) {
        this.dispatch({ type: 'connected', email: stored.value.email })
      } else if (isLoginRequired(result.error)) {
        this.dispatch({ type: 'needsSignIn', notice: 'Your saved session is no longer valid. Sign in again; this device keeps its identity if you are the same user.' })
      } else {
        this.dispatch({ type: 'failed', error: { message: describeClientError(result.error), retry: 'reconnect' }, canReconnect: true })
      }
    } catch (e) {
      this.fail(run, e)
    }
  }

  /** Abandons a sign-in that is waiting for the user, the IdP or a permission. */
  async cancel(): Promise<void> {
    this.run?.abort()
    this.pending = undefined
    this.dispatch({ type: 'stopped', availability: await this.availability() })
  }

  /** Stops the client and keeps the identity. T1.9 adds token and identity wiping. */
  async signOut(): Promise<void> {
    this.run?.abort()
    this.pending = undefined
    await this.deps.client.disconnect()
    this.dispatch({ type: 'stopped', availability: await this.availability() })
  }
}
