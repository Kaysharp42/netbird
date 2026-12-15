// Sign-in state machine and the message mapping around it. Pure: no chrome.*, no
// network, no timers, so every transition and every message is unit tested.
// signin-controller.ts drives it.

import { TimeoutError, normalizeError, type NetBirdError } from '../shared/netbird-errors.ts'
import type { SSOErrorCode, SSOFlow } from '../shared/netbird-types.ts'
import type { DeviceCodeInfo } from '../shared/oauth/device.ts'
import { OAuthError, assertHttpsEndpoint, safeIdpText } from '../shared/oauth/token.ts'
import { originPattern } from '../shared/settings.ts'
import type { Availability } from './identity.ts'

export interface SignInError {
  message: string
  /** Which action the error state offers first. */
  retry: 'sign-in' | 'reconnect'
}

export type SignInState =
  | { kind: 'not-configured'; reason: string }
  | ({ kind: 'ready'; notice?: string } & Availability)
  | { kind: 'fetching-flow' }
  /** Host access is missing. The grant needs a fresh click, so this waits for "Continue". */
  | { kind: 'awaiting-permission'; origins: string[] }
  | { kind: 'pkce' }
  /** `code` is absent until the IdP has answered the device authorization request. */
  | { kind: 'device-code'; code?: DeviceCodeInfo }
  | { kind: 'starting-client'; reconnect: boolean }
  | { kind: 'connected'; email?: string; notice?: string }
  | { kind: 'error'; error: SignInError; canReconnect: boolean; notice?: string }

export type SignInEvent =
  | { type: 'config'; managementURL: string | undefined; reason?: string; availability: Availability }
  | { type: 'signInRequested' }
  | { type: 'extendRequested' }
  | { type: 'resumed'; email?: string; notice?: string }
  | { type: 'permissionNeeded'; origins: string[] }
  | { type: 'flowStarted'; flowKind: SSOFlow['kind'] }
  | { type: 'deviceCode'; code: DeviceCodeInfo }
  | { type: 'tokenObtained' }
  | { type: 'reconnectRequested' }
  | { type: 'connected'; email?: string; notice?: string }
  | { type: 'failed'; error: SignInError; canReconnect?: boolean; notice?: string }
  /** The saved session is no longer accepted: go back to sign-in (the identity is kept). */
  | { type: 'needsSignIn'; notice: string }
  | { type: 'stopped'; availability: Availability }

const NO_URL = 'No management URL is configured. Set it in the settings before signing in.'

export const initialState: SignInState = { kind: 'not-configured', reason: NO_URL }

/** In-progress states: the portal is waiting on something, so a second sign-in must not start. */
export function isBusy(state: SignInState): boolean {
  switch (state.kind) {
    case 'fetching-flow':
    case 'awaiting-permission':
    case 'pkce':
    case 'device-code':
    case 'starting-client':
    case 'connected':
      return true
    default:
      return false
  }
}

const inFlow = (s: SignInState): boolean =>
  s.kind === 'fetching-flow' || s.kind === 'awaiting-permission' || s.kind === 'pkce' || s.kind === 'device-code'

/** Returns the same object when the event is not valid in `state`, so callers can detect a refused transition. */
export function reduce(state: SignInState, event: SignInEvent): SignInState {
  switch (event.type) {
    case 'config':
      return event.managementURL === undefined
        ? { kind: 'not-configured', reason: event.reason ?? NO_URL }
        : { kind: 'ready', ...event.availability }
    case 'signInRequested':
      return state.kind === 'ready' || state.kind === 'error' ? { kind: 'fetching-flow' } : state
    case 'extendRequested':
      return state.kind === 'connected' ? { kind: 'fetching-flow' } : state
    case 'resumed':
      // Session extension also passes through starting-client after tokenObtained.
      return inFlow(state) || (state.kind === 'starting-client' && !state.reconnect)
        ? { kind: 'connected', email: event.email, notice: event.notice }
        : state
    case 'permissionNeeded':
      return state.kind === 'fetching-flow' ? { kind: 'awaiting-permission', origins: event.origins } : state
    case 'flowStarted':
      if (state.kind !== 'fetching-flow' && state.kind !== 'awaiting-permission') return state
      return event.flowKind === 'pkce' ? { kind: 'pkce' } : { kind: 'device-code' }
    case 'deviceCode':
      return state.kind === 'device-code' ? { kind: 'device-code', code: event.code } : state
    case 'tokenObtained':
      return state.kind === 'pkce' || state.kind === 'device-code' ? { kind: 'starting-client', reconnect: false } : state
    case 'reconnectRequested':
      return (state.kind === 'ready' && state.canReconnect) || (state.kind === 'error' && state.canReconnect)
        ? { kind: 'starting-client', reconnect: true }
        : state
    case 'connected':
      return state.kind === 'starting-client' ? { kind: 'connected', email: event.email, notice: event.notice } : state
    case 'failed':
      if (!inFlow(state) && state.kind !== 'starting-client') return state
      return { kind: 'error', error: event.error, canReconnect: event.canReconnect ?? false, notice: event.notice }
    case 'needsSignIn':
      return state.kind === 'starting-client' ? { kind: 'ready', canReconnect: false, notice: event.notice } : state
    case 'stopped':
      // Cancelling a sign-in or signing out from any state ends at ready, except while the client is starting.
      return state.kind === 'starting-client' || state.kind === 'not-configured' ? state : { kind: 'ready', ...event.availability }
  }
}

export interface SignInView {
  status: string
  busy: boolean
  /** Label of the primary button, when shown. */
  signIn?: string
  useDeviceCode: boolean
  reconnect: boolean
  /** Reconnect label, for an error that came from a reconnect. */
  reconnectLabel: string
  /** "Continue", the click that carries the permission grant. */
  proceed: boolean
  cancel: boolean
  signOut: boolean
  notice?: string
  error?: string
  /** Hosts that need access, for display. */
  hosts: string[]
  code?: DeviceCodeInfo
  email?: string
}

function hostOf(pattern: string): string {
  return pattern.replace(/^[a-z]+:\/\//, '').replace(/\/\*$/, '')
}

/** Everything the UI shows for a state. The DOM code only maps these fields onto elements. */
export function describeState(state: SignInState): SignInView {
  const base: SignInView = { status: '', busy: false, useDeviceCode: false, reconnect: false, reconnectLabel: 'Reconnect', proceed: false, cancel: false, signOut: false, hosts: [] }
  switch (state.kind) {
    case 'not-configured':
      return { ...base, status: state.reason }
    case 'ready': {
      const view: SignInView = { ...base, status: 'Not signed in.', signIn: 'Sign in', useDeviceCode: true, reconnect: state.canReconnect }
      if (state.canReconnect) view.status = state.email ? `This device is registered for ${state.email}. Reconnect, or sign in again.` : 'This device is registered. Reconnect, or sign in again.'
      if (state.notice !== undefined) view.notice = state.notice
      return view
    }
    case 'fetching-flow':
      return { ...base, status: 'Asking the NetBird server how to sign in...', busy: true, cancel: true }
    case 'awaiting-permission':
      return {
        ...base,
        status: 'To sign in, this extension needs access to the identity provider. Review the addresses below, then continue.',
        proceed: true,
        cancel: true,
        hosts: state.origins.map(hostOf),
      }
    case 'pkce':
      return { ...base, status: 'Finish signing in in the sign-in window.', busy: true, cancel: true }
    case 'device-code':
      return state.code
        ? {
            ...base,
            status: 'Enter this code on the sign-in page that opened in a new tab.',
            busy: true,
            cancel: true,
            code: state.code,
          }
        : { ...base, status: 'Requesting a device code...', busy: true, cancel: true }
    case 'starting-client':
      return { ...base, status: state.reconnect ? 'Reconnecting...' : 'Signed in. Starting the NetBird client...', busy: true }
    case 'connected': {
      const view: SignInView = { ...base, status: state.email ? `Connected. Signed in as ${state.email}.` : 'Connected.', signOut: true }
      if (state.email !== undefined) view.email = state.email
      if (state.notice !== undefined) view.notice = state.notice
      return view
    }
    case 'error': {
      const view: SignInView = {
        ...base,
        status: 'Sign-in did not complete.',
        error: state.error.message,
        signIn: 'Try again',
        useDeviceCode: true,
        reconnect: state.canReconnect && state.error.retry === 'reconnect',
        reconnectLabel: 'Try reconnecting again',
      }
      if (state.notice !== undefined) view.notice = state.notice
      return view
    }
  }
}

// ---- getSSOFlow result and the origins it needs ----

function str(v: unknown): string | undefined {
  return typeof v === 'string' ? v : undefined
}

/** Builds a fresh SSOFlow from the untrusted getSSOFlow result. Anything unexpected is an error (TM-38). */
export function parseSSOFlow(raw: unknown): SSOFlow {
  const bad = new OAuthError('invalid_config', 'the server returned an unreadable sign-in configuration')
  if (typeof raw !== 'object' || raw === null) throw bad
  const r = raw as Record<string, unknown>
  if (r.kind !== 'pkce' && r.kind !== 'device') throw bad
  const fields = ['clientID', 'audience', 'scope', 'authorizationEndpoint', 'deviceAuthEndpoint', 'tokenEndpoint'] as const
  const text: Record<string, string> = {}
  for (const f of fields) {
    const v = str(r[f])
    if (v === undefined) throw bad
    text[f] = v
  }
  if (typeof r.useIDToken !== 'boolean' || typeof r.disablePromptLogin !== 'boolean' || typeof r.loginFlag !== 'number') throw bad
  const redirectURLs = Array.isArray(r.redirectURLs) ? r.redirectURLs.filter((u): u is string => typeof u === 'string') : []
  return {
    kind: r.kind,
    clientID: text.clientID!,
    audience: text.audience!,
    scope: text.scope!,
    authorizationEndpoint: text.authorizationEndpoint!,
    deviceAuthEndpoint: text.deviceAuthEndpoint!,
    tokenEndpoint: text.tokenEndpoint!,
    redirectURLs,
    useIDToken: r.useIDToken,
    disablePromptLogin: r.disablePromptLogin,
    loginFlag: r.loginFlag,
  }
}

/** Endpoints from the validated flow to persist and seed on reconnect (bounded and printable ASCII). */
export function protectedEndpoints(flow: SSOFlow): string[] {
  return [flow.tokenEndpoint, flow.authorizationEndpoint, flow.deviceAuthEndpoint]
    .filter((endpoint) => typeof endpoint === 'string' && endpoint.length > 0 && endpoint.length <= 2048 && /^[\x21-\x7e]+$/.test(endpoint))
    .slice(0, 16)
}

/**
 * Exact host permission patterns the flow's fetches need (TM-33, TM-42): the
 * token endpoint, plus the device authorization endpoint for the device flow.
 * The authorize page opens in the sign-in window and needs none. Throws
 * OAuthError for an endpoint that is not https (http in dev builds only).
 */
export function requiredOrigins(flow: SSOFlow, allowHttp: boolean): string[] {
  const endpoints: [string, string][] =
    flow.kind === 'pkce'
      ? [['token endpoint', flow.tokenEndpoint]]
      : [
          ['device authorization endpoint', flow.deviceAuthEndpoint],
          ['token endpoint', flow.tokenEndpoint],
        ]
  const patterns = new Set<string>()
  for (const [label, url] of endpoints) {
    const parsed = assertHttpsEndpoint(url, label, allowHttp)
    const pattern = originPattern(parsed.origin)
    if (pattern === null) throw new OAuthError('invalid_endpoint', 'an endpoint has no usable host')
    patterns.add(pattern)
  }
  return [...patterns]
}

// ---- error messages ----

const SSO_CODES: readonly SSOErrorCode[] = ['client_secret', 'not_configured', 'invalid_config', 'unreachable', 'management_error', 'invalid_argument']

function isSSORejection(e: unknown): e is { code: SSOErrorCode; message: string } {
  if (typeof e !== 'object' || e === null) return false
  const { code, message } = e as { code?: unknown; message?: unknown }
  return typeof message === 'string' && typeof code === 'string' && (SSO_CODES as readonly string[]).includes(code)
}

function entraHint(redirectUri: string): string {
  return (
    'Ask your administrator to do one of these in Microsoft Entra ID (or your identity provider): ' +
    `(1) enable the device authorization flow for the NetBird client app and allow public client flows, which needs no redirect URI change; or ` +
    `(2) add ${redirectUri} as a redirect URI on the NetBird client app and keep the browser (PKCE) flow configured.`
  )
}

function oauthMessage(e: OAuthError, redirectUri: string): string {
  switch (e.code) {
    case 'cancelled':
      return `Sign-in was cancelled. If the sign-in page reported a redirect address problem, ask your administrator to add ${redirectUri} as a redirect URI, or use a device code instead.`
    case 'aborted':
      return 'Sign-in was cancelled.'
    case 'timeout':
      return 'Sign-in timed out. Try again.'
    case 'redirect_mismatch':
    case 'auth_flow_failed':
      return `Sign-in could not be completed (${e.message}). If this keeps happening, ask your administrator to add ${redirectUri} as a redirect URI, or use a device code instead.`
    case 'network_error':
      return `${capitalize(e.message)}. Check your connection and that this extension has access to the identity provider.`
    case 'invalid_config':
    case 'invalid_endpoint':
      return `The server's sign-in configuration cannot be used: ${e.message}. Ask your administrator to check it.`
    case 'access_denied':
    case 'expired_token':
    case 'idp_error':
    case 'token_exchange_failed':
    case 'invalid_token':
    case 'audience_mismatch':
    case 'token_expired':
    case 'nonce_mismatch':
    case 'state_mismatch':
    case 'missing_code':
      return `Sign-in failed: ${e.message}.`
  }
}

function capitalize(s: string): string {
  return s === '' ? s : s[0]!.toUpperCase() + s.slice(1)
}

/** User-facing text for anything that can fail before the client starts. Never includes tokens or codes. */
export function describeFailure(e: unknown, ctx: { redirectUri: string }): string {
  if (isSSORejection(e)) {
    const detail = safeIdpText(e.message)
    switch (e.code) {
      case 'not_configured':
        return `This NetBird server has no sign-in method this extension can use. ${entraHint(ctx.redirectUri)}`
      case 'client_secret':
        return 'The server\'s sign-in configuration requires a client secret. This extension is a public client and cannot keep a secret. Ask your administrator to use a public client (no secret) for the NetBird app.'
      case 'unreachable':
        return 'Could not reach the NetBird server. Check the management URL in the settings and that this extension has permission to access it.'
      case 'invalid_config':
        return `The server's sign-in configuration is incomplete or uses an address that is not https (${detail}). Ask your administrator to check the identity provider settings.`
      case 'management_error':
        return `The NetBird server could not provide the sign-in configuration (${detail}).`
      case 'invalid_argument':
        return `The sign-in request was rejected before it was sent (${detail}).`
    }
  }
  if (e instanceof OAuthError) return oauthMessage(e, ctx.redirectUri)
  if (e instanceof TimeoutError) return `${e.message}. Check the management URL and your connection, then try again.`
  return `Sign-in failed: ${safeIdpText(normalizeError(e, 'unknown').message)}`
}

/** User-facing text for a failure of PortalClient.connect. */
export function describeClientError(error: NetBirdError): string {
  if (error.code === 'timeout') return 'Starting the NetBird client timed out. Check your connection and try again.'
  return `Could not start the NetBird client: ${safeIdpText(error.message)}`
}

const LOGIN_REQUIRED = /code = (InvalidArgument|PermissionDenied)|no sso information|login (has )?expired|not registered/i

/**
 * Identity-only start that management refuses because the peer is unknown or
 * its session ended: Go reports InvalidArgument ("no sso information provided",
 * auth.go registerPeer) or PermissionDenied. Anything else is a plain failure.
 */
export function isLoginRequired(error: NetBirdError): boolean {
  return error.code === 'start_failed' && LOGIN_REQUIRED.test(error.message)
}
