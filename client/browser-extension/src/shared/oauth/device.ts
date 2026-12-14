// Device authorization flow (RFC 8628) for the extension, matching
// client/internal/auth/device_flow.go: same device request parameters
// (client_id, scope, optional audience, never a client secret), polling grant
// type, token selection and audience check. Polling follows RFC 8628 3.5:
// wait `interval` (default 5 s) before each poll, `slow_down` adds 5 s, and
// polling stops at `expires_in` (capped at 30 min) or when the caller aborts
// (TM-35).
//
//   const result = await runDeviceFlow(flow, {
//     onCode: ({ userCode, expiresAt }) => showCode(userCode),
//     openVerification: (url) => chrome.tabs.create({ url }),
//     allowInsecureHttp: __DEV__,
//   })
//   result: { jwt, refreshToken?, expiresIn?, email?, subject }
//
// The device code stays in this call's closure (TM-22), nothing is logged
// (TM-25), and every error is an OAuthError (token.ts) whose message carries
// neither the device code nor any token.

import type { SSOFlow } from '../netbird-types.ts'
import {
  OAuthError,
  assertHttpsEndpoint,
  assertNotExpired,
  claimString,
  decodeClaims,
  displayName,
  safeIdpText,
  selectToken,
  validateAudience,
  type TokenResponse,
} from './token.ts'

/** The SSOFlow fields the device flow reads. */
export type DeviceFlow = Pick<
  SSOFlow,
  'kind' | 'clientID' | 'audience' | 'scope' | 'deviceAuthEndpoint' | 'tokenEndpoint' | 'useIDToken'
>

/** RFC 8628 3.4. */
const DEVICE_CODE_GRANT_TYPE = 'urn:ietf:params:oauth:grant-type:device_code'
const DEFAULT_INTERVAL_SECONDS = 5
const SLOW_DOWN_INCREMENT_MS = 5_000
const MAX_EXPIRES_IN_SECONDS = 30 * 60
const REQUEST_TIMEOUT_MS = 30_000
const MAX_TOKEN_BODY_CHARS = 64 * 1024

/** What to show the user after the device authorization request succeeds. */
export interface DeviceCodeInfo {
  userCode: string
  verificationUri: string
  /** Present when the IdP returned verification_uri_complete. */
  verificationUriComplete?: string
  /** Epoch milliseconds when the device code stops being valid. */
  expiresAt: number
}

/** Sleeps for `ms`, or rejects with OAuthError `aborted` when `signal` fires. */
export type SleepFn = (ms: number, signal?: AbortSignal) => Promise<void>

export interface DeviceOptions {
  onCode: (info: DeviceCodeInfo) => void
  /** Opens the verification page: verification_uri_complete when present, else verification_uri. */
  openVerification?: (url: string) => void | Promise<void>
  /** Dev builds only: pass `__DEV__`. Allows http: endpoints for a local mock IdP. */
  allowInsecureHttp?: boolean
  fetchImpl?: typeof fetch
  /** Aborts the flow with code `aborted`, including during sleep or a poll. */
  signal?: AbortSignal
  /** Clock in milliseconds, for `expires_at` and the token `exp` check. */
  now?: () => number
  /** Override for tests; defaults to an abort-aware setTimeout. */
  sleep?: SleepFn
}

export interface DeviceResult {
  /** The access or ID token, per flow.useIDToken. Hand this to management. */
  jwt: string
  refreshToken?: string
  /** Seconds, as the token endpoint reported it. */
  expiresIn?: number
  /** Email (or name) claim, display only. */
  email?: string
  /** `sub` claim of `jwt`. */
  subject: string
}

const aborted = () => new OAuthError('aborted', 'sign-in was cancelled')

function throwIfAborted(signal?: AbortSignal): void {
  if (signal?.aborted) throw aborted()
}

function defaultSleep(ms: number, signal?: AbortSignal): Promise<void> {
  return new Promise((resolve, reject) => {
    if (signal?.aborted) {
      reject(aborted())
      return
    }
    const onAbort = () => {
      clearTimeout(timer)
      reject(aborted())
    }
    const timer = setTimeout(() => {
      signal?.removeEventListener('abort', onAbort)
      resolve()
    }, ms)
    signal?.addEventListener('abort', onAbort, { once: true })
  })
}

async function sleepInterruptible(ms: number, opts: DeviceOptions): Promise<void> {
  throwIfAborted(opts.signal)
  const sleeper = opts.sleep ?? defaultSleep
  if (!opts.signal) {
    await sleeper(ms)
    return
  }
  const signal = opts.signal
  await new Promise<void>((resolve, reject) => {
    let settled = false
    const onAbort = () => {
      if (settled) return
      settled = true
      reject(aborted())
    }
    signal.addEventListener('abort', onAbort, { once: true })
    const finish = (fn: () => void) => {
      if (settled) return
      settled = true
      signal.removeEventListener('abort', onAbort)
      fn()
    }
    sleeper(ms, signal).then(
      () => finish(resolve),
      (e) => finish(() => reject(e)),
    )
  })
}

function requestSignal(signal?: AbortSignal): AbortSignal {
  const timeout = AbortSignal.timeout(REQUEST_TIMEOUT_MS)
  return signal ? AbortSignal.any([timeout, signal]) : timeout
}

function optionalString(v: unknown): string | undefined {
  return typeof v === 'string' && v !== '' ? v : undefined
}

function parseNumber(v: unknown): number | undefined {
  const n = typeof v === 'string' && v.trim() !== '' ? Number(v) : v
  return typeof n === 'number' && Number.isFinite(n) ? n : undefined
}

function parsePositiveNumber(v: unknown): number | undefined {
  const n = parseNumber(v)
  return n !== undefined && n > 0 ? n : undefined
}

function parseExpiresIn(v: unknown): number | undefined {
  const n = parseNumber(v)
  return n !== undefined && n >= 0 ? n : undefined
}

/** Seconds to milliseconds without overflowing; waits are still bounded by the code lifetime. */
function secondsToMs(seconds: number): number {
  const ms = seconds * 1000
  return Number.isFinite(ms) ? Math.min(ms, Number.MAX_SAFE_INTEGER) : Number.MAX_SAFE_INTEGER
}

async function readJson(res: Response): Promise<Record<string, unknown> | undefined> {
  let text: string
  try {
    text = await res.text()
  } catch {
    return undefined
  }
  if (text.length > MAX_TOKEN_BODY_CHARS) return undefined
  try {
    const value: unknown = JSON.parse(text)
    return typeof value === 'object' && value !== null && !Array.isArray(value) ? (value as Record<string, unknown>) : undefined
  } catch {
    return undefined
  }
}

function validateConfig(flow: DeviceFlow, opts: DeviceOptions): { deviceAuth: URL; token: URL } {
  if (flow.kind !== 'device') throw new OAuthError('invalid_config', 'provider configuration is not a device flow')
  if (flow.clientID === '') throw new OAuthError('invalid_config', 'provider configuration has no client ID')
  if (flow.scope === '') throw new OAuthError('invalid_config', 'provider configuration has no scope')
  const http = opts.allowInsecureHttp === true
  return {
    deviceAuth: assertHttpsEndpoint(flow.deviceAuthEndpoint, 'device authorization endpoint', http),
    token: assertHttpsEndpoint(flow.tokenEndpoint, 'token endpoint', http),
  }
}

/** Requests the device code. Public client: no client secret is ever sent. */
async function requestDeviceCode(flow: DeviceFlow, endpoint: URL, opts: DeviceOptions): Promise<Record<string, unknown>> {
  throwIfAborted(opts.signal)
  const body = new URLSearchParams({ client_id: flow.clientID, scope: flow.scope })
  if (flow.audience !== '') body.set('audience', flow.audience)

  let res: Response
  try {
    res = await (opts.fetchImpl ?? fetch)(endpoint.toString(), {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded', Accept: 'application/json' },
      body: body.toString(),
      credentials: 'omit',
      cache: 'no-store',
      redirect: 'error',
      signal: requestSignal(opts.signal),
    })
  } catch {
    throwIfAborted(opts.signal)
    throw new OAuthError('network_error', 'could not reach the device authorization endpoint')
  }
  throwIfAborted(opts.signal)

  const json = await readJson(res)
  throwIfAborted(opts.signal)
  if (!res.ok) {
    const err = optionalString(json?.error)
    const desc = optionalString(json?.error_description)
    if (err || desc) {
      throw new OAuthError('idp_error', `device authorization failed: ${safeIdpText([err, desc].filter(Boolean).join(' - '))}`)
    }
    throw new OAuthError('auth_flow_failed', `device authorization endpoint returned HTTP ${res.status}`)
  }
  if (!json) throw new OAuthError('auth_flow_failed', 'device authorization endpoint returned an unreadable response')
  return json
}

interface DeviceAuthorization {
  deviceCode: string
  userCode: string
  verificationUri: string
  verificationUriComplete?: string
  expiresIn: number
  interval: number
}

function parseDeviceAuthResponse(json: Record<string, unknown>): DeviceAuthorization {
  const deviceCode = optionalString(json.device_code)
  const userCode = optionalString(json.user_code)
  const verificationUriRaw = optionalString(json.verification_uri)
  if (!deviceCode || !userCode || !verificationUriRaw) {
    throw new OAuthError('auth_flow_failed', 'device authorization response is missing required fields')
  }
  const completeRaw = json.verification_uri_complete
  if (completeRaw !== undefined && completeRaw !== null && typeof completeRaw !== 'string') {
    throw new OAuthError('auth_flow_failed', 'device authorization response has a malformed verification URI')
  }
  const expiresIn = parsePositiveNumber(json.expires_in)
  if (expiresIn === undefined) {
    throw new OAuthError('auth_flow_failed', 'device authorization response has no valid lifetime')
  }
  let interval = DEFAULT_INTERVAL_SECONDS
  if (json.interval !== undefined && json.interval !== null) {
    const parsed = parsePositiveNumber(json.interval)
    if (parsed === undefined) {
      throw new OAuthError('auth_flow_failed', 'device authorization response has an invalid polling interval')
    }
    interval = parsed
  }

  const verificationUri = assertHttpsEndpoint(verificationUriRaw, 'verification URI').toString()
  const completeString = optionalString(completeRaw)
  const verificationUriComplete =
    completeString === undefined ? undefined : assertHttpsEndpoint(completeString, 'verification URI').toString()

  return {
    deviceCode,
    userCode,
    verificationUri,
    verificationUriComplete,
    expiresIn: Math.min(expiresIn, MAX_EXPIRES_IN_SECONDS),
    interval,
  }
}

type PollOutcome =
  | { kind: 'pending' }
  | { kind: 'slow_down' }
  | { kind: 'tokens'; tokens: TokenResponse }

async function pollToken(
  flow: DeviceFlow,
  endpoint: URL,
  deviceCode: string,
  opts: DeviceOptions,
  secrets: readonly string[],
): Promise<PollOutcome> {
  throwIfAborted(opts.signal)
  const body = new URLSearchParams({
    grant_type: DEVICE_CODE_GRANT_TYPE,
    device_code: deviceCode,
    client_id: flow.clientID,
  })

  let res: Response
  try {
    res = await (opts.fetchImpl ?? fetch)(endpoint.toString(), {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded', Accept: 'application/json' },
      body: body.toString(),
      credentials: 'omit',
      cache: 'no-store',
      redirect: 'error',
      signal: requestSignal(opts.signal),
    })
  } catch {
    throwIfAborted(opts.signal)
    throw new OAuthError('network_error', 'could not reach the token endpoint')
  }
  throwIfAborted(opts.signal)

  const json = await readJson(res)
  throwIfAborted(opts.signal)
  if (!json) {
    if (!res.ok) throw new OAuthError('token_exchange_failed', `token endpoint returned HTTP ${res.status}`)
    throw new OAuthError('token_exchange_failed', 'token endpoint returned an unreadable response')
  }

  const err = optionalString(json.error)
  const desc = optionalString(json.error_description)
  if (err === 'authorization_pending') return { kind: 'pending' }
  if (err === 'slow_down') return { kind: 'slow_down' }
  if (err === 'expired_token') {
    const message = desc ? `device code expired: ${safeIdpText(desc, secrets)}` : 'the device code expired before sign-in completed'
    throw new OAuthError('expired_token', message)
  }
  if (err === 'access_denied' || err === 'authorization_declined') {
    const message = desc ? `sign-in was denied: ${safeIdpText(desc, secrets)}` : 'the sign-in request was denied'
    throw new OAuthError('access_denied', message)
  }
  if (err) throw new OAuthError('idp_error', `authentication failed: ${safeIdpText(desc || err, secrets)}`)
  if (!res.ok) throw new OAuthError('token_exchange_failed', `token endpoint returned HTTP ${res.status}`)

  return {
    kind: 'tokens',
    tokens: {
      access_token: optionalString(json.access_token),
      id_token: optionalString(json.id_token),
      refresh_token: optionalString(json.refresh_token),
      token_type: optionalString(json.token_type),
      expires_in: parseExpiresIn(json.expires_in),
    },
  }
}

/** Runs the device authorization flow and returns the token management should receive. */
export async function runDeviceFlow(flow: DeviceFlow, opts: DeviceOptions): Promise<DeviceResult> {
  const { deviceAuth, token } = validateConfig(flow, opts)
  throwIfAborted(opts.signal)
  const clock = opts.now ?? Date.now

  const json = await requestDeviceCode(flow, deviceAuth, opts)
  const auth = parseDeviceAuthResponse(json)
  const secrets = [auth.deviceCode]

  const expiresAt = clock() + secondsToMs(auth.expiresIn)
  opts.onCode({
    userCode: auth.userCode,
    verificationUri: auth.verificationUri,
    verificationUriComplete: auth.verificationUriComplete,
    expiresAt,
  })
  throwIfAborted(opts.signal)
  if (opts.openVerification) {
    const url = auth.verificationUriComplete ?? auth.verificationUri
    try {
      await opts.openVerification(url)
    } catch (e) {
      if (e instanceof OAuthError) throw e
      throw new OAuthError('auth_flow_failed', 'could not open the verification page')
    }
  }

  let intervalMs = secondsToMs(auth.interval)
  for (;;) {
    throwIfAborted(opts.signal)
    const remaining = expiresAt - clock()
    if (remaining <= 0) throw new OAuthError('expired_token', 'the device code expired before sign-in completed')
    await sleepInterruptible(Math.min(intervalMs, remaining), opts)
    throwIfAborted(opts.signal)
    if (clock() >= expiresAt) throw new OAuthError('expired_token', 'the device code expired before sign-in completed')

    const outcome = await pollToken(flow, token, auth.deviceCode, opts, secrets)
    if (outcome.kind === 'pending') continue
    if (outcome.kind === 'slow_down') {
      intervalMs = Math.min(intervalMs + SLOW_DOWN_INCREMENT_MS, Number.MAX_SAFE_INTEGER)
      continue
    }

    const tokens = outcome.tokens
    const jwt = selectToken(tokens, flow)
    const claims = validateAudience(jwt, flow)
    assertNotExpired(claims, clock())

    const subject = claimString(claims, 'sub')
    if (!subject) throw new OAuthError('invalid_token', 'token has no subject claim')

    // Desktop reads the email from the ID token only; fall back to the token in use.
    const idClaims = tokens.id_token ? decodeClaims(tokens.id_token) : null
    return {
      jwt,
      refreshToken: tokens.refresh_token,
      expiresIn: tokens.expires_in,
      email: displayName(idClaims) ?? displayName(claims),
      subject,
    }
  }
}
