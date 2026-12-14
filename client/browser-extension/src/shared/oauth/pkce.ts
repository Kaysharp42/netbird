// Authorization code flow with PKCE (RFC 7636 S256) for the extension, matching
// client/internal/auth/pkce_flow.go: same authorize parameters, prompt policy,
// token selection and audience check. The only difference in transport is that
// the browser, not a localhost server, receives the redirect: the caller injects
// a launchWebAuthFlow wrapper and the redirect URI (chrome.identity.getRedirectURL()).
//
//   const result = await runPkceFlow(flow, {
//     redirectUri: chrome.identity.getRedirectURL(),
//     launchWebAuthFlow: (d) => chrome.identity.launchWebAuthFlow(d),
//     loginHint,            // optional
//     forceAccountPrompt,   // optional, desktop ForceAccountPrompt
//     allowInsecureHttp: __DEV__,
//   })
//   result: { jwt, refreshToken?, expiresIn?, email?, subject }
//
// Everything is kept in memory: verifier and state live in this call's closure
// (TM-22), the client never has a secret, and nothing is logged (TM-25). Run it
// from a long-lived page (the portal tab), not the popup: the popup closes when
// the auth window takes focus.
//
// Errors are OAuthError (token.ts). `subject` is the `sub` of the token that
// is returned in `jwt`, so compare it with the stored owner (TM-37) only against
// values produced by the same flow config.

import type { SSOFlow } from '../netbird-types.ts'
import {
  OAuthError,
  assertHttpsEndpoint,
  assertNonce,
  assertNotExpired,
  claimString,
  decodeClaims,
  displayName,
  safeIdpText,
  selectToken,
  validateAudience,
  type TokenResponse,
} from './token.ts'

/** The SSOFlow fields the PKCE flow reads. */
export type PkceFlow = Pick<
  SSOFlow,
  'kind' | 'clientID' | 'audience' | 'scope' | 'authorizationEndpoint' | 'tokenEndpoint' | 'useIDToken' | 'disablePromptLogin' | 'loginFlag'
>

export interface LaunchWebAuthFlowDetails {
  url: string
  interactive: true
}

export type LaunchWebAuthFlow = (details: LaunchWebAuthFlowDetails) => Promise<string | undefined>

export interface PkceOptions {
  /** chrome.identity.getRedirectURL(). Must be registered with the IdP. */
  redirectUri: string
  launchWebAuthFlow: LaunchWebAuthFlow
  /** Pre-fills the account field (pkce_flow.go LoginHint). */
  loginHint?: string
  /** Asks the IdP to re-authenticate, like desktop ForceAccountPrompt. DisablePromptLogin still wins. */
  forceAccountPrompt?: boolean
  /** Dev builds only: pass `__DEV__`. Allows http: endpoints for a local mock IdP. */
  allowInsecureHttp?: boolean
  fetchImpl?: typeof fetch
  /** Aborts the flow with code `aborted`. */
  signal?: AbortSignal
  /** How long the user has to finish signing in. Desktop uses 300 s. */
  timeoutMs?: number
  /** Clock for the `exp` check, milliseconds. */
  now?: () => number
}

export interface PkceResult {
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

const LOGIN_FLAG_PROMPT_LOGIN = 0
const LOGIN_FLAG_MAX_AGE_0 = 1
const DEFAULT_TIMEOUT_MS = 300_000
const TOKEN_REQUEST_TIMEOUT_MS = 30_000
const MAX_TOKEN_BODY_CHARS = 64 * 1024

function base64UrlEncode(bytes: Uint8Array): string {
  let bin = ''
  for (const b of bytes) bin += String.fromCharCode(b)
  return btoa(bin).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '')
}

/** `byteLength` random bytes from crypto.getRandomValues, base64url encoded. */
export function randomBase64Url(byteLength: number): string {
  return base64UrlEncode(crypto.getRandomValues(new Uint8Array(byteLength)))
}

/** RFC 7636 4.1: 48 random bytes encode to a 64 character verifier, inside the 43 to 128 range. */
export function createCodeVerifier(): string {
  return randomBase64Url(48)
}

/** RFC 7636 4.2: BASE64URL(SHA256(ASCII(verifier))). */
export async function createCodeChallenge(verifier: string): Promise<string> {
  const digest = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(verifier))
  return base64UrlEncode(new Uint8Array(digest))
}

function safeEqual(a: string, b: string): boolean {
  if (a.length !== b.length) return false
  let diff = 0
  for (let i = 0; i < a.length; i++) diff |= a.charCodeAt(i) ^ b.charCodeAt(i)
  return diff === 0
}

export interface AuthorizeParams {
  redirectUri: string
  state: string
  codeChallenge: string
  /** Sent only for the ID-token flow (TM-34). */
  nonce?: string
  loginHint?: string
  forceAccountPrompt?: boolean
}

/** Builds the authorize URL. Our parameters replace any of the same name already on the endpoint. */
export function buildAuthorizeUrl(flow: PkceFlow, endpoint: URL, p: AuthorizeParams): string {
  const url = new URL(endpoint.toString())
  const q = url.searchParams
  q.set('response_type', 'code')
  q.set('client_id', flow.clientID)
  q.set('redirect_uri', p.redirectUri)
  q.set('scope', flow.scope)
  if (flow.audience !== '') q.set('audience', flow.audience)
  q.set('code_challenge', p.codeChallenge)
  q.set('code_challenge_method', 'S256')
  q.set('state', p.state)
  if (p.nonce) q.set('nonce', p.nonce)

  // Same precedence as pkce_flow.go RequestAuthInfo.
  if (!flow.disablePromptLogin) {
    if (p.forceAccountPrompt || flow.loginFlag === LOGIN_FLAG_PROMPT_LOGIN) q.set('prompt', 'login')
    else if (flow.loginFlag === LOGIN_FLAG_MAX_AGE_0) q.set('max_age', '0')
  }
  if (p.loginHint) q.set('login_hint', p.loginHint)
  return url.toString()
}

function single(params: URLSearchParams, name: string): string | undefined {
  const all = params.getAll(name)
  if (all.length > 1) throw new OAuthError('auth_flow_failed', 'the sign-in response was malformed')
  return all[0]
}

/**
 * Validates the URL the sign-in window ended on and returns the authorization
 * code. Origin and path must equal the redirect URI (TM-32); state is compared
 * before the code is read (TM-31).
 */
export function parseRedirect(returned: string | undefined, redirectUri: string, expectedState: string, secrets: readonly string[] = []): string {
  if (!returned) throw new OAuthError('auth_flow_failed', 'the sign-in window returned no result')
  let got: URL
  let want: URL
  try {
    got = new URL(returned)
    want = new URL(redirectUri)
  } catch {
    throw new OAuthError('redirect_mismatch', 'the sign-in window returned an invalid URL')
  }
  if (got.origin !== want.origin || got.pathname !== want.pathname) {
    throw new OAuthError('redirect_mismatch', 'the sign-in window ended on an unexpected address')
  }

  const params = got.searchParams
  const state = single(params, 'state')
  const idpError = single(params, 'error')
  if (idpError !== undefined) {
    if (state !== undefined && !safeEqual(state, expectedState)) throw new OAuthError('state_mismatch', 'invalid state in the sign-in response')
    const description = single(params, 'error_description')
    // Desktop prefers the description and falls back to the code.
    const text = safeIdpText(description || idpError, secrets)
    throw new OAuthError('idp_error', `authentication failed: ${text}`)
  }
  if (state === undefined || !safeEqual(state, expectedState)) throw new OAuthError('state_mismatch', 'invalid state in the sign-in response')

  const code = single(params, 'code')
  if (!code) throw new OAuthError('missing_code', 'the sign-in response contained no authorization code')
  return code
}

async function launch(opts: PkceOptions, url: string): Promise<string | undefined> {
  if (opts.signal?.aborted) throw new OAuthError('aborted', 'sign-in was cancelled')
  const timeoutMs = opts.timeoutMs ?? DEFAULT_TIMEOUT_MS
  let timer: ReturnType<typeof setTimeout> | undefined
  let onAbort: (() => void) | undefined
  const stop = new Promise<never>((_, reject) => {
    timer = setTimeout(() => reject(new OAuthError('timeout', 'sign-in timed out')), timeoutMs)
    onAbort = () => reject(new OAuthError('aborted', 'sign-in was cancelled'))
    opts.signal?.addEventListener('abort', onAbort, { once: true })
  })
  try {
    return await Promise.race([opts.launchWebAuthFlow({ url, interactive: true }), stop])
  } catch (e) {
    if (e instanceof OAuthError) throw e
    const message = e instanceof Error ? e.message : typeof e === 'string' ? e : ''
    if (/did not approve|cancel|closed/i.test(message)) throw new OAuthError('cancelled', 'sign-in was cancelled')
    throw new OAuthError('auth_flow_failed', 'the sign-in window failed to complete')
  } finally {
    clearTimeout(timer)
    if (onAbort) opts.signal?.removeEventListener('abort', onAbort)
  }
}

function optionalString(v: unknown): string | undefined {
  return typeof v === 'string' && v !== '' ? v : undefined
}

function parseExpiresIn(v: unknown): number | undefined {
  const n = typeof v === 'string' && v.trim() !== '' ? Number(v) : v
  return typeof n === 'number' && Number.isFinite(n) && n >= 0 ? n : undefined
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

/** Exchanges the code at the token endpoint. Public client: no client secret is ever sent. */
async function exchangeCode(flow: PkceFlow, tokenEndpoint: URL, code: string, verifier: string, opts: PkceOptions, secrets: readonly string[]): Promise<TokenResponse> {
  const body = new URLSearchParams({
    grant_type: 'authorization_code',
    code,
    redirect_uri: opts.redirectUri,
    client_id: flow.clientID,
    code_verifier: verifier,
  })
  const signals = [AbortSignal.timeout(TOKEN_REQUEST_TIMEOUT_MS)]
  if (opts.signal) signals.push(opts.signal)

  let res: Response
  try {
    res = await (opts.fetchImpl ?? fetch)(tokenEndpoint.toString(), {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded', Accept: 'application/json' },
      body: body.toString(),
      credentials: 'omit',
      cache: 'no-store',
      // A redirect would forward the code and verifier to another host.
      redirect: 'error',
      signal: AbortSignal.any(signals),
    })
  } catch {
    if (opts.signal?.aborted) throw new OAuthError('aborted', 'sign-in was cancelled')
    throw new OAuthError('network_error', 'could not reach the token endpoint')
  }

  const json = await readJson(res)
  if (!res.ok) {
    const err = optionalString(json?.error)
    const desc = optionalString(json?.error_description)
    const detail = err || desc ? `: ${safeIdpText([err, desc].filter(Boolean).join(' - '), secrets)}` : ''
    throw new OAuthError('token_exchange_failed', `token endpoint returned HTTP ${res.status}${detail}`)
  }
  if (!json) throw new OAuthError('token_exchange_failed', 'token endpoint returned an unreadable response')
  return {
    access_token: optionalString(json.access_token),
    id_token: optionalString(json.id_token),
    refresh_token: optionalString(json.refresh_token),
    token_type: optionalString(json.token_type),
    expires_in: parseExpiresIn(json.expires_in),
  }
}

function validateConfig(flow: PkceFlow, opts: PkceOptions): { authorize: URL; token: URL } {
  if (flow.kind !== 'pkce') throw new OAuthError('invalid_config', 'provider configuration is not a PKCE flow')
  if (flow.clientID === '') throw new OAuthError('invalid_config', 'provider configuration has no client ID')
  if (flow.scope === '') throw new OAuthError('invalid_config', 'provider configuration has no scope')
  const http = opts.allowInsecureHttp === true
  assertHttpsEndpoint(opts.redirectUri, 'redirect URI', http)
  return {
    authorize: assertHttpsEndpoint(flow.authorizationEndpoint, 'authorization endpoint', http),
    token: assertHttpsEndpoint(flow.tokenEndpoint, 'token endpoint', http),
  }
}

/** Runs the whole interactive flow and returns the token management should receive. */
export async function runPkceFlow(flow: PkceFlow, opts: PkceOptions): Promise<PkceResult> {
  const { authorize, token } = validateConfig(flow, opts)

  const verifier = createCodeVerifier()
  const state = randomBase64Url(32)
  const nonce = flow.useIDToken ? randomBase64Url(32) : undefined
  const challenge = await createCodeChallenge(verifier)
  const url = buildAuthorizeUrl(flow, authorize, {
    redirectUri: opts.redirectUri,
    state,
    codeChallenge: challenge,
    nonce,
    loginHint: opts.loginHint,
    forceAccountPrompt: opts.forceAccountPrompt,
  })

  // Strings that must never appear in an error shown to the user.
  const secrets = [url, state, challenge, verifier]
  const returned = await launch(opts, url)
  const code = parseRedirect(returned, opts.redirectUri, state, secrets)

  const tokens = await exchangeCode(flow, token, code, verifier, opts, [...secrets, code])

  const jwt = selectToken(tokens, flow)
  const claims = validateAudience(jwt, flow)
  assertNotExpired(claims, opts.now?.())
  if (nonce !== undefined) assertNonce(claims, nonce)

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
