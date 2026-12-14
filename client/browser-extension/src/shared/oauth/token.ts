// Shared OAuth helpers for the PKCE (pkce.ts) and device (device.ts) flows.
//
// STABLE API, mirrors client/internal/auth (oauth.go GetTokenToUse, util.go
// validateTokenAudience, pkce_flow.go parseEmailFromIDToken):
//
//   class OAuthError { code: OAuthErrorCode; message: string }
//       Every failure in the oauth modules is one of these. Messages are safe to
//       show: no tokens, codes, verifiers, state, or URLs with a query.
//   interface TokenFlow            the three SSOFlow fields the token checks need
//   interface TokenResponse        token endpoint JSON (RFC 6749 5.1)
//   selectToken(resp, flow)        id_token when flow.useIDToken, else access_token;
//                                  throws invalid_token when that token is missing
//   validateAudience(jwt, flow)    jwt must be well-formed and its `aud` (string or
//                                  array) must contain flow.audience, or flow.clientID
//                                  when audience is empty. Returns the claims.
//   assertNotExpired(claims, now?) rejects a past `exp` (60 s skew). Missing exp passes.
//   assertNonce(claims, nonce)     for the ID-token flow: `nonce` claim must equal nonce
//   decodeClaims(jwt)              payload claims or null. DISPLAY AND BINDING ONLY:
//                                  the signature is never verified here, management
//                                  verifies it. Never use a claim to authorize.
//   displayName(claims)            email claim, else name (as desktop), for the UI
//   assertHttpsEndpoint(url, label?, allowHttp?)  returns the parsed URL; rejects
//                                  anything that is not https (TM-29, TM-33, F-13),
//                                  has userinfo or a fragment. allowHttp is for dev
//                                  builds only: pass `__DEV__`, never `true`.
//   safeIdpText(text, secrets?)    control characters stripped, secrets redacted,
//                                  truncated, for text that came from the network.

export type OAuthErrorCode =
  | 'invalid_config'
  | 'invalid_endpoint'
  | 'cancelled'
  | 'auth_flow_failed'
  | 'redirect_mismatch'
  | 'state_mismatch'
  | 'idp_error'
  | 'missing_code'
  | 'network_error'
  | 'token_exchange_failed'
  | 'invalid_token'
  | 'audience_mismatch'
  | 'token_expired'
  | 'nonce_mismatch'
  // Device flow (RFC 8628 3.5) outcomes and caller-driven stops.
  | 'access_denied'
  | 'expired_token'
  | 'timeout'
  | 'aborted'

export class OAuthError extends Error {
  code: OAuthErrorCode

  constructor(code: OAuthErrorCode, message: string) {
    super(message)
    this.name = 'OAuthError'
    this.code = code
  }
}

/** The subset of SSOFlow (netbird-types.ts) the token checks read. */
export interface TokenFlow {
  audience: string
  clientID: string
  useIDToken: boolean
}

/** Token endpoint success body (RFC 6749 section 5.1, OIDC Core 3.1.3.3). */
export interface TokenResponse {
  access_token?: string
  id_token?: string
  refresh_token?: string
  token_type?: string
  expires_in?: number
}

export type JwtClaims = Record<string, unknown>

const MAX_IDP_TEXT = 200
const EXP_SKEW_SECONDS = 60

/** Picks the token management expects: the ID token when flow.useIDToken, else the access token. */
export function selectToken(resp: TokenResponse, flow: Pick<TokenFlow, 'useIDToken'>): string {
  const token = flow.useIDToken ? resp.id_token : resp.access_token
  if (typeof token !== 'string' || token === '') {
    throw new OAuthError('invalid_token', flow.useIDToken ? 'the identity provider returned no ID token' : 'the identity provider returned no access token')
  }
  return token
}

function base64UrlToText(s: string): string {
  const b64 = s.replace(/-/g, '+').replace(/_/g, '/')
  const bin = atob(b64.padEnd(Math.ceil(b64.length / 4) * 4, '='))
  return new TextDecoder('utf-8', { fatal: true }).decode(Uint8Array.from(bin, (c) => c.charCodeAt(0)))
}

/** Decodes the payload of a JWT without verifying anything. Returns null when it is not a JWT with a JSON object payload. */
export function decodeClaims(jwt: string): JwtClaims | null {
  const parts = jwt.split('.')
  const payload = parts[1]
  if (parts.length !== 3 || !payload) return null
  try {
    const value: unknown = JSON.parse(base64UrlToText(payload))
    return typeof value === 'object' && value !== null && !Array.isArray(value) ? (value as JwtClaims) : null
  } catch {
    return null
  }
}

/** Reads a string claim; anything else (absent, number, object) is undefined. */
export function claimString(claims: JwtClaims | null, name: string): string | undefined {
  const v = claims?.[name]
  return typeof v === 'string' && v !== '' ? v : undefined
}

/** Display string for the signed-in user: the email claim, else the name claim (pkce_flow.go parseEmailFromIDToken). */
export function displayName(claims: JwtClaims | null): string | undefined {
  return claimString(claims, 'email') ?? claimString(claims, 'name')
}

/**
 * Client-side sanity check, same as desktop validateTokenAudience: the token
 * must be a JWT whose audience matches. It is not an authenticity check.
 */
export function validateAudience(jwt: string, flow: Pick<TokenFlow, 'audience' | 'clientID'>): JwtClaims {
  if (jwt === '') throw new OAuthError('invalid_token', 'token received is empty')
  const claims = decodeClaims(jwt)
  if (!claims) throw new OAuthError('invalid_token', 'token is not a well-formed JWT')

  // Providers without audience support issue tokens for the client ID.
  const expected = flow.audience || flow.clientID
  if (expected === '') throw new OAuthError('invalid_config', 'provider configuration has neither audience nor client ID')

  const aud = claims.aud
  if (aud === undefined || aud === null) throw new OAuthError('invalid_token', 'required token field audience is absent')
  const ok = typeof aud === 'string' ? aud === expected : Array.isArray(aud) && aud.some((a) => a === expected)
  if (!ok) throw new OAuthError('audience_mismatch', 'token audience does not match the expected audience')
  return claims
}

/** Rejects a token whose `exp` has passed (TM-34). A token without `exp` passes, as on desktop. */
export function assertNotExpired(claims: JwtClaims, nowMs: number = Date.now()): void {
  const exp = claims.exp
  if (exp === undefined) return
  if (typeof exp !== 'number' || !Number.isFinite(exp)) throw new OAuthError('invalid_token', 'token expiry claim is malformed')
  if (exp + EXP_SKEW_SECONDS <= nowMs / 1000) throw new OAuthError('token_expired', 'the identity provider returned an expired token')
}

/** ID-token flow: the `nonce` claim must be the one this sign-in sent (OIDC Core 3.1.3.7 step 11). */
export function assertNonce(claims: JwtClaims, nonce: string): void {
  if (claims.nonce !== nonce) throw new OAuthError('nonce_mismatch', 'ID token nonce does not match this sign-in')
}

/**
 * Parses an endpoint received from management or the IdP and rejects it unless
 * it is an https URL without credentials or fragment. The message never
 * includes the URL.
 */
export function assertHttpsEndpoint(url: string, label = 'endpoint', allowHttp = false): URL {
  let parsed: URL
  try {
    parsed = new URL(url)
  } catch {
    throw new OAuthError('invalid_endpoint', `${label} is not a valid URL`)
  }
  const schemeOk = parsed.protocol === 'https:' || (allowHttp && parsed.protocol === 'http:')
  if (!schemeOk) throw new OAuthError('invalid_endpoint', `${label} must use https`)
  if (parsed.hostname === '') throw new OAuthError('invalid_endpoint', `${label} has no host`)
  if (parsed.username !== '' || parsed.password !== '') throw new OAuthError('invalid_endpoint', `${label} must not contain credentials`)
  if (parsed.hash !== '') throw new OAuthError('invalid_endpoint', `${label} must not contain a fragment`)
  return parsed
}

/** Makes network-supplied text safe to put in an error: redacts `secrets`, collapses control characters, truncates. */
export function safeIdpText(text: string, secrets: readonly string[] = []): string {
  let out = text
  for (const secret of secrets) {
    if (secret.length >= 4) out = out.split(secret).join('[redacted]')
  }
  out = out.replace(/[\u0000-\u001f\u007f]+/g, ' ').trim()
  return out.length > MAX_IDP_TEXT ? `${out.slice(0, MAX_IDP_TEXT)}...` : out
}
