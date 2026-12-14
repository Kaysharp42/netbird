import { assertHttpsEndpoint, assertNotExpired, claimString, OAuthError, selectToken, validateAudience, type TokenFlow, type TokenResponse } from './token.ts'

export type RefreshFlow = TokenFlow & { tokenEndpoint: string }

/** Public-client refresh. Never propagate the response body or transport errors. */
export async function refreshToken(flow: RefreshFlow, token: string, signal: AbortSignal, send = fetch, allowInsecureHttp = false) {
  const endpoint = assertHttpsEndpoint(flow.tokenEndpoint, 'token endpoint', allowInsecureHttp)
  if (!flow.clientID || !token) throw new OAuthError('invalid_config', 'missing refresh credentials')
  let response: Response
  let tokens: TokenResponse & { error?: unknown }
  try {
    response = await send(endpoint.toString(), {
      method: 'POST',
      headers: { Accept: 'application/json' },
      body: new URLSearchParams({ grant_type: 'refresh_token', client_id: flow.clientID, refresh_token: token }),
      credentials: 'omit',
      cache: 'no-store',
      redirect: 'error',
      signal: AbortSignal.any([signal, AbortSignal.timeout(30_000)]),
    })
    const text = await response.text()
    if (text.length > 64 * 1024) throw new Error()
    tokens = JSON.parse(text)
    if (!tokens || typeof tokens !== 'object') throw new Error()
  } catch {
    throw new OAuthError('token_exchange_failed', 'could not refresh the session')
  }
  if (!response.ok || 'error' in tokens) {
    const rejected = (response.status === 400 || response.status === 401) && typeof tokens.error === 'string' && tokens.error.trim() !== ''
    throw new OAuthError(rejected ? 'idp_error' : 'token_exchange_failed', 'could not refresh the session')
  }
  const jwt = selectToken(tokens, flow)
  const claims = validateAudience(jwt, flow)
  assertNotExpired(claims)
  const subject = claimString(claims, 'sub')
  if (!subject) throw new OAuthError('invalid_token', 'token has no subject claim')
  const rotated = tokens.refresh_token
  if (rotated !== undefined && (typeof rotated !== 'string' || !rotated)) {
    throw new OAuthError('invalid_token', 'invalid refresh response')
  }
  return { jwt, subject, refreshToken: rotated ?? token }
}
