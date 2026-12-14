import { assertHttpsEndpoint, assertNotExpired, claimString, OAuthError, selectToken, validateAudience, type TokenFlow, type TokenResponse } from './token.ts'

export type RefreshFlow = TokenFlow & { tokenEndpoint: string }

/** Public-client refresh. Never propagate the response body or transport errors. */
export async function refreshToken(flow: RefreshFlow, token: string, signal: AbortSignal, send = fetch) {
  const endpoint = assertHttpsEndpoint(flow.tokenEndpoint, 'token endpoint')
  if (!flow.clientID || !token) throw new OAuthError('invalid_config', 'missing refresh credentials')
  let tokens: TokenResponse
  try {
    const response = await send(endpoint.toString(), {
      method: 'POST',
      headers: { Accept: 'application/json' },
      body: new URLSearchParams({ grant_type: 'refresh_token', client_id: flow.clientID, refresh_token: token }),
      credentials: 'omit',
      cache: 'no-store',
      redirect: 'error',
      signal: AbortSignal.any([signal, AbortSignal.timeout(30_000)]),
    })
    if (!response.ok) throw new Error()
    const text = await response.text()
    if (text.length > 64 * 1024) throw new Error()
    const raw = JSON.parse(text)
    if (!raw || typeof raw !== 'object' || 'error' in raw) throw new Error()
    tokens = raw
  } catch {
    throw new OAuthError('token_exchange_failed', 'could not refresh the session')
  }
  const jwt = selectToken(tokens, flow)
  const claims = validateAudience(jwt, flow)
  assertNotExpired(claims)
  const rotated = tokens.refresh_token
  if (rotated !== undefined && (typeof rotated !== 'string' || !rotated)) {
    throw new OAuthError('invalid_token', 'invalid refresh response')
  }
  return { jwt, subject: claimString(claims, 'sub'), refreshToken: rotated ?? token }
}
