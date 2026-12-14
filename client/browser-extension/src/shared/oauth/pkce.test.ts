import assert from 'node:assert/strict'
import { test } from 'node:test'
import {
  buildAuthorizeUrl,
  createCodeChallenge,
  createCodeVerifier,
  runPkceFlow,
  type LaunchWebAuthFlow,
  type PkceFlow,
  type PkceOptions,
} from './pkce.ts'
import { OAuthError } from './token.ts'
import { makeJwt } from './testing.ts'

const REDIRECT = 'https://abcdefghijklmnop.chromiumapp.org/'
const NOW_S = Math.floor(Date.now() / 1000)

function flow(over: Partial<PkceFlow> = {}): PkceFlow {
  return {
    kind: 'pkce',
    clientID: 'client-1',
    audience: 'api://netbird',
    scope: 'openid profile email offline_access',
    authorizationEndpoint: 'https://login.example.test/tenant/oauth2/v2.0/authorize',
    tokenEndpoint: 'https://login.example.test/tenant/oauth2/v2.0/token',
    useIDToken: false,
    disablePromptLogin: false,
    loginFlag: 0,
    ...over,
  }
}

function accessToken(over: Record<string, unknown> = {}): string {
  return makeJwt({ aud: 'api://netbird', sub: 'user-1', exp: NOW_S + 3600, ...over })
}

interface Harness {
  opts: PkceOptions
  authorizeUrls: URL[]
  tokenCalls: { url: string; init: RequestInit; body: URLSearchParams }[]
}

/** A mock IdP: the window "redirects" with the state it was given, the token endpoint answers `tokenReply`. */
function harness(
  tokenReply: () => Response | Promise<Response> = () => json({ access_token: accessToken(), refresh_token: 'rt-1', expires_in: 3600 }),
  redirect: (authorize: URL) => string | undefined | Promise<string | undefined> = (u) => `${REDIRECT}?code=auth-code-1&state=${u.searchParams.get('state')}`,
  extra: Partial<PkceOptions> = {},
): Harness {
  const h: Harness = { opts: undefined as unknown as PkceOptions, authorizeUrls: [], tokenCalls: [] }
  const launchWebAuthFlow: LaunchWebAuthFlow = async ({ url, interactive }) => {
    assert.equal(interactive, true)
    const u = new URL(url)
    h.authorizeUrls.push(u)
    return redirect(u)
  }
  const fetchImpl = (async (url: string, init: RequestInit) => {
    h.tokenCalls.push({ url, init, body: new URLSearchParams(String(init.body)) })
    return tokenReply()
  }) as unknown as typeof fetch
  h.opts = { redirectUri: REDIRECT, launchWebAuthFlow, fetchImpl, ...extra }
  return h
}

function json(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), { status, headers: { 'Content-Type': 'application/json' } })
}

async function failure(p: Promise<unknown>): Promise<OAuthError> {
  try {
    await p
  } catch (e) {
    assert.ok(e instanceof OAuthError, `expected OAuthError, got ${String(e)}`)
    return e
  }
  assert.fail('expected the flow to fail')
}

test('RFC 7636 appendix B test vector', async () => {
  assert.equal(await createCodeChallenge('dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk'), 'E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM')
})

test('verifiers are 43 to 128 unreserved characters and unique', () => {
  const seen = new Set<string>()
  for (let i = 0; i < 50; i++) {
    const v = createCodeVerifier()
    assert.match(v, /^[A-Za-z0-9\-._~]{43,128}$/)
    seen.add(v)
  }
  assert.equal(seen.size, 50)
})

test('happy path: authorize URL, code exchange, result', async () => {
  const h = harness()
  const result = await runPkceFlow(flow(), h.opts)

  const q = h.authorizeUrls[0]!.searchParams
  assert.equal(h.authorizeUrls[0]!.origin + h.authorizeUrls[0]!.pathname, 'https://login.example.test/tenant/oauth2/v2.0/authorize')
  assert.equal(q.get('response_type'), 'code')
  assert.equal(q.get('client_id'), 'client-1')
  assert.equal(q.get('redirect_uri'), REDIRECT)
  assert.equal(q.get('scope'), 'openid profile email offline_access')
  assert.equal(q.get('audience'), 'api://netbird')
  assert.equal(q.get('code_challenge_method'), 'S256')
  assert.equal(q.get('prompt'), 'login')
  assert.equal(q.get('max_age'), null)
  assert.equal(q.get('login_hint'), null)
  assert.equal(q.get('nonce'), null, 'no nonce unless the ID token is used')
  assert.ok((q.get('state') ?? '').length >= 43, 'state carries at least 128 bits')

  assert.equal(h.tokenCalls.length, 1)
  const call = h.tokenCalls[0]!
  assert.equal(call.url, 'https://login.example.test/tenant/oauth2/v2.0/token')
  assert.equal(call.init.method, 'POST')
  assert.equal((call.init.headers as Record<string, string>)['Content-Type'], 'application/x-www-form-urlencoded')
  assert.equal(call.init.credentials, 'omit')
  assert.equal(call.init.redirect, 'error')
  assert.deepEqual(
    [...call.body.keys()].sort(),
    ['client_id', 'code', 'code_verifier', 'grant_type', 'redirect_uri'],
    'no client_secret or anything else is sent',
  )
  assert.equal(call.body.get('grant_type'), 'authorization_code')
  assert.equal(call.body.get('code'), 'auth-code-1')
  assert.equal(call.body.get('redirect_uri'), REDIRECT)
  assert.equal(call.body.get('client_id'), 'client-1')
  assert.equal(await createCodeChallenge(call.body.get('code_verifier')!), q.get('code_challenge'), 'challenge matches the verifier that is sent')

  assert.equal(result.subject, 'user-1')
  assert.equal(result.refreshToken, 'rt-1')
  assert.equal(result.expiresIn, 3600)
  assert.equal(result.jwt.split('.').length, 3)
  assert.equal(result.email, undefined)
})

test('each run uses a fresh state and verifier', async () => {
  const a = harness()
  const b = harness()
  await runPkceFlow(flow(), a.opts)
  await runPkceFlow(flow(), b.opts)
  assert.notEqual(a.authorizeUrls[0]!.searchParams.get('state'), b.authorizeUrls[0]!.searchParams.get('state'))
  assert.notEqual(a.tokenCalls[0]!.body.get('code_verifier'), b.tokenCalls[0]!.body.get('code_verifier'))
})

test('prompt policy matches desktop for every login flag', () => {
  const params = { redirectUri: REDIRECT, state: 's', codeChallenge: 'c' }
  const endpoint = new URL(flow().authorizationEndpoint)
  const build = (f: Partial<PkceFlow>, p: Partial<typeof params & { forceAccountPrompt: boolean; loginHint: string }> = {}) =>
    new URL(buildAuthorizeUrl(flow(f), endpoint, { ...params, ...p })).searchParams

  let q = build({ loginFlag: 0 })
  assert.equal(q.get('prompt'), 'login')
  assert.equal(q.get('max_age'), null)

  q = build({ loginFlag: 1 })
  assert.equal(q.get('prompt'), null)
  assert.equal(q.get('max_age'), '0')

  q = build({ loginFlag: 2 })
  assert.equal(q.get('prompt'), null)
  assert.equal(q.get('max_age'), null)

  q = build({ loginFlag: 0, disablePromptLogin: true })
  assert.equal(q.get('prompt'), null)

  q = build({ loginFlag: 2 }, { forceAccountPrompt: true })
  assert.equal(q.get('prompt'), 'login', 'forced re-authentication wins over the login flag')

  q = build({ loginFlag: 2, disablePromptLogin: true }, { forceAccountPrompt: true })
  assert.equal(q.get('prompt'), null, 'DisablePromptLogin still wins')

  q = build({}, { loginHint: 'a@example.test' })
  assert.equal(q.get('login_hint'), 'a@example.test')
})

test('audience is omitted when empty and endpoint query parameters cannot override ours', () => {
  const endpoint = new URL('https://login.example.test/authorize?prompt=none&redirect_uri=https%3A%2F%2Fevil.test%2F&keep=1')
  const q = new URL(buildAuthorizeUrl(flow({ audience: '' }), endpoint, { redirectUri: REDIRECT, state: 's', codeChallenge: 'c' })).searchParams
  assert.equal(q.get('audience'), null)
  assert.equal(q.get('redirect_uri'), REDIRECT)
  assert.deepEqual(q.getAll('prompt'), ['login'])
  assert.equal(q.get('keep'), '1')
})

test('state mismatch aborts before the token endpoint is called', async () => {
  const h = harness(undefined, () => `${REDIRECT}?code=auth-code-1&state=attacker-state`)
  const e = await failure(runPkceFlow(flow(), h.opts))
  assert.equal(e.code, 'state_mismatch')
  assert.equal(h.tokenCalls.length, 0)
  assert.ok(!e.message.includes('auth-code-1') && !e.message.includes('attacker-state'))
})

test('missing state, duplicate parameters, and a missing code are rejected', async () => {
  let h = harness(undefined, () => `${REDIRECT}?code=auth-code-1`)
  assert.equal((await failure(runPkceFlow(flow(), h.opts))).code, 'state_mismatch')

  h = harness(undefined, (u) => `${REDIRECT}?code=a&state=${u.searchParams.get('state')}&state=other`)
  assert.equal((await failure(runPkceFlow(flow(), h.opts))).code, 'auth_flow_failed')

  h = harness(undefined, (u) => `${REDIRECT}?state=${u.searchParams.get('state')}`)
  assert.equal((await failure(runPkceFlow(flow(), h.opts))).code, 'missing_code')
  assert.equal(h.tokenCalls.length, 0)
})

test('the returned URL must match the redirect URI exactly', async () => {
  for (const bad of ['https://evil.example.test/', 'https://abcdefghijklmnop.chromiumapp.org/other', 'http://abcdefghijklmnop.chromiumapp.org/', 'not a url']) {
    const h = harness(undefined, (u) => `${bad}?code=c&state=${u.searchParams.get('state')}`)
    assert.equal((await failure(runPkceFlow(flow(), h.opts))).code, 'redirect_mismatch', bad)
    assert.equal(h.tokenCalls.length, 0)
  }
  const none = harness(undefined, () => undefined)
  assert.equal((await failure(runPkceFlow(flow(), none.opts))).code, 'auth_flow_failed')
})

test('an IdP error is surfaced, sanitized and truncated', async () => {
  const long = `AADSTS65001: consent required.\r\nTrace ID: 0000\r\n${'x'.repeat(500)}`
  const h = harness(undefined, (u) => `${REDIRECT}?error=access_denied&error_description=${encodeURIComponent(long)}&state=${u.searchParams.get('state')}`)
  const e = await failure(runPkceFlow(flow(), h.opts))
  assert.equal(e.code, 'idp_error')
  assert.ok(e.message.startsWith('authentication failed: AADSTS65001: consent required. Trace ID: 0000'))
  assert.ok(!/[\r\n]/.test(e.message))
  assert.ok(e.message.length < 260, `message is ${e.message.length} chars`)
  assert.equal(h.tokenCalls.length, 0)
})

test('an IdP error without a description falls back to the error code, and a wrong state wins', async () => {
  let h = harness(undefined, () => `${REDIRECT}?error=login_required`)
  let e = await failure(runPkceFlow(flow(), h.opts))
  assert.equal(e.code, 'idp_error')
  assert.equal(e.message, 'authentication failed: login_required')

  h = harness(undefined, () => `${REDIRECT}?error=login_required&state=stale`)
  e = await failure(runPkceFlow(flow(), h.opts))
  assert.equal(e.code, 'state_mismatch')
})

test('a failed code exchange gives a safe message without the code or verifier', async () => {
  const h = harness(() => json({ error: 'invalid_grant', error_description: 'Code auth-code-1 is expired\ntrace 7' }, 400))
  const e = await failure(runPkceFlow(flow(), h.opts))
  assert.equal(e.code, 'token_exchange_failed')
  assert.ok(e.message.includes('HTTP 400') && e.message.includes('invalid_grant'))
  assert.ok(!e.message.includes('auth-code-1'))
  assert.ok(!e.message.includes(h.tokenCalls[0]!.body.get('code_verifier')!))
  assert.ok(!/[\r\n]/.test(e.message))
})

test('non-JSON error bodies and unreadable successes are handled', async () => {
  let h = harness(() => new Response('<html>Bad gateway: secret-body</html>', { status: 502 }))
  let e = await failure(runPkceFlow(flow(), h.opts))
  assert.equal(e.code, 'token_exchange_failed')
  assert.equal(e.message, 'token endpoint returned HTTP 502')

  h = harness(() => new Response('not json', { status: 200 }))
  e = await failure(runPkceFlow(flow(), h.opts))
  assert.equal(e.code, 'token_exchange_failed')
  assert.ok(!e.message.includes('not json'))
})

test('a network failure is reported without the underlying message', async () => {
  const h = harness(() => {
    throw new TypeError('fetch failed: https://login.example.test/tenant/oauth2/v2.0/token')
  })
  const e = await failure(runPkceFlow(flow(), h.opts))
  assert.equal(e.code, 'network_error')
  assert.ok(!e.message.includes('login.example.test'))
})

test('audience mismatch is rejected, and a client-ID audience is used when audience is empty', async () => {
  let h = harness(() => json({ access_token: accessToken({ aud: 'api://other' }) }))
  assert.equal((await failure(runPkceFlow(flow(), h.opts))).code, 'audience_mismatch')

  h = harness(() => json({ access_token: accessToken({ aud: ['x', 'client-1'] }) }))
  assert.equal((await runPkceFlow(flow({ audience: '' }), h.opts)).subject, 'user-1')
  assert.equal(h.authorizeUrls[0]!.searchParams.get('audience'), null)

  h = harness(() => json({ access_token: accessToken({ aud: 'api://netbird' }) }))
  assert.equal((await failure(runPkceFlow(flow({ audience: '' }), h.opts))).code, 'audience_mismatch')
})

test('useIDToken selects the ID token, sends a nonce, and checks it', async () => {
  const f = flow({ useIDToken: true })
  let nonce = ''
  let h = harness(
    () => json({ access_token: 'opaque', id_token: accessToken({ nonce, email: 'a@example.test', sub: 'id-sub' }), refresh_token: 'rt' }),
    (u) => {
      nonce = u.searchParams.get('nonce') ?? ''
      return `${REDIRECT}?code=c&state=${u.searchParams.get('state')}`
    },
  )
  const result = await runPkceFlow(f, h.opts)
  assert.ok(nonce.length >= 43)
  assert.equal(result.subject, 'id-sub')
  assert.equal(result.email, 'a@example.test')
  assert.equal(result.jwt.split('.')[1], accessToken({ nonce, email: 'a@example.test', sub: 'id-sub' }).split('.')[1])

  h = harness(() => json({ access_token: accessToken(), id_token: accessToken({ nonce: 'someone-elses' }) }))
  assert.equal((await failure(runPkceFlow(f, h.opts))).code, 'nonce_mismatch')

  h = harness(() => json({ access_token: accessToken() }))
  assert.equal((await failure(runPkceFlow(f, h.opts))).code, 'invalid_token', 'no ID token returned')
})

test('the email shown comes from the ID token when the access token is used', async () => {
  const h = harness(() => json({ access_token: accessToken(), id_token: makeJwt({ email: 'b@example.test', name: 'B' }) }))
  assert.equal((await runPkceFlow(flow(), h.opts)).email, 'b@example.test')
})

test('expired tokens and tokens without a subject are rejected', async () => {
  let h = harness(() => json({ access_token: accessToken({ exp: NOW_S - 3600 }) }))
  assert.equal((await failure(runPkceFlow(flow(), h.opts))).code, 'token_expired')

  h = harness(() => json({ access_token: makeJwt({ aud: 'api://netbird', exp: NOW_S + 60 }) }))
  assert.equal((await failure(runPkceFlow(flow(), h.opts))).code, 'invalid_token')
})

test('endpoints that are not https are rejected before anything opens', async () => {
  const cases: Partial<PkceFlow>[] = [
    { authorizationEndpoint: 'http://login.example.test/authorize' },
    { tokenEndpoint: 'http://login.example.test/token' },
    { authorizationEndpoint: 'javascript:alert(1)' },
    { tokenEndpoint: 'https://user:pw@login.example.test/token' },
    { tokenEndpoint: '' },
  ]
  for (const over of cases) {
    const h = harness()
    const e = await failure(runPkceFlow(flow(over), h.opts))
    assert.equal(e.code, 'invalid_endpoint', JSON.stringify(over))
    assert.equal(h.authorizeUrls.length, 0)
    assert.equal(h.tokenCalls.length, 0)
  }
  const h = harness(undefined, undefined, { redirectUri: 'http://abcdefghijklmnop.chromiumapp.org/' })
  assert.equal((await failure(runPkceFlow(flow(), h.opts))).code, 'invalid_endpoint')
})

test('allowInsecureHttp lets a dev build use a local mock IdP', async () => {
  const h = harness(undefined, (u) => `${REDIRECT}?code=c&state=${u.searchParams.get('state')}`, { allowInsecureHttp: true })
  const local = flow({ authorizationEndpoint: 'http://localhost:9000/authorize', tokenEndpoint: 'http://localhost:9000/token' })
  assert.equal((await runPkceFlow(local, h.opts)).subject, 'user-1')
})

test('config problems are invalid_config', async () => {
  for (const over of [{ kind: 'device' as const }, { clientID: '' }, { scope: '' }]) {
    const h = harness()
    assert.equal((await failure(runPkceFlow(flow(over), h.opts))).code, 'invalid_config', JSON.stringify(over))
    assert.equal(h.authorizeUrls.length, 0)
  }
})

test('closing the sign-in window is cancelled, other launch failures are auth_flow_failed', async () => {
  let h = harness(undefined, () => Promise.reject(new Error('The user did not approve access.')))
  assert.equal((await failure(runPkceFlow(flow(), h.opts))).code, 'cancelled')

  h = harness(undefined, () => Promise.reject(new Error('Authorization page could not be loaded.')))
  assert.equal((await failure(runPkceFlow(flow(), h.opts))).code, 'auth_flow_failed')
})

test('abort and timeout stop the flow', async () => {
  const ac = new AbortController()
  const never = harness(undefined, () => new Promise<string>(() => {}), { signal: ac.signal })
  const pending = failure(runPkceFlow(flow(), never.opts))
  ac.abort()
  assert.equal((await pending).code, 'aborted')

  const slow = harness(undefined, () => new Promise<string>(() => {}), { timeoutMs: 10 })
  assert.equal((await failure(runPkceFlow(flow(), slow.opts))).code, 'timeout')

  const done = new AbortController()
  done.abort()
  const pre = harness(undefined, undefined, { signal: done.signal })
  assert.equal((await failure(runPkceFlow(flow(), pre.opts))).code, 'aborted')
  assert.equal(pre.authorizeUrls.length, 0)
})
