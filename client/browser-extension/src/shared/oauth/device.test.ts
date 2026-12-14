import assert from 'node:assert/strict'
import { test } from 'node:test'
import {
  runDeviceFlow,
  type DeviceCodeInfo,
  type DeviceFlow,
  type DeviceOptions,
} from './device.ts'
import { OAuthError } from './token.ts'
import { makeJwt } from './testing.ts'

const NOW_MS = 1_700_000_000_000
const NOW_S = NOW_MS / 1000
const DEVICE_CODE = 'device-code-secret-12345'
const USER_CODE = 'ABCD-EFGH'
const GRANT_TYPE = 'urn:ietf:params:oauth:grant-type:device_code'

function flow(over: Partial<DeviceFlow> = {}): DeviceFlow {
  return {
    kind: 'device',
    clientID: 'client-1',
    audience: 'api://netbird',
    scope: 'openid profile email',
    deviceAuthEndpoint: 'https://login.example.test/devicecode',
    tokenEndpoint: 'https://login.example.test/token',
    useIDToken: false,
    ...over,
  }
}

function accessToken(over: Record<string, unknown> = {}): string {
  return makeJwt({ aud: 'api://netbird', sub: 'user-1', exp: NOW_S + 3600, ...over })
}

function json(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), { status, headers: { 'Content-Type': 'application/json' } })
}

function deviceResponse(over: Record<string, unknown> = {}): Response {
  return json({
    device_code: DEVICE_CODE,
    user_code: USER_CODE,
    verification_uri: 'https://login.example.test/device',
    verification_uri_complete: 'https://login.example.test/device?user_code=ABCD-EFGH',
    expires_in: 900,
    interval: 2,
    ...over,
  })
}

function tokenSuccess(over: Record<string, unknown> = {}): Response {
  return json({ access_token: accessToken(), refresh_token: 'rt-1', expires_in: 3600, ...over })
}

type Reply = Response | (() => Response | Promise<Response>)

interface Call {
  url: string
  init: RequestInit
  body: URLSearchParams
}

interface Harness {
  opts: DeviceOptions
  calls: Call[]
  codes: DeviceCodeInfo[]
  opened: string[]
  sleeps: number[]
}

/** A mock device IdP with a fake clock advanced by the fake sleep. */
function harness(deviceReply: Reply, tokenReplies: Reply[] = [], extra: Partial<DeviceOptions> = {}): Harness {
  let time = NOW_MS
  let poll = 0
  const h: Harness = { opts: undefined as unknown as DeviceOptions, calls: [], codes: [], opened: [], sleeps: [] }
  const resolveReply = async (r: Reply): Promise<Response> => (typeof r === 'function' ? r() : r)
  const fetchImpl = (async (url: string, init: RequestInit) => {
    h.calls.push({ url, init, body: new URLSearchParams(String(init.body)) })
    if (h.calls.length === 1) return resolveReply(deviceReply)
    const reply = tokenReplies[Math.min(poll, tokenReplies.length - 1)]
    poll++
    if (!reply) throw new Error('no mocked token reply')
    return resolveReply(reply)
  }) as unknown as typeof fetch
  h.opts = {
    onCode: (c) => {
      h.codes.push(c)
    },
    openVerification: (u) => {
      h.opened.push(u)
    },
    fetchImpl,
    now: () => time,
    sleep: async (ms) => {
      h.sleeps.push(ms)
      time += ms
    },
    ...extra,
  }
  return h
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

test('happy path: device request, pending then success, result and callbacks', async () => {
  const h = harness(deviceResponse(), [
    json({ error: 'authorization_pending' }, 400),
    tokenSuccess({ id_token: makeJwt({ email: 'a@example.test' }) }),
  ])
  const result = await runDeviceFlow(flow(), h.opts)

  assert.equal(h.calls.length, 3)
  const device = h.calls[0]!
  assert.equal(device.url, 'https://login.example.test/devicecode')
  assert.equal(device.init.method, 'POST')
  const headers = device.init.headers as Record<string, string>
  assert.equal(headers['Content-Type'], 'application/x-www-form-urlencoded')
  assert.equal(device.init.credentials, 'omit')
  assert.equal(device.init.redirect, 'error')
  assert.deepEqual([...device.body.keys()].sort(), ['audience', 'client_id', 'scope'])
  assert.equal(device.body.get('client_id'), 'client-1')
  assert.equal(device.body.get('scope'), 'openid profile email')
  assert.equal(device.body.get('audience'), 'api://netbird')

  for (const call of h.calls.slice(1)) {
    assert.equal(call.url, 'https://login.example.test/token')
    assert.equal(call.init.method, 'POST')
    assert.equal(call.init.credentials, 'omit')
    assert.equal(call.init.redirect, 'error')
    assert.deepEqual([...call.body.keys()].sort(), ['client_id', 'device_code', 'grant_type'])
    assert.equal(call.body.get('grant_type'), GRANT_TYPE)
    assert.equal(call.body.get('device_code'), DEVICE_CODE)
    assert.equal(call.body.get('client_id'), 'client-1')
  }

  assert.deepEqual(h.sleeps, [2000, 2000])
  assert.equal(h.codes.length, 1)
  assert.equal(h.codes[0]!.userCode, USER_CODE)
  assert.equal(h.codes[0]!.verificationUri, 'https://login.example.test/device')
  assert.equal(h.codes[0]!.verificationUriComplete, 'https://login.example.test/device?user_code=ABCD-EFGH')
  assert.equal(h.codes[0]!.expiresAt, NOW_MS + 900_000)
  assert.deepEqual(h.opened, ['https://login.example.test/device?user_code=ABCD-EFGH'])

  assert.equal(result.subject, 'user-1')
  assert.equal(result.refreshToken, 'rt-1')
  assert.equal(result.expiresIn, 3600)
  assert.equal(result.email, 'a@example.test')
  assert.equal(result.jwt.split('.').length, 3)
})

test('verification page falls back to verification_uri and openVerification is optional', async () => {
  let h = harness(deviceResponse({ verification_uri_complete: undefined }), [tokenSuccess()])
  assert.equal((await runDeviceFlow(flow(), h.opts)).subject, 'user-1')
  assert.equal(h.codes[0]!.verificationUriComplete, undefined)
  assert.deepEqual(h.opened, ['https://login.example.test/device'])

  h = harness(deviceResponse(), [tokenSuccess()], { openVerification: undefined })
  assert.equal((await runDeviceFlow(flow(), h.opts)).subject, 'user-1')
  assert.equal(h.codes.length, 1)
  assert.equal(h.opened.length, 0)
})

test('audience is omitted when empty, and the client ID is accepted as the audience', async () => {
  const h = harness(deviceResponse(), [tokenSuccess({ access_token: accessToken({ aud: 'client-1' }) })])
  const result = await runDeviceFlow(flow({ audience: '' }), h.opts)
  assert.equal(h.calls[0]!.body.get('audience'), null)
  assert.deepEqual([...h.calls[0]!.body.keys()].sort(), ['client_id', 'scope'])
  assert.equal(result.subject, 'user-1')

  const mismatch = harness(deviceResponse(), [tokenSuccess()])
  const e = await failure(runDeviceFlow(flow({ audience: '' }), mismatch.opts))
  assert.equal(e.code, 'audience_mismatch')
})

test('slow_down increases the polling interval by 5 seconds and interval defaults to 5', async () => {
  const h = harness(deviceResponse({ interval: 2 }), [
    json({ error: 'slow_down' }, 400),
    json({ error: 'authorization_pending' }, 400),
    tokenSuccess(),
  ])
  assert.equal((await runDeviceFlow(flow(), h.opts)).subject, 'user-1')
  assert.deepEqual(h.sleeps, [2000, 7000, 7000])

  const d = harness(deviceResponse({ interval: undefined }), [tokenSuccess()])
  assert.equal((await runDeviceFlow(flow(), d.opts)).subject, 'user-1')
  assert.deepEqual(d.sleeps, [5000])
})

test('server interval above 60 seconds is honored, and each slow_down adds 5 seconds past 60', async () => {
  const single = harness(deviceResponse({ expires_in: 900, interval: 90 }), [tokenSuccess()])
  assert.equal((await runDeviceFlow(flow(), single.opts)).subject, 'user-1')
  assert.deepEqual(single.sleeps, [90_000])

  const repeated = harness(deviceResponse({ expires_in: 900, interval: 60 }), [
    json({ error: 'slow_down' }, 400),
    json({ error: 'slow_down' }, 400),
    tokenSuccess(),
  ])
  assert.equal((await runDeviceFlow(flow(), repeated.opts)).subject, 'user-1')
  assert.deepEqual(repeated.sleeps, [60_000, 65_000, 70_000])
})

test('expired_token from the IdP and local expires_in both stop polling', async () => {
  const h = harness(deviceResponse(), [
    json({ error: 'authorization_pending' }, 400),
    json({ error: 'expired_token', error_description: `device code ${DEVICE_CODE} expired` }, 400),
  ])
  const e = await failure(runDeviceFlow(flow(), h.opts))
  assert.equal(e.code, 'expired_token')
  assert.ok(!e.message.includes(DEVICE_CODE))

  for (const { expiresIn, interval, sleep } of [
    { expiresIn: 3, interval: 5, sleep: 3000 },
    { expiresIn: 5, interval: 5, sleep: 5000 },
  ]) {
    const local = harness(deviceResponse({ expires_in: expiresIn, interval }), [tokenSuccess()])
    const le = await failure(runDeviceFlow(flow(), local.opts))
    assert.equal(le.code, 'expired_token')
    assert.deepEqual(local.sleeps, [sleep])
    assert.equal(local.calls.length, 1, 'no token poll at or after the code expired')
  }
})

test('access_denied and authorization_declined stop the flow without leaking the device code', async () => {
  for (const idpError of ['access_denied', 'authorization_declined']) {
    const h = harness(deviceResponse(), [
      json({ error: idpError, error_description: `denied ${DEVICE_CODE}` }, 400),
    ])
    const e = await failure(runDeviceFlow(flow(), h.opts))
    assert.equal(e.code, 'access_denied', idpError)
    assert.ok(!e.message.includes(DEVICE_CODE), idpError)
    assert.equal(h.calls.length, 2, idpError)
  }
})

test('code lifetime is capped and huge values cannot overflow or poll at expiry', async () => {
  let h = harness(deviceResponse({ interval: 2, expires_in: 1e12 }), [tokenSuccess()])
  assert.equal((await runDeviceFlow(flow(), h.opts)).subject, 'user-1')
  assert.equal(h.codes[0]!.expiresAt, NOW_MS + 1_800_000)
  assert.deepEqual(h.sleeps, [2000])

  h = harness(deviceResponse({ interval: 1e308, expires_in: 1e12 }), [tokenSuccess()])
  const e = await failure(runDeviceFlow(flow(), h.opts))
  assert.equal(e.code, 'expired_token')
  assert.deepEqual(h.sleeps, [1_800_000])
  assert.equal(h.calls.length, 1, 'no token request at or after expiry')
  assert.equal(h.codes[0]!.expiresAt, NOW_MS + 1_800_000)
})

test('other token errors are surfaced safely and redact the device code', async () => {
  const h = harness(deviceResponse(), [
    json({ error: 'invalid_grant', error_description: `bad device_code ${DEVICE_CODE}\r\n${'x'.repeat(500)}` }, 400),
  ])
  const e = await failure(runDeviceFlow(flow(), h.opts))
  assert.equal(e.code, 'idp_error')
  assert.ok(e.message.startsWith('authentication failed:'))
  assert.ok(!e.message.includes(DEVICE_CODE))
  assert.ok(!/[\r\n]/.test(e.message))
  assert.ok(e.message.length < 300)

  const bare = harness(deviceResponse(), [json({ error: 'server_error' }, 400)])
  const be = await failure(runDeviceFlow(flow(), bare.opts))
  assert.equal(be.code, 'idp_error')
  assert.equal(be.message, 'authentication failed: server_error')
})

test('unreadable token responses and non-JSON HTTP errors are handled', async () => {
  let h = harness(deviceResponse(), [new Response('<html>Bad gateway: secret-body</html>', { status: 502 })])
  let e = await failure(runDeviceFlow(flow(), h.opts))
  assert.equal(e.code, 'token_exchange_failed')
  assert.equal(e.message, 'token endpoint returned HTTP 502')
  assert.ok(!e.message.includes('secret-body'))

  h = harness(deviceResponse(), [new Response('not json', { status: 200 })])
  e = await failure(runDeviceFlow(flow(), h.opts))
  assert.equal(e.code, 'token_exchange_failed')
  assert.ok(!e.message.includes('not json'))
})

test('network failures are reported without the underlying message', async () => {
  let h = harness(
    () => {
      throw new TypeError('fetch failed: https://login.example.test/devicecode')
    },
    [tokenSuccess()],
  )
  let e = await failure(runDeviceFlow(flow(), h.opts))
  assert.equal(e.code, 'network_error')
  assert.ok(!e.message.includes('login.example.test'))

  h = harness(deviceResponse(), [
    () => {
      throw new TypeError('fetch failed: https://login.example.test/token')
    },
  ])
  e = await failure(runDeviceFlow(flow(), h.opts))
  assert.equal(e.code, 'network_error')
  assert.ok(!e.message.includes('login.example.test'))
})

test('non-https endpoints and verification URIs are rejected', async () => {
  const cases: Partial<DeviceFlow>[] = [
    { deviceAuthEndpoint: 'http://login.example.test/devicecode' },
    { tokenEndpoint: 'http://login.example.test/token' },
    { deviceAuthEndpoint: 'javascript:alert(1)' },
    { tokenEndpoint: 'https://user:pw@login.example.test/token' },
    { tokenEndpoint: '' },
  ]
  for (const over of cases) {
    const h = harness(deviceResponse(), [tokenSuccess()])
    const e = await failure(runDeviceFlow(flow(over), h.opts))
    assert.equal(e.code, 'invalid_endpoint', JSON.stringify(over))
    assert.equal(h.calls.length, 0)
    assert.equal(h.codes.length, 0)
  }

  const responses: Record<string, unknown>[] = [
    { verification_uri: 'http://login.example.test/device' },
    { verification_uri_complete: 'http://login.example.test/device?user_code=x' },
  ]
  for (const over of responses) {
    const h = harness(deviceResponse(over), [tokenSuccess()])
    const e = await failure(runDeviceFlow(flow(), h.opts))
    assert.equal(e.code, 'invalid_endpoint', JSON.stringify(over))
    assert.ok(!e.message.includes('login.example.test'))
    assert.equal(h.calls.length, 1)
    assert.equal(h.codes.length, 0)
    assert.equal(h.opened.length, 0)
  }
})

test('allowInsecureHttp lets a dev build use a local mock device endpoint', async () => {
  const h = harness(deviceResponse(), [tokenSuccess()], { allowInsecureHttp: true })
  const local = flow({ deviceAuthEndpoint: 'http://localhost:9000/devicecode', tokenEndpoint: 'http://localhost:9000/token' })
  assert.equal((await runDeviceFlow(local, h.opts)).subject, 'user-1')
})

test('missing or malformed device authorization fields are rejected', async () => {
  const bad: Record<string, unknown>[] = [
    { device_code: undefined },
    { device_code: '' },
    { user_code: undefined },
    { verification_uri: undefined },
    { expires_in: undefined },
    { expires_in: 0 },
    { expires_in: 'soon' },
    { interval: 0 },
    { interval: 'soon' },
    { verification_uri_complete: 5 },
  ]
  for (const over of bad) {
    const h = harness(deviceResponse(over), [tokenSuccess()])
    const e = await failure(runDeviceFlow(flow(), h.opts))
    assert.equal(e.code, 'auth_flow_failed', JSON.stringify(over))
    assert.equal(h.calls.length, 1)
    assert.equal(h.codes.length, 0)
    assert.equal(h.opened.length, 0)
  }

  let h = harness(new Response('not json'), [tokenSuccess()])
  assert.equal((await failure(runDeviceFlow(flow(), h.opts))).code, 'auth_flow_failed')

  h = harness(new Response('<html>Bad gateway: secret-body</html>', { status: 500 }), [tokenSuccess()])
  const e = await failure(runDeviceFlow(flow(), h.opts))
  assert.equal(e.code, 'auth_flow_failed')
  assert.ok(e.message.includes('HTTP 500'))
  assert.ok(!e.message.includes('secret-body'))
})

test('a device endpoint error response is an idp_error with safe text', async () => {
  const h = harness(
    json({ error: 'invalid_client', error_description: 'bad client\r\nTrace ID: 1' }, 400),
    [tokenSuccess()],
  )
  const e = await failure(runDeviceFlow(flow(), h.opts))
  assert.equal(e.code, 'idp_error')
  assert.ok(e.message.includes('invalid_client'))
  assert.ok(!/[\r\n]/.test(e.message))
  assert.equal(h.calls.length, 1)
  assert.equal(h.codes.length, 0)
})

test('audience mismatch and ID-token selection check the returned token', async () => {
  let h = harness(deviceResponse(), [tokenSuccess({ access_token: accessToken({ aud: 'api://other' }) })])
  assert.equal((await failure(runDeviceFlow(flow(), h.opts))).code, 'audience_mismatch')

  const idToken = accessToken({ sub: 'id-sub', email: 'id@example.test', name: 'ID User' })
  h = harness(deviceResponse(), [tokenSuccess({ access_token: 'opaque', id_token: idToken })])
  const result = await runDeviceFlow(flow({ useIDToken: true }), h.opts)
  assert.equal(result.jwt, idToken)
  assert.equal(result.subject, 'id-sub')
  assert.equal(result.email, 'id@example.test')

  h = harness(deviceResponse(), [json({ access_token: accessToken() })])
  assert.equal((await failure(runDeviceFlow(flow({ useIDToken: true }), h.opts))).code, 'invalid_token')

  h = harness(deviceResponse(), [tokenSuccess({ access_token: accessToken({ exp: NOW_S - 3600 }) })])
  assert.equal((await failure(runDeviceFlow(flow(), h.opts))).code, 'token_expired')

  h = harness(deviceResponse(), [tokenSuccess({ access_token: makeJwt({ aud: 'api://netbird', exp: NOW_S + 3600 }) })])
  assert.equal((await failure(runDeviceFlow(flow(), h.opts))).code, 'invalid_token', 'no subject claim')
})

test('no client secret is ever sent, even if the flow object carries one', async () => {
  const withSecret = {
    ...flow(),
    clientSecret: 'top-secret',
    client_secret: 'top-secret',
  } as unknown as DeviceFlow
  const h = harness(deviceResponse(), [tokenSuccess()])
  await runDeviceFlow(withSecret, h.opts)
  for (const call of h.calls) {
    assert.equal(call.body.get('client_secret'), null)
    assert.equal(call.body.get('clientSecret'), null)
    assert.ok(!String(call.init.body).includes('top-secret'))
    assert.ok(!String(call.init.body).includes('client_secret'))
  }
  assert.deepEqual([...h.calls[0]!.body.keys()].sort(), ['audience', 'client_id', 'scope'])
  assert.deepEqual([...h.calls[1]!.body.keys()].sort(), ['client_id', 'device_code', 'grant_type'])
})

test('invalid_config rejects wrong flow kind and missing client ID or scope', async () => {
  for (const over of [{ kind: 'pkce' as const }, { clientID: '' }, { scope: '' }]) {
    const h = harness(deviceResponse(), [tokenSuccess()])
    const e = await failure(runDeviceFlow(flow(over), h.opts))
    assert.equal(e.code, 'invalid_config', JSON.stringify(over))
    assert.equal(h.calls.length, 0)
  }
})

test('abort stops the flow before network, during sleep, and during a poll', async () => {
  const done = new AbortController()
  done.abort()
  const pre = harness(deviceResponse(), [tokenSuccess()], { signal: done.signal })
  assert.equal((await failure(runDeviceFlow(flow(), pre.opts))).code, 'aborted')
  assert.equal(pre.calls.length, 0)

  let sleepStarted!: () => void
  const started = new Promise<void>((resolve) => {
    sleepStarted = resolve
  })
  const ac = new AbortController()
  const sleeping = harness(deviceResponse(), [tokenSuccess()], {
    signal: ac.signal,
    sleep: () => {
      sleepStarted()
      return new Promise<void>(() => {})
    },
  })
  const pending = failure(runDeviceFlow(flow(), sleeping.opts))
  await started
  ac.abort()
  assert.equal((await pending).code, 'aborted')
  assert.equal(sleeping.calls.length, 1, 'no token poll after abort during sleep')

  let tokenStarted!: () => void
  const tokenReq = new Promise<void>((resolve) => {
    tokenStarted = resolve
  })
  const ac2 = new AbortController()
  let calls = 0
  const fetchImpl = (async (url: string, init: RequestInit) => {
    calls++
    if (calls === 1) return deviceResponse()
    tokenStarted()
    return await new Promise<Response>((_, reject) => {
      init.signal?.addEventListener('abort', () => reject(new DOMException('aborted', 'AbortError')), { once: true })
    })
  }) as unknown as typeof fetch
  const pending2 = failure(
    runDeviceFlow(flow(), { onCode: () => {}, fetchImpl, signal: ac2.signal, now: () => NOW_MS, sleep: async () => {} }),
  )
  await tokenReq
  ac2.abort()
  assert.equal((await pending2).code, 'aborted')
})

test('a failure to open the verification page stops before polling', async () => {
  const h = harness(deviceResponse(), [tokenSuccess()], {
    openVerification: () => {
      throw new Error('tab failed')
    },
  })
  const e = await failure(runDeviceFlow(flow(), h.opts))
  assert.equal(e.code, 'auth_flow_failed')
  assert.equal(h.calls.length, 1)
})
