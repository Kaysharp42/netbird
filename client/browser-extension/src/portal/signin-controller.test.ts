import assert from 'node:assert/strict'
import { test, type TestContext } from 'node:test'
import type { GetSSOFlowOptions, NetBirdIdentity, SSOFlow } from '../shared/netbird-types.ts'
import type { DeviceCodeInfo } from '../shared/oauth/device.ts'
import { OAuthError } from '../shared/oauth/token.ts'
import { StorageKey } from '../shared/storage.ts'
import type { PortalConfig } from './config.ts'
import type { StoredIdentity } from './identity.ts'
import type { ConnectConfig, Result } from './netbird-client.ts'
import { SignInController, type AuthResult, type SessionInfo } from './signin-controller.ts'
import type { SignInState } from './signin.ts'
import { memoryStore } from './testing.ts'
import { SessionStore } from './session-store.ts'

const MGMT = 'https://mgmt.example'
const JWT = 'JWT-SECRET-VALUE-0123'
const REFRESH = 'REFRESH-SECRET-VALUE-0123'
const KEY = (c: string) => `${c.repeat(43)}=`
const PEM = '-----BEGIN OPENSSH PRIVATE KEY-----\nAAAA\n-----END OPENSSH PRIVATE KEY-----\n'
const identity = (c: string): NetBirdIdentity => ({ version: 1, wireguardKey: KEY(c), authKey: KEY('B'), sshKey: PEM })
const config = (over: Partial<PortalConfig> = {}): PortalConfig => ({ managementURL: MGMT, deviceName: 'Test Device', invalid: undefined, ...over })
const code: DeviceCodeInfo = { userCode: 'ABCD-EFGH', verificationUri: 'https://idp.example/device', expiresAt: 5000 }

const pkceFlow: SSOFlow = {
  kind: 'pkce',
  clientID: 'client',
  audience: 'aud',
  scope: 'openid',
  authorizationEndpoint: 'https://idp.example/authorize',
  deviceAuthEndpoint: '',
  tokenEndpoint: 'https://idp.example/token',
  redirectURLs: [],
  useIDToken: false,
  disablePromptLogin: false,
  loginFlag: 0,
}
const deviceFlow: SSOFlow = { ...pkceFlow, kind: 'device', authorizationEndpoint: '', deviceAuthEndpoint: 'https://idp.example/device/code' }

const auth: AuthResult = { jwt: JWT, refreshToken: REFRESH, expiresIn: 3600, email: 'a@example.test', subject: 'sub-1' }
const ok: Result<void> = { ok: true, value: undefined }

function harness(initial: Record<string, unknown> = {}, allowHttp = false, lifecycle = false) {
  const events: string[] = []
  const mem = memoryStore(initial, events)
  const session = memoryStore()
  const sessions = new SessionStore(mem.store, session.store, (work) => work(), async (keep) => {
    events.push(`revoke except ${keep}`)
    return true
  })
  const states: SignInState[] = []
  const h = {
    events,
    mem,
    session,
    sessionsStore: sessions,
    deadline: null as string | null,
    extend: async (_jwt: string): Promise<{ deadline: string | null }> => ({ deadline: null }),
    states,
    connects: [] as ConnectConfig[],
    ssoCalls: [] as GetSSOFlowOptions[],
    sessions: [] as SessionInfo[],
    requested: [] as string[][],
    generated: 0,
    disconnects: 0,
    flow: pkceFlow as unknown,
    getSSOFlow: undefined as unknown as (o: GetSSOFlowOptions) => Promise<unknown>,
    runPkce: async (_f: SSOFlow, _s: AbortSignal): Promise<AuthResult> => auth,
    runDevice: async (_f: SSOFlow, _s: AbortSignal, onCode: (c: DeviceCodeInfo) => void): Promise<AuthResult> => (onCode(code), auth),
    contains: async (_o: string[]) => true,
    request: async (_o: string[]) => true,
    connectResult: ok,
    sessionHook: (s: SessionInfo) => void h.sessions.push(s),
    controller: undefined as unknown as SignInController,
    state: (): SignInState => h.controller.state,
  }
  h.getSSOFlow = async (o) => (h.ssoCalls.push(o), events.push('getSSOFlow'), h.flow)
  h.controller = new SignInController({
    getSSOFlow: (o) => h.getSSOFlow(o),
    generateIdentity: async () => identity(String.fromCharCode(67 + h.generated++)),
    runPkce: (f, s) => h.runPkce(f, s),
    runDevice: (f, s, c) => h.runDevice(f, s, c),
    permissions: {
      contains: (o) => h.contains(o),
      request: (o) => (h.requested.push(o), events.push('request'), h.request(o)),
    },
    store: mem.store,
    client: {
      connect: async (c) => (h.connects.push(c), events.push('connect'), h.connectResult),
      disconnect: async () => (h.disconnects++, events.push('disconnect'), ok),
    },
    allowHttp,
    redirectUri: 'https://abcdef.chromiumapp.org/',
    onState: (s) => states.push(s),
    onSession: (s) => h.sessionHook(s),
    sessions: lifecycle ? {
      store: sessions,
      client: { sessionDeadline: () => h.deadline, extendAuthSession: (jwt) => h.extend(jwt) },
    } : undefined,
  })
  return h
}

const stored = (over: Partial<StoredIdentity> = {}): StoredIdentity => ({ v: 1, managementURL: MGMT, subject: 'sub-1', kind: 'access', identity: identity('A'), ...over })

test('a session hook failure disconnects and surfaces a safe error', async () => {
  const h = harness()
  h.sessionHook = () => { throw new Error(REFRESH) }
  await h.controller.setConfig(config())
  await h.controller.beginSignIn()
  assert.equal(h.disconnects, 1)
  const state = h.state()
  assert.match(state.kind === 'ready' ? state.notice ?? '' : '', /Could not save your session/)
  assert.ok(!JSON.stringify(h.states).includes(REFRESH))
})

const minute = 60_000
const at = (min: number) => new Date(min * minute).toISOString()
const flush = () => new Promise((resolve) => setImmediate(resolve))
function deferred<T>() {
  let resolve!: (value: T) => void
  const promise = new Promise<T>((done) => { resolve = done })
  return { promise, resolve }
}
const token = (sub = auth.subject, aud = 'aud') => `header.${Buffer.from(JSON.stringify({ sub, aud })).toString('base64url')}.signature`
const response = (sub?: string) => Response.json({ access_token: token(sub), refresh_token: 'rotated' })

async function connected(t: TestContext, refresh = true) {
  t.mock.timers.enable({ apis: ['Date', 'setTimeout'], now: 0 })
  const h = harness({ managementURL: MGMT }, false, true)
  h.deadline = at(20)
  if (!refresh) h.runPkce = async () => ({ ...auth, refreshToken: undefined })
  await h.controller.setConfig(config())
  await h.controller.beginSignIn()
  t.after(() => h.controller.stop())
  return h
}

test('refresh at desktop warning, rotate before extending, follow the new deadline', async (t) => {
  const h = await connected(t)
  const send = t.mock.method(globalThis, 'fetch', async () => response())
  const extended: string[] = []
  h.extend = async (jwt) => {
    extended.push(jwt)
    assert.match(JSON.stringify(h.session.data.get(StorageKey.authTokens)), /rotated/)
    return { deadline: at(60) }
  }
  t.mock.timers.tick(10 * minute - 1)
  await flush()
  assert.equal(send.mock.callCount(), 0)
  t.mock.timers.tick(1)
  await flush()
  assert.deepEqual(extended, [token()])
  assert.equal(h.connects.length, 1)
  assert.equal(h.controller.session?.minutes, undefined)
  assert.equal((h.session.data.get(StorageKey.authTokens) as { deadline: number }).deadline, 60 * minute)
  t.mock.timers.tick(40 * minute)
  await flush()
  assert.equal(send.mock.callCount(), 2)
})

test('invalid_grant clears refresh, prompts and runs interactive extension without restarting', async (t) => {
  const h = await connected(t)
  t.mock.method(globalThis, 'fetch', async () => Response.json({ error: 'invalid_grant' }, { status: 400 }))
  t.mock.timers.tick(10 * minute)
  await flush()
  assert.equal(h.controller.session?.minutes, 10)
  assert.ok(!JSON.stringify(h.session.data.get(StorageKey.authTokens)).includes(REFRESH))
  const extended: string[] = []
  h.extend = async (jwt) => (extended.push(jwt), { deadline: at(60) })
  await h.controller.beginSignIn()
  assert.equal(h.ssoCalls.at(-1)?.sessionExtend, true)
  assert.deepEqual(h.ssoCalls.at(-1)?.identity, h.connects[0]?.identity)
  assert.deepEqual(extended, [JWT])
  assert.equal(h.connects.length, 1)
  assert.equal(h.disconnects, 0)
  assert.equal(h.state().kind, 'connected')
  assert.equal(h.controller.session?.minutes, undefined)
})

const oauthFailures = ['temporarily_unavailable', 'server_error', 'unknown_provider_error']
for (const failure of ['network', 'timeout', 'server', 'flow', 'permission', 'missing subject', ...oauthFailures]) {
  test(`refresh failure (${failure}) keeps grant and device and prompts once`, async (t) => {
    const h = await connected(t)
    if (failure === 'flow') h.getSSOFlow = async () => { throw { code: 'unreachable' } }
    if (failure === 'permission') h.contains = async () => false
    const send = t.mock.method(globalThis, 'fetch', async () => {
      if (failure === 'server') return Response.json({ error: 'invalid_grant' }, { status: 503 })
      if (oauthFailures.includes(failure)) return Response.json({ error: failure }, { status: failure === 'server_error' ? 401 : 400 })
      if (failure === 'missing subject') return Response.json({ access_token: `a.${btoa('{"aud":"aud"}')}.b` })
      throw failure === 'timeout' ? new DOMException('timeout', 'TimeoutError') : new TypeError('offline')
    })
    const extend = t.mock.method(h, 'extend')
    t.mock.timers.tick(10 * minute)
    await flush()
    t.mock.timers.tick(minute)
    await flush()
    assert.equal(h.controller.session?.minutes, 9)
    assert.equal(h.disconnects, 0)
    assert.ok(h.mem.data.has(StorageKey.peerIdentity))
    assert.ok(JSON.stringify(h.session.data.get(StorageKey.authTokens)).includes(REFRESH))
    assert.equal(send.mock.callCount(), failure === 'flow' || failure === 'permission' ? 0 : 1)
    assert.equal(extend.mock.callCount(), 0)
  })
}

async function startRenewalRace(t: TestContext, remaining = 6) {
  const h = await connected(t)
  const retry = deferred<Response>()
  let attempts = 0
  t.mock.method(globalThis, 'fetch', async () => ++attempts === 1 ? new Response(null, { status: 503 }) : retry.promise)
  t.mock.timers.tick(10 * minute)
  await flush()
  const login = deferred<AuthResult>()
  h.runPkce = () => login.promise
  const interactive = h.controller.beginSignIn()
  await flush()
  h.controller.session?.update(at(19))
  await flush()
  assert.equal(attempts, 2)
  const extended: string[] = []
  h.extend = async (jwt) => (extended.push(jwt), { deadline: at(10 + remaining) })
  return { h, extended, interactive, login, retry }
}

async function raceInteractiveWithRetry(t: TestContext, success: boolean, remaining = 50) {
  const { h, extended, interactive, login, retry } = await startRenewalRace(t, remaining)
  login.resolve(auth)
  await flush()
  assert.deepEqual(extended, [])
  retry.resolve(success ? response() : new Response(null, { status: 503 }))
  await interactive
  assert.deepEqual(extended, [success ? token() : JWT])
  assert.equal(h.controller.session?.minutes, remaining <= 10 ? remaining : undefined)
  assert.equal(h.state().kind, 'connected')
}

test('interactive completion waits for a silent retry and extends when the retry fails', (t) => raceInteractiveWithRetry(t, false))
test('interactive completion does not duplicate a successful silent extension', (t) => raceInteractiveWithRetry(t, true))
test('a successful silent extension with six minutes left does not trigger a second extension', (t) => raceInteractiveWithRetry(t, true, 6))

test('silent success before PKCE completes suppresses only the overlapping interactive extension', async (t) => {
  const { h, extended, interactive, login, retry } = await startRenewalRace(t)
  retry.resolve(response())
  await flush()
  assert.equal(h.controller.session?.minutes, 6)
  assert.equal(h.state().kind, 'pkce')
  assert.deepEqual(extended, [token()])
  login.resolve(auth)
  await interactive
  assert.deepEqual(extended, [token()], 'the overlapping PKCE result must not renew twice')
  assert.equal(h.state().kind, 'connected')

  h.runPkce = async () => ({ ...auth, jwt: 'independent' })
  await h.controller.beginSignIn()
  assert.deepEqual(extended, [token(), 'independent'])
})

test('silent failure before PKCE completes still allows interactive renewal', async (t) => {
  const { extended, interactive, login, retry } = await startRenewalRace(t)
  retry.resolve(new Response(null, { status: 503 }))
  await flush()
  login.resolve(auth)
  await interactive
  assert.deepEqual(extended, [JWT])
})

test('a late PKCE result leaves the next scheduled silent renewal armed', async (t) => {
  const { h, extended, interactive, login, retry } = await startRenewalRace(t, 50)
  retry.resolve(response())
  await flush()
  login.resolve(auth)
  await interactive
  t.mock.method(globalThis, 'fetch', async () => response())
  h.extend = async (jwt) => (extended.push(jwt), { deadline: at(100) })
  t.mock.timers.tick(40 * minute)
  await flush()
  assert.deepEqual(extended, [token(), token()])
})

test('silent success cannot hide an interactive account switch', async (t) => {
  const { h, extended, interactive, login, retry } = await startRenewalRace(t)
  retry.resolve(response())
  await flush()
  login.resolve({ ...auth, subject: 'another-user' })
  await interactive
  await flush()
  assert.deepEqual(extended, [token()])
  assert.equal(h.state().kind, 'ready')
  assert.equal(h.mem.data.has(StorageKey.peerIdentity), false)
})

test('cancel while waiting for a silent failure discards the interactive token', async (t) => {
  const { h, extended, interactive, login, retry } = await startRenewalRace(t)
  login.resolve(auth)
  await flush()
  await h.controller.cancel()
  retry.resolve(new Response(null, { status: 503 }))
  await interactive
  assert.deepEqual(extended, [])
  assert.equal(h.state().kind, 'connected')
})

test('dev HTTP token endpoint works for silent refresh as well as sign-in', async (t) => {
  t.mock.timers.enable({ apis: ['Date', 'setTimeout'], now: 0 })
  const h = harness({ managementURL: MGMT }, true, true)
  h.flow = { ...pkceFlow, tokenEndpoint: 'http://localhost/token' }
  h.deadline = at(20)
  t.mock.method(globalThis, 'fetch', async () => response())
  const extend = t.mock.method(h, 'extend')
  await h.controller.setConfig(config())
  await h.controller.beginSignIn()
  t.mock.timers.tick(10 * minute)
  await flush()
  assert.equal(extend.mock.callCount(), 1)
  h.controller.stop()
})

test('refresh for a different owner wipes both areas, stops and requires sign-in', async (t) => {
  const h = await connected(t)
  t.mock.method(globalThis, 'fetch', async () => response('another-user'))
  const extend = t.mock.method(h, 'extend')
  t.mock.timers.tick(10 * minute)
  await flush()
  assert.equal(extend.mock.callCount(), 0)
  assert.equal(h.disconnects, 1)
  assert.equal(h.mem.data.has(StorageKey.peerIdentity), false)
  assert.equal(h.mem.data.has(StorageKey.authTokens), false)
  assert.equal(h.session.data.size, 0)
  assert.equal(h.state().kind, 'ready')
})

test('status changes advance the countdown, expiry keeps identity and cancels interactive sign-in', async (t) => {
  const h = await connected(t, false)
  h.controller.session?.update(at(2))
  assert.equal(h.controller.session?.minutes, 2)
  t.mock.timers.tick(minute)
  assert.equal(h.controller.session?.minutes, 1)
  const extend = t.mock.method(h, 'extend')
  const late = deferred<AuthResult>()
  h.runPkce = () => late.promise
  const running = h.controller.beginSignIn()
  await flush()
  t.mock.timers.tick(minute)
  await flush()
  late.resolve(auth)
  await running
  assert.equal(extend.mock.callCount(), 0)
  assert.equal(h.disconnects, 1)
  assert.ok(h.mem.data.has(StorageKey.peerIdentity))
  assert.equal(h.session.data.size, 0)
  assert.deepEqual(h.state(), { kind: 'ready', canReconnect: false, notice: 'Your session expired. Sign in again to reconnect this device.' })
})

test('one refresh in flight; sign-out aborts and ignores a late response', async (t) => {
  const h = await connected(t)
  const late = deferred<Response>()
  let signal: AbortSignal | null | undefined
  const send = t.mock.method(globalThis, 'fetch', async (_url: RequestInfo | URL, init?: RequestInit) => {
    signal = init?.signal
    return late.promise
  })
  const extend = t.mock.method(h, 'extend')
  t.mock.timers.tick(10 * minute)
  await flush()
  t.mock.timers.tick(2 * minute)
  h.controller.session?.update(at(20))
  await flush()
  assert.equal(send.mock.callCount(), 1)
  await h.controller.signOut()
  assert.ok(signal?.aborted)
  late.resolve(response())
  await flush()
  t.mock.timers.tick(60 * minute)
  await flush()
  assert.equal(extend.mock.callCount(), 0)
  assert.equal(h.session.data.size, 0)
  assert.ok(h.mem.data.has(StorageKey.peerIdentity))
  assert.ok(h.events.includes(`revoke except ${MGMT}/*`))
  assert.equal(h.disconnects, 1)
})

test('stay signed in moves only the refresh grant; forget clears both areas and cancels timers', async (t) => {
  const h = await connected(t)
  const send = t.mock.method(globalThis, 'fetch', async () => response())
  const record = h.session.data.get(StorageKey.authTokens)
  assert.ok(JSON.stringify(record).includes(REFRESH))
  assert.ok(!JSON.stringify(record).includes(JWT))
  assert.equal(h.mem.data.has(StorageKey.authTokens), false)
  await h.sessionsStore.staySignedIn(true)
  assert.deepEqual(h.mem.data.get(StorageKey.authTokens), record)
  assert.equal(h.session.data.size, 0)
  await h.sessionsStore.staySignedIn(false)
  assert.deepEqual(h.session.data.get(StorageKey.authTokens), record)
  assert.equal(h.mem.data.has(StorageKey.authTokens), false)
  await h.controller.signOut(true)
  t.mock.timers.tick(30 * minute)
  await flush()
  assert.equal(send.mock.callCount(), 0)
  assert.equal(h.mem.data.has(StorageKey.peerIdentity), false)
  assert.equal(h.session.data.size, 0)
})

test('F-2: a changed peer key stops the client, own storage events do not', async (t) => {
  const h = await connected(t)
  h.controller.identityChanged(h.mem.data.get(StorageKey.peerIdentity))
  assert.equal(h.disconnects, 0)
  h.controller.identityChanged(stored({ identity: identity('X') }))
  await flush()
  assert.equal(h.disconnects, 1)
  assert.equal(h.state().kind, 'ready')
  assert.equal(h.session.data.size, 0)
})

test('a reopened portal uses the saved grant only for its original provider', async (t) => {
  const h = await connected(t)
  h.controller.stop()
  const reopened = harness(Object.fromEntries(h.mem.data), false, true)
  reopened.session.data.set(StorageKey.authTokens, h.session.data.get(StorageKey.authTokens))
  reopened.deadline = at(12)
  reopened.flow = { ...pkceFlow, tokenEndpoint: 'https://other.example/token' }
  const send = t.mock.method(globalThis, 'fetch', async () => response())
  await reopened.controller.setConfig(config())
  await reopened.controller.reconnect()
  t.mock.timers.tick(2 * minute)
  await flush()
  assert.equal(reopened.ssoCalls[0]?.sessionExtend, true)
  assert.equal(send.mock.callCount(), 0)
  assert.equal(reopened.controller.session?.minutes, 10)
  reopened.controller.stop()
})

test('interactive extension never compares ID and access subjects or starts a second client', async (t) => {
  const h = await connected(t, false)
  const extend = t.mock.method(h, 'extend')
  h.flow = { ...pkceFlow, useIDToken: true }
  t.mock.timers.tick(10 * minute)
  await h.controller.beginSignIn()
  await flush()
  assert.equal(extend.mock.callCount(), 0)
  assert.equal(h.connects.length, 1)
  assert.equal(h.mem.data.has(StorageKey.peerIdentity), false)
  assert.equal(h.state().kind, 'ready')
})

test('a client that can no longer extend requires full sign-in, redacting the failure', async (t) => {
  const h = await connected(t)
  t.mock.method(globalThis, 'fetch', async () => response())
  h.extend = async () => { throw { code: 'FailedPrecondition', message: REFRESH } }
  t.mock.timers.tick(10 * minute)
  await flush()
  assert.equal(h.state().kind, 'ready')
  assert.ok(!JSON.stringify(h.states).includes(REFRESH))
  assert.ok(h.mem.data.has(StorageKey.peerIdentity))
  assert.equal(h.session.data.size, 0)
})

test('PKCE sign-in: generates and stores an identity, starts the client with the JWT, reports connected', async () => {
  const h = harness()
  await h.controller.setConfig(config())
  assert.equal(h.state().kind, 'ready')

  await h.controller.beginSignIn()

  assert.deepEqual(h.ssoCalls, [{ managementURL: MGMT, forceDevice: false }])
  assert.equal(h.connects.length, 1)
  const protectedEndpoints = ['https://idp.example/token', 'https://idp.example/authorize']
  assert.deepEqual(h.connects[0], {
    managementURL: MGMT,
    deviceName: 'Test Device',
    credential: { kind: 'jwt', value: JWT },
    identity: identity('C'),
    protectedEndpoints,
  })
  const record = h.mem.data.get(StorageKey.peerIdentity) as StoredIdentity
  assert.deepEqual(record, { v: 1, managementURL: MGMT, subject: 'sub-1', kind: 'access', email: 'a@example.test', protectedEndpoints, identity: identity('C') })
  assert.deepEqual(
    h.states.map((s) => s.kind),
    ['ready', 'fetching-flow', 'pkce', 'starting-client', 'connected'],
  )
  const end = h.state()
  assert.equal(end.kind === 'connected' && end.email, 'a@example.test')
})

test('the identity is stored before the client starts, so a failed start keeps the registered key', async () => {
  const h = harness()
  h.connectResult = { ok: false, error: { code: 'start_failed', message: 'login: boom' } }
  await h.controller.setConfig(config())
  await h.controller.beginSignIn()
  assert.equal(h.state().kind, 'error')
  assert.ok(h.events.indexOf('set peerIdentity') < h.events.indexOf('connect'))
  assert.ok(h.mem.data.has(StorageKey.peerIdentity))
  const state = h.state()
  assert.match(state.kind === 'error' ? state.error.message : '', /boom/)
})

test('the JWT and refresh token are memory only: not stored, handed to the T1.9 hook after connect', async () => {
  const h = harness()
  await h.controller.setConfig(config())
  await h.controller.beginSignIn()
  const everything = JSON.stringify([...h.mem.data.entries()])
  assert.ok(!everything.includes(JWT))
  assert.ok(!everything.includes(REFRESH))
  assert.equal(h.sessions.length, 1)
  assert.deepEqual(h.sessions[0], { ...auth, tokenKind: 'access', managementURL: MGMT })
  assert.ok(h.state().kind === 'connected')
})

test('an ID-token flow stores the owner with kind id', async () => {
  const h = harness()
  h.flow = { ...pkceFlow, useIDToken: true }
  await h.controller.setConfig(config())
  await h.controller.beginSignIn()
  assert.equal((h.mem.data.get(StorageKey.peerIdentity) as StoredIdentity).kind, 'id')
  assert.equal(h.sessions[0]?.tokenKind, 'id')
})

test('"use device code instead" asks Go for the device flow and shows the code', async () => {
  const h = harness()
  h.flow = deviceFlow
  let seenCode: SignInState | undefined
  h.runDevice = async (_f, _s, onCode) => {
    onCode(code)
    seenCode = h.state()
    return auth
  }
  await h.controller.setConfig(config())
  await h.controller.beginSignIn(true)
  assert.deepEqual(h.ssoCalls[0], { managementURL: MGMT, forceDevice: true })
  assert.deepEqual(seenCode, { kind: 'device-code', code })
  assert.equal(h.state().kind, 'connected')
})

test('missing host access stops at "Continue"; the permission request is the first call of that click', async () => {
  const h = harness()
  h.contains = async () => false
  await h.controller.setConfig(config())
  await h.controller.beginSignIn()

  assert.deepEqual(h.state(), { kind: 'awaiting-permission', origins: ['https://idp.example/*', 'https://mgmt.example/*'] })
  assert.equal(h.requested.length, 0, 'nothing is requested without a click')
  assert.equal(h.connects.length, 0)

  const pending = h.controller.continueSignIn()
  // No await has happened since the click: the request must already be made.
  assert.deepEqual(h.requested, [['https://idp.example/*', 'https://mgmt.example/*']])
  await pending
  assert.equal(h.state().kind, 'connected')
})

test('only the missing origins are requested', async () => {
  const h = harness()
  h.contains = async ([origin]) => origin === 'https://mgmt.example/*'
  await h.controller.setConfig(config())
  await h.controller.beginSignIn()
  assert.deepEqual(h.state(), { kind: 'awaiting-permission', origins: ['https://idp.example/*'] })
})

test('denied host access ends in an error that can be retried', async () => {
  const h = harness()
  h.contains = async () => false
  h.request = async () => false
  await h.controller.setConfig(config())
  await h.controller.beginSignIn()
  await h.controller.continueSignIn()
  const state = h.state()
  assert.equal(state.kind, 'error')
  assert.match(state.kind === 'error' ? state.error.message : '', /not granted/)
  assert.equal(h.connects.length, 0)

  h.contains = async () => true
  await h.controller.beginSignIn()
  assert.equal(h.state().kind, 'connected')
})

test('a permission request that throws becomes an error, not a crash', async () => {
  const h = harness()
  h.contains = async () => false
  h.request = () => {
    throw new Error('This function must be called during a user gesture')
  }
  await h.controller.setConfig(config())
  await h.controller.beginSignIn()
  await h.controller.continueSignIn()
  assert.equal(h.state().kind, 'error')
})

test('getSSOFlow errors are explained, and the user can retry', async () => {
  const h = harness()
  let reject = true
  h.getSSOFlow = async () => {
    if (reject) throw { code: 'not_configured', message: 'no flow' }
    return pkceFlow
  }
  await h.controller.setConfig(config())
  await h.controller.beginSignIn()
  const state = h.state()
  assert.equal(state.kind, 'error')
  assert.match(state.kind === 'error' ? state.error.message : '', /device authorization/i)
  assert.equal(h.connects.length, 0)
  assert.equal(h.mem.data.has(StorageKey.peerIdentity), false, 'no identity is created before a token exists')

  reject = false
  await h.controller.beginSignIn()
  assert.equal(h.state().kind, 'connected')
})

test('a malformed getSSOFlow result is refused', async () => {
  const h = harness()
  h.flow = { kind: 'pkce' }
  await h.controller.setConfig(config())
  await h.controller.beginSignIn()
  assert.equal(h.state().kind, 'error')
})

test('an http token endpoint is refused in release builds before any permission prompt', async () => {
  const h = harness()
  h.flow = { ...pkceFlow, tokenEndpoint: 'http://idp.example/token' }
  h.contains = async () => false
  await h.controller.setConfig(config())
  await h.controller.beginSignIn()
  assert.equal(h.state().kind, 'error')
  assert.equal(h.requested.length, 0)

  const dev = harness({}, true)
  dev.flow = { ...pkceFlow, tokenEndpoint: 'http://idp.example/token' }
  await dev.controller.setConfig(config())
  await dev.controller.beginSignIn()
  assert.equal(dev.state().kind, 'connected')
})

test('flow failures (cancelled window, denied code) become errors; no client is created', async () => {
  const h = harness()
  h.runPkce = async () => {
    throw new OAuthError('cancelled', 'sign-in was cancelled')
  }
  await h.controller.setConfig(config())
  await h.controller.beginSignIn()
  assert.equal(h.state().kind, 'error')
  assert.equal(h.connects.length, 0)
  assert.equal(h.mem.data.has(StorageKey.peerIdentity), false)
})

test('TM-37: a different owner wipes the identity before the client is created and the user is told', async () => {
  const h = harness({ [StorageKey.peerIdentity]: stored({ subject: 'someone-else' }), [StorageKey.authTokens]: { refresh: 'old' } })
  await h.controller.setConfig(config())
  await h.controller.beginSignIn()

  assert.ok(h.events.indexOf(`remove ${StorageKey.peerIdentity},${StorageKey.authTokens}`) < h.events.indexOf('connect'))
  assert.deepEqual(h.connects[0]?.identity, identity('C'), 'a freshly generated identity, not the old one')
  assert.equal(h.mem.data.has(StorageKey.authTokens), false)
  const state = h.state()
  assert.equal(state.kind, 'connected')
  assert.match(state.kind === 'connected' ? (state.notice ?? '') : '', /different user/)
})

test('the same owner keeps the same identity, and getSSOFlow receives it with sessionExtend', async () => {
  const h = harness({ [StorageKey.peerIdentity]: stored() })
  await h.controller.setConfig(config())
  await h.controller.beginSignIn()
  assert.deepEqual(h.ssoCalls[0], { managementURL: MGMT, forceDevice: false, identity: identity('A'), sessionExtend: true })
  assert.deepEqual(h.connects[0]?.identity, identity('A'))
  assert.equal(h.generated, 0)
})

test('an identity of another server is not sent to getSSOFlow', async () => {
  const h = harness({ [StorageKey.peerIdentity]: stored({ managementURL: 'https://other.example' }) })
  await h.controller.setConfig(config())
  const ready = h.state()
  assert.equal(ready.kind === 'ready' && ready.canReconnect, false)
  await h.controller.beginSignIn()
  assert.equal(h.ssoCalls[0]?.identity, undefined)
  assert.equal(h.ssoCalls[0]?.sessionExtend, undefined)
})

test('a second sign-in click while one is running does nothing', async () => {
  const h = harness()
  await h.controller.setConfig(config())
  const first = h.controller.beginSignIn()
  await h.controller.beginSignIn()
  await first
  assert.equal(h.ssoCalls.length, 1)
})

test('sign-in needs a management URL', async () => {
  const h = harness()
  await h.controller.setConfig(config({ managementURL: undefined, invalid: 'The saved management URL cannot be used: https only' }))
  const state = h.state()
  assert.equal(state.kind === 'not-configured' && state.reason, 'The saved management URL cannot be used: https only')
  await h.controller.beginSignIn()
  assert.equal(h.ssoCalls.length, 0)
})

test('reconnect starts with the saved identity and no credential', async () => {
  const h = harness({ [StorageKey.peerIdentity]: stored({ email: 'a@example.test' }) })
  await h.controller.setConfig(config())
  const ready = h.state()
  assert.equal(ready.kind === 'ready' && ready.canReconnect, true)

  await h.controller.reconnect()
  assert.deepEqual(h.connects, [{ managementURL: MGMT, deviceName: 'Test Device', identity: identity('A') }])
  assert.equal(h.ssoCalls.length, 0)
  const state = h.state()
  assert.equal(state.kind === 'connected' && state.email, 'a@example.test')
})

test('reconnect seeds the protected endpoints saved at sign-in', async () => {
  const protectedEndpoints = ['https://idp.example/token', 'https://login.idp.example/auth']
  const h = harness({ [StorageKey.peerIdentity]: stored({ protectedEndpoints }) })
  await h.controller.setConfig(config())
  await h.controller.reconnect()
  assert.deepEqual(h.connects, [{ managementURL: MGMT, deviceName: 'Test Device', identity: identity('A'), protectedEndpoints }])
  assert.equal(h.ssoCalls.length, 0)
})

test('reconnect refused as login-required falls back to sign-in and keeps the identity', async () => {
  const h = harness({ [StorageKey.peerIdentity]: stored() })
  h.connectResult = {
    ok: false,
    error: { code: 'start_failed', message: 'login: rpc error: code = InvalidArgument desc = invalid setup-key or no sso information provided' },
  }
  await h.controller.setConfig(config())
  await h.controller.reconnect()
  const state = h.state()
  assert.equal(state.kind, 'ready')
  assert.equal(state.kind === 'ready' && state.canReconnect, false)
  assert.match(state.kind === 'ready' ? (state.notice ?? '') : '', /Sign in again/)
  assert.ok(h.mem.data.has(StorageKey.peerIdentity))

  h.connectResult = ok
  await h.controller.beginSignIn()
  assert.equal(h.state().kind, 'connected')
  assert.deepEqual(h.connects[1]?.identity, identity('A'), 'same owner re-signs in on the same peer')
})

test('another reconnect failure is an error that offers reconnect again', async () => {
  const h = harness({ [StorageKey.peerIdentity]: stored() })
  h.connectResult = { ok: false, error: { code: 'start_failed', message: 'login: rpc error: code = Unavailable desc = connection refused' } }
  await h.controller.setConfig(config())
  await h.controller.reconnect()
  const state = h.state()
  assert.equal(state.kind, 'error')
  assert.equal(state.kind === 'error' && state.error.retry, 'reconnect')
  assert.equal(state.kind === 'error' && state.canReconnect, true)

  h.connectResult = ok
  await h.controller.reconnect()
  assert.equal(h.state().kind, 'connected')
})

test('cancelling a device sign-in aborts the flow and returns to ready without an error', async () => {
  const h = harness()
  h.flow = deviceFlow
  let signal: AbortSignal | undefined
  h.runDevice = (_f, s, onCode) => {
    signal = s
    onCode(code)
    return new Promise((_, reject) => s.addEventListener('abort', () => reject(new OAuthError('aborted', 'sign-in was cancelled'))))
  }
  await h.controller.setConfig(config())
  const running = h.controller.beginSignIn(true)
  await new Promise((r) => setImmediate(r))
  assert.equal(h.state().kind, 'device-code')

  await h.controller.cancel()
  await running
  assert.equal(signal?.aborted, true)
  assert.equal(h.state().kind, 'ready')
  assert.equal(h.connects.length, 0)
  assert.ok(!h.states.some((s) => s.kind === 'error'))
})

test('a token that arrives after cancel is ignored', async () => {
  const h = harness()
  let release: (r: AuthResult) => void = () => {}
  h.runPkce = () => new Promise((resolve) => (release = resolve))
  await h.controller.setConfig(config())
  const running = h.controller.beginSignIn()
  await new Promise((r) => setImmediate(r))
  await h.controller.cancel()
  release(auth)
  await running
  assert.equal(h.connects.length, 0)
  assert.equal(h.state().kind, 'ready')
})

test('sign out stops the client and keeps the identity so the device can reconnect', async () => {
  const h = harness()
  await h.controller.setConfig(config())
  await h.controller.beginSignIn()
  await h.controller.signOut()
  assert.equal(h.disconnects, 1)
  const state = h.state()
  assert.equal(state.kind, 'ready')
  assert.equal(state.kind === 'ready' && state.canReconnect, true)
  assert.ok(h.mem.data.has(StorageKey.peerIdentity))
})

test('F-2: a changed management URL stops the running client and resets the state', async () => {
  const h = harness()
  await h.controller.setConfig(config())
  await h.controller.beginSignIn()
  assert.equal(h.state().kind, 'connected')

  // The options page wipes the identity when the URL changes.
  await h.mem.store.remove([StorageKey.peerIdentity, StorageKey.authTokens])
  await h.controller.setConfig(config({ managementURL: 'https://new.example' }))
  assert.equal(h.disconnects, 1)
  const state = h.state()
  assert.equal(state.kind === 'ready' && state.canReconnect, false)
})

test('renaming a connected device reports when the change takes effect without restarting', async () => {
  const h = harness()
  await h.controller.setConfig(config())
  await h.controller.beginSignIn()
  await h.controller.setConfig(config({ deviceName: 'Renamed' }))
  assert.equal(h.disconnects, 0)
  const state = h.state()
  assert.match(state.kind === 'connected' ? state.notice ?? '' : '', /next time you connect/)
  await h.controller.setConfig(config())
  const restored = h.state()
  assert.ok(restored.kind === 'connected' && !restored.notice)
})

test('a stored identity that is corrupt does not offer reconnect and is replaced at sign-in with a notice', async () => {
  const h = harness({ [StorageKey.peerIdentity]: { v: 1, junk: true } })
  await h.controller.setConfig(config())
  const ready = h.state()
  assert.equal(ready.kind === 'ready' && ready.canReconnect, false)
  assert.match(ready.kind === 'ready' ? (ready.notice ?? '') : '', /unreadable/)
  await h.controller.beginSignIn()
  const state = h.state()
  assert.equal(state.kind, 'connected')
  assert.match(state.kind === 'connected' ? (state.notice ?? '') : '', /unreadable/)
  assert.equal(h.ssoCalls[0]?.identity, undefined, 'a corrupt identity is never passed to Go')
})
