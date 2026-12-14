import assert from 'node:assert/strict'
import { test } from 'node:test'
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

function harness(initial: Record<string, unknown> = {}, allowHttp = false) {
  const events: string[] = []
  const mem = memoryStore(initial, events)
  const states: SignInState[] = []
  const h = {
    events,
    mem,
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
    onSession: (s) => void h.sessions.push(s),
  })
  return h
}

const stored = (over: Partial<StoredIdentity> = {}): StoredIdentity => ({ v: 1, managementURL: MGMT, subject: 'sub-1', kind: 'access', identity: identity('A'), ...over })

test('PKCE sign-in: generates and stores an identity, starts the client with the JWT, reports connected', async () => {
  const h = harness()
  await h.controller.setConfig(config())
  assert.equal(h.state().kind, 'ready')

  await h.controller.beginSignIn()

  assert.deepEqual(h.ssoCalls, [{ managementURL: MGMT, forceDevice: false }])
  assert.equal(h.connects.length, 1)
  assert.deepEqual(h.connects[0], {
    managementURL: MGMT,
    deviceName: 'Test Device',
    credential: { kind: 'jwt', value: JWT },
    identity: identity('C'),
  })
  const record = h.mem.data.get(StorageKey.peerIdentity) as StoredIdentity
  assert.deepEqual(record, { v: 1, managementURL: MGMT, subject: 'sub-1', kind: 'access', email: 'a@example.test', identity: identity('C') })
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

test('an unrelated settings change does not disturb a connected client or a running sign-in', async () => {
  const h = harness()
  await h.controller.setConfig(config())
  await h.controller.beginSignIn()
  await h.controller.setConfig(config({ deviceName: 'Renamed' }))
  assert.equal(h.disconnects, 0)
  assert.equal(h.state().kind, 'connected')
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
