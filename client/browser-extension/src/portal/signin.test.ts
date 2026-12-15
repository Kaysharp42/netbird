import assert from 'node:assert/strict'
import { test } from 'node:test'
import { TimeoutError } from '../shared/netbird-errors.ts'
import type { SSOFlow } from '../shared/netbird-types.ts'
import type { DeviceCodeInfo } from '../shared/oauth/device.ts'
import { OAuthError } from '../shared/oauth/token.ts'
import {
  describeClientError,
  describeFailure,
  describeState,
  initialState,
  isBusy,
  isLoginRequired,
  parseSSOFlow,
  protectedEndpoints,
  reduce,
  requiredOrigins,
  type SignInEvent,
  type SignInState,
} from './signin.ts'

const REDIRECT = 'https://abcdef.chromiumapp.org/'
const avail = { canReconnect: false }
const code: DeviceCodeInfo = { userCode: 'ABCD-EFGH', verificationUri: 'https://idp.example/device', expiresAt: 1_000_000 }

function run(events: SignInEvent[], from: SignInState = initialState): SignInState {
  return events.reduce(reduce, from)
}

const configured: SignInEvent = { type: 'config', managementURL: 'https://mgmt.example', availability: avail }

test('no management URL means not-configured, a URL means ready', () => {
  assert.equal(run([{ type: 'config', managementURL: undefined, availability: avail }]).kind, 'not-configured')
  assert.equal(run([configured]).kind, 'ready')
  const bad = run([{ type: 'config', managementURL: undefined, reason: 'http refused', availability: avail }])
  assert.equal(bad.kind === 'not-configured' && bad.reason, 'http refused')
})

test('PKCE path: ready -> fetching-flow -> pkce -> starting-client -> connected', () => {
  const kinds: string[] = []
  let s: SignInState = initialState
  for (const e of [
    configured,
    { type: 'signInRequested' },
    { type: 'flowStarted', flowKind: 'pkce' },
    { type: 'tokenObtained' },
    { type: 'connected', email: 'a@example.test' },
  ] as SignInEvent[]) {
    s = reduce(s, e)
    kinds.push(s.kind)
  }
  assert.deepEqual(kinds, ['ready', 'fetching-flow', 'pkce', 'starting-client', 'connected'])
  assert.equal(s.kind === 'connected' && s.email, 'a@example.test')
})

test('device path shows the code, and a missing permission waits for Continue', () => {
  const s = run([configured, { type: 'signInRequested' }, { type: 'permissionNeeded', origins: ['https://idp.example/*'] }])
  assert.deepEqual(s, { kind: 'awaiting-permission', origins: ['https://idp.example/*'] })
  const d = reduce(reduce(s, { type: 'flowStarted', flowKind: 'device' }), { type: 'deviceCode', code })
  assert.deepEqual(d, { kind: 'device-code', code })
  assert.equal(reduce(d, { type: 'tokenObtained' }).kind, 'starting-client')
})

test('errors can be retried from the error state and from any step', () => {
  const steps: SignInState[] = [
    { kind: 'fetching-flow' },
    { kind: 'awaiting-permission', origins: [] },
    { kind: 'pkce' },
    { kind: 'device-code' },
    { kind: 'starting-client', reconnect: false },
  ]
  for (const from of steps) {
    const failed = reduce(from, { type: 'failed', error: { message: 'x', retry: 'sign-in' } })
    assert.equal(failed.kind, 'error', from.kind)
    assert.equal(reduce(failed, { type: 'signInRequested' }).kind, 'fetching-flow', from.kind)
  }
})

test('transitions that make no sense are refused by returning the same object', () => {
  const ready = run([configured])
  assert.equal(reduce(ready, { type: 'tokenObtained' }), ready)
  assert.equal(reduce(ready, { type: 'connected' }), ready)
  assert.equal(reduce(ready, { type: 'failed', error: { message: 'x', retry: 'sign-in' } }), ready)
  assert.equal(reduce(ready, { type: 'flowStarted', flowKind: 'pkce' }), ready)
  const busy = run([configured, { type: 'signInRequested' }])
  assert.equal(reduce(busy, { type: 'signInRequested' }), busy, 'no second sign-in while one runs')
  assert.equal(reduce(busy, { type: 'reconnectRequested' }), busy)
  const connected = run([configured, { type: 'signInRequested' }, { type: 'flowStarted', flowKind: 'pkce' }, { type: 'tokenObtained' }, { type: 'connected' }])
  assert.equal(reduce(connected, { type: 'signInRequested' }), connected)
})

test('reconnect needs a saved identity; a refused login falls back to ready without reconnect', () => {
  const noIdentity = run([configured])
  assert.equal(reduce(noIdentity, { type: 'reconnectRequested' }), noIdentity)
  const saved = run([{ type: 'config', managementURL: 'https://mgmt.example', availability: { canReconnect: true, email: 'a@example.test' } }])
  const starting = reduce(saved, { type: 'reconnectRequested' })
  assert.deepEqual(starting, { kind: 'starting-client', reconnect: true })
  const back = reduce(starting, { type: 'needsSignIn', notice: 'expired' })
  assert.deepEqual(back, { kind: 'ready', canReconnect: false, notice: 'expired' })
  const failed = reduce(starting, { type: 'failed', error: { message: 'x', retry: 'reconnect' }, canReconnect: true })
  assert.equal(reduce(failed, { type: 'reconnectRequested' }).kind, 'starting-client')
})

test('cancel and sign-out return to ready, but not while the client is starting', () => {
  const waiting = run([configured, { type: 'signInRequested' }, { type: 'flowStarted', flowKind: 'pkce' }])
  assert.equal(reduce(waiting, { type: 'stopped', availability: { canReconnect: true } }).kind, 'ready')
  const starting = reduce(waiting, { type: 'tokenObtained' })
  assert.equal(reduce(starting, { type: 'stopped', availability: avail }), starting)
  const connected = reduce(starting, { type: 'connected' })
  const out = reduce(connected, { type: 'stopped', availability: { canReconnect: true } })
  assert.deepEqual(out, { kind: 'ready', canReconnect: true })
})

test('a configuration change replaces any state', () => {
  const connected = run([configured, { type: 'signInRequested' }, { type: 'flowStarted', flowKind: 'pkce' }, { type: 'tokenObtained' }, { type: 'connected' }])
  assert.equal(reduce(connected, { type: 'config', managementURL: undefined, availability: avail }).kind, 'not-configured')
})

test('isBusy is true only while something is in progress or connected', () => {
  assert.equal(isBusy({ kind: 'ready', canReconnect: false }), false)
  assert.equal(isBusy({ kind: 'error', error: { message: '', retry: 'sign-in' }, canReconnect: false }), false)
  assert.equal(isBusy({ kind: 'pkce' }), true)
  assert.equal(isBusy({ kind: 'connected' }), true)
})

test('views: ready offers sign-in and device code, reconnect only with a saved identity', () => {
  const plain = describeState({ kind: 'ready', canReconnect: false })
  assert.equal(plain.signIn, 'Sign in')
  assert.equal(plain.useDeviceCode, true)
  assert.equal(plain.reconnect, false)
  const saved = describeState({ kind: 'ready', canReconnect: true, email: 'a@example.test' })
  assert.equal(saved.reconnect, true)
  assert.match(saved.status, /a@example\.test/)
})

test('views: device code, permission hosts, connected and error', () => {
  assert.deepEqual(describeState({ kind: 'device-code', code }).code, code)
  assert.equal(describeState({ kind: 'device-code' }).code, undefined)
  const perm = describeState({ kind: 'awaiting-permission', origins: ['https://login.idp.example/*', 'https://mgmt.example:8443/*'] })
  assert.equal(perm.proceed, true)
  assert.deepEqual(perm.hosts, ['login.idp.example', 'mgmt.example:8443'])
  const connected = describeState({ kind: 'connected', email: 'a@example.test', notice: 'n' })
  assert.equal(connected.signOut, true)
  assert.equal(connected.email, 'a@example.test')
  assert.equal(connected.notice, 'n')
  const err = describeState({ kind: 'error', error: { message: 'boom', retry: 'sign-in' }, canReconnect: true })
  assert.equal(err.error, 'boom')
  assert.equal(err.signIn, 'Try again')
  assert.equal(err.useDeviceCode, true)
  assert.equal(err.reconnect, false)
  assert.equal(describeState({ kind: 'error', error: { message: 'boom', retry: 'reconnect' }, canReconnect: true }).reconnect, true)
  assert.equal(describeState({ kind: 'starting-client', reconnect: true }).busy, true)
})

const flow = (over: Partial<SSOFlow> = {}): SSOFlow => ({
  kind: 'pkce',
  clientID: 'client',
  audience: 'aud',
  scope: 'openid',
  authorizationEndpoint: 'https://login.idp.example/authorize',
  deviceAuthEndpoint: '',
  tokenEndpoint: 'https://login.idp.example/token',
  redirectURLs: [],
  useIDToken: false,
  disablePromptLogin: false,
  loginFlag: 0,
  ...over,
})

test('parseSSOFlow returns a fresh object and rejects malformed results', () => {
  const raw = { ...flow(), extra: 'dropped', clientSecret: 'must-not-survive' }
  const parsed = parseSSOFlow(raw)
  assert.deepEqual(parsed, flow())
  assert.ok(!('clientSecret' in parsed))
  for (const bad of [null, 'x', 1, {}, { ...flow(), kind: 'other' }, { ...flow(), clientID: 3 }, { ...flow(), useIDToken: 'yes' }, { ...flow(), loginFlag: '0' }]) {
    assert.throws(() => parseSSOFlow(bad), OAuthError)
  }
})

test('protectedEndpoints keeps non-empty printable flow URLs for reconnect', () => {
  const device = flow({ kind: 'device', authorizationEndpoint: '', deviceAuthEndpoint: 'https://device.idp.example/code', tokenEndpoint: 'https://login.idp.example:8443/token' })
  assert.deepEqual(protectedEndpoints(device), ['https://login.idp.example:8443/token', 'https://device.idp.example/code'])
  assert.deepEqual(protectedEndpoints(flow({ authorizationEndpoint: '', tokenEndpoint: 'https://idp.example/tok\u00e9n' })), [])
})

test('requiredOrigins asks for exact origins: token for PKCE, device and token for the device flow', () => {
  assert.deepEqual(requiredOrigins(flow(), false), ['https://login.idp.example/*'])
  const device = flow({ kind: 'device', deviceAuthEndpoint: 'https://device.idp.example/code', tokenEndpoint: 'https://login.idp.example:8443/token' })
  assert.deepEqual(requiredOrigins(device, false), ['https://device.idp.example/*', 'https://login.idp.example:8443/*'])
  assert.deepEqual(requiredOrigins(flow({ kind: 'device', deviceAuthEndpoint: 'https://login.idp.example/code' }), false), ['https://login.idp.example/*'])
})

test('requiredOrigins refuses http in release builds and accepts it in dev builds (TM-33)', () => {
  const insecure = flow({ tokenEndpoint: 'http://login.idp.example/token' })
  assert.throws(() => requiredOrigins(insecure, false), OAuthError)
  assert.deepEqual(requiredOrigins(insecure, true), ['http://login.idp.example/*'])
  assert.throws(() => requiredOrigins(flow({ tokenEndpoint: 'javascript:alert(1)' }), true), OAuthError)
})

const ctx = { redirectUri: REDIRECT }

test('SSO error codes map to clear messages', () => {
  const notConfigured = describeFailure({ code: 'not_configured', message: 'x' }, ctx)
  assert.match(notConfigured, /device authorization/i)
  assert.match(notConfigured, /public client flows/i)
  assert.ok(notConfigured.includes(REDIRECT))

  const secret = describeFailure({ code: 'client_secret', message: 'x' }, ctx)
  assert.match(secret, /public client/i)
  assert.match(secret, /secret/i)

  const unreachable = describeFailure({ code: 'unreachable', message: 'dial tcp: boom' }, ctx)
  assert.match(unreachable, /management URL/i)
  assert.match(unreachable, /permission/i)

  assert.match(describeFailure({ code: 'invalid_config', message: 'token endpoint must use https' }, ctx), /not https/)
  assert.match(describeFailure({ code: 'management_error', message: 'rpc error: boom' }, ctx), /boom/)
  assert.match(describeFailure({ code: 'invalid_argument', message: 'bad url' }, ctx), /bad url/)
})

test('error text from the network is cleaned and truncated', () => {
  const text = describeFailure({ code: 'management_error', message: `a\nb\u0007${'z'.repeat(1000)}` }, ctx)
  assert.ok(!/[\u0000-\u001f]/.test(text))
  assert.ok(text.length < 600)
})

test('OAuth errors, timeouts and unknown failures are explained without leaking input', () => {
  assert.match(describeFailure(new OAuthError('cancelled', 'x'), ctx), /cancelled/i)
  assert.ok(describeFailure(new OAuthError('cancelled', 'x'), ctx).includes(REDIRECT))
  assert.match(describeFailure(new OAuthError('access_denied', 'the sign-in request was denied'), ctx), /denied/)
  assert.match(describeFailure(new OAuthError('network_error', 'could not reach the token endpoint'), ctx), /Could not reach the token endpoint/)
  assert.match(describeFailure(new TimeoutError('Fetching', 5), ctx), /timed out/)
  assert.match(describeFailure('plain string', ctx), /plain string/)
  assert.match(describeFailure(undefined, ctx), /unknown error/)
  assert.match(describeFailure({ code: 'nope', message: 'm' }, ctx), /Sign-in failed/)
})

test('client start errors are explained, and login-required is recognised', () => {
  assert.match(describeClientError({ code: 'timeout', message: 'x' }), /timed out/)
  assert.match(describeClientError({ code: 'start_failed', message: 'login: boom' }), /boom/)

  const required = [
    'login: rpc error: code = InvalidArgument desc = invalid setup-key or no sso information provided, err: invalid UUID length: 0',
    'login: rpc error: code = PermissionDenied desc = peer login has expired, please log in once more',
    'login: rpc error: code = PermissionDenied desc = peer is not registered',
  ]
  for (const message of required) assert.equal(isLoginRequired({ code: 'start_failed', message }), true, message)

  for (const message of ['login: rpc error: code = Unavailable desc = connection refused', 'start timed out', 'client already started']) {
    assert.equal(isLoginRequired({ code: 'start_failed', message }), false, message)
  }
  assert.equal(isLoginRequired({ code: 'create_failed', message: 'code = InvalidArgument' }), false)
  assert.equal(isLoginRequired({ code: 'timeout', message: 'code = InvalidArgument' }), false)
})

test('R-4: an extend attempt from connected can resume only from its in-flow states', () => {
  const connected: SignInState = { kind: 'connected', email: 'a@example.test' }
  const fetching = reduce(connected, { type: 'extendRequested' })
  assert.deepEqual(fetching, { kind: 'fetching-flow' })

  const steps: SignInState[] = [
    fetching,
    { kind: 'awaiting-permission', origins: ['https://idp.example/*'] },
    { kind: 'pkce' },
    { kind: 'device-code', code },
    { kind: 'starting-client', reconnect: false },
  ]
  for (const from of steps) {
    const resumed = reduce(from, { type: 'resumed', email: 'a@example.test', notice: 'n' })
    assert.deepEqual(resumed, { kind: 'connected', email: 'a@example.test', notice: 'n' }, from.kind)
  }
})

test('R-4: a late resume is ignored outside the flow and during reconnect', () => {
  const ignored: SignInState[] = [
    { kind: 'ready', canReconnect: true, email: 'a@example.test' },
    { kind: 'ready', canReconnect: false },
    { kind: 'not-configured', reason: 'none' },
    { kind: 'error', error: { message: 'x', retry: 'sign-in' }, canReconnect: false },
    { kind: 'connected', email: 'b@example.test' },
    { kind: 'starting-client', reconnect: true },
  ]
  for (const from of ignored) {
    assert.equal(reduce(from, { type: 'resumed', email: 'a@example.test' }), from, from.kind)
  }
})

test('R-4: sign-out during an extend, then a late resume, stays signed out', () => {
  let s: SignInState = { kind: 'connected', email: 'a@example.test' }
  s = reduce(s, { type: 'extendRequested' })
  s = reduce(s, { type: 'flowStarted', flowKind: 'pkce' })
  s = reduce(s, configured)
  assert.equal(s.kind, 'ready')
  const after = reduce(s, { type: 'resumed', email: 'a@example.test' })
  assert.equal(after, s)
  assert.equal(after.kind, 'ready')
})
