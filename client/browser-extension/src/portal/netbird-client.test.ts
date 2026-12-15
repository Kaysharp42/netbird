import assert from 'node:assert/strict'
import { test } from 'node:test'
import type {
  NetBirdClientConstructor,
  NetBirdClientHandle,
  NetBirdClientOptions,
  NetBirdIdentity,
  ProxyRequest,
  ProxyResponse,
} from '../shared/netbird-types.ts'
import { PortalClient, startPolling, type ClientState, type ConnectConfig, type Timeouts, type Timers } from './netbird-client.ts'

const FAST: Timeouts = { create: 30, start: 30, stop: 30, status: 30, request: 30 }
const SECRET = 'SETUP-KEY-0000-1111'
const config = (over: Partial<ConnectConfig> = {}): ConnectConfig => ({
  managementURL: 'https://mgmt.example',
  deviceName: 'Test Device',
  credential: { kind: 'setupKey', value: SECRET },
  ...over,
})

const okResponse: ProxyResponse = { status: 200, statusText: '200 OK', headers: { 'content-type': 'text/plain' }, body: 'hello' }

interface Fake {
  ctor: NetBirdClientConstructor
  seen: NetBirdClientOptions[]
  calls: string[]
  requests: ProxyRequest[]
}

function fake(overrides: Partial<Record<keyof NetBirdClientHandle, (...a: never[]) => unknown>> = {}, ctorImpl?: () => Promise<unknown>): Fake {
  const seen: NetBirdClientOptions[] = []
  const calls: string[] = []
  const requests: ProxyRequest[] = []
  const handle = {
    start: () => (calls.push('start'), Promise.resolve(true)),
    stop: () => (calls.push('stop'), Promise.resolve(true)),
    status: () => Promise.resolve({ management: { connected: true, url: '', error: '' } }),
    proxyRequest: (r: ProxyRequest) => (requests.push(r), Promise.resolve(okResponse)),
    ...overrides,
  }
  const ctor = function (this: unknown, options: NetBirdClientOptions) {
    seen.push(options)
    return ctorImpl ? ctorImpl() : Promise.resolve(handle)
  } as unknown as NetBirdClientConstructor
  return { ctor, seen, calls, requests }
}

const never = () => new Promise<never>(() => {})

test('connect creates the client with the stored options and the setup key, then starts it', async () => {
  const f = fake()
  const states: ClientState[] = []
  const client = new PortalClient(f.ctor, (s) => states.push(s), FAST)
  const r = await client.connect(config())
  assert.equal(r.ok, true)
  assert.deepEqual(f.seen, [{ managementURL: 'https://mgmt.example', deviceName: 'Test Device', setupKey: SECRET }])
  assert.deepEqual(f.calls, ['start'])
  assert.deepEqual(states, ['connecting', 'connected'])
  assert.equal(client.state, 'connected')
})

test('connect passes saved protected endpoints to the client options', async () => {
  const f = fake()
  const protectedEndpoints = ['https://idp.example/token', 'https://login.idp.example/auth']
  await new PortalClient(f.ctor, undefined, FAST).connect(config({ protectedEndpoints }))
  assert.deepEqual(f.seen[0], {
    managementURL: 'https://mgmt.example',
    deviceName: 'Test Device',
    setupKey: SECRET,
    protectedEndpoints,
  })
})

test('connect passes a JWT as jwtToken and never as setupKey', async () => {
  const f = fake()
  await new PortalClient(f.ctor, undefined, FAST).connect(config({ credential: { kind: 'jwt', value: ` ${SECRET}\n` } }))
  assert.deepEqual(f.seen[0], { managementURL: 'https://mgmt.example', deviceName: 'Test Device', jwtToken: SECRET })
})

test('connect refuses an empty management URL or credential without touching Go', async () => {
  const f = fake()
  const client = new PortalClient(f.ctor, undefined, FAST)
  for (const bad of [config({ managementURL: '  ' }), config({ credential: { kind: 'jwt', value: ' ' } })]) {
    const r = await client.connect(bad)
    assert.equal(r.ok, false)
    if (!r.ok) assert.equal(r.error.code, 'invalid_argument')
  }
  assert.equal(f.seen.length, 0)
  assert.equal(client.state, 'idle')
})

test('connect twice is rejected while connected', async () => {
  const client = new PortalClient(fake().ctor, undefined, FAST)
  await client.connect(config())
  const again = await client.connect(config())
  assert.equal(again.ok, false)
  if (!again.ok) assert.equal(again.error.code, 'already_started')
})

test('a rejected constructor gives create_failed with the secret removed', async () => {
  const f = fake({}, () => Promise.reject(`create client: bad key ${SECRET}`))
  const client = new PortalClient(f.ctor, undefined, FAST)
  const r = await client.connect(config())
  assert.equal(r.ok, false)
  if (!r.ok) {
    assert.equal(r.error.code, 'create_failed')
    assert.ok(!r.error.message.includes(SECRET))
  }
  assert.equal(client.state, 'failed')
})

test('a failing start gives start_failed and redacts the secret', async () => {
  const f = fake({ start: () => Promise.reject(`login: rejected ${SECRET}`) })
  const client = new PortalClient(f.ctor, undefined, FAST)
  const r = await client.connect(config())
  assert.equal(r.ok, false)
  if (!r.ok) {
    assert.equal(r.error.code, 'start_failed')
    assert.equal(r.error.message, 'login: rejected [redacted]')
  }
  assert.equal(client.state, 'failed')
  assert.deepEqual(f.calls, [])
})

test('a start that never settles times out instead of hanging, then stops the late client', async () => {
  const f = fake({ start: never })
  const client = new PortalClient(f.ctor, undefined, FAST)
  const r = await client.connect(config())
  assert.equal(r.ok, false)
  if (!r.ok) assert.equal(r.error.code, 'timeout')
  assert.equal(client.state, 'failed')
  assert.deepEqual(f.calls, ['stop'])
})

test('a constructor that never settles times out', async () => {
  const client = new PortalClient(fake({}, never).ctor, undefined, FAST)
  const r = await client.connect(config())
  assert.equal(r.ok === false && r.error.code, 'timeout')
})

test('a failed connect can be retried', async () => {
  let fail = true
  const f = fake({ start: () => (fail ? Promise.reject('login: no') : Promise.resolve(true)) })
  const client = new PortalClient(f.ctor, undefined, FAST)
  assert.equal((await client.connect(config())).ok, false)
  fail = false
  assert.equal((await client.connect(config())).ok, true)
  assert.equal(client.state, 'connected')
})

test('request returns a response view', async () => {
  const f = fake()
  const client = new PortalClient(f.ctor, undefined, FAST)
  await client.connect(config())
  const r = await client.request('http://app.internal.example')
  assert.equal(r.ok, true)
  if (r.ok) {
    assert.equal(r.value.status, 200)
    assert.equal(r.value.body.text, 'hello')
    assert.deepEqual(r.value.headers, [['content-type', 'text/plain']])
  }
  assert.deepEqual(f.requests, [{ url: 'http://app.internal.example/', method: 'GET' }])
})

test('request validates the URL before calling Go', async () => {
  const f = fake()
  const client = new PortalClient(f.ctor, undefined, FAST)
  await client.connect(config())
  const r = await client.request('not a url')
  assert.equal(r.ok === false && r.error.code, 'invalid_argument')
  assert.equal(f.requests.length, 0)
})

test('request before connect reports not_started', async () => {
  const r = await new PortalClient(fake().ctor, undefined, FAST).request('http://a.test/')
  assert.equal(r.ok === false && r.error.code, 'not_started')
})

test('request times out when Go never answers', async () => {
  const f = fake({ proxyRequest: never })
  const client = new PortalClient(f.ctor, undefined, FAST)
  await client.connect(config())
  const r = await client.request('http://a.test/')
  assert.equal(r.ok === false && r.error.code, 'timeout')
})

test('request maps Go errors to structured errors', async () => {
  const f = fake({ proxyRequest: () => Promise.reject('request failed: Get "http://a.test/": dial tcp: lookup a.test: no such host') })
  const client = new PortalClient(f.ctor, undefined, FAST)
  await client.connect(config())
  const r = await client.request('http://a.test/')
  assert.equal(r.ok, false)
  if (!r.ok) {
    assert.equal(r.error.code, 'request_failed')
    assert.match(r.error.message, /no such host/)
  }
})

test('request treats a synchronous Go error string and a malformed response as errors', async () => {
  const sync = fake({ proxyRequest: () => 'error: request details required' })
  const a = new PortalClient(sync.ctor, undefined, FAST)
  await a.connect(config())
  assert.equal((await a.request('http://a.test/')).ok, false)

  const odd = fake({ proxyRequest: () => Promise.resolve({ nope: true }) })
  const b = new PortalClient(odd.ctor, undefined, FAST)
  await b.connect(config())
  assert.equal((await b.request('http://a.test/')).ok, false)
})

test('status returns the Go status, and errors when disconnected, rejected or hung', async () => {
  const f = fake()
  const client = new PortalClient(f.ctor, undefined, FAST)
  assert.equal((await client.status()).ok, false)
  await client.connect(config())
  const r = await client.status()
  assert.equal(r.ok, true)

  const bad = new PortalClient(fake({ status: () => Promise.reject('boom') }).ctor, undefined, FAST)
  await bad.connect(config())
  const br = await bad.status()
  assert.equal(br.ok === false && br.error.code, 'status_failed')

  const hung = new PortalClient(fake({ status: never }).ctor, undefined, FAST)
  await hung.connect(config())
  assert.equal((await hung.status()).ok === false, true)
})

test('disconnect stops once even when called twice at the same time', async () => {
  const f = fake()
  const states: ClientState[] = []
  const client = new PortalClient(f.ctor, (s) => states.push(s), FAST)
  await client.connect(config())
  const [a, b] = await Promise.all([client.disconnect(), client.disconnect()])
  assert.equal(a.ok && b.ok, true)
  assert.deepEqual(f.calls, ['start', 'stop'])
  assert.equal(client.state, 'idle')
  assert.deepEqual(states.slice(-2), ['stopping', 'idle'])
  assert.equal((await client.status()).ok, false)
})

test('disconnect without a connection is a no-op success', async () => {
  const f = fake()
  const client = new PortalClient(f.ctor, undefined, FAST)
  assert.equal((await client.disconnect()).ok, true)
  assert.deepEqual(f.calls, [])
})

test('a failing or hanging stop is reported but leaves the client idle and reconnectable', async () => {
  const f = fake({ stop: never })
  const client = new PortalClient(f.ctor, undefined, FAST)
  await client.connect(config())
  const r = await client.disconnect()
  assert.equal(r.ok === false && r.error.code, 'timeout')
  assert.equal(client.state, 'idle')
  assert.equal((await client.connect(config())).ok, true)
})

// Timers and polls that only advance when the test says so: no real time, so no flakes under load.
function manualTimers() {
  const scheduled = new Map<number, { fn: () => void; ms: number }>()
  let next = 1
  const timers: Timers = {
    setTimeout: (fn, ms) => {
      scheduled.set(next, { fn, ms })
      return next++
    },
    clearTimeout: (handle) => void scheduled.delete(handle as number),
  }
  return {
    timers,
    pending: () => [...scheduled.values()],
    fire() {
      const [id, timer] = [...scheduled.entries()][0] ?? []
      assert.ok(id !== undefined && timer !== undefined, 'a timer should be pending')
      scheduled.delete(id)
      timer.fn()
    },
  }
}

const settle = () => new Promise<void>((resolve) => setImmediate(resolve))

test('startPolling polls repeatedly without overlapping and stops on request', async () => {
  const clock = manualTimers()
  const inFlight: ((n: number) => void)[] = []
  let started = 0
  const results: number[] = []
  const stop = startPolling(
    () => new Promise<number>((resolve) => (started++, inFlight.push(resolve))),
    2000,
    (n) => results.push(n),
    clock.timers,
  )

  // The first poll starts at once. No timer exists while it is running, so polls cannot overlap.
  assert.equal(started, 1)
  assert.equal(clock.pending().length, 0)

  inFlight.shift()!(1)
  await settle()
  assert.deepEqual(results, [1])
  assert.deepEqual(clock.pending().map((t) => t.ms), [2000])
  assert.equal(started, 1)

  clock.fire()
  assert.equal(started, 2)
  inFlight.shift()!(2)
  await settle()
  assert.deepEqual(results, [1, 2])

  // A poll that finishes after stop() is dropped and schedules nothing.
  clock.fire()
  assert.equal(started, 3)
  stop()
  inFlight.shift()!(3)
  await settle()
  assert.deepEqual(results, [1, 2])
  assert.equal(clock.pending().length, 0)
})

test('stop() cancels a pending poll timer', async () => {
  const clock = manualTimers()
  const stop = startPolling(() => Promise.resolve(1), 1000, () => {}, clock.timers)
  await settle()
  assert.equal(clock.pending().length, 1)
  stop()
  assert.equal(clock.pending().length, 0)
})

const IDENTITY: NetBirdIdentity = {
  version: 1,
  wireguardKey: 'WG-KEY-SECRET-0123456789',
  authKey: 'AUTH-KEY-SECRET-0123456789',
  sshKey: '-----BEGIN PRIVATE KEY-----\nSSH-SECRET\n-----END PRIVATE KEY-----',
}

test('connect with a JWT and an identity passes both to Go; identity alone passes no credential', async () => {
  const f = fake()
  const client = new PortalClient(f.ctor, undefined, FAST)
  await client.connect(config({ credential: { kind: 'jwt', value: SECRET }, identity: IDENTITY }))
  assert.deepEqual(f.seen[0], { managementURL: 'https://mgmt.example', deviceName: 'Test Device', jwtToken: SECRET, identity: IDENTITY })
  await client.disconnect()

  const { credential: _unused, ...identityOnly } = config({ identity: IDENTITY })
  await client.connect(identityOnly)
  assert.deepEqual(f.seen[1], { managementURL: 'https://mgmt.example', deviceName: 'Test Device', identity: IDENTITY })
})

test('connect needs a credential or an identity, and an empty credential is still refused', async () => {
  const f = fake()
  const client = new PortalClient(f.ctor, undefined, FAST)
  const { credential: _unused, ...none } = config()
  const r = await client.connect(none)
  assert.equal(r.ok === false && r.error.code, 'invalid_argument')
  const empty = await client.connect(config({ credential: { kind: 'jwt', value: ' ' }, identity: IDENTITY }))
  assert.equal(empty.ok === false && empty.error.code, 'invalid_argument')
  assert.equal(f.seen.length, 0)
})

test('errors never carry the identity keys or the JWT', async () => {
  const f = fake({ start: () => Promise.reject(`login: bad ${IDENTITY.wireguardKey} ${IDENTITY.authKey} ${SECRET}`) })
  const r = await new PortalClient(f.ctor, undefined, FAST).connect(config({ credential: { kind: 'jwt', value: SECRET }, identity: IDENTITY }))
  assert.equal(r.ok, false)
  if (!r.ok) {
    for (const secret of [IDENTITY.wireguardKey, IDENTITY.authKey, SECRET]) assert.ok(!r.error.message.includes(secret))
  }
})
