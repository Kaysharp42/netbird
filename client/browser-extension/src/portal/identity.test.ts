import assert from 'node:assert/strict'
import { test } from 'node:test'
import type { NetBirdIdentity } from '../shared/netbird-types.ts'
import { IDENTITY_KEYS, StorageKey } from '../shared/storage.ts'
import {
  assessStored,
  decideIdentity,
  loadStoredIdentity,
  parseIdentity,
  parseStoredIdentity,
  resolveIdentity,
  wipeIdentity,
  type StoredIdentity,
} from './identity.ts'
import { memoryStore } from './testing.ts'

const KEY = (c: string) => `${c.repeat(43)}=`
const PEM = '-----BEGIN OPENSSH PRIVATE KEY-----\nAAAA\n-----END OPENSSH PRIVATE KEY-----\n'
const id = (c = 'A'): NetBirdIdentity => ({ version: 1, wireguardKey: KEY(c), authKey: KEY('B'), sshKey: PEM })
const URL = 'https://mgmt.example'
const record = (over: Partial<StoredIdentity> = {}): StoredIdentity => ({ v: 1, managementURL: URL, subject: 'sub-1', kind: 'access', identity: id(), ...over })
const ctx = { managementURL: URL, kind: 'access' as const, subject: 'sub-1' }

test('parseIdentity accepts a well-formed identity and returns a copy', () => {
  const input = { ...id(), extra: 'x' }
  const parsed = parseIdentity(input)
  assert.deepEqual(parsed, id())
  assert.notEqual(parsed, input)
})

test('parseIdentity rejects partial, mistyped and malformed identities', () => {
  const good = id()
  const bad: unknown[] = [
    null,
    'x',
    [],
    { ...good, version: 2 },
    { ...good, wireguardKey: undefined },
    { ...good, wireguardKey: 'short' },
    { ...good, wireguardKey: `${'A'.repeat(44)}` },
    { ...good, authKey: 5 },
    { ...good, authKey: KEY('B').slice(1) },
    { ...good, sshKey: 'not a pem' },
    { ...good, sshKey: PEM + 'x'.repeat(20_000) },
  ]
  for (const b of bad) assert.equal(parseIdentity(b), undefined, JSON.stringify(b))
})

test('parseStoredIdentity: absent, valid, and every corrupt shape', () => {
  assert.deepEqual(parseStoredIdentity(undefined), { ok: false, reason: 'absent' })
  assert.deepEqual(parseStoredIdentity(record()), { ok: true, value: record() })
  assert.deepEqual(parseStoredIdentity(record({ email: 'a@example.test' })), { ok: true, value: record({ email: 'a@example.test' }) })
  const endpoints = ['https://idp.example/token', 'https://login.idp.example/auth']
  assert.deepEqual(parseStoredIdentity(record({ protectedEndpoints: endpoints })), { ok: true, value: record({ protectedEndpoints: endpoints }) })

  const corrupt: unknown[] = [
    null,
    'x',
    {},
    { ...record(), v: 2 },
    { ...record(), managementURL: '' },
    { ...record(), managementURL: 5 },
    { ...record(), subject: undefined },
    { ...record(), subject: 'x'.repeat(5000) },
    { ...record(), kind: 'refresh' },
    { ...record(), kind: undefined },
    { ...record(), email: 5 },
    { ...record(), protectedEndpoints: 'https://idp.example/token' },
    { ...record(), protectedEndpoints: [''] },
    { ...record(), protectedEndpoints: ['https://idp.example/token\u00e9'] },
    { ...record(), protectedEndpoints: ['x'.repeat(2049)] },
    { ...record(), protectedEndpoints: Array.from({ length: 17 }, (_, i) => `https://idp${i}.example/token`) },
    { ...record(), identity: undefined },
    { ...record(), identity: { ...id(), sshKey: 1 } },
  ]
  for (const c of corrupt) assert.deepEqual(parseStoredIdentity(c), { ok: false, reason: 'corrupt' }, JSON.stringify(c))
})

test('decideIdentity reuses only an exact owner, server and token kind match', () => {
  assert.deepEqual(decideIdentity(record(), ctx), { action: 'reuse', record: record() })
  assert.deepEqual(decideIdentity(undefined, ctx), { action: 'generate', reason: 'none' })
  assert.deepEqual(decideIdentity({ junk: true }, ctx), { action: 'generate', reason: 'corrupt' })
  assert.deepEqual(decideIdentity(record(), { ...ctx, managementURL: 'https://other.example' }), { action: 'generate', reason: 'url-changed' })
  assert.deepEqual(decideIdentity(record(), { ...ctx, subject: 'sub-2' }), { action: 'generate', reason: 'owner-changed' })
  assert.deepEqual(decideIdentity(record(), { ...ctx, kind: 'id' }), { action: 'generate', reason: 'token-kind-changed' })
})

test('the same subject with a different token kind is not trusted', () => {
  // An access-token sub and an ID-token sub of one user can differ, so equal strings across kinds prove nothing either.
  const r = decideIdentity(record({ kind: 'id' }), { ...ctx, kind: 'access' })
  assert.equal(r.action, 'generate')
})

test('resolveIdentity generates and persists an identity on first sign-in, bound to server, owner and kind', async () => {
  const m = memoryStore()
  const generated = id('C')
  const r = await resolveIdentity(m.store, async () => generated, { ...ctx, email: 'a@example.test' })
  assert.deepEqual(r, { identity: generated })
  assert.deepEqual(m.data.get(StorageKey.peerIdentity), { v: 1, managementURL: URL, subject: 'sub-1', kind: 'access', email: 'a@example.test', identity: generated })
})

test('resolveIdentity saves and refreshes protected endpoints for reconnect', async () => {
  const m = memoryStore()
  const endpoints = ['https://idp.example/token', 'https://login.idp.example/auth']
  await resolveIdentity(m.store, async () => id('C'), { ...ctx, protectedEndpoints: endpoints })
  assert.deepEqual((m.data.get(StorageKey.peerIdentity) as StoredIdentity).protectedEndpoints, endpoints)

  const next = ['https://idp2.example/token']
  await resolveIdentity(m.store, async () => id('D'), { ...ctx, protectedEndpoints: next })
  assert.deepEqual((m.data.get(StorageKey.peerIdentity) as StoredIdentity).protectedEndpoints, next)
  assert.deepEqual((m.data.get(StorageKey.peerIdentity) as StoredIdentity).identity, id('C'))
})

test('resolveIdentity reuses the stored identity without generating a new one', async () => {
  const m = memoryStore({ [StorageKey.peerIdentity]: record() })
  let generated = 0
  const r = await resolveIdentity(m.store, async () => (generated++, id('C')), ctx)
  assert.deepEqual(r, { identity: id() })
  assert.equal(generated, 0)
  assert.deepEqual(m.log, [])
})

test('TM-37: an owner mismatch wipes every identity key, generates a fresh identity and tells the user', async () => {
  const m = memoryStore({ [StorageKey.peerIdentity]: record(), [StorageKey.authTokens]: { refresh: 'old-owner-token' } })
  const fresh = id('D')
  const r = await resolveIdentity(m.store, async () => fresh, { ...ctx, subject: 'sub-2' })
  assert.equal(r.identity.wireguardKey, fresh.wireguardKey)
  assert.match(r.notice ?? '', /different user/)
  assert.equal(m.data.has(StorageKey.authTokens), false, 'tokens of the old owner are gone')
  assert.equal((m.data.get(StorageKey.peerIdentity) as StoredIdentity).subject, 'sub-2')
  assert.equal(m.log[0], `remove ${IDENTITY_KEYS.join(',')}`, 'wipe happens before the new identity is written')
})

test('a stored identity for another management URL or token kind is replaced with a notice', async () => {
  const urlM = memoryStore({ [StorageKey.peerIdentity]: record({ managementURL: 'https://old.example' }) })
  const a = await resolveIdentity(urlM.store, async () => id('D'), ctx)
  assert.match(a.notice ?? '', /different server/)
  assert.equal((urlM.data.get(StorageKey.peerIdentity) as StoredIdentity).managementURL, URL)

  const kindM = memoryStore({ [StorageKey.peerIdentity]: record({ kind: 'id' }) })
  const b = await resolveIdentity(kindM.store, async () => id('D'), ctx)
  assert.match(b.notice ?? '', /settings changed/)
})

test('a corrupt stored identity is wiped and replaced with a notice, never used partially', async () => {
  const m = memoryStore({ [StorageKey.peerIdentity]: { v: 1, managementURL: URL, subject: 'sub-1', kind: 'access', identity: { version: 1, wireguardKey: KEY('A') } } })
  const fresh = id('E')
  const r = await resolveIdentity(m.store, async () => fresh, ctx)
  assert.deepEqual(r.identity, fresh)
  assert.match(r.notice ?? '', /unreadable/)
  assert.equal(m.log[0], `remove ${IDENTITY_KEYS.join(',')}`)
})

test('resolveIdentity refuses an unusable generated identity and leaves nothing stored', async () => {
  const m = memoryStore()
  await assert.rejects(resolveIdentity(m.store, async () => ({ version: 1, wireguardKey: 'x' }), ctx), /unusable device identity/)
  assert.equal(m.data.has(StorageKey.peerIdentity), false)
})

test('resolveIdentity refreshes the display email on reuse', async () => {
  const m = memoryStore({ [StorageKey.peerIdentity]: record({ email: 'old@example.test' }) })
  await resolveIdentity(m.store, async () => id('C'), { ...ctx, email: 'new@example.test' })
  assert.equal((m.data.get(StorageKey.peerIdentity) as StoredIdentity).email, 'new@example.test')
})

test('assessStored: reconnect only for a valid record on the same server', () => {
  assert.deepEqual(assessStored(undefined, URL), { canReconnect: false })
  assert.deepEqual(assessStored(record(), URL), { canReconnect: true })
  assert.deepEqual(assessStored(record({ email: 'a@example.test' }), URL), { canReconnect: true, email: 'a@example.test' })
  const other = assessStored(record(), 'https://other.example')
  assert.equal(other.canReconnect, false)
  assert.match(other.notice ?? '', /different server/)
  const corrupt = assessStored({ nope: 1 }, URL)
  assert.equal(corrupt.canReconnect, false)
  assert.match(corrupt.notice ?? '', /unreadable/)
})

test('loadStoredIdentity and wipeIdentity use the peerIdentity key and the shared wipe list', async () => {
  const m = memoryStore({ [StorageKey.peerIdentity]: record(), [StorageKey.authTokens]: 'x', [StorageKey.managementURL]: URL })
  assert.equal((await loadStoredIdentity(m.store)).ok, true)
  await wipeIdentity(m.store)
  assert.equal((await loadStoredIdentity(m.store)).ok, false)
  assert.equal(m.data.has(StorageKey.authTokens), false)
  assert.equal(m.data.get(StorageKey.managementURL), URL, 'settings are not identity')
})
