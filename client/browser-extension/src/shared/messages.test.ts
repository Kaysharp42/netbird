import assert from 'node:assert/strict'
import { test } from 'node:test'
import { parseFetchRequest } from './messages.ts'

const good = { v: 1, type: 'fetch', id: 3, url: 'http://app.internal.example/x' }

test('parseFetchRequest returns a normalized copy of a valid message', () => {
  const parsed = parseFetchRequest({ ...good, extra: 'dropped' })
  assert.deepEqual(parsed, { v: 1, type: 'fetch', id: 3, url: 'http://app.internal.example/x' })
})

test('parseFetchRequest rejects anything malformed', () => {
  const bad: unknown[] = [
    undefined,
    null,
    'fetch',
    42,
    [],
    {},
    { ...good, v: 2 },
    { ...good, type: 'eval' },
    { ...good, id: -1 },
    { ...good, id: 1.5 },
    { ...good, id: '3' },
    { ...good, id: Number.MAX_SAFE_INTEGER + 1 },
    { ...good, url: 5 },
    { ...good, url: 'javascript:alert(1)' },
    { ...good, url: 'http://' + 'a'.repeat(9000) + '.test/' },
  ]
  for (const message of bad) assert.equal(parseFetchRequest(message), undefined, JSON.stringify(message))
})
