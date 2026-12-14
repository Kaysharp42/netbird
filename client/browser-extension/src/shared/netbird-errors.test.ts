import assert from 'node:assert/strict'
import { test } from 'node:test'
import { TimeoutError, normalizeError, withTimeout } from './netbird-errors.ts'

test('withTimeout passes through a result that arrives in time', async () => {
  assert.equal(await withTimeout(Promise.resolve(7), 1000, 'op'), 7)
})

test('withTimeout passes through the rejection of the wrapped promise', async () => {
  await assert.rejects(withTimeout(Promise.reject('boom'), 1000, 'op'), (e) => e === 'boom')
})

test('withTimeout rejects with TimeoutError when the promise never settles', async () => {
  await assert.rejects(
    withTimeout(new Promise(() => {}), 10, 'Starting client'),
    (e) => e instanceof TimeoutError && e.message === 'Starting client timed out after 10 ms',
  )
})

test('normalizeError reads strings, Errors and objects with a message', () => {
  assert.deepEqual(normalizeError('login: denied', 'start_failed'), { code: 'start_failed', message: 'login: denied' })
  assert.deepEqual(normalizeError(new Error('bad'), 'create_failed'), { code: 'create_failed', message: 'bad' })
  assert.deepEqual(normalizeError({ message: 'obj' }, 'unknown'), { code: 'unknown', message: 'obj' })
  assert.deepEqual(normalizeError(undefined, 'unknown'), { code: 'unknown', message: 'unknown error' })
})

test('normalizeError maps a TimeoutError to the timeout code', () => {
  assert.equal(normalizeError(new TimeoutError('Request', 5), 'request_failed').code, 'timeout')
})

test('normalizeError recognises Go error texts', () => {
  assert.equal(normalizeError('client not started', 'stop_failed').code, 'not_started')
  assert.equal(normalizeError('client already started', 'start_failed').code, 'already_started')
  assert.equal(normalizeError('request failed: Get "http://x/": context deadline exceeded', 'request_failed').code, 'timeout')
  assert.equal(normalizeError('request failed: dial tcp: no route', 'request_failed').code, 'request_failed')
  assert.equal(normalizeError('URL is required', 'request_failed').code, 'invalid_argument')
})

test('normalizeError removes secrets from the message', () => {
  const secret = 'AAAA-BBBB-CCCC-SECRET'
  const e = normalizeError(`login: bad key ${secret} and again ${secret}`, 'start_failed', [secret])
  assert.equal(e.message, 'login: bad key [redacted] and again [redacted]')
})

test('normalizeError ignores secrets too short to redact safely', () => {
  assert.equal(normalizeError('abc', 'unknown', ['a']).message, 'abc')
  assert.equal(normalizeError('abc', 'unknown', ['']).message, 'abc')
})

test('normalizeError truncates long messages', () => {
  const e = normalizeError('x'.repeat(2000), 'unknown')
  assert.equal(e.message.length, 503)
  assert.ok(e.message.endsWith('...'))
})
