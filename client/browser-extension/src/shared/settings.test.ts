import assert from 'node:assert/strict'
import { test } from 'node:test'
import {
  deviceNameOrDefault,
  MAX_DEVICE_NAME_LENGTH,
  normalizeManagementURL,
  originPattern,
  planSave,
  validateDeviceName,
} from './settings.ts'
import { DEFAULT_DEVICE_NAME } from './storage.ts'

const prod = { allowHttp: false }
const dev = { allowHttp: true }

function norm(input: string, opts = prod): string {
  const r = normalizeManagementURL(input, opts)
  assert.ok(r.ok, `expected ${input} to be accepted`)
  return r.value
}

function rejected(input: string, opts = prod): string {
  const r = normalizeManagementURL(input, opts)
  assert.ok(!r.ok, `expected ${JSON.stringify(input)} to be rejected`)
  return r.error
}

test('normalize accepts https and reduces to the origin', () => {
  assert.equal(norm('https://netbird.example.com'), 'https://netbird.example.com')
  assert.equal(norm('  https://netbird.example.com/  '), 'https://netbird.example.com')
  assert.equal(norm('HTTPS://NetBird.Example.COM'), 'https://netbird.example.com')
  assert.equal(norm('https://netbird.example.com:443'), 'https://netbird.example.com')
})

test('normalize keeps a non-default port', () => {
  assert.equal(norm('https://netbird.example.com:33073/'), 'https://netbird.example.com:33073')
})

test('normalize accepts IP hosts', () => {
  assert.equal(norm('https://10.0.0.5:8443'), 'https://10.0.0.5:8443')
  assert.equal(norm('https://[::1]:8443'), 'https://[::1]:8443')
})

test('normalize rejects empty and malformed input', () => {
  for (const input of ['', '   ', 'netbird.example.com', 'https://', 'not a url', 'https://exa mple.com', 'https://a\nb.example.com']) {
    rejected(input)
  }
})

test('normalize rejects other schemes', () => {
  for (const input of ['ftp://netbird.example.com', 'javascript:alert(1)', 'file:///etc/passwd', 'ws://netbird.example.com', 'netbird.example.com:443']) {
    rejected(input)
  }
})

test('normalize rejects http unless allowHttp', () => {
  rejected('http://netbird.example.com')
  assert.equal(norm('http://netbird.example.com:8080/', dev), 'http://netbird.example.com:8080')
  assert.equal(norm('https://netbird.example.com', dev), 'https://netbird.example.com')
  rejected('ftp://netbird.example.com', dev)
})

test('normalize rejects credentials, query, fragment and paths', () => {
  rejected('https://user@netbird.example.com')
  rejected('https://user:pass@netbird.example.com')
  rejected('https://netbird.example.com?x=1')
  rejected('https://netbird.example.com/?')
  rejected('https://netbird.example.com#frag')
  rejected('https://netbird.example.com/api')
  rejected('https://netbird.example.com//')
})

test('normalize rejects wildcard hosts', () => {
  rejected('https://*.example.com')
  rejected('https://*')
})

test('normalize errors never echo the input', () => {
  const secret = 'https://user:hunter2@netbird.example.com'
  assert.ok(!rejected(secret).includes('hunter2'))
})

test('originPattern', () => {
  assert.equal(originPattern('https://netbird.example.com'), 'https://netbird.example.com/*')
  assert.equal(originPattern('https://netbird.example.com:33073'), 'https://netbird.example.com:33073/*')
  assert.equal(originPattern('http://localhost:8080'), 'http://localhost:8080/*')
  assert.equal(originPattern('https://[::1]:8443'), 'https://[::1]:8443/*')
  assert.equal(originPattern('https://*.example.com'), null)
  assert.equal(originPattern('ftp://netbird.example.com'), null)
  assert.equal(originPattern('garbage'), null)
})

test('device name validation', () => {
  assert.deepEqual(validateDeviceName('  My Laptop  '), { ok: true, value: 'My Laptop' })
  assert.ok(!validateDeviceName('').ok)
  assert.ok(!validateDeviceName('   ').ok)
  assert.ok(!validateDeviceName('bad\u0000name').ok)
  assert.ok(validateDeviceName('a'.repeat(MAX_DEVICE_NAME_LENGTH)).ok)
  assert.ok(!validateDeviceName('a'.repeat(MAX_DEVICE_NAME_LENGTH + 1)).ok)
  // Counted in characters, not UTF-16 units.
  assert.ok(validateDeviceName('😀'.repeat(MAX_DEVICE_NAME_LENGTH)).ok)
})

test('device name default', () => {
  assert.equal(deviceNameOrDefault(undefined), DEFAULT_DEVICE_NAME)
  assert.equal(deviceNameOrDefault('  '), DEFAULT_DEVICE_NAME)
  assert.equal(deviceNameOrDefault('Mine'), 'Mine')
})

test('planSave: first save and unchanged URL do not reset', () => {
  assert.deepEqual(planSave(undefined, 'https://a.example.com'), { reset: false, staleOrigin: null })
  assert.deepEqual(planSave('https://a.example.com', 'https://a.example.com'), { reset: false, staleOrigin: null })
})

test('planSave: a different URL resets and revokes the old origin', () => {
  assert.deepEqual(planSave('https://a.example.com', 'https://b.example.com'), {
    reset: true,
    staleOrigin: 'https://a.example.com/*',
  })
  assert.deepEqual(planSave('https://a.example.com', 'https://a.example.com:8443'), {
    reset: true,
    staleOrigin: 'https://a.example.com/*',
  })
})

test('planSave: never revokes the origin being granted', () => {
  assert.deepEqual(planSave('garbage', 'https://a.example.com'), { reset: true, staleOrigin: null })
})
