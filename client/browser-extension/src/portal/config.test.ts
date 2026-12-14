import assert from 'node:assert/strict'
import { test } from 'node:test'
import { DEFAULT_DEVICE_NAME } from '../shared/storage.ts'
import { parsePortalConfig } from './config.ts'

const release = { allowHttp: false }
const dev = { allowHttp: true }

test('parsePortalConfig reads a stored URL and device name', () => {
  assert.deepEqual(parsePortalConfig({ managementURL: ' https://mgmt.example ', deviceName: ' Laptop ' }, release), {
    managementURL: 'https://mgmt.example',
    deviceName: 'Laptop',
    invalid: undefined,
  })
})

test('parsePortalConfig has no management URL default and a default device name', () => {
  assert.deepEqual(parsePortalConfig({}, release), { managementURL: undefined, deviceName: DEFAULT_DEVICE_NAME, invalid: undefined })
  assert.deepEqual(parsePortalConfig({ deviceName: '  ' }, release).deviceName, DEFAULT_DEVICE_NAME)
})

test('parsePortalConfig ignores values that are not usable URLs', () => {
  for (const bad of ['', 'mgmt.example', 'ftp://mgmt.example', 'javascript:alert(1)', 42, null, {}]) {
    assert.equal(parsePortalConfig({ managementURL: bad }, release).managementURL, undefined, String(bad))
  }
})

test('F-1: a release build refuses an http management URL from storage, a dev build accepts it', () => {
  const stored = { managementURL: 'http://mgmt.example:8080' }
  const r = parsePortalConfig(stored, release)
  assert.equal(r.managementURL, undefined)
  assert.match(r.invalid ?? '', /https/)
  assert.equal(parsePortalConfig(stored, dev).managementURL, 'http://mgmt.example:8080')
  assert.equal(parsePortalConfig(stored, dev).invalid, undefined)
})

test('parsePortalConfig normalizes like the options page and refuses paths, credentials and queries', () => {
  assert.equal(parsePortalConfig({ managementURL: 'https://mgmt.example/' }, release).managementURL, 'https://mgmt.example')
  for (const bad of ['https://mgmt.example/api', 'https://user:pw@mgmt.example', 'https://mgmt.example/?x=1', 'https://mgmt.example/#f']) {
    const c = parsePortalConfig({ managementURL: bad }, release)
    assert.equal(c.managementURL, undefined, bad)
    assert.ok(c.invalid, bad)
  }
})
