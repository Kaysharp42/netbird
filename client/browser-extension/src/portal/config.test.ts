import assert from 'node:assert/strict'
import { test } from 'node:test'
import { DEFAULT_DEVICE_NAME } from '../shared/storage.ts'
import { parsePortalConfig } from './config.ts'

test('parsePortalConfig reads a stored URL and device name', () => {
  assert.deepEqual(parsePortalConfig({ managementURL: ' https://mgmt.example ', deviceName: ' Laptop ' }), {
    managementURL: 'https://mgmt.example',
    deviceName: 'Laptop',
  })
})

test('parsePortalConfig has no management URL default and a default device name', () => {
  assert.deepEqual(parsePortalConfig({}), { managementURL: undefined, deviceName: DEFAULT_DEVICE_NAME })
  assert.deepEqual(parsePortalConfig({ deviceName: '  ' }).deviceName, DEFAULT_DEVICE_NAME)
})

test('parsePortalConfig ignores values that are not usable URLs', () => {
  for (const bad of ['', 'mgmt.example', 'ftp://mgmt.example', 'javascript:alert(1)', 42, null, {}]) {
    assert.equal(parsePortalConfig({ managementURL: bad }).managementURL, undefined, String(bad))
  }
})
