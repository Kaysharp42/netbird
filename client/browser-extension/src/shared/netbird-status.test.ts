import assert from 'node:assert/strict'
import { test } from 'node:test'
import { summarizeStatus } from './netbird-status.ts'

const up = { connected: true, url: 'x', error: '' }
const down = { connected: false, url: 'x', error: '' }

test('online when management, signal and a relay are up', () => {
  const s = summarizeStatus({
    management: up,
    signal: up,
    relays: { total: 2, available: 1, details: [] },
    peers: { total: 3, connected: 1, details: null },
    netbirdIp: '100.64.0.2/16',
    fqdn: 'edge.example',
  })
  assert.equal(s.state, 'online')
  assert.deepEqual([s.relaysAvailable, s.relaysTotal, s.peersConnected, s.peersTotal], [1, 2, 1, 3])
  assert.equal(s.ip, '100.64.0.2/16')
})

test('online without any configured relay', () => {
  assert.equal(summarizeStatus({ management: up, signal: up, relays: { total: 0, available: 0, details: null } }).state, 'online')
})

test('partial when all relays are down or only one service is up', () => {
  assert.equal(summarizeStatus({ management: up, signal: up, relays: { total: 1, available: 0, details: null } }).state, 'partial')
  assert.equal(summarizeStatus({ management: up, signal: down }).state, 'partial')
})

test('offline when neither management nor signal is connected, and for an empty status', () => {
  assert.equal(summarizeStatus({ management: down, signal: down }).state, 'offline')
  assert.equal(summarizeStatus({}).state, 'offline')
})

test('collects non-empty service and relay errors', () => {
  const s = summarizeStatus({
    management: { connected: false, url: 'x', error: 'mgmt down' },
    signal: down,
    relays: { total: 1, available: 0, details: [{ uri: 'r', available: false, error: 'relay down' }] },
  })
  assert.deepEqual(s.errors, ['mgmt down', 'relay down'])
})
