import assert from 'node:assert/strict'
import { test } from 'node:test'
import { StorageKey } from './storage.ts'

test('storage keys equal their names', () => {
  for (const [name, value] of Object.entries(StorageKey)) assert.equal(name, value)
})
