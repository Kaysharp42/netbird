import assert from 'node:assert/strict'
import { test } from 'node:test'
import { checkRequestUrl, previewBody, toResponseView } from './netbird-request.ts'

test('checkRequestUrl accepts absolute http and https URLs and normalizes them', () => {
  assert.deepEqual(checkRequestUrl(' http://app.internal.example '), { ok: true, url: 'http://app.internal.example/' })
  assert.deepEqual(checkRequestUrl('https://app.test:8443/a?b=1'), { ok: true, url: 'https://app.test:8443/a?b=1' })
})

test('checkRequestUrl rejects everything else with invalid_argument', () => {
  for (const input of ['', 'app.test/path', 'ftp://app.test/', 'file:///etc/passwd', 'javascript:alert(1)', 'http://u:p@app.test/', 'http://']) {
    const r = checkRequestUrl(input)
    assert.equal(r.ok, false, input)
    if (!r.ok) assert.equal(r.error.code, 'invalid_argument', input)
  }
})

test('previewBody returns short bodies unchanged', () => {
  assert.deepEqual(previewBody('hello', 10), { text: 'hello', totalBytes: 5, truncated: false })
  assert.deepEqual(previewBody('hello', 5), { text: 'hello', totalBytes: 5, truncated: false })
})

test('previewBody cuts at the byte limit', () => {
  assert.deepEqual(previewBody('abcdefgh', 3), { text: 'abc', totalBytes: 8, truncated: true })
})

test('previewBody never splits a multi-byte character', () => {
  // 'é' is 2 bytes, the euro sign 3, the grinning face 4.
  assert.equal(previewBody('ééé', 5).text, 'éé')
  assert.equal(previewBody('€€', 4).text, '€')
  assert.equal(previewBody('a😀b', 3).text, 'a')
  assert.equal(previewBody('a😀b', 5).text, 'a😀')
  assert.equal(previewBody('😀', 3).text, '')
  for (const max of [1, 2, 3, 4, 5, 6, 7]) assert.ok(!previewBody('é€😀é€😀', max).text.includes('\ufffd'), `max ${max}`)
})

test('previewBody defaults to 64 KiB', () => {
  const p = previewBody('x'.repeat(70 * 1024))
  assert.equal(p.text.length, 64 * 1024)
  assert.equal(p.totalBytes, 70 * 1024)
  assert.equal(p.truncated, true)
})

test('toResponseView sorts headers and tolerates missing fields', () => {
  const v = toResponseView({ status: 200, statusText: '200 OK', headers: { 'x-b': '2', 'content-type': 'text/html', 'x-a': '1' }, body: 'hi' })
  assert.deepEqual(v.headers, [
    ['content-type', 'text/html'],
    ['x-a', '1'],
    ['x-b', '2'],
  ])
  assert.equal(v.body.text, 'hi')
  const bare = toResponseView({ status: 204, statusText: '204 No Content' } as never)
  assert.deepEqual(bare.headers, [])
  assert.equal(bare.body.text, '')
})
