import assert from 'node:assert/strict'
import { test } from 'node:test'
import {
  OAuthError,
  assertHttpsEndpoint,
  assertNonce,
  assertNotExpired,
  decodeClaims,
  displayName,
  safeIdpText,
  selectToken,
  validateAudience,
} from './token.ts'
import { makeJwt } from './testing.ts'

function code(fn: () => unknown): string | undefined {
  try {
    fn()
  } catch (e) {
    return e instanceof OAuthError ? e.code : `non-oauth: ${String(e)}`
  }
  return undefined
}

const flow = { audience: 'api://netbird', clientID: 'client-1', useIDToken: false }

test('selectToken follows useIDToken', () => {
  const resp = { access_token: 'access', id_token: 'idtok' }
  assert.equal(selectToken(resp, { useIDToken: false }), 'access')
  assert.equal(selectToken(resp, { useIDToken: true }), 'idtok')
})

test('selectToken rejects a missing token of the selected kind', () => {
  assert.equal(code(() => selectToken({ access_token: 'a' }, { useIDToken: true })), 'invalid_token')
  assert.equal(code(() => selectToken({ id_token: 'i' }, { useIDToken: false })), 'invalid_token')
  assert.equal(code(() => selectToken({ access_token: '' }, { useIDToken: false })), 'invalid_token')
})

test('validateAudience accepts a string or array aud and returns the claims', () => {
  assert.equal(validateAudience(makeJwt({ aud: 'api://netbird', sub: 'u1' }), flow).sub, 'u1')
  assert.deepEqual(validateAudience(makeJwt({ aud: ['other', 'api://netbird'] }), flow).aud, ['other', 'api://netbird'])
})

test('validateAudience falls back to the client ID when audience is empty', () => {
  const noAud = { audience: '', clientID: 'client-1' }
  validateAudience(makeJwt({ aud: 'client-1' }), noAud)
  assert.equal(code(() => validateAudience(makeJwt({ aud: 'api://netbird' }), noAud)), 'audience_mismatch')
  assert.equal(code(() => validateAudience(makeJwt({ aud: 'x' }), { audience: '', clientID: '' })), 'invalid_config')
})

test('validateAudience rejects mismatch, absence, and malformed tokens', () => {
  assert.equal(code(() => validateAudience(makeJwt({ aud: 'nope' }), flow)), 'audience_mismatch')
  assert.equal(code(() => validateAudience(makeJwt({ aud: ['a', 1, null] }), flow)), 'audience_mismatch')
  assert.equal(code(() => validateAudience(makeJwt({ aud: 5 }), flow)), 'audience_mismatch')
  assert.equal(code(() => validateAudience(makeJwt({ sub: 'u' }), flow)), 'invalid_token')
  assert.equal(code(() => validateAudience('', flow)), 'invalid_token')
  assert.equal(code(() => validateAudience('opaque-token', flow)), 'invalid_token')
  assert.equal(code(() => validateAudience('a.%%%.c', flow)), 'invalid_token')
})

test('decodeClaims reads unpadded base64url with UTF-8 and returns null for non-JWTs', () => {
  assert.equal(decodeClaims(makeJwt({ name: 'Zoë ✓' }))?.name, 'Zoë ✓')
  assert.equal(decodeClaims('a.b'), null)
  assert.equal(decodeClaims('a.W10.c'), null, 'array payload')
  assert.equal(decodeClaims('a.bm90LWpzb24.c'), null, 'not JSON')
})

test('displayName prefers email over name, as desktop does', () => {
  assert.equal(displayName({ email: 'a@example.test', name: 'A' }), 'a@example.test')
  assert.equal(displayName({ name: 'A' }), 'A')
  assert.equal(displayName({ email: 5 }), undefined)
  assert.equal(displayName(null), undefined)
})

test('assertNotExpired uses exp with a small skew', () => {
  const now = 1_700_000_000_000
  assertNotExpired({}, now)
  assertNotExpired({ exp: 1_700_000_000 + 3600 }, now)
  assertNotExpired({ exp: 1_700_000_000 - 30 }, now)
  assert.equal(code(() => assertNotExpired({ exp: 1_700_000_000 - 120 }, now)), 'token_expired')
  assert.equal(code(() => assertNotExpired({ exp: '9999999999' }, now)), 'invalid_token')
})

test('assertNonce requires an exact match', () => {
  assertNonce({ nonce: 'n1' }, 'n1')
  assert.equal(code(() => assertNonce({ nonce: 'n2' }, 'n1')), 'nonce_mismatch')
  assert.equal(code(() => assertNonce({}, 'n1')), 'nonce_mismatch')
})

test('assertHttpsEndpoint accepts https and returns the parsed URL', () => {
  assert.equal(assertHttpsEndpoint('https://login.example.test/oauth2/v2.0/token?x=1').pathname, '/oauth2/v2.0/token')
})

test('assertHttpsEndpoint rejects everything else with invalid_endpoint and never echoes the URL', () => {
  for (const bad of ['http://idp.example.test/token', 'ftp://idp.example.test/', 'javascript:alert(1)', 'data:text/plain,x', 'file:///etc/passwd', '//idp.example.test/token', 'idp.example.test/token', '', 'https://', 'https://user:pw@idp.example.test/token', 'https://idp.example.test/token#frag']) {
    try {
      assertHttpsEndpoint(bad, 'token endpoint')
      assert.fail(`accepted ${bad}`)
    } catch (e) {
      assert.ok(e instanceof OAuthError, bad)
      assert.equal(e.code, 'invalid_endpoint', bad)
      assert.ok(!e.message.includes('idp.example.test') && !e.message.includes('pw'), bad)
    }
  }
})

test('assertHttpsEndpoint allows http only when asked', () => {
  assert.equal(code(() => assertHttpsEndpoint('http://localhost:9000/token')), 'invalid_endpoint')
  assert.equal(assertHttpsEndpoint('http://localhost:9000/token', 'token endpoint', true).port, '9000')
  assert.equal(code(() => assertHttpsEndpoint('ftp://localhost/token', 'token endpoint', true)), 'invalid_endpoint')
})

test('safeIdpText redacts secrets, strips control characters and truncates', () => {
  assert.equal(safeIdpText('bad code abc12345\r\nTrace ID: 1', ['abc12345']), 'bad code [redacted] Trace ID: 1')
  const long = safeIdpText('x'.repeat(500))
  assert.equal(long.length, 203)
  assert.ok(long.endsWith('...'))
})
