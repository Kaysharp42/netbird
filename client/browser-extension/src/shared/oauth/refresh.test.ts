import assert from 'node:assert/strict'
import { test } from 'node:test'
import { refreshToken } from './refresh.ts'

const flow = { tokenEndpoint: 'https://idp.example/token', clientID: 'client', useIDToken: true, audience: 'aud' }
const jwt = (aud: string) => `a.${btoa(JSON.stringify({ aud, sub: 'owner' }))}.b`
const signal = new AbortController().signal

test('only a definitive grant rejection on 400 or 401 invalidates the grant', async () => {
  for (const [status, error, code] of [
    [400, 'invalid_grant', 'idp_error'],
    [401, 'invalid_grant', 'idp_error'],
    [400, 'temporarily_unavailable', 'token_exchange_failed'],
    [401, 'server_error', 'token_exchange_failed'],
    [401, 'invalid_client', 'token_exchange_failed'],
    [400, 'unknown_provider_error', 'token_exchange_failed'],
    [400, undefined, 'token_exchange_failed'],
    [503, 'invalid_grant', 'token_exchange_failed'],
  ] as const) {
    const send = async () => Response.json({ error, error_description: 'saved' }, { status })
    await assert.rejects(refreshToken(flow, 'saved', signal, send), { code, message: 'could not refresh the session' })
  }
})

test('a missing subject is an invalid token, not another owner', async () => {
  const send = async () => Response.json({ id_token: `a.${btoa('{"aud":"aud"}')}.b` })
  await assert.rejects(refreshToken(flow, 'saved', signal, send), { code: 'invalid_token' })
})

test('public refresh grant omits cookies and secret, rejects redirects, selects ID token and keeps unrotated grant', async () => {
  let request: Request | undefined
  const result = await refreshToken(flow, 'saved', signal, async (url, init) => {
    request = new Request(url, init)
    return Response.json({ id_token: jwt('aud'), access_token: jwt('other') })
  })
  assert.ok(request)
  assert.equal(request.url, flow.tokenEndpoint)
  assert.equal(request.method, 'POST')
  assert.equal(request.credentials, 'omit')
  assert.equal(request.redirect, 'error')
  assert.deepEqual(Object.fromEntries(await request.formData()), { client_id: 'client', grant_type: 'refresh_token', refresh_token: 'saved' })
  assert.deepEqual(result, { subject: 'owner', jwt: jwt('aud'), refreshToken: 'saved' })
})

test('refresh rejects insecure endpoints and incorrect audiences, never echoes transport secrets', async () => {
  const send = async () => Response.json({ id_token: jwt('wrong') })
  await assert.rejects(refreshToken({ ...flow, tokenEndpoint: 'http://example.test' }, 'saved', signal, send), { code: 'invalid_endpoint' })
  await assert.rejects(refreshToken(flow, 'saved', signal, send), { code: 'audience_mismatch' })
  await assert.rejects(refreshToken(flow, 'saved', signal, async () => { throw new Error('saved') }), {
    code: 'token_exchange_failed', message: 'could not refresh the session',
  })
})
