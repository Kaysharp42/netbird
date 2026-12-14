import { test } from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import { createServer } from './server.mjs';
import { runPkceFlow } from '../../src/shared/oauth/pkce.ts';
import { runDeviceFlow } from '../../src/shared/oauth/device.ts';
import { OAuthError } from '../../src/shared/oauth/token.ts';

const CLIENT_ID = 'mock-client';
const AUDIENCE = 'api://netbird';
const SCOPE = 'openid profile email offline_access';
const REDIRECT_URI = 'https://mockextension.chromiumapp.org/';
const DEVICE_GRANT = 'urn:ietf:params:oauth:grant-type:device_code';

async function startIdp(options = {}) {
  const server = createServer(options);
  await new Promise((resolve, reject) => {
    server.once('error', reject);
    server.listen(0, '127.0.0.1', resolve);
  });
  const { port } = server.address();
  const baseUrl = `http://127.0.0.1:${port}`;
  return {
    server,
    baseUrl,
    config: server.config,
    async close() {
      await new Promise((resolve) => {
        server.close(() => resolve());
        server.closeAllConnections?.();
      });
    },
  };
}

async function withIdp(options, fn) {
  const idp = await startIdp(options);
  try {
    return await fn(idp);
  } finally {
    await idp.close();
  }
}

function challengeFor(verifier) {
  return crypto.createHash('sha256').update(verifier, 'ascii').digest('base64url');
}

function decodeJwt(token) {
  const [header, payload] = token.split('.');
  return {
    header: JSON.parse(Buffer.from(header, 'base64url').toString('utf8')),
    payload: JSON.parse(Buffer.from(payload, 'base64url').toString('utf8')),
  };
}

async function authorize(idp, params) {
  const url = new URL('/authorize', idp.baseUrl);
  for (const [key, value] of Object.entries(params)) {
    if (value !== undefined) url.searchParams.set(key, String(value));
  }
  return fetch(url, { redirect: 'manual' });
}

async function tokenRequest(baseUrl, params, headers = {}) {
  return fetch(`${baseUrl}/token`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/x-www-form-urlencoded', Accept: 'application/json', ...headers },
    body: new URLSearchParams(params).toString(),
  });
}

async function deviceRequest(baseUrl, params, headers = {}) {
  return fetch(`${baseUrl}/devicecode`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/x-www-form-urlencoded', Accept: 'application/json', ...headers },
    body: new URLSearchParams(params).toString(),
  });
}

async function getCode(idp, overrides = {}) {
  const verifier = 'v'.repeat(48);
  const res = await authorize(idp, {
    response_type: 'code',
    client_id: CLIENT_ID,
    redirect_uri: REDIRECT_URI,
    scope: SCOPE,
    state: 'state-1',
    code_challenge: challengeFor(verifier),
    code_challenge_method: 'S256',
    ...overrides,
  });
  assert.equal(res.status, 302);
  const location = new URL(res.headers.get('location'));
  return { code: location.searchParams.get('code'), state: location.searchParams.get('state'), verifier, location };
}

test('authorize auto-approves and redirects with code and state', async () => {
  await withIdp({}, async (idp) => {
    const { code, state, location } = await getCode(idp);
    assert.ok(code);
    assert.equal(state, 'state-1');
    assert.equal(location.origin + location.pathname, REDIRECT_URI);
    assert.equal(location.searchParams.get('code'), code);
  });
});

test('authorize error simulation redirects with error and state', async () => {
  await withIdp({}, async (idp) => {
    const res = await authorize(idp, {
      response_type: 'code',
      client_id: CLIENT_ID,
      redirect_uri: REDIRECT_URI,
      state: 'state-err',
      code_challenge: challengeFor('v'.repeat(48)),
      code_challenge_method: 'S256',
      error: 'access_denied',
      error_description: 'Simulated denial',
    });
    assert.equal(res.status, 302);
    const location = new URL(res.headers.get('location'));
    assert.equal(location.origin + location.pathname, REDIRECT_URI);
    assert.equal(location.searchParams.get('error'), 'access_denied');
    assert.equal(location.searchParams.get('error_description'), 'Simulated denial');
    assert.equal(location.searchParams.get('state'), 'state-err');
    assert.equal(location.searchParams.get('code'), null);

    const viaKnob = await authorize(idp, {
      response_type: 'code',
      client_id: CLIENT_ID,
      redirect_uri: REDIRECT_URI,
      state: 's',
      mock_error: 'consent_required',
    });
    assert.equal(viaKnob.status, 302);
    const knobLocation = new URL(viaKnob.headers.get('location'));
    assert.equal(knobLocation.searchParams.get('error'), 'consent_required');
  });

  await withIdp({ authorizeError: 'login_required', authorizeErrorDescription: 'Server default' }, async (idp) => {
    const res = await authorize(idp, { redirect_uri: REDIRECT_URI, state: 's' });
    assert.equal(res.status, 302);
    const location = new URL(res.headers.get('location'));
    assert.equal(location.searchParams.get('error'), 'login_required');
    assert.equal(location.searchParams.get('error_description'), 'Server default');
  });
});

test('authorize rejects malformed requests and unregistered redirect URIs', async () => {
  await withIdp({ allowedRedirectUris: [REDIRECT_URI] }, async (idp) => {
    let res = await authorize(idp, { response_type: 'code', client_id: CLIENT_ID, redirect_uri: 'https://evil.example.test/', state: 's' });
    assert.equal(res.status, 400);
    assert.equal((await res.json()).error, 'invalid_request');

    res = await authorize(idp, { response_type: 'code', client_id: CLIENT_ID, redirect_uri: 'javascript:alert(1)' });
    assert.equal(res.status, 400);

    res = await authorize(idp, { response_type: 'token', client_id: CLIENT_ID, redirect_uri: REDIRECT_URI });
    assert.equal(res.status, 400);
    assert.equal((await res.json()).error, 'unsupported_response_type');

    res = await authorize(idp, { response_type: 'code', client_id: 'wrong', redirect_uri: REDIRECT_URI });
    assert.equal(res.status, 400);
    assert.equal((await res.json()).error, 'unauthorized_client');

    res = await authorize(idp, { response_type: 'code', client_id: CLIENT_ID, redirect_uri: REDIRECT_URI });
    assert.equal(res.status, 400);
    assert.match((await res.json()).error_description, /code_challenge/);

    res = await authorize(idp, {
      response_type: 'code',
      client_id: CLIENT_ID,
      redirect_uri: REDIRECT_URI,
      code_challenge: 'abc',
      code_challenge_method: 'plain',
    });
    assert.equal(res.status, 400);
    assert.match((await res.json()).error_description, /S256/);
  });
});

test('token authorization_code verifies PKCE S256 and issues HS256 JWTs with configured claims', async () => {
  await withIdp({ sub: 'sub-42', audience: AUDIENCE, email: 'person@example.test', exp: Math.floor(Date.now() / 1000) + 1234 }, async (idp) => {
    const { code, verifier } = await getCode(idp, { nonce: 'nonce-abc' });
    const res = await tokenRequest(idp.baseUrl, {
      grant_type: 'authorization_code',
      code,
      redirect_uri: REDIRECT_URI,
      client_id: CLIENT_ID,
      code_verifier: verifier,
    });
    assert.equal(res.status, 200);
    const body = await res.json();
    assert.equal(body.token_type, 'Bearer');
    assert.equal(body.expires_in, 3600);
    assert.ok(body.access_token);
    assert.ok(body.id_token);
    assert.ok(body.refresh_token);

    const access = decodeJwt(body.access_token);
    assert.equal(access.header.alg, 'HS256');
    assert.equal(access.payload.sub, 'sub-42');
    assert.equal(access.payload.aud, AUDIENCE);
    assert.equal(access.payload.email, 'person@example.test');
    assert.equal(access.payload.exp, Math.floor(Date.now() / 1000) + 1234);
    assert.equal(access.payload.nonce, undefined);

    const id = decodeJwt(body.id_token);
    assert.equal(id.header.alg, 'HS256');
    assert.equal(id.payload.nonce, 'nonce-abc');
    assert.equal(id.payload.aud, AUDIENCE);
  });
});

test('authorization_code rejects replay, wrong verifier, redirect mismatch, expiry, and bad client', async () => {
  await withIdp({}, async (idp) => {
    let exchange = await getCode(idp);
    let res = await tokenRequest(idp.baseUrl, {
      grant_type: 'authorization_code',
      code: exchange.code,
      redirect_uri: REDIRECT_URI,
      client_id: CLIENT_ID,
      code_verifier: exchange.verifier,
    });
    assert.equal(res.status, 200);
    res = await tokenRequest(idp.baseUrl, {
      grant_type: 'authorization_code',
      code: exchange.code,
      redirect_uri: REDIRECT_URI,
      client_id: CLIENT_ID,
      code_verifier: exchange.verifier,
    });
    assert.equal(res.status, 400);
    assert.equal((await res.json()).error, 'invalid_grant');

    exchange = await getCode(idp);
    res = await tokenRequest(idp.baseUrl, {
      grant_type: 'authorization_code',
      code: exchange.code,
      redirect_uri: REDIRECT_URI,
      client_id: CLIENT_ID,
      code_verifier: 'w'.repeat(48),
    });
    assert.equal(res.status, 400);
    assert.equal((await res.json()).error, 'invalid_grant');
    // A failed verifier consumes the code too.
    res = await tokenRequest(idp.baseUrl, {
      grant_type: 'authorization_code',
      code: exchange.code,
      redirect_uri: REDIRECT_URI,
      client_id: CLIENT_ID,
      code_verifier: exchange.verifier,
    });
    assert.equal(res.status, 400);

    exchange = await getCode(idp);
    res = await tokenRequest(idp.baseUrl, {
      grant_type: 'authorization_code',
      code: exchange.code,
      redirect_uri: 'https://other.chromiumapp.org/',
      client_id: CLIENT_ID,
      code_verifier: exchange.verifier,
    });
    assert.equal(res.status, 400);
    assert.equal((await res.json()).error, 'invalid_grant');

    exchange = await getCode(idp);
    res = await tokenRequest(idp.baseUrl, {
      grant_type: 'authorization_code',
      code: exchange.code,
      redirect_uri: REDIRECT_URI,
      client_id: 'wrong',
      code_verifier: exchange.verifier,
    });
    assert.equal(res.status, 400);
    assert.equal((await res.json()).error, 'invalid_client');

    idp.config.codeTtlSeconds = -1;
    exchange = await getCode(idp);
    res = await tokenRequest(idp.baseUrl, {
      grant_type: 'authorization_code',
      code: exchange.code,
      redirect_uri: REDIRECT_URI,
      client_id: CLIENT_ID,
      code_verifier: exchange.verifier,
    });
    assert.equal(res.status, 400);
    assert.equal((await res.json()).error, 'invalid_grant');
  });
});

test('token and device endpoints reject any client secret', async () => {
  await withIdp({}, async (idp) => {
    const exchange = await getCode(idp);
    for (const extra of [
      { body: { client_secret: 'top-secret' } },
      { body: { clientSecret: 'top-secret' } },
      { body: { client_secret: '' } },
      { header: { Authorization: 'Basic ' + Buffer.from('mock-client:top-secret').toString('base64') } },
    ]) {
      const params = {
        grant_type: 'authorization_code',
        code: exchange.code,
        redirect_uri: REDIRECT_URI,
        client_id: CLIENT_ID,
        code_verifier: exchange.verifier,
        ...(extra.body ?? {}),
      };
      const res = await tokenRequest(idp.baseUrl, params, extra.header ?? {});
      assert.equal(res.status, 400);
      const body = await res.json();
      assert.equal(body.error, 'invalid_request');
      assert.match(body.error_description, /client_secret is not accepted/);
      assert.equal(body.access_token, undefined);
    }

    let res = await deviceRequest(idp.baseUrl, {
      client_id: CLIENT_ID,
      scope: SCOPE,
      client_secret: 'top-secret',
    });
    assert.equal(res.status, 400);
    assert.equal((await res.json()).error, 'invalid_request');

    res = await tokenRequest(idp.baseUrl, {
      grant_type: 'refresh_token',
      refresh_token: 'rt-anything',
      client_id: CLIENT_ID,
      client_secret: 'top-secret',
    });
    assert.equal(res.status, 400);
    assert.equal((await res.json()).error, 'invalid_request');
  });

  await withIdp({}, async (idp) => {
    // The rejected request above must not have consumed the code.
    const exchange = await getCode(idp);
    const rejected = await tokenRequest(idp.baseUrl, {
      grant_type: 'authorization_code',
      code: exchange.code,
      redirect_uri: REDIRECT_URI,
      client_id: CLIENT_ID,
      code_verifier: exchange.verifier,
      client_secret: 'nope',
    });
    assert.equal(rejected.status, 400);
    const ok = await tokenRequest(idp.baseUrl, {
      grant_type: 'authorization_code',
      code: exchange.code,
      redirect_uri: REDIRECT_URI,
      client_id: CLIENT_ID,
      code_verifier: exchange.verifier,
    });
    assert.equal(ok.status, 200);
  });
});

test('refresh_token grant round trip rotates the token using raw fetch', async () => {
  await withIdp({}, async (idp) => {
    const { code, verifier } = await getCode(idp);
    const first = await fetch(`${idp.baseUrl}/token`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({
        grant_type: 'authorization_code',
        code,
        redirect_uri: REDIRECT_URI,
        client_id: CLIENT_ID,
        code_verifier: verifier,
      }).toString(),
    });
    assert.equal(first.status, 200);
    const firstTokens = await first.json();
    assert.ok(firstTokens.refresh_token);

    const refreshed = await fetch(`${idp.baseUrl}/token`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({
        grant_type: 'refresh_token',
        refresh_token: firstTokens.refresh_token,
        client_id: CLIENT_ID,
      }).toString(),
    });
    assert.equal(refreshed.status, 200);
    const refreshedTokens = await refreshed.json();
    assert.ok(refreshedTokens.access_token);
    assert.ok(refreshedTokens.id_token);
    assert.ok(refreshedTokens.refresh_token);
    assert.notEqual(refreshedTokens.refresh_token, firstTokens.refresh_token);
    assert.equal(decodeJwt(refreshedTokens.access_token).payload.sub, 'user-1');
    assert.equal(decodeJwt(refreshedTokens.id_token).payload.nonce, undefined);

    const reused = await fetch(`${idp.baseUrl}/token`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({
        grant_type: 'refresh_token',
        refresh_token: firstTokens.refresh_token,
        client_id: CLIENT_ID,
      }).toString(),
    });
    assert.equal(reused.status, 400);
    assert.equal((await reused.json()).error, 'invalid_grant');
  });
});

test('token endpoint rejects unsupported grants and wrong methods', async () => {
  await withIdp({}, async (idp) => {
    let res = await tokenRequest(idp.baseUrl, { grant_type: 'password', client_id: CLIENT_ID });
    assert.equal(res.status, 400);
    assert.equal((await res.json()).error, 'unsupported_grant_type');

    res = await fetch(`${idp.baseUrl}/token`, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: '{}' });
    assert.equal(res.status, 400);
    assert.equal((await res.json()).error, 'invalid_request');

    res = await fetch(`${idp.baseUrl}/token`);
    assert.equal(res.status, 405);
    assert.equal(res.headers.get('allow'), 'POST');

    res = await fetch(`${idp.baseUrl}/authorize`, { method: 'POST' });
    assert.equal(res.status, 405);
  });
});

test('device authorization endpoint issues a device code and rejects bad clients or secrets', async () => {
  await withIdp({}, async (idp) => {
    const res = await deviceRequest(idp.baseUrl, { client_id: CLIENT_ID, scope: SCOPE, audience: AUDIENCE });
    assert.equal(res.status, 200);
    const body = await res.json();
    assert.ok(body.device_code);
    assert.equal(body.user_code, 'ABCD-EFGH');
    assert.equal(body.verification_uri, 'https://login.mock-idp.test/device');
    assert.equal(body.verification_uri_complete, 'https://login.mock-idp.test/device?user_code=ABCD-EFGH');
    assert.equal(body.expires_in, 900);
    assert.equal(body.interval, 5);

    let bad = await deviceRequest(idp.baseUrl, { client_id: 'wrong', scope: SCOPE });
    assert.equal(bad.status, 400);
    assert.equal((await bad.json()).error, 'invalid_client');

    bad = await deviceRequest(idp.baseUrl, { client_id: CLIENT_ID });
    assert.equal(bad.status, 400);
    assert.equal((await bad.json()).error, 'invalid_request');

    bad = await fetch(`${idp.baseUrl}/devicecode`);
    assert.equal(bad.status, 405);
    assert.equal(bad.headers.get('allow'), 'POST');
  });
});

test('device code grant simulations: pending, slow_down, denied, expired, approve', async () => {
  await withIdp({ device: { sequence: ['pending', 'slow_down', 'approve'] } }, async (idp) => {
    const start = await deviceRequest(idp.baseUrl, { client_id: CLIENT_ID, scope: SCOPE });
    const { device_code } = await start.json();
    const poll = () =>
      tokenRequest(idp.baseUrl, {
        grant_type: DEVICE_GRANT,
        device_code,
        client_id: CLIENT_ID,
      });

    let res = await poll();
    assert.equal(res.status, 400);
    assert.equal((await res.json()).error, 'authorization_pending');

    res = await poll();
    assert.equal(res.status, 400);
    assert.equal((await res.json()).error, 'slow_down');

    res = await poll();
    assert.equal(res.status, 200);
    const tokens = await res.json();
    assert.ok(tokens.access_token);
    assert.ok(tokens.id_token);
    assert.equal(decodeJwt(tokens.access_token).payload.sub, 'user-1');

    res = await poll();
    assert.equal(res.status, 400);
    assert.equal((await res.json()).error, 'invalid_grant');
  });

  for (const [mode, expected] of [
    ['pending', 'authorization_pending'],
    ['slow_down', 'slow_down'],
    ['denied', 'access_denied'],
    ['expired', 'expired_token'],
  ]) {
    await withIdp({ device: { mode } }, async (idp) => {
      const start = await deviceRequest(idp.baseUrl, { client_id: CLIENT_ID, scope: SCOPE });
      const { device_code } = await start.json();
      const res = await tokenRequest(idp.baseUrl, {
        grant_type: DEVICE_GRANT,
        device_code,
        client_id: CLIENT_ID,
      });
      assert.equal(res.status, 400, mode);
      assert.equal((await res.json()).error, expected, mode);
    });
  }

  await withIdp({ device: { mode: 'approve', expiresIn: -1 } }, async (idp) => {
    const start = await deviceRequest(idp.baseUrl, { client_id: CLIENT_ID, scope: SCOPE });
    const { device_code } = await start.json();
    const res = await tokenRequest(idp.baseUrl, {
      grant_type: DEVICE_GRANT,
      device_code,
      client_id: CLIENT_ID,
    });
    assert.equal(res.status, 400);
    assert.equal((await res.json()).error, 'expired_token');
  });
});

// ---- integration with the real TypeScript flow modules ----

async function followAuthorizeRedirect(url, baseUrl) {
  let current = url;
  const idpOrigin = new URL(baseUrl).origin;
  for (let i = 0; i < 5; i++) {
    const res = await fetch(current, { redirect: 'manual' });
    if (res.status >= 300 && res.status < 400) {
      const location = res.headers.get('location');
      await res.text();
      if (!location) throw new Error('redirect without a Location header');
      const next = new URL(location, current);
      if (next.origin !== idpOrigin) return next.toString();
      current = next.toString();
      continue;
    }
    return res.url;
  }
  throw new Error('too many redirects');
}

function pkceFlow(idp, overrides = {}) {
  return {
    kind: 'pkce',
    clientID: CLIENT_ID,
    audience: AUDIENCE,
    scope: SCOPE,
    authorizationEndpoint: `${idp.baseUrl}/authorize`,
    tokenEndpoint: `${idp.baseUrl}/token`,
    useIDToken: false,
    disablePromptLogin: false,
    loginFlag: 0,
    ...overrides,
  };
}

function deviceFlow(idp, overrides = {}) {
  return {
    kind: 'device',
    clientID: CLIENT_ID,
    audience: AUDIENCE,
    scope: SCOPE,
    deviceAuthEndpoint: `${idp.baseUrl}/devicecode`,
    tokenEndpoint: `${idp.baseUrl}/token`,
    useIDToken: false,
    ...overrides,
  };
}

async function expectOAuthError(promise) {
  try {
    await promise;
  } catch (e) {
    assert.ok(e instanceof OAuthError, `expected OAuthError, got ${String(e)}`);
    return e;
  }
  assert.fail('expected the flow to fail');
}

test('integration: runPkceFlow exchanges a code and validates the access token', async () => {
  await withIdp({ email: 'pkce@example.test' }, async (idp) => {
    let launched = 0;
    const result = await runPkceFlow(pkceFlow(idp), {
      redirectUri: REDIRECT_URI,
      launchWebAuthFlow: async ({ url, interactive }) => {
        launched += 1;
        assert.equal(interactive, true);
        return followAuthorizeRedirect(url, idp.baseUrl);
      },
      allowInsecureHttp: true,
    });
    assert.equal(launched, 1);
    assert.equal(result.subject, 'user-1');
    assert.equal(result.email, 'pkce@example.test');
    assert.equal(result.expiresIn, 3600);
    assert.ok(result.refreshToken);
    const claims = decodeJwt(result.jwt).payload;
    assert.equal(claims.aud, AUDIENCE);
    assert.equal(claims.sub, 'user-1');
  });
});

test('integration: runPkceFlow ID-token flow sends and verifies the nonce', async () => {
  await withIdp({ email: 'idtoken@example.test' }, async (idp) => {
    const result = await runPkceFlow(pkceFlow(idp, { useIDToken: true }), {
      redirectUri: REDIRECT_URI,
      launchWebAuthFlow: ({ url }) => followAuthorizeRedirect(url, idp.baseUrl),
      allowInsecureHttp: true,
    });
    assert.equal(result.subject, 'user-1');
    assert.equal(result.email, 'idtoken@example.test');
    assert.ok(decodeJwt(result.jwt).payload.nonce, 'ID token carries the nonce');
  });
});

test('integration: runPkceFlow surfaces an IdP authorize error', async () => {
  await withIdp({ authorizeError: 'access_denied', authorizeErrorDescription: 'User cancelled sign-in' }, async (idp) => {
    const e = await expectOAuthError(
      runPkceFlow(pkceFlow(idp), {
        redirectUri: REDIRECT_URI,
        launchWebAuthFlow: ({ url }) => followAuthorizeRedirect(url, idp.baseUrl),
        allowInsecureHttp: true,
      }),
    );
    assert.equal(e.code, 'idp_error');
    assert.match(e.message, /access_denied|User cancelled/u);
  });
});

test('integration: runDeviceFlow polls pending then completes approval', async () => {
  await withIdp({ device: { sequence: ['pending', 'approve'], interval: 0.05 } }, async (idp) => {
    const codes = [];
    const opened = [];
    const sleeps = [];
    const result = await runDeviceFlow(deviceFlow(idp), {
      onCode: (info) => codes.push(info),
      openVerification: (url) => opened.push(url),
      allowInsecureHttp: true,
      sleep: async (ms) => {
        sleeps.push(ms);
      },
    });
    assert.equal(result.subject, 'user-1');
    assert.equal(result.email, 'user@example.test');
    assert.ok(result.refreshToken);
    assert.equal(codes.length, 1);
    assert.equal(codes[0].userCode, 'ABCD-EFGH');
    assert.equal(codes[0].verificationUri, 'https://login.mock-idp.test/device');
    assert.equal(codes[0].verificationUriComplete, 'https://login.mock-idp.test/device?user_code=ABCD-EFGH');
    assert.deepEqual(opened, ['https://login.mock-idp.test/device?user_code=ABCD-EFGH']);
    assert.deepEqual(sleeps, [50, 50]);
  });
});

test('integration: runDeviceFlow honors slow_down, denied, and expired simulations', async () => {
  await withIdp({ device: { sequence: ['slow_down', 'approve'], interval: 0.05 } }, async (idp) => {
    const sleeps = [];
    const result = await runDeviceFlow(deviceFlow(idp), {
      onCode: () => {},
      allowInsecureHttp: true,
      sleep: async (ms) => {
        sleeps.push(ms);
      },
    });
    assert.equal(result.subject, 'user-1');
    assert.deepEqual(sleeps, [50, 5050], 'slow_down adds 5 seconds');
  });

  await withIdp({ device: { mode: 'denied', interval: 0.05 } }, async (idp) => {
    const e = await expectOAuthError(
      runDeviceFlow(deviceFlow(idp), {
        onCode: () => {},
        allowInsecureHttp: true,
        sleep: async () => {},
      }),
    );
    assert.equal(e.code, 'access_denied');
  });

  await withIdp({ device: { mode: 'expired', interval: 0.05 } }, async (idp) => {
    const e = await expectOAuthError(
      runDeviceFlow(deviceFlow(idp), {
        onCode: () => {},
        allowInsecureHttp: true,
        sleep: async () => {},
      }),
    );
    assert.equal(e.code, 'expired_token');
  });
});
