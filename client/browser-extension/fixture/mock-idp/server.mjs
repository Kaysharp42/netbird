import http from 'node:http';
import crypto from 'node:crypto';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const DEFAULT_PORT = 8180;
const DEFAULT_HOST = '127.0.0.1';
const MAX_BODY = 64 * 1024;
const DEVICE_CODE_GRANT = 'urn:ietf:params:oauth:grant-type:device_code';
const TEST_SIGNING_KEY = 'mock-idp-hs256-fixed-test-key-not-a-secret';

const DEFAULT_CONFIG = {
  clientId: 'mock-client',
  audience: 'api://netbird',
  sub: 'user-1',
  email: 'user@example.test',
  name: 'Mock User',
  nonce: undefined,
  exp: undefined,
  tokenTtlSeconds: 3600,
  signingKey: TEST_SIGNING_KEY,
  codeTtlSeconds: 60,
  refreshTokenTtlSeconds: 30 * 24 * 3600,
  issueRefreshToken: true,
  authorizeError: undefined,
  authorizeErrorDescription: undefined,
  allowedRedirectUris: undefined,
  device: {
    mode: 'approve',
    sequence: undefined,
    interval: 5,
    expiresIn: 900,
    userCode: 'ABCD-EFGH',
    verificationUri: 'https://login.mock-idp.test/device',
    verificationUriComplete: undefined,
  },
};

function mergeConfig(options = {}) {
  return {
    ...DEFAULT_CONFIG,
    ...options,
    device: { ...DEFAULT_CONFIG.device, ...(options.device ?? {}) },
  };
}

const CORS_HEADERS = {
  'Access-Control-Allow-Origin': '*',
  'Access-Control-Allow-Methods': 'GET, POST, OPTIONS',
  'Access-Control-Allow-Headers': 'Content-Type, Accept, Authorization',
};

function sendJson(res, status, body, extra = {}) {
  const buf = Buffer.from(JSON.stringify(body));
  res.writeHead(status, {
    'Content-Type': 'application/json; charset=utf-8',
    'Content-Length': String(buf.length),
    'Cache-Control': 'no-store',
    ...CORS_HEADERS,
    ...extra,
  });
  res.end(buf);
}

function sendOAuthError(res, status, error, description) {
  const body = { error };
  if (description !== undefined) body.error_description = description;
  sendJson(res, status, body);
}

function sendText(res, status, text, extra = {}) {
  const buf = Buffer.from(text, 'utf8');
  res.writeHead(status, {
    'Content-Type': 'text/plain; charset=utf-8',
    'Content-Length': String(buf.length),
    ...CORS_HEADERS,
    ...extra,
  });
  res.end(buf);
}

function methodNotAllowed(res, allow) {
  sendText(res, 405, 'Method Not Allowed\n', { Allow: allow });
}

function readBody(req, limit = MAX_BODY) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let total = 0;
    let settled = false;
    req.on('data', (chunk) => {
      if (settled) return;
      total += chunk.length;
      if (total > limit) {
        settled = true;
        const err = new Error('Request body too large');
        err.statusCode = 413;
        req.resume();
        reject(err);
        return;
      }
      chunks.push(chunk);
    });
    req.on('end', () => {
      if (settled) return;
      settled = true;
      resolve(Buffer.concat(chunks));
    });
    req.on('error', (err) => {
      if (settled) return;
      settled = true;
      reject(err);
    });
  });
}

async function parseForm(req, res) {
  const contentType = String(req.headers['content-type'] || '').split(';')[0].trim().toLowerCase();
  if (contentType !== 'application/x-www-form-urlencoded') {
    sendOAuthError(res, 400, 'invalid_request', 'expected application/x-www-form-urlencoded');
    return null;
  }
  const raw = await readBody(req);
  return new URLSearchParams(raw.toString('utf8'));
}

function base64url(input) {
  const buf = typeof input === 'string' ? Buffer.from(input, 'utf8') : Buffer.from(input);
  return buf.toString('base64url');
}

function randomToken(bytes = 32) {
  return crypto.randomBytes(bytes).toString('base64url');
}

function signJwt(claims, signingKey) {
  const header = base64url(JSON.stringify({ alg: 'HS256', typ: 'JWT' }));
  const payload = base64url(JSON.stringify(claims));
  const signature = crypto.createHmac('sha256', signingKey).update(`${header}.${payload}`).digest('base64url');
  return `${header}.${payload}.${signature}`;
}

function tokenClaims(config, nonce) {
  const nowSeconds = Math.floor(Date.now() / 1000);
  const exp = typeof config.exp === 'number' ? config.exp : nowSeconds + config.tokenTtlSeconds;
  const claims = {
    iss: 'mock-idp',
    sub: config.sub,
    aud: config.audience,
    email: config.email,
    name: config.name,
    iat: nowSeconds,
    exp,
  };
  const effectiveNonce = config.nonce !== undefined ? config.nonce : nonce;
  if (effectiveNonce !== undefined && effectiveNonce !== null) claims.nonce = effectiveNonce;
  return claims;
}

function issueTokens(idp, { clientId, nonce } = {}) {
  const { config, state } = idp;
  const response = {
    token_type: 'Bearer',
    expires_in: config.tokenTtlSeconds,
    access_token: signJwt(tokenClaims(config), config.signingKey),
    id_token: signJwt(tokenClaims(config, nonce), config.signingKey),
  };
  if (config.issueRefreshToken) {
    const refreshToken = `rt-${randomToken(24)}`;
    state.refreshTokens.set(refreshToken, {
      clientId,
      expiresAt: Date.now() + config.refreshTokenTtlSeconds * 1000,
    });
    response.refresh_token = refreshToken;
  }
  return response;
}

function parseRedirectUri(raw, config) {
  if (typeof raw !== 'string' || raw === '') return { ok: false, reason: 'redirect_uri is required' };
  let parsed;
  try {
    parsed = new URL(raw);
  } catch {
    return { ok: false, reason: 'redirect_uri is not a valid URL' };
  }
  if (parsed.protocol !== 'https:' && parsed.protocol !== 'http:') {
    return { ok: false, reason: 'redirect_uri must use http or https' };
  }
  if (parsed.username !== '' || parsed.password !== '') {
    return { ok: false, reason: 'redirect_uri must not contain credentials' };
  }
  if (parsed.hash !== '') return { ok: false, reason: 'redirect_uri must not contain a fragment' };
  if (Array.isArray(config.allowedRedirectUris) && config.allowedRedirectUris.length > 0 && !config.allowedRedirectUris.includes(raw)) {
    return { ok: false, reason: 'redirect_uri is not registered with this client' };
  }
  return { ok: true, value: raw };
}

function appendQuery(uri, params) {
  const query = new URLSearchParams();
  for (const [key, value] of Object.entries(params)) {
    if (value !== undefined && value !== null) query.set(key, String(value));
  }
  const separator = uri.includes('?') ? '&' : '?';
  return `${uri}${separator}${query.toString()}`;
}

function redirect(res, location) {
  res.writeHead(302, { Location: location, 'Content-Length': '0', 'Cache-Control': 'no-store', ...CORS_HEADERS });
  res.end();
}

function hasClientSecret(req, url, params) {
  const authorization = String(req.headers.authorization || '');
  if (/^Basic\s+/i.test(authorization)) return true;
  for (const key of ['client_secret', 'clientSecret']) {
    if (params.has(key) || url.searchParams.has(key)) return true;
  }
  return false;
}

function rejectClientSecret(res) {
  sendOAuthError(res, 400, 'invalid_request', 'client_secret is not accepted; this server only supports public clients');
}

function handleAuthorize(req, res, url, idp) {
  if (req.method !== 'GET') return methodNotAllowed(res, 'GET');
  const { config, state } = idp;
  const q = url.searchParams;

  const redirectCheck = parseRedirectUri(q.get('redirect_uri'), config);
  if (!redirectCheck.ok) return sendOAuthError(res, 400, 'invalid_request', redirectCheck.reason);
  const redirectUri = redirectCheck.value;
  const stateParam = q.get('state') ?? undefined;

  const simulatedError = q.get('mock_error') ?? q.get('error') ?? config.authorizeError;
  if (simulatedError) {
    const description =
      q.get('mock_error_description') ?? q.get('error_description') ?? config.authorizeErrorDescription;
    return redirect(
      res,
      appendQuery(redirectUri, { error: simulatedError, error_description: description, state: stateParam }),
    );
  }

  if (q.get('response_type') !== 'code') {
    return sendOAuthError(res, 400, 'unsupported_response_type', 'response_type must be code');
  }
  const clientId = q.get('client_id');
  if (!clientId) return sendOAuthError(res, 400, 'invalid_request', 'client_id is required');
  if (clientId !== config.clientId) return sendOAuthError(res, 400, 'unauthorized_client', 'unknown client_id');

  const codeChallenge = q.get('code_challenge');
  if (!codeChallenge) return sendOAuthError(res, 400, 'invalid_request', 'code_challenge is required');
  if (q.get('code_challenge_method') !== 'S256') {
    return sendOAuthError(res, 400, 'invalid_request', 'code_challenge_method must be S256');
  }

  const code = randomToken(32);
  state.codes.set(code, {
    clientId,
    redirectUri,
    codeChallenge,
    nonce: q.get('nonce') ?? undefined,
    expiresAt: Date.now() + config.codeTtlSeconds * 1000,
  });
  return redirect(res, appendQuery(redirectUri, { code, state: stateParam }));
}

async function handleToken(req, res, url, idp) {
  if (req.method !== 'POST') return methodNotAllowed(res, 'POST');
  const params = await parseForm(req, res);
  if (params === null) return;
  if (hasClientSecret(req, url, params)) return rejectClientSecret(res);

  const { config, state } = idp;
  const grantType = params.get('grant_type');
  if (!grantType) return sendOAuthError(res, 400, 'invalid_request', 'grant_type is required');

  const clientId = params.get('client_id');
  if (!clientId) return sendOAuthError(res, 400, 'invalid_request', 'client_id is required');
  if (clientId !== config.clientId) return sendOAuthError(res, 400, 'invalid_client', 'unknown client_id');

  if (grantType === 'authorization_code') {
    const code = params.get('code');
    if (!code) return sendOAuthError(res, 400, 'invalid_request', 'code is required');
    const entry = state.codes.get(code);
    if (!entry) return sendOAuthError(res, 400, 'invalid_grant', 'authorization code is invalid or already used');
    // Single use: consume before validating PKCE so a failed guess cannot be retried.
    state.codes.delete(code);
    if (entry.expiresAt <= Date.now()) {
      return sendOAuthError(res, 400, 'invalid_grant', 'authorization code has expired');
    }
    if (params.get('redirect_uri') !== entry.redirectUri) {
      return sendOAuthError(res, 400, 'invalid_grant', 'redirect_uri does not match the authorization request');
    }
    const verifier = params.get('code_verifier');
    if (!verifier) return sendOAuthError(res, 400, 'invalid_request', 'code_verifier is required');
    const computed = base64url(crypto.createHash('sha256').update(verifier, 'ascii').digest());
    const a = Buffer.from(computed);
    const b = Buffer.from(entry.codeChallenge);
    if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) {
      return sendOAuthError(res, 400, 'invalid_grant', 'PKCE verification failed');
    }
    return sendJson(res, 200, issueTokens(idp, { clientId, nonce: entry.nonce }));
  }

  if (grantType === 'refresh_token') {
    const refreshToken = params.get('refresh_token');
    if (!refreshToken) return sendOAuthError(res, 400, 'invalid_request', 'refresh_token is required');
    const entry = state.refreshTokens.get(refreshToken);
    if (!entry || entry.expiresAt <= Date.now() || entry.clientId !== clientId) {
      return sendOAuthError(res, 400, 'invalid_grant', 'refresh token is invalid or expired');
    }
    // Rotate: the old token cannot be reused.
    state.refreshTokens.delete(refreshToken);
    return sendJson(res, 200, issueTokens(idp, { clientId }));
  }

  if (grantType === DEVICE_CODE_GRANT) {
    const deviceCode = params.get('device_code');
    if (!deviceCode) return sendOAuthError(res, 400, 'invalid_request', 'device_code is required');
    const entry = state.deviceCodes.get(deviceCode);
    if (!entry || entry.clientId !== clientId) {
      return sendOAuthError(res, 400, 'invalid_grant', 'device_code is invalid or already used');
    }
    if (Date.now() >= entry.expiresAt) {
      state.deviceCodes.delete(deviceCode);
      return sendOAuthError(res, 400, 'expired_token', 'the device code has expired');
    }

    const device = config.device;
    const sequence = Array.isArray(device.sequence) && device.sequence.length > 0 ? device.sequence : null;
    const index = entry.pollIndex;
    entry.pollIndex += 1;
    const rawOutcome = sequence ? sequence[Math.min(index, sequence.length - 1)] : device.mode;
    const outcome = String(rawOutcome || 'approve').toLowerCase();

    if (outcome === 'pending' || outcome === 'authorization_pending') {
      return sendOAuthError(res, 400, 'authorization_pending', 'the user has not finished signing in');
    }
    if (outcome === 'slow_down' || outcome === 'slowdown') {
      return sendOAuthError(res, 400, 'slow_down', 'polling is too frequent');
    }
    if (outcome === 'denied' || outcome === 'deny' || outcome === 'access_denied') {
      return sendOAuthError(res, 400, 'access_denied', device.errorDescription ?? 'the user denied the sign-in request');
    }
    if (outcome === 'expired' || outcome === 'expire' || outcome === 'expired_token') {
      return sendOAuthError(res, 400, 'expired_token', device.errorDescription ?? 'the device code has expired');
    }
    if (outcome === 'approve' || outcome === 'approved') {
      state.deviceCodes.delete(deviceCode);
      return sendJson(res, 200, issueTokens(idp, { clientId }));
    }
    return sendOAuthError(res, 400, 'server_error', `unknown mock device outcome: ${String(rawOutcome)}`);
  }

  return sendOAuthError(res, 400, 'unsupported_grant_type', `unsupported grant_type: ${grantType}`);
}

async function handleDeviceCode(req, res, url, idp) {
  if (req.method !== 'POST') return methodNotAllowed(res, 'POST');
  const params = await parseForm(req, res);
  if (params === null) return;
  if (hasClientSecret(req, url, params)) return rejectClientSecret(res);

  const { config, state } = idp;
  const clientId = params.get('client_id');
  if (!clientId) return sendOAuthError(res, 400, 'invalid_request', 'client_id is required');
  if (clientId !== config.clientId) return sendOAuthError(res, 400, 'invalid_client', 'unknown client_id');
  const scope = params.get('scope');
  if (!scope) return sendOAuthError(res, 400, 'invalid_request', 'scope is required');

  const device = config.device;
  const deviceCode = `dc-${randomToken(24)}`;
  const userCode = device.userCode;
  const expiresIn = device.expiresIn;
  const verificationUri = device.verificationUri;
  const verificationUriComplete =
    device.verificationUriComplete ?? appendQuery(verificationUri, { user_code: userCode });

  state.deviceCodes.set(deviceCode, {
    clientId,
    scope,
    audience: params.get('audience') ?? undefined,
    createdAt: Date.now(),
    expiresAt: Date.now() + Number(expiresIn) * 1000,
    pollIndex: 0,
  });

  return sendJson(res, 200, {
    device_code: deviceCode,
    user_code: userCode,
    verification_uri: verificationUri,
    verification_uri_complete: verificationUriComplete,
    expires_in: expiresIn,
    interval: device.interval,
  });
}

async function handleRequest(req, res, idp) {
  let url;
  try {
    url = new URL(req.url ?? '/', 'http://mock-idp.invalid');
  } catch {
    return sendText(res, 400, 'Bad Request\n');
  }

  if (req.method === 'OPTIONS') {
    res.writeHead(204, CORS_HEADERS);
    res.end();
    return;
  }

  if (url.pathname === '/authorize') return handleAuthorize(req, res, url, idp);
  if (url.pathname === '/token') return handleToken(req, res, url, idp);
  if (url.pathname === '/devicecode') return handleDeviceCode(req, res, url, idp);

  return sendText(res, 404, 'Not Found\n');
}

function handleError(res, err) {
  if (res.headersSent) {
    res.destroy();
    return;
  }
  const status = err && err.statusCode ? err.statusCode : 500;
  if (status === 500) console.error(err);
  if (status === 500) return sendOAuthError(res, 500, 'server_error', 'internal mock IdP error');
  sendOAuthError(res, status, 'invalid_request', status === 413 ? 'request body too large' : String(err.message));
}

export function createServer(options = {}) {
  const config = mergeConfig(options);
  const state = {
    codes: new Map(),
    refreshTokens: new Map(),
    deviceCodes: new Map(),
  };
  const idp = { config, state };
  const server = http.createServer((req, res) => {
    handleRequest(req, res, idp).catch((err) => handleError(res, err));
  });
  server.config = config;
  server.state = state;
  return server;
}

function envNumber(env, name, fallback) {
  const raw = env[name];
  if (raw === undefined || raw === '') return fallback;
  const value = Number(raw);
  if (!Number.isFinite(value)) throw new Error(`Invalid ${name}: ${raw}`);
  return value;
}

function parsePort(raw) {
  if (raw === undefined || raw === '') return DEFAULT_PORT;
  if (!/^\d+$/.test(raw)) throw new Error(`Invalid MOCK_IDP_PORT: ${raw}`);
  const port = Number(raw);
  if (!Number.isInteger(port) || port > 65535) throw new Error(`Invalid MOCK_IDP_PORT: ${raw}`);
  return port;
}

function envList(env, name) {
  const raw = env[name];
  if (raw === undefined || raw.trim() === '') return undefined;
  return raw
    .split(',')
    .map((item) => item.trim())
    .filter((item) => item !== '');
}

function configFromEnv(env) {
  const device = {};
  if (env.MOCK_IDP_DEVICE_MODE) device.mode = env.MOCK_IDP_DEVICE_MODE;
  const sequence = envList(env, 'MOCK_IDP_DEVICE_SEQUENCE');
  if (sequence) device.sequence = sequence;
  if (env.MOCK_IDP_DEVICE_INTERVAL !== undefined && env.MOCK_IDP_DEVICE_INTERVAL !== '') {
    device.interval = envNumber(env, 'MOCK_IDP_DEVICE_INTERVAL', undefined);
  }
  if (env.MOCK_IDP_DEVICE_EXPIRES_IN !== undefined && env.MOCK_IDP_DEVICE_EXPIRES_IN !== '') {
    device.expiresIn = envNumber(env, 'MOCK_IDP_DEVICE_EXPIRES_IN', undefined);
  }
  if (env.MOCK_IDP_VERIFICATION_URI) device.verificationUri = env.MOCK_IDP_VERIFICATION_URI;
  if (env.MOCK_IDP_USER_CODE) device.userCode = env.MOCK_IDP_USER_CODE;

  const options = { device };
  if (env.MOCK_IDP_CLIENT_ID) options.clientId = env.MOCK_IDP_CLIENT_ID;
  if (env.MOCK_IDP_AUDIENCE) options.audience = env.MOCK_IDP_AUDIENCE;
  if (env.MOCK_IDP_SUB) options.sub = env.MOCK_IDP_SUB;
  if (env.MOCK_IDP_EMAIL) options.email = env.MOCK_IDP_EMAIL;
  if (env.MOCK_IDP_NAME) options.name = env.MOCK_IDP_NAME;
  if (env.MOCK_IDP_NONCE) options.nonce = env.MOCK_IDP_NONCE;
  if (env.MOCK_IDP_AUTHORIZE_ERROR) options.authorizeError = env.MOCK_IDP_AUTHORIZE_ERROR;
  if (env.MOCK_IDP_AUTHORIZE_ERROR_DESCRIPTION) {
    options.authorizeErrorDescription = env.MOCK_IDP_AUTHORIZE_ERROR_DESCRIPTION;
  }
  const allowed = envList(env, 'MOCK_IDP_ALLOWED_REDIRECT_URIS');
  if (allowed) options.allowedRedirectUris = allowed;
  options.tokenTtlSeconds = envNumber(env, 'MOCK_IDP_TOKEN_TTL', DEFAULT_CONFIG.tokenTtlSeconds);
  const expRaw = env.MOCK_IDP_EXP;
  if (expRaw !== undefined && expRaw !== '') options.exp = envNumber(env, 'MOCK_IDP_EXP', undefined);
  const codeTtl = envNumber(env, 'MOCK_IDP_CODE_TTL', DEFAULT_CONFIG.codeTtlSeconds);
  if (codeTtl !== DEFAULT_CONFIG.codeTtlSeconds) options.codeTtlSeconds = codeTtl;
  return options;
}

const isMain =
  process.argv[1] !== undefined && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url);

if (isMain) {
  let port;
  let options;
  try {
    port = parsePort(process.env.MOCK_IDP_PORT);
    options = configFromEnv(process.env);
  } catch (err) {
    console.error(err.message);
    process.exit(1);
  }
  const host = process.env.MOCK_IDP_HOST || DEFAULT_HOST;
  const server = createServer(options);
  server.on('error', (err) => {
    console.error(`Mock IdP server error: ${err.message}`);
    process.exitCode = 1;
  });
  server.listen(port, host, () => {
    const address = server.address();
    const listenHost = address && typeof address === 'object' ? address.address : host;
    const listenPort = address && typeof address === 'object' ? address.port : port;
    console.log(`Mock IdP listening on http://${listenHost}:${listenPort}`);
  console.log(`  tokens signed with HS256 test key; never trust or reuse outside local tests`);
    console.log(`  authorize:   http://${listenHost}:${listenPort}/authorize`);
    console.log(`  token:       http://${listenHost}:${listenPort}/token`);
    console.log(`  device code: http://${listenHost}:${listenPort}/devicecode`);
    console.log(`  client_id:   ${server.config.clientId}`);
    console.log(`  audience:    ${server.config.audience}`);
  });
}
