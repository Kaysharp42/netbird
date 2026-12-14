# Mock OAuth/OIDC identity provider

Zero-dependency Node fixture for local SSO tests: authorization code + PKCE
(S256), refresh token grant, and device authorization grant (RFC 8628). It
binds `http://127.0.0.1:8180` by default, which the extension accepts only in
dev builds (`allowInsecureHttp` / `__DEV__`).

It is a public-client mock only. It never requires a client secret and rejects
any request that sends one (form parameter `client_secret` / `clientSecret`, or
an `Authorization: Basic ...` header). Tokens are well-formed HS256 JWTs signed
with a fixed test key so the real TS modules can parse and validate claims;
nothing verifies the signature, the tokens are test data only, and the mock
must never be exposed beyond loopback or used against real accounts.

## Run

Node v24, no `npm install` needed.

```powershell
node client/browser-extension/fixture/mock-idp/server.mjs
```

Endpoints (also printed at startup):

| Endpoint | Method | Purpose |
| --- | --- | --- |
| `/authorize` | GET | Auto-approves an authorization request and redirects (302) to `redirect_uri` with `code` and `state`. Requires `response_type=code`, `client_id`, `redirect_uri`, `code_challenge`, `code_challenge_method=S256`. Optional `nonce` is echoed in the ID token. |
| `/token` | POST, `application/x-www-form-urlencoded` | `grant_type=authorization_code` (verifies PKCE S256, single-use code, exact `redirect_uri` match), `grant_type=refresh_token` (rotates the refresh token, old one rejected), or `grant_type=urn:ietf:params:oauth:grant-type:device_code`. |
| `/devicecode` | POST, `application/x-www-form-urlencoded` | Issues `device_code`, `user_code`, `verification_uri`, `verification_uri_complete`, `expires_in`, `interval`. Requires `client_id` and `scope`; optional `audience`. |

`/authorize` simulates an IdP-side failure by adding `error=access_denied` (or
`mock_error=consent_required`; optional `error_description`) as a query
parameter on the authorize request. It redirects to the given `redirect_uri`
with `error`, `error_description`, and `state` instead of a code.

`verification_uri` defaults to the HTTPS placeholder
`https://login.mock-idp.test/device` because the device flow module requires an
HTTPS verification URI (TM-35) even when `allowInsecureHttp` lets the mock's
HTTP token/device endpoints through. Override it with `device.verificationUri`
if needed; the URL is only displayed and opened by the caller, never fetched by
the mock.

## Configuration knobs

`createServer(options)` accepts the same options as the environment variables
below. The returned server carries the live merged config as `server.config`,
so tests can mutate it between requests.

| `createServer` option | Env var | Default | Meaning |
| --- | --- | --- | --- |
| `clientId` | `MOCK_IDP_CLIENT_ID` | `mock-client` | Only accepted `client_id`. |
| `audience` | `MOCK_IDP_AUDIENCE` | `api://netbird` | `aud` claim of both access and ID tokens. Set it to the client ID (or set the flow `audience` to empty with matching client ID) to test client-ID audience checks. |
| `sub` | `MOCK_IDP_SUB` | `user-1` | `sub` claim. |
| `email` | `MOCK_IDP_EMAIL` | `user@example.test` | `email` claim (display name). |
| `name` | `MOCK_IDP_NAME` | `Mock User` | `name` claim. |
| `nonce` | `MOCK_IDP_NONCE` | unset | Overrides the nonce echoed in the ID token; use a wrong value to simulate `nonce_mismatch`. When unset, the authorize request's `nonce` is echoed. |
| `exp` | `MOCK_IDP_EXP` | unset | Absolute `exp` claim (epoch seconds). Set to a past time to simulate an expired token; when unset, `now + tokenTtlSeconds`. |
| `tokenTtlSeconds` | `MOCK_IDP_TOKEN_TTL` | `3600` | `expires_in` response value and default token lifetime. |
| `codeTtlSeconds` | `MOCK_IDP_CODE_TTL` | `60` | Authorization code lifetime; a negative value simulates an expired code. |
| `refreshTokenTtlSeconds` | - | `2592000` | Refresh token lifetime. |
| `issueRefreshToken` | - | `true` | Set `false` to omit `refresh_token` from token responses. |
| `signingKey` | - | fixed test string | HS256 key for test JWTs. |
| `authorizeError` | `MOCK_IDP_AUTHORIZE_ERROR` | unset | Always simulate this authorize error redirect. |
| `authorizeErrorDescription` | `MOCK_IDP_AUTHORIZE_ERROR_DESCRIPTION` | unset | Description for the server-default authorize error. |
| `allowedRedirectUris` | `MOCK_IDP_ALLOWED_REDIRECT_URIS` (comma-separated) | unset (any http/https) | Exact redirect URI allowlist; others get HTTP 400. |
| `device.mode` | `MOCK_IDP_DEVICE_MODE` | `approve` | Device polling outcome: `approve`, `pending` (`authorization_pending`), `slow_down`, `denied` (`access_denied`), `expired` (`expired_token`). |
| `device.sequence` | `MOCK_IDP_DEVICE_SEQUENCE` (comma-separated) | unset | Per-poll outcome list, e.g. `pending,slow_down,approve`; the last entry repeats. Overrides `device.mode` until exhausted. |
| `device.interval` | `MOCK_IDP_DEVICE_INTERVAL` | `5` | `interval` returned by `/devicecode` (seconds; tests may use a fraction such as `0.05`). |
| `device.expiresIn` | `MOCK_IDP_DEVICE_EXPIRES_IN` | `900` | `expires_in` returned by `/devicecode` (seconds). |
| `device.userCode` | `MOCK_IDP_USER_CODE` | `ABCD-EFGH` | `user_code` returned by `/devicecode`. |
| `device.verificationUri` | `MOCK_IDP_VERIFICATION_URI` | `https://login.mock-idp.test/device` | `verification_uri` returned by `/devicecode`. |
| `device.verificationUriComplete` | - | `${verificationUri}?user_code=...` | Override `verification_uri_complete`. |
| `device.errorDescription` | - | generic text | Description on simulated `access_denied` / `expired_token`. |

Also supports `MOCK_IDP_HOST` (default `127.0.0.1`) and `MOCK_IDP_PORT`
(default `8180`; `0` picks an ephemeral port).

## Point the extension at it (dev build)

Use the mock values for an SSO flow config:

- `kind`: `pkce`
- `clientID`: `mock-client`
- `audience`: `api://netbird`
- `scope`: `openid profile email offline_access`
- `authorizationEndpoint`: `http://127.0.0.1:8180/authorize`
- `tokenEndpoint`: `http://127.0.0.1:8180/token`
- `useIDToken`: `false` (or `true` to exercise the nonce and ID-token path)

Or `kind: "device"` with `deviceAuthEndpoint` set to
`http://127.0.0.1:8180/devicecode` and the same `clientID`, `audience`, `scope`,
and `tokenEndpoint`. Use a dev build (`npm run dev` or `npm run build:ext -- --dev`)
so `allowInsecureHttp` / `__DEV__` accepts the `http://127.0.0.1` endpoints.
The redirect URI can be any HTTPS placeholder when testing PKCE, for example
`https://<extension-id>.chromiumapp.org/`; the mock accepts any valid http/https
redirect URI unless `allowedRedirectUris` is set.

## Test

```powershell
node --test client/browser-extension/fixture/mock-idp/test.mjs
```

The suite covers each endpoint and simulation over HTTP, including client
secret rejection and a raw `fetch` refresh-token round trip, then runs the real
`src/shared/oauth/pkce.ts` and `src/shared/oauth/device.ts` modules against the
server with `allowInsecureHttp: true`.
