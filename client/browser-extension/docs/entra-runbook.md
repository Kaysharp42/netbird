# Microsoft Entra ID manual verification runbook (T1.10)

Manual acceptance steps for the NetBird Edge extension against a real NetBird
management server (`https://netbird.<company>.com`) and Microsoft Entra ID.
This file uses placeholders only. Never commit the real company domain, tenant
ID, client ID, extension ID, user email, tokens, or screenshots containing
them. Record results in the table at the end as **Pass** or **Fail** only.

Placeholders:

- `https://netbird.<company>.com`: NetBird management URL (the value passed to
  `netbird up --management-url`).
- `<extension-id>`: Edge extension ID of the loaded build.
- `<tenant>`: Entra tenant ID or verified domain name used in the endpoint path.
- `<client-id>`: Application (client) ID of the existing NetBird app
  registration returned by management as the SSO client ID.

## 1. Prerequisites

1. A disposable Edge profile with no NetBird desktop agent installed.
2. Build the extension from the repository checkout (production build, not
   the watch/dev build, so plain `http` endpoints are rejected and the manifest
   has no dev-only `http://*/*` permission):

   ```powershell
   npm ci
   npm run build
   ```

   Use a local path or mapped drive, not a UNC share, for `npm` on Windows.
3. Load `dist/` unpacked in `edge://extensions` with Developer mode on. Record
   the extension ID as `<extension-id>`.
   - Unpacked builds keep the same ID only when `manifest.json` carries a fixed
     `key` (threat-model TM-49); a store build uses the published ID.
     Every machine/profile used for the PKCE check must have the same ID that
     is registered in Entra.
   - Confirm the extension's redirect URI is exactly
     `https://<extension-id>.chromiumapp.org/`
     (`chrome.identity.getRedirectURL()`). The extension shows the same URI in
     its redirect-URI error hint.
4. Access to the NetBird management server, its SSO/provider configuration,
   and the Entra admin center (Application Administrator for the app
   registration; Conditional Access/MFA policy test account as needed).
5. A test Microsoft account in the tenant, and a second account for the
   account-switch check.

## 2. Admin options in Entra and NetBird

The extension is a public client. NetBird management must return a provider
config with **no client secret**; the extension rejects a secret-bearing
config (`client_secret`). Do one of the two options below (both can be left
configured; the extension asks management for PKCE first and falls back to
device flow, with a "Use device code instead" button to force device flow).

### Option A: Device authorization flow (no redirect URI change)

1. In Entra admin center > **App registrations** > the NetBird client app >
   **Authentication** > **Settings**, set **Allow public client flows** to
   **Yes** and save. Microsoft Learn lists device code flow as requiring this
   public-client setting:
   <https://learn.microsoft.com/entra/identity-platform/msal-client-applications>.
   (This toggle is not listed as required for authorization-code + PKCE native
   redirect URIs; for the PKCE-only path confirm whether your tenant requires
   it rather than assuming.)
2. Confirm the app registration has no client secret used by the extension;
   the extension is a public client and sends no secret.
3. In NetBird management, configure/keep the device authorization flow with:
   - device authorization endpoint:
     `https://login.microsoftonline.com/<tenant>/oauth2/v2.0/devicecode`
   - token endpoint:
     `https://login.microsoftonline.com/<tenant>/oauth2/v2.0/token`
   - the NetBird client ID (`<client-id>`), audience, and scope that match the
     NetBird API/account configuration.
4. Notes and caveats to verify during the test:
   - Entra's device authorization response does **not** include
     `verification_uri_complete` (per Microsoft Learn
     <https://learn.microsoft.com/entra/identity-platform/v2-oauth2-device-code>),
     so the extension opens `verification_uri` and displays `user_code`
     separately. That is expected.
   - Entra's documented device-flow denial error is `authorization_declined`;
     the extension maps both that and RFC 8628 `access_denied` to its
     `access_denied` error code. If a test user denies the device sign-in,
     expect the dedicated denied message ("Sign-in was denied: ..." with
     Entra's description, or "the sign-in request was denied" if none was
     returned), not a generic `idp_error`.
   - The extension polls the token endpoint from an extension page. The CORS /
     Origin discussion under Option B also applies to the device endpoint and
     token polling; if polling is blocked by a token-endpoint Origin check,
     record the exact Entra error (see error table) rather than retrying in a
     loop.

### Option B: PKCE authorization code flow

1. Note on extension ID before registering the redirect URI: the manifest has
   no fixed `key` yet, so an unpacked build's ID is derived from its loaded
   path and changes if the path changes. Load the unpacked build from one
   fixed path first, read the extension ID from `edge://extensions`, and
   register that exact `<extension-id>` redirect URI. Keep loading the build
   from that same path for the PKCE checks.
2. In Entra admin center > **App registrations** > the NetBird client app >
   **Authentication** > **Add a platform** (or the platform already used),
   add redirect URI:

   `https://<extension-id>.chromiumapp.org/`

   It must match exactly (case and trailing slash). Only the URI for the
   current `<extension-id>` should be registered; remove stale unpacked IDs.
3. Platform type: Microsoft Learn does not name `chromiumapp.org` or browser
   extensions in its platform guidance. Two choices are plausible, and this
   needs an empirical check:
   - **Mobile and desktop applications** with a custom redirect URI. Microsoft
     Learn describes this platform for desktop/mobile apps not using MSAL or a
     broker and supports custom redirect URIs; this matches
     `chrome.identity.launchWebAuthFlow` and a public client using PKCE. Start
     with this platform (B1).
   - **Single-page application (SPA)**. Microsoft Learn says the SPA redirect
     type turns on auth code flow with PKCE and CORS for cross-origin token
     redemption, and requires an `Origin` header; apps can't use a `spa`
     redirect URI with non-SPA flows. Try this only if B1 fails the token
     exchange with a CORS/Origin error (B2). A given redirect URI can only
     have one type, so remove the Mobile/desktop entry before adding it as SPA
     (or set `replyUrlsWithType` in the app manifest).
4. CORS implication for the token endpoint (important for B1/B2):
   - The extension exchanges the code at
     `https://login.microsoftonline.com/<tenant>/oauth2/v2.0/token` using
     `fetch` from an extension page, with `Content-Type:
     application/x-www-form-urlencoded`, `credentials: "omit"`, and
     `redirect: "error"`.
   - Chromium extensions with host permission for the IdP origin are not
     blocked by browser CORS in the same way as a web page, but Chromium
     commonly sends `Origin: chrome-extension://<extension-id>` on a
     cross-origin POST (community reports; not official documentation).
   - Entra's SPA platform expects an `Origin` header matching a registered
     SPA redirect URI and enables token-endpoint CORS; Mobile/desktop redirect
     types do not. Community reports describe `AADSTS9002326` (Origin present
     with a non-SPA redirect type, reported for single-tenant apps) and
     `AADSTS9002327` (SPA redirect type used without/with a mismatched Origin).
     Official Microsoft docs do not state whether a `chrome-extension://`
     Origin is accepted; verify in the test and record the exact error.
   - Refresh-token lifetime also differs by platform: Microsoft Learn states
     refresh tokens for SPA redirect URIs expire after 24 hours (interactive
     re-authentication, often silent in a top-level frame, required daily),
     while native/public-client refresh tokens are long-lived. Record which
     platform and lifetime you observe.
5. Keep the NetBird PKCE flow configured in management with:
   - authorization endpoint:
     `https://login.microsoftonline.com/<tenant>/oauth2/v2.0/authorize`
   - token endpoint:
     `https://login.microsoftonline.com/<tenant>/oauth2/v2.0/token`
   - the same public client ID (`<client-id>`), audience/scope, and
     `useIDToken`/`audience` settings that NetBird desktop uses.
   - The app registration must not carry a client secret for this client, and
     the management PKCE config must not return one. The extension's
     `client_secret` error means management returned a secret-bearing config.
   - The extension uses `chrome.identity.getRedirectURL()` regardless of the
     desktop redirect URLs in the management PKCE config; the Entra app
     registration is what has to allow the `chromiumapp.org` URI.
6. If B1 and B2 both fail token redemption with Entra Origin errors, record the
   exact Entra error/trace ID privately and use Option A device flow for M1
   verification. Do not work around it by adding a client secret or putting a
   secret in the extension.

## 3. Setup and sign-in walkthrough

For each step below, record Pass/Fail and only non-sensitive notes.

### 3.1 Load unpacked build and configure management URL

1. Open `edge://extensions`, confirm the unpacked extension is loaded and
   enabled, and open its options page.
2. Enter management URL `https://netbird.<company>.com` and a recognizable
   device name (for example `NetBird Edge Extension <test-profile>`), then
   **Save**.
3. Accept the browser permission prompt for the management origin. Expect the
   options page to show **Saved** and browser access granted.
4. Open the portal tab. Expect the configuration note to show the management
   URL and device name, and the runtime to become ready. No sign-in has
   happened yet.

Negative check (optional): entering a non-https management URL in the release
build must be rejected.

### 3.2 PKCE sign-in

1. In the portal sign-in panel click **Sign in** (not "Use device code
   instead").
2. If the portal asks for host access to the identity provider, review the
   listed host(s) and click **Allow access and continue** from the user
   gesture.
3. The Entra sign-in window opens (extension's `launchWebAuthFlow`). Sign in
   with the test account. Complete any MFA/password prompt.
   - If Entra shows `AADSTS50011` (reply URL mismatch), the redirect URI is not
     registered or does not match `<extension-id>` exactly.
   - If the window closes and the portal shows a redirect hint with
     `https://<extension-id>.chromiumapp.org/`, the IdP rejected or did not
     return to the redirect URI.
4. After approval the window closes and the portal should show **Connected.
   Signed in as <test email>** (or **Connected.**), with client Status
   showing management/signal connected.
5. In the NetBird dashboard, confirm a peer with the chosen device name appears
   and is connected. Record Pass/Fail.

### 3.3 Device code sign-in

1. Sign out first (or use a fresh profile/reset device; see 3.8-3.9 depending
   on what the build offers) so the device flow is exercised from a clean
   sign-in.
2. Click **Use device code instead**.
3. Expect the portal to show a device code and an opened Entra verification
   tab (`https://microsoft.com/devicelogin` or the URL management returns) and
   to poll in the background. Copy/enter the code in the Entra page.
4. Sign in with the test account, satisfy MFA/policy, and approve.
5. Expect the portal to poll until approval and show **Connected**, and the
   peer to appear in the dashboard (same peer if the same user/identity was
   kept; a new peer if identity was reset). No redirect URI is used in this
   flow.
6. Optional negative checks: click **Cancel** while waiting for approval
   (polling stops, no peer created); leave a code unused past its lifetime
   (Entra `expired_token`; extension shows a sign-in failure).

### 3.4 MFA prompt

1. With an account or policy that requires MFA, start both a PKCE sign-in and
   a device code sign-in.
2. Expect the Microsoft sign-in/MFA challenge to appear normally in the PKCE
   window and in the device verification tab.
3. Complete MFA: both flows reach Connected and the peer appears.
4. Cancel or fail MFA: sign-in fails with a safe error (no token, no peer); the
   portal offers **Try again** / device code.

### 3.5 Conditional Access block

1. Using an admin test policy or blocked test account, apply a Conditional
   Access policy that blocks or denies the NetBird app/public client (or
   requires a condition the test cannot satisfy).
2. Run both PKCE and device sign-in.
3. Expect Entra to reject the sign-in or token request with an
   `AADSTS...` description; the extension should show **Sign-in failed: ...**
   with no client start and no peer in the dashboard. If the error occurs at
   token exchange instead of the browser window, record it under
   `token_exchange_failed` / `idp_error` in the results.
4. Record Pass/Fail and note that Conditional Access is evaluated by Entra;
   policy changes are admin-side, not extension code. (If a policy blocks
   device code specifically, the device flow may fail while PKCE works, or
   vice versa.)

### 3.6 Wrong account / account switch

1. Sign in as user A. Confirm the portal shows user A and the dashboard peer P1
   belongs to the profile's identity.
2. Sign out. Attempt to sign in as a different user B (use Entra account
   picker/another account or a different credentials prompt; if the build
   offers login-hint/force prompt, verify it re-prompts instead of silently
   reusing A).
3. Expect the extension to compare the new token's `sub` with the stored
   identity owner (not by email alone). On mismatch it wipes the old identity
   before starting the client and shows a notice that the saved device
   identity belonged to a different user / a new device will be registered.
   The dashboard should show a new peer P2 for user B; P1 must not be
   authenticated/used by B.
4. Also verify trying an account not in the tenant or a cancelled account
   picker: sign-in fails safely, no identity/token is stored, no peer starts.
5. Record Pass/Fail. Remove test peers from the dashboard afterwards if they
   were created only for this check.

### 3.7 Session extension

1. While connected, determine the peer's SSO session deadline (admin account
   peer login expiration; for a practical check set a short expiration on the
   test account, or wait for the configured deadline). Note the start time.
   Within 10 minutes of the deadline the portal shows a **Session expires in N
   min** countdown and, when signed in with PKCE/device and a refresh token
   was issued, silently refreshes and calls management `extendAuthSession` so
   the peer stays connected. Verify the countdown resets/the same peer remains
   in the dashboard and the tunnel stays usable.
2. Without a stored refresh grant (for example after **Reconnect**, or if the
   IdP did not issue one), the countdown appears without a silent refresh and
   the portal offers **Sign in to extend**. Complete the interactive sign-in
   (PKCE or device code) and confirm it extends in place without a second peer
   or a client restart.
3. Test **Stay signed in on this device** (checkbox in the portal): with it
   enabled the refresh grant is saved in `chrome.storage.local` so it survives
   an Edge restart; with it disabled the grant lives in session storage only
   and is gone after the browser restarts. Losing the grant only loses silent
   refresh: the saved device identity remains, so after an Edge restart the
   user can still click **Reconnect** with that identity while the peer
   session is valid, and a later session extension needs interactive sign-in
   (**Sign in to extend**). The JWT itself is never persisted; only the
   refresh-token/session record allowed by the threat model is present
   (inspect via Edge DevTools > Application > Extension Storage; do not copy
   values out).
4. To test the unrecoverable path, revoke the user's sessions/consent for the
   app in Entra (or let a SPA refresh token age out; SPA refresh tokens expire
   after 24 hours per Microsoft Learn) and let the session expire. Expect the
   extension to clear the grant, show **Your session expired. Sign in again to
   reconnect this device.**, require sign-in again, and then reconnect the
   same peer for the same user (same identity). If the account changed during
   the refresh, expect the identity to be wiped and a notice to sign in again
   to register the device.
5. Record Pass/Fail and note the build commit and whether Entra issued a
   refresh token for the requested scope (`offline_access` consent is needed).

### 3.8 Sign out (keep device identity)

1. While connected, click **Sign out** in the portal.
2. Expect the NetBird client to stop/disconnect (status no longer connected),
   the extension to clear stored session tokens and return to the
   sign-in/reconnect state, and no refresh token or JWT to remain in
   `chrome.storage.local` or `chrome.storage.session` (inspect via Edge
   DevTools > Application > Extension Storage; do not copy values out).
3. The saved device identity (`peerIdentity`) is kept, so the portal offers
   **Reconnect**. Clicking Reconnect starts the peer with the saved identity
   and no JWT when management's session is still valid; if management requires
   login, the portal falls back to sign-in and keeps the identity for the same
   user.
4. Confirm the portal no longer fetches through the tunnel while signed out.
   Record Pass/Fail.

### 3.9 Sign out and forget device / reset

1. While connected (or from the signed-out state where the button is shown),
   click **Sign out and forget this device**. Alternatively, change the
   management URL in options and confirm the **Change management URL?** reset
   dialog ("Reset and save").
2. Expect the client to stop, `peerIdentity` and token storage to be removed
   from both local and session storage, and the previous management/relay/IdP
   host permissions to be revoked per the reset helper (check
   `edge://extensions` permissions if the UI does not show it). Reconnect must
   no longer be offered.
3. Sign in again as the same user. Expect a **new peer** (fresh keys/public
   key) under the device name; the old peer is no longer used. Remove the old
   peer in the NetBird dashboard if appropriate.
4. Verify that changing the management URL to another server (for example a
   local test server) triggers the same wipe and does not reuse the peer
   identity across servers. Record Pass/Fail. If the portal reports
   "Sign-out cleanup failed", retry forgetting the device and check extension
   permissions.

### 3.10 Reload keeps the same peer

Run this check twice: once with **Stay signed in on this device** checked, and
once unchecked (sign out/forget and sign in fresh for each variant).

1. Sign in and connect. In the NetBird dashboard, note the peer shown under the
   device name and its public key so you can compare them before and after
   (do not commit the public key or copy peers).
2. Reload the portal tab (reload the page or close and reopen the portal).
   Reconnect if the portal asks. Confirm the dashboard still shows the same
   peer and public key, with no new peer created.
3. Fully quit Edge (close all windows for the profile, wait for the process to
   exit), then reopen Edge and the portal.
   - With **Stay signed in** on, the portal has the saved refresh grant and can
     reconnect/extend as configured.
   - With **Stay signed in** off, the refresh grant is not restored, but the
     saved device identity is; the portal offers **Reconnect**.
4. Click **Reconnect** (and finish sign-in with the same user only if
   management reports the peer session is no longer valid). Confirm the
   dashboard still shows the same peer name and public key, with no new peer
   created.
5. Record Pass/Fail for each variant in the results table. A new peer here
   means the saved identity was not reused (for example the profile was
   cleared, the management URL changed, or the sign-in used a different
   account).

## 4. Extension error code table

Codes come from `src/shared/oauth/token.ts` (`OAuthError.code`) and
`src/shared/netbird-types.ts` (`SSOErrorCode` from `getSSOFlow`), plus client
start errors. Use this table to map what the portal shows to the likely cause.

| Code | Source | Likely cause | Fix / next step |
| --- | --- | --- | --- |
| `client_secret` | `getSSOFlow` | Management PKCE/device config carries a client secret; extension is a public client. | Admin removes the secret from the NetBird PKCE/device provider config and uses a public client app registration; do not add a secret to the extension. |
| `not_configured` | `getSSOFlow` | Management has neither PKCE nor device SSO flow configured (or returns NotFound/Unimplemented for both). | Configure PKCE or device flow in NetBird management (Section 2); verify the management URL points at the right server/account. |
| `invalid_config` (SSO) | `getSSOFlow` | Provider config missing required fields or uses non-https endpoints; or extension received an unreadable config. | Admin checks endpoints are `https://` (release build rejects `http`), client ID/scope are populated, and management matches the extension's expected flow config. |
| `unreachable` | `getSSOFlow` | Extension cannot reach management (wrong URL, TLS/DNS/network, missing host permission, proxy). | Check management URL in settings, accept the browser permission prompt for its origin, verify the host is reachable from this Edge profile. |
| `management_error` | `getSSOFlow` | Management returned a gRPC/server error while fetching SSO config. | Check management logs/health and account SSO settings; retry after verifying the server version supports the SSO exports. |
| `invalid_argument` | `getSSOFlow` | Request rejected before sending (for example missing/empty management URL or bad identity). | Check the URL in settings; reset device identity if corrupt; reload the extension. |
| `invalid_config` (OAuth) | PKCE/device | Flow kind wrong, empty client ID/scope, or token checks have neither audience nor client ID. | Admin fixes the provider config; confirm NetBird management returns the correct fields for the selected flow. |
| `invalid_endpoint` | PKCE/device | Authorize, token, device, verification URI, or redirect URI is not `https` (or `http` in dev), has credentials/fragment, or is malformed. | Admin changes endpoints to clean `https://` URLs. Release build must never use `http`. Check Entra endpoint path (`/<tenant>/oauth2/v2.0/...`). |
| `cancelled` | PKCE | User closed/cancelled the sign-in window, or Entra reported a redirect address problem that surfaced as cancellation. | Retry. If it mentions a redirect address problem, check the registered `https://<extension-id>.chromiumapp.org/` URI, or use device code. |
| `auth_flow_failed` | PKCE | Sign-in window returned no result, malformed redirect/duplicate parameters, or launch failed (for example page failed to load). | Retry; check IdP endpoint reachability and redirect URI registration; use device code if PKCE launch keeps failing. |
| `redirect_mismatch` | PKCE | Returned URL's origin/path is not exactly `https://<extension-id>.chromiumapp.org/`; or wrong/invalid redirect URI returned. | Verify `<extension-id>` matches `chrome.identity.getRedirectURL()` and the Entra app registration; check for stale unpacked extension IDs or proxy/redirect interference. |
| `state_mismatch` | PKCE | `state` missing, duplicated, or different from the one sent (login CSRF, stale window, multi-tab interference, tampered redirect). | Retry one sign-in at a time; ensure only one portal tab/sign-in is active; investigate if it repeats. |
| `missing_code` | PKCE | Redirect returned without `code` (for example wrong response_mode/platform response). | Check authorize response configuration and retry; compare with Entra error returned. |
| `idp_error` | PKCE/device | IdP returned an OAuth error (e.g. `access_denied`, `login_required`, `interaction_required`, `consent_required`, `invalid_client`, `invalid_scope`, `AADSTS...`). | Read the safe error text/`AADSTS` code in private notes: consent usually needs admin/user consent; `invalid_client`/`AADSTS7000218` checks public client setting; `AADSTS50011` checks redirect URI; policy blocks are admin-side. |
| `network_error` | PKCE/device | Token/device endpoint fetch failed (DNS/TLS/network/proxy, host permission missing, CORS/Origin blocked before a response). | Check connectivity, grant permission for the IdP origin, and record any CORS/AADSTS error. If Entra Origin mismatch, try the other PKCE platform type (Section 2 Option B) or use device flow. |
| `token_exchange_failed` | PKCE/device | Token endpoint returned HTTP error/unreadable non-JSON, e.g. `invalid_grant` (bad/expired code, PKCE verifier mismatch, redirect mismatch), `invalid_client`, `AADSTS9002326`, `AADSTS9002327`, `AADSTS7000218`, or a 5xx proxy page. | Re-run a fresh flow; verify client ID, redirect URI, PKCE S256, public client/no secret, app platform type and Origin handling. For Entra Origin errors see Option B caveat. Check admin consent and that the token endpoint is not misconfigured. |
| `invalid_token` | PKCE/device | Token missing (`useIDToken` expects `id_token` but none returned, or access token missing), not a well-formed JWT, no `sub`, or malformed/missing `exp`. | Check NetBird management `useIDToken`/scope (`openid` needed for ID token) and that Entra returns tokens for the requested audience/resource; verify management is using the expected app/API. |
| `audience_mismatch` | PKCE/device | Token `aud` does not contain NetBird `audience`, or `client_id` when audience is empty. | Align NetBird `audience` with the Entra API scope/app ID URI (or use an ID-token flow with empty audience where client ID is `aud`); check `useIDToken` matches the token whose audience is configured. |
| `token_expired` | PKCE/device | Token `exp` is in the past (clock skew > 60 s or already-expired token). | Check device clock/time sync; retry; inspect IdP token lifetime policy. |
| `nonce_mismatch` | PKCE (ID token) | ID token `nonce` claim does not match the nonce sent for this sign-in (stale/mixed response or mock/config mismatch). | Retry one sign-in at a time; verify IdP honors `nonce` on ID tokens; check management `useIDToken` config. |
| `access_denied` | Device | User or admin denied consent/sign-in: RFC 8628 `access_denied` (mock uses this) or Entra's `authorization_declined`; both map to `access_denied` and the dedicated "Sign-in was denied: ..." / "the sign-in request was denied" message. | User retries and approves; admin grants consent if policy requires it. |
| `expired_token` | Device | Device code expired before approval (Entra default 15 minutes) or local `expires_in` elapsed. | Restart device code sign-in and complete promptly; check IdP policy/lifetime. |
| `timeout` | PKCE / client | Sign-in window or management/client start exceeded its timeout (PKCE default 300 s). | Retry; check connectivity to management/IdP; if it repeats, record whether the window or client start timed out. |
| `aborted` | PKCE/device | User clicked Cancel or the portal/sign-in was torn down. | Expected when cancelled; retry if unintended. |
| `start_failed` / `timeout` | Portal client start | Client could not connect/start (management unreachable, JWT/identity rejected, peer not registered or session expired). | Check management/signal/relay reachability and permissions; if "login required"/"no sso information"/"not registered", sign in again with SSO. |
| "Access was not granted" | Portal permission | User denied the browser host-permission prompt for management/IdP origin. | Retry and allow access; grant management permission in options/extension settings. |
| "Portal already open in another tab" | Portal lock | One portal tab per profile; another tab holds the Web Lock. | Close the other portal tab and reload. |

If an Entra fact above does not match what the tenant shows (platform tile,
error code, CORS/Origin behavior, refresh-token lifetime), record the exact
observed behavior and Entra error privately and treat it as an observation for
T1.11; do not guess the fix in this file.

## 5. Results (pass/fail only)

Fill in one row per check. Do not include real domains, tenant/app/extension
IDs, emails, tokens, or error trace IDs. Record the build commit separately
from private notes if needed.

| Check | Scenario | Expected | Result (Pass/Fail) |
| --- | --- | --- | --- |
| 1 | Setup: save management URL, permission grant, portal ready | Saved; permission granted; runtime ready | |
| 2 | PKCE sign-in (platform type: Mobile/desktop / SPA) | Connected; peer in dashboard | |
| 3 | PKCE token exchange with Entra Origin behavior | Token exchange succeeds or exact Entra error recorded | |
| 4 | Device code sign-in | Code shown; verification tab opens; connects after approval | |
| 5 | Device code cancel/expiry (optional) | Polling stops; safe error; no peer | |
| 6 | MFA prompt (PKCE and device) | MFA challenge completes; connects; cancel fails safely | |
| 7 | Conditional Access block | Sign-in fails safely; no client/peer | |
| 8 | Wrong account / account switch | Identity replaced; new peer; old peer not reused | |
| 9 | Session extension / reconnect at expiry | Tunnel extends or re-prompts; same peer | |
| 10 | Reload portal tab, then restart Edge; Stay signed in ON; Reconnect | Same peer/public key; no new peer | |
| 11 | Reload portal tab, then restart Edge; Stay signed in OFF; Reconnect | Same peer/public key; no new peer; silent refresh unavailable | |
| 12 | Sign out | Client stops; tokens cleared; no tunnel fetch | |
| 13 | Forget device / reset | Identity wiped; next sign-in new peer; permissions cleaned | |
| 14 | Error mapping observed (codes seen) | Listed codes map to table causes/fixes | |
