# Peer identity and auth credential in `client/embed` (T1.1)

Status: design for review. No code changed. Implements PLAN.md "Go changes" item 1
and gives the inputs T1.2 to T1.4 need.

## 1. Credential and identity are different things

- **Auth credential**: proves that the caller may enroll or re-authenticate a peer.
  A setup key or an SSO JWT. Used once per login, and only when management
  asks for it.
- **Peer identity**: the key material that *is* the peer. The config holds three
  keys (`client/internal/profilemanager/config.go:128,178,182`), all minted
  together by `EnsureIdentity` (`config.go:495`):
  - `PrivateKey`: the WireGuard key. Management looks the peer up by its public
    key (`management/server/peer.go:1374`).
  - `AuthKey`: an Ed25519 seed, sent at login as the Signal/Relay proof key
    (`config.go:542`).
  - `SSHKey`: an Ed25519 PEM. Its public half is sent with every login
    (`client/internal/auth/auth.go:210,331`).

`auth.Login` already treats the two separately (`auth.go:209-245`). It first
logs in with the identity alone (`doMgmLogin`). Only on `PermissionDenied`
("not registered" or "login expired") does it call `registerPeer` with the setup
key or JWT. So a registered peer whose session is still valid needs **no**
credential at all.

`embed.Options.PrivateKey` (`client/embed/embed.go:69`) is documented as "direct
private key authentication", but it is really an identity. The proxy uses it
for a peer that `CreateProxyPeer` created beforehand
(`proxy/internal/roundtrip/netbird.go:387-393`), and then logs in with no
credential. `validateCredentials` (`embed.go:146-166`) counts it as a third
exclusive credential, which is why JWT + persisted key is rejected today.

Why reusing `PrivateKey` alone is not enough:

- `New` always provisions a fresh in-memory config (`embed.go:234` →
  `CreateInMemoryConfig`, `config.go:1543`), so the SSH key is new on every
  start. When `PrivateKey` is set, `New` also wipes and regenerates `AuthKey`
  (`embed.go:244-251`).
- At login, management saves any SSH key change and bumps the network serial,
  which pushes an update to every peer in the account. It also replaces the auth
  public key (`peer.go:1395-1415`) and logs that at info (`peer.go:1455`). With
  per-start keys, each extension restart churns the whole account and rotates
  the Signal/Relay proof key.
- Changing `PrivateKey` into a composable identity in place would quietly change
  what the proxy and other callers get. A new field leaves them exactly as
  they are.

Decision: add a new `Identity` that carries all three keys. Leave `PrivateKey`
unchanged.

## 2. `client/embed` API

```go
// Identity is the key material that makes a peer the same peer across starts.
// Fields use the encodings profilemanager.Config persists.
type Identity struct {
	// WireGuardKey is the base64 WireGuard private key (wgtypes.Key.String()).
	WireGuardKey string
	// AuthKey is the base64 32-byte Ed25519 seed for Signal and Relay proofs.
	AuthKey string
	// SSHKey is the PEM-encoded private SSH key.
	SSHKey string
}

// GenerateIdentity returns a new identity, using the same generators as EnsureIdentity.
func GenerateIdentity() (Identity, error)

// Validate reports whether all three keys are present and parse.
func (i Identity) Validate() error

// PublicKey returns the WireGuard public key, the peer's ID in management.
func (i Identity) PublicKey() (string, error)

type Options struct {
	// ...existing fields unchanged...

	// Identity, when set, is used as the peer's keys instead of generating new
	// ones. It may be combined with SetupKey or JWTToken, or used alone to log
	// in a peer that is already registered. Mutually exclusive with PrivateKey
	// and ConfigPath.
	Identity *Identity
}

// Identity returns the keys this client logs in with, so a caller without
// persistent config can store them and pass them back on the next New.
func (c *Client) Identity() (Identity, error)
```

The string fields are on purpose. `Identity` is a persistence envelope that
mirrors `Config.PrivateKey/AuthKey/SSHKey`, and naming the fields prevents
positional swaps. `Validate` parses each one into its real type
(`wgtypes.ParseKey`, `Config.AuthSigningKey`, `ssh.GeneratePublicKey`).

Changes to `New` / `validateCredentials`:

1. New rules:
   - At most one of `SetupKey` and `JWTToken`.
   - `PrivateKey` and `Identity` are mutually exclusive.
   - At least one of the four must be set.
   - `PrivateKey` combined with `SetupKey` or `JWTToken` is still rejected,
     exactly as today, so no current caller sees a difference.
2. `Identity` together with `ConfigPath` is an error, because two sources of
   identity would be ambiguous. Validate this **before** `UpdateOrCreateConfig`,
   so a rejected call never writes a file.
3. `opts.Identity.Validate()` runs at the top of `New`, before any setenv or
   config work. A missing or bad key is an error. Never generate a replacement
   for a partial identity: that would silently register a different peer.
4. After `CreateInMemoryConfig`, set all three fields together, then run
   `config.EnsureIdentity()` and require `generated == false`, as a sanity
   check. The config is built in a local and handed to the `Client` only at the
   end, as `New` already does (`embed.go:269`).
5. `(*Client).Identity()` copies the three fields out of `c.config` under `c.mu`
   (same pattern as `GetConfig`, `embed.go:384`). It works right after `New`, so
   a caller that supplied no identity can export the one Go generated.

Unchanged: no `Identity` means the same code path and the same fresh keys as
today. The `PrivateKey` path is untouched, including its `AuthKey` reset.

Later exports (T1.3/T1.4), signatures only:

```go
// SSOFlow is the provider config a public client needs. It never carries a client secret.
type SSOFlow struct {
	Kind                  SSOFlowKind // "pkce" | "device"
	ClientID, Audience, Scope string
	AuthorizationEndpoint, DeviceAuthEndpoint, TokenEndpoint string
	RedirectURLs          []string
	UseIDToken, DisablePromptLogin bool
	LoginFlag             uint32
}
type SSOFlowKind string

// ErrClientSecretNotSupported is returned when management's flow config has a client secret.
var ErrClientSecretNotSupported = errors.New("sso flow requires a client secret, unsupported for public clients")

// GetSSOFlow asks management for the PKCE flow, falling back to the device flow on
// NotFound/Unimplemented, like auth.GetOAuthFlow. A nil identity uses a throwaway key.
func GetSSOFlow(ctx context.Context, managementURL string, id *Identity, forceDevice, sessionExtend bool) (SSOFlow, error)

// ExtendAuthSession forwards a fresh JWT to Engine.ExtendAuthSession and returns the new deadline.
func (c *Client) ExtendAuthSession(ctx context.Context, jwtToken string) (time.Time, error)
```

`GetSSOFlow` must not reuse `auth.getPKCEFlow` as-is. That function copies
`ClientSecret` (`auth.go:263,302`). The Go side should check the raw proto and
return `ErrClientSecretNotSupported` when the secret is non-empty. Management
does not look up the peer for these RPCs (`management/internals/shared/grpc/server.go:1143-1180`),
and the WireGuard key only encrypts the exchange (`shared/management/client/grpc.go:776-785`).
So the identity is optional, and a throwaway key avoids handing the persisted
key to one more call.

## 3. JS surface (`client/wasm/cmd/main.go`)

Identity on the JS side is a plain object. The extension stores it as is:

```ts
interface NetBirdIdentity {
  version: 1;
  wireguardKey: string;   // base64, 44 chars
  authKey: string;        // base64, 32-byte seed
  sshKey: string;         // PEM
}
```

- **Generate**: a new global, `netbirdGenerateIdentity(): Promise<NetBirdIdentity>`,
  backed by `embed.GenerateIdentity`. The extension needs an identity before
  SSO, and should not have to implement curve25519, Ed25519 and PEM in JS.
- **Import**: `new NetBirdClient({ ..., identity })`. `parseClientOptions`
  (`main.go:61`) reads `identity` only when it is a non-null object. It requires
  `version === 1` and all three fields to be strings, and rejects anything else
  with a message that names the field, never the value. Go's `Validate` then
  checks the keys themselves. The existing `privateKey` option stays as it is.
- **Export**: `client.identity(): NetBirdIdentity`, added in `createClientObject`
  (`main.go:859`).
- **SSO**: global `getSSOFlow({ managementURL, identity?, forceDevice?, sessionExtend? }): Promise<SSOFlow>`.
  It resolves to JSON of `SSOFlow` (camelCase), and rejects with
  `{ code: "client_secret" | "not_configured" | "unreachable", message }`.
- **Extend**: `client.extendAuthSession(jwt: string): Promise<{ deadline: string | null }>`,
  with the deadline as RFC 3339 UTC, or null when the peer is not eligible.
  Failures reject with `{ code, message }`, where `code` is the gRPC status code
  name of the innermost status, as in `client/server/server.go:2393-2399`.
- Update the log line at `main.go:976` to add `hasIdentity=%v`. Never log key
  values. While touching it, move `mgmtURL` to debug, per AGENTS.md (keep
  hostnames out of logs above debug).

## 4. Edge cases

| Case | Behavior |
| --- | --- |
| Invalid/corrupt/partial identity | `New` returns `invalid identity: <field>: <reason>` before any network or file I/O. Deny, never regenerate. Also reject an all-zero WireGuard key, which `ParseKey` accepts. The extension surfaces the error and offers "reset device". |
| Identity used against another management URL | The extension binds identity to the URL: it stores `{managementURL, identity}` as one record and resets on change (PLAN setup step 4). The Go side does not bind. Keys are server-agnostic, the desktop config doesn't bind either, and another management would just register a new peer. See open question 1. |
| Key rotation | Not supported for the WireGuard key. It is the peer's ID, so rotating means a reset (new peer; the old one stays until deleted or expired). `AuthKey`/`SSHKey` rotation is accepted at login by management (`peer.go:1395-1402`), but no API for it is planned. |
| Peer deleted in dashboard | Login gets PermissionDenied "peer is not registered" (`peer.go:1182`, mapped at `grpc/server.go:568`). With a JWT or setup key, `registerPeer` enrolls the same key as a new peer. With identity only, register fails `InvalidArgument` (`auth.go:339-340`) and `Start` returns an error. The extension classifies that error as "sign in required". |
| Session expired, identity only | Same InvalidArgument path → the extension runs SSO, then starts with `{jwtToken, identity}`. |
| Normal restart | Start with identity only. If the session is still valid, there is no SSO prompt and no JWT is needed. |
| JWT for a different user | **The JWT is ignored if the peer's session is still valid**, because the identity-only login succeeds first (`auth.go:218`). When the JWT is used, management returns "peer is already registered by a different User" (`peer.go:1424-1426`, `status/error.go:149`). The extension must clear identity on sign-out, and on any account switch it detects (email claim differs from the stored owner email). |
| Concurrent starts | Within one client, `Start` holds `c.mu` and returns `ErrClientAlreadyStarted` (`embed.go:286`). Two WASM instances using one identity (two portal tabs) would fight over the same peer's sync stream, and Go cannot see across instances. The extension enforces a single portal instance (e.g. `navigator.locks` exclusive lock). |

## 5. Security

- **Where secrets cross**: identity crosses on `new NetBirdClient`,
  `client.identity()`, `netbirdGenerateIdentity()` and `getSSOFlow`. JWTs cross
  on the constructor and on `extendAuthSession`. Nothing else returns key
  material. `status()`/`getSyncResponse()` must not gain identity fields.
- **No logging**: no key, seed, PEM or JWT in any log level or error string.
  Validation errors name the field and reason only, and `fmt.Errorf` wrapping
  must not use `%v` on the value. The existing `EnsureIdentity` logs
  ("generated new ... key") stay at info. They contain no material.
- **Zeroing**: honest limit. Go strings and JS strings are immutable and
  GC-managed, so zeroing them is not possible. Keep copies down instead: Go
  keeps keys only in `config`, not in a second field on `Client`, and JS drops
  references after construction. Zero any intermediate `[]byte` (decoded seed
  in `Validate`) after use where practical. The real risk is
  `chrome.storage.local` (PLAN Security notes), and T3.2 owns it.
- **Identity is a bearer credential while the session is valid**. Anyone who
  copies it can log in as that peer until expiry, with no JWT. This is the same
  as a desktop `config.json`. Document it in T0.7, and keep the account's peer
  login expiration enabled.
- **Client secret**: never accepted from or returned to JS. `GetSSOFlow`
  rejects a secret-bearing config (section 2). No option lets the extension
  supply one.
- Daemon RPC rules do not apply. The WASM client runs unprivileged in the
  extension page, and its only caller is extension code.

## 6. Test plan for T1.2 (`client/embed/embed_test.go`)

Reuse `startManagement` (`embed_test.go:93`). Change it to also return the test
store, so tests can read peers from real store state. Add a real signal server
following `client/cmd/testutil_test.go:62` (the existing blackhole one is for
the timeout test). Use `testSetupKey` as the enrolling credential: the identity
code path does not depend on the credential type, and the harness has no
JWT validator.

1. `TestIdentityReusedAcrossStarts`:
   - `id := GenerateIdentity()`.
   - `New{SetupKey, Identity: &id}` → `Start` → `Stop`.
   - `New{Identity: &id}` (no credential) → `Start` → `Stop`.
   - Assert: the store has exactly one peer for `id.PublicKey()`, the peer
     count went up by 1, and `client.Identity()` equals `id` after each `New`.
   - Assert the stored SSH key and auth key are unchanged between the two
     logins (`GetPeerByPeerPubKey`).
2. `TestFreshPeerWithoutIdentity`:
   - Two `New{SetupKey}` + `Start` runs.
   - Assert two distinct public keys in the store (documents today's behavior).
3. `TestIdentityOnlyUnregisteredFails`:
   - `New{Identity: &freshID}` → `Start`.
   - Assert an error with `codes.InvalidArgument`, and no peer created.
4. Table tests for `New` without a network:
   - Missing, corrupt or all-zero `WireGuardKey`, bad `AuthKey` length,
     non-PEM `SSHKey` → error, with the key value absent from the message.
   - `Identity` with `PrivateKey` → error.
   - `Identity` with `ConfigPath` → error, and no file created.
   - `JWTToken` with `Identity` → accepted.
   - `SetupKey` with `JWTToken` → still an error.
   - `PrivateKey` with `JWTToken` → still an error.
5. Run `go test -race ./client/embed/...` and the WASM build
   (`GOOS=js GOARCH=wasm go build ./client/wasm/cmd`). Real-JWT login goes in
   the T1.8 manual and mock-IdP matrix.

## 7. Upstreamability

This fits a small PR: one new type and option, one method, and a relaxed
validation rule. It needs no proto, store or config-format change, and existing
callers are unaffected. It touches client authentication, though, so per
AGENTS.md it needs a discussion first. Draft:

> Embedders of `client/embed` without a writable config file (the WASM client,
> short-lived processes) can authenticate with an SSO JWT, but cannot keep a
> stable peer identity. Each `New` mints new WireGuard, peer-auth and SSH keys,
> and `PrivateKey` is exclusive with `JWTToken`. So every browser session
> registers a new peer, and the SSH/auth key churn bumps the account's network
> serial. We propose an optional `Options.Identity` (WireGuard key, peer auth
> seed, SSH key) that can be combined with a setup key or JWT, plus
> `Client.Identity()` to export generated keys. Login already separates identity
> from credential (`auth.Login` tries identity-only login before registration),
> so this only exposes that split in the embed API. Default behavior and the
> `PrivateKey` path are unchanged. Would the maintainers accept this shape?

`GetSSOFlow`/`ExtendAuthSession` would be a separate, second PR.

## Open questions

1. Should Go also bind identity to a management URL (e.g. an optional
   `Identity.ManagementURL` checked in `New`)? Recommendation: no. The
   extension's storage record binds them, which keeps the Go type minimal.
2. Upstream now or fork-only for M1 (PLAN open question 3)? The design works
   either way.
3. Should identity-only start (no JWT) be the default on extension reload? It
   avoids an SSO prompt per restart, but means a copied identity works until
   session expiry. Recommendation: yes, with account login expiration enabled.
