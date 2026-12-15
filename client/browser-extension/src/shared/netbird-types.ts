// Declarations for the API that client/wasm/cmd/main.go exports today. Nothing
// here is invented: each shape cites the Go source it mirrors. Go rejects
// promises with plain strings (js.ValueOf(err.Error())), never Error objects.

/** Limits that live in client/wasm/internal/http/http.go:17-20. */
export const PROXY_REQUEST_GO_TIMEOUT_MS = 30_000
export const PROXY_REQUEST_MAX_BODY_BYTES = 1024 * 1024

/** Options read by parseClientOptions (main.go:61-112). All values are optional there. */
export interface NetBirdClientOptions {
  /** Empty or missing makes Go fall back to its built-in default server, so callers must always set it. */
  managementURL?: string
  deviceName?: string
  /** At most one of jwtToken and setupKey; privateKey and identity are exclusive with each other and with a config path (embed.go validateCredentials). */
  jwtToken?: string
  setupKey?: string
  privateKey?: string
  /** Persisted peer keys. May be combined with jwtToken or setupKey, or used alone for an already registered peer (sso_js.go parseIdentity). */
  identity?: NetBirdIdentity
  /** Saved IdP/control endpoints protected from portal HTTP dials (main.go parseProtectedEndpoints). */
  protectedEndpoints?: string[]
  /** logrus level name. Go defaults to "warn". */
  logLevel?: string
  /** Must be a boolean: any other type rejects (main.go:116-126). */
  disableIPv6?: boolean
  lazyConnectionEnabled?: boolean
}

/** Argument of proxyRequest (http.go:55-79). Body is a string, headers are single-valued. */
export interface ProxyRequest {
  url: string
  /** Upper-cased by Go, defaults to GET. */
  method?: string
  headers?: Record<string, string>
  body?: string
}

/** Resolved value of proxyRequest (http.go:86-98). */
export interface ProxyResponse {
  status: number
  /** Go's resp.Status, so it includes the code, for example "200 OK". */
  statusText: string
  /** Names are lower-cased and only the first value of each header is kept. */
  headers: Record<string, string>
  /** Buffered and capped at PROXY_REQUEST_MAX_BODY_BYTES; bytes that are not UTF-8 become U+FFFD. */
  body: string
}

/** JSON of status() = status.OutputOverview (client/status/status.go:155-185). */
export interface NetBirdStatus {
  peers: PeersState
  cliVersion: string
  /** Always empty in the WASM client: main.go:601 passes ConvertOptions{} so DaemonStatus is unset. */
  daemonVersion: string
  daemonStatus: string
  management: ServiceState
  signal: ServiceState
  relays: RelayState
  netbirdIp: string
  netbirdIpv6?: string
  publicKey: string
  usesKernelInterface: boolean
  wireguardPort: number
  fqdn: string
  quantumResistance: boolean
  quantumResistancePermissive: boolean
  mlkemEnabled: boolean
  mlkemStrict: boolean
  networks: string[] | null
  dnsServers: DnsServerGroupState[] | null
  events: SystemEvent[] | null
  lazyConnectionEnabled: boolean
  profileName: string
  sshServer: { enabled: boolean; sessions: unknown[] | null }
  vncServer: { enabled: boolean; sessions: unknown[] | null }
  /** RFC 3339 UTC SSO session deadline (main.go:609 passes client.SessionDeadline()). Absent when none is known. */
  sessionExpiresAt?: string
}

export interface ServiceState {
  url: string
  connected: boolean
  error: string
}

export interface PeersState {
  total: number
  connected: number
  details: PeerState[] | null
}

export interface PeerState {
  fqdn: string
  netbirdIp: string
  netbirdIpv6?: string
  publicKey: string
  status: string
  lastStatusUpdate: string
  connectionType: string
  iceCandidateType: { local: string; remote: string }
  iceCandidateEndpoint: { local: string; remote: string }
  relayAddress: string
  lastWireguardHandshake: string
  transferReceived: number
  transferSent: number
  /** time.Duration, in nanoseconds. */
  latency: number
  quantumResistance: boolean
  networks: string[] | null
}

export interface RelayState {
  total: number
  available: number
  details: { uri: string; available: boolean; error: string; transport?: string }[] | null
}

export interface DnsServerGroupState {
  servers: string[] | null
  domains: string[] | null
  enabled: boolean
  error: string
}

export interface SystemEvent {
  id: string
  severity: string
  category: string
  message: string
  userMessage: string
  timestamp: string
  metadata: Record<string, string> | null
}

/** Versioned peer key material (sso_js.go parseIdentity, identityToJS). Bearer credential: never log or display. */
export interface NetBirdIdentity {
  version: 1
  /** Base64 WireGuard private key. */
  wireguardKey: string
  /** Base64 32-byte Ed25519 seed. */
  authKey: string
  /** PEM-encoded SSH private key. */
  sshKey: string
}

export type SSOFlowKind = 'pkce' | 'device'

/** Codes of netbird.SSOFlowErrorCode (client/embed/ssoflow.go:48-61). */
export type SSOErrorCode =
  | 'client_secret'
  | 'not_configured'
  | 'invalid_config'
  | 'unreachable'
  | 'management_error'
  | 'invalid_argument'

/** JSON of embed.SSOFlow (ssoflow.go:30-43). Fields that do not apply to the kind are empty strings. Never carries a client secret. */
export interface SSOFlow {
  kind: SSOFlowKind
  clientID: string
  audience: string
  scope: string
  authorizationEndpoint: string
  deviceAuthEndpoint: string
  tokenEndpoint: string
  redirectURLs: string[]
  useIDToken: boolean
  disablePromptLogin: boolean
  /** 0 prompt=login, 1 max_age=0, 2 none (common.LoginFlag). */
  loginFlag: number
}

/** Argument of getSSOFlow (sso_js.go parseSSOFlowRequest). Pass `identity` whenever one is stored (always together with `sessionExtend`). */
export interface GetSSOFlowOptions {
  managementURL: string
  identity?: NetBirdIdentity
  forceDevice?: boolean
  sessionExtend?: boolean
}

/** Rejection value of getSSOFlow (sso_js.go:86-91, 140-146). */
export interface SSOFlowRejection {
  code: SSOErrorCode
  message: string
}

/** Rejection value of extendAuthSession: `code` is a gRPC status code name such as "InvalidArgument" (sso_js.go:196, 204). */
export interface ExtendAuthSessionRejection {
  code: string
  message: string
}

/** What createClientObject returns (main.go:859-890). Each method returns a Promise unless noted. */
export interface NetBirdClientHandle {
  /**
   * The keys the client logs in with; resolves null only if the client has no config. Async since
   * review T1.5: do not call it while start() or stop() is running. Prefer the identity you
   * generated with netbirdGenerateIdentity() and stored yourself.
   */
  identity(): Promise<NetBirdIdentity | null>
  /** SSO session deadline, RFC 3339 UTC, or null when unknown; a past value means expired. Synchronous. */
  sessionDeadline(): string | null
  /** Resolves with the new deadline (null when the peer is not eligible); rejects ExtendAuthSessionRejection. Go times out after 30 s. */
  extendAuthSession(jwt: string): Promise<{ deadline: string | null }>
  /** Go times out after 30 s (main.go:32). Rejects with ErrClientAlreadyStarted text if started twice. */
  start(): Promise<true>
  /** Go times out after 10 s (main.go:33). Rejects "client not started" if start never succeeded. */
  stop(): Promise<true>
  /** Never rejects for "not started": it reads the status recorder (embed.go Status). */
  status(): Promise<NetBirdStatus>
  /**
   * Returns the string "error: request details required" synchronously, not a
   * promise, when called without an argument (main.go:378-380); the wrapper
   * always passes an object.
   */
  proxyRequest(request: ProxyRequest): Promise<ProxyResponse>
  setLogLevel(level: string): Promise<true>
  getSyncResponse(): Promise<unknown>
  /** statusSummary and statusDetail print to the console and resolve undefined. */
  statusSummary(): Promise<undefined>
  statusDetail(): Promise<undefined>
  /** Resolved shape is declared by client/wasm/internal/websocket, typed when T2.6 uses it. */
  dialWebSocket(url: string, protocols?: string[], timeoutMs?: number): Promise<unknown>
  ping(hostname: string, ipVersion?: number | string): Promise<undefined>
  pingtcp(hostname: string, port: number, ipVersion?: number | string): Promise<undefined>
  detectSSHServerType(host: string, port: number, timeoutMs?: number): Promise<boolean>
  createSSHConnection(...args: unknown[]): Promise<unknown>
  createRDPProxy(...args: unknown[]): unknown
  createVNCProxy(...args: unknown[]): unknown
  startCapture(options?: unknown): Promise<unknown>
  capture(...args: unknown[]): unknown
  stopCapture(): unknown
}

/** `new NetBirdClient(options)` returns a Promise (main.go:955-992). */
export type NetBirdClientConstructor = new (options: NetBirdClientOptions) => Promise<NetBirdClientHandle>

/** Instance of Go's wasm_exec.js `Go` class (public/wasm/wasm_exec.js:103,225,479,240). */
export interface GoRuntime {
  importObject: WebAssembly.Imports
  /** Set by wasmExit once the Go program ends. */
  exited?: boolean
  run(instance: WebAssembly.Instance): Promise<void>
}

export type GoConstructor = new () => GoRuntime

/** Globals the WASM module and wasm_exec.js define. All Go exports are set synchronously by main() (main.go:45-48). */
export interface NetBirdGlobals {
  Go?: GoConstructor
  NetBirdClient?: NetBirdClientConstructor
  /** Generates a fresh peer identity (sso_js.go:58-70). */
  netbirdGenerateIdentity?: () => Promise<NetBirdIdentity>
  /** Fetches the SSO provider config from management; rejects SSOFlowRejection (30 s Go timeout). */
  getSSOFlow?: (options: GetSSOFlowOptions) => Promise<SSOFlow>
}
