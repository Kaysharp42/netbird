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
  /** Exactly one of jwtToken, setupKey, privateKey must be set (embed.go validateCredentials). */
  jwtToken?: string
  setupKey?: string
  privateKey?: string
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
  /** RFC 3339 UTC. Absent in the WASM client, which never passes a session deadline. */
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

/**
 * Exports that docs/identity-design.md section 3 plans but that main.go does
 * NOT define today. The `never` members make any use a type error; remove one
 * only when the Go export lands (T1.2 to T1.4).
 */
export interface NetBirdPlannedAbsent {
  readonly identity?: never
  readonly getSSOFlow?: never
  readonly extendAuthSession?: never
}

/** What createClientObject returns (main.go:859-884). Each method returns a Promise unless noted. */
export interface NetBirdClientHandle extends NetBirdPlannedAbsent {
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

/** Globals the WASM module and wasm_exec.js define. NetBirdClient is set synchronously by main() (main.go:45). */
export interface NetBirdGlobals {
  Go?: GoConstructor
  NetBirdClient?: NetBirdClientConstructor
}
