import { normalizeError } from '../shared/netbird-errors.ts'
import type { ResponseView } from '../shared/netbird-request.ts'
import { summarizeStatus } from '../shared/netbird-status.ts'
import type { NetBirdGlobals, NetBirdStatus } from '../shared/netbird-types.ts'
import { runDeviceFlow } from '../shared/oauth/device.ts'
import { runPkceFlow } from '../shared/oauth/pkce.ts'
import { getLocal, StorageKey } from '../shared/storage.ts'
import { loadPortalConfig, type PortalConfig } from './config.ts'
import { chromeLocalStore } from './identity.ts'
import { PortalClient, startPolling, type ClientState, type Result } from './netbird-client.ts'
import { acquirePortalLock } from './portal-lock.ts'
import { chromeSessions } from './session-store.ts'
import { SignInController } from './signin-controller.ts'
import { describeState, initialState, isBusy, type SignInView } from './signin.ts'
import { loadRuntime } from './wasm-runtime.ts'

const STATUS_POLL_MS = 3000

type Child = Node | string

// Remote data only ever reaches the page through textContent or text nodes (append of a string).
function el<K extends keyof HTMLElementTagNameMap>(
  tag: K,
  attrs: Record<string, string> = {},
  ...children: Child[]
): HTMLElementTagNameMap[K] {
  const node = document.createElement(tag)
  for (const [name, value] of Object.entries(attrs)) node.setAttribute(name, value)
  node.append(...children)
  return node
}

function showOnly(root: HTMLElement, message: string): void {
  root.replaceChildren(el('h1', {}, 'NetBird Portal'), el('p', { role: 'alert' }, message))
}

function button(label: string): HTMLButtonElement {
  return el('button', { type: 'button' }, label)
}

function buildSignInPanel() {
  const status = el('p', { role: 'status' })
  const notice = el('p', { role: 'status' })
  const error = el('p', { role: 'alert' })

  const hostList = el('ul')
  const hostBox = el('div', {}, el('p', {}, 'Access requested for:'), hostList)

  const userCode = el('output', { tabindex: '0', 'aria-labelledby': 'user-code-label' })
  const copyButton = button('Copy code')
  const copyNote = el('span', { role: 'status' })
  const verification = el('p')
  const codeBox = el(
    'div',
    {},
    el('p', {}, el('span', { id: 'user-code-label' }, 'Device code: '), userCode, ' ', copyButton, ' ', copyNote),
    verification,
  )

  const signIn = button('Sign in')
  const useDeviceCode = button('Use device code instead')
  const reconnect = button('Reconnect')
  const proceed = button('Allow access and continue')
  const cancel = button('Cancel')
  const signOut = button('Sign out')
  const forget = button('Sign out and forget this device')
  const stay = el('input', { type: 'checkbox' })
  const storageError = el('p', { role: 'alert' })
  const countdown = el('p', { role: 'status' })
  const buttons = el('p', {}, signIn, ' ', useDeviceCode, ' ', reconnect, ' ', proceed, ' ', cancel, ' ', signOut, ' ', forget)

  const section = el('section', { 'aria-labelledby': 'signin-heading' }, el('h2', { id: 'signin-heading' }, 'Sign in'), status, notice, error, hostBox, codeBox,
    el('label', {}, stay, ' Stay signed in on this device (save the refresh token after Edge closes)'), storageError, countdown, buttons)

  return {
    section,
    signIn,
    useDeviceCode,
    reconnect,
    proceed,
    cancel,
    signOut,
    forget,
    stay,
    storageError,
    copyButton,
    codeText: () => userCode.textContent ?? '',
    setCopyNote: (text: string) => {
      copyNote.textContent = text
    },
    // `enabled` gates the actions that start something; Cancel and Sign out always work.
    set(view: SignInView, enabled: boolean, connected = false, minutes?: number) {
      status.textContent = view.status
      notice.textContent = view.notice ?? ''
      error.textContent = view.error ?? ''
      hostList.replaceChildren(...view.hosts.map((h) => el('li', {}, h)))
      hostBox.hidden = view.hosts.length === 0
      codeBox.hidden = view.code === undefined
      if (view.code) {
        userCode.textContent = view.code.userCode
        verification.textContent = `Sign-in page: ${view.code.verificationUri}. The code expires at ${new Date(view.code.expiresAt).toLocaleTimeString()}.`
      } else {
        userCode.textContent = ''
        verification.textContent = ''
        copyNote.textContent = ''
      }
      const extend = view.signOut && minutes !== undefined
      countdown.textContent = minutes === undefined ? '' : `Session expires in ${minutes} min`
      signIn.hidden = view.signIn === undefined && !extend
      signIn.textContent = extend ? 'Sign in to extend' : view.signIn ?? 'Sign in'
      useDeviceCode.hidden = !view.useDeviceCode && !extend
      reconnect.hidden = !view.reconnect
      reconnect.textContent = view.reconnectLabel
      proceed.hidden = !view.proceed
      cancel.hidden = !view.cancel
      signOut.hidden = !connected
      forget.hidden = !connected && view.signIn === undefined
      signIn.disabled = useDeviceCode.disabled = reconnect.disabled = proceed.disabled = !enabled
    },
  }
}

// M0 setup-key path: dev builds only. In release builds this is never called, so the form does not exist.
function buildDevPanel() {
  const kindRadios = [
    { value: 'setupKey', label: 'Setup key' },
    { value: 'jwt', label: 'JWT' },
  ].map(({ value, label }) => {
    const input = el('input', { type: 'radio', name: 'credential-kind', value })
    return { input, label: el('label', {}, input, ` ${label}`) }
  })
  kindRadios[0]!.input.checked = true
  const credentialInput = el('input', {
    id: 'credential',
    type: 'password',
    autocomplete: 'off',
    spellcheck: 'false',
  })
  const connectButton = el('button', { type: 'submit' }, 'Connect')
  const disconnectButton = el('button', { type: 'button' }, 'Disconnect')
  const form = el(
    'form',
    { 'aria-labelledby': 'dev-connect-heading' },
    el('h2', { id: 'dev-connect-heading' }, 'Developer build: connect with a setup key or JWT'),
    el('fieldset', {}, el('legend', {}, 'Credential type'), ...kindRadios.map((r) => r.label)),
    el('p', {}, el('label', { for: 'credential' }, 'Credential (kept in memory, cleared on Connect)'), el('br'), credentialInput),
    el('p', {}, connectButton, ' ', disconnectButton),
  )
  const error = el('p', { role: 'alert' })
  return {
    section: el('section', {}, form, error),
    form,
    disconnectButton,
    credentialInput,
    selectedKind: (): 'setupKey' | 'jwt' => (kindRadios[1]!.input.checked ? 'jwt' : 'setupKey'),
    setError: (text: string) => {
      error.textContent = text
    },
    setEnabled(flags: { connect: boolean; disconnect: boolean }) {
      connectButton.disabled = !flags.connect
      disconnectButton.disabled = !flags.disconnect
      credentialInput.disabled = !flags.connect
      for (const r of kindRadios) r.input.disabled = !flags.connect
    },
  }
}

function buildUi(root: HTMLElement) {
  const configNote = el('p', { id: 'config-note' })
  const configProblem = el('p', { role: 'alert' })
  const permissionNote = el('p', { role: 'status' })
  const runtimeNote = el('p', { role: 'status' }, 'Loading the NetBird runtime...')
  const settingsLink = el('a', { href: 'options.html', target: '_blank', rel: 'noopener' }, 'Open settings')

  const signIn = buildSignInPanel()
  const dev = __DEV__ ? buildDevPanel() : undefined

  const clientState = el('p', { role: 'status' })
  const statusList = el('dl')
  const statusErrors = el('ul')
  const statusPanel = el(
    'section',
    { 'aria-labelledby': 'status-heading' },
    el('h2', { id: 'status-heading' }, 'Status'),
    clientState,
    statusList,
    statusErrors,
  )

  const urlInput = el('input', { id: 'fetch-url', type: 'text', inputmode: 'url', autocomplete: 'off', spellcheck: 'false', size: '60' })
  const fetchButton = el('button', { type: 'submit' }, 'Fetch')
  const fetchSummary = el('p', { role: 'status' })
  const fetchHeaders = el('pre', { tabindex: '0', 'aria-label': 'Response headers' })
  const fetchBody = el('pre', { tabindex: '0', 'aria-label': 'Response body' })
  const fetchError = el('p', { role: 'alert' })
  const fetchForm = el(
    'form',
    { 'aria-labelledby': 'fetch-heading' },
    el('h2', { id: 'fetch-heading' }, 'Fetch a URL through the tunnel'),
    el('p', {}, el('label', { for: 'fetch-url' }, 'URL'), el('br'), urlInput, ' ', fetchButton),
  )
  const fetchResult = el('section', { 'aria-label': 'Fetch result' }, fetchSummary, fetchHeaders, fetchBody, fetchError)

  root.replaceChildren(
    el('h1', {}, 'NetBird Portal'),
    configNote,
    configProblem,
    el('p', {}, settingsLink),
    permissionNote,
    runtimeNote,
    signIn.section,
    ...(dev ? [dev.section] : []),
    statusPanel,
    fetchForm,
    fetchResult,
  )

  return {
    signIn,
    dev,
    fetchForm,
    urlInput,
    setConfig(config: PortalConfig, permissionGranted: boolean | undefined) {
      configNote.textContent = config.managementURL
        ? `Management URL: ${config.managementURL} (device name: ${config.deviceName})`
        : 'No management URL is configured. Set it in the settings before signing in.'
      configProblem.textContent = config.invalid ?? ''
      permissionNote.textContent =
        config.managementURL && permissionGranted === false
          ? 'This browser has not granted access to the management origin. Grant it in the settings, or when asked during sign-in.'
          : ''
    },
    setRuntimeNote: (text: string) => {
      runtimeNote.textContent = text
    },
    setFetchEnabled: (enabled: boolean) => {
      fetchButton.disabled = !enabled
    },
    setClientState: (state: ClientState) => {
      clientState.textContent = `Client: ${state}`
    },
    setStatus(result: Result<NetBirdStatus> | undefined) {
      statusList.replaceChildren()
      statusErrors.replaceChildren()
      if (result === undefined) return
      if (!result.ok) {
        statusErrors.append(el('li', {}, `Status unavailable (${result.error.code}): ${result.error.message}`))
        return
      }
      const s = summarizeStatus(result.value)
      const rows: [string, string][] = [
        ['Connection', s.state],
        ['Management', s.managementConnected ? 'connected' : 'not connected'],
        ['Signal', s.signalConnected ? 'connected' : 'not connected'],
        ['Relays', `${s.relaysAvailable} of ${s.relaysTotal} available`],
        ['Peers', `${s.peersConnected} of ${s.peersTotal} connected`],
        ['NetBird IP', s.ip || 'none yet'],
        ['Name', s.fqdn || 'none yet'],
      ]
      for (const [name, value] of rows) statusList.append(el('dt', {}, name), el('dd', {}, value))
      for (const message of s.errors) statusErrors.append(el('li', {}, message))
    },
    setFetchPending() {
      fetchSummary.textContent = 'Fetching...'
      fetchHeaders.textContent = ''
      fetchBody.textContent = ''
      fetchError.textContent = ''
    },
    setFetchResult(result: Result<ResponseView>) {
      fetchError.textContent = ''
      if (!result.ok) {
        fetchSummary.textContent = ''
        fetchHeaders.textContent = ''
        fetchBody.textContent = ''
        fetchError.textContent = `Request failed (${result.error.code}): ${result.error.message}`
        return
      }
      const v = result.value
      fetchSummary.textContent =
        `Status: ${v.status} (${v.statusText}). ` +
        (v.body.truncated
          ? `Showing the first ${v.body.text.length} characters of ${v.body.totalBytes} bytes.`
          : `${v.body.totalBytes} bytes.`)
      fetchHeaders.textContent = v.headers.map(([name, value]) => `${name}: ${value}`).join('\n')
      fetchBody.textContent = v.body.text
    },
  }
}

async function permissionGranted(config: PortalConfig): Promise<boolean | undefined> {
  if (!config.managementURL) return undefined
  try {
    return await chrome.permissions.contains({ origins: [`${new URL(config.managementURL).origin}/*`] })
  } catch {
    return undefined
  }
}

async function main(): Promise<void> {
  const root = document.getElementById('app')
  if (!root) return

  if (!('locks' in navigator)) {
    showOnly(root, 'This browser does not support Web Locks, which the portal needs to allow only one session.')
    return
  }
  const lock = await acquirePortalLock(navigator.locks).catch(() => undefined)
  if (lock === undefined) {
    showOnly(root, 'Could not check whether the portal is open in another tab.')
    return
  }
  if (!lock.acquired) {
    showOnly(root, 'Portal already open in another tab')
    return
  }
  // The lock is held until this tab goes away, so it is never released.

  const ui = buildUi(root)
  const { signIn } = ui
  signIn.stay.checked = await getLocal(StorageKey.staySignedIn) === true
  signIn.stay.addEventListener('change', async () => {
    signIn.stay.disabled = true
    signIn.storageError.textContent = ''
    try {
      await chromeSessions.staySignedIn(signIn.stay.checked)
    } catch {
      signIn.stay.checked = !signIn.stay.checked
      signIn.storageError.textContent = 'Could not change token storage. Sign out to clear saved tokens.'
    } finally {
      signIn.stay.disabled = false
    }
  })
  let config = await loadPortalConfig()
  const refreshConfig = async (): Promise<void> => {
    config = await loadPortalConfig()
    await controller?.setConfig(config)
    ui.setConfig(config, await permissionGranted(config))
    render()
  }

  let client: PortalClient | undefined
  let controller: SignInController | undefined
  let runtime: 'loading' | 'ready' | 'unavailable' = 'loading'
  let stopPolling: (() => void) | undefined

  function render(): void {
    const clientState = client?.state ?? 'idle'
    const clientIdle = runtime === 'ready' && (clientState === 'idle' || clientState === 'failed')
    if (controller) {
      const connected = clientState === 'connected' && isBusy(controller.state)
      ui.signIn.set(describeState(controller.state), clientIdle || connected, connected, controller.session?.minutes)
    } else {
      const status = runtime === 'loading' ? 'Waiting for the NetBird runtime...' : 'Sign-in is unavailable until the NetBird runtime loads.'
      ui.signIn.set({ ...describeState(initialState), status }, false)
    }
    ui.dev?.setEnabled({
      connect: clientIdle && config.managementURL !== undefined && (controller === undefined || !isBusy(controller.state)),
      disconnect: clientState === 'connected' && (!controller || !isBusy(controller.state)),
    })
    ui.setFetchEnabled(clientState === 'connected')
    ui.setClientState(clientState)
  }

  function onClientState(state: ClientState): void {
    stopPolling?.()
    stopPolling = undefined
    if (state === 'connected' && client) {
      const c = client
      stopPolling = startPolling(() => c.status(), STATUS_POLL_MS, (result) => {
        ui.setStatus(result)
        if (result.ok) controller?.session?.update(c.sessionDeadline() ?? result.value.sessionExpiresAt ?? null)
      })
    } else {
      ui.setStatus(undefined)
    }
    render()
  }

  ui.setConfig(config, await permissionGranted(config))
  render()
  chrome.storage.onChanged.addListener((changes, area) => {
    if (area !== 'local') return
    if (StorageKey.peerIdentity in changes) controller?.identityChanged(changes[StorageKey.peerIdentity]?.newValue)
    if (StorageKey.managementURL in changes || StorageKey.deviceName in changes) {
      void refreshConfig().catch(() => {
        controller?.stop()
        void client?.disconnect()
        ui.setRuntimeNote('Could not reload settings. Reload this tab.')
      })
    }
  })

  signIn.signIn.addEventListener('click', () => void controller?.beginSignIn(false))
  signIn.useDeviceCode.addEventListener('click', () => void controller?.beginSignIn(true))
  signIn.reconnect.addEventListener('click', () => void controller?.reconnect())
  // controller.continueSignIn asks for the permission before its first await, inside this click's gesture.
  signIn.proceed.addEventListener('click', () => void controller?.continueSignIn())
  signIn.cancel.addEventListener('click', () => void controller?.cancel())
  signIn.signOut.addEventListener('click', () => void controller?.signOut())
  signIn.forget.addEventListener('click', () => void controller?.signOut(true))
  signIn.copyButton.addEventListener('click', () => {
    navigator.clipboard.writeText(signIn.codeText()).then(
      () => signIn.setCopyNote('Copied.'),
      () => signIn.setCopyNote('Could not copy. Select the code and copy it manually.'),
    )
  })

  const dev = ui.dev
  dev?.form.addEventListener('submit', (event) => {
    event.preventDefault()
    void (async () => {
      if (!client) return
      await refreshConfig()
      const value = dev.credentialInput.value
      dev.credentialInput.value = ''
      dev.setError('')
      const result = await client.connect({
        managementURL: config.managementURL ?? '',
        deviceName: config.deviceName,
        credential: { kind: dev.selectedKind(), value },
      })
      if (!result.ok) dev.setError(`${result.error.code}: ${result.error.message}`)
    })()
  })
  dev?.disconnectButton.addEventListener('click', () => {
    void client?.disconnect().then((result) => {
      if (!result.ok) dev.setError(`${result.error.code}: ${result.error.message}`)
    })
  })

  ui.fetchForm.addEventListener('submit', (event) => {
    event.preventDefault()
    void (async () => {
      if (!client) return
      ui.setFetchPending()
      ui.setFetchResult(await client.request(ui.urlInput.value))
    })()
  })

  try {
    const wasm = await loadRuntime()
    const portalClient = new PortalClient(wasm.NetBirdClient, onClientState)
    client = portalClient
    runtime = 'ready'
    ui.setRuntimeNote('NetBird runtime ready.')
    const stopOnUnload = (): void => {
      controller?.stop()
      void portalClient.disconnect()
    }
    window.addEventListener('pagehide', stopOnUnload)
    window.addEventListener('beforeunload', stopOnUnload)
    void wasm.exited.then((error) => {
      controller?.stop()
      stopPolling?.()
      runtime = 'unavailable'
      ui.setRuntimeNote(`${error.message}. Reload this tab to start again.`)
      render()
    })

    const globals = globalThis as unknown as NetBirdGlobals
    const { getSSOFlow, netbirdGenerateIdentity } = globals
    if (typeof getSSOFlow !== 'function' || typeof netbirdGenerateIdentity !== 'function') {
      throw new Error('this build of the NetBird runtime has no sign-in support')
    }
    controller = new SignInController({
      getSSOFlow: (options) => getSSOFlow(options),
      generateIdentity: () => netbirdGenerateIdentity(),
      runPkce: (flow, signal, forceAccountPrompt) =>
        runPkceFlow(flow, {
          forceAccountPrompt,
          redirectUri: chrome.identity.getRedirectURL(),
          launchWebAuthFlow: (details) => chrome.identity.launchWebAuthFlow(details),
          allowInsecureHttp: __DEV__,
          signal,
        }),
      runDevice: (flow, signal, onCode) =>
        runDeviceFlow(flow, {
          onCode,
          openVerification: async (url) => {
            await chrome.tabs.create({ url })
          },
          allowInsecureHttp: __DEV__,
          signal,
        }),
      permissions: {
        contains: (origins) => chrome.permissions.contains({ origins }),
        request: (origins) => chrome.permissions.request({ origins }),
      },
      store: chromeLocalStore,
      client: portalClient,
      sessions: { store: chromeSessions, client: portalClient },
      allowHttp: __DEV__,
      redirectUri: chrome.identity.getRedirectURL(),
      onState: () => render(),
    })
    await controller.setConfig(config)
  } catch (e) {
    ui.setRuntimeNote(`Could not load the NetBird runtime: ${normalizeError(e, 'wasm_load').message}`)
    if (runtime !== 'ready') runtime = 'unavailable'
  }
  render()
}

void main()
