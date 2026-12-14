import { normalizeError } from '../shared/netbird-errors.ts'
import type { ResponseView } from '../shared/netbird-request.ts'
import { summarizeStatus } from '../shared/netbird-status.ts'
import { loadPortalConfig, type PortalConfig } from './config.ts'
import { PortalClient, startPolling, type ClientState, type Result } from './netbird-client.ts'
import { acquirePortalLock } from './portal-lock.ts'
import { loadRuntime } from './wasm-runtime.ts'
import type { NetBirdStatus } from '../shared/netbird-types.ts'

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

function buildUi(root: HTMLElement) {
  const configNote = el('p', { id: 'config-note' })
  const permissionNote = el('p', { role: 'status' })
  const runtimeNote = el('p', { role: 'status' }, 'Loading the NetBird runtime...')
  const settingsLink = el('a', { href: 'options.html', target: '_blank', rel: 'noopener' }, 'Open settings')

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
  const connectForm = el(
    'form',
    { 'aria-labelledby': 'connect-heading' },
    el('h2', { id: 'connect-heading' }, 'Connect'),
    el('fieldset', {}, el('legend', {}, 'Credential type'), ...kindRadios.map((r) => r.label)),
    el('p', {}, el('label', { for: 'credential' }, 'Credential (kept in memory, cleared on Connect)'), el('br'), credentialInput),
    el('p', {}, connectButton, ' ', disconnectButton),
  )
  const errorNote = el('p', { role: 'alert' })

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
    el('p', {}, settingsLink),
    permissionNote,
    runtimeNote,
    connectForm,
    errorNote,
    statusPanel,
    fetchForm,
    fetchResult,
  )

  return {
    connectForm,
    fetchForm,
    disconnectButton,
    credentialInput,
    urlInput,
    selectedKind: (): 'setupKey' | 'jwt' => (kindRadios[1]!.input.checked ? 'jwt' : 'setupKey'),
    setConfig(config: PortalConfig, permissionGranted: boolean | undefined) {
      configNote.textContent = config.managementURL
        ? `Management URL: ${config.managementURL} (device name: ${config.deviceName})`
        : 'No management URL is configured. Set it in the settings before connecting.'
      permissionNote.textContent =
        config.managementURL && permissionGranted === false
          ? 'This browser has not granted access to the management origin. Grant it in the settings.'
          : ''
    },
    setRuntimeNote: (text: string) => {
      runtimeNote.textContent = text
    },
    setError: (text: string) => {
      errorNote.textContent = text
    },
    setEnabled(flags: { connect: boolean; disconnect: boolean; fetch: boolean; editCredential: boolean }) {
      connectButton.disabled = !flags.connect
      disconnectButton.disabled = !flags.disconnect
      fetchButton.disabled = !flags.fetch
      credentialInput.disabled = !flags.editCredential
      for (const r of kindRadios) r.input.disabled = !flags.editCredential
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
  let config = await loadPortalConfig()
  const refreshConfig = async (): Promise<void> => {
    config = await loadPortalConfig()
    ui.setConfig(config, await permissionGranted(config))
    render()
  }

  let client: PortalClient | undefined
  let runtimeReady = false
  let stopPolling: (() => void) | undefined

  function render(): void {
    const state = client?.state ?? 'idle'
    const idle = runtimeReady && (state === 'idle' || state === 'failed')
    ui.setEnabled({
      connect: idle && config.managementURL !== undefined,
      disconnect: state === 'connected',
      fetch: state === 'connected',
      editCredential: idle,
    })
    ui.setClientState(state)
  }

  function onState(state: ClientState): void {
    stopPolling?.()
    stopPolling = undefined
    if (state === 'connected' && client) {
      const c = client
      stopPolling = startPolling(() => c.status(), STATUS_POLL_MS, (result) => ui.setStatus(result))
    } else {
      ui.setStatus(undefined)
    }
    render()
  }

  ui.setConfig(config, await permissionGranted(config))
  render()
  chrome.storage.onChanged.addListener((_changes, area) => {
    if (area === 'local') void refreshConfig()
  })

  ui.connectForm.addEventListener('submit', (event) => {
    event.preventDefault()
    void (async () => {
      if (!client) return
      await refreshConfig()
      const value = ui.credentialInput.value
      ui.credentialInput.value = ''
      ui.setError('')
      const result = await client.connect({
        managementURL: config.managementURL ?? '',
        deviceName: config.deviceName,
        credential: { kind: ui.selectedKind(), value },
      })
      if (!result.ok) ui.setError(`${result.error.code}: ${result.error.message}`)
    })()
  })

  ui.disconnectButton.addEventListener('click', () => {
    void client?.disconnect().then((result) => {
      if (!result.ok) ui.setError(`${result.error.code}: ${result.error.message}`)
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
    const runtime = await loadRuntime()
    client = new PortalClient(runtime.NetBirdClient, onState)
    runtimeReady = true
    ui.setRuntimeNote('NetBird runtime ready.')
    const stopOnUnload = (): void => void client?.disconnect()
    window.addEventListener('pagehide', stopOnUnload)
    window.addEventListener('beforeunload', stopOnUnload)
    void runtime.exited.then((error) => {
      runtimeReady = false
      ui.setRuntimeNote(`${error.message}. Reload this tab to start again.`)
      render()
    })
  } catch (e) {
    ui.setRuntimeNote(`Could not load the NetBird runtime: ${normalizeError(e, 'wasm_load').message}`)
  }
  render()
}

void main()
