import {
  deviceNameOrDefault,
  normalizeManagementURL,
  originPattern,
  planSave,
  validateDeviceName,
  type SavePlan,
} from '../shared/settings.ts'
import { getLocal, resetCredentials, revokeOtherOrigins, setLocal, StorageKey, withStorageLock } from '../shared/storage.ts'

interface Pending {
  previousURL: string | undefined
  managementURL: string
  deviceName: string
  pattern: string
  plan: SavePlan
}

function el<T extends HTMLElement>(id: string): T {
  const node = document.getElementById(id)
  if (!node) throw new Error(`missing element #${id}`)
  return node as T
}

const form = el<HTMLFormElement>('form')
const urlInput = el<HTMLInputElement>('management-url')
const nameInput = el<HTMLInputElement>('device-name')
const saveButton = el<HTMLButtonElement>('save')
const errorBox = el('error')
const statusBox = el('status')
const currentBox = el('current')
const permissionBox = el('permission')
const dialog = el<HTMLDialogElement>('reset-dialog')

let savedURL: string | undefined
let savedName: string | undefined
let pending: Pending | null = null

function showError(message: string, field?: HTMLInputElement): void {
  statusBox.textContent = ''
  errorBox.textContent = message
  urlInput.removeAttribute('aria-invalid')
  nameInput.removeAttribute('aria-invalid')
  if (field) {
    field.setAttribute('aria-invalid', 'true')
    field.focus()
  }
}

function clearMessages(): void {
  errorBox.textContent = ''
  statusBox.textContent = ''
  urlInput.removeAttribute('aria-invalid')
  nameInput.removeAttribute('aria-invalid')
}

async function loadSaved(): Promise<void> {
  savedURL = await getLocal(StorageKey.managementURL)
  savedName = await getLocal(StorageKey.deviceName)
}

async function render(): Promise<void> {
  const name = deviceNameOrDefault(savedName)
  currentBox.textContent = savedURL
    ? `Management URL: ${savedURL}. Device name: ${name}.`
    : 'No management URL saved yet.'
  permissionBox.textContent = ''
  const pattern = savedURL ? originPattern(savedURL) : null
  if (pattern) {
    const granted = await chrome.permissions.contains({ origins: [pattern] })
    permissionBox.textContent = granted
      ? 'Browser access to this server: granted.'
      : 'Browser access to this server: not granted. Save again to grant it.'
  }
  if (document.activeElement !== urlInput) urlInput.value = savedURL ?? ''
  if (document.activeElement !== nameInput) nameInput.value = name
}

async function commit(next: Pending): Promise<void> {
  // permissions.request needs the user gesture, so it must be the first thing
  // this function does, before any other await.
  const grantedPromise = chrome.permissions.request({ origins: [next.pattern] })
  saveButton.disabled = true
  try {
    let granted: boolean
    try {
      granted = await grantedPromise
    } catch {
      showError('The browser rejected the permission request for this address.', urlInput)
      return
    }
    if (!granted) {
      showError('Permission to reach the management server was denied, so nothing was saved.', urlInput)
      return
    }
    const staleRevoked = await withStorageLock(async () => {
      const current = await getLocal(StorageKey.managementURL)
      if (current !== next.previousURL) throw new Error('Settings changed')
      if (next.plan.reset) await resetCredentials()
      await setLocal({
        [StorageKey.managementURL]: next.managementURL,
        [StorageKey.deviceName]: next.deviceName,
      })
      return !next.plan.reset || revokeOtherOrigins(next.pattern).catch(() => false)
    })
    savedURL = next.managementURL
    savedName = next.deviceName
    clearMessages()
    statusBox.textContent = staleRevoked
      ? 'Saved.'
      : 'Saved, but previous host permissions could not be revoked. Remove them in the extension permissions.'
    await render()
  } catch {
    showError('Saving failed. Try again.')
  } finally {
    saveButton.disabled = false
  }
}

// Runs inside the submit event, i.e. inside the user gesture: no await before commit().
function onSubmit(event: SubmitEvent): void {
  event.preventDefault()
  clearMessages()

  const url = normalizeManagementURL(urlInput.value, { allowHttp: __DEV__ })
  if (!url.ok) return showError(url.error, urlInput)
  const name = validateDeviceName(nameInput.value)
  if (!name.ok) return showError(name.error, nameInput)
  const pattern = originPattern(url.value)
  if (!pattern) return showError('The management URL needs a valid host name.', urlInput)

  const next: Pending = {
    previousURL: savedURL,
    managementURL: url.value,
    deviceName: name.value,
    pattern,
    plan: planSave(savedURL, url.value),
  }
  if (next.plan.reset) {
    pending = next
    dialog.showModal()
    return
  }
  void commit(next)
}

form.addEventListener('submit', onSubmit)

el('reset-cancel').addEventListener('click', () => {
  pending = null
  dialog.close()
})

// A fresh click on the dialog button is a new gesture for permissions.request.
el('reset-confirm').addEventListener('click', () => {
  const next = pending
  pending = null
  dialog.close()
  if (next) void commit(next)
})

chrome.storage.onChanged.addListener((_changes, area) => {
  if (area !== 'local') return
  void loadSaved().then(render)
})
chrome.permissions.onAdded.addListener(() => void render())
chrome.permissions.onRemoved.addListener(() => void render())

void loadSaved().then(render)
