import { getLocal, StorageKey } from '../shared/storage.ts'

chrome.runtime.onInstalled.addListener(async (details) => {
  if (details.reason !== 'install') return
  if (!(await getLocal(StorageKey.managementURL))) await chrome.runtime.openOptionsPage()
})
