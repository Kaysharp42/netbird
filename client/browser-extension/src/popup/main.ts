document.getElementById('open-portal')?.addEventListener('click', () => {
  void chrome.tabs.create({ url: chrome.runtime.getURL('portal.html') }).then(() => window.close())
})
