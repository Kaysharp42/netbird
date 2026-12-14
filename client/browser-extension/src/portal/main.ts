export {}

// T0.4 adds the WASM runtime. wasm_exec.js is loaded as a separate script in portal.html.
const app = document.getElementById('app')
if (app) app.textContent = 'Portal loading'
