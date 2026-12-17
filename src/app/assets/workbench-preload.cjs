// Trusted desktop modules run in Electron's isolated world. The page receives
// their rendered DOM, with no Node loader or Electron bridge on its global object.
const path = require('path')
const { createRequire } = require('module')
const dist = path.join(__dirname, '..', 'dist')
const load = createRequire(path.join(dist, 'bundle.js'))
globalThis.require = load
globalThis.module = module
load(path.join(dist, 'sentry.js'))
window.addEventListener('DOMContentLoaded', () => {
    load(path.join(dist, 'preload.js'))
    load(path.join(dist, 'bundle.js'))
}, { once: true })
