/**
 * Code that runs inside the script's Web Worker. The worker has no Node.js, no DOM and
 * (without the "network" permission) no network APIs; everything else goes through the
 * `gs` object, which asks GHOSTSHELL over postMessage. GHOSTSHELL checks each call against
 * the script's permissions.
 */
export const WORKER_BOOTSTRAP = String.raw`
'use strict'
const pending = new Map()
const listeners = new Map()
let nextId = 1

const call = (method, ...args) => new Promise((resolve, reject) => {
    const id = nextId++
    pending.set(id, { resolve, reject })
    postMessage({ type: 'call', id, method, args })
})

const pattern = p => p instanceof RegExp ? { source: p.source, flags: p.flags } : { text: String(p) }

const format = value => {
    if (typeof value === 'string') {
        return value
    }
    try {
        return JSON.stringify(value)
    } catch (e) {
        return String(value)
    }
}

const log = (level, args) => postMessage({ type: 'log', level, text: args.map(format).join(' ') })

const handle = h => Object.freeze({
    id: h.id,
    name: h.name,
    send: text => call('session.send', h.id, String(text)),
    sendLine: text => call('session.send', h.id, String(text) + '\r'),
    waitFor: (p, options) => call('session.waitFor', h.id, [pattern(p)], options || {}).then(r => r.match),
    waitForAny: (list, options) => call('session.waitFor', h.id, list.map(pattern), options || {}),
    readUntil: (p, options) => call('session.readUntil', h.id, pattern(p), options || {}),
    readScreen: () => call('session.readScreen', h.id),
    capture: (command, options) => call('session.capture', h.id, String(command),
        options && options.prompt ? Object.assign({}, options, { prompt: pattern(options.prompt) }) : (options || {})),
    onData: fn => {
        if (!listeners.has(h.id)) {
            listeners.set(h.id, [])
            call('session.subscribe', h.id)
        }
        listeners.get(h.id).push(fn)
    },
    close: () => call('session.close', h.id),
})

const makeGs = params => Object.freeze({
    sessions: Object.freeze({
        list: () => call('sessions.list'),
        find: query => call('sessions.find', query || {}),
        open: (profile, options) => call('sessions.open', typeof profile === 'string' ? profile : profile && (profile.id || profile.name), options || {}).then(handle),
        attach: title => call('sessions.attach', String(title)).then(handle),
        active: () => call('sessions.active').then(h => h ? handle(h) : null),
    }),
    tabs: Object.freeze({
        list: () => call('tabs.list'),
        focus: index => call('tabs.focus', index),
    }),
    ui: Object.freeze({
        prompt: (message, value, options) => call('ui.prompt', String(message), value == null ? '' : String(value), options || {}),
        confirm: message => call('ui.confirm', String(message)),
        notify: (message, options) => call('ui.notify', String(message), options || {}),
        pick: (title, options) => call('ui.pick', String(title), (options || []).map(String)),
    }),
    vault: Object.freeze({
        get: (type, key) => call('vault.get', String(type), key || {}),
    }),
    evidence: Object.freeze({
        save: (name, content) => call('evidence.save', String(name), String(content)),
    }),
    fs: Object.freeze({
        read: path => call('fs.read', String(path)),
        write: (path, text) => call('fs.write', String(path), String(text)),
        append: (path, text) => call('fs.append', String(path), String(text)),
        list: path => call('fs.list', String(path)),
    }),
    clock: Object.freeze({
        sleep: ms => new Promise(resolve => setTimeout(resolve, ms)),
        now: () => Date.now(),
    }),
    params: Object.freeze(Object.assign({}, params)),
    log: (...args) => log('info', args),
})

function blockNetwork () {
    const blocked = () => {
        throw new Error('This script has no "network" permission')
    }
    for (const name of ['fetch', 'XMLHttpRequest', 'WebSocket', 'EventSource', 'importScripts', 'Request']) {
        for (let target = self; target; target = Object.getPrototypeOf(target)) {
            if (Object.prototype.hasOwnProperty.call(target, name)) {
                try {
                    Object.defineProperty(target, name, { value: blocked, writable: false, configurable: false })
                } catch (e) { }
            }
        }
    }
}

self.onmessage = async event => {
    const m = event.data
    if (m.type === 'result' || m.type === 'error') {
        const p = pending.get(m.id)
        pending.delete(m.id)
        if (p) {
            if (m.type === 'result') {
                p.resolve(m.value)
            } else {
                p.reject(new Error(m.message))
            }
        }
    } else if (m.type === 'event') {
        for (const fn of listeners.get(m.handle) || []) {
            try {
                fn(m.text)
            } catch (e) {
                log('error', [String(e)])
            }
        }
    } else if (m.type === 'start') {
        if (!m.permissions.includes('network')) {
            blockNetwork()
        }
        const consoleProxy = Object.freeze({
            log: (...a) => log('info', a),
            info: (...a) => log('info', a),
            warn: (...a) => log('warn', a),
            error: (...a) => log('error', a),
        })
        const AsyncFunction = Object.getPrototypeOf(async function () { }).constructor
        try {
            const run = new AsyncFunction('gs', 'console', '__exports', m.body)
            const value = await run(makeGs(m.params || {}), consoleProxy, {})
            postMessage({ type: 'done', value: value === undefined ? null : format(value) })
        } catch (e) {
            postMessage({ type: 'failed', message: String(e && e.stack || e) })
        }
    }
}
`
