// Run with node scripts/driver/script-worker-security.cjs. Chromium stays hidden.
const assert = require('node:assert/strict')
const path = require('node:path')
const fs = require('node:fs/promises')
const os = require('node:os')
const { spawnSync } = require('node:child_process')
const root = path.join(__dirname, '..', '..')

if (!process.versions.electron) {
    const electron = require(path.join(root, 'node_modules', 'electron'))
    const syncFS = require('node:fs')
    const folder = syncFS.mkdtempSync(path.join(os.tmpdir(), 'ghostshell-script-security-'))
    try {
        const result = spawnSync(electron, [__filename, folder], { windowsHide: true, timeout: 30000, stdio: 'inherit' })
        if (result.error) { throw result.error }
        process.exitCode = result.status ?? 1
    } finally {
        syncFS.rmSync(folder, { recursive: true, force: true, maxRetries: 4, retryDelay: 150 })
    }
} else {
    const { app, BrowserWindow } = require('electron')
    const http = require('node:http')
    const ts = require(path.join(root, 'node_modules', 'typescript'))

    async function run () {
        const folder = process.argv[2]
        app.setPath('userData', path.join(folder, 'profile'))
        const hits = []
        const server = http.createServer((req, res) => {
            hits.push(req.url)
            res.writeHead(200, { 'Access-Control-Allow-Origin': '*' }).end('ok')
        })
        let view
        try {
            await new Promise(resolve => server.listen(0, '127.0.0.1', resolve))
            const target = 'http://127.0.0.1:' + server.address().port
            const template = await fs.readFile(path.join(root, 'app', 'index.pug'), 'utf8')
            const policy = template.match(/Content-Security-Policy', content="([^"]+)"/)[1]
            await fs.mkdir(path.join(folder, 'assets'))
            await fs.mkdir(path.join(folder, 'dist'))
            await fs.copyFile(path.join(root, 'app', 'assets', 'script-worker.html'), path.join(folder, 'assets', 'script-worker.html'))
            const index = path.join(folder, 'dist', 'index.html')
            await fs.writeFile(index, '<meta http-equiv="Content-Security-Policy" content="' + policy + '"><base href="index.html">')
            const compile = async name => ts.transpileModule(await fs.readFile(path.join(root, 'ghostshell-power', 'src', 'scripting', name + '.ts'), 'utf8'),
                { compilerOptions: { module: ts.ModuleKind.CommonJS, target: ts.ScriptTarget.ES2022 } }).outputText
            const source = `const bootstrap = {}; (function (exports) { ${await compile('workerBootstrap')} })(bootstrap);
                const client = {}; (function (exports, require) { ${await compile('scriptWorker')} })(client, () => bootstrap);`
            await app.whenReady()
            view = new BrowserWindow({ show: false, webPreferences: { contextIsolation: true, sandbox: true, nodeIntegration: false } })
            await view.loadFile(index)
            const checks = async function (target, portName) {
                const launch = (network, body, ready = () => {}) => new Promise((resolve, reject) => {
                    const timeout = setTimeout(() => { clientWorker.terminate(); reject(Error('Script test timed out')) }, 6000)
                    const clientWorker = new client.ScriptWorker(network, m => {
                        if (m.type === 'log') { ready() }
                        if (m.type === 'done' || m.type === 'failed') {
                            clearTimeout(timeout)
                            clientWorker.terminate()
                            if (m.type === 'failed') { reject(Error(m.message)) } else { resolve(m.value) }
                        }
                    })
                    clientWorker.postMessage({ type: 'start', body, params: {}, permissions: network ? ['network'] : ['ui'] })
                })
                const body = `const result = { origin: self.origin }
                    try { await fetch(TARGET + '/direct', {mode:'no-cors'}); result.direct = 'allowed' } catch { result.direct = 'blocked' }
                    const child = new Worker(URL.createObjectURL(new Blob(['fetch('+JSON.stringify(TARGET+'/nested')+',{mode:"no-cors"}).then(()=>postMessage("allowed"),()=>postMessage("blocked"))'], {type:'text/javascript'})))
                    result.nested = await new Promise(resolve => child.onmessage = e => resolve(e.data))
                    child.terminate()
                    try { await import(TARGET + '/import') } catch {}
                    try { indexedDB.open('gs-worker-test'); result.storage = true } catch { result.storage = false }
                    return JSON.stringify(result)`
                const denied = JSON.parse(await launch(false, 'const TARGET=' + JSON.stringify(target + '/denied') + ';' + body))
                const granted = JSON.parse(await launch(true, 'const TARGET=' + JSON.stringify(target + '/granted') + ';' + body))
                let ready
                const listening = new Promise(resolve => { ready = resolve })
                const channel = 'const channel = new BroadcastChannel(' + JSON.stringify(portName) + ');'
                const receiver = launch(true, channel + `gs.log('ready'); return await new Promise(resolve => {
                    channel.onmessage = () => resolve('received'); setTimeout(() => resolve('isolated'), 1000) })`, ready)
                await listening
                await launch(false, channel + "channel.postMessage('untrusted'); return true")
                return { denied, granted, broadcast: await receiver }
            }
            const expression = '(async () => {' + source + 'return (' + checks.toString() + ')(' + JSON.stringify(target) + ', "ghostshell-worker-check")})()'
            const result = await view.webContents.executeJavaScriptInIsolatedWorld(999, [{ code: expression }])
            assert.deepEqual(result.denied, { origin: 'null', direct: 'blocked', nested: 'blocked', storage: false })
            assert.deepEqual(result.granted, { origin: 'null', direct: 'allowed', nested: 'allowed', storage: false })
            assert.equal(result.broadcast, 'isolated')
            assert.deepEqual(hits.sort(), ['/granted/direct', '/granted/nested'])
            assert.equal(view.isVisible(), false)
            console.log('PASS hidden Electron script worker: direct and nested egress, import, storage, isolated per-run broadcast, explicit network grant')
        } finally {
            view?.destroy()
            await new Promise(resolve => server.close(resolve))
        }
    }
    run().then(() => app.exit(0), e => { console.error(e); app.exit(1) })
}
