// Exercise desktop trust boundaries through the production Electron bundles with
// disposable profiles, a synthetic credential store and a local test shell.
import assert from 'node:assert/strict'
import * as fs from 'node:fs/promises'
import * as path from 'node:path'
import * as os from 'node:os'
import { fileURLToPath } from 'node:url'
import { createServer } from 'node:http'
import { createHash, generateKeyPairSync, sign } from 'node:crypto'
import { _electron as electron } from 'playwright-core'
import { launchPackaged } from './packaged-security.mjs'

const src = fileURLToPath(new URL('../../', import.meta.url))
const work = await fs.mkdtemp(path.join(os.tmpdir(), 'ghostshell-desktop-regression-'))
let externalRequests = 0
const canary = createServer((_req, response) => { externalRequests++; response.writeHead(200, { 'Access-Control-Allow-Origin': '*' }).end('reached') })
await new Promise(resolve => canary.listen(0, '127.0.0.1', resolve))
const external = 'http://127.0.0.1:' + canary.address().port + '/icon-resource'
const host = '198.51.100.24'
const profiles = [
    { id: 'ssh:bad', type: 'ssh', name: 'Workstation icon test', icon: '<img src=x onerror="document.title=12345">', options: { host, user: 'test' } },
    { id: 'ssh:svg', type: 'ssh', name: 'SVG icon test', icon: '<svg xmlns="http://www.w3.org/2000/svg" onload="document.title=12345"><image href="' + external + '" width="10" height="10"/><circle cx="5" cy="5" r="4"/></svg>', options: { host, user: 'test' } },
]
await fs.writeFile(path.join(work, 'config.yaml'), JSON.stringify({
    version: 7, enableWelcomeTab: true, recoverTabs: false, showProfileTree: true,
    profiles: [], toolbox: { host: { enabled: false, pingMonitor: false } },
}), 'utf8')
const executable = process.platform === 'win32' ? 'electron.exe' : 'electron'
const target = process.argv.slice(2).find(arg => !arg.startsWith('--'))
const packaged = target && path.resolve(target)
const env = { ...process.env, GHOSTSHELL_DEV: packaged ? '' : '1', GHOSTSHELL_CONFIG_DIRECTORY: work,
    GHOSTSHELL_USER_DATA_DIRECTORY: path.join(work, 'profile'), GHOSTSHELL_BUNDLED_PLUGINS_ONLY: '1' }
const app = packaged ? await launchPackaged(packaged, work, env, ['--hidden']) : await electron.launch({
    executablePath: path.join(src, 'node_modules', 'electron', 'dist', executable),
    args: [path.join(src, 'app'), '--hidden'], cwd: src, env,
    timeout: 60000,
})
try {
    console.log('Electron launched')
    app.on('console', m => { if (m.type() === 'error') console.error('Main process', m.text().slice(0, 500)) })
    let page = await app.firstWindow({ timeout: 20000 })
    console.log('Application window opened')
    page.on('console', m => { if (m.type() === 'error') console.error('Renderer', m.text().slice(0, 500)) })
    page.on('pageerror', e => console.error('Renderer exception', e.message))
    await page.waitForSelector('profile-tree .sm-row', { timeout: 60000 })
    assert.deepEqual(await page.evaluate(() => [typeof require, typeof process, typeof window.ghostshellSettings]), ['undefined', 'undefined', 'undefined'])
    console.log('PASS the page main world has no Node loader, process or privileged services')
    async function isolated (view) {
        if (packaged) { return app.isolated(view) }
        const browserWindow = await app.browserWindow(view)
        return (fn, arg) => browserWindow.evaluate((win, code) => win.webContents.executeJavaScriptInIsolatedWorld(999, [{ code }]),
            '(' + fn.toString() + ')(' + (arg === undefined ? '' : JSON.stringify(arg)) + ')')
    }
    let owner = await isolated(page)
    {
        const syncResult = await owner(async signedProfiles => {
            const core = require('ghostshell-core')
            const Sync = require('ghostshell-settings').default.ctorParameters()[0]?.type
            if (!Sync) { throw Error('Signed sync provider unavailable') }
            const config = { store: { configSync: { host: 'https://sync.invalid', anchors: {}, parts: { hotkeys: false, appearance: false } } } }
            config.readRaw = () => JSON.stringify(config.store)
            config.applyReviewedSettings = async settings => {
                config.store = settings
                const current = require('fs').readFileSync(require('path').join(process.env.GHOSTSHELL_CONFIG_DIRECTORY, 'config.yaml'))
                const expected = require('crypto').createHash('sha256').update(current).digest('hex')
                await require('electron').ipcRenderer.invoke('app:save-config', JSON.stringify({ ...settings, version: 7,
                    recoverTabs: false, enableWelcomeTab: true, showProfileTree: true, toolbox: { host: { enabled: false, pingMonitor: false } } }), expected)
            }
            const vault = new core.VaultService({ run: fn => fn(), runOutsideAngular: fn => fn() }, {}, { open: () => { throw Error('Unexpected unlock prompt') } })
            vault.setStore(null)
            await vault.setEnabled(true, 'synthetic-test-passphrase')
            const revision = { kind: 'ghostshell-settings', version: 1, endpoint: core.syncEndpoint(config.store.configSync.host), configId: 27,
                revision: 1, previous: null, settings: { profiles: signedProfiles, groups: [] } }
            const content = await vault.sealSettingsRevision(revision)
            const sync = Object.create(Sync.prototype)
            Object.assign(sync, { config, vault, platform: { showMessageBox: async () => ({ response: 0 }) },
                getRevision: async () => ({ config: { content }, etag: 'test' }) })
            try { await sync.sync(27, 'download') } finally { vault.lock() }
            return config.store.profiles
        }, profiles)
        assert.deepEqual(syncResult, profiles)
        // Reload the workbench from the reviewed sync result, exercising persisted
        // imported profiles all the way to the actual virtualized tree.
        console.log('PASS signed and encrypted settings revision verified, reviewed and applied')
        await page.reload()
        await page.waitForSelector('profile-tree .sm-row', { timeout: 30000 })
        owner = await isolated(page)
    }
    await page.locator('profile-tree .sm-row').filter({ hasText: 'Workstation icon test' }).locator('i.fa-terminal').waitFor()
    const svg = page.locator('profile-tree .sm-row').filter({ hasText: 'SVG icon test' }).locator('img')
    assert.match(await svg.getAttribute('src'), /^data:image\/svg\+xml/)
    await page.waitForFunction(() => [...document.querySelectorAll('profile-tree img')].some(i => i.complete && i.naturalWidth > 0))
    assert.notEqual(await page.title(), '12345')
    assert.equal(externalRequests, 0)
    assert.equal(await page.evaluate(() => document.querySelectorAll('profile-icon [onerror],profile-icon svg[onload]').length), 0)
    console.log('PASS imported profile icons are inert, including SVG with active markup')

    const credential = await owner(async () => {
        const core = require('ghostshell-core')
        const ssh = require('ghostshell-ssh')
        const plugin = require('ghostshell-auto-sudo-password').default
        const providers = plugin.ɵinj.providers
        const provider = providers.find(p => p.provide === core.TabContextMenuItemProvider)
        const reads = [], writes = [], keytarReads = []
        let consent = 1
        let useVault = true
        const tab = Object.create(ssh.SSHTabComponent.prototype)
        const shell = { open: true, write: bytes => writes.push(bytes.toString()) }
        const stack = new (require('ghostshell-terminal').SessionMiddlewareStack)()
        const ordinaryInput = []
        stack.outputToSession$.subscribe(bytes => ordinaryInput.push(bytes.toString()))
        shell.feedFromTerminal = bytes => stack.feedFromTerminal(bytes)
        tab.config = { store: { terminal: { scrollOnInput: false } } }
        const session = { open: true, authUsername: 'operator', profile: { id: 'ssh:fixture', options: { user: 'ignored-profile-user', host: 'router.invalid', port: 22 } } }
        tab.session = shell
        tab.sshSession = session
        const store = new ssh.PasswordStorageService({
            isEnabled: () => useVault,
            getSecret: async (_type, key) => { reads.push(key.user); return { value: 'synthetic-secret' } },
        })
        const menu = new provider.useClass(store, { showMessageBox: async () => ({ response: consent }) }, { error: () => {} })
        const [action] = await menu.getItems(tab)
        stack.feedFromSession(Buffer.from('[sudo] password for other-account: '))
        tab.sendInput('\r')
        const initial = reads.length
        consent = 0
        await action.click()
        const cancelled = reads.length
        consent = 1
        await action.click()
        tab.session = { ...shell }
        await action.click()
        tab.session = shell
        const keytar = require('keytar')
        const getPassword = keytar.getPassword
        try {
            useVault = false
            keytar.getPassword = async (service, user) => { keytarReads.push([service, user]); return 'synthetic-os-secret' }
            stack.feedFromSession(Buffer.from('[sudo] password for other-account: '))
            tab.sendInput('\r')
            await action.click()
        } finally { keytar.getPassword = getPassword }
        return { initial, cancelled, ordinaryInput, reads, keytarReads, writes, middleware: providers.some(p => p.provide?.name === 'TerminalDecorator') }
    })
    assert.deepEqual(credential, { initial: 0, cancelled: 0, ordinaryInput: ['\r', '\r'], reads: ['operator'],
        keytarReads: [['ghostshell:ssh:v1:' + createHash('sha256').update(JSON.stringify(['ssh-scope-v1','ssh:fixture',null,null,null,null,null,null,'router.invalid',22,null,null,null,null,null,null])).digest('hex'), 'operator']], writes: ['synthetic-secret\r', 'synthetic-os-secret\r'], middleware: false })
    console.log('PASS saved credential requires a local confirmed action bound to the active SSH session')

    if (process.argv.includes('--script-network')) {
        for (const grant of [false, true]) {
            const script = path.join(work, 'network-fixture.js')
            await fs.writeFile(script, [
                '// @permissions ' + (grant ? 'network' : 'ui'),
                'export default async function run () {',
                'const probe = async () => { try { return await (await fetch(' + JSON.stringify(external) + ')).text() } catch { return "blocked" } }',
                'const outer = await probe()',
                'const inner = await new Promise(resolve => {',
                ' try {',
                '  const uri = URL.createObjectURL(new Blob(["(" + probe.toString() + ")().then(result => self.postMessage(result))"], {type:"text/javascript"}))',
                '  const sub = new Worker(uri); sub.onmessage = e => { sub.terminate(); resolve(e.data) }; sub.onerror = () => resolve("blocked")',
                ' } catch { resolve("blocked") }',
                '})',
                'return outer + "/" + inner',
                '}',
            ].join('\n'))
            const before = externalRequests
            const result = await owner(async file => {
                const { ScriptingService } = require('ghostshell-power')
                const config = { ready$: { toPromise: () => new Promise(() => {}) } }
                const service = new ScriptingService({}, {}, {}, { locked$: require('rxjs').NEVER, identityChanged$: require('rxjs').NEVER }, { error: () => {} }, { getConfigPath: () => null }, {}, {}, config, { registerRunner: () => {} })
                const run = await service.run(file, {})
                await Promise.race([run.finished, new Promise((_, reject) => setTimeout(() => reject(Error('Script fixture timed out')), 10000))])
                return { state: run.state, message: run.log.at(-1)?.text }
            }, script)
            assert.deepEqual(result, { state: 'done', message: 'Finished: ' + (grant ? 'reached/reached' : 'blocked/blocked') })
            assert.equal(externalRequests - before, grant ? 2 : 0)
        }
        console.log('PASS ordinary script network grant gates direct and nested workers at the loopback canary')
    }

    if (process.argv.includes('--silent-smoke')) {
        console.log('PASS noninteractive smoke completed in the hidden window')
    } else {
        const id = await owner(() => {
            const ipc = require('electron').ipcRenderer
            const executable = process.platform === 'win32' ? process.env.ComSpec : '/bin/sh'
            const r = ipc.sendSync('pty:spawn', executable, process.platform === 'win32' ? ['/d', '/q'] : ['-i'], {
                name: 'xterm-256color', cwd: process.cwd(), env: { ...process.env }, cols: 100, rows: 24,
            })
            if (r.error) throw Error(r.error)
            window.observedTestPTY = ''
            ipc.on('pty:' + r.id + ':data', (_event, bytes) => { window.observedTestPTY += Buffer.from(bytes).toString() })
            return r.id
        })
        const nextWindow = app.waitForEvent('window')
        await owner(() => require('electron').ipcRenderer.send('app:new-window'))
        const other = await nextWindow
        await other.waitForSelector('profile-tree .sm-row', { timeout: 60000 })
        const second = await isolated(other)
        const inaccessible = await second(id => {
            const ipc = require('electron').ipcRenderer
            window.stolenTestPTY = ''
            ipc.on('pty:' + id + ':data', (_event, b) => { window.stolenTestPTY += Buffer.from(b).toString() })
            const result = [ipc.sendSync('pty:exists', id), ipc.sendSync('pty:get-pid', id)]
            ipc.send('pty:write', id, Buffer.from('wrong-window\r'))
            ipc.send('pty:resize', id, 2, 2)
            ipc.send('pty:kill', id)
            return result
        }, id)
        assert.deepEqual(inaccessible, [false, null])
        await owner(id => require('electron').ipcRenderer.send('pty:write', id, Buffer.from('echo owned-channel\r')), id)
        const deadline = Date.now() + 15000
        while (!await owner(() => window.observedTestPTY.includes('owned-channel'))) {
            assert.ok(Date.now() < deadline, 'Timed out waiting for owner PTY output')
            await new Promise(resolve => setTimeout(resolve, 100))
        }
        assert.equal(await second(() => window.stolenTestPTY), '')
        assert.equal(await owner(() => window.observedTestPTY.includes('wrong-window')), false)
        await assert.rejects(second(id => require('electron').ipcRenderer.invoke('pty:observer', id, 'invite'), id))
        if (!packaged || process.argv.includes('--native-observer')) {
            if (!packaged) {
                await app.evaluate(({ dialog }) => {
                    const original = dialog.showMessageBox
                    dialog.showMessageBox = async (...args) => {
                        if (args[1]?.message !== 'Open a read-only observer on this computer?') { return original(...args) }
                        dialog.showMessageBox = original
                        return { response: 1 }
                    }
                })
            }
            const [observer, actor] = await Promise.all([
                app.waitForEvent('window', { timeout: 25000 }),
                owner(id => require('electron').ipcRenderer.invoke('pty:observer', id, 'invite'), id),
                ...(packaged ? [app.acceptObserver()] : []),
            ])
            assert.ok(actor)
            await observer.waitForSelector('#identity')
            assert.match(await observer.locator('#identity').innerText(), /Expires/)
            assert.equal(await observer.evaluate(() => typeof window.require), 'undefined')
            assert.equal((await observer.locator('#output').innerText()).includes('owned-channel'), false)
            await owner(id => require('electron').ipcRenderer.send('pty:write', id, Buffer.from('echo observer-test\r')), id)
            await observer.waitForFunction(() => document.getElementById('output').textContent.includes('observer-test'), null, { timeout: 8000 })
            const revoked = observer.waitForEvent('close')
            await owner(id => require('electron').ipcRenderer.invoke('pty:observer', id, 'revoke'), id)
            await revoked
            console.log('PASS explicitly authorized output-only observer starts without history and can be revoked')
        }
        if (!packaged) {
            const { publicKey, privateKey } = generateKeyPairSync('ed25519')
            const root = path.join(src, 'node_modules', 'electron', 'dist', 'resources', 'extension-root.pem')
            const extension = path.join(work, 'fixture.gsext')
            const code = `self.onmessage = async ({data}) => {
                let denied = false
                try { await fetch(${JSON.stringify(external)}) } catch { denied = true }
                self.postMessage([typeof require, typeof process, denied, data.text].join('|'))
            }`
            const payload = JSON.stringify({ version: 1, name: 'Regression fixture', issued: new Date().toISOString(),
                expires: new Date(Date.now() + 120000).toISOString(), capability: 'session.output.read', code })
            await fs.writeFile(extension, JSON.stringify({ payload, signature: sign(null, Buffer.from('ghostshell-session-extension-v1\0' + payload), privateKey).toString('base64') }))
            // Never replace an administrator's existing trust root. The fixture key is created
            // exclusively in the developer Electron runtime and removed in all cases.
            await fs.writeFile(root, publicKey.export({ format: 'pem', type: 'spki' }), { flag: 'wx' })
            try {
                await app.evaluate(({ dialog }, file) => {
                    const open = dialog.showOpenDialog, ask = dialog.showMessageBox
                    dialog.showOpenDialog = async (...a) => {
                        if (a[1]?.title !== 'Select a signed session extension') { return open(...a) }
                        dialog.showOpenDialog = open
                        return { canceled: false, filePaths: [file] }
                    }
                    dialog.showMessageBox = async (...a) => {
                        if (a[1]?.message !== 'Grant Regression fixture read access to this terminal?') { return ask(...a) }
                        dialog.showMessageBox = ask
                        return { response: 1 }
                    }
                }, extension)
                const [viewer] = await Promise.all([app.waitForEvent('window'), owner(id => require('electron').ipcRenderer.invoke('pty:observer', id, 'extension'), id)])
                await owner(id => require('electron').ipcRenderer.send('pty:write', id, Buffer.from('echo scoped-extension\r')), id)
                await viewer.waitForFunction(() => document.querySelector('#output')?.textContent.startsWith('undefined|undefined|true|') &&
                    document.querySelector('#output').textContent.includes('scoped-extension'), null, { timeout: 10000 })
                assert.equal(externalRequests, 0)
                const gone = viewer.waitForEvent('close', { timeout: 5000 })
                await fs.writeFile(extension, '{}')
                await gone
                console.log('PASS signed session extension has no Node, process or network and terminates on signed-code replacement')
            } finally { await fs.unlink(root) }
        }
        await owner(id => require('electron').ipcRenderer.send('pty:kill', id), id)
        console.log('PASS only the owning window can observe, query, write, resize or kill the local PTY')
    }
} finally {
    canary.close()
    if (packaged) { await app.close() } else { await app.evaluate(({ app }) => app.exit(0)).catch(() => {}) }
    await fs.rm(work, { recursive: true, force: true, maxRetries: 4, retryDelay: 100 })
}
