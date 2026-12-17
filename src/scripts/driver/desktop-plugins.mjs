// Usage: node scripts/driver/desktop-plugins.mjs [path/to/GhostShell.exe]
// Exercises startup and the application IPC handlers with a disposable profile.
import assert from 'node:assert/strict'
import * as fs from 'node:fs/promises'
import * as path from 'node:path'
import * as os from 'node:os'
import { fileURLToPath } from 'node:url'
import { launchPackaged } from './packaged-security.mjs'
import { builtinPlugins } from '../vars.mjs'
import { builtinHashes } from '../builtin-integrity.mjs'

const src = fileURLToPath(new URL('../../', import.meta.url))
const target = process.argv[2] ? path.resolve(process.argv[2]) : null
const work = await fs.mkdtemp(path.join(os.tmpdir(), 'gs-reviewed-plugins-'))
const expected = builtinPlugins.filter(p => p !== 'ghostshell-web')
let app
try {
    const profile = path.join(work, 'profile')
    const modules = path.join(profile, 'plugins', 'node_modules')
    const canary = path.join(modules, 'ghostshell-unreviewed')
    await fs.mkdir(canary, { recursive: true })
    await fs.writeFile(path.join(canary, 'package.json'), JSON.stringify({
        name: 'ghostshell-unreviewed', version: '1.0.0', keywords: ['ghostshell-plugin'], main: 'index.js',
    }))
    await fs.writeFile(path.join(canary, 'index.js'), 'global.__unreviewed = true; module.exports = {}')
    const config = { version: 7, profiles: [{ id: 'check', name: 'Test profile', type: 'local', environment: 'prod', options: {} }],
        recoverTabs: false, enableWelcomeTab: true, toolbox: { host: { enabled: false, pingMonitor: false } } }
    await fs.writeFile(path.join(work, 'config.yaml'), JSON.stringify(config))
    // A packaged executable must ignore the inherited dev and plugin path settings.
    const env = { ...process.env, GHOSTSHELL_USER_DATA_DIRECTORY: profile, GHOSTSHELL_CONFIG_DIRECTORY: work,
        GHOSTSHELL_BUNDLED_PLUGINS_ONLY: '0', GHOSTSHELL_DEV: '1', GHOSTSHELL_PLUGINS: modules }
    const executable = target || path.join(src, 'node_modules/electron/dist', process.platform === 'win32' ? 'electron.exe' : 'electron')
    app = await launchPackaged(executable, work, env, [...target ? [] : [path.join(src, 'app')], '--hidden'])
    const page = await app.firstWindow()
    await page.waitForFunction(() => document.body.textContent.includes('could not verify its bundled') ||
        !!document.querySelector('app-root:not(:has(.preload-logo))'), null, { timeout: 60000 })
    const owner = await app.isolated(page)
    const result = await owner(async () => {
        const ipc = require('electron').ipcRenderer
        const remote = require('@electron/remote')
        const authorized = await ipc.invoke('plugin-manager:compatibility')
        const compatibility = ipc.sendSync('plugin-manager:is-compatibility')
        const actions = await Promise.all(['install', 'uninstall', 'rollback'].map(action =>
            ipc.invoke('plugin-manager:' + action, 'tabby-sample', '1.0.0').then(() => false, () => true)))
        const guard = remote.app.isPackaged ? JSON.parse(require('fs').readFileSync(
            require('path').join(remote.app.getAppPath(), 'dist', 'builtin-hashes.json'), 'utf8')) : null
        return { modules: window.pluginModules?.map(p => p.pluginName).sort(), unreviewed: global.__unreviewed === true,
            authorized, compatibility, actions, core: !!require('ghostshell-core').ConfigService, guard, version: remote.app.getVersion() }
    })
    assert.deepEqual(result.modules, expected.map(p => p.slice('ghostshell-'.length)).sort())
    assert.equal(result.authorized, false)
    assert.equal(result.compatibility, false)
    assert.ok(result.core && result.actions.every(Boolean) && !result.unreviewed)
    if (target) {
        assert.ok(result.guard)
        assert.deepEqual(result.guard, builtinHashes(path.join(path.dirname(target), 'resources', 'builtin-plugins'), expected, result.version))
        assert.doesNotMatch(JSON.stringify(result.guard), /[\\/]|[a-z]:/i)
    } else {
        assert.equal(result.guard, null)
    }
    console.log('PASS', result.version, expected.length, 'approved modules, privileged workspace restrictions and ignored plugin paths')
} finally {
    await app?.close()
    await fs.rm(work, { recursive: true, force: true, maxRetries: 6, retryDelay: 200 })
}
