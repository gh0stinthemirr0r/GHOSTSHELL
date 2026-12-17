// From src: node scripts/driver/desktop-compatibility.mjs [win-unpacked/GhostShell.exe]
// Use a private runtime copy. Never provision a key or catalog into a real installation.
import assert from 'node:assert/strict'
import { createHash, generateKeyPairSync, sign } from 'node:crypto'
import * as fs from 'node:fs/promises'
import * as os from 'node:os'
import * as path from 'node:path'
import { fileURLToPath } from 'node:url'
import { extractFile } from '@electron/asar'
import { launchPackaged } from './packaged-security.mjs'

const src = fileURLToPath(new URL('../../', import.meta.url))
const target = process.argv[2] ? path.resolve(process.argv[2]) : null
const source = target || path.join(src, 'node_modules/electron/dist', process.platform === 'win32' ? 'electron.exe' : 'electron')
const work = await fs.mkdtemp(path.join(os.tmpdir(), 'gs-offline-catalog-'))
const profile = path.join(work, 'profile')
const runtime = path.join(work, 'runtime')
const resources = path.join(runtime, 'resources')
const directory = path.join(resources, 'desktop-plugins')
const enrollment = path.join(resources, 'enterprise-min-revision')
const executable = path.join(runtime, path.basename(source))
const configFile = path.join(work, 'config.yaml')
const config = { version: 7, profiles: [], showProfileTree: true, enableWelcomeTab: true, recoverTabs: false,
    toolbox: { host: { enabled: false, pingMonitor: false } } }
const name = 'ghostshell-offline-fixture'
const version = '1.0.0'
const digest = bytes => createHash('sha256').update(bytes).digest('hex')
const activation = async () => JSON.parse(await fs.readFile(path.join(profile, 'plugins/desktop-activation.json'), 'utf8'))

async function copyRuntime () {
    // Copy only the runtime distribution. In development, Electron reads the existing
    // dev bundles in place. Ignore portable data, credentials and pre-existing catalogs.
    assert.ok((await fs.lstat(source)).isFile())
    const from = path.dirname(source)
    const files = target ? ['app.asar', 'app.asar.unpacked', 'builtin-plugins', 'extras'] : ['default_app.asar']
    await fs.cp(from, runtime, {
        recursive: true, force: false, errorOnExist: true,
        async filter (file) {
            const [top, resource] = path.relative(from, file).split(path.sep)
            if (top === 'resources') {
                if (resource && !files.includes(resource)) { return false }
            } else if (top && top !== 'locales' && top !== path.basename(source) &&
                !/\.(?:dll|pak|bin|dat|so(?:\.\d+)?|json)$/.test(top)) { return false }
            if ((await fs.lstat(file)).isSymbolicLink()) { throw new Error('Unexpected runtime link') }
            return true
        },
    })
    const main = target ? extractFile(path.join(resources, 'app.asar'), 'dist/main.js') :
        await fs.readFile(path.join(src, 'app/dist/main.js'))
    assert.match(main.toString('utf8'), /GHOSTSHELL_USER_DATA_DIRECTORY.{0,180}setAsDefaultProtocolClient/,
        'Rebuild the app with isolated profile protocol registration disabled before using this driver')
}

async function provision () {
    await fs.mkdir(directory)
    const { publicKey, privateKey } = generateKeyPairSync('ed25519')
    const bundle = [
        "const { NgModule, inject } = require('@angular/core')",
        "const { ProfilesService } = require('ghostshell-core')",
        "window.__fixtureAuthorizedAtLoad = require('electron').ipcRenderer.sendSync('plugin-manager:is-compatibility')",
        'class OfflineFixture { constructor () { window.__fixtureProfiles = inject(ProfilesService) } }',
        'NgModule({})(OfflineFixture)',
        'module.exports = { default: OfflineFixture }',
    ].join('\n')
    const sha256 = digest(bundle)
    const payload = JSON.stringify({ schema: 1, revision: 1,
        issued: new Date(Date.now() - 10000).toISOString(), expires: new Date(Date.now() + 600000).toISOString(),
        packages: [{ packageName: name, version, sha256, author: 'Disposable test publisher',
            description: 'Offline compatibility test', capabilities: ['desktop.full'] }] })
    const signature = sign(null, Buffer.from('ghostshell-desktop-catalog-v1\0' + payload), privateKey).toString('base64')
    await fs.writeFile(path.join(resources, 'desktop-plugin-root.pem'), publicKey.export({ type: 'spki', format: 'pem' }), { flag: 'wx' })
    await fs.writeFile(path.join(resources, 'desktop-plugin-min-revision'), '1', { flag: 'wx' })
    await fs.writeFile(path.join(directory, sha256 + '.cjs'), bundle, { flag: 'wx' })
    await fs.writeFile(path.join(directory, 'catalog.json'), JSON.stringify({ payload, signature }), { flag: 'wx' })
    return sha256
}

function environment () {
    // Supply the essentials explicitly. No inherited tokens, agent sockets, plugin paths,
    // debugging hooks, cloud credentials or personal dotfiles belong to the fixture.
    const home = path.join(work, 'home')
    const env = { HOME: home, USERPROFILE: home, APPDATA: path.join(home, 'AppData/Roaming'),
        LOCALAPPDATA: path.join(home, 'AppData/Local'), XDG_CONFIG_HOME: home,
        TEMP: work, TMP: work, TMPDIR: work, DOTENV_CONFIG_PATH: path.join(work, 'empty.env'),
        GHOSTSHELL_BUNDLED_PLUGINS_ONLY: '0', GHOSTSHELL_CONFIG_DIRECTORY: work, GHOSTSHELL_USER_DATA_DIRECTORY: profile }
    if (process.platform === 'win32') {
        const root = process.env.SystemRoot
        Object.assign(env, { SystemRoot: root, WINDIR: root, PATH: path.join(root, 'System32'),
            ComSpec: path.join(root, 'System32/cmd.exe') })
    } else {
        env.PATH = '/usr/bin:/bin'
        if (process.env.DISPLAY) { env.DISPLAY = process.env.DISPLAY }
    }
    return env
}

async function session (run) {
    // A terminated Chromium can leave the old debugging endpoint in this same fixture.
    await fs.rm(path.join(profile, 'DevToolsActivePort'), { force: true })
    const app = await launchPackaged(executable, work, environment(), [...(target ? [] : [path.join(src, 'app')]), '--hidden'])
    try {
        const page = await app.firstWindow()
        const ready = async () => {
            await page.waitForSelector('profile-tree .sm-row', { timeout: 45000 })
            const owner = await app.isolated(page)
            assert.equal(await owner(() => require('@electron/remote').getCurrentWindow().isVisible()), false)
            return owner
        }
        await run(await ready(), async () => { await page.reload(); return ready() })
    } finally {
        await app.close()
    }
}

async function state (owner, loaded, restricted) {
    assert.deepEqual(await owner(() => ({
        loaded: window.pluginModules.some(p => p.pluginName === 'offline-fixture'),
        constructed: !!window.__fixtureProfiles,
        authorizedAtLoad: window.__fixtureAuthorizedAtLoad ?? null,
        restricted: require('electron').ipcRenderer.sendSync('plugin-manager:is-compatibility'),
        safeMode: !!window.safeModeReason,
    })), { loaded, constructed: loaded, authorizedAtLoad: loaded ? true : null, restricted, safeMode: false })
    const result = await owner(() => require('electron').ipcRenderer.invoke('vault:request', { op: 'check', handle: 'a'.repeat(43) }))
    assert.deepEqual(result, { ok: false, error: restricted ? 'Unauthorized vault request' : 'Vault is locked' })
}

const change = (owner, action) => owner(([op, id, v]) =>
    require('electron').ipcRenderer.invoke('plugin-manager:' + op, id, v), [action, name, version])

async function protectedSaves (owner) {
    const before = await fs.readFile(configFile)
    const revision = digest(before)
    const errors = await owner(async ({ config, revision }) => {
        const ipc = require('electron').ipcRenderer
        const denied = async operation => {
            try { await operation; return '' } catch (error) { return error.message }
        }
        const changes = [{ vault: {} }, { managed: true }, { teamCatalog: { pin: 'fixture' } }, { profiles: [{ type: 'ssh' }] },
            { profiles: [{ type: 'local', environment: 'prod' }] }]
        return Promise.all(changes.map(change => denied(ipc.invoke('app:save-config', JSON.stringify({ ...config, ...change }), revision))))
    }, { config, revision })
    for (const message of errors) { assert.match(message, /Restart in bundled mode/) }
    assert.deepEqual(await fs.readFile(configFile), before)
}

try {
    await copyRuntime()
    await fs.mkdir(profile)
    for (const subdir of ['AppData/Roaming', 'AppData/Local', 'Desktop', 'Documents', 'Downloads']) {
        await fs.mkdir(path.join(work, 'home', subdir), { recursive: true })
    }
    await fs.writeFile(configFile, JSON.stringify(config))
    const hash = await provision()
    await session(async owner => {
        await state(owner, false, false)
        await change(owner, 'install')
        assert.deepEqual(await activation(), { active: [hash], previous: [], revision: 1 })
        await state(owner, false, false)
        console.log('PASS approved local module staged without executing in the current workbench')
    })
    await session(async (owner, reload) => {
        await state(owner, true, true)
        await protectedSaves(owner)
        const denials = await owner(async () => {
            const profiles = window.__fixtureProfiles
            const profile = { name: 'Synthetic remote', type: 'ssh', options: {} }
            const denied = async action => {
                try { await action(); return '' } catch (error) { return error.message }
            }
            return [
                await denied(() => profiles.newProfile(profile)),
                await denied(() => profiles.newTabParametersForProfile(profile)),
                await denied(() => require('electron').ipcRenderer.invoke('managed:otp', 'fixture')),
            ]
        })
        assert.match(denials[0], /Restart in bundled mode/)
        assert.match(denials[1], /Restart in bundled mode/)
        assert.match(denials[2], /Unauthorized broker request/)
        console.log('PASS approved module initialized after authorization, vault, OTP and sensitive profiles blocked')
        // A management marker arriving after launch must revoke policy operations immediately.
        await fs.writeFile(enrollment, '1', { flag: 'wx' })
        const rejected = await owner(() => require('electron').ipcRenderer.sendSync('managed:authorize', 'connect', 'fixture'))
        assert.deepEqual(rejected, { error: 'Unauthorized policy request' })
        await assert.rejects(change(owner, 'uninstall'), /Managed installations/)
        await fs.unlink(enrollment)
        await change(owner, 'uninstall')
        assert.deepEqual(await activation(), { active: [], previous: [hash], revision: 1 })
        await state(owner, true, true)
        const refreshed = await reload()
        await state(refreshed, false, true)
        await protectedSaves(refreshed)
        console.log('PASS deactivation and reload keep the workbench restricted')
    })
    await session(async owner => {
        await state(owner, false, false)
        await change(owner, 'rollback')
        assert.deepEqual(await activation(), { active: [hash], previous: [], revision: 1 })
        await state(owner, false, false)
        console.log('PASS restart restored normal access, rollback staged the verified selection')
    })
    // Prove a newly enrolled host cannot activate even a previously approved module.
    await fs.writeFile(enrollment, '1', { flag: 'wx' })
    await session(async owner => {
        await state(owner, false, false)
        assert.equal(await owner(() => require('electron').ipcRenderer.invoke('plugin-manager:compatibility')), false)
        await assert.rejects(change(owner, 'rollback'), /Managed installations/)
        console.log('PASS managed enrollment prevented startup and rollback of the reviewed module')
    })
} finally {
    await fs.rm(work, { recursive: true, force: true, maxRetries: 12, retryDelay: 250 })
}
