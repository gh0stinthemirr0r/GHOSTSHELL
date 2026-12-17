import assert from 'node:assert/strict'
import { afterEach, test } from 'node:test'
import { createRequire } from 'node:module'
import { createHash } from 'node:crypto'
import { execFile } from 'node:child_process'
import { promisify } from 'node:util'
import { fileURLToPath } from 'node:url'
import { mkdir, mkdtemp, readdir, readFile, rename, rm, writeFile } from 'node:fs/promises'
import { readFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import ts from 'typescript'
import * as yaml from 'js-yaml'
import * as gv from '../src/ghostvault/index.ts'
import { VaultEndpoint, VaultEndpointError } from '../src/ghostvault/endpoint.ts'
import * as revisions from '../src/syncDocument.ts'
import * as catalogs from '../src/teamCatalog.ts'
import * as credentials from '../src/syncCredential.ts'
import * as recovery from '../src/recoverySnapshot.ts'
import { TimedReplay, reviewFrames } from '../../ghostshell-power/src/logging/timedReplay.ts'

// Load production services with their Electron/Angular UI dependencies replaced at the
// injection boundary. Cryptography, file persistence, YAML parsing and transport are real
// implementations unless a test explicitly substitutes a fault or an in-memory peer.
function service (relative: string, deps: Record<string, unknown>) {
    const path = fileURLToPath(new URL(relative, import.meta.url))
    const require = createRequire(path)
    const { outputText } = ts.transpileModule(readFileSync(path, 'utf8'), { compilerOptions: {
        module: ts.ModuleKind.CommonJS, target: ts.ScriptTarget.ES2020, experimentalDecorators: true, esModuleInterop: true,
    } })
    const resolve = (name: string) => {
        if (name === '@angular/core') {
            const noop = () => () => {}
            return { Injectable: noop, Inject: noop, Component: noop, Input: noop }
        }
        return Object.hasOwn(deps, name) ? deps[name] : require(name)
    }
    const exports = {}
    new Function('exports', 'require', outputText)(exports, resolve)
    return exports as any
}

// Give each simulated window its own real endpoint. Clone both directions as Electron does.
function mockTransport () {
    const endpoint = new VaultEndpoint()
    const error = e => ({ ok: false, error: e instanceof VaultEndpointError ? e.message : 'GhostVault operation failed' })
    return {
        send (channel) {
            assert.equal(channel, 'vault:lock')
            endpoint.lock()
        },
        sendSync (channel, request) {
            assert.equal(channel, 'vault:record')
            try { return { ok: true, value: structuredClone(endpoint.sync(structuredClone(request))) } } catch (e) { return error(e) }
        },
        async invoke (channel, request) {
            assert.equal(channel, 'vault:request')
            try { return { ok: true, value: structuredClone(await endpoint.invoke(structuredClone(request))) } } catch (e) { return error(e) }
        },
    }
}

const mockedDesktop = { get ipcRenderer () { return mockTransport() } }
const { VaultService } = service('../src/services/vault.service.ts', {
    electron: mockedDesktop,
    '../utils': { wrapPromise: (_zone, result) => result }, '../managedAccess': { requireManagedAccess: (a, resource) => enforce(a, resource) }, '../api/fileProvider': { FileProvider: class {} }, '../ghostvault': gv,
    '../components/unlockVaultModal.component': {}, '@ng-bootstrap/ng-bootstrap': {},
})

gv.KDF_PROFILES.standard = { memoryKiB: 19 * 1024, passes: 1, lanes: 1 }
const fixtures: any[] = []
let enforce = (_action, _resource) => {}
afterEach(() => {
    enforce = () => {}
    fixtures.splice(0).forEach(x => x.lock(false))
})

async function fixtureVault (created?: any) {
    const credential = created ? 'old' : 'fixture'
    const zone = { run: fn => fn(), runOutsideAngular: fn => fn() }
    const instance = new VaultService(zone, { notice () {} }, { open: () => {
        const componentInstance: any = {}
        return { componentInstance, dismiss () {}, result: Promise.resolve().then(() => componentInstance.attempt(credential)) }
    } })
    fixtures.push(instance)
    instance.setStore(created?.store ?? null)
    if (created) { await instance.unlockWith(created.store, credential) } else { await instance.setEnabled(true, credential) }
    return instance
}

test('renderer refuses to create a vault if the utility transport is unavailable', async t => {
    const original = Object.getOwnPropertyDescriptor(mockedDesktop, 'ipcRenderer')!
    Object.defineProperty(mockedDesktop, 'ipcRenderer', { configurable: true, value: undefined })
    t.after(() => Object.defineProperty(mockedDesktop, 'ipcRenderer', original))
    const instance = new VaultService({}, {}, {})
    instance.setStore(null)
    await assert.rejects(instance.setEnabled(true, 'fixture'), /broker unavailable/)
    assert.equal(instance.store, null)
    assert.equal(instance.isOpen(), false)
})

test('recovery kit save cancellation and write failures leave no stale slot, and activation requires a fresh confirmation', async () => {
    const vault = await fixtureVault()
    const previous = vault.store
    assert.equal(await vault.createRecoveryKit('cancel', async () => false), null)
    assert.equal(vault.store, previous)
    await assert.rejects(vault.createRecoveryKit('error', async () => { throw new Error('simulated disk error') }), /disk error/)
    assert.equal(vault.store, previous)
    const kit = await vault.createRecoveryKit('finished', async candidate => {
        assert.equal(vault.store, previous)
        assert.equal(candidate.vaultId, previous.id)
        return true
    })
    const slot = vault.slots.find(s => s.fingerprint === kit.fingerprint)
    assert.ok(slot)
    await vault.removeKeySlot(slot.id)
    assert.equal(vault.slots.length, 1)
    const original = vault.store
    vault.ngbModal = { open: () => ({ componentInstance: {}, result: Promise.resolve(false), dismiss () {} }) }
    await assert.rejects(vault.createRecoveryKit('no proof'), /Confirmation cancelled/)
    await assert.rejects(vault.rotateMasterKey('no proof'), /Confirmation cancelled/)
    await assert.rejects(vault.replaceCompromisedIdentity('no proof'), /Confirmation cancelled/)
    await assert.rejects(vault.signTeamCatalog(Buffer.from('catalog')), /Confirmation cancelled/)
    assert.equal(vault.store, original)
})

test('a lock invalidates pending unlock, rotation and queued edits, even before a session exists', async () => {
    const vault = await fixtureVault()
    const previous = vault.store
    vault.lock(false)
    const unlock = vault.unlockWith(previous, 'fixture')
    vault.lock(false)
    await assert.rejects(unlock, /locked or changed/)
    assert.equal(vault.isOpen(), false)
    await vault.unlockWith(previous, 'fixture')
    const signal = vault.lockEpoch
    vault.zone.runOutsideAngular = work => {
        const pending = work()
        vault.lock(false)
        return pending
    }
    const rotation = vault.rotateMasterKey('replacement')
    const edit = vault.addSecret({ type: 'ssh:password', key: { host: 'r1' }, value: 'pending' })
    await Promise.all([assert.rejects(rotation), assert.rejects(edit, /locked or changed/)])
    assert.equal(vault.lockEpoch, signal + 1)
    assert.equal(vault.isOpen(), false)
    assert.equal(vault.store, previous)
    assert.throws(() => vault.historyRecords({ kind: 'ghostline-history', fileId: 'test', vaultId: previous.id }), /locked/)
    assert.deepEqual((await gv.unlockWithPassphrase(previous, 'fixture')).contents.secrets, [])
})

test('revocable handles enforce separate history, recording and recovery purposes without raw keys', async () => {
    const vault = await fixtureVault()
    await vault.addSecret({ type: 'fixture', key: { host: 'r1' }, value: 'secret' })
    vault.lock(false)
    assert.equal(await vault.unlockWith(vault.store, 'fixture'), true)
    assert.deepEqual(await vault.openConfig(vault.store), {})
    for (const entry of ['openStore', 'sessionFor', 'reviewBundle', 'getFileKey', 'getFileKeyIfOpen', 'load', 'decrypt']) {
        assert.equal(vault[entry], undefined)
    }
    const writer = await vault.createRecording('raw')
    assert.deepEqual(Object.keys(writer).sort(), ['dispose', 'header', 'seal'])
    const line = writer.seal(0, Buffer.from('protected'))
    assert.throws(() => writer.seal(0, Buffer.from('duplicate')), /index/)
    assert.throws(() => vault.historyRecords(writer.header), /header/)
    const reader = await vault.readRecording(writer.header)
    assert.deepEqual(Object.keys(reader).sort(), ['dispose', 'open'])
    assert.equal(reader.open(0, line).toString(), 'protected')
    const header = { ...writer.header, kind: 'ghostline-history' }
    const history = vault.historyRecords(header)
    const entry = history.seal(1, Buffer.from('command'))
    header.fileId = 'different'
    assert.equal(history.open(1, entry).toString(), 'command')
    assert.throws(() => history.open(0, line), /authentication/)
    const snapshot = vault.sealRecovery(Buffer.from('scrollback'))
    assert.equal((await vault.openRecovery(snapshot)).toString(), 'scrollback')
    await assert.rejects(vault.openRecovery({ ...snapshot, fileId: 'different' }))
    history.dispose()
    assert.throws(() => history.open(1, entry), /Expired/)
    vault.lock(false)
    await vault.unlockWith(vault.store, 'fixture')
    assert.throws(() => reader.open(0, line), /Expired/)
    assert.throws(() => writer.seal(1, Buffer.from('after lock')), /Expired/)
})

test('vault edits serialize real commits, reject stale scope and preserve state after a write error', async () => {
    const vault = await fixtureVault()
    const first = { type: 'ssh:password', key: { host: 'host', user: 'op', tenant: 'a' }, value: 'marker-a' }
    const second = { ...first, key: { ...first.key, tenant: 'b' }, value: 'marker-b' }
    const published: any[] = []
    vault.contentChanged$.subscribe(() => published.push(vault.store))
    vault.bindStorage(async (build, activate) => {
        const revision = build({ theme: 'neon' })
        await new Promise(resolve => setTimeout(resolve, 2))
        activate(revision)
    }, () => {})
    await Promise.all([vault.addSecret(first), vault.addSecret(second)])
    assert.equal(published.length, 2)
    const durable = (await gv.unlockWithPassphrase(published[1], 'fixture')).contents
    assert.deepEqual(durable, { config: { theme: 'neon' }, secrets: [first, second] })
    assert.deepEqual(await vault.getSecret(first.type, second.key), second)
    assert.equal(await vault.getSecret(first.type, { user: 'op', host: 'host' }), null)
    assert.equal(await vault.getSecret(first.type, {}), null)
    assert.doesNotMatch(JSON.stringify(await vault.listSecrets()), /marker-/)
    vault.bindStorage(async build => { build(); throw new Error('write interrupted') }, () => {})
    await assert.rejects(vault.removeSecret(first.type, first.key), /interrupted/)
    assert.equal(vault.store, published[1])
    assert.equal(published.length, 2)
    assert.deepEqual(await vault.getSecret(first.type, first.key), first)
})

test('recipient transfer requires explicit selection, current review, credential proof and current export policy', async () => {
    const vault = await fixtureVault()
    const recipient = gv.generateIdentity()
    const target = gv.encodeIdentity(recipient.publicKey)
    const items = Array.from({ length: 20 }, (_, index) => {
        const host = 'router-' + (index + 1) + '-private'
        return { type: 'v', key: { host }, value: host + '-marker' }
    })
    await Promise.all(items.map(x => vault.addSecret(x)))
    const plan = await vault.previewShare(target)
    for (const invalid of [[], null, [0, 0], [20], [-1]]) {
        await assert.rejects(vault.exportSelected(target, plan, invalid, ''))
    }
    assert.equal(plan.entries.length, 20)
    assert.doesNotMatch(JSON.stringify(plan), /router-|private|marker/)
    const text = await vault.exportSelected(target, plan, [1], 'encrypted-note')
    assert.doesNotMatch(text, /marker|encrypted-note/)
    const opened = gv.openBundle(JSON.parse(text), recipient)
    assert.deepEqual(opened.content, { version: 3, note: 'encrypted-note', secrets: [items[1]] })
    const oldBundle = gv.createBundle(recipient, vault.identity, { secrets: [items[0]] }, 'older public note')
    const oldPreview = await vault.previewBundle(JSON.stringify(oldBundle))
    assert.equal(oldPreview.publicNote, true)
    assert.equal(oldPreview.note, 'older public note')
    assert.ok(oldPreview.entries[0].conflict)
    await assert.rejects(vault.exportSelected(gv.encodeIdentity(gv.generateIdentity().publicKey), plan, [1], ''), /changed/)
    let checks = 0
    enforce = () => { if (++checks > 1) { throw new Error('policy changed') } }
    await assert.rejects(vault.exportSelected(target, plan, [1], ''), /policy changed/)
    enforce = () => {}
    vault.ngbModal.open = () => ({ result: Promise.resolve(true), componentInstance: {}, dismiss () {} })
    await assert.rejects(vault.exportSelected(target, plan, [1], ''), /cancelled/)
    await vault.removeSecret('v', items[0].key)
    await assert.rejects(vault.exportSelected(target, plan, [0], ''), /changed/)
})

test('escrow and unverified legacy imports require review and only selected entries are installed', async () => {
    const source = await fixtureVault()
    const destination = await fixtureVault()
    const file = { type: 'file', key: { id: 'file-1', description: 'file' }, value: 'synthetic-marker' }
    const key = { type: 'ssh:password', key: { host: 'r2' }, value: 'synthetic-password' }
    await source.addSecret(file)
    await source.addSecret(key)
    await source.addEscrowRecipient(destination.shareableId, 'test')
    const escrow = await destination.stageEscrow(JSON.stringify(source.store))
    const legacy = await destination.stageLegacyV1(JSON.stringify(await gv.encryptLegacyV1({ secrets: [file, key] }, 'older')), 'older')
    assert.deepEqual(await destination.listSecrets(), [])
    for (const transfer of [escrow, legacy]) {
        assert.doesNotMatch(transfer.text, /synthetic-/)
        const review = await destination.previewBundle(transfer.text)
        await destination.importBundle(transfer.text, review, [transfer === escrow ? 0 : 1])
    }
    assert.deepEqual(await destination.getSecret('file', { id: 'file-1' }), file)
    assert.deepEqual(await destination.getSecret(key.type, key.key), key)
    const renamed = { ...file, key: { ...file.key, description: 'renamed' } }
    assert.throws(() => gv.describeBundleSecrets([], [file, renamed]), /duplicate/)
})

test('removal requires a verified archive and leaves identity and file keys restorable without executable settings', async () => {
    const vault = await fixtureVault()
    const secret = { type: 'ssh:password', key: { host: 'router' }, value: 'synthetic-marker' }
    let encrypted = true
    vault.bindStorage(async (build, activate) => activate(build(encrypted ? { command: 'private-setting' } : undefined)), () => {})
    await vault.addSecret(secret)
    const original = vault.identityFingerprint
    const header = { kind: 'ghostline-history', fileId: 'file-id', vaultId: vault.vaultId, created: new Date().toISOString() }
    const prior = vault.historyRecords(header).seal(1, Buffer.from('protected'))
    const archive = await vault.recoveryArchive()
    assert.doesNotMatch(archive, /synthetic-marker|private-setting/)
    await assert.rejects(vault.setEnabled(false), /archive/)
    await assert.rejects(vault.restoreArchive(archive, 'fixture'), /active vault/)
    await assert.rejects(vault.removeArchivedVault(archive + '\n'), /exact archive/)
    await assert.rejects(vault.removeArchivedVault(archive), /configuration encryption/)
    encrypted = false
    await vault.removeArchivedVault(archive)
    assert.equal(vault.isOpen(), false)
    assert.equal(vault.isEnabled(), false)
    await assert.rejects(vault.restoreArchive(archive, 'wrong'))
    assert.equal(vault.isEnabled(), false)
    await vault.restoreArchive(archive, 'fixture')
    assert.equal(vault.identityFingerprint, original)
    assert.equal(vault.historyRecords(header).open(1, prior).toString(), 'protected')
    assert.deepEqual(await vault.getSecret(secret.type, secret.key), secret)
    assert.deepEqual(await vault.openConfig(vault.store), {})
})

test('lock closes the reveal dialog, cancels pending copies and preserves unrelated clipboard changes', async () => {
    const { ShowSecretModalComponent } = service('../../ghostshell-settings/src/components/showSecretModal.component.ts', {
        'ghostshell-core': {}, '@ng-bootstrap/ng-bootstrap': {},
    })
    for (const mode of ['copied', 'replaced', 'pending']) {
        const vault = await fixtureVault()
        let current = ''
        let closed = false
        const modal = new ShowSecretModalComponent({ dismiss: () => { closed = true } }, { info () {}, error: assert.fail }, {
            setClipboard: async ({ text }) => {
                await Promise.resolve()
                current = text
            },
            clearClipboardIfMatching: async digest => {
                if (createHash('sha256').update(current).digest('hex') === digest) { current = '' }
            },
        }, { store: { security: { clipboardClearSeconds: 0 } } }, vault)
        modal.secret = { value: 'synthetic-marker' }
        const pending = modal.copySecret()
        if (mode !== 'pending') { await pending }
        if (mode === 'replaced') { current = 'unrelated' }
        vault.lock(false)
        await pending
        assert.equal(current, mode === 'replaced' ? 'unrelated' : '')
        assert.ok(closed)
        modal.ngOnDestroy()
        assert.equal(modal.secret.value, '')
    }
})

test('removal and configuration encryption changes cannot bypass review through raw YAML', async () => {
    const { ConfigService } = service('../src/services/config.service.ts', { '../api/configProvider': {} })
    const vault = await fixtureVault()
    let saves = 0
    const settings = { encrypted: true, vault: vault.store }
    const instance = Object.assign(Object.create(ConfigService.prototype), {
        _store: settings,
        applyReviewedSettings: async () => { saves++ },
    })
    await assert.rejects(instance.writeRaw(yaml.dump({ encrypted: true })), /GhostVault/)
    await assert.rejects(instance.writeRaw(yaml.dump({ ...settings, encrypted: false })), /GhostVault/)
    assert.equal(saves, 0)
    await instance.writeRaw(yaml.dump({ ...settings, appearance: { theme: 'test' } }))
    assert.equal(saves, 1)
    const original = vault.store
    await vault.addSecret({ type: 'v', key: { host: 'r1' }, value: 'test' })
    assert.throws(() => vault.prepareForReload(original), /Earlier vault revision/)
    assert.equal(vault.isOpen(), false)
})

test('private file export removes pending data on lock or cancellation and verifies the saved bytes', async t => {
    const dir = await mkdtemp(join(tmpdir(), 'ghostshell-private-export-'))
    t.after(() => rm(dir, { recursive: true, force: true }))
    const empty = class {}
    const { ElectronPlatformService } = service('../../ghostshell-electron/src/services/platform.service.ts', {
        'fontmanager-redux': {}, 'electron-promise-ipc': {}, 'mz/child_process': {}, '../../../app/lib/config': {},
        'ghostshell-core': { PlatformService: empty, FileUpload: empty, FileDownload: empty, DirectoryDownload: empty },
    })
    let filePath = ''
    const platform = Object.assign(Object.create(ElectronPlatformService.prototype), {
        configPath: join(dir, 'config.yaml'), hostWindow: { getWindow: () => null },
        electron: { dialog: { showSaveDialog: async () => ({ filePath }) } },
    })
    const data = Buffer.from('test-marker')
    const save = (check = () => {}) => platform.savePrivateFile('test.gvkit', data, check)
    assert.equal(await save(), false)
    filePath = platform.configPath
    await assert.rejects(save(), /configuration/)
    filePath = join(dir, 'test.gvkit')
    let calls = 0
    await assert.rejects(save(() => { if (++calls === 4) { throw new Error('locked') } }), /locked/)
    assert.deepEqual(await readdir(dir), [])
    assert.equal(await save(), true)
    assert.deepEqual(await readFile(filePath), data)
    assert.deepEqual(await readdir(dir), ['test.gvkit'])
})

test('settings reviews redact executable arguments and refuse to reuse credentials across inventory scopes', () => {
    const lines = revisions.reviewLaunchChanges({ command: '/home/synthetic-marker/start' }, {
        command: 'app --private synthetic-argument', proxyCommand: 'jump --token synthetic-value', args: ['synthetic-argument'],
    })
    assert.equal(lines.length, 3)
    assert.match(lines.join(), /start .* → app /)
    assert.doesNotMatch(lines.join(), /synthetic-/)
    const profile = { type: 'ssh', id: 'same', name: 'host', inventory: { tenant: 'red', vrf: 'first' }, options: { host: 'r', password: 'local-only' } }
    const options = { hotkeys: false, appearance: false }
    const local = { profiles: [profile] }
    const incoming = { profiles: [{ ...profile, inventory: { ...profile.inventory, vrf: 'other' } }] }
    assert.equal(revisions.mergePortableSettings(local, incoming, options).profiles[0].options.password, undefined)
})

test('a migrated v1 encrypted configuration exposes only settings and legacy exports omit executable configuration', async () => {
    const config = { command: 'synthetic-local-program', args: ['local-only'] }
    const secret = { type: 'legacy', key: { host: 'router' }, value: 'secret' }
    const legacy = await gv.encryptLegacyV1({ config, secrets: [secret] }, 'fixture')
    const vault = new VaultService({ run: fn => fn(), runOutsideAngular: fn => fn() }, { notice () {} }, {
        open: () => {
            const componentInstance: any = {}
            return { componentInstance, dismiss () {}, result: Promise.resolve().then(() => componentInstance.attempt('fixture')) }
        },
    })
    fixtures.push(vault)
    let saved: any
    vault.bindStorage(async (build, activate) => { saved = build(config); activate(saved) }, () => {})
    assert.deepEqual(await vault.openConfig(legacy), config)
    vault.setStore(legacy)
    await new Promise(resolve => setTimeout(resolve, 15))
    assert.equal(saved?.version, 2)
    assert.deepEqual(await vault.getSecret(secret.type, secret.key), secret)
    const exported = yaml.load(await vault.exportLegacyV1('fixture')) as any
    assert.deepEqual(await gv.decryptLegacyV1(exported.vault, 'fixture'), { config: {}, secrets: [secret] })
    assert.deepEqual(await vault.openConfig(saved), config)
})

test('recovery kit opens a verified archive, retains prior record access and rejects other vaults', async () => {
    const vault = await fixtureVault()
    const other = await fixtureVault()
    const snapshot = vault.sealRecovery(Buffer.from('restored tabs'))
    const ownKit = JSON.stringify(await vault.createRecoveryKit('offline'))
    const foreignKit = JSON.stringify(await other.createRecoveryKit('other'))
    const archive = await vault.recoveryArchive()
    await vault.removeArchivedVault(archive)
    await assert.rejects(vault.restoreArchive(archive, foreignKit, true))
    assert.equal(vault.isEnabled(), false)
    await vault.restoreArchive(archive, ownKit, true)
    assert.equal((await vault.openRecovery(snapshot)).toString(), 'restored tabs')
    vault.lock(false)
    assert.equal(await vault.unlockWithRecoveryKit(vault.store, ownKit), true)
    assert.equal((await vault.openRecovery(snapshot)).toString(), 'restored tabs')
})

test('sync service enrolls two devices, requires review, rejects tampering and resolves optimistic-write conflicts', async t => {
    const { ConfigSyncService } = service('../../ghostshell-settings/src/services/configSync.service.ts', {
        'ghostshell-core': { ...credentials, ...revisions },
    })
    const vault = await fixtureVault()
    const host = 'https://sync.test'
    const traces: string[] = []
    const makeDevice = () => {
        const device = Object.create(ConfigSyncService.prototype)
        const config = {
            encrypted: true, security: { sshPolicy: 'quantum-strict' },
            configSync: { host, credentialHost: host, anchors: {}, parts: { appearance: true, hotkeys: true } },
            profiles: [{ id: 'router', name: 'core-router', type: 'ssh', options: { host: 'router.test', password: 'local-marker' } }],
        }
        device.config = { store: config, readRaw: () => yaml.dump(device.config.store), save: async () => {},
            applyReviewedSettings: async (applied: any) => { device.config.store = applied } }
        device.vault = vault
        device.logger = { debug: x => traces.push(String(x)), error: x => traces.push(String(x)) }
        device.platform = { getSyncToken: async () => 'token-marker', getAppVersion: () => 'fixture',
            showMessageBox: async () => ({ response: 0 }) }
        return device
    }
    let content = ''
    let version = 0
    let race = false
    const original = globalThis.fetch
    t.after(() => { globalThis.fetch = original })
    globalThis.fetch = async (url, request) => {
        assert.equal(url, host + '/api/1/configs/9')
        assert.equal(request!.headers!.Authorization, 'Bearer token-marker')
        assert.equal(request!.redirect, 'error')
        if (request!.method === 'PATCH') {
            if (race || request!.headers!['If-Match'] !== '"' + version + '"') { return new Response('', { status: 412 }) }
            const body = JSON.parse(String(request!.body))
            assert.doesNotMatch(body.content, /local-marker|core-router|router.test/)
            content = body.content
            version++
        }
        return new Response(JSON.stringify({ id: 9, content }), { headers: { ETag: '"' + version + '"' } })
    }
    const a = makeDevice()
    const b = makeDevice()
    assert.ok(await a.sync(9, 'upload'))
    const first = content
    assert.ok(await b.sync(9, 'download'))
    a.config.store.profiles[0].name = 'modified-router'
    race = true
    await assert.rejects(a.sync(9, 'upload'), /changed/)
    assert.equal(content, first)
    race = false
    assert.ok(await a.sync(9, 'upload'))
    b.config.store.profiles[0].name = 'local edit'
    assert.equal(await b.sync(9, 'auto'), false)
    assert.match(b.status, /Local and remote/)
    b.platform.showMessageBox = async () => ({ response: 1 })
    assert.equal(await b.sync(9, 'download'), false)
    assert.equal(b.config.store.profiles[0].name, 'local edit')
    b.platform.showMessageBox = async () => ({ response: 0 })
    assert.ok(await b.sync(9, 'download'))
    assert.deepEqual(JSON.parse(JSON.stringify(b.config.store.profiles)), a.config.store.profiles)
    const verified = content
    content = first
    await assert.rejects(b.sync(9, 'download'), /Stale/)
    content = 'encrypted: false'
    await assert.rejects(b.sync(9, 'download'), /Unsigned/)
    const modified = JSON.parse(verified)
    modified.payload.ciphertext = modified.payload.ciphertext.slice(4)
    content = JSON.stringify(modified)
    await assert.rejects(b.sync(9, 'download'), /signature/)
    assert.equal(b.config.store.encrypted, true)
    assert.doesNotMatch(traces.join(), /local-marker|token-marker|modified-router|router.test/)
})

test('bundle review and cancellation preserve secrets, stale preview fails, and case signatures bind the claimed identity', async () => {
    const destination = await fixtureVault()
    const sender = await fixtureVault()
    const destinationId = destination.shareableId
    const old = { type: 'ssh:password', key: { host: 'router' }, value: 'old marker' }
    await destination.addSecret(old)
    const original = await destination.exportBackup()
    await destination.importBundle(original, await destination.previewBundle(original), [0])
    await sender.addSecret({ ...old, value: 'replacement marker' })
    await sender.addSecret({ ...old, key: { host: 'router2' } })
    const incoming = await sender.exportSelected(destinationId, await sender.previewShare(destinationId), [0, 1], 'handoff')
    assert.doesNotMatch(incoming, /handoff|replacement marker/)
    const before = JSON.stringify(destination.store)
    const preview = await destination.previewBundle(incoming)
    assert.equal(before, JSON.stringify(destination.store))
    assert.notEqual(preview.destination, preview.senderFingerprint)
    assert.doesNotMatch(JSON.stringify(preview), /old marker|replacement marker/)
    assert.deepEqual(preview.entries.map(e => e.conflict), [true, false])
    assert.equal((await destination.importBundle(incoming, preview, [1])).added, 1)
    assert.equal((await destination.getSecret(old.type, old.key)).value, 'old marker')
    await assert.rejects(destination.importBundle(incoming, preview, [0]), /changed/)
    const bytes = Buffer.from('case')
    const evidence = await sender.signCaseEvidence(bytes)
    assert.ok(VaultService.verifyCaseEvidence(bytes, evidence))
    assert.equal(VaultService.verifyCaseEvidence(Buffer.from('tampered'), evidence), false)
    assert.equal(VaultService.verifyCaseEvidence(bytes, { ...evidence, signer: { ...evidence.signer, kem: destination.identity.kem } }), false)
})

test('team catalogs converge after reconnect, survive restart, expire offline and reject local policy substitution', async () => {
    const { TeamCatalogService } = service('../src/services/teamCatalog.service.ts', { '../ghostvault': gv, '../teamCatalog': catalogs, '../syncDocument': revisions })
    const vault = await fixtureVault()
    const device = () => ({ store: { teamCatalog: { cached: null, pin: '', endpoint: '', anchors: {} } }, save: async () => {} })
    const make = (settings: any) => new TeamCatalogService(settings, vault)
    const a = device()
    const b = device()
    const first = await make(a).sign('NOC', 1, { profiles: [{ name: 'Router', id: 'r1', host: 'r1.test' }], runbooks: [],
        probes: [{ name: 'Version', networkOS: 'ios', command: 'show version' }], devices: [{ name: 'IOS', networkOS: 'ios', probes: ['Version'] }] })
    const apply = (cfg, signed) => make(cfg).apply(signed, vault.identityFingerprint, revisions.syncDigest(cfg.store.teamCatalog), '')
    await apply(a, first)
    await apply(b, first)
    const next = await make(a).sign('NOC', 2, { ...first.document.content, runbooks: [{ name: 'Change', text: 'Check peer reachability.' }] })
    await apply(a, next)
    assert.deepEqual(make(b).getCurrent(), first.document.content)
    await apply(b, next)
    assert.deepEqual(make(a).profiles(), make(b).profiles())
    assert.deepEqual(make({ store: JSON.parse(JSON.stringify(b.store)) }).getCurrent(), next.document.content)
    await assert.rejects(apply(b, first), /Stale/)
    assert.throws(() => catalogs.verifyCatalog(next, vault.identityFingerprint, undefined, Date.parse(next.document.expires)), /validity/)
    assert.throws(() => catalogs.verifyCatalog(next, 'untrusted'), /publisher/)
    const altered = structuredClone(next)
    altered.document.content.profiles[0].securityPolicy = 'legacy'
    await assert.rejects(apply(b, altered), /destination/)
    assert.deepEqual(make(b).getCurrent(), next.document.content)
})

test('independent app processes serialize revision checks, reject a stale writer and recover after an abrupt exit', async t => {
    const dir = await mkdtemp(join(tmpdir(), 'ghostshell-process-cas-'))
    t.after(() => rm(dir, { recursive: true, force: true }))
    const script = new URL('../../scripts/test-register.mjs', import.meta.url).href
    const module = new URL('../../app/lib/config.ts', import.meta.url).href
    const path = join(dir, 'config.yaml')
    const initial = 'owner: initial\n'
    await writeFile(path, initial)
    const run = (body: string) => promisify(execFile)(process.execPath, [
        '--import', script, '--input-type=module', '-e', 'import { configPath, saveConfig } from ' + JSON.stringify(module) + '\n' + body,
    ], { env: { ...process.env, GHOSTSHELL_CONFIG_DIRECTORY: dir }, windowsHide: true, timeout: 30000 })
    await run("const db = new (process.getBuiltinModule('node:sqlite').DatabaseSync)(configPath + '.writer.sqlite'); db.exec('BEGIN IMMEDIATE'); process.exit(0)")
    const revision = createHash('sha256').update(initial).digest('hex')
    const attempt = (owner: string) => run('try { await saveConfig(' + JSON.stringify('owner: ' + owner + '\n') +
        ', ' + JSON.stringify(revision) + '); console.log("saved") } catch (e) { console.log(e.message) }')
    const results = await Promise.all([attempt('first'), attempt('second')])
    assert.equal(results.filter(result => result.stdout.trim() === 'saved').length, 1)
    assert.equal(results.filter(result => /changed on disk/.test(result.stdout)).length, 1)
    const primary = await readFile(path, 'utf8')
    assert.match(primary, /^owner: (first|second)\n$/)
    assert.equal(await readFile(path + '.backup', 'utf8'), primary)
    await assert.rejects(run("await saveConfig('owner: stale')"), /changed on disk/)
    assert.equal(await readFile(path, 'utf8'), primary)
})

test('legacy migration only seeds a new installation and cannot overwrite an active GhostVault', async t => {
    const dir = await mkdtemp(join(tmpdir(), 'ghostshell-migration-'))
    const prior = process.env.GHOSTSHELL_CONFIG_DIRECTORY
    process.env.GHOSTSHELL_CONFIG_DIRECTORY = join(dir, 'active')
    t.after(async () => {
        if (prior === undefined) { delete process.env.GHOSTSHELL_CONFIG_DIRECTORY } else { process.env.GHOSTSHELL_CONFIG_DIRECTORY = prior }
        await rm(dir, { recursive: true, force: true })
    })
    const { loadConfig, configPath } = service('../../app/lib/config.ts', {})
    await mkdir(join(dir, 'terminus'))
    const source = join(dir, 'terminus', 'config.yaml')
    await writeFile(source, 'origin: legacy')
    assert.equal(loadConfig().origin, 'legacy')
    await writeFile(configPath, 'vault: { id: active }')
    await writeFile(source, 'origin: changed')
    assert.equal(loadConfig().vault.id, 'active')
})

test('power loss before vault replacement publication retains the old vault and retry commits a readable new epoch', async t => {
    const dir = await mkdtemp(join(tmpdir(), 'ghostshell-rotation-test-'))
    const priorDir = process.env.GHOSTSHELL_CONFIG_DIRECTORY
    process.env.GHOSTSHELL_CONFIG_DIRECTORY = dir
    t.after(async () => {
        if (priorDir === undefined) { delete process.env.GHOSTSHELL_CONFIG_DIRECTORY } else { process.env.GHOSTSHELL_CONFIG_DIRECTORY = priorDir }
        await rm(dir, { recursive: true, force: true })
    })
    let interrupt = false
    const requireApp = createRequire(new URL('../../app/package.json', import.meta.url))
    const atomic = requireApp('atomically')
    const writer = service('../../app/lib/config.ts', { atomically: { writeFile: async (file: string, ...args) => {
        if (file.endsWith('config.yaml') && interrupt) { throw new Error('simulated interruption after backup') }
        await atomic.writeFile(file, ...args)
    } } })
    const { ConfigService } = service('../src/services/config.service.ts', { '../api/configProvider': {} })
    const content = { config: { profiles: [{ id: 'r1' }] }, secrets: [{ type: 'test', key: {}, value: 'marker' }] }
    const original = await gv.createVault(content, 'old')
    const vault = await fixtureVault(original)
    let activated = false
    const config = Object.assign(Object.create(ConfigService.prototype), { writes: Promise.resolve(), _store: {
        encrypted: true, configSync: { host: 'https://sync.test' }, vault: original.store, profiles: [{ id: 'r1' }],
    }, platform: { saveConfig: content => writer.saveConfig(content, createHash('sha256').update(readFileSync(writer.configPath)).digest('hex')) }, emitChange () {} })
    config.store = config._store
    await writer.saveConfig(yaml.dump({ encrypted: true, configSync: config.store.configSync, vault: original.store }))
    vault.bindStorage(config.persistVault.bind(config), () => {})
    vault.identityChanged$.subscribe(() => { activated = true })
    interrupt = true
    await assert.rejects(vault.replaceCompromisedIdentity('new'), /interruption/)
    assert.equal(activated, false)
    const restart = yaml.load(await readFile(writer.configPath, 'utf8')) as any
    assert.equal(restart.vault.id, original.store.id)
    assert.deepEqual((await gv.unlockWithPassphrase(restart.vault, 'old')).contents, content)
    interrupt = false
    await vault.replaceCompromisedIdentity('new')
    assert.equal(activated, true)
    const completed = yaml.load(await readFile(writer.configPath, 'utf8')) as any
    assert.equal(completed.encrypted, true)
    assert.notEqual(completed.vault.id, original.store.id)
    assert.deepEqual((await gv.unlockWithPassphrase(completed.vault, 'new')).contents, content)
    assert.deepEqual(yaml.load(await readFile(writer.configPath + '.backup', 'utf8')), completed)
})

test('recovery service restarts a split layout after legacy migration, vault lock and authenticated scrollback', async t => {
    const values = new Map<string, string>()
    const storage = { getItem: (k: string) => values.get(k) ?? null, setItem: (k: string, v: string) => values.set(k, v), removeItem: (k: string) => values.delete(k) }
    const prior = Object.getOwnPropertyDescriptor(globalThis, 'localStorage')
    Object.defineProperty(globalThis, 'localStorage', { configurable: true, value: storage })
    t.after(() => { if (prior) { Object.defineProperty(globalThis, 'localStorage', prior) } else { Reflect.deleteProperty(globalThis, 'localStorage') } })
    const { TabRecoveryService } = service('../src/services/tabRecovery.service.ts', { '../api/tabRecovery': {}, '../ghostvault': gv, '../recoverySnapshot': recovery })
    const store = { recoverTabs: true, encryptedTabRecovery: false }
    const config = { changed$: { subscribe () {} }, store, enabledServices: x => x }
    const inventory = [{ id: 'r1', type: 'ssh' }, { id: 'sh', type: 'local' }]
    const provider = { applicableTo: () => true, recover: token => ({ inputs: { token } }) }
    const vault = await fixtureVault()
    let enabled = true
    vault.isEnabled = () => enabled
    const restart = () => new TabRecoveryService([provider], config, { get: () => ({ getProfiles: () => inventory }) }, vault, { create: () => ({ warn () {} }) })
    const snapshot = { type: 'app:split-tab', children: [
        { type: 'app:ssh-tab', savedState: 'screen-marker', profile: { ...inventory[0], options: { password: 'profile-marker' } } },
        { type: 'app:local-tab', profile: inventory[1] },
    ], orientation: 'v', ratios: [0.25, 0.75] }
    storage.setItem('tabsRecovery', JSON.stringify([snapshot]))
    const restored = (await restart().recoverTabs())[0].inputs.token
    assert.equal(storage.getItem('tabsRecovery'), null)
    assert.doesNotMatch(storage.getItem('tabsRecoveryV2'), /screen-marker|profile-marker/)
    assert.deepEqual(restored.ratios, snapshot.ratios)
    assert.equal(restored.children[0].profile, inventory[0])
    const instance = restart()
    instance.enabled = true
    store.encryptedTabRecovery = true
    const tab = { title: 'title-marker', getRecoveryToken: () => structuredClone(snapshot) }
    const ephemeral = { getRecoveryToken: () => ({ type: 'app:ssh-tab', profile: { id: 'never', ephemeral: true }, savedState: 'ephemeral-marker' }) }
    await instance.saveTabs([tab, ephemeral])
    assert.doesNotMatch(storage.getItem('tabsRecoveryV2'), /screen-marker|profile-marker|ephemeral-marker|title-marker/)
    const full = await restart().recoverTabs()
    assert.equal(full.length, 1)
    assert.equal(full[0].inputs.token.children[0].savedState, 'screen-marker')
    const pending = instance.saveTabs([])
    vault.lock(false)
    await vault.unlockWith(vault.store, 'fixture')
    await pending
    const sealed = storage.getItem('tabsRecoveryV2')
    assert.ok(JSON.parse(sealed).box)
    enabled = false
    assert.equal((await restart().recoverTabs())[0].inputs.token.children[0].savedState, undefined)
    await instance.saveTabs([])
    assert.equal(storage.getItem('tabsRecoveryV2'), sealed)
    enabled = true
    vault.lock(false)
    vault.ngbModal.open = () => { throw new Error('unlock cancelled') }
    const metadata = (await restart().recoverTabs())[0].inputs.token
    assert.equal(metadata.children[0].savedState, undefined)
    assert.deepEqual(metadata.ratios, snapshot.ratios)
    await instance.saveTabs([])
    assert.ok(JSON.parse(storage.getItem('tabsRecoveryV2')).box)
    store.recoverTabs = false
    await instance.saveTabs([])
    assert.equal(values.size, 0)
})

test('Electron keytar migration clears both real files, supports a subsequent authenticated request and rejects stale cross-window saves',
    { skip: process.platform !== 'win32' }, async t => {
        const dir = await mkdtemp(join(tmpdir(), 'ghostshell-storage-test-'))
        const priorDir = process.env.GHOSTSHELL_CONFIG_DIRECTORY
        process.env.GHOSTSHELL_CONFIG_DIRECTORY = dir
        t.after(async () => {
            if (priorDir === undefined) { delete process.env.GHOSTSHELL_CONFIG_DIRECTORY } else { process.env.GHOSTSHELL_CONFIG_DIRECTORY = priorDir }
            await rm(dir, { recursive: true, force: true })
        })
        const appConfig = service('../../app/lib/config.ts', {})
        const requireApp = createRequire(new URL('../../app/package.json', import.meta.url))
        const keytar = requireApp('keytar')
        const empty = class {}
        const { ElectronPlatformService } = service('../../ghostshell-electron/src/services/platform.service.ts', {
            'keytar': keytar, 'fontmanager-redux': {}, 'electron-promise-ipc': {}, 'mz/child_process': {}, '../../../app/lib/config': appConfig,
            'ghostshell-core': { ...credentials, PlatformService: empty, FileUpload: empty, FileDownload: empty, DirectoryDownload: empty },
        })
        const platform = () => Object.assign(Object.create(ElectronPlatformService.prototype), {
            configPath: appConfig.configPath, hostApp: { saveConfig: appConfig.saveConfig }, showMessageBox: async () => ({ response: 0 }),
        })
        const endpoint = 'https://fixture.invalid'
        const token = 'synthetic-' + gv.randomBytes(16).toString('hex')
        const legacy = yaml.dump({ configSync: { host: endpoint, token } })
        await writeFile(appConfig.configPath, legacy)
        await writeFile(appConfig.configPath + '.backup', legacy)
        const initial = platform()
        t.after(() => keytar.deletePassword(initial.syncCredentialService, endpoint))
        await initial.loadConfig()
        assert.equal(await platform().getSyncToken(endpoint), token)
        const { ConfigSyncService } = service('../../ghostshell-settings/src/services/configSync.service.ts', {
            'ghostshell-core': { ...credentials, ...revisions },
        })
        const client = Object.assign(Object.create(ConfigSyncService.prototype), { platform: platform(),
            config: { store: yaml.load(await initial.loadConfig()) }, logger: { debug () {}, error () {} } })
        const original = globalThis.fetch
        t.after(() => { globalThis.fetch = original })
        globalThis.fetch = async (_url, request) => {
            assert.equal(request!.headers!.Authorization, 'Bearer ' + token)
            return new Response('{"id":42}')
        }
        assert.equal((await client.getUser()).id, 42)
        for (const path of [appConfig.configPath, appConfig.configPath + '.backup']) {
            assert.equal((await readFile(path, 'utf8')).includes(token), false)
        }
        const other = platform()
        await other.loadConfig()
        await initial.saveConfig(yaml.dump({ version: 8, owner: 'first' }))
        await assert.rejects(other.saveConfig(yaml.dump({ version: 8, owner: 'stale' })), /changed on disk/)
        assert.match(await readFile(appConfig.configPath, 'utf8'), /first/)
        // Some old installs already sanitized the authoritative file but retained a token in .backup.
        await writeFile(appConfig.configPath + '.backup', legacy)
        await platform().loadConfig()
        assert.equal((await readFile(appConfig.configPath + '.backup', 'utf8')).includes(token), false)
        await writeFile(appConfig.configPath, legacy)
        const unavailable = platform()
        unavailable.setSyncToken = async () => { throw new Error('unavailable') }
        const safe = yaml.load(await unavailable.loadConfig()) as any
        assert.equal(safe.configSync.auto, false)
        assert.equal(safe.configSync.credentialHost, undefined)
        assert.equal((await readFile(appConfig.configPath + '.backup', 'utf8')).includes(token), false)
    })

test('offline audit retries a lost durable acknowledgement and retains one ordered, redacted event per action', async t => {
    const dir = await mkdtemp(join(tmpdir(), 'ghostshell-siem-test-'))
    t.after(() => rm(dir, { recursive: true, force: true }))
    const key = gv.randomBytes(32)
    const aad = Buffer.from('fixture-os-storage')
    const safeStorage = { isEncryptionAvailable: () => true, getSelectedStorageBackend: () => 'fixture',
        encryptString: text => Buffer.from(JSON.stringify(gv.seal(key, Buffer.from(text), aad))),
        decryptString: bytes => gv.open(key, JSON.parse(bytes.toString()), aad).toString() }
    const policy = { actor: 'test-actor', issuer: 'test-signer', tenant: 'A', revision: 7, siemURL: 'https://collector.example/events' }
    const restart = () => service('../../app/lib/managedAudit.ts', { electron: { app: { getPath: () => dir }, safeStorage },
        '../../ghostshell-core/src/managedAccess': { managedPolicy: () => policy } })
    let audit = restart()
    const spool = join(dir, 'managed-audit')
    for (const result of ['allowed','accepted','failed','unknown']) {
        audit.recordManagedEvent('change', 'synthetic-host-password-secret', result, 'CHG-42', 'ssh')
    }
    const pending = (await readdir(spool)).sort()
    for (const file of pending) { assert.doesNotMatch(await readFile(join(spool, file), 'utf8'), /CHG-42|synthetic-host|test-actor|accepted/) }
    await rename(join(spool, pending[3]), join(spool, pending[3].replace('.event', '.tmp')))
    let state = 'offline'
    const delivered = new Map<string, any>()
    const attempts: string[] = []
    const original = globalThis.fetch
    t.after(() => { globalThis.fetch = original })
    globalThis.fetch = async (url, request) => {
        assert.equal(String(url), policy.siemURL)
        if (state === 'offline') { throw new Error('outage') }
        const body = String(request!.body)
        assert.doesNotMatch(body, /synthetic-host-password-secret/)
        const event = JSON.parse(body)
        assert.equal(event.id, request!.headers!['Idempotency-Key'])
        attempts.push(event.id)
        if (!delivered.has(event.id)) { delivered.set(event.id, event) }
        if (state === 'lost-ack') { throw new Error('socket lost after commit') }
        if (state === 'queued') { return new Response(JSON.stringify({ id: event.id }), { status: 202 }) }
        return new Response(JSON.stringify({ id: event.id }))
    }
    await assert.rejects(audit.flushManagedAudit(), /outage/)
    state = 'lost-ack'
    await assert.rejects(audit.flushManagedAudit(), /after commit/)
    state = 'queued'
    await assert.rejects(audit.flushManagedAudit(), /acknowledgement/)
    audit = restart()
    state = 'connected'
    await audit.flushManagedAudit()
    assert.equal(delivered.size, 4)
    assert.equal(attempts.length, 6)
    const events = [...delivered.values()]
    assert.deepEqual(events.map(x => x.result), ['allowed','accepted','failed','unknown'])
    assert.deepEqual(events.map(x => x.sequence), events.map(x => x.sequence).sort((a, b) => a-b))
    assert.ok(events.every(x => x.policyDecision === 'allowed' && x.ticket === 'CHG-42' && x.transport === 'ssh' && x.actor === 'test-actor'))
    const archived = await readdir(spool)
    assert.ok(archived.every(f => f.endsWith('.acked')))
    const older = (Date.now() - 31 * 86400000) + archived[0].slice(archived[0].indexOf('-'))
    await rename(join(spool, archived[0]), join(spool, older))
    await audit.flushManagedAudit()
    assert.equal((await readdir(spool)).length, 3)
})

test('timed evidence replay authenticates frame order, detects a missing close, masks arbitrary secrets and stops future callbacks', async () => {
    const { createLogSealer, decryptLog } = service('../../ghostshell-power/src/logging/logSealer.ts', { 'ghostshell-core': { GhostVault: gv } })
    const vault = await fixtureVault()
    const sealer = await createLogSealer(vault, 'raw')
    const frames = [sealer.headerLine, sealer.seal(0, Buffer.from('secret-marker\x1b]52;c;copy\x07')),
        sealer.seal(1, Buffer.from('GHOSTVAULT-END')), sealer.end(2)]
    sealer.dispose()
    const log = await decryptLog(vault, frames.join('\n'))
    assert.ok(log.complete)
    assert.equal(log.frames.length, 2)
    assert.match(log.data.toString(), /secret-marker/)
    assert.doesNotMatch(JSON.stringify(reviewFrames(log, false)), /secret-marker|copy|GHOSTVAULT-END/)
    assert.doesNotMatch(JSON.stringify(reviewFrames(log, true)), /copy/)
    assert.equal((await decryptLog(vault, frames.slice(0, 3).join('\n'))).complete, false)
    await assert.rejects(decryptLog(vault, [frames[0], frames[2], frames[1], frames[3]].join('\n')), /authentication/)
    const replay = new TimedReplay()
    const shown: string[] = []
    replay.play([{ elapsed: 0, text: 'first' }, { elapsed: 25, text: 'later' }], 1, x => shown.push(x), () => {})
    replay.stop()
    await new Promise(resolve => setTimeout(resolve, 35))
    assert.deepEqual(shown, ['first'])
    await new Promise<void>(resolve => replay.play([{ elapsed: 8, text: 'done' }], 4, x => shown.push(x), resolve))
    assert.deepEqual(shown, ['first', 'done'])
})
