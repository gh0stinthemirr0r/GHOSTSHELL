import assert from 'node:assert/strict'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import { setTimeout as delay } from 'node:timers/promises'
import { launchPackaged } from './packaged-security.mjs'

// Only exercise the hidden application launched here, never an existing profile.
const work = fs.mkdtempSync(path.join(os.tmpdir(), 'gs-vault-isolation-'))
const exe = process.argv[2]
let app
try {
    fs.writeFileSync(path.join(work, 'config.yaml'), JSON.stringify({
        version: 7, enableWelcomeTab: true, recoverTabs: false, showProfileTree: true, profiles: [],
        toolbox: { host: { enabled: false, pingMonitor: false } },
    }))
    app = await launchPackaged(path.resolve(exe || 'node_modules/electron/dist/electron.exe'), work, {
        ...process.env, GHOSTSHELL_DEV: exe ? '' : '1', GHOSTSHELL_CONFIG_DIRECTORY: work,
        GHOSTSHELL_USER_DATA_DIRECTORY: path.join(work, 'profile'),
    }, [...(exe ? [] : [path.resolve('app')]), '--hidden'])
    async function ready (page) {
        await page.waitForSelector('profile-tree .sm-row', { timeout: 45000 })
        return app.isolated(page)
    }
    const page = await app.firstWindow()
    const a = await ready(page)
    const workers = () => a(() => require('@electron/remote').app.getAppMetrics()
        .filter(m => m.type === 'Utility' && m.name === 'GhostVault').map(m => m.pid))
    async function expectWorkers (count) {
        for (let i = 0; i < 80; i++) {
            const pids = await workers()
            if (pids.length === count) { return pids }
            await delay(75)
        }
        throw new Error('Expected ' + count + ' GhostVault processes, saw ' + (await workers()).length)
    }
    const call = (run, request) => run(req => require('electron').ipcRenderer.invoke('vault:request', req), request)
    const create = { op: 'create', passphrase: 'disposable vault fixture', profile: 'standard', minutes: 2 }
    assert.deepEqual(await workers(), [])
    const result = await call(a, create)
    assert.equal(result.ok, true, result.error)
    const state = result.value
    assert.deepEqual(Object.keys(state).sort(), ['handle', 'store'])
    assert.doesNotMatch(JSON.stringify(state), /masterKey|keyring|mldsa87Seed|mlkem1024Seed|disposable vault fixture/)
    const [first] = await expectWorkers(1)
    assert.ok(first > 0 && first !== await a(() => process.pid))
    const secret = { type: 'test', key: { id: 'one' }, value: 'test only' }
    state.store = (await call(a, { ...state, op: 'add', secret })).value.store
    assert.deepEqual((await call(a, { ...state, op: 'list' })).value, [{ ...secret, value: '' }])
    assert.deepEqual((await call(a, { ...state, op: 'getSecret', type: secret.type, key: secret.key })).value, secret)
    const check = { ...state, op: 'check' }
    assert.equal((await a(req => require('electron').ipcRenderer.sendSync('vault:record', req), check)).ok, false)
    const other = app.waitForEvent('window', { timeout: 20000 })
    await a(() => { require('electron').ipcRenderer.send('app:new-window') })
    const pageB = await other
    const b = await ready(pageB)
    assert.equal((await call(b, check)).ok, false)
    assert.deepEqual(await workers(), [first])
    const peer = await call(b, create)
    assert.ok(peer.ok)
    assert.equal((await call(b, check)).ok, false)
    assert.equal((await call(a, { ...peer.value, op: 'check' })).ok, false)
    assert.ok((await call(a, check)).ok)
    assert.ok((await expectWorkers(2)).includes(first))
    await pageB.reload()
    const reloaded = await ready(pageB)
    assert.deepEqual(await expectWorkers(1), [first])
    assert.equal((await call(reloaded, { ...peer.value, op: 'check' })).ok, false)
    console.log('PASS per-window process ownership, metadata, restricted sync calls and reload revocation')

    // Terminate only our utility, after the next derivation has begun.
    const stalled = await a(async ({ pid, req }) => {
        const { app } = require('@electron/remote')
        const { ipcRenderer } = require('electron')
        let revoked = false
        ipcRenderer.once('host:vault-lock', () => { revoked = true })
        ipcRenderer.once('vault:progress', () => {
            const mine = app.getAppMetrics().find(m => m.type === 'Utility' && m.name === 'GhostVault' && m.pid === pid)
            if (mine) { require('process').kill(mine.pid) }
        })
        const reply = await ipcRenderer.invoke('vault:request', req)
        for (let i = 0; !revoked && i < 60; i++) { await new Promise(resolve => setTimeout(resolve, 50)) }
        return { ok: reply.ok, revoked }
    }, { pid: first, req: create })
    assert.deepEqual(stalled, { ok: false, revoked: true })
    await expectWorkers(0)
    assert.equal((await call(a, check)).ok, false)
    const fresh = await call(a, { ...create, op: 'unlock', store: state.store })
    assert.ok(fresh.ok)
    assert.notEqual(fresh.value.handle, state.handle)
    assert.equal((await call(a, check)).ok, false)
    assert.ok((await call(a, { ...fresh.value, op: 'check' })).ok)
    assert.ok((await call(reloaded, create)).ok)
    await expectWorkers(2)
    await a(() => { require('electron').ipcRenderer.send('app:lock-vault') })
    await expectWorkers(0)
    console.log('PASS crash cancellation during derivation, fresh unlock, stale handle rejection and global lock')
    // Simulate notifications in the fixture only. Do not suspend or lock the computer.
    const signal = name => a(event => { require('@electron/remote').powerMonitor.emit(event) }, name)
    assert.ok((await call(a, create)).ok)
    await signal('lock-screen')
    await expectWorkers(0)
    await signal('suspend')
    await signal('unlock-screen')
    assert.equal((await call(a, create)).ok, false)
    await signal('resume')
    await expectWorkers(0)
    assert.ok((await call(a, create)).ok)
    await signal('suspend')
    await expectWorkers(0)
    await signal('resume')
    console.log('PASS simulated screen lock, suspend and overlapping resume events')

    const recovery = await a(async () => {
        const { VaultService } = require('ghostshell-core')
        const zone = { run: fn => fn(), runOutsideAngular: fn => fn() }
        let credential = 'test fixture A'
        let approvals = 0
        const service = new VaultService(zone, { notice () {} }, { open: () => {
            const componentInstance = {}
            approvals++
            return { componentInstance, dismiss () {}, result: Promise.resolve().then(() => componentInstance.attempt(credential)) }
        } })
        service.setStore(null)
        await service.setEnabled(true, credential)
        const secret = { type: 'test', key: { id: 'fixture' }, value: 'synthetic item' }
        await service.addSecret(secret)
        const revision = service.generation
        const canceled = await service.createRecoveryKit('cancel', async () => false)
        const unchanged = canceled === null && service.generation === revision && service.slots.length === 1
        let saved = ''
        const kit = await service.createRecoveryKit('offline', async item => {
            saved = JSON.stringify(item)
            return service.generation === revision
        })
        const active = service.slots.some(s => s.fingerprint === kit?.fingerprint)
        const old = credential
        await service.rotateMasterKey('test fixture B')
        credential = 'test fixture B'
        service.lock(false)
        const outdatedRejected = await service.unlockWith(service.store, old).then(() => false, () => true)
        const unlocked = await service.unlockWithRecoveryKit(service.store, saved)
        const recovered = (await service.getSecret(secret.type, secret.key))?.value === secret.value
        const slot = service.slots.find(s => s.fingerprint === kit?.fingerprint)
        await service.removeKeySlot(slot.id)
        service.lock(false)
        const revoked = await service.unlockWithRecoveryKit(service.store, saved).then(() => false, () => true)
        const rekeyed = await service.unlockWith(service.store, credential)
        service.lock(false)
        return { unchanged, active, outdatedRejected, unlocked, recovered, revoked, rekeyed, approvals }
    })
    assert.deepEqual(recovery, {
        unchanged: true, active: true, outdatedRejected: true, unlocked: true, recovered: true,
        revoked: true, rekeyed: true, approvals: 4,
    })
    await expectWorkers(0)
    console.log('PASS real renderer confirmation, kit cancellation, rotation, recovery, slot revocation and re-unlock')
} finally {
    await app?.close()
    fs.rmSync(work, { recursive: true, force: true, maxRetries: 8, retryDelay: 250 })
}
