// Run from src with node scripts/driver/interruptions-acceptance.mjs [path/to/GhostShell.exe].
// The only profile and vault used here are disposable. No SSH provider, external service or real device.
import assert from 'node:assert/strict'
import fs from 'node:fs'
import path from 'node:path'
import os from 'node:os'
import { launchPackaged } from './packaged-security.mjs'

const exe = process.argv[2]
const work = fs.mkdtempSync(path.join(os.tmpdir(), 'gs-local-incident-'))
const home = path.join(work, 'home')
let app
try {
    fs.mkdirSync(path.join(home,'AppData/Roaming'), { recursive:true })
    fs.mkdirSync(path.join(home,'AppData/Local'), { recursive:true })
    fs.writeFileSync(path.join(work, 'config.yaml'), JSON.stringify({
        version: 7, enableWelcomeTab: true, recoverTabs: false, showProfileTree: true, profiles: [],
        toolbox: { host: { enabled: false, pingMonitor: false } },
    }))
    app = await launchPackaged(path.resolve(exe || 'node_modules/electron/dist/electron.exe'), work, {
        ...process.env, HOME: home, USERPROFILE: home, APPDATA: path.join(home, 'AppData/Roaming'),
        LOCALAPPDATA: path.join(home,'AppData/Local'), TEMP: work, TMP: work, TMPDIR: work,
        DOTENV_CONFIG_PATH: path.join(work,'empty.env'),
        GHOSTSHELL_DEV: exe ? '' : '1', GHOSTSHELL_BUNDLED_PLUGINS_ONLY: '1',
        GHOSTSHELL_CONFIG_DIRECTORY: work, GHOSTSHELL_USER_DATA_DIRECTORY: path.join(work, 'profile'),
    }, [...(exe ? [] : [path.resolve('app')]), '--hidden'])
    const page = await app.firstWindow()
    page.on('pageerror', error => console.error('Fixture renderer error', error.message.slice(0, 240)))
    page.setDefaultTimeout(12000)
    await page.waitForSelector('profile-tree .sm-row', { timeout: 60000 })
    console.log('Disposable desktop ready')
    const run = await app.isolated(page)
    await run(async root => {
        const core = require('ghostshell-core')
        const power = require('ghostshell-power')
        const { HistoryService } = require('ghostshell-ghostline')
        const rx = require('rxjs')
        const path = require('path')
        const fs = require('fs')
        const check = (ok, reason) => { if (!ok) { throw new Error(reason) } }
        const Operations = power.default.ɵmod.declarations.find(type => type.prototype?.exportReceipt)
        check(Operations?.prototype?.openCase, 'Candidate does not have encrypted cases')
        const phrase = 'throwaway incident ' + require('crypto').randomBytes(16).toString('hex')
        const vault = new core.VaultService({ run: fn => fn(), runOutsideAngular: fn => fn() }, {},
            { open: () => { throw Error('Unexpected unlock prompt') } })
        vault.setStore(null)
        await vault.setEnabled(true, phrase)
        const config = { ready$: rx.of(true), changed$: new rx.Subject(), store: {
            security: { encryptHistory: true }, power: { operations: {} }, ghostline: { history: {} },
        } }
        const downloads = new Map()
        let upload, preview
        const platform = {
            getConfigPath: () => path.join(root, 'fixture', 'config.yaml'),
            showMessageBox: async options => {
                check(options.defaultId === 1 && options.cancelId === 1, 'Unexpected confirmation default')
                preview = options.detail
                return { response: 0 }
            },
            startDownload: async (name, mode) => {
                check(mode === 0o600, 'Private transfer permissions missing')
                return { write: data => downloads.set(name, Buffer.from(data)), close () {} }
            },
            startUpload: async () => [{ getSize: () => upload.length, readAll: async () => upload }],
        }
        fs.mkdirSync(path.dirname(platform.getConfigPath()))
        let attempts = 0
        const unexpected = () => { attempts++; throw Error('Review attempted an external action') }
        const terminal = { profile: { id: 'fixture', type: 'ssh', options: { user: 'ops', host: 'example.invalid' },
            inventory: { tenant: 'synthetic-tenant', platform: 'fixture-router', vrf: 'blue' } },
            sshSession: { authUsername: 'ops' }, session: { open: true }, sendInput: unexpected }
        const history = new HistoryService(config, vault, { notice () {} }, platform)
        await history.ready
        check(history.isEncrypted && !history.lastError, 'Encrypted history unavailable')
        const service = new power.PowerService(history, { activeTabChange$: new rx.Subject(), tabs: [] }, config, platform, vault, {})
        Object.defineProperty(service, 'activeTerminal', { get: () => terminal })
        service.send = unexpected
        const ops = new Operations({ get: () => config }, service, config,
            { openNewTabForProfile: unexpected, connect: unexpected }, platform, vault, { getCurrent: () => null })
        const call = async (name, ...args) => {
            ops.error = ''
            await ops[name](...args)
            check(!ops.error, name + ' failed. ' + ops.error)
        }
        const ipc = require('electron').ipcRenderer
        const desktop = require('@electron/remote')
        // The fixture creates its own VaultService. Mirror the desktop HostAppService listener for this instance.
        ipc.on('host:system-lock', () => { vault.lock(false) })
        ipc.on('host:vault-lock', () => { vault.lock(false) })
        const wait = async (condition, ms = 9000) => {
            const end = Date.now()+ms
            while (!condition() && Date.now()<end) { await new Promise(resolve=>setTimeout(resolve,25)) }
            check(condition(), 'Timed out waiting for condition')
        }
        const start = async () => {
            await vault.unlockWith(vault.store,phrase,1)
            await call('resumeOperations')
            if (ops.needsReview) { await call('resetRun') }
            check(!ops.locked && !ops.busy && vault.isOpen(), 'Did not unlock')
            ops.ticket = 'INC-INTERRUPTION'
            ops.commands = 'simulated edit'
            ops.caseNotes = 'private note'
        }
        const cleared = () => {
            check(ops.locked && !ops.ticket && !ops.caseNotes && !ops.result && !ops.replayText && !ops.replayActive &&
                !ops.commands && !ops.card && !ops.selected && !ops.entries.length && !ops.lastCapture && !ops.snapshots.length &&
                !ops.analyses.length && !ops.handoffText && !ops.checkpointEnabled && !ops.pathResults.length, 'Residual data')
        }
        const session = {open:true,closed$:new rx.Subject(),output$:new rx.Subject()}
        const sent = []
        const target = {profile:{type:'ssh',id:'canary',options:{host:'canary.invalid'}},session,
            frontend:{xterm:{buffer:{active:{baseY:0,cursorY:0,getLine:()=>({translateToString:()=>'lab#'})}}}},
            sendInput:line=>sent.push(line.trim())}
        const deliver = () => session.output$.next(sent.at(-1)+'\nhealthy private output\nlab#')
        ops.selected=target
        const collecting = ops.collect()
        await wait(()=>sent.length===1)
        vault.lock(false)
        deliver()
        await collecting
        cleared()
        await start()
        ops.check='show ha'
        ops.expected='healthy'
        ops.selected=target
        const change=ops.run()
        await wait(()=>sent.length===2)
        deliver()
        await wait(()=>sent.length===3)
        desktop.powerMonitor.emit('suspend')
        await wait(()=>ops.locked)
        deliver()
        await change
        desktop.powerMonitor.emit('resume')
        cleared()
        check(ops.needsReview && sent.length===3, 'Uncertain change not retained or postcheck ran')
        await start()
        let release,closed=false
        platform.startDownload=()=>new Promise(resolve=>{release=resolve})
        const pending=ops.exportRaw()
        await wait(()=>!!release)
        const worker=desktop.app.getAppMetrics().filter(m=>m.type==='Utility'&&m.name==='GhostVault')
        check(worker.length===1,'Expected only fixture worker')
        require('process').kill(worker[0].pid)
        await wait(()=>ops.locked)
        release({write:unexpected,close:()=>{closed=true}})
        await pending
        check(!attempts && closed,'Late file write')
        cleared()
        await start()
        const frames=[{elapsed:0,text:'first'},{elapsed:500,text:'second'}]
        ops.replayActive=true
        ops.replay.play(frames,1,text=>{ops.replayText+=text},()=>{ops.replayActive=false})
        check(ops.replayText==='first','Replay fixture failed to start')
        ipc.emit('host:vault-lock')
        await new Promise(resolve=>setTimeout(resolve,700))
        cleared()
        await start()
        ops.procedureText=ops.procedureExample
        ops.selected=target
        ops.check='show ha'
        ops.expected='healthy'
        const task=ops.run()
        await wait(()=>sent.length===4)
        deliver()
        await wait(()=>!!ops.card)
        ops.card.rows[0].evidence='private'
        await wait(()=>ops.locked,72000)
        await task
        cleared()
        check(sent.length===4 && !attempts,'Late execution after timed lock')
    },work)
    console.log('PASS manual lock during collection, suspend during change, utility loss at file save, peer lock during replay, one-minute lock during checklist')
} finally {
    await app?.close()
    fs.rmSync(work, { recursive: true, force: true, maxRetries: 5, retryDelay: 200 })
}
