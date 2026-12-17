// Run from src with node scripts/driver/branch-acceptance.mjs [path/to/GhostShell.exe].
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
        ops.ticket = 'INC-PORTAL-LAB'
        ops.caseNotes = 'operator only marker 45299'
        await call('saveCase')
        const host = 'payroll.example.invalid'
        const time = '2026-12-16T12:00:00Z'
        for (const vantage of ['Office','VPN']) {
            const run = { time, runId:'report-'+vantage, tenant:'lab', vrf:'blue', vantage,
                destination:host, port:443, status:'observed', ticket:ops.ticket }
            const peers = ['198.51.100.9','2001:db8::5']
            ops.offline = JSON.stringify([{...run,test:'Address resolution',output:peers.join('\n')},...peers.flatMap((peer,i)=>{
                const attempt = { ...run, peer, attemptId:'try-'+i }
                const fail = vantage==='VPN' && i===1
                return [ { ...attempt,test:'Route',output:'dev eth0' },
                    { ...attempt,test:'TCP',output:fail?'Timed out':'Connected',status:fail?'unresolved':'observed' },
                    ...(!fail?[{ ...attempt,test:'TLS',sni:host,output:'OK' }]:[]) ]
            })])
            await call('attachReport')
        }
        check(ops.attempts.filter(r=>r.tcp==='observed').length === 3 && ops.attempts.some(r=>r.family==='IPv6' &&
            r.vantage.endsWith('VPN') && r.tcp==='unresolved' && r.tls==='untested'), 'Path mismatch')
        const fw = {version:1,tenant:'lab',vrf:'blue',device:'edge',time,kind:'firewall',protocol:'tcp',source:'2001:db8::1',
            destination:'2001:db8::5',sourcePort:50441,port:443,zoneIn:'VPN',zoneOut:'portal',action:'allow',rule:'Web'}
        ops.inputText = JSON.stringify([fw])
        await call('parseEvents')
        check(ops.flow.policy[0].includes('allow') && ops.flow.reply.includes('No matching return'), 'Unexpected return conclusion')
        await call('pinAnalysis','Event source',ops.observed.source)
        ops.handoff = { facts:'Office and VPN IPv4 succeeded', unresolved:'VPN IPv6 timed out', nextAction:'Request the return log', includePaths:true }
        await call('previewBrief')
        check(!ops.handoffText.includes(host) && !ops.handoffText.includes(ops.caseNotes), 'Raw data exposed')
        const sent = []
        const device = id => {
            const session = {open:true,closed$:new rx.Subject(),output$:new rx.Subject()}
            const frontend = {getSelection:()=> 'approved evidence selection',
                xterm:{buffer:{active:{baseY:0,cursorY:0,getLine:()=>({translateToString:()=>id+'#'})}}}}
            return {profile:{name:id,id,type:'ssh',options:{user:'ops',host:id+'.invalid'}},session,frontend,
                sendInput:command=>{ sent.push(id); session.output$.next(command.trim()+'\nhealthy\n'+id+'#') }}
        }
        ops.selected = device('lab1')
        ops.second = device('lab2')
        service.targets = ()=>[ops.selected,ops.second]
        await call('pinSelection')
        check(ops.analyses.some(r=>r.text==='approved evidence selection'), 'Lost selection')
        ops.check = 'show redundancy'
        ops.expected = 'healthy'
        ops.commands = 'synthetic fixture change'
        ops.procedureText = ops.procedureExample
        const waiting = async phase => {
            for (let n=0; !ops.card && ops.busy && n<500;n++) { await new Promise(resolve=>setTimeout(resolve,40)) }
            check(ops.card?.phase===phase,phase+' approval missing '+ops.error)
            ops.card.signoff='reviewer'
            for (const r of ops.card.rows) {
                r.evidence='Synthetic evidence'
                r.value = r.check.expected || '104'
            }
        }
        const job = ops.run()
        await waiting('before')
        ops.finishReview(true)
        await waiting('after')
        ops.card.rows.at(-1).value='no'
        ops.finishReview(true)
        check(ops.card && sent.length===3,'Failed check approved')
        ops.finishReview(false)
        await job
        check(!ops.error && ops.result.includes('halted') && ops.entries.at(-1).state==='failed' &&
            sent.every(id=>id==='lab1'),'Canary isolation failed '+ops.error)
        const view = new Operations({get:()=>config},service,config,{openNewTabForProfile:unexpected},platform,vault,{getCurrent:()=>null})
        await view.openCase(ops.ticket)
        check(!view.error && view.reviewing && view.needsReview && view.entries.at(-1).state==='failed' &&
            view.attempts.length===4 && !view.selected && !attempts && sent.length===3, 'Restored state incorrect '+view.error)
        check(view.analyses.some(row=>row.kind==='after · Stopped'), 'Decision missing')
        vault.lock(false)
        check(!view.entries.length && !view.analyses.length && !ops.commands && !ops.caseNotes,'Residual data on lock')
    }, work)
    console.log('PASS payroll ticket, split IPv4/IPv6, outbound allow, unknown return, handoff, selection, failed service gate, reopen and lock')
} finally {
    await app?.close()
    fs.rmSync(work, { recursive: true, force: true, maxRetries: 5, retryDelay: 200 })
}
