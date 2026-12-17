// Run against a candidate executable with its own disposable config and OS user-data directory.
// Usage: node scripts/driver/operator-scale.mjs path/to/GhostShell.exe 1000
import assert from 'node:assert/strict'
import * as fs from 'node:fs/promises'
import * as path from 'node:path'
import * as os from 'node:os'
import { performance } from 'node:perf_hooks'
import { launchPackaged } from './packaged-security.mjs'

const packageExe = path.resolve(process.argv[2])
const size = Number(process.argv[3] || 1000)
assert.ok(Number.isInteger(size) && size >= 10 && size <= 10000)
const temp = await fs.mkdtemp(path.join(os.tmpdir(),'ghostshell-scale-'))
const profiles = Array.from({length:size}, (_,i) => {
    const name = 'operator-pilot-' + String(i).padStart(5,'0')
    const address = `192.0.${Math.floor(i/250)}.${i%250 + 1}`
    return {id: 'lab-'+i, name, type:'ssh',options:{host:address,user:'pilot'},inventory:{
        id:'fixture/'+i, name, address, tenant:'tenant-'+(i%5),site:'lab',vrf:'operations',role:'edge',environment:'dev',observed:new Date(0).toISOString(),retired:false,
    }}
})
await fs.writeFile(path.join(temp,'config.yaml'),JSON.stringify({version:7,enableWelcomeTab:true,recoverTabs:false,showProfileTree:true,
    profiles,toolbox:{host:{enabled:false,pingMonitor:false}},hotkeys:{'command-selector':['Ctrl-Shift-P']}}))
const before = performance.now()
const app = await launchPackaged(packageExe, temp, {...process.env,GHOSTSHELL_CONFIG_DIRECTORY:temp,
    GHOSTSHELL_USER_DATA_DIRECTORY:path.join(temp,'profile'),GHOSTSHELL_BUNDLED_PLUGINS_ONLY:'1'}, ['--hidden'])
try {
    const page = await app.firstWindow()
    const profiler = process.env.GHOSTSHELL_PILOT_PROFILE ? await page.context().newCDPSession(page) : null
    if (profiler) { await profiler.send('Profiler.enable'); await profiler.send('Profiler.setSamplingInterval',{interval:5000}); await profiler.send('Profiler.start') }
    page.on('pageerror', error => console.error('Renderer', error.message.slice(0,400)))
    const field = page.locator('profile-tree input[placeholder*="Search name"]')
    await field.waitFor({timeout:120000})
    const rows = page.locator('profile-tree .sm-row')
    await field.fill('operator-pilot-00000',{timeout:120000})
    await rows.filter({hasText:'operator-pilot-00000'}).first().waitFor({timeout:45000})
    console.log('First inventory result displayed')
    const readyMs = performance.now()-before
    if (profiler) {
        const {profile} = await profiler.send('Profiler.stop')
        const byId = new Map(profile.nodes.map(n => [n.id,n]))
        const parent = new Map(profile.nodes.flatMap(n => (n.children || []).map(ch => [ch,n.id])))
        const costs = new Map()
        for (const [i,id] of profile.samples.entries()) {
            let next = id
            const stack = []
            while (next) { stack.push(byId.get(next).callFrame.functionName || '(anonymous)'); next = parent.get(next) }
            const key = stack.slice(0,9).join(' ← ')
            costs.set(key,(costs.get(key)||0) + profile.timeDeltas[i])
        }
        console.log('Top renderer stacks in ms', [...costs].sort((a,b) => b[1]-a[1]).slice(0,16).map(([s,m]) => [Math.round(m/1000),s]))
    }
    const times = []
    for (const n of [size-1,Math.floor(size/2),3,Math.floor(size*.7),8]) {
        const name = profiles[n].name, t = performance.now()
        await field.fill(name)
        await rows.filter({hasText:name}).first().waitFor({timeout:30000})
        times.push(Math.round(performance.now()-t))
    }
    const verifyInWorkbench = await app.isolated(page)
    const terminal = await verifyInWorkbench(async () => {
        const ipc = require('electron').ipcRenderer
        const started = performance.now(), win = process.platform === 'win32'
        const r = ipc.sendSync('pty:spawn', win ? process.env.ComSpec : '/bin/sh', win ? ['/d','/q'] : ['-i'], {
            name:'xterm-256color',cwd:process.cwd(),env:{...process.env},cols:100,rows:24,
        })
        if (r.error) { throw new Error(r.error) }
        const channel = 'pty:' + r.id + ':data'
        function response (cmd,expected) {
            return new Promise((resolve,reject) => {
                let text = ''
                const timeout = setTimeout(() => { ipc.removeListener(channel,read); reject(new Error('Shell response timed out')) },5000)
                const read = (_event,bytes) => {
                    text += Buffer.from(bytes).toString()
                    if (text.includes(expected)) { clearTimeout(timeout); ipc.removeListener(channel,read); resolve() }
                }
                ipc.on(channel,read)
                ipc.send('pty:write',r.id, Buffer.from(cmd + '\r'))
            })
        }
        try {
            await response(win ? 'set /a 174001+2938' : 'echo $((174001+2938))','176939')
            const first = Math.round(performance.now()-started), timings = []
            for (let n = 1; n <= 5; n++) {
                const t = performance.now(), sum = 174001 + 2938 + n
                await response(win ? `set /a 174001+2938+${n}` : `echo $((174001+2938+${n}))`,String(sum))
                timings.push(Math.round(performance.now()-t))
            }
            return {spawnToShellResultMs:first,roundTripMs:timings}
        } finally { ipc.send('pty:kill',r.id) }
    })
    const result = await verifyInWorkbench(async dir => {
        const fs = require('fs/promises'), path = require('path')
        const core = require('ghostshell-core'), powerModule = require('ghostshell-power').default
        const operations = powerModule.ɵmod.declarations.find(type => type.prototype?.exportReceipt)
        if (!operations) { throw new Error('Network operations missing from candidate') }
        const fixtureVault = new core.VaultService({ run: fn => fn(), runOutsideAngular: fn => fn() }, {}, { open: () => { throw Error('Unexpected unlock prompt') } })
        fixtureVault.setStore(null)
        await fixtureVault.setEnabled(true, 'throwaway-passphrase')
        const store = fixtureVault.store
        const ticket = 'CHG-HANDOFF-FIXTURE'
        const markers = ['fixture-private-credential','fixture-private-command']
        const producer = Object.assign(Object.create(operations.prototype),{entries:[{device:'standby',deviceId:'A/1',resource:'A/1',
            command:markers[1],output:markers[0],time:new Date().toISOString(),phase:'change',state:'unknown'}],pathResults:[],attachments:[],
            caseNotes:'Private case notes',ticket,request:new AbortController(),vault:fixtureVault,platform:{
                showMessageBox:async ({detail}) => {
                    if (!detail.includes('notesSha256') || detail.includes('Private case notes') || markers.some(m=>detail.includes(m))) { throw Error('Receipt preview exposed private data') }
                    return { response:0 }
                },
                startDownload:async () => ({
                write:data => fs.writeFile(path.join(dir,'handoff.json'),data),close:() => {},
            })}})
        try { await producer.exportReceipt() } finally { fixtureVault.lock(false) }
        if (producer.error) { throw new Error(producer.error) }
        const recipient = Object.assign(Object.create(operations.prototype),{platform:{startUpload:async () => {
            const bytes = await fs.readFile(path.join(dir,'handoff.json'))
            return [{getSize:() => bytes.length,readAll:async () => bytes}]
        }}})
        await recipient.verifyReceipt()
        if (recipient.error || !recipient.result.includes('Signature valid') || !recipient.result.includes('unknown') ||
            !recipient.result.includes(core.GhostVault.fingerprint(store.identity))) { throw new Error('Reviewer could not verify case') }
        const file = path.join(dir,'handoff.json')
        const text = await fs.readFile(file,'utf8')
        if (markers.some(m => text.includes(m))) { throw new Error('Shareable case included a synthetic credential or command') }
        const body = JSON.parse(text)
        body.payload = body.payload.replace('unknown','accepted')
        await fs.writeFile(file,JSON.stringify(body))
        await recipient.verifyReceipt()
        if (!recipient.error?.includes('Invalid signed')) { throw new Error('Reviewer accepted forged outcome') }
        return {verified:1,forgedRejected:1,privateMarkersAbsent:markers.length,recoveryDecision:'inspect the uncertain device before retry',runtime:process.versions.electron}
    }, temp)
    console.log(JSON.stringify({at:new Date().toISOString(),platform:process.platform,arch:process.arch,inventory:size,
        coldLaunchToFirstRowMs:Math.round(readyMs),queries:times.length,selectorToPaintMs:times,terminal,reviewer:result},null,2))
} finally {
    await app.close()
    await fs.rm(temp,{recursive:true,force:true,maxRetries:5,retryDelay:150})
}

