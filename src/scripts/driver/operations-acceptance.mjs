// Run from src: node scripts/driver/operations-acceptance.mjs [win-unpacked/GhostShell.exe]
// No external targets. Only the disposable application's own lock notifications are raised.
import assert from 'node:assert/strict'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import { fileURLToPath } from 'node:url'
import { launchPackaged } from './packaged-security.mjs'

const src = fileURLToPath(new URL('../../', import.meta.url))
const exe = process.argv[2]
const work = fs.mkdtempSync(path.join(os.tmpdir(), 'gs-operations-smoke-'))
const screenshot = path.join(os.tmpdir(),'gs-analysis4.png')
const home = path.join(work, 'home')
let app
try {
    fs.mkdirSync(path.join(home,'AppData/Roaming'), { recursive:true })
    fs.mkdirSync(path.join(home,'AppData/Local'), { recursive:true })
    fs.writeFileSync(path.join(work, 'config.yaml'), JSON.stringify({
        version: 7, enableWelcomeTab: true, recoverTabs: false, showProfileTree: true, profiles: [],
        toolbox: { host: { enabled: false, pingMonitor: false } }, hotkeys: { 'command-selector': ['Ctrl-Shift-P'] },
    }))
    app = await launchPackaged(exe ? path.resolve(exe) : path.join(src, 'node_modules/electron/dist/electron.exe'), work, {
        ...process.env, HOME: home, USERPROFILE: home, APPDATA: path.join(home, 'AppData/Roaming'),
        LOCALAPPDATA: path.join(home,'AppData/Local'), TEMP: work, TMP: work, TMPDIR: work,
        DOTENV_CONFIG_PATH: path.join(work,'empty.env'),
        GHOSTSHELL_DEV: exe ? '' : '1', GHOSTSHELL_CONFIG_DIRECTORY: work,
        GHOSTSHELL_USER_DATA_DIRECTORY: path.join(work, 'profile'), GHOSTSHELL_BUNDLED_PLUGINS_ONLY: '1',
    }, [...(exe ? [] : [path.join(src,'app')]), '--hidden'])
    console.log('Connected to Chromium')
    const page = await app.firstWindow()
    console.log('Window ready')
    const errors = []
    page.on('pageerror', e => { errors.push(e.message.slice(0,200)); console.error(errors.at(-1)) })
    page.setDefaultTimeout(15000)
    const failed = new Promise((_, reject) => page.on('console', m => {
        if (m.type() !== 'error') { return }
        const message = m.text().slice(0,300)
        console.error('Renderer', message)
        if (/Angular bootstrapping error|Bootstrap failed/.test(message)) { reject(new Error(message)) }
    }))
    await Promise.race([failed, page.waitForSelector('profile-tree .sm-row', { timeout: 60000 })])
    console.log('Profile tree ready')
    const run = await app.isolated(page)
    assert.equal(await run(() => require('@electron/remote').getCurrentWindow().isVisible()),false)
    await run(() => { require('@electron/remote').getCurrentWindow().setSize(1500,1120) })
    await page.keyboard.press('Control+Shift+P')
    console.log('Opening command palette')
    const filter = page.locator('.modal-body input.form-control')
    await filter.fill('Network operations')
    await page.locator('.modal-body .list-group-item').filter({hasText:'Network operations'}).first().click()
    const nav = page.locator('nav[aria-label="Network operations views"]')
    const tab = nav.locator('..')
    const view = label => nav.getByText(label,{exact:true}).click()
    const click = label => tab.getByText(label,{exact:true}).first().click()
    await view('Analysis')
    console.log('Located Analysis')
    await tab.locator('#gs-operations-ticket').fill('INC-TEST-472')
    await click('Version 1 fields and example')
    await click('Load example')
    await click('Version 1 fields and example')
    await click('Analyze')
    const flow = tab.locator('.ops-flow')
    await flow.waitFor()
    assert.match(await flow.innerText(), /192\.0\.2\.12/)
    assert.match(await flow.innerText(), /203\.0\.113\.8/)
    assert.match(await flow.innerText(), /No matching return evidence/)
    const stats = await tab.locator('table').innerText()
    assert.match(stats,/crc.*2/i)
    assert.match(stats,/routes.*-2/i)
    const outline = tab.locator('details.ops-event')
    assert.equal(await outline.count(),8)
    const links = tab.locator('.ops-link')
    assert.match(await links.first().innerText(), /switch/)
    await tab.screenshot({ path: screenshot, timeout: 30000 })
    console.log('PASS Angular Analysis example, NAT, unknown return, routing and interface trends, neighbors and timeline')
    await tab.getByLabel('Filter events').fill('operator-1')
    assert.equal(await outline.count(),1)
    await tab.getByLabel('Filter events').fill('')
    await click('Pin source to case')
    await tab.getByText(/Pinned to Evidence/).waitFor()
    await view('Evidence')
    const evidence = tab.locator('details.ops-event').filter({hasText:'Event source'})
    await evidence.locator('summary').click()
    assert.match(await evidence.locator('pre').innerText(), /203\.0\.113\.8/)
    console.log('PASS pinned a reviewed source in the case timeline')
    await view('Field')
    const platform = tab.getByLabel('Platform', { exact:true })
    await platform.selectOption({ label:'macOS' })
    await tab.getByLabel('Redacted diagnostic output').fill('en0: flags=8863<UP,RUNNING> mtu 1500\n\tstatus: inactive')
    await tab.getByText('inactive', {exact:true}).waitFor()
    console.log('PASS macOS Field preview interprets media state separately from administrative flags')
    await click('Protocol troubleshooting')
    const guide = tab.locator('details').filter({has: page.getByText('Protocol troubleshooting',{exact:true})})
    assert.equal(await guide.locator('option').count(), 7)
    const guideResult = guide.locator('[role=status]')
    assert.match(await guideResult.innerText(), /UNKNOWN/i)
    for (const [index, text] of ['status: NOERROR','ANSWER: 2','answers: match'].entries()) {
        await guide.locator('textarea').nth(index).fill(text)
    }
    assert.match(await guideResult.innerText(), /PASS/i)
    await guide.locator('textarea').last().fill('answers: mismatch')
    assert.match(await guideResult.innerText(), /FAIL/i)
    console.log('PASS DNS guide separates untested, matching and conflicting evidence')
    await view('Path')
    await click('Compare a VPN or offline report')
    const input = tab.getByLabel('Offline observations')
    for (const [time,peer,withTLS] of [['09:00','192.0.2.2',true],['09:30','192.0.2.3',false]]) {
        const observations = ['Address resolution','TCP',...(withTLS ? ['TLS'] : [])].map(test => ({
            time: '2026-12-16T' + time + ':00Z', test, status: 'observed', destination: 'portal.example', port: 443,
            vantage: 'Example office', output: test === 'Address resolution' ? peer : 'OK',
        }))
        await input.fill(JSON.stringify(observations))
        await click('Add to timeline')
    }
    const findings = tab.locator('[aria-label="Path findings"]')
    await findings.getByText(/TLS untested/).waitFor()
    assert.match(await findings.innerText(), /09:30.*TLS untested.*09:00/)
    assert.doesNotMatch(await findings.innerText(), /identity verification succeeded/)
    console.log('PASS separate offline report imports leave current TLS untested')
    await view('Change')
    await tab.locator('textarea').first().fill('fixture-draft')
    await run(() => { require('@electron/remote').powerMonitor.emit('lock-screen') })
    await page.getByText('Resume operations',{exact:true}).waitFor()
    assert.equal(await nav.count(), 0)
    await run(() => { require('@electron/remote').powerMonitor.emit('unlock-screen') })
    await page.getByText('Resume operations',{exact:true}).click()
    await nav.waitFor()
    assert.equal(await tab.locator('details.ops-event').count(),0)
    assert.equal(await tab.locator('#gs-operations-ticket').inputValue(),'')
    await view('Change')
    assert.equal(await tab.locator('textarea').first().inputValue(),'')
    await view('Path')
    assert.equal(await findings.count(),0)
    await view('Field')
    await click('Protocol troubleshooting')
    assert.deepEqual(await guide.locator('textarea').evaluateAll(rows => rows.map(row => row.value)),['','',''])
    await view('Analysis')
    assert.equal(await tab.getByLabel('Event source').inputValue(),'')
    assert.equal(await flow.count(),0)
    assert.equal(await outline.count(),0)
    assert.deepEqual(errors,[])
    console.log('PASS simulated lock clears case, findings, commands, DNS guide and event source in all views')
} catch (e) {
    const log = path.join(work,'main-process-errors.log')
    if (fs.existsSync(log)) { console.error(fs.readFileSync(log,'utf8').slice(0,250)) }
    throw e
} finally {
    try { await app?.close() } finally {
        fs.rmSync(work, { recursive: true, force: true, maxRetries: 10, retryDelay: 250 })
    }
}