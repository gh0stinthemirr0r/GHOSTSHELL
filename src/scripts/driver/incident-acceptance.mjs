// Run from src with node scripts/driver/incident-acceptance.mjs [path/to/GhostShell.exe].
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
        const ticket = 'INC-FIXTURE-1739', device = 'edge-private-732', time = new Date().toISOString()
        const asset = { device, resource: 'binding-private-91', time }
        const command = 'command-private-121', output = 'output-private-121', notes = 'note-private-121'
        const markers = [command, output, notes, 'analysis-private-121']
        const aliases = [device, asset.resource, ticket, '192.0.2.10', 'capture-private.pcap']
        Object.assign(ops, {
            ticket, owner: 'fixture-operator', nextAction: 'Call network team', caseNotes: notes,
            entries: [{ ...asset, deviceId: 'device-private-21', command, output, phase: 'change', state: 'pending' }],
            snapshots: [{ ...asset, command, raw: output }],
            analyses: [{ kind: 'Observations', time, resource: asset.resource, text: markers[3] }],
            attachments: [{ ...asset, name: aliases[4], sha256: 'a'.repeat(64), frames: 1, first: time, last: time }],
            pathResults: [{ time, vantage: device, resource: asset.resource, test: 'Route', output, status: 'observed',
                destination: '192.0.2.10', port: 443, ticket, runId: 'fixture-path', round: 2 }],
            commands: command, token: output, lastCapture: output, inputText: output, procedureText: output, replayText: output,
        })
        await call('saveCase')
        check(ops.checkpointEnabled && ops.checkpointRevision?.length === 64, 'Missing saved revision')
        const revision = ops.checkpointRevision
        await call('listCases')
        check(ops.checkpointList.length === 1 && ops.checkpointList[0].ticket === ticket, 'Directory lookup failed')
        await call('exportRaw')
        const sealed = downloads.get('network-case.json.gslog')
        const incidentDir = path.join(root, 'fixture', 'incidents')
        const artifacts = [sealed, ...fs.readdirSync(incidentDir).map(file => fs.readFileSync(path.join(incidentDir, file)))]
        check(artifacts.length >= 2 && artifacts.every(bytes => [...markers, ...aliases].every(x => !bytes.includes(x))),
            'A private case field is visible in a stored file')
        vault.lock(false)
        check(ops.locked && ops.request.signal.aborted && ops.needsReview && !ops.hasEvidence, 'Lock missed pending work')
        check(!ops.commands && !ops.token && !ops.lastCapture && !ops.inputText && !ops.procedureText && !ops.replayText &&
            !ops.checkpointList.length && !ops.handoffSalt && !ops.ticket, 'Lock kept private inputs')
        await call('openCase', ticket)
        check(!ops.ticket && !ops.entries.length, 'Opened a case while locked')
        check(await vault.unlockWith(vault.store, phrase), 'Unlock failed')
        await call('resumeOperations')
        await ops.openCase(ticket)
        check(ops.error && ops.needsReview && !ops.ticket, 'Missing gate after interrupted change')
        await call('resetRun')
        await call('openCase', ticket)
        check(ops.reviewing && ops.needsReview && ops.checkpointRevision === revision && ops.entries[0]?.state === 'unknown',
            'A pending change was not recovered for review')
        check(ops.caseNotes === notes && ops.analyses[0]?.text === markers[3] && ops.snapshots[0]?.raw === output &&
            ops.pathResults[0]?.round === 2 && ops.pathResults[0]?.runId === 'fixture-path' && ops.attachments[0]?.frames === 1,
            'Lost evidence on resume')
        check(!ops.commands && !ops.selected && !ops.confirmed && !ops.contextSession && !ops.checkpointEnabled &&
            !ops.bastion && !attempts && ops.view === 'Evidence', 'Restoring evidence armed a target or action')
        ops.continueCase()
        check(ops.reviewing, 'Unreconciled change escaped review')
        ops.handoff = { includeChanges: true, includePaths: true, includeSnapshots: true, includeAttachments: true,
            facts: device + ' path to 192.0.2.10', impact: 'password contains fixture-private-key' }
        await call('previewBrief')
        const brief = ops.handoffText
        check(brief.includes('unknown') && brief.includes('Asset-') && brief.includes('[withheld for review]') &&
            [...markers, ...aliases, 'fixture-private-key'].every(s => !brief.includes(s)), 'Brief leaked or omitted review fields')
        await call('exportBrief', 'ticket')
        check(preview === brief && downloads.get('handoff.txt').toString() === brief, 'Export departed from preview')
        await call('exportBrief','siem')
        upload = downloads.get('case-events.ndjson')
        const exported = JSON.parse(upload.toString())
        check(preview === exported.payload && JSON.parse(preview).handoff === brief, 'SIEM content changed')
        await call('verifyReceipt')
        check(ops.result.includes('Signature valid'), 'Signed NDJSON did not verify')
        await call('exportReceipt')
        const receipt = downloads.get('change-receipt.json')
        check(preview === JSON.parse(receipt.toString()).payload && markers.every(s => !preview.includes(s)), 'Receipt privacy failed')
        upload = receipt
        await call('verifyReceipt')
        check(ops.result.includes('Signature valid') && ops.result.includes('unknown') &&
            ops.result.includes(core.GhostVault.fingerprint(vault.store.identity)), 'Signature or identity mismatch')
        const modified = JSON.parse(receipt.toString())
        modified.payload = modified.payload.replace('unknown', 'accepted')
        upload = Buffer.from(JSON.stringify(modified))
        await ops.verifyReceipt()
        check(!ops.result && ops.error.includes('Invalid signed case receipt'), 'Modified receipt accepted')
        await call('resetRun')
        await call('closeCase', true)
        await call('listCases')
        check(!ops.checkpointList.length && !ops.hasEvidence, 'Deleted case remains available')
        upload = sealed
        await call('openCase')
        check(!ops.checkpointRevision && ops.entries[0]?.state === 'unknown' && !ops.commands && !attempts, 'Unsafe sealed restore')
        service.openCommandWindow()
        const scope = service.draftContext
        history.record({ time: Date.now(), scope, command: 'show interfaces' })
        history.record({ time: Date.now(), scope: 'other', command: 'show forbidden' })
        check(history.store.size === 2, 'Could not seed scoped history')
        window.__incidentFixture = { vault, service, history, terminal, ops, attempts: () => attempts }
    }, work)
    console.log('PASS encrypted directory and case, lock cleanup, pending to unknown, inert restore, handoff, signed and modified receipt, deletion')
    const draft = page.locator('.gs-cw-input')
    const panel = page.locator('.gs-recall')
    const pick = panel.locator('.gs-recall-pick')
    const row = panel.locator('.gs-recall-row')
    const ticket = 'CHG-SYNTHETIC-29'
    await draft.press('Control+Shift+r')
    await pick.waitFor()
    assert.equal(await pick.count(), 1)
    assert.equal(await pick.innerText(), 'show interfaces')
    assert.match(await panel.locator('.gs-recall-scope').innerText(), /fixture-router.*ops.*synthetic-tenant/)
    await row.locator('input').fill(ticket)
    await row.getByRole('button', { name: 'Save' }).click()
    await row.getByRole('button', { name: 'Pin event', exact: true }).click()
    await panel.locator('input[type="checkbox"]').check()
    const filter = panel.getByLabel('Filter by exact ticket')
    await filter.fill('CHG')
    assert.equal(await pick.count(), 0)
    await filter.fill(ticket)
    await pick.click()
    assert.equal(await draft.inputValue(), 'show interfaces')
    assert.equal(await panel.count(), 0)
    await page.locator('.gs-cw-history').click()
    await pick.waitFor()
    assert.equal(await row.locator('input').inputValue(), ticket)
    await run(() => { window.__incidentFixture.terminal.sshSession.authUsername = 'other' })
    await panel.waitFor({ state: 'detached' })
    assert.equal(await draft.inputValue(), '')
    await draft.press('ArrowUp')
    assert.equal(await draft.inputValue(), '')
    await run(() => { window.__incidentFixture.terminal.sshSession.authUsername = 'ops' })
    await draft.press('Control+Shift+r')
    await pick.waitFor()
    await row.locator('input').fill('')
    await row.getByRole('button', { name: 'Save' }).click()
    assert.equal(await run(() => window.__incidentFixture.history.store.entries.some(e => !!e.ticket)), false)
    const attempts = await run(() => {
        const { service, vault, history, attempts } = window.__incidentFixture
        vault.lock(false)
        if (history.store.size || document.querySelector('.gs-recall')) { throw Error('History remained after lock') }
        service.closeCommandWindow()
        delete window.__incidentFixture
        return attempts()
    })
    assert.equal(attempts, 0)
    console.log('PASS encrypted draft history panel, scoped search, ticket attach and detach, favorites, account change, lock, zero sends')
} finally {
    await app?.close()
    fs.rmSync(work, { recursive: true, force: true, maxRetries: 5, retryDelay: 200 })
}
