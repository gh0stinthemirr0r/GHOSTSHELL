import assert from 'node:assert/strict'
import { test } from 'node:test'
import { createRequire } from 'node:module'
import { readFileSync, mkdtempSync, readdirSync, rmSync } from 'node:fs'
import { fileURLToPath } from 'node:url'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { randomBytes } from 'node:crypto'
import ts from 'typescript'
import * as gv from '../../ghostshell-core/src/ghostvault/index.ts'
import * as models from '../src/operations/incidentCase.ts'

// Use real case storage, SQLite, recording format, key derivation and record cipher. Only
// the UI and vault session are replaced here. Each fake vault owns a disposable log root.
function service (source, dependencies) {
    const file = fileURLToPath(new URL(source, import.meta.url))
    const require = createRequire(file)
    const { outputText } = ts.transpileModule(readFileSync(file, 'utf8'), { compilerOptions: {
        module: ts.ModuleKind.CommonJS, target: ts.ScriptTarget.ES2020, esModuleInterop: true,
    } })
    const exports = {}
    new Function('exports', 'require', outputText)(exports, id => dependencies[id] ?? require(id))
    return exports as any
}
const log = service('../src/logging/logSealer.ts', { 'ghostshell-core': { GhostVault: gv } })
const { IncidentStore } = service('../src/operations/incidentStore.ts', { '../logging/logSealer': log, './incidentCase': models })

const now = '2026-12-16T21:43:11.123Z'
const ticket = 'Case/../AbC#678'
const step = { resource: 'approved-device-A', device: 'edge', deviceId: 'id-1', phase: 'change',
    state: 'pending', time: now, command: 'private approved command', output: 'private output' }
const caseData = {
    ticket, handoffSalt: 'b'.repeat(64), owner: 'on-call', nextAction: 'verify', notes: 'sensitive notes',
    snapshots: [{ resource: 'approved-device-A', device: 'edge', time: now, command: 'show interfaces', raw: 'private snapshot' }],
    review: [{ id: 'id-1', name: 'edge', window: 'window', timed: false }],
    entries: [step], analyses: [{ kind: 'timeline', time: now, resource: 'approved-device-A', text: 'private summary' }],
    path: [
        { resource: 'workstation', vantage: 'Branch', test: 'TCP', output: 'partial', time: now, status: 'unresolved',
            runId: 'a', attemptId: 'b', importId: 'c', peer: '192.0.2.1', tenant: 'team', ticket, round: 2 },
        { resource: 'approved-device-A', vantage: 'edge', test: 'Firewall rule hits (operator supplied)', output: 'pasted', time: now, status: 'observed' },
    ],
    attachments: [{ resource: 'workstation', device: 'offline', name: 'file.pcap', frames: 1, first: now, last: now, time: now, sha256: 'a'.repeat(64) }],
}

function fixture (t) {
    const dir = mkdtempSync(join(tmpdir(), 'ghostshell-incident-'))
    const config = join(dir, 'config.yaml')
    const dbPath = join(dir, 'incidents', 'cases.sqlite')
    const root = randomBytes(32).toString('base64')
    let disposals = 0
    const keyFor = (header) => gv.fileKey(root, 'logs', header.fileId)
    const vault = {
        lockEpoch: 0, vaultId: randomBytes(16).toString('hex'), open: true, isOpen () { return this.open },
        async createRecording (format) {
            const header = { kind: log.LOG_KIND, fileId: randomBytes(16).toString('hex'), vaultId: this.vaultId, created: now, format, framing: 'timed-v1' }
            const key = keyFor(header)
            return { header, dispose: () => { key.fill(0); disposals++ }, seal: (index, bytes) => gv.sealRecord(key, header, index, bytes) }
        },
        async readRecording (header) {
            const key = keyFor(header)
            return { dispose: () => { key.fill(0); disposals++ }, open: (index, line) => gv.openRecord(key, header, index, line) }
        },
    }
    const store = new IncidentStore(vault, config)
    t.after(() => rmSync(dir, { recursive: true, force: true, maxRetries: 5 }))
    return { dir, config, store, vault, disposed: () => disposals, db: () => new (process.getBuiltinModule('node:sqlite').DatabaseSync)(dbPath) }
}

test('sealed checkpoint survives restart with its review data and uncertain steps, never writing commands or tickets into SQLite', async t => {
    const { store, vault, config, dir } = fixture(t)
    const revision = await store.save({ ...caseData, script: 'unsafe', attachments: [{ ...caseData.attachments[0], bytes: 'private bytes' }] }, null)
    const next = new IncidentStore(vault, config)
    assert.equal(await next.load(ticket.toLowerCase()), null)
    const result = await next.load(ticket)
    assert.equal(result.revision, revision)
    assert.deepEqual(result.data, { ...caseData, entries: [{ ...step, state: 'unknown' }] })
    assert.equal(step.state, 'pending')
    assert.deepEqual((await next.list()).map(row => row.ticket), [ticket])
    assert.deepEqual(readdirSync(dir), ['incidents'])
    for (const file of readdirSync(join(dir, 'incidents'))) {
        const buffer = readFileSync(join(dir, 'incidents', file))
        for (const marker of [ticket, caseData.handoffSalt, step.command, step.output, caseData.notes, 'private snapshot', 'private summary', 'private bytes']) {
            assert.equal(buffer.includes(marker), false)
        }
    }
    const foreign = fixture(t)
    await assert.rejects(new IncidentStore(foreign.vault, config).load(ticket))
    const exported = await store.seal({ ...caseData, ticket: '' })
    const standalone = await new IncidentStore(vault, null).importSealed(exported)
    assert.equal(standalone.notes, caseData.notes)
    await assert.rejects(store.save(standalone, null), /ticket/)
    await next.remove(ticket, revision)
    assert.deepEqual(await store.list(), [])
    assert.equal(await store.load(ticket), null)
})

test('concurrent writers use revision checks, reject stale deletes and roll back on write failure', async t => {
    const { store, config, vault, db } = fixture(t)
    const peer = new IncidentStore(vault, config)
    const race = await Promise.allSettled([store.save(caseData, null), peer.save(caseData, null)])
    assert.equal(race.filter(r => r.status === 'fulfilled').length, 1)
    const saved = await store.load(ticket)
    const next = await peer.save({ ...caseData, notes: 'fresh' }, saved.revision)
    await assert.rejects(store.save(caseData, saved.revision), /changed/)
    await assert.rejects(store.remove(ticket, saved.revision), /changed/)
    await assert.rejects(store.save(caseData, null), /changed/)
    const connection = db()
    try {
        connection.exec('BEGIN IMMEDIATE')
        await assert.rejects(peer.save(caseData, next), /busy/)
        connection.exec('ROLLBACK')
        connection.exec("CREATE TRIGGER full BEFORE INSERT ON cases WHEN NEW.id = 'ghostshell-incident-index' BEGIN SELECT RAISE(ABORT, 'simulated full disk'); END")
        await assert.rejects(peer.save(caseData, next))
    } finally { connection.close() }
    assert.equal((await store.load(ticket)).data.notes, 'fresh')
    assert.equal((await store.load(ticket)).revision, next)
})

test('malformed input, wrong purpose, missing close, modified data and swapped checkpoint bytes are rejected', async t => {
    const { store, db, vault } = fixture(t)
    await assert.rejects(store.seal({ ...caseData, entries: [{ ...step, state: 'done' }] }))
    await assert.rejects(store.seal({ ...caseData, notes: 'x'.repeat(16385) }))
    await assert.rejects(store.importSealed(Buffer.alloc(12 * 1024 * 1024 + 1)))
    const bytes = await store.seal(caseData)
    const lines = bytes.toString('utf8').trim().split('\n')
    await assert.rejects(store.importSealed(Buffer.from(lines.slice(0, -1).join('\n'))))
    lines[1] = (lines[1][0] === 'A' ? 'B' : 'A') + lines[1].slice(1)
    await assert.rejects(store.importSealed(Buffer.from(lines.join('\n'))))
    const foreign = await log.createLogSealer(vault, 'terminal')
    const recording = Buffer.from([foreign.headerLine, foreign.seal(0, Buffer.from(JSON.stringify(caseData))), foreign.end(1)].join('\n'))
    foreign.dispose()
    await assert.rejects(store.importSealed(recording))
    const revision = await store.save(caseData, null)
    const connection = db()
    try { connection.prepare("UPDATE cases SET sealed = ? WHERE id <> 'ghostshell-incident-index'").run(bytes) }
    finally { connection.close() }
    await assert.rejects(store.load(ticket))
    await assert.rejects(store.remove(ticket, revision), /changed/)
    await assert.rejects(store.save(caseData, revision), /changed/)
})

test('the vault must remain open across awaits and a cancelled write must leave the old revision intact', async t => {
    const { store, vault, disposed } = fixture(t)
    const saved = await store.save(caseData, null)
    vault.open = false
    for (const attempt of [store.save(caseData, saved), store.list(), store.load(ticket), store.remove(ticket, saved)]) {
        await assert.rejects(attempt, /Unlock/)
    }
    vault.open = true
    const create = vault.createRecording.bind(vault)
    const count = disposed()
    vault.createRecording = async format => {
        if (format === 'ghostshell-incident-index') { vault.lockEpoch++ }
        return create(format)
    }
    await assert.rejects(store.save({ ...caseData, notes: 'changed' }, saved), /Unlock/)
    assert.ok(disposed() > count)
    assert.equal((await store.load(ticket)).revision, saved)
    const request = store.load(ticket)
    vault.lockEpoch++
    await assert.rejects(request, /Unlock/)
})

test('reads authenticated legacy evidence as inert case data and rejects unrelated evidence', async t => {
    const { store, vault } = fixture(t)
    const wrap = async data => {
        const sealer = await log.createLogSealer(vault, 'evidence')
        try { return Buffer.from([sealer.headerLine, sealer.seal(0, Buffer.from(JSON.stringify(data))), sealer.end(1)].join('\n')) }
        finally { sealer.dispose() }
    }
    const legacy = {
        ticket: '', time: now, device: 'old', command: 'show clock', capture: 'legacy device output',
        notes: 'legacy notes', review: [], entries: [step], path: [], attachments: [],
    }
    const result = await store.importSealed(await wrap(legacy))
    assert.deepEqual(result.snapshots, [{ time: now, device: 'old', resource: '', command: 'show clock', raw: 'legacy device output' }])
    assert.equal(result.entries[0].state, 'unknown')
    await assert.rejects(store.importSealed(await wrap({ notes: 'unrelated' })))
    await assert.rejects(store.importSealed(await wrap({ ...legacy, format: 'other' })))
})
