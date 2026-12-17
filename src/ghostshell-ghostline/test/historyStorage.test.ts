import assert from 'node:assert/strict'
import { test } from 'node:test'
import * as fs from 'node:fs'
import * as os from 'node:os'
import * as path from 'node:path'
import { Subject, of } from 'rxjs'
import ts from 'typescript'
import * as GhostVault from '../../ghostshell-core/src/ghostvault/index.ts'
import * as history from '../src/engine/history.ts'

test('scoped SQLite events survive two writers, completion, rotation, lock and interrupted legacy import', async () => {
    const root = fs.mkdtempSync(path.join(os.tmpdir(), 'gs-history-'))
    const modules = {
        'ghostshell-core': { GhostVault }, '@angular/core': { Injectable: () => v => v },
        '../engine/history': history, rxjs: { Subject }, fs, path,
    }
    const { outputText } = ts.transpileModule(fs.readFileSync(new URL('../src/services/history.service.ts', import.meta.url), 'utf8'), {
        compilerOptions: { module: ts.ModuleKind.CommonJS, experimentalDecorators: true, target: ts.ScriptTarget.ES2022 },
    })
    const exported: any = {}
    new Function('exports', 'require', outputText)(exported, name => modules[name])
    const keys = { a: GhostVault.randomBytes(32), b: GhostVault.randomBytes(32) }
    const released: Buffer[] = []
    let locked = false
    const vault = {
        isEnabled: () => true, isOpen: () => !locked, vaultId: 'a', locked$: new Subject(), unlocked$: new Subject(), identityChanged$: new Subject(),
        historyRecords: header => {
            const id = header.vaultId
            if (locked || !keys[id]) { throw new Error('Unavailable history') }
            const key = Buffer.from(keys[id])
            released.push(key)
            return {
                seal: (seq, data) => GhostVault.sealRecord(key, header, seq, data),
                open: (seq, line) => GhostVault.openRecord(key, header, seq, line),
                dispose: () => key.fill(0),
            }
        },
    }
    const config = { store: { security: { encryptHistory: true }, ghostline: { history: { privateMode: false } } }, ready$: of(true), changed$: new Subject() }
    const open = () => new exported.HistoryService(config, vault, { notice () {} }, { getConfigPath: () => path.join(root, 'config.yaml') })
    const a = open(), b = open()
    const submit = (writer, command) => writer.record({ time: Date.now(), scope: 'device-A', command })
    try {
        await Promise.all([a.ready, b.ready])
        assert.equal(a.lastError, null)
        let resets = 0
        a.reset$.subscribe(() => resets++)
        const first = submit(a, 'show interfaces')
        submit(b, 'show interfaces')
        a.finish(first.id, 45)
        assert.equal(resets, 0, 'a second writer must not clear the active command')
        assert.equal(a.togglePin('show interfaces', 'device-A'), true)
        assert.equal(a.togglePin('show interfaces', 'device-B'), null)
        b.refresh()
        assert.equal(b.store.entries.filter(e => e.pinned).length, 1)
        assert.equal(a.setTicket(first.id, 'device-B', '', 'INC-16'), false)
        assert.equal(a.setTicket(first.id, 'device-A', '', 'bad label'), false)
        assert.equal(a.setTicket(first.id, 'device-A', '', 'INC-16'), true)
        assert.equal(b.setTicket(first.id, 'device-A', '', 'INC-17'), false, 'stale annotation refused')
        assert.equal(a.setPin(first.id, 'device-B', false), false)
        assert.equal(a.setPin(first.id, 'device-A', false), true)
        assert.equal(b.setPin(first.id, 'device-A', false), false, 'stale pin refused')
        b.refresh()
        assert.deepEqual(b.store.search('sh', { scope: 'device-A', ticket: 'INC-16', favorites: true, events: true })
            .map(r => r.entry.id), [first.id])
        assert.ok(!fs.readFileSync(a.filePath).includes(Buffer.from('INC-16')))
        assert.equal(b.setTicket(first.id, 'device-A', 'INC-16', ''), true)
        a.refresh()
        assert.equal(a.store.search('', { scope: 'device-A', ticket: 'INC-16' }).length, 0)
        const other = b.record({ time: Date.now(), scope: 'device-B', command: 'show interfaces' })
        const afterReview = submit(b, 'show clock')
        a.forgetReviewed(new Set([other.id]))
        assert.equal(a.store.size, 3)
        assert.ok(a.store.entries.some(e => e.id === afterReview.id))
        a.remove('show clock', 'device-A')
        assert.deepEqual(a.store.entries.map(e => e.duration), [45, undefined])
        assert.ok(!fs.readFileSync(a.filePath).includes(Buffer.from('show interfaces')))
        assert.equal(submit(a, 'enable secret sample'), null)
        vault.vaultId = 'b'
        vault.identityChanged$.next()
        locked = true
        vault.locked$.next()
        assert.equal(a.store.size + b.store.size, 0)
        assert.equal(submit(a, 'show clock'), null)
        assert.ok(released.every(k => k.every(byte => byte === 0)))
        locked = false
        vault.unlocked$.next()
        assert.equal(b.store.size, 2)
        const legacy = path.join(root, 'ghostline/history.jsonl')
        fs.writeFileSync(legacy, '{"partial":')
        a.importLegacy()
        assert.equal(a.store.size, 2)
        assert.equal(fs.readFileSync(legacy, 'utf8'), '{"partial":')
        b.remove('show interfaces', 'device-A')
        a.refresh()
        assert.equal(a.store.size, 0)
        config.store.security.encryptHistory = false
        config.changed$.next()
        submit(a, 'memory only')
        assert.equal(a.filePath, null)
        config.store.ghostline.history.privateMode = true
        config.changed$.next()
        assert.equal(a.store.size, 0)
        assert.equal(submit(b, 'private'), null)
        assert.equal(fs.readFileSync(legacy, 'utf8'), '{"partial":')
    } finally {
        vault.locked$.next()
        fs.rmSync(root, { recursive: true, force: true })
    }
})
