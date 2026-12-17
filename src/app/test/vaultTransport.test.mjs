// node --import ./scripts/test-register.mjs --test app/test/vaultTransport.test.mjs
import assert from 'node:assert/strict'
import { EventEmitter } from 'node:events'
import { test } from 'node:test'
import { VaultTransport, validVaultRequest } from '../lib/vaultTransport.ts'

const handle = 'a'.repeat(41) + '_-'
const open = { op: 'unlock' }
const list = { op: 'list', handle }
const locked = { ok: false, error: 'Vault is locked' }
const invalid = { ok: false, error: 'Invalid vault request' }

class FakeChild extends EventEmitter {
    sent = []
    kills = 0

    postMessage (message) { this.sent.push(message) }
    kill () { this.kills++; return true }
    reply (index, value) { this.emit('message', { id: this.sent[index].id, ok: true, value }) }
    progress (fraction) { this.emit('message', { kind: 'progress', fraction }) }
}

function fixture (t, { launch = () => new FakeChild(), timeout } = {}) {
    const children = []
    const lost = []
    const progress = []
    const transport = new VaultTransport(() => {
        const child = launch()
        children.push(child)
        return child
    }, owner => lost.push(owner), (owner, fraction) => progress.push([owner, fraction]), timeout)
    t.after(() => transport.closeAll())
    return { transport, children, lost, progress }
}

test('only opening operations can start a child, and record IPC cannot open one', async t => {
    const { transport, children } = fixture(t)
    for (const op of ['unlock', 'create', 'restore', 'unlockKit', 'migrate']) {
        const request = { op }
        assert.deepEqual(await transport.request(op, request, true), invalid)
        assert.equal(transport.started(op), false)
        const result = transport.request(op, request)
        assert.equal(transport.started(op), true)
        assert.deepEqual(children.at(-1).sent[0].request, request)
        children.at(-1).reply(0, handle)
        assert.deepEqual(await result, { ok: true, value: handle })
    }
    for (const op of ['fileKey', 'sealConfig']) {
        const request = { op, handle }
        assert.deepEqual(await transport.request('closed', request, true), locked)
        const pending = transport.request('unlock', request, true)
        children[0].reply(children[0].sent.length - 1, 'record')
        assert.deepEqual(await pending, { ok: true, value: 'record' })
    }
    assert.deepEqual(await transport.request('closed', list), locked)
    assert.deepEqual(await transport.request('unlock', list, true), invalid)
    assert.equal(children.length, 5)
})

test('malformed operations, handles and unsupported payloads never reach a child', async t => {
    const { transport, children } = fixture(t)
    const cyclic = {}
    cyclic.self = cyclic
    const bad = [null, [], {}, 'unlock', { op: 'unknown' }, { op: 'constructor' }, { op: 'list' },
        ...[null, 1, {}, '', handle.slice(1), handle + '0', handle.slice(1) + '/'].map(value => ({ op: 'list', handle: value })),
        ...[cyclic, new Date(), new Map(), new Float32Array(2), () => {}, 0n, 1n, NaN, Infinity, -Infinity,
            Array(500001), Array(3).fill(1, 1)].map(data => ({ ...open, data }))]
    for (const request of bad) {
        assert.deepEqual(await transport.request('owner', request), invalid)
    }
    assert.equal(children.length, 0)
    const pending = transport.request('owner', open)
    assert.deepEqual(await transport.request('owner', { ...list, data: cyclic }), invalid)
    assert.equal(children[0].sent.length, 1)
    children[0].reply(0, handle)
    assert.equal((await pending).ok, true)
})

test('structured payloads allow ordinary shared values and enforce depth, byte and node budgets', () => {
    const shared = Object.assign(Object.create(null), { data: new Uint8Array([0, 255]) })
    assert.equal(validVaultRequest({ ...list, values: [shared, shared, null, false, 0, ''] }), true)
    let deep = true
    for (let i = 0; i < 64; i++) { deep = [deep] }
    assert.equal(validVaultRequest({ ...open, deep }), false)
    // Repeat a small allocation to exercise the aggregate budget.
    const block = new Uint8Array(1024 * 1024)
    assert.equal(validVaultRequest({ ...open, data: Array(95).fill(block) }), true)
    assert.equal(validVaultRequest({ ...open, data: Array(96).fill(block) }), false)
    const many = Array(1000).fill(null)
    assert.equal(validVaultRequest({ ...open, data: Array(500).fill(many) }), false)
})

test('multibyte property names and string values count against the byte budget in UTF-8', () => {
    const block = new Uint8Array(1024 * 1024)
    const data = Array(95).fill(block)
    // Leave exactly 3 bytes after the payload, op, field names and array indexes.
    const overhead = Buffer.byteLength('opunlockdatatail') + Object.keys(data).join('').length
    const tail = new Uint8Array(block.byteLength - overhead - 3)
    assert.equal(validVaultRequest({ ...open, data, tail, '€': '' }), true)
    assert.equal(validVaultRequest({ ...open, data, tail, '€': 'A' }), false)
    assert.equal(validVaultRequest({ ...open, data, tail, A: '€' }), false)
})

test('owners with identical visible IDs have independent children and out-of-order replies', async t => {
    const { transport, children, lost } = fixture(t)
    const a = { id: 7 }
    const b = { id: 7 }
    const first = transport.request(a, open)
    const peer = transport.request(b, open)
    const second = transport.request(a, list)
    const [left, right] = children
    assert.notEqual(left.sent[0].id, right.sent[0].id)
    left.emit('message', { id: right.sent[0].id, ok: true, value: 'wrong owner' })
    right.emit('message', { id: left.sent[0].id, ok: true, value: 'wrong owner' })
    left.emit('message', { id: left.sent[1].id, ok: false, error: 'Rejected', extra: 'omit' })
    left.reply(1, 'duplicate')
    right.reply(0, 'right')
    left.reply(0, 'left')
    assert.deepEqual(await Promise.all([first, peer, second]), [
        { ok: true, value: 'left' }, { ok: true, value: 'right' }, { ok: false, error: 'Rejected' },
    ])
    assert.deepEqual(lost, [])
})

test('progress is finite, bounded, scoped to the owner and ignored after settlement or close', async t => {
    const { transport, children, progress } = fixture(t)
    const pending = transport.request('owner', open)
    const [child] = children
    for (const value of [undefined, null, '0.5', NaN, Infinity, -1, 1.01, 0, 0.5, 1]) { child.progress(value) }
    child.reply(0, true)
    await pending
    child.progress(0.75)
    transport.close('owner')
    child.progress(1)
    assert.deepEqual(progress, [['owner', 0], ['owner', 0.5], ['owner', 1]])
})

test('explicit close cancels queued work, handles a late spawn and isolates replacement channels', async t => {
    const { transport, children, lost, progress } = fixture(t)
    const pending = [transport.request('a', open), transport.request('a', list)]
    const peer = transport.request('b', open)
    const [old, other] = children
    transport.close('a')
    transport.close('a')
    assert.equal(old.kills, 1)
    assert.equal(transport.started('a'), false)
    assert.equal(transport.started('b'), true)
    assert.deepEqual(await Promise.all(pending), [locked, locked])
    const next = transport.request('a', open)
    const replacement = children[2]
    old.emit('spawn')
    assert.equal(old.kills, 2)
    old.emit('message', { id: replacement.sent[0].id, ok: true, value: 'stale' })
    old.progress(0.5)
    old.emit('error', new Error('stale'))
    old.emit('exit')
    replacement.emit('spawn')
    replacement.reply(0, 'new')
    other.reply(0, 'peer')
    assert.deepEqual(await next, { ok: true, value: 'new' })
    assert.deepEqual(await peer, { ok: true, value: 'peer' })
    assert.deepEqual([lost, progress], [[], []])
    assert.equal(replacement.kills, 0)
})

test('screen lock and suspend independently block work until both resume, with no session resurrection', async t => {
    const { transport, children, lost } = fixture(t)
    const pending = [transport.request('a', open), transport.request('b', open)]
    transport.pause('screen')
    transport.pause('suspend')
    assert.deepEqual(await Promise.all(pending), [locked, locked])
    assert.deepEqual(children.map(child => child.kills), [1, 1])
    transport.resume('screen')
    transport.resume('unknown')
    assert.deepEqual(await transport.request('a', open), locked)
    assert.deepEqual(await transport.request('b', null), locked)
    transport.resume('suspend')
    assert.deepEqual(await transport.request('a', list), locked)
    assert.equal(children.length, 2)
    const next = transport.request('a', open)
    children[2].reply(0, handle)
    assert.deepEqual(await next, { ok: true, value: handle })
    assert.deepEqual(lost, [])
})

test('the 24-call limit is per owner and a settled request releases its slot', async t => {
    const { transport, children } = fixture(t)
    const pending = Array.from({ length: 24 }, () => transport.request('a', open))
    assert.deepEqual(await transport.request('a', list), { ok: false, error: 'Another vault operation is still running' })
    assert.equal(children[0].sent.length, 24)
    const peer = transport.request('b', open)
    children[1].reply(0, true)
    assert.equal((await peer).ok, true)
    children[0].reply(0, true)
    assert.equal((await pending.shift()).ok, true)
    pending.push(transport.request('a', list))
    assert.equal(children[0].sent.length, 25)
    transport.closeAll()
    assert.deepEqual(await Promise.all(pending), Array(24).fill(locked))
})

test('launch and send exceptions cannot disclose child errors or leave a live channel', async t => {
    const child = new FakeChild()
    child.postMessage = () => { throw new Error('private send error') }
    child.kill = () => { throw new Error('already gone') }
    let attempts = 0
    const { transport, lost } = fixture(t, { launch: () => {
        if (!attempts++) { throw new Error('private launch error') }
        return child
    } })
    assert.deepEqual(await transport.request('a', open), { ok: false, error: 'GhostVault process unavailable' })
    assert.equal(transport.started('a'), false)
    assert.deepEqual(await transport.request('a', open), locked)
    assert.equal(transport.started('a'), false)
    assert.deepEqual(lost, ['a'])
})

for (const [name, fail] of [
    ['child error', child => child.emit('error', new Error('private child error'))],
    ['child exit', child => child.emit('exit', 1)],
    ['malformed status', child => child.emit('message', { id: child.sent[0].id, ok: 1 })],
    ['malformed error', child => child.emit('message', { id: child.sent[0].id, ok: false, error: {} })],
]) {
    test(name + ' locks the affected owner and signals loss exactly once', async t => {
        const { transport, children, lost } = fixture(t)
        const pending = [transport.request('a', open), transport.request('a', list)]
        const peer = transport.request('b', open)
        const [child, other] = children
        child.emit('message', null)
        child.emit('message', { id: -1 })
        assert.deepEqual(lost, [])
        fail(child)
        child.emit('exit')
        child.reply(0, 'late')
        assert.deepEqual(await Promise.all(pending), [locked, locked])
        assert.equal(transport.started('a'), false)
        assert.equal(child.kills, 1)
        assert.deepEqual(lost, ['a'])
        other.reply(0, true)
        assert.equal((await peer).ok, true)
    })
}

test('request timeout cancels every pending call for the owner and leaves settled timers inert', async t => {
    t.mock.timers.enable({ apis: ['setTimeout'] })
    const { transport, children, lost } = fixture(t, { timeout: 100 })
    const settled = transport.request('b', open)
    children[0].reply(0, true)
    await settled
    const first = transport.request('a', open)
    t.mock.timers.tick(99)
    const second = transport.request('a', list)
    assert.deepEqual(lost, [])
    t.mock.timers.tick(1)
    assert.deepEqual(await Promise.all([first, second]), [locked, locked])
    t.mock.timers.tick(300)
    assert.deepEqual(lost, ['a'])
    assert.equal(transport.started('b'), true)
    assert.deepEqual(children.map(child => child.kills), [0, 1])
})

test('synchronous record IPC has a 15 second deadline even when normal calls can run longer', async t => {
    t.mock.timers.enable({ apis: ['setTimeout'] })
    const { transport, children, lost } = fixture(t)
    const pending = transport.request('a', open)
    children[0].reply(0, handle)
    await pending
    const record = transport.request('a', { op: 'sealConfig', handle }, true)
    const peer = transport.request('b', open)
    t.mock.timers.tick(14999)
    assert.deepEqual(lost, [])
    t.mock.timers.tick(1)
    assert.deepEqual(await record, locked)
    assert.deepEqual(lost, ['a'])
    children[1].reply(0, true)
    assert.equal((await peer).ok, true)
})
