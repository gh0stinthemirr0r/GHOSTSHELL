import assert from 'node:assert/strict'
import { test } from 'node:test'
import * as gv from '../src/ghostvault/index.ts'
import { VaultEndpoint, VaultEndpointError } from '../src/ghostvault/endpoint.ts'

// Keep this within production format limits, with the lowest cost accepted by the decoder.
gv.KDF_PROFILES.standard = { memoryKiB: 19 * 1024, passes: 1, lanes: 1 }

async function fixture (t) {
    const progress: number[] = []
    const endpoint = new VaultEndpoint(value => progress.push(value))
    t.after(() => endpoint.lock())
    const state = await endpoint.invoke({ op: 'create', passphrase: 'fixture', minutes: 1 })
    const request = (op, fields = {}) => endpoint.invoke({ ...state, op, ...fields })
    const confirm = (op, fields) => request('confirm', { passphrase: 'fixture', intent: gv.approvalIntent(op, fields) })
    return { endpoint, state, request, confirm, progress }
}

test('vault endpoint hides privileged keys and limits synchronous requests to scoped file keys and configuration sealing', async t => {
    const { endpoint, state, request, progress } = await fixture(t)
    assert.deepEqual(Object.keys(state).sort(), ['handle', 'store'])
    assert.match(state.handle, /^[\w-]{43}$/)
    assert.doesNotMatch(JSON.stringify(state), /masterKey|keyring|mldsa87Seed|mlkem1024Seed|fixture/)
    assert.ok(progress.length > 0 && progress.every(v => v >= 0 && v <= 1))
    const secret = { type: 'test', key: { id: 'one' }, value: 'private fixture' }
    state.store = (await request('add', { secret })).store
    assert.deepEqual(await request('list'), [{ ...secret, value: '' }])
    assert.deepEqual(await request('getSecret', { type: 'test', key: secret.key }), secret)
    assert.equal(await request('getSecret', { type: 'test', key: {} }), null)
    assert.throws(() => endpoint.sync({ ...state, op: 'getSecret', type: 'test', key: secret.key }), /Invalid vault request/)
    await assert.rejects(request('load'), /Invalid vault request/)
    await assert.rejects(new VaultEndpoint().invoke({ ...state, op: 'list' }), /locked/)
    const key = (purpose, fileId = 'one', vaultId = state.store.id) => endpoint.sync({
        op: 'fileKey', handle: state.handle, purpose, fileId, vaultId,
    })
    assert.equal(Buffer.from(key('logs'), 'base64').length, 32)
    assert.equal(key('logs'), key('logs'))
    assert.equal(new Set([key('logs'), key('history'), key('recovery'), key('logs', 'two')]).size, 4)
    for (const invalid of ['masterKey', 'retired', '__proto__', '']) {
        assert.throws(() => key(invalid), /Invalid vault request/)
    }
    assert.throws(() => key('history', 'one', 'different'), /does not contain/)
    assert.throws(() => key('history', ''), /Invalid vault request/)
    const sealed = endpoint.sync({ ...state, op: 'sealConfig', config: { profile: 'edge' } })
    assert.deepEqual(await request('openConfig', { store: sealed }), { profile: 'edge' })
    assert.deepEqual(await request('getSecret', { store: sealed, type: 'test', key: secret.key }), secret)
    await request('discard')
    assert.throws(() => key('logs'), /locked/)
})

test('vault endpoint requires one-time authorization for recovery, slot management, rekeying and catalog publication', async t => {
    const { state, request, confirm } = await fixture(t)
    const fields = { label: 'offline' }
    const args = { passphrase: 'replacement' }
    for (const op of ['kit', 'escrow', 'drop', 'rotate', 'replace', 'exportLegacy', 'backup', 'signTeam']) {
        await assert.rejects(request(op, args), /Confirmation required/)
    }
    const proof = await confirm('kit', fields)
    await assert.rejects(request('kit', { label: 'changed', proof }), /Confirmation required/)
    await assert.rejects(request('backup', { proof }), /Confirmation required/)
    const issued = await request('kit', { ...fields, proof })
    await assert.rejects(request('kit', { ...fields, proof }), /Confirmation required/)
    state.store = issued.store
    const drop = { id: issued.store.slots.find(s => s.type === 'recipient').id }
    const removeProof = await request('confirm', { kit: JSON.stringify(issued.kit), intent: gv.approvalIntent('drop', drop) })
    await assert.rejects(request('drop', { ...drop, ...args, proof: removeProof }), /Confirmation required/)
    state.store = (await request('drop', { ...drop, proof: removeProof })).store
    assert.equal(state.store.slots.length, 1)
    const rotateProof = await confirm('rotate', args)
    await assert.rejects(request('replace', { ...args, proof: rotateProof }), /Confirmation required/)
    await assert.rejects(request('rotate', { passphrase: 'changed', proof: rotateProof }), /Confirmation required/)
    const rotated = await request('rotate', { ...args, proof: rotateProof })
    assert.notEqual(rotated.handle, state.handle)
    assert.equal(rotated.store.id, state.store.id)
    assert.equal(await request('check', rotated), true)
    assert.equal(await request('check'), true)
    await request('discard', rotated)
    await assert.rejects(request('check', rotated), /locked/)
})

test('vault endpoint binds sharing to the recipient, sealed revision, note and exact selection', async t => {
    const { state, request, confirm } = await fixture(t)
    const recipient = gv.generateIdentity()
    const first = { type: 'test', key: { id: 'one' }, value: 'first' }
    const second = { type: 'test', key: { id: 'two' }, value: 'second' }
    state.store = (await request('add', { secret: first })).store
    const previous = state.store
    state.store = (await request('add', { secret: second })).store
    const fields = { recipientId: gv.encodeIdentity(recipient.publicKey), indices: [1], note: 'private' }
    const proof = await confirm('share', fields)
    for (const alteration of [{ store: previous }, { note: 'changed' }, { indices: [0, 1] }, { recipientId: gv.encodeIdentity(state.store.identity) }]) {
        await assert.rejects(request('share', { ...fields, proof, ...alteration }), /Confirmation required/)
    }
    const shared = await request('share', { ...fields, proof })
    assert.doesNotMatch(shared, /private|first|second/)
    assert.deepEqual(gv.openBundle(JSON.parse(shared), recipient).content, { version: 3, secrets: [second], note: 'private' })
    await assert.rejects(request('share', { ...fields, proof }), /Confirmation required/)
})

test('vault endpoint enforces deadlines without relying on timers and suppresses raw failures', async t => {
    const { state, endpoint, request } = await fixture(t)
    await assert.rejects(request('confirm', { kit: 'SECRET-JSON-FAILURE' }),
        e => e instanceof VaultEndpointError && e.message === 'Incorrect passphrase or recovery kit')
    const now = Date.now
    try {
        const future = now() + 61000
        Date.now = () => future
        await assert.rejects(request('list'), /locked/)
        assert.throws(() => endpoint.sync({ op: 'fileKey', handle: state.handle, purpose: 'logs', fileId: 'one', vaultId: state.store.id }), /locked/)
    } finally { Date.now = now }
    await assert.rejects(request('list'), /locked/)
})

test('vault endpoint invalidates a derivation in flight and rejects competing work', async t => {
    const { state, endpoint, request, confirm, progress } = await fixture(t)
    const fields = { passphrase: 'new' }
    const proof = await confirm('rotate', fields)
    const rotation = request('rotate', { ...fields, proof })
    await assert.rejects(request('confirm', { passphrase: 'fixture' }), /still running/)
    endpoint.lock()
    const savedProgress = progress.length
    await assert.rejects(rotation, /locked or changed/)
    assert.equal(progress.length, savedProgress)
    await assert.rejects(request('list'), /locked/)
    const reopen = endpoint.invoke({ op: 'unlock', store: state.store, passphrase: 'fixture' })
    endpoint.lock()
    await assert.rejects(reopen, /locked or changed/)
})
