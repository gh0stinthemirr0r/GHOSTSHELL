import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { layoutMetadata } from '../src/recoverySnapshot.ts'
import { migrateSyncCredential, syncEndpoint } from '../src/syncCredential.ts'
import { portableSettings, validateSyncRevision, verifySyncProgress, mergePortableSettings } from '../src/syncDocument.ts'
import { createVault, replaceCompromisedVault, fileKey, unlockWithPassphrase, unlockWithRecipientKey, addRecipientSlot } from '../src/ghostvault/vaultFormat.ts'
import { generateHybridKem } from '../src/ghostvault/pq.ts'
import { openBundle, createBundle, describeBundleSecrets } from '../src/ghostvault/bundle.ts'
import { open, seal } from '../src/ghostvault/primitives.ts'

describe('persistent recovery and sync', () => {
    it('reduces legacy split tokens to restorable IDs and recalculates ratios across omitted tabs', () => {
        const [snapshot] = layoutMetadata([{ type: 'app:split-tab', orientation: 'v', ratios: [0.3, 0.3, 0.4], children: [
            { type: 'app:ssh-tab', profile: { id: 'edge', options: { password: 'marker' } }, savedState: 'marker', tabTitle: 'marker' },
            { type: 'app:ssh-tab', profile: { id: 'ephemeral', ephemeral: true }, savedState: 'marker' },
            { type: 'app:local-tab', profile: { id: 'shell' }, tabPinned: true },
        ] }])
        assert.doesNotMatch(JSON.stringify(snapshot), /marker|ephemeral|password|options/)
        assert.deepEqual(snapshot.children.map(x => x.profileId), ['edge', 'shell'])
        assert.equal(snapshot.orientation, 'v')
        assert.ok(Math.abs(snapshot.ratios.reduce((a,b) => a+b) - 1) < 1e-12)
        assert.deepEqual(layoutMetadata(JSON.parse(JSON.stringify([snapshot]))), [snapshot])
    })
    it('transfers a legacy token once for its HTTPS endpoint before removing it', async () => {
        const config = { configSync: { host: 'https://sync.example/a/', token: 'marker' } }
        const writes = []
        await assert.rejects(migrateSyncCredential(config, async () => { throw new Error('keychain locked') }))
        assert.equal(config.configSync.token, 'marker')
        assert.ok(await migrateSyncCredential(config, async (...args) => { writes.push(args) }))
        assert.deepEqual(writes, [['https://sync.example/a', 'marker']])
        assert.doesNotMatch(JSON.stringify(config), /marker/)
        assert.equal(await migrateSyncCredential(config, async () => assert.fail()), false)
        assert.throws(() => syncEndpoint('http://rogue.example'))
        assert.throws(() => syncEndpoint('https://a:b@sync.example'))
    })
    it('binds signed revisions to catalog and endpoint and rejects substitution and rollback', () => {
        const rev = { kind: 'ghostshell-settings', version: 1, endpoint: 'https://test', configId: 3, revision: 2, previous: 'b'.repeat(64), settings: {} } as const
        validateSyncRevision(rev, rev.endpoint, 3)
        assert.throws(() => validateSyncRevision(rev, rev.endpoint, 6))
        assert.throws(() => validateSyncRevision({ ...rev, settings: { configSync: {} } }, rev.endpoint, 3))
        const anchor = { revision: 2, digest: 'a'.repeat(64), local: 'held' }
        assert.throws(() => verifySyncProgress(anchor, { ...rev, revision: 1 }, 'held'))
        assert.throws(() => verifySyncProgress(anchor, rev, 'competing revision'))
        assert.throws(() => verifySyncProgress(anchor, { ...rev, revision: 3 }, 'successor to wrong parent'))
    })
    it('keeps secrets, vault and local policy on the device and never attaches a saved password to a repointed host', () => {
        const local = { encrypted: true, configSync: { token: 'marker' }, vault: { data: 'marker' }, profiles: [
            { id: 'a', type: 'ssh', name: 'A', options: { host: 'lab', password: 'marker' } },
        ] }
        const parts = { hotkeys: true, appearance: true }
        const synced = portableSettings(local, parts)
        assert.doesNotMatch(JSON.stringify(synced), /marker/)
        assert.equal(mergePortableSettings(local, synced, parts).profiles[0].options.password, 'marker')
        synced.profiles[0].options.host = 'other'
        const applied = mergePortableSettings(local, synced, parts)
        assert.equal(applied.profiles[0].options.password, undefined)
        assert.equal(applied.encrypted, true)
        assert.deepEqual(applied.vault, local.vault)
    })
    it('previews destination conflicts without displaying or modifying secret values', () => {
        const existing = [{ type: 'ssh', key: { host: 'router' }, value: 'marker' }]
        const item = { ...existing[0], value: 'replacement' }
        const preview = describeBundleSecrets(existing, [item, { ...item, key: { host: 'switch' } }])
        assert.deepEqual(preview.map(x => x.conflict), [true, false])
        assert.doesNotMatch(JSON.stringify(preview), /replacement|marker/)
        assert.equal(existing[0].value, 'marker')
        assert.throws(() => describeBundleSecrets(existing, [item, item]))
    })
})

it('compromise replacement survives restart and retires recovery, signing and file epochs', async () => {
    const data = { secrets: [{ test: true }] }
    const prior = await createVault(data, 'previous')
    const recovery = generateHybridKem()
    prior.store = addRecipientSlot(prior.store, prior.session, data, recovery.publicKey, 'retired kit')
    const replacement = await replaceCompromisedVault(prior.store, prior.session, data, 'replacement')
    const reopened = await unlockWithPassphrase<typeof data>(JSON.parse(JSON.stringify(replacement.store)), 'replacement')
    assert.deepEqual(reopened.contents, data)
    assert.notEqual(reopened.session.vaultId, prior.session.vaultId)
    await assert.rejects(unlockWithPassphrase(replacement.store, 'previous'))
    assert.throws(() => unlockWithRecipientKey(replacement.store, recovery.secretKey))
    const previousLog = fileKey(prior.session.keyring.logs, 'logs', 'old')
    assert.deepEqual(fileKey(reopened.session.keyring.retired![prior.store.id].logs, 'logs', 'old'), previousLog)
    const nextLog = seal(fileKey(reopened.session.keyring.logs, 'logs', 'new'), Buffer.from('evidence'), Buffer.alloc(0))
    assert.throws(() => open(fileKey(prior.session.keyring.logs, 'logs', 'new'), nextLog, Buffer.alloc(0)))
    const recipient = { publicKey: replacement.store.identity, secretKey: reopened.session.identity }
    const bundle = createBundle(recipient, recipient.publicKey, { test: 'private' })
    assert.throws(() => openBundle(bundle, { publicKey: prior.store.identity, secretKey: prior.session.identity }))
    assert.deepEqual(openBundle(bundle, recipient).content, { test: 'private' })
})
