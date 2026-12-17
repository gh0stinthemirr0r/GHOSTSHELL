import assert from 'node:assert/strict'
import * as crypto from 'node:crypto'
import { describe, it, before } from 'node:test'
import {
    seal, open, canonicalJson, randomBytes, GhostVaultIntegrityError, GhostVaultFormatError,
} from '../src/ghostvault/primitives.ts'
import { KDF_PROFILES, derivePassphraseKey, newKdfParams, validateKdfParams } from '../src/ghostvault/kdf.ts'
import {
    generateHybridKem, hybridEncapsulate, hybridDecapsulate, hybridKemPublicOf, generateHybridSigner,
    hybridSign, hybridVerify, generateIdentity, fingerprint, encodeIdentity, decodeIdentity,
} from '../src/ghostvault/pq.ts'
import {
    createVault, unlockWithPassphrase, unlockWithRecipientKey, openWithSession, reseal, changePassphrase,
    addRecipientSlot, removeSlot, rotateMasterKey, decryptLegacyV1, encryptLegacyV1, validateStoredVault, fileKey,
} from '../src/ghostvault/vaultFormat.ts'
import { createBundle, openBundle } from '../src/ghostvault/bundle.ts'
import { recordHeaderLine, sealRecord, sealEndMarker, openRecordFile } from '../src/ghostvault/records.ts'

const REAL_STANDARD = { ...KDF_PROFILES.standard }
// most tests use the smallest accepted Argon2id cost; one test runs the real profile
before(() => {
    KDF_PROFILES.standard = { memoryKiB: 19 * 1024, passes: 1, lanes: 1 }
})

const contents = { config: { theme: 'NEON GRID' }, secrets: [{ type: 'ssh:password', key: { host: 'h', user: 'u', port: 22 }, value: 'hunter2' }] }
const clone = <T> (x: T): T => JSON.parse(JSON.stringify(x))

describe('GhostVault primitives', () => {
    it('AES-256-GCM round-trips and rejects any modification', () => {
        const key = randomBytes(32)
        const box = seal(key, Buffer.from('secret'), Buffer.from('aad'))
        assert.equal(open(key, box, Buffer.from('aad')).toString(), 'secret')
        assert.throws(() => open(key, box, Buffer.from('aaD')), GhostVaultIntegrityError)
        assert.throws(() => open(randomBytes(32), box, Buffer.from('aad')), GhostVaultIntegrityError)
        const flipped = Buffer.from(box.ciphertext, 'base64')
        flipped[0] ^= 1
        assert.throws(() => open(key, { ...box, ciphertext: flipped.toString('base64') }, Buffer.from('aad')), GhostVaultIntegrityError)
        assert.throws(() => open(key, { ...box, nonce: 'AAAA' }, Buffer.from('aad')), GhostVaultFormatError)
    })

    it('canonical JSON is independent of key order', () => {
        assert.equal(canonicalJson({ b: 1, a: [2, { d: 3, c: 4 }] }), canonicalJson({ a: [2, { c: 4, d: 3 }], b: 1 }))
        assert.equal(canonicalJson({ a: undefined, b: null }), '{"b":null}')
    })
})

describe('GhostVault key derivation (Argon2id)', () => {
    it('rejects hostile or malformed parameters', () => {
        const ok = newKdfParams()
        validateKdfParams(ok)
        assert.throws(() => validateKdfParams({ ...ok, memoryKiB: 64 * 1024 * 1024 }), GhostVaultFormatError)
        assert.throws(() => validateKdfParams({ ...ok, passes: 0 }), GhostVaultFormatError)
        assert.throws(() => validateKdfParams({ ...ok, alg: 'pbkdf2' as any }), GhostVaultFormatError)
        assert.throws(() => validateKdfParams({ ...ok, salt: 'c2hvcnQ=' }), GhostVaultFormatError)
    })

    it('is deterministic per salt and context, and normalizes Unicode', async () => {
        const params = newKdfParams()
        const ctx = Buffer.from('ctx')
        const a = await derivePassphraseKey('café', params, ctx)
        const b = await derivePassphraseKey('café', params, ctx)
        assert.deepEqual(a, b)
        assert.notDeepEqual(a, await derivePassphraseKey('café', newKdfParams(), ctx))
        assert.notDeepEqual(a, await derivePassphraseKey('café', params, Buffer.from('other')))
        await assert.rejects(derivePassphraseKey('', params, ctx))
    })

    it('runs the real RFC 9106 profile (64 MiB, 3 passes, 4 lanes)', async () => {
        const params = { ...newKdfParams(), ...REAL_STANDARD }
        const key = await derivePassphraseKey('correct horse battery staple', params, Buffer.from('ctx'))
        assert.equal(key.length, 32)
    })
})

describe('GhostVault post-quantum hybrids', () => {
    it('hybrid KEM (ML-KEM-1024 + P-384) agrees on the key', () => {
        const { publicKey, secretKey } = generateHybridKem()
        const { ciphertext, key } = hybridEncapsulate(publicKey, 'test')
        assert.deepEqual(hybridDecapsulate(secretKey, ciphertext, 'test'), key)
        assert.deepEqual(hybridKemPublicOf(secretKey), publicKey)
    })

    it('a different purpose, secret key or ciphertext gives an unrelated key', () => {
        const a = generateHybridKem()
        const b = generateHybridKem()
        const { ciphertext, key } = hybridEncapsulate(a.publicKey, 'test')
        assert.notDeepEqual(hybridDecapsulate(a.secretKey, ciphertext, 'other'), key)
        assert.notDeepEqual(hybridDecapsulate(b.secretKey, ciphertext, 'test'), key)
        const ct = Buffer.from(ciphertext.mlkem1024, 'base64')
        ct[10] ^= 1
        assert.notDeepEqual(hybridDecapsulate(a.secretKey, { ...ciphertext, mlkem1024: ct.toString('base64') }, 'test'), key)
        const other = generateHybridKem()
        const { ciphertext: c2 } = hybridEncapsulate(other.publicKey, 'test')
        assert.notDeepEqual(hybridDecapsulate(a.secretKey, { ...ciphertext, p384Ephemeral: c2.p384Ephemeral }, 'test'), key)
    })

    it('hybrid signatures (ML-DSA-87 + ECDSA P-384) require both halves', () => {
        const signer = generateHybridSigner()
        const other = generateHybridSigner()
        const message = Buffer.from('payload')
        const sig = hybridSign(signer.secretKey, message, 'test')
        assert.equal(hybridVerify(signer.publicKey, message, sig, 'test'), true)
        assert.equal(hybridVerify(signer.publicKey, Buffer.from('payloaD'), sig, 'test'), false)
        assert.equal(hybridVerify(signer.publicKey, message, sig, 'other'), false)
        assert.equal(hybridVerify(other.publicKey, message, sig, 'test'), false)
        const otherSig = hybridSign(other.secretKey, message, 'test')
        // a valid ML-DSA half with someone else's ECDSA half (and vice versa) must fail
        assert.equal(hybridVerify(signer.publicKey, message, { ...sig, p384: otherSig.p384 }, 'test'), false)
        assert.equal(hybridVerify(signer.publicKey, message, { ...sig, mldsa87: otherSig.mldsa87 }, 'test'), false)
        assert.equal(hybridVerify(signer.publicKey, message, { mldsa87: 'AAAA', p384: sig.p384 }, 'test'), false)
    })

    it('identities encode, decode and fingerprint stably', () => {
        const { publicKey } = generateIdentity()
        const id = encodeIdentity(publicKey)
        assert.deepEqual(decodeIdentity(id), publicKey)
        assert.match(fingerprint(publicKey), /^GV2(-[0-9A-F]{4}){8}$/)
        assert.equal(fingerprint(decodeIdentity(id)), fingerprint(publicKey))
        assert.throws(() => decodeIdentity('ghostvault-id:2:AAAA'))
    })
})

describe('GhostVault container', () => {
    it('creates and unlocks; the wrong passphrase fails', async () => {
        const { store } = await createVault(contents, 'pass phrase')
        validateStoredVault(store)
        const { contents: opened, session } = await unlockWithPassphrase(store, 'pass phrase')
        assert.deepEqual(opened, contents)
        assert.equal(session.masterKey.length, 32)
        await assert.rejects(unlockWithPassphrase(store, 'pass phrasE'), /Incorrect passphrase/)
        assert.ok(!JSON.stringify(store).includes('hunter2'))
    })

    it('detects modification of any header field', async () => {
        const { store, session } = await createVault(contents, 'pw')
        const tampered = [
            (s: any) => { s.generation += 1 },
            (s: any) => { s.created = '2001-01-01T00:00:00.000Z' },
            (s: any) => { s.identity.sig.p384 = generateIdentity().publicKey.sig.p384 },
            (s: any) => { s.slots[0].kdf.passes = 2 },
            (s: any) => { s.payload.ciphertext = Buffer.from('x'.repeat(64)).toString('base64') },
        ]
        for (const mutate of tampered) {
            const copy = clone(store)
            mutate(copy)
            assert.throws(() => openWithSession(copy, session), GhostVaultIntegrityError)
        }
        const badSuite = clone(store)
        badSuite.suite = 'GV2:weaker'
        assert.throws(() => openWithSession(badSuite, session), GhostVaultFormatError)
    })

    it('reseals with a new nonce and generation', async () => {
        const { store, session } = await createVault(contents, 'pw')
        const next = reseal(store, session, { ...contents, secrets: [] })
        assert.equal(next.generation, store.generation + 1)
        assert.notEqual(next.payload.nonce, store.payload.nonce)
        assert.deepEqual(openWithSession(next, session), { ...contents, secrets: [] })
        assert.deepEqual(openWithSession(store, session), contents)
    })

    it('refuses a 33rd key slot without making the current vault unreadable', async () => {
        const { store, session } = await createVault(contents, 'pw')
        const kit = generateHybridKem()
        let full = store
        while (full.slots.length < 32) {
            full = addRecipientSlot(full, session, contents, kit.publicKey, 'Offline')
        }
        assert.throws(() => addRecipientSlot(full, session, contents, kit.publicKey, 'Overflow'), /slot limit/)
        assert.deepEqual(openWithSession(full, session), contents)
    })

    it('changes the passphrase and keeps recovery slots working', async () => {
        const { store, session } = await createVault(contents, 'old')
        const kit = generateHybridKem()
        const withKit = addRecipientSlot(store, session, contents, kit.publicKey, 'Recovery kit')
        const changed = await changePassphrase(withKit, session, contents, 'new')
        await assert.rejects(unlockWithPassphrase(changed, 'old'))
        assert.deepEqual((await unlockWithPassphrase(changed, 'new')).contents, contents)
        assert.deepEqual(unlockWithRecipientKey(changed, kit.secretKey).contents, contents)
        assert.throws(() => unlockWithRecipientKey(changed, generateHybridKem().secretKey), /does not belong/)
        assert.throws(() => removeSlot(changed, session, contents, changed.slots[0].id), /cannot be removed/)
        const noKit = removeSlot(changed, session, contents, changed.slots[1].id)
        assert.throws(() => unlockWithRecipientKey(noKit, kit.secretKey))
    })

    it('rotates the master key; slots, identity and keyring survive', async () => {
        const { store, session } = await createVault(contents, 'pw')
        const kit = generateHybridKem()
        const withKit = addRecipientSlot(store, session, contents, kit.publicKey, 'Recovery kit')
        const oldKey = Buffer.from(session.masterKey)
        const keyring = { ...session.keyring }
        const rotated = await rotateMasterKey(withKit, session, contents, 'pw')
        assert.ok(!rotated.session.masterKey.equals(oldKey))
        assert.ok(session.masterKey.every(b => b === 0), 'old master key is wiped')
        const reopened = await unlockWithPassphrase(rotated.store, 'pw')
        assert.deepEqual(reopened.session.keyring, keyring)
        assert.deepEqual(reopened.session.identityPublic, store.identity)
        assert.deepEqual(unlockWithRecipientKey(rotated.store, kit.secretKey).contents, contents)
    })

    it('opens with an escrow identity; the owner is authenticated and survives rotation', async () => {
        const { store, session } = await createVault(contents, 'pw')
        const escrow = generateIdentity()
        const owner = fingerprint(escrow.publicKey)
        const withEscrow = addRecipientSlot(store, session, contents, escrow.publicKey.kem, 'Escrow', owner)
        validateStoredVault(withEscrow)
        assert.equal((withEscrow.slots[1] as any).owner, owner)
        assert.deepEqual(unlockWithRecipientKey(withEscrow, escrow.secretKey.kem).contents, contents)

        const relabelled = clone(withEscrow);
        (relabelled.slots[1] as any).owner = fingerprint(generateIdentity().publicKey)
        assert.throws(() => unlockWithRecipientKey(relabelled, escrow.secretKey.kem), GhostVaultIntegrityError)

        const rotated = await rotateMasterKey(withEscrow, session, contents, 'pw')
        assert.equal((rotated.store.slots[1] as any).owner, owner)
        assert.deepEqual(unlockWithRecipientKey(rotated.store, escrow.secretKey.kem).contents, contents)
        // the slot taken out before rotation no longer opens the rotated vault
        const revoked = removeSlot(rotated.store, rotated.session, contents, rotated.store.slots[1].id)
        const again = await rotateMasterKey(revoked, rotated.session, contents, 'pw')
        assert.throws(() => unlockWithRecipientKey(again.store, escrow.secretKey.kem), /does not belong/)
        const oldMaster = unlockWithRecipientKey(withEscrow, escrow.secretKey.kem).session
        assert.throws(() => openWithSession(again.store, oldMaster), GhostVaultIntegrityError)
    })

    it('derives independent per-file keys from the keyring', async () => {
        const { session } = await createVault(contents, 'pw')
        const a = fileKey(session.keyring.logs, 'session log', 'file-a')
        assert.equal(a.length, 32)
        assert.notDeepEqual(a, fileKey(session.keyring.logs, 'session log', 'file-b'))
        assert.notDeepEqual(a, fileKey(session.keyring.history, 'session log', 'file-a'))
    })

    it('reads Tabby v1 vaults for migration', async () => {
        const passphrase = 'legacy'
        const keySalt = crypto.randomBytes(8)
        const iv = crypto.randomBytes(16)
        const key = crypto.pbkdf2Sync(Buffer.from(passphrase), keySalt, 100000, 32, 'sha512')
        const cipher = crypto.createCipheriv('aes-256-cbc', key, iv)
        const encrypted = Buffer.concat([cipher.update(JSON.stringify(contents), 'utf-8'), cipher.final()])
        const v1 = { version: 1 as const, contents: encrypted.toString('base64'), keySalt: keySalt.toString('hex'), iv: iv.toString('hex') }
        assert.deepEqual(await decryptLegacyV1(v1, passphrase), contents)
        await assert.rejects(decryptLegacyV1(v1, 'wrong'), /Incorrect passphrase/)
    })

    it('writes Tabby v1 vaults that the Tabby algorithm reads', async () => {
        const v1 = await encryptLegacyV1(contents, 'back to tabby')
        assert.equal(v1.version, 1)
        assert.equal(v1.keySalt.length, 16)
        assert.equal(v1.iv.length, 32)
        // decrypt exactly as Tabby does: PBKDF2-SHA512 100k, AES-256-CBC
        const key = crypto.pbkdf2Sync(Buffer.from('back to tabby'), Buffer.from(v1.keySalt, 'hex'), 100000, 32, 'sha512')
        const decipher = crypto.createDecipheriv('aes-256-cbc', key, Buffer.from(v1.iv, 'hex'))
        const plain = decipher.update(Buffer.from(v1.contents, 'base64'), undefined, 'utf-8') + decipher.final('utf-8')
        assert.deepEqual(JSON.parse(plain), contents)
        assert.deepEqual(await decryptLegacyV1(v1, 'back to tabby'), contents)
        await assert.rejects(encryptLegacyV1(contents, ''))
    })
})

describe('GhostVault bundles', () => {
    it('encrypts to one recipient and proves the sender', () => {
        const alice = generateIdentity()
        const bob = generateIdentity()
        const eve = generateIdentity()
        const bundle = createBundle(alice, bob.publicKey, { secrets: contents.secrets }, 'for bob')
        const opened = openBundle<any>(bundle, bob)
        assert.deepEqual(opened.content.secrets, contents.secrets)
        assert.equal(opened.senderFingerprint, fingerprint(alice.publicKey))
        assert.throws(() => openBundle(bundle, eve), /different GhostVault/)
        const tamperedPayload = clone(bundle)
        tamperedPayload.note = 'changed'
        assert.throws(() => openBundle(tamperedPayload, bob), /signature is invalid/)
        const forged = clone(bundle)
        forged.sender = eve.publicKey
        forged.senderFingerprint = fingerprint(eve.publicKey)
        assert.throws(() => openBundle(forged, bob), /signature is invalid/)
    })
})

describe('GhostVault record files', () => {
    const header = { kind: 'session-log', fileId: 'f1', vaultId: 'v1', created: 'now' }

    function file (records: string[], end = true): string[] {
        const key = Buffer.alloc(32, 7)
        const lines = [recordHeaderLine(header), ...records.map((r, i) => sealRecord(key, header, i, Buffer.from(r)))]
        if (end) {
            lines.push(sealEndMarker(key, header, records.length))
        }
        return lines
    }

    it('round-trips and reports completeness', () => {
        const opened = openRecordFile(file(['a', 'b', 'c']).join('\n'), () => Buffer.alloc(32, 7))
        assert.deepEqual(opened.records.map(r => r.toString()), ['a', 'b', 'c'])
        assert.equal(opened.complete, true)
        assert.equal(openRecordFile(file(['a', 'b'], false).join('\n'), () => Buffer.alloc(32, 7)).complete, false)
    })

    it('rejects reordering, foreign keys and edits', () => {
        const lines = file(['a', 'b', 'c'])
        const swapped = [lines[0], lines[2], lines[1], ...lines.slice(3)]
        assert.throws(() => openRecordFile(swapped.join('\n'), () => Buffer.alloc(32, 7)), /failed authentication/)
        assert.throws(() => openRecordFile(lines.join('\n'), () => Buffer.alloc(32, 8)), /failed authentication/)
        const otherHeader = lines.slice()
        otherHeader[0] = recordHeaderLine({ ...header, fileId: 'f2' })
        assert.throws(() => openRecordFile(otherHeader.join('\n'), () => Buffer.alloc(32, 7)), /failed authentication/)
    })
})
