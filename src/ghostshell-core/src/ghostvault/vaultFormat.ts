/**
 * GhostVault v2 container.
 *
 *   master key (256-bit random)
 *     ├─ wrapped per key slot with AES-256-GCM
 *     │    ├─ passphrase slot: key = Argon2id(passphrase) → HKDF-SHA-512
 *     │    └─ recipient slot:  key = hybrid KEM (ML-KEM-1024 + ECDH P-384) to a recovery kit
 *     │                        or escrow identity; the private key never needs to be here
 *     └─ payload key = HKDF-SHA-512(master key, vault id)
 *          payload = AES-256-GCM(JSON { vault contents, identity secret keys, keyring })
 *          with the canonical header (suite, id, generation, identity, every slot) as
 *          authenticated data: changing any header byte makes the vault fail to open.
 */
import * as crypto from 'crypto'
import { promisify } from 'util'
import {
    GhostVaultError, GhostVaultFormatError, GhostVaultIntegrityError, SealedBox,
    b64, canonicalJson, hkdf, lengthPrefixed, open, randomBytes, seal, unb64, utf8, wipe,
} from './primitives'
import { KdfParams, KdfProfile, derivePassphraseKey, newKdfParams, validateKdfParams } from './kdf'
import {
    HybridKemCiphertext, HybridKemPublicKey, HybridKemSecretKey, IdentityPublic, IdentitySecret,
    fingerprint, generateIdentity, hybridDecapsulate, hybridEncapsulate, hybridKemPublicOf,
} from './pq'

export const GHOSTVAULT_SUITE = 'GV2:Argon2id:AES-256-GCM:HKDF-SHA-512:ML-KEM-1024+P-384:ML-DSA-87+P-384'

export interface PassphraseSlot {
    type: 'passphrase'
    id: string
    kdf: KdfParams
    wrap: SealedBox
}

/** Master key encapsulated to a hybrid public key (recovery kit, escrow, another device) */
export interface RecipientSlot {
    type: 'recipient'
    id: string
    label: string
    created: string
    fingerprint: string
    /**
     * For an escrow slot: fingerprint of the GhostVault identity that owns the key, as
     * that vault shows it in its own settings. Absent for recovery kits.
     */
    owner?: string
    recipient: HybridKemPublicKey
    kem: HybridKemCiphertext
    wrap: SealedBox
}

export type KeySlot = PassphraseSlot | RecipientSlot

export interface StoredVaultV2 {
    version: 2
    format: 'ghostvault'
    suite: string
    id: string
    created: string
    /** incremented on every write; authenticated */
    generation: number
    identity: IdentityPublic
    slots: KeySlot[]
    payload: SealedBox
}

/** Tabby's original format: PBKDF2-SHA512 + unauthenticated AES-256-CBC. Read-only, for migration. */
export interface StoredVaultV1 {
    version: 1
    contents: string
    keySalt: string
    iv: string
}

/** Independent keys for other encrypted stores (history, session logs) */
export interface Keyring {
    history: string
    logs: string
    /** Sealed historical decryption keys indexed by the vault ID in each record header. */
    retired?: Record<string, { history: string, logs: string }>
}

export interface GhostVaultSession {
    vaultId: string
    masterKey: Buffer
    identity: IdentitySecret
    identityPublic: IdentityPublic
    keyring: Keyring
}

interface Payload<T> {
    vault: T
    identity: IdentitySecret
    keyring: Keyring
}

function now (): string {
    return new Date().toISOString()
}

function slotId (): string {
    return randomBytes(9).toString('base64url')
}

function idBytes (vaultId: string): Buffer {
    return utf8(`ghostvault:${vaultId}`)
}

/** The container without its payload */
function headerOf (store: StoredVaultV2): Omit<StoredVaultV2, 'payload'> {
    // eslint-disable-next-line @typescript-eslint/no-unused-vars
    const { payload, ...header } = store
    return header
}

function headerAad (store: StoredVaultV2): Buffer {
    return utf8('GHOSTVAULT v2 header\n' + canonicalJson(headerOf(store)))
}

function slotAad (vaultId: string, slot: Omit<PassphraseSlot, 'wrap'> | Omit<RecipientSlot, 'wrap'>): Buffer {
    const bound = slot.type === 'passphrase'
        ? { kdf: slot.kdf }
        : { recipient: slot.recipient, kem: slot.kem, label: slot.label, owner: slot.owner }
    return lengthPrefixed(utf8('GHOSTVAULT v2 key slot'), utf8(vaultId), utf8(slot.id), utf8(slot.type), utf8(canonicalJson(bound)))
}

function payloadKey (masterKey: Buffer, vaultId: string): Buffer {
    return hkdf(masterKey, idBytes(vaultId), 'GHOSTVAULT v2 payload key')
}

// ------------------------------------------------------------------ validation

export function isStoredVaultV2 (value: unknown): value is StoredVaultV2 {
    return (value as any)?.format === 'ghostvault' && (value as any)?.version === 2
}

export function isStoredVaultV1 (value: unknown): value is StoredVaultV1 {
    return (value as any)?.version === 1 && typeof (value as any)?.contents === 'string'
}

const MAX_KEY_SLOTS = 32

/** Structural check of an untrusted stored vault before any cryptography touches it */
export function validateStoredVault (store: StoredVaultV2): void {
    if (!isStoredVaultV2(store)) {
        throw new GhostVaultFormatError('Not a GhostVault v2 container')
    }
    if (store.suite !== GHOSTVAULT_SUITE) {
        throw new GhostVaultFormatError(`Unsupported cipher suite ${String(store.suite)}`)
    }
    if (typeof store.id !== 'string' || !/^[A-Za-z0-9_-]{16,64}$/.test(store.id)) {
        throw new GhostVaultFormatError('Invalid vault id')
    }
    if (!Number.isInteger(store.generation) || store.generation < 1) {
        throw new GhostVaultFormatError('Invalid generation counter')
    }
    if (!Array.isArray(store.slots) || !store.slots.length || store.slots.length > MAX_KEY_SLOTS) {
        throw new GhostVaultFormatError('The vault has no usable key slots')
    }
    for (const slot of store.slots) {
        // untrusted input: any type may turn up here
        const type: string = slot.type
        if (type === 'passphrase') {
            validateKdfParams((slot as PassphraseSlot).kdf)
        } else if (type === 'recipient') {
            const owner: unknown = (slot as RecipientSlot).owner
            if (owner !== undefined && typeof owner !== 'string') {
                throw new GhostVaultFormatError('Invalid key slot owner')
            }
        } else {
            throw new GhostVaultFormatError('Unknown key slot type')
        }
    }
}

// --------------------------------------------------------------------- slots

async function makePassphraseSlot (
    masterKey: Buffer, vaultId: string, passphrase: string, profile: KdfProfile, onProgress?: (f: number) => void,
): Promise<PassphraseSlot> {
    const partial = { type: 'passphrase' as const, id: slotId(), kdf: newKdfParams(profile) }
    const aad = slotAad(vaultId, partial)
    const key = await derivePassphraseKey(passphrase, partial.kdf, aad, onProgress)
    try {
        return { ...partial, wrap: seal(key, masterKey, aad) }
    } finally {
        wipe(key)
    }
}

function makeRecipientSlot (
    masterKey: Buffer, vaultId: string, recipient: HybridKemPublicKey, label: string, id = slotId(), owner?: string,
): RecipientSlot {
    const purpose = `vault ${vaultId} slot ${id}`
    const { ciphertext, key } = hybridEncapsulate(recipient, purpose)
    const partial = {
        type: 'recipient' as const,
        id,
        label,
        created: now(),
        fingerprint: fingerprint(recipient),
        ...owner ? { owner } : {},
        recipient,
        kem: ciphertext,
    }
    try {
        return { ...partial, wrap: seal(key, masterKey, slotAad(vaultId, partial)) }
    } finally {
        wipe(key)
    }
}

// ------------------------------------------------------------------- payload

function sealPayload<T> (store: Omit<StoredVaultV2, 'payload'>, masterKey: Buffer, payload: Payload<T>): StoredVaultV2 {
    const complete = { ...store, payload: { nonce: '', ciphertext: '' } }
    const key = payloadKey(masterKey, store.id)
    const plaintext = utf8(JSON.stringify(payload))
    try {
        return { ...store, payload: seal(key, plaintext, headerAad(complete)) }
    } finally {
        wipe(key, plaintext)
    }
}

function openPayload<T> (store: StoredVaultV2, masterKey: Buffer): Payload<T> {
    const key = payloadKey(masterKey, store.id)
    let plaintext: Buffer | null = null
    try {
        plaintext = open(key, store.payload, headerAad(store))
        const payload = JSON.parse(plaintext.toString('utf-8'))
        if (!payload || typeof payload !== 'object' || !payload.identity || !payload.keyring) {
            throw new GhostVaultFormatError('The vault payload is incomplete')
        }
        return payload
    } finally {
        wipe(key, plaintext)
    }
}

function sessionFor<T> (store: StoredVaultV2, masterKey: Buffer): { session: GhostVaultSession, contents: T } {
    try {
        const payload = openPayload<T>(store, masterKey)
        return {
            session: { vaultId: store.id, masterKey, identity: payload.identity, identityPublic: store.identity, keyring: payload.keyring },
            contents: payload.vault,
        }
    } catch (error) {
        wipe(masterKey)
        throw error
    }
}

// --------------------------------------------------------------- operations

export interface CreateOptions {
    kdfProfile?: KdfProfile
    onProgress?: (fraction: number) => void
}

/** A new vault with a fresh master key, identity and keyring */
export async function createVault<T> (contents: T, passphrase: string, options: CreateOptions = {}): Promise<{ store: StoredVaultV2, session: GhostVaultSession }> {
    const masterKey = randomBytes(32)
    try {
        const id = randomBytes(18).toString('base64url')
        const identity = generateIdentity()
        const keyring: Keyring = { history: b64(randomBytes(32)), logs: b64(randomBytes(32)) }
        const slot = await makePassphraseSlot(masterKey, id, passphrase, options.kdfProfile ?? 'standard', options.onProgress)
        const store = sealPayload({
            version: 2,
            format: 'ghostvault',
            suite: GHOSTVAULT_SUITE,
            id,
            created: now(),
            generation: 1,
            identity: identity.publicKey,
            slots: [slot],
        }, masterKey, { vault: contents, identity: identity.secretKey, keyring })
        return {
            store,
            session: { vaultId: id, masterKey, identity: identity.secretKey, identityPublic: identity.publicKey, keyring },
        }
    } catch (error) {
        wipe(masterKey)
        throw error
    }
}

/** Retire the old identity, escrow and file keys while retaining past file decryption keys in the new vault. */
export async function replaceCompromisedVault<T> (
    store: StoredVaultV2, session: GhostVaultSession, contents: T, passphrase: string, options: CreateOptions = {},
): Promise<{ store: StoredVaultV2, session: GhostVaultSession }> {
    if (!passphrase || store.id !== session.vaultId) { throw new GhostVaultError('A new passphrase and matching vault session are required') }
    const fresh = await createVault(contents, passphrase, options)
    fresh.session.keyring.retired = {
        ...session.keyring.retired,
        [store.id]: { logs: session.keyring.logs, history: session.keyring.history },
    }
    fresh.store = reseal(fresh.store, fresh.session, contents)
    return fresh
}

/** Unlock with the passphrase (tries each passphrase slot) */
export async function unlockWithPassphrase<T> (
    store: StoredVaultV2, passphrase: string, onProgress?: (fraction: number) => void,
): Promise<{ session: GhostVaultSession, contents: T }> {
    validateStoredVault(store)
    const slots = store.slots.filter((s): s is PassphraseSlot => s.type === 'passphrase')
    if (!slots.length) {
        throw new GhostVaultError('This vault has no passphrase slot; use a recovery kit')
    }
    for (const slot of slots) {
        const aad = slotAad(store.id, slot)
        const key = await derivePassphraseKey(passphrase, slot.kdf, aad, onProgress)
        let masterKey: Buffer | null = null
        try {
            masterKey = open(key, slot.wrap, aad)
        } catch (e) {
            if (!(e instanceof GhostVaultIntegrityError)) {
                throw e
            }
            continue
        } finally {
            wipe(key)
        }
        return sessionFor<T>(store, masterKey)
    }
    throw new GhostVaultIntegrityError('Incorrect passphrase')
}

/** Unlock with the secret half of a recipient slot (recovery kit or escrow key) */
export function unlockWithRecipientKey<T> (store: StoredVaultV2, secret: HybridKemSecretKey): { session: GhostVaultSession, contents: T } {
    validateStoredVault(store)
    const target = fingerprint(hybridKemPublicOf(secret))
    const slot = store.slots.find((s): s is RecipientSlot => s.type === 'recipient' && s.fingerprint === target)
    if (!slot) {
        throw new GhostVaultError('This key does not belong to any slot of this vault')
    }
    const key = hybridDecapsulate(secret, slot.kem, `vault ${store.id} slot ${slot.id}`)
    try {
        // eslint-disable-next-line @typescript-eslint/no-unused-vars
        const { wrap, ...partial } = slot
        return sessionFor<T>(store, open(key, slot.wrap, slotAad(store.id, partial)))
    } finally {
        wipe(key)
    }
}

/** Decrypt contents with an open session */
export function openWithSession<T> (store: StoredVaultV2, session: GhostVaultSession): T {
    validateStoredVault(store)
    if (store.id !== session.vaultId) {
        throw new GhostVaultError('The open session belongs to a different vault')
    }
    return openPayload<T>(store, session.masterKey).vault
}

/** Re-encrypt changed contents (new nonce, generation + 1) */
export function reseal<T> (store: StoredVaultV2, session: GhostVaultSession, contents: T): StoredVaultV2 {
    if (store.id !== session.vaultId) {
        throw new GhostVaultError('The open session belongs to a different vault')
    }
    const header = headerOf(store)
    return sealPayload({ ...header, generation: store.generation + 1 }, session.masterKey, {
        vault: contents, identity: session.identity, keyring: session.keyring,
    })
}

/** Replace the passphrase slot(s); recovery and escrow slots stay valid */
export async function changePassphrase<T> (
    store: StoredVaultV2, session: GhostVaultSession, contents: T, passphrase: string, options: CreateOptions = {},
): Promise<StoredVaultV2> {
    const slot = await makePassphraseSlot(session.masterKey, store.id, passphrase, options.kdfProfile ?? 'standard', options.onProgress)
    const header = headerOf(store)
    return sealPayload({
        ...header,
        generation: store.generation + 1,
        slots: [slot, ...store.slots.filter(s => s.type !== 'passphrase')],
    }, session.masterKey, { vault: contents, identity: session.identity, keyring: session.keyring })
}

/**
 * Add a slot that opens the vault with the secret key of `recipient`. `owner` names the
 * GhostVault identity behind an escrow key (its fingerprint).
 */
export function addRecipientSlot<T> (
    store: StoredVaultV2, session: GhostVaultSession, contents: T, recipient: HybridKemPublicKey, label: string, owner?: string,
): StoredVaultV2 {
    if (store.slots.length >= MAX_KEY_SLOTS) {
        throw new GhostVaultFormatError('The vault has reached its key slot limit')
    }
    const slot = makeRecipientSlot(session.masterKey, store.id, recipient, label, undefined, owner)
    const header = headerOf(store)
    return sealPayload({ ...header, generation: store.generation + 1, slots: [...store.slots, slot] }, session.masterKey, {
        vault: contents, identity: session.identity, keyring: session.keyring,
    })
}

export function removeSlot<T> (store: StoredVaultV2, session: GhostVaultSession, contents: T, id: string): StoredVaultV2 {
    const slots = store.slots.filter(s => s.id !== id)
    if (!slots.some(s => s.type === 'passphrase')) {
        throw new GhostVaultError('The passphrase slot cannot be removed')
    }
    const header = headerOf(store)
    return sealPayload({ ...header, generation: store.generation + 1, slots }, session.masterKey, {
        vault: contents, identity: session.identity, keyring: session.keyring,
    })
}

/**
 * New master key for everything: the passphrase slot is re-derived, recipient slots are
 * re-encapsulated to the same public keys. The identity and keyring are kept, so
 * bundles and encrypted logs made earlier stay readable.
 */
export async function rotateMasterKey<T> (
    store: StoredVaultV2, session: GhostVaultSession, contents: T, passphrase: string, options: CreateOptions = {},
): Promise<{ store: StoredVaultV2, session: GhostVaultSession }> {
    const masterKey = randomBytes(32)
    try {
        const passphraseSlot = await makePassphraseSlot(masterKey, store.id, passphrase, options.kdfProfile ?? 'standard', options.onProgress)
        const recipientSlots = store.slots
            .filter((s): s is RecipientSlot => s.type === 'recipient')
            .map(s => makeRecipientSlot(masterKey, store.id, s.recipient, s.label, s.id, s.owner))
        const header = headerOf(store)
        const rotated = sealPayload({ ...header, generation: store.generation + 1, slots: [passphraseSlot, ...recipientSlots] }, masterKey, {
            vault: contents, identity: session.identity, keyring: session.keyring,
        })
        wipe(session.masterKey)
        return { store: rotated, session: { ...session, masterKey } }
    } catch (error) {
        wipe(masterKey)
        throw error
    }
}

// ------------------------------------------------------------------- legacy

/** Decrypt a Tabby v1 vault (PBKDF2-SHA512 100k + AES-256-CBC) so it can be migrated */
export async function decryptLegacyV1<T> (store: StoredVaultV1, passphrase: string): Promise<T> {
    const password = Buffer.from(passphrase)
    let key: Buffer|undefined
    let first: Buffer|undefined
    let last: Buffer|undefined
    let plaintext: Buffer|undefined
    try {
        key = await promisify(crypto.pbkdf2)(password, Buffer.from(store.keySalt, 'hex'), 100000, 32, 'sha512')
        const decipher = crypto.createDecipheriv('aes-256-cbc', key, Buffer.from(store.iv, 'hex'))
        first = decipher.update(Buffer.from(store.contents, 'base64'))
        last = decipher.final()
        plaintext = Buffer.concat([first, last])
        return JSON.parse(plaintext.toString('utf-8'))
    } catch {
        throw new GhostVaultIntegrityError('Incorrect passphrase')
    } finally {
        wipe(password, key, first, last, plaintext)
    }
}

/**
 * Write contents in Tabby's original v1 format, for moving secrets back to Tabby. That
 * format is weaker than GhostVault (PBKDF2 instead of Argon2id, AES-CBC without
 * authentication, no key slots); it is only ever produced on explicit request.
 */
export async function encryptLegacyV1<T> (contents: T, passphrase: string): Promise<StoredVaultV1> {
    if (!passphrase) {
        throw new GhostVaultError('A passphrase is required')
    }
    const keySalt = randomBytes(8)
    const iv = randomBytes(16)
    const password = Buffer.from(passphrase)
    let key: Buffer|undefined
    let plaintext: Buffer|undefined
    try {
        key = await promisify(crypto.pbkdf2)(password, keySalt, 100000, 32, 'sha512')
        const cipher = crypto.createCipheriv('aes-256-cbc', key, iv)
        plaintext = Buffer.from(JSON.stringify(contents), 'utf-8')
        const encrypted = Buffer.concat([cipher.update(plaintext), cipher.final()])
        return { version: 1, contents: encrypted.toString('base64'), keySalt: keySalt.toString('hex'), iv: iv.toString('hex') }
    } finally {
        wipe(password, key, plaintext)
    }
}

/** Derived, independent key for one encrypted file (history, a session log) */
export function fileKey (keyringKey: string, purpose: string, fileId: string): Buffer {
    const root = unb64(keyringKey, 'keyring key', 32)
    try { return hkdf(root, utf8(fileId), `GHOSTVAULT v2 ${purpose} key`) } finally { wipe(root) }
}
