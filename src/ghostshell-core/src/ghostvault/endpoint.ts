/**
 * One endpoint per isolated workbench. The IPC owner destroys this instance when
 * the sender exits. Never return the master key, identity seeds or file keyring.
 */
import * as crypto from 'crypto'
import { canonicalJson, lengthPrefixed, utf8, timingSafeEqual, wipe } from './primitives'
import { KdfProfile } from './kdf'
import { approvalIntent } from './approval'
import {
    createVault, unlockWithPassphrase, unlockWithRecipientKey, openWithSession, reseal, fileKey,
    addRecipientSlot, removeSlot, rotateMasterKey, replaceCompromisedVault,
    encryptLegacyV1, decryptLegacyV1, isStoredVaultV1, GhostVaultSession, StoredVaultV2,
} from './vaultFormat'
import { generateHybridKem, hybridSign, decodeIdentity, fingerprint } from './pq'
import { createBundle, describeBundleSecrets, openBundle } from './bundle'

interface Entry {
    session: GhostVaultSession
    expiry: number
    timer: ReturnType<typeof setTimeout>
    confirmed: number
    proof?: string
    proofFor?: string
}

interface Secret {
    key: Record<string, unknown>
    type: string
    value: string
}

interface Contents {
    config: Record<string, unknown>
    secrets: Secret[]
}

const messages = {
    locked: 'Vault is locked',
    changed: 'GhostVault locked or changed. Reopen and retry.',
    failed: 'GhostVault operation failed',
    invalid: 'Invalid vault request',
    auth: 'Incorrect passphrase or recovery kit',
    confirmation: 'Confirmation required',
    review: 'The vault or bundle changed. Review it again before importing.',
    selection: 'Select at least one secret',
    signature: 'The bundle signature is invalid',
    sync: 'This revision was not signed by the enrolled GhostVault identity',
    missing: 'This secret no longer exists',
    ambiguous: 'Multiple secrets match this destination. Review the vault before use.',
    escrow: 'No matching escrow slot in this vault',
    file: 'The vault does not contain the key for this file',
    busy: 'Another vault operation is still running',
}

export class VaultEndpointError extends Error {
    constructor (code: keyof typeof messages) {
        super(messages[code])
        this.name = 'VaultEndpointError'
    }
}

function requireValid (ok: unknown, code: keyof typeof messages = 'invalid'): asserts ok {
    if (!ok) { throw new VaultEndpointError(code) }
}

function token (): string {
    return crypto.randomBytes(32).toString('base64url')
}

function scrub (session: GhostVaultSession): void {
    wipe(session.masterKey)
    session.identity.sig.mldsa87Seed = session.identity.sig.p384 = ''
    session.identity.kem.mlkem1024Seed = session.identity.kem.p384 = ''
    session.keyring.history = session.keyring.logs = ''
    delete session.keyring.retired
}

function matches (item: Secret, type: string, key: any): boolean {
    if (item.type !== type || !key || typeof key !== 'object' || !Object.keys(key).length) { return false }
    if (type === 'file' && typeof key.id === 'string') { return !!key.id && item.key.id === key.id }
    return canonicalJson(item.key) === canonicalJson(key)
}

function validateSelection (items: Secret[], indices: unknown): asserts indices is number[] {
    requireValid(Array.isArray(indices) && indices.length && new Set(indices).size === indices.length &&
        indices.every(i => Number.isSafeInteger(i) && !!items[i]), 'selection')
}

function openKit (store: StoredVaultV2, text: string) {
    const kit = JSON.parse(text)
    requireValid(kit.format === 'ghostvault-recovery-kit' && kit.version === 2 && kit.vaultId === store.id, 'auth')
    return unlockWithRecipientKey<Contents>(store, kit.secretKey)
}

function digest (value: any): string {
    return crypto.createHash('sha256').update(canonicalJson(value)).digest('hex')
}

/** Neither raw error messages from libraries nor fields from requests cross IPC on failure. */
export class VaultEndpoint {
    private entries = new Map<string, Entry>()
    private epoch = 0
    private deriving = false

    constructor (private readonly progress?: (fraction: number) => void) { }

    lock (): void {
        this.epoch++
        for (const handle of this.entries.keys()) { this.discard(handle) }
    }

    private discard (handle: string): void {
        const entry = this.entries.get(handle)
        if (!entry) { return }
        this.entries.delete(handle)
        clearTimeout(entry.timer)
        scrub(entry.session)
    }

    private get (handle: string): Entry {
        const entry = this.entries.get(handle)
        if (entry && Date.now() >= entry.expiry) { this.discard(handle) }
        requireValid(entry && this.entries.has(handle), 'locked')
        return entry
    }

    private register (epoch: number, session: GhostVaultSession, store: StoredVaultV2, minutes: number) {
        if (epoch !== this.epoch || this.entries.size >= 4) {
            scrub(session)
            throw new VaultEndpointError('changed')
        }
        const handle = token()
        const duration = (Number.isInteger(minutes) ? Math.min(10080, Math.max(1, minutes)) : 1) * 60000
        const timer = setTimeout(() => this.discard(handle), duration)
        ;(timer as any).unref?.()
        this.entries.set(handle, { session, expiry: Date.now() + duration, timer, confirmed: Date.now() + 60000 })
        return { handle, store }
    }

    /** The transport only exposes these two operations synchronously. */
    sync (request: any): any {
        try {
            const entry = this.get(request.handle)
            const session = entry.session
            if (request.op === 'sealConfig') {
                const contents = openWithSession<Contents>(request.store, session)
                return reseal(request.store, session, { ...contents, config: request.config })
            }
            requireValid(request.op === 'fileKey')
            const { purpose, fileId, vaultId } = request
            requireValid(['logs', 'history', 'recovery'].includes(purpose) &&
                typeof fileId === 'string' && fileId.length && fileId.length <= 256 &&
                typeof vaultId === 'string' && vaultId.length && vaultId.length <= 256)
            const retired = session.keyring.retired
            const keys = vaultId === session.vaultId ? session.keyring
                : retired && Object.prototype.hasOwnProperty.call(retired, vaultId) ? retired[vaultId] : null
            requireValid(keys, 'file')
            const key = fileKey(keys[purpose === 'recovery' ? 'logs' : purpose], purpose, fileId)
            try { return key.toString('base64') } finally { wipe(key) }
        } catch (e) {
            if (e instanceof VaultEndpointError) { throw e }
            throw new VaultEndpointError('failed')
        }
    }

    async invoke (request: unknown): Promise<any> {
        const req = request as any
        requireValid(req && typeof req.op === 'string')
        if (req.op === 'fileKey' || req.op === 'sealConfig') { return this.sync(req) }
        if (req.op === 'discard') { this.discard(req.handle); return true }
        const epoch = this.epoch
        const deriving = ['create', 'unlock', 'migrate', 'restore', 'confirm', 'rotate', 'replace', 'drop', 'stageLegacy', 'exportLegacy'].includes(req.op)
        if (deriving) {
            requireValid(!this.deriving, 'busy')
            this.deriving = true
        }
        try {
            const result = await this.execute(req, epoch)
            requireValid(epoch === this.epoch, 'changed')
            if (req.handle && !['create', 'unlock', 'unlockKit', 'restore', 'migrate'].includes(req.op)) {
                try { this.get(req.handle) } catch (error) {
                    if (['drop', 'rotate', 'replace'].includes(req.op) && result?.handle) { this.discard(result.handle) }
                    throw error
                }
            }
            return result
        } catch (error) {
            if (epoch !== this.epoch) { throw new VaultEndpointError('changed') }
            if (error instanceof VaultEndpointError) { throw error }
            if (['unlock', 'unlockKit', 'migrate', 'restore', 'confirm', 'stageLegacy'].includes(req.op)) {
                throw new VaultEndpointError('auth')
            }
            if (['previewBundle', 'importBundle', 'openSync'].includes(req.op)) { throw new VaultEndpointError('signature') }
            throw new VaultEndpointError('failed')
        } finally {
            if (deriving) { this.deriving = false }
        }
    }

    private async execute (req: any, epoch: number): Promise<any> {
        const { op, passphrase, handle, minutes } = req
        let lastUpdate = -Infinity
        const onProgress = (fraction: number) => {
            const now = Date.now()
            if (this.epoch === epoch && (fraction >= 1 || now - lastUpdate >= 80)) {
                this.progress?.(fraction)
                lastUpdate = now
            }
        }
        const store: StoredVaultV2 = req.store
        const kdfProfile: KdfProfile = req.profile === 'high' ? 'high' : 'standard'
        if (op === 'create' || op === 'migrate') {
            if (op === 'migrate') { requireValid(isStoredVaultV1(req.store)) }
            const old = op === 'migrate' ? await decryptLegacyV1<Contents>(req.store, passphrase) : null
            requireValid(epoch === this.epoch, 'changed')
            const contents = { config: old?.config ?? {}, secrets: old?.secrets ?? [] }
            describeBundleSecrets([], contents.secrets)
            const created = await createVault(contents, passphrase, { kdfProfile, onProgress })
            return this.register(epoch, created.session, created.store, minutes)
        }
        if (op === 'restore' || op === 'unlock' || op === 'unlockKit') {
            const opened = op === 'unlockKit' || (op === 'restore' && req.kit)
                ? openKit(store, req.kit) : await unlockWithPassphrase<Contents>(store, passphrase, onProgress)
            try {
                let next = store
                if (op === 'restore') {
                    describeBundleSecrets([], opened.contents.secrets)
                    next = reseal(store, opened.session, { config: {}, secrets: opened.contents.secrets })
                }
                return this.register(epoch, opened.session, next, minutes)
            } catch (error) { scrub(opened.session); throw error }
        }
        const entry = this.get(handle)
        const session = entry.session
        const contents = openWithSession<Contents>(store, session)
        const owner = { publicKey: store.identity, secretKey: session.identity }
        if (op === 'confirm') {
            const other = req.kit ? openKit(store, req.kit) : await unlockWithPassphrase<Contents>(store, passphrase, onProgress)
            try {
                requireValid(this.get(handle) === entry && timingSafeEqual(session.masterKey, other.session.masterKey), 'auth')
                entry.confirmed = Date.now() + 60000
                entry.proof = token()
                entry.proofFor = digest([store, req.intent ?? ''])
                return entry.proof
            } finally { scrub(other.session) }
        }
        if (['rotate', 'replace', 'kit', 'escrow', 'drop', 'exportLegacy', 'share', 'backup', 'signTeam'].includes(op)) {
            requireValid(Date.now() < entry.confirmed && entry.proof && entry.proof === req.proof &&
                entry.proofFor === digest([store, approvalIntent(op, req)]), 'confirmation')
            entry.proof = entry.proofFor = undefined
        }
        switch (op) {
            case 'check': return true
            case 'openConfig': return contents.config
            case 'list': return contents.secrets.map(({ type, key }) => ({ type, key, value: '' }))
            case 'getSecret': {
                const found = contents.secrets.filter(item => matches(item, req.type, req.key))
                requireValid(found.length <= 1, 'ambiguous')
                return found[0] ?? null
            }
            case 'add':
            case 'remove':
            case 'update': {
                const { type, key } = op === 'remove' ? req : req.secret
                if (op === 'update') {
                    const target = contents.secrets.find(item => matches(item, type, key))
                    requireValid(target, 'missing')
                    requireValid(!contents.secrets.some(item => item !== target && matches(item, req.update.type, req.update.key)), 'ambiguous')
                    const replacement = { type: req.update.type, key: req.update.key, value: req.keepValue ? target.value : req.update.value }
                    describeBundleSecrets([], [replacement])
                    Object.assign(target, replacement)
                } else {
                    contents.secrets = contents.secrets.filter(item => !matches(item, type, key))
                    if (op === 'add') {
                        describeBundleSecrets([], [req.secret])
                        contents.secrets.push({ type, key, value: req.secret.value })
                    }
                }
                return { store: reseal(store, session, contents) }
            }
            case 'kit': {
                const { publicKey, secretKey } = generateHybridKem()
                return { store: addRecipientSlot(store, session, contents, publicKey, req.label),
                    kit: { format: 'ghostvault-recovery-kit', version: 2, vaultId: store.id, fingerprint: fingerprint(publicKey),
                        label: req.label, created: new Date().toISOString(), secretKey } }
            }
            case 'escrow': {
                const recipient = decodeIdentity(req.recipientId)
                requireValid(fingerprint(recipient) !== fingerprint(store.identity))
                return { store: addRecipientSlot(store, session, contents, recipient.kem, req.label, fingerprint(recipient)) }
            }
            case 'drop':
            case 'rotate':
            case 'replace': {
                const from = op === 'drop' ? removeSlot(store, session, contents, req.id) : store
                if (op === 'drop' && !passphrase) { return { store: from } }
                const working: GhostVaultSession = JSON.parse(JSON.stringify({ ...session, masterKey: null }))
                working.masterKey = Buffer.from(session.masterKey)
                try {
                    const rotated = op === 'replace'
                        ? await replaceCompromisedVault(from, working, contents, passphrase, { kdfProfile, onProgress })
                        : await rotateMasterKey(from, working, contents, passphrase, { kdfProfile, onProgress })
                    if (this.entries.get(handle) !== entry || Date.now() >= entry.expiry) {
                        scrub(rotated.session)
                        throw new VaultEndpointError('changed')
                    }
                    return this.register(epoch, rotated.session, rotated.store, minutes)
                } finally { wipe(working.masterKey) }
            }
            case 'stageLegacy':
            case 'stageEscrow': {
                let incoming: Contents
                if (op === 'stageLegacy') {
                    requireValid(isStoredVaultV1(req.legacy))
                    incoming = await decryptLegacyV1<Contents>(req.legacy, passphrase)
                    requireValid(this.get(handle) === entry, 'changed')
                } else {
                    requireValid(req.other?.id !== store.id && req.other?.slots?.some(s =>
                        s.type === 'recipient' && s.fingerprint === fingerprint(store.identity.kem)), 'escrow')
                    const opened = unlockWithRecipientKey<Contents>(req.other, session.identity.kem)
                    try { incoming = opened.contents } finally { scrub(opened.session) }
                }
                describeBundleSecrets([], incoming.secrets)
                return JSON.stringify(createBundle(owner, store.identity, { secrets: incoming.secrets, version: 3, note: '' }))
            }
            case 'exportLegacy':
                return encryptLegacyV1({ config: {}, secrets: contents.secrets }, passphrase)
            case 'share':
            case 'backup': {
                const destination = op === 'share' ? decodeIdentity(req.recipientId) : store.identity
                let selected = contents.secrets
                if (op === 'share') {
                    requireValid(fingerprint(destination) !== fingerprint(store.identity) && typeof req.note === 'string' && req.note.length <= 2048)
                    validateSelection(contents.secrets, req.indices)
                    selected = req.indices.map(i => contents.secrets[i])
                }
                return JSON.stringify(createBundle(owner, destination, { version: 3, secrets: selected,
                    note: op === 'share' ? req.note : 'GhostVault backup' }), null, 2)
            }
            case 'signCase':
            case 'signTeam': {
                const data = Buffer.from(req.data, 'base64')
                const transcript = lengthPrefixed(utf8(canonicalJson(store.identity)), data)
                try {
                    return { signer: store.identity, signature: hybridSign(session.identity.sig, transcript,
                        op === 'signCase' ? 'case evidence v1' : 'team catalog v1') }
                } finally { wipe(data, transcript) }
            }
            case 'sealSync': {
                requireValid(req.data?.kind === 'ghostshell-settings' && req.data?.version === 1)
                return JSON.stringify(createBundle(owner, store.identity, req.data, 'Settings sync v1'))
            }
            case 'openSync': {
                const bundle = JSON.parse(req.text)
                requireValid(bundle.senderFingerprint === fingerprint(store.identity) && bundle.note === 'Settings sync v1', 'sync')
                const result = openBundle<any>(bundle, owner).content
                requireValid(result?.kind === 'ghostshell-settings' && result.version === 1, 'sync')
                return result
            }
            case 'previewBundle':
            case 'importBundle': {
                const opened = openBundle<{ secrets: Secret[], version?: number, note?: string }>(JSON.parse(req.text), owner)
                requireValid(Array.isArray(opened.content?.secrets) && [undefined, 3].includes(opened.content.version))
                const modern = opened.content.version === 3
                requireValid(!modern || (!opened.note && typeof opened.content.note === 'string' && opened.content.note.length <= 2048))
                const incoming = opened.content.secrets
                const entries = describeBundleSecrets(contents.secrets, incoming)
                const preview = { senderFingerprint: opened.senderFingerprint, destination: fingerprint(store.identity),
                    note: modern ? opened.content.note : String(opened.note ?? ''), publicNote: !modern && !!opened.note,
                    entries, state: digest([handle, store, req.text]) }
                if (op === 'previewBundle') { return preview }
                requireValid(req.reviewed?.state === preview.state && req.reviewed?.destination === preview.destination, 'review')
                validateSelection(incoming, req.indices)
                let added = 0
                let updated = 0
                for (const index of req.indices) {
                    const item = incoming[index]
                    const position = contents.secrets.findIndex(secret => matches(secret, item.type, item.key))
                    if (position >= 0) { contents.secrets[position] = item; updated++ } else { contents.secrets.push(item); added++ }
                }
                return { store: reseal(store, session, contents), result: { added, updated, note: preview.note, senderFingerprint: preview.senderFingerprint } }
            }
            default: throw new VaultEndpointError('invalid')
        }
    }
}
