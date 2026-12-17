import * as crypto from 'crypto'
import * as yaml from 'js-yaml'
import { promisify } from 'util'
import { Injectable, NgZone } from '@angular/core'
import { NgbModal } from '@ng-bootstrap/ng-bootstrap'
import { AsyncSubject, BehaviorSubject, Subject, Observable } from 'rxjs'
import { wrapPromise } from '../utils'
import { requireManagedAccess } from '../managedAccess'
import { UnlockVaultModalComponent } from '../components/unlockVaultModal.component'
import { NotificationsService } from './notifications.service'
import { SelectorService } from './selector.service'
import { FileProvider } from '../api/fileProvider'
import { PlatformService } from '../api/platform'
import {
    StoredVaultV1, StoredVaultV2, KdfProfile, KeySlot, IdentityPublic, HybridKemSecretKey, GHOSTVAULT_SUITE,
    isStoredVaultV1, isStoredVaultV2, validateStoredVault, decodeIdentity, encodeIdentity, fingerprint, wipe,
    hybridVerify, HybridSignature, canonicalJson, approvalIntent, lengthPrefixed, utf8, RecordFileHeader, openRecord, sealRecord, SealedBox, seal, open,
} from '../ghostvault'

// eslint-disable-next-line @typescript-eslint/no-type-alias
export type StoredVault = StoredVaultV1 | StoredVaultV2

export interface VaultSecret {
    type: string
    key: VaultSecretKey
    value: string
}

export interface VaultFileSecret extends VaultSecret {
    key: {
        id: string
        description: string
    }
}

export interface Vault {
    config: any
    secrets: VaultSecret[]
}

/**
 * Identifies a secret within its type. A plugin's own secret type may include a `description` field, which the Vault
 * settings page shows as the secret's label (the key is otherwise shown as JSON).
 */
// eslint-disable-next-line @typescript-eslint/no-empty-interface
export interface VaultSecretKey { }

/** The secret half of a recovery slot, saved by the user somewhere offline */
export interface RecoveryKit {
    format: 'ghostvault-recovery-kit'
    version: 2
    vaultId: string
    fingerprint: string
    label: string
    created: string
    secretKey: HybridKemSecretKey
}

export interface BundleImportResult {
    added: number
    updated: number
    senderFingerprint: string
    note: string
}

export interface BundlePreview {
    destination: string
    senderFingerprint: string
    note: string
    publicNote: boolean
    entries: { index: number, label: string, conflict: boolean }[]
    state: string
}

export interface SharePreview {
    recipient: string
    state: string
    entries: { index: number, label: string }[]
}

export interface EscrowRecoveryResult {
    added: number
    updated: number
    /** id of the vault that was opened through its escrow slot */
    vaultId: string
    /** label of that slot */
    label: string
}

interface VaultHandle {
    vaultId: string
    handle: string
}

export const VAULT_SECRET_TYPE_FILE = 'file'

type VaultWriter = (build: (innerConfig?: any) => StoredVaultV2|null, activate: (stored: StoredVaultV2|null) => void) => Promise<void>

const CONFIRMATION_WINDOW_MS = 60_000
const RECOVERY_AAD = Buffer.from('GHOSTSHELL encrypted tab recovery v2')

function rememberedMinutes (): number {
    const stored = parseInt(globalThis.window?.localStorage?.vaultRememberPassphraseFor ?? '', 10)
    return isNaN(stored) ? 1 : stored
}

/** The GhostVault container in a config.yaml, or in a vault saved as JSON */
function parseVaultFile (text: string): StoredVaultV2 {
    // eslint-disable-next-line @typescript-eslint/init-declarations
    let data: any
    try {
        data = text.trimStart().startsWith('{') ? JSON.parse(text) : yaml.load(text)
    } catch {
        throw new Error('That file is neither YAML nor JSON')
    }
    const candidate = isStoredVaultV2(data) ? data : data?.vault
    if (isStoredVaultV1(candidate)) {
        throw new Error('That vault still uses Tabby\'s older format, which has no escrow slots')
    }
    if (!isStoredVaultV2(candidate)) {
        throw new Error('No GhostVault found in that file')
    }
    validateStoredVault(candidate)
    return candidate
}

/**
 * GhostVault: the encrypted store for secrets (SSH passwords, key passphrases, files)
 * and, optionally, the whole configuration. See ghostvault/ for the cryptography.
 * The utility process holds the master key, keyring and identity. Lock invalidates all outstanding work.
 */
@Injectable({ providedIn: 'root' })
export class VaultService {
    /** Fires once when the config is loaded */
    get ready$ (): Observable<boolean> { return this.ready }

    get contentChanged$ (): Observable<void> { return this.contentChanged }
    get locked$ (): Observable<void> { return this.locked }
    get unlocked$ (): Observable<void> { return this.unlocked }
    get identityChanged$ (): Observable<void> { return this.identityChanged }
    /** Passphrase-stretching progress (0..1) while Argon2id runs, otherwise null */
    get progress$ (): Observable<number|null> { return this.progress }

    store: StoredVault|null = null
    /** Argon2id cost for new passphrase slots; set from `security.vaultKdf` */
    kdfProfile: KdfProfile = 'standard'

    // Only an opaque session reference and scoped file operations cross the broker.
    #session: VaultHandle|null = null
    #lockTimer: ReturnType<typeof setTimeout>|null = null
    #confirmedUntil = 0
    #closing = false
    #revoke = new Set<() => void>()
    private epoch = 0
    private outstanding: Promise<void> = Promise.resolve()
    private unlockQueue: Promise<void> = Promise.resolve()
    private persist: VaultWriter = async (build, activate) => activate(build())
    private signalLock?: () => void

    get lockEpoch (): number { return this.epoch }

    /** ConfigService installs a writer on its existing disk queue after injection. */
    bindStorage (persist: VaultWriter, signalLock: () => void): void {
        this.persist = persist
        this.signalLock = signalLock
    }

    private check (epoch: number, expected = this.store): void {
        if (this.epoch !== epoch || this.store !== expected) {
            throw new Error('GhostVault locked or changed. Reopen and retry.')
        }
    }

    private mutate<T> (operation: () => Promise<T>): Promise<T> {
        const epoch = this.epoch
        const next = this.outstanding.then(async () => {
            await this.ready$.toPromise()
            this.check(epoch)
            return operation()
        })
        this.outstanding = next.then(() => undefined, () => undefined)
        return next
    }

    private ready = new AsyncSubject<boolean>()
    private contentChanged = new Subject<void>()
    private locked = new Subject<void>()
    private unlocked = new Subject<void>()
    private identityChanged = new Subject<void>()
    private progress = new BehaviorSubject<number|null>(null)
    /** A v1 vault upgraded while the config was still loading */
    private pendingMigration: { original: StoredVaultV1, upgraded: StoredVaultV2 }|null = null

    /** @hidden */
    private constructor (
        private zone: NgZone,
        private notifications: NotificationsService,
        private ngbModal: NgbModal,
    ) { }

    // ----------------------------------------------------------------- state

    isEnabled (): boolean {
        return !!this.store
    }

    isOpen (): boolean {
        return !!this.#session && isStoredVaultV2(this.store) && this.#session.vaultId === this.store.id
    }

    get vaultId (): string|null {
        return isStoredVaultV2(this.store) ? this.store.id : null
    }

    get suite (): string {
        return isStoredVaultV2(this.store) ? this.store.suite : 'Tabby v1 (PBKDF2-SHA512 + AES-256-CBC), upgraded on next unlock'
    }

    get generation (): number|null {
        return isStoredVaultV2(this.store) ? this.store.generation : null
    }

    get identity (): IdentityPublic|null {
        return isStoredVaultV2(this.store) ? this.store.identity : null
    }

    get identityFingerprint (): string|null {
        const identity = this.identity
        return identity ? fingerprint(identity) : null
    }

    /** Public "GhostVault ID" others use to encrypt bundles for this vault */
    get shareableId (): string|null {
        const identity = this.identity
        return identity ? encodeIdentity(identity) : null
    }

    get slots (): KeySlot[] {
        return isStoredVaultV2(this.store) ? this.store.slots : []
    }

    get kdfSummary (): string {
        const slot = this.slots.find(s => s.type === 'passphrase')
        if (slot?.type !== 'passphrase') {
            return 'PBKDF2-SHA512, 100,000 iterations (legacy)'
        }
        return `Argon2id, ${Math.round(slot.kdf.memoryKiB / 1024)} MiB, ${slot.kdf.passes} passes, ${slot.kdf.lanes} lanes`
    }

    static get SUITE (): string {
        return GHOSTVAULT_SUITE
    }

    lock (notifyPeers = true): void {
        this.epoch++
        this.pendingMigration = null
        this.#confirmedUntil = 0
        this.#session = null
        try { this.#ipc?.send('vault:lock') } catch { /* Still revoke local readers and writers on disconnect. */ }
        if (this.#lockTimer) {
            clearTimeout(this.#lockTimer)
            this.#lockTimer = null
        }
        // A recorder can flush its existing synchronous buffer during the lock
        // notification. Read access ends immediately and all writers then expire.
        this.#closing = true
        try { this.locked.next() } finally {
            this.#closing = false
            for (const dispose of this.#revoke) { dispose() }
        }
        if (notifyPeers) { this.signalLock?.() }
    }

    #installUnlocked (epoch: number, previous: StoredVault|null, session: VaultHandle, rememberMinutes: number): void {
        try {
            this.check(epoch, previous)
        } catch (error) {
            this.#discard(session)
            throw error
        }
        this.#openSession(session, rememberMinutes)
        this.check(epoch)
    }

    /** @deprecated GhostVault keeps no passphrase; this locks the vault */
    forgetPassphrase (): void {
        this.lock()
    }

    #openSession (session: VaultHandle, rememberMinutes: number): void {
        if (this.#session && this.#session.handle !== session.handle) { this.#discard(this.#session) }
        this.#session = session
        // the passphrase or kit was just entered: that counts as a fresh confirmation
        this.#confirmedUntil = Date.now() + CONFIRMATION_WINDOW_MS
        if (this.#lockTimer) {
            clearTimeout(this.#lockTimer)
        }
        this.#lockTimer = setTimeout(() => this.zone.run(() => this.lock()), Math.max(1000, Math.min(10080, rememberMinutes || 1) * 60000))
        this.unlocked.next()
    }

    #sessionFor (storage: StoredVault|null): VaultHandle|null {
        return this.#session && isStoredVaultV2(storage) && this.#session.vaultId === storage.id ? this.#session : null
    }

    #ipc: any
    #transport () {
        if (!this.#ipc) {
            // Never fall back to a local key store when the desktop broker is unavailable.
            const ipc = require('electron').ipcRenderer
            if (!ipc?.invoke || !ipc?.sendSync || !ipc?.send) { throw new Error('GhostVault broker unavailable') }
            this.#ipc = ipc
        }
        return this.#ipc
    }

    #unwrap (response: any): any {
        if (!response || response.ok !== true) {
            const reason = response?.error || 'GhostVault broker unavailable'
            if (reason === 'Vault is locked' && this.#session) { this.lock(false) }
            throw new Error(reason)
        }
        return response.value
    }

    #discard (session: VaultHandle): void {
        try {
            void this.#transport().invoke('vault:request', { op: 'discard', handle: session.handle }).catch(() => {})
        } catch { /* A disconnected utility also expires its handles independently. */ }
    }

    async #request (request: any, progress = false): Promise<any> {
        const epoch = this.epoch
        const previous = this.store
        const ipc = this.#transport()
        const advance = (_event, fraction: number) => {
            if (epoch === this.epoch && Number.isFinite(fraction)) {
                this.zone.run(() => this.progress.next(Math.max(0, Math.min(1, fraction))))
            }
        }
        if (progress) {
            this.progress.next(0)
            ipc.on?.('vault:progress', advance)
        }
        try {
            const send = () => ipc.invoke('vault:request', JSON.parse(JSON.stringify({ profile: this.kdfProfile, minutes: rememberedMinutes(), ...request })))
            const response = progress ? await wrapPromise(this.zone, this.zone.runOutsideAngular(send)) : await send()
            if (epoch !== this.epoch || previous !== this.store) {
                if (epoch === this.epoch && response?.value?.handle) { this.#discard(response.value) }
                this.check(epoch, previous)
            }
            return this.#unwrap(response)
        } catch (error) {
            this.check(epoch, previous)
            throw error
        } finally {
            if (progress) {
                ipc.removeListener?.('vault:progress', advance)
                this.progress.next(null)
            }
        }
    }

    async #operation (op: string, fields: any = {}, progress = false) {
        const { session, store } = await this.#openStore()
        if (this.store !== store || this.#sessionFor(store) !== session) { throw new Error('Vault changed') }
        return this.#request({ op, handle: session.handle, store, ...fields }, progress)
    }

    async #unlock (storage: StoredVault, fields: any, rememberMinutes: number): Promise<boolean> {
        const epoch = this.epoch
        const previous = this.store
        if (isStoredVaultV2(previous) && isStoredVaultV2(storage) && previous.id === storage.id && previous.generation > storage.generation) {
            throw new Error('Stale vault revision. Reload the current configuration.')
        }
        const { handle, store } = await this.#request({ ...fields, store: storage, minutes: rememberMinutes }, true)
        this.#installUnlocked(epoch, previous, { handle, vaultId: store.id }, rememberMinutes)
        if (isStoredVaultV1(storage)) {
            if (this.store === storage) {
                this.store = store
                this.scheduleMigration(store)
            } else {
                this.pendingMigration = { original: storage, upgraded: store }
            }
            this.notifications.notice('Vault upgraded to GhostVault v2: Argon2id, AES-256-GCM, post-quantum key slots')
        }
        return true
    }

    async unlockWith (storage: StoredVault, passphrase: string, rememberMinutes = rememberedMinutes()): Promise<boolean> {
        return this.#unlock(storage, { op: isStoredVaultV1(storage) ? 'migrate' : 'unlock', passphrase }, rememberMinutes)
    }

    async unlockWithRecoveryKit (storage: StoredVault, kitText: string, rememberMinutes = rememberedMinutes()): Promise<boolean> {
        if (!isStoredVaultV2(storage)) { throw new Error('Recovery kits need a GhostVault v2 vault') }
        return this.#unlock(storage, { op: 'unlockKit', kit: kitText }, rememberMinutes)
    }

    async reauthenticate (reason: string, force = false): Promise<void> {
        await this.#confirm(reason, force)
    }

    async #confirm (reason: string, force = false, intent: unknown = ''): Promise<string> {
        const epoch = this.epoch
        const store = this.store
        const session = this.#sessionFor(store)
        if (!session || !isStoredVaultV2(store)) { throw new Error('Vault is locked') }
        if (!force && Date.now() < this.#confirmedUntil) { return '' }
        const modal = this.unlockModal()
        let proof = ''
        const instance = modal.componentInstance as UnlockVaultModalComponent
        instance.title = 'Confirm it is you'
        instance.detail = reason
        instance.confirmOnly = true
        instance.kdfSummary = this.kdfSummaryOf(store)
        instance.progress$ = this.progress$
        const verify = async (fields: any) => {
            this.check(epoch, store)
            proof = await this.#request({ op: 'confirm', handle: session.handle, store, intent, ...fields }, true)
            return true
        }
        instance.attempt = passphrase => verify({ passphrase })
        instance.recover = kit => verify({ kit })
        if (!await modal.result.catch(() => null) || !proof) { throw new Error('Confirmation cancelled') }
        this.check(epoch, store)
        if (this.#session !== session) { throw new Error('GhostVault session changed') }
        this.#confirmedUntil = Date.now() + CONFIRMATION_WINDOW_MS
        return proof
    }

    private unlockModal () {
        const modal = this.ngbModal.open(UnlockVaultModalComponent, { backdrop: 'static', keyboard: false })
        const sub = this.locked$.subscribe(() => modal.dismiss())
        void modal.result.then(() => sub.unsubscribe(), () => sub.unsubscribe())
        return modal
    }

    #unlockInteractive (storage: StoredVault): Promise<boolean> {
        const epoch = this.epoch
        const previous = this.store
        const result = this.unlockQueue.then(() => {
            this.check(epoch, previous)
            return this.#promptUnlock(storage, epoch)
        })
        this.unlockQueue = result.then(() => undefined, () => undefined)
        return result
    }

    async #promptUnlock (storage: StoredVault, epoch: number): Promise<boolean> {
        const open = this.#sessionFor(storage)
        if (open && isStoredVaultV2(storage)) {
            return true
        }
        const modal = this.unlockModal()
        const instance = modal.componentInstance as UnlockVaultModalComponent
        instance.legacy = isStoredVaultV1(storage)
        instance.kdfSummary = isStoredVaultV2(storage) ? this.kdfSummaryOf(storage) : 'PBKDF2 (legacy, upgraded after unlock)'
        instance.progress$ = this.progress$
        const current = this.store
        instance.attempt = (passphrase, remember) => {
            this.check(epoch, current)
            return this.unlockWith(storage, passphrase, remember)
        }
        instance.recover = isStoredVaultV2(storage) ? (kit, remember) => {
            this.check(epoch, current)
            return this.unlockWithRecoveryKit(storage, kit, remember)
        } : null
        const result = await modal.result.catch(() => null)
        if (result !== true || this.epoch !== epoch || !this.#session) {
            throw new Error('Vault unlock cancelled')
        }
        return result
    }

    private kdfSummaryOf (storage: StoredVaultV2): string {
        const slot = storage.slots.find(s => s.type === 'passphrase')
        return slot?.type === 'passphrase' ? `Argon2id · ${Math.round(slot.kdf.memoryKiB / 1024)} MiB · ${slot.kdf.passes} passes` : 'recovery kit only'
    }

    /** @deprecated GhostVault never keeps the passphrase. Unlocks the vault and returns an empty string. */
    async getPassphrase (): Promise<string> {
        if (this.store) {
            await this.#unlockInteractive(this.store)
        }
        return ''
    }

    // ------------------------------------------------------- encrypt/decrypt

    /** Unlock without exposing a container of credentials to callers or dialogs. */
    async ensureUnlocked (): Promise<void> {
        const epoch = this.epoch
        if (this.store && !this.isOpen()) { await this.#unlockInteractive(this.store) }
        this.check(epoch)
        if (!this.isOpen()) { throw new Error('Vault is locked') }
    }

    /** Return only settings from the authenticated configuration being loaded. */
    async openConfig (storage: StoredVault): Promise<Record<string, any>> {
        const epoch = this.epoch
        if (!this.#sessionFor(storage)) { await this.#unlockInteractive(storage) }
        this.check(epoch)
        const source = isStoredVaultV1(storage)
            ? this.pendingMigration?.original === storage ? this.pendingMigration.upgraded : this.store
            : storage
        const session = this.#sessionFor(source)
        if (!session || !isStoredVaultV2(source)) { throw new Error('Vault is locked') }
        const config = await this.#request({ op: 'openConfig', store: source, handle: session.handle })
        if (!config || typeof config !== 'object' || Array.isArray(config)) { throw new Error('Missing encrypted settings') }
        return config
    }

    /** Seal a configuration snapshot without changing credentials or replacing the live key. */
    async sealConfig (config: any): Promise<StoredVaultV2> {
        const { store, session } = await this.#openStore()
        if (this.#sessionFor(this.store) !== session || store !== this.store) { throw new Error('Vault changed') }
        return this.#request({ op: 'sealConfig', store, handle: session.handle, config })
    }

    private scheduleMigration (store: StoredVaultV2): void {
        const epoch = this.epoch
        setTimeout(() => {
            if (this.store === store && this.epoch === epoch && this.isOpen()) {
                void this.mutate(() => this.#commit(store)).catch(error => this.notifications.error('Vault migration', String(error)))
            }
        })
    }

    async setEnabled (enabled: boolean, passphrase?: string): Promise<void> {
        if (!enabled) { throw new Error('Save and verify a recovery archive before removing GhostVault') }
        return this.mutate(async () => {
            if (this.store) { return }
            if (!passphrase) { throw new Error('A passphrase is required') }
            const epoch = this.epoch
            const created = await this.#request({ op: 'create', passphrase }, true)
            await this.#commit(created.store, { vaultId: created.store.id, handle: created.handle }, epoch, null)
        })
    }

    /** Requires a fresh unlock, then an exact read-back of the archived sealed container. */
    async recoveryArchive (): Promise<string> {
        await this.#openStore()
        await this.reauthenticate('Confirm your recovery method before saving the entire encrypted vault.', true)
        if (!this.isOpen()) { throw new Error('Vault is locked') }
        return JSON.stringify(this.store, null, 2)
    }

    async removeArchivedVault (verifiedArchive: string): Promise<void> {
        return this.mutate(async () => {
            const epoch = this.epoch
            const original = this.store
            const archived = parseVaultFile(verifiedArchive)
            if (!this.isOpen() || JSON.stringify(original, null, 2) !== verifiedArchive) {
                throw new Error('Select the exact archive you just saved. If the vault changed, start again.')
            }
            await this.reauthenticate('Removing this vault leaves protected files sealed. Keep the archive and its unlock method offline.', true)
            this.check(epoch, original)
            await this.#request({ op: 'check', store: archived, handle: this.#sessionFor(original)!.handle })
            await this.persist(inner => {
                this.check(epoch, original)
                if (inner !== undefined) { throw new Error('Turn off configuration encryption before removing GhostVault') }
                return null
            }, () => {
                this.store = null
                this.lock()
                this.contentChanged.next()
            })
        })
    }

    /** Restore only into an unconfigured installation. Never import a backup's executable settings. */
    async restoreArchive (text: string, credential: string, kit = false): Promise<void> {
        return this.mutate(async () => {
            if (this.store) { throw new Error('An active vault cannot be replaced by an archive') }
            const epoch = this.epoch
            const archived = parseVaultFile(text)
            const opened = await this.#request({ op: 'restore', store: archived, ...(kit ? { kit: credential } : { passphrase: credential }) }, true)
            await this.#commit(opened.store, { vaultId: opened.store.id, handle: opened.handle }, epoch, null)
        })
    }

    // --------------------------------------------------------------- secrets

    async getSecret (type: string, key: VaultSecretKey): Promise<VaultSecret|null> {
        const epoch = this.epoch
        await this.ready$.toPromise()
        this.check(epoch)
        if (!this.isEnabled()) { return null }
        const value = await this.#operation('getSecret', { type, key })
        this.check(epoch)
        return value
    }

    async listSecrets (): Promise<VaultSecret[]> {
        return this.#operation('list')
    }

    async #write (op: string, fields: any, progress = false): Promise<any> {
        const epoch = this.epoch
        const { store: previous, session } = await this.#openStore()
        this.check(epoch, previous)
        const result = await this.#request({ op, store: previous, handle: session.handle, ...fields }, progress)
        const replacement = result.handle ? { vaultId: result.store.id, handle: result.handle } : undefined
        await this.#commit(result.store, replacement, epoch, previous)
        return result
    }

    async addSecret (secret: VaultSecret): Promise<void> {
        return this.mutate(async () => { await this.#write('add', { secret }) })
    }

    async updateSecret (secret: VaultSecret, update: VaultSecret, keepValue = false): Promise<void> {
        return this.mutate(async () => { await this.#write('update', { secret, update, keepValue }) })
    }

    async removeSecret (type: string, key: VaultSecretKey): Promise<void> {
        return this.mutate(async () => { await this.#write('remove', { type, key }) })
    }

    async #openStore () {
        const epoch = this.epoch
        if (this.store && !this.isOpen()) { await this.#unlockInteractive(this.store) }
        this.check(epoch)
        const store = this.store
        const session = this.#sessionFor(store)
        if (!session || !isStoredVaultV2(store)) { throw new Error('Vault is locked') }
        return { store, session }
    }

    /** Disk is authoritative. Publish a replacement only after a successful atomic save. */
    async #commit (next: StoredVaultV2, replacement?: VaultHandle, epoch = this.epoch, previous = this.store): Promise<void> {
        const current = this.#sessionFor(previous)
        const candidate = replacement ?? current
        try {
            this.check(epoch, previous)
            if (!candidate || candidate.vaultId !== next.id || (!replacement && previous !== next && isStoredVaultV2(previous) && next.generation <= previous.generation)) { throw new Error('Vault is locked') }
            await this.persist(inner => {
                this.check(epoch, previous)
                if (current !== this.#sessionFor(previous)) { throw new Error('Vault session changed') }
                if (inner === undefined) { return next }
                return this.#unwrap(this.#transport().sendSync('vault:record', {
                    op: 'sealConfig', handle: candidate.handle, store: next, config: JSON.parse(JSON.stringify(inner)),
                }))
            }, stored => {
                const stillOpen = this.epoch === epoch && current === this.#sessionFor(previous)
                this.store = stored
                const replacingIdentity = !!previous && isStoredVaultV2(previous) && previous.id !== stored?.id
                if (replacingIdentity) {
                    this.lock()
                    this.identityChanged.next()
                }
                if (replacement && stillOpen && !replacingIdentity) {
                    this.#openSession(replacement, rememberedMinutes())
                } else if (replacement) {
                    this.#discard(replacement)
                }
                this.contentChanged.next()
            })
            if (!previous || !isStoredVaultV2(previous) || previous.id === next.id) { this.check(epoch) }
        } catch (error) {
            if (replacement && replacement !== this.#session) { this.#discard(replacement) }
            throw error
        }
    }

    /** Rotation retains the file keys and identity. Use replacement to retire them. */
    async changePassphrase (passphrase: string): Promise<void> {
        return this.rotateMasterKey(passphrase)
    }

    async createRecoveryKit (label: string): Promise<RecoveryKit>
    async createRecoveryKit (label: string, save: (kit: RecoveryKit) => Promise<boolean>): Promise<RecoveryKit|null>
    async createRecoveryKit (label: string, save?: (kit: RecoveryKit) => Promise<boolean>): Promise<RecoveryKit|null> {
        return this.mutate(async () => {
            const { session, store } = await this.#openStore()
            const epoch = this.epoch
            const proof = await this.#confirm('A recovery kit can open this vault without the passphrase.', true, approvalIntent('kit', { label }))
            const result = await this.#request({ op: 'kit', handle: session.handle, store, label, proof })
            // Cancelled and failed writes must never add an unusable slot to the active vault.
            if (save && !await save(result.kit)) { return null }
            try {
                this.check(epoch, store)
                if (session !== this.#session) { throw new Error('Vault session changed') }
                await this.#commit(result.store, undefined, epoch, store)
            } catch (error) {
                if (save) { throw new Error('Recovery kit file saved, but activation could not be verified. Check its fingerprint in the vault before relying on it.') }
                throw error
            }
            return result.kit
        })
    }

    async addEscrowRecipient (recipientId: string, label: string): Promise<string> {
        return this.mutate(async () => {
            const owner = fingerprint(decodeIdentity(recipientId))
            if (owner === this.identityFingerprint) { throw new Error('Use a recovery kit for your own vault') }
            await this.ensureUnlocked()
            const proof = await this.#confirm(`Verify this fingerprint through a trusted channel. The vault ${owner} will have access to every secret in this vault.`, true, approvalIntent('escrow', { recipientId, label }))
            await this.#write('escrow', { recipientId, label, proof })
            return owner
        })
    }

    async removeKeySlot (id: string, rotateWith?: string): Promise<void> {
        return this.mutate(async () => {
            await this.ensureUnlocked()
            const fields = { id, passphrase: rotateWith }
            const proof = await this.#confirm('Confirm removal of this key slot with your current passphrase or kit.', true, approvalIntent('drop', fields))
            await this.#write('drop', { ...fields, proof }, !!rotateWith)
        })
    }

    async rotateMasterKey (passphrase: string): Promise<void> {
        return this.mutate(async () => {
            await this.ensureUnlocked()
            const proof = await this.#confirm('Enter the current passphrase or kit to authorize master key rotation.', true, approvalIntent('rotate', { passphrase }))
            await this.#write('rotate', { passphrase, proof }, true)
        })
    }

    async stageEscrow (text: string): Promise<{ text: string, source: string }> {
        const other = parseVaultFile(text)
        if (other.id === this.vaultId) { throw new Error('That file holds this vault itself') }
        return { text: await this.#operation('stageEscrow', { other }), source: 'Escrow recovery from ' + other.id + ' · ' + fingerprint(other.identity) }
    }

    async exportLegacyV1 (passphrase: string): Promise<string> {
        await this.ensureUnlocked()
        const proof = await this.#confirm('Exporting writes every secret in an older, weaker format.', true, approvalIntent('exportLegacy', { passphrase }))
        const v1 = await this.#operation('exportLegacy', { passphrase, proof })
        return [
            '# Vault exported by GHOSTSHELL in the legacy Tabby format',
            '# PBKDF2-SHA512 and AES-256-CBC without authentication',
            yaml.dump({ vault: v1 }),
        ].join('\n')
    }

    async stageLegacyV1 (text: string, passphrase: string): Promise<{ text: string, source: string }> {
        let data: any
        try { data = yaml.load(text) } catch { throw new Error('That file is not YAML') }
        const legacy = isStoredVaultV1(data) ? data : data?.vault
        if (!isStoredVaultV1(legacy)) { throw new Error('No Tabby vault found in that file') }
        return { text: await this.#operation('stageLegacy', { legacy, passphrase }), source: 'Legacy Tabby vault · original sender cannot be authenticated' }
    }

    private selectionState (store: StoredVaultV2, recipientId: string): string {
        return crypto.createHash('sha256').update(canonicalJson([this.epoch, store.id, store.generation, store.payload, recipientId])).digest('hex')
    }

    async previewShare (recipientId: string): Promise<SharePreview> {
        const recipient = fingerprint(decodeIdentity(recipientId))
        const { store } = await this.#openStore()
        const entries = await this.listSecrets()
        if (recipient === fingerprint(store.identity)) { throw new Error('Use a backup to save secrets for this vault') }
        if (store !== this.store || !this.isOpen()) { throw new Error('Vault changed') }
        return {
            recipient, state: this.selectionState(store, recipientId),
            entries: entries.map((s, index) => {
                const name = String(s.key['description'] ?? s.key['host'] ?? s.key['id'] ?? s.key['hash'] ?? '')
                const hint = name.length > 5 ? name.slice(0, 2) + '…' + name.slice(-3) : '•••'
                return { index, label: '#' + (index + 1) + ' · ' + s.type + ' · ' + hint }
            }),
        }
    }

    async exportSelected (recipientId: string, reviewed: SharePreview, selected: number[], note: string): Promise<string> {
        if (!reviewed || !Array.isArray(selected) || !selected.length || new Set(selected).size !== selected.length) {
            throw new Error('Select the secrets to share')
        }
        const recipient = decodeIdentity(recipientId)
        const destination = fingerprint(recipient)
        const indices = [...selected]
        const { store, session } = await this.#openStore()
        const epoch = this.epoch
        if (destination !== reviewed.recipient || destination === fingerprint(store.identity) ||
            reviewed.state !== this.selectionState(store, recipientId) || indices.some(i => !Number.isSafeInteger(i) || i < 0 || i >= reviewed.entries.length)) {
            throw new Error('Vault, selection or recipient changed. Review the transfer again.')
        }
        if (typeof note !== 'string' || note.length > 2048) { throw new Error('Use a shorter note') }
        const resource = 'vault-bundle:' + store.id + ':' + destination
        requireManagedAccess('export', resource)
        const proof = await this.#confirm('Share ' + indices.length + ' selected secrets with ' + destination + '?', true,
            approvalIntent('share', { recipientId, indices, note }))
        this.check(epoch, store)
        if (session !== this.#sessionFor(store)) { throw new Error('Vault session changed') }
        requireManagedAccess('export', resource)
        return this.#operation('share', { recipientId, indices, note, proof })
    }

    async exportBackup (): Promise<string> {
        await this.ensureUnlocked()
        const proof = await this.#confirm('Export every secret in a bundle that only this vault can open.', true, approvalIntent('backup', {}))
        requireManagedAccess('export', 'vault-bundle:' + this.vaultId + ':' + this.identityFingerprint)
        return this.#operation('backup', { proof })
    }

    async signCaseEvidence (data: Uint8Array): Promise<{ signer: IdentityPublic, signature: HybridSignature }> {
        return this.#operation('signCase', { data: Buffer.from(data).toString('base64') })
    }

    async signTeamCatalog (data: Uint8Array): Promise<{ signer: IdentityPublic, signature: HybridSignature }> {
        const fields = { data: Buffer.from(data).toString('base64') }
        const proof = await this.#confirm('Signing publishes this team catalog under your GhostVault identity.', true, approvalIntent('signTeam', fields))
        return this.#operation('signTeam', { ...fields, proof })
    }

    async sealSettingsRevision (data: unknown): Promise<string> {
        return this.#operation('sealSync', { data })
    }

    async openSettingsRevision<T> (text: string): Promise<T> {
        try { JSON.parse(text) } catch { throw new Error('Unsigned legacy settings cannot be applied. Publish a signed revision from a trusted device.') }
        return this.#operation('openSync', { text })
    }

    static verifyCaseEvidence (data: Uint8Array, evidence: { signer: IdentityPublic, signature: HybridSignature }): boolean {
        const transcript = lengthPrefixed(utf8(canonicalJson(evidence.signer)), data)
        return hybridVerify(evidence.signer.sig, transcript, evidence.signature, 'case evidence v1')
    }

    async previewBundle (text: string): Promise<BundlePreview> {
        return this.#operation('previewBundle', { text })
    }

    async importBundle (text: string, reviewed: BundlePreview, selected: number[]): Promise<BundleImportResult> {
        return this.mutate(async () => (await this.#write('importBundle', { text, reviewed, indices: selected })).result)
    }

    #deriveFileKey (purpose: 'history'|'logs'|'recovery', fileId: string, vaultId: string): Buffer {
        const current = this.#sessionFor(this.store)
        if (!current) { throw new Error('Vault is locked') }
        const value = this.#unwrap(this.#transport().sendSync('vault:record', {
            op: 'fileKey', handle: current.handle, purpose, fileId, vaultId,
        }))
        if (typeof value !== 'string' || !/^[A-Za-z0-9+/]{43}=$/.test(value)) { throw new Error('Missing encrypted file key') }
        return Buffer.from(value, 'base64')
    }

    // No key leaves this closure. Bind operations to a snapshot of one header and
    // revoke even forgotten handles on lock. Retired identities are read-only.
    #records (purpose: 'history'|'logs', source: RecordFileHeader, recording = false) {
        const header = Object.freeze({ ...source })
        if (header.kind !== (purpose === 'history' ? 'ghostline-history' : 'ghostshell-session-log') ||
            Object.values(header).some(value => typeof value !== 'string' || value.length > 256)) {
            throw new Error('Invalid record header')
        }
        const epoch = this.epoch
        const active = this.vaultId
        const key = this.#deriveFileKey(purpose, header.fileId, header.vaultId)
        const dispose = () => {
            wipe(key)
            this.#revoke.delete(dispose)
        }
        this.#revoke.add(dispose)
        const check = (index: number, writing: boolean) => {
            if (!this.#revoke.has(dispose) || !Number.isSafeInteger(index) || index < 0 ||
                (writing && header.vaultId !== active) ||
                ((this.epoch !== epoch || active !== this.vaultId || !this.isOpen()) && !(recording && this.#closing))) {
                throw new Error('Expired or invalid encrypted record access')
            }
        }
        return Object.freeze({
            dispose,
            open: (index: number, line: string) => {
                check(index, false)
                return openRecord(key, header, index, line)
            },
            seal: (index: number, bytes: Uint8Array) => {
                check(index, true)
                return sealRecord(key, header, index, bytes)
            },
        })
    }

    /** Transaction-scoped history access. A disposed handle can never be reused. */
    historyRecords (header: RecordFileHeader) {
        return this.#records('history', header)
    }

    /** Create an append-only recorder with a fresh file identity and fixed header. */
    async createRecording (format: string) {
        await this.ensureUnlocked()
        if (!this.isOpen()) { throw new Error('Vault is locked') }
        const header = Object.freeze({ kind: 'ghostshell-session-log', fileId: crypto.randomBytes(16).toString('base64url'),
            vaultId: this.vaultId!, created: new Date().toISOString(), format, framing: 'timed-v1' })
        const records = this.#records('logs', header, true)
        let next = 0
        return Object.freeze({
            header, dispose: records.dispose,
            seal: (index: number, bytes: Uint8Array) => {
                if (index !== next) { throw new Error('Recording index mismatch') }
                const frame = records.seal(index, bytes)
                next++
                return frame
            },
        })
    }

    async readRecording (header: RecordFileHeader) {
        const snapshot = { ...header }
        await this.ensureUnlocked()
        const { open: read, dispose } = this.#records('logs', snapshot)
        return Object.freeze({ open: read, dispose })
    }

    sealRecovery (bytes: Uint8Array) {
        const fileId = crypto.randomBytes(16).toString('hex')
        const vaultId = this.vaultId!
        const key = this.#deriveFileKey('recovery', fileId, vaultId)
        try {
            return { fileId, vaultId, box: seal(key, bytes, RECOVERY_AAD) }
        } finally { wipe(key) }
    }

    async openRecovery ({ fileId, vaultId, box }: { fileId: string, vaultId: string, box: SealedBox }): Promise<Buffer> {
        await this.ensureUnlocked()
        const key = this.#deriveFileKey('recovery', fileId, vaultId)
        try { return open(key, box, RECOVERY_AAD) } finally { wipe(key) }
    }

    async replaceCompromisedIdentity (passphrase: string): Promise<void> {
        return this.mutate(async () => {
            await this.ensureUnlocked()
            const proof = await this.#confirm('Use the current passphrase or kit to replace this identity and retire all recovery and escrow access.', true, approvalIntent('replace', { passphrase }))
            await this.#write('replace', { passphrase, proof }, true)
        })
    }

    /** A rotated master key can have the same vault ID. Detect it before decrypting config. */
    prepareForReload (incoming: StoredVault|null): void {
        if (!this.store) { return }
        if (isStoredVaultV2(incoming) && this.vaultId === incoming.id && incoming.generation < (this.generation ?? 0)) {
            this.lock(false)
            throw new Error('Earlier vault revision detected. Reload the latest configuration.')
        }
        const changed = !isStoredVaultV2(incoming) || incoming.id !== this.vaultId ||
            canonicalJson(incoming.slots) !== canonicalJson(this.slots)
        if (changed) { this.lock(false) }
    }

    setStore (store: StoredVault|null): void {
        const replaced = this.vaultId && (!isStoredVaultV2(store) || this.vaultId !== store.id)
        const refreshed = this.store !== store
        if (this.pendingMigration && this.pendingMigration.original === store) {
            // the config was decrypted with a v1 vault that has already been upgraded
            this.store = this.pendingMigration.upgraded
            this.pendingMigration = null
            this.scheduleMigration(this.store)
        } else {
            this.pendingMigration = null
            this.store = store
        }
        if (replaced) {
            if (!this.#sessionFor(store)) { this.lock(false) }
            this.identityChanged.next()
        }
        if (refreshed && this.isOpen()) { this.contentChanged.next() }
        this.ready.next(true)
        this.ready.complete()
    }
}


@Injectable()
export class VaultFileProvider extends FileProvider {
    name = 'Vault'
    prefix = 'vault://'

    constructor (
        private vault: VaultService,
        private platform: PlatformService,
        private selector: SelectorService,
        private zone: NgZone,
    ) {
        super()
    }

    async isAvailable (): Promise<boolean> {
        return this.vault.isEnabled()
    }

    async selectAndStoreFile (description: string): Promise<string> {
        const files = (await this.vault.listSecrets()).filter(x => x.type === VAULT_SECRET_TYPE_FILE) as VaultFileSecret[]
        if (files.length) {
            const result = await this.selector.show<VaultFileSecret|null>('Select file', [
                {
                    name: 'Add a new file',
                    icon: 'fas fa-plus',
                    result: null,
                },
                ...files.map(f => ({
                    name: f.key.description,
                    icon: 'fas fa-file',
                    result: f,
                })),
            ]).catch(() => null)
            if (result) {
                return `${this.prefix}${result.key.id}`
            }
        }
        return this.addNewFile(description)
    }

    async addNewFile (description: string): Promise<string> {
        const epoch = this.vault.lockEpoch
        const transfers = await this.platform.startUpload({ multiple: false })
        if (!transfers.length) {
            throw new Error('Nothing selected')
        }
        const transfer = transfers[0]
        try {
            const id = (await wrapPromise(this.zone, promisify(crypto.randomBytes)(32))).toString('hex')
            const bytes = await transfer.readAll()
            try {
                if (epoch !== this.vault.lockEpoch) { throw new Error('Vault locked during file selection') }
                await this.vault.addSecret({
                    type: VAULT_SECRET_TYPE_FILE,
                    key: { id, description: `${description} (${transfer.getName()})` },
                    value: Buffer.from(bytes.buffer, bytes.byteOffset, bytes.byteLength).toString('base64'),
                })
                return `${this.prefix}${id}`
            } finally { bytes.fill(0) }
        } finally { transfer.close() }
    }

    async retrieveFile (key: string): Promise<Buffer> {
        if (!key.startsWith(this.prefix)) {
            throw new Error('Incorrect type')
        }
        const secret = await this.vault.getSecret(VAULT_SECRET_TYPE_FILE, { id: key.substring(this.prefix.length) })
        if (!secret) {
            throw new Error('Not found')
        }
        return Buffer.from(secret.value, 'base64')
    }
}
