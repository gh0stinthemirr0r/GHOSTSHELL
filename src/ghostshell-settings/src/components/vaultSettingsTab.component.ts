/* eslint-disable @typescript-eslint/explicit-module-boundary-types */
import { Component, HostBinding } from '@angular/core'
import { NgbModal } from '@ng-bootstrap/ng-bootstrap'
import { BaseComponent, VaultService, VaultSecret, PlatformService, ConfigService, VAULT_SECRET_TYPE_FILE, PromptModalComponent, VaultFileSecret, TranslateService, NotificationsService, GhostVault, requireManagedAccess } from 'ghostshell-core'
import { SetVaultPassphraseModalComponent } from './setVaultPassphraseModal.component'
import { ShowSecretModalComponent } from './showSecretModal.component'


/** @hidden */
@Component({
    selector: 'vault-settings-tab',
    templateUrl: './vaultSettingsTab.component.pug',
})
export class VaultSettingsTabComponent extends BaseComponent {
    vaultContents: { secrets: VaultSecret[] }|null = null
    private modals = new Set<ReturnType<NgbModal['open']>>()
    pendingShare: { id: string, preview: Awaited<ReturnType<VaultService['previewShare']>>, selected: Set<number>, recipientConfirmed: boolean, note: string }|null = null
    progress: number|null = null
    busy = false
    VAULT_SECRET_TYPE_FILE = VAULT_SECRET_TYPE_FILE
    searchTerm = ''
    pendingBundle: { text: string, source?: string, preview: Awaited<ReturnType<VaultService['previewBundle']>>, selected: Set<number>, senderConfirmed: boolean }|null = null
    @HostBinding('class.content-box') true

    constructor (
        public vault: VaultService,
        public config: ConfigService,
        private platform: PlatformService,
        private ngbModal: NgbModal,
        private translate: TranslateService,
        private notifications: NotificationsService,
    ) {
        super()
        if (vault.isOpen()) {
            this.loadVault()
        }
        this.subscribeUntilDestroyed(vault.progress$, p => {
            this.progress = p
        })
        this.subscribeUntilDestroyed(vault.locked$, () => {
            this.pendingBundle = null
            this.pendingShare = null
            this.searchTerm = ''
            for (const modal of this.modals) { modal.dismiss() }
            this.vaultContents = null
        })
        // unlocked elsewhere (an SSH login, another settings action): show the contents too.
        // isOpen() is still false while a Tabby v1 vault is being swapped for its upgrade;
        // contentChanged$ follows once it is in place.
        const reload = () => {
            if (this.vault.isOpen()) {
                this.loadVault()
            }
        }
        this.subscribeUntilDestroyed(vault.unlocked$, reload)
        this.subscribeUntilDestroyed(vault.contentChanged$, () => {
            this.pendingShare = null
            this.pendingBundle = null
            reload()
        })
    }

    // ------------------------------------------------------------- GhostVault

    get recipientSlots (): GhostVault.RecipientSlot[] {
        return this.vault.slots.filter((s): s is GhostVault.RecipientSlot => s.type === 'recipient')
    }

    async unlock (): Promise<void> {
        await this.guarded(() => this.loadVault())
    }

    lockNow (): void {
        this.vault.lock()
        this.vaultContents = null
    }

    private openModal (type: any) {
        const modal = this.ngbModal.open(type)
        this.modals.add(modal)
        void modal.result.then(() => this.modals.delete(modal), () => this.modals.delete(modal))
        return modal
    }

    private async prompt (prompt: string, value = ''): Promise<string|null> {
        const modal = this.openModal(PromptModalComponent)
        modal.componentInstance.prompt = prompt
        modal.componentInstance.value = value
        const result = await modal.result.catch(() => null)
        const text = typeof result?.value === 'string' ? result.value.trim() : ''
        return text || null
    }

    private async saveFile (name: string, text: string|Buffer, resource: string): Promise<boolean> {
        const epoch = this.vault.lockEpoch
        const store = this.vault.store
        const bytes = typeof text === 'string' ? Buffer.from(text, 'utf8') : text
        try {
            return await this.platform.savePrivateFile(name, bytes, () => {
                if (!this.vault.isOpen() || this.vault.lockEpoch !== epoch || this.vault.store !== store) {
                    throw new Error('The vault locked or changed during export')
                }
                requireManagedAccess('export', resource)
            })
        } finally {
            bytes.fill(0)
        }
    }

    private async readFile (): Promise<string|null> {
        const epoch = this.vault.lockEpoch
        const [file] = await this.platform.startUpload({ multiple: false })
        if (!file) { return null }
        try {
            if (file.getSize() > 64 * 1024 * 1024) { throw new Error('Vault import exceeds the 64 MiB limit') }
            const bytes = await file.readAll()
            try {
                if (epoch !== this.vault.lockEpoch) { throw new Error('Vault locked during file selection') }
                return Buffer.from(bytes.buffer, bytes.byteOffset, bytes.byteLength).toString('utf8')
            } finally { bytes.fill(0) }
        } finally { file.close() }
    }

    private async guarded (fn: () => Promise<void>): Promise<void> {
        if (this.busy) { return }
        this.busy = true
        try {
            await fn()
        } catch (e) {
            if (!String(e).includes('cancelled')) {
                this.notifications.error('GhostVault', e?.message ?? String(e))
            }
        } finally {
            this.busy = false
        }
    }

    async createRecoveryKit (): Promise<void> {
        await this.guarded(async () => {
            requireManagedAccess('export', 'vault-recovery:' + this.vault.vaultId)
            const label = await this.prompt('Name for this recovery kit', `Recovery kit ${new Date().toISOString().slice(0, 10)}`)
            if (!label) {
                return
            }
            const kit = await this.vault.createRecoveryKit(label, candidate =>
                this.saveFile(`GhostVault-recovery-${candidate.fingerprint}.gvkit`, JSON.stringify(candidate, null, 2), 'vault-recovery:' + this.vault.vaultId))
            if (!kit) { return }
            await this.platform.showMessageBox({
                type: 'warning',
                message: 'Recovery kit saved',
                detail: `Fingerprint ${kit.fingerprint}\n\nAnyone holding this file can open the vault without the passphrase. Keep it offline (USB key, printed, safe) and delete any copy left in Downloads.`,
                buttons: ['OK'],
                defaultId: 0,
            })
        })
    }

    async addEscrowRecipient (): Promise<void> {
        await this.guarded(async () => {
            const id = await this.prompt('Paste the GhostVault ID that should be able to open this vault')
            if (!id) {
                return
            }
            const label = await this.prompt('Name for this key slot', 'Escrow')
            if (!label) {
                return
            }
            const fp = await this.vault.addEscrowRecipient(id, label)
            this.notifications.notice(`Key slot added for the vault ${fp}`)
        })
    }

    /** Bind the new passphrase to a single approval using the current credential. */
    private async askNewPassphrase (prompt: string): Promise<string|null> {
        await this.vault.ensureUnlocked()
        const modal = this.openModal(SetVaultPassphraseModalComponent)
        modal.componentInstance.prompt = prompt + ' Next, confirm with the current passphrase or recovery kit.'
        return await modal.result.catch(() => null) || null
    }

    async removeSlot (slot: GhostVault.RecipientSlot): Promise<void> {
        const who = slot.owner ? `the vault ${slot.owner}` : `the recovery kit ${slot.fingerprint}`
        const { response } = await this.platform.showMessageBox({
            type: 'warning',
            message: `Remove the key slot "${slot.label}"?`,
            detail: `After this, ${who} no longer opens this vault file. Anyone who kept an earlier copy of the vault file (a backup, a synced config) could still open that copy with it and learn the current master key, unless the master key is rotated as well. Rotating needs the passphrase.`,
            buttons: ['Remove and rotate the master key', 'Remove only', 'Cancel'],
            defaultId: 0,
            cancelId: 2,
        })
        if (response === 2) {
            return
        }
        await this.guarded(async () => {
            if (response === 0) {
                const passphrase = await this.askNewPassphrase('Removing a key slot changes who can open this vault.')
                if (!passphrase) {
                    return
                }
                await this.vault.removeKeySlot(slot.id, passphrase)
                this.notifications.notice('Key slot removed and master key rotated')
            } else {
                await this.vault.removeKeySlot(slot.id)
                this.notifications.notice('Key slot removed')
            }
        })
    }

    async rotateMasterKey (): Promise<void> {
        await this.guarded(async () => {
            const passphrase = await this.askNewPassphrase('Rotating the master key re-encrypts the whole vault.')
            if (!passphrase) {
                return
            }
            await this.vault.rotateMasterKey(passphrase)
            this.notifications.notice('Master key rotated; recovery and escrow slots were re-encrypted')
        })
    }

    async replaceCompromisedIdentity (): Promise<void> {
        await this.guarded(async () => {
            const choice = await this.platform.showMessageBox({
                type: 'warning', message: 'Replace this compromised vault identity?',
                detail: 'Active encrypted recordings will close. The new vault retains access to historical logs and history. To open bundles addressed to the old identity or recover vaults that escrowed to it, keep an offline copy of the old vault and its passphrase. Create fresh recovery kits, re-enroll escrow and sync devices, and distribute the new GhostVault ID.',
                buttons: ['Replace identity', 'Cancel'], defaultId: 1, cancelId: 1,
            })
            if (choice.response !== 0) { return }
            const passphrase = await this.askNewPassphrase('Enter a new passphrase for the replacement vault.')
            if (!passphrase) { return }
            await this.vault.replaceCompromisedIdentity(passphrase)
            this.pendingBundle = null
            this.notifications.notice('Use the new GhostVault ID and create a new recovery kit')
        })
    }

    async exportForTabby (): Promise<void> {
        const { response } = await this.platform.showMessageBox({
            type: 'warning',
            message: 'Export in Tabby\'s older vault format?',
            detail: 'That format uses PBKDF2 and AES-256-CBC without integrity protection and has no recovery or post-quantum key slots. Anyone holding the file can test passphrases far faster than against GhostVault, and changes to it go unnoticed. Use it to move secrets back to Tabby, then delete the file.',
            buttons: ['Export', 'Cancel'],
            defaultId: 1,
            cancelId: 1,
        })
        if (response !== 0) {
            return
        }
        await this.guarded(async () => {
            const passphrase = await this.askNewPassphrase('Choose a passphrase for the legacy export.')
            if (!passphrase) {
                return
            }
            requireManagedAccess('export', 'vault-legacy:' + this.vault.vaultId)
            const text = await this.vault.exportLegacyV1(passphrase)
            if (await this.saveFile('tabby-vault.yaml', text, 'vault-legacy:' + this.vault.vaultId)) {
                this.notifications.notice('Tabby-format vault saved: paste its "vault:" section into Tabby\'s config.yaml')
            }
        })
    }

    async importFromTabby (): Promise<void> {
        await this.guarded(async () => {
            const text = await this.readFile()
            if (!text) {
                return
            }
            const modal = this.openModal(PromptModalComponent)
            modal.componentInstance.prompt = 'Passphrase of that Tabby vault'
            modal.componentInstance.password = true
            const passphrase = (await modal.result.catch(() => null))?.value
            if (!passphrase) {
                return
            }
            const staged = await this.vault.stageLegacyV1(text, passphrase)
            await this.reviewImport(staged.text, staged.source)
        })
    }

    async recoverFromEscrow (): Promise<void> {
        await this.guarded(async () => {
            const text = await this.readFile()
            if (!text) { return }
            const staged = await this.vault.stageEscrow(text)
            await this.reviewImport(staged.text, staged.source)
        })
    }

    async exportBackup (): Promise<void> {
        await this.guarded(async () => {
            const resource = 'vault-bundle:' + this.vault.vaultId + ':' + this.vault.identityFingerprint
            requireManagedAccess('export', resource)
            const text = await this.vault.exportBackup()
            if (await this.saveFile(`GhostVault-backup-${new Date().toISOString().slice(0, 10)}.gvbundle`, text, resource)) {
                this.notifications.notice('Encrypted secrets saved. Only this vault can open the bundle.')
            }
        })
    }

    async shareSecrets (): Promise<void> {
        await this.guarded(async () => {
            const id = await this.prompt("Paste the recipient’s GhostVault ID")
            if (!id) { return }
            const preview = await this.vault.previewShare(id)
            this.pendingBundle = null
            this.pendingShare = { id, preview, selected: new Set(), recipientConfirmed: false, note: '' }
        })
    }

    async confirmShare (): Promise<void> {
        await this.guarded(async () => {
            const pending = this.pendingShare
            if (!pending?.recipientConfirmed || !pending.selected.size) { return }
            const selected = [...pending.selected]
            const recipient = pending.preview.recipient
            const resource = 'vault-bundle:' + this.vault.vaultId + ':' + recipient
            requireManagedAccess('export', resource)
            const text = await this.vault.exportSelected(pending.id, pending.preview, selected, pending.note)
            if (this.pendingShare !== pending) { throw new Error('Review the selection again') }
            if (await this.saveFile(`GhostVault-share-${recipient}.gvbundle`, text, resource)) {
                this.pendingShare = null
                this.notifications.notice(`Encrypted ${selected.length} selected secrets for ${recipient}`)
            }
        })
    }

    async importBundle (): Promise<void> {
        await this.guarded(async () => {
            const text = await this.readFile()
            if (text) { await this.reviewImport(text) }
        })
    }

    private async reviewImport (text: string, source?: string): Promise<void> {
        const epoch = this.vault.lockEpoch
        const preview = await this.vault.previewBundle(text)
        if (this.vault.lockEpoch !== epoch || !this.vault.isOpen()) { return }
        this.pendingShare = null
        this.pendingBundle = { text, source, preview, selected: new Set(preview.entries.filter(e => !e.conflict).map(e => e.index)),
            senderConfirmed: !source && preview.senderFingerprint === preview.destination }
    }

    async applyBundle (): Promise<void> {
        await this.guarded(async () => {
            const pending = this.pendingBundle
            if (!pending?.senderConfirmed || !pending.selected.size) { return }
            const result = await this.vault.importBundle(pending.text, pending.preview, [...pending.selected])
            this.pendingBundle = null
            await this.loadVault()
            this.notifications.notice(`Imported ${result.added} new and ${result.updated} updated secrets`)
        })
    }

    copyShareableId (): void {
        const id = this.vault.shareableId
        if (id) {
            this.platform.setClipboard({ text: id })
            this.notifications.notice('GhostVault ID copied: others can now encrypt bundles for you')
        }
    }

    async loadVault (): Promise<void> {
        const epoch = this.vault.lockEpoch
        const secrets = await this.vault.listSecrets()
        if (epoch === this.vault.lockEpoch && this.vault.isOpen()) { this.vaultContents = { secrets } }
    }

    get filteredSecrets (): VaultSecret[] {
        const term = this.searchTerm.toLowerCase()
        return this.vaultContents?.secrets.filter(
            secret => this.getSecretLabel(secret).toLowerCase().includes(term),
        ) ?? []
    }

    async enableVault () {
        await this.guarded(async () => {
            const modal = this.openModal(SetVaultPassphraseModalComponent)
            const passphrase = await modal.result.catch(() => null)
            if (!passphrase) { return }
            await this.vault.setEnabled(true, passphrase)
            await this.loadVault()
        })
    }

    async restoreArchive () {
        await this.guarded(async () => {
            const text = await this.readFile()
            if (!text) { return }
            const choice = await this.platform.showMessageBox({
                type: 'warning', message: 'Restore this encrypted vault?',
                detail: 'Restores secrets, identity, file keys and recovery access. Imported settings stay inactive. Use only your trusted archive.',
                buttons: ['Use passphrase', 'Use recovery kit', 'Cancel'], defaultId: 2, cancelId: 2,
            })
            if (choice.response === 2) { return }
            const kit = choice.response === 1
            let credential: string|null
            if (kit) {
                credential = await this.readFile()
            } else {
                const modal = this.openModal(PromptModalComponent)
                modal.componentInstance.prompt = 'Archive passphrase'
                modal.componentInstance.password = true
                credential = (await modal.result.catch(() => null))?.value
            }
            if (!credential) { return }
            await this.vault.restoreArchive(text, credential, kit)
            this.notifications.notice('Vault restored. Check the identity and recovery slots before use.')
        })
    }

    async archiveVault (remove = false) {
        await this.guarded(async () => {
            if (remove && this.config.store.encrypted) {
                throw new Error('Your configuration depends on GhostVault. Review and turn off configuration encryption first.')
            }
            if (remove && (await this.platform.showMessageBox({
                type: 'warning', message: 'Archive and remove this vault?',
                detail: 'History and logs stay encrypted. Use GhostLine settings first to delete or separately export history. Keep the encrypted archive and its passphrase or recovery kit to restore access. You will verify the archive before removal.',
                buttons: ['Save archive', 'Cancel'], defaultId: 1, cancelId: 1,
            })).response !== 0) { return }
            const resource = 'vault-archive:' + this.vault.vaultId
            requireManagedAccess('export', resource)
            const text = await this.vault.recoveryArchive()
            if (!await this.saveFile(`GhostVault-${this.vault.vaultId}.gvault`, text, resource)) { return }
            if (!remove) {
                this.notifications.notice('Encrypted recovery archive saved. Keep its passphrase or recovery kit separately.')
                return
            }
            if ((await this.platform.showMessageBox({
                type: 'warning', message: 'Choose the archive again to verify it and remove GhostVault',
                detail: 'Removing the active vault will lock every window. Your saved archive and encrypted files will remain.',
                buttons: ['Verify and remove', 'Keep vault'], defaultId: 1, cancelId: 1,
            })).response !== 0) { return }
            const archived = await this.readFile()
            if (!archived) { return }
            await this.vault.removeArchivedVault(archived)
            this.notifications.notice('Active vault removed. Encrypted files were preserved.')
        })
    }

    async changePassphrase () {
        await this.guarded(async () => {
            const passphrase = await this.askNewPassphrase('Changing the passphrase replaces the key to everything in this vault.')
            if (!passphrase) {
                return
            }
            await this.vault.changePassphrase(passphrase)
            await this.loadVault()
            this.notifications.notice('Passphrase changed; the vault now has a new master key')
        })
    }

    async toggleConfigEncrypted () {
        if (this.config.store.encrypted) {
            if ((await this.platform.showMessageBox({
                type: 'warning', message: 'Store configuration in plaintext?',
                detail: 'Connection settings, commands and other preferences will be readable outside GhostVault. Vault secrets stay encrypted.',
                buttons: ['Store plaintext settings', 'Cancel'], defaultId: 1, cancelId: 1,
            })).response !== 0) { return }
            await this.vault.reauthenticate('Confirm saving your settings in plaintext.', true)
        }
        this.config.store.encrypted = !this.config.store.encrypted
        try {
            await this.config.save()
        } catch (e) {
            this.config.store.encrypted = !this.config.store.encrypted
            throw e
        }
    }

    getSecretLabel (secret: VaultSecret) {
        if (secret.type === 'ssh:password') {
            return this.translate.instant('SSH password for {user}@{host}:{port}', (secret as any).key)
        }
        if (secret.type === 'ssh:key-passphrase') {
            return this.translate.instant('Passphrase for a private key with hash {hash}...', { hash: String((secret as any).key.hash ?? '').substring(0, 8) })
        }
        if (secret.type === VAULT_SECRET_TYPE_FILE) {
            // eslint-disable-next-line @typescript-eslint/no-unnecessary-type-assertion
            return this.translate.instant('File: {description}', (secret as VaultFileSecret).key)
        }
        // A plugin's secret: listed by the description its key carries, when it has one
        if (typeof (secret.key as any).description === 'string' && (secret.key as any).description) {
            return (secret.key as any).description
        }
        return this.translate.instant('Unknown secret of type {type} for {key}', { type: secret.type, key: JSON.stringify(secret.key) })
    }

    async showSecret (secret: VaultSecret) {
        await this.guarded(async () => {
            if (!this.vaultContents) { return }
            const epoch = this.vault.lockEpoch
            await this.vault.reauthenticate('Confirm revealing this secret.')
            const revealed = await this.vault.getSecret(secret.type, secret.key)
            if (!revealed || epoch !== this.vault.lockEpoch || !this.vault.isOpen()) { return }
            const modal = this.openModal(ShowSecretModalComponent)
            modal.componentInstance.title = this.getSecretLabel(secret)
            modal.componentInstance.secret = revealed
        })
    }

    async removeSecret (secret: VaultSecret) {
        await this.guarded(async () => {
            if (!this.vaultContents) { return }
            const epoch = this.vault.lockEpoch
            const confirmation = await this.platform.showMessageBox({
                type: 'warning', message: 'Remove this secret?', detail: this.getSecretLabel(secret),
                buttons: ['Remove', 'Keep'], defaultId: 1, cancelId: 1,
            })
            if (confirmation.response !== 0 || epoch !== this.vault.lockEpoch) { return }
            await this.vault.removeSecret(secret.type, secret.key)
        })
    }

    async replaceFileContent (secret: VaultFileSecret) {
        await this.guarded(async () => {
            const epoch = this.vault.lockEpoch
            const [file] = await this.platform.startUpload({ multiple: false })
            if (!file) { return }
            try {
                const bytes = await file.readAll()
                try {
                    if (epoch !== this.vault.lockEpoch || !this.vault.isOpen()) { return }
                    await this.vault.updateSecret(secret, { ...secret, value: Buffer.from(bytes.buffer, bytes.byteOffset, bytes.byteLength).toString('base64') })
                } finally { bytes.fill(0) }
            } finally { file.close() }
        })
    }

    async renameFile (secret: VaultFileSecret) {
        const modal = this.openModal(PromptModalComponent)
        modal.componentInstance.prompt = this.translate.instant('New name')
        modal.componentInstance.value = secret.key.description

        const description = (await modal.result.catch(() => null))?.value
        if (!description) {
            return
        }

        await this.vault.updateSecret(secret, {
            ...secret,
            key: {
                ...secret.key,
                description,
            },
        }, true)
    }

    async exportFile (secret: VaultFileSecret) {
        await this.guarded(async () => {
            const resource = 'vault-file:' + this.vault.vaultId + ':' + secret.key.id
            requireManagedAccess('export', resource)
            await this.vault.reauthenticate('Confirm exporting this file outside GhostVault.', true)
            const revealed = await this.vault.getSecret(secret.type, secret.key)
            if (!revealed) { return }
            await this.saveFile(secret.key.description, Buffer.from(revealed.value, 'base64'), resource)
        })
    }

    castAny = (x: any) => x
}
