import { Injectable, Inject, Injector } from '@angular/core'
import { RECOVERY_PROFILES, TabRecoveryProvider, RecoveryToken } from '../api/tabRecovery'
import { BaseTabComponent, GetRecoveryTokenOptions } from '../components/baseTab.component'
import { Logger, LogService } from './log.service'
import { ConfigService } from './config.service'
import { NewTabParameters } from './tabs.service'
import { VaultService } from './vault.service'
import { wipe } from '../ghostvault'
import { layoutMetadata } from '../recoverySnapshot'

const RECOVERY_KEY = 'tabsRecoveryV2'

/** @hidden */
@Injectable({ providedIn: 'root' })
export class TabRecoveryService {
    logger: Logger
    enabled = false
    private saveGeneration = 0

    private constructor (
        @Inject(TabRecoveryProvider) private tabRecoveryProviders: TabRecoveryProvider<BaseTabComponent>[]|null,
        private config: ConfigService,
        private injector: Injector,
        private vault: VaultService,
        log: LogService,
    ) {
        this.logger = log.create('tabRecovery')
        this.config.changed$.subscribe(() => {
            if (!this.config.store.recoverTabs) {
                this.clear()
            } else if (!this.config.store.encryptedTabRecovery) {
                const entry = this.readSnapshot()
                if (entry?.box) {
                    this.saveGeneration++
                    localStorage.setItem(RECOVERY_KEY, JSON.stringify({ layout: layoutMetadata(entry.layout) }))
                }
            }
        })
    }

    clear (): void {
        this.saveGeneration++
        localStorage.removeItem('tabsRecovery')
        localStorage.removeItem(RECOVERY_KEY)
    }

    private readSnapshot (): any {
        try {
            const snapshot = JSON.parse(localStorage.getItem(RECOVERY_KEY) ?? 'null')
            return snapshot && Array.isArray(snapshot.layout) ? snapshot : null
        } catch {
            return null
        }
    }

    async saveTabs (tabs: BaseTabComponent[]): Promise<void> {
        if (!this.enabled) {
            return
        }
        if (!this.config.store.recoverTabs) {
            this.clear()
            return
        }
        const generation = ++this.saveGeneration
        const epoch = this.vault.lockEpoch
        const encrypted = this.config.store.encryptedTabRecovery
        if (encrypted && (!this.vault.isEnabled() || !this.vault.isOpen())) {
            return
        }
        try {
            const entries = (await Promise.all(tabs.map(tab => this.getFullRecoveryToken(tab, {
                includeState: encrypted, persist: true,
            })))).filter((token): token is RecoveryToken => !!token)
            if (generation !== this.saveGeneration || !this.config.store.recoverTabs ||
                this.config.store.encryptedTabRecovery !== encrypted || this.vault.lockEpoch !== epoch) {
                return
            }
            const layout = layoutMetadata(entries)
            let snapshot: object = { layout }
            if (encrypted) {
                const data = Buffer.from(JSON.stringify(entries))
                try {
                    snapshot = { layout, ...this.vault.sealRecovery(data) }
                } finally {
                    wipe(data)
                }
            }
            localStorage.setItem(RECOVERY_KEY, JSON.stringify(snapshot))
        } catch {
            this.logger.warn('Could not save tab recovery snapshot')
        }
    }

    async getFullRecoveryToken (tab: BaseTabComponent, options?: GetRecoveryTokenOptions): Promise<RecoveryToken|null> {
        const token = await tab.getRecoveryToken(options)
        if (options?.persist && token?.profile?.ephemeral) {
            return null
        }
        if (token) {
            token.tabTitle = tab.title
            token.tabCustomTitle = tab.customTitle
            token.tabCustomTitleVisible = tab.customTitleVisible
            token.tabPinned = tab.pinned
            if (tab.icon) {
                token.tabIcon = tab.icon
            }
            if (tab.color) {
                token.tabColor = tab.color
            }
            token.disableDynamicTitle = tab['disableDynamicTitle']
        }
        return token
    }

    async recoverTab (token: RecoveryToken): Promise<NewTabParameters<BaseTabComponent>|null> {
        if (token.profile?.id?.startsWith('gs-team:')) {
            const profiles = await this.injector.get(RECOVERY_PROFILES).getProfiles()
            const verified = profiles.find(p => p.id === token.profile.id)
            if (!verified) { return null }
            token.profile = verified
        }
        for (const provider of this.config.enabledServices(this.tabRecoveryProviders ?? [])) {
            try {
                if (!await provider.applicableTo(token)) {
                    continue
                }
                const tab = await provider.recover(token)
                tab.inputs = tab.inputs ?? {}
                tab.inputs.icon = token.tabIcon ?? null
                tab.inputs.color = token.tabColor ?? null
                tab.inputs.title = token.tabTitle || ''
                tab.inputs.customTitle = token.tabCustomTitle || ''
                tab.inputs.customTitleVisible = token.tabCustomTitleVisible ?? true
                tab.inputs.pinned = token.tabPinned ?? false
                tab.inputs.disableDynamicTitle = token.disableDynamicTitle
                return tab
            } catch {
                this.logger.warn('Tab recovery failed for a provider')
            }
        }
        return null
    }

    async recoverTabs (): Promise<NewTabParameters<BaseTabComponent>[]> {
        let snapshot = this.readSnapshot()
        const legacy = localStorage.getItem('tabsRecovery')
        if (legacy !== null) {
            try {
                const old = JSON.parse(legacy)
                if (!snapshot && Array.isArray(old)) {
                    snapshot = { layout: layoutMetadata(old) }
                    localStorage.setItem(RECOVERY_KEY, JSON.stringify(snapshot))
                }
            } catch {
                this.logger.warn('Discarded invalid legacy recovery data')
            } finally {
                localStorage.removeItem('tabsRecovery')
            }
        }
        if (!snapshot) {
            return []
        }
        const epoch = this.vault.lockEpoch
        let protectedContents = false
        const stale = () => this.vault.lockEpoch !== epoch || !this.vault.isOpen() || !this.config.store.encryptedTabRecovery
        let tokens = layoutMetadata(snapshot.layout)
        if (snapshot.box && this.config.store.encryptedTabRecovery && this.vault.isEnabled()) {
            try {
                const plaintext = await this.vault.openRecovery(snapshot)
                try {
                    if (stale()) { throw new Error('Vault locked during recovery') }
                    const full = JSON.parse(plaintext.toString('utf8'))
                    if (Array.isArray(full)) {
                        protectedContents = true
                        tokens = full
                    }
                } finally {
                    wipe(plaintext)
                }
            } catch {
                this.logger.warn('Encrypted recovery unavailable, restoring saved profile layout')
            }
        } else if (snapshot.box && !this.config.store.encryptedTabRecovery) {
            localStorage.setItem(RECOVERY_KEY, JSON.stringify({ layout: tokens }))
        }
        if (!tokens.length) { return [] }
        const profiles = await this.injector.get(RECOVERY_PROFILES).getProfiles()
        const hydrate = (token: RecoveryToken): boolean => {
            if (token.type === 'app:split-tab' && Array.isArray(token.children)) {
                // recoverContainer discards unrestorable children alongside their original ratios.
                token.children.forEach(child => { if (!hydrate(child)) { child.type = '' } })
                return token.children.some(child => child.type)
            }
            const id = token.profileId ?? token.profile?.id
            const profile = id && profiles.find(p => p.id === id && token.type === `app:${p.type}-tab`)
            if (profile?.ephemeral) {
                return false
            }
            if (token.profileId) {
                if (!profile) { return false }
                token.profile = profile
            }
            return true
        }
        const tabs: NewTabParameters<BaseTabComponent>[] = []
        for (const token of tokens) {
            if (protectedContents && stale()) { return [] }
            const tab = hydrate(token) && await this.recoverTab(token)
            if (protectedContents && stale()) { return [] }
            if (tab) { tabs.push(tab) }
        }
        return tabs
    }
}
