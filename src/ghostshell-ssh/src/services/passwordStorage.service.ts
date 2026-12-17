import * as keytar from 'keytar'
import { Injectable, Injector } from '@angular/core'
import { VaultService, ProfilesService } from 'ghostshell-core'
import { snapshotRoute, stableAccount, trustScope } from '../session/guards'
import { SSHProfile } from '../api'

export const VAULT_SECRET_TYPE_PASSWORD = 'ssh:password'
export const VAULT_SECRET_TYPE_PASSPHRASE = 'ssh:key-passphrase'

@Injectable({ providedIn: 'root' })
export class PasswordStorageService {
    constructor (private vault: VaultService, private injector: Injector) { }

    async resolveForDeletion (profile: SSHProfile): Promise<SSHProfile> {
        const profilesService = this.injector.get(ProfilesService)
        const all = profile.options.jumpHost ? await profilesService.getProfiles() : []
        return snapshotRoute(profile, id => {
            const matches = all.filter(p => p.id === id)
            return matches.length === 1 ? profilesService.getConfigProxyForProfile<SSHProfile>(matches[0]) : undefined
        }, 'forget')[0]
    }

    async savePassword (profile: SSHProfile, password: string, username?: string): Promise<void> {
        const account = username ?? profile.options.user
        if (!stableAccount(profile, account)) { throw new Error('Save a stable profile and route before saving its password') }
        if (this.vault.isEnabled()) {
            const key = this.getVaultKeyForConnection(profile, account)
            await this.vault.addSecret({ type: VAULT_SECRET_TYPE_PASSWORD, key, value: password })
        } else {
            if (!account) {
                return
            }
            const key = this.getKeytarKeyForConnection(profile)
            return keytar.setPassword(key, account, password)
        }
    }

    async deletePassword (profile: SSHProfile, username?: string): Promise<void> {
        const account = username ?? profile.options.user
        if (!stableAccount(profile, account)) { return }
        if (this.vault.isEnabled()) {
            const key = this.getVaultKeyForConnection(profile, account)
            await this.vault.removeSecret(VAULT_SECRET_TYPE_PASSWORD, key)
        } else {
            if (!account) {
                return
            }
            const key = this.getKeytarKeyForConnection(profile)
            await keytar.deletePassword(key, account)
        }
    }

    async loadPassword (profile: SSHProfile, username?: string): Promise<string|null> {
        const account = username ?? profile.options.user
        if (!stableAccount(profile, account)) { return null }
        if (this.vault.isEnabled()) {
            const key = this.getVaultKeyForConnection(profile, account)
            return (await this.vault.getSecret(VAULT_SECRET_TYPE_PASSWORD, key))?.value ?? null
        } else {
            if (!account) {
                return null
            }
            const key = this.getKeytarKeyForConnection(profile)
            try {
                return await keytar.getPassword(key, account)
            } catch (e) {
                console.warn(`Failed to load stored password for ${account}@${profile.options.host}:${profile.options.port ?? 22}`, e)
                return null
            }
        }
    }

    async savePrivateKeyPassword (id: string, password: string): Promise<void> {
        if (this.vault.isEnabled()) {
            const key = this.getVaultKeyForPrivateKey(id)
            await this.vault.addSecret({ type: VAULT_SECRET_TYPE_PASSPHRASE, key, value: password })
        } else {
            const key = this.getKeytarKeyForPrivateKey(id)
            return keytar.setPassword(key, 'user', password)
        }
    }

    async deletePrivateKeyPassword (id: string): Promise<void> {
        if (this.vault.isEnabled()) {
            const key = this.getVaultKeyForPrivateKey(id)
            await this.vault.removeSecret(VAULT_SECRET_TYPE_PASSPHRASE, key)
        } else {
            const key = this.getKeytarKeyForPrivateKey(id)
            await keytar.deletePassword(key, 'user')
        }
    }

    async loadPrivateKeyPassword (id: string): Promise<string|null> {
        if (this.vault.isEnabled()) {
            const key = this.getVaultKeyForPrivateKey(id)
            return (await this.vault.getSecret(VAULT_SECRET_TYPE_PASSPHRASE, key))?.value ?? null
        } else {
            const key = this.getKeytarKeyForPrivateKey(id)
            return keytar.getPassword(key, 'user')
        }
    }

    /** Called only from an explicit profile-settings migration action. */
    async migrateLegacyPassword (profile: SSHProfile): Promise<boolean> {
        const { user, host, port } = profile.options
        if (!stableAccount(profile, user) || await this.loadPassword(profile, user) !== null) { return false }
        const value = this.vault.isEnabled()
            ? (await this.vault.getSecret(VAULT_SECRET_TYPE_PASSWORD, { user, host, port: port ?? 22 }))?.value
            : await keytar.getPassword('ssh@' + host + ':' + (port ?? 22), user)
        if (value == null || await this.loadPassword(profile, user) !== null) { return false }
        await this.savePassword(profile, value, user)
        return true
    }

    private getKeytarKeyForConnection (profile: SSHProfile): string {
        return 'ghostshell:ssh:v1:' + trustScope(profile)
    }

    private getKeytarKeyForPrivateKey (id: string): string {
        return `ssh-private-key:${id}`
    }

    private getVaultKeyForConnection (profile: SSHProfile, username?: string) {
        return {
            user: username ?? profile.options.user,
            host: profile.options.host.trim().toLowerCase(),
            port: profile.options.port ?? 22,
            scope: trustScope(profile),
        }
    }

    private getVaultKeyForPrivateKey (id: string) {
        return { hash: id }
    }
}
