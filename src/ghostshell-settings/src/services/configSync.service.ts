import * as yaml from 'js-yaml'
import { Injectable } from '@angular/core'
import { ConfigService, HostAppService, Logger, LogService, Platform, PlatformService, VaultService, syncEndpoint,
    SyncRevision, SyncAnchor, syncDigest, portableSettings, validateSyncRevision, verifySyncProgress, mergePortableSettings, reviewLaunchChanges } from 'ghostshell-core'

export interface User {
    id: number
}

export interface Config {
    id: number
    name: string
    content: string
    last_used_with_version: string|null
    created_at: Date
    modified_at: Date
}

@Injectable({ providedIn: 'root' })
export class ConfigSyncService {
    private logger: Logger
    private busy = false
    status = ''

    constructor (
        log: LogService,
        private platform: PlatformService,
        private hostApp: HostAppService,
        private config: ConfigService,
        private vault: VaultService,
    ) {
        this.logger = log.create('configSync')
        config.ready$.toPromise().then(() => {
            void this.autoSync()
        })
    }

    isAvailable (): boolean {
        return this.hostApp.platform !== Platform.Web
    }

    isEnabled (): boolean {
        return this.isAvailable() &&
            !!this.config.store.configSync.host &&
            this.hasCredential() &&
            !!this.config.store.configSync.configID
    }

    hasCredential (): boolean {
        try {
            return this.config.store.configSync.credentialHost === syncEndpoint(this.config.store.configSync.host)
        } catch {
            return false
        }
    }

    async saveToken (token: string): Promise<void> {
        const host = syncEndpoint(this.config.store.configSync.host)
        await this.platform.setSyncToken(host, token)
        this.config.store.configSync.credentialHost = token ? host : null
        await this.config.save()
    }

    async getConfigs (): Promise<Config[]> {
        return this.request('GET', '/api/1/configs')
    }

    async getConfig (id: number): Promise<Config> {
        return this.request('GET', `/api/1/configs/${id}`)
    }

    async getUser (): Promise<any> {
        return this.request('GET', '/api/1/user')
    }

    async createNewConfig (name: string): Promise<Config> {
        return this.request('POST', '/api/1/configs', {
            data: {
                name,
            },
        })
    }

    async deleteConfig (id: number): Promise<any> {
        return this.request('DELETE', `/api/1/configs/${id}`)
    }

    async sync (id: number, action: 'upload'|'download'|'auto'): Promise<boolean> {
        if (this.busy) { return false }
        this.busy = true
        try {
            if (!this.vault.isEnabled()) { throw new Error('Configure GhostVault to sign and encrypt synced settings') }
            if (action === 'auto' && !this.vault.isOpen()) { return false }
            const epoch = this.vault.lockEpoch
            const identity = this.vault.identityFingerprint
            const checkSession = () => {
                if (epoch !== this.vault.lockEpoch || identity !== this.vault.identityFingerprint) {
                    throw new Error('The vault changed during sync. Review again.')
                }
            }
            const local = yaml.load(this.config.readRaw()) as any
            const sync = this.config.store.configSync
            const endpoint = syncEndpoint(sync.host)
            const scope = syncDigest([endpoint, id, this.vault.identityFingerprint])
            const anchor: SyncAnchor|undefined = sync.anchors[scope]
            const portable = portableSettings(local, sync.parts)
            const localHash = syncDigest(portable)
            const { config: remote, etag } = await this.getRevision(id)
            checkSession()
            const hasRemote = !!remote.content?.trim() && remote.content.trim() !== '{}'
            const remoteHash = hasRemote ? syncDigest(remote.content) : ''
            let previous: SyncRevision|null = null
            if (hasRemote) {
                previous = await this.vault.openSettingsRevision<SyncRevision>(remote.content)
                validateSyncRevision(previous, endpoint, id)
                verifySyncProgress(anchor, previous, remoteHash)
            } else if (anchor) {
                throw new Error('The verified remote revision disappeared. Publish a new catalog to recover.')
            }
            const remoteChanged = !!previous && remoteHash !== anchor?.digest
            if (action === 'auto') {
                if (!anchor) { throw new Error('Select a signed revision or publish local settings to enroll this device') }
                if (remoteChanged) {
                    this.status = localHash !== anchor.local ? 'Local and remote settings changed. Review the remote revision or publish your settings as a new catalog.' : 'A signed revision is ready to review.'
                    return false
                }
                if (localHash === anchor.local) { return false }
                action = 'upload'
            }
            if (action === 'upload') {
                if (previous && remoteChanged) { throw new Error('Remote settings changed. Review them or publish local settings as a new catalog.') }
                const revision: SyncRevision = { kind: 'ghostshell-settings', version: 1, endpoint, configId: id,
                    revision: (previous?.revision ?? 0) + 1, previous: previous ? remoteHash : null, settings: portable }
                validateSyncRevision(revision, endpoint, id)
                const content = await this.vault.sealSettingsRevision(revision)
                checkSession()
                if (syncEndpoint(this.config.store.configSync.host) !== endpoint) { throw new Error('Sync endpoint changed') }
                if (!etag || etag.startsWith('W/')) { throw new Error('The sync server must provide a strong ETag and conditional PATCH support to protect concurrent changes') }
                await this.request('PATCH', `/api/1/configs/${id}`, { data: { content, last_used_with_version: this.platform.getAppVersion() }, etag })
                sync.anchors[scope] = { revision: revision.revision, digest: syncDigest(content), local: localHash }
                sync.configID = id
                await this.config.save()
                this.status = 'Published signed revision ' + revision.revision
            } else {
                if (!previous) { throw new Error('The remote catalog has no signed revision') }
                const merged = mergePortableSettings(local, previous.settings, sync.parts)
                const changed = Object.keys(previous.settings).filter(k => syncDigest(local[k] ?? null) !== syncDigest(merged[k] ?? null))
                const profilesBefore = new Map<string, any>((local.profiles ?? []).map(p => [p.id, p]))
                const profileChanges: string[] = []
                for (const p of merged.profiles ?? []) {
                    const old = profilesBefore.get(p.id)
                    profilesBefore.delete(p.id)
                    if (old && syncDigest(old) === syncDigest(p)) { continue }
                    const options = Object.keys(p.options ?? {}).filter(k => syncDigest(p.options[k]) !== syncDigest(old?.options?.[k] ?? null))
                    profileChanges.push((old ? 'Changed ' : 'Added ') + p.name + ' (' + p.type + ', ' + p.id + ')' +
                        (options.length ? ' — ' + options.join(', ') : ''))
                    profileChanges.push(...reviewLaunchChanges(old?.options, p.options))
                }
                for (const p of profilesBefore.values()) { profileChanges.push('Removed ' + p.name + ' (' + p.id + ')') }
                const answer = await this.platform.showMessageBox({
                    type: 'warning', message: `Apply signed settings revision ${previous.revision}?`,
                    detail: `Signer ${this.vault.identityFingerprint}\nSections changed: ${changed.join(', ') || 'none'}\n` +
                        profileChanges.join('\n') + '\nLocal commands, arguments and proxy programs in these profiles can run when connected.',
                    buttons: ['Apply signed revision', 'Keep local settings'], defaultId: 1, cancelId: 1,
                })
                if (answer.response !== 0) { return false }
                checkSession()
                const latest = yaml.load(this.config.readRaw()) as any
                if (syncEndpoint(latest.configSync.host) !== endpoint || syncDigest(portableSettings(latest, sync.parts)) !== localHash) {
                    throw new Error('Local settings changed during review. Review the revision again.')
                }
                const applied = mergePortableSettings(latest, previous.settings, sync.parts)
                applied.configSync.configID = id
                applied.configSync.anchors = { ...sync.anchors, [scope]: {
                    revision: previous.revision, digest: remoteHash, local: syncDigest(portableSettings(applied, sync.parts)),
                } }
                await this.config.applyReviewedSettings(applied)
                this.status = 'Applied signed revision ' + previous.revision
            }
            return true
        } finally {
            this.busy = false
        }
    }

    private async getRevision (id: number): Promise<{ config: Config, etag: string|null }> {
        const response: Response = await this.request('GET', `/api/1/configs/${id}`, { raw: true })
        return { config: await response.json(), etag: response.headers.get('ETag') }
    }

    async delete (config: Config): Promise<void> {
        try {
            await this.deleteConfig(config.id)
            this.logger.debug('Config deleted')
        } catch (error) {
            this.logger.error('Delete failed:', error)
            throw error
        }
    }

    private async request (method: 'GET'|'POST'|'PATCH'|'DELETE', url: string, { data, etag, raw }: { data?: any, etag?: string, raw?: boolean } = {}) {
        const host = syncEndpoint(this.config.store.configSync.host)
        url = host + url
        if (!this.hasCredential()) {
            throw new Error('Set a sync credential for this endpoint')
        }
        const token = await this.platform.getSyncToken(host)
        if (!token) {
            throw new Error('The sync credential is unavailable from OS credential storage')
        }
        this.logger.debug(`Config sync request: ${method}`)
        try {
            const response = await fetch(url, {
                method,
                headers: {
                    Authorization: `Bearer ${token}`,
                    ...etag ? { 'If-Match': etag } : {},
                    ...data !== undefined ? { 'Content-Type': 'application/json' } : {},
                },
                body: data !== undefined ? JSON.stringify(data) : undefined,
                redirect: 'error',
            })
            if (!response.ok) {
                throw new Error(response.status === 412 ? 'Remote settings changed before upload. Review them before retrying.' : `Config sync failed (HTTP ${response.status})`)
            }
            if (raw) { return response }
            // ponytail: DELETE returns empty 204, parse only if there's a body
            const text = await response.text()
            return text ? JSON.parse(text) : undefined
        } catch (error) {
            this.logger.error(error)
            throw error
        }
    }

    private async autoSync () {
        while (true) {
            try {
                if (this.isEnabled() && this.config.store.configSync.auto && this.vault.isOpen()) {
                    await this.sync(this.config.store.configSync.configID, 'auto')
                }
            } catch (error) {
                this.status = error.message
            }
            await new Promise(resolve => setTimeout(resolve, 60000))
        }
    }
}
