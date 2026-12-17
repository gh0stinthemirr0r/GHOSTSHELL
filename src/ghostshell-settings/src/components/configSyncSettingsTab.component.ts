/* eslint-disable @typescript-eslint/explicit-module-boundary-types */
import { Component, HostBinding } from '@angular/core'
import { NgbModal } from '@ng-bootstrap/ng-bootstrap'
import { BaseComponent, ConfigService, PromptModalComponent, HostAppService, PlatformService, NotificationsService, TranslateService,
    TeamCatalogService, SignedTeamCatalog, syncEndpoint, syncDigest } from 'ghostshell-core'
import { Config, ConfigSyncService } from '../services/configSync.service'


/** @hidden */
@Component({
    selector: 'config-sync-settings-tab',
    templateUrl: './configSyncSettingsTab.component.pug',
})
export class ConfigSyncSettingsTabComponent extends BaseComponent {
    connectionSuccessful: boolean|null = null
    connectionError: Error|null = null
    configs: Config[]|null = null
    token = ''
    publisher = ''
    catalogURL = ''
    catalogMessage = ''
    pendingCatalog: { envelope: SignedTeamCatalog, pin: string, endpoint: string, expected: string, changes: string[] }|null = null
    private readonly catalogMaxBytes = 4 * 1024 * 1024

    @HostBinding('class.content-box') true

    constructor (
        public config: ConfigService,
        public platform: PlatformService,
        public configSync: ConfigSyncService,
        private hostApp: HostAppService,
        private ngbModal: NgbModal,
        private notifications: NotificationsService,
        private translate: TranslateService,
        public teamCatalog: TeamCatalogService,
    ) {
        super()
    }

    async ngOnInit () {
        this.publisher = this.config.store.teamCatalog.pin
        this.catalogURL = this.config.store.teamCatalog.endpoint
        await this.testConnection()
    }

    private async readCatalogFile (): Promise<string|null> {
        const file = (await this.platform.startUpload())[0]
        if (!file) { return null }
        if (file.getSize() > this.catalogMaxBytes) { throw new Error('Catalog exceeds 4 MiB') }
        return Buffer.from(await file.readAll()).toString('utf8')
    }

    private async fetchCatalog (endpoint: string): Promise<string> {
        const response = await fetch(endpoint, { credentials: 'omit', redirect: 'error', cache: 'no-store' })
        if (!response.ok) { throw new Error('Catalog download failed (HTTP ' + response.status + ')') }
        const reader = response.body?.getReader()
        if (!reader) { throw new Error('Empty catalog download') }
        const chunks: Buffer[] = []
        let size = 0
        try {
            while (true) {
                const { value, done } = await reader.read()
                if (done) { break }
                size += value.length
                if (size > this.catalogMaxBytes) { throw new Error('Catalog exceeds 4 MiB') }
                chunks.push(Buffer.from(value))
            }
        } finally { await reader.cancel() }
        return Buffer.concat(chunks).toString('utf8')
    }

    async reviewCatalog (fromWeb: boolean): Promise<void> {
        this.pendingCatalog = null
        try {
            const pin = this.publisher.trim().toUpperCase()
            if (!/^GV2-(?:[A-F0-9]{4}-){7}[A-F0-9]{4}$/.test(pin)) { throw new Error('Enter the publisher fingerprint obtained from your administrator') }
            const endpoint = fromWeb ? syncEndpoint(this.catalogURL) : ''
            const text = fromWeb ? await this.fetchCatalog(endpoint) : await this.readCatalogFile()
            if (text === null) { return }
            const envelope: SignedTeamCatalog = JSON.parse(text)
            this.teamCatalog.verify(envelope, pin)
            const expected = syncDigest(JSON.parse(JSON.stringify(this.config.store.teamCatalog)))
            const doc = envelope.document
            const prior = this.config.store.teamCatalog.cached?.document
            const changes: string[] = []
            for (const [section, items] of Object.entries(doc.content)) {
                const previous = new Map<string, any>((prior?.content?.[section] ?? []).map(x => [x.id ?? x.name, x]))
                for (const item of items as any[]) {
                    const key = item.id ?? item.name
                    const old = previous.get(key)
                    previous.delete(key)
                    if (!old || syncDigest(old) !== syncDigest(item)) {
                        changes.push((old ? 'Changed ' : 'Added ') + section + ' · ' + JSON.stringify(item))
                    }
                }
                for (const entry of previous.values()) { changes.push('Removed ' + section + ' · ' + entry.name) }
            }
            this.pendingCatalog = { envelope, pin, endpoint, expected, changes }
            this.catalogMessage = ''
        } catch (error) { this.catalogMessage = error.message }
    }

    async applyCatalog (): Promise<void> {
        const pending = this.pendingCatalog
        if (!pending) { return }
        this.pendingCatalog = null
        try {
            await this.teamCatalog.apply(pending.envelope, pending.pin, pending.expected, pending.endpoint)
            this.catalogMessage = 'Applied ' + pending.envelope.document.name + ' revision ' + pending.envelope.document.revision + '.'
        } catch (error) { this.catalogMessage = error.message }
    }

    async signCatalog (): Promise<void> {
        try {
            const text = await this.readCatalogFile()
            if (text === null) { return }
            const source = JSON.parse(text)
            const signed = await this.teamCatalog.sign(source.name, source.revision, source.content)
            const data = Buffer.from(JSON.stringify(signed, null, 2))
            if (data.length > this.catalogMaxBytes) { throw new Error('Signed catalog exceeds 4 MiB') }
            const out = await this.platform.startDownload('ghostshell-team-catalog.json', 0o600, data.length)
            if (!out) { return }
            await out.write(data)
            out.close()
            this.catalogMessage = 'Signed catalog ready to distribute.'
        } catch (error) { this.catalogMessage = error.message }
    }

    async saveToken () {
        try {
            if (this.token) {
                await this.configSync.saveToken(this.token)
                this.token = ''
            }
            await this.testConnection()
        } catch (error) {
            this.connectionSuccessful = false
            this.connectionError = error
        }
    }

    async testConnection () {
        if (!this.configSync.hasCredential()) {
            return
        }
        this.connectionSuccessful = null
        try {
            await this.configSync.getUser()
            this.connectionSuccessful = true
            this.loadConfigs()
        } catch (e) {
            this.connectionSuccessful = false
            this.connectionError = e
            this.configs = null
        }
    }

    async loadConfigs () {
        this.configs = await this.configSync.getConfigs()
    }

    async uploadAsNew () {
        let name = this.translate.instant('New config on {platform}', this.hostApp)
        const modal = this.ngbModal.open(PromptModalComponent)
        modal.componentInstance.prompt = this.translate.instant('Name for the new config')
        modal.componentInstance.value = name
        name = (await modal.result.catch(() => null))?.value
        if (!name) {
            return
        }
        try {
            const cfg = await this.configSync.createNewConfig(name)
            if (await this.configSync.sync(cfg.id, 'upload')) { this.notifications.info('Published signed revision') }
            await this.loadConfigs()
        } catch (error) { this.notifications.error(error.message) }
    }

    async uploadAndSync (cfg: Config) {
        if (this.config.store.configSync.configID !== cfg.id) {
            if ((await this.platform.showMessageBox({
                type: 'warning',
                message: this.translate.instant('Overwrite the config on the remote side and start syncing?'),
                buttons: [
                    this.translate.instant('Overwrite remote and sync'),
                    this.translate.instant('Cancel'),
                ],
                defaultId: 1,
                cancelId: 1,
            })).response === 1) {
                return
            }
        }
        try {
            if (await this.configSync.sync(cfg.id, 'upload')) {
                await this.loadConfigs()
                this.notifications.info(this.translate.instant('Config uploaded'))
            }
        } catch (error) { this.notifications.error(error.message) }
    }

    async downloadAndSync (cfg: Config) {
        try {
            if (await this.configSync.sync(cfg.id, 'download')) {
                this.notifications.info(this.translate.instant('Config downloaded'))
            }
        } catch (error) { this.notifications.error(error.message) }
    }

    async delete (cfg: Config) {
        if ((await this.platform.showMessageBox({
            type: 'warning',
            message: this.translate.instant('Delete the config on the remote side?'),
            buttons: [
                this.translate.instant('Delete'),
                this.translate.instant('Cancel'),
            ],
            defaultId: 1,
            cancelId: 1,
        })).response === 1) {
            return
        }
        await this.configSync.delete(cfg)
        this.loadConfigs()
        this.notifications.info(this.translate.instant('Config deleted'))
    }

    hasMatchingRemoteConfig () {
        return !!this.configs?.find(c => this.isActiveConfig(c))
    }

    isActiveConfig (c: Config) {
        return c.id === this.config.store.configSync.configID
    }

    openSyncHost () {
        if (this.config.store.configSync.host === 'https://api.tabby.sh') {
            this.platform.openExternal('https://app.tabby.sh')
        } else {
            this.platform.openExternal(this.config.store.configSync.host)
        }
    }

    openGhostShellWebInfo () {
        this.platform.openExternal('https://github.com/Eugeny/tabby-web')
    }

}
