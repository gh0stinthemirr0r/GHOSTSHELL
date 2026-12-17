import { Component, Injector } from '@angular/core'
import { BaseTabComponent, ConfigService, NotificationsService, PlatformService } from 'ghostshell-core'
import { LabServersService, ServerKind, XServerInfo } from './labServers.service'

/** Lab servers (F-607) and X server (F-605) @hidden */
@Component({
    selector: 'servers-tab',
    templateUrl: './serversTab.component.pug',
})
export class ServersTabComponent extends BaseTabComponent {
    interfaces: { address: string, name: string }[] = []
    xServers: XServerInfo[] = []
    error: string|null = null

    constructor (
        injector: Injector,
        public servers: LabServersService,
        public config: ConfigService,
        private platform: PlatformService,
        private notifications: NotificationsService,
    ) {
        super(injector)
        this.setTitle('Servers')
        this.icon = 'fas fa-server'
        this.interfaces = this.servers.interfaces()
        this.xServers = this.servers.detectXServers()
    }

    get s (): any {
        return this.config.store.toolbox.servers
    }

    get x (): any {
        return this.config.store.toolbox.xserver
    }

    save (): void {
        this.config.save()
    }

    async pickRoot (kind: ServerKind): Promise<void> {
        const dir = await this.platform.pickDirectory()
        if (dir) {
            this.s[kind].root = dir
            this.save()
        }
    }

    async toggle (kind: ServerKind): Promise<void> {
        this.error = null
        try {
            if (this.servers.running[kind]) {
                await this.servers.stop(kind)
            } else {
                await this.servers.start(kind)
            }
        } catch (e) {
            this.error = e?.code === 'EADDRINUSE' ? `Port ${this.s[kind].port} is already in use` : e?.code === 'EACCES' ? `Not allowed to use port ${this.s[kind].port}` : String(e?.message ?? e)
        }
    }

    url (kind: ServerKind): string {
        const r = this.servers.running[kind]
        if (!r) {
            return ''
        }
        const host = r.address === '0.0.0.0' ? this.interfaces.find(i => i.address !== '127.0.0.1' && i.address !== '0.0.0.0')?.address ?? '127.0.0.1' : r.address
        return kind === 'http' ? `http://${host}:${r.port}/` : `tftp://${host}${r.port === 69 ? '' : `:${r.port}`}/`
    }

    copy (text: string): void {
        this.platform.setClipboard({ text })
        this.notifications.notice('Copied')
    }

    async toggleX (): Promise<void> {
        this.error = null
        try {
            if (this.servers.xProcess) {
                this.servers.stopX()
            } else {
                await this.servers.startX()
            }
        } catch (e) {
            this.error = String(e?.message ?? e)
        }
    }

    // eslint-disable-next-line @typescript-eslint/explicit-module-boundary-types
    async getRecoveryToken (): Promise<any> {
        return null
    }
}
