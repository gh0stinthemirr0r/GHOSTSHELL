import { Injectable } from '@angular/core'
import { AppService, Command, CommandContext, CommandLocation, CommandProvider, ConfigService } from 'ghostshell-core'
import { NetworkToolsTabComponent } from './net/networkToolsTab.component'
import { ServersTabComponent } from './servers/serversTab.component'

/** Command palette entries for the toolbox */
@Injectable()
export class ToolboxCommandProvider extends CommandProvider {
    constructor (
        private app: AppService,
        private config: ConfigService,
    ) {
        super()
    }

    private open (type: any): void {
        const existing = this.app.tabs.find(t => t instanceof type)
        if (existing) {
            this.app.selectTab(existing)
        } else {
            this.app.openNewTabRaw({ type })
        }
    }

    /** Network tools on its "This host" page */
    openHostInfo (): void {
        const existing = this.app.tabs.find(t => t instanceof NetworkToolsTabComponent) as NetworkToolsTabComponent|undefined
        if (existing) {
            existing.selectSection('host')
            this.app.selectTab(existing)
        } else {
            this.app.openNewTabRaw({ type: NetworkToolsTabComponent })
        }
    }

    async provide (_context: CommandContext): Promise<Command[]> {
        const hud = this.config.store.toolbox.hud
        const host = this.config.store.toolbox.host
        return [
            {
                id: 'toolbox:host-info',
                label: 'Host & network info',
                sublabel: 'Hostname, addresses, gateway, DNS and ping stability to 9.9.9.9 and 8.8.8.8',
                run: async () => this.openHostInfo(),
            },
            {
                id: 'toolbox:toggle-host-bar',
                label: host.statusBar ? 'Host status bar: hide' : 'Host status bar: show',
                run: async () => {
                    host.statusBar = !host.statusBar
                    this.config.save()
                },
            },
            {
                id: 'toolbox:network-tools',
                label: 'Network tools…',
                sublabel: 'Ping, traceroute, DNS, TLS, port check, scanner, connections, Wake-on-LAN',
                icon: require('./icons/network.svg'),
                locations: [CommandLocation.StartPage],
                run: async () => this.open(NetworkToolsTabComponent),
            },
            {
                id: 'toolbox:servers',
                label: 'Servers…',
                sublabel: 'HTTP and TFTP file servers, X server',
                icon: require('./icons/servers.svg'),
                locations: [CommandLocation.StartPage],
                run: async () => this.open(ServersTabComponent),
            },
            {
                id: 'toolbox:toggle-hud',
                label: hud.enabled ? 'Remote monitoring HUD: hide' : 'Remote monitoring HUD: show',
                sublabel: 'CPU, memory, disk and network of SSH hosts under the terminal',
                run: async () => {
                    hud.enabled = !hud.enabled
                    this.config.save()
                },
            },
        ]
    }
}
