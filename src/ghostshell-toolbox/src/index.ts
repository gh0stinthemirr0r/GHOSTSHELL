/* eslint-disable @typescript-eslint/no-extraneous-class */
import { NgModule, NgZone } from '@angular/core'
import { CommonModule } from '@angular/common'
import { FormsModule } from '@angular/forms'
import { NgbModule } from '@ng-bootstrap/ng-bootstrap'
import GhostShellCoreModule, { AppService, CommandProvider, ConfigProvider, ConfigService, ProfileProvider } from 'ghostshell-core'
import { TerminalDecorator } from 'ghostshell-terminal'
import { SettingsTabProvider } from 'ghostshell-settings'

import './toolbox.scss'
import { ToolboxConfigProvider } from './config'
import { ToolboxCommandProvider } from './commands'
import { HostInfoService } from './host/hostInfo.service'
import { HostBar } from './host/hostBar'
import { NetworkToolsTabComponent } from './net/networkToolsTab.component'
import { ServersTabComponent } from './servers/serversTab.component'
import { HudDecorator } from './hud/hud.decorator'
import { ContainerProfilesService } from './sessions/containerProfiles'
import { RdpProfileSettingsComponent, RdpProfilesService, RdpTabComponent } from './sessions/rdp'
import { VncProfileSettingsComponent, VncProfilesService, VncTabComponent } from './sessions/vnc'
import { ToolboxSettingsTabComponent, ToolboxSettingsTabProvider } from './settings/toolboxSettingsTab.component'

/**
 * ghostshell-toolbox — the engineer's toolbox (P6): network tools (F-606), lab HTTP and TFTP
 * servers (F-607), X server orchestration (F-605), remote monitoring HUD (F-601), container
 * sessions (F-611), and RDP and embedded VNC sessions (F-603).
 */
@NgModule({
    imports: [
        CommonModule,
        FormsModule,
        NgbModule,
        GhostShellCoreModule,
    ],
    providers: [
        ContainerProfilesService,
        RdpProfilesService,
        { provide: ConfigProvider, useClass: ToolboxConfigProvider, multi: true },
        { provide: CommandProvider, useClass: ToolboxCommandProvider, multi: true },
        { provide: ProfileProvider, useExisting: ContainerProfilesService, multi: true },
        { provide: ProfileProvider, useExisting: RdpProfilesService, multi: true },
        { provide: ProfileProvider, useExisting: VncProfilesService, multi: true },
        { provide: TerminalDecorator, useClass: HudDecorator, multi: true },
        { provide: SettingsTabProvider, useClass: ToolboxSettingsTabProvider, multi: true },
    ],
    declarations: [
        NetworkToolsTabComponent,
        ServersTabComponent,
        RdpTabComponent,
        RdpProfileSettingsComponent,
        VncTabComponent,
        VncProfileSettingsComponent,
        ToolboxSettingsTabComponent,
    ],
})
export default class GhostShellToolboxModule {
    constructor (host: HostInfoService, config: ConfigService, zone: NgZone, app: AppService) {
        // the host status bar along the bottom of the window; a click opens "This host"
        // eslint-disable-next-line no-new
        new HostBar(host, config, zone, () => {
            const existing = app.tabs.find(t => t instanceof NetworkToolsTabComponent) as NetworkToolsTabComponent|undefined
            if (existing) {
                existing.selectSection('host')
                app.selectTab(existing)
            } else {
                app.openNewTabRaw({ type: NetworkToolsTabComponent })
            }
        })
    }
}

export { NetworkToolsService } from './net/networkTools.service'
export { HostInfoService } from './host/hostInfo.service'
export { LabServersService } from './servers/labServers.service'
export { ContainerProfilesService, RdpProfilesService, VncProfilesService }
