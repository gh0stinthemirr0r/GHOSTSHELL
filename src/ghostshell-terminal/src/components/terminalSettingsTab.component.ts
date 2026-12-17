import { Component, HostBinding } from '@angular/core'
import { ConfigService, HostAppService, Platform, PlatformService, altKeyName, metaKeyName, ProfilesService, PartialProfile, Profile } from 'ghostshell-core'

/** @hidden */
@Component({
    templateUrl: './terminalSettingsTab.component.pug',
})
export class TerminalSettingsTabComponent {
    Platform = Platform
    altKeyName = altKeyName
    metaKeyName = metaKeyName

    @HostBinding('class.content-box') true

    /** local shells for the default shell picker */
    shells: PartialProfile<Profile>[] = []
    /** WSL distributions found (Windows) */
    wslDistros: string[] = []

    constructor (
        public config: ConfigService,
        public hostApp: HostAppService,
        private platform: PlatformService,
        profiles: ProfilesService,
    ) {
        profiles.getProfiles().then(all => {
            const shells = all.filter(p => p.type === 'local' && !p.isTemplate)
            this.wslDistros = shells.filter(p => p.id?.startsWith('local:wsl-')).map(p => p.name.replace(/^WSL \/ /, ''))
            const current = all.find(p => p.id === this.config.store.terminal.profile)
            // keep a non-shell default (an SSH profile, say) selectable
            this.shells = current && !shells.includes(current) ? [current, ...shells] : shells
        }).catch(() => null)
    }

    openWSLVolumeMixer (): void {
        this.platform.openPath('sndvol.exe')
        this.platform.exec('wsl.exe', ['tput', 'bel'])
    }
}
