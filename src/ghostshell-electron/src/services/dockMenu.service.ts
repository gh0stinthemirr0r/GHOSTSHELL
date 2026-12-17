import { NgZone, Injectable } from '@angular/core'
import { ConfigService, HostAppService, Platform, ProfilesService, TranslateService } from 'ghostshell-core'
import { ElectronService } from './electron.service'

/** @hidden */
@Injectable({ providedIn: 'root' })
export class DockMenuService {
    appVersion: string
    private generation = 0
    private displayed = ''

    private constructor (
        private configService: ConfigService,
        private electron: ElectronService,
        private hostApp: HostAppService,
        private zone: NgZone,
        private profilesService: ProfilesService,
        private translate: TranslateService,
    ) {
        this.configService.changed$.subscribe(() => this.update())
    }

    async update (): Promise<void> {
        if (![Platform.Windows, Platform.macOS].includes(this.hostApp.platform)) { return }
        const generation = ++this.generation
        const all = await this.profilesService.getProfiles()
        if (generation !== this.generation) { return }
        const blocked = new Set(this.configService.store.profileBlacklist)
        const eligible = profile => profile.id && !profile.isTemplate && !profile.inventory?.retired && !blocked.has(profile.id)
        // Native shell menus are launchers. Sending the full inventory to setJumpList
        // blocks the renderer while Windows materializes a shell link for every profile.
        const slots = this.hostApp.platform === Platform.Windows ? Math.min(40, Math.max(1, this.electron.app.getJumpListSettings().minItems || 10)) : 20
        const recentProfiles = this.profilesService.getRecentProfiles().filter(eligible).slice(0, slots)
        const recentIds = new Set(recentProfiles.map(p => p.id))
        const profiles = all.filter(p => eligible(p) && !recentIds.has(p.id)).slice(0, slots - recentProfiles.length)
        const state = JSON.stringify([recentProfiles, profiles].map(list => list.map(p => [p.id, p.name, p.type, p.options?.host, p.options?.port, p.options?.user])))
        if (state === this.displayed) { return }
        const launch = p => 'profile "@id:' + Buffer.from(p.id, 'utf8').toString('base64url') + '"'

        if (this.hostApp.platform === Platform.Windows) {
            this.electron.app.setJumpList([
                {
                    type: 'custom',
                    name: this.translate.instant('Recent'),
                    items: recentProfiles.map(profile => ({
                        type: 'task',
                        program: process.execPath,
                        args: launch(profile),
                        title: profile.name,
                        iconPath: process.execPath,
                        iconIndex: 0,
                    })),
                },
                {
                    type: 'custom',
                    name: this.translate.instant('Profiles'),
                    items: profiles.map(profile => ({
                        type: 'task', program: process.execPath,
                        args: launch(profile),
                        title: profile.name,
                        iconPath: process.execPath,
                        iconIndex: 0,
                    })),
                },
            ])
        }
        if (this.hostApp.platform === Platform.macOS) {
            this.electron.app.dock?.setMenu(this.electron.Menu.buildFromTemplate(
                [
                    ...[...recentProfiles, ...profiles].map(profile => ({
                        label: profile.name,
                        click: () => this.zone.run(async () => {
                            const current = (await this.profilesService.getProfiles()).find(p => p.id === profile.id)
                            if (current && eligible(current)) { await this.profilesService.openNewTabForProfile(current) }
                        }),
                    })),
                    {
                        label: this.translate.instant('New Window'),
                        click: () => this.zone.run(() => this.hostApp.newWindow()),
                    },
                ],
            ))
        }
        this.displayed = state
    }
}
