import { Component } from '@angular/core'
import { AppService, ConfigService } from 'ghostshell-core'
import { SettingsTabComponent } from 'ghostshell-settings'
import { PackAesthetic, ThemeIntensity, ThemePack } from '../packs'
import { ThemePackService } from '../themePack.service'

/** Groups in the theme list, in this order */
const GROUP_NAMES: Record<PackAesthetic, string> = {
    signature: 'GHOSTSHELL',
    cyberpunk: 'Cyberpunk',
    synthwave: 'Synthwave',
    vaporwave: 'Vaporwave',
    retro: 'Retro terminal',
    popular: 'Editor classics',
    standard: 'Standard',
    light: 'Light',
    business: 'Business',
    'high-contrast': 'High contrast',
}

/**
 * Theme pack and effects choice on the welcome tab (F-202), so a new user can pick a look
 * straight away. Both apply at once; the full gallery is one click away in Settings → NEON GRID.
 * @hidden
 */
@Component({
    selector: 'neon-grid-welcome-section',
    templateUrl: './welcomeThemeSection.component.pug',
})
export class WelcomeThemeSectionComponent {
    groups: { name: string, packs: ThemePack[] }[]
    intensities: { id: ThemeIntensity, name: string }[] = [
        { id: 'focus', name: 'Focus' },
        { id: 'subtle', name: 'Subtle' },
        { id: 'full', name: 'Full' },
        { id: 'overdrive', name: 'Overdrive' },
    ]

    constructor (
        public themePacks: ThemePackService,
        public config: ConfigService,
        private app: AppService,
    ) {
        this.groups = (Object.keys(GROUP_NAMES) as PackAesthetic[])
            .map(aesthetic => ({ name: GROUP_NAMES[aesthetic], packs: themePacks.packs.filter(p => p.aesthetic === aesthetic) }))
            .filter(group => group.packs.length)
    }

    get packId (): string {
        return this.themePacks.activePack.id
    }

    set packId (id: string) {
        this.themePacks.selectPack(id)
    }

    get intensity (): ThemeIntensity {
        return this.themePacks.intensity
    }

    set intensity (value: ThemeIntensity) {
        this.themePacks.setIntensity(value)
    }

    /** The gallery with previews and filters, plus frame, tab and effect settings */
    openSettings (): void {
        const open = this.app.tabs.find((tab): tab is SettingsTabComponent => tab instanceof SettingsTabComponent)
        if (open) {
            open.activeTab = 'neon-grid'
            this.app.selectTab(open)
        } else {
            this.app.openNewTabRaw({ type: SettingsTabComponent, inputs: { activeTab: 'neon-grid' } })
        }
    }
}
