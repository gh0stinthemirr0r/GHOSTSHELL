import { Component, HostBinding } from '@angular/core'
import { ConfigService } from 'ghostshell-core'
import { ThemePackService } from '../themePack.service'
import { AESTHETIC_NAMES, INTENSITIES, PACK_CATEGORIES, ThemePack } from '../packs'

/** @hidden */
@Component({
    templateUrl: './neonGridSettingsTab.component.pug',
    styleUrls: ['./neonGridSettingsTab.component.scss'],
})
export class NeonGridSettingsTabComponent {
    intensities = INTENSITIES
    tabStyles = ['pack', 'angled', 'rounded', 'flat']
    frameStyles = ['pack', 'neon', 'race', 'sweep', 'pulse', 'gradient', 'solid', 'none']

    categories = PACK_CATEGORIES
    category = 'all'
    search = ''
    aestheticNames = AESTHETIC_NAMES

    @HostBinding('class.content-box') true

    constructor (
        public config: ConfigService,
        public packs: ThemePackService,
    ) { }

    countIn (id: string): number {
        const category = PACK_CATEGORIES.find(c => c.id === id)!
        return this.packs.packs.filter(category.matches).length
    }

    get visiblePacks (): ThemePack[] {
        const category = PACK_CATEGORIES.find(c => c.id === this.category) ?? PACK_CATEGORIES[0]
        const words = this.search.toLowerCase().split(/\s+/).filter(Boolean)
        return this.packs.packs.filter(p => category.matches(p) && words.every(w =>
            `${p.name} ${p.tagline} ${AESTHETIC_NAMES[p.aesthetic]} ${p.credit ?? ''}`.toLowerCase().includes(w)))
    }

    previewBackground (pack: ThemePack): string {
        return pack.dark.background
    }

    previewSwatches (pack: ThemePack): string[] {
        return pack.dark.colors.slice(1, 7)
    }

    gradientOf (pack: ThemePack): string {
        return `linear-gradient(90deg, ${pack.gradient.join(', ')})`
    }

    save (): void {
        this.config.save()
    }
}
