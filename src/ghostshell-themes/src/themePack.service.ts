import { Injectable, NgZone } from '@angular/core'
import { ConfigService, PlatformService, SelectorService, TerminalColorScheme, ThemesService } from 'ghostshell-core'
import { THEME_PACKS, ThemePack, findPack, DAYLIGHT_GLITCH, ThemeIntensity, DEFAULT_PACK_ID, AESTHETIC_NAMES } from './packs'
import { edgeCycle, edgeKeyframes, relativeLuminance } from './edge'

/** Names of stock schemes that a theme pack may replace on first run */
const STOCK_SCHEME_NAMES = ['GhostShell Default', 'Tabby Default', 'Tabby Classic', 'GHOSTSHELL Spectral']

/**
 * Applies NEON GRID theme packs (F-202): writes the pack palettes into the terminal
 * color scheme settings when the pack changes, and exposes the pack's accents,
 * gradient and typography to the NEON GRID stylesheet through CSS custom properties
 * and body classes.
 */
@Injectable({ providedIn: 'root' })
export class ThemePackService {
    private bodyClasses: string[] = []
    private edgeKeyframes = ''

    constructor (
        private config: ConfigService,
        private zone: NgZone,
        private selector: SelectorService,
        private themes: ThemesService,
        platform: PlatformService,
    ) {
        config.ready$.toPromise().then(() => {
            this.sync()
            config.changed$.subscribe(() => this.sync())
            // the edge colors follow the background, which can switch with the system theme
            platform.themeChanged$.subscribe(() => this.sync())
        })
        window.addEventListener('blur', () => document.body.classList.add('gs-window-blurred'))
        window.addEventListener('focus', () => {
            document.body.classList.remove('gs-window-blurred')
            this.alignEdgeAnimations()
        })
        // a bar under a tab starts its color drift when it appears: move it to where the edge is
        zone.runOutsideAngular(() => document.addEventListener('animationstart', e => {
            if (e.animationName === 'gs-edge-cycle') {
                this.alignEdgeAnimations()
            }
        }, true))
        const motion = window.matchMedia('(prefers-reduced-motion: reduce)')
        const applyMotion = () => document.body.classList.toggle('gs-reduced-motion', motion.matches)
        motion.addEventListener('change', applyMotion)
        applyMotion()
    }

    get packs (): ThemePack[] {
        return THEME_PACKS
    }

    get activePack (): ThemePack {
        return findPack(this.config.store?.appearance?.themePack)
    }

    get intensity (): ThemeIntensity {
        return this.config.store?.appearance?.themeIntensity ?? 'subtle'
    }

    /** Select a pack and persist it (palettes are written by sync()) */
    selectPack (id: string): void {
        this.config.store.appearance.themePack = id
        this.config.save()
    }

    /** Fuzzy picker over every pack, grouped by style */
    async pick (): Promise<void> {
        const active = this.activePack.id
        await this.selector.show('Theme pack', THEME_PACKS.map(pack => ({
            name: pack.name,
            description: `${pack.id === active ? 'current · ' : ''}${pack.tagline}`,
            group: AESTHETIC_NAMES[pack.aesthetic],
            color: pack.accents[0],
            callback: () => this.selectPack(pack.id),
        }))).catch(() => null)
    }

    setIntensity (intensity: ThemeIntensity): void {
        this.config.store.appearance.themeIntensity = intensity
        this.config.save()
    }

    cyclePack (): void {
        const index = THEME_PACKS.findIndex(p => p.id === this.activePack.id)
        this.selectPack(THEME_PACKS[(index + 1) % THEME_PACKS.length].id)
    }

    toggleFocus (): void {
        const store = this.config.store.ghostshell
        if (this.intensity === 'focus') {
            this.setIntensity(store.intensityBeforeFocus ?? 'subtle')
        } else {
            store.intensityBeforeFocus = this.intensity
            this.setIntensity('focus')
        }
    }

    private sync (): void {
        const pack = this.activePack
        const store = this.config.store
        if (store.ghostshell.appliedThemePack !== pack.id) {
            this.writePalettes(pack, store.ghostshell.appliedThemePack === null)
            store.ghostshell.appliedThemePack = pack.id
            if (store.appearance.theme !== 'NEON GRID') {
                store.appearance.theme = 'NEON GRID'
            }
            this.zone.runOutsideAngular(() => setTimeout(() => this.config.save()))
        }
        this.applyChrome(pack)
    }

    private writePalettes (pack: ThemePack, firstRun: boolean): void {
        const terminal = this.config.store.terminal
        if (firstRun && !STOCK_SCHEME_NAMES.includes(terminal.colorScheme?.name)) {
            // keep a palette the user brought along (e.g. imported from Tabby)
            return
        }
        terminal.colorScheme = this.cloneScheme(pack.dark)
        terminal.lightColorScheme = this.cloneScheme(pack.light ?? DAYLIGHT_GLITCH)
    }

    private cloneScheme (scheme: TerminalColorScheme): TerminalColorScheme {
        return { ...scheme, colors: [...scheme.colors] }
    }

    private applyChrome (pack: ThemePack): void {
        const root = document.documentElement.style
        const [a1, a2, a3] = pack.accents
        root.setProperty('--gs-accent-1', a1)
        root.setProperty('--gs-accent-2', a2)
        root.setProperty('--gs-accent-3', a3)
        root.setProperty('--gs-gradient', `linear-gradient(90deg, ${pack.gradient.join(', ')})`)
        root.setProperty('--gs-gradient-stops', pack.gradient.join(', '))
        root.setProperty('--gs-danger', pack.danger)
        root.setProperty('--gs-warning', pack.warning)
        root.setProperty('--gs-success', pack.success)
        root.setProperty('--gs-display-font', pack.displayFont)
        root.setProperty('--gs-ui-font', pack.uiFont)

        const appearance = this.config.store.appearance
        const tabStyle = appearance.tabStyle === 'pack' ? pack.tabStyle : appearance.tabStyle
        const frameStyle = appearance.frameStyle === 'pack' ? pack.frameStyle : appearance.frameStyle
        const background = this.themes._getActiveColorScheme()?.background ?? pack.dark.background
        const classes = [
            'gs-neon-grid',
            `gs-pack-${pack.id}`,
            `gs-aesthetic-${pack.aesthetic}`,
            `gs-tabs-${tabStyle}`,
            `gs-frame-${frameStyle}`,
            `gs-intensity-${this.intensity}`,
            ...pack.calm ? ['gs-calm'] : [],
            ...relativeLuminance(background) >= 0.18 ? ['gs-light-chrome'] : [],
        ]
        if (classes.join() !== this.bodyClasses.join()) {
            document.body.classList.remove(...this.bodyClasses)
            document.body.classList.add(...classes)
            this.bodyClasses = classes
        }
        this.syncRace(frameStyle === 'race')
        this.syncEdge(frameStyle === 'neon' ? pack : null, background)
    }

    /**
     * Neon edge: a solid line round the window that drifts through the pack's accents, each one
     * tuned to stand out on the current background (see edge.ts). The keyframes are generated
     * per pack and background; the stylesheet animates them and stops them for Focus, reduced
     * motion and the Animations switch.
     */
    private syncEdge (pack: ThemePack|null, background: string): void {
        let style = document.querySelector('style#gs-edge-keyframes')
        if (!pack) {
            style?.remove()
            this.edgeKeyframes = ''
            return
        }
        const stops = edgeCycle(pack.accents, background)
        const css = edgeKeyframes('gs-edge-cycle', stops)
        // the color the line keeps when it is not drifting
        document.documentElement.style.setProperty('--gs-edge-static', stops[0])
        if (css === this.edgeKeyframes && style) {
            return
        }
        if (!style) {
            style = document.createElement('style')
            style.id = 'gs-edge-keyframes'
            document.head.appendChild(style)
        }
        style.textContent = css
        this.edgeKeyframes = css
    }

    /**
     * The window edge and the bars under the tabs run the same keyframes but start at different
     * times (a tab's bar starts when the tab becomes active). Put them all on the edge's phase so
     * they always show the same color.
     */
    private alignEdgeAnimations (): void {
        const cycles = document.getAnimations().filter((a): a is CSSAnimation => a instanceof CSSAnimation && a.animationName === 'gs-edge-cycle')
        const edge = cycles.find(a => a.effect instanceof KeyframeEffect && a.effect.target?.localName === 'app-root' && a.effect.pseudoElement === '::after')
        const time = edge?.currentTime ?? null
        if (time === null) {
            return
        }
        for (const a of cycles) {
            if (a !== edge && a.currentTime !== time) {
                // setting the time keeps CSS in charge of pausing (blurred window) and stopping (Focus)
                a.currentTime = time
            }
        }
    }

    /**
     * Racing lights: small glowing streaks that follow the window edge (CSS motion path), in the
     * pack's accent colors. More of them, and faster, as the intensity goes up; Focus, reduced
     * motion and the Animations switch leave only the glowing edge.
     */
    private syncRace (enabled: boolean): void {
        let race = document.querySelector('body > .gs-race') as HTMLElement|null
        if (!enabled) {
            race?.remove()
            return
        }
        const counts: Record<ThemeIntensity, number> = { focus: 3, subtle: 3, full: 4, overdrive: 6 }
        const count = counts[this.intensity]
        if (race && race.childElementCount === count) {
            return
        }
        race?.remove()
        race = document.createElement('div')
        race.className = 'gs-race'
        race.setAttribute('aria-hidden', 'true')
        for (let i = 0; i < count; i++) {
            const light = document.createElement('div')
            light.className = 'gs-race-light'
            light.style.setProperty('--race-color', `var(--gs-accent-${i % 3 + 1})`)
            light.style.setProperty('--race-phase', String(i / count))
            race.appendChild(light)
        }
        document.body.appendChild(race)
    }

    static get defaultPackId (): string {
        return DEFAULT_PACK_ID
    }
}
