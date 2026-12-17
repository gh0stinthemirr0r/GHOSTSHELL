import { Injectable, NgZone } from '@angular/core'
import { BehaviorSubject, Observable } from 'rxjs'
import { ConfigService } from 'ghostshell-core'
import { FxPreset, Intensity, NO_FX, PACK_PRESETS, scalePreset } from './presets'
import { PostFxRenderer } from './postfx.renderer'

export interface FxTickable {
    /** Called from the shared animation loop; return false when nothing animated */
    tick: (now: number) => boolean
}

/**
 * GhostFX central service (F-203, F-210, F-211):
 *  - resolves the effective preset (theme pack × intensity × user overrides),
 *  - runs the performance/safety governor (reduced motion, Focus intensity,
 *    window visibility, battery saver),
 *  - owns the single shared WebGL post-processing renderer,
 *  - drives one requestAnimationFrame loop for every pane (capped FPS).
 */
@Injectable({ providedIn: 'root' })
export class FxService {
    readonly renderer = new PostFxRenderer()
    get preset$ (): Observable<FxPreset> { return this.preset }
    private preset = new BehaviorSubject<FxPreset>(NO_FX)
    private tickables = new Set<FxTickable>()
    private loopRunning = false
    private lastTick = 0
    private onBattery = false
    private windowFocused = document.hasFocus()
    private reducedMotion = false
    readonly startTime = performance.now()
    devHudElement: HTMLElement | null = null
    frameCounter = 0

    constructor (
        private config: ConfigService,
        private zone: NgZone,
    ) {
        const motion = window.matchMedia('(prefers-reduced-motion: reduce)')
        this.reducedMotion = motion.matches
        motion.addEventListener('change', () => {
            this.reducedMotion = motion.matches
            this.recompute()
        })
        window.addEventListener('focus', () => {
            this.windowFocused = true
            this.wake()
        })
        window.addEventListener('blur', () => {
            this.windowFocused = false
        })
        document.addEventListener('visibilitychange', () => this.wake())
        const nav = navigator as any
        nav.getBattery?.().then((battery: any) => {
            const update = () => {
                this.onBattery = !battery.charging
                this.recompute()
            }
            battery.addEventListener('chargingchange', update)
            update()
        }).catch(() => null)

        config.ready$.toPromise().then(() => {
            this.recompute()
            config.changed$.subscribe(() => this.recompute())
        })
        // theme packs mark calm packs on <body> (after config changes): follow them
        let calm = document.body.classList.contains('gs-calm')
        new MutationObserver(() => {
            if (calm !== document.body.classList.contains('gs-calm')) {
                calm = !calm
                this.recompute()
            }
        }).observe(document.body, { attributes: true, attributeFilter: ['class'] })
    }

    get store (): any {
        return this.config.store?.fx ?? {}
    }

    get enabled (): boolean {
        return !!this.config.store && this.store.enabled !== false
    }

    /**
     * The intensity effects run at. Calm theme packs (editor classics, business, standard, high
     * contrast) keep the terminal clean at Subtle; Full and Overdrive still apply.
     */
    get intensity (): Intensity {
        const chosen: Intensity = this.config.store?.appearance?.themeIntensity ?? 'subtle'
        return chosen === 'subtle' && document.body.classList.contains('gs-calm') ? 'focus' : chosen
    }

    /** True when animation (as opposed to static styling) is permitted */
    get motionAllowed (): boolean {
        return this.enabled
            && !this.reducedMotion
            && this.config.store?.accessibility?.animations !== false
            && this.intensity !== 'focus'
            && !(this.onBattery && this.store.pauseOnBattery !== false)
    }

    get postProcessingEnabled (): boolean {
        const mode = this.store.postProcessing ?? 'auto'
        if (!this.enabled || mode === 'off' || this.intensity === 'focus') {
            return false
        }
        return this.renderer.available
    }

    get accent (): string[] {
        const style = getComputedStyle(document.documentElement)
        return [1, 2, 3].map(i => style.getPropertyValue(`--gs-accent-${i}`).trim() || '#00f0ff')
    }

    get current (): FxPreset {
        return this.preset.value
    }

    private recompute (): void {
        if (!this.config.store) {
            return
        }
        if (!this.enabled) {
            this.preset.next(NO_FX)
            return
        }
        const packId = this.store.preset === 'pack' || !this.store.preset
            ? this.config.store.appearance?.themePack ?? 'spectral'
            : this.store.preset
        const base = (PACK_PRESETS as Partial<Record<string, FxPreset>>)[packId] ?? PACK_PRESETS.spectral
        const scaled = scalePreset(base, this.intensity)
        const overrides = this.store.overrides ?? {}
        const merged: FxPreset = { ...scaled }
        for (const [k, v] of Object.entries(overrides)) {
            if (v !== null && v !== undefined && k in merged) {
                (merged as any)[k] = v
            }
        }
        if (this.intensity === 'focus') {
            Object.assign(merged, NO_FX)
        }
        if (this.reducedMotion || this.config.store.accessibility?.animations === false) {
            // static equivalents only (F-211): keep glow and tint, drop animated grain
            merged.grain = 0
            merged.sparks = false
        }
        this.preset.next(merged)
        this.wake()
    }

    register (t: FxTickable): void {
        this.tickables.add(t)
        this.wake()
    }

    unregister (t: FxTickable): void {
        this.tickables.delete(t)
    }

    get fpsCap (): number {
        const cap = parseInt(this.store.fpsCap ?? 30)
        return this.windowFocused ? cap : Math.min(cap, 10)
    }

    /** Ensure the shared loop is running */
    wake (): void {
        if (this.loopRunning || document.hidden) {
            return
        }
        this.loopRunning = true
        this.zone.runOutsideAngular(() => requestAnimationFrame(t => this.loop(t)))
    }

    private loop (now: number): void {
        if (document.hidden) {
            this.loopRunning = false
            return
        }
        const minDelta = 1000 / Math.max(1, this.fpsCap)
        let animating = false
        if (now - this.lastTick >= minDelta - 1) {
            this.lastTick = now
            for (const t of this.tickables) {
                try {
                    animating = t.tick(now) || animating
                } catch (e) {
                    console.error('GhostFX tick failed', e)
                }
            }
            this.frameCounter++
        } else {
            animating = true
        }
        if (animating && this.motionAllowed) {
            requestAnimationFrame(t => this.loop(t))
        } else {
            this.loopRunning = false
        }
    }

    time (): number {
        return (performance.now() - this.startTime) / 1000
    }
}
