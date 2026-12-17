import { Component, HostBinding } from '@angular/core'
import { ConfigService } from 'ghostshell-core'
import { FxService } from '../fx.service'
import { AMBIENT_KINDS, FxPreset } from '../presets'

interface SliderSpec {
    key: keyof FxPreset
    label: string
    description: string
    max: number
    step: number
}

/** @hidden */
@Component({
    templateUrl: './ghostFxSettingsTab.component.pug',
})
export class GhostFxSettingsTabComponent {
    ambientKinds = AMBIENT_KINDS
    sliders: SliderSpec[] = [
        { key: 'bloom', label: 'Bloom', description: 'Neon glow around bright glyphs', max: 1, step: 0.02 },
        { key: 'scanlines', label: 'Scanlines', description: 'CRT line structure', max: 0.5, step: 0.01 },
        { key: 'chromatic', label: 'Chromatic aberration', description: 'RGB fringe toward the edges (pixels)', max: 4, step: 0.1 },
        { key: 'vignette', label: 'Vignette', description: 'Darkened corners', max: 0.7, step: 0.01 },
        { key: 'grain', label: 'Grain', description: 'Film / VHS noise on text', max: 0.3, step: 0.01 },
        { key: 'cursorGlow', label: 'Cursor glow', description: 'Halo around the cursor', max: 1, step: 0.02 },
        { key: 'ambientOpacity', label: 'Ambient opacity', description: 'Strength of the background layer', max: 0.75, step: 0.01 },
        { key: 'ambientSpeed', label: 'Ambient speed', description: 'Animation speed of the background', max: 1, step: 0.02 },
    ]

    events = [
        { key: 'connect', label: 'Connect materialize' },
        { key: 'disconnect', label: 'Disconnect static' },
        { key: 'bell', label: 'Bell pulse' },
        { key: 'commandError', label: 'Failed-command glitch' },
        { key: 'longCommand', label: 'Long-command completion pulse and notification' },
        { key: 'production', label: 'Production host danger frame' },
    ]

    @HostBinding('class.content-box') true

    constructor (
        public config: ConfigService,
        public fx: FxService,
    ) { }

    get overrides (): any {
        return this.config.store.fx.overrides
    }

    effective (key: keyof FxPreset): number {
        return this.fx.current[key] as number
    }

    setOverride (key: string, value: number | string | null): void {
        this.overrides[key] = value === '' ? null : value
        this.config.save()
    }

    resetOverrides (): void {
        for (const key of Object.keys(this.overrides)) {
            this.overrides[key] = null
        }
        this.config.save()
    }

    get patterns (): string {
        return (this.config.store.fx.productionPatterns ?? []).join(', ')
    }

    set patterns (value: string) {
        this.config.store.fx.productionPatterns = value.split(',').map(x => x.trim()).filter(Boolean)
        this.config.save()
    }

    get gpuStatus (): string {
        if (!this.fx.renderer.available) {
            return 'WebGL2 unavailable — CSS effects only'
        }
        return `WebGL2 active · last frame ${this.fx.renderer.lastFrameMs.toFixed(2)} ms`
    }

    save (): void {
        this.config.save()
    }
}
