/**
 * GhostFX presets per NEON GRID theme pack (design/NEON-GRID-Design-Language.md §8–9).
 * Values are for "Full" intensity; scalePreset() derives Subtle / Overdrive / Focus.
 */
export type AmbientKind = 'none' | 'spectral-mist' | 'grid-horizon' | 'vapor-grid' | 'starfield' | 'glyph-rain' | 'skyline'
export type Intensity = 'focus' | 'subtle' | 'full' | 'overdrive'

export interface FxPreset {
    /** Additive glow strength, 0..1 */
    bloom: number
    /** Luminance where glow starts, 0..1 */
    bloomThreshold: number
    /** Scanline darkening, 0..0.5 */
    scanlines: number
    /** Chromatic aberration in device pixels at the corners, 0..4 */
    chromatic: number
    /** Corner darkening, 0..0.7 */
    vignette: number
    /** Film / VHS grain on glyphs, 0..0.3 */
    grain: number
    /** Cursor halo, 0..1 */
    cursorGlow: number
    ambient: AmbientKind
    /** Opacity of the ambient layer behind text, 0..0.6 */
    ambientOpacity: number
    /** Ambient animation speed, 0..1 */
    ambientSpeed: number
    /** Typing sparks (Overdrive only) */
    sparks: boolean
}

export const NO_FX: FxPreset = {
    bloom: 0, bloomThreshold: 1, scanlines: 0, chromatic: 0, vignette: 0, grain: 0, cursorGlow: 0,
    ambient: 'none', ambientOpacity: 0, ambientSpeed: 0, sparks: false,
}

export const PACK_PRESETS: Record<string, FxPreset> = {
    spectral: {
        bloom: 0.42, bloomThreshold: 0.45, scanlines: 0.10, chromatic: 1.2, vignette: 0.28, grain: 0.03, cursorGlow: 0.7,
        ambient: 'spectral-mist', ambientOpacity: 0.55, ambientSpeed: 0.3, sparks: false,
    },
    'neon-ronin': {
        bloom: 0.32, bloomThreshold: 0.5, scanlines: 0.06, chromatic: 2.2, vignette: 0.32, grain: 0.05, cursorGlow: 0.6,
        ambient: 'skyline', ambientOpacity: 0.5, ambientSpeed: 0.35, sparks: false,
    },
    'chrome-sunset': {
        bloom: 0.5, bloomThreshold: 0.42, scanlines: 0.18, chromatic: 1.4, vignette: 0.35, grain: 0.04, cursorGlow: 0.65,
        ambient: 'grid-horizon', ambientOpacity: 0.6, ambientSpeed: 0.4, sparks: false,
    },
    'palm-mall-95': {
        bloom: 0.36, bloomThreshold: 0.5, scanlines: 0.12, chromatic: 1.8, vignette: 0.25, grain: 0.12, cursorGlow: 0.55,
        ambient: 'vapor-grid', ambientOpacity: 0.55, ambientSpeed: 0.25, sparks: false,
    },
    'acid-rain': {
        bloom: 0.38, bloomThreshold: 0.45, scanlines: 0.08, chromatic: 1.0, vignette: 0.3, grain: 0.05, cursorGlow: 0.6,
        ambient: 'glyph-rain', ambientOpacity: 0.5, ambientSpeed: 0.45, sparks: false,
    },
    'midnight-arcade': {
        bloom: 0.46, bloomThreshold: 0.42, scanlines: 0.3, chromatic: 1.2, vignette: 0.38, grain: 0.04, cursorGlow: 0.65,
        ambient: 'starfield', ambientOpacity: 0.55, ambientSpeed: 0.4, sparks: false,
    },
    'daylight-glitch': {
        bloom: 0, bloomThreshold: 1, scanlines: 0, chromatic: 0, vignette: 0, grain: 0, cursorGlow: 0.25,
        ambient: 'none', ambientOpacity: 0, ambientSpeed: 0, sparks: false,
    },
}

const SCALE: Record<Intensity, number> = { focus: 0, subtle: 0.6, full: 1, overdrive: 1.35 }

export function scalePreset (base: FxPreset, intensity: Intensity): FxPreset {
    if (intensity === 'focus') {
        return { ...NO_FX }
    }
    const k = SCALE[intensity]
    const clamp = (v: number, max: number) => Math.max(0, Math.min(max, v))
    return {
        bloom: clamp(base.bloom * k, 1),
        bloomThreshold: base.bloomThreshold,
        scanlines: clamp(base.scanlines * k, 0.5),
        chromatic: clamp(base.chromatic * k, 4),
        vignette: clamp(base.vignette * (intensity === 'subtle' ? 0.8 : 1), 0.7),
        grain: clamp(base.grain * k, 0.3),
        cursorGlow: clamp(base.cursorGlow * (intensity === 'subtle' ? 0.85 : 1), 1),
        ambient: base.ambient,
        ambientOpacity: clamp(base.ambientOpacity * (intensity === 'subtle' ? 0.8 : k), 0.75),
        ambientSpeed: clamp(base.ambientSpeed * (intensity === 'subtle' ? 0.6 : k), 1),
        sparks: intensity === 'overdrive',
    }
}

export const AMBIENT_KINDS: { id: AmbientKind, name: string }[] = [
    { id: 'none', name: 'None' },
    { id: 'spectral-mist', name: 'Spectral mist' },
    { id: 'grid-horizon', name: 'Synthwave grid horizon' },
    { id: 'vapor-grid', name: 'Vaporwave checker floor' },
    { id: 'starfield', name: 'Starfield' },
    { id: 'glyph-rain', name: 'Glyph rain' },
    { id: 'skyline', name: 'Neon skyline' },
]
