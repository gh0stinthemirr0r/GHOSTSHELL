/**
 * The neon edge: a solid line around the window whose color drifts through the pack's accents.
 *
 * The colors are tuned to each theme. Every one keeps a minimum contrast with the theme's
 * background (WCAG non-text contrast, raised for dark themes so the line reads as neon): accents
 * are lightened on dark backgrounds and deepened on light ones, keeping their hue and chroma.
 * The drift between two accents follows the hue wheel (OKLCH), so it never washes out to grey
 * halfway. Pure and unit-tested; ThemePackService turns the cycle into CSS keyframes.
 */

/** OKLCH: lightness 0–1, chroma, hue in degrees */
export interface Oklch {
    l: number
    c: number
    h: number
}

const toLinear = (v: number) => v <= 0.04045 ? v / 12.92 : ((v + 0.055) / 1.055) ** 2.4
const toGamma = (v: number) => v <= 0.0031308 ? 12.92 * v : 1.055 * v ** (1 / 2.4) - 0.055

function parseHex (hex: string): [number, number, number] {
    const c = hex.replace('#', '')
    return [0, 2, 4].map(i => parseInt(c.slice(i, i + 2), 16) / 255) as [number, number, number]
}

/** WCAG relative luminance of #rrggbb */
export function relativeLuminance (hex: string): number {
    const [r, g, b] = parseHex(hex).map(toLinear)
    return 0.2126 * r + 0.7152 * g + 0.0722 * b
}

/** WCAG contrast ratio, 1–21 */
export function contrastRatio (a: string, b: string): number {
    const [hi, lo] = [relativeLuminance(a), relativeLuminance(b)].sort((x, y) => y - x)
    return (hi + 0.05) / (lo + 0.05)
}

export function hexToOklch (hex: string): Oklch {
    const [r, g, b] = parseHex(hex).map(toLinear)
    const l = Math.cbrt(0.4122214708 * r + 0.5363325363 * g + 0.0514459929 * b)
    const m = Math.cbrt(0.2119034982 * r + 0.6806995451 * g + 0.1073969566 * b)
    const s = Math.cbrt(0.0883024619 * r + 0.2817188376 * g + 0.6299787005 * b)
    const L = 0.2104542553 * l + 0.7936177850 * m - 0.0040720468 * s
    const A = 1.9779984951 * l - 2.4285922050 * m + 0.4505937099 * s
    const B = 0.0259040371 * l + 0.7827717662 * m - 0.8086757660 * s
    return { l: L, c: Math.hypot(A, B), h: (Math.atan2(B, A) * 180 / Math.PI + 360) % 360 }
}

/** Linear sRGB of an OKLCH color; may fall outside 0–1 when the color is out of gamut */
function oklchToLinear ({ l, c, h }: Oklch): [number, number, number] {
    const A = c * Math.cos(h * Math.PI / 180)
    const B = c * Math.sin(h * Math.PI / 180)
    const l3 = (l + 0.3963377774 * A + 0.2158037573 * B) ** 3
    const m3 = (l - 0.1055613458 * A - 0.0638541728 * B) ** 3
    const s3 = (l - 0.0894841775 * A - 1.2914855480 * B) ** 3
    return [
        4.0767416621 * l3 - 3.3077115913 * m3 + 0.2309699292 * s3,
        -1.2684380046 * l3 + 2.6097574011 * m3 - 0.3413193965 * s3,
        -0.0041960863 * l3 - 0.7034186147 * m3 + 1.7076147010 * s3,
    ]
}

const inGamut = (rgb: number[]) => rgb.every(v => v >= -1e-4 && v <= 1 + 1e-4)

/** #rrggbb of an OKLCH color, reducing chroma (keeping lightness and hue) to fit sRGB */
export function oklchToHex (color: Oklch): string {
    let rgb = oklchToLinear(color)
    if (!inGamut(rgb)) {
        let lo = 0
        let hi = color.c
        for (let i = 0; i < 24; i++) {
            const mid = (lo + hi) / 2
            if (inGamut(oklchToLinear({ ...color, c: mid }))) {
                lo = mid
            } else {
                hi = mid
            }
        }
        rgb = oklchToLinear({ ...color, c: lo })
    }
    return '#' + rgb.map(v => Math.round(Math.min(1, Math.max(0, toGamma(Math.min(1, Math.max(0, v))))) * 255).toString(16).padStart(2, '0')).join('')
}

/** Contrast the edge keeps with the background: neon-bright on dark themes, clearly visible on light ones */
export function edgeContrastTarget (background: string): number {
    return relativeLuminance(background) < 0.18 ? 4.5 : 3
}

/** Lighten (dark background) or deepen (light background) a color until it stands out enough */
export function tuneForBackground (hex: string, background: string, target = edgeContrastTarget(background)): string {
    const color = hexToOklch(hex)
    const lighten = relativeLuminance(background) < 0.18
    let out = oklchToHex(color)
    for (let i = 0; i < 100 && contrastRatio(out, background) < target; i++) {
        color.l = lighten ? Math.min(1, color.l + 0.01) : Math.max(0, color.l - 0.01)
        out = oklchToHex(color)
    }
    return out
}

/** A step between two colors along the shorter way round the hue wheel */
export function mixOklch (a: Oklch, b: Oklch, t: number): Oklch {
    // a nearly grey color has no real hue: take the other one's, so the drift does not swing round the wheel
    const ha = a.c < 0.02 ? b.h : a.h
    const hb = b.c < 0.02 ? a.h : b.h
    const turn = ((hb - ha + 540) % 360) - 180
    return { l: a.l + (b.l - a.l) * t, c: a.c + (b.c - a.c) * t, h: (ha + turn * t + 360) % 360 }
}

/**
 * The colors the edge drifts through, oldest first: `stepsPerColor` stops from each accent to
 * the next, wrapping round to the first. Every stop is tuned to the background.
 */
export function edgeCycle (accents: string[], background: string, stepsPerColor = 8): string[] {
    const base = accents.map(a => hexToOklch(tuneForBackground(a, background)))
    const stops: string[] = []
    base.forEach((from, i) => {
        const to = base[(i + 1) % base.length]
        for (let s = 0; s < stepsPerColor; s++) {
            stops.push(tuneForBackground(oklchToHex(mixOklch(from, to, s / stepsPerColor)), background))
        }
    })
    return stops
}

/** CSS keyframes that walk the custom property `--gs-edge-color` through the stops and back to the first */
export function edgeKeyframes (name: string, stops: string[]): string {
    const frames = stops.map((color, i) => `${+(i / stops.length * 100).toFixed(3)}% { --gs-edge-color: ${color}; }`)
    return `@keyframes ${name} { ${frames.join(' ')} 100% { --gs-edge-color: ${stops[0]}; } }`
}
