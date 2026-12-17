import { TerminalColorScheme } from 'ghostshell-core'
import { CATALOG_PACKS, isLightScheme } from './catalog'

/**
 * NEON GRID theme packs (F-202). Palettes are specified in
 * docs/ghostshell/design/NEON-GRID-Design-Language.md §3.3 and §8.
 */
export type PackAesthetic = 'signature' | 'cyberpunk' | 'synthwave' | 'vaporwave' | 'retro' | 'light' | 'standard' | 'business' | 'high-contrast' | 'popular'
export type TabStyle = 'angled' | 'rounded' | 'flat'
export type FrameStyle = 'none' | 'solid' | 'gradient' | 'pulse' | 'sweep' | 'race' | 'neon'
export type ThemeIntensity = 'focus' | 'subtle' | 'full' | 'overdrive'

export interface ThemePack {
    id: string
    name: string
    aesthetic: PackAesthetic
    tagline: string
    dark: TerminalColorScheme
    light?: TerminalColorScheme
    /** accent.1, accent.2, accent.3 */
    accents: [string, string, string]
    gradient: string[]
    danger: string
    warning: string
    success: string
    displayFont: string
    uiFont: string
    tabStyle: TabStyle
    frameStyle: FrameStyle
    /** no neon glow in the chrome, and no terminal effects at Subtle: business, high-contrast, standard and editor themes */
    calm?: boolean
    /** attribution for ported palettes */
    credit?: string
}

/** Filters on the NEON GRID settings page; "dark" and "light" go by the terminal background */
export const PACK_CATEGORIES: { id: string, name: string, matches: (p: ThemePack) => boolean }[] = [
    { id: 'all', name: 'All', matches: () => true },
    { id: 'signature', name: 'GHOSTSHELL', matches: p => p.aesthetic === 'signature' },
    { id: 'cyberpunk', name: 'Cyberpunk', matches: p => p.aesthetic === 'cyberpunk' },
    { id: 'synthwave', name: 'Synthwave', matches: p => p.aesthetic === 'synthwave' },
    { id: 'vaporwave', name: 'Vaporwave', matches: p => p.aesthetic === 'vaporwave' },
    { id: 'retro', name: 'Retro terminal', matches: p => p.aesthetic === 'retro' },
    { id: 'popular', name: 'Editor classics', matches: p => !!p.credit && p.aesthetic !== 'standard' },
    { id: 'business', name: 'Business', matches: p => p.aesthetic === 'business' },
    { id: 'high-contrast', name: 'High contrast', matches: p => p.aesthetic === 'high-contrast' },
    { id: 'dark', name: 'Dark', matches: p => !isLightScheme(p.dark) },
    { id: 'light', name: 'Light', matches: p => isLightScheme(p.dark) },
]

export const AESTHETIC_NAMES: Record<PackAesthetic, string> = {
    signature: 'GHOSTSHELL',
    cyberpunk: 'cyberpunk',
    synthwave: 'synthwave',
    vaporwave: 'vaporwave',
    retro: 'retro terminal',
    light: 'light',
    standard: 'standard',
    business: 'business',
    'high-contrast': 'high contrast',
    popular: 'editor classic',
}

const scheme = (name: string, background: string, foreground: string, cursor: string, selection: string, normal: string, bright: string): TerminalColorScheme => ({
    name: `GHOSTSHELL ${name}`,
    background,
    foreground,
    cursor,
    cursorAccent: background,
    selection,
    colors: [...normal.split(' '), ...bright.split(' ')],
})

export const SPECTRAL = scheme('Spectral', '#05060a', '#d6e2ff', '#00f0ff', '#8b5cf659',
    '#0a0e1a #ff3b6b #2bffb1 #ffe45e #3aa8ff #c04bff #00f0ff #c8d3f5',
    '#3b4466 #ff6b8e #6bffcb #fff08a #6ec1ff #d98bff #6bf7ff #f2f6ff')

export const NEON_RONIN = scheme('Neon Ronin', '#0b0b0f', '#e8e6e3', '#f8f32b', '#f8f32b40',
    '#16161d #ff003c #00ff9f #f8f32b #00b8ff #d600ff #00f0ff #d0d0d8',
    '#3a3a4a #ff4d6d #5cffc0 #fcf96b #5cd2ff #e45cff #66f7ff #ffffff')

export const CHROME_SUNSET = scheme('Chrome Sunset', '#1a0b2e', '#f8e9ff', '#ff2e97', '#ff7a184d',
    '#241038 #ff3864 #00f5d4 #ffb627 #6a5cff #ff2e97 #2de2e6 #e7d9f5',
    '#4b2a6b #ff6b8f #5cffe4 #ffd166 #9b8cff #ff6ac1 #7df9ff #ffffff')

export const PALM_MALL_95 = scheme('Palm Mall \'95', '#2b1b3d', '#fbe7f2', '#ff71ce', '#01cdfe4d',
    '#3a2a50 #ff6b9e #05ffa1 #fffb96 #01cdfe #ff71ce #b9f2ff #ede3f7',
    '#5f4b7a #ff9cc2 #7cffd0 #fffdc4 #66e3ff #ffa6e2 #ddfaff #ffffff')

export const ACID_RAIN = scheme('Acid Rain', '#031014', '#cffcef', '#39ff14', '#00ffc640',
    '#062228 #ff4f5e #39ff14 #e6ff4f #1fb6ff #b04bff #00ffc6 #bfefe3',
    '#1e4e57 #ff7a85 #7dff66 #f0ff8a #6bd0ff #cb86ff #6bffe0 #f0fff9')

export const MIDNIGHT_ARCADE = scheme('Midnight Arcade', '#0a0f2c', '#e0e7ff', '#ff2e88', '#4d7cff4d',
    '#121a44 #ff2e63 #3dffb5 #ffe66d #4d7cff #ff2e88 #08f7fe #c9d3ff',
    '#2b3670 #ff6b8b #7cffd1 #fff1a3 #8aa6ff #ff6fae #6bfaff #ffffff')

export const DAYLIGHT_GLITCH = scheme('Daylight Glitch', '#f7f5ff', '#1b1530', '#c2007a', '#00b3c740',
    '#1b1530 #c8002f #007a55 #8a6a00 #0050c8 #9b00b5 #00788a #d9d4ea',
    '#4a4366 #e0204f #00a070 #a88400 #2a73f0 #b92cd4 #009db3 #ffffff')

const DISPLAY = '\'Orbitron\', \'Bahnschrift\', \'Segoe UI Variable Display\', \'Segoe UI\', sans-serif'
const HUD = '\'Rajdhani\', \'Bahnschrift\', \'Segoe UI Variable Text\', \'Segoe UI\', sans-serif'
const RETRO = '\'VT323\', \'Share Tech Mono\', \'Cascadia Mono\', \'Consolas\', monospace'

export const THEME_PACKS: ThemePack[] = [
    {
        id: 'spectral',
        name: 'Spectral',
        aesthetic: 'signature',
        tagline: 'Haunted signal on void black — the GHOSTSHELL signature.',
        dark: SPECTRAL,
        accents: ['#00f0ff', '#8b5cf6', '#ff2bd6'],
        gradient: ['#00f0ff', '#8b5cf6', '#ff2bd6'],
        danger: '#ff3b6b', warning: '#ffe45e', success: '#2bffb1',
        displayFont: DISPLAY, uiFont: HUD,
        tabStyle: 'angled', frameStyle: 'neon',
    },
    {
        id: 'neon-ronin',
        name: 'Neon Ronin',
        aesthetic: 'cyberpunk',
        tagline: 'Rain-soaked megacity HUD in warning yellow and cyan.',
        dark: NEON_RONIN,
        accents: ['#f8f32b', '#00f0ff', '#ff003c'],
        gradient: ['#f8f32b', '#00f0ff'],
        danger: '#ff003c', warning: '#f8f32b', success: '#00ff9f',
        displayFont: HUD, uiFont: HUD,
        tabStyle: 'angled', frameStyle: 'neon',
    },
    {
        id: 'chrome-sunset',
        name: 'Chrome Sunset',
        aesthetic: 'synthwave',
        tagline: 'A night drive into a magenta-to-orange horizon.',
        dark: CHROME_SUNSET,
        accents: ['#ff2e97', '#ffb627', '#6a5cff'],
        gradient: ['#ffb627', '#ff7a18', '#ff2e97', '#6a5cff'],
        danger: '#ff3864', warning: '#ffb627', success: '#00f5d4',
        displayFont: DISPLAY, uiFont: HUD,
        tabStyle: 'angled', frameStyle: 'neon',
    },
    {
        id: 'palm-mall-95',
        name: 'Palm Mall \'95',
        aesthetic: 'vaporwave',
        tagline: 'An empty mall at dusk: pastel neon and VHS haze.',
        dark: PALM_MALL_95,
        accents: ['#ff71ce', '#01cdfe', '#b967ff'],
        gradient: ['#ff71ce', '#b967ff', '#01cdfe'],
        danger: '#ff6b9e', warning: '#fffb96', success: '#05ffa1',
        displayFont: RETRO, uiFont: HUD,
        tabStyle: 'rounded', frameStyle: 'neon',
    },
    {
        id: 'acid-rain',
        name: 'Acid Rain',
        aesthetic: 'cyberpunk',
        tagline: 'Toxic drizzle on glass, glyphs falling in acid green.',
        dark: ACID_RAIN,
        accents: ['#39ff14', '#00ffc6', '#b04bff'],
        gradient: ['#39ff14', '#00ffc6'],
        danger: '#ff4f5e', warning: '#e6ff4f', success: '#39ff14',
        displayFont: RETRO, uiFont: HUD,
        tabStyle: 'flat', frameStyle: 'neon',
    },
    {
        id: 'midnight-arcade',
        name: 'Midnight Arcade',
        aesthetic: 'synthwave',
        tagline: 'A back-room cabinet glowing in hot pink and electric blue.',
        dark: MIDNIGHT_ARCADE,
        accents: ['#ff2e88', '#4d7cff', '#08f7fe'],
        gradient: ['#ff2e88', '#4d7cff', '#08f7fe'],
        danger: '#ff2e63', warning: '#ffe66d', success: '#3dffb5',
        displayFont: DISPLAY, uiFont: HUD,
        tabStyle: 'angled', frameStyle: 'neon',
    },
    {
        id: 'daylight-glitch',
        name: 'Daylight Glitch',
        aesthetic: 'light',
        tagline: 'Accessible light mode with neon trims for daytime.',
        dark: DAYLIGHT_GLITCH,
        light: DAYLIGHT_GLITCH,
        accents: ['#c2007a', '#00788a', '#9b00b5'],
        gradient: ['#c2007a', '#9b00b5', '#00788a'],
        danger: '#c8002f', warning: '#8a6a00', success: '#007a55',
        displayFont: HUD, uiFont: HUD,
        tabStyle: 'flat', frameStyle: 'neon',
    },
    ...CATALOG_PACKS,
]

export const DEFAULT_PACK_ID = 'spectral'

export function findPack (id: string | null | undefined): ThemePack {
    return THEME_PACKS.find(p => p.id === id) ?? THEME_PACKS[0]
}

export const INTENSITIES: { id: ThemeIntensity, name: string, description: string }[] = [
    { id: 'focus', name: 'Focus', description: 'Zero motion. Colors and chrome only.' },
    { id: 'subtle', name: 'Subtle', description: 'Calm glow, gentle ambient motion. The default.' },
    { id: 'full', name: 'Full', description: 'Bloom, scanlines and animated frames.' },
    { id: 'overdrive', name: 'Overdrive', description: 'Everything turned up, including typing sparks.' },
]
