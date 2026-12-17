import type { TerminalColorScheme } from 'ghostshell-core'
import type { PackAesthetic, TabStyle, ThemePack } from './packs'

/**
 * The extended theme catalog (F-202): more cyberpunk, synthwave and vaporwave packs, retro
 * terminals, standard and business themes, high contrast, and ports of popular editor themes.
 *
 * Neon, retro, business and high-contrast palettes are original to GHOSTSHELL. Ports use the
 * palettes their authors publish (all MIT licensed, credited in NOTICE.md); the "Default"
 * palettes are VS Code's terminal defaults (MIT).
 */

// eslint-disable-next-line @typescript-eslint/no-type-alias
type Palette = [background: string, foreground: string, cursor: string, selection: string, normal: string, bright: string]
type Style = 'neon' | 'calm' | 'retro'

interface Entry {
    id: string
    name: string
    aesthetic: PackAesthetic
    tagline: string
    palette: Palette
    /** the light variant used when the app follows a light system theme */
    light?: Palette
    accents: [string, string, string]
    gradient?: string[]
    style: Style
    tabs?: TabStyle
    credit?: string
}

const DISPLAY = '\'Orbitron\', \'Bahnschrift\', \'Segoe UI Variable Display\', \'Segoe UI\', sans-serif'
const HUD = '\'Rajdhani\', \'Bahnschrift\', \'Segoe UI Variable Text\', \'Segoe UI\', sans-serif'
const RETRO = '\'VT323\', \'Share Tech Mono\', \'Cascadia Mono\', \'Consolas\', monospace'
const SYSTEM = '\'Segoe UI Variable Text\', \'Segoe UI\', system-ui, -apple-system, \'Helvetica Neue\', sans-serif'

function scheme (name: string, p: Palette): TerminalColorScheme {
    const [background, foreground, cursor, selection, normal, bright] = p
    return {
        name: `GHOSTSHELL ${name}`,
        background,
        foreground,
        cursor,
        cursorAccent: background,
        selection,
        colors: [...normal.split(' '), ...bright.split(' ')],
    }
}

/** Relative luminance of #rrggbb */
export function luminance (hex: string): number {
    const c = hex.replace('#', '')
    const [r, g, b] = [0, 2, 4].map(i => {
        const v = parseInt(c.slice(i, i + 2), 16) / 255
        return v <= 0.03928 ? v / 12.92 : ((v + 0.055) / 1.055) ** 2.4
    })
    return 0.2126 * r + 0.7152 * g + 0.0722 * b
}

export function isLightScheme (s: TerminalColorScheme): boolean {
    return luminance(s.background) > 0.5
}

function build (e: Entry): ThemePack {
    const dark = scheme(e.name, e.palette)
    const light = e.light ? scheme(`${e.name} (light)`, e.light) : dark
    // status colors: bright ones on dark backgrounds, the deeper normal ones on light
    const onLight = isLightScheme(dark)
    const c = dark.colors
    return {
        id: e.id,
        name: e.name,
        aesthetic: e.aesthetic,
        tagline: e.tagline,
        dark,
        light,
        accents: e.accents,
        gradient: e.gradient ?? [e.accents[0], e.accents[1]],
        danger: onLight ? c[1] : c[9],
        warning: onLight ? c[3] : c[11],
        success: onLight ? c[2] : c[10],
        displayFont: e.style === 'neon' ? DISPLAY : e.style === 'retro' ? RETRO : SYSTEM,
        uiFont: e.style === 'neon' ? HUD : e.style === 'retro' ? RETRO : SYSTEM,
        tabStyle: e.tabs ?? (e.style === 'neon' ? 'angled' : e.style === 'retro' ? 'flat' : 'rounded'),
        // racing neon lights around the window edge, in the pack's own colors
        frameStyle: 'neon',
        calm: e.style === 'calm',
        credit: e.credit,
    }
}

/** A popular theme with a light variant: the dark pack (following the system theme) and a light-only pack */
function pair (dark: Entry, light: Omit<Entry, 'palette'> & { palette: Palette }): Entry[] {
    return [{ ...dark, light: light.palette }, light]
}

const ENTRIES: Entry[] = [
    // ---------------------------------------------------------------- cyberpunk
    {
        id: 'black-ice', name: 'Black ICE', aesthetic: 'cyberpunk', style: 'neon',
        tagline: 'Intrusion countermeasures in frozen cyan on black glass.',
        palette: ['#060913', '#cfe8ff', '#7df9ff', '#2d7bff40',
            '#0e1424 #ff3d5a #3dffb0 #f5e663 #2d7bff #a970ff #7df9ff #b9c7dc',
            '#34405e #ff6f86 #7dffcc #f9f09a #6aa2ff #c7a3ff #b0fcff #f2f8ff'],
        accents: ['#7df9ff', '#2d7bff', '#ff3d5a'],
    },
    {
        id: 'neon-bazaar', name: 'Neon Bazaar', aesthetic: 'cyberpunk', style: 'neon',
        tagline: 'Night market stalls in magenta, saffron and teal.',
        palette: ['#120818', '#f4e4ff', '#ff2fd1', '#ff2fd140',
            '#1e1028 #ff3b5c #00e5c7 #ffb000 #4f7dff #ff2fd1 #3de1ff #d9c6e8',
            '#4a3358 #ff6f88 #5cf2db #ffcc4d #84a3ff #ff70e0 #7deaff #fff4ff'],
        accents: ['#ff2fd1', '#ffb000', '#00e5c7'],
        gradient: ['#ffb000', '#ff2fd1', '#00e5c7'],
    },
    {
        id: 'chrome-alley', name: 'Chrome Alley', aesthetic: 'cyberpunk', style: 'neon',
        tagline: 'Brushed chrome, hazard yellow and a hot pink sign that never sleeps.',
        palette: ['#0e1116', '#e2e6ee', '#fcee0a', '#c0c8d840',
            '#181c24 #ff2a2a #26f7a1 #fcee0a #3fa9ff #ff0090 #00e8ff #c0c8d8',
            '#48505e #ff6060 #6dfcc0 #fdf36b #7cc4ff #ff4db0 #6ff1ff #ffffff'],
        accents: ['#fcee0a', '#c0c8d8', '#ff0090'],
    },
    {
        id: 'zero-day', name: 'Zero Day', aesthetic: 'cyberpunk', style: 'neon',
        tagline: 'Red-team crimson over a cold blue data stream.',
        palette: ['#0a0507', '#f1dfe4', '#ff1e56', '#ff1e5640',
            '#170c10 #ff1e56 #2cf5a0 #ffd23f #00d1ff #c84bff #00ffd5 #d6c3c9',
            '#4a2f37 #ff5c83 #7af9c4 #ffe27f #5ce1ff #da85ff #66ffe6 #ffffff'],
        accents: ['#ff1e56', '#00d1ff', '#ffd23f'],
    },
    {
        id: 'holo-market', name: 'Holo Market', aesthetic: 'cyberpunk', style: 'neon',
        tagline: 'Iridescent holograms flickering over deep navy.',
        palette: ['#0b1026', '#e3ecff', '#00f6ff', '#a259ff40',
            '#151c3a #ff4f7b #b6ff00 #ffe14f #4d8bff #a259ff #00f6ff #c5d0ef',
            '#3d4770 #ff83a2 #d2ff5c #fff08f #85afff #c296ff #6bfbff #ffffff'],
        accents: ['#00f6ff', '#a259ff', '#b6ff00'],
        gradient: ['#00f6ff', '#a259ff', '#b6ff00'],
    },
    {
        id: 'gutter-glow', name: 'Gutter Glow', aesthetic: 'cyberpunk', style: 'neon',
        tagline: 'Sodium streetlights and neon puddles on wet asphalt.',
        palette: ['#0c0d10', '#ece6dc', '#ff8a00', '#ff207940',
            '#18191f #ff2079 #3cf29d #ff8a00 #3d8bff #c45cff #1cf2ff #cfc8bd',
            '#45464f #ff5c9d #7af6bd #ffad4d #79afff #d993ff #6ff7ff #ffffff'],
        accents: ['#ff8a00', '#ff2079', '#1cf2ff'],
    },

    // ---------------------------------------------------------------- synthwave
    {
        id: 'night-drive', name: 'Night Drive', aesthetic: 'synthwave', style: 'neon',
        tagline: 'Coastal highway, low sun, the tape deck on loop.',
        palette: ['#1a1033', '#f2e7ff', '#ff2a6d', '#05d9e840',
            '#251845 #ff2a6d #4dffb4 #ffd166 #4f6bff #d16cff #05d9e8 #d8ccef',
            '#4b3a73 #ff6b98 #8cffd0 #ffe199 #8296ff #e3a1ff #6ef0f9 #ffffff'],
        accents: ['#ff2a6d', '#05d9e8', '#ff9e64'],
        gradient: ['#ff9e64', '#ff2a6d', '#7a2ff0', '#05d9e8'],
    },
    {
        id: 'laser-grid', name: 'Laser Grid', aesthetic: 'synthwave', style: 'neon',
        tagline: 'An infinite magenta grid under an electric sky.',
        palette: ['#0b0628', '#ecdcff', '#f706cf', '#6c2bd955',
            '#170f3f #ff3366 #00ffa3 #fdee00 #7d4dff #f706cf #00f7ff #cfc0f0',
            '#3d3175 #ff6b91 #66ffc8 #fff466 #9a6bff #ff5ae1 #7afaff #ffffff'],
        accents: ['#f706cf', '#00f7ff', '#fdee00'],
        gradient: ['#f706cf', '#6c2bd9', '#00f7ff'],
    },
    {
        id: 'neon-coast', name: 'Neon Coast', aesthetic: 'synthwave', style: 'neon', tabs: 'rounded',
        tagline: 'Palm silhouettes against a coral and gold dusk.',
        palette: ['#1d1135', '#fdeefc', '#3ef7e2', '#ff6c9540',
            '#2a1b4a #ff6c95 #72f1b8 #ffc857 #6f7dff #c77dff #3ef7e2 #e2d3f0',
            '#54467a #ff99b7 #a6f7d4 #ffdb8f #9ea7ff #dcaaff #8afcef #ffffff'],
        accents: ['#ff6c95', '#3ef7e2', '#ffc857'],
        gradient: ['#ffc857', '#ff6c95', '#c77dff'],
    },
    {
        id: 'turbo-dusk', name: 'Turbo Dusk', aesthetic: 'synthwave', style: 'neon',
        tagline: 'Classic retrowave: hot pink, laser cyan and chrome-yellow sun.',
        palette: ['#241734', '#fdf6ff', '#ff7edb', '#ff7edb40',
            '#2f2142 #fe4450 #72f1b8 #fede5d #6e8bff #ff7edb #36f9f6 #e0d6ec',
            '#5a4b73 #ff737c #9ff6d0 #fee98f #9cb0ff #ffa8e8 #84fbf9 #ffffff'],
        accents: ['#ff7edb', '#36f9f6', '#fede5d'],
        gradient: ['#fede5d', '#f97e72', '#ff7edb', '#36f9f6'],
    },
    {
        id: 'starlight-cruiser', name: 'Starlight Cruiser', aesthetic: 'synthwave', style: 'neon',
        tagline: 'Deep-space violet with lavender running lights.',
        palette: ['#0f0c29', '#e8e3ff', '#c792ea', '#ff5ea840',
            '#1b1640 #ff5370 #a6f4c5 #ffcb6b #82aaff #c792ea #8be9fd #cfc8f2',
            '#403a75 #ff8098 #c8f9db #ffdd99 #a8c4ff #dcb5f2 #b3f1fe #ffffff'],
        accents: ['#c792ea', '#ff5ea8', '#8be9fd'],
        gradient: ['#8be9fd', '#c792ea', '#ff5ea8'],
    },

    // ---------------------------------------------------------------- vaporwave
    {
        id: 'hologram-pool', name: 'Hologram Pool', aesthetic: 'vaporwave', style: 'neon', tabs: 'rounded',
        tagline: 'A rooftop pool rendered in pastel polygons.',
        palette: ['#1b1f3b', '#f0f4ff', '#7cf8ff', '#ff9ce640',
            '#262b4f #ff7a9e #a5ffd6 #fff3a0 #8fa8ff #ff9ce6 #7cf8ff #dbe0f5',
            '#4d5480 #ffa3bd #c9ffe7 #fff8c7 #b6c6ff #ffc2f0 #b0fbff #ffffff'],
        accents: ['#7cf8ff', '#ff9ce6', '#a5ffd6'],
        gradient: ['#7cf8ff', '#ff9ce6', '#a5ffd6'],
    },
    {
        id: 'sunset-plaza', name: 'Sunset Plaza', aesthetic: 'vaporwave', style: 'neon', tabs: 'rounded',
        tagline: 'Marble, fountains and a peach-to-lilac sky.',
        palette: ['#2e1a47', '#fff0f7', '#ffb38a', '#c8a2ff40',
            '#3b2559 #ff6fb5 #9ff5b3 #ffd29d #8fa1ff #c8a2ff #7fe9de #ecdff5',
            '#66528a #ff9cce #c2fad0 #ffe4c4 #b5c2ff #dcc4ff #b0f3ec #ffffff'],
        accents: ['#ffb38a', '#ff6fb5', '#c8a2ff'],
        gradient: ['#ffb38a', '#ff6fb5', '#c8a2ff'],
    },
    {
        id: 'pastel-daydream', name: 'Pastel Daydream', aesthetic: 'vaporwave', style: 'neon', tabs: 'rounded',
        tagline: 'Light vaporwave: cotton-candy chrome on a bright screen.',
        palette: ['#fff5fd', '#3b2d58', '#d6338f', '#8f4cd833',
            '#3b2d58 #d6336c #1c9a76 #a67700 #2f7fd8 #b43ad1 #0f8fa3 #d9cde8',
            '#6e6189 #e75a8a #12805f #946c00 #2f6fc4 #c75fe0 #0e7f91 #ffffff'],
        accents: ['#d6338f', '#2f7fd8', '#8f4cd8'],
        gradient: ['#ff9ad5', '#b98cff', '#7fd4ff'],
    },
    {
        id: 'lofi-lagoon', name: 'Lo-fi Lagoon', aesthetic: 'vaporwave', style: 'neon', tabs: 'rounded',
        tagline: 'Late-night study beats by a seafoam lagoon.',
        palette: ['#12263a', '#e6f6f4', '#5ff2c9', '#b8a1ff40',
            '#1b3249 #ff8fa3 #5ff2c9 #ffe3a3 #7fb2ff #b8a1ff #7fe3f2 #cfe2e6',
            '#42617a #ffb3c1 #9ff7de #fff0c9 #a8cbff #d3c4ff #b0eef7 #ffffff'],
        accents: ['#5ff2c9', '#ff8fa3', '#b8a1ff'],
        gradient: ['#5ff2c9', '#b8a1ff', '#ff8fa3'],
    },
    {
        id: 'dialup-dusk', name: 'Dial-up Dusk', aesthetic: 'vaporwave', style: 'neon', tabs: 'flat',
        tagline: 'A beige-box desktop at dusk: teal, silver and pink.',
        palette: ['#1f1430', '#f6eefc', '#00b3b3', '#ff8ad840',
            '#2b1e40 #ff6f91 #8af2b8 #ffe08a #6f9cff #ff8ad8 #00c2c2 #ddd2e8',
            '#554669 #ff9fb5 #b8f8d4 #fff0b8 #9dbcff #ffb3e6 #5ee0e0 #ffffff'],
        accents: ['#00c2c2', '#ff8ad8', '#c0c0c0'],
        gradient: ['#00c2c2', '#c0c0c0', '#ff8ad8'],
    },

    // ---------------------------------------------------------------- retro terminals
    {
        id: 'amber-crt', name: 'Amber CRT', aesthetic: 'retro', style: 'retro',
        tagline: 'A warm amber monochrome monitor from the BBS days.',
        palette: ['#120b00', '#ffb000', '#ffcc33', '#ffb00040',
            '#1f1405 #ff5e1a #ffb000 #ffd24d #ff9a1f #ff7a3d #ffc266 #ffb000',
            '#6b4a12 #ff8a52 #ffc84d #ffe28a #ffb85c #ff9d6e #ffd699 #ffe0a3'],
        accents: ['#ffb000', '#ff7a1a', '#ffd24d'],
    },
    {
        id: 'green-phosphor', name: 'Green Phosphor', aesthetic: 'retro', style: 'retro',
        tagline: 'P1 phosphor green, scanlines optional.',
        palette: ['#031a08', '#33ff66', '#66ff8c', '#33ff6640',
            '#082a10 #ff5555 #33ff66 #c6ff4d #2fe0a0 #7dff9a #3dffd0 #33ff66',
            '#1f6b33 #ff8080 #80ff9f #e0ff99 #6cf2c0 #b0ffc2 #90ffe6 #ccffd9'],
        accents: ['#33ff66', '#3dffd0', '#c6ff4d'],
    },
    {
        id: 'ice-phosphor', name: 'Ice Phosphor', aesthetic: 'retro', style: 'retro',
        tagline: 'A cold cyan vector display.',
        palette: ['#00121a', '#7df3ff', '#b8f9ff', '#7df3ff40',
            '#062633 #ff6b8a #5cffc8 #e8ff7a #4fc3ff #b99cff #7df3ff #b8f6ff',
            '#2a5a6b #ff9ab0 #9cffe0 #f4ffad #8fdcff #d4c2ff #b8f9ff #e8fdff'],
        accents: ['#7df3ff', '#4fc3ff', '#b99cff'],
    },

    // ---------------------------------------------------------------- standard
    {
        id: 'default-dark', name: 'Default Dark', aesthetic: 'standard', style: 'calm',
        tagline: 'The familiar editor dark theme, without effects.',
        palette: ['#1e1e1e', '#cccccc', '#aeafad', '#264f78',
            '#000000 #cd3131 #0dbc79 #e5e510 #2472c8 #bc3fbc #11a8cd #e5e5e5',
            '#666666 #f14c4c #23d18b #f5f543 #3b8eea #d670d6 #29b8db #e5e5e5'],
        light: ['#ffffff', '#333333', '#000000', '#add6ff',
            '#000000 #cd3131 #00bc00 #949800 #0451a5 #bc05bc #0598bc #555555',
            '#666666 #cd3131 #14ce14 #b5ba00 #0451a5 #bc05bc #0598bc #a5a5a5'],
        accents: ['#007acc', '#3794ff', '#c586c0'],
        credit: 'Terminal colors from Visual Studio Code (MIT)',
    },
    {
        id: 'default-light', name: 'Default Light', aesthetic: 'standard', style: 'calm',
        tagline: 'The familiar editor light theme, without effects.',
        palette: ['#ffffff', '#333333', '#000000', '#add6ff',
            '#000000 #cd3131 #00bc00 #949800 #0451a5 #bc05bc #0598bc #555555',
            '#666666 #cd3131 #14ce14 #b5ba00 #0451a5 #bc05bc #0598bc #a5a5a5'],
        accents: ['#005fb8', '#0451a5', '#bc05bc'],
        credit: 'Terminal colors from Visual Studio Code (MIT)',
    },

    // ---------------------------------------------------------------- high contrast
    {
        id: 'high-contrast-dark', name: 'High Contrast Dark', aesthetic: 'high-contrast', style: 'calm', tabs: 'flat',
        tagline: 'Maximum legibility: white on black, bold accents, no effects.',
        palette: ['#000000', '#ffffff', '#ffff00', '#ffd70066',
            '#000000 #ff6b6b #3cff3c #ffff40 #6cb8ff #ff7aff #40ffff #ffffff',
            '#b3b3b3 #ff9a9a #8cff8c #ffff99 #a6d4ff #ffb0ff #a0ffff #ffffff'],
        accents: ['#ffd700', '#00ffff', '#ff7aff'],
    },
    {
        id: 'high-contrast-light', name: 'High Contrast Light', aesthetic: 'high-contrast', style: 'calm', tabs: 'flat',
        tagline: 'Maximum legibility: black on white, deep accents, no effects.',
        palette: ['#ffffff', '#000000', '#000000', '#0f4a8540',
            '#000000 #a40000 #005c00 #574400 #0000b8 #7a007a #00536b #3a3a3a',
            '#4d4d4d #c00000 #006b00 #665000 #0000e0 #8c008c #006480 #000000'],
        accents: ['#0f4a85', '#a40000', '#6b0099'],
    },

    // ---------------------------------------------------------------- business
    {
        id: 'slate', name: 'Slate', aesthetic: 'business', style: 'calm',
        tagline: 'Muted blue-grey for long working days.',
        palette: ['#1b222c', '#d5dbe3', '#5b8def', '#5b8def40',
            '#232c38 #e06c75 #7fb685 #d8b46a #5b8def #b48ad6 #5fb3b3 #c4ccd6',
            '#5c6878 #f08a92 #9fd2a4 #ecd08e #84abf5 #ccaaf0 #85cfcf #f2f5f8'],
        accents: ['#5b8def', '#5fb3b3', '#b48ad6'],
    },
    {
        id: 'graphite', name: 'Graphite', aesthetic: 'business', style: 'calm',
        tagline: 'Neutral charcoal with soft, professional accents.',
        palette: ['#202124', '#e3e3e3', '#8ab4f8', '#8ab4f840',
            '#2a2b2f #f28b82 #81c995 #fdd663 #8ab4f8 #c58af9 #78d9ec #bdc1c6',
            '#5f6368 #f6aea9 #a8dab5 #fde293 #aecbfa #d7aefb #a1e4f2 #ffffff'],
        accents: ['#8ab4f8', '#81c995', '#c58af9'],
    },
    {
        id: 'boardroom', name: 'Boardroom', aesthetic: 'business', style: 'calm',
        tagline: 'Deep navy with brass and teal highlights.',
        palette: ['#0f1c2e', '#dbe4ee', '#c9a227', '#4fb3bf40',
            '#18283d #e5737b #6fbf8e #c9a227 #5e9ad9 #a98bd4 #4fb3bf #c3cfdb',
            '#4d6178 #f29aa0 #93d6ac #e3c25a #8bbbea #c6b0e6 #7fd0d9 #f4f7fa'],
        accents: ['#c9a227', '#4fb3bf', '#5e9ad9'],
    },
    {
        id: 'paper', name: 'Paper', aesthetic: 'business', style: 'calm',
        tagline: 'Warm off-white with ink-dark text, easy on the eyes.',
        palette: ['#f6f4ef', '#2b2b2b', '#3a6ea5', '#3a6ea533',
            '#2b2b2b #b3261e #2e7d32 #8a6d00 #2a5d9c #7b3f9e #1d7a85 #d6d2c8',
            '#6b675f #d13a2f #3c9a40 #a88600 #3a6ea5 #9356b8 #2896a3 #ffffff'],
        accents: ['#3a6ea5', '#1d7a85', '#7b3f9e'],
    },

    // ---------------------------------------------------------------- popular editor themes
    {
        id: 'dracula', name: 'Dracula', aesthetic: 'popular', style: 'calm',
        tagline: 'The dark theme with purple, pink and cyan.',
        palette: ['#282a36', '#f8f8f2', '#f8f8f2', '#44475a',
            '#21222c #ff5555 #50fa7b #f1fa8c #bd93f9 #ff79c6 #8be9fd #f8f8f2',
            '#6272a4 #ff6e6e #69ff94 #ffffa5 #d6acff #ff92df #a4ffff #ffffff'],
        accents: ['#bd93f9', '#ff79c6', '#8be9fd'],
        credit: 'Dracula by Zeno Rocha (MIT)',
    },
    {
        id: 'nord', name: 'Nord', aesthetic: 'popular', style: 'calm',
        tagline: 'An arctic, north-bluish palette.',
        palette: ['#2e3440', '#d8dee9', '#d8dee9', '#434c5e',
            '#3b4252 #bf616a #a3be8c #ebcb8b #81a1c1 #b48ead #88c0d0 #e5e9f0',
            '#4c566a #bf616a #a3be8c #ebcb8b #81a1c1 #b48ead #8fbcbb #eceff4'],
        accents: ['#88c0d0', '#81a1c1', '#b48ead'],
        credit: 'Nord by Arctic Ice Studio (MIT)',
    },
    ...pair({
        id: 'solarized', name: 'Solarized', aesthetic: 'popular', style: 'calm',
        tagline: 'Precision colors for machines and people (dark).',
        palette: ['#002b36', '#839496', '#93a1a1', '#073642',
            '#073642 #dc322f #859900 #b58900 #268bd2 #d33682 #2aa198 #eee8d5',
            '#002b36 #cb4b16 #586e75 #657b83 #839496 #6c71c4 #93a1a1 #fdf6e3'],
        accents: ['#268bd2', '#2aa198', '#d33682'],
        credit: 'Solarized by Ethan Schoonover (MIT)',
    }, {
        id: 'solarized-light', name: 'Solarized Light', aesthetic: 'light', style: 'calm',
        tagline: 'Precision colors for machines and people (light).',
        palette: ['#fdf6e3', '#657b83', '#586e75', '#eee8d5',
            '#073642 #dc322f #859900 #b58900 #268bd2 #d33682 #2aa198 #eee8d5',
            '#002b36 #cb4b16 #586e75 #657b83 #839496 #6c71c4 #93a1a1 #fdf6e3'],
        accents: ['#268bd2', '#2aa198', '#d33682'],
        credit: 'Solarized by Ethan Schoonover (MIT)',
    }),
    ...pair({
        id: 'gruvbox', name: 'Gruvbox', aesthetic: 'popular', style: 'calm',
        tagline: 'Retro groove colors, warm and earthy (dark).',
        palette: ['#282828', '#ebdbb2', '#ebdbb2', '#504945',
            '#282828 #cc241d #98971a #d79921 #458588 #b16286 #689d6a #a89984',
            '#928374 #fb4934 #b8bb26 #fabd2f #83a598 #d3869b #8ec07c #ebdbb2'],
        accents: ['#fabd2f', '#fe8019', '#83a598'],
        credit: 'Gruvbox by Pavel Pertsev (MIT)',
    }, {
        id: 'gruvbox-light', name: 'Gruvbox Light', aesthetic: 'light', style: 'calm',
        tagline: 'Retro groove colors, warm and earthy (light).',
        palette: ['#fbf1c7', '#3c3836', '#3c3836', '#d5c4a1',
            '#fbf1c7 #cc241d #98971a #d79921 #458588 #b16286 #689d6a #7c6f64',
            '#928374 #9d0006 #79740e #b57614 #076678 #8f3f71 #427b58 #3c3836'],
        accents: ['#b57614', '#af3a03', '#076678'],
        credit: 'Gruvbox by Pavel Pertsev (MIT)',
    }),
    ...pair({
        id: 'one-dark', name: 'One Dark', aesthetic: 'popular', style: 'calm',
        tagline: 'The balanced, low-glare classic.',
        palette: ['#282c34', '#abb2bf', '#528bff', '#3e4451',
            '#282c34 #e06c75 #98c379 #e5c07b #61afef #c678dd #56b6c2 #abb2bf',
            '#5c6370 #e06c75 #98c379 #e5c07b #61afef #c678dd #56b6c2 #ffffff'],
        accents: ['#61afef', '#c678dd', '#98c379'],
        credit: 'One Dark and One Light from Atom (MIT)',
    }, {
        id: 'one-light', name: 'One Light', aesthetic: 'light', style: 'calm',
        tagline: 'The balanced classic, in daylight.',
        palette: ['#fafafa', '#383a42', '#526fff', '#e5e5e6',
            '#383a42 #e45649 #50a14f #c18401 #0184bc #a626a4 #0997b3 #fafafa',
            '#4f525e #e06c75 #98c379 #e5c07b #61afef #c678dd #56b6c2 #ffffff'],
        accents: ['#4078f2', '#a626a4', '#50a14f'],
        credit: 'One Dark and One Light from Atom (MIT)',
    }),
    {
        id: 'monokai', name: 'Monokai', aesthetic: 'popular', style: 'calm',
        tagline: 'The vivid classic: lime, magenta and sky blue.',
        palette: ['#272822', '#f8f8f2', '#f8f8f0', '#49483e',
            '#272822 #f92672 #a6e22e #f4bf75 #66d9ef #ae81ff #a1efe4 #f8f8f2',
            '#75715e #f92672 #a6e22e #f4bf75 #66d9ef #ae81ff #a1efe4 #f9f8f5'],
        accents: ['#a6e22e', '#f92672', '#66d9ef'],
        credit: 'Monokai by Wimer Hazenberg, base16 palette by Chris Kempson (MIT)',
    },
    ...pair({
        id: 'github-dark', name: 'GitHub Dark', aesthetic: 'popular', style: 'calm',
        tagline: 'The code-review look, dimmed.',
        palette: ['#0d1117', '#e6edf3', '#2f81f7', '#388bfd66',
            '#484f58 #ff7b72 #3fb950 #d29922 #58a6ff #bc8cff #39c5cf #b1bac4',
            '#6e7681 #ffa198 #56d364 #e3b341 #79c0ff #d2a8ff #56d4dd #ffffff'],
        accents: ['#2f81f7', '#3fb950', '#bc8cff'],
        credit: 'GitHub themes from Primer (MIT)',
    }, {
        id: 'github-light', name: 'GitHub Light', aesthetic: 'light', style: 'calm',
        tagline: 'The code-review look.',
        palette: ['#ffffff', '#1f2328', '#0969da', '#0969da33',
            '#24292f #cf222e #116329 #4d2d00 #0969da #8250df #1b7c83 #6e7781',
            '#57606a #a40e26 #1a7f37 #633c01 #218bff #a475f9 #3192aa #8c959f'],
        accents: ['#0969da', '#1a7f37', '#8250df'],
        credit: 'GitHub themes from Primer (MIT)',
    }),
    ...pair({
        id: 'tokyo-night', name: 'Tokyo Night', aesthetic: 'popular', style: 'calm',
        tagline: 'Downtown Tokyo lights at night.',
        palette: ['#1a1b26', '#c0caf5', '#c0caf5', '#283457',
            '#15161e #f7768e #9ece6a #e0af68 #7aa2f7 #bb9af7 #7dcfff #a9b1d6',
            '#414868 #f7768e #9ece6a #e0af68 #7aa2f7 #bb9af7 #7dcfff #c0caf5'],
        accents: ['#7aa2f7', '#bb9af7', '#7dcfff'],
        credit: 'Tokyo Night by enkia (MIT)',
    }, {
        id: 'tokyo-night-day', name: 'Tokyo Night Day', aesthetic: 'light', style: 'calm',
        tagline: 'Downtown Tokyo by day.',
        palette: ['#e1e2e7', '#3760bf', '#3760bf', '#b7c1e3',
            '#e9e9ed #f52a65 #587539 #8c6c3e #2e7de9 #9854f1 #007197 #6172b0',
            '#a1a6c5 #f52a65 #587539 #8c6c3e #2e7de9 #9854f1 #007197 #3760bf'],
        accents: ['#2e7de9', '#9854f1', '#007197'],
        credit: 'Tokyo Night by enkia (MIT)',
    }),
    {
        id: 'tokyo-night-storm', name: 'Tokyo Night Storm', aesthetic: 'popular', style: 'calm',
        tagline: 'Tokyo Night under storm clouds.',
        palette: ['#24283b', '#c0caf5', '#c0caf5', '#2e3c64',
            '#1d202f #f7768e #9ece6a #e0af68 #7aa2f7 #bb9af7 #7dcfff #a9b1d6',
            '#414868 #f7768e #9ece6a #e0af68 #7aa2f7 #bb9af7 #7dcfff #c0caf5'],
        accents: ['#7aa2f7', '#bb9af7', '#7dcfff'],
        credit: 'Tokyo Night by enkia (MIT)',
    },
    ...pair({
        id: 'catppuccin-mocha', name: 'Catppuccin Mocha', aesthetic: 'popular', style: 'calm',
        tagline: 'Soothing pastels on a warm dark base.',
        palette: ['#1e1e2e', '#cdd6f4', '#f5e0dc', '#585b70',
            '#45475a #f38ba8 #a6e3a1 #f9e2af #89b4fa #f5c2e7 #94e2d5 #bac2de',
            '#585b70 #f38ba8 #a6e3a1 #f9e2af #89b4fa #f5c2e7 #94e2d5 #a6adc8'],
        accents: ['#cba6f7', '#f5c2e7', '#89b4fa'],
        credit: 'Catppuccin (MIT)',
    }, {
        id: 'catppuccin-latte', name: 'Catppuccin Latte', aesthetic: 'light', style: 'calm',
        tagline: 'Soothing pastels, light roast.',
        palette: ['#eff1f5', '#4c4f69', '#dc8a78', '#acb0be',
            '#5c5f77 #d20f39 #40a02b #df8e1d #1e66f5 #ea76cb #179299 #acb0be',
            '#6c6f85 #d20f39 #40a02b #df8e1d #1e66f5 #ea76cb #179299 #bcc0cc'],
        accents: ['#8839ef', '#ea76cb', '#1e66f5'],
        credit: 'Catppuccin (MIT)',
    }),
    ...pair({
        id: 'rose-pine', name: 'Rosé Pine', aesthetic: 'popular', style: 'calm',
        tagline: 'All natural pine, faux fur and a bit of soho vibes.',
        palette: ['#191724', '#e0def4', '#524f67', '#403d52',
            '#26233a #eb6f92 #31748f #f6c177 #9ccfd8 #c4a7e7 #ebbcba #e0def4',
            '#6e6a86 #eb6f92 #31748f #f6c177 #9ccfd8 #c4a7e7 #ebbcba #e0def4'],
        accents: ['#c4a7e7', '#ebbcba', '#9ccfd8'],
        credit: 'Rosé Pine (MIT)',
    }, {
        id: 'rose-pine-dawn', name: 'Rosé Pine Dawn', aesthetic: 'light', style: 'calm',
        tagline: 'Rosé Pine at first light.',
        palette: ['#faf4ed', '#575279', '#9893a5', '#dfdad9',
            '#f2e9e1 #b4637a #286983 #ea9d34 #56949f #907aa9 #d7827e #575279',
            '#9893a5 #b4637a #286983 #ea9d34 #56949f #907aa9 #d7827e #575279'],
        accents: ['#907aa9', '#d7827e', '#286983'],
        credit: 'Rosé Pine (MIT)',
    }),
    {
        id: 'rose-pine-moon', name: 'Rosé Pine Moon', aesthetic: 'popular', style: 'calm',
        tagline: 'Rosé Pine by moonlight.',
        palette: ['#232136', '#e0def4', '#59546d', '#44415a',
            '#393552 #eb6f92 #3e8fb0 #f6c177 #9ccfd8 #c4a7e7 #ea9a97 #e0def4',
            '#817c9c #eb6f92 #3e8fb0 #f6c177 #9ccfd8 #c4a7e7 #ea9a97 #e0def4'],
        accents: ['#c4a7e7', '#ea9a97', '#9ccfd8'],
        credit: 'Rosé Pine (MIT)',
    },
    ...pair({
        id: 'ayu-dark', name: 'Ayu Dark', aesthetic: 'popular', style: 'calm',
        tagline: 'Simple, bright and elegant (dark).',
        palette: ['#0f1419', '#e6e1cf', '#f29718', '#253340',
            '#000000 #ff3333 #b8cc52 #e7c547 #36a3d9 #f07178 #95e6cb #ffffff',
            '#323232 #ff6565 #eafe84 #fff779 #68d5ff #ffa3aa #c7fffd #ffffff'],
        accents: ['#ffb454', '#39bae6', '#f07178'],
        credit: 'Ayu by dempfi (MIT)',
    }, {
        id: 'ayu-light', name: 'Ayu Light', aesthetic: 'light', style: 'calm',
        tagline: 'Simple, bright and elegant (light).',
        palette: ['#fafafa', '#5c6773', '#ff6a00', '#d1e4f4',
            '#000000 #ff3333 #86b300 #f29718 #41a6d9 #f07178 #4dbf99 #ffffff',
            '#323232 #ff6565 #b8e532 #ffc94a #73d8ff #ffa3aa #7ff1cb #ffffff'],
        accents: ['#ff9940', '#399ee6', '#f07171'],
        credit: 'Ayu by dempfi (MIT)',
    }),
    {
        id: 'night-owl', name: 'Night Owl', aesthetic: 'popular', style: 'calm',
        tagline: 'Built for those who code late into the night.',
        palette: ['#011627', '#d6deeb', '#80a4c2', '#1d3b53',
            '#011627 #ef5350 #22da6e #addb67 #82aaff #c792ea #21c7a8 #ffffff',
            '#969696 #ef5350 #22da6e #ffeb95 #82aaff #c792ea #7fdbca #ffffff'],
        accents: ['#82aaff', '#c792ea', '#7fdbca'],
        credit: 'Night Owl by Sarah Drasner (MIT)',
    },
    {
        id: 'cobalt2', name: 'Cobalt2', aesthetic: 'popular', style: 'calm',
        tagline: 'Cobalt blue with yellow and orange highlights.',
        palette: ['#132738', '#ffffff', '#f0cc09', '#18354f',
            '#000000 #ff0000 #38de21 #ffe50a #1460d2 #ff005d #00bbbb #bbbbbb',
            '#555555 #f40e17 #3bd01d #edc809 #5555ff #ff55ff #6ae3fa #ffffff'],
        accents: ['#ffc600', '#0088ff', '#ff9d00'],
        credit: 'Cobalt2 by Wes Bos (MIT)',
    },
    {
        id: 'palenight', name: 'Palenight', aesthetic: 'popular', style: 'calm',
        tagline: 'An elegant, pale purple take on Material.',
        palette: ['#292d3e', '#a6accd', '#ffcc00', '#444267',
            '#292d3e #f07178 #c3e88d #ffcb6b #82aaff #c792ea #89ddff #d0d0d0',
            '#676e95 #f78c6c #c3e88d #ffcb6b #82aaff #c792ea #89ddff #ffffff'],
        accents: ['#c792ea', '#82aaff', '#89ddff'],
        credit: 'Material Palenight (MIT)',
    },
    {
        id: 'kanagawa', name: 'Kanagawa', aesthetic: 'popular', style: 'calm',
        tagline: 'Inspired by the colors of a famous wave print.',
        palette: ['#1f1f28', '#dcd7ba', '#c8c093', '#2d4f67',
            '#090618 #c34043 #76946a #c0a36e #7e9cd8 #957fb8 #6a9589 #c8c093',
            '#727169 #e82424 #98bb6c #e6c384 #7fb4ca #938aa9 #7aa89f #dcd7ba'],
        accents: ['#7e9cd8', '#957fb8', '#e6c384'],
        credit: 'Kanagawa by rebelot (MIT)',
    },
    {
        id: 'everforest', name: 'Everforest', aesthetic: 'popular', style: 'calm',
        tagline: 'A green-based, comfortable forest palette.',
        palette: ['#2d353b', '#d3c6aa', '#d3c6aa', '#475258',
            '#475258 #e67e80 #a7c080 #dbbc7f #7fbbb3 #d699b6 #83c092 #d3c6aa',
            '#859289 #e67e80 #a7c080 #dbbc7f #7fbbb3 #d699b6 #83c092 #d3c6aa'],
        accents: ['#a7c080', '#7fbbb3', '#dbbc7f'],
        credit: 'Everforest by sainnhe (MIT)',
    },
    {
        id: 'tomorrow-night', name: 'Tomorrow Night', aesthetic: 'popular', style: 'calm',
        tagline: 'The understated classic from the Tomorrow family.',
        palette: ['#1d1f21', '#c5c8c6', '#c5c8c6', '#373b41',
            '#1d1f21 #cc6666 #b5bd68 #f0c674 #81a2be #b294bb #8abeb7 #c5c8c6',
            '#969896 #cc6666 #b5bd68 #f0c674 #81a2be #b294bb #8abeb7 #ffffff'],
        accents: ['#81a2be', '#b294bb', '#8abeb7'],
        credit: 'Tomorrow by Chris Kempson (MIT)',
    },
]

export const CATALOG_PACKS: ThemePack[] = ENTRIES.map(build)
