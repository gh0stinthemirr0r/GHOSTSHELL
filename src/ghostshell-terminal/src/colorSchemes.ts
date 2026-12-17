import { Injectable } from '@angular/core'
import { TerminalColorSchemeProvider } from './api/colorSchemeProvider'
import { TerminalColorScheme } from 'ghostshell-core'

/**
 * Default terminal palettes.
 *
 * GHOSTSHELL ships the NEON GRID signature palettes as defaults (design/NEON-GRID-Design-Language.md §3.3):
 * "Spectral" (from the GHOSTSHELL icon) for dark mode and "Daylight Glitch" for light mode.
 * The upstream Tabby defaults remain available as "Tabby Classic".
 */
@Injectable({ providedIn: 'root' })
export class DefaultColorSchemes extends TerminalColorSchemeProvider {
    static defaultColorScheme: TerminalColorScheme = {
        name: 'GHOSTSHELL Spectral',
        foreground: '#d6e2ff',
        background: '#05060a',
        cursor: '#00f0ff',
        cursorAccent: '#05060a',
        selection: '#8b5cf659',
        selectionForeground: '#f2f6ff',
        colors: [
            '#0a0e1a',
            '#ff3b6b',
            '#2bffb1',
            '#ffe45e',
            '#3aa8ff',
            '#c04bff',
            '#00f0ff',
            '#c8d3f5',
            '#3b4466',
            '#ff6b8e',
            '#6bffcb',
            '#fff08a',
            '#6ec1ff',
            '#d98bff',
            '#6bf7ff',
            '#f2f6ff',
        ],
    }

    static defaultLightColorScheme: TerminalColorScheme = {
        name: 'GHOSTSHELL Daylight Glitch',
        foreground: '#1b1530',
        background: '#f7f5ff',
        cursor: '#c2007a',
        cursorAccent: '#f7f5ff',
        selection: '#00b3c740',
        colors: [
            '#1b1530',
            '#c8002f',
            '#007a55',
            '#8a6a00',
            '#0050c8',
            '#9b00b5',
            '#00788a',
            '#d9d4ea',
            '#4a4366',
            '#e0204f',
            '#00a070',
            '#a88400',
            '#2a73f0',
            '#b92cd4',
            '#009db3',
            '#ffffff',
        ],
    }

    static tabbyClassic: TerminalColorScheme = {
        name: 'Tabby Classic',
        foreground: '#cacaca',
        background: '#171717',
        cursor: '#bbbbbb',
        colors: [
            '#000000', '#ff615a', '#b1e969', '#ebd99c', '#5da9f6', '#e86aff', '#82fff7', '#dedacf',
            '#313131', '#f58c80', '#ddf88f', '#eee5b2', '#a5c7ff', '#ddaaff', '#b7fff9', '#ffffff',
        ],
    }

    static tabbyClassicLight: TerminalColorScheme = {
        name: 'Tabby Classic Light',
        foreground: '#4d4d4c',
        background: '#ffffff',
        cursor: '#4d4d4c',
        colors: [
            '#000000', '#c82829', '#718c00', '#eab700', '#4271ae', '#8959a8', '#3e999f', '#ffffff',
            '#000000', '#c82829', '#718c00', '#eab700', '#4271ae', '#8959a8', '#3e999f', '#ffffff',
        ],
    }

    async getSchemes (): Promise<TerminalColorScheme[]> {
        return [
            DefaultColorSchemes.defaultColorScheme,
            DefaultColorSchemes.defaultLightColorScheme,
            DefaultColorSchemes.tabbyClassic,
            DefaultColorSchemes.tabbyClassicLight,
        ]
    }
}
