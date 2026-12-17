import { Injectable } from '@angular/core'
import { TerminalColorScheme } from 'ghostshell-core'
import { TerminalColorSchemeProvider } from 'ghostshell-terminal'
import { THEME_PACKS, SPECTRAL, DAYLIGHT_GLITCH } from './packs'

/**
 * Makes every theme pack palette selectable on its own in the color scheme picker,
 * light variants included. (Spectral and Daylight Glitch are ghostshell-terminal's defaults.)
 */
@Injectable()
export class NeonGridColorSchemes extends TerminalColorSchemeProvider {
    async getSchemes (): Promise<TerminalColorScheme[]> {
        const seen = new Set([SPECTRAL.name, DAYLIGHT_GLITCH.name])
        const schemes: TerminalColorScheme[] = []
        for (const pack of THEME_PACKS) {
            for (const scheme of [pack.dark, pack.light]) {
                if (scheme && !seen.has(scheme.name)) {
                    seen.add(scheme.name)
                    schemes.push(scheme)
                }
            }
        }
        return schemes
    }
}
