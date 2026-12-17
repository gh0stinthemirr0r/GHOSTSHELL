import { Injectable } from '@angular/core'
import { Theme, BaseColorSchemeTheme } from 'ghostshell-core'

/**
 * NEON GRID (F-201): the upstream "Follow the color scheme" base theme with the
 * GHOSTSHELL neon chrome layered on top. Like the base theme it derives UI colors
 * from the active terminal palette, so every theme pack restyles the whole app.
 */
@Injectable({ providedIn: 'root' })
export class NeonGridTheme extends Theme {
    name = 'NEON GRID'
    css: string
    terminalBackground = '#05060a'
    followsColorScheme = true

    constructor (base: BaseColorSchemeTheme) {
        super()
        this.css = base.css + '\n' + require('./theme.neon.scss')
    }
}
