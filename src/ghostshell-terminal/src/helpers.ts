import { ConfigService, ThemesService, Theme, TerminalColorScheme } from 'ghostshell-core'

function getActiveTerminalTheme (
    themes: ThemesService,
): { appTheme: Theme, appColorScheme: TerminalColorScheme } {
    const appTheme = themes.findCurrentTheme()
    const appColorScheme = themes._getActiveColorScheme()

    return { appTheme, appColorScheme }
}

export function getTerminalBackgroundColor (
    config: ConfigService,
    themes: ThemesService,
    scheme: TerminalColorScheme | null,
): string|null {
    const { appTheme, appColorScheme } = getActiveTerminalTheme(themes)

    // Use non transparent background when:
    // - legacy theme and user choses colorScheme based BG
    // - or new theme but profile-specific scheme is used
    const shouldUseCSBackground =
        !appTheme.followsColorScheme && config.store.terminal.background === 'colorScheme'
        // eslint-disable-next-line @typescript-eslint/no-unnecessary-condition
        || appTheme.followsColorScheme && scheme?.name !== appColorScheme.name

    return shouldUseCSBackground && scheme ? scheme.background : null
}

/**
 * The same color with zero alpha. The terminal surface becomes see-through, while xterm's
 * minimum-contrast math (which reads the RGB part) still works against the real color.
 */
export function transparentVariant (color: string): string {
    const value = color.trim()
    const short = /^#([0-9a-f])([0-9a-f])([0-9a-f])$/i.exec(value)
    if (short) {
        const [, r, g, b] = short
        return `#${r}${r}${g}${g}${b}${b}00`
    }
    const long = /^#([0-9a-f]{6})(?:[0-9a-f]{2})?$/i.exec(value)
    if (long) {
        return `#${long[1]}00`
    }
    return '#00000000'
}

export function getXtermBackgroundColor (
    config: ConfigService,
    themes: ThemesService,
    scheme: TerminalColorScheme | null,
): string {
    const configuredBackground = getTerminalBackgroundColor(config, themes, scheme)
    if (configuredBackground) {
        return configuredBackground
    }

    // Keep terminal surface transparent when window vibrancy is enabled,
    // so the OS acrylic/blur effect is visible inside the terminal area too.
    if (config.store.appearance?.vibrancy) {
        return '#00000000'
    }

    const { appTheme, appColorScheme } = getActiveTerminalTheme(themes)
    return appTheme.followsColorScheme ? appColorScheme.background : appTheme.terminalBackground
}
