import { ConfigProvider } from 'ghostshell-core'

/** @hidden */
export class NeonGridConfigProvider extends ConfigProvider {
    defaults = {
        appearance: {
            themePack: 'spectral',
            themeIntensity: 'subtle',
            tabStyle: 'pack',
            frameStyle: 'pack',
        },
        ghostshell: {
            appliedThemePack: null,
            intensityBeforeFocus: null,
            // the intensity to restore when leaving a calm (effects-off) pack
            intensityBeforeCalmPack: null,
        },
        hotkeys: {
            'ghostshell-cycle-theme-pack': [],
            'ghostshell-theme-pack-picker': [],
            'ghostshell-toggle-focus-mode': ['Ctrl-Shift-F12'],
        },
    }

    platformDefaults = { }
}
