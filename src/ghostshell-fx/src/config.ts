import { ConfigProvider } from 'ghostshell-core'

/** @hidden */
export class GhostFxConfigProvider extends ConfigProvider {
    defaults = {
        fx: {
            enabled: true,
            postProcessing: 'auto',
            preset: 'pack',
            overrides: {
                bloom: null,
                scanlines: null,
                chromatic: null,
                vignette: null,
                grain: null,
                cursorGlow: null,
                ambient: null,
                ambientOpacity: null,
                ambientSpeed: null,
            },
            events: {
                connect: true,
                disconnect: true,
                bell: true,
                commandError: true,
                longCommand: true,
                production: true,
            },
            longCommandSeconds: 30,
            productionPatterns: ['prod', 'production', 'prd'],
            fpsCap: 30,
            pauseOnBattery: true,
        },
        hotkeys: {
            'ghostshell-toggle-fx': ['Ctrl-Shift-F11'],
        },
    }

    platformDefaults = { }
}
