import { ConfigProvider, Platform } from 'ghostshell-core'

/** @hidden */
export class TerminalConfigProvider extends ConfigProvider {
    defaults = {
        terminal: {
            autoOpen: true,
            useConPTY: true,
            environment: {},
            setComSpec: false,
            windowsRefreshEnvironment: true,
        },
    }

    platformDefaults = {
        [Platform.macOS]: {
            terminal: {
                profile: 'local:default',
            },
            hotkeys: {
                'new-tab': [
                    '⌘-T',
                ],
            },
        },
        [Platform.Windows]: {
            terminal: {
                // "PowerShell" is always the newest stable PowerShell 7+ install; without one, new tabs
                // fall back to "OS default" (Windows PowerShell, else CMD)
                profile: 'local:powershell-core',
            },
            hotkeys: {
                'new-tab': [
                    'Ctrl-Shift-T',
                ],
            },
        },
        [Platform.Linux]: {
            terminal: {
                profile: 'local:default',
            },
            hotkeys: {
                'new-tab': [
                    'Ctrl-Shift-T',
                ],
            },
        },
    }
}
