import { ConfigProvider } from 'ghostshell-core'
import { DEFAULT_RULES } from './highlight/rules'

/** @hidden */
export class PowerConfigProvider extends ConfigProvider {
    defaults = {
        power: {
            statusStrip: true,
            operations: { endpoint: '', observations: [], exceptions: {}, preset: 'personal', offlineRunbook: '' },
            highlight: {
                enabled: true,
                rules: DEFAULT_RULES,
                // highlighting packs (F-612): pack id -> "all" or a profile folder id
                packs: {},
            },
            marks: {
                gutter: true,
            },
            logging: {
                autoStart: false,
                directory: '',
                fileName: '%profile%_%date%_%time%.log',
                format: 'plain',
                timestamps: true,
            },
            commandWindow: {
                target: 'pane',
            },
            antiIdle: {
                enabled: false,
                seconds: 300,
                sequence: '\\x00',
            },
            printing: {
                // pass-through printing (F-515): "off", "all" or a profile folder id
                passThrough: 'off',
                // printer (system dialog), port (raw device or share path) or folder
                destination: 'printer',
                port: '',
                folder: '',
                blackOnWhite: true,
            },
            hexView: {
                limitMegabytes: 4,
            },
            scratchpad: {
                pacingMs: 300,
            },
            tabSwitcher: {
                // the overlay shown while Ctrl+Tab cycles recent tabs (F-714)
                overlay: true,
            },
            buttonBar: {
                visible: false,
            },
            scripting: {
                // script files whose "// @schedule every …" runs automatically
                scheduled: [],
            },
            macros: [],
            // Button bars (F-503). Send strings understand \r \n \t \e \b \p (1 s pause) \xNN and {variables}.
            buttonBars: [
                {
                    name: 'Linux',
                    profiles: [],
                    groups: [],
                    buttons: [
                        { label: 'uptime', action: 'send', value: 'uptime\\r' },
                        { label: 'df -h', action: 'send', value: 'df -h\\r' },
                        { label: 'free -m', action: 'send', value: 'free -m\\r' },
                        { label: 'top CPU', action: 'send', value: 'ps aux --sort=-%cpu | head -11\\r' },
                        { label: 'tail log…', action: 'send', value: 'tail -n 100 -f {file}\\r' },
                    ],
                },
                {
                    name: 'Cisco IOS',
                    profiles: [],
                    groups: [],
                    buttons: [
                        { label: 'term len 0', action: 'send', value: 'terminal length 0\\r' },
                        { label: 'show run', action: 'send', value: 'show running-config\\r' },
                        { label: 'int brief', action: 'send', value: 'show ip interface brief\\r' },
                        { label: 'vlans', action: 'send', value: 'show vlan brief\\r' },
                        { label: 'interface…', action: 'send', value: 'show interface {interface}\\r' },
                    ],
                },
            ],
            snippets: [
                { name: 'Git: compact history', text: 'git log --oneline --graph --decorate -20', run: true },
                { name: 'Listening ports (Windows)', text: 'netstat -ano | findstr LISTENING', run: true },
                { name: 'Disk usage (Linux)', text: 'df -h', run: true },
            ],
        },
        hotkeys: {
            'ghostshell-command-window': ['Ctrl-Shift-M'],
            'ghostshell-mark-mode': ['Ctrl-Shift-K'],
            'ghostshell-tab-search': ['Ctrl-Shift-J'],
            'ghostshell-toggle-logging': ['Ctrl-Shift-L'],
            'ghostshell-previous-prompt': ['Alt-Shift-Up'],
            'ghostshell-next-prompt': ['Alt-Shift-Down'],
            'ghostshell-toggle-button-bar': [],
            'ghostshell-button-1': [],
            'ghostshell-button-2': [],
            'ghostshell-button-3': [],
            'ghostshell-button-4': [],
            'ghostshell-button-5': [],
            'ghostshell-button-6': [],
            'ghostshell-button-7': [],
            'ghostshell-button-8': [],
            'ghostshell-button-9': [],
            'ghostshell-button-10': [],
        },
    }

    platformDefaults = { }
}
