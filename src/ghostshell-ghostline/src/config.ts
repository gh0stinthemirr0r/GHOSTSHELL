import { ConfigProvider } from 'ghostshell-core'

/** @hidden */
export class GhostLineConfigProvider extends ConfigProvider {
    defaults = {
        ghostline: {
            /** overlay = injection-free editor hosted by GHOSTSHELL; off = stock cmd.exe input */
            mode: 'overlay',
            nativeKeys: false,
            nativeMarks: false,
            nativeSessionHistory: false,
            preserveSearch: true,
            keymap: 'windows',
            /** review = pasted lines land in the editor; execute = sent straight to cmd.exe */
            pasteMode: 'review',
            aliasesEnabled: true,
            aliases: {
                __nonStructural: true,
                ll: 'dir /a /o:gn $*',
                '..': 'cd ..',
                '...': 'cd ..\\..',
                gs: 'git status $*',
                gl: 'git log --oneline --graph -20 $*',
            },
            completion: {
                matching: 'substring',
                popup: 'auto',
                maxPopupRows: 12,
                showDescriptions: true,
                showHidden: false,
            },
            history: {
                maxEntries: 25000,
                retentionDays: 90,
                privateMode: false,
                ignoreSpace: true,
                ignorePatterns: ['(?i)password=', '(?i)token='],
            },
            autosuggest: {
                enabled: true,
                strategy: ['history-cwd', 'history'],
            },
            highlight: {
                enabled: true,
            },
            prompt: {
                style: 'sunset',
                separator: 'angled',
                layout: 'two',
                order: 'shell,path,git,kube,venv,duration,failure',
                kube: false,
                venv: false,
                gitStatus: true,
                duration: true,
                durationThresholdMs: 2000,
                gitTimeoutMs: 150,
            },
            /** GhostShell's integration for PowerShell tabs (F-411); PSReadLine keeps the editing */
            powershell: {
                /** prompt marks with exit codes and the current folder, loaded after the user's profile */
                enabled: true,
                /** the NEON GRID prompt, unless the user has a prompt of their own */
                prompt: true,
                historyKeys: false,
                reportDirectory: true,
                /** Tab completion for git, npm, docker... from GhostLine's grammars */
                completions: true,
            },
        },
    }

    platformDefaults = { }
}
