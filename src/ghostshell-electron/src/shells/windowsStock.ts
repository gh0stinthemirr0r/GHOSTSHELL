import { Injectable } from '@angular/core'
import { HostAppService, Platform, ConfigService } from 'ghostshell-core'

import { Shell } from 'ghostshell-local'
import { WindowsBaseShellProvider } from './windowsBase'
import { buildGhostLinePrompt } from './ghostlinePrompt'

/** @hidden */
@Injectable()
export class WindowsStockShellsProvider extends WindowsBaseShellProvider {
    // explicit parameters keep Angular DI metadata on this class
    // eslint-disable-next-line @typescript-eslint/no-useless-constructor
    constructor (
        hostApp: HostAppService,
        config: ConfigService,
    ) {
        super(hostApp, config)
    }

    async provide (): Promise<Shell[]> {
        if (this.hostApp.platform !== Platform.Windows) {
            return []
        }

        const shells: Shell[] = [
            {
                // GHOSTSHELL replaces Tabby's bundled (GPL-3.0) Clink with GhostLine (P4).
                // This profile carries the GhostLine prompt + shell-integration marks.
                id: 'cmd-ghostline',
                name: 'CMD (GhostLine)',
                command: 'cmd.exe',
                env: {
                    PROMPT: buildGhostLinePrompt(),
                    GHOSTLINE: '1',
                },
                icon: require('../icons/ghostline.svg'),
                shellType: 'cmd',
            },
            {
                id: 'cmd',
                name: 'CMD (stock)',
                command: 'cmd.exe',
                env: {},
                icon: require('../icons/cmd.svg'),
                shellType: 'cmd',
            },
        ]

        const powershellPath = await this.findExecutable([
            `${process.env.SystemRoot}\\System32\\WindowsPowerShell\\v1.0\\powershell.exe`,
            `${process.env.SystemRoot}\\System32\\powershell.exe`,
        ], 'powershell.exe')
        if (powershellPath) {
            shells.push({
                id: 'powershell',
                // 5.1, built into Windows; "PowerShell" is the newest PowerShell 7+ install
                name: 'Windows PowerShell',
                command: powershellPath,
                args: ['-nologo'],
                icon: require('../icons/powershell.svg'),
                env: this.getEnvironment(),
                shellType: 'powershell',
            })
        }

        return shells
    }
}
