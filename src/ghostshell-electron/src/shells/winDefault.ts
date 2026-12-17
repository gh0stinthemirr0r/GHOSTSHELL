import { Injectable } from '@angular/core'
import { HostAppService, Platform, TranslateService } from 'ghostshell-core'

import { ShellProvider, Shell } from 'ghostshell-local'

import { PowerShellCoreShellProvider } from './powershellCore'
import { WindowsStockShellsProvider } from './windowsStock'

/**
 * "OS default": the newest stable PowerShell when one is installed, otherwise Windows
 * PowerShell, otherwise CMD (GhostLine). New tabs use it unless another default profile is
 * chosen in Settings → Terminal or Settings → Profiles & connections.
 * @hidden
 */
@Injectable()
export class WindowsDefaultShellProvider extends ShellProvider {
    constructor (
        private pwsh: PowerShellCoreShellProvider,
        private stock: WindowsStockShellsProvider,
        private hostApp: HostAppService,
        private translate: TranslateService,
    ) {
        super()
    }

    async provide (): Promise<Shell[]> {
        if (this.hostApp.platform !== Platform.Windows) {
            return []
        }
        const [pwsh, stock] = await Promise.all([this.pwsh.provide(), this.stock.provide()])
        const shell = pwsh.find(s => s.id === 'powershell-core')
            ?? stock.find(s => s.id === 'powershell')
            ?? stock.find(s => s.id === 'cmd-ghostline')
            ?? stock[0]
        if (!shell) {
            return []
        }
        return [{
            ...shell,
            id: 'default',
            name: this.translate.instant('OS default ({name})', shell),
            hidden: true,
        }]
    }
}
