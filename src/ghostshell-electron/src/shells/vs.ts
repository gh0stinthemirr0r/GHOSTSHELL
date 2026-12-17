import { Injectable } from '@angular/core'
import { HostAppService, Platform } from 'ghostshell-core'

import { ShellProvider, Shell } from 'ghostshell-local'
import { findVisualStudio } from './discovery'
import { powerShellInstances } from './powershellCore'
import { cached, windowsSystem } from './system'

/* eslint-disable quote-props */
const vsIconMap: Record<string, string> = {
    '2017': require('../icons/vs2017.svg'),
    '2019': require('../icons/vs2019.svg'),
    '2022': require('../icons/vs2022.svg'),
}
/* eslint-enable quote-props */

const discover = cached(() => findVisualStudio(windowsSystem))

/**
 * Visual Studio developer shells for every installed edition (Community, Professional,
 * Enterprise, Build Tools), as Windows Terminal's VsDevCmd and VsDevShell generators offer:
 * the Developer Command Prompt (VsDevCmd.bat) and Developer PowerShell (Launch-VsDevShell.ps1).
 * @hidden
 */
@Injectable()
export class VSDevToolsProvider extends ShellProvider {
    constructor (
        private hostApp: HostAppService,
    ) {
        super()
    }

    async provide (): Promise<Shell[]> {
        if (this.hostApp.platform !== Platform.Windows) {
            return []
        }
        const powershell = powerShellInstances().preferred?.path
            ?? `${process.env.SystemRoot ?? 'C:\\Windows'}\\System32\\WindowsPowerShell\\v1.0\\powershell.exe`
        const result: Shell[] = []
        for (const vs of discover()) {
            // Community keeps the ids earlier versions used
            const suffix = vs.edition === 'Community' ? '' : `-${vs.edition.toLowerCase()}`
            const label = `VS ${vs.year}${vs.edition === 'Community' ? '' : ` ${vs.edition}`}`
            if (vs.devCmd) {
                result.push({
                    id: `vs-cmd-${vs.year}${suffix}`,
                    name: `Developer Command Prompt for ${label}`,
                    command: 'cmd.exe',
                    args: ['/k', vs.devCmd],
                    icon: vsIconMap[vs.year],
                    env: {},
                    shellType: 'cmd',
                })
            }
            if (vs.devShell) {
                // -Arch/-HostArch exist from VS 2022 17.1; older scripts take neither
                const archArgs = (windowsSystem.readFile(vs.devShell) ?? '').includes('$HostArch') ? ' -Arch amd64 -HostArch amd64' : ''
                result.push({
                    id: `vs-pwsh-${vs.year}${suffix}`,
                    name: `Developer PowerShell for ${label}`,
                    command: powershell,
                    args: ['-NoExit', '-NoLogo', '-Command', `& '${vs.devShell.replace(/'/g, '\'\'')}' -SkipAutomaticLocation${archArgs}`],
                    icon: vsIconMap[vs.year],
                    env: {},
                    shellType: 'powershell',
                })
            }
        }
        return result
    }
}
