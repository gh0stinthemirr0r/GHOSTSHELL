import { Injectable } from '@angular/core'
import { HostAppService, ConfigService, Platform } from 'ghostshell-core'

import { Shell } from 'ghostshell-local'
import { WindowsBaseShellProvider } from './windowsBase'
import { PwshInstance, findPowerShells, powerShellId, powerShellName, preferredPowerShell } from './discovery'
import { cached, windowsSystem } from './system'

const discover = cached(() => findPowerShells(windowsSystem))

/** Every PowerShell 6+ install, best first; the preferred one is the default for new tabs */
export function powerShellInstances (): { instances: PwshInstance[], preferred: PwshInstance|null } {
    const instances = discover()
    return { instances, preferred: preferredPowerShell(instances) }
}

/** @hidden */
@Injectable()
export class PowerShellCoreShellProvider extends WindowsBaseShellProvider {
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
        const { instances, preferred } = powerShellInstances()
        // the preferred install first, then the rest in rank order
        const ordered = preferred ? [preferred, ...instances.filter(i => i !== preferred)] : instances
        return ordered.map(i => ({
            id: powerShellId(i, i === preferred),
            name: powerShellName(i, i === preferred),
            command: i.path,
            args: ['-nologo'],
            icon: require('../icons/powershell-core.svg'),
            env: this.getEnvironment(),
            shellType: 'powershell',
        }))
    }
}
