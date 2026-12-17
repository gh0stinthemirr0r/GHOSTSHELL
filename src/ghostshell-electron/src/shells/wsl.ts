import * as path from 'path'
import slugify from 'slugify'

import { Injectable } from '@angular/core'
import { HostAppService, Platform, isWindowsBuild, WIN_BUILD_WSL_EXE_CD_FLAG } from 'ghostshell-core'

import { ShellProvider, Shell } from 'ghostshell-local'
import { WslDistro, findWslDistros } from './discovery'
import { cached, windowsSystem } from './system'

// WSL Distribution List
// https://docs.microsoft.com/en-us/windows/wsl/install-win10#install-your-linux-distribution-of-choice
/* eslint-disable quote-props */
const wslIconMap: Record<string, string> = {
    'Alpine': require('../icons/alpine.svg'),
    'Debian': require('../icons/debian.svg'),
    'kali-linux': require('../icons/kali.svg'),
    'SLES-12': require('../icons/suse.svg'),
    'openSUSE-Leap-15-1': require('../icons/suse.svg'),
    'Ubuntu': require('../icons/ubuntu.svg'),
    'AlmaLinux': require('../icons/alma.svg'),
    'OracleLinux': require('../icons/oracle-linux.svg'),
    'openEuler': require('../icons/open-euler.svg'),
    'Linux': require('../icons/linux.svg'),
}
/* eslint-enable quote-props */

function iconFor (name: string): string {
    const key = Object.keys(wslIconMap).find(k => name === k || name.startsWith(`${k}-`) || name.startsWith(`${k}_`) || name.startsWith(`${k}Linux`))
    return wslIconMap[key ?? 'Linux']
}

const discover = cached(() => findWslDistros(windowsSystem))

/**
 * WSL distributions (as in Windows Terminal's WslDistroGenerator): read from the registry,
 * started with System32\wsl.exe -d <name> in the Linux home folder. Nothing is listed when WSL
 * has no distributions, and wsl.exe is never run to find out.
 * @hidden
 */
@Injectable()
export class WSLShellProvider extends ShellProvider {
    constructor (
        private hostApp: HostAppService,
    ) {
        super()
    }

    private shellFor (distro: WslDistro, id: string, name: string, args: string[]): Shell {
        // GH#11096 in Windows Terminal: always System32's wsl.exe, never one found on PATH
        const wslPath = path.win32.join(process.env.SystemRoot ?? process.env.windir ?? 'C:\\Windows', 'System32', 'wsl.exe')
        return {
            id,
            name,
            command: wslPath,
            args,
            // `--cd ~` starts in the Linux home folder on builds that support it
            homeDirArgs: isWindowsBuild(WIN_BUILD_WSL_EXE_CD_FLAG) ? ['--cd', '~'] : undefined,
            // the Windows path of the distro's files, to resolve a Linux working directory
            fsBase: distro.version === 2 ? `\\\\wsl$\\${distro.name}` : distro.basePath ? `${distro.basePath}\\rootfs` : undefined,
            env: {
                TERM: 'xterm-256color',
                COLORTERM: 'truecolor',
            },
            shellType: 'unix',
            icon: iconFor(distro.name),
        }
    }

    async provide (): Promise<Shell[]> {
        if (this.hostApp.platform !== Platform.Windows) {
            return []
        }
        const distros = discover()
        const shells: Shell[] = []
        const fallback = distros.find(d => d.isDefault)
        if (fallback) {
            shells.push(this.shellFor(fallback, 'wsl', `WSL (default: ${fallback.name})`, []))
        }
        for (const distro of distros) {
            shells.push(this.shellFor(distro, `wsl-${slugify(distro.name, { remove: /[:.]/g })}`, `WSL / ${distro.name}`, ['-d', distro.name]))
        }
        return shells
    }
}
