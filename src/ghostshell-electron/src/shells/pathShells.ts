import * as path from 'path'
import { Injectable } from '@angular/core'
import { HostAppService, Platform } from 'ghostshell-core'

import { ShellProvider, Shell } from 'ghostshell-local'
import { findOnPath } from './discovery'
import { cached, windowsSystem } from './system'

/** Shells that install as a single executable, found on PATH or in their usual folders */
const KNOWN = [
    { id: 'nushell', name: 'Nushell', exe: 'nu.exe', folders: ['%ProgramFiles%\\nu\\bin', '%USERPROFILE%\\.cargo\\bin', '%LOCALAPPDATA%\\Programs\\nu\\bin'] },
    { id: 'elvish', name: 'Elvish', exe: 'elvish.exe', folders: ['%USERPROFILE%\\go\\bin'] },
    { id: 'xonsh', name: 'Xonsh', exe: 'xonsh.exe', folders: [] },
]

const discover = cached(() => KNOWN.map(shell => {
    const expand = (p: string) => p.replace(/%([^%]+)%/g, (_, name: string) => process.env[name] ?? '')
    const found = shell.folders.map(f => path.win32.join(expand(f), shell.exe)).find(f => !f.startsWith('\\') && windowsSystem.exists(f))
        ?? findOnPath(windowsSystem, shell.exe)
    return found ? { ...shell, path: found } : null
}).filter(<T>(x: T|null): x is T => x !== null))

/** @hidden */
@Injectable()
export class PathShellsProvider extends ShellProvider {
    constructor (
        private hostApp: HostAppService,
    ) {
        super()
    }

    async provide (): Promise<Shell[]> {
        if (this.hostApp.platform !== Platform.Windows) {
            return []
        }
        return discover().map(shell => ({
            id: shell.id,
            name: shell.name,
            command: shell.path,
            env: {},
            shellType: 'unix',
        }))
    }
}
