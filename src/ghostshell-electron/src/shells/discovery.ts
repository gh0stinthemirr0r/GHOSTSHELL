import * as path from 'path'

/**
 * Shell discovery on Windows: every PowerShell install, WSL distributions, Visual Studio
 * developer shells and other shells found on PATH. Follows the dynamic profile generators of
 * Windows Terminal (MIT, `src/cascadia/TerminalSettingsModel/*Generator.cpp`): the same install
 * locations, the registry instead of launching wsl.exe, and Docker/Rancher utility distros
 * hidden. Pure functions over a small system interface, unit-tested.
 */

export interface ShellSystem {
    env: Record<string, string|undefined>
    exists: (file: string) => boolean
    readdir: (dir: string) => string[]
    readFile: (file: string) => string|null
    /** registry subkey names; [] when the key does not exist */
    subkeys: (hive: 'HKCU' | 'HKLM', key: string) => string[]
    /** registry values of a key; null when it does not exist */
    values: (hive: 'HKCU' | 'HKLM', key: string) => Record<string, unknown>|null
}

/** How a PowerShell install was found; also its rank (lower is better within a version) */
export const PwshFlag = {
    Store: 1,
    Scoop: 2,
    Dotnet: 4,
    Traditional: 8,
    WOWARM: 16,
    WOWx86: 32,
    Preview: 64,
} as const

export interface PwshInstance {
    path: string
    /** 0 when unknown */
    major: number
    /** full version when it can be read without running the shell */
    version: string|null
    flags: number
}

const STORE_PACKAGES = [
    { family: 'Microsoft.PowerShell_8wekyb3d8bbwe', preview: false },
    { family: 'Microsoft.PowerShellPreview_8wekyb3d8bbwe', preview: true },
]
const PACKAGE_REPOSITORY = 'Software\\Classes\\Local Settings\\Software\\Microsoft\\Windows\\CurrentVersion\\AppModel\\Repository\\Packages'

/** Numeric parts of a version, ignoring any prerelease label */
function versionParts (version: string): number[] {
    return version.replace(/-.*$/, '').split('.').map(n => parseInt(n, 10) || 0)
}

export function compareVersions (a: string, b: string): number {
    const x = versionParts(a)
    const y = versionParts(b)
    for (let i = 0; i < Math.max(x.length, y.length); i++) {
        const d = (x[i] ?? 0) - (y[i] ?? 0)
        if (d) {
            return d
        }
    }
    return 0
}

/** `pwsh.deps.json` names the exact build, e.g. "pwsh/7.6.9" */
export function versionFromDeps (json: string|null): string|null {
    return json ? /"pwsh\/(\d+\.\d+\.\d+(?:-[\w.]+)?)"/.exec(json)?.[1] ?? null : null
}

/**
 * Best first: the newest major version, stable before preview, native before emulated, then the
 * newest exact version, then the install type in Windows Terminal's order (Store, scoop,
 * dotnet tool, Program Files).
 */
export function comparePwsh (a: PwshInstance, b: PwshInstance): number {
    if (a.major !== b.major) {
        return b.major - a.major
    }
    const preview = (a.flags & PwshFlag.Preview) - (b.flags & PwshFlag.Preview)
    if (preview) {
        return preview
    }
    const arch = (a.flags & (PwshFlag.WOWARM | PwshFlag.WOWx86)) - (b.flags & (PwshFlag.WOWARM | PwshFlag.WOWx86))
    if (arch) {
        return arch
    }
    if (a.version && b.version) {
        const v = compareVersions(b.version, a.version)
        if (v) {
            return v
        }
    }
    if (a.flags !== b.flags) {
        return a.flags - b.flags
    }
    return a.path.localeCompare(b.path)
}

/** Every PowerShell 6+ install, best first */
export function findPowerShells (sys: ShellSystem): PwshInstance[] {
    const found: PwshInstance[] = []
    const add = (file: string, flags: number, major = 0, version: string|null = null) => {
        if (!found.some(i => i.path.toLowerCase() === file.toLowerCase())) {
            found.push({ path: file, flags, major: major || (version ? versionParts(version)[0] : 0), version })
        }
    }

    // Program Files: <root>\PowerShell\<7 | 7-preview | 6>\pwsh.exe
    const roots: [string|undefined, number][] = [
        [sys.env.ProgramFiles, 0],
        [sys.env['ProgramFiles(x86)'], PwshFlag.WOWx86],
        [sys.env['ProgramFiles(Arm)'], PwshFlag.WOWARM],
    ]
    for (const [root, arch] of roots) {
        if (!root) {
            continue
        }
        const base = path.win32.join(root, 'PowerShell')
        for (const name of sys.readdir(base)) {
            const dir = path.win32.join(base, name)
            const exe = path.win32.join(dir, 'pwsh.exe')
            if (!/^\d/.test(name) || !sys.exists(exe)) {
                continue
            }
            const preview = /preview/i.test(name) ? PwshFlag.Preview : 0
            add(exe, PwshFlag.Traditional | arch | preview, parseInt(name, 10), versionFromDeps(sys.readFile(path.win32.join(dir, 'pwsh.deps.json'))))
        }
    }

    // Microsoft Store (MSIX): run through the app execution alias; the version is in the package name
    const packages = sys.subkeys('HKCU', PACKAGE_REPOSITORY)
    const localAppData = sys.env.LOCALAPPDATA
    for (const { family, preview } of STORE_PACKAGES) {
        if (!localAppData) {
            continue
        }
        const alias = path.win32.join(localAppData, 'Microsoft', 'WindowsApps', family, 'pwsh.exe')
        if (!sys.exists(alias)) {
            continue
        }
        const [name, publisher] = family.split('_')
        // e.g. Microsoft.PowerShell_7.4.6.0_x64__8wekyb3d8bbwe
        const versions = packages
            .filter(k => k.startsWith(`${name}_`) && k.endsWith(`__${publisher}`))
            .map(k => k.split('_')[1])
            .sort((a, b) => compareVersions(b, a))
        const version = versions.length ? versionParts(versions[0]).slice(0, 3).join('.') : null
        add(alias, PwshFlag.Store | (preview ? PwshFlag.Preview : 0), 0, version)
    }

    // dotnet global tool and scoop: versions only from scoop's manifest
    const home = sys.env.USERPROFILE
    if (home) {
        const dotnet = path.win32.join(home, '.dotnet', 'tools', 'pwsh.exe')
        if (sys.exists(dotnet)) {
            add(dotnet, PwshFlag.Dotnet)
        }
        const scoopRoot = sys.env.SCOOP ?? path.win32.join(home, 'scoop')
        const scoop = path.win32.join(scoopRoot, 'shims', 'pwsh.exe')
        if (sys.exists(scoop)) {
            let version: string|null = null
            try {
                version = JSON.parse(sys.readFile(path.win32.join(scoopRoot, 'apps', 'pwsh', 'current', 'manifest.json')) ?? '{}').version ?? null
            } catch { }
            add(scoop, PwshFlag.Scoop, 0, version)
        }
    }

    // anything else registered for "pwsh" (MSI installs to a custom folder)
    for (const hive of ['HKLM', 'HKCU'] as const) {
        const registered = sys.values(hive, 'SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\App Paths\\pwsh.exe')?.['']
        if (typeof registered === 'string' && registered && sys.exists(registered)) {
            const dir = path.win32.dirname(registered)
            add(registered, PwshFlag.Traditional, parseInt(path.win32.basename(dir), 10) || 0, versionFromDeps(sys.readFile(path.win32.join(dir, 'pwsh.deps.json'))))
        }
    }

    return found.sort(comparePwsh)
}

/** The PowerShell that new tabs use: the best stable install, or the best preview */
export function preferredPowerShell (instances: PwshInstance[]): PwshInstance|null {
    return instances.find(i => !(i.flags & PwshFlag.Preview)) ?? (instances.length ? instances[0] : null)
}

export function powerShellName (i: PwshInstance, preferred: boolean): string {
    if (preferred) {
        return 'PowerShell'
    }
    const parts = ['PowerShell']
    if (i.version) {
        parts.push(i.version.replace(/-.*$/, ''))
    } else if (i.major) {
        parts.push(String(i.major))
    }
    if (i.flags & PwshFlag.Preview) {
        parts.push('Preview')
    }
    const where = i.flags & PwshFlag.Store ? 'Store' : i.flags & PwshFlag.Scoop ? 'scoop' : i.flags & PwshFlag.Dotnet ? 'dotnet tool' : null
    const arch = i.flags & PwshFlag.WOWx86 ? 'x86' : i.flags & PwshFlag.WOWARM ? 'ARM' : null
    const qualifiers = [where, arch].filter(Boolean)
    return parts.join(' ') + (qualifiers.length ? ` (${qualifiers.join(', ')})` : '')
}

/** A stable id per install location */
export function powerShellId (i: PwshInstance, preferred: boolean): string {
    if (preferred) {
        return 'powershell-core'
    }
    let hash = 0
    for (const ch of i.path.toLowerCase()) {
        hash = Math.imul(hash, 31) + ch.charCodeAt(0) | 0
    }
    return `pwsh-${(hash >>> 0).toString(36)}`
}

export interface WslDistro {
    guid: string
    name: string
    /** WSL 2 distros serve their files over \\wsl$ */
    version: 1 | 2
    basePath: string|null
    isDefault: boolean
}

const LXSS = 'Software\\Microsoft\\Windows\\CurrentVersion\\Lxss'

/**
 * Registered WSL distributions from the registry; wsl.exe is not run, since it can hang or offer
 * to install WSL when it is missing. Docker and Rancher utility distributions are hidden.
 */
export function findWslDistros (sys: ShellSystem): WslDistro[] {
    const defaultGuid = sys.values('HKCU', LXSS)?.DefaultDistribution
    const distros: WslDistro[] = []
    for (const guid of sys.subkeys('HKCU', LXSS)) {
        const v = sys.values('HKCU', `${LXSS}\\${guid}`)
        if (!v) {
            continue
        }
        const name = v.DistributionName
        if (typeof name !== 'string' || !name || /^(docker-desktop|rancher-desktop)/i.test(name)) {
            continue
        }
        // State 1 = installed (others: installing, uninstalling, converting)
        if (v.State !== undefined && Number(v.State) !== 1) {
            continue
        }
        distros.push({
            guid,
            name,
            version: Number(v.Flags ?? 0) & 8 ? 2 : 1,
            basePath: typeof v.BasePath === 'string' ? v.BasePath : null,
            isDefault: guid === defaultGuid,
        })
    }
    return distros.sort((a, b) => Number(b.isDefault) - Number(a.isDefault) || a.name.localeCompare(b.name))
}

export interface VsInstance {
    year: string
    edition: string
    root: string
    devCmd: string|null
    devShell: string|null
}

const VS_EDITIONS = ['Enterprise', 'Professional', 'Community', 'BuildTools', 'Preview']

/** Visual Studio 2017+ installs with their developer prompt and developer PowerShell scripts */
export function findVisualStudio (sys: ShellSystem): VsInstance[] {
    const out: VsInstance[] = []
    for (const programFiles of [sys.env.ProgramFiles, sys.env['ProgramFiles(x86)']]) {
        if (!programFiles) {
            continue
        }
        const base = path.win32.join(programFiles, 'Microsoft Visual Studio')
        for (const year of sys.readdir(base).filter(y => /^\d{4}$/.test(y))) {
            for (const edition of sys.readdir(path.win32.join(base, year))) {
                const root = path.win32.join(base, year, edition)
                const tools = path.win32.join(root, 'Common7', 'Tools')
                const devCmd = path.win32.join(tools, 'VsDevCmd.bat')
                const devShell = path.win32.join(tools, 'Launch-VsDevShell.ps1')
                const instance = { year, edition, root, devCmd: sys.exists(devCmd) ? devCmd : null, devShell: sys.exists(devShell) ? devShell : null }
                if (instance.devCmd !== null || instance.devShell !== null) {
                    out.push(instance)
                }
            }
        }
    }
    const rank = (e: string) => {
        const i = VS_EDITIONS.indexOf(e)
        return i < 0 ? VS_EDITIONS.length : i
    }
    return out.sort((a, b) => b.year.localeCompare(a.year) || rank(a.edition) - rank(b.edition))
}

/** First match for an executable on PATH */
export function findOnPath (sys: ShellSystem, exe: string): string|null {
    for (const dir of (sys.env.PATH ?? sys.env.Path ?? '').split(';').filter(Boolean)) {
        const file = path.win32.join(dir, exe)
        if (sys.exists(file)) {
            return file
        }
    }
    return null
}
