import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import {
    PwshFlag, ShellSystem, compareVersions, findOnPath, findPowerShells, findVisualStudio, findWslDistros,
    powerShellId, powerShellName, preferredPowerShell, versionFromDeps,
} from '../src/shells/discovery.ts'

/** A fake Windows machine: files (with contents) and registry keys */
function machine (files: Record<string, string>, registry: Record<string, Record<string, unknown>> = {}, env: Record<string, string> = {}): ShellSystem {
    const norm = (p: string) => p.toLowerCase().replace(/\//g, '\\').replace(/\\+$/, '')
    const fileMap = new Map(Object.entries(files).map(([k, v]) => [norm(k), v]))
    const regMap = new Map(Object.entries(registry).map(([k, v]) => [k.toLowerCase(), v]))
    return {
        env: {
            ProgramFiles: 'C:\\Program Files',
            'ProgramFiles(x86)': 'C:\\Program Files (x86)',
            LOCALAPPDATA: 'C:\\Users\\op\\AppData\\Local',
            USERPROFILE: 'C:\\Users\\op',
            ...env,
        },
        exists: f => fileMap.has(norm(f)),
        readFile: f => fileMap.get(norm(f)) ?? null,
        readdir: d => {
            const prefix = norm(d) + '\\'
            const names = new Set<string>()
            for (const k of fileMap.keys()) {
                if (k.startsWith(prefix)) {
                    names.add(k.slice(prefix.length).split('\\')[0])
                }
            }
            // keep the original case of the first file that names it
            return [...names].map(n => Object.keys(files).map(f => f.replace(/\//g, '\\')).find(f => norm(f).startsWith(prefix + n))!.slice(prefix.length).split('\\')[0])
        },
        subkeys: (hive, key) => {
            const prefix = `${hive}\\${key}\\`.toLowerCase()
            return [...new Set([...regMap.keys()].filter(k => k.startsWith(prefix)).map(k => k.slice(prefix.length).split('\\')[0]))]
                .map(n => Object.keys(registry).find(k => k.toLowerCase() === prefix + n)!.slice(prefix.length))
        },
        values: (hive, key) => regMap.get(`${hive}\\${key}`.toLowerCase()) ?? null,
    }
}

const deps = (v: string) => `{"targets":{".NETCoreApp,Version=v9.0":{"pwsh/${v}":{}}}}`
const REPO = 'HKCU\\Software\\Classes\\Local Settings\\Software\\Microsoft\\Windows\\CurrentVersion\\AppModel\\Repository\\Packages'

describe('shell discovery (Windows Terminal parity)', () => {
    it('reads versions', () => {
        assert.equal(versionFromDeps(deps('7.6.9')), '7.6.9')
        assert.equal(versionFromDeps(deps('7.7.0-preview.2')), '7.7.0-preview.2')
        assert.equal(versionFromDeps(null), null)
        assert.ok(compareVersions('7.10.0', '7.9.1') > 0)
        assert.equal(compareVersions('7.4.6', '7.4.6.0'), 0)
    })

    it('finds every PowerShell install and prefers the newest stable one', () => {
        const sys = machine({
            'C:\\Program Files\\PowerShell\\7\\pwsh.exe': '',
            'C:\\Program Files\\PowerShell\\7\\pwsh.deps.json': deps('7.6.9'),
            'C:\\Program Files\\PowerShell\\7-preview\\pwsh.exe': '',
            'C:\\Program Files\\PowerShell\\7-preview\\pwsh.deps.json': deps('7.7.0-preview.2'),
            'C:\\Program Files (x86)\\PowerShell\\7\\pwsh.exe': '',
            'C:\\Program Files\\PowerShell\\Modules\\readme.txt': '',
            'C:\\Users\\op\\AppData\\Local\\Microsoft\\WindowsApps\\Microsoft.PowerShell_8wekyb3d8bbwe\\pwsh.exe': '',
            'C:\\Users\\op\\.dotnet\\tools\\pwsh.exe': '',
            'C:\\Users\\op\\scoop\\shims\\pwsh.exe': '',
            'C:\\Users\\op\\scoop\\apps\\pwsh\\current\\manifest.json': '{"version":"7.5.4"}',
        }, {
            [`${REPO}\\Microsoft.PowerShell_7.4.6.0_x64__8wekyb3d8bbwe`]: {},
            [`${REPO}\\Microsoft.PowerShell_7.5.1.0_x64__8wekyb3d8bbwe`]: {},
            [`${REPO}\\Microsoft.WindowsTerminal_1.21.0.0_x64__8wekyb3d8bbwe`]: {},
        })
        const found = findPowerShells(sys)
        assert.deepEqual(found.map(i => powerShellName(i, i === preferredPowerShell(found))), [
            'PowerShell', // 7.6.9 from Program Files: the newest stable
            'PowerShell 7.5.4 (scoop)',
            'PowerShell 7.5.1 (Store)',
            'PowerShell 7 (x86)', // stable before preview, even when emulated
            'PowerShell 7.7.0 Preview',
            'PowerShell (dotnet tool)', // version unknown: last, as in Windows Terminal
        ])
        assert.equal(found[0].version, '7.6.9')
        assert.equal(powerShellId(found[0], true), 'powershell-core')
        assert.match(powerShellId(found[1], false), /^pwsh-[0-9a-z]+$/)
        assert.notEqual(powerShellId(found[1], false), powerShellId(found[2], false))
        assert.equal(powerShellId(found[1], false), powerShellId({ ...found[1] }, false), 'ids are stable')
    })

    it('ranks a newer major version first, and a preview only when nothing stable exists', () => {
        const sys = machine({
            'C:\\Program Files\\PowerShell\\6\\pwsh.exe': '',
            'C:\\Program Files\\PowerShell\\8-preview\\pwsh.exe': '',
        })
        const found = findPowerShells(sys)
        assert.deepEqual(found.map(i => i.major), [8, 6])
        assert.equal(preferredPowerShell(found)!.major, 6, 'new tabs use the stable install')
        const onlyPreview = findPowerShells(machine({ 'C:\\Program Files\\PowerShell\\7-preview\\pwsh.exe': '' }))
        assert.equal(preferredPowerShell(onlyPreview)!.flags & PwshFlag.Preview, PwshFlag.Preview)
        assert.deepEqual(findPowerShells(machine({})), [])
        assert.equal(preferredPowerShell([]), null)
    })

    it('uses App Paths for installs elsewhere', () => {
        const sys = machine({
            'D:\\Tools\\PowerShell\\7\\pwsh.exe': '',
            'D:\\Tools\\PowerShell\\7\\pwsh.deps.json': deps('7.6.1'),
        }, {
            'HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\App Paths\\pwsh.exe': { '': 'D:\\Tools\\PowerShell\\7\\pwsh.exe' },
        })
        const [found] = findPowerShells(sys)
        assert.equal(found.path, 'D:\\Tools\\PowerShell\\7\\pwsh.exe')
        assert.equal(found.version, '7.6.1')
    })

    it('lists WSL distributions from the registry and hides utility distros', () => {
        const lxss = 'HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Lxss'
        const sys = machine({}, {
            [lxss]: { DefaultDistribution: '{b}' },
            [`${lxss}\\{a}`]: { DistributionName: 'Debian', Flags: 15, State: 1, BasePath: 'C:\\wsl\\debian' },
            [`${lxss}\\{b}`]: { DistributionName: 'Ubuntu-24.04', Flags: 15, State: 1, BasePath: 'C:\\wsl\\ubuntu' },
            [`${lxss}\\{c}`]: { DistributionName: 'docker-desktop', Flags: 15, State: 1 },
            [`${lxss}\\{d}`]: { DistributionName: 'rancher-desktop-data', State: 1 },
            [`${lxss}\\{e}`]: { DistributionName: 'Alpine', Flags: 7, State: 1, Modern: 1 },
            [`${lxss}\\{f}`]: { DistributionName: 'Leaving', State: 3 },
        })
        const distros = findWslDistros(sys)
        assert.deepEqual(distros.map(d => [d.name, d.version, d.isDefault]), [
            ['Ubuntu-24.04', 2, true],
            ['Alpine', 1, false],
            ['Debian', 2, false],
        ])
        assert.deepEqual(findWslDistros(machine({})), [], 'no WSL, no profiles (wsl.exe is never run)')
    })

    it('finds Visual Studio developer shells in every edition', () => {
        const sys = machine({
            'C:\\Program Files\\Microsoft Visual Studio\\2022\\Community\\Common7\\Tools\\VsDevCmd.bat': '',
            'C:\\Program Files\\Microsoft Visual Studio\\2022\\Community\\Common7\\Tools\\Launch-VsDevShell.ps1': '',
            'C:\\Program Files\\Microsoft Visual Studio\\2022\\BuildTools\\Common7\\Tools\\VsDevCmd.bat': '',
            'C:\\Program Files (x86)\\Microsoft Visual Studio\\2019\\Professional\\Common7\\Tools\\VsDevCmd.bat': '',
            'C:\\Program Files (x86)\\Microsoft Visual Studio\\Installer\\vswhere.exe': '',
        })
        const vs = findVisualStudio(sys)
        assert.deepEqual(vs.map(v => `${v.year} ${v.edition} ${!!v.devCmd} ${!!v.devShell}`), [
            '2022 Community true true',
            '2022 BuildTools true false',
            '2019 Professional true false',
        ])
    })

    it('finds executables on PATH', () => {
        const sys = machine({ 'C:\\Users\\op\\.cargo\\bin\\nu.exe': '' }, {}, { PATH: 'C:\\Windows;C:\\Users\\op\\.cargo\\bin' })
        assert.equal(findOnPath(sys, 'nu.exe'), 'C:\\Users\\op\\.cargo\\bin\\nu.exe')
        assert.equal(findOnPath(sys, 'fish.exe'), null)
    })
})
