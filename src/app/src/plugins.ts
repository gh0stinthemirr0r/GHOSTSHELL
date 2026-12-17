import * as fs from 'fs'
import { ipcRenderer } from 'electron'
import * as path from 'path'
import * as remote from '@electron/remote'
import { PluginInfo } from '../../ghostshell-core/src/api/mainProcess'
import {
    BUILTINS, authorizeCompatibility, pluginName, pluginRestriction, readActivation, readCatalog, selectedPlugins, verifiedEntry, verifyBuiltins,
    type PluginReport, type ReviewedPlugin,
} from '../lib/pluginTrust'

const nodeModule = require('module') // eslint-disable-line @typescript-eslint/no-var-requires

const nodeRequire = global['require']

const packaged = remote.app.isPackaged
const builtinPluginsPath = packaged ? path.join(process.resourcesPath, 'builtin-plugins') : path.dirname(remote.app.getAppPath())

const cachedBuiltinModules = {
    '@angular/animations': require('@angular/animations'),
    '@angular/cdk/drag-drop': require('@angular/cdk/drag-drop'),
    '@angular/cdk/clipboard': require('@angular/cdk/clipboard'),
    '@angular/cdk/scrolling': require('@angular/cdk/scrolling'),
    '@angular/common': require('@angular/common'),
    '@angular/compiler': require('@angular/compiler'),
    '@angular/core': require('@angular/core'),
    '@angular/forms': require('@angular/forms'),
    '@angular/localize': require('@angular/localize'),
    '@angular/localize/init': require('@angular/localize/init'),
    '@angular/platform-browser': require('@angular/platform-browser'),
    '@angular/platform-browser/animations': require('@angular/platform-browser/animations'),
    '@angular/platform-browser-dynamic': require('@angular/platform-browser-dynamic'),
    '@ng-bootstrap/ng-bootstrap': require('@ng-bootstrap/ng-bootstrap'),
    'ngx-toastr': require('ngx-toastr'),
    rxjs: require('rxjs'),
    'rxjs/operators': require('rxjs/operators'),
    'zone.js/dist/zone.js': require('zone.js'),
    'zone.js': require('zone.js'),
}

const builtinModules = [
    ...Object.keys(cachedBuiltinModules),
    'ghostshell-core',
    'ghostshell-local',
    'ghostshell-settings',
    'ghostshell-terminal',
]

/** Never use environment paths or config values as code directories. */
const approvedModules = new Map<string, string>()
const approvedPackages = new Map<string, ReviewedPlugin>()
let builtinPackages: ReturnType<typeof verifyBuiltins>
let report: PluginReport = { restriction: 'Bundled desktop modules only.', packages: [], active: [] }

function bootstrapBuiltin (name: string): any {
    const entry = approvedModules.get(name)
    if (!entry) { throw new Error('Unknown desktop module') }
    return nodeRequire(entry)
}

function sharedRequire (name: string, fallback: () => any): any {
    if (Object.prototype.hasOwnProperty.call(cachedBuiltinModules, name)) { return cachedBuiltinModules[name] }
    if (BUILTINS.includes(name)) { return bootstrapBuiltin(name) }
    return fallback()
}

const originalRequire = (global as any).require
;(global as any).require = function (query: string) {
    return sharedRequire(query, () => originalRequire.apply(this, [query]))
}
Object.assign((global as any).require, originalRequire)

const originalModuleRequire = nodeModule.prototype.require
nodeModule.prototype.require = function (query: string) {
    return sharedRequire(query, () => originalModuleRequire.call(this, query))
}

export type ProgressCallback = (current: number, total: number) => void

function registerCompatAliases (packageName: string, packageModule: any): void {
    if (!packageName.startsWith('ghostshell-')) { return }
    for (const prefix of ['tabby-', 'terminus-']) {
        cachedBuiltinModules[prefix + pluginName(packageName)] ??= packageModule
    }
}

export function initModuleLookup (userPluginsPath: string, config: unknown): PluginReport {
    const appPath = remote.app.getAppPath()
    const version = remote.app.getVersion()
    const expected = packaged ? JSON.parse(fs.readFileSync(path.join(appPath, 'dist', 'builtin-hashes.json'), 'utf8')) : undefined
    if (packaged && !expected) { throw new Error('Missing bundled module inventory') }
    builtinPackages = verifyBuiltins(builtinPluginsPath, version, expected)
    for (const [name, found] of builtinPackages) { approvedModules.set(name, found.entry) }
    process.env.NODE_PATH = [builtinPluginsPath, path.join(appPath, 'node_modules')].join(path.delimiter)
    nodeModule._initPaths()
    builtinModules.forEach(name => {
        if (!cachedBuiltinModules[name]) { cachedBuiltinModules[name] = bootstrapBuiltin(name) }
        registerCompatAliases(name, cachedBuiltinModules[name])
    })

    const restriction = pluginRestriction(process.resourcesPath, config, process.env.GHOSTSHELL_BUNDLED_PLUGINS_ONLY === '0')
    report = { restriction, packages: [], active: [] }
    if (restriction) { return report }
    try {
        const catalog = readCatalog(process.resourcesPath)
        const state = readActivation(userPluginsPath, catalog)
        const reviewed = selectedPlugins(catalog, state.active)
        const entries = reviewed.map(pkg => verifiedEntry(process.resourcesPath, pkg))
        let rollback: string[]|undefined
        if (state.previous) {
            try {
                rollback = selectedPlugins(catalog, state.previous).map(pkg => {
                    verifiedEntry(process.resourcesPath, pkg)
                    return pkg.packageName + '@' + pkg.version
                })
            } catch { /* An unapproved previous generation must stay inactive. */ }
        }
        reviewed.forEach((pkg, index) => {
            approvedModules.set(pkg.packageName, entries[index])
            approvedPackages.set(pkg.packageName, pkg)
        })
        report = {
            restriction: '', packages: catalog.packages, active: state.active,
            revision: catalog.revision, expires: catalog.expires, rollback,
        }
    } catch {
        report.restriction = 'The signed catalog, activation record or bundle failed verification. Contact your administrator.'
    }
    return report
}

export function findPlugins (): PluginInfo[] {
    const plugins: PluginInfo[] = []
    for (const [packageName, entry] of approvedModules) {
        const builtin = builtinPackages.get(packageName)
        const info = builtin?.info ?? approvedPackages.get(packageName)
        if (!info) { continue }
        plugins.push({
            name: pluginName(packageName), packageName,
            isBuiltin: !!builtin, isLegacy: !builtin,
            version: info.version, description: info.description,
            author: info.author?.name ?? info.author ?? '', path: entry, info,
        })
    }
    return plugins.sort((a, b) => Number(b.isBuiltin) - Number(a.isBuiltin) || a.name.localeCompare(b.name))
}

export async function loadPlugins (found: PluginInfo[], progress: ProgressCallback): Promise<any[]> {
    const plugins: any[] = []
    const permitted = await authorizeCompatibility(found.some(p => !p.isBuiltin), () => ipcRenderer.invoke('plugin-manager:compatibility'))
    if (!permitted) {
        report.restriction = 'The workbench could not enter standalone compatibility mode. Restart in bundled mode.'
        found = found.filter(p => p.isBuiltin)
    }
    progress(0, found.length || 1)
    for (const [index, plugin] of found.entries()) {
        const entry = approvedModules.get(plugin.packageName)
        const builtin = builtinPackages.has(plugin.packageName)
        if (!entry || entry !== plugin.path || plugin.isBuiltin !== builtin) { throw new Error('Plugin origin mismatch') }
        try {
            if (!builtin) {
                // Re-read the root and approval at the actual load boundary.
                if (pluginRestriction(process.resourcesPath, {}, process.env.GHOSTSHELL_BUNDLED_PLUGINS_ONLY === '0')) {
                    throw new Error('Compatibility mode unavailable')
                }
                const approved = approvedPackages.get(plugin.packageName)!
                const fresh = readCatalog(process.resourcesPath)
                const [pkg] = selectedPlugins(fresh, [approved.sha256])
                if (fresh.revision !== report.revision || pkg.packageName !== plugin.packageName ||
                    pkg.version !== plugin.version || verifiedEntry(process.resourcesPath, pkg) !== entry) {
                    throw new Error('Plugin approval changed')
                }
            }
            const packageModule = nodeRequire(entry)
            registerCompatAliases(plugin.packageName, packageModule)
            const pluginModule = packageModule.default.forRoot ? packageModule.default.forRoot() : packageModule.default
            pluginModule.pluginName = plugin.name
            pluginModule.bootstrap = packageModule.bootstrap
            plugins.push(pluginModule)
        } catch (error) {
            if (builtin) { throw error }
            console.error('Could not load reviewed plugin', plugin.packageName)
        }
        progress(index + 1, found.length)
    }
    progress(1, 1)
    return plugins
}
