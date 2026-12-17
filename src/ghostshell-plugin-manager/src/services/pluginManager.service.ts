import { compare as semverCompare } from 'semver'
import { Observable, of } from 'rxjs'
import { Injectable, Inject } from '@angular/core'
import { PlatformService, BOOTSTRAP_DATA, BootstrapData, PluginInfo } from 'ghostshell-core'
import type { PluginReport, ReviewedPlugin } from '../../../app/lib/pluginTrust'

@Injectable({ providedIn: 'root' })
export class PluginManagerService {
    userPluginsPath: string
    installedPlugins: PluginInfo[]
    report: PluginReport
    pending = false

    private constructor (
        private platform: PlatformService,
        @Inject(BOOTSTRAP_DATA) bootstrapData: BootstrapData & { desktopPluginReport?: PluginReport },
    ) {
        this.installedPlugins = [...bootstrapData.installedPlugins].sort((a, b) => a.name.localeCompare(b.name))
        this.userPluginsPath = bootstrapData.userPluginsPath
        this.report = bootstrapData.desktopPluginReport ?? { restriction: 'Bundled modules only.', active: [], packages: [] }
    }

    listAvailable (query = ''): Observable<PluginInfo[]> {
        if (this.report.restriction) { return of([]) }
        const approved = this.report.packages.filter(pkg => pkg.packageName.includes(query.toLowerCase()))
            .map(pkg => ({
                name: pkg.packageName.replace(/^(ghostshell|tabby|terminus)-/, ''),
                packageName: pkg.packageName, version: pkg.version, isBuiltin: false, isLegacy: true,
                description: pkg.description, author: pkg.author, info: pkg,
            }))
        approved.sort((a, b) => a.packageName.localeCompare(b.packageName) || semverCompare(b.version, a.version))
        return of(approved.filter((p, i) => approved.findIndex(other => other.name === p.name) === i))
    }

    listInstalled (query: string): Observable<PluginInfo[]> {
        return of(this.installedPlugins.filter(x => x.name.includes(query.toLowerCase())))
    }

    private async approve (message: string, details: string[]): Promise<boolean> {
        if (this.report.restriction || this.pending) { throw new Error('Restart or check desktop compatibility settings first.') }
        const answer = await this.platform.showMessageBox({
            type: 'warning', message, buttons: ['Cancel', 'Stage change'], defaultId: 0, cancelId: 0,
            detail: [...details, 'These desktop modules run with full application privileges. Declared capabilities are informational. Restart to apply.'].join('\n'),
        })
        if (answer.response !== 1 || this.pending) { return false }
        this.pending = true
        return true
    }

    async installPlugin (plugin: PluginInfo): Promise<void> {
        const pkg = this.report.packages.find(p => p.packageName === plugin.packageName && p.version === plugin.version)
        if (!pkg) { throw new Error('No approved package was found.') }
        const installed = this.installedPlugins.find(p => p.packageName === pkg.packageName)
        const previous: ReviewedPlugin|undefined = installed?.info
        const before = previous?.capabilities ?? []
        const additions = pkg.capabilities.filter(c => !before.includes(c))
        const removals = before.filter(c => !pkg.capabilities.includes(c))
        if (!await this.approve('Enable ' + pkg.packageName + '?', [
            (installed?.version ?? 'Inactive') + ' → ' + pkg.version, pkg.author, 'SHA-256 ' + pkg.sha256,
            'New declarations · ' + (additions.join(', ') || 'none'), 'Removed · ' + (removals.join(', ') || 'none'),
        ])) { return }
        try { await this.platform.installPlugin(pkg.packageName, pkg.version) } catch (e) { this.pending = false; throw e }
    }

    async uninstallPlugin (plugin: PluginInfo): Promise<void> {
        if (plugin.isBuiltin || !await this.approve('Deactivate ' + plugin.packageName + '?', [
            'The administrator-provided file remains on the computer.', 'Removed · ' + plugin.info.capabilities.join(', '),
        ])) { return }
        try { await this.platform.uninstallPlugin(plugin.packageName) } catch (e) { this.pending = false; throw e }
    }

    async rollback (): Promise<void> {
        const previous = this.report.rollback
        if (!previous || !await this.approve('Restore the previous reviewed selection?', [
            'Current · ' + (this.installedPlugins.filter(p => !p.isBuiltin).map(p => p.packageName + '@' + p.version).join(', ') || 'none'),
            'Restore · ' + (previous.join(', ') || 'none'),
        ])) { return }
        try { await require('electron').ipcRenderer.invoke('plugin-manager:rollback') } catch (e) { this.pending = false; throw e }
    }
}
