import { writeFileSync } from 'atomically'
import * as path from 'path'
import { requireManagedAccess } from '../../ghostshell-core/src/managedAccess'
import {
    activationFile, nextActivation, pluginRestriction, readActivation, readCatalog,
    selectedPlugins, validPluginName, validPluginVersion, verifiedEntry,
} from './pluginTrust'

/** No package manager, dependency resolution or lifecycle scripts run on a workstation.
 * Administrator-staged immutable bundles stay outside the user plugin directory. */
export class PluginManager {
    async install (targetPath: string, name: string, version: string, config?: unknown): Promise<void> {
        if (!validPluginName(name) || !validPluginVersion(version)) { throw new Error('Invalid desktop plugin request') }
        this.change(targetPath, config, { packageName: name, version })
    }

    async uninstall (targetPath: string, name: string, config?: unknown): Promise<void> {
        if (!validPluginName(name)) { throw new Error('Invalid desktop plugin request') }
        this.change(targetPath, config, { packageName: name })
    }

    async rollback (targetPath: string, config?: unknown): Promise<void> {
        this.change(targetPath, config, null)
    }

    private change (root: string, config: unknown, request: { packageName: string, version?: string }|null): void {
        const resources = process.resourcesPath
        const blocked = pluginRestriction(resources, config, process.env.GHOSTSHELL_BUNDLED_PLUGINS_ONLY === '0')
        if (blocked) { throw new Error(blocked) }
        const resource = request ? request.packageName + (request.version ? '@' + request.version : '') : 'rollback'
        if (requireManagedAccess('plugin', resource).source !== 'local') { throw new Error('Managed desktop modules must be bundled') }

        const catalog = readCatalog(resources)
        const old = readActivation(root, catalog)
        const next = nextActivation(catalog, old, request)
        for (const pkg of selectedPlugins(catalog, next.active)) { verifiedEntry(resources, pkg) }

        // Every change in this single-instance main process is synchronous. Persist both
        // generations together after all checks so a failed upgrade leaves the old one active.
        writeFileSync(path.join(root, activationFile), JSON.stringify(next), {
            encoding: 'utf8', fsync: true, fsyncWait: true, mode: 0o600,
        })
    }
}

export const pluginManager = new PluginManager()
