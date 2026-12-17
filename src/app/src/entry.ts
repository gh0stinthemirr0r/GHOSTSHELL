import 'zone.js'
import 'core-js/proposals/reflect-metadata'
import 'rxjs'

import './global.scss'
import './toastr.scss'

// Importing before @angular/*
import { findPlugins, initModuleLookup, loadPlugins } from './plugins'

import { enableProdMode, NgModuleRef, ApplicationRef } from '@angular/core'
import { enableDebugTools } from '@angular/platform-browser'
import { platformBrowserDynamic } from '@angular/platform-browser-dynamic'
import { ipcRenderer } from 'electron'

import { getRootModule } from './app.module'
import { applyTlsPolicy } from '../lib/tlsPolicy'
import { BootstrapData, BOOTSTRAP_DATA, PluginInfo } from '../../ghostshell-core/src/api/mainProcess'

// Always land on the start view
location.hash = ''

;(process as any).enablePromiseAPI = true

if (process.platform === 'win32' && !('HOME' in process.env)) {
    process.env.HOME = `${process.env.HOMEDRIVE}${process.env.HOMEPATH}`
}

if (process.env.GHOSTSHELL_DEV && !process.env.GHOSTSHELL_FORCE_ANGULAR_PROD) {
    console.warn('Running in debug mode')
} else {
    enableProdMode()
}

async function bootstrap (bootstrapData: BootstrapData, plugins: PluginInfo[], safeMode = false): Promise<NgModuleRef<any>> {
    if (safeMode) {
        plugins = plugins.filter(x => x.isBuiltin)
    }

    const pluginModules = await loadPlugins(plugins, (current, total) => {
        (document.querySelector('.progress .bar') as HTMLElement).style.width = `${100 * current / total}%` // eslint-disable-line
    })
    // Settings components are requested after module initialization to avoid a
    // circular dependency. Expose that module alone instead of Node's loader.
    Object.defineProperty(window, 'ghostshellSettings', {
        configurable: true, get: () => global['require']('ghostshell-settings'),
    })

    window['pluginModules'] = pluginModules

    const module = getRootModule(pluginModules)
    const moduleRef = await platformBrowserDynamic([
        { provide: BOOTSTRAP_DATA, useValue: bootstrapData },
    ]).bootstrapModule(module)
    if (process.env.GHOSTSHELL_DEV) {
        const applicationRef = moduleRef.injector.get(ApplicationRef)
        const componentRef = applicationRef.components[0]
        enableDebugTools(componentRef)
    }
    return moduleRef
}

/**
 * Settings → Security → HTTPS from the configuration itself, here and in the main process: once
 * it can be read (an encrypted one only after GhostVault is unlocked) and whenever it changes.
 * Until then the startup copy from the main process applies.
 */
function followTlsPolicy (moduleRef: NgModuleRef<any>): void {
    try {
        // the ghostshell-core instance the plugins share, loaded by initModuleLookup()
        const { ConfigService } = global['require']('ghostshell-core')
        const config = moduleRef.injector.get(ConfigService)
        let applied: unknown = Symbol('not applied yet')
        const apply = () => {
            const policy = config.store?.security?.tlsPolicy
            if (policy !== applied) {
                applied = policy
                console.log('TLS key exchange (renderer):', applyTlsPolicy(policy))
                ipcRenderer.send('app:tls-policy', policy)
            }
        }
        config.ready$.subscribe(apply)
        config.changed$.subscribe(apply)
    } catch (error) {
        console.error('Could not follow the HTTPS policy setting:', error)
    }
}

ipcRenderer.once('start', async (_$event, bootstrapData: BootstrapData) => {
    console.log('TLS key exchange (renderer):', applyTlsPolicy(bootstrapData.config.security?.tlsPolicy))

    try {
        const report = initModuleLookup(bootstrapData.userPluginsPath, bootstrapData.config)
        Object.assign(bootstrapData, { desktopPluginReport: report })
    } catch {
        console.error('Bundled module integrity check failed')
        document.body.textContent = 'GHOSTSHELL could not verify its bundled modules. Repair the installation or rebuild the development workspace.'
        return
    }

    let plugins = findPlugins()
    bootstrapData.installedPlugins = plugins
    if (bootstrapData.config.pluginBlacklist) {
        plugins = plugins.filter(x => !bootstrapData.config.pluginBlacklist.includes(x.name))
    }
    plugins = plugins.filter(x => x.name !== 'web')

    console.log('Starting with desktop modules:', plugins.map(p => p.packageName))
    try {
        followTlsPolicy(await bootstrap(bootstrapData, plugins))
    } catch (error) {
        console.error('Angular bootstrapping error:', error)
        console.warn('Trying safe mode')
        window['safeModeReason'] = error
        try {
            followTlsPolicy(await bootstrap(bootstrapData, plugins, true))
        } catch (error2) {
            console.error('Bootstrap failed:', error2)
        }
    }
})

ipcRenderer.send('ready')
