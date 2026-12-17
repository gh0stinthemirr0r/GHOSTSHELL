// Registers main-process error logging - must be first so it catches import-time errors
import { logMainError } from './errors'

import { app, ipcMain, Menu, dialog } from 'electron'

// set userData Path on portable version
import './portable'

// set defaults of environment variables
import 'dotenv/config'
process.env.GHOSTSHELL_PLUGINS ??= ''
process.env.GHOSTSHELL_CONFIG_DIRECTORY ??= app.getPath('userData')

process.setSourceMapsEnabled(true)
import './sentry'
import './lru'
import { parseArgs } from './cli'
import { Application } from './app'
import electronDebug from 'electron-debug'
import { loadConfig, loadStartupSettings, saveStartupSettings } from './config'
import { applyTlsPolicy } from './tlsPolicy'

const argv = parseArgs(process.argv, process.cwd())

// eslint-disable-next-line @typescript-eslint/init-declarations
let configStore: any

try {
    configStore = loadConfig()
} catch (err) {
    dialog.showErrorBox('Could not read config', err.message)
    app.exit(1)
}

// An encrypted config keeps its settings inside GhostVault, which is still locked here: until a
// window can read them, the HTTPS policy last applied stands in, here and in the windows, which
// get this same config to start with
let rememberedTlsPolicy = loadStartupSettings().tlsPolicy
if (configStore?.encrypted && configStore.security?.tlsPolicy === undefined && rememberedTlsPolicy) {
    configStore.security = { ...configStore.security, tlsPolicy: rememberedTlsPolicy }
}
let appliedTlsPolicy: unknown = configStore?.security?.tlsPolicy
console.log('TLS key exchange (main):', applyTlsPolicy(appliedTlsPolicy))

// a window sends the policy whenever it reads or changes the configuration
ipcMain.on('app:tls-policy', (event, policy: unknown) => {
    if (!application.isAppSender(event)) { return }
    if (policy !== appliedTlsPolicy) {
        appliedTlsPolicy = policy
        console.log('TLS key exchange (main):', applyTlsPolicy(policy))
    }
    if (typeof policy === 'string' && policy !== rememberedTlsPolicy) {
        rememberedTlsPolicy = policy
        saveStartupSettings({ tlsPolicy: policy }).catch(err => console.error('Could not save startup settings:', err))
    }
})

process.mainModule = module

const application = new Application(configStore)

// Disposable and side-by-side profiles must not take over desktop links.
if (!process.env.GHOSTSHELL_USER_DATA_DIRECTORY) {
    if (!process.defaultApp) {
        app.setAsDefaultProtocolClient('ghostshell')
    } else if (process.argv.length >= 2) {
        app.setAsDefaultProtocolClient('ghostshell', process.execPath, [process.argv[1]])
    }
}

ipcMain.on('app:new-window', event => {
    if (application.isAppSender(event)) { application.newWindow({ hidden: argv.hidden }) }
})

process.on('uncaughtException', err => {
    application.broadcast('uncaughtException', err)
})

if (argv.d) {
    electronDebug({
        isEnabled: true,
        showDevTools: true,
        devToolsMode: 'undocked',
    })
}

app.on('activate', async () => {
    if (!application.hasWindows()) {
        application.newWindow()
    } else {
        application.focus()
    }
})

// Handle URL scheme on macOS
app.on('open-url', async (event, url) => {
    event.preventDefault()
    console.log('Received open-url event:', url)
    if (!application.hasWindows()) {
        process.argv.push(url)
    } else {
        await app.whenReady()
        application.handleSecondInstance([url], process.cwd())
    }
})

app.on('second-instance', async (_event, newArgv, cwd) => {
    application.handleSecondInstance(newArgv, cwd)
})

if (!app.requestSingleInstanceLock()) {
    app.quit()
    app.exit(0)
}

app.on('ready', async () => {
    if (process.platform === 'darwin') {
        app.dock?.setMenu(Menu.buildFromTemplate([
            {
                label: 'New window',
                click () {
                    this.app.newWindow()
                },
            },
        ]))
        // a dev run is Electron.app with Electron's icon; the packaged app bundle has its own
        if (!app.isPackaged) {
            app.dock?.setIcon(`${app.getAppPath()}/assets/logo.png`)
        }
    }

    try {
        application.init()

        const window = await application.newWindow({ hidden: argv.hidden })
        await window.ready
        window.passCliArguments(process.argv, process.cwd(), false)
        if (!argv.hidden) { window.focus() }
    } catch (err) {
        logMainError('Failed to open window', err)
        dialog.showErrorBox('GhostShell failed to start', String(err?.stack ?? err))
        app.exit(1)
    }
})
