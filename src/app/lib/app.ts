import { app, ipcMain, Menu, Tray, shell, screen, globalShortcut, MenuItemConstructorOptions, WebContents, IpcMainEvent, IpcMainInvokeEvent } from 'electron'
import * as remote from '@electron/remote/main'
import { clipboard, ClipboardItem } from 'electron'
import { createHash } from 'crypto'
import { spawnSync } from 'child_process'
import { execFile } from 'mz/child_process'
import * as path from 'path'
import * as fs from 'fs'
import { Subject, throttleTime } from 'rxjs'

import { brokerOTP } from './vaultAccess'
import { checkBroadcastAccess } from './broadcastAccess'
import { managedPolicy, requireManagedAccess } from '../../ghostshell-core/src/managedAccess'
import { recordManagedEvent, flushManagedAudit, managedAuditStatus } from './managedAudit'
import { registerVaultBroker } from './vaultBroker'
import { loadConfig, saveConfig } from './config'
import { Window, WindowOptions } from './window'
import { pluginManager } from './pluginManager'
import { pluginRestriction, readActivation, readCatalog, selectedPlugins, verifiedEntry } from './pluginTrust'
import { load as loadYaml } from 'js-yaml'
import { PTYManager } from './pty'
import { logMainError } from './errors'

export class Application {
    private tray?: Tray
    private ptyManager = new PTYManager()
    private windows: Window[] = []
    private compatibility = new WeakSet<WebContents>()
    private savingConfig = 0
    private vaultBroker: ReturnType<typeof registerVaultBroker>
    private cachedPlasmaVersion?: [number, number] | null
    private globalHotkey$ = new Subject<void>()
    private quitRequested = false
    userPluginsPath: string

    // eslint-disable-next-line @typescript-eslint/explicit-module-boundary-types
    constructor (private configStore: any) {
        remote.initialize()
        this.vaultBroker = registerVaultBroker(event => this.isAppSender(event) && !this.compatibility.has(event.sender), () => this.ptyManager.revokeObservers())
        this.ptyManager.init(contents => this.windows.some(w => w.webContents === contents))

        // A compatibility window may be left open while the administrator enrolls the device.
        const policyAllowed = (event: IpcMainEvent|IpcMainInvokeEvent) =>
            this.isAppSender(event) && (!this.compatibility.has(event.sender) || !pluginRestriction(process.resourcesPath, {}, true))
        const decisions = new WeakMap<WebContents, Map<string, number>>()
        ipcMain.handle('managed:otp', async (event, resource: string) => {
            if (this.compatibility.has(event.sender) || event.senderFrame !== event.sender.mainFrame || !this.windows.some(w => w.webContents === event.sender) ||
                typeof resource !== 'string' || resource.length > 8192) { throw new Error('Unauthorized broker request') }
            return brokerOTP(resource)
        })
        ipcMain.handle('managed:summary', event => {
            if (!policyAllowed(event)) { throw new Error('Unauthorized policy request') }
            const p = managedPolicy()
            return p ? { actor: p.actor, tenant: p.tenant, source: p.issuer, revision: p.revision, expires: p.expires, grants: p.grants,
                audit: managedAuditStatus(), hasCollector: !!p.siemURL } : null
        })
        ipcMain.handle('managed:flush-audit', async event => {
            if (!policyAllowed(event)) { throw new Error('Unauthorized audit request') }
            try { await flushManagedAudit() } catch { /* Status gives the last unsuccessful attempt without exposing response data. */ }
            return managedAuditStatus()
        })
        ipcMain.on('managed:authorize', (event, action, resource, ticket = '') => {
            if (!policyAllowed(event) ||
                ![action, resource, ticket].every(x => typeof x === 'string' && x.length <= 8192)) {
                event.returnValue = { error: 'Unauthorized policy request' }
                return
            }
            try {
                const decision = requireManagedAccess(action, resource, ticket)
                if (decision.source !== 'local') {
                    recordManagedEvent(action, resource, 'allowed', ticket)
                    if (action === 'change' || action === 'record') {
                        const history = decisions.get(event.sender) ?? new Map<string, number>()
                        for (const [key, expires] of history) { if (expires < Date.now()) { history.delete(key) } }
                        history.set(JSON.stringify([action, resource, ticket]), Date.now() + 60000)
                        decisions.set(event.sender, history)
                    }
                }
                event.returnValue = { decision }
            } catch (error) {
                try { recordManagedEvent(action, resource, 'denied', ticket) } catch { /* fail closed below */ }
                event.returnValue = { error: String(error) }
            }
        })
        ipcMain.on('managed:check-broadcast', (event, resources, expectedScope) => {
            if (!policyAllowed(event)) {
                event.returnValue = { error: 'Unauthorized policy request' }
                return
            }
            try { event.returnValue = checkBroadcastAccess(resources, expectedScope) }
            catch (error) { event.returnValue = { error: String(error) } }
        })
        ipcMain.on('managed:outcome', (event, action, resource, ticket, outcome, transport) => {
            const history = decisions.get(event.sender)
            const key = JSON.stringify([action, resource, ticket])
            if (!policyAllowed(event) ||
                !history || (history.get(key) ?? 0) < Date.now() || !['accepted','failed','unknown'].includes(outcome) ||
                !['ssh','serial','unknown'].includes(transport)) {
                event.returnValue = { error: 'No matching reviewed operation' }
                return
            }
            try {
                recordManagedEvent(action, resource, outcome, ticket, transport, 'allowed')
                history.delete(key)
                event.returnValue = { saved: true }
            } catch { event.returnValue = { error: 'Could not persist managed operation outcome' } }
        })
        const flush = () => flushManagedAudit().catch(() => { /* encrypted events retry on the next interval */ })
        const auditTimer = setInterval(flush, 60000)
        auditTimer.unref()
        app.on('will-quit', () => clearInterval(auditTimer))

        app.on('child-process-gone', (_event, details) => {
            if (details.type === 'GPU' && details.reason !== 'clean-exit') {
                logMainError('GPU process exited', JSON.stringify(details))
            }
        })

        ipcMain.handle('app:save-config', async (event, config, expected?: string) => {
            this.requireAppSender(event)
            if (this.windows.some(window => this.compatibility.has(window.webContents)) &&
                pluginRestriction(process.resourcesPath, loadYaml(config), true)) {
                throw new Error('Restart in bundled mode before saving a protected workspace.')
            }
            this.savingConfig++
            try {
                await saveConfig(config, expected)
                this.broadcastExcept('host:config-change', event.sender, config)
            } finally { this.savingConfig-- }
        })

        ipcMain.handle('app:clipboard-read', async event => {
            this.requireAppSender(event)
            return clipboard.readText()
        })
        ipcMain.handle('app:clipboard-clear-matching', async (event, expected) => {
            this.requireAppSender(event)
            const current = await clipboard.readText()
            if (createHash('sha256').update(current).digest('hex') === expected) { clipboard.clear() }
        })
        ipcMain.handle('app:clipboard-write', async (event, content) => {
            this.requireAppSender(event)
            if (typeof content?.text !== 'string') { throw new Error('Invalid clipboard text') }
            if (typeof content.html === 'string') {
                await clipboard.write([new ClipboardItem({ 'text/plain': content.text, 'text/html': content.html })])
            } else {
                await clipboard.writeText(content.text)
            }
        })

        ipcMain.on('app:lock-vault', event => {
            if (this.isAppSender(event)) {
                this.ptyManager.revokeObservers()
                this.vaultBroker.lockAll()
                this.broadcastExcept('host:vault-lock', event.sender)
            }
        })

        ipcMain.on('app:register-global-hotkey', (event, specs) => {
            if (!this.isAppSender(event)) { return }
            globalShortcut.unregisterAll()
            if (!this.shouldRegisterGlobalHotkeys()) {
                return
            }
            for (const spec of specs) {
                globalShortcut.register(spec, () => this.globalHotkey$.next())
            }
        })

        this.globalHotkey$.pipe(throttleTime(100)).subscribe(() => {
            this.onGlobalHotkey()
        })

        // Compatibility modules have desktop code privileges. Never promote a running
        // compatibility workbench to a vault or managed workspace, including after reload.
        ipcMain.on('plugin-manager:is-compatibility', event => {
            event.returnValue = !this.isAppSender(event) || this.compatibility.has(event.sender)
        })
        ipcMain.handle('plugin-manager:compatibility', event => {
            try {
                this.requireAppSender(event)
                if (this.savingConfig || this.windows.length !== 1 || this.vaultBroker.started(event.sender) ||
                    pluginRestriction(process.resourcesPath, loadConfig(), process.env.GHOSTSHELL_BUNDLED_PLUGINS_ONLY === '0')) { return false }
                const catalog = readCatalog(process.resourcesPath)
                const packages = selectedPlugins(catalog, readActivation(this.userPluginsPath, catalog).active)
                if (!packages.length) { return false }
                for (const pkg of packages) { verifiedEntry(process.resourcesPath, pkg) }
                this.compatibility.add(event.sender)
                return true
            } catch { return false }
        })

        ipcMain.handle('plugin-manager:install', (event, name, version) => {
            this.requireAppSender(event)
            return pluginManager.install(this.userPluginsPath, name, version, loadConfig())
        })

        ipcMain.handle('plugin-manager:uninstall', (event, name) => {
            this.requireAppSender(event)
            return pluginManager.uninstall(this.userPluginsPath, name, loadConfig())
        })

        ipcMain.handle('plugin-manager:rollback', event => {
            this.requireAppSender(event)
            return pluginManager.rollback(this.userPluginsPath, loadConfig())
        })

        ipcMain.handle('get-default-mac-shell', async event => {
            this.requireAppSender(event)
            try {
                return (await execFile('/usr/bin/dscl', ['.', '-read', `/Users/${process.env.LOGNAME}`, 'UserShell']))[0].toString().split(' ')[1].trim()
            } catch {
                return '/bin/bash'
            }
        })

        if (process.platform === 'linux') {
            if ((this.configStore.appearance?.opacity || 1) !== 1) {
                app.commandLine.appendSwitch('enable-transparent-visuals')
                app.disableHardwareAcceleration()
            }
        }
        if (this.configStore.hacks?.disableGPU) {
            app.commandLine.appendSwitch('disable-gpu')
            app.disableHardwareAcceleration()
        }

        this.userPluginsPath = path.join(
            app.getPath('userData'),
            'plugins',
        )

        if (!fs.existsSync(this.userPluginsPath)) {
            fs.mkdirSync(this.userPluginsPath, { recursive: true })
        }

        app.commandLine.appendSwitch('disable-http-cache')
        app.commandLine.appendSwitch('max-active-webgl-contexts', '9000')
        app.commandLine.appendSwitch('lang', 'EN')

        // Leave adapter selection to the OS unless the user supplies a flag
        for (const flag of this.configStore.electronFlags || []) {
            app.commandLine.appendSwitch(flag[0], flag[1])
        }

        app.on('before-quit', () => {
            this.quitRequested = true
        })

        app.on('window-all-closed', () => {
            if (this.quitRequested || process.platform !== 'darwin') {
                app.quit()
            }
        })
    }

    init (): void {
        screen.on('display-metrics-changed', () => this.broadcast('host:display-metrics-changed'))
        screen.on('display-added', () => this.broadcast('host:displays-changed'))
        screen.on('display-removed', () => this.broadcast('host:displays-changed'))
        this.vaultBroker.bindPower(reason => this.broadcast('host:system-lock', reason))
    }

    async newWindow (options?: WindowOptions): Promise<Window> {
        const standalone = this.windows.find(w => this.compatibility.has(w.webContents))
        if (standalone) {
            await standalone.present()
            standalone.focus()
            return standalone
        }
        const window = new Window(this, this.configStore, options)
        this.windows.push(window)
        this.vaultBroker.watch(window.webContents)
        if (this.windows.length === 1) {
            window.makeMain()
        }
        window.visible$.subscribe(visible => {
            if (visible) {
                this.disableTray()
            } else {
                this.enableTray()
            }
        })
        window.closed$.subscribe(() => {
            this.windows = this.windows.filter(x => x !== window)
            if (!this.windows.some(x => x.isMainWindow)) {
                this.windows[0]?.makeMain()
                this.windows[0]?.present()
            }
        })
        if (process.platform === 'darwin') {
            this.setupMenu()
        }
        await window.ready
        return window
    }

    onGlobalHotkey (): void {
        let isPresent = this.windows.some(x => x.isFocused() && x.isVisible())
        const isDockedOnTop = this.windows.some(x => x.isDockedOnTop())
        if (isDockedOnTop) {
            // if docked and on top, hide even if not focused right now
            isPresent = this.windows.some(x => x.isVisible())
        }

        if (isPresent) {
            for (const window of this.windows) {
                window.hide()
            }
        } else {
            for (const window of this.windows) {
                window.present()
            }
        }
    }

    presentAllWindows (): void {
        for (const window of this.windows) {
            window.present()
        }
    }

    broadcast (event: string, ...args: any[]): void {
        for (const window of this.windows) {
            window.send(event, ...args)
        }
    }

    broadcastExcept (event: string, except: WebContents, ...args: any[]): void {
        for (const window of this.windows) {
            if (window.webContents.id !== except.id) {
                window.send(event, ...args)
            }
        }
    }

    async send (event: string, ...args: any[]): Promise<void> {
        if (!this.hasWindows()) {
            await this.newWindow()
        }
        this.windows.filter(w => !w.isDestroyed())[0].send(event, ...args)
    }

    enableTray (): void {
        if (!!this.tray || process.platform === 'linux' || (this.configStore.hideTray ?? false) === true) {
            return
        }

        if (process.platform === 'darwin') {
            this.tray = new Tray(`${app.getAppPath()}/assets/tray-darwinTemplate.png`)
            this.tray.setPressedImage(`${app.getAppPath()}/assets/tray-darwinHighlightTemplate.png`)
        } else {
            // a multi-size ICO on Windows, so the tray icon stays sharp at every display scale
            this.tray = new Tray(`${app.getAppPath()}/assets/${process.platform === 'win32' ? 'tray.ico' : 'tray.png'}`)
        }

        this.tray.on('click', () => setTimeout(() => this.focus()))

        const contextMenu = Menu.buildFromTemplate([{
            label: 'Show',
            click: () => this.focus(),
        }])

        if (process.platform !== 'darwin') {
            this.tray.setContextMenu(contextMenu)
        }

        this.tray.setToolTip(`GhostShell ${app.getVersion()}`)
    }

    disableTray (): void {
        if (process.platform === 'linux') {
            return
        }
        this.tray?.destroy()
        this.tray = undefined
    }

    isAppSender (event: IpcMainEvent|IpcMainInvokeEvent): boolean {
        return event.senderFrame === event.sender.mainFrame && this.windows.some(w => w.webContents === event.sender)
    }

    private requireAppSender (event: IpcMainInvokeEvent): void {
        if (!this.isAppSender(event)) { throw new Error('Only the application workbench can request this operation') }
    }

    hasWindows (): boolean {
        return !!this.windows.length
    }

    private shouldRegisterGlobalHotkeys (): boolean {
        const hotkeyMode = this.configStore.hacks?.globalHotkey
        if (hotkeyMode != null) {
            return !hotkeyMode
        }

        if (process.platform !== 'linux' || !this.isWaylandSession() || !this.isPlasmaSession()) {
            return true
        }

        const plasmaVersion = this.getPlasmaVersion()
        return plasmaVersion ? this.compareVersions(plasmaVersion, [6, 6]) >= 0 : false
    }

    private isWaylandSession (): boolean {
        return (process.env.XDG_SESSION_TYPE ?? '').toLowerCase() === 'wayland' || !!process.env.WAYLAND_DISPLAY
    }

    private isPlasmaSession (): boolean {
        const sessionInfo = [
            process.env.XDG_CURRENT_DESKTOP,
            process.env.DESKTOP_SESSION,
            process.env.GDMSESSION,
        ].join(':').toLowerCase()

        return process.env.KDE_FULL_SESSION === 'true' || sessionInfo.includes('kde') || sessionInfo.includes('plasma')
    }

    private getPlasmaVersion (): [number, number] | null {
        if (this.cachedPlasmaVersion !== undefined) {
            return this.cachedPlasmaVersion
        }
        try {
            const result = spawnSync('plasmashell', ['--version'], { encoding: 'utf8' })
            const output = result.stdout + result.stderr
            const match = /(\d+)\.(\d+)(?:\.(\d+))?/.exec(output)
            this.cachedPlasmaVersion = match ? [
                parseInt(match[1], 10),
                parseInt(match[2], 10),
            ] : null
        } catch {
            this.cachedPlasmaVersion = null
        }
        return this.cachedPlasmaVersion ?? null
    }

    private compareVersions (a: [number, number], b: [number, number]): number {
        for (let i = 0; i < 2; i++) {
            if (a[i] !== b[i]) {
                return a[i] - b[i]
            }
        }
        return 0
    }

    focus (): void {
        for (const window of this.windows) {
            window.present()
        }
    }

    async handleSecondInstance (argv: string[], cwd: string): Promise<void> {
        if (!this.windows.length) {
            await this.newWindow()
        }
        this.presentAllWindows()
        this.windows[this.windows.length - 1].passCliArguments(argv, cwd, true)
    }

    private setupMenu () {
        const template: MenuItemConstructorOptions[] = [
            {
                label: 'Application',
                submenu: [
                    { role: 'about', label: 'About GhostShell' },
                    { type: 'separator' },
                    {
                        label: 'Preferences',
                        accelerator: 'Cmd+,',
                        click: async () => {
                            if (!this.hasWindows()) {
                                await this.newWindow()
                            }
                            this.windows[0].send('host:preferences-menu')
                        },
                    },
                    { type: 'separator' },
                    { role: 'services', submenu: [] },
                    { type: 'separator' },
                    { role: 'hide' },
                    { role: 'hideOthers' },
                    { role: 'unhide' },
                    { type: 'separator' },
                    {
                        label: 'Quit',
                        accelerator: 'Cmd+Q',
                        click: () => {
                            this.quitRequested = true
                            app.quit()
                        },
                    },
                ],
            },
            {
                label: 'Edit',
                submenu: [
                    { role: 'undo' },
                    { role: 'redo' },
                    { type: 'separator' },
                    { role: 'cut' },
                    { role: 'copy' },
                    { role: 'paste' },
                    { role: 'pasteAndMatchStyle' },
                    { role: 'delete' },
                    { role: 'selectAll' },
                ],
            },
            {
                label: 'View',
                submenu: [
                    { role: 'toggleDevTools' },
                    { type: 'separator' },
                    { role: 'togglefullscreen' },
                ],
            },
            {
                role: 'window',
                submenu: [
                    { role: 'minimize' },
                    { role: 'zoom' },
                    { type: 'separator' },
                    { role: 'front' },
                ],
            },
            {
                role: 'help',
                submenu: [
                    {
                        label: 'GHOSTSHELL Documentation',
                        click () {
                            // Docs ship inside the package (resources/docs); in dev they live beside the repo
                            const packaged = path.join((process as any).resourcesPath ?? '', 'docs', 'README.md')
                            const dev = path.join(app.getAppPath(), '..', '..', 'docs', 'ghostshell', 'README.md')
                            shell.openPath(fs.existsSync(packaged) ? packaged : dev)
                        },
                    },
                    {
                        label: 'Built on Tabby (MIT)',
                        click () {
                            shell.openExternal('https://github.com/Eugeny/tabby')
                        },
                    },
                ],
            },
        ]

        if (process.env.GHOSTSHELL_DEV) {
            template[2].submenu!['unshift']({ role: 'reload' })
        }

        Menu.setApplicationMenu(Menu.buildFromTemplate(template))
    }
}
