import { app, BrowserWindow, dialog } from 'electron'
import { join } from 'path'
import { stripVTControlCharacters } from 'util'
import { randomUUID } from 'crypto'
import { readSessionExtension, SessionExtension } from './sessionExtension'
import { requireManagedAccess } from '../../ghostshell-core/src/managedAccess'
import { recordManagedEvent } from './managedAudit'

const resource = 'local-pty'
const lifetime = 15 * 60 * 1000
const maximum = 64 * 1024

export class LocalObserver {
    private window: BrowserWindow|null = null
    private pending = false
    private expires = 0
    private actor = ''
    private tenant = ''
    private output = ''
    private ready = false
    private timer?: NodeJS.Timeout
    private flush?: NodeJS.Timeout
    private extension?: { file: string, root: string, grant: SessionExtension }

    constructor (private id: string) {}

    get remainingSeconds (): number { return Math.max(0, Math.ceil((this.expires - Date.now()) / 1000)) }

    get participant (): string|null {
        return this.window && [this.actor, this.extension?.grant.name].filter(Boolean).join(' / ') || null
    }

    private epoch = 0

    get grantVersion (): number|null { return this.window ? this.epoch : null }

    async invite (owner: BrowserWindow, active: () => boolean, extension = false): Promise<void> {
        if (this.pending || this.window) { return }
        const epoch = this.epoch
        this.pending = true
        try {
            if (extension) {
                const chosen = await dialog.showOpenDialog(owner, { title: 'Select a signed session extension', properties: ['openFile'], filters: [{ name: 'GHOSTSHELL session extension', extensions: ['gsext'] }] })
                if (chosen.canceled || !chosen.filePaths.length || epoch !== this.epoch || !active()) { return }
                const root = join(process.resourcesPath, 'extension-root.pem')
                const file = chosen.filePaths[0]
                this.extension = { file, root, grant: readSessionExtension(file, root) }
            }
            const grant = this.extension?.grant
            const authorize = () => grant ? requireManagedAccess('plugin', grant.digest) : requireManagedAccess('observe', resource)
            const initial = authorize()
            const consent = await dialog.showMessageBox(owner, {
                type: 'question', message: grant ? `Grant ${grant.name} read access to this terminal?` : 'Open a read-only observer on this computer?',
                detail: grant ? `Publisher SHA-256: ${grant.publisher}\nCapability: session.output.read\nOnly new output, for up to 15 minutes. Revoke from this terminal's menu.` :
                    `New output from this local terminal will be visible to ${initial.actor} for up to 15 minutes. Revoke access from the terminal menu at any time.`,
                buttons: ['Cancel', grant ? 'Run extension' : 'Open observer'], defaultId: 0, cancelId: 0,
            })
            if (consent.response !== 1 || epoch !== this.epoch || !active()) { return }
            const decision = authorize()
            if (decision.actor !== initial.actor || decision.tenant !== initial.tenant) { return }
            this.expires = Math.min(Date.now() + lifetime, grant?.expires ?? Infinity, decision.expires ? Date.parse(decision.expires) : Infinity)
            this.actor = decision.actor
            this.tenant = decision.tenant
            recordManagedEvent(grant ? 'plugin' : 'observe', this.id, 'opened', '', 'local-pty')
            const viewer = new BrowserWindow({
                parent: owner, width: 820, height: 520, show: false, autoHideMenuBar: true,
                webPreferences: {
                    nodeIntegration: false, contextIsolation: true, sandbox: true, devTools: false, webSecurity: true,
                    partition: 'ghostshell-observer-' + randomUUID(), preload: join(app.getAppPath(), 'assets', 'observer-preload.js'),
                },
            })
            this.window = viewer
            viewer.removeMenu()
            viewer.webContents.session.setPermissionRequestHandler((_contents, _permission, callback) => callback(false))
            viewer.webContents.session.setPermissionCheckHandler(() => false)
            viewer.webContents.setWindowOpenHandler(() => ({ action: 'deny' }))
            viewer.webContents.on('will-navigate', e => e.preventDefault())
            viewer.webContents.on('will-attach-webview', e => e.preventDefault())
            viewer.once('closed', () => this.stop('closed'))
            this.timer = setInterval(() => this.check(true), 1000)
            await viewer.loadFile(join(app.getAppPath(), 'assets', grant ? 'extension.html' : 'observer.html'))
            if (this.window !== viewer || !this.check()) { return }
            this.ready = true
            if (grant) { viewer.webContents.send('observer:extension', grant.name, grant.code) }
            this.send()
            viewer.show()
        } catch (error) {
            this.stop('failed')
            throw error
        } finally {
            this.pending = false
            if (!this.window) { this.extension = undefined }
        }
    }

    private check (revalidate = false): boolean {
        try {
            const ext = this.extension
            if (ext && revalidate) {
                const current = readSessionExtension(ext.file, ext.root)
                if (current.digest !== ext.grant.digest || current.publisher !== ext.grant.publisher) {
                    this.stop('revoked')
                    return false
                }
            }
            const access = ext ? requireManagedAccess('plugin', ext.grant.digest) : requireManagedAccess('observe', resource)
            if (this.window && Date.now() < this.expires && access.tenant === this.tenant && access.actor === this.actor) {
                return true
            }
        } catch { /* revoked policy fails closed */ }
        this.stop('expired')
        return false
    }

    push (data: Buffer): void {
        if (!this.window) { return }
        // Keep terminal bytes as inert plain text; the viewer has no input or IPC bridge.
        this.output = (this.output + stripVTControlCharacters(data.toString('utf8')).replace(/[\x00-\x08\x0b-\x1f\x7f]/g, '')).slice(-maximum)
        if (this.ready && !this.flush) {
            this.flush = setTimeout(() => {
                this.flush = undefined
                if (this.check()) { this.send() }
            }, 100)
        }
    }

    private send (): void {
        const principal = [this.tenant, this.actor, this.extension?.grant.name].filter(Boolean).join(' / ')
        this.window?.webContents.send('observer:snapshot', `${principal} · Expires ${new Date(this.expires).toLocaleTimeString()}`, this.output)
    }

    stop (reason: string): void {
        this.epoch++
        const viewer = this.window
        const action = this.extension ? 'plugin' : 'observe'
        this.extension = undefined
        this.window = null
        this.ready = false
        this.output = ''
        clearTimeout(this.flush)
        clearInterval(this.timer)
        this.flush = undefined
        if (viewer) {
            if (!viewer.isDestroyed()) { viewer.destroy() }
            try { recordManagedEvent(action, this.id, reason, '', 'local-pty') } catch (e) {
                console.error('Could not audit observer closure:', e)
            }
        }
    }
}
