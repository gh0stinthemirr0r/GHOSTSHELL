import { app, ipcMain, powerMonitor, utilityProcess, type IpcMainEvent, type IpcMainInvokeEvent, type WebContents } from 'electron'
import { join } from 'path'
import { pathToFileURL } from 'url'
import { VaultTransport, type VaultReply } from './vaultTransport'

type RequestEvent = IpcMainEvent | IpcMainInvokeEvent
const denied: VaultReply = { ok: false, error: 'Unauthorized vault request' }

function launch () {
    const env: Record<string, string> = {}
    for (const name of ['SystemRoot', 'WINDIR', 'TEMP', 'TMP', 'TMPDIR', 'LANG', 'LC_ALL', 'TZ']) {
        if (process.env[name]) { env[name] = process.env[name]! }
    }
    return utilityProcess.fork(join(app.getAppPath(), 'dist', 'vaultWorker.js'), [], {
        serviceName: 'GhostVault', env, stdio: 'ignore', execArgv: [],
    })
}

/** Bind the worker to one workbench document. A caller cannot supply a process ID or pick a peer. */
export function registerVaultBroker (isWorkbench: (event: RequestEvent) => boolean, revokeObservers: () => void) {
    const entry = pathToFileURL(join(app.getAppPath(), 'dist', 'index.html')).href
    const current = (owner: WebContents) => !owner.isDestroyed() && owner.getURL() === entry
    const authorized = (event: RequestEvent) => current(event.sender) && isWorkbench(event) &&
        !!event.senderFrame && event.senderFrame.url === entry
    const broker = new VaultTransport<WebContents>(launch, owner => {
        revokeObservers()
        if (current(owner)) { owner.send('host:vault-lock') }
    }, (owner, fraction) => { if (current(owner)) { owner.send('vault:progress', fraction) } })

    const call = async (event: RequestEvent, request: unknown, sync = false): Promise<VaultReply> => {
        try {
            if (!authorized(event)) { return denied }
            const result = await broker.request(event.sender, request, sync)
            return authorized(event) ? result : denied
        } catch { return denied }
    }
    ipcMain.handle('vault:request', (event, request) => call(event, request))
    ipcMain.on('vault:record', (event, request) => {
        // The renderer needs a synchronous reply inside a transaction. The main
        // process remains asynchronous so a concurrent lock can cancel the call.
        void call(event, request, true).then(result => {
            try { event.returnValue = result } catch { /* renderer already exited */ }
        })
    })
    ipcMain.on('vault:lock', event => { if (authorized(event)) { broker.close(event.sender) } })
    app.on('will-quit', () => broker.pause('quit'))
    return {
        watch (owner: WebContents) {
            const invalidate = () => broker.close(owner)
            owner.once('destroyed', invalidate)
            owner.on('render-process-gone', invalidate)
            owner.on('did-start-navigation', details => {
                if (details.isMainFrame && !details.isSameDocument) { invalidate() }
            })
        },
        started: (owner: WebContents) => broker.started(owner),
        lockAll: () => broker.closeAll(),
        bindPower (broadcast: (reason: string) => void) {
            const pause = (reason: string) => {
                broker.pause(reason)
                revokeObservers()
                broadcast(reason)
            }
            powerMonitor.on('lock-screen', () => pause('screen'))
            powerMonitor.on('unlock-screen', () => broker.resume('screen'))
            powerMonitor.on('suspend', () => pause('suspend'))
            powerMonitor.on('resume', () => broker.resume('suspend'))
        },
    }
}
