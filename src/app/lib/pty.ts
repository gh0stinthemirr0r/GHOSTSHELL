import * as nodePTY from 'node-pty'
import { v4 as uuidv4 } from 'uuid'
import { BrowserWindow, ipcMain, IpcMainEvent, IpcMainInvokeEvent, WebContents } from 'electron'
import { LocalObserver } from './localObserver'
import { UTF8Splitter } from './utfSplitter'
import { Observable, Subject, debounceTime } from 'rxjs'

class PTYDataQueue {
    private buffers: Buffer[] = []
    private delta = 0
    private maxChunk = 1024 * 100
    private maxDelta = this.maxChunk * 5
    private flowPaused = false
    private decoder = new UTF8Splitter()
    private output$ = new Subject<Buffer>()

    constructor (private pty: nodePTY.IPty, private onData: (data: Buffer) => void) {
        this.output$.pipe(debounceTime(500)).subscribe(() => {
            const remainder = this.decoder.flush()
            if (remainder.length) {
                this.onData(remainder)
            }
        })
    }

    push (data: Buffer) {
        this.buffers.push(data)
        this.maybeEmit()
    }

    ack (length: number) {
        this.delta -= length
        this.maybeEmit()
    }

    private maybeEmit () {
        if (this.delta <= this.maxDelta && this.flowPaused) {
            this.resume()
            return
        }
        if (this.buffers.length > 0) {
            if (this.delta > this.maxDelta && !this.flowPaused) {
                this.pause()
                return
            }

            const buffersToSend: Buffer[] = []
            let totalLength = 0
            while (totalLength < this.maxChunk && this.buffers.length) {
                totalLength += this.buffers[0].length
                buffersToSend.push(this.buffers.shift()!)
            }

            if (buffersToSend.length === 0) {
                return
            }

            let toSend = Buffer.concat(buffersToSend)
            if (toSend.length > this.maxChunk) {
                this.buffers.unshift(toSend.slice(this.maxChunk))
                toSend = toSend.slice(0, this.maxChunk)
            }
            this.emitData(toSend)
            this.delta += toSend.length

            if (this.buffers.length) {
                setImmediate(() => this.maybeEmit())
            }
        }
    }

    private emitData (data: Buffer) {
        const validChunk = this.decoder.write(data)
        this.onData(validChunk)
        this.output$.next(validChunk)
    }

    private pause () {
        this.pty.pause()
        this.flowPaused = true
    }

    private resume () {
        this.pty.resume()
        this.flowPaused = false
        this.maybeEmit()
    }
}

export class PTY {
    private pty: nodePTY.IPty
    private outputQueue: PTYDataQueue
    private closedSubject = new Subject<void>()
    readonly observer: LocalObserver
    exited = false

    constructor (private id: string, readonly owner: WebContents, ...args: any[]) {
        this.observer = new LocalObserver(id)
        this.pty = (nodePTY as any).spawn(...args)
        for (const key of ['close', 'exit']) {
            (this.pty as any).on(key, (...eventArgs) => this.emit(key, ...eventArgs))
        }

        this.outputQueue = new PTYDataQueue(this.pty, data => {
            setImmediate(() => this.emit('data', data))
        })

        this.pty.onData(data => this.outputQueue.push(Buffer.from(data)))
        this.pty.onExit(() => {
            this.exited = true
            this.observer.stop('session-ended')
        })
    }

    getPID (): number {
        return this.pty.pid
    }

    get closed$ (): Observable<void> {
        return this.closedSubject.asObservable()
    }

    resize (columns: number, rows: number): void {
        if ((this.pty as any)._writable) {
            this.pty.resize(columns, rows)
        }
    }

    write (buffer: Buffer): void {
        if ((this.pty as any)._writable) {
            this.pty.write(buffer as any)
        }
    }

    ackData (length: number): void {
        this.outputQueue.ack(length)
    }

    kill (signal?: string): void {
        this.pty.kill(signal)
    }

    private emit (event: string, ...args: any[]) {
        if (event === 'data') {
            this.observer.push(args[0])
        }
        if (!this.owner.isDestroyed()) {
            this.owner.send(`pty:${this.id}:${event}`, ...args)
        }
        if (event === 'close') {
            this.closedSubject.next()
            this.closedSubject.complete()
        }
    }
}

export class PTYManager {
    private ptys = new Map<string, PTY>()

    revokeObservers (): void {
        for (const pty of this.ptys.values()) { pty.observer.stop('locked') }
    }

    private owned (event: IpcMainEvent|IpcMainInvokeEvent, id: string): PTY|undefined {
        const pty = this.ptys.get(id)
        return pty?.owner === event.sender && event.senderFrame === event.sender.mainFrame ? pty : undefined
    }

    init (isAppWindow: (contents: WebContents) => boolean): void {
        ipcMain.handle('pty:observer', async (event, id: string, action: string, version?: number) => {
            const pty = this.owned(event, id)
            if (!pty || pty.exited) { throw new Error('Local terminal unavailable') }
            if (action === 'invite' || action === 'extension') {
                const owner = BrowserWindow.fromWebContents(event.sender)
                if (owner) { await pty.observer.invite(owner, () => this.owned(event, id) === pty && !pty.exited, action === 'extension') }
            } else if (action === 'review') {
                return { actor: pty.observer.participant, seconds: pty.observer.remainingSeconds, version: pty.observer.grantVersion }
            } else if (action === 'revoke-reviewed') {
                if (typeof version !== 'number' || pty.observer.grantVersion !== version) { throw new Error('Observer changed') }
                pty.observer.stop('revoked')
            } else if (action === 'indicator') {
                return { actor: pty.observer.participant, seconds: pty.observer.remainingSeconds }
            } else if (action === 'revoke') {
                pty.observer.stop('revoked')
            } else if (action !== 'status') {
                throw new Error('Unknown observer operation')
            }
            return pty.observer.participant
        })
        ipcMain.on('pty:spawn', (event, ...options) => {
            if (!isAppWindow(event.sender) || event.senderFrame !== event.sender.mainFrame) {
                event.returnValue = { error: 'Only an application window may open a local shell' }
                return
            }
            const id = uuidv4().toString()

            try {
                const owner = event.sender
                const pty = new PTY(id, owner, ...options)
                this.ptys.set(id, pty)
                const release = () => {
                    pty.observer.stop('owner-closed')
                    this.ptys.delete(id)
                    if (!pty.exited) {
                        try {
                            pty.kill()
                        } catch { /* the child can already have exited */ }
                    }
                }
                owner.once('destroyed', release)

                // A PTY owns its output queue and native event handlers. Release
                // the manager's reference as soon as the child process exits so
                // repeatedly opened terminals cannot accumulate in this table.
                pty.closed$.subscribe(() => {
                    owner.removeListener('destroyed', release)
                    if (this.ptys.get(id) === pty) {
                        this.ptys.delete(id)
                    }
                })
            } catch (error) {
                // Spawning fails for reasons the user can act on - an invalid
                // working directory being by far the most common one. Reporting
                // that back beats taking down the main process with an
                // uncaught exception.
                const cwd = options[2]?.cwd
                event.returnValue = {
                    error: cwd ? `${error.message} (working directory: ${cwd})` : error.message,
                }
                return
            }
            event.returnValue = { id }
        })

        ipcMain.on('pty:exists', (event, id) => {
            const pty = this.owned(event, id)
            event.returnValue = Boolean(pty && !pty.exited)
        })

        ipcMain.on('pty:get-pid', (event, id) => {
            event.returnValue = this.owned(event, id)?.getPID() ?? null
        })

        ipcMain.on('pty:resize', (event, id, columns, rows) => {
            this.owned(event, id)?.resize(columns, rows)
        })

        ipcMain.on('pty:write', (event, id, data) => {
            this.owned(event, id)?.write(Buffer.from(data))
        })

        ipcMain.on('pty:kill', (event, id, signal) => {
            this.owned(event, id)?.kill(signal)
        })

        ipcMain.on('pty:ack-data', (event, id, length) => {
            this.owned(event, id)?.ackData(length)
        })
    }
}
