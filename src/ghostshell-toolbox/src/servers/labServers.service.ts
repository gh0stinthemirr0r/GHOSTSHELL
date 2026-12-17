import * as fs from 'fs'
import * as os from 'os'
import * as path from 'path'
import { ChildProcess, spawn } from 'child_process'
import { Injectable, NgZone } from '@angular/core'
import { Subject } from 'rxjs'
import { ConfigService, NotificationsService, PlatformService } from 'ghostshell-core'
import { RunningServer, startHttpServer, startTftpServer } from './labServers'

export type ServerKind = 'http' | 'tftp'

export interface XServerInfo {
    id: string
    name: string
    path: string
}

/**
 * Local lab servers (F-607): HTTP and TFTP, bound to 127.0.0.1 unless another interface is
 * chosen, asking before serving each new remote address, stopping on their own after a
 * while, with an access log. Plus X server orchestration (F-605).
 */
@Injectable({ providedIn: 'root' })
export class LabServersService {
    readonly running: Partial<Record<ServerKind, RunningServer>> = {}
    readonly log: string[] = []
    readonly changed$ = new Subject<void>()
    private consentGeneration = 0
    private allowed = new Set<string>()
    private denied = new Set<string>()
    private timers: Partial<Record<ServerKind, ReturnType<typeof setTimeout>>> = {}
    private asking = new Map<string, Promise<boolean>>()

    xProcess: ChildProcess|null = null
    xServer: XServerInfo|null = null

    constructor (
        private config: ConfigService,
        private platform: PlatformService,
        private notifications: NotificationsService,
        private zone: NgZone,
    ) { }

    get settings (): any {
        return this.config.store.toolbox?.servers ?? {}
    }

    get enabled (): boolean {
        return this.settings.enabled !== false
    }

    /** Addresses to bind to: loopback, every IPv4 interface, or all */
    interfaces (): { address: string, name: string }[] {
        const out = [{ address: '127.0.0.1', name: 'This computer only (127.0.0.1)' }]
        for (const [name, list] of Object.entries(os.networkInterfaces())) {
            for (const i of list ?? []) {
                if (i.family === 'IPv4' && !i.internal) {
                    out.push({ address: i.address, name: `${name} (${i.address})` })
                }
            }
        }
        out.push({ address: '0.0.0.0', name: 'All interfaces (0.0.0.0)' })
        return out
    }

    private addLog (kind: ServerKind|'x', line: string): void {
        this.log.push(`${new Date().toLocaleTimeString()} ${kind.toUpperCase()} ${line}`)
        if (this.log.length > 500) {
            this.log.splice(0, this.log.length - 500)
        }
        this.changed$.next()
    }

    private allow (ip: string): Promise<boolean> {
        // requests from this machine need no prompt
        if (ip === '::1' || /^(::ffff:)?127\./.test(ip) || this.allowed.has(ip)) {
            return Promise.resolve(true)
        }
        if (this.denied.has(ip)) {
            return Promise.resolve(false)
        }
        if (!this.asking.has(ip)) {
            const generation = this.consentGeneration
            this.asking.set(ip, this.zone.run(async () => {
                const ok = (await this.platform.showMessageBox({
                    type: 'warning',
                    message: `Let ${ip} use the lab servers?`,
                    detail: 'It is asking for a file from the HTTP or TFTP server you started. The answer applies until the servers stop.',
                    buttons: ['Allow', 'Deny'],
                    defaultId: 1,
                    cancelId: 1,
                })).response === 0
                if (generation !== this.consentGeneration) { return false }
                ;(ok ? this.allowed : this.denied).add(ip)
                this.asking.delete(ip)
                return ok
            }))
        }
        return this.asking.get(ip)!
    }

    async start (kind: ServerKind): Promise<void> {
        if (!this.enabled) {
            throw new Error('Lab servers are turned off by policy')
        }
        if (this.running[kind]) {
            return
        }
        const s = this.settings[kind] ?? {}
        const root = (s.root ?? '').trim()
        if (!root || !fs.existsSync(root) || !fs.statSync(root).isDirectory()) {
            throw new Error('Choose a folder to serve')
        }
        const common = {
            root,
            bind: s.bind || '127.0.0.1',
            port: Number(s.port) || (kind === 'http' ? 8080 : 69),
            log: (line: string) => this.zone.run(() => this.addLog(kind, line)),
            allow: (ip: string) => this.allow(ip),
        }
        const server = kind === 'http'
            ? await startHttpServer({ ...common, listing: !!s.listing })
            : await startTftpServer({ ...common, allowWrite: !!s.allowWrite, maxFileBytes: (Number(s.maxFileMegabytes) || 64) * 1024 * 1024 })
        this.running[kind] = server
        const minutes = Number(s.autoStopMinutes) || 0
        if (minutes > 0) {
            this.timers[kind] = setTimeout(() => this.zone.run(() => {
                this.addLog(kind, `stopped after ${minutes} minutes`)
                this.notifications.notice(`The ${kind.toUpperCase()} server stopped after ${minutes} minutes`)
                this.stop(kind)
            }), minutes * 60000)
        }
        this.changed$.next()
    }

    async stop (kind: ServerKind): Promise<void> {
        const server = this.running[kind]
        if (this.timers[kind]) {
            clearTimeout(this.timers[kind])
            this.timers[kind] = undefined
        }
        if (server) {
            this.running[kind] = undefined
            await server.stop()
            this.addLog(kind, 'stopped')
        }
        if (!this.running.http && !this.running.tftp) {
            this.consentGeneration++
            this.asking.clear()
            this.allowed.clear()
            this.denied.clear()
        }
        this.changed$.next()
    }

    // --------------------------------------------------------------- X server

    detectXServers (): XServerInfo[] {
        const env = (name: string) => process.env[name] ?? ''
        const candidates: XServerInfo[] = [
            { id: 'vcxsrv', name: 'VcXsrv', path: path.join(env('ProgramFiles'), 'VcXsrv', 'vcxsrv.exe') },
            { id: 'vcxsrv', name: 'VcXsrv', path: path.join(env('ProgramFiles(x86)'), 'VcXsrv', 'vcxsrv.exe') },
            { id: 'xming', name: 'Xming', path: path.join(env('ProgramFiles(x86)'), 'Xming', 'Xming.exe') },
            { id: 'xming', name: 'Xming', path: path.join(env('ProgramFiles'), 'Xming', 'Xming.exe') },
            { id: 'x410', name: 'X410', path: path.join(env('LOCALAPPDATA'), 'Microsoft', 'WindowsApps', 'X410.exe') },
            { id: 'cygwin', name: 'Cygwin/X', path: 'C:\\cygwin64\\bin\\XWin.exe' },
        ]
        const seen = new Set<string>()
        return candidates.filter(c => {
            if (seen.has(c.id) || !c.path || !fs.existsSync(c.path)) {
                return false
            }
            seen.add(c.id)
            return true
        })
    }

    get xSettings (): any {
        return this.config.store.toolbox?.xserver ?? {}
    }

    /** Arguments for display :0 in the chosen mode */
    xArguments (server: XServerInfo): string[] {
        const mode = this.xSettings.mode ?? 'multiwindow'
        const clipboard = this.xSettings.clipboard !== false
        const openAccess = this.xSettings.accessControl === false
        switch (server.id) {
            case 'x410':
                return [mode === 'multiwindow' ? '/wm' : '/desktop']
            case 'xming':
            case 'cygwin':
                return [':0', mode === 'fullscreen' ? '-fullscreen' : mode === 'multiwindow' ? '-multiwindow' : '-nodecoration', clipboard ? '-clipboard' : '-noclipboard', ...openAccess ? ['-ac'] : []]
            default:
                return [':0', mode === 'fullscreen' ? '-fullscreen' : mode === 'multiwindow' ? '-multiwindow' : '-nodecoration', clipboard ? '-clipboard' : '-noclipboard', '-wgl', ...openAccess ? ['-ac'] : []]
        }
    }

    async startX (): Promise<void> {
        if (this.xProcess) {
            return
        }
        const servers = this.detectXServers()
        const wanted = this.xSettings.server ?? 'auto'
        const server = servers.find(s => wanted === 'auto' || s.id === wanted)
        if (!server) {
            throw new Error('No X server found. Install VcXsrv, Xming or X410.')
        }
        const args = this.xArguments(server)
        const child = spawn(server.path, args, { windowsHide: false })
        this.xProcess = child
        this.xServer = server
        this.addLog('x', `${server.name} started: ${args.join(' ')}`)
        child.on('exit', code => this.zone.run(() => {
            this.addLog('x', `${server.name} exited${code !== null ? ` (${code})` : ''}`)
            this.xProcess = null
            this.xServer = null
            this.changed$.next()
        }))
        child.on('error', e => this.zone.run(() => this.addLog('x', `could not start: ${e.message}`)))
        if (this.xSettings.setDisplay !== false && !this.config.store.ssh?.x11Display) {
            this.config.store.ssh.x11Display = 'localhost:0'
            await this.config.save()
            this.addLog('x', 'SSH X11 forwarding now uses localhost:0')
        }
        this.changed$.next()
    }

    stopX (): void {
        this.xProcess?.kill()
    }
}
