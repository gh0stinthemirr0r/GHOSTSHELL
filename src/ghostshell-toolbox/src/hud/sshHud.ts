import { NgZone } from '@angular/core'
import { Subscription } from 'rxjs'
import { ConfigService } from 'ghostshell-core'
import { DETECT_COMMAND, HudSample, PROBES, RemoteOs, detectOs, formatRate, formatUptime, level, parseBsd, parseLinux, parseWindows, rate } from './probes'

const HISTORY = 120

/** Run one command on its own exec channel of an existing SSH connection */
async function execOnce (ssh: any, command: string, timeoutMs = 5000): Promise<string> {
    const channel = await ssh.activateChannel(await ssh.openSessionChannel())
    return new Promise((resolve, reject) => {
        let out = ''
        const subs: Subscription[] = []
        const timer = setTimeout(() => {
            subs.forEach(s => s.unsubscribe())
            channel.close().catch(() => null)
            reject(new Error('timed out'))
        }, timeoutMs)
        subs.push(channel.data$.subscribe((d: Uint8Array) => {
            out += Buffer.from(d).toString('utf-8')
        }))
        subs.push(channel.closed$.subscribe(() => {
            clearTimeout(timer)
            subs.forEach(s => s.unsubscribe())
            resolve(out)
        }))
        channel.requestExec(command).catch((e: any) => {
            clearTimeout(timer)
            subs.forEach(s => s.unsubscribe())
            reject(e)
        })
    })
}

/**
 * Remote monitoring HUD (F-601) for one SSH tab: a strip under the terminal with CPU, memory,
 * load, disk, network, uptime, users and the busiest process, sampled over a separate exec
 * channel. Paused while the tab is not visible.
 */
export class SshHud {
    private element: HTMLElement|null = null
    private timer: ReturnType<typeof setTimeout>|null = null
    private os: RemoteOs|null = null
    private last: HudSample|null = null
    private cpuHistory: (number|null)[] = []
    private memHistory: (number|null)[] = []
    private busy = false
    private failures = 0
    private subs: Subscription[] = []

    constructor (
        // eslint-disable-next-line @typescript-eslint/explicit-module-boundary-types
        private terminal: any,
        private config: ConfigService,
        private zone: NgZone,
    ) { }

    private get settings (): any {
        return this.config.store.toolbox?.hud ?? {}
    }

    private get wanted (): boolean {
        return this.settings.enabled !== false && this.terminal.profile?.options?.hud !== false
    }

    attach (): void {
        this.subs.push(this.config.changed$.subscribe(() => this.sync()))
        this.subs.push(this.terminal.destroyed$.subscribe(() => this.detach()))
        this.sync()
    }

    detach (): void {
        if (this.timer) {
            clearTimeout(this.timer)
            this.timer = null
        }
        this.element?.remove()
        this.element = null
        this.subs.forEach(s => s.unsubscribe())
        this.subs = []
    }

    private sync (): void {
        if (!this.wanted) {
            if (this.element) {
                this.element.remove()
                this.element = null
                window.dispatchEvent(new Event('resize'))
            }
            if (this.timer) {
                clearTimeout(this.timer)
                this.timer = null
            }
            return
        }
        if (!this.element) {
            this.element = document.createElement('div')
            this.element.className = 'gs-hud'
            this.element.innerHTML = '<span class="gs-hud-wait">HUD · waiting for the connection…</span>'
            this.terminal.element.nativeElement.appendChild(this.element)
            setTimeout(() => window.dispatchEvent(new Event('resize')))
        }
        if (!this.timer) {
            this.schedule(1000)
        }
    }

    private schedule (ms: number): void {
        this.timer = this.zone.runOutsideAngular(() => setTimeout(() => this.tick(), ms))
    }

    private visible (): boolean {
        return document.visibilityState === 'visible' && (this.element?.offsetWidth ?? 0) > 0
    }

    private async tick (): Promise<void> {
        this.timer = null
        const interval = Math.min(60, Math.max(2, Number(this.settings.intervalSeconds) || 5)) * 1000
        const ssh = this.terminal.sshSession?.ssh
        if (!this.element || !this.wanted) {
            return
        }
        if (!ssh?.openSessionChannel || !this.terminal.sshSession?.open || this.busy || this.settings.pauseWhenHidden !== false && !this.visible()) {
            this.schedule(interval)
            return
        }
        this.busy = true
        try {
            if (!this.os) {
                this.os = detectOs(await execOnce(ssh, DETECT_COMMAND))
                if (!this.os) {
                    this.render(null, 'HUD · unknown remote system')
                    this.schedule(60000)
                    return
                }
            }
            const output = await execOnce(ssh, PROBES[this.os])
            const now = Date.now()
            const sample = this.os === 'linux' ? parseLinux(output, this.last ?? undefined, now) : this.os === 'bsd' ? parseBsd(output, now) : parseWindows(output, now)
            this.cpuHistory = [...this.cpuHistory, sample.cpu].slice(-HISTORY)
            this.memHistory = [...this.memHistory, sample.mem].slice(-HISTORY)
            const rx = rate(this.last?.rxBytes, this.last?.time, sample.rxBytes, sample.time)
            const tx = rate(this.last?.txBytes, this.last?.time, sample.txBytes, sample.time)
            this.last = sample
            this.failures = 0
            this.render(sample, null, rx, tx)
            this.schedule(interval)
        } catch (e) {
            this.failures++
            this.render(this.last, `HUD · ${e?.message ?? e}`)
            // the server may refuse extra channels (MaxSessions): back off
            this.schedule(Math.min(60000, interval * 2 ** this.failures))
        } finally {
            this.busy = false
        }
    }

    private spark (values: (number|null)[]): string {
        const points = values.map((v, i) => v === null ? null : `${(i * 60 / (HISTORY - 1)).toFixed(1)},${(14 - v / 100 * 13).toFixed(1)}`).filter(Boolean)
        return `<svg class="gs-hud-spark" width="60" height="15"><polyline points="${points.join(' ')}"/></svg>`
    }

    private render (s: HudSample|null, message: string|null, rx: number|null = null, tx: number|null = null): void {
        if (!this.element) {
            return
        }
        const t = this.settings.thresholds ?? {}
        const cell = (label: string, value: string, lvl = 'none', extra = '') => `<span class="gs-hud-cell" data-level="${lvl}"><b>${label}</b> ${value}${extra}</span>`
        const pct = (v: number|null) => v === null ? '—' : `${Math.round(v)}%`
        const parts: string[] = []
        if (s) {
            parts.push(cell('CPU', pct(s.cpu), level(s.cpu, t.cpu), this.spark(this.cpuHistory)))
            parts.push(cell('MEM', pct(s.mem), level(s.mem, t.mem), this.spark(this.memHistory)))
            if (s.swap !== null) {
                parts.push(cell('SWAP', pct(s.swap), level(s.swap, t.mem)))
            }
            if (s.load) {
                parts.push(cell('LOAD', s.load.map(v => v.toFixed(2)).join(' ')))
            }
            parts.push(cell('DISK /', pct(s.disk), level(s.disk, t.disk)))
            if (s.rxBytes !== null) {
                parts.push(cell('NET', `↓${formatRate(rx)} ↑${formatRate(tx)}`))
            }
            parts.push(cell('UP', formatUptime(s.uptime)))
            if (s.users !== null) {
                parts.push(cell('USERS', String(s.users)))
            }
            if (s.top) {
                parts.push(cell('TOP', s.top.replace(/[<>&]/g, '')))
            }
        }
        if (message) {
            parts.push(`<span class="gs-hud-msg">${message.replace(/[<>&]/g, '')}</span>`)
        }
        this.element.innerHTML = parts.join('')
    }
}
