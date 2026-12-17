import * as dgram from 'dgram'
import * as dns from 'dns'
import * as fs from 'fs'
import * as os from 'os'
import { isIP } from 'net'
import { ChildProcess, execFile, spawn } from 'child_process'
import { Injectable, NgZone } from '@angular/core'
import { Subject } from 'rxjs'
import { ConfigService } from 'ghostshell-core'
import { parsePingLine } from '../net/netUtils'
import { probeCommand } from '../net/osNetwork'
import { AdapterInfo, PingSample, parseResolvConf, parseWindowsAdapters, prefixLength } from './hostStats'

/** Samples kept per target: 15 minutes at one probe a second */
const KEEP = 900
/** Probes per ping process: a crash can only orphan a short run */
const BATCH = 30

export interface PingMonitor {
    target: string
    samples: PingSample[]
    /** all probes since the monitor started */
    sent: number
    lost: number
    startedAt: number
    error: string|null
}

const ADAPTER_QUERY = [
    '$c = Get-CimInstance Win32_NetworkAdapterConfiguration -Filter "IPEnabled=True" |',
    'Select-Object Description,InterfaceIndex,MACAddress,IPAddress,IPSubnet,DefaultIPGateway,DNSServerSearchOrder,DNSDomain,DNSDomainSuffixSearchOrder,DHCPEnabled,DHCPServer;',
    '$a = Get-CimInstance Win32_NetworkAdapter -Filter "NetEnabled=True" | Select-Object InterfaceIndex,NetConnectionID,Speed;',
    '@{ configs = $c; adapters = $a } | ConvertTo-Json -Depth 4 -Compress',
].join(' ')

/**
 * Host and network overview: hostname, addresses, gateway and DNS, and continuous ping
 * monitors for the operator's configured probe targets.
 */
@Injectable({ providedIn: 'root' })
export class HostInfoService {
    readonly changed$ = new Subject<void>()
    hostname = os.hostname()
    /** the local address the default route uses */
    primaryAddress: string|null = null
    adapters: AdapterInfo[] = []
    resolvers: string[] = []
    searchDomains: string[] = []
    adapterError: string|null = null
    adaptersAt = 0
    monitors: PingMonitor[] = []
    private children = new Map<string, ChildProcess>()
    private running = false
    private interfaceKey = ''
    private timers: ReturnType<typeof setInterval>[] = []

    constructor (
        private config: ConfigService,
        private zone: NgZone,
    ) {
        config.ready$.toPromise().then(() => {
            this.sync()
            config.changed$.subscribe(() => this.sync())
        })
        window.addEventListener('beforeunload', () => this.stopMonitors())
    }

    get settings (): any {
        return this.config.store.toolbox?.host ?? {}
    }

    get primaryAdapter (): AdapterInfo|null {
        return this.adapters.find(a => a.ipv4.some(ip => ip.address === this.primaryAddress)) ?? this.adapters.find(a => a.gateways.length) ?? (this.adapters.length ? this.adapters[0] : null)
    }

    /** Start or stop with the settings; targets can change while running */
    private sync (): void {
        const wanted = this.settings.enabled !== false
        if (wanted && !this.running) {
            this.running = true
            this.refresh()
            this.zone.runOutsideAngular(() => {
                // addresses change with VPNs, Wi-Fi roaming and docking: check every 10 s
                this.timers.push(setInterval(() => this.checkInterfaces(), 10000))
                this.timers.push(setInterval(() => this.refreshAdapters(), 120000))
            })
        } else if (!wanted && this.running) {
            this.running = false
            this.timers.forEach(t => clearInterval(t))
            this.timers = []
            this.stopMonitors()
            this.monitors = []
        }
        if (this.running) {
            this.syncMonitors()
        }
    }

    refresh (): void {
        this.hostname = os.hostname()
        this.interfaceKey = this.currentInterfaceKey()
        this.findPrimaryAddress()
        this.refreshAdapters()
    }

    private currentInterfaceKey (): string {
        return JSON.stringify(Object.entries(os.networkInterfaces()).map(([name, list]) => [name, (list ?? []).map(i => i.address)]))
    }

    private checkInterfaces (): void {
        const key = this.currentInterfaceKey()
        if (key !== this.interfaceKey) {
            this.refresh()
        }
    }

    /** Connecting a UDP socket picks the route without sending anything */
    private findPrimaryAddress (): void {
        if (!this.settings.pingTargets?.length || this.config.store.power?.operations?.preset === 'field') {
            this.primaryAddress = null
            this.emit()
            return
        }
        const socket = dgram.createSocket('udp4')
        socket.on('error', () => {
            socket.close()
            this.primaryAddress = null
            this.emit()
        })
        socket.connect(53, this.settings.pingTargets[0], () => {
            this.primaryAddress = socket.address().address
            socket.close()
            this.emit()
        })
    }

    /** Adapters from os.networkInterfaces(), when nothing richer is available */
    private basicAdapters (): AdapterInfo[] {
        return Object.entries(os.networkInterfaces()).map(([name, list]) => {
            const entries = (list ?? []).filter(i => !i.internal)
            return {
                name,
                description: '',
                mac: entries[0]?.mac ?? null,
                ipv4: entries.filter(i => i.family === 'IPv4').map(i => ({ address: i.address, prefix: prefixLength(i.netmask) })),
                ipv6: entries.filter(i => i.family === 'IPv6').map(i => i.address),
                gateways: [],
                dnsServers: [],
                dnsSuffix: null,
                searchList: [],
                dhcp: false,
                dhcpServer: null,
                speedMbps: null,
            }
        }).filter(a => a.ipv4.length || a.ipv6.length)
    }

    refreshAdapters (): void {
        this.resolvers = dns.getServers()
        this.adapters = this.basicAdapters()
        this.emit()
        if (process.platform !== 'win32') {
            try {
                const conf = parseResolvConf(fs.readFileSync('/etc/resolv.conf', 'utf-8'))
                this.searchDomains = conf.search
                this.adapters.forEach(a => {
                    a.dnsServers = conf.servers
                })
            } catch { }
            this.adaptersAt = Date.now()
            this.emit()
            return
        }
        execFile('powershell.exe', ['-NoProfile', '-NonInteractive', '-Command', ADAPTER_QUERY], { windowsHide: true, timeout: 15000, maxBuffer: 4 * 1024 * 1024 }, (err, stdout) => {
            if (err) {
                this.adapterError = 'Adapter details are not available (PowerShell query failed)'
            } else {
                try {
                    this.adapters = parseWindowsAdapters(stdout)
                    this.searchDomains = [...new Set(this.adapters.flatMap(a => a.searchList))]
                    this.adapterError = null
                } catch {
                    this.adapterError = 'Adapter details could not be read'
                }
            }
            this.adaptersAt = Date.now()
            this.emit()
        })
    }

    // ------------------------------------------------------------ ping monitors

    private syncMonitors (): void {
        const targets: string[] = (this.settings.pingTargets ?? []).filter((t: string) => /^[\w.:-]+$/.test(t)).slice(0, 4)
        const enabled = this.settings.pingMonitor !== false && this.config.store.power?.operations?.preset !== 'field'
        for (const m of [...this.monitors]) {
            if (!enabled || !targets.includes(m.target)) {
                this.children.get(m.target)?.kill()
                this.children.delete(m.target)
                this.monitors = this.monitors.filter(x => x !== m)
            }
        }
        if (!enabled) {
            return
        }
        for (const target of targets) {
            if (!this.monitors.some(m => m.target === target)) {
                const monitor: PingMonitor = { target, samples: [], sent: 0, lost: 0, startedAt: Date.now(), error: null }
                this.monitors.push(monitor)
                this.runPing(monitor)
            }
        }
        this.monitors.sort((a, b) => targets.indexOf(a.target) - targets.indexOf(b.target))
        this.emit()
    }

    private async runPing (monitor: PingMonitor): Promise<void> {
        if (!this.monitors.includes(monitor)) {
            return
        }
        let command: ReturnType<typeof probeCommand>
        try {
            const target = isIP(monitor.target) ? monitor.target : (await dns.promises.lookup(monitor.target)).address
            if (!this.monitors.includes(monitor)) { return }
            command = probeCommand(process.platform,'ping',target,BATCH,2)
        } catch (error) {
            if (this.monitors.includes(monitor)) {
                monitor.error = String(error?.message ?? error)
                this.emit()
                setTimeout(() => this.runPing(monitor),5000)
            }
            return
        }
        const child = this.zone.runOutsideAngular(() => spawn(command.name, command.args, { windowsHide: true }))
        this.children.set(monitor.target, child)
        let buffer = ''
        child.stdout.on('data', (data: Buffer) => {
            buffer += data.toString('latin1')
            const lines = buffer.split(/\r?\n/)
            buffer = lines.pop() ?? ''
            for (const line of lines) {
                const sample = parsePingLine(line)
                if (sample) {
                    monitor.sent++
                    if (sample.rtt === null) {
                        monitor.lost++
                    }
                    monitor.error = null
                    monitor.samples.push({ time: Date.now(), rtt: sample.rtt })
                    if (monitor.samples.length > KEEP) {
                        monitor.samples.splice(0, monitor.samples.length - KEEP)
                    }
                    this.emit()
                }
            }
        })
        child.on('error', e => {
            monitor.error = `ping could not start: ${e.message}`
            this.emit()
        })
        let diagnostic = ''
        child.stderr.on('data', data => { diagnostic = (diagnostic + data.toString()).slice(-500) })
        child.on('close', code => {
            if (this.children.get(monitor.target) === child) {
                if (code && !monitor.error) { monitor.error = diagnostic.trim() || 'ping exited with code ' + code; this.emit() }
                this.children.delete(monitor.target)
                // next batch; a short pause if ping keeps failing straight away
                setTimeout(() => this.runPing(monitor), monitor.error ? 5000 : 100)
            }
        })
    }

    private stopMonitors (): void {
        for (const child of this.children.values()) {
            child.kill()
        }
        this.children.clear()
    }

    /** Clears the history of every monitor */
    resetMonitors (): void {
        for (const m of this.monitors) {
            m.samples = []
            m.sent = 0
            m.lost = 0
            m.startedAt = Date.now()
        }
        this.emit()
    }

    private emit (): void {
        this.changed$.next()
    }
}
