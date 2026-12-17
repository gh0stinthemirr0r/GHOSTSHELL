import { Component, Injector, NgZone } from '@angular/core'
import { BaseTabComponent, ConfigService, NotificationsService, PlatformService, ProfilesService } from 'ghostshell-core'
import { Connection, PORT_TEMPLATES, TraceHop, parsePorts, parseTargets } from './netUtils'
import { NetworkToolsService, ScanHostResult, Stoppable, TlsReport } from './networkTools.service'
import { HostInfoService, PingMonitor } from '../host/hostInfo.service'
import { Outage, PingStats, Quality, QualityGraph, aggregate, aggregateQuality, formatDuration, outages, pingStats, quality, qualityGraph, summarize } from '../host/hostStats'

interface AggregateView {
    quality: Quality
    summary: ReturnType<typeof summarize>
    graph: QualityGraph
}

interface PingRow {
    target: string
    raw: string
    samples: (number|null)[]
    stopper: Stoppable|null
    error: string|null
}

type Section = 'host' | 'ping' | 'trace' | 'dns' | 'tls' | 'port' | 'scan' | 'connections' | 'wol'

const SESSION_TYPES: Record<number, string> = { '22': 'ssh', '23': 'telnet', '3389': 'rdp', '5900': 'vnc', '5901': 'vnc' }

/** Network toolkit (F-606) @hidden */
@Component({
    selector: 'network-tools-tab',
    templateUrl: './networkToolsTab.component.pug',
})
export class NetworkToolsTabComponent extends BaseTabComponent {
    sections: { id: Section, name: string, icon: string }[] = [
        { id: 'host', name: 'This host', icon: 'fas fa-house-signal' },
        { id: 'ping', name: 'Ping', icon: 'fas fa-wave-square' },
        { id: 'trace', name: 'Traceroute', icon: 'fas fa-route' },
        { id: 'dns', name: 'DNS', icon: 'fas fa-address-book' },
        { id: 'tls', name: 'TLS certificate', icon: 'fas fa-certificate' },
        { id: 'port', name: 'Port check', icon: 'fas fa-plug' },
        { id: 'scan', name: 'Scanner', icon: 'fas fa-satellite-dish' },
        { id: 'connections', name: 'Connections', icon: 'fas fa-project-diagram' },
        { id: 'wol', name: 'Wake-on-LAN', icon: 'fas fa-power-off' },
    ]

    section: Section = 'host'
    aggregated: AggregateView|null = null
    portTemplates = Object.entries(PORT_TEMPLATES).map(([id, t]) => ({ id, name: t.name }))

    // ping
    pingInput = ''
    pings: PingRow[] = []

    // traceroute
    traceTarget = ''
    hops: TraceHop[] = []
    traceRunning: Stoppable|null = null
    traceError: string|null = null
    traceRaw = ''

    // dns
    dnsName = ''
    dnsType = 'A'
    dnsServer = ''
    dnsResult: string[]|null = null
    dnsError: string|null = null

    // tls
    tlsHost = ''
    tlsPort = 443
    tlsReport: TlsReport|null = null
    tlsError: string|null = null
    tlsBusy = false

    // port check
    checkHost = ''
    checkPortNumber = 22
    checkResult: string|null = null

    // scanner
    scanTargets = ''
    scanPorts = 'remote'
    scanConcurrency = 64
    scanRate = 200
    scanResults: ScanHostResult[] = []
    scanProgress = 0
    scanTotal = 0
    scanError: string|null = null
    scanner: (Stoppable & { done: Promise<void> })|null = null
    private consentGiven = false

    // connections
    connections: (Connection & { process: string })[] = []
    connectionFilter = ''
    connectionsError: string|null = null
    connectionsRaw = ''
    readonly socketOwnership = process.platform === 'linux' ? 'Owner information depends on local permissions.' :
        ['darwin','freebsd','openbsd'].includes(process.platform) ? 'This network table provides endpoints and state. Socket ownership is unavailable.' : ''

    // wake-on-lan
    wolMac = ''
    wolBroadcast = '255.255.255.255'
    wolPort = 9
    wolResult: string|null = null

    constructor (
        injector: Injector,
        private tools: NetworkToolsService,
        private zone: NgZone,
        public config: ConfigService,
        private platform: PlatformService,
        private profiles: ProfilesService,
        private notifications: NotificationsService,
        public host: HostInfoService,
    ) {
        super(injector)
        this.setTitle('Network tools')
        // the overview follows the monitors once a second
        let pending = false
        const sub = host.changed$.subscribe(() => {
            if (pending || this.section !== 'host') {
                return
            }
            pending = true
            setTimeout(() => this.zone.run(() => {
                pending = false
                this.aggregated = this.aggregateView()
            }), 1000)
        })
        this.aggregated = this.aggregateView()
        this.icon = 'fas fa-network-wired'
        this.scanConcurrency = Math.min(256, this.settings.scanner?.maxConcurrency ?? 64)
        this.scanRate = Math.min(1000, this.settings.scanner?.rateLimitPerSec ?? 200)
        this.destroyed$.subscribe(() => {
            sub.unsubscribe()
            this.stopPings()
            this.traceRunning?.stop()
            this.scanner?.stop()
        })
    }

    get settings (): any {
        return this.config.store.toolbox?.netTools ?? {}
    }

    get enabled (): boolean {
        return this.settings.enabled !== false
    }

    // ----------------------------------------------------------------- ping

    startPings (): void {
        this.stopPings()
        const targets = this.pingInput.split(/[\s,;]+/).filter(Boolean).slice(0, 8)
        this.pings = targets.map(target => {
            const row: PingRow = { target, samples: [], stopper: null, error: null, raw: '' }
            row.stopper = this.tools.ping(target, rtt => this.zone.run(() => {
                row.samples.push(rtt)
                if (row.samples.length > 120) {
                    row.samples.shift()
                }
            }), error => this.zone.run(() => {
                row.error = error ?? row.error
                row.stopper = null
            }), line => { row.raw = (row.raw + line + '\n').slice(-16384) })
            return row
        })
    }

    stopPings (): void {
        for (const row of this.pings) {
            row.stopper?.stop()
            row.stopper = null
        }
    }

    get pinging (): boolean {
        return this.pings.some(p => p.stopper)
    }

    stats (row: PingRow): { last: string, min: string, avg: string, max: string, loss: string } {
        const ok = row.samples.filter((s): s is number => s !== null)
        const fmt = (n: number) => `${Math.round(n * 10) / 10} ms`
        const last = row.samples.length ? row.samples[row.samples.length - 1] : undefined
        return {
            last: last === undefined ? '—' : last === null ? 'lost' : fmt(last),
            min: ok.length ? fmt(Math.min(...ok)) : '—',
            avg: ok.length ? fmt(ok.reduce((a, b) => a + b, 0) / ok.length) : '—',
            max: ok.length ? fmt(Math.max(...ok)) : '—',
            loss: row.samples.length ? `${Math.round((row.samples.length - ok.length) / row.samples.length * 100)}%` : '—',
        }
    }

    sparkline (row: PingRow): string {
        const width = 240
        const height = 36
        const ok = row.samples.filter((s): s is number => s !== null)
        const max = Math.max(1, ...ok)
        const step = width / 119
        return row.samples
            .map((s, i) => s === null ? null : `${(i * step).toFixed(1)},${(height - 2 - s / max * (height - 4)).toFixed(1)}`)
            .filter(Boolean)
            .join(' ')
    }

    lostMarks (row: PingRow): number[] {
        const step = 240 / 119
        return row.samples.map((s, i) => s === null ? i * step : -1).filter(x => x >= 0)
    }

    // ----------------------------------------------------------- traceroute

    startTrace (): void {
        this.traceRunning?.stop()
        this.hops = []
        this.traceError = null
        this.traceRaw = ''
        const target = this.traceTarget.trim()
        if (!target) {
            return
        }
        this.traceRunning = this.tools.trace(target, hop => this.zone.run(() => {
            this.hops = [...this.hops.filter(h => h.hop !== hop.hop), hop].sort((a, b) => a.hop - b.hop)
        }), error => this.zone.run(() => {
            this.traceError = error ?? null
            this.traceRunning = null
        }), line => { this.traceRaw = (this.traceRaw + line + '\n').slice(-32768) })
    }

    stopTrace (): void {
        this.traceRunning?.stop()
        this.traceRunning = null
    }

    heat (rtt: number|null): string {
        if (rtt === null) {
            return 'lost'
        }
        return rtt < 20 ? 'good' : rtt < 80 ? 'fair' : 'slow'
    }

    // ------------------------------------------------------------------ dns

    async lookup (): Promise<void> {
        this.dnsResult = null
        this.dnsError = null
        try {
            this.dnsResult = await this.tools.dns(this.dnsName, this.dnsType, this.dnsServer)
        } catch (e) {
            this.dnsError = e?.code ? `${e.code}${e.hostname ? ` (${e.hostname})` : ''}` : String(e?.message ?? e)
        }
    }

    // ------------------------------------------------------------------ tls

    async inspect (): Promise<void> {
        this.tlsBusy = true
        this.tlsReport = null
        this.tlsError = null
        try {
            this.tlsReport = await this.tools.inspectTls(this.tlsHost.trim(), this.tlsPort)
        } catch (e) {
            this.tlsError = String(e?.message ?? e)
        } finally {
            this.tlsBusy = false
        }
    }

    // ----------------------------------------------------------- port check

    async checkPort (): Promise<void> {
        this.checkResult = 'Checking…'
        const r = await this.tools.checkPort(this.checkHost.trim(), this.checkPortNumber, 3000, 800)
        // the service name often already quotes the banner
        const banner = r.banner && !r.service.includes(r.banner.slice(0, 40)) ? ` · "${r.banner.slice(0, 80)}"` : ''
        this.checkResult = r.open
            ? `Open · ${r.ms} ms${r.service ? ` · ${r.service}` : ''}${banner}`
            : 'Closed or filtered'
    }

    // -------------------------------------------------------------- scanner

    async startScan (): Promise<void> {
        this.scanError = null
        const targets = parseTargets(this.scanTargets)
        if (targets.error !== undefined || !targets.hosts.length) {
            this.scanError = targets.error ?? 'Enter addresses to scan'
            return
        }
        let ports: number[] = []
        try {
            ports = parsePorts(this.scanPorts)
        } catch (e) {
            this.scanError = e.message
            return
        }
        if (!this.consentGiven) {
            if ((await this.platform.showMessageBox({
                type: 'warning',
                message: 'Scan only networks you are allowed to test',
                detail: 'Port scans can be against the rules of a network you do not manage and can trigger intrusion detection.',
                buttons: ['Scan', 'Cancel'],
                defaultId: 1,
                cancelId: 1,
            })).response !== 0) {
                return
            }
            this.consentGiven = true
        }
        const addresses = await this.tools.resolveAll(targets.hosts)
        const outside = this.tools.publicTargets(addresses)
        if (outside.length && this.settings.scanner?.requireConsentOutsidePrivate !== false) {
            if ((await this.platform.showMessageBox({
                type: 'warning',
                message: `${outside.length} address${outside.length === 1 ? ' is' : 'es are'} outside private networks`,
                detail: `${outside.slice(0, 5).join(', ')}${outside.length > 5 ? '…' : ''}\n\nScan them anyway?`,
                buttons: ['Scan them', 'Cancel'],
                defaultId: 1,
                cancelId: 1,
            })).response !== 0) {
                return
            }
        }
        this.scanResults = []
        this.scanProgress = 0
        this.scanTotal = 0
        this.scanner = this.tools.scan(addresses, ports, { concurrency: this.scanConcurrency, ratePerSecond: this.scanRate },
            result => this.zone.run(() => {
                this.scanResults = [...this.scanResults, result]
            }),
            (done, total) => this.zone.run(() => {
                this.scanProgress = done
                this.scanTotal = total
            }))
        await this.scanner.done
        this.scanner = null
    }

    stopScan (): void {
        this.scanner?.stop()
    }

    sessionTypeFor (port: number): string|null {
        const type = SESSION_TYPES[port]
        return type && this.profiles.getProviders().some(p => p.id === type) ? type : null
    }

    async createProfile (host: ScanHostResult, port: number): Promise<void> {
        const type = this.sessionTypeFor(port)
        if (!type) {
            return
        }
        let group = (this.config.store.groups as any[]).find(g => g.name === 'Discovered' && !g.parentGroupId)
        if (!group) {
            group = { name: 'Discovered' }
            await this.profiles.newProfileGroup(group)
        }
        const options: any = { host: host.address, port }
        if (type === 'telnet') {
            Object.assign(options, { inputMode: 'readline', outputNewlines: 'crlf' })
        }
        await this.profiles.newProfile({ type, name: `${host.host} (${type.toUpperCase()})`, group: group.id, options } as any)
        await this.config.save()
        this.notifications.notice(`Saved ${host.host} as a ${type.toUpperCase()} profile in "Discovered"`)
    }

    async exportScan (): Promise<void> {
        const lines = ['host,address,port,service,banner']
        for (const h of this.scanResults) {
            for (const p of h.open) {
                lines.push([h.host, h.address, p.port, p.service, p.banner].map(v => `"${String(v).replace(/"/g, '""')}"`).join(','))
            }
        }
        const data = Buffer.from(lines.join('\r\n'), 'utf-8')
        const download = await this.platform.startDownload('scan.csv', 0o644, data.length)
        if (download) {
            await download.write(data)
            download.close()
        }
    }

    // ---------------------------------------------------------- connections

    async loadConnections (): Promise<void> {
        this.connectionsError = null
        this.connectionsRaw = ''
        try {
            this.connections = await this.tools.connections(out => { this.connectionsRaw = out })
        } catch (e) {
            this.connections = []
            this.connectionsError = String(e?.message ?? e)
        }
    }

    get filteredConnections (): (Connection & { process: string })[] {
        const q = this.connectionFilter.trim().toLowerCase()
        const list = q ? this.connections.filter(c => `${c.protocol} ${c.local} ${c.remote} ${c.state} ${c.pid} ${c.process}`.toLowerCase().includes(q)) : this.connections
        return list.slice(0, 1000)
    }

    // ----------------------------------------------------------------- wol

    async wake (): Promise<void> {
        try {
            await this.tools.wake(this.wolMac, this.wolBroadcast, this.wolPort)
            this.wolResult = `Magic packet sent to ${this.wolBroadcast}:${this.wolPort}`
        } catch (e) {
            this.wolResult = String(e?.message ?? e)
        }
    }

    // ------------------------------------------------------------- this host

    hostStats (m: PingMonitor, last = 60): PingStats {
        return pingStats(m.samples.slice(-last))
    }

    quality (m: PingMonitor): string {
        return m.error ? 'bad' : quality(m.samples)
    }

    outagesOf (m: PingMonitor): Outage[] {
        return outages(m.samples).slice(-5).reverse()
    }

    duration (seconds: number): string {
        return formatDuration(seconds)
    }

    time (t: number): string {
        return new Date(t).toLocaleTimeString()
    }

    /**
     * All targets together: five minutes of quality and the last minute's numbers. Worked out once
     * per update rather than in the template, so both change-detection passes see the same graph.
     */
    private aggregateView (): AggregateView|null {
        const series = this.host.monitors.filter(m => !m.error).map(m => m.samples)
        if (!series.length) {
            return null
        }
        const now = Date.now()
        const minute = aggregate(series, 60, now)
        return { quality: aggregateQuality(minute), summary: summarize(minute), graph: qualityGraph(aggregate(series, 300, now), 600, 60) }
    }

    /** five minutes of round trips; lost probes are marked along the bottom */
    bigSpark (m: PingMonitor): { line: string, lost: number[], max: number } {
        const samples = m.samples.slice(-300)
        const max = Math.max(20, ...samples.map(s => s.rtt ?? 0))
        // the graph fills its width from the start, and settles to 5 minutes once there is that much
        const step = 600 / Math.max(29, samples.length - 1)
        const line = samples.map((s, i) => s.rtt === null ? null : `${(i * step).toFixed(1)},${(58 - s.rtt / max * 54).toFixed(1)}`).filter(Boolean).join(' ')
        return { line, lost: samples.map((s, i) => s.rtt === null ? i * step : -1).filter(x => x >= 0), max }
    }

    selectSection (id: Section): void {
        this.section = id
        if (id === 'host') {
            this.aggregated = this.aggregateView()
        }
        if (id === 'connections' && !this.connections.length) {
            this.loadConnections()
        }
    }

    // eslint-disable-next-line @typescript-eslint/explicit-module-boundary-types
    async getRecoveryToken (): Promise<any> {
        return null
    }
}
