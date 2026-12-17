/**
 * Host and network overview: connection-stability statistics for the ping monitors, outage
 * detection, and parsing of the adapter details Windows reports. Pure, unit-tested.
 */

export interface PingSample {
    time: number
    /** round-trip time in ms; null for a lost probe */
    rtt: number|null
}

export interface PingStats {
    sent: number
    received: number
    /** percent of probes lost */
    loss: number
    last: number|null
    min: number|null
    avg: number|null
    max: number|null
    /** mean difference between consecutive round trips (RFC 3550 style, unsmoothed) */
    jitter: number|null
    /** seconds since the last lost probe (or since the first sample) */
    stableFor: number
}

export type Quality = 'good' | 'warn' | 'bad' | 'none'

export interface Outage {
    start: number
    /** null while it is still going on */
    end: number|null
    lost: number
}

export function pingStats (samples: PingSample[], now = Date.now()): PingStats {
    const ok = samples.filter((s): s is { time: number, rtt: number } => s.rtt !== null)
    const rtts = ok.map(s => s.rtt)
    let jitter: number|null = null
    if (rtts.length >= 2) {
        let sum = 0
        for (let i = 1; i < rtts.length; i++) {
            sum += Math.abs(rtts[i] - rtts[i - 1])
        }
        jitter = sum / (rtts.length - 1)
    }
    let lastLoss: number|null = null
    for (let i = samples.length - 1; i >= 0; i--) {
        if (samples[i].rtt === null) {
            lastLoss = samples[i].time
            break
        }
    }
    const since = lastLoss ?? (samples.length ? samples[0].time : null)
    return {
        sent: samples.length,
        received: ok.length,
        loss: samples.length ? (samples.length - ok.length) / samples.length * 100 : 0,
        last: samples.length ? samples[samples.length - 1].rtt : null,
        min: rtts.length ? Math.min(...rtts) : null,
        avg: rtts.length ? rtts.reduce((a, b) => a + b, 0) / rtts.length : null,
        max: rtts.length ? Math.max(...rtts) : null,
        jitter,
        stableFor: since === null ? 0 : Math.max(0, Math.round((now - since) / 1000)),
    }
}

/** Good: no recent loss, low latency and jitter. Bad: real loss or the last probes failing. */
export function quality (samples: PingSample[]): Quality {
    if (!samples.length) {
        return 'none'
    }
    const recent = samples.slice(-3)
    if (recent.length === 3 && recent.every(s => s.rtt === null)) {
        return 'bad'
    }
    const s = pingStats(samples.slice(-60))
    if (s.loss >= 5) {
        return 'bad'
    }
    if (s.loss > 0 || (s.jitter ?? 0) > 30 || (s.avg ?? 0) > 150) {
        return 'warn'
    }
    return 'good'
}

/** Runs of at least `minLost` consecutive lost probes */
export function outages (samples: PingSample[], minLost = 3): Outage[] {
    const out: Outage[] = []
    let run: Outage|null = null
    for (const s of samples) {
        if (s.rtt === null) {
            if (run) {
                run.lost++
            } else {
                run = { start: s.time, end: null, lost: 1 }
            }
        } else if (run) {
            if (run.lost >= minLost) {
                out.push({ ...run, end: s.time })
            }
            run = null
        }
    }
    if (run && run.lost >= minLost) {
        out.push(run)
    }
    return out
}

export function prefixLength (netmask: string): number|null {
    const parts = netmask.split('.').map(Number)
    if (parts.length !== 4 || parts.some(p => !Number.isInteger(p) || p < 0 || p > 255)) {
        return null
    }
    const bits = parts.map(p => p.toString(2).padStart(8, '0')).join('')
    if (!/^1*0*$/.test(bits)) {
        return null
    }
    return bits.includes('0') ? bits.indexOf('0') : 32
}

export interface AdapterInfo {
    name: string
    description: string
    mac: string|null
    ipv4: { address: string, prefix: number|null }[]
    ipv6: string[]
    gateways: string[]
    dnsServers: string[]
    dnsSuffix: string|null
    searchList: string[]
    dhcp: boolean
    dhcpServer: string|null
    speedMbps: number|null
}

const list = (v: unknown): string[] => Array.isArray(v) ? v.map(String) : typeof v === 'string' && v ? [v] : []

/**
 * The JSON from Win32_NetworkAdapterConfiguration (IP-enabled adapters) and Win32_NetworkAdapter
 * (friendly names and speeds), as `{ configs, adapters }`; ConvertTo-Json gives a bare object
 * when there is only one.
 */
export function parseWindowsAdapters (json: string): AdapterInfo[] {
    const data = JSON.parse(json)
    const configs: any[] = data.configs ? [].concat(data.configs) : []
    const adapters: any[] = data.adapters ? [].concat(data.adapters) : []
    return configs.filter(c => c && typeof c === 'object').map(c => {
        const adapter = adapters.find(a => a?.InterfaceIndex === c.InterfaceIndex)
        const ips = list(c.IPAddress)
        const masks = list(c.IPSubnet)
        const ipv4 = ips.map((address, i) => ({ address, mask: masks[i] })).filter(x => /^\d+\.\d+\.\d+\.\d+$/.test(x.address))
        const speed = Number(adapter?.Speed)
        return {
            name: String(adapter?.NetConnectionID ?? c.Description ?? 'Adapter'),
            description: String(c.Description ?? ''),
            mac: c.MACAddress ? String(c.MACAddress) : null,
            ipv4: ipv4.map(x => ({ address: x.address, prefix: x.mask ? prefixLength(x.mask) : null })),
            ipv6: ips.filter(a => a.includes(':')),
            gateways: list(c.DefaultIPGateway),
            dnsServers: list(c.DNSServerSearchOrder),
            dnsSuffix: c.DNSDomain ? String(c.DNSDomain) : null,
            searchList: list(c.DNSDomainSuffixSearchOrder),
            dhcp: !!c.DHCPEnabled,
            dhcpServer: c.DHCPServer ? String(c.DHCPServer) : null,
            speedMbps: Number.isFinite(speed) && speed > 0 && speed < 1e15 ? Math.round(speed / 1e6) : null,
        }
    })
}

/** nameserver and search lines of /etc/resolv.conf */
export function parseResolvConf (text: string): { servers: string[], search: string[] } {
    const servers: string[] = []
    const search: string[] = []
    for (const line of text.split(/\r?\n/)) {
        const m = /^\s*(nameserver|search|domain)\s+(.+?)\s*$/.exec(line)
        if (!m) {
            continue
        }
        if (m[1] === 'nameserver') {
            servers.push(m[2])
        } else {
            search.push(...m[2].split(/\s+/))
        }
    }
    return { servers, search }
}

export function formatDuration (seconds: number): string {
    if (seconds < 60) {
        return `${seconds}s`
    }
    const m = Math.floor(seconds / 60)
    if (m < 60) {
        return `${m}m ${seconds % 60}s`
    }
    const h = Math.floor(m / 60)
    return h < 24 ? `${h}h ${m % 60}m` : `${Math.floor(h / 24)}d ${h % 24}h`
}

/** A slice of time (one or a few seconds) of all ping monitors together */
export interface QualityBucket {
    time: number
    /** mean round trip of the probes that came back; null when none did */
    rtt: number|null
    lost: number
    total: number
}

/**
 * The probes of every target over the last `seconds` seconds, in slices of `step` seconds
 * (oldest first). Samples are expected oldest first, as the monitors record them.
 */
export function aggregate (series: PingSample[][], seconds = 120, now = Date.now(), step = 1): QualityBucket[] {
    const size = step * 1000
    const count = Math.ceil(seconds / step)
    const start = Math.floor(now / size) - count + 1
    const buckets = Array.from({ length: count }, (_, i) => ({ time: (start + i) * size, sum: 0, ok: 0, lost: 0 }))
    for (const samples of series) {
        // newest first, stopping at the first probe older than the window
        for (let j = samples.length - 1; j >= 0; j--) {
            const s = samples[j]
            const i = Math.floor(s.time / size) - start
            if (i < 0) {
                break
            }
            if (i >= count) {
                continue
            }
            if (s.rtt === null) {
                buckets[i].lost++
            } else {
                buckets[i].sum += s.rtt
                buckets[i].ok++
            }
        }
    }
    return buckets.map(b => ({ time: b.time, rtt: b.ok ? b.sum / b.ok : null, lost: b.lost, total: b.ok + b.lost }))
}

/** Probes, losses and the mean round trip over a run of buckets */
export function summarize (buckets: QualityBucket[]): { total: number, lost: number, loss: number, avg: number|null } {
    let total = 0
    let lost = 0
    let sum = 0
    for (const b of buckets) {
        total += b.total
        lost += b.lost
        sum += (b.rtt ?? 0) * (b.total - b.lost)
    }
    return { total, lost, loss: total ? lost / total * 100 : 0, avg: total > lost ? sum / (total - lost) : null }
}

/** 20, 50, 100, 200, 500 … ms: a graph scale that does not change with every probe */
export function niceScale (ms: number): number {
    // pings time out after 2 s, so the top step is never really needed
    return [20, 50, 100, 200, 500, 1000, 2000, 5000].find(v => v >= ms) ?? 10000
}

/** One slice: good, slow or partly lost (warn), or everything lost (bad) */
export function bucketQuality (b: QualityBucket): Quality {
    if (!b.total) {
        return 'none'
    }
    if (b.lost === b.total) {
        return 'bad'
    }
    return b.lost > 0 || (b.rtt ?? 0) > 150 ? 'warn' : 'good'
}

export interface QualityGraph {
    /** the top of the scale, in ms */
    max: number
    /** SVG path data, one bar per bucket, grouped by the bucket's quality */
    good: string
    warn: string
    bad: string
}

/**
 * A connection-quality graph `width` × `height` units: a bar per bucket, as tall as the mean round
 * trip; slices where every probe was lost fill the whole height.
 */
export function qualityGraph (buckets: QualityBucket[], width: number, height: number): QualityGraph {
    const max = niceScale(Math.max(0, ...buckets.map(b => b.rtt ?? 0)))
    const w = width / Math.max(1, buckets.length)
    const n = (v: number) => +v.toFixed(2)
    const graph: QualityGraph = { max, good: '', warn: '', bad: '' }
    buckets.forEach((b, i) => {
        const q = bucketQuality(b)
        if (q === 'none') {
            return
        }
        // a sliver even for the fastest replies, so a working second is never blank
        const h = q === 'bad' ? height : Math.min(height, Math.max(1.5, b.rtt! / max * height))
        graph[q] += `M${n(i * w)} ${n(height - h)}h${n(w)}v${n(h)}h${n(-w)}z`
    })
    return graph
}

/** The overall connection quality, from the per-second aggregate (same rules as one target) */
export function aggregateQuality (buckets: QualityBucket[]): Quality {
    const filled = buckets.filter(b => b.total > 0)
    if (!filled.length) {
        return 'none'
    }
    const recent = filled.slice(-3)
    if (recent.length === 3 && recent.every(b => b.lost === b.total)) {
        return 'bad'
    }
    const minute = filled.slice(-60)
    const total = minute.reduce((n, b) => n + b.total, 0)
    const loss = minute.reduce((n, b) => n + b.lost, 0) / total * 100
    if (loss >= 5) {
        return 'bad'
    }
    const s = pingStats(minute.map(b => ({ time: b.time, rtt: b.rtt })))
    if (loss > 0 || (s.jitter ?? 0) > 30 || (s.avg ?? 0) > 150) {
        return 'warn'
    }
    return 'good'
}
