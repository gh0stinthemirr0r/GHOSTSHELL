/**
 * Remote monitoring HUD probes (F-601): one small, read-only command per interval over a
 * separate SSH exec channel, and parsers for its output. No agent is installed. Pure
 * module, unit-tested.
 */

export type RemoteOs = 'linux' | 'bsd' | 'windows'

export const DETECT_COMMAND = 'uname -s 2>/dev/null || ver'

export function detectOs (output: string): RemoteOs|null {
    if (/linux/i.test(output)) {
        return 'linux'
    }
    if (/darwin|freebsd|openbsd|netbsd/i.test(output)) {
        return 'bsd'
    }
    if (/windows|microsoft/i.test(output)) {
        return 'windows'
    }
    return null
}

export const PROBES: Record<RemoteOs, string> = {
    linux: [
        'echo ---stat; head -1 /proc/stat',
        'echo ---mem; grep -E "^(MemTotal|MemAvailable|SwapTotal|SwapFree):" /proc/meminfo',
        'echo ---load; cat /proc/loadavg',
        'echo ---uptime; cat /proc/uptime',
        'echo ---disk; df -P -k / 2>/dev/null | tail -1',
        'echo ---net; tail -n +3 /proc/net/dev',
        'echo ---users; who 2>/dev/null | wc -l',
        'echo ---top; ps -eo pcpu,comm --sort=-pcpu 2>/dev/null | sed -n 2p',
    ].join('; '),
    bsd: [
        'echo ---load; sysctl -n vm.loadavg',
        'echo ---memsize; sysctl -n hw.memsize hw.physmem 2>/dev/null | head -1',
        'echo ---vmstat; vm_stat 2>/dev/null',
        'echo ---boot; sysctl -n kern.boottime',
        'echo ---now; date +%s',
        'echo ---disk; df -P -k / 2>/dev/null | tail -1',
        'echo ---users; who 2>/dev/null | wc -l',
        'echo ---top; ps -A -o pcpu=,comm= -r 2>/dev/null | head -1',
    ].join('; '),
    windows: 'powershell -NoProfile -NonInteractive -Command "$o=Get-CimInstance Win32_OperatingSystem; $c=(Get-CimInstance Win32_Processor | Measure-Object -Property LoadPercentage -Average).Average; $d=Get-CimInstance Win32_LogicalDisk -Filter \\"DeviceID=\'C:\'\\"; \'---cpu\'; $c; \'---mem\'; $o.TotalVisibleMemorySize; $o.FreePhysicalMemory; \'---uptime\'; [int]((Get-Date)-$o.LastBootUpTime).TotalSeconds; \'---disk\'; $d.Size; $d.FreeSpace"',
}

export interface CpuCounters {
    busy: number
    total: number
}

export interface HudSample {
    time: number
    cpu: number|null
    mem: number|null
    swap: number|null
    load: number[]|null
    uptime: number|null
    disk: number|null
    rxBytes: number|null
    txBytes: number|null
    users: number|null
    top: string|null
    cpuCounters?: CpuCounters
}

function sections (text: string): Partial<Record<string, string[]>> {
    const out: Partial<Record<string, string[]>> = {}
    let current = ''
    for (const raw of text.split(/\r?\n/)) {
        const line = raw.trim()
        const m = /^---(\w+)$/.exec(line)
        if (m) {
            current = m[1]
            out[current] = []
        } else if (current && line) {
            out[current]?.push(line)
        }
    }
    return out
}

function percent (used: number, total: number): number|null {
    return total > 0 ? Math.round(used / total * 1000) / 10 : null
}

function dfPercent (line: string|undefined): number|null {
    const m = line ? /\s(\d+)%\s/.exec(` ${line} `) : null
    return m ? parseInt(m[1], 10) : null
}

/** CPU busy share between two /proc/stat readings */
export function cpuBetween (prev: CpuCounters|undefined, now: CpuCounters): number|null {
    if (!prev || now.total <= prev.total) {
        return null
    }
    return Math.round((now.busy - prev.busy) / (now.total - prev.total) * 1000) / 10
}

export function parseLinux (text: string, prev?: HudSample, time = Date.now()): HudSample {
    const s = sections(text)
    const stat = (s.stat?.[0] ?? '').split(/\s+/).slice(1).map(Number)
    let counters: CpuCounters|undefined = undefined
    if (stat.length >= 4 && stat.every(n => !Number.isNaN(n))) {
        const idle = stat[3] + (stat[4] ?? 0)
        const total = stat.slice(0, 8).reduce((a, b) => a + b, 0)
        counters = { busy: total - idle, total }
    }
    const meminfo: Partial<Record<string, number>> = {}
    for (const line of s.mem ?? []) {
        const m = /^(\w+):\s+(\d+)/.exec(line)
        if (m) {
            meminfo[m[1]] = parseInt(m[2], 10)
        }
    }
    let rx = 0
    let tx = 0
    let haveNet = false
    for (const line of s.net ?? []) {
        const m = /^([^:]+):\s*(.*)$/.exec(line)
        if (!m || m[1].trim() === 'lo') {
            continue
        }
        const f = m[2].trim().split(/\s+/).map(Number)
        if (f.length >= 9) {
            rx += f[0]
            tx += f[8]
            haveNet = true
        }
    }
    const top = s.top?.[0]?.trim().split(/\s+/)
    return {
        time,
        cpu: counters ? cpuBetween(prev?.cpuCounters, counters) : null,
        cpuCounters: counters,
        mem: meminfo.MemTotal ? percent(meminfo.MemTotal - (meminfo.MemAvailable ?? 0), meminfo.MemTotal) : null,
        swap: meminfo.SwapTotal ? percent(meminfo.SwapTotal - (meminfo.SwapFree ?? 0), meminfo.SwapTotal) : null,
        load: s.load?.[0] ? s.load[0].split(/\s+/).slice(0, 3).map(Number) : null,
        uptime: s.uptime?.[0] ? Math.floor(parseFloat(s.uptime[0])) : null,
        disk: dfPercent(s.disk?.[0]),
        rxBytes: haveNet ? rx : null,
        txBytes: haveNet ? tx : null,
        users: s.users?.[0] ? parseInt(s.users[0], 10) : null,
        top: top && top.length >= 2 ? `${top.slice(1).join(' ')} ${top[0]}%` : null,
    }
}

export function parseBsd (text: string, time = Date.now()): HudSample {
    const s = sections(text)
    const pageSize = parseInt(/page size of (\d+) bytes/.exec((s.vmstat ?? []).join('\n'))?.[1] ?? '4096', 10)
    const pages = (name: string) => parseInt(new RegExp(`${name}:\\s+(\\d+)`).exec((s.vmstat ?? []).join('\n'))?.[1] ?? 'NaN', 10)
    const memSize = parseInt(s.memsize?.[0] ?? 'NaN', 10)
    const free = pages('Pages free') + (pages('Pages speculative') || 0) + (pages('Pages inactive') || 0)
    const boot = /sec = (\d+)/.exec(s.boot?.[0] ?? '')
    const now = parseInt(s.now?.[0] ?? 'NaN', 10)
    const top = s.top?.[0]?.trim().split(/\s+/)
    return {
        time,
        // BSD has no cheap cumulative CPU counter; the top process is shown instead
        cpu: null,
        mem: memSize > 0 && !Number.isNaN(free) ? percent(memSize - free * pageSize, memSize) : null,
        swap: null,
        load: s.load?.[0] ? s.load[0].replace(/[{}]/g, '').trim().split(/\s+/).slice(0, 3).map(Number) : null,
        uptime: boot && !Number.isNaN(now) ? now - parseInt(boot[1], 10) : null,
        disk: dfPercent(s.disk?.[0]),
        rxBytes: null,
        txBytes: null,
        users: s.users?.[0] ? parseInt(s.users[0], 10) : null,
        top: top && top.length >= 2 ? `${top.slice(1).join(' ')} ${top[0]}%` : null,
    }
}

export function parseWindows (text: string, time = Date.now()): HudSample {
    const s = sections(text)
    const n = (list: string[]|undefined, i: number) => parseFloat(list?.[i] ?? 'NaN')
    const totalKb = n(s.mem, 0)
    const freeKb = n(s.mem, 1)
    const size = n(s.disk, 0)
    const freeDisk = n(s.disk, 1)
    return {
        time,
        cpu: Number.isNaN(n(s.cpu, 0)) ? null : n(s.cpu, 0),
        mem: totalKb > 0 && !Number.isNaN(freeKb) ? percent(totalKb - freeKb, totalKb) : null,
        swap: null,
        load: null,
        uptime: Number.isNaN(n(s.uptime, 0)) ? null : n(s.uptime, 0),
        disk: size > 0 && !Number.isNaN(freeDisk) ? percent(size - freeDisk, size) : null,
        rxBytes: null,
        txBytes: null,
        users: null,
        top: null,
    }
}

/** Bytes per second between two samples */
export function rate (prevBytes: number|null|undefined, prevTime: number|undefined, bytes: number|null, time: number): number|null {
    if (prevBytes === null || prevBytes === undefined || bytes === null || prevTime === undefined || time <= prevTime || bytes < prevBytes) {
        return null
    }
    return (bytes - prevBytes) / ((time - prevTime) / 1000)
}

export function formatRate (bytesPerSecond: number|null): string {
    if (bytesPerSecond === null) {
        return '—'
    }
    const units = ['B/s', 'KB/s', 'MB/s', 'GB/s']
    let v = bytesPerSecond
    let u = 0
    while (v >= 1024 && u < units.length - 1) {
        v /= 1024
        u++
    }
    return `${v < 10 && u > 0 ? v.toFixed(1) : Math.round(v)} ${units[u]}`
}

export function formatUptime (seconds: number|null): string {
    if (seconds === null) {
        return '—'
    }
    const d = Math.floor(seconds / 86400)
    const h = Math.floor(seconds % 86400 / 3600)
    const m = Math.floor(seconds % 3600 / 60)
    return d ? `${d}d ${h}h` : h ? `${h}h ${m}m` : `${m}m`
}

export function level (value: number|null, thresholds: { warn: number, crit: number }|undefined): 'ok' | 'warn' | 'crit' | 'none' {
    if (value === null || !thresholds) {
        return 'none'
    }
    return value >= thresholds.crit ? 'crit' : value >= thresholds.warn ? 'warn' : 'ok'
}
