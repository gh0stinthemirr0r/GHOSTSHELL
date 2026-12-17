import { isIP, isIPv6 } from 'net'

/**
 * Network toolkit helpers (F-606): target and port parsing, private-range checks, parsers
 * for ping / tracert / netstat output, banner classification and Wake-on-LAN packets.
 * Pure module, unit-tested.
 */

export function ipToInt (ip: string): number|null {
    const parts = ip.trim().split('.')
    if (parts.length !== 4 || !parts.every(p => /^\d{1,3}$/.test(p) && parseInt(p, 10) <= 255)) {
        return null
    }
    return parts.reduce((n, p) => n * 256 + parseInt(p, 10), 0)
}

export function intToIp (n: number): string {
    return [n >>> 24 & 255, n >>> 16 & 255, n >>> 8 & 255, n & 255].join('.')
}

const PRIVATE_RANGES: [string, number][] = [
    ['10.0.0.0', 8],
    ['172.16.0.0', 12],
    ['192.168.0.0', 16],
    ['127.0.0.0', 8],
    ['169.254.0.0', 16],
    ['100.64.0.0', 10],
]

/** RFC 1918, loopback, link-local and shared (CGNAT) addresses */
export function isPrivateIPv4 (ip: string): boolean {
    const n = ipToInt(ip)
    if (n === null) {
        return false
    }
    return PRIVATE_RANGES.some(([base, bits]) => {
        const mask = bits === 0 ? 0 : ~0 << 32 - bits >>> 0
        return (n & mask) >>> 0 === (ipToInt(base)! & mask) >>> 0
    })
}

export interface TargetList {
    hosts: string[]
    error?: string
}

/**
 * Scan targets: "192.168.1.0/24", "10.0.0.5-40", "10.0.0.5-10.0.0.40", single addresses
 * and host names, separated by commas, spaces or new lines. Network and broadcast
 * addresses of /0–/30 blocks are left out.
 */
export function parseTargets (text: string, max = 4096): TargetList {
    const hosts: string[] = []
    const add = (h: string) => {
        if (!hosts.includes(h)) {
            hosts.push(h)
        }
    }
    for (const item of text.split(/[\s,;]+/).filter(Boolean)) {
        const cidr = /^(\d+\.\d+\.\d+\.\d+)\/(\d{1,2})$/.exec(item)
        const range = /^(\d+\.\d+\.\d+\.\d+)-(\d+\.\d+\.\d+\.\d+|\d{1,3})$/.exec(item)
        if (cidr) {
            const base = ipToInt(cidr[1])
            const bits = parseInt(cidr[2], 10)
            if (base === null || bits > 32) {
                return { hosts: [], error: `Not a valid block: ${item}` }
            }
            const size = 2 ** (32 - bits)
            if (hosts.length + size > max + 2) {
                return { hosts: [], error: `${item} has ${size} addresses; the limit is ${max}` }
            }
            const network = bits === 0 ? 0 : (base & ~0 << 32 - bits) >>> 0
            const first = bits >= 31 ? network : network + 1
            const last = bits >= 31 ? network + size - 1 : network + size - 2
            for (let n = first; n <= last; n++) {
                add(intToIp(n))
            }
        } else if (range) {
            const start = ipToInt(range[1])
            const endText = range[2].includes('.') ? range[2] : `${range[1].split('.').slice(0, 3).join('.')}.${range[2]}`
            const end = ipToInt(endText)
            if (start === null || end === null || end < start) {
                return { hosts: [], error: `Not a valid range: ${item}` }
            }
            if (hosts.length + end - start + 1 > max) {
                return { hosts: [], error: `${item} has ${end - start + 1} addresses; the limit is ${max}` }
            }
            for (let n = start; n <= end; n++) {
                add(intToIp(n))
            }
        } else if (/^[a-z0-9]([a-z0-9-.]*[a-z0-9])?$/i.test(item) || ipToInt(item) !== null || isIPv6(item)) {
            add(item)
        } else {
            return { hosts: [], error: `Not an address or host name: ${item}` }
        }
        if (hosts.length > max) {
            return { hosts: [], error: `More than ${max} addresses` }
        }
    }
    return { hosts }
}

export const PORT_TEMPLATES: Record<string, { name: string, ports: number[] }> = {
    remote: { name: 'Remote access (SSH, Telnet, RDP, VNC, WinRM)', ports: [22, 23, 3389, 5900, 5901, 5985, 5986] },
    common: {
        name: 'Common services',
        ports: [21, 22, 23, 25, 53, 80, 110, 135, 139, 143, 389, 443, 445, 465, 587, 636, 993, 995, 1433, 1521, 2049, 3306, 3389, 5432, 5900, 5985, 6379, 8080, 8443, 9200],
    },
    web: { name: 'Web', ports: [80, 443, 8000, 8008, 8080, 8443, 8888, 9000, 9443] },
}

export const SERVICE_NAMES: Record<number, string> = {
    '21': 'FTP', '22': 'SSH', '23': 'Telnet', '25': 'SMTP', '53': 'DNS', '80': 'HTTP', '110': 'POP3', '135': 'RPC', '139': 'NetBIOS', '143': 'IMAP',
    '389': 'LDAP', '443': 'HTTPS', '445': 'SMB', '465': 'SMTPS', '587': 'Submission', '636': 'LDAPS', '993': 'IMAPS', '995': 'POP3S', '1433': 'SQL Server',
    '1521': 'Oracle', '2049': 'NFS', '3306': 'MySQL', '3389': 'RDP', '5432': 'PostgreSQL', '5900': 'VNC', '5901': 'VNC', '5985': 'WinRM', '5986': 'WinRM (TLS)',
    '6379': 'Redis', '8000': 'HTTP', '8008': 'HTTP', '8080': 'HTTP', '8443': 'HTTPS', '8888': 'HTTP', '9000': 'HTTP', '9200': 'Elasticsearch', '9443': 'HTTPS',
}

/** "22,80,443,8000-8010" → port numbers (max 1024) */
export function parsePorts (text: string, max = 1024): number[] {
    const ports = new Set<number>()
    for (const item of text.split(/[\s,;]+/).filter(Boolean)) {
        const template = PORT_TEMPLATES[item.toLowerCase()] as (typeof PORT_TEMPLATES)[string]|undefined
        if (template) {
            template.ports.forEach(p => ports.add(p))
            continue
        }
        const m = /^(\d{1,5})(?:-(\d{1,5}))?$/.exec(item)
        if (!m) {
            throw new Error(`Not a port or range: ${item}`)
        }
        const from = parseInt(m[1], 10)
        const to = m[2] ? parseInt(m[2], 10) : from
        if (from < 1 || to > 65535 || to < from) {
            throw new Error(`Not a valid port range: ${item}`)
        }
        for (let p = from; p <= to; p++) {
            ports.add(p)
            if (ports.size > max) {
                throw new Error(`More than ${max} ports`)
            }
        }
    }
    return [...ports].sort((a, b) => a - b)
}

/** Round-trip time from one line of ping output (any language that writes "…=12ms" or "<1ms"); null for a lost packet */
export function parsePingLine (line: string): { rtt: number|null }|null {
    const time = /[=<]\s*(\d+(?:[.,]\d+)?)\s*ms\b/i.exec(line)
    // one measurement (summaries list three) on a reply line: IPv4 replies carry TTL and size,
    // Windows IPv6 replies only "<address>: time<1ms"
    const single = (line.match(/[=<]\s*\d+(?:[.,]\d+)?\s*ms\b/gi) ?? []).length === 1
    if (time && single && (/ttl|bytes|icmp_seq|seq=/i.test(line) || /:\s+\S+[=<]\s*\d/.test(line))) {
        return { rtt: parseFloat(time[1].replace(',', '.')) }
    }
    if (/timed out|request timeout|unreachable|time to live exceeded|general failure|transmit failed|zeitüberschreitung|délai d'attente|no answer/i.test(line)) {
        return { rtt: null }
    }
    return null
}

export interface TraceHop {
    hop: number
    rtts: (number|null)[]
    address: string|null
}

/** One line of Windows tracert (or traceroute -n) output */
export function parseTraceLine (line: string): TraceHop|null {
    const m = /^\s*(\d+)\s+(.*)$/.exec(line)
    if (!m) {
        return null
    }
    const rest = m[2]
    const rtts: (number|null)[] = []
    const timeRe = /(<?\s*\d+(?:\.\d+)?)\s*ms|\*/g
    for (let t = timeRe.exec(rest); t; t = timeRe.exec(rest)) {
        rtts.push(t[0] === '*' ? null : parseFloat(t[1].replace('<', '').trim()))
    }
    if (!rtts.length) {
        return null
    }
    const addresses = rest.trim().split(/\s+/).map(s => s.replace(/^[[(]|[\])]$/g,'')).filter(s => isIP(s))
    return { hop: parseInt(m[1], 10), rtts, address: [...new Set(addresses)].join(', ') || null }
}

export interface Connection {
    protocol: 'TCP' | 'UDP'
    local: string
    remote: string
    state: string
    pid: number|null
}

/** Windows `netstat -ano` */
export function parseNetstat (text: string): Connection[] {
    const out: Connection[] = []
    for (const line of text.split(/\r?\n/)) {
        const parts = line.trim().split(/\s+/)
        if (parts[0] === 'TCP' && parts.length >= 5) {
            out.push({ protocol: 'TCP', local: parts[1], remote: parts[2], state: parts[3], pid: parseInt(parts[4], 10) || null })
        } else if (parts[0] === 'UDP' && parts.length >= 4) {
            out.push({ protocol: 'UDP', local: parts[1], remote: parts[2], state: '', pid: parseInt(parts[3], 10) || null })
        }
    }
    return out
}

/** `tasklist /fo csv /nh` → process names by PID */
export function parseTasklist (text: string): Map<number, string> {
    const names = new Map<number, string>()
    for (const line of text.split(/\r?\n/)) {
        const m = /^"([^"]*)","(\d+)"/.exec(line.trim())
        if (m) {
            names.set(parseInt(m[2], 10), m[1])
        }
    }
    return names
}

/** What a banner says about the service ("SSH-2.0-OpenSSH_9.6" → "SSH · OpenSSH_9.6") */
export function classifyService (port: number, banner: string): string {
    const b = banner.trim()
    const ssh = /^SSH-([\d.]+)-(\S+)/.exec(b)
    if (ssh) {
        return `SSH · ${ssh[2]}`
    }
    if (/^RFB \d{3}\.\d{3}/.test(b)) {
        return `VNC · ${b.slice(0, 11)}`
    }
    if (/^220[ -]/.test(b)) {
        return `${port === 21 ? 'FTP' : port === 25 || port === 587 ? 'SMTP' : 'FTP/SMTP'} · ${b.slice(4, 60)}`
    }
    if (b.startsWith('+OK')) {
        return 'POP3'
    }
    if (b.startsWith('* OK')) {
        return 'IMAP'
    }
    if (b.startsWith('\xff') || port === 23) {
        return 'Telnet'
    }
    return SERVICE_NAMES[port] ?? (b ? b.slice(0, 40).replace(/[^\x20-\x7e]/g, '') : '')
}

/** "aa:bb:cc:dd:ee:ff", "aa-bb-…", "aabbccddeeff" → 6 bytes */
export function parseMac (text: string): Buffer|null {
    const hex = text.trim().replace(/[:\-. ]/g, '')
    return /^[0-9a-f]{12}$/i.test(hex) ? Buffer.from(hex, 'hex') : null
}

/** Wake-on-LAN magic packet: six 0xFF bytes and the MAC address 16 times */
export function magicPacket (mac: Buffer): Buffer {
    return Buffer.concat([Buffer.alloc(6, 0xff), ...Array.from({ length: 16 }, () => mac)])
}

/** Days until a certificate's "valid to" date */
export function daysUntil (date: string, now = Date.now()): number {
    return Math.floor((new Date(date).getTime() - now) / 86400000)
}
