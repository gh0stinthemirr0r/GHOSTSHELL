import * as dgram from 'dgram'
import * as dns from 'dns'
import * as net from 'net'
import * as tls from 'tls'
import { ChildProcess, execFile, spawn } from 'child_process'
import { Injectable } from '@angular/core'
import { parseUnixSockets, probeCommand, socketInventory } from './osNetwork'
import {
    Connection, TraceHop, classifyService, daysUntil, isPrivateIPv4, magicPacket, parseMac, parseNetstat, parsePingLine,
    parseTasklist, parseTraceLine,
} from './netUtils'

export interface PortResult {
    port: number
    open: boolean
    ms: number|null
    service: string
    banner: string
}

export interface ScanHostResult {
    host: string
    address: string
    open: PortResult[]
}

export interface TlsReport {
    protocol: string|null
    cipher: string|null
    keyExchange: string|null
    trusted: boolean
    trustError: string|null
    chain: {
        subject: string
        issuer: string
        validTo: string
        daysLeft: number
        altNames: string
        fingerprint256: string
    }[]
}

export interface Stoppable {
    stop: () => void
}

const isWindows = process.platform === 'win32'

/** Network toolkit (F-606): ping, traceroute, DNS, TLS inspection, port check and scan, connections, Wake-on-LAN */
@Injectable({ providedIn: 'root' })
export class NetworkToolsService {
    ping (target: string, onSample: (rtt: number|null) => void, onEnd: (error?: string) => void, raw?: (line: string) => void): Stoppable {
        return this.runProbe('ping', target, line => {
            const sample = parsePingLine(line)
            if (sample) { onSample(sample.rtt) }
        }, onEnd, raw)
    }

    trace (target: string, onHop: (hop: TraceHop) => void, onEnd: (error?: string) => void, raw?: (line: string) => void): Stoppable {
        return this.runProbe('trace', target, line => {
            const hop = parseTraceLine(line)
            if (hop) { onHop(hop) }
        }, onEnd, raw)
    }

    /** Resolve once so an IPv6-only host selects the correct OS tool and the raw output identifies the probed address. */
    private runProbe (kind: 'ping'|'trace', target: string, onLine: (line: string) => void, onEnd: (error?: string) => void, raw?: (line: string) => void): Stoppable {
        let child: ChildProcess|undefined, stopped = false, finished = false
        const end = (error?: string) => {
            if (stopped || finished) { return }
            finished = true
            onEnd(error)
        }
        const start = async () => {
            const address = net.isIP(target) ? target : (await dns.promises.lookup(target)).address
            if (stopped) { return }
            const command = probeCommand(process.platform,kind,address)
            raw?.(command.name + ' ' + command.args.join(' '))
            child = spawn(command.name,command.args,{windowsHide:true})
            let last = ''
            const attach = (stream: NodeJS.ReadableStream|null) => {
                if (!stream) { return }
                let pending = ''
                const line = (text: string) => {
                    if (!stopped && text) { last = text; raw?.(text); onLine(text) }
                }
                stream.setEncoding('utf8')
                stream.on('data',(data: string) => {
                    const lines = (pending + data).split(/\r?\n/)
                    pending = (lines.pop() || '').slice(-8192)
                    lines.forEach(line)
                })
                stream.on('end',() => line(pending))
            }
            attach(child.stdout)
            attach(child.stderr)
            child.once('error',e => end(e.message))
            child.once('close',(code,signal) => end(code === 0 ? undefined : command.name + ' ended (' + (signal || code) + ')' + (last ? ': ' + last : '')))
        }
        start().catch(err => end(String(err?.message ?? err)))
        return {stop:() => { stopped = true; child?.kill() }}
    }

    async dns (name: string, type: string, server?: string): Promise<string[]> {
        const resolver = new dns.promises.Resolver({ timeout: 4000, tries: 2 })
        if (server?.trim()) {
            resolver.setServers([server.trim()])
        }
        const q = name.trim()
        if (type === 'PTR' || net.isIP(q) && type === 'A') {
            return resolver.reverse(q)
        }
        const records: any = await resolver.resolve(q, type as any)
        return (records as any[]).map(r => {
            if (typeof r === 'string') {
                return r
            }
            if (Array.isArray(r)) {
                return r.join('')
            }
            if (type === 'MX') {
                return `${r.priority} ${r.exchange}`
            }
            if (type === 'SRV') {
                return `${r.priority} ${r.weight} ${r.port} ${r.name}`
            }
            if (type === 'SOA') {
                return `${r.nsname} ${r.hostmaster} serial ${r.serial}`
            }
            return JSON.stringify(r)
        })
    }

    inspectTls (host: string, port = 443, servername?: string): Promise<TlsReport> {
        return new Promise((resolve, reject) => {
            const socket = tls.connect({
                host,
                port,
                servername: servername ? servername : net.isIP(host) ? undefined : host,
                rejectUnauthorized: false,
                timeout: 8000,
            }, () => {
                const report: TlsReport = {
                    protocol: socket.getProtocol(),
                    cipher: socket.getCipher().standardName || socket.getCipher().name || null,
                    keyExchange: (() => {
                        const info: any = socket.getEphemeralKeyInfo()
                        return info?.name ?? info?.type ?? null
                    })(),
                    trusted: socket.authorized,
                    trustError: socket.authorized ? null : String(socket.authorizationError),
                    chain: [],
                }
                let cert: any = socket.getPeerCertificate(true)
                const seen = new Set<string>()
                while (cert?.fingerprint256 && !seen.has(cert.fingerprint256)) {
                    seen.add(cert.fingerprint256)
                    report.chain.push({
                        subject: cert.subject?.CN ?? JSON.stringify(cert.subject ?? {}),
                        issuer: cert.issuer?.CN ?? JSON.stringify(cert.issuer ?? {}),
                        validTo: cert.valid_to,
                        daysLeft: daysUntil(cert.valid_to),
                        altNames: cert.subjectaltname ?? '',
                        fingerprint256: cert.fingerprint256,
                    })
                    cert = cert.issuerCertificate
                }
                socket.end()
                resolve(report)
            })
            socket.on('timeout', () => {
                socket.destroy()
                reject(new Error('Timed out'))
            })
            socket.on('error', e => reject(e))
        })
    }

    /** TCP connect; reads whatever the server says first (SSH, FTP, SMTP, VNC greet), sends nothing */
    checkPort (host: string, port: number, timeoutMs = 1500, bannerMs = 600): Promise<PortResult> {
        return new Promise(resolve => {
            const started = performance.now()
            let banner = ''
            let connectedAt: number|null = null
            let settled = false
            const socket = net.connect({ host, port })
            const finish = (open: boolean) => {
                if (settled) {
                    return
                }
                settled = true
                socket.destroy()
                resolve({ port, open, ms: connectedAt, service: open ? classifyService(port, banner) : '', banner: banner.trim().slice(0, 200) })
            }
            socket.setTimeout(timeoutMs, () => finish(connectedAt !== null))
            socket.on('connect', () => {
                connectedAt = Math.round(performance.now() - started)
                setTimeout(() => finish(true), bannerMs)
            })
            socket.on('data', d => {
                banner += d.toString('latin1')
                if (banner.length > 256 || banner.includes('\n')) {
                    finish(true)
                }
            })
            socket.on('error', () => finish(connectedAt !== null))
        })
    }

    async resolveAll (hosts: string[]): Promise<Map<string, string>> {
        const out = new Map<string, string>()
        for (const h of hosts) {
            if (net.isIP(h)) {
                out.set(h, h)
            } else {
                try {
                    out.set(h, (await dns.promises.lookup(h)).address)
                } catch {
                    out.set(h, '')
                }
            }
        }
        return out
    }

    publicTargets (addresses: Map<string, string>): string[] {
        return [...addresses.values()].filter(a => a && !isPrivateIPv4(a))
    }

    /**
     * Connect scan with bounded concurrency and rate (connections per second). Reports each
     * host with open ports as it completes.
     */
    scan (
        addresses: Map<string, string>,
        ports: number[],
        options: { concurrency: number, ratePerSecond: number },
        onHost: (result: ScanHostResult) => void,
        onProgress: (done: number, total: number) => void,
    ): Stoppable & { done: Promise<void> } {
        const state = { stopped: false }
        const isStopped = () => state.stopped
        const jobs: { host: string, address: string, port: number }[] = []
        for (const [host, address] of addresses) {
            if (address) {
                for (const port of ports) {
                    jobs.push({ host, address, port })
                }
            }
        }
        const total = jobs.length
        const open = new Map<string, PortResult[]>()
        const remaining = new Map<string, number>()
        for (const j of jobs) {
            remaining.set(j.host, (remaining.get(j.host) ?? 0) + 1)
        }
        let finished = 0
        let next = 0
        const interval = 1000 / Math.max(1, Math.min(options.ratePerSecond, 1000))
        let lastStart = 0
        const worker = async () => {
            while (!state.stopped && next < jobs.length) {
                const job = jobs[next++]
                const wait = lastStart + interval - performance.now()
                lastStart = Math.max(performance.now(), lastStart + interval)
                if (wait > 0) {
                    await new Promise(resolve => setTimeout(resolve, wait))
                }
                if (isStopped()) {
                    return
                }
                const r = await this.checkPort(job.address, job.port, 1200, 500)
                finished++
                if (r.open) {
                    open.set(job.host, [...open.get(job.host) ?? [], r])
                }
                const left = (remaining.get(job.host) ?? 1) - 1
                remaining.set(job.host, left)
                if (left === 0 && open.has(job.host)) {
                    onHost({ host: job.host, address: job.address, open: open.get(job.host)!.sort((a, b) => a.port - b.port) })
                }
                onProgress(finished, total)
            }
        }
        const workers = Array.from({ length: Math.max(1, Math.min(options.concurrency, 256)) }, () => worker())
        return {
            stop: () => {
                state.stopped = true
            },
            done: Promise.all(workers).then(() => undefined),
        }
    }

    async connections (raw?: (output: string) => void): Promise<(Connection & { process: string })[]> {
        const run = (cmd: string, args: string[]) => new Promise<string>((resolve, reject) => {
            execFile(cmd,args,{timeout:10000,maxBuffer:32*1024*1024,windowsHide:true},(err,stdout) => err ? reject(err) : resolve(stdout))
        })
        const commands = socketInventory(process.platform)
        const outputs = await Promise.all(commands.map(c => run(c.name,c.args)))
        raw?.(outputs.map((out,i) => [commands[i].name,...commands[i].args].join(' ') + '\n' + out).join('\n').slice(0,65536))
        if (!isWindows) { return parseUnixSockets(process.platform,outputs.join('\n')) }
        const names = parseTasklist(await run('tasklist',['/fo','csv','/nh']).catch(() => ''))
        return parseNetstat(outputs[0]).map(c => ({ ...c, process:c.pid !== null ? names.get(c.pid) ?? '' : '' }))
    }

    wake (macText: string, broadcast = '255.255.255.255', port = 9): Promise<void> {
        const mac = parseMac(macText)
        if (!mac) {
            return Promise.reject(new Error('Not a MAC address'))
        }
        return new Promise((resolve, reject) => {
            const socket = dgram.createSocket('udp4')
            socket.once('error', reject)
            socket.bind(() => {
                socket.setBroadcast(true)
                socket.send(magicPacket(mac), port, broadcast, err => {
                    socket.close()
                    if (err) {
                        reject(err)
                    } else {
                        resolve()
                    }
                })
            })
        })
    }
}
