import { lookup } from 'dns/promises'
import { isIP, connect } from 'net'
import { connect as connectTls } from 'tls'
import { execFile } from 'child_process'
import { randomUUID } from 'crypto'
import { Subscription } from 'rxjs'

export interface PathObservation {
    vantage: string, test: string, time: string, output: string, resource?: string
    importId?: string, runId?: string, attemptId?: string, round?: number, tenant?: string, ticket?: string
    destination?: string, port?: number, elapsedMs?: number, resolver?: string, sni?: string
    peer?: string, source?: string, interface?: string, vrf?: string, nextHop?: string, status?: 'observed'|'unresolved'
}

export function routeFacts (output: string): Partial<PathObservation> {
    const facts: Partial<PathObservation> = {}
    const source = /(?:\bsrc\s+|^\s*IPAddress\s*:\s*)([\w.:]+)/im.exec(output)?.[1]
    const gateway = /(?:\bvia\s+|^\s*(?:NextHop|gateway)\s*:\s*)([\w.:]+)/im.exec(output)?.[1]
    const iface = /\bdev\s+([\w.:-]+)/.exec(output)?.[1] || /^\s*(?:InterfaceAlias|interface)\s*:\s*([\w. -]{1,80})$/im.exec(output)?.[1]?.trim()
    if (source && isIP(source)) { facts.source = source }
    if (gateway && isIP(gateway)) { facts.nextHop = gateway }
    if (iface) { facts.interface = iface }
    return facts
}

const tests = ['Address resolution', 'Route', 'TCP', 'TLS']

interface PathRun {
    scope: string
    time: number
    rows: PathObservation[]
    current: boolean
}

/** A whole run wins. Selecting newest DNS, TCP and TLS independently can make
 * a successful handshake on a previous backend appear to validate a new peer.
 * The importer supplies an independent boundary even when producers reuse IDs. */
function runs (rows: readonly PathObservation[]): PathRun[] {
    const reports = new Map<string, PathRun>()
    const current = new Map<string, PathRun>()
    for (const row of rows) {
        if (!tests.includes(row.test)) { continue }
        const scope = JSON.stringify([row.ticket, row.tenant, row.resource, row.vantage, row.vrf, row.destination?.toLowerCase(), row.port])
        const key = JSON.stringify([scope, row.importId, row.runId, row.round])
        const report: PathRun = reports.get(key) ?? { scope, time: -Infinity, rows: [], current: false }
        report.rows.push(row)
        const time = Date.parse(row.time)
        if (Number.isFinite(time)) { report.time = Math.max(report.time, time) }
        reports.set(key, report)
    }
    for (const report of reports.values()) {
        const last = current.get(report.scope)
        if (!last || report.time >= last.time) { current.set(report.scope, report) }
    }
    for (const report of current.values()) { report.current = true }
    return [...reports.values()]
}

export function latestChecks (rows: readonly PathObservation[]): PathObservation[] {
    const result: PathObservation[] = []
    for (const run of runs(rows)) {
        if (!run.current) { continue }
        // A legacy report has no attempt IDs. Compare independent observations
        // of the same type only. Do not treat them as one successful connection.
        const selected = new Map<string, PathObservation>()
        for (const row of run.rows) {
            const key = JSON.stringify([row.test, row.attemptId])
            const prior = selected.get(key)
            if (!prior || Date.parse(row.time) >= Date.parse(prior.time)) { selected.set(key, row) }
        }
        result.push(...selected.values())
    }
    return result
}

export function routeProbe (platform: NodeJS.Platform, ip: string): [string,string[]]|null {
    const family = isIP(ip)
    if (!family || ip.includes('%')) { return null }
    switch (platform) {
        case 'win32': return ['powershell.exe', ['-NoProfile','-NonInteractive','-Command', `Find-NetRoute -RemoteIPAddress '${ip}' -ErrorAction Stop | Format-List InterfaceAlias,IPAddress,DestinationPrefix,NextHop,RouteMetric`]]
        case 'darwin':
        case 'freebsd':
        case 'openbsd': return ['route',['-n','get',...(family === 6 ? ['-inet6'] : []),ip]]
        case 'linux': return ['ip',[family === 6 ? '-6' : '-4','route','get',ip]]
        default: return null
    }
}

const validPeer = (ip: string) => !ip.includes('%') && !!isIP(ip)
const nameMismatch = /ERR_TLS_CERT_ALTNAME_INVALID|hostname mismatch|does not match certificate|IP address mismatch/i
const answerSet = (row?: PathObservation) => row?.status === 'observed'
    ? [...new Set(row.output.trim().split(/\s+/).filter(validPeer))] : []

export interface PathMatrixRow {
    time: string, vantage: string, tenant: string, vrf: string, peer: string, family: string
    source: string, route: string, tcp: string, tls: string, sni: string, dns: string
    interface: string, nextHop: string, runId: string, attemptId: string, correlation: string
    current: boolean, elapsedMs?: number, round?: number, ticket: string, importId: string
}

/** Each live attempt pins the same resolved peer for route, TCP and TLS.
 * Never pair older evidence by proximity or a matching display name alone. */
function matrixFor (run: PathRun): PathMatrixRow[] {
    const result: PathMatrixRow[] = []
    const resolutions = run.rows.filter(r => r.test === 'Address resolution')
    const groups = new Map<string, PathObservation[]>()
    const attempted = new Set<string>()
    for (const row of run.rows) {
        if (row.test === 'Address resolution') { continue }
        const key = row.attemptId && row.runId && row.peer ? JSON.stringify([row.attemptId, row.peer]) : ''
        if (!key) {
            groups.set('unpaired-' + groups.size, [row])
        } else {
            if (!groups.has(key)) { groups.set(key, []) }
            groups.get(key)!.push(row)
        }
        if (row.peer) { attempted.add(row.peer) }
    }
    const dns = resolutions.length === 1 ? resolutions[0] : undefined
    const answers = answerSet(dns)
    const add = (rows: PathObservation[], peer: string, correlation: string) => {
        const tcp = rows.find(r => r.test === 'TCP'), tls = rows.find(r => r.test === 'TLS')
        const route = rows.find(r => r.test === 'Route')
        const row = tcp ?? tls ?? rows[0]
        const facts = route?.status === 'observed' ? routeFacts(route.output) : {}
        const address = rows.find(r => r.test === 'Address resolution') ?? (row.runId ? dns : undefined)
        const state = (check?: PathObservation) => check?.status || 'untested'
        const family = isIP(peer)
        result.push({
            time: row.time, vantage: row.vantage, tenant: row.tenant || '', ticket: row.ticket || '', vrf: row.vrf || '',
            peer, family: family ? 'IPv' + family : '', source: tcp?.source || tls?.source || route?.source || facts.source || '',
            dns: address?.status === 'observed' && !answerSet(address).length ? 'unresolved' : state(address),
            route: state(route), tcp: state(tcp), tls: tls?.status === 'unresolved' && nameMismatch.test(tls.output) ? 'name mismatch' : state(tls),
            sni: tls?.sni || '', interface: route?.interface || facts.interface || '', nextHop: route?.nextHop || facts.nextHop || '',
            importId: row.importId || '', runId: row.runId || '', attemptId: row.attemptId || '', correlation,
            current: run.current, elapsedMs: tcp?.elapsedMs, round: row.round,
        })
    }
    for (const rows of groups.values()) {
        const first = rows[0], tcp = rows.find(r => r.test === 'TCP'), tls = rows.find(r => r.test === 'TLS')
        const validName = !tls || (first.destination && (isIP(first.destination) ? !tls.sni : tls.sni?.toLowerCase() === first.destination.toLowerCase()))
        const paired = first.runId && first.attemptId && first.peer && first.destination && first.port &&
            new Set(rows.map(r => r.test)).size === rows.length && validName &&
            (!tcp || !tls || Date.parse(tls.time) >= Date.parse(tcp.time)) &&
            (!tcp?.source || !tls?.source || tcp.source === tls.source) &&
            (resolutions.length === 0 || (resolutions.length === 1 && answers.includes(first.peer)))
        if (paired) { add(rows, first.peer!, 'attempt') }
        else { for (const row of rows) { add([row], row.peer || '', 'uncorrelated') } }
    }
    // Include untested answers, but limit rendered data from arbitrary imports.
    for (const row of resolutions) {
        const listed = answerSet(row)
        if (!listed.length) { add([row], '', 'resolution') }
        for (const peer of listed.slice(0, 16)) {
            if (!attempted.has(peer) || !row.runId || resolutions.length > 1) { add([row], peer, 'resolution') }
        }
    }
    return result
}

export function pathMatrix (rows: readonly PathObservation[]): PathMatrixRow[] {
    return runs(rows).flatMap(matrixFor)
}

export function explainPath (rows: readonly PathObservation[], host: string): string[] {
    const resolutionSets: string[] = [], notes: string[] = []
    const reports = runs(rows)
    for (const run of reports.filter(r => r.current)) {
        const first = run.rows[0]
        const label = [first.vantage, first.tenant, first.vrf && 'VRF ' + first.vrf].filter(Boolean).join(' · ')
        const lookups = run.rows.filter(r => r.test === 'Address resolution')
        if (!lookups.length) { notes.push(label + ' · No address resolution evidence.') }
        for (const lookup of lookups) {
            const answers = answerSet(lookup)
            if (!answers.length) { notes.push(label + ' · Address resolution unresolved for ' + host + '. Review the resolver response.') }
            else if (lookups.length === 1) { resolutionSets.push(answers.sort().join(',')) }
            if (answers.length > 16) { notes.push(label + ' · Address list shortened. See the original resolver output.') }
        }
        const previous = reports.filter(r => !r.current && r.scope === run.scope).flatMap(r => r.rows)
            .filter(r => r.test === 'TLS' && r.status === 'observed').sort((a,b) => Date.parse(b.time) - Date.parse(a.time))[0]
        const matrix = matrixFor(run)
        const untested = matrix.filter(r => r.correlation === 'resolution' && r.peer).map(r => r.peer)
        if (untested.length) { notes.push(label + ' · No linked attempt for ' + untested.join(', ') + '.') }
        for (const item of matrix) {
            if (item.correlation === 'resolution') { continue }
            const location = [label, item.peer, item.time].filter(Boolean).join(' · ')
            const unlinked = item.correlation === 'uncorrelated'
            const legacyTls = unlinked && run.rows.some(r => r.test === 'TLS')
            if (item.tcp === 'observed') {
                let summary = 'TCP connected'
                if (legacyTls) { summary += ', then TLS status unknown. Uncorrelated evidence.' }
                else if (item.tls === 'untested') {
                    summary += ' · TLS untested.'
                    if (previous) { summary += ' Previous TLS success at ' + previous.time +
                        (previous.peer && item.peer && previous.peer !== item.peer ? ' on a different address.' : ' in another run.') }
                } else {
                    summary += item.tls === 'observed' ? ' and TLS identity verification succeeded.' :
                        ', then TLS unresolved. Inspect the TLS error.'
                }
                notes.push(location + ' · ' + summary)
            } else if (item.tcp === 'unresolved') {
                notes.push(location + ' · TCP unresolved. Review the socket error. A timeout alone cannot identify a cause.')
            } else if (item.tls !== 'untested') {
                notes.push(location + ' · Uncorrelated TLS observation. Check the original report.')
            }
            if (item.tls === 'name mismatch') { notes.push(location + ' · Certificate name mismatch reported. Compare the requested name and certificate SANs.') }
            if (item.route === 'unresolved') { notes.push(location + ' · Route lookup unavailable. Inspect the route command response.') }
        }
    }
    if (resolutionSets.length > 1 && new Set(resolutionSets).size > 1) { notes.push('The resolver answers differ by vantage. Compare the addresses and route selections for each network.') }
    return notes
}

export function validateDestination (host: string, port: number): void {
    if (typeof host !== 'string' || host.includes('%') || (!isIP(host) && !/^[a-zA-Z0-9](?:[a-zA-Z0-9.-]{0,251}[a-zA-Z0-9])?$/.test(host)) || !Number.isInteger(port) || port < 1 || port > 65535) {
        throw new Error('Enter a hostname or IP address and a TCP port from 1 to 65535')
    }
}

const localCommand = (name: string, args: string[], signal?: AbortSignal) => new Promise<string>((resolve, reject) => {
    execFile(name, args, { signal, timeout: 6000, maxBuffer: 65536, windowsHide: true }, (error, stdout) => error ? reject(error.message) : resolve(stdout.trim()))
})

const socketCheck = (host: string, port: number, tlsName?: string, signal?: AbortSignal) => new Promise<{ output: string, peer?: string, source?: string }>((resolve, reject) => {
    const socket = tlsName ? connectTls({ host, port, servername: isIP(tlsName) ? undefined : tlsName, rejectUnauthorized: true }, () => finish('TLS certificate accepted')) :
        connect(port, host, () => finish('TCP connection established'))
    const timer = setTimeout(() => { socket.destroy(); reject(new Error('Timed out. Cause unresolved.')) }, 6000)
    function finish (output: string) {
        const result = { output, peer: socket.remoteAddress, source: socket.localAddress }
        socket.destroy()
        resolve(result)
    }
    const abort = () => { socket.destroy(); reject(new Error('Investigation cancelled')) }
    signal?.addEventListener('abort', abort, { once: true })
    socket.once('close', () => {
        clearTimeout(timer)
        signal?.removeEventListener('abort', abort)
        reject(new Error('Connection closed before completion'))
    })
    socket.once('error', reject)
})

type Bastion = { name: string, command (line: string): Promise<string> }

export interface PathOptions {
    repeat?: number
    peers?: 'auto'|'all'|'ipv4'|'ipv6'
    tenant?: string
    ticket?: string
    signal?: AbortSignal
    guard?: () => void
}

/** No arbitrary peer override. Only addresses from the selected service's
 * resolver result can be considered, with a hard limit per location and run. */
export function selectedPeers (addresses: readonly string[], mode: PathOptions['peers']): string[] {
    const usable = [...new Set(addresses.filter(validPeer))]
    if (!mode || mode === 'auto') { return usable.slice(0, 1) }
    if (mode === 'ipv4' || mode === 'ipv6') { return usable.filter(ip => isIP(ip) === (mode === 'ipv4' ? 4 : 6)).slice(0,4) }
    if (mode !== 'all') { throw new Error('Invalid address selection') }
    const result = usable.slice(0,4)
    const other = usable.find(ip => isIP(ip) !== isIP(usable[0]))
    if (other && !result.includes(other)) { result[3] = other }
    return result
}

const pause = (signal?: AbortSignal) => new Promise<void>((resolve, reject) => {
    const abort = () => { clearTimeout(timer); reject(new Error('Investigation cancelled')) }
    const timer = setTimeout(() => { signal?.removeEventListener('abort', abort); resolve() }, 2000)
    if (signal?.aborted) { abort() } else { signal?.addEventListener('abort', abort, { once: true }) }
})

type CheckResult = { output: string, peer?: string, source?: string }

export async function investigate (host: string, port: number, useTls: boolean, bastion: Bastion|null, vrf: string, options: PathOptions = {}): Promise<PathObservation[]> {
    validateDestination(host, port)
    if (vrf && !/^[a-zA-Z0-9][\w.-]{0,62}$/.test(vrf)) { throw new Error('Invalid VRF name') }
    const { repeat = 1, peers = 'auto', signal, guard, ticket, tenant } = options
    if (!Number.isInteger(repeat) || repeat < 1 || repeat > 3) { throw new Error('Choose between one and three rounds') }
    if (!['auto','ipv4','ipv6','all'].includes(peers)) { throw new Error('Invalid address selection') }
    const check = () => {
        if (signal?.aborted) { throw new Error('Investigation cancelled') }
        guard?.()
    }
    const runId = randomUUID()
    const rows: PathObservation[] = []
    async function collect (remote: Bastion|null, round: number) {
        const vantage = remote ? remote.name + (vrf ? ' · VRF ' + vrf : '') : 'Workstation'
        const prefix = remote && vrf ? 'ip vrf exec ' + vrf + ' ' : ''
        async function probe (test: string, fn: () => Promise<string|CheckResult>, peer?: string, attemptId?: string): Promise<boolean> {
            check()
            const start = performance.now()
            const context = {
                runId, round, attemptId, peer, tenant, ticket, vantage, test, time: new Date().toISOString(),
                destination: host, port, vrf: remote && vrf || undefined, sni: test === 'TLS' && !isIP(host) ? host : undefined,
            }
            try {
                const result = await fn()
                const data = typeof result === 'string' ? { output: result } : result
                rows.push({ ...context, status: 'observed', elapsedMs: Math.round(performance.now() - start),
                    ...(test === 'Route' ? routeFacts(data.output) : {}), ...data })
                return true
            } catch (err) {
                rows.push({ ...context, status: 'unresolved', elapsedMs: Math.round(performance.now() - start),
                    output: 'Unresolved · ' + String(err).slice(0, 2048) })
                return false
            } finally { check() }
        }
        let answers: string[] = []
        const resolved = await probe('Address resolution', async () => {
            const results = remote ? (await remote.command(prefix + 'getent ahosts ' + host)).trim().split(/\r?\n/).map(line => line.trim().split(/\s+/)[0]) :
                (await lookup(host, { all: true })).map(entry => entry.address)
            answers = [...new Set(results.filter(validPeer))]
            if (!answers.length) { throw new Error('No unscoped IP address returned') }
            return answers.join('\n')
        })
        if (!resolved) { return }
        const targets = selectedPeers(answers, peers)
        // In default mode let the OS TCP connector choose a working family.
        // Record the actual selected peer and avoid assuming the first DNS answer won.
        if (!remote && peers === 'auto') {
            const attemptId = randomUUID()
            let peer = ''
            const connected = await probe('TCP', async () => {
                const result = await socketCheck(host, port, undefined, signal)
                peer = result.peer || ''
                return result
            }, undefined, attemptId)
            if (connected && validPeer(peer)) {
                await route(peer, attemptId)
                if (useTls) { await probe('TLS', () => socketCheck(peer, port, host, signal), peer, attemptId) }
            } else if (targets[0]) { await route(targets[0], undefined) }
            return
        }
        async function route (peer: string, attemptId?: string) {
            await probe('Route', async () => {
                if (remote) { return remote.command((isIP(peer) === 6 ? 'ip -6 route get ' : 'ip -4 route get ') + peer + (vrf ? ' vrf ' + vrf : '')) }
                const command = routeProbe(process.platform, peer)
                if (!command) { throw new Error('Route lookup unavailable on ' + process.platform) }
                return (attemptId ? 'Resolved peer ' : 'First resolved address ') + peer + '\n' + await localCommand(...command, signal)
            }, peer, attemptId)
        }
        for (const peer of targets) {
            const attemptId = randomUUID()
            await route(peer, attemptId)
            const connected = await probe('TCP', () => remote ? remote.command(prefix + 'nc -w 4 -z ' + peer + ' ' + port) :
                socketCheck(peer, port, undefined, signal), peer, attemptId)
            if (useTls && connected) {
                await probe('TLS', () => {
                    if (!remote) { return socketCheck(peer, port, host, signal) }
                    const verify = isIP(host) ? '-verify_ip ' + host : '-verify_hostname ' + host + ' -servername ' + host
                    const endpoint = (isIP(peer) === 6 ? '[' + peer + ']' : peer) + ':' + port
                    return remote.command(prefix + 'openssl s_client -brief -verify_return_error ' + verify + ' -connect ' + endpoint + ' </dev/null')
                }, peer, attemptId)
            }
        }
    }
    for (let round = 1; round <= repeat; round++) {
        if (round > 1) { await pause(signal) }
        await collect(null, round)
        if (bastion) { await collect(bastion, round) }
    }
    return rows
}

/** Dedicated exec channel on an operator-selected Linux bastion. Require the exit marker because channel close alone is ambiguous. */
export async function execProbe (ssh: any, command: string, signal?: AbortSignal): Promise<string> {
    if (signal?.aborted) { throw new Error('Investigation cancelled') }
    const channel = await ssh.activateChannel(await ssh.openSessionChannel())
    return new Promise((resolve, reject) => {
        let output = ''
        const subs = new Subscription()
        const finish = (error?: Error) => {
            if (subs.closed) { return }
            signal?.removeEventListener('abort', abort)
            subs.unsubscribe()
            clearTimeout(timer)
            channel.close().catch(() => null)
            const status = /\nGS_PROBE_EXIT=(\d+)\s*$/.exec(output)
            const body = status ? output.slice(0, status.index).trim() : output.trim()
            if (error || !status || status[1] !== '0') { reject(error ?? new Error(body.slice(-1000) || 'Probe returned no successful exit status')) }
            else { resolve(body || 'Probe completed successfully') }
        }
        const timer = setTimeout(() => finish(new Error('Probe timed out')), 8000)
        const abort = () => finish(new Error('Investigation cancelled'))
        if (signal?.aborted) { abort(); return }
        signal?.addEventListener('abort', abort, { once: true })
        const read = (chunk: Uint8Array) => {
            output += Buffer.from(chunk).toString('utf8')
            if (output.length > 65536) { finish(new Error('Probe output exceeded 64 KiB')) }
        }
        subs.add(channel.data$.subscribe(read))
        subs.add(channel.extendedData$.subscribe((event: [number, Uint8Array]) => read(event[1])))
        subs.add(channel.closed$.subscribe(() => finish()))
        channel.requestExec(`(${command}) 2>&1; printf '\\nGS_PROBE_EXIT=%d\\n' "$?"`).catch(finish)
    })
}
