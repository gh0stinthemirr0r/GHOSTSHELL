import { isIP } from 'net'
import { PathObservation, latestChecks, routeFacts, validateDestination } from './pathInvestigation'
import { createHash, randomUUID } from 'crypto'

/** Operator-reviewed reference cards. No transport, script evaluation or shell submission. */
export const fieldPacks = {
    EOS: { version: 1, interfaces: 'show interfaces status', route: 'show ip route ', peers: 'show lldp neighbors' },
    'NX-OS': { version: 1, interfaces: 'show interface status', route: 'show ip route ', peers: 'show lldp neighbors' },
    FortiOS: { version: 1, interfaces: 'get system interface physical', route: 'get router info routing-table details ', peers: 'get system arp' },
    'PAN-OS': { version: 1, interfaces: 'show interface all', route: 'show routing route destination ', peers: 'show arp all' },
    Linux: { version: 1, interfaces: 'ip -brief link show', route: 'ip route get ', peers: 'ip neigh show' },
    macOS: { version: 1, interfaces: 'ifconfig -a', route: 'route -n get ', peers: 'arp -an' },
    Windows: { version: 1, interfaces: 'Get-NetAdapter', route: 'Find-NetRoute -RemoteIPAddress ', peers: 'Get-NetNeighbor' },
}

export function fieldPreview (name: string, check: string, address: string): string {
    if (!Object.prototype.hasOwnProperty.call(fieldPacks, name)) { return '' }
    const pack = fieldPacks[name]
    if (check === 'interfaces' || check === 'peers') { return pack[check] }
    if (check !== 'route' || isIP(address) !== 4) { return '' }
    return pack.route + address
}

export function summarizeLinks (text: string): string {
    const lines = text.slice(0, 65536).split(/\r?\n/)
    const states = lines.map(line => line.match(/\b(notconnect|disconnected|down|disabled|connected|up|lowerlayerdown)\b/i)?.[1]?.toLowerCase()).filter(Boolean)
    const up = states.filter(state => ['up', 'connected'].includes(state!)).length
    return states.length ? 'Lines reporting up or connected · ' + up + '   Other link states · ' + (states.length - up) +
        '\nInspect the original lines to distinguish administrative state from actual reachability.' : 'No recognizable link states. Review the original output.'
}

export function migrationStatus (row: any, expiry?: string, now = Date.now()): string {
    if (expiry && !Number.isFinite(Date.parse(expiry))) { return 'Review invalid exception expiry' }
    if (expiry && Date.parse(expiry) <= now) { return 'Exception expired' }
    if (expiry && Date.parse(expiry) < now + 7 * 86400000) { return 'Exception expires within 7 days' }
    if (row?.unsupported) { return 'Client did not report negotiation' }
    if (!Array.isArray(row?.hops) || !row.hops.length || row.hops.some(h => !h?.handshake || !Number.isFinite(Date.parse(h.handshake)) || h.externalProxy ||
        !['post-quantum', 'classical'].includes(h.exchangeState))) { return 'Incomplete route evidence' }
    if (row.hops.some(h => h.identityChanged || h.trust?.startsWith('changed identity'))) { return 'Host identity changed' }
    const certificates = row.hops.filter(h => h.certificateExpiry && h.certificateExpiry !== 'No expiry')
    if (certificates.some(h => !Number.isFinite(Date.parse(h.certificateExpiry)))) { return 'Review certificate validity' }
    if (certificates.some(h => Date.parse(h.certificateExpiry) <= now)) { return 'Host certificate expired' }
    if (certificates.some(h => Date.parse(h.certificateExpiry) <= now + 30 * 86400000)) { return 'Host certificate expires within 30 days' }
    if (row.hops.some(h => h.trust && !['verified pin', 'CA-validated', 'accepted and pinned'].includes(h.trust))) { return 'Review host identity' }
    if (row.hops.some(h => Date.parse(h.handshake) > now || now - Date.parse(h.handshake) > 30 * 86400000)) { return 'Stale handshake' }
    if (row.hops[0].exchangeState === 'classical') { return 'Classical destination' }
    if (row.hops.some(h => h.exchangeState === 'classical')) { return 'Classical jump host' }
    return 'Recent PQ exchange on every observed hop'
}

/** Bind measurements to the saved route without persisting usernames or proxy settings. */
export function fleetTarget (profile: any): string {
    const i = profile.inventory ?? {}
    const id = i.id || profile.id
    if (!id || !(i.tenant || i.site || i.source || i.vrf)) { return id }
    return 'asset-' + createHash('sha256').update(JSON.stringify([i.source, i.tenant, i.site, i.vrf, id])).digest('hex')
}

export function fleetRoute (profile: any): string {
    const o = profile.options ?? {}, i = profile.inventory ?? {}
    return createHash('sha256').update(JSON.stringify([i.source, i.tenant, i.site, i.vrf, i.bastion, i.environment, profile.environment, o.user, o.host, Number(o.port || 22),
        o.jumpHost || '', o.proxyCommand || '', o.socksProxyHost || '', o.socksProxyPort, o.httpProxyHost || '', o.httpProxyPort])).digest('hex')
}

/** One denominator entry per active saved SSH endpoint. Historical rows remain available for review. */
export function fleetCoverage (profiles: readonly any[], rows: readonly any[], exceptions: Record<string, { expiry: string }>, now = Date.now()) {
    const active = new Map<string, any>()
    for (const p of profiles) {
        const id = fleetTarget(p)
        if (id && p.type === 'ssh' && !p.inventory?.retired) { active.set(id, p) }
    }
    const latest = new Map<string, any>()
    for (const row of rows) {
        const previous = latest.get(row.id)
        if (!previous || !(Date.parse(row.observed) < Date.parse(previous.observed))) { latest.set(row.id, row) }
    }
    const missing: string[] = []
    const statuses = new Map<any, string>()
    let current = 0
    for (const row of rows) {
        const p = active.get(row.id)
        const observed = p?.inventory?.observed
        const host = p?.options?.host
        const status = !p || latest.get(row.id) !== row ? 'Historical record · outside fleet count' :
            !host || host !== row.hops?.[0]?.host || Number(row.port ?? 22) !== Number(p.options.port || 22) ? 'Endpoint changed · record again' :
            row.route !== fleetRoute(p) ? 'Route unverified · record again' :
            !Array.isArray(row.hops) || row.hops.some(h => !h?.trust || !h.fingerprint) ? 'Incomplete route evidence' :
            p.inventory && (!(Date.parse(observed) <= now) || now - Date.parse(observed) >= 7 * 86400000) ? 'Refresh stale inventory' :
            migrationStatus(row, exceptions?.[row.id]?.expiry, now)
        statuses.set(row, status)
        if (status.startsWith('Recent')) { current++ }
    }
    for (const [id, p] of active) { if (!latest.has(id)) { missing.push(p.name || id) } }
    return { current, total: active.size, statuses, missing }
}

export function offlineReport (text: string, options: { portable?: boolean } = {}): PathObservation[] {
    const limit = options.portable ? 4 * 1024 * 1024 : 262144
    if (Buffer.byteLength(text) > limit) { throw new Error('Offline report exceeds ' + (limit / 1024) + ' KiB') }
    const doc = JSON.parse(text)
    const wrapped = !Array.isArray(doc)
    if (wrapped) {
        if (doc?.version !== 1 || !doc.target) { throw new Error('Expected diagnostic report version 1') }
        validateDestination(doc.target.host, doc.target.port)
    }
    const rows = wrapped ? doc.observations : doc
    if (!Array.isArray(rows) || !rows.length || rows.length > (options.portable ? 256 : 128)) { throw new Error('Invalid number of path observations') }
    const importId = randomUUID()
    const result = rows.map((row): PathObservation => {
        if (!['Address resolution', 'Route', 'TCP', 'TLS'].includes(row?.test) ||
            !['observed', 'unresolved'].includes(row.status) || typeof row.output !== 'string' || row.output.length > 65536 ||
            typeof row.vantage !== 'string' || !/^[\w .:@-]{1,80}$/.test(row.vantage) || !row.vantage.trim() ||
            typeof row.time !== 'string' || !/^\d{4}-\d\d-\d\dT\d\d:\d\d(:\d\d(\.\d+)?)?(Z|[+-]\d\d:\d\d)$/.test(row.time) ||
            !Number.isFinite(Date.parse(row.time))) { throw new Error('Invalid offline observation. Include an ISO timestamp with time zone.') }
        const data: PathObservation = { importId, test: row.test, status: row.status, resource: 'workstation', time: new Date(row.time).toISOString(),
            output: row.output, vantage: 'Imported · ' + row.vantage.trim() }
        if (wrapped && row.destination === undefined && row.port === undefined) {
            data.destination = doc.target.host.toLowerCase()
            data.port = doc.target.port
        } else if (row.destination !== undefined || row.port !== undefined) {
            if (typeof row.destination !== 'string') { throw new Error('Include the destination and port together') }
            validateDestination(row.destination, row.port)
            data.destination = row.destination.toLowerCase()
            data.port = row.port
        }
        if (wrapped && (data.destination !== doc.target.host.toLowerCase() || data.port !== doc.target.port)) {
            throw new Error('Observation does not match the diagnostic report target')
        }
        for (const key of ['runId','attemptId','tenant','ticket'] as const) {
            if (row[key] === undefined) { continue }
            if (typeof row[key] !== 'string' || !/^[\w .:@/-]{1,100}$/.test(row[key]) || !row[key].trim()) {
                throw new Error('Invalid offline field · ' + key)
            }
            data[key] = row[key].trim()
        }
        if (row.attemptId && !row.runId) { throw new Error('An attempt must identify its run') }
        if (row.round !== undefined) {
            if (!Number.isInteger(row.round) || row.round < 1 || row.round > 3) { throw new Error('Invalid sample number') }
            data.round = row.round
        }
        if (row.elapsedMs !== undefined) {
            if (!Number.isFinite(row.elapsedMs) || row.elapsedMs < 0 || row.elapsedMs > 86400000) { throw new Error('Invalid elapsed time') }
            data.elapsedMs = row.elapsedMs
        }
        for (const key of ['peer','source','nextHop','resolver','sni','interface','vrf'] as const) {
            if (row[key] === undefined) { continue }
            const value = row[key]
            if (typeof value !== 'string' || !/^[\w .:@/-]{1,253}$/.test(value) || !value.trim() ||
                (['peer','source','nextHop'].includes(key) && !isIP(value))) { throw new Error('Invalid offline field · ' + key) }
            data[key] = value.trim()
        }
        return data
    })
    assertSameService(result)
    return result
}

export function assertSameService (rows: PathObservation[]): void {
    const endpoints = new Set(rows.filter(row => ['Address resolution', 'Route', 'TCP', 'TLS'].includes(row.test))
        .map(row => JSON.stringify([row.destination?.toLowerCase(), row.port])))
    if (endpoints.size > 1) { throw new Error('Only compare reports for the same destination and port. Include both fields when combining with a live check.') }
}

export function comparePaths (rows: PathObservation[]): string {
    assertSameService(rows)
    const latest = latestChecks(rows)
    const scopes = new Set(latest.map(r => JSON.stringify([r.ticket, r.tenant])))
    if (scopes.size > 1) { return 'Different tickets or tenants. Review each path separately.' }
    const tests = ['Address resolution', 'Route', 'TCP', 'TLS']
    const advice = ['Check resolver scope and split DNS.', 'Compare source, interface, VRF and next hop.', 'Review socket errors and the selected peer.', 'Check SNI, certificate identity and trust.']
    for (const [index, test] of tests.entries()) {
        const observations = latest.filter(row => row.test === test).map(row => {
            const answers = [...new Set(row.output.trim().split(/\s+/).filter(ip => isIP(ip)))].sort().join(', ')
            return { ...(index === 1 && row.status === 'observed' ? routeFacts(row.output) : {}), ...row,
                answers: index === 0 && row.status === 'observed' && answers || undefined }
        })
        if (observations.length < 2) { continue }
        const keys = [['answers','resolver'], ['peer','nextHop','interface','vrf','source'], ['peer','source'], ['sni','peer']]
        // A different IP in a multi-address answer is expected. Compare
        // statuses across peers, but route attributes for like peers only.
        const multiPeer = observations.some(a => observations.some(b => a.vantage === b.vantage && a.vrf === b.vrf && a.peer !== b.peer))
        for (const key of ['status', ...keys[index]]) {
            const known = observations.filter(r => r[key] && (key === 'status' || r.status === 'observed'))
            for (const first of known) {
                const other = known.find(r => r[key] !== first[key] && (!multiPeer || key === 'status' || r.peer === first.peer))
                if (!other) { continue }
                const values = [first, other].map(r => [r.vantage, r.vrf && 'VRF ' + r.vrf, key !== 'peer' && r.peer, String(r[key]).slice(0, 160)].filter(Boolean).join(' · '))
                return 'First observed difference · ' + test + ' / ' + key + '. ' + values.join(' vs ') + '. ' + advice[index]
            }
        }
    }
    return 'No difference established across comparable observations. Missing checks remain unknown.'
}
