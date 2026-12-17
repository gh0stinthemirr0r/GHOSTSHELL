import { createHash } from 'crypto'
import { isIP } from 'net'
import { parseCsv } from '../importers/sessionImporters'

export const categories = ['firewall','nat','return','vpn','dns','authentication','endpoint','interface','routing','neighbor','service'] as const
type Kind = typeof categories[number]
export type Event = {
    kind: Kind, time: string, utc: string, index: number, tenant: string, vrf: string, device: string,
    epoch: number, skew: number, hash: string, raw: Record<string,string>
}
export interface ObservationSet { rows: Event[], issues: string[], digest: string, source: string }
const unique = (rows: string[]) => [...new Set(rows)]
const hash = (text: string) => createHash('sha256').update(text).digest('hex')
function instant (value: string): number {
    if (!/^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d{1,3})?(?:Z|[+-]\d\d:\d\d)$/.test(value)) { throw Error('Use an ISO time with a zone') }
    const t = Date.parse(value)
    const [year, month, day] = value.slice(0,10).split('-').map(Number)
    if (!Number.isFinite(t) || Number(value.slice(11,13)) >= 24 || day > new Date(Date.UTC(year,month,0)).getUTCDate()) { throw Error('Invalid date') }
    return t
}
function natural (v: string, max = Number.MAX_SAFE_INTEGER) {
    if (!/^\d+$/.test(v) || !Number.isSafeInteger(Number(v)) || Number(v) > max) { throw Error('Expected a non-negative counter within range') }
    return Number(v)
}
function scope (e: Event) { return [e.tenant,e.vrf] }
function key (parts: string[]) { return JSON.stringify(parts) }
const flowKinds = ['firewall','nat','return']
const keys = ['version','kind','time','tenant','vrf','device','uncertaintyMs','source','sourcePort','destination','port','protocol','session','zoneIn','zoneOut','action','rule',
    'translatedSource','translatedSourcePort','translatedDestination','translatedPort','user','end','name','state','interface','crc','drops','discards','uptime','routes','peer','remotePort','detail','latencyMs','lossPercent','family','vlan']
export const eventFields = keys.join(', ')

function parseRow (input: unknown, index: number): Event {
    if (!input || typeof input !== 'object' || Array.isArray(input)) { throw Error('Expected a record') }
    const raw: Record<string,string> = Object.create(null)
    for (const [field,value] of Object.entries(input)) {
        if (!keys.includes(field)) { throw Error('Unsupported field ' + field.slice(0,60)) }
        if (value === '' || value == null) { continue }
        if (!['string','number'].includes(typeof value) || /[\x00-\x1f\x7f-\x9f\u202a-\u202e\u2066-\u2069]/.test(String(value)) || String(value).length > 512) { throw Error('Invalid field ' + field) }
        raw[field] = String(value).trim()
    }
    const { kind,time,tenant,vrf,device } = raw
    if (raw.version !== '1' || !categories.includes(kind as Kind) || !tenant || !vrf || !device) { throw Error('Provide version 1, kind, tenant, VRF and device') }
    const epoch = instant(time)
    const skew = natural(raw.uncertaintyMs || '0', 86400000)
    const requireFields = (...fields: string[]) => {
        for (const field of fields) { if (!raw[field]) { throw Error('Missing ' + field) } }
    }
    if (flowKinds.includes(kind)) {
        requireFields('protocol','source','sourcePort','destination','port')
        raw.protocol = raw.protocol.toLowerCase()
        if (!['tcp','udp'].includes(raw.protocol)) { throw Error('Expected TCP or UDP') }
        if (kind === 'nat' && !['translatedSource','translatedSourcePort','translatedDestination','translatedPort'].some(f => raw[f])) {
            throw Error('Missing translation')
        }
    }
    if (kind === 'vpn') {
        requireFields('user','source','end')
        if (instant(raw.end) <= epoch) { throw Error('Invalid lease interval') }
    }
    if (kind === 'interface') { requireFields('interface') }
    if (kind === 'service' && !raw.name && !raw.destination) { throw Error('Missing service name or destination') }
    if (['service','interface','routing'].includes(kind) && !['state',...(kind === 'interface' ? ['crc','drops','discards'] :
        kind === 'service' ? ['latencyMs','lossPercent'] : ['routes'])].some(k => raw[k])) { throw Error('Missing measurement') }
    if (kind === 'neighbor') { requireFields('interface','peer','remotePort','protocol') }
    if (kind === 'routing') { requireFields('peer','protocol') }
    for (const field of ['source','destination','translatedSource','translatedDestination']) {
        if (!raw[field]) { continue }
        const family = isIP(raw[field])
        if (!family || raw[field].includes('%')) { throw Error('Invalid IP in ' + field) }
        if (family === 6) { raw[field] = new URL('http://[' + raw[field] + ']/').hostname.slice(1,-1) }
    }
    for (const field of ['port','sourcePort','translatedPort','translatedSourcePort']) {
        if (raw[field]) {
            const n = natural(raw[field],65535)
            if (!n) { throw Error('Invalid port') }
            raw[field] = String(n)
        }
    }
    for (const field of ['crc','drops','discards','uptime','routes']) { if (raw[field]) { natural(raw[field]) } }
    for (const field of ['latencyMs','lossPercent']) {
        if (raw[field] && (!/^\d+(?:\.\d+)?$/.test(raw[field]) || Number(raw[field]) > (field === 'lossPercent' ? 100 : 86400000))) { throw Error('Invalid ' + field) }
    }
    return {kind:kind as Kind, time, epoch, skew, tenant, vrf, device, index, utc:new Date(epoch).toISOString(), hash:hash(JSON.stringify(input)), raw}
}

/** Decode evidence, never shell input. Unsupported records stay visible with their source index. */
export function parseObservations (text: string): ObservationSet {
    if (Buffer.byteLength(text) > 2 * 1024 * 1024) { throw Error('Select an evidence file up to 2 MiB') }
    const source = text.trim()
    let inputs: unknown[]
    if (source.startsWith('[') || source.startsWith('{')) {
        const json = JSON.parse(source)
        inputs = Array.isArray(json) ? json : [json]
    } else {
        const [header,...rows] = parseCsv(source,true)
        if (!header || header.some(h => !keys.includes(h)) || new Set(header).size !== header.length) { throw Error('Use unique version 1 CSV field names') }
        inputs = rows.map(row => row.length === header.length ? Object.fromEntries(header.map((h,i) => [h,row[i]])) : null)
    }
    if (!inputs.length || inputs.length > 2000) { throw Error('Use 1–2,000 evidence records') }
    const rows: Event[] = [], issues: string[] = []
    inputs.forEach((input,i) => {
        try { rows.push(parseRow(input,i+1)) } catch (e) { issues.push('Record ' + (i+1) + ' · ' + e.message) }
    })
    return { rows: rows.sort((a,b) => a.epoch - b.epoch || a.index - b.index), issues, digest:hash(text), source:text }
}

function tuple (event: Event, translated = false, reverse = false): string[] {
    const r = event.raw
    const a = [translated && r.translatedSource || r.source, translated && r.translatedSourcePort || r.sourcePort]
    const b = [translated && r.translatedDestination || r.destination, translated && r.translatedPort || r.port]
    return [r.protocol,...(reverse ? [...b,...a] : [...a,...b])]
}
function tupleText ([proto,a,p,b,q]: string[]): string {
    return proto.toUpperCase() + '  [' + a + ']:' + p + ' → [' + b + ']:' + q
}

export function flowReview (rows: Event[], anchor: Event, seconds: number) {
    if (!flowKinds.includes(anchor.kind) || anchor.kind === 'return' || !Number.isInteger(seconds) || seconds < 1 || seconds > 3600) { throw Error('Select an outbound record and a 1–3600 second window') }
    const same = rows.filter(r => key(scope(r)) === key(scope(anchor)) && flowKinds.includes(r.kind) &&
        Math.abs(r.epoch-anchor.epoch) <= seconds*1000 + r.skew + anchor.skew &&
        (!anchor.raw.session || !r.raw.session || anchor.raw.session === r.raw.session))
    const matches = same.filter(r => key(tuple(r)) === key(tuple(anchor)) && r.kind !== 'return')
    const translations = matches.filter(r => r.kind === 'nat')
    const identities = unique(matches.map(r => r.raw.session).filter(Boolean))
    const ambiguous = translations.length > 1 || identities.length > 1 ||
        matches.some(r => r !== anchor && Math.abs(r.epoch-anchor.epoch)+r.skew+anchor.skew > seconds*1000) ||
        translations.some(r => r !== anchor && r.epoch+r.skew < anchor.epoch-anchor.skew) ||
        matches.filter(r => r.kind === 'firewall').length > 1 && identities.length !== 1
    const translated = !ambiguous && translations.length === 1 ? translations[0] : undefined
    const reverses = same.filter(r => r.kind === 'return' && key(tuple(r)) === key(tuple(translated || anchor, true, true)) &&
        r.epoch + r.skew >= Math.max(anchor.epoch - anchor.skew, translated ? translated.epoch - translated.skew : -Infinity) && (!identities.length || !r.raw.session || identities.includes(r.raw.session)))
    const possible = reverses.some(r => r.epoch-r.skew < Math.max(anchor.epoch+anchor.skew,translated ? translated.epoch+translated.skew : -Infinity) || r.epoch-anchor.epoch+r.skew+anchor.skew > seconds*1000)
    const reference = (e: Event) => '#' + e.index + ' ' + e.device + ' · ' + e.utc
    return {
        original: tupleText(tuple(anchor)), translated: translated ? tupleText(tuple(translated,true)) : ambiguous ? 'Ambiguous' : 'No matching translation',
        policy: matches.filter(r => r.kind === 'firewall').map(r => [reference(r), r.raw.zoneIn || '?', '→', r.raw.zoneOut || '?', r.raw.rule || 'rule unknown', r.raw.action || 'action unknown'].join(' ')),
        reply: ambiguous || reverses.length > 1 || possible ? 'Ambiguous · check time and session' : reverses.length ? 'Matching return record · ' + reference(reverses[0]) : 'No matching return evidence',
        refs: [...matches,...reverses].map(r => r.index),
    }
}

export function timeline (rows: Event[]) {
    const leases = rows.filter(r => r.kind === 'vpn').map(r => ({ ...r, end: instant(r.raw.end) }))
    return rows.map(e => {
        const ip = e.raw.source
        const candidates = !ip || e.kind === 'vpn' ? [] : leases.filter(v => v.raw.source === ip && v.tenant === e.tenant && v.vrf === e.vrf &&
            v.epoch-v.skew <= e.epoch+e.skew && v.end+v.skew > e.epoch-e.skew)
        const [lease] = candidates
        const certain = candidates.length === 1 && lease.epoch+lease.skew <= e.epoch-e.skew &&
            lease.end-lease.skew > e.epoch+e.skew && (!e.raw.user || e.raw.user === lease.raw.user)
        return { ...e, attribution: certain ? lease.raw.user + ' · VPN record #' + lease.index :
            candidates.length ? 'Ambiguous identity' : 'No matching lease' }
    })
}

export function trends (rows: Event[]) {
    const prior = new Map<string,Event>()
    const result: { label:string, samples:string, interval:string, summary:string }[] = []
    for (const r of rows) {
        const x = r.raw
        if (!['interface','routing','service'].includes(r.kind)) { continue }
        const id = [...scope(r),r.device,r.kind,x.protocol || '',x.interface || '',x.peer || '',x.name || '',x.destination || '',x.port || '',x.family || '']
        const prev = prior.get(key(id))
        prior.set(key(id), r)
        const seconds = prev ? (r.epoch-prev.epoch)/1000 : 0
        const changes: string[] = []
        const fields = r.kind === 'interface' ? ['crc','drops','discards'] : r.kind === 'routing' ? ['routes'] : ['latencyMs','lossPercent']
        const counters = r.kind === 'interface'
        if (!prev) { changes.push('Baseline · one sample') }
        else if (seconds*1000 <= prev.skew + r.skew) { changes.push('Unknown interval · overlapping clocks') }
        else if ((x.uptime && prev.raw.uptime && Number(x.uptime) < Number(prev.raw.uptime)) ||
            counters && fields.some(f => Number(x[f]) < Number(prev.raw[f]))) { changes.push('Unknown · reset, reboot or counter wrap') }
        else {
            for (const field of fields) {
                const delta = Number(x[field]) - Number(prev.raw[field])
                changes.push(field + ' ' + (Number.isFinite(delta) ? (delta > 0 ? '+' : '') + Number(delta.toFixed(3)) +
                    (counters ? ' (' + (delta/seconds).toFixed(3) + '/s)' : '') : 'unknown'))
            }
        }
        if (x.state) { changes.push((prev?.raw.state ? prev.raw.state + ' → ' : '') + x.state) }
        result.push({label: id.filter(Boolean).join(' · '), samples: (prev ? '#' + prev.index + ' → ' : '') + '#' + r.index,
            interval: seconds > 0 ? seconds + ' s' : '—', summary:changes.join(' · ')})
    }
    return result
}

export function topology (rows: Event[]) {
    const edges = new Map<string,Event>()
    for (const row of rows.filter(r => r.kind === 'neighbor')) {
        const r = row.raw
        const sides = [key([row.device,r.interface]), key([r.peer,r.remotePort])].sort()
        edges.set(key([...scope(row), ...sides]), row)
    }
    return [...edges.values()].map(row => ({
        left:row.device + ' · ' + row.raw.interface, right:row.raw.peer + ' · ' + row.raw.remotePort,
        via:row.raw.protocol + ' · ' + row.tenant + ' / ' + row.vrf, time:row.utc, index:row.index,
    }))
}

export const exampleRows = (() => {
    const base = {version:1, tenant:'lab',vrf:'blue',device:'edge',time:'2026-12-16T12:00:00Z'}
    const connection = {...base,protocol:'tcp',source:'192.0.2.12',sourcePort:51010,destination:'198.51.100.9',port:443,session:'lab-1'}
    return JSON.stringify([
        {...base,kind:'vpn',device:'vpn',source:connection.source,user:'operator-1',end:'2026-12-16T13:00:00Z'},
        {...connection,kind:'firewall',zoneIn:'VPN',zoneOut:'services',action:'allow',rule:'web'},
        {...connection,kind:'nat',translatedSource:'203.0.113.8',translatedSourcePort:51234},
        {...base,kind:'interface',interface:'eth0',crc:920,drops:0,discards:0,state:'up'},
        {...base,kind:'neighbor',interface:'eth0',protocol:'LLDP',peer:'switch',remotePort:'Gi1/0/1'},
        {...base,kind:'routing',peer:'192.0.2.1',protocol:'BGP',routes:140,state:'established'},
        {...base,kind:'interface',interface:'eth0',crc:922,drops:0,discards:5,state:'up',time:'2026-12-16T12:01:00Z'},
        {...base,kind:'routing',peer:'192.0.2.1',protocol:'BGP',routes:138,state:'established',time:'2026-12-16T12:01:00Z'},
    ],null,2)
})()

export function packetLinks (rows: Event[], anchor: Event, seconds: number, packets: import('./packetReview').PacketFlow[]) {
    const flow = flowReview(rows,anchor,seconds)
    const nat = rows.find(r => r.kind === 'nat' && flow.refs.includes(r.index))
    const endpoints = [tuple(anchor),tuple(anchor,false,true)]
    if (nat && flow.translated !== 'Ambiguous') { endpoints.push(tuple(nat,true),tuple(nat,true,true)) }
    const accepted = new Set(endpoints.map(key))
    return packets.filter(p => {
        if (!accepted.has(key([p.protocol.toLowerCase(),p.source,String(p.sourcePort),p.destination,String(p.destinationPort)]))) { return false }
        if (!p.first || !p.last) { return false }
        return Date.parse(p.first) <= anchor.epoch+seconds*1000+anchor.skew && Date.parse(p.last) >= anchor.epoch-anchor.skew
    })
}
