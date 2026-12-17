import { createHash } from 'crypto'

interface PacketTimes {
    frames: number
    first: string|null
    last: string|null
}

export interface PacketInterface extends PacketTimes {
    name: string
    linkType: number
    clock: string
    truncated: number
}

export interface PacketFlow extends PacketTimes {
    interface: string
    protocol: string
    source: string
    destination: string
    sourcePort: number
    destinationPort: number
    vlan: string
    bytes: number
    reverseSeen: boolean
}

export interface PacketReview extends PacketTimes {
    format: 'PCAP'|'PCAPNG'
    linkType: number
    sha256: string
    interfaces: PacketInterface[]
    flows: PacketFlow[]
    warnings: string[]
    truncated: number
    unsupported: number
}

interface Clock {
    item: PacketInterface
    ticks: bigint
    offset: bigint
    snap: number
}

const limits = { frames: 250000, blocks: 300000, sections: 64, interfaces: 128, flows: 2048 }
const align = (length: number) => Math.ceil(length / 4) * 4
const times = (): PacketTimes => ({ frames: 0, first: null, last: null })
const timestamp = (ms: number) => Number.isSafeInteger(ms) && ms >= 0 && ms < 253402300800000 ? new Date(ms).toISOString() : null

function track (stats: PacketTimes, recorded: string|null) {
    stats.frames++
    if (!recorded) { return }
    if (!stats.first || stats.first > recorded) { stats.first = recorded }
    if (!stats.last || stats.last < recorded) { stats.last = recorded }
}

function ip (frame: Buffer, offset: number, version: number): string {
    if (version === 4) { return frame.subarray(offset, offset + 4).join('.') }
    const words = Array.from({ length: 8 }, (_, i) => frame.readUInt16BE(offset + 2*i).toString(16))
    let best = -1, count = 1
    for (let i = 0; i < words.length; i++) {
        if (words[i] !== '0') { continue }
        let end = i + 1
        while (words[end] === '0') { end++ }
        if (end - i > count) { best = i; count = end - i }
        i = end - 1
    }
    return best === -1 ? words.join(':') : words.slice(0,best).join(':') + '::' + words.slice(best + count).join(':')
}

/** Header fields only. No payload extraction, protocol guessing or fragment reassembly. */
function endpoints (frame: Buffer, link: number) {
    let start: number, ether: number
    if (link === 1 && frame.length >= 14) { start = 14; ether = frame.readUInt16BE(12) }
    else if (link === 113 && frame.length >= 16) { start = 16; ether = frame.readUInt16BE(14) }
    else if (link === 276 && frame.length >= 20) { start = 20; ether = frame.readUInt16BE(0) }
    else if ([101,228,229].includes(link) && frame.length) {
        start = 0
        ether = link === 228 || (link === 101 && frame[0] >> 4 === 4) ? 0x0800 : 0x86dd
    } else { return null }
    const vlans: number[] = []
    while (ether === 0x8100 || ether === 0x88a8) {
        if (vlans.length >= 2 || start + 4 > frame.length) { return null }
        vlans.push(frame.readUInt16BE(start) & 0xfff)
        ether = frame.readUInt16BE(start + 2)
        start += 4
    }
    const version = frame[start] >> 4
    let transport: number, src: number, dst: number, protocol: number, end: number
    if (ether === 0x0800 && version === 4 && frame.length >= start + 20) {
        const header = (frame[start] & 15) * 4
        if (header < 20 || (frame.readUInt16BE(start + 6) & 0x3fff)) { return null }
        src = start + 12
        dst = start + 16
        protocol = frame[start + 9]
        transport = start + header
        end = start + frame.readUInt16BE(start + 2)
    } else if (ether === 0x86dd && version === 6 && frame.length >= start + 40) {
        src = start + 8
        dst = start + 24
        protocol = frame[start + 6]
        transport = start + 40
        end = transport + frame.readUInt16BE(start + 4)
        for (let i = 0; [0,43,60].includes(protocol); i++) {
            if (i >= 6 || transport + 2 > Math.min(frame.length, end)) { return null }
            protocol = frame[transport]
            transport += (frame[transport + 1] + 1) * 8
        }
    } else { return null }
    if ((protocol !== 6 && protocol !== 17) || transport + (protocol === 6 ? 20 : 8) > Math.min(frame.length,end)) { return null }
    const length = protocol === 6 ? (frame[transport + 12] >> 4) * 4 : frame.readUInt16BE(transport + 4)
    if (length < (protocol === 6 ? 20 : 8) || transport + length > end) { return null }
    return { source: ip(frame,src,version), destination: ip(frame,dst,version),
        sourcePort: frame.readUInt16BE(transport), destinationPort: frame.readUInt16BE(transport + 2),
        protocol: protocol === 6 ? 'TCP' : 'UDP', vlan: vlans.join('/') }
}

/** Offline summary. One directional tuple per interface and VLAN. Reverse evidence
 * describes another observed tuple only, never a verdict on delivery or policy. */
export function reviewPackets (data: Buffer): PacketReview {
    if (data.length < 24 || data.length > 64 * 1024 * 1024) { throw new Error('Expected a PCAP or PCAPNG file up to 64 MiB') }
    const magic = data.subarray(0,4).toString('hex')
    const ng = magic === '0a0d0d0a'
    const review: PacketReview = {
        ...times(), format: ng ? 'PCAPNG' : 'PCAP', linkType: -1, sha256: createHash('sha256').update(data).digest('hex'),
        interfaces: [], flows: [], warnings: [], truncated: 0, unsupported: 0,
    }
    const warnings = new Set<string>()
    const flows = new Map<string, PacketFlow>()
    function record (clock: Clock, frame: Buffer, original: number, recorded: string|null) {
        const item = clock.item
        if (review.frames >= limits.frames) { throw new Error('Capture exceeds 250,000 frames') }
        if (frame.length > original || (clock.snap && frame.length > clock.snap)) { throw new Error('Invalid captured length') }
        if (!recorded) { warnings.add('Some frames have missing or unsupported timestamps. Their timing is unknown.') }
        if (item.last && recorded && recorded < item.last) { warnings.add('Out-of-order timestamps detected. Ranges use the earliest and latest observed times.') }
        track(review, recorded)
        track(item, recorded)
        if (frame.length < original) { item.truncated++; review.truncated++ }
        const headers = endpoints(frame, item.linkType)
        if (!headers) { review.unsupported++; return }
        const { source, destination, sourcePort, destinationPort, protocol, vlan } = headers
        const key = (reverse: boolean) => JSON.stringify([item.name, vlan, protocol,
            ...(reverse ? [destination, destinationPort, source, sourcePort] : [source, sourcePort, destination, destinationPort])])
        const id = key(false)
        let flow = flows.get(id)
        if (!flow) {
            if (flows.size >= limits.flows) { warnings.add('Only the first 2,048 distinct directional flows are summarized.'); return }
            const reverse = flows.get(key(true))
            flow = { ...times(), ...headers, interface: item.name, bytes: 0, reverseSeen: !!reverse }
            if (reverse) { reverse.reverseSeen = true }
            flows.set(id, flow)
        }
        flow.bytes += frame.length
        track(flow, recorded)
    }

    let little = magic === 'd4c3b2a1' || magic === '4d3cb2a1'
    const u16 = (at: number) => little ? data.readUInt16LE(at) : data.readUInt16BE(at)
    const u32 = (at: number) => little ? data.readUInt32LE(at) : data.readUInt32BE(at)
    const signed64 = (at: number) => little ? data.readBigInt64LE(at) : data.readBigInt64BE(at)
    if (!ng) {
        if (!little && !['a1b2c3d4','a1b23c4d'].includes(magic)) { throw new Error('Expected classic PCAP or PCAPNG') }
        if (u16(4) !== 2 || u16(6) !== 4 || !u32(16)) { throw new Error('Unsupported PCAP header') }
        const divisor = magic === '4d3cb2a1' || magic === 'a1b23c4d' ? 1e9 : 1e6
        const item = { ...times(), truncated: 0, linkType: u32(20) & 0xffff, clock: 'PCAP · ' + divisor + ' ticks/s', name: 'Interface 0' }
        review.interfaces.push(item)
        const clock = { item, snap: u32(16), ticks: BigInt(divisor), offset: BigInt(0) }
        for (let p = 24; p < data.length;) {
            if (p + 16 > data.length) { throw new Error('Truncated packet header') }
            const length = u32(p + 8)
            if (p + 16 + length > data.length || u32(p + 4) >= divisor) { throw new Error('Invalid packet length or timestamp') }
            const ms = u32(p) * 1000 + Math.floor(u32(p + 4) * 1000 / divisor)
            record(clock, data.subarray(p + 16, p + 16 + length), u32(p + 12), timestamp(ms))
            p += 16 + length
        }
    } else {
        // PCAPNG section, interface, timestamp and packet layouts follow
        // https://www.ietf.org/archive/id/draft-ietf-opsawg-pcapng-05.html
        let section = 0, blocks = 0, endSection: number|null = null
        let clocks: Clock[] = []
        const sectionType = 0x0a0d0d0a
        for (let p = 0; p < data.length;) {
            if (++blocks > limits.blocks || p + 12 > data.length) { throw new Error('Too many or truncated PCAPNG blocks') }
            const kind = u32(p)
            if (kind === sectionType) {
                const bom = data.readUInt32BE(p + 8)
                if (![0x1a2b3c4d, 0x4d3c2b1a].includes(bom)) { throw new Error('Invalid PCAPNG byte order') }
                little = bom === 0x4d3c2b1a
            }
            const length = u32(p + 4), end = p + length - 4
            if (length < 12 || length % 4 || p + length > data.length || u32(end) !== length) {
                throw new Error('Invalid or truncated PCAPNG block')
            }
            if (kind === sectionType) {
                if (length < 28 || ++section > limits.sections || u16(p + 12) !== 1 || ![0,2].includes(u16(p + 14))) {
                    throw new Error('Invalid or unsupported PCAPNG section')
                }
                if (endSection !== null && endSection !== p) { throw new Error('Inconsistent PCAPNG section boundary') }
                const size = Number(signed64(p + 16))
                if (size < -1 || size > data.length - p - length) { throw new Error('Invalid PCAPNG section length') }
                endSection = size === -1 ? null : p + length + size
                clocks = []
            } else if (kind === 1) {
                if (length < 20 || review.interfaces.length >= limits.interfaces) { throw new Error('Invalid or excessive PCAPNG interfaces') }
                let resolution = 6, offset = BigInt(0), label = ''
                const used = new Set<number>()
                for (let i = p + 16; i < end;) {
                    if (i + 4 > end) { throw new Error('Truncated interface option') }
                    const type = u16(i), n = u16(i + 2)
                    i += 4
                    if (i + align(n) > end || (!type && n) || used.has(type)) { throw new Error('Invalid interface option') }
                    if (!type) { break }
                    if ([2,9,14].includes(type)) { used.add(type) }
                    if (type === 2) { label = data.toString('utf8', i, i + Math.min(n, 80)).replace(/[^\w. /:-]/g, '').trim() }
                    if (type === 9) {
                        if (n !== 1) { throw new Error('Invalid timestamp resolution') }
                        resolution = data[i]
                    }
                    if (type === 14) {
                        if (n !== 8) { throw new Error('Invalid timestamp offset') }
                        offset = signed64(i)
                    }
                    i += align(n)
                }
                const ticks = BigInt(resolution & 128 ? 2 : 10) ** BigInt(resolution & 127)
                const id = 'S' + section + '/I' + clocks.length
                const item = { ...times(), truncated: 0, linkType: u16(p + 8), name: id + (label ? ' · ' + label : ''),
                    clock: id + ' · ' + ticks + ' ticks/s · ' + offset + ' s offset' }
                clocks.push({ item, snap: u32(p + 12), ticks, offset })
                review.interfaces.push(item)
            } else if (kind === 6 || kind === 2 || kind === 3) {
                const simple = kind === 3
                if (length < (simple ? 16 : 32)) { throw new Error('Truncated PCAPNG packet header') }
                const clock = clocks[simple ? 0 : kind === 6 ? u32(p + 8) : u16(p + 8)]
                if (!clock) { throw new Error('Unknown PCAPNG interface') }
                const original = u32(p + (simple ? 8 : 24)), begin = p + (simple ? 12 : 28)
                const n = simple ? Math.min(original, clock.snap || original) : u32(p + 20)
                if (begin + align(n) > end || (simple && begin + align(n) !== end)) { throw new Error('Invalid PCAPNG frame size') }
                let recorded: string|null = null
                if (!simple) {
                    const ticks = BigInt(u32(p + 12)) * BigInt(4294967296) + BigInt(u32(p + 16))
                    recorded = timestamp(Number(ticks * BigInt(1000) / clock.ticks + clock.offset * BigInt(1000)))
                }
                record(clock, data.subarray(begin, begin + n), original, recorded)
            } else {
                warnings.add('Non-packet blocks were skipped. Supplemental metadata was not imported.')
            }
            p += length
        }
        if (endSection !== null && endSection !== data.length) { throw new Error('Incomplete PCAPNG section') }
        if (!review.interfaces.length) { throw new Error('No PCAPNG interface description') }
    }
    review.linkType = new Set(review.interfaces.map(i => i.linkType)).size === 1 ? review.interfaces[0].linkType : -1
    if (review.interfaces.length > 1) {
        warnings.add('Interface clocks have not been synchronized. Compare times within each interface only.')
        review.first = review.last = null
    }
    if (review.truncated) { warnings.add('Some original frames were truncated during capture.') }
    if (review.unsupported) { warnings.add('Non-TCP/UDP, unsupported or incomplete headers are excluded from flow counts.') }
    review.flows = [...flows.values()]
    if (review.flows.some(f => !f.reverseSeen)) { warnings.add('Some reverse directions were not observed on this interface. Delivery remains unknown.') }
    review.warnings = [...warnings]
    return review
}
