import { createHash } from 'crypto'
import type { ChangeEntry } from './changeRun'

/** A shareable receipt deliberately omits commands, raw output and free-form errors, which can contain secrets. */
export function caseReceipt (ticket: string, entries: ChangeEntry[], snapshot?: { device: string, time: string, raw: string }, attachments: { sha256: string, frames: number, first: string|null, last: string|null }[] = []) {
    return {
        format: 'ghostshell-case-v1', ticket, created: new Date().toISOString(),
        snapshots: snapshot ? [{ device: snapshot.device, time: snapshot.time, sha256: createHash('sha256').update(snapshot.raw).digest('hex') }] : [],
        attachments: attachments.map(({ sha256, frames, first, last }) => ({ sha256, frames, first, last })),
        steps: entries.map(e => ({
            device: e.device, deviceId: e.deviceId, time: e.time, phase: e.phase, state: e.state,
            sha256: createHash('sha256').update(JSON.stringify([e.command, e.output])).digest('hex'),
        })),
    }
}

export function configurationDiff (before: string, after: string): string[] {
    const groups = (text: string) => {
        const result = new Map<string, string[]>()
        let section = 'Global'
        for (const line of text.replace(/\r/g, '').split('\n')) {
            if (!line.trim() || line.trim() === '!') { continue }
            if (/^(?:interface |ip access-list |ipv6 access-list |router |route-map |policy-map |class-map )/.test(line)) {
                section = line
            } else if (/^\S/.test(line)) { section = 'Global' }
            const lines = result.get(section) ?? []
            lines.push(line)
            result.set(section, lines)
        }
        return result
    }
    const old = groups(before)
    const current = groups(after)
    return [...new Set([...old.keys(), ...current.keys()])].filter(key => JSON.stringify(old.get(key)) !== JSON.stringify(current.get(key)))
        .map(key => [key, ...(old.get(key) ?? []).map(l => '- ' + l), ...(current.get(key) ?? []).map(l => '+ ' + l)].join('\n'))
}

/** Classic libpcap metadata. Packet bytes are retained separately in the original artifact. */
export function describePcap (data: Buffer): { frames: number, linkType: number, first: string|null, last: string|null, sha256: string } {
    const magic = data.subarray(0, 4).toString('hex')
    if (data.length < 24 || !['d4c3b2a1','a1b2c3d4','4d3cb2a1','a1b23c4d'].includes(magic)) { throw new Error('Expected a classic PCAP file') }
    const le = magic === 'd4c3b2a1' || magic === '4d3cb2a1'
    const nano = magic === '4d3cb2a1' || magic === 'a1b23c4d'
    const n = (offset: number) => le ? data.readUInt32LE(offset) : data.readUInt32BE(offset)
    const version = le ? data.readUInt16LE(4) : data.readUInt16BE(4)
    if (version !== 2) { throw new Error('Unsupported PCAP version') }
    let offset = 24, frames = 0, first: string|null = null, last: string|null = null
    while (offset < data.length) {
        if (offset + 16 > data.length) { throw new Error('Truncated packet header') }
        const length = n(offset + 8)
        if (length > n(offset + 12) || length > n(16) || length > data.length - offset - 16) { throw new Error('Invalid captured length') }
        const fraction = n(offset + 4)
        if (fraction >= (nano ? 1e9 : 1e6)) { throw new Error('Invalid packet timestamp') }
        const time = new Date(n(offset) * 1000 + Math.floor(fraction / (nano ? 1e6 : 1000))).toISOString()
        if (!first) { first = time }
        last = time
        frames++
        offset += 16 + length
    }
    return { frames, linkType: n(20), first, last, sha256: createHash('sha256').update(data).digest('hex') }
}
