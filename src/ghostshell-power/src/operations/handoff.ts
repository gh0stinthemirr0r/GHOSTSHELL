import { createHash, createHmac, randomBytes } from 'crypto'
import type { IncidentCase } from './incidentStore'

export interface HandoffSelection {
    impact?: string
    facts?: string
    unresolved?: string
    nextAction?: string
    owner?: string
    includePaths?: boolean
    includeChanges?: boolean
    includeAttachments?: boolean
    includeSnapshots?: boolean
}

export function createHandoffSalt (): string {
    return randomBytes(32).toString('hex')
}

/** The digest must come from a verified receipt. Matching bytes alone never authenticate the signer. */
export function verifyAttachment (bytes: Uint8Array, expectedSha256: string): boolean {
    return bytes instanceof Uint8Array && typeof expectedSha256 === 'string' &&
        /^[a-f0-9]{64}$/i.test(expectedSha256) &&
        createHash('sha256').update(bytes).digest('hex') === expectedSha256.toLowerCase()
}

const privateText = /\b(?:password|passphrase|passcode|secret|passwd|authorization|auth[-_ ]?token|token|cookie|private[-_ ]?key|api[-_ ]?key|access[-_ ]?key|community|pre[-_ ]?shared[-_ ]?key|psk|bearer|ssh-[a-z0-9-]+|pin|otp)\b|-----BEGIN|[\w.-]+:\/\/|[a-z0-9+/_=-]{28,}|[\w.-]+@[\w.-]+|[=:]/i
const unsafeControls = /[\x00-\x1f\x7f-\x9f\u200b-\u200f\u202a-\u202e\u2066-\u2069\ufeff]/
const routable = /\b(?:(?:\d{1,3}\.){3}\d{1,3}|(?:[a-z0-9-]+\.)+[a-z]{2,63})\b/gi
const omit = '[withheld for review]'

function when (time: string): string {
    const date = new Date(time)
    return Number.isFinite(date.getTime()) ? date.toISOString() : 'Time unknown'
}

function code (value: string, allowed: string[]): string {
    return allowed.includes(value) ? value : 'unknown'
}

/** A positive selection builds a human-readable preview. No automatic copy from notes,
 * raw evidence, draft commands or device errors. Free text is always a reviewer decision. */
export function handoffPreview (data: IncidentCase, salt: string, selection: HandoffSelection = {}): string {
    if (typeof salt !== 'string' || !/^[a-f0-9]{64}$/.test(salt)) { throw new Error('Missing case alias key.') }
    const alias = (kind: string, identity: string) => {
        const key = Buffer.from(salt, 'hex')
        try {
            const label = createHmac('sha256', key).update(JSON.stringify([data.ticket, kind, identity])).digest('hex').slice(0, 12)
            return kind + '-' + label
        } finally { key.fill(0) }
    }
    const known = new Map<string, string>()
    const bind = (name: string|undefined, pseudonym: string) => {
        if (!name || !name.trim() || name.length > 512) { return }
        const key = name.trim().toLowerCase()
        known.set(key, !known.has(key) || known.get(key) === pseudonym ? pseudonym : '[ambiguous asset]')
    }
    const device = (resource: string|undefined, name: string) => alias('Asset', resource || name)
    const ticket = alias('Case', data.ticket)
    bind(data.ticket, ticket)
    bind(data.owner, alias('Owner', data.owner))
    for (const row of [...data.entries, ...data.snapshots, ...data.attachments]) {
        const tag = device(row.resource, row.device)
        bind(row.device, tag)
        if ('deviceId' in row) { bind(row.deviceId, tag) }
    }
    for (const row of data.path) {
        bind(row.vantage, device(row.resource, row.vantage))
        bind(row.tenant, alias('Tenant', row.tenant || ''))
        bind(row.vrf, alias('VRF', row.vrf || ''))
        for (const value of [row.destination, row.sni, row.peer, row.source, row.nextHop, row.resolver]) {
            if (value) { bind(value, alias('Endpoint', value.toLowerCase())) }
        }
    }
    const privateValues = [data.notes, ...data.entries.flatMap(e => [e.command, e.output]), ...data.snapshots.flatMap(s => [s.raw, s.command]),
        ...data.path.map(p => p.output), ...(data.analyses || []).map(a => a.text)].filter(v => v && v.length <= 512)
    const narrative = (value: string) => {
        const line = value.normalize('NFKC').trim()
        if (line.length > 512) { throw new Error('Limit each handoff field to 512 characters.') }
        if (!line || privateText.test(line) || unsafeControls.test(line) ||
            privateValues.some(v => line.toLowerCase().includes(v.toLowerCase()))) { return omit }
        // Replace whole, known names without treating user text as a regular expression.
        // Disallow ambiguous or expensive arbitrary label substitutions on large cases.
        const lower = line.toLowerCase()
        const tokens = [...known.keys()].filter(name => lower.includes(name)).sort((a, b) => b.length - a.length)
        let result = ''
        for (let i = 0; i < line.length;) {
            const name = tokens.find(candidate => lower.startsWith(candidate, i) &&
                !/[\w-]/.test(lower[i - 1] || '') && !/[\w-]/.test(lower[i + candidate.length] || ''))
            if (name) {
                result += known.get(name)
                i += name.length
            } else { result += line[i++] }
        }
        return result.replace(routable, match => alias('Endpoint', match.toLowerCase()))
    }

    const lines = ['GHOSTSHELL incident handoff', ticket]
    if (selection.owner?.trim()) { lines.push('Owner · ' + alias('Owner', selection.owner.trim())) }
    for (const [title, text] of [['Impact', selection.impact], ['Operator observations', selection.facts],
        ['Unresolved', selection.unresolved], ['Next check', selection.nextAction]]) {
        if (text?.trim()) { lines.push(title + ' · ' + narrative(text)) }
    }
    const section = (title: string, rows: string[]) => {
        if (rows.length) { lines.push('', title, ...rows) }
    }
    if (selection.includePaths === true) {
        section('Path observations', data.path.map(row => {
            const check = ['Address resolution', 'Route', 'TCP', 'TLS'].includes(row.test) ? row.test : 'Operator evidence'
            const endpoint = row.peer || row.destination
            return [when(row.time), device(row.resource, row.vantage), ...(endpoint ? [alias('Endpoint', endpoint.toLowerCase())] : []),
                check, code(row.status || '', ['observed', 'unresolved'])].join(' · ')
        }))
    }
    if (selection.includeChanges === true) {
        section('Change steps', data.entries.map(e => [
            when(e.time), device(e.resource, e.device), code(e.phase, ['precheck', 'change', 'postcheck']),
            code(e.state, ['accepted', 'failed', 'unknown']),
        ].join(' · ')))
    }
    if (selection.includeSnapshots === true) {
        section('Device observations', data.snapshots.map(s => [when(s.time), device(s.resource, s.device)].join(' · ')))
    }
    if (selection.includeAttachments === true) {
        section('Attachment verification', data.attachments.map(item => {
            if (!/^[a-f0-9]{64}$/.test(item.sha256)) { throw new Error('Invalid attachment digest.') }
            return [when(item.time), device(item.resource, item.device), 'SHA-256 ' + item.sha256].join(' · ')
        }))
    }
    const preview = lines.join('\n')
    if (preview.length > 12000) { throw new Error('Handoff exceeds 12,000 characters. Select fewer evidence categories.') }
    return preview
}
