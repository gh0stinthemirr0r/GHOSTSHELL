import type { ChangeEntry } from './changeRun'
import type { PathObservation } from './pathInvestigation'

export interface IncidentSnapshot {
    resource: string, device: string, time: string, command: string, raw: string
}
export interface IncidentAttachment {
    resource: string, device: string, time: string, name: string, sha256: string
    frames: number, first: string|null, last: string|null
}
export interface IncidentCase {
    ticket: string
    handoffSalt?: string
    notes: string
    owner: string
    nextAction: string
    review: { name: string, id: string, window: string, timed: boolean }[]
    entries: ChangeEntry[]
    snapshots: IncidentSnapshot[]
    path: PathObservation[]
    attachments: IncidentAttachment[]
    analyses?: { kind: string, time: string, resource: string, text: string }[]
}

export function valid (condition: unknown): asserts condition {
    if (!condition) { throw new Error('Invalid or unsupported encrypted case data.') }
}

function text (value: unknown, limit: number): string {
    valid(typeof value === 'string' && value.length <= limit)
    return value
}

function label (value: unknown, limit = 8192): string {
    const result = text(value, limit)
    valid(!/[\x00-\x1f\x7f-\x9f\u202a-\u202e\u2066-\u2069]/.test(result))
    return result
}

export function ticketName (value: unknown): string {
    const name = label(value, 256)
    if (!name.trim()) { throw new Error('Enter a ticket to save or open a checkpoint.') }
    return name
}

export function timestamp (value: unknown): string {
    const time = label(value, 48)
    valid(/^\d{4}-\d{2}-\d{2}T\d\d:\d\d(:\d\d(\.\d+)?)?(Z|[+-]\d\d:\d\d)$/.test(time) && Number.isFinite(Date.parse(time)))
    return time
}

function list<T> (input: unknown, max: number, read: (row: any) => T): T[] {
    valid(Array.isArray(input) && input.length <= max)
    return input.map(row => {
        valid(row !== null && typeof row === 'object' && !Array.isArray(row))
        return read(row)
    })
}

function observation (row: any): PathObservation {
    const result: PathObservation = {
        time: timestamp(row.time), test: label(row.test, 256), vantage: label(row.vantage),
        output: text(row.output, 262144),
    }
    if (row.status !== undefined) {
        valid(['observed', 'unresolved'].includes(row.status))
        result.status = row.status
    }
    for (const field of ['resource', 'destination', 'resolver', 'sni', 'peer', 'source', 'interface', 'vrf', 'nextHop',
        'runId', 'attemptId', 'importId', 'tenant', 'ticket']) {
        if (row[field] !== undefined) { result[field] = label(row[field]) }
    }
    if (row.port !== undefined) {
        valid(Number.isInteger(row.port) && row.port > 0 && row.port < 65536)
        result.port = row.port
    }
    if (row.round !== undefined) {
        valid(Number.isInteger(row.round) && row.round >= 1 && row.round <= 3)
        Object.assign(result, { round: row.round })
    }
    if (row.elapsedMs !== undefined) {
        valid(Number.isFinite(row.elapsedMs) && row.elapsedMs >= 0 && row.elapsedMs <= 86400000)
        result.elapsedMs = row.elapsedMs
    }
    return result
}

/** Project into inert display records only. Never deserialize profiles, scripts, keys or packet bytes. */
export function incidentData (source: any, restoring: boolean): IncidentCase {
    valid(source && typeof source === 'object')
    const result: IncidentCase = {
        ticket: label(source.ticket, 256),
        notes: text(source.notes, 16384),
        owner: label(source.owner, 512),
        nextAction: text(source.nextAction, 16384),
        review: list(source.review, 128, row => {
            valid(typeof row.timed === 'boolean')
            return { id: label(row.id), name: label(row.name), window: label(row.window), timed: row.timed }
        }),
        entries: list(source.entries, 4096, row => {
            valid(['precheck', 'change', 'postcheck'].includes(row.phase))
            valid(['pending', 'unknown', 'accepted', 'failed'].includes(row.state))
            return {
                device: label(row.device), deviceId: label(row.deviceId), resource: label(row.resource),
                time: timestamp(row.time), command: text(row.command, 65536), output: text(row.output, 2097152),
                phase: row.phase, state: restoring && row.state === 'pending' ? 'unknown' : row.state,
            }
        }),
        snapshots: list(source.snapshots, 512, row => ({
            resource: label(row.resource), device: label(row.device), time: timestamp(row.time),
            command: text(row.command, 65536), raw: text(row.raw, 2097152),
        })),
        attachments: list(source.attachments, 512, row => {
            valid(/^[a-f0-9]{64}$/.test(label(row.sha256, 64)) && Number.isSafeInteger(row.frames) && row.frames >= 0)
            return {
                resource: label(row.resource), device: label(row.device), time: timestamp(row.time), name: label(row.name),
                sha256: row.sha256, frames: row.frames, first: row.first === null ? null : timestamp(row.first),
                last: row.last === null ? null : timestamp(row.last),
            }
        }),
        path: list(source.path, 4096, observation),
    }
    if (source.handoffSalt !== undefined) {
        valid(/^[a-f0-9]{64}$/.test(label(source.handoffSalt, 64)))
        result.handoffSalt = source.handoffSalt
    }
    if (source.analyses !== undefined) {
        result.analyses = list(source.analyses, 512, row => ({
            kind: label(row.kind, 256), resource: label(row.resource), time: timestamp(row.time), text: text(row.text, row.kind === 'Reconciled change record' ? 8388608 : 1048576),
        }))
    }
    return result
}

/** Preview.3 raw case exports used the general evidence stream and a single device capture.
 * That format did not bind the capture to an authorization resource. Leave its origin explicit. */
export function legacyIncident (item: any): IncidentCase {
    valid(item && item.version === undefined && item.format === undefined &&
        typeof item.capture === 'string' && typeof item.time === 'string' &&
        typeof item.device === 'string' && typeof item.command === 'string')
    valid(!!item.time || !(item.capture || item.device || item.command))
    return incidentData({
        ticket: item.ticket, notes: item.notes, owner: '', nextAction: '', review: item.review,
        entries: item.entries, attachments: item.attachments, path: item.path, snapshots: !item.time ? [] : [{
            resource: '', time: item.time, device: item.device, command: item.command, raw: item.capture,
        }],
    }, true)
}
