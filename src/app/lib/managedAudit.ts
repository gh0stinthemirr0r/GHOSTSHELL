import { app, safeStorage } from 'electron'
import { randomUUID, createHash } from 'crypto'
import * as fs from 'fs'
import * as path from 'path'
import { managedPolicy } from '../../ghostshell-core/src/managedAccess'

const queue = () => path.join(app.getPath('userData'), 'managed-audit')
const digest = (text: string) => createHash('sha256').update(text).digest('hex')
const token = (value: string) => /^[\w.-]{1,96}$/.test(value) ? value : ''
let flushing = false
let lastDelivery: string|null = null
let lastFailure: string|null = null
let lastSequence = 0
const MAX_PENDING = 10000
const MAX_ACKNOWLEDGED = 2000
const ACK_RETENTION = 30 * 86400000

function maintainSpool (dir: string): string[] {
    const names = fs.readdirSync(dir)
    for (const name of names.filter(n => n.endsWith('.tmp'))) {
        const file = path.join(dir, name)
        try {
            // Restore a complete encrypted event left between fsync and atomic rename.
            const event = JSON.parse(safeStorage.decryptString(fs.readFileSync(file)))
            if (!name.endsWith(event.id + '.tmp')) { throw new Error('Invalid event') }
            fs.renameSync(file, file.slice(0, -4) + '.event')
        } catch {
            // A locked OS key store may recover later. Preserve the encrypted file for retry.
        }
    }
    const entries = fs.readdirSync(dir)
    const retained = entries.filter(n => n.endsWith('.acked')).sort().reverse()
    retained.forEach((name, i) => {
        // Retention is measured from delivery, so old recovered records receive a full window.
        const delivered = Number(name.split('-')[0])
        if (i >= MAX_ACKNOWLEDGED || delivered + ACK_RETENTION < Date.now()) { fs.unlinkSync(path.join(dir, name)) }
    })
    return entries
}

/** No terminal text, command arguments, passwords or URLs enter the spool. The managed
 * resource is a stable digest and can be joined against the organization's catalog. */
export function recordManagedEvent (action: string, resource: string, outcome: string, ticket = '', transport = '', decision = ''): void {
    const policy = managedPolicy()
    if (!policy) { return }
    if (!safeStorage.isEncryptionAvailable() || (process.platform === 'linux' && safeStorage.getSelectedStorageBackend?.() === 'basic_text')) { throw new Error('OS audit encryption unavailable') }
    const dir = queue()
    fs.mkdirSync(dir, { recursive: true, mode: 0o700 })
    const entries = maintainSpool(dir)
    if (entries.filter(name => /\.(event|tmp)$/.test(name)).length >= MAX_PENDING) { throw new Error('Managed audit spool is full') }
    const id = randomUUID()
    const time = new Date().toISOString()
    // Persistent sortable order also distinguishes events recorded during the same millisecond.
    const latest = entries.reduce((max, name) => {
        const segment = name.endsWith('.acked') ? 1 : 0
        const sequence = Number(name.split('-')[segment])
        return Number.isSafeInteger(sequence) ? Math.max(sequence, max) : max
    }, lastSequence)
    lastSequence = Math.max(Date.now() * 1000, latest + 1)
    const event = { version: 1, id, time, sequence: lastSequence, actor: policy.actor, tenant: policy.tenant, issuer: policy.issuer, revision: policy.revision,
        policyDecision: decision || (outcome === 'denied' ? 'denied' : 'allowed'),
        action: token(action), assetSha256: digest(resource), result: token(outcome), ticket: token(ticket), transport: token(transport) }
    const name = path.join(dir, `${lastSequence}-${id}`)
    const fd = fs.openSync(name + '.tmp', 'wx', 0o600)
    try {
        fs.writeFileSync(fd, safeStorage.encryptString(JSON.stringify(event)))
        fs.fsyncSync(fd)
    } finally { fs.closeSync(fd) }
    fs.renameSync(name + '.tmp', name + '.event')
}

/** A signed organization policy selects the HTTPS collector. Its durable acknowledgement
 * must echo the idempotency key. Unacknowledged records remain encrypted across restarts. */
export async function flushManagedAudit (): Promise<void> {
    if (flushing) { return }
    flushing = true
    try {
        const policy = managedPolicy()
        if (!policy?.siemURL || !fs.existsSync(queue())) { return }
        const url = new URL(policy.siemURL)
        if (url.protocol !== 'https:' || url.username || url.password || url.search || url.hash) { throw new Error('Invalid managed SIEM endpoint') }
        let delivered = 0
        for (const name of maintainSpool(queue()).filter(n => n.endsWith('.event')).sort()) {
            const file = path.join(queue(), name)
            let body: string, event: any
            try {
                body = safeStorage.decryptString(fs.readFileSync(file))
                event = JSON.parse(body)
            } catch {
                // Leave an unreadable record for recovery. Later valid records can still be sent.
                continue
            }
            if (event.tenant !== policy.tenant || event.issuer !== policy.issuer) { continue }
            const response = await fetch(url, { method: 'POST', redirect: 'error', signal: AbortSignal.timeout(10000),
                headers: { 'Content-Type': 'application/json', 'Idempotency-Key': event.id }, body })
            // The collector must commit before echoing this id, including when handling a retry.
            if (!response.ok || response.status === 202 || (await response.json()).id !== event.id) { throw new Error('SIEM acknowledgement unavailable') }
            fs.renameSync(file, path.join(queue(), Date.now() + '-' + name.slice(0, -6) + '.acked'))
            lastDelivery = new Date().toISOString()
            if (++delivered >= 100) { break }
        }
        maintainSpool(queue())
        lastFailure = null
    } catch (error) {
        lastFailure = new Date().toISOString()
        throw error
    } finally { flushing = false }
}

/** Only expose spool counts and timestamps to the managed security settings panel. */
export function managedAuditStatus () {
    const dir = queue()
    const files = fs.existsSync(dir) ? fs.readdirSync(dir) : []
    return { pending: files.filter(n => /\.(event|tmp)$/.test(n)).length,
        acknowledged: files.filter(n => n.endsWith('.acked')).length, lastDelivery, lastFailure, flushing }
}
