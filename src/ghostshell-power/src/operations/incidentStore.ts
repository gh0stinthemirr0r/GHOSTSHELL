import * as fs from 'fs'
import * as path from 'path'
import { createHash, randomBytes } from 'crypto'
import type { VaultService } from 'ghostshell-core'
import { createLogSealer, decryptLog } from '../logging/logSealer'
import { IncidentCase, incidentData, legacyIncident, timestamp, ticketName, valid } from './incidentCase'

export type { IncidentCase, IncidentSnapshot, IncidentAttachment } from './incidentCase'

const BODY = 'ghostshell-incident'
const INDEX = 'ghostshell-incident-index'
const MAX_PLAIN = 8 * 1024 * 1024
const MAX_BYTES = 12 * 1024 * 1024
const MAX_CASES = 256
const digest = (data: Uint8Array) => createHash('sha256').update(data).digest('hex')
interface IndexRow { id: string, ticket: string, updated: string, revision: string }
type Guard = () => void

function same (actual: string|null, expected: string|null): void {
    if (actual !== expected) { throw new Error('Case changed on disk. Reopen and review it before writing.') }
}

function readIndex (value: any): IndexRow[] {
    valid(value?.version === 1 && Array.isArray(value.items) && value.items.length <= MAX_CASES)
    const tickets = new Set<string>()
    const ids = new Set<string>()
    return value.items.map(row => {
        valid(row && typeof row.id === 'string' && /^[a-f0-9]{32}$/.test(row.id) &&
            typeof row.revision === 'string' && /^[a-f0-9]{64}$/.test(row.revision))
        const ticket = ticketName(row.ticket)
        valid(!tickets.has(ticket) && !ids.has(row.id))
        tickets.add(ticket)
        ids.add(row.id)
        return { id: row.id, ticket, updated: timestamp(row.updated), revision: row.revision }
    })
}

function checkFile (file: string): void {
    try {
        const item = fs.lstatSync(file)
        if (!item.isFile() || item.nlink !== 1) { throw new Error('Unsafe case file.') }
    } catch (error) { if (error.code !== 'ENOENT') { throw error } }
}

/** No plaintext directory, predictable ticket hashes, retained file keys or open DB handles.
 * Both directory and document are authenticated. Prepare outside the lock, then compare
 * revisions and publish both ciphertexts in one crash-safe SQLite transaction. */
export class IncidentStore {
    constructor (private vault: VaultService, private configPath: string|null|undefined) {}

    private guard (): Guard {
        const epoch = this.vault.lockEpoch
        const id = this.vault.vaultId
        const check = () => {
            if (!id || !this.vault.isOpen() || this.vault.lockEpoch !== epoch || this.vault.vaultId !== id) {
                throw new Error('Unlock GhostVault and reopen this case.')
            }
        }
        check()
        return check
    }

    private database<T> (write: boolean, fn: (db: any) => T): T {
        if (!this.configPath) { throw new Error('No local case storage is available.') }
        const dir = path.join(path.dirname(this.configPath), 'incidents')
        try { fs.mkdirSync(dir, { mode: 0o700 }) } catch (error) { if (error.code !== 'EEXIST') { throw error } }
        const info = fs.lstatSync(dir)
        if (!info.isDirectory() || (process.getuid && (info.uid !== process.getuid() || (info.mode & 0o022)))) {
            throw new Error('Unsafe case directory.')
        }
        const file = path.join(dir, 'cases.sqlite')
        for (const ending of ['', '-wal', '-shm', '-journal']) { checkFile(file + ending) }
        const { DatabaseSync } = (process as any).getBuiltinModule('node:sqlite')
        const db = new DatabaseSync(file)
        try {
            db.exec('PRAGMA busy_timeout=300; PRAGMA trusted_schema=OFF; PRAGMA synchronous=FULL; PRAGMA secure_delete=ON')
            db.exec('CREATE TABLE IF NOT EXISTS cases (id TEXT PRIMARY KEY, sealed BLOB NOT NULL)')
            if (write) { db.exec('BEGIN IMMEDIATE') }
            const result = fn(db)
            if (write) { db.exec('COMMIT') }
            return result
        } catch (error) {
            if (error.errcode === 5 || error.errcode === 6) { throw new Error('Case storage is busy. Reopen and review before retrying.') }
            throw error
        } finally {
            // An unfinished transaction is rolled back on close, including a failed COMMIT.
            db.close()
        }
    }

    private read (db: any, id: string): Buffer|null {
        const row = db.prepare('SELECT CASE WHEN length(sealed) BETWEEN 1 AND ? THEN sealed END AS payload FROM cases WHERE id = ?').get(MAX_BYTES, id)
        if (!row) { return null }
        valid(row.payload instanceof Uint8Array)
        return Buffer.from(row.payload)
    }

    private async encode (format: string, value: unknown, check: Guard): Promise<Buffer> {
        const bytes = Buffer.from(JSON.stringify(value))
        try {
            if (bytes.length > MAX_PLAIN) { throw new Error('Case exceeds 8 MiB. Archive and reduce the evidence before continuing.') }
            check()
            const sealer = await createLogSealer(this.vault, format)
            try {
                check()
                const lines = [sealer.headerLine]
                for (let offset = 0; offset < bytes.length; offset += 65536) {
                    lines.push(sealer.seal(lines.length - 1, bytes.subarray(offset, offset + 65536)))
                }
                lines.push(sealer.end(lines.length - 1))
                return Buffer.from(lines.join('\n') + '\n')
            } finally { sealer.dispose() }
        } finally { bytes.fill(0) }
    }

    private async decode (bytes: Uint8Array, format: string, check: Guard): Promise<any> {
        check()
        valid(bytes instanceof Uint8Array && bytes.byteLength > 0 && bytes.byteLength <= MAX_BYTES)
        const text = Buffer.from(bytes).toString('utf8')
        // Bound the number of records handed to the shared log reader. Ignore no blank
        // records, malformed base64 or non-canonical characters on the encrypted path.
        valid(text.indexOf('\n') > 0 && text.indexOf('\n') < 4096 && !text.includes('\uFFFD'))
        const lines = text.split(/\r?\n/, 132)
        if (lines[lines.length - 1] === '') { lines.pop() }
        valid(lines.length >= 3 && lines.length <= 130 && lines.slice(1).every(line =>
            line.length <= 87500 && line.length % 4 === 0 && /^[A-Za-z0-9+/]+={0,2}$/.test(line) &&
            Buffer.from(line, 'base64').toString('base64') === line))
        const log = await decryptLog(this.vault, text)
        try {
            check()
            valid(log.complete && log.data.length <= MAX_PLAIN)
            if (log.format === 'evidence' && format === BODY) { return legacyIncident(JSON.parse(log.data.toString('utf8'))) }
            valid(log.format === format)
            const envelope = JSON.parse(log.data.toString('utf8'))
            valid(envelope?.version === 1)
            return format === INDEX ? readIndex(envelope) : incidentData(envelope.data, true)
        } finally { log.data.fill(0) }
    }

    private async directory (check: Guard): Promise<{ revision: string|null, items: IndexRow[] }> {
        check()
        const bytes = this.database(false, db => {
            const index = this.read(db, INDEX)
            if (!index && db.prepare('SELECT 1 FROM cases LIMIT 1').get()) { throw new Error('Missing encrypted case directory.') }
            return index
        })
        return bytes ? { revision: digest(bytes), items: await this.decode(bytes, INDEX, check) } : { revision: null, items: [] }
    }

    async list (): Promise<{ ticket: string, updated: string }[]> {
        const check = this.guard()
        const { items } = await this.directory(check)
        check()
        return items.map(({ ticket, updated }) => ({ ticket, updated })).sort((a, b) => b.updated.localeCompare(a.updated))
    }

    async load (ticket: string): Promise<{ data: IncidentCase, revision: string }|null> {
        ticketName(ticket)
        const check = this.guard()
        const { items } = await this.directory(check)
        check()
        const record = items.find(row => row.ticket === ticket)
        if (!record) { return null }
        const bytes = this.database(false, db => this.read(db, record.id))
        valid(bytes && digest(bytes) === record.revision)
        const data: IncidentCase = await this.decode(bytes, BODY, check)
        check()
        valid(data.ticket === ticket)
        return { data, revision: record.revision }
    }

    async seal (data: IncidentCase): Promise<Buffer> {
        const check = this.guard()
        const bytes = await this.encode(BODY, { version: 1, data: incidentData(data, false) }, check)
        check()
        return bytes
    }

    async importSealed (bytes: Uint8Array): Promise<IncidentCase> {
        const check = this.guard()
        const data: IncidentCase = await this.decode(bytes, BODY, check)
        check()
        return data
    }

    async save (data: IncidentCase, expected: string|null): Promise<string> {
        const check = this.guard()
        const ticket = ticketName(data.ticket)
        const bytes = await this.seal(data)
        check()
        await this.write(ticket, expected, bytes, check)
        return digest(bytes)
    }

    async remove (ticket: string, expected: string): Promise<void> {
        valid(typeof expected === 'string' && /^[a-f0-9]{64}$/.test(expected))
        await this.write(ticketName(ticket), expected, null, this.guard())
    }

    private async write (ticket: string, expected: string|null, bytes: Buffer|null, check: Guard): Promise<void> {
        const directory = await this.directory(check)
        check()
        const prior = directory.items.find(row => row.ticket === ticket)
        same(prior?.revision ?? null, expected)
        const id = prior?.id ?? randomBytes(16).toString('hex')
        const items = directory.items.filter(row => row.ticket !== ticket)
        if (bytes) {
            if (items.length >= MAX_CASES) { throw new Error('The case limit is 256. Export and remove an old checkpoint first.') }
            items.push({ id, ticket, updated: new Date().toISOString(), revision: digest(bytes) })
        }
        const index = await this.encode(INDEX, { version: 1, items }, check)
        check()
        this.database(true, db => {
            const current = this.read(db, INDEX)
            same(current && digest(current), directory.revision)
            const old = this.read(db, id)
            same(old && digest(old), expected)
            if (bytes) {
                db.prepare('INSERT OR REPLACE INTO cases (id, sealed) VALUES (?, ?)').run(id, bytes)
            } else {
                db.prepare('DELETE FROM cases WHERE id = ?').run(id)
            }
            db.prepare('INSERT OR REPLACE INTO cases (id, sealed) VALUES (?, ?)').run(INDEX, index)
            const saved = this.read(db, id)
            const savedIndex = this.read(db, INDEX)
            valid(savedIndex?.equals(index) && (bytes ? saved?.equals(bytes) : saved === null))
            check()
        })
    }
}
