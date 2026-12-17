import * as fs from 'fs'
import * as path from 'path'
import { Injectable } from '@angular/core'
import { Subject } from 'rxjs'
import { ConfigService, PlatformService, VaultService, NotificationsService, GhostVault } from 'ghostshell-core'
import { HistoryEntry, HistoryStore, shouldRecord, validHistoryTicket } from '../engine/history'

const KIND = 'ghostline-history'
interface CachedEvent { seq: number, event: HistoryEntry, payload: string }

/** Only sealed commands enter SQLite. BEGIN IMMEDIATE serializes allocation, pruning and rotation. */
@Injectable({ providedIn: 'root' })
export class HistoryService {
    readonly changed$ = new Subject<void>()
    readonly reset$ = new Subject<void>()
    readonly store = new HistoryStore()
    readonly ready: Promise<void>
    lastError: string|null = null
    private dir: string|null
    private db: any = null
    private version = -1
    private mode = ''
    private initialized = false
    private lastPrune = 0

    constructor (
        private config: ConfigService,
        private vault: VaultService,
        private notifications: NotificationsService,
        platform: PlatformService,
    ) {
        const configPath = platform.getConfigPath()
        this.dir = configPath ? path.join(path.dirname(configPath), 'ghostline') : null
        this.ready = this.config.ready$.toPromise().then(() => {
            this.initialized = true
            this.vault.locked$.subscribe(() => this.reset())
            this.vault.identityChanged$.subscribe(() => this.refresh())
            this.vault.unlocked$.subscribe(() => { if (!this.db || this.mode !== this.preference) { this.refresh() } })
            this.config.changed$.subscribe(() => {
                if (this.mode !== this.preference) { this.refresh() }
            })
            this.refresh()
            const poll = setInterval(() => {
                if (this.db && !this.paused) {
                    try {
                        if (this.version !== this.dataVersion() || Date.now() - this.lastPrune >= 60000) {
                            this.commit(() => undefined, false)
                        }
                    } catch (error) { this.fail(error) }
                } else if (!this.paused && !this.isEncrypted) {
                    const old = this.store.size
                    this.store.entries = this.store.entries.filter(e => e.time >= this.cutoff)
                    if (old !== this.store.size) { this.invalidate() }
                }
            }, 1500)
            ;(poll as any).unref?.()
        })
    }

    get isEncrypted (): boolean { return this.vault.isEnabled() && this.config.store.security?.encryptHistory !== false }
    get isWaitingForUnlock (): boolean { return this.vault.isEnabled() && !this.vault.isOpen() }
    get paused (): boolean { return !this.initialized || !!this.settings.privateMode || this.isWaitingForUnlock }
    get filePath (): string|null { return this.dir && this.isEncrypted ? path.join(this.dir, 'events.sqlite') : null }
    get hasLegacy (): boolean { return !!this.dir && ['history.jsonl', 'history.gvrec'].some(f => fs.existsSync(path.join(this.dir!, f))) }
    private get preference (): string { return JSON.stringify([this.isEncrypted, this.vault.vaultId, this.settings]) }
    private get settings (): any { return this.config.store.ghostline?.history ?? {} }
    private get cutoff (): number { return Date.now() - Math.min(3650, Math.max(1, Number(this.settings.retentionDays) || 90)) * 86400000 }

    private invalidate (): void {
        this.reset$.next()
        this.changed$.next()
    }

    private reset (): void {
        this.store.clear()
        this.cached.clear()
        this.cacheHeader = null
        this.db?.close()
        this.db = null
        this.version = -1
        this.invalidate()
    }

    private fail (error: unknown): void {
        this.reset()
        this.lastError = 'History unavailable. Original data preserved. Check storage access and vault identity, then retry.'
        this.notifications.notice(this.lastError)
        console.warn('History storage failed', (error as any)?.code ?? 'validation')
    }

    refresh (): void {
        this.reset()
        this.lastError = null
        this.mode = this.preference
        this.store.maxEntries = Math.min(50000, Math.max(100, Math.floor(Number(this.settings.maxEntries) || 25000)))
        if (this.paused || !this.isEncrypted) { return }
        try {
            if (!this.dir || !this.filePath) { throw new Error('Missing storage') }
            fs.mkdirSync(this.dir, { recursive: true, mode: 0o700 })
            const { DatabaseSync } = (process as any).getBuiltinModule('node:sqlite')
            this.db = new DatabaseSync(this.filePath)
            this.db.exec('PRAGMA busy_timeout=1500; PRAGMA trusted_schema=OFF; PRAGMA synchronous=FULL; CREATE TABLE IF NOT EXISTS meta (id INTEGER PRIMARY KEY, header TEXT NOT NULL); CREATE TABLE IF NOT EXISTS events (seq INTEGER PRIMARY KEY AUTOINCREMENT, payload TEXT NOT NULL)')
            this.commit(() => undefined, true)
        } catch (error) { this.fail(error) }
    }

    private dataVersion (): number { return this.db.prepare('PRAGMA data_version').get().data_version }

    private withRecords<T> (header: GhostVault.RecordFileHeader, run: (records: ReturnType<VaultService['historyRecords']>) => T): T {
        if (header.kind !== KIND) { throw new Error('Unavailable history key') }
        const records = this.vault.historyRecords(header)
        try { return run(records) } finally { records.dispose() }
    }

    private decode (records: ReturnType<VaultService['historyRecords']>, seq: number, payload: string): HistoryEntry {
        const raw = records.open(seq, payload)
        try { return JSON.parse(raw.toString('utf8')) } finally { raw.fill(0) }
    }

    private allowed (entry: HistoryEntry): boolean {
        return typeof entry?.command === 'string' && (entry.ticket === undefined || validHistoryTicket(entry.ticket)) &&
            Number.isSafeInteger(entry.time) && entry.time >= this.cutoff &&
            entry.time <= Date.now() + 60000 && shouldRecord(entry.command, {
                ignoreSpace: this.settings.ignoreSpace !== false, ignorePatterns: this.settings.ignorePatterns ?? [],
            })
    }

    private commit (change: () => void, invalidate = false): boolean {
        if (this.paused || this.lastError) { return false }
        if (!this.isEncrypted) {
            change()
            if (invalidate) { this.invalidate() } else { this.changed$.next() }
            return true
        }
        const db = this.db
        if (!db) { return false }
        try {
            db.exec('BEGIN IMMEDIATE')
            const version = this.dataVersion()
            const prior = db.prepare('SELECT header FROM meta WHERE id=1').get()
            let header: GhostVault.RecordFileHeader = prior && GhostVault.parseRecordHeader(prior.header)
            const rotate = !prior || header.vaultId !== this.vault.vaultId
            // An unchanged authenticated envelope can reuse its decoded event. Scope this cache to
            // the exact header and sequence. Finish and pin replace events rather than mutating them.
            let rows = this.cached
            if (prior && (version !== this.version || rotate)) {
                const entries: HistoryEntry[] = []
                const existing = prior.header === this.cacheHeader ?
                    new Map([...this.cached.values()].map(item => [item.seq, item])) : null
                rows = new Map()
                this.withRecords(header, records => {
                    for (const row of db.prepare('SELECT seq,payload FROM events ORDER BY seq').iterate()) {
                        const known = existing?.get(row.seq)
                        const event = known && row.payload === known.payload ? known.event : this.decode(records, row.seq, row.payload)
                        if (!event.id || rows.has(event.id)) { throw new Error('Invalid event ID') }
                        rows.set(event.id, { seq: row.seq, event, payload: row.payload })
                        if (this.allowed(event)) { entries.push(event) }
                    }
                })
                this.store.load(entries)
                // A peer appending or completing another command must never erase an in-flight draft.
                if (this.cached.size && [...this.cached.keys()].some(id => !rows.has(id))) { invalidate = true }
            }
            if (rotate) {
                if (!prior && db.prepare('SELECT seq FROM events LIMIT 1').get()) { throw new Error('Missing header') }
                header = { kind: KIND, fileId: GhostVault.randomBytes(16).toString('base64url'), vaultId: this.vault.vaultId!, created: new Date().toISOString() }
                db.prepare('INSERT OR REPLACE INTO meta VALUES(1, ?)').run(GhostVault.recordHeaderLine(header))
            }
            change()
            const cutoff = this.cutoff
            const active = this.store.entries.filter(e => e.time >= cutoff)
            if (active.length !== this.store.size) { invalidate = true }
            this.store.load(active)
            const ids = new Set(this.store.entries.map(e => e.id!))
            const remove = db.prepare('DELETE FROM events WHERE seq=?')
            for (const [id, row] of rows) { if (!ids.has(id)) { remove.run(row.seq) } }
            const next = new Map<string, CachedEvent>()
            this.withRecords(header, records => {
                const allocate = db.prepare("INSERT INTO events(payload) VALUES('')")
                const update = db.prepare('UPDATE events SET payload=? WHERE seq=?')
                for (const e of this.store.entries) {
                    const old = rows.get(e.id!)
                    if (!rotate && old?.event === e) {
                        next.set(e.id!, old)
                        continue
                    }
                    const seq = old?.seq ?? Number(allocate.run().lastInsertRowid)
                    const value = JSON.stringify(e)
                    const raw = Buffer.from(value)
                    try {
                        const sealed = records.seal(seq, raw)
                        update.run(sealed, seq)
                        const saved = db.prepare('SELECT payload FROM events WHERE seq=?').get(seq)
                        if (JSON.stringify(this.decode(records, seq, saved.payload)) !== value) { throw new Error('Write verification failed') }
                        next.set(e.id!, { seq, event: e, payload: sealed })
                    } finally { raw.fill(0) }
                }
            })
            db.exec('COMMIT')
            this.cached = next
            this.cacheHeader = GhostVault.recordHeaderLine(header)
            this.version = version
            this.lastPrune = Date.now()
            if (invalidate) { this.invalidate() } else { this.changed$.next() }
            return true
        } catch (error) {
            try { db.exec('ROLLBACK') } catch { /* transaction did not start */ }
            this.fail(error)
            return false
        }
    }

    private cached = new Map<string, CachedEvent>()
    private cacheHeader: string | null = null

    record (entry: HistoryEntry): HistoryEntry|null {
        if (this.paused || !entry.scope || !this.allowed(entry)) { return null }
        const added = { ...entry, id: GhostVault.randomBytes(16).toString('hex'), command: entry.command.trimEnd() }
        return this.commit(() => this.store.add(added)) ? added : null
    }

    finish (id: string, duration: number): void {
        this.commit(() => {
            const index = this.store.entries.findIndex(row => row.id === id)
            if (index >= 0) { this.store.entries[index] = { ...this.store.entries[index], duration } }
        })
    }

    togglePin (command: string, scope: string): boolean | null {
        let pinned: boolean | null = null
        if (!this.commit(() => {
            if (!this.store.latest(command, scope)) { return }
            pinned = !this.store.entries.some(e => e.scope === scope && e.command === command && e.pinned)
            const recent = this.store.latest(command, scope)
            this.store.entries = this.store.entries.map(e => e.command === command && e.scope === scope ?
                { ...e, pinned: e === recent && pinned === true } : e)
        })) { return null }
        return pinned
    }

    /** Pinning one occurrence never transfers its ticket to another occurrence. */
    setPin (id: string, scope: string, expected: boolean): boolean {
        if (!id || !scope) { return false }
        let updated = false
        const committed = this.commit(() => {
            const event = this.store.entries.find(e => e.id === id && e.scope === scope)
            if (!event || !!event.pinned !== expected) { return }
            this.store.entries = this.store.entries.map(e => e.command === event.command && e.scope === scope ?
                { ...e, pinned: e === event && !expected } : e)
            updated = true
        })
        return committed && updated
    }

    /** A label belongs to exactly one reviewed history event. Never relabel another
     * event with the same command or overwrite an edit made since the user reviewed it. */
    setTicket (id: string, scope: string, expected: string, ticket: string): boolean {
        if (!id || !scope || (ticket !== '' && (!validHistoryTicket(ticket) ||
            !shouldRecord(ticket, { ignoreSpace: true, ignorePatterns: this.settings.ignorePatterns ?? [] })))) { return false }
        let updated = false
        const committed = this.commit(() => {
            const index = this.store.entries.findIndex(row => row.id === id && row.scope === scope)
            if (index < 0 || (this.store.entries[index].ticket ?? '') !== expected) { return }
            this.store.entries[index] = { ...this.store.entries[index], ticket: ticket || undefined }
            updated = true
        })
        return committed && updated
    }

    forgetReviewed (ids: ReadonlySet<string>): void {
        this.commit(() => {
            this.store.entries = this.store.entries.filter(e => !e.id || !ids.has(e.id))
        }, true)
    }

    async clear (scope?: string, since = 0): Promise<void> {
        this.commit(() => {
            this.store.entries = this.store.entries.filter(e => (scope && e.scope !== scope) || e.time < since)
        }, true)
    }

    remove (command: string, scope?: string): void {
        this.commit(() => this.store.remove(command, scope), true)
    }

    importLegacy (): void {
        if (!this.dir || !this.db || this.paused) { return }
        const entries: HistoryEntry[] = []
        try {
            for (const file of ['history.jsonl', 'history.gvrec']) {
                const source = path.join(this.dir, file)
                if (!fs.existsSync(source)) { continue }
                if (fs.statSync(source).size > 64 * 1024 * 1024) { throw new Error('Oversize source') }
                const lines = fs.readFileSync(source, 'utf8').split(/\r?\n/).filter(Boolean)
                if (file.endsWith('.gvrec')) {
                    const header = GhostVault.parseRecordHeader(lines.shift()!)
                    this.withRecords(header, records => lines.forEach((line, i) => entries.push(this.decode(records, i, line))))
                } else { lines.forEach(line => entries.push(JSON.parse(line))) }
            }
            let added = 0
            if (this.commit(() => {
                const seen = new Set(this.store.entries.map(e => JSON.stringify([e.profile, e.time, e.command])))
                for (const e of entries.filter(e => this.allowed(e))) {
                    const ref = JSON.stringify([e.profile, e.time, e.command])
                    if (!e.profile || typeof e.profile !== 'string' || seen.has(ref)) { continue }
                    seen.add(ref)
                    this.store.add({ command: e.command, time: e.time, profile: e.profile, scope: JSON.stringify(['cmd', e.profile]), id: GhostVault.randomBytes(16).toString('hex') })
                    added++
                }
                this.store.entries.sort((a, b) => a.time - b.time)
            }, true)) { this.notifications.notice(added + ' eligible events imported. Original files remain on disk.') }
        } catch {
            this.notifications.notice('Incomplete or unreadable history. Import cancelled. Original files preserved.')
        }
    }
}
