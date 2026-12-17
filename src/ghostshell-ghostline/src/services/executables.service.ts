import * as fs from 'fs'
import * as path from 'path'
import { Injectable } from '@angular/core'
import { Subject, Observable } from 'rxjs'
import { ExecutableEntry } from '../engine/completion'

const win = path.win32
const INDEX_TTL_MS = 2 * 60 * 1000

export type CommandStatus = 'found' | 'missing' | 'pending'

/**
 * Index of PATH × PATHEXT executables (F-403-R01) and cached existence checks for
 * input highlighting (F-406-R03). Never blocks typing: lookups that need the disk
 * answer `pending` and `changed$` fires when the answer is in.
 */
@Injectable({ providedIn: 'root' })
export class ExecutablesService {
    get changed$ (): Observable<void> { return this.changed }

    readonly pathExt: string[]
    private changed = new Subject<void>()
    private entries: ExecutableEntry[] = []
    private byName = new Map<string, ExecutableEntry>()
    private loadedAt = 0
    private loading: Promise<void> | null = null
    private loadedPath = ''
    private pathChecks = new Map<string, CommandStatus>()
    private cwdListings = new Map<string, { at: number, names: Set<string> }>()
    lastIndexMs = 0

    constructor () {
        this.pathExt = (process.env.PATHEXT ?? '.COM;.EXE;.BAT;.CMD')
            .split(';').map(x => x.trim().toLowerCase()).filter(Boolean)
    }

    get count (): number {
        return this.entries.length
    }

    /** All executables (refreshes in the background when stale) */
    list (): ExecutableEntry[] {
        this.ensureFresh()
        return this.entries
    }

    ensureFresh (): void {
        const currentPath = process.env.PATH ?? ''
        if (!this.loading && (Date.now() - this.loadedAt > INDEX_TTL_MS || currentPath !== this.loadedPath)) {
            this.loading = this.refresh().finally(() => {
                this.loading = null
            })
        }
    }

    async refresh (): Promise<void> {
        const started = performance.now()
        const currentPath = process.env.PATH ?? ''
        const dirs = [...new Set(currentPath.split(';').map(d => d.trim().replace(/^"|"$/g, '')).filter(Boolean))]
        const listings = await Promise.all(dirs.map(async dir => {
            try {
                return { dir, items: await fs.promises.readdir(dir, { withFileTypes: true }) }
            } catch {
                return { dir, items: [] as fs.Dirent[] }
            }
        }))
        // first match on PATH wins, like cmd's own search
        const byName = new Map<string, ExecutableEntry>()
        const entries: ExecutableEntry[] = []
        for (const { dir, items } of listings) {
            for (const item of items) {
                if (item.isDirectory()) {
                    continue
                }
                const ext = win.extname(item.name).toLowerCase()
                if (!this.pathExt.includes(ext)) {
                    continue
                }
                const file = win.join(dir, item.name)
                const name = item.name.slice(0, -ext.length)
                if (!byName.has(name.toLowerCase())) {
                    const entry = { name, file }
                    byName.set(name.toLowerCase(), entry)
                    entries.push(entry)
                }
                // `foo.exe` typed with its extension resolves too
                if (!byName.has(item.name.toLowerCase())) {
                    byName.set(item.name.toLowerCase(), { name: item.name, file })
                }
            }
        }
        this.byName = byName
        this.entries = entries
        this.loadedAt = Date.now()
        this.loadedPath = currentPath
        this.lastIndexMs = Math.round(performance.now() - started)
        this.changed.next()
    }

    /**
     * Whether `command` (as typed in command position) resolves: PATH index, a file in
     * the current directory, or an explicit path.
     */
    status (command: string, cwd: string | null): CommandStatus {
        const name = command.replace(/^@/, '')
        if (!name) {
            return 'pending'
        }
        if (/[\\/:]/.test(name)) {
            return this.checkPath(name, cwd)
        }
        this.ensureFresh()
        if (this.byName.has(name.toLowerCase())) {
            return 'found'
        }
        if (cwd) {
            const listing = this.cwdListing(cwd)
            if (!listing) {
                return 'pending'
            }
            const lower = name.toLowerCase()
            if (listing.has(lower) || this.pathExt.some(ext => listing.has(lower + ext))) {
                return 'found'
            }
        }
        return this.loadedAt ? 'missing' : 'pending'
    }

    private cwdListing (cwd: string): Set<string> | null {
        const cached = this.cwdListings.get(cwd.toLowerCase())
        if (cached && Date.now() - cached.at < 5000) {
            return cached.names
        }
        fs.promises.readdir(cwd).then(names => {
            this.cwdListings.set(cwd.toLowerCase(), { at: Date.now(), names: new Set(names.map(n => n.toLowerCase())) })
            if (this.cwdListings.size > 50) {
                this.cwdListings.delete(this.cwdListings.keys().next().value!)
            }
            this.changed.next()
        }, () => {
            this.cwdListings.set(cwd.toLowerCase(), { at: Date.now(), names: new Set() })
        })
        return cached?.names ?? null
    }

    private checkPath (name: string, cwd: string | null): CommandStatus {
        const unquoted = name.replace(/"/g, '')
        const full = win.isAbsolute(unquoted) || !cwd ? unquoted : win.join(cwd, unquoted)
        const key = full.toLowerCase()
        const cached = this.pathChecks.get(key)
        if (cached) {
            return cached
        }
        this.pathChecks.set(key, 'pending')
        const candidates = [full, ...this.pathExt.map(ext => full + ext)]
        Promise.all(candidates.map(c => fs.promises.stat(c).then(s => s.isFile(), () => false))).then(results => {
            this.pathChecks.set(key, results.some(Boolean) ? 'found' : 'missing')
            if (this.pathChecks.size > 500) {
                this.pathChecks.clear()
            }
            this.changed.next()
        })
        return 'pending'
    }

    /** Forget cached existence checks (e.g. after a command that may have created files) */
    invalidate (): void {
        this.pathChecks.clear()
        this.cwdListings.clear()
    }
}
