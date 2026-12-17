/**
 * GhostLine command history (F-404) and history-based autosuggestions (F-405).
 * Pure in-memory store; persistence is handled by HistoryService.
 */

export interface HistoryEntry {
    id?: string
    pinned?: boolean
    ticket?: string
    scope?: string
    command: string
    /** epoch ms */
    time: number
    cwd?: string
    /** ms, filled in when the command finishes */
    duration?: number
    exitCode?: number | null
    profile?: string
}

export interface HistoryPrivacy {
    /** commands typed with a leading space are not recorded */
    ignoreSpace: boolean
    /** regular expressions; `(?i)` prefix = case-insensitive */
    ignorePatterns: string[]
}

/** Ticket labels are explicit local recall metadata. They do not grant change access. */
export function validHistoryTicket (ticket: unknown): ticket is string {
    return typeof ticket === 'string' && /^[a-zA-Z0-9][a-zA-Z0-9._/-]{0,63}$/.test(ticket) &&
        shouldRecord(ticket, { ignoreSpace: true, ignorePatterns: [] })
}

export interface SearchResult {
    entry: HistoryEntry
    /** matched character positions in entry.command, for highlighting */
    positions: number[]
}

/** Heuristic for secrets typed inline (F-404-R05): never store such commands */
const SECRET_PATTERNS = [
    /[\x00-\x1f\x7f-\x9f\u202a-\u202e\u2066-\u2069]/,
    /(?:password|passwd|passphrase|secret|token|api[_-]?key|access[_-]?key|authorization|bearer|community|shared[-_ ]?key|pre[-_ ]?shared[-_ ]?key|private[-_ ]?key|authentication-key|key-string|enable password)\b/i,
    /(?:\w+:\/\/[^\s/]+@|(?:^|\s)-(?:u|p|pw|pass|credential|encodedcommand)\s+|(?:^|\s)(?:sshpass|net use|cmdkey|snmp\w*\s+.*-c)\b)/i,
    /\b(?:radius|tacacs|crypto isakmp|wireguard|wlan|wpa|username)\b.*\b(?:key|pass|psk|auth|priv)\b/i,
    /(pass(word|wd)?|secret|token|api[_-]?key|access[_-]?key|client[_-]?secret)\s*[=:]\s*\S+/i,
    /\b(ghp|gho|ghu|ghs|github_pat)_[A-Za-z0-9_]{20,}/,
    /\bAKIA[0-9A-Z]{16}\b/,
    /\bxox[abpr]-[A-Za-z0-9-]{10,}/,
    /\bsk-[A-Za-z0-9_-]{20,}/,
    /-----BEGIN [A-Z ]*PRIVATE KEY-----/,
]

export function compilePattern (pattern: string): RegExp | null {
    let flags = ''
    let source = pattern
    if (source.startsWith('(?i)')) {
        flags = 'i'
        source = source.slice(4)
    }
    try {
        return new RegExp(source, flags)
    } catch {
        return null
    }
}

export function shouldRecord (command: string, privacy: HistoryPrivacy): boolean {
    if (command.length > 8192 || !command.trim()) {
        return false
    }
    if (privacy.ignoreSpace && /^\s/.test(command)) {
        return false
    }
    if (SECRET_PATTERNS.some(p => p.test(command))) {
        return false
    }
    for (const pattern of privacy.ignorePatterns) {
        if (compilePattern(pattern)?.test(command)) {
            return false
        }
    }
    return true
}

/** Subsequence match; returns matched positions or null. Case-insensitive. */
export function fuzzyMatch (text: string, query: string): { score: number, positions: number[] } | null {
    if (!query) {
        return { score: 0, positions: [] }
    }
    const t = text.toLowerCase()
    const q = query.toLowerCase()
    const positions: number[] = []
    let score = 0
    let ti = 0
    let prev = -2
    for (const ch of q) {
        const found = t.indexOf(ch, ti)
        if (found < 0) {
            return null
        }
        positions.push(found)
        if (found === prev + 1) {
            score += 3
        }
        if (found === 0 || /[\s\\/._-]/.test(t[found - 1])) {
            score += 2
        }
        score -= Math.min(found - ti, 5) * 0.2
        prev = found
        ti = found + 1
    }
    return { score, positions }
}

export class HistoryStore {
    /** oldest first */
    entries: HistoryEntry[] = []

    constructor (public maxEntries = 25000) { }

    load (entries: HistoryEntry[]): void {
        this.entries = entries.slice(-this.maxEntries)
    }

    add (entry: HistoryEntry): HistoryEntry {
        this.entries.push(entry)
        if (this.entries.length > this.maxEntries) {
            this.entries.splice(0, this.entries.length - this.maxEntries)
        }
        return entry
    }

    remove (command: string, scope?: string): void {
        this.entries = this.entries.filter(e => e.command !== command || e.scope !== scope)
    }

    clear (): void {
        this.entries = []
    }

    get size (): number {
        return this.entries.length
    }

    /** Commands starting with prefix, newest first, unique (Up/Down navigation) */
    prefixMatches (prefix: string, scope?: string): string[] {
        const p = prefix.toLowerCase()
        const out: string[] = []
        const seen = new Set<string>()
        for (let i = this.entries.length - 1; i >= 0; i--) {
            if (this.entries[i].scope !== scope) { continue }
            const c = this.entries[i].command
            if (c.toLowerCase().startsWith(p) && !seen.has(c)) {
                seen.add(c)
                out.push(c)
            }
        }
        return out
    }

    /**
     * Autosuggestion (F-405-R01): newest command that extends `prefix`, preferring
     * commands run in the same directory.
     */
    suggest (prefix: string, cwd?: string | null, scope?: string): string | null {
        if (!prefix.trim()) {
            return null
        }
        const p = prefix.toLowerCase()
        let global: string | null = null
        for (let i = this.entries.length - 1; i >= 0; i--) {
            const e = this.entries[i]
            if (e.scope !== scope) { continue }
            if (e.command.length > prefix.length && e.command.toLowerCase().startsWith(p) && !e.command.includes('\n')) {
                if (!cwd || e.cwd?.toLowerCase() === cwd.toLowerCase()) {
                    return e.command
                }
                global ??= e.command
            }
        }
        return global
    }

    /**
     * Incremental search (F-404-R03): substring matches first (newest first), then fuzzy
     * matches by score.
     */
    search (query: string, options: { cwd?: string | null, limit?: number, scope?: string, favorites?: boolean, ticket?: string, events?: boolean } = {}): SearchResult[] {
        const limit = options.limit ?? 50
        const q = query.toLowerCase()
        const seen = new Set<string>()
        const exact: SearchResult[] = []
        const fuzzy: (SearchResult & { score: number })[] = []
        for (let i = this.entries.length - 1; i >= 0; i--) {
            const e = this.entries[i]
            if (e.scope !== options.scope || (!options.events && seen.has(e.command)) ||
                (options.favorites && !e.pinned) || (options.ticket !== undefined && (e.ticket ?? '') !== options.ticket)) {
                continue
            }
            if (options.cwd && e.cwd?.toLowerCase() !== options.cwd.toLowerCase()) {
                continue
            }
            const lower = e.command.toLowerCase()
            const at = q ? lower.indexOf(q) : 0
            if (at >= 0) {
                seen.add(e.command)
                exact.push({ entry: e, positions: q ? Array.from({ length: q.length }, (_, k) => at + k) : [] })
                if (exact.length >= limit) {
                    break
                }
                continue
            }
            const m = fuzzyMatch(e.command, query)
            if (m) {
                seen.add(e.command)
                fuzzy.push({ entry: e, positions: m.positions, score: m.score })
            }
        }
        fuzzy.sort((a, b) => b.score - a.score)
        return [...exact, ...fuzzy.map(({ entry, positions }) => ({ entry, positions }))].slice(0, limit)
    }

    /** Last argument of the n-th most recent command (Alt+.) */
    lastArgument (n = 0, scope?: string): string | null {
        const entry = this.entries.filter(e => e.scope === scope).reverse()[n]
        if (!entry) { return null }
        const words = entry.command.match(/"[^"]*"|\S+/g)
        return words && words.length > 1 ? words[words.length - 1] : null
    }

    /** Most recent entry for a command (to attach duration / exit code) */
    latest (command: string, scope?: string): HistoryEntry | null {
        for (let i = this.entries.length - 1; i >= 0; i--) {
            if (this.entries[i].scope === scope && this.entries[i].command === command) {
                return this.entries[i]
            }
        }
        return null
    }
}
