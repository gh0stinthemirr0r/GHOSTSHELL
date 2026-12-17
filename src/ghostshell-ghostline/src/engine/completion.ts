/**
 * GhostLine context-aware completion (F-403): file system, PATH executables, cmd
 * built-ins, aliases, environment variables, CLI grammars and app-side generators.
 */
import * as path from 'path'
import { wordAt, quoteForCmd } from './tokenizer'
import { CMD_BUILTINS, BUILTIN_FLAGS, DIRECTORY_COMMANDS } from './builtins'
import { ArgGenerator, resolveGrammar } from './grammars'
import { fuzzyMatch } from './history'

const win = path.win32

export type CompletionKind =
    | 'dir' | 'file' | 'executable' | 'builtin' | 'alias' | 'subcommand' | 'flag'
    | 'envvar' | 'branch' | 'remote' | 'host' | 'script' | 'value'

export interface CompletionItem {
    /** replacement for the whole word (quoted when needed) */
    insert: string
    /** label shown in the menu */
    label: string
    kind: CompletionKind
    description?: string
    /** directories: keep editing the same word (no trailing space) */
    keepOpen?: boolean
}

export interface CompletionResult {
    start: number
    end: number
    /** the unquoted text being completed */
    prefix: string
    items: CompletionItem[]
}

export interface DirEntry {
    name: string
    isDir: boolean
}

export interface ExecutableEntry {
    /** name without extension, as typed */
    name: string
    /** full path */
    file: string
}

export type MatchMode = 'prefix' | 'substring' | 'fuzzy'

export interface CompletionContext {
    cwd: string | null
    env: Record<string, string | undefined>
    aliases: Record<string, string>
    executables: () => ExecutableEntry[]
    readdir: (dir: string) => Promise<DirEntry[]>
    /** app-side and dynamic generators (git, ssh hosts, npm scripts...) */
    generate: (generator: ArgGenerator, cwd: string | null) => Promise<CompletionItem[]>
    matching: MatchMode
    pathExt: string[]
    showHidden?: boolean
    homedir?: string
}

const KIND_ORDER: CompletionKind[] = [
    'alias', 'builtin', 'subcommand', 'script', 'branch', 'remote', 'host', 'value', 'flag',
    'executable', 'dir', 'file', 'envvar',
]

const MAX_ITEMS = 400

/** 0 = exact-case prefix, 1 = prefix, 2 = substring, 3 = fuzzy, -1 = no match */
export function matchRank (candidate: string, prefix: string, mode: MatchMode): number {
    if (!prefix) {
        return 1
    }
    if (candidate.startsWith(prefix)) {
        return 0
    }
    const c = candidate.toLowerCase()
    const p = prefix.toLowerCase()
    if (c.startsWith(p)) {
        return 1
    }
    if (mode === 'prefix') {
        return -1
    }
    if (c.includes(p)) {
        return 2
    }
    if (mode === 'fuzzy' && fuzzyMatch(candidate, prefix)) {
        return 3
    }
    return -1
}

function rankAndSort (items: (CompletionItem & { match: string })[], prefix: string, mode: MatchMode): CompletionItem[] {
    const ranked: { item: CompletionItem, rank: number }[] = []
    const seen = new Set<string>()
    for (const { match, ...item } of items) {
        const rank = matchRank(match, prefix, mode)
        const key = item.insert.toLowerCase()
        if (rank < 0 || seen.has(key)) {
            continue
        }
        seen.add(key)
        ranked.push({ item, rank })
    }
    // prefix matches hide weaker matches entirely
    const best = Math.min(...ranked.map(r => r.rank), 9)
    const pool = best <= 1 ? ranked.filter(r => r.rank <= 1) : ranked
    pool.sort((a, b) =>
        a.rank - b.rank
        || KIND_ORDER.indexOf(a.item.kind) - KIND_ORDER.indexOf(b.item.kind)
        || a.item.label.localeCompare(b.item.label, undefined, { sensitivity: 'base', numeric: true }))
    return pool.slice(0, MAX_ITEMS).map(r => r.item)
}

/** Expand %VAR% references for file system lookups */
export function expandEnv (text: string, env: Record<string, string | undefined>): string {
    return text.replace(/%([^%\s]+)%/g, (whole, name: string) => {
        const key = Object.keys(env).find(k => k.toLowerCase() === name.toLowerCase())
        return key !== undefined ? env[key] ?? whole : whole
    })
}

function resolveDir (dirPart: string, ctx: CompletionContext): string | null {
    let expanded = expandEnv(dirPart, ctx.env)
    if (expanded.startsWith('~') && ctx.homedir) {
        expanded = ctx.homedir + expanded.slice(1)
    }
    if (/^[a-zA-Z]:$/.test(expanded)) {
        expanded += '\\'
    }
    if (win.isAbsolute(expanded) && !/^[\\/](?![\\/])/.test(expanded)) {
        return expanded || null
    }
    if (!ctx.cwd) {
        return null
    }
    if (/^[\\/](?![\\/])/.test(expanded)) {
        // root of the current drive
        return win.parse(ctx.cwd).root + expanded.slice(1)
    }
    return win.join(ctx.cwd, expanded || '.')
}

async function fileItems (prefix: string, ctx: CompletionContext, options: { dirsOnly?: boolean, executablesAndDirs?: boolean } = {}): Promise<(CompletionItem & { match: string })[]> {
    const slash = Math.max(prefix.lastIndexOf('\\'), prefix.lastIndexOf('/'))
    const dirPart = prefix.slice(0, slash + 1)
    const namePart = prefix.slice(slash + 1)
    const separator = prefix.includes('/') && !prefix.includes('\\') ? '/' : '\\'
    const dir = resolveDir(dirPart, ctx)
    if (!dir) {
        return []
    }
    let entries: DirEntry[] = []
    try {
        entries = await ctx.readdir(dir)
    } catch {
        return []
    }
    const showHidden = (ctx.showHidden ?? false) || namePart.startsWith('.')
    const pathExt = ctx.pathExt.map(e => e.toLowerCase())
    const items: (CompletionItem & { match: string })[] = []
    for (const entry of entries) {
        if (!showHidden && entry.name.startsWith('.')) {
            continue
        }
        if (options.dirsOnly && !entry.isDir) {
            continue
        }
        if (options.executablesAndDirs && !entry.isDir && !pathExt.includes(win.extname(entry.name).toLowerCase())) {
            continue
        }
        const word = dirPart + entry.name + (entry.isDir ? separator : '')
        items.push({
            match: entry.name,
            insert: quoteForCmd(word, entry.isDir),
            label: entry.name + (entry.isDir ? separator : ''),
            kind: entry.isDir ? 'dir' : 'file',
            keepOpen: entry.isDir,
        })
    }
    return items
}

function envItems (word: string, ctx: CompletionContext): (CompletionItem & { match: string })[] | null {
    const percent = word.lastIndexOf('%')
    const opened = (word.match(/%/g) ?? []).length % 2 === 1
    if (percent < 0 || !opened) {
        return null
    }
    const head = word.slice(0, percent)
    return Object.keys(ctx.env).sort().map(name => ({
        match: name,
        insert: `${head}%${name}%`,
        label: `%${name}%`,
        kind: 'envvar' as CompletionKind,
        description: (ctx.env[name] ?? '').slice(0, 80),
    }))
}

function flagItems (flags: Record<string, string>): (CompletionItem & { match: string })[] {
    return Object.entries(flags).map(([flag, description]) => ({ match: flag, insert: flag, label: flag, kind: 'flag' as CompletionKind, description }))
}

export async function complete (line: string, cursor: number, ctx: CompletionContext): Promise<CompletionResult> {
    const word = wordAt(line, cursor)
    const prefix = word.prefix
    const result = (items: (CompletionItem & { match: string })[], matchPrefix = prefix): CompletionResult => ({
        start: word.start,
        end: word.end,
        prefix,
        items: rankAndSort(items, matchPrefix, ctx.matching),
    })

    // %VAR completion anywhere
    const env = envItems(prefix, ctx)
    if (env) {
        return result(env, prefix.slice(prefix.lastIndexOf('%') + 1))
    }

    const filePrefix = prefix.slice(Math.max(prefix.lastIndexOf('\\'), prefix.lastIndexOf('/')) + 1)

    if (word.kind === 'command') {
        if (/[\\/]/.test(prefix) || prefix.startsWith('.')) {
            return result(await fileItems(prefix, ctx, { executablesAndDirs: true }), filePrefix)
        }
        const items: (CompletionItem & { match: string })[] = []
        for (const [name, macro] of Object.entries(ctx.aliases)) {
            items.push({ match: name, insert: name, label: name, kind: 'alias', description: macro })
        }
        for (const [name, description] of Object.entries(CMD_BUILTINS)) {
            items.push({ match: name, insert: name, label: name, kind: 'builtin', description })
        }
        for (const exe of ctx.executables()) {
            items.push({ match: exe.name, insert: quoteForCmd(exe.name, false), label: exe.name, kind: 'executable', description: exe.file })
        }
        return result(items)
    }

    if (word.kind === 'target') {
        return result(await fileItems(prefix, ctx), filePrefix)
    }

    const command = (word.command ?? '').replace(/^@/, '')
    const isFlag = /^[-/]/.test(prefix) && !/[\\]/.test(prefix) && !/^\/[^/]*\//.test(prefix)

    // cmd built-ins
    if (Object.prototype.hasOwnProperty.call(CMD_BUILTINS, command)) {
        const flags = BUILTIN_FLAGS[command] ?? {}
        if (isFlag) {
            return result(flagItems(Object.fromEntries(Object.entries(flags).filter(([f]) => f.startsWith('/')))))
        }
        const words = flagItems(Object.fromEntries(Object.entries(flags).filter(([f]) => !f.startsWith('/'))))
            .map(item => ({ ...item, kind: 'value' as CompletionKind }))
        const files = await fileItems(prefix, ctx, { dirsOnly: DIRECTORY_COMMANDS.has(command) })
        return result([...words.filter(w => w.match.startsWith(prefix.toLowerCase())), ...files], prefix.includes('\\') || prefix.includes('/') ? filePrefix : prefix)
    }

    // CLI grammars
    const grammar = command ? resolveGrammar(command, word.args) : null
    if (grammar) {
        const { node, positionalAfter } = grammar
        if (isFlag && node.flags) {
            return result(flagItems(node.flags))
        }
        const items: (CompletionItem & { match: string })[] = []
        if (node.subcommands && positionalAfter === 0) {
            for (const [name, value] of Object.entries(node.subcommands)) {
                const description = typeof value === 'string' ? value : value.description
                items.push({ match: name, insert: name, label: name, kind: 'subcommand', description })
            }
        }
        const generator = node.args ?? (node.subcommands && positionalAfter === 0 ? 'none' : 'files')
        if (generator === 'files' || generator === 'dirs') {
            items.push(...await fileItems(prefix, ctx, { dirsOnly: generator === 'dirs' }))
            return result(items, /[\\/]/.test(prefix) ? filePrefix : prefix)
        }
        if (generator !== 'none') {
            const generated = await ctx.generate(generator, ctx.cwd)
            items.push(...generated.map(g => ({ ...g, match: g.label })))
        }
        return result(items)
    }

    return result(await fileItems(prefix, ctx), filePrefix)
}

/** Longest common prefix of the items' insert texts (case-insensitive, first item's casing) */
export function commonPrefix (items: CompletionItem[]): string {
    if (!items.length) {
        return ''
    }
    let common = items[0].insert
    for (const item of items.slice(1)) {
        let i = 0
        const a = common.toLowerCase()
        const b = item.insert.toLowerCase()
        while (i < a.length && i < b.length && a[i] === b[i]) {
            i++
        }
        common = common.slice(0, i)
    }
    // never stop inside an opening quote with nothing after it
    return common === '"' ? '' : common
}
