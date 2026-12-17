import * as fs from 'fs'
import * as path from 'path'
import { Subscription } from 'rxjs'
import { ConfigService, PlatformService } from 'ghostshell-core'
import { BaseTerminalTabComponent, BaseSession, SessionMiddleware } from 'ghostshell-terminal'
import { LineEditor } from '../engine/lineEditor'
import { InputEvent, parseInput, looksLikeMultilinePaste } from '../engine/keys'
import { tokenize } from '../engine/tokenizer'
import { complete, commonPrefix, CompletionResult, CompletionItem, CompletionContext, DirEntry } from '../engine/completion'
import { expandAliases, findAlias } from '../engine/aliases'
import { CMD_BUILTINS } from '../engine/builtins'
import { SearchResult } from '../engine/history'
import { HistoryService } from '../services/history.service'
import { ExecutablesService } from '../services/executables.service'
import { GeneratorsService, GitInfo } from '../services/generators.service'
import { OverlayView, Cell, RenderModel, layout } from './view'

export type GhostLineState = 'idle' | 'editing' | 'running'

export interface GhostLineDiagnostics {
    state: GhostLineState
    cwd: string | null
    commands: number
    /** keystroke handling latency, ms */
    p50: number
    p95: number
}

/** Tabby's delete-next-word hotkey sends both readline and Windows sequences in one chunk */
const DELETE_NEXT_WORD_HOTKEY = '\x1bd\x1b[3;5~'

/** Re-encode an input event for the shell (type-ahead after a mid-chunk submit) */
function serialize (ev: InputEvent): string {
    switch (ev.type) {
        case 'text': return ev.text
        case 'passthrough': return ev.data
        case 'ctrl': return ev.char.length === 1 && ev.char >= 'a' && ev.char <= 'z' ? String.fromCharCode(ev.char.charCodeAt(0) - 0x60) : ''
        case 'alt': return '\x1b' + ev.char
        case 'key': {
            const map: Record<string, string> = {
                enter: '\r', tab: '\t', backspace: '\x7f', escape: '\x1b', 'delete': '\x1b[3~',
                left: '\x1b[D', right: '\x1b[C', up: '\x1b[A', down: '\x1b[B', home: '\x1b[H', end: '\x1b[F',
            }
            return map[ev.name] ?? ''
        }
    }
}

/** Last in the session's middleware stack: sees keystrokes before anything else */
class GhostLineMiddleware extends SessionMiddleware {
    constructor (private owner: GhostLineSession) {
        super()
    }

    feedFromTerminal (data: Buffer): void {
        if (!this.owner.handleInput(data)) {
            super.feedFromTerminal(data)
        }
    }

    sendToShell (data: string): void {
        this.outputToSession.next(Buffer.from(data, 'utf-8'))
    }
}

/** Directory listing for completion; junctions and directory symlinks count as directories */
async function readDirEntries (dir: string): Promise<DirEntry[]> {
    const items = await fs.promises.readdir(dir, { withFileTypes: true })
    return Promise.all(items.map(async item => {
        let isDir = item.isDirectory()
        if (!isDir && item.isSymbolicLink()) {
            isDir = await fs.promises.stat(path.join(dir, item.name)).then(s => s.isDirectory(), () => false)
        }
        return { name: item.name, isDir }
    }))
}

const unquoted = (text: string) => text.replace(/"/g, '')

function formatDuration (ms: number): string {
    if (ms < 1000) {
        return `${ms} ms`
    }
    if (ms < 60000) {
        return `${(ms / 1000).toFixed(ms < 10000 ? 1 : 0)} s`
    }
    const m = Math.floor(ms / 60000)
    const s = Math.round(ms % 60000 / 1000)
    return `${m}m ${s}s`
}

/**
 * GhostLine Overlay Mode for one terminal (F-401-R03): while cmd.exe waits at a
 * GhostLine prompt, keystrokes are edited locally and the accepted line is sent
 * through the PTY. No code runs inside cmd.exe.
 */
export class GhostLineSession {
    state: GhostLineState = 'idle'
    readonly editor = new LineEditor()
    commandsRun = 0
    latencies: number[] = []

    private view: OverlayView | null = null
    private middleware: GhostLineMiddleware | null = null
    private session: BaseSession | null = null
    private subs: Subscription[] = []
    private disposables: { dispose: () => void }[] = []
    private menu: { result: CompletionResult, selected: number } | null = null
    private search: { query: string, results: SearchResult[], selected: number, original: string } | null = null
    private historyNav: { matches: string[], index: number, original: string } | null = null
    private lastArg: { n: number, start: number, end: number } | null = null
    private suggestion: string | null = null
    private pendingRestore: string | null = null
    private lastSubmit: { id: string, time: number } | null = null
    private lastDuration: number | null = null
    private git: GitInfo | null = null
    private completionToken = 0
    private hint: string | null = null
    private hintTimer: any = null
    private cursorHidden = false
    private reportedCwd: string | null = null
    private sessionSubs: Subscription[] = []

    constructor (
        private tab: BaseTerminalTabComponent<any>,
        private config: ConfigService,
        private platform: PlatformService,
        private history: HistoryService,
        private executables: ExecutablesService,
        private generators: GeneratorsService,
    ) { }

    // ----------------------------------------------------------------- set up

    /** re-read on every call: handlers called in between may submit the line */
    private get isEditing (): boolean {
        return this.state === 'editing'
    }

    private get xterm (): any {
        return (this.tab.frontend as any)?.xterm
    }

    private get settings (): any {
        return this.config.store.ghostline ?? {}
    }

    get enabled (): boolean {
        return (this.settings.mode ?? 'overlay') !== 'off'
    }

    /** Directory from this CMD launch only */
    get cwd (): string | null {
        return this.reportedCwd
    }

    get title (): string {
        return this.tab.title
    }

    attach (): void {
        const xterm = this.xterm
        if (!xterm) {
            return
        }
        this.disposables.push(xterm.parser.registerOscHandler(133, (data: string) => {
            this.onMark(data)
            return false
        }))
        this.disposables.push(xterm.onWriteParsed(() => this.onWriteParsed()))
        this.disposables.push(xterm.onScroll(() => this.render()))
        this.disposables.push(xterm.onResize(() => this.render()))
        this.disposables.push(xterm.onRender(() => this.render()))
        this.subs.push(this.tab.sessionChanged$.subscribe(session => this.bindSession(session)))
        this.subs.push(this.history.reset$.subscribe(() => {
            this.historyNav = this.search = this.lastArg = this.pendingRestore = this.menu = this.lastSubmit = this.suggestion = null
            this.completionToken++
            this.editor.forget()
            this.render()
        }))
        this.subs.push(this.executables.changed$.subscribe(() => this.render()))
        this.subs.push(this.config.changed$.subscribe(() => {
            if (this.state === 'editing' && !this.enabled) {
                this.leaveEditing()
                this.state = 'idle'
            } else {
                this.render()
            }
        }))
        this.bindSession(this.tab.session)
    }

    private bindSession (session: BaseSession | null): void {
        if (session === this.session) {
            return
        }
        if (this.session && this.middleware) {
            this.session.middleware.remove(this.middleware)
        }
        this.leaveEditing()
        this.state = 'idle'
        for (const s of this.sessionSubs) {
            s.unsubscribe()
        }
        this.sessionSubs = []
        this.editor.forget()
        this.lastSubmit = null
        this.completionToken++
        this.session = session
        this.middleware = null
        this.reportedCwd = null
        if (session) {
            this.middleware = new GhostLineMiddleware(this)
            session.middleware.push(this.middleware)
        }
    }

    dispose (): void {
        this.leaveEditing()
        if (this.session && this.middleware) {
            this.session.middleware.remove(this.middleware)
        }
        for (const d of this.disposables) {
            d.dispose()
        }
        for (const s of [...this.subs, ...this.sessionSubs]) {
            s.unsubscribe()
        }
        this.view?.dispose()
        this.view = null
    }

    // ------------------------------------------------------------ prompt marks

    /** recent state transitions, for diagnostics */
    readonly trace: string[] = []

    private log (event: string): void {
        this.trace.push(`${Date.now() % 100000} ${event} [${this.state}]`)
        if (this.trace.length > 40) {
            this.trace.shift()
        }
    }

    private get scope (): string {
        return JSON.stringify(['cmd', this.tab.profile?.id])
    }

    private onMark (data: string): void {
        const session = this.session as any
        const launch = session?.ghostLineLaunch
        if (!launch || !this.enabled || this.tab.profile?.type !== 'local' || !data.startsWith('B;ghostline;' + launch + ';')) { return }
        const cwd = data.split(';').slice(3).join(';')
        if (!/^[a-z]:[\\/]/i.test(cwd) || /[\x00-\x1f]/.test(cwd)) { return }
        this.log('local prompt')
        this.onCommandFinished()
        this.reportedCwd = cwd
        this.startEditing()
    }

    private onCommandFinished (): void {
        if (!this.lastSubmit) {
            return
        }
        const duration = Date.now() - this.lastSubmit.time
        this.lastDuration = duration
        this.history.finish(this.lastSubmit.id, duration)
        this.lastSubmit = null
    }

    private startEditing (): void {
        this.state = 'editing'
        this.editor.reset()
        this.menu = this.search = this.historyNav = this.lastArg = null
        this.suggestion = null
        if (this.pendingRestore) {
            this.editor.setBuffer(this.pendingRestore, this.pendingRestore.length, false)
            this.pendingRestore = null
        }
        this.setCursorHidden(true)
        this.executables.ensureFresh()
        this.refreshGit()
        this.render()
    }

    private leaveEditing (): void {
        this.menu = this.search = this.historyNav = null
        this.suggestion = null
        this.view?.hide()
        this.setVirtualCursor(null)
        this.setCursorHidden(false)
    }

    private setCursorHidden (hidden: boolean): void {
        if (this.cursorHidden === hidden || !this.xterm) {
            return
        }
        this.cursorHidden = hidden
        this.xterm.write(hidden ? '\x1b[?25l' : '\x1b[?25h')
    }

    private onWriteParsed (): void {
        if (this.state !== 'editing') {
            return
        }
        // ConPTY repaints (resize) re-show the cursor; keep it hidden while editing
        if (!this.xterm?._core?.coreService?.isCursorHidden) {
            this.cursorHidden = false
            this.setCursorHidden(true)
        }
        this.render()
    }

    private refreshGit (): void {
        if (this.settings.prompt?.gitStatus === false) {
            this.git = null
            return
        }
        const cwd = this.cwd
        const session = this.session
        this.git = null
        this.generators.gitInfo(cwd).then(info => {
            if (this.cwd !== cwd || this.session !== session || this.state !== 'editing') { return }
            this.git = info
            this.render()
        })
    }

    // ------------------------------------------------------------------ input

    /** Returns false to let the keystrokes through to the shell unchanged */
    handleInput (data: Buffer): boolean {
        if (this.state !== 'editing') {
            return false
        }
        // never record what was typed (passwords at program prompts pass through here too)
        this.log(`input ${data.length}b`)
        const started = performance.now()
        const text = data.toString('utf-8')
        try {
            if (text === DELETE_NEXT_WORD_HOTKEY) {
                this.editor.killWordForward()
            } else if (looksLikeMultilinePaste(text)) {
                this.paste(text)
            } else {
                const events = parseInput(text)
                for (let i = 0; i < events.length; i++) {
                    if (!this.isEditing) {
                        // the line was submitted mid-chunk: the rest is type-ahead for the shell
                        this.middleware?.sendToShell(events.slice(i).map(serialize).join(''))
                        break
                    }
                    this.dispatch(events[i])
                }
            }
        } catch (e) {
            console.error('GhostLine: input handling failed, falling back to the shell', e)
            this.middleware?.sendToShell(this.editor.buffer)
            this.state = 'running'
            this.leaveEditing()
            return true
        }
        if (this.isEditing) {
            this.afterEdit()
        }
        this.latencies.push(performance.now() - started)
        if (this.latencies.length > 200) {
            this.latencies.shift()
        }
        return true
    }

    private get keymap (): 'windows' | 'emacs' {
        return this.settings.keymap === 'emacs' ? 'emacs' : 'windows'
    }

    private dispatch (ev: InputEvent): void {
        if (ev.type === 'passthrough') {
            this.middleware?.sendToShell(ev.data)
            return
        }
        if (this.search && this.searchKey(ev)) {
            return
        }
        if (this.menu && this.menuKey(ev)) {
            return
        }
        const e = this.editor
        let keepHistoryNav = false
        let keepLastArg = false

        if (ev.type === 'text') {
            e.insert(ev.text)
        } else if (ev.type === 'ctrl') {
            switch (ev.char) {
                case 'a':
                    if (this.keymap === 'emacs') {
                        e.home()
                    } else {
                        e.selectAll()
                    }
                    break
                case 'e': this.endKey(false); break
                case 'b': e.left(); break
                case 'f': this.forwardChar(false); break
                case 'd': e.deleteForward(); break
                case 'k': e.killToEnd(); break
                case 'u': e.killToStart(); break
                case 'w': e.killShellWordBackward(); break
                case 'y':
                    if (this.keymap === 'emacs') {
                        e.yank()
                    } else {
                        e.redo()
                    }
                    break
                case 'z': case '_': e.undo(); break
                case 't': e.transposeChars(); break
                case 'p': this.historyPrev(); keepHistoryNav = true; break
                case 'n': this.historyNext(); keepHistoryNav = true; break
                case 'r': case 's': this.openSearch(); break
                case 'l': this.clearScreen(); return
                case 'c': this.cancel(); return
                case 'g': this.closePopups(); break
                case 'v': this.pasteClipboard(); break
                case 'x': this.cutSelection(); break
                case 'j': case 'm': this.accept(); return
                default: break
            }
        } else if (ev.type === 'alt') {
            switch (ev.char.toLowerCase()) {
                case 'b': e.wordLeftMove(); break
                case 'f': this.forwardWord(false); break
                case 'd': e.killWordForward(); break
                case 'y':
                    if (this.keymap === 'emacs') {
                        e.yankPop()
                    } else {
                        e.yank()
                    }
                    break
                case 'u': e.upcaseWord(); break
                case 'l': e.downcaseWord(); break
                case 'c': e.capitalizeWord(); break
                case 't': e.transposeWords(); break
                case 'z': e.redo(); break
                case 'w': e.killLine(); break
                case '.': case '_': this.insertLastArgument(); keepLastArg = true; break
                default: break
            }
        } else {
            const sel = ev.shift
            switch (ev.name) {
                case 'enter':
                    if (ev.alt) {
                        e.insert('\n')
                        break
                    }
                    this.accept()
                    return
                case 'tab': this.onTab(ev.shift); return
                case 'backspace':
                    if (ev.ctrl || ev.alt) {
                        e.killWordBackward()
                    } else {
                        e.deleteBackward()
                    }
                    break
                case 'delete':
                    if (ev.ctrl) {
                        e.killWordForward()
                    } else if (ev.shift && e.hasSelection) {
                        this.cutSelection()
                    } else {
                        e.deleteForward()
                    }
                    break
                case 'left':
                    if (ev.ctrl || ev.alt) {
                        e.wordLeftMove(sel)
                    } else {
                        e.left(sel)
                    }
                    break
                case 'right':
                    if (ev.ctrl || ev.alt) {
                        this.forwardWord(sel)
                    } else {
                        this.forwardChar(sel)
                    }
                    break
                case 'home': e.home(sel); break
                case 'end': this.endKey(sel); break
                case 'up':
                    if (!e.lineUp()) {
                        this.historyPrev()
                    }
                    keepHistoryNav = true
                    break
                case 'down':
                    if (!e.lineDown()) {
                        this.historyNext()
                    }
                    keepHistoryNav = true
                    break
                case 'escape': this.escape(); keepHistoryNav = false; break
                case 'insert':
                    if (ev.shift) {
                        this.pasteClipboard()
                    } else {
                        e.overwrite = !e.overwrite
                    }
                    break
                case 'f3': this.recallLast(); break
                case 'f7': this.openSearch(); break
                case 'f8': this.historyPrev(); keepHistoryNav = true; break
                default: break
            }
        }
        if (!keepHistoryNav) {
            this.historyNav = null
        }
        if (!keepLastArg) {
            this.lastArg = null
        }
    }

    private forwardChar (select: boolean): void {
        if (!select && this.editor.atEnd && this.suggestion) {
            this.editor.setBuffer(this.suggestion)
            return
        }
        this.editor.right(select)
    }

    private forwardWord (select: boolean): void {
        if (!select && this.editor.atEnd && this.suggestion) {
            const rest = this.suggestion.slice(this.editor.buffer.length)
            const m = /^\s*\S+/.exec(rest)
            this.editor.insert(m ? m[0] : rest)
            return
        }
        this.editor.wordRightMove(select)
    }

    private endKey (select: boolean): void {
        if (!select && this.editor.atEnd && this.suggestion) {
            this.editor.setBuffer(this.suggestion)
            return
        }
        this.editor.end(select)
    }

    private escape (): void {
        if (this.historyNav) {
            this.editor.setBuffer(this.historyNav.original, undefined, false)
            this.historyNav = null
            return
        }
        if (this.editor.hasSelection) {
            this.editor.anchor = null
            return
        }
        if (this.editor.buffer) {
            this.editor.setBuffer('')
        }
    }

    // ------------------------------------------------------------ submission

    private accept (): void {
        const line = this.editor.buffer
        const aliases = this.settings.aliasesEnabled === false ? {} : this.settings.aliases ?? {}
        const expanded = line.split('\n').map(l => expandAliases(l, aliases)).join('\n')
        this.submit(line, expanded)
    }

    private submit (line: string, payload: string): void {
        this.log(`submit ${payload.length} chars`)
        this.state = 'running'
        this.leaveEditing()
        if (line.trim()) {
            const now = Date.now()
            const added = this.history.record({ command: line, scope: this.scope, time: now, cwd: this.cwd ?? undefined, profile: this.tab.profile?.id })
            this.lastSubmit = added?.id ? { id: added.id, time: now } : null
            this.session?.oscProcessor.reportCommandMark({ kind: 'command-executed', commandLine: added?.command ?? '', timestamp: now })
            this.commandsRun++
        }
        this.executables.invalidate()
        this.middleware?.sendToShell(payload.split('\n').map(l => l + '\r').join(''))
    }

    private cancel (): void {
        if (this.editor.hasSelection) {
            this.platform.setClipboard({ text: this.editor.selectedText })
            this.editor.anchor = null
            return
        }
        if (this.menu !== null || this.search !== null) {
            this.closePopups()
            return
        }
        this.state = 'running'
        this.leaveEditing()
        this.middleware?.sendToShell('\x03')
    }

    private clearScreen (): void {
        this.pendingRestore = this.editor.buffer
        this.state = 'running'
        this.leaveEditing()
        this.middleware?.sendToShell('cls\r')
    }

    private paste (text: string): void {
        const normalized = text.replace(/\r\n?/g, '\n').replace(/\n+$/, '')
        if (this.settings.pasteMode === 'execute' && normalized.includes('\n')) {
            this.submit(this.editor.buffer + normalized, this.editor.buffer + normalized)
            return
        }
        this.editor.insert(normalized)
    }

    private async pasteClipboard (): Promise<void> {
        const text = await Promise.resolve(this.platform.readClipboard()).catch(() => '')
        if (text) {
            this.paste(text)
        }
    }

    private cutSelection (): void {
        const text = this.editor.cutSelection()
        if (text) {
            this.platform.setClipboard({ text })
        }
    }

    // ---------------------------------------------------------------- history

    private historyPrev (): void {
        this.historyNav ??= { matches: this.history.store.prefixMatches(this.editor.buffer, this.scope), index: -1, original: this.editor.buffer }
        const nav = this.historyNav
        if (nav.index + 1 < nav.matches.length) {
            nav.index++
            this.editor.setBuffer(nav.matches[nav.index], undefined, false)
        } else {
            this.flashHint(nav.matches.length ? 'oldest match' : 'no history')
        }
    }

    private historyNext (): void {
        const nav = this.historyNav
        if (!nav) {
            return
        }
        if (nav.index > 0) {
            nav.index--
            this.editor.setBuffer(nav.matches[nav.index], undefined, false)
        } else if (nav.index === 0) {
            nav.index = -1
            this.editor.setBuffer(nav.original, undefined, false)
        }
    }

    private recallLast (): void {
        const entries = this.history.store.entries.filter(e => e.scope === this.scope)
        if (entries.length) {
            this.editor.setBuffer(entries[entries.length - 1].command)
        }
    }

    private insertLastArgument (): void {
        const n = this.lastArg ? this.lastArg.n + 1 : 0
        const arg = this.history.store.lastArgument(n, this.scope) ?? (n > 0 ? this.history.store.lastArgument(0, this.scope) : null)
        if (!arg) {
            return
        }
        if (this.lastArg) {
            this.editor.replaceRange(this.lastArg.start, this.lastArg.end, arg)
        } else {
            this.editor.insert(arg)
        }
        const end = this.editor.cursor
        this.lastArg = { n: this.history.store.lastArgument(n, this.scope) ? n : 0, start: end - arg.length, end }
    }

    private openSearch (): void {
        if (this.search) {
            this.search.selected = Math.min(this.search.selected + 1, Math.max(0, this.search.results.length - 1))
            return
        }
        const query = this.editor.selectedText
        this.search = { query, results: this.history.store.search(query, { limit: 200, scope: this.scope }), selected: 0, original: this.editor.buffer }
        this.menu = null
    }

    private searchKey (ev: InputEvent): boolean {
        const s = this.search!
        const refresh = () => {
            s.results = this.history.store.search(s.query, { limit: 200, scope: this.scope })
            s.selected = 0
        }
        const acceptSelected = () => {
            const hit = s.selected < s.results.length ? s.results[s.selected] : null
            this.search = null
            if (hit) {
                this.editor.setBuffer(hit.entry.command)
            }
        }
        if (ev.type === 'text') {
            s.query += ev.text
            refresh()
            return true
        }
        if (ev.type === 'ctrl') {
            if (ev.char === 'r') {
                s.selected = Math.min(s.selected + 1, Math.max(0, s.results.length - 1))
                return true
            }
            if (ev.char === 's') {
                s.selected = Math.max(0, s.selected - 1)
                return true
            }
            if (ev.char === 'g' || ev.char === 'c') {
                this.search = null
                return true
            }
            if (ev.char === 'm' || ev.char === 'j') {
                acceptSelected()
                return true
            }
            acceptSelected()
            return false
        }
        if (ev.type === 'key') {
            switch (ev.name) {
                case 'backspace':
                    s.query = s.query.slice(0, -1)
                    refresh()
                    return true
                case 'up': case 'tab':
                    s.selected = Math.min(s.selected + 1, Math.max(0, s.results.length - 1))
                    return true
                case 'down':
                    s.selected = Math.max(0, s.selected - 1)
                    return true
                case 'escape':
                    this.search = null
                    return true
                case 'enter':
                case 'right':
                case 'end':
                    acceptSelected()
                    return true
                default:
                    acceptSelected()
                    return false
            }
        }
        acceptSelected()
        return false
    }

    // ------------------------------------------------------------- completion

    private completionContext (): CompletionContext {
        const s = this.settings.completion ?? {}
        return {
            cwd: this.cwd,
            env: process.env,
            aliases: this.settings.aliasesEnabled === false ? {} : this.settings.aliases ?? {},
            executables: () => this.executables.list(),
            readdir: readDirEntries,
            generate: (generator, cwd) => this.generators.generate(generator, cwd),
            matching: s.matching ?? 'substring',
            pathExt: this.executables.pathExt,
            showHidden: !!s.showHidden,
            homedir: process.env.USERPROFILE,
        }
    }

    /** Tab / Shift+Tab */
    private onTab (reverse: boolean): void {
        if (this.menu) {
            this.moveMenu(reverse ? -1 : 1)
            this.render()
            return
        }
        this.runCompletion(false)
    }

    private runCompletion (refreshOnly: boolean): void {
        const token = ++this.completionToken
        const line = this.editor.buffer
        const cursor = this.editor.cursor
        complete(line, cursor, this.completionContext()).then(result => {
            if (token !== this.completionToken || this.state !== 'editing' || this.editor.buffer !== line || this.editor.cursor !== cursor) {
                return
            }
            const popup = this.settings.completion?.popup ?? 'auto'
            if (refreshOnly) {
                this.menu = result.items.length > 1 ? { result, selected: 0 } : null
                if (this.menu) {
                    this.suggestion = null
                }
                this.render()
                return
            }
            if (!result.items.length) {
                this.flashHint('no completions')
                this.render()
                return
            }
            if (result.items.length === 1) {
                this.applyCompletion(result, result.items[0])
                this.afterEdit()
                return
            }
            // first Tab extends the word to what all candidates share; the next one lists them
            const common = unquoted(commonPrefix(result.items))
            const typed = unquoted(line.slice(result.start, result.end))
            if (common.length > typed.length && common.toLowerCase().startsWith(typed.toLowerCase())) {
                const quote = commonPrefix(result.items).startsWith('"') ? '"' : ''
                this.editor.replaceRange(result.start, result.end, quote + common)
                if (popup === 'always') {
                    this.runCompletion(true)
                }
                this.afterEdit()
                return
            }
            if (popup === 'never') {
                this.flashHint(`${result.items.length} matches`)
                this.render()
                return
            }
            this.menu = { result, selected: 0 }
            this.suggestion = null
            this.render()
        }, e => {
            console.warn('GhostLine completion failed', e)
        })
    }

    private applyCompletion (result: CompletionResult, item: CompletionItem): void {
        const after = this.editor.buffer[result.end]
        const space = (item.keepOpen ?? false) || after === ' ' ? '' : ' '
        this.editor.replaceRange(result.start, result.end, item.insert + space)
        this.menu = null
    }

    private moveMenu (delta: number): void {
        const menu = this.menu!
        const n = menu.result.items.length
        menu.selected = (menu.selected + delta + n) % n
    }

    private menuKey (ev: InputEvent): boolean {
        const menu = this.menu!
        if (ev.type === 'key') {
            switch (ev.name) {
                case 'down': this.moveMenu(1); return true
                case 'up': this.moveMenu(-1); return true
                case 'pagedown': this.moveMenu(this.maxMenuRows); return true
                case 'pageup': this.moveMenu(-this.maxMenuRows); return true
                case 'enter': {
                    const item = menu.result.items[menu.selected]
                    this.applyCompletion(menu.result, item)
                    if (item.keepOpen) {
                        this.runCompletion(true)
                    }
                    return true
                }
                case 'escape':
                    this.menu = null
                    return true
                default:
                    break
            }
        }
        if (ev.type === 'ctrl' && (ev.char === 'n' || ev.char === 'p')) {
            this.moveMenu(ev.char === 'n' ? 1 : -1)
            return true
        }
        if (ev.type === 'ctrl' && ev.char === 'g') {
            this.menu = null
            return true
        }
        if (ev.type === 'text' || ev.type === 'key' && ev.name === 'backspace') {
            // live filtering: edit, then refresh the menu
            this.menu = null
            if (ev.type === 'text') {
                this.editor.insert(ev.text)
            } else {
                this.editor.deleteBackward()
            }
            if (!/\s/.test(ev.type === 'text' ? ev.text : '')) {
                this.runCompletion(true)
            }
            return true
        }
        this.menu = null
        return false
    }

    private get maxMenuRows (): number {
        return Math.max(3, this.settings.completion?.maxPopupRows ?? 12)
    }

    private closePopups (): void {
        this.menu = null
        this.search = null
    }

    private flashHint (text: string): void {
        this.hint = text
        clearTimeout(this.hintTimer)
        this.hintTimer = setTimeout(() => {
            this.hint = null
            this.render()
        }, 1400)
    }

    // -------------------------------------------------------------- rendering

    private afterEdit (): void {
        const e = this.editor
        const auto = this.settings.autosuggest?.enabled !== false
        this.suggestion = auto && e.atEnd && !e.hasSelection && !this.menu && !this.search && e.buffer && !e.buffer.includes('\n')
            ? this.history.store.suggest(e.buffer, this.settings.autosuggest?.strategy?.includes?.('history-cwd') === false ? null : this.cwd, this.scope)
            : null
        this.render()
    }

    private commandClass (word: string): string {
        const name = word.replace(/^@/, '')
        const lower = name.toLowerCase()
        if (this.settings.aliasesEnabled !== false && findAlias(this.settings.aliases ?? {}, name) !== null) {
            return 'gl-alias'
        }
        if (Object.prototype.hasOwnProperty.call(CMD_BUILTINS, lower)) {
            return 'gl-builtin'
        }
        switch (this.executables.status(name, this.cwd)) {
            case 'found': return 'gl-exe'
            case 'missing': return 'gl-unknown'
            default: return 'gl-cmd'
        }
    }

    private classes (line: string): string[] {
        const cls = new Array<string>(line.length).fill('')
        if (this.settings.highlight?.enabled === false) {
            return cls
        }
        const { tokens, spans } = tokenize(line)
        for (const t of tokens) {
            let c = ''
            switch (t.kind) {
                case 'command': c = this.commandClass(t.value); break
                case 'flag': c = 'gl-flag'; break
                case 'redirect': case 'separator': case 'paren': c = 'gl-op'; break
                case 'target': c = 'gl-target'; break
                case 'argument': c = 'gl-arg'; break
                default: break
            }
            for (let i = t.start; i < t.end; i++) {
                cls[i] = c
            }
        }
        for (const s of spans) {
            for (let i = s.start; i < s.end && i < line.length; i++) {
                cls[i] += ` gl-${s.kind}`
            }
        }
        return cls
    }

    private buildCells (wcwidth: (cp: number) => number): { cells: Cell[], caret: number, wordCell: (index: number) => number } {
        const e = this.editor
        const line = e.buffer
        const cls = this.classes(line)
        const sel = e.selection
        const cells: Cell[] = []
        const indexToCell: number[] = []
        let i = 0
        while (i < line.length) {
            const cp = line.codePointAt(i)!
            const len = cp > 0xffff ? 2 : 1
            indexToCell[i] = cells.length
            if (len === 2) {
                indexToCell[i + 1] = cells.length
            }
            const ch = line.slice(i, i + len)
            const selected = sel && i >= sel[0] && i < sel[1] ? ' gl-selected' : ''
            if (wcwidth(cp) === 0 && cells.length && cp >= 32) {
                cells[cells.length - 1].ch += ch
                i += len
                continue
            }
            cells.push({ ch, cls: (cls[i] || 'gl-arg') + selected, w: ch === '\n' ? 0 : Math.max(1, wcwidth(cp)) })
            i += len
        }
        indexToCell[line.length] = cells.length
        if (this.suggestion && e.atEnd) {
            for (const ch of this.suggestion.slice(line.length)) {
                cells.push({ ch, cls: 'gl-suggest', w: Math.max(1, wcwidth(ch.codePointAt(0)!)) })
            }
        }
        return { cells, caret: indexToCell[e.cursor] ?? cells.length, wordCell: (index: number) => indexToCell[index] ?? cells.length }
    }

    private setVirtualCursor (pos: { col: number, row: number } | null): void {
        const frontend: any = this.tab.frontend
        if (frontend) {
            frontend.virtualCursor = pos
        }
    }

    render (): void {
        if (this.state !== 'editing') {
            this.view?.hide()
            return
        }
        const xterm = this.xterm
        const core = xterm?._core
        const cell = core?._renderService?.dimensions?.css?.cell
        const screen: HTMLElement | undefined = core?.screenElement ?? xterm?.element?.querySelector('.xterm-screen')
        if (!xterm || !cell?.width || !screen) {
            return
        }
        this.view ??= new OverlayView(screen)
        const buffer = xterm.buffer.active
        const anchorRow = buffer.baseY + buffer.cursorY - buffer.viewportY
        if (anchorRow < 0 || anchorRow >= xterm.rows) {
            this.view.hide()
            return
        }
        const unicode = core.unicodeService
        const wcwidth = (cp: number) => unicode?.wcwidth?.(cp) ?? 1
        const { cells, caret, wordCell } = this.buildCells(wcwidth)
        const t = xterm.options.theme ?? {}
        const reducedMotion = document.body.classList.contains('gs-reduced-motion') || document.body.classList.contains('no-animations')

        const model: RenderModel = {
            cols: xterm.cols,
            rows: xterm.rows,
            cellW: cell.width,
            cellH: cell.height,
            anchorRow,
            anchorCol: buffer.cursorX,
            cells,
            caret,
            caretStyle: xterm.options.cursorStyle === 'bar' ? 'bar' : xterm.options.cursorStyle === 'underline' ? 'underline' : 'block',
            caretBlink: !!xterm.options.cursorBlink && !reducedMotion,
            menu: this.menu ? {
                items: this.menu.result.items,
                selected: this.menu.selected,
                prefix: this.menu.result.prefix.slice(Math.max(this.menu.result.prefix.lastIndexOf('\\'), this.menu.result.prefix.lastIndexOf('/')) + 1).replace(/^%/, ''),
                wordCell: wordCell(this.menu.result.start),
                maxRows: this.maxMenuRows,
                showDescriptions: this.settings.completion?.showDescriptions !== false,
            } : null,
            search: this.search ? { query: this.search.query, results: this.search.results, selected: this.search.selected } : null,
            chip: this.chip(buffer, anchorRow, xterm.cols, wcwidth),
            font: {
                family: xterm.options.fontFamily,
                size: xterm.options.fontSize,
                weight: xterm.options.fontWeight ?? 'normal',
                letterSpacing: xterm.options.letterSpacing ?? 0,
            },
            colors: {
                fg: t.foreground ?? '#ccc',
                builtin: t.cyan ?? '#0ff',
                exe: t.green ?? '#0f0',
                alias: t.brightCyan ?? t.cyan ?? '#0ff',
                cmd: t.foreground ?? '#ccc',
                unknown: t.red ?? '#f00',
                flag: t.yellow ?? '#ff0',
                string: t.brightYellow ?? t.yellow ?? '#ff0',
                'var': t.magenta ?? '#f0f',
                op: t.brightMagenta ?? t.magenta ?? '#f0f',
                escape: t.brightBlack ?? '#888',
                target: t.brightBlue ?? t.blue ?? '#88f',
                suggest: t.brightBlack ?? '#888',
                caret: t.cursor ?? t.foreground ?? '#fff',
                'caret-fg': t.cursorAccent ?? '#000',
                selection: t.selectionBackground ?? 'rgba(128,128,128,.4)',
                accent: t.cyan ?? '#0ff',
            },
            hint: this.hint,
        }
        this.view.render(model)
        const { positions, end } = layout(model)
        const caretPos = positions[caret] ?? end
        this.setVirtualCursor({ col: caretPos.col, row: caretPos.row })
    }

    private chip (buffer: any, anchorRow: number, cols: number, wcwidth: (cp: number) => number): RenderModel['chip'] {
        const prompt = this.settings.prompt ?? {}
        const segments: { text: string, cls: string }[] = []
        if (this.git && prompt.gitStatus !== false) {
            segments.push({ text: `${this.git.detached ? '➦' : ''} ${this.git.head}`.trim(), cls: 'gl-chip-git' })
        }
        if (this.lastDuration !== null && prompt.duration !== false && this.lastDuration >= (prompt.durationThresholdMs ?? 2000)) {
            segments.push({ text: formatDuration(this.lastDuration), cls: 'gl-chip-time' })
        }
        if (prompt.layout === 'one' || !segments.length || anchorRow < 1) {
            return null
        }
        // only where the prompt's first line leaves room on the right
        const line = buffer.getLine(buffer.viewportY + anchorRow - 1)
        const used = line ? line.getTrimmedLength?.() ?? line.translateToString(true).length : cols
        const width = () => segments.reduce((n, s) => n + Array.from(s.text).reduce((sum, ch) => sum + wcwidth(ch.codePointAt(0)!), 0) + 3, 2)
        if (used + width() + 2 > cols && segments.length > 1) { segments.pop() }
        if (used + width() + 2 > cols) { return null }
        return { segments, row: anchorRow - 1 }
    }

    /** Snapshot for the settings diagnostics panel (F-412-R03) */
    diagnostics (): GhostLineDiagnostics {
        const sorted = [...this.latencies].sort((a, b) => a - b)
        const pick = (q: number) => sorted.length ? Math.round(sorted[Math.min(sorted.length - 1, Math.floor(q * sorted.length))] * 100) / 100 : 0
        return { state: this.state, cwd: this.cwd, commands: this.commandsRun, p50: pick(0.5), p95: pick(0.95) }
    }
}

