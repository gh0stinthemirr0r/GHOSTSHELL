/**
 * GhostLine line buffer and editing commands (F-402). Pure model, no I/O: the overlay
 * controller maps keys to these commands and renders the result.
 */

interface Snapshot {
    buffer: string
    cursor: number
}

type ActionKind = 'insert' | 'delete' | 'kill' | 'yank' | 'other'

const MAX_UNDO = 200
const MAX_KILL_RING = 30

const WORD_CHAR = /[\p{L}\p{N}_]/u

function isWordChar (ch: string | undefined): boolean {
    return ch !== undefined && WORD_CHAR.test(ch)
}

function isSpace (ch: string | undefined): boolean {
    return ch === ' ' || ch === '\t'
}

export class LineEditor {
    buffer = ''
    cursor = 0
    /** other end of the selection, or null */
    anchor: number | null = null
    overwrite = false

    private undoStack: Snapshot[] = []
    private redoStack: Snapshot[] = []
    private killRing: string[] = []
    private lastAction: ActionKind = 'other'
    private lastYank: { start: number, end: number, index: number } | null = null

    // ------------------------------------------------------------------ state

    get hasSelection (): boolean {
        return this.anchor !== null && this.anchor !== this.cursor
    }

    get selection (): [number, number] | null {
        if (!this.hasSelection) {
            return null
        }
        return [Math.min(this.anchor!, this.cursor), Math.max(this.anchor!, this.cursor)]
    }

    get selectedText (): string {
        const s = this.selection
        return s ? this.buffer.slice(s[0], s[1]) : ''
    }

    get atEnd (): boolean {
        return this.cursor >= this.buffer.length
    }

    /** Replace everything (history recall, completion of a whole line) */
    setBuffer (text: string, cursor = text.length, recordUndo = true): void {
        if (recordUndo && text !== this.buffer) {
            this.snapshot('other')
        }
        this.buffer = text
        this.cursor = Math.max(0, Math.min(cursor, text.length))
        this.anchor = null
        this.lastAction = 'other'
    }

    clear (): void {
        this.setBuffer('')
    }

    /** Reset history of edits for a new prompt */
    forget (): void {
        this.killRing = []
        this.reset()
    }

    reset (): void {
        this.buffer = ''
        this.cursor = 0
        this.anchor = null
        this.undoStack = []
        this.redoStack = []
        this.lastAction = 'other'
        this.lastYank = null
    }

    // ---------------------------------------------------------------- helpers

    private prevBoundary (pos: number): number {
        if (pos <= 0) {
            return 0
        }
        const code = this.buffer.charCodeAt(pos - 1)
        if (code >= 0xdc00 && code <= 0xdfff && pos >= 2) {
            const high = this.buffer.charCodeAt(pos - 2)
            if (high >= 0xd800 && high <= 0xdbff) {
                return pos - 2
            }
        }
        return pos - 1
    }

    private nextBoundary (pos: number): number {
        if (pos >= this.buffer.length) {
            return this.buffer.length
        }
        const code = this.buffer.charCodeAt(pos)
        if (code >= 0xd800 && code <= 0xdbff && pos + 1 < this.buffer.length) {
            return pos + 2
        }
        return pos + 1
    }

    private lineStart (pos = this.cursor): number {
        const i = this.buffer.lastIndexOf('\n', pos - 1)
        return i < 0 ? 0 : i + 1
    }

    private lineEnd (pos = this.cursor): number {
        const i = this.buffer.indexOf('\n', pos)
        return i < 0 ? this.buffer.length : i
    }

    wordLeft (pos = this.cursor): number {
        let p = pos
        while (p > 0 && !isWordChar(this.buffer[p - 1])) {
            p--
        }
        while (p > 0 && isWordChar(this.buffer[p - 1])) {
            p--
        }
        return p
    }

    wordRight (pos = this.cursor): number {
        let p = pos
        const n = this.buffer.length
        while (p < n && !isWordChar(this.buffer[p])) {
            p++
        }
        while (p < n && isWordChar(this.buffer[p])) {
            p++
        }
        return p
    }

    /** Start of the whitespace-delimited word before pos (unix-word-rubout) */
    shellWordLeft (pos = this.cursor): number {
        let p = pos
        while (p > 0 && isSpace(this.buffer[p - 1])) {
            p--
        }
        while (p > 0 && !isSpace(this.buffer[p - 1]) && this.buffer[p - 1] !== '\n') {
            p--
        }
        return p
    }

    private snapshot (kind: ActionKind): void {
        const coalesce = kind === 'insert' && this.lastAction === 'insert'
        if (!coalesce) {
            this.undoStack.push({ buffer: this.buffer, cursor: this.cursor })
            if (this.undoStack.length > MAX_UNDO) {
                this.undoStack.shift()
            }
        }
        this.redoStack = []
        this.lastAction = kind
    }

    private replace (start: number, end: number, text: string, kind: ActionKind): void {
        this.snapshot(kind)
        this.buffer = this.buffer.slice(0, start) + text + this.buffer.slice(end)
        this.cursor = start + text.length
        this.anchor = null
    }

    private kill (start: number, end: number, prepend: boolean): void {
        if (start >= end) {
            return
        }
        const text = this.buffer.slice(start, end)
        if (this.lastAction === 'kill' && this.killRing.length) {
            const top = this.killRing.length - 1
            this.killRing[top] = prepend ? text + this.killRing[top] : this.killRing[top] + text
        } else {
            this.killRing.push(text)
            if (this.killRing.length > MAX_KILL_RING) {
                this.killRing.shift()
            }
        }
        this.replace(start, end, '', 'kill')
        this.lastAction = 'kill'
    }

    private moveTo (pos: number, select: boolean): void {
        if (select) {
            this.anchor ??= this.cursor
        } else {
            this.anchor = null
        }
        this.cursor = Math.max(0, Math.min(pos, this.buffer.length))
        this.lastAction = 'other'
    }

    // ---------------------------------------------------------------- editing

    insert (text: string): void {
        const sel = this.selection
        if (sel) {
            this.replace(sel[0], sel[1], text, 'other')
            return
        }
        let end = this.cursor
        if (this.overwrite && !text.includes('\n')) {
            for (let i = 0; i < text.length && end < this.lineEnd(); i++) {
                end = this.nextBoundary(end)
            }
        }
        const kind: ActionKind = /^\S+$/.test(text) && text.length < 4 ? 'insert' : 'other'
        this.replace(this.cursor, end, text, kind)
        if (kind === 'insert') {
            this.lastAction = 'insert'
        }
    }

    deleteBackward (): void {
        const sel = this.selection
        if (sel) {
            this.replace(sel[0], sel[1], '', 'delete')
            return
        }
        if (this.cursor > 0) {
            this.replace(this.prevBoundary(this.cursor), this.cursor, '', 'delete')
        }
    }

    deleteForward (): void {
        const sel = this.selection
        if (sel) {
            this.replace(sel[0], sel[1], '', 'delete')
            return
        }
        if (this.cursor < this.buffer.length) {
            const start = this.cursor
            this.replace(start, this.nextBoundary(start), '', 'delete')
            this.cursor = start
        }
    }

    /** Remove the selection and return its text (for cut) */
    cutSelection (): string {
        const sel = this.selection
        if (!sel) {
            return ''
        }
        const text = this.buffer.slice(sel[0], sel[1])
        this.replace(sel[0], sel[1], '', 'delete')
        return text
    }

    // --------------------------------------------------------------- movement

    left (select = false): void {
        if (!select && this.hasSelection) {
            this.moveTo(this.selection![0], false)
            return
        }
        this.moveTo(this.prevBoundary(this.cursor), select)
    }

    right (select = false): void {
        if (!select && this.hasSelection) {
            this.moveTo(this.selection![1], false)
            return
        }
        this.moveTo(this.nextBoundary(this.cursor), select)
    }

    wordLeftMove (select = false): void {
        this.moveTo(this.wordLeft(), select)
    }

    wordRightMove (select = false): void {
        this.moveTo(this.wordRight(), select)
    }

    home (select = false): void {
        this.moveTo(this.lineStart(), select)
    }

    end (select = false): void {
        this.moveTo(this.lineEnd(), select)
    }

    /** Move between lines of a multi-line buffer; returns false at the first/last line */
    lineUp (): boolean {
        const start = this.lineStart()
        if (start === 0) {
            return false
        }
        const col = this.cursor - start
        const prevStart = this.lineStart(start - 1)
        this.moveTo(Math.min(prevStart + col, start - 1), false)
        return true
    }

    lineDown (): boolean {
        const end = this.lineEnd()
        if (end >= this.buffer.length) {
            return false
        }
        const col = this.cursor - this.lineStart()
        const nextStart = end + 1
        this.moveTo(Math.min(nextStart + col, this.lineEnd(nextStart)), false)
        return true
    }

    selectAll (): void {
        this.anchor = 0
        this.cursor = this.buffer.length
    }

    // ------------------------------------------------------------------ kills

    killToEnd (): void {
        const end = this.lineEnd()
        // at the end of a line in a multi-line buffer, join with the next line
        this.kill(this.cursor, end === this.cursor ? Math.min(end + 1, this.buffer.length) : end, false)
    }

    killToStart (): void {
        this.kill(this.lineStart(), this.cursor, true)
    }

    killWordBackward (): void {
        this.kill(this.wordLeft(), this.cursor, true)
    }

    killShellWordBackward (): void {
        this.kill(this.shellWordLeft(), this.cursor, true)
    }

    killWordForward (): void {
        this.kill(this.cursor, this.wordRight(), false)
    }

    killLine (): void {
        this.kill(0, this.buffer.length, false)
    }

    yank (): void {
        const text = this.killRing[this.killRing.length - 1]
        if (!text) {
            return
        }
        const start = this.selection?.[0] ?? this.cursor
        this.insert(text)
        this.lastYank = { start, end: start + text.length, index: this.killRing.length - 1 }
        this.lastAction = 'yank'
    }

    /** Replace the text just yanked with the previous kill ring entry */
    yankPop (): void {
        if (this.lastAction !== 'yank' || !this.lastYank || this.killRing.length < 2) {
            return
        }
        const index = (this.lastYank.index - 1 + this.killRing.length) % this.killRing.length
        const text = this.killRing[index]
        this.buffer = this.buffer.slice(0, this.lastYank.start) + text + this.buffer.slice(this.lastYank.end)
        this.cursor = this.lastYank.start + text.length
        this.lastYank = { start: this.lastYank.start, end: this.cursor, index }
        this.lastAction = 'yank'
    }

    // --------------------------------------------------------- transformation

    transposeChars (): void {
        if (this.buffer.length < 2 || this.cursor === 0) {
            return
        }
        // at end of line swap the two previous characters (readline behaviour)
        const pos = this.cursor >= this.lineEnd() ? this.prevBoundary(this.cursor) : this.cursor
        const a = this.prevBoundary(pos)
        const b = this.nextBoundary(pos)
        if (a === pos) {
            return
        }
        const left = this.buffer.slice(a, pos)
        const right = this.buffer.slice(pos, b)
        this.replace(a, b, right + left, 'other')
    }

    transposeWords (): void {
        // words around the cursor: [w1start, w1end) ... [w2start, w2end)
        let w2end = this.wordRight()
        let w2start = this.wordLeft(w2end)
        if (w2start < this.cursor && !isWordChar(this.buffer[this.cursor])) {
            // cursor after the last word: use the last two words
            w2end = this.cursor
            w2start = this.wordLeft(w2end)
        }
        const w1start = this.wordLeft(w2start)
        let w1end = w1start
        while (w1end < this.buffer.length && isWordChar(this.buffer[w1end])) {
            w1end++
        }
        if (w1start === w2start || w1end > w2start) {
            return
        }
        const w1 = this.buffer.slice(w1start, w1end)
        const mid = this.buffer.slice(w1end, w2start)
        const w2 = this.buffer.slice(w2start, w2end)
        this.replace(w1start, w2end, w2 + mid + w1, 'other')
    }

    private transformWord (fn: (word: string) => string): void {
        const end = this.wordRight()
        let start = end
        while (start > 0 && isWordChar(this.buffer[start - 1])) {
            start--
        }
        start = Math.max(start, Math.min(this.cursor, end))
        if (start >= end) {
            return
        }
        this.replace(start, end, fn(this.buffer.slice(start, end)), 'other')
    }

    upcaseWord (): void {
        this.transformWord(w => w.toUpperCase())
    }

    downcaseWord (): void {
        this.transformWord(w => w.toLowerCase())
    }

    capitalizeWord (): void {
        this.transformWord(w => w.charAt(0).toUpperCase() + w.slice(1).toLowerCase())
    }

    // ------------------------------------------------------------- undo/redo

    undo (): boolean {
        const s = this.undoStack.pop()
        if (!s) {
            return false
        }
        this.redoStack.push({ buffer: this.buffer, cursor: this.cursor })
        this.buffer = s.buffer
        this.cursor = s.cursor
        this.anchor = null
        this.lastAction = 'other'
        return true
    }

    redo (): boolean {
        const s = this.redoStack.pop()
        if (!s) {
            return false
        }
        this.undoStack.push({ buffer: this.buffer, cursor: this.cursor })
        this.buffer = s.buffer
        this.cursor = s.cursor
        this.anchor = null
        this.lastAction = 'other'
        return true
    }

    /** Replace [start, end) and put the cursor after the inserted text (completion) */
    replaceRange (start: number, end: number, text: string): void {
        this.replace(start, end, text, 'other')
    }
}
