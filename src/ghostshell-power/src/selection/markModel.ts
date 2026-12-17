/**
 * Mark mode (F-711): moving a selection cursor through the terminal buffer with the
 * keyboard. Pure functions over a line accessor, unit-tested; markMode.ts binds them to xterm.
 */

export interface MarkBuffer {
    /** lines in the buffer (scrollback + screen) */
    rows: number
    cols: number
    viewportRows: number
    line: (row: number) => string
}

export interface Pos {
    row: number
    col: number
}

export type Motion = 'left' | 'right' | 'up' | 'down' | 'wordNext' | 'wordPrev' | 'lineStart' | 'lineEnd' | 'pageUp' | 'pageDown' | 'top' | 'bottom'

export type MarkAction =
    | { type: 'move', motion: Motion, extend: boolean }
    | { type: 'exit' }
    | { type: 'copy' }
    | { type: 'toggleAnchor' }
    | { type: 'swap' }
    | { type: 'expandWord' }
    | { type: 'selectAll' }

export interface KeyLike {
    key: string
    ctrlKey?: boolean
    shiftKey?: boolean
    altKey?: boolean
    metaKey?: boolean
}

const ARROWS: Record<string, Motion> = {
    ArrowLeft: 'left', ArrowRight: 'right', ArrowUp: 'up', ArrowDown: 'down',
    Home: 'lineStart', End: 'lineEnd', PageUp: 'pageUp', PageDown: 'pageDown',
}

const LETTERS: Record<string, Motion> = {
    h: 'left', l: 'right', k: 'up', j: 'down', w: 'wordNext', b: 'wordPrev',
    '0': 'lineStart', '^': 'lineStart', $: 'lineEnd', g: 'top', G: 'bottom',
}

/** What a key does in mark mode; null lets the key through (app shortcuts with modifiers) */
export function markAction (e: KeyLike): MarkAction|null {
    const ctrl = e.ctrlKey === true || e.metaKey === true
    if (e.key === 'Escape' || e.key === 'q' && !ctrl) {
        return { type: 'exit' }
    }
    if (e.key === 'Enter' || e.key === 'y' && !ctrl || ctrl && e.key.toLowerCase() === 'c' && !e.altKey) {
        return { type: 'copy' }
    }
    if (ctrl && e.key.toLowerCase() === 'a') {
        return { type: 'selectAll' }
    }
    if (e.key in ARROWS) {
        let motion = ARROWS[e.key]
        if (ctrl) {
            motion = ({ left: 'wordPrev', right: 'wordNext', lineStart: 'top', lineEnd: 'bottom' } as Partial<Record<Motion, Motion>>)[motion] ?? motion
        }
        return { type: 'move', motion, extend: !!e.shiftKey }
    }
    if (ctrl || e.altKey) {
        return null
    }
    if (e.key in LETTERS) {
        return { type: 'move', motion: LETTERS[e.key], extend: false }
    }
    if (e.key === 'v' || e.key === ' ') {
        return { type: 'toggleAnchor' }
    }
    if (e.key === 'o') {
        return { type: 'swap' }
    }
    if (e.key === 'e') {
        return { type: 'expandWord' }
    }
    return null
}

export function isWordChar (ch: string|undefined, separators: string): boolean {
    return !!ch && ch !== ' ' && !separators.includes(ch)
}

function lastCol (buf: MarkBuffer, row: number): number {
    return Math.max(0, buf.line(row).trimEnd().length - 1)
}

function clamp (buf: MarkBuffer, p: Pos): Pos {
    const row = Math.max(0, Math.min(buf.rows - 1, p.row))
    return { row, col: Math.max(0, Math.min(buf.cols - 1, p.col)) }
}

/** Next position in reading order, or null at the end of the buffer */
function after (buf: MarkBuffer, p: Pos): Pos|null {
    if (p.col < buf.cols - 1) {
        return { row: p.row, col: p.col + 1 }
    }
    return p.row < buf.rows - 1 ? { row: p.row + 1, col: 0 } : null
}

function before (buf: MarkBuffer, p: Pos): Pos|null {
    if (p.col > 0) {
        return { row: p.row, col: p.col - 1 }
    }
    return p.row > 0 ? { row: p.row - 1, col: buf.cols - 1 } : null
}

const charAt = (buf: MarkBuffer, p: Pos) => buf.line(p.row)[p.col]

export function move (buf: MarkBuffer, p: Pos, motion: Motion, separators = ' '): Pos {
    switch (motion) {
        case 'left': return clamp(buf, { row: p.row, col: p.col - 1 })
        case 'right': return clamp(buf, { row: p.row, col: p.col + 1 })
        case 'up': return clamp(buf, { row: p.row - 1, col: p.col })
        case 'down': return clamp(buf, { row: p.row + 1, col: p.col })
        case 'lineStart': return { row: p.row, col: 0 }
        case 'lineEnd': return { row: p.row, col: lastCol(buf, p.row) }
        case 'pageUp': return clamp(buf, { row: p.row - buf.viewportRows, col: p.col })
        case 'pageDown': return clamp(buf, { row: p.row + buf.viewportRows, col: p.col })
        case 'top': return { row: 0, col: 0 }
        case 'bottom': {
            let row = buf.rows - 1
            while (row > 0 && !buf.line(row).trim()) {
                row--
            }
            return { row, col: 0 }
        }
        case 'wordNext': {
            let q: Pos|null = p
            // leave the current word, then skip the gap
            while (q && isWordChar(charAt(buf, q), separators)) {
                q = after(buf, q)
            }
            while (q && !isWordChar(charAt(buf, q), separators)) {
                q = after(buf, q)
            }
            return q ?? p
        }
        case 'wordPrev': {
            let q = before(buf, p)
            while (q && !isWordChar(charAt(buf, q), separators)) {
                q = before(buf, q)
            }
            if (!q) {
                return p
            }
            let start: Pos = q
            for (let r = before(buf, q); r && r.row === q.row && isWordChar(charAt(buf, r), separators); r = before(buf, r)) {
                start = r
            }
            return start
        }
    }
}

/** The word around a position, or null on a separator */
export function wordAt (buf: MarkBuffer, p: Pos, separators = ' '): { start: Pos, end: Pos }|null {
    const line = buf.line(p.row)
    if (!isWordChar(line[p.col], separators)) {
        return null
    }
    let a = p.col
    let b = p.col
    while (a > 0 && isWordChar(line[a - 1], separators)) {
        a--
    }
    while (b < line.length - 1 && isWordChar(line[b + 1], separators)) {
        b++
    }
    return { start: { row: p.row, col: a }, end: { row: p.row, col: b } }
}

/** A linear selection covering both positions, as xterm's select(column, row, length) takes it */
export function selectionRange (a: Pos, b: Pos, cols: number): { col: number, row: number, length: number } {
    const [start, end] = a.row < b.row || a.row === b.row && a.col <= b.col ? [a, b] : [b, a]
    return { col: start.col, row: start.row, length: (end.row - start.row) * cols + end.col - start.col + 1 }
}
