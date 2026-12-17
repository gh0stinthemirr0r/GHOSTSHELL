/**
 * Hex view (F-513) data model: chunks of session traffic in each direction, kept under a byte
 * limit (oldest dropped first) and addressed as 16-byte rows. Pure, unit-tested.
 */

export type Direction = 'in' | 'out'

export interface HexChunk {
    dir: Direction
    time: number
    data: Uint8Array
    /** byte offset of this chunk within its direction's stream */
    offset: number
}

export interface HexRow {
    chunk: HexChunk
    /** index of the row's first byte in the chunk */
    start: number
}

export const BYTES_PER_ROW = 16

export function rowsOf (length: number): number {
    return Math.max(1, Math.ceil(length / BYTES_PER_ROW))
}

export class HexBuffer {
    chunks: HexChunk[] = []
    droppedBytes = 0
    private size = 0
    private totals: Record<Direction, number> = { 'in': 0, out: 0 }
    /** rows before chunk i, for the current filter */
    private starts: number[] = []
    private rowCount = 0

    constructor (public limit = 4 * 1024 * 1024, public filter: Direction|'both' = 'both') { }

    get bytes (): number {
        return this.size
    }

    get rows (): number {
        return this.rowCount
    }

    add (dir: Direction, data: Uint8Array, time = Date.now()): void {
        if (!data.length) {
            return
        }
        const chunk: HexChunk = { dir, time, data, offset: this.totals[dir] }
        this.totals[dir] += data.length
        this.chunks.push(chunk)
        this.size += data.length
        let dropped = false
        while (this.size > this.limit && this.chunks.length > 1) {
            const old = this.chunks.shift()!
            this.size -= old.data.length
            this.droppedBytes += old.data.length
            dropped = true
        }
        if (dropped) {
            this.reindex()
        } else if (this.visible(chunk)) {
            this.starts.push(this.rowCount)
            this.rowCount += rowsOf(data.length)
        } else {
            this.starts.push(this.rowCount)
        }
    }

    setFilter (filter: Direction|'both'): void {
        this.filter = filter
        this.reindex()
    }

    clear (): void {
        this.chunks = []
        this.size = 0
        this.droppedBytes = 0
        this.reindex()
    }

    private visible (chunk: HexChunk): boolean {
        return this.filter === 'both' || chunk.dir === this.filter
    }

    private reindex (): void {
        this.starts = []
        this.rowCount = 0
        for (const chunk of this.chunks) {
            this.starts.push(this.rowCount)
            if (this.visible(chunk)) {
                this.rowCount += rowsOf(chunk.data.length)
            }
        }
    }

    row (index: number): HexRow|null {
        if (index < 0 || index >= this.rowCount) {
            return null
        }
        // last chunk whose first row is <= index, skipping hidden chunks
        let lo = 0
        let hi = this.chunks.length - 1
        while (lo < hi) {
            const mid = lo + hi + 1 >> 1
            if (this.starts[mid] <= index) {
                lo = mid
            } else {
                hi = mid - 1
            }
        }
        while (lo > 0 && !this.visible(this.chunks[lo])) {
            lo--
        }
        const chunk = this.chunks[lo]
        return { chunk, start: (index - this.starts[lo]) * BYTES_PER_ROW }
    }

    /** The bytes of rows a..b (inclusive), in order */
    bytesOf (a: number, b: number): Uint8Array {
        const parts: Uint8Array[] = []
        for (let i = Math.min(a, b); i <= Math.max(a, b); i++) {
            const r = this.row(i)
            if (r) {
                parts.push(r.chunk.data.subarray(r.start, r.start + BYTES_PER_ROW))
            }
        }
        const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0))
        let o = 0
        for (const p of parts) {
            out.set(p, o)
            o += p.length
        }
        return out
    }
}

export function hexOf (data: Uint8Array, separator = ' '): string {
    return [...data].map(b => b.toString(16).padStart(2, '0')).join(separator)
}

/** Printable ASCII, dots for the rest */
export function asciiOf (data: Uint8Array): string {
    return [...data].map(b => b >= 0x20 && b < 0x7f ? String.fromCharCode(b) : '.').join('')
}

export function toCArray (data: Uint8Array, name = 'data'): string {
    const lines: string[] = []
    for (let i = 0; i < data.length; i += 12) {
        lines.push('    ' + [...data.subarray(i, i + 12)].map(b => `0x${b.toString(16).padStart(2, '0')}`).join(', ') + (i + 12 < data.length ? ',' : ''))
    }
    return `unsigned char ${name}[${data.length}] = {\n${lines.join('\n')}\n};\n`
}

/** A classic dump: offset, hex in two groups of eight, ASCII */
export function dumpLines (data: Uint8Array, base = 0): string[] {
    const out: string[] = []
    for (let i = 0; i < data.length; i += BYTES_PER_ROW) {
        const row = data.subarray(i, i + BYTES_PER_ROW)
        const hex = hexOf(row.subarray(0, 8)) + (row.length > 8 ? '  ' + hexOf(row.subarray(8)) : '')
        out.push(`${(base + i).toString(16).padStart(8, '0')}  ${hex.padEnd(49)}  ${asciiOf(row)}`)
    }
    return out
}
