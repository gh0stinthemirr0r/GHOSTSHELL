/**
 * Pass-through printing (F-515): the host wraps print data in media-copy sequences.
 *   CSI 5 i … CSI 4 i    printer controller mode: the data goes to the printer, not the screen
 *   CSI ? 5 i … CSI ? 4 i  auto print: lines go to the screen and to the printer
 * The parser works on raw bytes split anywhere across chunks. Pure, unit-tested.
 */

const ESC = 0x1b

const CONTROLLER_ON = Buffer.from('\x1b[5i')
const CONTROLLER_OFF = Buffer.from('\x1b[4i')
const AUTO_ON = Buffer.from('\x1b[?5i')
const AUTO_OFF = Buffer.from('\x1b[?4i')
const LONGEST = 5

export interface PassThroughResult {
    /** bytes for the terminal */
    screen: Buffer
    /** finished print jobs */
    jobs: Buffer[]
}

export class PassThroughParser {
    mode: 'off' | 'controller' | 'auto' = 'off'
    private pending = Buffer.alloc(0)
    private job: Buffer[] = []
    private jobBytes = 0

    constructor (private maxJobBytes = 16 * 1024 * 1024) { }

    /** a prefix of one of the sequences that may complete in the next chunk */
    private static partial (tail: Buffer): boolean {
        return [CONTROLLER_ON, CONTROLLER_OFF, AUTO_ON, AUTO_OFF].some(seq => tail.length < seq.length && seq.subarray(0, tail.length).equals(tail))
    }

    private static match (data: Buffer, i: number): Buffer|null {
        for (const seq of [CONTROLLER_ON, CONTROLLER_OFF, AUTO_ON, AUTO_OFF]) {
            if (data.length - i >= seq.length && data.subarray(i, i + seq.length).equals(seq)) {
                return seq
            }
        }
        return null
    }

    private capture (data: Buffer): void {
        if (data.length && this.jobBytes < this.maxJobBytes) {
            const part = data.subarray(0, this.maxJobBytes - this.jobBytes)
            this.job.push(part)
            this.jobBytes += part.length
        }
    }

    private finish (jobs: Buffer[]): void {
        if (this.jobBytes) {
            jobs.push(Buffer.concat(this.job))
        }
        this.job = []
        this.jobBytes = 0
    }

    feed (chunk: Buffer): PassThroughResult {
        const data = this.pending.length ? Buffer.concat([this.pending, chunk]) : chunk
        this.pending = Buffer.alloc(0)
        const screen: Buffer[] = []
        const jobs: Buffer[] = []
        let from = 0
        let i = data.indexOf(ESC)
        while (i !== -1) {
            const seq = PassThroughParser.match(data, i)
            if (!seq) {
                const tail = data.subarray(i, Math.min(data.length, i + LONGEST))
                if (i + LONGEST > data.length && PassThroughParser.partial(tail)) {
                    // wait for the rest of a possible sequence
                    this.emit(data.subarray(from, i), screen)
                    this.pending = Buffer.from(data.subarray(i))
                    return { screen: Buffer.concat(screen), jobs }
                }
                i = data.indexOf(ESC, i + 1)
                continue
            }
            this.emit(data.subarray(from, i), screen)
            if (seq === CONTROLLER_ON) {
                this.mode = 'controller'
            } else if (seq === AUTO_ON) {
                if (this.mode === 'off') {
                    this.mode = 'auto'
                }
            } else if (seq === CONTROLLER_OFF && this.mode === 'controller' || seq === AUTO_OFF && this.mode === 'auto') {
                this.mode = 'off'
                this.finish(jobs)
            } else if (this.mode === 'off') {
                // a stray "printer off" passes through untouched
                screen.push(seq)
            }
            from = i + seq.length
            i = data.indexOf(ESC, from)
        }
        this.emit(data.subarray(from), screen)
        return { screen: Buffer.concat(screen), jobs }
    }

    private emit (data: Buffer, screen: Buffer[]): void {
        if (!data.length) {
            return
        }
        if (this.mode === 'controller') {
            this.capture(data)
        } else {
            screen.push(data)
            if (this.mode === 'auto') {
                this.capture(data)
            }
        }
    }

    /** End of session: an unfinished job is still printed */
    flush (): Buffer[] {
        const jobs: Buffer[] = []
        this.finish(jobs)
        this.mode = 'off'
        return jobs
    }
}

/** Escape-free text of a job for the print dialog */
export function jobText (job: Buffer): string {
    return job.toString('utf-8')
        // drop escape sequences, keep line structure
        .replace(/\x1b\[[0-?]*[ -/]*[@-~]|\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)|\x1b[@-_]/g, '')
        .replace(/\r\n?/g, '\n')
        .replace(/\f/g, '\n\f')
}

function escapeHtml (text: string): string {
    return text.replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', '\'': '&#39;' })[c]!)
}

export interface PrintPageOptions {
    title: string
    fontFamily: string
    fontSize: number
    /** dark-on-light paper colors instead of the terminal's */
    blackOnWhite: boolean
    background?: string
    foreground?: string
    marginMm?: number
}

/** A printable page for terminal text; form feeds start new pages */
export function printPageHtml (text: string, o: PrintPageOptions): string {
    const pages = text.split('\f').map(p => `<pre>${escapeHtml(p.replace(/^\n/, ''))}</pre>`)
    const bg = o.blackOnWhite ? '#fff' : o.background ?? '#000'
    const fg = o.blackOnWhite ? '#000' : o.foreground ?? '#ddd'
    const font = o.fontFamily.replace(/[<>"]/g, '')
    return `<!doctype html><html><head><meta charset="utf-8"><title>${escapeHtml(o.title)}</title><style>
@page { margin: ${o.marginMm ?? 12}mm; }
html, body { margin: 0; background: ${bg}; color: ${fg}; -webkit-print-color-adjust: exact; print-color-adjust: exact; }
pre { margin: 0; font-family: ${font}, monospace; font-size: ${Math.max(5, Math.min(30, o.fontSize))}px; line-height: 1.25; white-space: pre-wrap; word-break: break-all; }
pre + pre { break-before: page; }
</style></head><body>${pages.join('')}</body></html>`
}
