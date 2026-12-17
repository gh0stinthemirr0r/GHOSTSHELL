/**
 * Session log formatting (F-506): plain-text logs strip terminal control sequences
 * and can stamp each line; raw logs keep the byte stream for replay.
 */

// CSI, OSC (BEL or ST terminated), other ESC sequences, and C1 controls
const ANSI = /\x1b\[[0-?]*[ -/]*[@-~]|\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)|\x1b[PX^_][^\x1b]*\x1b\\|\x1b[@-Z\\-_]|[\x80-\x9f]/g

export function stripAnsi (text: string): string {
    return text.replace(ANSI, '')
}

function pad (n: number, width = 2): string {
    return String(n).padStart(width, '0')
}

export function formatTime (date: Date): string {
    return `${pad(date.getHours())}:${pad(date.getMinutes())}:${pad(date.getSeconds())}`
}

/**
 * Expand a log file name template:
 *   %profile% %host% %date% (YYYY-MM-DD) %time% (HH-MM-SS) %pid%
 * and make the result safe as a Windows file name.
 */
export function expandFileName (template: string, values: { profile?: string, host?: string, date?: Date }): string {
    const date = values.date ?? new Date()
    const name = template
        .replace(/%profile%/gi, values.profile ?? 'session')
        .replace(/%host%/gi, values.host ?? 'local')
        .replace(/%date%/gi, `${date.getFullYear()}-${pad(date.getMonth() + 1)}-${pad(date.getDate())}`)
        .replace(/%time%/gi, `${pad(date.getHours())}-${pad(date.getMinutes())}-${pad(date.getSeconds())}`)
        .replace(/%pid%/gi, String(process.pid))
    return name.replace(/[<>:"/\\|?*\x00-\x1f]/g, '_').replace(/\s+/g, ' ').trim() || 'session.log'
}

/**
 * Turns terminal output into log text, keeping state between chunks: whether the
 * next character starts a line (for timestamps) and a trailing partial escape.
 */
export class PlainLogFormatter {
    private atLineStart = true
    private pending = ''

    constructor (private timestamps: boolean, private now: () => Date = () => new Date()) { }

    format (chunk: string): string {
        let data = this.pending + chunk
        this.pending = ''
        // keep an unfinished escape sequence for the next chunk
        const lastEsc = data.lastIndexOf('\x1b')
        if (lastEsc >= 0 && lastEsc > data.length - 64) {
            const tail = data.slice(lastEsc)
            if (!/^\x1b(\[[0-?]*[ -/]*[@-~]|\][^\x07\x1b]*(\x07|\x1b\\)|[@-Z\\-_])/.test(tail) && !/^\x1b[PX^_]/.test(tail)) {
                this.pending = tail
                data = data.slice(0, lastEsc)
            }
        }
        const text = stripAnsi(data)
            .replace(/\r\n/g, '\n')
            .replace(/\r(?!\n)/g, '') // redraws (progress bars) are flattened
            .replace(/[\x00-\x08\x0b-\x1f\x7f]/g, '')
        if (!this.timestamps) {
            return text
        }
        let out = ''
        for (const ch of text) {
            if (this.atLineStart) {
                out += `[${formatTime(this.now())}] `
                this.atLineStart = false
            }
            out += ch
            if (ch === '\n') {
                this.atLineStart = true
            }
        }
        return out
    }
}
