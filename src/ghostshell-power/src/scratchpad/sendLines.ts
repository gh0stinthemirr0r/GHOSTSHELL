/** Lines to send for a selection, the line at the cursor, or everything */
export function linesToSend (text: string, selStart: number, selEnd: number, kind: 'selection' | 'line' | 'all'): { lines: string[], nextCursor: number|null } {
    if (kind === 'all') {
        const lines = text.split(/\r?\n/)
        while (lines.length && !lines[lines.length - 1].trim()) {
            lines.pop()
        }
        return { lines, nextCursor: null }
    }
    if (kind === 'selection' && selEnd > selStart) {
        return { lines: text.slice(selStart, selEnd).split(/\r?\n/), nextCursor: null }
    }
    const start = text.lastIndexOf('\n', selStart - 1) + 1
    const nl = text.indexOf('\n', selStart)
    const end = nl === -1 ? text.length : nl
    return { lines: [text.slice(start, end).replace(/\r$/, '')], nextCursor: nl === -1 ? end : nl + 1 }
}
