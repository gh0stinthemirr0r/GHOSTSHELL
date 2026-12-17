/**
 * Send-string grammar for buttons and the Command Manager (F-503):
 *   \r \n \t   carriage return, line feed, tab
 *   \e \b \0   escape, backspace, NUL
 *   \p         pause one second
 *   \xNN       the byte NN (hex)
 *   \\         a backslash
 * and template variables {name}, asked for once per send ({{ and }} are literal braces).
 * Pure module, so it can be unit-tested.
 */

export type SendChunk = { text: string } | { pauseMs: number }

const SIMPLE: Record<string, string> = { r: '\r', n: '\n', t: '\t', e: '\x1b', b: '\b', '0': '\0', '\\': '\\' }

/** Split a send string into text and pauses, decoding escapes */
export function parseSendSequence (input: string, pauseMs = 1000): SendChunk[] {
    const chunks: SendChunk[] = []
    let text = ''
    const flush = () => {
        if (text) {
            chunks.push({ text })
            text = ''
        }
    }
    for (let i = 0; i < input.length; i++) {
        const ch = input[i]
        if (ch !== '\\' || i === input.length - 1) {
            text += ch
            continue
        }
        const next = input[i + 1]
        if (next in SIMPLE) {
            text += SIMPLE[next]
            i++
        } else if (next === 'p') {
            flush()
            chunks.push({ pauseMs })
            i++
        } else if ((next === 'x' || next === 'X') && /^[0-9a-fA-F]{2}$/.test(input.slice(i + 2, i + 4))) {
            text += String.fromCharCode(parseInt(input.slice(i + 2, i + 4), 16))
            i += 3
        } else {
            // unknown escape: keep it as typed
            text += ch
        }
    }
    flush()
    return chunks
}

/** Variable names used in a template, in order of first use */
export function templateVariables (template: string): string[] {
    const names: string[] = []
    const re = /\{\{|\}\}|\{([A-Za-z_][\w-]{0,40})\}/g
    for (let m = re.exec(template); m; m = re.exec(template)) {
        if (m[1] && !names.includes(m[1])) {
            names.push(m[1])
        }
    }
    return names
}

/** Replace {name} with its value; {{ and }} become literal braces */
export function fillTemplate (template: string, values: Record<string, string>): string {
    return template.replace(/\{\{|\}\}|\{([A-Za-z_][\w-]{0,40})\}/g, (match, name?: string) => {
        if (match === '{{') {
            return '{'
        }
        if (match === '}}') {
            return '}'
        }
        return name !== undefined && Object.prototype.hasOwnProperty.call(values, name) ? values[name] : match
    })
}

/** Plain text of a send string, pauses dropped (for previews and tooltips) */
export function previewSendSequence (input: string): string {
    return parseSendSequence(input)
        .map(c => 'text' in c ? c.text : '⏸')
        .join('')
        .replace(/\r\n?|\n/g, '⏎')
        .replace(/\x1b/g, '⎋')
        .replace(/\t/g, '⇥')
}
