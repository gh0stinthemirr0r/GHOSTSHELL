/**
 * Parses the byte sequences xterm.js sends for keystrokes (VT input) into editor keys.
 * GhostLine Overlay sees exactly what cmd.exe would have received through ConPTY.
 */

export type KeyName =
    | 'enter' | 'tab' | 'backspace' | 'delete' | 'insert' | 'escape'
    | 'left' | 'right' | 'up' | 'down' | 'home' | 'end' | 'pageup' | 'pagedown'
    | 'f1' | 'f2' | 'f3' | 'f4' | 'f5' | 'f6' | 'f7' | 'f8' | 'f9' | 'f10' | 'f11' | 'f12'

export interface KeyMods {
    ctrl: boolean
    alt: boolean
    shift: boolean
}

export type InputEvent =
    /** printable text (one or more characters) */
    | { type: 'text', text: string }
    /** named key, possibly modified */
    | { type: 'key', name: KeyName } & KeyMods
    /** Ctrl+letter / C0 control, `char` is the lower-case letter or symbol (`_`, `]`...) */
    | { type: 'ctrl', char: string }
    /** Alt (meta) + character */
    | { type: 'alt', char: string }
    /** focus in/out reports and anything the editor must hand to the shell untouched */
    | { type: 'passthrough', data: string }

const NO_MODS: KeyMods = { ctrl: false, alt: false, shift: false }

/** xterm modifier parameter: 1 + (shift 1 | alt 2 | ctrl 4 | meta 8) */
function decodeMods (param: string | undefined): KeyMods {
    const n = parseInt(param ?? '1') - 1
    if (!(n > 0)) {
        return NO_MODS
    }
    return { shift: !!(n & 1), alt: !!(n & 2 || n & 8), ctrl: !!(n & 4) }
}

const CSI_LETTER: Partial<Record<string, KeyName>> = {
    A: 'up', B: 'down', C: 'right', D: 'left', H: 'home', F: 'end',
    P: 'f1', Q: 'f2', R: 'f3', S: 'f4',
}

const CSI_TILDE: Partial<Record<string, KeyName>> = {
    '1': 'home', '7': 'home', '4': 'end', '8': 'end', '2': 'insert', '3': 'delete', '5': 'pageup', '6': 'pagedown',
    '11': 'f1', '12': 'f2', '13': 'f3', '14': 'f4', '15': 'f5', '17': 'f6', '18': 'f7', '19': 'f8', '20': 'f9', '21': 'f10',
    '23': 'f11', '24': 'f12',
}

const C0_NAMES: Record<number, string> = {
    '0': '@', '28': '\\', '29': ']', '30': '^', '31': '_',
}

function key (name: KeyName, mods: KeyMods = NO_MODS): InputEvent {
    return { type: 'key', name, ...mods }
}

/**
 * Parse one chunk of terminal input. Escape sequences are assumed to arrive whole,
 * which holds for xterm.js (it emits each key's sequence in a single onData call).
 */
// eslint-disable-next-line max-statements
export function parseInput (data: string): InputEvent[] {
    const events: InputEvent[] = []
    let text = ''
    const flushText = () => {
        if (text) {
            events.push({ type: 'text', text })
            text = ''
        }
    }

    let i = 0
    while (i < data.length) {
        const ch = data[i]
        const code = data.charCodeAt(i)

        if (ch === '\x1b') {
            flushText()
            const next = data.charAt(i + 1)
            if (next === '') {
                events.push(key('escape'))
                i += 1
                continue
            }
            if (next === '[' || next === 'O') {
                // CSI / SS3: ESC [ params final  |  ESC O final
                let j = i + 2
                while (j < data.length && /[0-9;:<=>?]/.test(data[j])) {
                    j++
                }
                const final = data.charAt(j)
                const params = data.slice(i + 2, j)
                const seq = data.slice(i, j + 1)
                i = j + 1
                if (final === '') {
                    events.push({ type: 'passthrough', data: seq })
                    continue
                }
                if (next === '[' && (final === 'I' || final === 'O') && !params) {
                    events.push({ type: 'passthrough', data: seq }) // focus in / out
                    continue
                }
                if (next === '[' && final === 'R') {
                    // cursor position report (reply to ConPTY's DSR), never a key: an
                    // unmodified F3 arrives as SS3 (ESC O R)
                    events.push({ type: 'passthrough', data: seq })
                    continue
                }
                if (next === '[' && final === 'Z') {
                    events.push(key('tab', { ...NO_MODS, shift: true }))
                    continue
                }
                if (final === '~') {
                    const [num, mod] = params.split(';')
                    const name = CSI_TILDE[num]
                    if (name) {
                        events.push(key(name, decodeMods(mod)))
                    } else {
                        events.push({ type: 'passthrough', data: seq })
                    }
                    continue
                }
                const name = CSI_LETTER[final]
                if (name) {
                    const parts = params.split(';')
                    events.push(key(name, decodeMods(parts.length > 1 ? parts[1] : undefined)))
                } else {
                    events.push({ type: 'passthrough', data: seq })
                }
                continue
            }
            // ESC + key = Alt+key
            i += 2
            if (next === '\r') {
                events.push(key('enter', { ...NO_MODS, alt: true }))
            } else if (next === '\x7f' || next === '\b') {
                events.push(key('backspace', { ...NO_MODS, alt: true }))
            } else if (next === '\x1b') {
                events.push(key('escape'))
                i -= 1
            } else {
                events.push({ type: 'alt', 'char': next })
            }
            continue
        }

        if (ch === '\r' || ch === '\n') {
            flushText()
            events.push(key('enter'))
            // CRLF from some paste paths counts once
            i += ch === '\r' && data[i + 1] === '\n' ? 2 : 1
            continue
        }
        if (ch === '\t') {
            flushText()
            events.push(key('tab'))
            i++
            continue
        }
        if (ch === '\x7f') {
            flushText()
            events.push(key('backspace'))
            i++
            continue
        }
        if (ch === '\b') {
            // xterm.js sends ^H for Ctrl+Backspace
            flushText()
            events.push(key('backspace', { ...NO_MODS, ctrl: true }))
            i++
            continue
        }
        if (code < 0x20) {
            flushText()
            const name = C0_NAMES[code] ?? String.fromCharCode(code + 0x60)
            events.push({ type: 'ctrl', 'char': name })
            i++
            continue
        }

        // printable; keep surrogate pairs together
        const cp = data.codePointAt(i)!
        const len = cp > 0xffff ? 2 : 1
        text += data.slice(i, i + len)
        i += len
    }
    flushText()
    return events
}

/** True for chunks that look like a paste rather than typing: several lines of text */
export function looksLikeMultilinePaste (data: string): boolean {
    return data.length > 1 && /[\r\n]/.test(data.replace(/[\r\n]+$/, '')) && !data.startsWith('\x1b')
}
