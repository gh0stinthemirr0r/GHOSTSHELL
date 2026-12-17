/**
 * cmd.exe command-line tokenizer (F-406-R01): quotes, carets, command separators,
 * pipes, redirections (with handles, `2>&1`), parentheses, %VAR% / !VAR!.
 * Used for input highlighting and to find the word being completed.
 */

export type TokenKind =
    | 'command'     // word in command position (classified further by the highlighter)
    | 'argument'
    | 'flag'        // /x  -x  --long
    | 'redirect'    // > >> < 2> 2>&1
    | 'target'      // the file after a redirection operator
    | 'separator'   // & && || |
    | 'paren'
    | 'whitespace'

export interface Token {
    kind: TokenKind
    start: number
    end: number
    /** the word with quotes and carets removed */
    value: string
    /** true when the word contains an opening quote that is not closed */
    openQuote?: boolean
}

export interface Span {
    start: number
    end: number
    /** string = inside double quotes, envvar = %VAR% / !VAR!, escape = ^x */
    kind: 'string' | 'envvar' | 'escape'
}

export interface Tokenized {
    tokens: Token[]
    /** sub-word decorations (quotes, variables, escapes) */
    spans: Span[]
}

const WORD_BREAK = new Set([' ', '\t', '&', '|', '<', '>', '(', ')', '\n'])

function isDigit (ch: string | undefined): boolean {
    return ch !== undefined && ch >= '0' && ch <= '9'
}

// eslint-disable-next-line max-statements
export function tokenize (line: string): Tokenized {
    const tokens: Token[] = []
    const spans: Span[] = []
    let i = 0
    let commandPosition = true
    let expectTarget = false
    let parenDepth = 0

    const n = line.length
    while (i < n) {
        const ch = line[i]

        if (ch === ' ' || ch === '\t' || ch === '\n') {
            const start = i
            while (i < n && (line[i] === ' ' || line[i] === '\t' || line[i] === '\n')) {
                i++
            }
            tokens.push({ kind: 'whitespace', start, end: i, value: line.slice(start, i) })
            continue
        }

        if (ch === '&' || ch === '|') {
            const start = i
            i += line[i + 1] === ch ? 2 : 1
            tokens.push({ kind: 'separator', start, end: i, value: line.slice(start, i) })
            commandPosition = true
            expectTarget = false
            continue
        }

        // redirections: [n]> [n]>> < [n]>&m
        if (ch === '>' || ch === '<' || isDigit(ch) && (line[i + 1] === '>' || line[i + 1] === '<')) {
            const start = i
            if (isDigit(ch)) {
                i++
            }
            const op = line[i]
            i++
            if (op === '>' && line[i] === '>') {
                i++
            }
            let duplicated = false
            if (line[i] === '&' && isDigit(line[i + 1])) {
                i += 2
                duplicated = true
            }
            tokens.push({ kind: 'redirect', start, end: i, value: line.slice(start, i) })
            expectTarget = !duplicated
            continue
        }

        if (ch === '(' && commandPosition) {
            tokens.push({ kind: 'paren', start: i, end: i + 1, value: '(' })
            parenDepth++
            i++
            continue
        }
        if (ch === ')' && parenDepth > 0) {
            tokens.push({ kind: 'paren', start: i, end: i + 1, value: ')' })
            parenDepth--
            i++
            continue
        }

        // a word: runs until an unquoted break character
        const start = i
        let value = ''
        let inQuote = false
        let quoteStart = -1
        while (i < n) {
            const c = line[i]
            if (c === '"') {
                if (inQuote) {
                    spans.push({ start: quoteStart, end: i + 1, kind: 'string' })
                } else {
                    quoteStart = i
                }
                inQuote = !inQuote
                i++
                continue
            }
            if (!inQuote && c === '^' && i + 1 < n) {
                spans.push({ start: i, end: i + 2, kind: 'escape' })
                value += line[i + 1]
                i += 2
                continue
            }
            if (!inQuote && WORD_BREAK.has(c)) {
                // `)` only breaks inside a parenthesised block
                if (c !== ')' || parenDepth > 0) {
                    break
                }
            }
            if (!inQuote && isDigit(c) && (line[i + 1] === '>' || line[i + 1] === '<') && i === start) {
                break
            }
            if (c === '%' || c === '!') {
                const close = line.indexOf(c, i + 1)
                const name = close > i + 1 ? line.slice(i + 1, close) : ''
                if (close > 0 && /^[\w()~:,=.\-+*#$@{}[\]]+$/.test(name)) {
                    spans.push({ start: i, end: close + 1, kind: 'envvar' })
                    value += line.slice(i, close + 1)
                    i = close + 1
                    continue
                }
            }
            value += c
            i++
        }
        if (inQuote) {
            spans.push({ start: quoteStart, end: i, kind: 'string' })
        }

        let kind: TokenKind = 'argument'
        if (expectTarget) {
            kind = 'target'
            expectTarget = false
        } else if (commandPosition) {
            kind = 'command'
            commandPosition = false
        } else if (/^(\/[^\s/]|--?[A-Za-z0-9?])/.test(value) && !value.startsWith('//') && !/^\/[A-Za-z0-9_.~-]+\//.test(value)) {
            kind = 'flag'
        } else {
            kind = 'argument'
        }
        tokens.push({ kind, start, end: i, value, openQuote: inQuote || undefined })
    }

    return { tokens, spans }
}

/** Remove quotes and caret escapes */
export function unquote (word: string): string {
    let out = ''
    let inQuote = false
    for (let i = 0; i < word.length; i++) {
        const c = word[i]
        if (c === '"') {
            inQuote = !inQuote
            continue
        }
        if (c === '^' && !inQuote && i + 1 < word.length) {
            out += word[++i]
            continue
        }
        out += c
    }
    return out
}

export interface WordAt {
    /** index of the token being edited (or -1 when the cursor is in whitespace) */
    tokenIndex: number
    start: number
    end: number
    /** unquoted text from the start of the word up to the cursor */
    prefix: string
    kind: TokenKind
    /** command word of the current pipeline segment, lower-cased */
    command: string | null
    /** previous non-whitespace words in this command segment (after the command) */
    args: string[]
    quoted: boolean
}

/** The word under/before the cursor and its command context, for completion */
export function wordAt (line: string, cursor: number): WordAt {
    const { tokens } = tokenize(line)
    let segmentStart = 0
    for (let t = 0; t < tokens.length; t++) {
        if (tokens[t].kind === 'separator' || tokens[t].kind === 'paren') {
            if (tokens[t].end <= cursor) {
                segmentStart = t + 1
            }
        }
    }

    let tokenIndex = -1
    for (let t = segmentStart; t < tokens.length; t++) {
        const tok = tokens[t]
        if (tok.kind !== 'whitespace' && tok.start < cursor && cursor <= tok.end) {
            tokenIndex = t
            break
        }
        if (tok.start >= cursor) {
            break
        }
    }

    const segment = tokens.slice(segmentStart).filter(t => t.kind !== 'whitespace')
    const commandToken = segment.find(t => t.kind === 'command')
    const command = commandToken && commandToken.end <= cursor && tokenIndex !== tokens.indexOf(commandToken)
        ? commandToken.value.toLowerCase()
        : null

    const args = segment
        .filter(t => t !== commandToken && t.end <= cursor && tokens.indexOf(t) !== tokenIndex && (t.kind === 'argument' || t.kind === 'flag'))
        .map(t => t.value)

    if (tokenIndex >= 0) {
        const tok = tokens[tokenIndex]
        const raw = line.slice(tok.start, cursor)
        return {
            tokenIndex,
            start: tok.start,
            end: tok.end,
            prefix: unquote(raw),
            kind: tok.kind,
            command,
            args,
            quoted: raw.includes('"'),
        }
    }

    // cursor in whitespace or at the start: a new word begins here
    const previous = tokens.filter(t => t.kind !== 'whitespace' && t.end <= cursor).pop()
    let kind: TokenKind = 'argument'
    if (!previous || previous.kind === 'separator' || previous.kind === 'paren' && previous.value === '(') {
        kind = 'command'
    } else if (previous.kind === 'redirect' && !/&\d$/.test(previous.value)) {
        kind = 'target'
    }
    return { tokenIndex: -1, start: cursor, end: cursor, prefix: '', kind, command: kind === 'command' ? null : command, args, quoted: false }
}

const NEEDS_QUOTES = /[\s&()[\]{}^=;!'+,`~|<>]/

/**
 * Quote a completion for cmd (F-403-R06). Directories stay open-quoted so the user can
 * keep descending; anything else gets its closing quote.
 */
export function quoteForCmd (text: string, isDirectory: boolean): string {
    if (!NEEDS_QUOTES.test(text)) {
        return text
    }
    return isDirectory ? `"${text}` : `"${text}"`
}
