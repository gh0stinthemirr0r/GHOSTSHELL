/**
 * Session manager (F-501): search, highlighting, environment detection and tiled
 * layout. No Angular imports, so it can be unit-tested.
 */

export interface SearchableSession {
    name: string
    host?: string
    user?: string
    description?: string
    groupPath?: string
    type?: string
}

export interface TextPart {
    text: string
    hit: boolean
}

export type Environment = 'prod' | 'stage' | 'dev'

/** Lower-cased search words */
export function queryTokens (query: string): string[] {
    return query.toLowerCase().split(/\s+/).filter(Boolean)
}

/** Every word must occur somewhere: in the name, host, user, description, folder path or type */
export function matchesSession (session: SearchableSession, tokens: string[]): boolean {
    if (!tokens.length) {
        return true
    }
    const fields = [session.name, session.host, session.user, session.description, session.groupPath, session.type]
        .filter((x): x is string => typeof x === 'string' && x.length > 0)
        .map(x => x.toLowerCase())
    return tokens.every(token => fields.some(field => field.includes(token)))
}

/** `text` split into plain and highlighted parts for the search words found in it */
export function highlightParts (text: string, tokens: string[]): TextPart[] {
    if (!text || !tokens.length) {
        return [{ text, hit: false }]
    }
    const lower = text.toLowerCase()
    const marks = new Array<boolean>(text.length).fill(false)
    for (const token of tokens) {
        for (let i = lower.indexOf(token); i >= 0; i = lower.indexOf(token, i + token.length)) {
            marks.fill(true, i, i + token.length)
        }
    }
    const parts: TextPart[] = []
    for (let i = 0; i < text.length;) {
        let j = i
        while (j < text.length && marks[j] === marks[i]) {
            j++
        }
        parts.push({ text: text.slice(i, j), hit: marks[i] })
        i = j
    }
    return parts
}

const STAGE_WORDS = ['stage', 'staging', 'stg', 'uat', 'qa', 'preprod', 'preproduction']
const DEV_WORDS = ['dev', 'development', 'test', 'testing', 'lab', 'sandbox', 'local', 'localhost']

function wordPattern (word: string): RegExp {
    const escaped = word.toLowerCase().replace(/[.*+?^${}()|[\]\\]/g, '\\$&')
    // whole word, allowing trailing digits: "prod", "prod01", "web-prd-3"
    return new RegExp(`(^|[^a-z])${escaped}\\d*([^a-z]|$)`)
}

/**
 * Environment from whole words in the name, host or folder path. Production words are
 * the same as GhostFX's production-host patterns; production wins when several match.
 */
export function detectEnvironment (texts: (string|null|undefined)[], productionWords: string[] = ['prod', 'production', 'prd']): Environment|null {
    const haystack = texts.filter(Boolean).join(' ').toLowerCase()
    if (!haystack) {
        return null
    }
    if (productionWords.some(w => wordPattern(w).test(haystack))) {
        return 'prod'
    }
    if (STAGE_WORDS.some(w => wordPattern(w).test(haystack))) {
        return 'stage'
    }
    if (DEV_WORDS.some(w => wordPattern(w).test(haystack))) {
        return 'dev'
    }
    return null
}

/** Columns for a grid of `count` panes: as square as possible, wider than tall */
export function gridColumns (count: number): number {
    return Math.max(1, Math.ceil(Math.sqrt(count)))
}

/**
 * Where pane `index` (> 0) goes when building a grid of `count` panes by splitting:
 * the first row is built to the right, every further pane below the one above it.
 */
export function gridPlacement (index: number, count: number): { relative: number, side: 'r' | 'b' } {
    const columns = gridColumns(count)
    return index < columns ? { relative: index - 1, side: 'r' } : { relative: index - columns, side: 'b' }
}

/** Inclusive index range between two positions, in either order */
export function rangeBetween (a: number, b: number): number[] {
    const [from, to] = a <= b ? [a, b] : [b, a]
    return Array.from({ length: to - from + 1 }, (_, i) => from + i)
}
