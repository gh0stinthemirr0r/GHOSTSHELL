/**
 * Keyword highlighting rules (F-504): regular expressions mapped to semantic colors,
 * optionally raising a notification when they appear in new output (trigger).
 */

export type RuleColor = 'danger' | 'warning' | 'success' | 'accent' | 'info' | 'muted' | string

export interface HighlightRule {
    name: string
    pattern: string
    /** regex flags; `g` is always added */
    flags?: string
    color: RuleColor
    /** tint the cell background as well as the text */
    background?: boolean
    /** notify when the rule matches new output while the tab is not focused */
    notify?: boolean
    enabled?: boolean
}

export interface CompiledRule {
    rule: HighlightRule
    regex: RegExp
}

export interface RuleMatch {
    start: number
    end: number
    rule: HighlightRule
}

export const DEFAULT_RULES: HighlightRule[] = [
    { name: 'Errors', pattern: '\\b(errors?|fail(ed|ure|ing)?|fatal|denied|refused|unreachable|exception|panic|segfault|traceback|critical)\\b', flags: 'i', color: 'danger', notify: false, enabled: true },
    { name: 'Warnings', pattern: '\\b(warn(ing)?s?|deprecated|timed? ?out|retry(ing)?)\\b', flags: 'i', color: 'warning', enabled: true },
    { name: 'Success', pattern: '\\b(succeeded|success(ful(ly)?)?|passed|completed)\\b|\\bOK\\b', flags: 'i', color: 'success', enabled: true },
    { name: 'IP addresses', pattern: '\\b(?:(?:25[0-5]|2[0-4]\\d|1?\\d?\\d)\\.){3}(?:25[0-5]|2[0-4]\\d|1?\\d?\\d)(?::\\d{1,5})?\\b', color: 'accent', enabled: true },
    { name: 'URLs', pattern: '\\bhttps?://[^\\s"\'<>]+', flags: 'i', color: 'info', enabled: false },
]

export function compileRules (rules: HighlightRule[]): CompiledRule[] {
    const out: CompiledRule[] = []
    for (const rule of rules) {
        if (rule.enabled === false || !rule.pattern) {
            continue
        }
        try {
            const flags = [...new Set(((rule.flags ?? '') + 'g').split(''))].filter(f => 'gimsuy'.includes(f)).join('')
            const regex = new RegExp(rule.pattern, flags)
            if (regex.test('')) {
                continue // would match everywhere
            }
            out.push({ rule, regex })
        } catch {
            // invalid pattern: skipped (the settings page shows the error)
        }
    }
    return out
}

export function validatePattern (pattern: string, flags = ''): string | null {
    try {
        const regex = new RegExp(pattern, flags.replace(/[^imsu]/g, ''))
        if (regex.test('')) {
            return 'Pattern matches empty text'
        }
        return null
    } catch (e: any) {
        return e.message ?? String(e)
    }
}

/**
 * All non-overlapping matches in `text`; earlier rules win where matches overlap.
 */
export function findMatches (text: string, rules: CompiledRule[], limit = 64): RuleMatch[] {
    const matches: RuleMatch[] = []
    const taken: [number, number][] = []
    for (const { rule, regex } of rules) {
        regex.lastIndex = 0
        let m: RegExpExecArray | null = null
        while ((m = regex.exec(text)) !== null && matches.length < limit) {
            if (!m[0].length) {
                regex.lastIndex++
                continue
            }
            const start = m.index
            const end = start + m[0].length
            if (!taken.some(([a, b]) => start < b && end > a)) {
                taken.push([start, end])
                matches.push({ start, end, rule })
            }
        }
    }
    return matches.sort((a, b) => a.start - b.start)
}
