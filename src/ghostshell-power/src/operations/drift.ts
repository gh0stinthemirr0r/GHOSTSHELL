import { createHash } from 'crypto'

type Category = 'route'|'policy'|'identity'|'trust'|'unknown'
export interface DriftChange {
    category: Category
    kind: 'added'|'removed'|'reordered'
    text: string
    beforeLine?: number
    afterLine?: number
}
export interface DriftReport {
    changes: DriftChange[]
    unknown: number
    baselineSha256: string
    currentSha256: string
}

interface Row {
    category: Category
    line: number
    key: string
    scope: string
    text: string
}

const hash = (value: string) => createHash('sha256').update(value).digest('hex')
const unsupported = 'Unsupported syntax · inspect source'
const sensitive = /\b(?:password|passwd|passphrase|crypt|secret|key|token|community|psk|encrypted|authentication|private|bearer|authorization|cookie|credential|shared-key)\b|[\w.+-]+@|[a-z0-9+/_=-]{36,}/i

function classify (line: string, scope: string): Category {
    if (/^(?:(?:ip|ipv6) route |route (?:add |delete |change )|set (?:routing-options|routing-instances \S+ routing-options) static route |(?:ip (?:-6 )?route )?(?:default|[\da-f:.]+\/\d+) (?:via|dev) )/i.test(line)) { return 'route' }
    if (/^(?:access-list \S+ |(?:ip|ipv6) access-list |route-map |policy-map |set (?:security policies|firewall (?:family \S+ )?filter|policy-options policy-statement|rulebase security rules) )/i.test(line) ||
        (scope && /^(?:\d+ )?(?:permit|deny|remark|match|set|class) /i.test(line))) { return 'policy' }
    if (/^(?:username |aaa |radius(?:-server)? |tacacs(?:-server)? |set system (?:login|root-authentication|authentication-order|radius-server|tacplus-server) |(?:PubkeyAuthentication|PasswordAuthentication|AuthenticationMethods|PermitRootLogin|AllowUsers|DenyUsers|IdentityFile)\s+)/i.test(line)) { return 'identity' }
    if (/^(?:ip ssh |crypto pki |set system services ssh |(?:HostKey|HostKeyAlgorithms|KexAlgorithms|StrictHostKeyChecking|TrustedUserCAKeys|RevokedKeys|Ciphers|MACs|UserKnownHostsFile|PubkeyAcceptedAlgorithms)\s+|(?:@(?:cert-authority|revoked) )?\S+ (?:ssh-|ecdsa-|sk-)\S+ )/i.test(line)) { return 'trust' }
    return 'unknown'
}

/** Preserve the context of identically spelled rules in different sections.
 * The grammar is deliberately narrow. This is a textual comparison, never a policy simulation. */
function rows (source: string): Row[] {
    if (typeof source !== 'string' || Buffer.byteLength(source) > 2097152) { throw new Error('Use up to 2 MiB per comparison.') }
    const lines = source.split(/\r?\n/, 20001)
    if (lines.length > 20000) { throw new Error('Use up to 20,000 lines per comparison.') }
    const result: Row[] = []
    let scope = ''
    for (const [index, raw] of lines.entries()) {
        if (raw.length > 8192) { throw new Error('A comparison line exceeds 8192 characters.') }
        const trimmed = raw.trim()
        if (!trimmed) { continue }
        if (trimmed === '!') { scope = ''; continue }
        if (/^#/.test(trimmed)) { continue }
        // Whitespace inside quoted values can be meaningful. Unsupported lines remain byte-sensitive.
        const line = /["'\\]/.test(trimmed) ? trimmed : trimmed.replace(/[ \t]+/g, ' ')
        if (!/^\s/.test(raw)) { scope = '' }
        const category = classify(line, scope)
        if (/^(?:(?:ip|ipv6) access-list |route-map |policy-map |Host |Match )/i.test(line)) { scope = line }
        const value = category === 'unknown' ? raw : line
        const text = category === 'unknown' ? unsupported :
            category === 'trust' || category === 'identity' || sensitive.test(line) ||
            /[\x00-\x1f\x7f-\x9f\u200b-\u200f\u202a-\u202e\u2066-\u2069\ufeff]/.test(line) ?
                'Sensitive setting · inspect source' : line.slice(0, 200)
        result.push({ category, scope, key: JSON.stringify([scope, category, value]), line: index + 1, text })
    }
    return result
}

/** Longest increasing subsequence of matched baseline positions. Pure insertions
 * leave all surviving rules in place, while a move remains visible even with duplicates. */
function inOrder (matches: number[]): Set<number> {
    const tails: number[] = []
    const previous: number[] = []
    for (let i = 0; i < matches.length; i++) {
        let lo = 0, hi = tails.length
        while (lo < hi) {
            const mid = Math.floor((lo + hi) / 2)
            if (matches[tails[mid]] < matches[i]) { lo = mid + 1 } else { hi = mid }
        }
        previous[i] = lo ? tails[lo - 1] : -1
        tails[lo] = i
    }
    const keep = new Set<number>()
    for (let index = tails[tails.length - 1]; index >= 0; index = previous[index]) {
        keep.add(matches[index])
    }
    return keep
}

export function compareDrift (baseline: string, current: string): DriftReport {
    const before = rows(baseline)
    const after = rows(current)
    const index = new Map<string, Row[]>()
    for (const row of before) {
        const bucket = index.get(row.key) || []
        bucket.push(row)
        index.set(row.key, bucket)
    }
    for (const bucket of index.values()) { bucket.reverse() }
    const changes: DriftChange[] = []
    const matched: { row: Row, beforeLine: number }[] = []
    const unseen = new Set(before)
    for (const row of after) {
        const old = index.get(row.key)?.pop()
        if (!old) {
            changes.push({ category: row.category, kind: 'added', text: row.text, afterLine: row.line })
        } else {
            unseen.delete(old)
            matched.push({ row, beforeLine: old.line })
        }
    }
    const keep = inOrder(matched.map(item => item.beforeLine))
    for (const { row, beforeLine } of matched) {
        if (keep.has(beforeLine)) { continue }
        changes.push({ category: row.category, kind: 'reordered', text: row.text, beforeLine, afterLine: row.line })
    }
    for (const row of unseen) {
        changes.push({ category: row.category, kind: 'removed', text: row.text, beforeLine: row.line })
    }
    return {
        changes, unknown: [...before, ...after].filter(row => row.category === 'unknown').length,
        baselineSha256: hash(baseline), currentSha256: hash(current),
    }
}

export function driftSummary (report: DriftReport, intended = ''): string {
    const expected = new Set(intended.trim().split(/[,\s]+/).filter(Boolean))
    for (const n of expected) {
        if (!/^[1-9]\d*$/.test(n) || Number(n) > Math.min(report.changes.length,500)) {
            throw Error('List the change numbers from this comparison separated by commas.')
        }
    }
    const lines = [
        'Configuration comparison · review only',
        'Baseline SHA-256 ' + report.baselineSha256,
        'Current SHA-256 ' + report.currentSha256,
        report.changes.length + ' line changes · ' + report.unknown + ' unsupported lines across both inputs',
        'Line order can affect behavior. Verify policy and scope on the original system.',
    ]
    for (const [i,row] of report.changes.slice(0, 500).entries()) {
        const position = (row.beforeLine ?? '–') + ' → ' + (row.afterLine ?? '–')
        lines.push(['#' + (i+1), expected.has(String(i+1)) ? 'Operator marked intended' : 'Review required', row.kind, row.category, position, row.text].join(' · '))
    }
    if (report.changes.length > 500) { lines.push('Showing the first 500 changes. Narrow the input for a complete view.') }
    return lines.join('\n')
}
