// Offline SBOM attribution. No registry fetch is made during a release build.
import { readFileSync } from 'node:fs'
import { createHash } from 'node:crypto'

const catalog = JSON.parse(readFileSync(new URL('./xterm-source-evidence.json', import.meta.url), 'utf8'))
const hash = value => createHash('sha256').update(value).digest('hex')
export function mappedIndex (rows) {
    return hash(JSON.stringify([...rows].sort(([a], [b]) => a < b ? -1 : a > b ? 1 : 0)))
}

export function identifyMappedDependency (prefix, rows, parents) {
    const match = catalog.evidence.find(e => e.prefix === prefix)
    if (!match || !parents.has(prefix.split('/')[0]) || match.count !== rows.length || match.sha256 !== mappedIndex(rows)) { return null }
    return { ...match, origin: match.basis === 'xterm-addon-lock' ? catalog.ligaturesLock
        : 'https://github.com/xtermjs/xterm.js/blob/' + catalog.xtermCommit + '/addons/addon-image/package.json' }
}

/** Match an entire addon map including nested dependencies and generated webpack sources.
 * Missing text, duplicate paths or a differently built addon invalidate the attribution.
 */
export function identifyAddons (map) {
    const found = new Map()
    for (const parent of catalog.addons) {
        const rows = []
        const seen = new Set()
        for (const [index, source] of map.sources.entries()) {
            const relative = source.replace(/^webpack[^:]*:\/\/[^/]*\//, '')
            if (!relative.startsWith(parent.prefix + '/')) { continue }
            const body = map.sourcesContent?.[index]
            if (typeof body !== 'string' || seen.has(relative)) { rows.length = 0; break }
            rows.push([relative, hash(body)])
            seen.add(relative)
        }
        if (rows.length === parent.count && mappedIndex(rows) === parent.sha256) { found.set(parent.prefix, parent) }
    }
    return found
}
