import assert from 'node:assert/strict'
import { test } from 'node:test'
import { createHash } from 'node:crypto'
import { readFileSync } from 'node:fs'
import { identifyAddons, identifyMappedDependency } from '../../scripts/source-evidence.mjs'

const read = file => readFileSync(new URL('../../' + file, import.meta.url), 'utf8')
const catalog = JSON.parse(read('scripts/xterm-source-evidence.json'))

test('xterm source attribution matches the installed addon lock, all source maps and every pinned embedded dependency', () => {
    const lock = read('ghostshell-terminal/yarn.lock')
    const combined = { sources: [], sourcesContent: [] }
    for (const entry of catalog.addons) {
        const dir = 'ghostshell-terminal/node_modules/' + entry.name + '/'
        const pkg = JSON.parse(read(dir + 'package.json'))
        assert.equal(pkg.version, entry.version)
        assert.ok(lock.includes(entry.integrity))
        const map = JSON.parse(read(dir + pkg.main + '.map'))
        for (const [index, name] of map.sources.entries()) {
            combined.sources.push('webpack-ghostshell-terminal:///' + name.replace(/^webpack:\/\//, '').replace(/\/(?:\.\.?\/)+/, '/'))
            combined.sourcesContent.push(map.sourcesContent[index])
        }
    }
    const parents = identifyAddons(combined)
    assert.equal(parents.size, 8)
    const grouped = new Map()
    for (const [index, source] of combined.sources.entries()) {
        const path = source.split('///')[1]
        const prefix = path.match(/^(.*\/node_modules\/(?:@[^/]+\/)?[^/]+)\//)?.[1]
        if (!prefix) { continue }
        if (!grouped.has(prefix)) { grouped.set(prefix, []) }
        grouped.get(prefix).push([path, createHash('sha256').update(combined.sourcesContent[index]).digest('hex')])
    }
    assert.equal(grouped.size, 11)
    let files = 0
    for (const [prefix, rows] of grouped) {
        const match = identifyMappedDependency(prefix, rows, parents)
        assert.ok(match, prefix)
        assert.equal(match.name, prefix.split('/node_modules/').at(-1))
        assert.match(match.integrity, /^sha512-[A-Za-z0-9+/]+=*$/)
        assert.equal(identifyMappedDependency(prefix, rows, new Map()), null)
        assert.equal(identifyMappedDependency(prefix, rows.slice(1), parents), null)
        assert.equal(identifyMappedDependency(prefix, [[rows[0][0], 'modified'], ...rows.slice(1)], parents), null)
        files += match.count
    }
    assert.equal(files, 69)
    const index = combined.sources.findIndex(s => s.includes('/ImageAddon/'))
    combined.sourcesContent[index] += 'changed'
    assert.equal(identifyAddons(combined).has('ImageAddon'), false)
    combined.sourcesContent[index] = null
    assert.equal(identifyAddons(combined).has('ImageAddon'), false)
})
