// Optional maintainer check. Release builds use the reviewed offline digest catalog.
import { readFileSync } from 'node:fs'
import { createHash } from 'node:crypto'
import { list } from 'tar'
import assert from 'node:assert/strict'
import { mappedIndex } from './source-evidence.mjs'

const catalog = JSON.parse(readFileSync(new URL('./xterm-source-evidence.json', import.meta.url), 'utf8'))
const hash = bytes => createHash('sha256').update(bytes).digest('hex')
async function download (url) {
    const response = await fetch(url, { signal: AbortSignal.timeout(30000), redirect: 'error' })
    if (!response.ok) { throw new Error('Could not verify ' + url) }
    return Buffer.from(await response.arrayBuffer())
}
async function filesFor (entry) {
    const file = entry.name.split('/').at(-1) + '-' + entry.version + '.tgz'
    const bytes = await download('https://registry.npmjs.org/' + entry.name + '/-/' + file)
    assert.equal('sha512-' + createHash('sha512').update(bytes).digest('base64'), entry.integrity, file)
    const files = new Map()
    await new Promise((resolve, reject) => {
        const parser = list({ onReadEntry (item) {
            const chunks = []
            item.on('data', data => chunks.push(data))
            item.on('end', () => files.set(item.path.slice('package/'.length), Buffer.concat(chunks)))
        } })
        parser.on('end', resolve)
        parser.on('error', reject)
        parser.end(bytes)
    })
    return files
}

const lock = await download(catalog.ligaturesLock)
assert.equal(hash(lock), catalog.ligaturesLockSha256)
for (const addon of catalog.addons) {
    const files = await filesFor(addon)
    const manifest = JSON.parse(files.get('package.json'))
    const map = JSON.parse(files.get(manifest.main + '.map'))
    const sources = map.sources.map((name, index) => [
        name.replace(/^webpack:\/\//, '').replace(/\/(?:\.\.?\/)+/, '/'), map.sourcesContent[index],
    ])
    assert.equal(mappedIndex(sources.map(([name, text]) => [name, hash(text)])), addon.sha256, addon.name)
    for (const match of catalog.evidence.filter(row => row.prefix.startsWith(addon.prefix + '/'))) {
        const nested = await filesFor(match)
        if (match.basis === 'xterm-addon-lock') { assert.ok(lock.includes('/' + match.name + '-' + match.version + '.tgz#')) }
        const entries = sources.filter(([name]) => name.startsWith(match.prefix + '/') &&
            !name.slice(match.prefix.length + 1).includes('node_modules/')).map(([name, text]) => {
            const published = nested.get(name.slice(match.prefix.length + 1))
            assert.deepEqual(published, Buffer.from(text), name)
            return [name, hash(published)]
        })
        assert.equal(entries.length, match.count)
        assert.equal(mappedIndex(entries), match.sha256, match.name)
        console.log(match.name, match.version, entries.length, 'mapped source files verified')
    }
}
console.log('Verified', catalog.addons.length, 'addon maps and', catalog.evidence.length, 'embedded packages')
