import { createHash } from 'node:crypto'
import { lstatSync, readFileSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'

export function builtinHashes (directory, names, version) {
    const hashes = {}
    for (const name of names.filter(name => name !== 'ghostshell-web')) {
        const plugin = join(directory, name)
        const metadata = join(plugin, 'package.json')
        const entry = join(plugin, 'dist', 'index.js')
        for (const file of [plugin, metadata, join(plugin, 'dist'), entry]) {
            if (lstatSync(file).isSymbolicLink()) { throw new Error('Unexpected link in ' + name) }
        }
        const info = JSON.parse(readFileSync(metadata, 'utf8'))
        if (info.name !== name || info.version !== version || info.main !== 'dist/index.js' ||
            !info.keywords?.includes('ghostshell-builtin-plugin')) {
            throw new Error('Unexpected staged built-in metadata for ' + name)
        }
        hashes[name] = [metadata, entry].map(file => createHash('sha256').update(readFileSync(file)).digest('hex'))
    }
    return { version, hashes }
}

export function writeBuiltinHashes (names, version) {
    const record = builtinHashes('builtin-plugins', names, version)
    writeFileSync(join('app', 'dist', 'builtin-hashes.json'), JSON.stringify(record) + '\n')
}
