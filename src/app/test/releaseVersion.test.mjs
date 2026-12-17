import assert from 'node:assert/strict'
import { readFile } from 'node:fs/promises'
import { test } from 'node:test'
import { builtinPlugins } from '../../scripts/vars.mjs'
import { RELEASE_NOTES } from '../../ghostshell-settings/src/releaseNotes.ts'

test('the app, built-in packages and latest bundled release notes use VERSION', async () => {
    const root = new URL('../../', import.meta.url)
    const version = (await readFile(new URL('VERSION', root), 'utf8')).trim()
    for (const name of ['app', ...builtinPlugins, 'ghostshell-web-demo']) {
        const file = new URL(name + '/package.json', root)
        const manifest = JSON.parse(await readFile(file, 'utf8'))
        assert.equal(manifest.version, version, name)
    }
    assert.equal(RELEASE_NOTES[0].version, 'v' + version)
    assert.ok(RELEASE_NOTES[0].name.includes(version))
})
