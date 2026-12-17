import { it } from 'node:test'
import assert from 'node:assert/strict'
import { generateKeyPairSync, createHash } from 'node:crypto'
import { createRequire } from 'node:module'
import { mkdtemp, readFile, readdir, writeFile, rm } from 'node:fs/promises'
import { join } from 'node:path'
import { tmpdir } from 'node:os'
import { publishTuf } from '../../scripts/publish-tuf.mjs'
import { verifyUpdate } from '../lib/updateTrust.ts'

const dep = createRequire(new URL('../package.json', import.meta.url))
const { DownloadHTTPError } = dep('tuf-js/dist/error')

it('publishes immutable metadata from offline role keys, rotates root at both thresholds and verifies produced files using the application updater',
    { skip: process.platform !== 'win32' }, async t => {
        const dir = await mkdtemp(join(tmpdir(), 'ghostshell-offline-publisher-'))
        t.after(() => rm(dir, { recursive: true, force: true }))
        const file = 'ghostshell-3.1.0-setup-' + process.arch + '.exe'
        const binary = Buffer.from('only a synthetic installer')
        await writeFile(join(dir, file), binary)
        const manifest = { operation: 'init', installers: [{ file, sha256: createHash('sha256').update(binary).digest('hex') }],
            roles: {}, signers: {}, expires: {} }
        async function keys (role, names) {
            manifest.roles[role] = { publicKeys: names.map(n => n + '.pub.pem'), threshold: names.length }
            manifest.signers[role] = names.map(n => n + '.pem')
            for (const name of names) {
                const key = generateKeyPairSync('ed25519')
                await writeFile(join(dir, name + '.pem'), key.privateKey.export({ type: 'pkcs8', format: 'pem' }), { mode: 0o600 })
                await writeFile(join(dir, name + '.pub.pem'), key.publicKey.export({ type: 'spki', format: 'pem' }))
            }
        }
        for (const role of ['root', 'targets', 'snapshot', 'timestamp']) {
            await keys(role, role === 'root' ? ['old-A','old-B'] : [role])
            manifest.expires[role] = new Date(Date.now() + 7 * 86400000).toISOString()
        }
        const publish = async (output, previous) => {
            await writeFile(join(dir, 'manifest.json'), JSON.stringify(manifest))
            return publishTuf(join(dir, 'manifest.json'), join(dir, output), previous && join(dir, previous))
        }
        manifest.operation = 'bootstrap'
        await publish('bootstrap')
        assert.deepEqual((await readdir(join(dir, 'bootstrap'))).sort(), ['1.root.json', 'root.json'])
        const declarations = manifest.roles
        const rootSigners = manifest.signers.root
        delete manifest.roles
        delete manifest.signers.root
        manifest.operation = 'release'
        await publish('first', 'bootstrap')
        await assert.rejects(publish('first', 'bootstrap'), /already exists/)
        let feed = 'first'
        const fetcher = {
            async downloadBytes (url) {
                try { return await readFile(join(dir, feed, new URL(url).pathname.slice(1))) } catch { throw new DownloadHTTPError('absent', 404) }
            },
            async downloadFile () { assert.fail('Installer already downloaded') },
        }
        const verify = () => verifyUpdate(join(dir, file), '3.1.0', '3.0.0', new URL('https://test.invalid/'), join(dir, 'cache'),
            join(dir, 'first', 'root.json'), fetcher)
        await verify()
        manifest.operation = 'rotate'
        manifest.roles = declarations
        manifest.signers.root = rootSigners
        await keys('root', ['new-A','new-B'])
        await assert.rejects(publish('lacks-old-approval', 'first'), /signed by 0\/2/i)
        manifest.signers.root.push('old-A.pem','old-B.pem')
        await publish('rotated', 'first')
        feed = 'rotated'
        await verify()
        manifest.operation = 'release'
        delete manifest.signers.root
        delete manifest.roles
        await publish('updated', 'rotated')
        feed = 'updated'
        await verify()
        const names = await readdir(join(dir, feed))
        assert.ok(names.includes('1.root.json') && names.includes('2.root.json') && names.includes('3.snapshot.json'))
        await writeFile(join(dir, file), 'tampered')
        await assert.rejects(publish('wrong-artifact', 'updated'), /SHA-256/)
        assert.ok(!(await readdir(dir)).includes('wrong-artifact'))
    })
