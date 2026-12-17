import { it } from 'node:test'
import assert from 'node:assert/strict'
import { createRequire } from 'node:module'
import * as fs from 'node:fs/promises'
import * as path from 'node:path'
import * as os from 'node:os'
import { generateKeyPairSync, createHash, sign } from 'node:crypto'
import { verifyUpdate } from '../lib/updateTrust'

const dep = createRequire(path.resolve(process.cwd(), 'app/package.json'))
const { canonicalize } = dep('@tufjs/canonical-json')
const { DownloadHTTPError } = dep('tuf-js/dist/error')
const sha = (data: string|Buffer) => createHash('sha256').update(data).digest('hex')
const tomorrow = new Date(Date.now() + 86400000).toISOString()
const previous = new Date(Date.now() - 86400000).toISOString()
function signer () {
    const { privateKey, publicKey } = generateKeyPairSync('ed25519')
    const key = { keytype: 'ed25519', scheme: 'ed25519', keyval: { public: publicKey.export({ format: 'der', type: 'spki' }).subarray(-32).toString('hex') } }
    return { key, id: sha(canonicalize(key)), sign: (item: object) => sign(null, Buffer.from(canonicalize(item)), privateKey).toString('hex') }
}
function envelope (body: object, keys: ReturnType<typeof signer>[]) {
    return Buffer.from(JSON.stringify({ signed: body, signatures: keys.map(k => ({ keyid: k.id, sig: k.sign(body) })) }))
}
function metadata (type: string, version: number, expires = tomorrow) { return { _type: type, spec_version: '1.0.31', version, expires } }

it('verifies actual update bytes, persists role rotation, rejects stale, interrupted and expired metadata', { skip: process.platform !== 'win32' }, async () => {
    const work = await fs.mkdtemp(path.join(os.tmpdir(), 'gs-tuf-'))
    try {
        const data = Buffer.from('synthetic installer')
        const filename = 'ghostshell-2.0.0-setup-' + process.arch + '.exe'
        const artifact = path.join(work, filename), cache = path.join(work, 'cache'), anchor = path.join(work, 'root.json')
        const original = signer(), replacement = signer()
        const remote = new Map<string, Buffer>()
        const fetcher = {
            downloadBytes: async (url: string) => {
                const value = remote.get(new URL(url).pathname.slice(1))
                if (!value) { throw new DownloadHTTPError('absent', 404) }
                return value
            },
            downloadFile: async () => { throw new Error('unexpected payload download') },
        }
        const root = (version: number, role: typeof original, keys: typeof original[]) => envelope({
            ...metadata('root', version), consistent_snapshot: false, keys: { [role.id]: role.key },
            roles: Object.fromEntries(['root', 'timestamp', 'snapshot', 'targets'].map(r => [r, { keyids: [role.id], threshold: 1 }])),
        }, keys)
        function release (version: number, key: typeof original, expiry = tomorrow) {
            const role = (type: string, extra: object) => envelope({ ...metadata(type, version, expiry), ...extra }, [key])
            remote.set('targets.json', role('targets', { targets: { [filename]: { hashes: { sha256: sha(data) }, length: data.length } } }))
            remote.set('snapshot.json', role('snapshot', { meta: { 'targets.json': { version } } }))
            remote.set('timestamp.json', role('timestamp', { meta: { 'snapshot.json': { version } } }))
        }
        const check = (installed = '1.0.0') => verifyUpdate(artifact, '2.0.0', installed, new URL('https://feed.invalid/'), cache, anchor, fetcher)
        await fs.writeFile(anchor, root(1, original, [original]))
        await fs.writeFile(artifact, data)
        release(1, original)
        await check()
        await assert.rejects(check('2.0.0'))
        remote.set('2.root.json', root(2, replacement, [original, replacement]))
        release(2, replacement)
        await check()
        remote.delete('2.root.json')
        await fs.writeFile(artifact, 'modified')
        await assert.rejects(check())
        await fs.writeFile(artifact, data)
        release(3, original)
        await assert.rejects(check())
        release(1, replacement)
        await assert.rejects(check())
        release(3, replacement, previous)
        await assert.rejects(check())
        release(3, replacement)
        remote.delete('snapshot.json')
        await assert.rejects(check())
        release(3, replacement)
        await check()
    } finally { await fs.rm(work, { recursive: true, force: true }) }
})
