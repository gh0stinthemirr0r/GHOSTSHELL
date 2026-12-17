import { strict as assert } from 'node:assert'
import { generateKeyPairSync, sign } from 'node:crypto'
import { test } from 'node:test'
import { verifySessionExtension } from '../lib/sessionExtension'

test('only the pinned Ed25519 publisher can authorize an unexpired output-only extension', () => {
    const now = Date.now()
    const pair = generateKeyPairSync('ed25519')
    const publicKey = pair.publicKey.export({ format: 'pem', type: 'spki' }) as string
    const other = generateKeyPairSync('ed25519').publicKey.export({ format: 'pem', type: 'spki' }) as string
    const document = { version: 1, name: 'Lab', issued: new Date(now - 1000).toISOString(), expires: new Date(now + 1000).toISOString(),
        capability: 'session.output.read', code: 'self.onmessage=()=>{}' }
    const seal = (data: object) => {
        const payload = JSON.stringify(data)
        return { payload, signature: sign(null, Buffer.from('ghostshell-session-extension-v1\0' + payload), pair.privateKey).toString('base64') }
    }
    const valid = seal(document)
    assert.equal(verifySessionExtension(JSON.stringify(valid), publicKey, now).name, 'Lab')
    assert.throws(() => verifySessionExtension(JSON.stringify(valid), other, now), /signature/)
    assert.throws(() => verifySessionExtension(JSON.stringify({ ...valid, payload: valid.payload + ' ' }), publicKey, now), /signature/)
    assert.throws(() => verifySessionExtension(JSON.stringify(valid), publicKey, now + 1000), /expired/)
    assert.throws(() => verifySessionExtension(JSON.stringify(seal({ ...document, capability: 'vault.read' })), publicKey, now), /unsupported/)
    assert.throws(() => verifySessionExtension(' '.repeat(262145), publicKey, now), /256 KiB/)
})
