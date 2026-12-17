// Settings → Security → HTTPS against this runtime's TLS library, over 127.0.0.1 only: which
// groups each policy offers (read from the ClientHello on the wire), which servers it reaches and
// which it refuses. Run it with the dev Electron binary too, since the app's TLS is Electron's
// BoringSSL, not the OpenSSL of a plain Node:
//   ELECTRON_RUN_AS_NODE=1 node_modules/electron/dist/electron.exe --import ./scripts/test-register.mjs --test app/test/tlsPolicy.test.mjs
// (an .mjs file, so the app's TypeScript builds leave it alone)
import { describe, it, before, after } from 'node:test'
import assert from 'node:assert/strict'
import * as crypto from 'node:crypto'
import * as net from 'node:net'
import tls from 'node:tls'
import { applyTlsPolicy, isPostQuantumGroup, supportedPostQuantumGroups } from '../lib/tlsPolicy.ts'

const runtime = process.versions.electron ? `Electron ${process.versions.electron} (BoringSSL)` : `Node ${process.versions.node} (OpenSSL ${process.versions.openssl})`

/** TLS NamedGroup code points (RFC 8446, RFC 10024, draft-ietf-tls-mlkem) */
const GROUP_IDS = {
    0x001D: 'X25519',
    0x0017: 'P-256',
    0x0018: 'P-384',
    0x0019: 'P-521',
    0x11EC: 'X25519MLKEM768',
    0x11EB: 'SecP256r1MLKEM768',
    0x11ED: 'SecP384r1MLKEM1024',
    0x0200: 'MLKEM512',
    0x0201: 'MLKEM768',
    0x0202: 'MLKEM1024',
    0x6399: 'X25519Kyber768Draft00',
}

// ---- a throwaway self-signed certificate, built here so the test needs no tools or key files

function der (tag, ...parts) {
    const body = Buffer.concat(parts)
    let length
    if (body.length < 0x80) {
        length = Buffer.from([body.length])
    } else {
        const bytes = []
        for (let n = body.length; n > 0; n >>= 8) {
            bytes.unshift(n & 0xff)
        }
        length = Buffer.from([0x80 | bytes.length, ...bytes])
    }
    return Buffer.concat([Buffer.from([tag]), length, body])
}

function oid (dotted) {
    const [a, b, ...rest] = dotted.split('.').map(Number)
    const bytes = [40 * a + b]
    for (const n of rest) {
        const chunk = [n & 0x7f]
        for (let v = n >> 7; v > 0; v >>= 7) {
            chunk.unshift(0x80 | (v & 0x7f))
        }
        bytes.push(...chunk)
    }
    return der(0x06, Buffer.from(bytes))
}

function selfSignedCertificate () {
    const { privateKey, publicKey } = crypto.generateKeyPairSync('ec', { namedCurve: 'P-256' })
    const ecdsaWithSha256 = der(0x30, oid('1.2.840.10045.4.3.2'))
    const name = der(0x30, der(0x31, der(0x30, oid('2.5.4.3'), der(0x0c, Buffer.from('localhost')))))
    const time = date => der(0x18, Buffer.from(date.toISOString().replace(/[-:T]/g, '').slice(0, 14) + 'Z'))
    const tbs = der(0x30,
        der(0xa0, der(0x02, Buffer.from([2]))),
        der(0x02, Buffer.from([1, ...crypto.randomBytes(8)])),
        ecdsaWithSha256,
        name,
        der(0x30, time(new Date(Date.now() - 3600_000)), time(new Date(Date.now() + 86400_000))),
        name,
        publicKey.export({ type: 'spki', format: 'der' }),
    )
    const signature = crypto.sign('sha256', tbs, privateKey)
    const certificate = der(0x30, tbs, ecdsaWithSha256, der(0x03, Buffer.from([0]), signature))
    return {
        key: privateKey.export({ type: 'pkcs8', format: 'pem' }),
        cert: `-----BEGIN CERTIFICATE-----\n${certificate.toString('base64').match(/.{1,64}/g).join('\n')}\n-----END CERTIFICATE-----\n`,
    }
}

// ---- loopback helpers

let credentials

/** A TLS server limited to `options` (groups, versions); resolves to whether a default client got through */
async function handshake (serverOptions) {
    const server = tls.createServer({ ...credentials, ...serverOptions }, socket => socket.end('ok'))
    server.on('tlsClientError', () => null)
    await new Promise(resolve => server.listen(0, '127.0.0.1', resolve))
    const { port } = server.address()
    try {
        return await new Promise(resolve => {
            // no group or version options: what the policy put in the defaults applies
            const socket = tls.connect({ host: '127.0.0.1', port, rejectUnauthorized: false })
            socket.setTimeout(5000, () => socket.destroy(new Error('timeout')))
            socket.on('secureConnect', () => {
                resolve({ ok: true, protocol: socket.getProtocol() })
                socket.destroy()
            })
            socket.on('error', error => resolve({ ok: false, error: error.message }))
        })
    } finally {
        server.close()
    }
}

/** The groups and key shares a default client puts in its ClientHello */
async function clientHello () {
    let record = Buffer.alloc(0)
    let resolveHello
    const hello = new Promise(resolve => { resolveHello = resolve })
    const server = net.createServer(socket => {
        socket.on('error', () => null)
        socket.on('data', data => {
            record = Buffer.concat([record, data])
            if (record.length >= 5 && record.length >= 5 + record.readUInt16BE(3)) {
                resolveHello(record)
                socket.destroy()
            }
        })
    })
    await new Promise(resolve => server.listen(0, '127.0.0.1', resolve))
    const client = tls.connect({ host: '127.0.0.1', port: server.address().port, rejectUnauthorized: false })
    client.on('error', () => null)
    const bytes = await hello
    client.destroy()
    server.close()

    // record header (5), handshake header (4), version (2), random (32), then the variable fields
    let offset = 5 + 4 + 2 + 32
    offset += 1 + bytes[offset]
    offset += 2 + bytes.readUInt16BE(offset)
    offset += 1 + bytes[offset]
    const end = offset + 2 + bytes.readUInt16BE(offset)
    offset += 2
    const name = id => GROUP_IDS[id] ?? `0x${id.toString(16)}`
    const isGrease = id => (id & 0x0f0f) === 0x0a0a
    const result = { groups: [], keyShares: [] }
    while (offset < end) {
        const type = bytes.readUInt16BE(offset)
        const length = bytes.readUInt16BE(offset + 2)
        const data = bytes.subarray(offset + 4, offset + 4 + length)
        if (type === 10) {
            for (let i = 2; i < 2 + data.readUInt16BE(0); i += 2) {
                if (!isGrease(data.readUInt16BE(i))) {
                    result.groups.push(name(data.readUInt16BE(i)))
                }
            }
        }
        if (type === 51) {
            for (let i = 2; i < 2 + data.readUInt16BE(0);) {
                const group = data.readUInt16BE(i)
                if (!isGrease(group)) {
                    result.keyShares.push(name(group))
                }
                i += 4 + data.readUInt16BE(i + 2)
            }
        }
        offset += 4 + length
    }
    return result
}

describe(`HTTPS policy on ${runtime}`, () => {
    const platform = { ecdhCurve: tls.DEFAULT_ECDH_CURVE, minVersion: tls.DEFAULT_MIN_VERSION }
    const pq = supportedPostQuantumGroups()

    before(() => {
        credentials = selfSignedCertificate()
    })
    after(() => applyTlsPolicy('compatible'))

    it('finds the post-quantum groups this TLS library accepts, X25519MLKEM768 first', () => {
        assert.equal(pq[0], 'X25519MLKEM768')
        for (const group of pq) {
            assert.doesNotThrow(() => tls.createSecureContext({ ecdhCurve: group }), group)
            assert.ok(isPostQuantumGroup(group))
        }
        assert.ok(!pq.includes('X25519Kyber768Draft00'), 'the pre-standard Kyber draft is never offered')
    })

    it('"Quantum-safe preferred" offers every post-quantum group first and keeps classical ones as fallback', async () => {
        assert.match(applyTlsPolicy('pq-hybrid'), /TLS 1\.2 and later$/)
        assert.equal(tls.DEFAULT_MIN_VERSION, 'TLSv1.2')
        const offered = tls.DEFAULT_ECDH_CURVE.split(':')
        assert.deepEqual(offered.slice(0, pq.length), pq)
        assert.ok(offered.includes('X25519') && offered.includes('P-256'))
        const hello = await clientHello()
        assert.deepEqual(hello.groups.slice(0, pq.length), pq, 'supported_groups on the wire')
        assert.ok(hello.groups.includes('X25519'))
        assert.equal(hello.keyShares[0], 'X25519MLKEM768', 'a key share for the hybrid, so a post-quantum server needs no extra round trip')
        assert.ok(!hello.keyShares.includes('MLKEM1024'), 'no oversized key share for a group listed only for fallback')
        assert.deepEqual(await handshake({ ecdhCurve: 'X25519MLKEM768' }), { ok: true, protocol: 'TLSv1.3' })
        assert.equal((await handshake({ ecdhCurve: 'X25519' })).ok, true, 'classical fallback')
        assert.equal((await handshake({ ecdhCurve: 'P-256', maxVersion: 'TLSv1.2' })).ok, true, 'TLS 1.2 fallback')
        for (const group of pq) {
            assert.equal((await handshake({ ecdhCurve: group })).ok, true, `a server that offers only ${group}`)
        }
    })

    it('"Quantum-safe only" offers post-quantum groups alone, TLS 1.3 only, and refuses classical servers', async () => {
        assert.match(applyTlsPolicy('pq-strict'), / only, TLS 1\.3 only$/)
        assert.deepEqual(tls.DEFAULT_ECDH_CURVE.split(':'), pq)
        assert.equal(tls.DEFAULT_MIN_VERSION, 'TLSv1.3')
        const hello = await clientHello()
        assert.deepEqual(hello.groups, pq)
        assert.ok(hello.keyShares.every(isPostQuantumGroup))
        assert.equal((await handshake({ ecdhCurve: 'X25519MLKEM768' })).ok, true)
        assert.equal((await handshake({ ecdhCurve: 'X25519' })).ok, false, 'classical-only server refused')
        assert.equal((await handshake({ ecdhCurve: 'X25519MLKEM768:X25519', maxVersion: 'TLSv1.2' })).ok, false, 'TLS 1.2 server refused')
    })

    it('every application starts from the platform defaults, so switching back undoes a stricter policy', async () => {
        applyTlsPolicy('pq-strict')
        assert.equal(applyTlsPolicy('compatible'), 'platform defaults')
        assert.deepEqual({ ecdhCurve: tls.DEFAULT_ECDH_CURVE, minVersion: tls.DEFAULT_MIN_VERSION }, platform)
        applyTlsPolicy('legacy')
        applyTlsPolicy('pq-hybrid')
        assert.equal(tls.DEFAULT_MIN_VERSION, 'TLSv1.2')
        assert.equal((await handshake({ ecdhCurve: 'X25519' })).ok, true)
        // an unknown or missing setting is the default policy
        applyTlsPolicy(undefined)
        assert.equal(tls.DEFAULT_ECDH_CURVE.split(':')[0], 'X25519MLKEM768')
    })

    it('old legacy preferences cannot lower the TLS floor across plugin or metadata traffic', async () => {
        applyTlsPolicy('legacy')
        assert.equal(tls.DEFAULT_MIN_VERSION, 'TLSv1.2')
        assert.equal(tls.DEFAULT_ECDH_CURVE.split(':')[0], 'X25519MLKEM768')
        for (const version of ['TLSv1', 'TLSv1.1']) {
            assert.equal((await handshake({ minVersion: version, maxVersion: version })).ok, false)
        }
        assert.equal((await handshake({ ecdhCurve: 'X25519' })).ok, true)
    })
})
