// The SSH binding against a scripted server on 127.0.0.1: the server sends its version and an
// SSH_MSG_KEXINIT listing chosen methods, then records the client's KEXINIT and the first key
// exchange message, and hangs up. That shows what GHOSTSHELL puts on the wire under each policy,
// which method the library picks for a given server offer, and that "Quantum-safe only" refuses a
// classical-only server, without any real SSH server. It cannot show a completed key exchange.
import { describe, it } from 'node:test'
import assert from 'node:assert/strict'
import * as net from 'node:net'
import * as path from 'node:path'
import { createRequire } from 'node:module'
import { fileURLToPath } from 'node:url'
import { effectiveAlgorithms, explainNegotiationFailure, isNullAlgorithm } from '../src/securityPolicy.ts'
import type { AlgorithmKind, SSHSecurityPolicy } from '../src/securityPolicy.ts'

// the copy the app loads (app/node_modules/russh), or null when it cannot load here;
// GHOSTSHELL_TEST_RUSSH=<package folder> tries a binding before it is installed (its rxjs must
// resolve, for example through NODE_PATH=node_modules)
function loadBinding (): { russh: any, version: string }|null {
    try {
        const require = createRequire(fileURLToPath(new URL('../../app/package.json', import.meta.url)))
        const override = process.env.GHOSTSHELL_TEST_RUSSH
        const id = override ? path.resolve(override) : 'russh'
        return { russh: require(id), version: require(`${id}/package.json`).version }
    } catch {
        return null
    }
}
const binding = loadBinding()
const russh = binding?.russh

// what the client's first key exchange message carries, by method: the client's ephemeral
// public value(s), whose length identifies the method
const INIT_LENGTH: Record<string, number> = {
    'curve25519-sha256': 32,
    'ecdh-sha2-nistp256': 65,
    'mlkem768x25519-sha256': 1184 + 32,
    'sntrup761x25519-sha512': 1158 + 32,
    'sntrup761x25519-sha512@openssh.com': 1158 + 32,
    'mlkem768nistp256-sha256': 1184 + 65,
    'mlkem1024nistp384-sha384': 1568 + 97,
    'mlkem1024-sha384': 1568,
}

function nameList (names: string[]): Buffer {
    const value = Buffer.from(names.join(','), 'ascii')
    const length = Buffer.alloc(4)
    length.writeUInt32BE(value.length)
    return Buffer.concat([length, value])
}

/** An unencrypted SSH binary packet (RFC 4253 §6) */
function packet (payload: Buffer): Buffer {
    let padding = 8 - ((4 + 1 + payload.length) % 8)
    if (padding < 4) {
        padding += 8
    }
    const header = Buffer.alloc(5)
    header.writeUInt32BE(1 + payload.length + padding)
    header[4] = padding
    return Buffer.concat([header, payload, Buffer.alloc(padding)])
}

function serverKexInit (kex: string[]): Buffer {
    return packet(Buffer.concat([
        Buffer.from([20]), Buffer.alloc(16, 7),
        nameList(kex),
        nameList(['ssh-ed25519', 'ecdsa-sha2-nistp256', 'rsa-sha2-512']),
        nameList(['aes256-gcm@openssh.com', 'aes128-ctr']), nameList(['aes256-gcm@openssh.com', 'aes128-ctr']),
        nameList(['hmac-sha2-256']), nameList(['hmac-sha2-256']),
        nameList(['none']), nameList(['none']),
        nameList([]), nameList([]),
        Buffer.from([0, 0, 0, 0, 0]),
    ]))
}

interface Capture {
    /** The client's KEXINIT name-lists: kex, host keys, ciphers, ... */
    lists: string[][]
    /** Type and first string length of the message after KEXINIT, when the client sent one */
    next: { type: number, length: number }|null
    /** How the connection attempt ended */
    error: unknown
}

function readNameLists (payload: Buffer): string[][] {
    const lists: string[][] = []
    let offset = 17
    for (let i = 0; i < 10; i++) {
        const length = payload.readUInt32BE(offset)
        offset += 4
        lists.push(length ? payload.subarray(offset, offset + length).toString('ascii').split(',') : [])
        offset += length
    }
    return lists
}

async function negotiate (serverKex: string[], offer: Record<AlgorithmKind, string[]>): Promise<Capture> {
    const capture: Capture = { lists: [], next: null, error: null }
    let done!: () => void
    const finished = new Promise<void>(resolve => { done = resolve })
    const server = net.createServer(socket => {
        let buffer = Buffer.alloc(0)
        let versionSeen = false
        socket.on('error', () => null)
        socket.write('SSH-2.0-GhostShellTest_1.0\r\n')
        socket.write(serverKexInit(serverKex))
        socket.on('data', data => {
            buffer = Buffer.concat([buffer, data])
            if (!versionSeen) {
                const end = buffer.indexOf('\r\n')
                if (end < 0) {
                    return
                }
                versionSeen = true
                buffer = buffer.subarray(end + 2)
            }
            while (buffer.length >= 5) {
                const length = buffer.readUInt32BE(0)
                if (buffer.length < 4 + length) {
                    return
                }
                const payload = buffer.subarray(5, 4 + length - buffer[4])
                buffer = buffer.subarray(4 + length)
                if (payload[0] === 20) {
                    capture.lists = readNameLists(payload)
                } else {
                    capture.next = { type: payload[0], length: payload.length >= 5 ? payload.readUInt32BE(1) : 0 }
                    socket.destroy()
                    done()
                    return
                }
            }
        })
        socket.on('close', () => done())
    })
    await new Promise<void>(resolve => server.listen(0, '127.0.0.1', resolve))
    const port = (server.address() as net.AddressInfo).port
    try {
        const transport = await russh.SshTransport.newSocket(`127.0.0.1:${port}`)
        const client = await russh.SSHClient.connect(transport, async () => false, {
            preferred: { kex: offer.kex, key: offer.serverHostKey, ciphers: offer.cipher, mac: offer.hmac, compression: offer.compression },
            connectionTimeoutSeconds: 10,
        })
        client.disconnect()
    } catch (e) {
        capture.error = e
    }
    await Promise.race([finished, new Promise(resolve => setTimeout(resolve, 5000))])
    server.close()
    return capture
}

const skip = russh ? false : 'the SSH binding does not load here'

describe(`SSH key exchange against scripted server offers (loopback, russh binding ${binding?.version ?? 'not loaded'})`, { skip }, () => {
    const library = russh ? {
        kex: russh.getSupportedKexAlgorithms().filter((x: string) => !isNullAlgorithm('kex', x)),
        serverHostKey: russh.getSupportedKeyTypes().filter((x: string) => !isNullAlgorithm('serverHostKey', x)),
        cipher: russh.getSupportedCiphers().filter((x: string) => !isNullAlgorithm('cipher', x)),
        hmac: russh.getSupportedMACs().filter((x: string) => !isNullAlgorithm('hmac', x)),
        compression: russh.getSupportedCompressionAlgorithms().reverse(),
    } : null
    // a new profile: everything post-quantum the library has, plus the usual classical methods
    const profile = library ? {
        kex: [...library.kex.filter((x: string) => /^(mlkem|sntrup)/.test(x)), 'curve25519-sha256', 'curve25519-sha256@libssh.org', 'ecdh-sha2-nistp256', 'diffie-hellman-group14-sha256'],
        serverHostKey: library.serverHostKey,
        cipher: ['aes256-gcm@openssh.com', 'chacha20-poly1305@openssh.com', 'aes256-ctr'],
        hmac: ['hmac-sha2-512-etm@openssh.com', 'hmac-sha2-256-etm@openssh.com', 'hmac-sha2-256'],
        compression: ['none'],
    } : {}
    const offer = (policy: SSHSecurityPolicy) => effectiveAlgorithms(profile, policy, library!, profile)
    const has = (alg: string) => !!library?.kex.includes(alg)

    it('puts the policy\'s lists on the wire unchanged, plus the library\'s own markers', async () => {
        for (const policy of ['quantum-strict', 'quantum-preferred', 'legacy'] as SSHSecurityPolicy[]) {
            const lists = offer(policy)
            const { lists: wire } = await negotiate(['curve25519-sha256'], lists)
            assert.deepEqual(wire[0].filter(x => !x.startsWith('ext-info-') && !x.startsWith('kex-strict-')), lists.kex, policy)
            assert.ok(wire[0].includes('kex-strict-c-v00@openssh.com'), `${policy}: strict key exchange marker (Terrapin)`)
            assert.deepEqual(wire[1], lists.serverHostKey, `${policy}: host keys in the policy's order`)
            assert.deepEqual(wire[2], lists.cipher, `${policy}: ciphers`)
        }
    })

    it('"Quantum-safe only" refuses a classical-only server, with the explanation', async () => {
        const { error, next } = await negotiate(['curve25519-sha256', 'ecdh-sha2-nistp256'], offer('quantum-strict'))
        assert.equal(next, null, 'no key exchange was started')
        assert.match(explainNegotiationFailure(error, 'quantum-strict')!, /offers no post-quantum key exchange method that GHOSTSHELL supports; it offers curve25519-sha256, ecdh-sha2-nistp256\./)
    })

    it('"Quantum-safe preferred" falls back to classical only when the server has no post-quantum method in common', async () => {
        assert.deepEqual((await negotiate(['curve25519-sha256'], offer('quantum-preferred'))).next, { type: 30, length: INIT_LENGTH['curve25519-sha256'] })
        assert.deepEqual((await negotiate(['curve25519-sha256', 'mlkem768x25519-sha256'], offer('quantum-preferred'))).next, { type: 30, length: INIT_LENGTH['mlkem768x25519-sha256'] })
    })

    it('picks the server\'s post-quantum method whenever the library implements it', async () => {
        // what common servers offer: OpenSSH 8.9 to 9.8 (sntrup761 only), Bitvise and Rebex
        // (ML-KEM-1024 + P-384), FIPS-minded servers (ML-KEM-768 + P-256)
        const servers: [string, string][] = [
            ['sntrup761x25519-sha512@openssh.com', 'curve25519-sha256'],
            ['sntrup761x25519-sha512', 'curve25519-sha256'],
            ['mlkem1024nistp384-sha384', 'curve25519-sha256'],
            ['mlkem768nistp256-sha256', 'ecdh-sha2-nistp256'],
        ]
        for (const [pq, fallback] of servers) {
            const { next } = await negotiate([pq, fallback], offer('quantum-preferred'))
            const expected = has(pq) ? pq : fallback
            assert.deepEqual(next, { type: 30, length: INIT_LENGTH[expected] }, `server offering ${pq}: expected ${expected}`)
        }
    })

    it('uses the experimental pure ML-KEM-1024 only where no hybrid is in common', { skip: has('mlkem1024-sha384') ? false : 'this SSH library has no mlkem1024-sha384' }, async () => {
        assert.deepEqual((await negotiate(['mlkem1024-sha384', 'curve25519-sha256'], offer('quantum-preferred'))).next, { type: 30, length: INIT_LENGTH['mlkem1024-sha384'] })
        assert.deepEqual((await negotiate(['mlkem1024-sha384', 'mlkem768x25519-sha256'], offer('quantum-strict'))).next, { type: 30, length: INIT_LENGTH['mlkem768x25519-sha256'] })
    })
})
