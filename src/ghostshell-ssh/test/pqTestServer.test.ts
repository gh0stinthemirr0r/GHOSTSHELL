// GHOSTSHELL's SSH policies and connection report over real handshakes: the SSH binding against
// the vendored test server (vendor/pq-testserver) on 127.0.0.1, with throwaway host keys in a
// temporary folder. Both ends run the same russh fork, so this checks the app's side (what it
// offers, what the binding reports, how the app describes it), not interop with other servers.
// It skips itself unless the test server is built and the binding has ML-DSA host keys.
import { describe, it, before, after } from 'node:test'
import assert from 'node:assert/strict'
import * as fs from 'node:fs'
import * as os from 'node:os'
import * as path from 'node:path'
import { spawn, execFileSync, ChildProcess } from 'node:child_process'
import { createRequire } from 'node:module'
import { fileURLToPath } from 'node:url'
import { effectiveAlgorithms, isNullAlgorithm, isPostQuantumKex } from '../src/securityPolicy.ts'
import type { SSHSecurityPolicy } from '../src/securityPolicy.ts'
import { assessConnection, connectionSummary, connectionWarning, olderAlgorithmsInUse, readNegotiatedAlgorithms } from '../src/connectionSecurity.ts'

const vendor = fileURLToPath(new URL('../../../vendor/', import.meta.url))
const server = process.env.GHOSTSHELL_PQ_TESTSERVER || ['release', 'debug']
    .map(build => path.join(vendor, 'target', build, process.platform === 'win32' ? 'pq-testserver.exe' : 'pq-testserver'))
    .find(file => fs.existsSync(file))

function loadBinding (): any {
    try {
        const require = createRequire(fileURLToPath(new URL('../../app/package.json', import.meta.url)))
        const override = process.env.GHOSTSHELL_TEST_RUSSH
        return require(override ? path.resolve(override) : 'russh')
    } catch {
        return null
    }
}
const russh = loadBinding()
const library = russh ? {
    kex: russh.getSupportedKexAlgorithms().filter((x: string) => !isNullAlgorithm('kex', x)),
    serverHostKey: russh.getSupportedKeyTypes().filter((x: string) => !isNullAlgorithm('serverHostKey', x)),
    cipher: russh.getSupportedCiphers().filter((x: string) => !isNullAlgorithm('cipher', x)),
    hmac: russh.getSupportedMACs().filter((x: string) => !isNullAlgorithm('hmac', x)),
    compression: russh.getSupportedCompressionAlgorithms().reverse(),
} : null

const skip = !server ? 'vendor/pq-testserver is not built'
    : !library?.serverHostKey.includes('ssh-mldsa44-ed25519') || !library?.serverHostKey.includes('ssh-mldsa-87') ? 'this SSH binding has no ML-DSA host keys'
        : false

// what algorithms.ts ticks in a new profile
const newProfile = library ? {
    kex: [...library.kex.filter(isPostQuantumKex), 'curve25519-sha256', 'diffie-hellman-group16-sha512', 'diffie-hellman-group14-sha256'],
    serverHostKey: [...library.serverHostKey.filter((x: string) => x.includes('mldsa')), 'ssh-ed25519', 'ecdsa-sha2-nistp256', 'rsa-sha2-512', 'ssh-rsa'],
    cipher: ['chacha20-poly1305@openssh.com', 'aes256-gcm@openssh.com', 'aes256-ctr', 'aes128-ctr'],
    hmac: ['hmac-sha2-512-etm@openssh.com', 'hmac-sha2-256-etm@openssh.com', 'hmac-sha2-256', 'hmac-sha1'],
    compression: ['none'],
} : {}

describe('SSH policies over real handshakes with the vendored test server (loopback)', { skip }, () => {
    const password = `throwaway-${process.pid}`
    let dir = ''
    let child: ChildProcess|null = null
    let port = 0

    before(async () => {
        dir = fs.mkdtempSync(path.join(os.tmpdir(), 'ghostshell-pq-'))
        for (const type of ['ssh-mldsa44-ed25519', 'ssh-mldsa-87']) {
            execFileSync(server!, ['keygen', '--type', type, '--out', path.join(dir, type)])
        }
        execFileSync(server!, ['keygen', '--type', 'ssh-mldsa44-ed25519', '--out', path.join(dir, 'user')])
        child = spawn(server!, [
            'serve', '--host-key', path.join(dir, 'ssh-mldsa44-ed25519'), '--host-key', path.join(dir, 'ssh-mldsa-87'),
            '--password', password, '--authorized-key', path.join(dir, 'user.pub'), '--port', '0',
        ], { stdio: ['ignore', 'pipe', 'ignore'] })
        port = await new Promise<number>((resolve, reject) => {
            let out = ''
            child!.stdout!.on('data', data => {
                out += data
                const listening = /LISTENING 127\.0\.0\.1:(\d+)/.exec(out)
                if (listening) {
                    resolve(Number(listening[1]))
                }
            })
            child!.on('exit', code => reject(new Error(`pq-testserver exited with ${code}`)))
            setTimeout(() => reject(new Error('pq-testserver did not start')), 30000)
        })
    })

    after(() => {
        child?.kill()
        if (dir) {
            fs.rmSync(dir, { recursive: true, force: true })
        }
    })

    /** Connects with a policy's lists, reads the report before and after authentication */
    async function connect (policy: SSHSecurityPolicy, configured: object, knownHostKeyTypes: string[] = [], extra: string[] = []) {
        const offer = effectiveAlgorithms(configured, policy, library!, newProfile, knownHostKeyTypes, extra)
        let hostKeyType: string|null = null
        const transport = await russh.SshTransport.newSocket(`127.0.0.1:${port}`)
        const client = await russh.SSHClient.connect(transport, async (key: any) => {
            hostKeyType = key.algorithm()
            return true
        }, {
            preferred: { kex: offer.kex, key: offer.serverHostKey, ciphers: offer.cipher, mac: offer.hmac, compression: offer.compression },
            connectionTimeoutSeconds: 20,
        })
        const security = assessConnection(policy, offer.kex, await readNegotiatedAlgorithms(client), hostKeyType)
        const authenticated = await client.authenticateWithPassword('tester', password)
        assert.ok(authenticated instanceof russh.AuthenticatedSSHClient, 'password authentication')
        const afterAuthentication = await readNegotiatedAlgorithms(authenticated)
        await authenticated.disconnect()
        return { security, hostKeyType, afterAuthentication }
    }

    it('reports the post-quantum key exchange the server chose, before authentication', async () => {
        const { security, afterAuthentication } = await connect('quantum-preferred', newProfile)
        assert.equal(security.reported, true)
        assert.equal(security.state, 'post-quantum')
        assert.equal(connectionSummary(security), 'Post-quantum key exchange: mlkem768x25519-sha256 · host key ssh-mldsa44-ed25519')
        assert.equal(connectionWarning(security), null)
        assert.deepEqual(afterAuthentication, security.negotiated)
    })

    it('a host never seen presents its post-quantum composite key; one trusted with another type keeps that type', async () => {
        assert.equal((await connect('quantum-preferred', newProfile)).hostKeyType, 'ssh-mldsa44-ed25519')
        assert.equal((await connect('quantum-preferred', newProfile, ['ssh-mldsa-87'])).hostKeyType, 'ssh-mldsa-87')
    })

    it('"Quantum-safe only" gets a post-quantum key exchange', async () => {
        const { security } = await connect('quantum-strict', newProfile)
        assert.equal(security.state, 'post-quantum')
        assert.ok(isPostQuantumKex(security.negotiated!.kex))
    })

    it('every post-quantum method the binding implements completes a handshake and is reported as such', async () => {
        for (const kex of library!.kex.filter(isPostQuantumKex)) {
            const { security } = await connect('compatible', { ...newProfile, kex: [kex] })
            assert.equal(security.negotiated?.kex, kex)
            assert.equal(security.state, 'post-quantum', kex)
        }
    })

    it('authenticates with an ML-DSA user key the way the app loads one', async () => {
        // session/ssh.ts: KeyPair.parse, then authenticateWithKeyPair with no hash override
        const key = await russh.KeyPair.parse(fs.readFileSync(path.join(dir, 'user'), 'utf8'))
        assert.equal(key.algorithm, 'ssh-mldsa44-ed25519')
        const offer = effectiveAlgorithms(newProfile, 'quantum-preferred', library!, newProfile)
        const transport = await russh.SshTransport.newSocket(`127.0.0.1:${port}`)
        const client = await russh.SSHClient.connect(transport, async () => true, {
            preferred: { kex: offer.kex, key: offer.serverHostKey, ciphers: offer.cipher, mac: offer.hmac, compression: offer.compression },
            connectionTimeoutSeconds: 20,
        })
        const authenticated = await client.authenticateWithKeyPair('tester', key, null)
        assert.ok(authenticated instanceof russh.AuthenticatedSSHClient)
        await authenticated.disconnect()
    })

    it('a classical key exchange is reported with the warning, and older algorithms are pointed out', async () => {
        const classical = await connect('compatible', { ...newProfile, kex: ['curve25519-sha256'] })
        assert.equal(classical.security.state, 'classical')
        assert.match(connectionWarning(classical.security)!, /^Not post-quantum: .* offered no post-quantum method/)
        const older = await connect('restricted-legacy', { ...newProfile, kex: ['diffie-hellman-group14-sha1'], cipher: ['aes128-cbc'], hmac: ['hmac-sha1'] }, [], ['diffie-hellman-group14-sha1', 'aes128-cbc', 'hmac-sha1'])
        assert.deepEqual(olderAlgorithmsInUse(older.security), ['diffie-hellman-group14-sha1', 'aes128-cbc', 'hmac-sha1'])
    })
})
