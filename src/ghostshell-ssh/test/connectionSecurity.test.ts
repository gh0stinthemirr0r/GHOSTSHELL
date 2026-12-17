import { describe, it } from 'node:test'
import assert from 'node:assert/strict'
import {
    NegotiatedAlgorithms, assessRoute, reportedNegotiation, assessConnection, canReportNegotiatedAlgorithms, connectionBadge, connectionDetails, connectionSummary,
    connectionWarning, olderAlgorithmsInUse, readNegotiatedAlgorithms,
} from '../src/connectionSecurity.ts'

const offeredPreferred = ['mlkem768x25519-sha256', 'mlkem1024nistp384-sha384', 'sntrup761x25519-sha512', 'sntrup761x25519-sha512@openssh.com', 'curve25519-sha256', 'diffie-hellman-group14-sha256']
const offeredStrict = ['mlkem768x25519-sha256', 'sntrup761x25519-sha512', 'mlkem1024-sha384']

function negotiated (kex: string, extra: Partial<NegotiatedAlgorithms> = {}): NegotiatedAlgorithms {
    return {
        kex,
        hostKey: 'ssh-ed25519',
        cipherClientToServer: 'aes256-gcm@openssh.com',
        cipherServerToClient: 'aes256-gcm@openssh.com',
        macClientToServer: '',
        macServerToClient: '',
        compressionClientToServer: 'none',
        compressionServerToClient: 'none',
        ...extra,
    }
}

describe('negotiated algorithms', () => {
    it('reads what the SSH binding reports, and nothing it does not', async () => {
        const report = negotiated('mlkem768x25519-sha256')
        assert.deepEqual(await readNegotiatedAlgorithms({ negotiatedAlgorithms: () => report }), report)
        assert.deepEqual(await readNegotiatedAlgorithms({ negotiatedAlgorithms: async () => report }), report)
        // the binding keeps `this`
        const client = { report, negotiatedAlgorithms () { return this.report } }
        assert.deepEqual(await readNegotiatedAlgorithms(client), report)
        // an older binding, a key exchange not finished, a failure, an unexpected shape
        assert.equal(await readNegotiatedAlgorithms({}), null)
        assert.equal(await readNegotiatedAlgorithms(null), null)
        assert.equal(await readNegotiatedAlgorithms({ negotiatedAlgorithms: () => null }), null)
        assert.equal(await readNegotiatedAlgorithms({ negotiatedAlgorithms: () => { throw new Error('gone') } }), null)
        assert.equal(await readNegotiatedAlgorithms({ negotiatedAlgorithms: () => ({ kex: 42 }) }), null)
        // missing fields read as empty rather than undefined
        assert.equal((await readNegotiatedAlgorithms({ negotiatedAlgorithms: () => ({ kex: 'curve25519-sha256' }) }))!.hostKey, '')
    })

    it('knows whether a client class can report at all', () => {
        class Old { }
        class New { negotiatedAlgorithms () { return null } }
        assert.equal(canReportNegotiatedAlgorithms(Old), false)
        assert.equal(canReportNegotiatedAlgorithms(New), true)
        assert.equal(canReportNegotiatedAlgorithms(undefined), false)
    })
})

describe('connection security', () => {
    it('shows what was negotiated: post-quantum', () => {
        const c = assessConnection('quantum-preferred', offeredPreferred, negotiated('mlkem768x25519-sha256'), 'ssh-ed25519')
        assert.equal(c.state, 'post-quantum')
        assert.equal(c.reported, true)
        assert.equal(connectionSummary(c), 'Post-quantum key exchange: mlkem768x25519-sha256 · host key ssh-ed25519')
        assert.equal(connectionWarning(c), null)
        assert.deepEqual(connectionBadge(c), { label: 'Hybrid KEX', tone: 'success' })
        // sntrup761 counts too
        assert.equal(assessConnection('quantum-preferred', offeredPreferred, negotiated('sntrup761x25519-sha512@openssh.com'), null).state, 'post-quantum')
    })

    it('warns clearly when the negotiated key exchange is classical', () => {
        const c = assessConnection('quantum-preferred', offeredPreferred, negotiated('curve25519-sha256', { hostKey: 'rsa-sha2-512' }), 'ssh-rsa')
        assert.equal(c.state, 'classical')
        assert.equal(connectionSummary(c), 'Classical key exchange: curve25519-sha256 · host key rsa-sha2-512')
        const warning = connectionWarning(c)!
        assert.match(warning, /^Not post-quantum: traffic recorded from this connection could be decrypted later by a quantum computer\./)
        assert.match(warning, /did not select any of the post-quantum methods GHOSTSHELL offered \(mlkem768x25519-sha256, mlkem1024nistp384-sha384, sntrup761x25519-sha512, sntrup761x25519-sha512@openssh\.com\)/)
        assert.match(warning, /9\.0 \(sntrup761\) and 9\.9 \(ML-KEM\), unless the system's crypto policy removes it/)
        // without sntrup761 on offer, only the ML-KEM version applies
        const mlkemOnly = assessConnection('quantum-preferred', ['mlkem768x25519-sha256', 'curve25519-sha256'], negotiated('curve25519-sha256'), null)
        assert.doesNotMatch(connectionWarning(mlkemOnly)!, /8\.9/)
        assert.deepEqual(connectionBadge(c), { label: 'Classical key exchange', tone: 'warning' })
        // nothing post-quantum offered: the profile's policy is the reason
        const none = assessConnection('compatible', ['curve25519-sha256'], negotiated('curve25519-sha256'), null)
        assert.match(connectionWarning(none)!, /"Modern compatible" policy of this profile offered no post-quantum method/)
    })

    it('says only what it can know when the SSH library does not report', () => {
        // Offers alone cannot prove what ran
        const strict = assessConnection('quantum-strict', offeredStrict, null, 'ssh-ed25519')
        assert.equal(strict.state, 'unknown')
        assert.equal(strict.reported, false)
        assert.equal(connectionBadge(strict).tone, 'secondary')
        // both kinds offered: unknown, never claimed as post-quantum
        const preferred = assessConnection('quantum-preferred', offeredPreferred, null, 'ssh-ed25519')
        assert.equal(preferred.state, 'unknown')
        assert.match(connectionSummary(preferred), /^Key exchange not reported by this SSH library/)
        assert.match(connectionWarning(preferred)!, /no current handshake evidence/)
        assert.deepEqual(connectionBadge(preferred), { label: 'Key exchange not reported', tone: 'secondary' })
        // A classical offer is also unverified
        const legacyOnly = assessConnection('compatible', ['curve25519-sha256', 'ecdh-sha2-nistp256'], null, null)
        assert.equal(legacyOnly.state, 'unknown')
        assert.match(connectionSummary(legacyOnly), /not reported/)
    })

    it('lists every detail for the Connection security dialog', () => {
        const c = assessConnection('quantum-preferred', offeredPreferred, negotiated('mlkem768x25519-sha256', {
            cipherServerToClient: 'chacha20-poly1305@openssh.com',
            hostKey: 'ssh-mldsa44-ed25519@openssh.com',
        }), null)
        const lines = connectionDetails(c)
        assert.equal(lines[0], 'Policy: Quantum-safe preferred')
        assert.ok(lines.includes('Cipher: aes256-gcm@openssh.com to the server, chacha20-poly1305@openssh.com from it'))
        assert.ok(lines.includes('Server authentication: post-quantum hybrid signature (ssh-mldsa44-ed25519@openssh.com)'))
        assert.ok(lines.includes('MAC: part of the AEAD cipher'))
        assert.ok(lines.includes('Compression: none'))
        const ctr = connectionDetails(assessConnection('legacy', offeredPreferred, negotiated('curve25519-sha256', {
            cipherClientToServer: 'aes256-ctr',
            cipherServerToClient: 'aes256-ctr',
            macClientToServer: 'hmac-sha2-256-etm@openssh.com',
            macServerToClient: 'hmac-sha2-256-etm@openssh.com',
        }), null))
        assert.ok(ctr.includes('MAC: hmac-sha2-256-etm@openssh.com'))
        assert.ok(!ctr.some(line => line.startsWith('Older algorithms')))
    })

    it('points out older algorithms the connection uses', () => {
        const old = assessConnection('legacy', offeredPreferred, negotiated('diffie-hellman-group14-sha1', {
            hostKey: 'ssh-rsa',
            cipherClientToServer: 'aes128-cbc',
            cipherServerToClient: 'aes128-cbc',
            macClientToServer: 'hmac-sha1',
            macServerToClient: 'hmac-sha1',
        }), null)
        assert.deepEqual(olderAlgorithmsInUse(old), ['diffie-hellman-group14-sha1', 'ssh-rsa', 'aes128-cbc', 'hmac-sha1'])
        assert.ok(connectionDetails(old).includes('Deprecated algorithms in use: diffie-hellman-group14-sha1, ssh-rsa, aes128-cbc, hmac-sha1'))
        // the MAC negotiated next to an AEAD cipher is not used, so it does not count
        assert.deepEqual(olderAlgorithmsInUse(assessConnection('legacy', offeredPreferred, negotiated('mlkem768x25519-sha256', { macClientToServer: 'hmac-sha1', macServerToClient: 'hmac-sha1' }), null)), [])
        assert.deepEqual(olderAlgorithmsInUse(assessConnection('legacy', offeredPreferred, null, 'ssh-rsa')), [])
        const unreported = connectionDetails(assessConnection('quantum-preferred', offeredPreferred, null, 'ssh-ed25519'))
        assert.ok(unreported.includes('Cipher, MAC and compression: not reported by this SSH library'))
        assert.ok(unreported.some(line => line.startsWith('Server authentication: classical signature (ssh-ed25519)')))
    })
    it('distinguishes pure signatures, trust decisions and user authentication from strong exchange', () => {
        const facts = assessConnection('quantum-strict', offeredPreferred, negotiated('mlkem768x25519-sha256', { hostKey: 'ssh-mldsa-65' }), null)
        facts.hostTrust = 'unchecked (verification disabled)'
        facts.userAuthentication = 'password'
        assert.ok(connectionDetails(facts).includes('Server authentication: post-quantum signature (ssh-mldsa-65)'))
        assert.ok(connectionDetails(facts).includes('Host trust: unchecked (verification disabled)'))
        assert.ok(connectionDetails(facts).includes('User authentication: password'))
    })
})
describe('route evidence', () => {
    const hop = (kex: string) => ({
        ...assessConnection('quantum-preferred', offeredPreferred, negotiated(kex), 'ssh-ed25519'),
        fingerprint: 'SHA256:fixture', hostTrust: 'verified pin', observedAt: new Date().toISOString(),
    })
    const a = hop('mlkem768x25519-sha256')
    const b = hop('curve25519-sha256')
    it('distinguishes partial evidence, mixed routes, unknown methods and unverified hosts', () => {
        for (const chain of [[a, b], [b, a]]) {
            const route = assessRoute(chain, false, 'ops', 'device')
            assert.equal(route.state, 'mixed')
            assert.equal(route.tone, 'warning')
            assert.equal(route.hops, 2)
            assert.equal(route.verified, true)
            const partial = assessRoute([...chain, null], false, 'ops', 'device')
            assert.equal(partial.state, 'unknown')
            assert.match(partial.label, /classical hop/)
            assert.equal(partial.verified, false)
        }
        assert.equal(assessRoute([a, a], false, 'ops', 'device').tone, 'success')
        assert.equal(assessRoute([a], true, 'ops', 'device').state, 'unknown')
        assert.equal(assessRoute([hop('mlkem-future')], false, 'ops', 'device').state, 'unknown')
        assert.equal(assessRoute([{ ...a, hostTrust: 'accepted once' }], false, 'ops', 'device').tone, 'warning')
    })
    it('invalidates an unreported rekey and retains the exact payload from each event', () => {
        assert.equal(reportedNegotiation(null), null)
        assert.equal(reportedNegotiation({ kex: '' }), null)
        const original = negotiated('curve25519-sha256')
        const captured = reportedNegotiation(original)
        original.kex = 'mlkem768x25519-sha256'
        assert.equal(captured?.kex, 'curve25519-sha256')
        assert.equal(reportedNegotiation(original)?.kex, 'mlkem768x25519-sha256')
    })
})
