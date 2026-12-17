import { describe, it } from 'node:test'
import assert from 'node:assert/strict'
import {
    PQ_KEX, SSH_SECURITY_POLICIES, connectionReuseKey, effectiveAlgorithms, explainNegotiationFailure, isHybridPostQuantumKex,
    isNullAlgorithm, isPostQuantumHostKey, isPostQuantumKex, isSSHSecurityPolicy, proxyCommandWarning, resolveSecurityPolicy,
    sortByStrength, stricterPolicy,
} from '../src/securityPolicy.ts'

// What the russh 0.1.38+0.63.3 binding reports (one post-quantum method)
const oldLibrary = {
    kex: ['mlkem768x25519-sha256', 'curve25519-sha256', 'curve25519-sha256@libssh.org', 'diffie-hellman-group-exchange-sha1', 'diffie-hellman-group-exchange-sha256', 'diffie-hellman-group1-sha1', 'diffie-hellman-group14-sha1', 'diffie-hellman-group14-sha256', 'diffie-hellman-group15-sha512', 'diffie-hellman-group16-sha512', 'diffie-hellman-group17-sha512', 'diffie-hellman-group18-sha512', 'ecdh-sha2-nistp256', 'ecdh-sha2-nistp384', 'ecdh-sha2-nistp521'],
    serverHostKey: ['ssh-dss', 'ecdsa-sha2-nistp256', 'ecdsa-sha2-nistp384', 'ecdsa-sha2-nistp521', 'ssh-ed25519', 'ssh-rsa', 'rsa-sha2-256', 'rsa-sha2-512'],
    cipher: ['aes128-ctr', 'aes192-ctr', 'aes256-ctr', 'aes128-gcm@openssh.com', 'aes256-gcm@openssh.com', 'aes128-cbc', 'aes192-cbc', 'aes256-cbc', 'chacha20-poly1305@openssh.com'],
    hmac: ['hmac-sha1', 'hmac-sha2-256', 'hmac-sha2-512', 'hmac-sha1-etm@openssh.com', 'hmac-sha2-256-etm@openssh.com', 'hmac-sha2-512-etm@openssh.com'],
    compression: ['zlib@openssh.com', 'zlib', 'none'],
}

// The rebuilt binding: sntrup761 under both names, the RFC 10042 NIST-curve hybrids, pure ML-KEM-1024
// and the ML-DSA-44 + Ed25519 host key, listed in no particular order
const supported = {
    ...oldLibrary,
    kex: ['curve25519-sha256', 'sntrup761x25519-sha512@openssh.com', 'mlkem1024-sha384', 'mlkem768nistp256-sha256', ...oldLibrary.kex.slice(3), 'mlkem1024nistp384-sha384', 'sntrup761x25519-sha512', 'mlkem768x25519-sha256', 'curve25519-sha256@libssh.org'],
    serverHostKey: [...oldLibrary.serverHostKey, 'ssh-mldsa44-ed25519@openssh.com'],
}

const ALL_PQ = ['mlkem768x25519-sha256', 'mlkem1024nistp384-sha384', 'mlkem768nistp256-sha256', 'sntrup761x25519-sha512', 'sntrup761x25519-sha512@openssh.com', 'mlkem1024-sha384']
const HYBRID_PQ = ALL_PQ.slice(0, 5)

// A profile as Tabby stores it: its default lists, sorted alphabetically on save, from before
// most post-quantum methods existed
const profile = {
    kex: ['curve25519-sha256', 'curve25519-sha256@libssh.org', 'diffie-hellman-group14-sha256', 'diffie-hellman-group16-sha512', 'ext-info-c', 'ext-info-s', 'kex-strict-c-v00@openssh.com', 'kex-strict-s-v00@openssh.com', 'mlkem768x25519-sha256'],
    serverHostKey: ['ecdsa-sha2-nistp256', 'ecdsa-sha2-nistp521', 'rsa-sha2-256', 'rsa-sha2-512', 'ssh-ed25519', 'ssh-rsa'],
    cipher: ['aes128-ctr', 'aes192-ctr', 'aes256-ctr', 'aes256-gcm@openssh.com', 'chacha20-poly1305@openssh.com'],
    hmac: ['hmac-sha1', 'hmac-sha1-etm@openssh.com', 'hmac-sha2-256', 'hmac-sha2-256-etm@openssh.com', 'hmac-sha2-512', 'hmac-sha2-512-etm@openssh.com'],
    compression: ['none'],
}

// A new profile: every post-quantum method ticked (algorithms.ts defaults), sorted as saved
const newProfile = {
    ...profile,
    kex: [...ALL_PQ, 'curve25519-sha256', 'curve25519-sha256@libssh.org', 'diffie-hellman-group14-sha256', 'diffie-hellman-group16-sha512'].sort(),
    serverHostKey: [...profile.serverHostKey, 'ecdsa-sha2-nistp384', 'ssh-mldsa44-ed25519', 'ssh-mldsa44-ed25519@openssh.com'].sort(),
}

const classical = (list: string[]) => list.filter(alg => !isPostQuantumKex(alg))

describe('SSH security policy: key exchange', () => {
    it('orders post-quantum methods for interop, strength and standards', () => {
        // ML-KEM-768 + X25519 (NIST's default parameter set, OpenSSH's default) first; the stronger
        // and NIST-curve ML-KEM hybrids next; sntrup761 (not a NIST standard) after ML-KEM; pure
        // ML-KEM-1024 (no classical half, experimental) last of all
        assert.deepEqual(PQ_KEX, ALL_PQ)
        assert.deepEqual(sortByStrength('kex', [...supported.kex].reverse()).slice(0, ALL_PQ.length), ALL_PQ)
    })

    it('every policy offers every post-quantum method it offers ahead of every classical one', () => {
        for (const policy of SSH_SECURITY_POLICIES) {
            for (const configured of [profile, newProfile, {}]) {
                const kex = effectiveAlgorithms(configured, policy, supported, newProfile).kex
                const firstClassical = kex.findIndex(alg => !isPostQuantumKex(alg))
                const lastPQ = kex.map(isPostQuantumKex).lastIndexOf(true)
                assert.ok(firstClassical < 0 || lastPQ < firstClassical, `${policy}: ${kex.join(',')}`)
            }
        }
    })

    it('quantum-strict requires a reviewed hybrid', () => {
        for (const configured of [profile, newProfile, {}, { ...profile, kex: ['curve25519-sha256'] }]) {
            assert.deepEqual(effectiveAlgorithms(configured, 'quantum-strict', supported).kex, HYBRID_PQ)
        }
        // what the library lacks is not offered: with the older binding, ML-KEM-768 + X25519 only
        assert.deepEqual(effectiveAlgorithms(profile, 'quantum-strict', oldLibrary).kex, ['mlkem768x25519-sha256'])
    })

    it('quantum-strict keeps 256-bit AEAD ciphers and encrypt-then-MAC', () => {
        const a = effectiveAlgorithms(profile, 'quantum-strict', supported)
        assert.deepEqual(a.cipher, ['aes256-gcm@openssh.com', 'chacha20-poly1305@openssh.com'])
        assert.deepEqual(a.hmac, ['hmac-sha2-512-etm@openssh.com', 'hmac-sha2-256-etm@openssh.com'])
        assert.ok(!a.serverHostKey.includes('ssh-rsa') && !a.serverHostKey.includes('ssh-dss'))
    })

    it('quantum-preferred offers every post-quantum hybrid, then the profile\'s classical methods as fallback', () => {
        const a = effectiveAlgorithms(profile, 'quantum-preferred', supported)
        assert.deepEqual(a.kex, [...HYBRID_PQ, 'curve25519-sha256', 'curve25519-sha256@libssh.org', 'diffie-hellman-group16-sha512', 'diffie-hellman-group14-sha256'])
        assert.deepEqual(a.cipher, ['aes256-gcm@openssh.com', 'chacha20-poly1305@openssh.com', 'aes256-ctr'])
        assert.deepEqual(a.hmac, ['hmac-sha2-512-etm@openssh.com', 'hmac-sha2-256-etm@openssh.com', 'hmac-sha2-512', 'hmac-sha2-256'])
        assert.ok(!a.serverHostKey.includes('ssh-rsa'))
    })

    it('quantum-preferred adds the hybrids even when a profile left them out, and pure ML-KEM only when ticked', () => {
        assert.deepEqual(effectiveAlgorithms({ ...profile, kex: ['curve25519-sha256'] }, 'quantum-preferred', supported).kex, [...HYBRID_PQ, 'curve25519-sha256'])
        // a new profile ticks the experimental pure method, which then follows the hybrids
        assert.deepEqual(effectiveAlgorithms(newProfile, 'quantum-preferred', supported).kex, [...ALL_PQ, 'curve25519-sha256', 'curve25519-sha256@libssh.org', 'diffie-hellman-group16-sha512', 'diffie-hellman-group14-sha256'])
        assert.deepEqual(effectiveAlgorithms({ ...profile, kex: ['curve25519-sha256'] }, 'quantum-preferred', oldLibrary).kex, ['mlkem768x25519-sha256', 'curve25519-sha256'])
    })

    it('quantum-preferred keeps a classical fallback when the profile ticked only SHA-1 key exchange', () => {
        const a = effectiveAlgorithms({ ...profile, kex: ['diffie-hellman-group1-sha1'] }, 'quantum-preferred', supported, newProfile)
        assert.deepEqual(a.kex, [...ALL_PQ, 'curve25519-sha256', 'curve25519-sha256@libssh.org', 'diffie-hellman-group16-sha512', 'diffie-hellman-group14-sha256'])
    })

    it('compatible retains modern configured choices, post-quantum first', () => {
        const a = effectiveAlgorithms(newProfile, 'compatible', supported)
        assert.deepEqual(a.kex, [...ALL_PQ, 'curve25519-sha256', 'curve25519-sha256@libssh.org', 'diffie-hellman-group16-sha512', 'diffie-hellman-group14-sha256'])
        assert.equal(a.cipher[0], 'aes256-gcm@openssh.com')
        assert.equal(a.cipher.at(-1), 'aes128-ctr')
        assert.ok(!a.hmac.some(name => name.includes('sha1')))
        assert.ok(!a.serverHostKey.includes('ssh-rsa'))
        assert.equal(a.cipher.length, 5)
        // unticked post-quantum methods stay off
        assert.deepEqual(effectiveAlgorithms(profile, 'compatible', supported).kex, ['mlkem768x25519-sha256', ...classical(effectiveAlgorithms(profile, 'compatible', supported).kex)])
    })

    it('adds only the explicitly approved legacy algorithm', () => {
        const a = effectiveAlgorithms(profile, 'legacy', supported, {}, [], ['diffie-hellman-group1-sha1'])
        assert.equal(a.kex.at(-1), 'diffie-hellman-group1-sha1')
        assert.ok(!a.cipher.includes('aes128-cbc') && !a.hmac.includes('hmac-sha1'))
        assert.ok(!a.serverHostKey.includes('ssh-rsa'))
        const restricted = effectiveAlgorithms(profile, 'restricted-legacy', supported, {}, [], ['aes128-cbc', 'ssh-rsa'])
        assert.ok(restricted.serverHostKey.includes('ssh-rsa'))
        assert.ok(restricted.cipher.includes('aes128-cbc'))
        assert.ok(!restricted.hmac.includes('hmac-sha1'))
    })

    it('keeps AES-128-GCM distinct from a separate 256-bit floor', () => {
        const configured = { ...profile, cipher: ['aes128-gcm@openssh.com'] }
        assert.deepEqual(effectiveAlgorithms(configured, 'quantum-preferred', supported).cipher, configured.cipher)
        assert.deepEqual(effectiveAlgorithms(configured, 'quantum-preferred', supported, {}, [], [], true).cipher, [])
    })

    it('rejects unreviewed PQ-like names', () => {
        const library = { ...supported, kex: [...supported.kex, 'mlkem768-sha256', 'mlkem1024x448-sha512'] }
        assert.deepEqual(effectiveAlgorithms({}, 'quantum-strict', library).kex, HYBRID_PQ)
        assert.ok(!isHybridPostQuantumKex('mlkem1024x448-sha512') && !isPostQuantumKex('mlkem768-sha256'))
        assert.ok(!isPostQuantumHostKey('ssh-mldsa-unknown'))
    })

    it('never passes on algorithms the library does not support', () => {
        const a = effectiveAlgorithms({ ...profile, cipher: ['3des-cbc', 'aes256-ctr'] }, 'compatible', supported)
        assert.deepEqual(a.cipher, ['aes256-ctr'])
        assert.ok(!a.kex.includes('ext-info-c'), 'markers are added by russh itself')
        assert.ok(!effectiveAlgorithms(newProfile, 'legacy', oldLibrary).kex.some(alg => alg.startsWith('sntrup')))
    })

    it('falls back to strong defaults instead of an empty list', () => {
        const a = effectiveAlgorithms({ ...profile, cipher: ['aes128-ctr'], serverHostKey: ['ssh-rsa'] }, 'quantum-preferred', oldLibrary, { serverHostKey: ['ssh-ed25519', 'ssh-rsa'] })
        assert.deepEqual(a.cipher, ['aes256-gcm@openssh.com', 'chacha20-poly1305@openssh.com'])
        assert.deepEqual(a.serverHostKey, ['ssh-ed25519'])
        // the post-quantum host key comes on top of the fallback, not instead of it
        const b = effectiveAlgorithms({ ...profile, serverHostKey: ['ssh-rsa'] }, 'quantum-preferred', supported, { serverHostKey: ['ssh-ed25519', 'ssh-rsa'] })
        assert.deepEqual(b.serverHostKey, ['ssh-mldsa44-ed25519@openssh.com', 'ssh-ed25519'])
    })

    it('explains a failed negotiation without tying post-quantum support to one OpenSSH version', () => {
        const err = new Error('NoCommonAlgo { kind: Kex, ours: ["mlkem768x25519-sha256"], theirs: ["curve25519-sha256", "ecdh-sha2-nistp256", "ext-info-s", "kex-strict-s-v00@openssh.com"] }')
        const strict = explainNegotiationFailure(err, 'quantum-strict')
        assert.match(strict!, /offers no post-quantum key exchange method that GHOSTSHELL supports; it offers curve25519-sha256, ecdh-sha2-nistp256\./)
        assert.doesNotMatch(strict!, /OpenSSH 9\.9 or later/)
        assert.match(explainNegotiationFailure(err, 'quantum-strict', '"web-01"')!, /"Quantum-safe only" policy \(required by "web-01"\) refuses classical key exchange/)
        const cipher = new Error('NoCommonAlgo { kind: Cipher, ours: ["aes256-gcm@openssh.com"], theirs: ["aes128-cbc"] }')
        assert.match(explainNegotiationFailure(cipher, 'quantum-preferred')!, /Client offered aes256-gcm@openssh.com.*Server offered aes128-cbc/)
        assert.match(explainNegotiationFailure(cipher, 'legacy')!, /fingerprint-bound legacy exceptions/)
        assert.equal(explainNegotiationFailure(new Error('Connection refused'), 'quantum-strict'), null)
    })

    it('compares required changes with build support without advising a blanket downgrade', () => {
        const message = (kind: string, alg: string) => explainNegotiationFailure('NoCommonAlgo { kind: ' + kind +
            ', ours: [], theirs: ["' + alg + '"] }', 'quantum-preferred', null, supported.kex, supported)!
        assert.match(message('Key', 'ssh-rsa'), /rsa-sha2-512/)
        assert.match(message('Cipher', 'aes128-cbc'), /Deprecated peer choices/)
        assert.match(message('Cipher', 'aes128-gcm@openssh.com'), /modern choices excluded/)
        assert.match(message('Cipher', 'not-implemented'), /No usable peer algorithm/)
        assert.doesNotMatch(message('Cipher', 'old'), /set .*Legacy/)
    })

    it('says no policy can help when the server offers only methods the library lacks', () => {
        // a server with only the pure ML-KEM-1024 of the CNSA 2.0 draft, which the 0.2.0 library lacks
        const thisBuild = supported.kex.filter(alg => alg !== 'mlkem1024-sha384')
        const pure = new Error('NoCommonAlgo { kind: Kex, ours: ["mlkem768x25519-sha256"], theirs: ["mlkem1024-sha384", "kex-strict-s-v00@openssh.com"] }')
        for (const policy of SSH_SECURITY_POLICIES) {
            const text = explainNegotiationFailure(pure, policy, null, thisBuild)!
            assert.match(text, /offers only mlkem1024-sha384, which this build of GHOSTSHELL does not implement \(pure ML-KEM-1024/, policy)
            assert.match(text, /no security policy can connect to it/, policy)
            assert.doesNotMatch(text, /set the security policy/, policy)
        }
        // a classical-only server is still told how to connect
        const classical = new Error('NoCommonAlgo { kind: Kex, ours: ["mlkem768x25519-sha256"], theirs: ["curve25519-sha256"] }')
        assert.match(explainNegotiationFailure(classical, 'quantum-strict', null, thisBuild)!, /refuses classical key exchange/)
    })

    it('never offers a null cipher or MAC, whatever the policy, profile or library lists', () => {
        // russh's own lists, unfiltered: it reports "clear" and "none" ciphers and a "none" MAC
        const raw = { ...supported, kex: ['none', ...supported.kex], cipher: ['clear', 'none', ...supported.cipher], hmac: ['none', ...supported.hmac], compression: ['none', 'zlib', 'zlib@openssh.com'] }
        // a profile (or an imported one) that ticked them
        const ticked = { ...profile, kex: ['none', ...profile.kex], cipher: ['none', 'clear', ...profile.cipher], hmac: ['none', ...profile.hmac] }
        for (const policy of SSH_SECURITY_POLICIES) {
            for (const configured of [profile, ticked, {}]) {
                // the app passes its default lists, as session/ssh.ts does
                const a = effectiveAlgorithms(configured, policy, raw, profile)
                for (const kind of ['kex', 'serverHostKey', 'cipher', 'hmac'] as const) {
                    assert.ok(!a[kind].some(alg => alg === 'none' || alg === 'clear'), `${policy}: ${kind} ${a[kind].join(',')}`)
                    // a profile that ticked the null ones still ends up with real algorithms
                    if (configured === ticked) {
                        assert.ok(a[kind].length > 0, `${policy}: ${kind} is not empty`)
                    }
                }
            }
        }
        // Legacy still offers every real cipher and MAC
        const legacy = effectiveAlgorithms(ticked, 'legacy', raw)
        assert.ok(legacy.cipher.every(alg => !alg.includes('cbc')))
        assert.ok(legacy.hmac.every(alg => !alg.includes('sha1')))
        // "none" compression only means no compression
        assert.deepEqual(legacy.compression, ['none'])
        assert.ok(isNullAlgorithm('cipher', 'none') && isNullAlgorithm('cipher', 'clear') && isNullAlgorithm('hmac', 'none'))
        assert.ok(!isNullAlgorithm('compression', 'none'))
    })
})

describe('SSH security policy: host keys', () => {
    const library = { ...supported, serverHostKey: [...supported.serverHostKey, 'ssh-mldsa44-ed25519'] }

    it('prefers the post-quantum composite for a host it has never seen', () => {
        for (const policy of SSH_SECURITY_POLICIES) {
            const keys = effectiveAlgorithms(newProfile, policy, library).serverHostKey
            assert.deepEqual(keys.slice(0, 3), ['ssh-mldsa44-ed25519', 'ssh-mldsa44-ed25519@openssh.com', 'ssh-ed25519'], policy)
        }
        assert.ok(isPostQuantumHostKey('ssh-mldsa44-ed25519@openssh.com') && !isPostQuantumHostKey('ssh-ed25519'))
    })

    it('offers ML-DSA alone after the composites and before classical keys, and only when ticked', () => {
        const withPure = { ...library, serverHostKey: [...library.serverHostKey, 'ssh-mldsa-44', 'ssh-mldsa-65', 'ssh-mldsa-87'] }
        const ticked = { ...newProfile, serverHostKey: [...newProfile.serverHostKey, 'ssh-mldsa-44', 'ssh-mldsa-65', 'ssh-mldsa-87'] }
        assert.deepEqual(effectiveAlgorithms(ticked, 'quantum-preferred', withPure).serverHostKey.slice(0, 6), [
            'ssh-mldsa44-ed25519', 'ssh-mldsa44-ed25519@openssh.com', 'ssh-mldsa-87', 'ssh-mldsa-65', 'ssh-mldsa-44', 'ssh-ed25519',
        ])
        assert.ok(!effectiveAlgorithms(profile, 'quantum-preferred', withPure).serverHostKey.includes('ssh-mldsa-87'))
    })

    it('the quantum-safe policies add it to profiles saved before it existed; compatible does not', () => {
        assert.equal(effectiveAlgorithms(profile, 'quantum-preferred', library).serverHostKey[0], 'ssh-mldsa44-ed25519')
        assert.equal(effectiveAlgorithms(profile, 'quantum-strict', library).serverHostKey[0], 'ssh-mldsa44-ed25519')
        assert.ok(!effectiveAlgorithms(profile, 'compatible', library).serverHostKey.some(isPostQuantumHostKey))
    })

    it('keeps the type a host is already trusted with first, so it is not asked about again', () => {
        const keys = effectiveAlgorithms(newProfile, 'quantum-preferred', library, {}, ['ecdsa-sha2-nistp256']).serverHostKey
        assert.deepEqual(keys.slice(0, 3), ['ecdsa-sha2-nistp256', 'ssh-mldsa44-ed25519', 'ssh-mldsa44-ed25519@openssh.com'])
        // several known types: the strongest of them first
        assert.deepEqual(effectiveAlgorithms(newProfile, 'quantum-preferred', library, {}, ['ecdsa-sha2-nistp256', 'ssh-ed25519']).serverHostKey.slice(0, 2), ['ssh-ed25519', 'ecdsa-sha2-nistp256'])
        // an RSA key is recorded as "ssh-rsa"; its SHA-2 signatures present the same key
        assert.deepEqual(effectiveAlgorithms(newProfile, 'quantum-preferred', library, {}, ['ssh-rsa']).serverHostKey.slice(0, 2), ['rsa-sha2-512', 'rsa-sha2-256'])
        assert.deepEqual(effectiveAlgorithms(newProfile, 'compatible', library, {}, ['ssh-rsa']).serverHostKey.slice(0, 2), ['rsa-sha2-512', 'rsa-sha2-256'])
        // a known type the policy does not allow is not brought back
        assert.ok(!effectiveAlgorithms(newProfile, 'quantum-preferred', library, {}, ['ssh-dss']).serverHostKey.includes('ssh-dss'))
        // a host known under the post-quantum type keeps it
        assert.equal(effectiveAlgorithms(newProfile, 'quantum-preferred', library, {}, ['ssh-mldsa44-ed25519@openssh.com']).serverHostKey[0], 'ssh-mldsa44-ed25519@openssh.com')
    })
})

describe('SSH security policy: combining policies', () => {
    it('resolves the profile\'s own policy, then the global one, then quantum-preferred', () => {
        assert.equal(resolveSecurityPolicy('legacy', 'quantum-strict'), 'legacy')
        assert.equal(resolveSecurityPolicy(null, 'quantum-strict'), 'quantum-strict')
        assert.equal(resolveSecurityPolicy(undefined, 'nonsense'), 'quantum-preferred')
    })

    it('a jump host never drops below the policy of the connection through it', () => {
        assert.equal(resolveSecurityPolicy('quantum-preferred', null, 'quantum-strict'), 'quantum-strict')
        assert.equal(resolveSecurityPolicy('legacy', null, 'quantum-preferred'), 'quantum-preferred')
        assert.equal(resolveSecurityPolicy('quantum-strict', null, 'legacy'), 'quantum-strict')
        assert.equal(stricterPolicy('compatible', 'legacy'), 'compatible')
        assert.equal(stricterPolicy('compatible', null), 'compatible')
    })

    it('a connection is shared only between profiles with the same policy and lists', () => {
        const strict = effectiveAlgorithms(profile, 'quantum-strict', supported)
        const preferred = effectiveAlgorithms(profile, 'quantum-preferred', supported)
        assert.notEqual(connectionReuseKey('quantum-strict', strict), connectionReuseKey('quantum-preferred', preferred))
        assert.equal(connectionReuseKey('quantum-preferred', preferred), connectionReuseKey('quantum-preferred', effectiveAlgorithms(profile, 'quantum-preferred', supported)))
        // a profile that unticks a classical method gets its own connection
        const fewer = effectiveAlgorithms({ ...profile, kex: ['curve25519-sha256'] }, 'quantum-preferred', supported)
        assert.notEqual(connectionReuseKey('quantum-preferred', fewer), connectionReuseKey('quantum-preferred', preferred))
        // the order host keys are asked in (which follows the host's known types) does not matter
        const known = effectiveAlgorithms(profile, 'quantum-preferred', supported, {}, ['ecdsa-sha2-nistp256'])
        assert.notDeepEqual(known.serverHostKey, preferred.serverHostKey)
        assert.equal(connectionReuseKey('quantum-preferred', known), connectionReuseKey('quantum-preferred', preferred))
    })

    it('recognises policy names', () => {
        assert.ok(isSSHSecurityPolicy('legacy'))
        assert.ok(isSSHSecurityPolicy('quantum-strict'))
        assert.ok(!isSSHSecurityPolicy('inherit'))
        assert.ok(!isSSHSecurityPolicy(null))
    })
})

describe('SSH security policy: proxy commands', () => {
    it('says plainly that an ssh proxy hop is outside the policy, and suggests a jump host', () => {
        for (const program of ['ssh', 'ssh.exe', 'C:\\Windows\\System32\\OpenSSH\\ssh.exe', '/usr/bin/ssh']) {
            const text = proxyCommandWarning(program, 'quantum-strict')
            assert.match(text, /outside GHOSTSHELL's security policy/)
            assert.match(text, /negotiated exchange separately/)
            assert.match(text, /"Quantum-safe only" policy end to end inside it/)
            assert.match(text, /jump host/)
        }
        const other = proxyCommandWarning('ncat', 'quantum-preferred')
        assert.match(other, /outside GHOSTSHELL's security policy/)
        assert.doesNotMatch(other, /ssh\.exe/)
    })
})
