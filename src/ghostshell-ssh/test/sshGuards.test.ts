import { describe, it } from 'node:test'
import assert from 'node:assert/strict'
import {
    approvedAlgorithms, ensureHandshake, exceptionScope, externalTransferURI, isPasswordChallenge, remoteMapping,
    snapshotRoute, stableAccount, trustScope, validTarget, verifiedX11Setup,
} from '../src/session/guards.ts'
import { forwardEndpoints, jumpChain } from '../../ghostshell-electron/src/sshImportReview.ts'

function profile () {
    return {
        id: 'device', name: 'Switch',
        inventory: { id: 'device', tenant: 'A', site: 'DC', vrf: 'red' },
        options: {
            host: '10.0.0.1', user: 'ops', port: 22, jumpHost: 'hopA', password: 'test-password', securityPolicy: 'legacy',
            exceptionTicket: 'CHG-01', exceptionOwner: 'engineer', exceptionFingerprint: 'SHA256:' + 'A'.repeat(43),
            exceptionAlgorithms: 'ssh-rsa', exceptionUntil: '2030-01-01T00:00:00Z', exceptionScope: '',
        },
    } as any
}

describe('SSH safety controls', () => {
    it('separates identical addresses across tenants, routes and sites while allowing display renames', () => {
        const base = profile()
        const scope = trustScope(base)
        base.name = 'Renamed'
        assert.equal(trustScope(base), scope)
        for (const field of ['tenant', 'site', 'vrf', 'id']) {
            const other = profile()
            other.inventory[field] = 'other'
            assert.notEqual(trustScope(other), scope)
        }
        base.options.jumpHost = 'hopB'
        assert.notEqual(trustScope(base), scope)
    })
    it('isolates same-address credentials across multiple jumps and recycled profile IDs', () => {
        const destination = profile()
        const middle = { ...profile(), id: 'hopA', type: 'ssh' }
        const first = { ...profile(), id: 'hopB', type: 'ssh' }
        middle.options.jumpHost = first.id
        first.options.jumpHost = null
        const route = () => snapshotRoute(destination, id => [middle, first].find(p => p.id === id))
        const original = route()
        const scope = trustScope(original[0])
        assert.ok(stableAccount(original[0]))
        assert.ok(!stableAccount(destination))
        first.name = 'another label'
        assert.equal(trustScope(route()[0]), scope)
        first.options.user = 'other'
        assert.notEqual(trustScope(route()[0]), scope)
        first.options.user = 'ops'
        first.inventory.tenant = 'other'
        assert.notEqual(trustScope(route()[0]), scope)
        first.inventory.tenant = 'A'
        first.options.host = '10.0.0.2'
        assert.notEqual(trustScope(route()[0]), scope)
        assert.equal(trustScope(original[0]), scope)
        first.options.user = '$LOGIN'
        assert.ok(!stableAccount(route()[0]))
        first.options.jumpHost = 'hopA'
        assert.throws(route, /Cyclic/)
        first.options.jumpHost = 'missing'
        assert.throws(route, /Missing/)
        first.options.jumpHost = null
        first.inventory.retired = true
        assert.throws(route, /retired/)
    })
    it('binds a single legacy exception to its scope, expiry, exact algorithm and fingerprint', () => {
        const p = profile()
        const available = { serverHostKey: ['ssh-rsa', 'ssh-ed25519'], hmac: ['hmac-sha1'] } as any
        const now = Date.parse('2029-01-01')
        const approve = () => approvedAlgorithms(p, 'legacy', available, now)
        assert.throws(approve)
        p.options.exceptionScope = exceptionScope(p)
        assert.deepEqual(approve(), ['ssh-rsa'])
        assert.throws(() => approvedAlgorithms(p, 'legacy', available, Date.parse('2031-01-01')))
        for (const key of ['exceptionOwner', 'exceptionTicket', 'user', 'host', 'exceptionUntil', 'exceptionFingerprint', 'jumpHost']) {
            const changed = structuredClone(p)
            changed.options[key] += '2'
            assert.throws(() => approvedAlgorithms(changed, 'legacy', available, now))
        }
        p.options.exceptionAlgorithms += ',hmac-sha1'
        p.options.exceptionScope = exceptionScope(p)
        assert.throws(approve)
        assert.deepEqual(approvedAlgorithms(p, 'restricted-legacy', available, now), ['ssh-rsa', 'hmac-sha1'])
        p.options.exceptionAlgorithms = 'ssh-ed25519'
        p.options.exceptionScope = exceptionScope(p)
        assert.throws(approve)
    })
    it('requires actual hybrid exchange evidence independently from host signature policy', () => {
        const handshake = { kex: 'mlkem768x25519-sha256', hostKey: 'ssh-ed25519' } as any
        ensureHandshake('quantum-strict', handshake, false)
        assert.throws(() => ensureHandshake('quantum-strict', null, false))
        assert.throws(() => ensureHandshake('quantum-strict', handshake, true))
        handshake.hostKey = 'ssh-mldsa-87'
        ensureHandshake('quantum-strict', handshake, true)
        for (const kex of ['curve25519-sha256', 'mlkem1024-sha384', 'mlkem-unknown', '']) {
            assert.throws(() => ensureHandshake('quantum-strict', { ...handshake, kex }, false))
        }
    })
    it('requires a remote mapping and valid endpoint for incoming forwards', () => {
        const fw = { type: 'Local', host: '::1', port: 4000, targetAddress: '127.0.0.1', targetPort: 22 } as any
        assert.equal(remoteMapping([fw], '::1', 4000), undefined)
        fw.type = 'Remote'
        assert.equal(remoteMapping([fw], '::1', 4000), fw)
        assert.equal(remoteMapping([fw], '::1', 4001), undefined)
        assert.equal(remoteMapping([], '::1', 4000), undefined)
        for (const host of ['bad host', 'a;b', 'host/path']) { assert.equal(validTarget(host, 22), false) }
        assert.equal(validTarget('localhost', 65536), false)
    })
    it('verifies the per-session X11 cookie and strips it from the local setup', () => {
        const packet = Buffer.alloc(50)
        packet[0] = 0x6c
        packet[2] = 11
        packet[6] = 18
        packet[8] = 16
        packet.write('MIT-MAGIC-COOKIE-1', 12)
        const cookie = Buffer.alloc(16, 42)
        cookie.copy(packet, 32)
        assert.equal(verifiedX11Setup(packet.subarray(0, 30), [cookie]), null)
        assert.throws(() => verifiedX11Setup(packet, [Buffer.alloc(16)]))
        assert.throws(() => verifiedX11Setup(packet, []))
        const result = verifiedX11Setup(packet, [cookie])!
        assert.equal(result.length, 14)
        assert.equal(result[6], 0)
        assert.ok(!result.includes(cookie))
    })
    it('keeps credentials out of external transfer arguments and refuses indirect routes', () => {
        const p = profile()
        assert.throws(() => externalTransferURI(p, 'ops'))
        p.options.jumpHost = null
        p.options.host = '::1'
        assert.equal(externalTransferURI(p, 'ops@example'), 'sftp://ops%40example@[::1]:22/')
    })
    it('does not remember MFA prompts or visible text', () => {
        assert.ok(isPasswordChallenge('Password: '))
        assert.ok(!isPasswordChallenge('Password: ', true))
        assert.ok(!isPasswordChallenge('One time password: '))
        assert.ok(!isPasswordChallenge('Password + token: '))
    })
    it('previews multi-hop OpenSSH aliases and parses IPv6 forwarding without guessing', () => {
        assert.deepEqual(jumpChain('ops@a:2222,[::1]:22'), [
            { user: 'ops', host: 'a', port: 2222 }, { user: undefined, host: '::1', port: 22 },
        ])
        assert.deepEqual(forwardEndpoints('[::1]:1000 [2001:db8::1]:443', false), {
            host: '::1', port: 1000, targetAddress: '2001:db8::1', targetPort: 443,
        })
        assert.equal(forwardEndpoints('1080', true).host, '127.0.0.1')
        assert.throws(() => forwardEndpoints('1 ::1:80', false))
        assert.throws(() => jumpChain('user@host:65536'))
    })
})
