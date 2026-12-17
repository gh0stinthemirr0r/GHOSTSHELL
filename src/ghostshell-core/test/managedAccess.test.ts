import { it } from 'node:test'
import assert from 'node:assert/strict'
import { generateKeyPairSync, sign } from 'node:crypto'
import { allowedGrant, connectionResource, readAccessPolicy } from '../src/managedAccess'

it('binds policy to signer, OS actor, target, account, port, action, ticket and time', () => {
    const { publicKey, privateKey } = generateKeyPairSync('ed25519')
    const pem = publicKey.export({ format: 'pem', type: 'spki' }).toString()
    const now = Date.now(), time = (delta: number) => new Date(now + delta).toISOString()
    const profile = { id: 'edge', type: 'ssh', options: { host: 'edge.lab', port: 22, user: 'ops' } }
    const resource = connectionResource(profile)
    const payload = JSON.stringify({ version: 1, revision: 2, issuer: 'lab', tenant: 'blue', actor: 'operator', issued: time(-10000), expires: time(10000),
        grants: [{ action: 'connect', resource, ticket: 'CHG1', expires: time(1000) }] })
    const signature = sign(null, Buffer.from('ghostshell-access-v1\0' + payload), privateKey).toString('base64')
    const envelope = JSON.stringify({ payload, signature })
    const policy = readAccessPolicy(envelope, pem, 'operator', now)
    assert.equal(allowedGrant(policy, 'connect', resource, 'CHG1', now).tenant, 'blue')
    for (const [action, scope, ticket, when] of [
        ['export', resource, 'CHG1', now], ['connect', resource, 'CHG2', now], ['connect', resource, 'CHG1', now + 1000],
        ['connect', connectionResource({ ...profile, options: { ...profile.options, host: 'other' } }), 'CHG1', now],
    ] as const) { assert.throws(() => allowedGrant(policy, action, scope, ticket, when)) }
    assert.throws(() => readAccessPolicy(envelope, pem, 'other', now))
    assert.throws(() => readAccessPolicy(envelope, pem, 'operator', now + 10000))
    assert.throws(() => readAccessPolicy(envelope.replace('CHG1', 'CHG2'), pem, 'operator', now))
})

it('pins local execution, RDP gateway, VNC input mode and serial adapter to the managed grant', () => {
    for (const [type, before, after] of [
        ['local', { command: 'pwsh', args: [] }, { command: 'pwsh', args: ['-Command','other'] }],
        ['rdp', { gateway: 'gw-a' }, { gateway: 'gw-b' }],
        ['vnc', { viewOnly: true }, { viewOnly: false }],
        ['serial', { adapterId: 'USB-A' }, { adapterId: 'USB-B' }],
    ] as const) {
        assert.notEqual(connectionResource({ type, id: 'n1', options: before }), connectionResource({ type, id: 'n1', options: after }))
    }
})
