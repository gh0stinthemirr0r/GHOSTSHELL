import { it } from 'node:test'
import assert from 'node:assert/strict'
import { validateOTP } from '../lib/vaultAccess'

it('accepts a one-time password only for the exact authorized destination', () => {
    const cred = { key_type: 'otp', ip: '192.0.2.44', port: 22, username: 'engineer', key: 'fixture-only' }
    const check = (data: any) => validateOTP(data, cred.ip, cred.port, cred.username)
    assert.equal(check(cred), 'fixture-only')
    for (const altered of [{ ip: '192.0.2.45' }, { username: 'root' }, { port: 2222 }, { key_type: 'dynamic' }, { key: '' }]) {
        assert.throws(() => check({ ...cred, ...altered }))
    }
})
