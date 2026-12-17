import { test } from 'node:test'
import assert from 'node:assert/strict'
import { paneStatus } from '../src/paneStatus.ts'

test('pane identity and protection come from the local route, separate from inferred prompt mode', () => {
    const input = {
        profile: { type: 'ssh', inventory: { tenant: 'North', environment: 'prod' }, options: { host: 'edge\u202e01', user: 'ops' } },
        route: { state: 'mixed', verified: true, hops: 2, fingerprint: 'SHA256:trusted' }, open: true,
        line: 'impersonator(config)#', recording: true, observing: true, targets: 3, vault: 'open' as const, recall: 'Private',
    }
    const s = paneStatus(input)
    assert.equal(s.target, 'North / ops@edge01')
    assert.doesNotMatch(s.details, /impersonator/)
    assert.match(s.status, /DRAFT ×3.*REC.*OBSERVER.*PROD.*KEX Mixed ×2.*Private.*inferred.*config/)
    assert.ok(s.risk)
    const stale = paneStatus({ ...input, open: false })
    assert.doesNotMatch(stale.details, /KEX|trusted|inferred/)
    assert.match(stale.status, /OFFLINE/)
    assert.match(paneStatus({ ...input, route: undefined }).status, /KEX Unknown · trust unconfirmed/)
})
