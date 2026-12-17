import { test } from 'node:test'
import assert from 'node:assert/strict'
import { fieldPacks, fieldPreview, migrationStatus, comparePaths, offlineReport, summarizeLinks } from '../src/operations/fieldChecks.ts'
import { draftScope, freezeTargets, assertReviewed } from '../src/reviewTargets.ts'

test('seven field cards have bounded manual previews and link summaries', () => {
    assert.equal(Object.keys(fieldPacks).length, 7)
    for (const name of Object.keys(fieldPacks)) {
        assert.ok(fieldPreview(name, 'interfaces', ''))
        assert.ok(fieldPreview(name, 'peers', ''))
        assert.ok(fieldPreview(name, 'route', '192.0.2.7').endsWith('192.0.2.7'))
        assert.equal(fieldPreview(name, 'route', '192.0.2.7\ninvalid'), '')
    }
    assert.equal(fieldPreview('unknown', 'interfaces', ''), '')
    assert.match(summarizeLinks('eth0 UP\neth1 DOWN'), /connected · 1\s+Other link states · 1/)
})

test('imported path observations and migration queue preserve uncertainty', () => {
    const time = new Date().toISOString()
    const rows = offlineReport(JSON.stringify(['vpn', 'office'].map((vantage, i) => ({
        time, vantage, test: 'Address resolution', status: 'observed', output: '192.0.2.' + (i + 1),
    }))))
    assert.match(comparePaths(rows), /split DNS/)
    assert.throws(() => offlineReport('[{}]'))
    const hop = { handshake: time, exchangeState: 'post-quantum' }
    assert.match(migrationStatus({ hops: [hop] }), /Recent/)
    assert.match(migrationStatus({ hops: [hop, { ...hop, exchangeState: 'classical' }] }), /jump host/)
    assert.match(migrationStatus({ hops: [{ ...hop, externalProxy: true }] }), /Incomplete/)
    assert.match(migrationStatus({ hops: [{ ...hop, handshake: '2020-01-01' }] }), /Stale/)
})

test('draft recall and approvals bind route changes even on the same session', () => {
    const tab: any = { profile: { id: 'shared', inventory: { tenant: 'blue', vrf: 'vpn' } }, session: { open: true } }
    const initial = draftScope(tab)
    const [target] = freezeTargets([tab])
    tab.profile.inventory.tenant = 'red'
    assert.notEqual(draftScope(tab), initial)
    assert.throws(() => assertReviewed(target))
})
