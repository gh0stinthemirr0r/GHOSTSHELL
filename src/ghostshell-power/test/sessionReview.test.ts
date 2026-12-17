import assert from 'node:assert/strict'
import { test } from 'node:test'
import { SessionAccessLedger, reviewPane } from '../src/sessionReview'

function fixture () {
    let ended = 0
    const session = { open: true, shell: {} }
    const port = { type: 'Local', host: '127.0.0.1', port: 1234, targetAddress: 'fixture', targetPort: 5678 }
    const hop = {
        open: true, profile: { options: { host: 'fixture', password: 'SECRET' } },
        accessSummary: { references: 1, agent: 2, x11: 1, channels: 3, grantExpires: '2025-01-01', credentialExpires: '2035-01-01' },
        security: { certificateExpiry: '2030-01-01' },
        forwardedPorts: [port], removePortForward: async (p: unknown) => { assert.equal(p, port); hop.forwardedPorts = [] },
    }
    const pane = {
        profile: { name: 'Edge\n\u202e01', type: 'ssh', inventory: { tenant: 'lab' } },
        session, connectionChain: [hop], endReviewedShell: async (s: unknown) => { assert.equal(s, session); ended++ },
    }
    const tools = { terminal: pane, logging: true, logger: { generation: 1, encrypted: true } }
    const ledger = new SessionAccessLedger()
    const review = () => reviewPane(tools, ledger)
    return { pane, hop, tools, ledger, review, ended: () => ended }
}

test('access review displays only the intended expiry and forwarding metadata', () => {
    const { review } = fixture()
    const row = review()
    assert.equal(row.title, 'Edge01')
    assert.equal(row.scope, 'ssh · lab')
    assert.equal(row.recording, 'Encrypted')
    assert.match(row.hops[0].forwarding, /Agent grants 2 · X11 grants 1 · Forwarded channels 3/)
    assert.match(row.hops[0].expiries, /2035.*2025.*expired.*2030/)
    assert.doesNotMatch(JSON.stringify(row.hops), /SECRET/)
})

test('end targets exactly the reviewed channel and requires consent', async () => {
    const a = fixture(), b = fixture()
    const row = a.review()
    assert.equal(await a.ledger.run(row.id, 'End session', row.valid, async () => false, row.end), 'Cancelled')
    assert.equal(a.ended(), 0)
    assert.equal(await a.ledger.run(row.id, 'End session', row.valid, async () => true, row.end), 'Completed')
    assert.equal(a.ended(), 1)
    assert.equal(b.ended(), 0)
})

test('reconnect, channel replacement, rotation and sharing invalidate approval', async () => {
    const f = fixture()
    const first = f.review()
    assert.equal(await f.ledger.run(first.id, 'End session', first.valid, async () => {
        f.pane.session = { open: true, shell: {} }
        return true
    },first.end), 'Changed')
    const second = f.review()
    assert.notEqual(first.id, second.id)
    f.pane.session.shell = {}
    assert.equal(second.valid(), false)
    await assert.rejects(second.end())
    assert.equal(f.ended(), 0)
    const third = f.review()
    f.tools.logger.generation++
    assert.equal(third.recordingValid(), false)
    const port = third.hops[0].listeners[0]
    assert.equal(port.enabled, true)
    assert.equal(await f.ledger.run(third.id, 'Stop listener', port.valid, async () => {
        f.hop.accessSummary.references++
        return true
    }, port.stop), 'Changed')
    assert.equal(f.hop.forwardedPorts.length, 1)
    f.hop.accessSummary.references--
    f.hop.forwardedPorts[0].targetPort++
    assert.equal(port.valid(), false)
})

test('jump listeners are read-only and destination listener removal is scoped', async () => {
    const a = fixture(), b = fixture()
    a.pane.connectionChain.push(b.hop)
    const row = a.review()
    assert.equal(row.hops[1].listeners[0].enabled, false)
    const port = row.hops[0].listeners[0]
    assert.equal(await a.ledger.run(row.id, 'Stop listener', port.valid, async () => true, port.stop), 'Completed')
    assert.equal(a.hop.forwardedPorts.length, 0)
    assert.equal(b.hop.forwardedPorts.length, 1)
    assert.equal(port.valid(), false)
})

test('incident links are session-specific, ephemeral and excluded from bounded activity', async () => {
    const { ledger, review } = fixture()
    const row = review()
    assert.throws(() => ledger.link(row.session, 'unsafe\nvalue'))
    ledger.link(row.session, 'INC-0123')
    assert.equal(ledger.ticket(row.session), 'INC-0123')
    assert.equal(ledger.ticket({}), '')
    ledger.clearLinks()
    assert.equal(ledger.ticket(row.session), '')
    assert.equal(await ledger.run(row.id, 'End session', row.valid, async () => { throw Error('SECRET') }, row.end), 'Failed')
    assert.doesNotMatch(JSON.stringify(ledger.events), /INC-0123|SECRET|Edge|lab/)
    for (let i = 0; i < 101; i++) { ledger.record(i, 'End session', 'Failed') }
    assert.equal(ledger.events.length, 100)
})

test('local identity must match even when the pane survives replacement', async () => {
    let id = 'a', count = 0
    const pane = { profile: { type: 'local' }, session: { open: true, getID: () => id, destroy: async () => { count++ } } }
    const ledger = new SessionAccessLedger()
    const row = reviewPane({ terminal: pane }, ledger)
    id = 'b'
    await assert.rejects(row.end())
    assert.equal(count, 0)
    await reviewPane({ terminal: pane }, ledger).end()
    assert.equal(count, 1)
})
