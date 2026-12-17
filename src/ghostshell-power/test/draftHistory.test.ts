import assert from 'node:assert/strict'
import { test } from 'node:test'
import { draftScope } from '../src/reviewTargets.ts'
import { HistoryStore, validHistoryTicket } from '../../ghostshell-ghostline/src/engine/history.ts'

const terminal = (inventory = {}, authUsername = 'noc') => ({
    title: 'Untrusted device title', session: { open: true }, sendInput () {}, sshSession: { authUsername },
    profile: {
        id: 'saved-edge', type: 'ssh', options: { host: 'edge.example', user: 'noc' },
        inventory: { tenant: 'north', site: 'hq', vrf: 'blue', environment: 'lab', ...inventory },
    },
})

test('draft scope isolates configured platform, authenticated account, tenant and routing context', () => {
    const profile = terminal()
    const untagged = draftScope(profile)
    profile.title = 'Another device title'
    assert.equal(draftScope(profile), untagged)
    assert.equal(draftScope(terminal({ platform: '' })), untagged)
    const tagged = draftScope(terminal({ platform: 'router' }))
    assert.notEqual(tagged, untagged)
    for (const change of [{ platform: 'switch' }, { vrf: 'red' }, { tenant: 'south' }, { site: 'remote' }]) {
        assert.notEqual(draftScope(terminal({ platform: 'router', ...change })), tagged)
    }
    assert.notEqual(draftScope(terminal({ platform: 'router' }, 'ops')), tagged)
})

test('ticket and favorite filters search individual scoped events without widening recall', () => {
    const store = new HistoryStore()
    const event = { command: 'show clock', scope: 'device-A', time: 1, ticket: 'INC-42', pinned: true }
    store.load([
        event, { ...event, pinned: false, ticket: 'INC-43', time: 2 },
        { ...event, scope: 'device-B', time: 3 }, { ...event, scope: undefined, time: 4 },
    ])
    const options = { scope: event.scope, events: true }
    assert.deepEqual(store.search('clock', options).map(row => row.entry.time), [2, 1])
    assert.deepEqual(store.search('clock', { scope: event.scope }).map(row => row.entry.time), [2])
    assert.deepEqual(store.search('sh', { ...options, ticket: 'INC-42', favorites: true }).map(row => row.entry), [event])
    for (const ticket of ['INC-4', 'inc-42', 'INC-43']) {
        assert.equal(store.search('', { ...options, ticket, favorites: true }).length, 0)
    }
    for (const invalid of ['INC 42', 'A'.repeat(65), 'INC-42\n', '\u202eticket', '']) {
        assert.equal(validHistoryTicket(invalid), false)
    }
    assert.equal(validHistoryTicket('NOC/INC-42'), true)
})
