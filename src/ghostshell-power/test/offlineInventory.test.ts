import assert from 'node:assert/strict'
import { it } from 'node:test'
import { importInventory, mergeInventory } from '../src/operations/inventory'

it('reconciles vendor-neutral inventories offline with overlapping addresses and tenant IDs', () => {
    const row = { id: 'r1', name: 'edge', address: '2001:db8::1', tenant: 'blue', privateKey: 'discard' }
    const doc = (devices: object[]) => importInventory(JSON.stringify({ version: 1, source: 'cmdb', devices }))
    const first = doc([row, { ...row, tenant: 'red' }])
    const profiles = mergeInventory([], first.source, first.devices)
    assert.notEqual(profiles[0].id, profiles[1].id)
    assert.ok(!JSON.stringify(profiles).includes('discard'))
    const local = profiles.map(p => ({ ...p, options: { ...p.options, customKeymap: 'field' } }))
    const renamed = doc([{ ...row, name: 'edge-west', address: 'edge.lab' }])
    const next = mergeInventory(local, renamed.source, renamed.devices)
    assert.equal(next[0].id, profiles[0].id)
    assert.equal(next[0].options?.host, 'edge.lab')
    assert.equal(next[0].options?.customKeymap, 'field')
    assert.ok(next[1].inventory?.retired)
    assert.throws(() => doc([row, row]))
    assert.throws(() => doc([{ ...row, address: '; whoami' }]))
})
