import { test } from 'node:test'
import assert from 'node:assert/strict'
import { protocolNames, protocolSteps, reviewProtocol } from '../src/operations/protocolGuides'

const examples = {
    DNS: [
        ['status: NOERROR', 'ANSWER: 1', 'answers: match'],
        ['status: NXDOMAIN', 'ANSWER: 0', 'answers: mismatch'],
    ],
    DHCP: [
        ['DHCPOFFER', 'DHCPACK', 'lease: match'],
        ['no offers received', 'DHCPNAK', 'lease: mismatch'],
    ],
    BGP: [
        ['BGP state = Established', 'Accepted prefixes: 23', 'path: match'],
        ['BGP state = Idle', 'Accepted prefixes: 0', 'path: mismatch'],
    ],
    OSPF: [
        ['adjacency settings: match', 'FULL/DR', 'route: match'],
        ['adjacency settings: mismatch', 'state: Down', 'route: mismatch'],
    ],
    STP: [
        ['root: match', 'port role: match', 'topology changes: 0'],
        ['root: mismatch', 'port role: mismatch', 'topology changes: 12'],
    ],
    IPsec: [
        ['IKE SA: established', 'CHILD_SA: installed', 'counter deltas: both'],
        ['IKE SA: down', 'CHILD_SA: expired', 'counter deltas: one'],
    ],
    TLS: [
        ['Protocol: TLSv1.3', 'Verify return code: 0 (ok)', 'identity: match'],
        ['handshake failed', 'Verify return code: 20', 'identity: mismatch'],
    ],
}
for (const [name, [good, bad]] of Object.entries(examples)) {
    test(name + ' follows supplied observations with explicit checks and unresolved evidence', () => {
        const guide = protocolSteps(name)
        assert.equal(guide.length,good.length)
        const input = Object.fromEntries(guide.map((step,i) => [step.id, good[i]]))
        assert.equal(reviewProtocol(name, input).status, 'pass')
        for (const [i,step] of guide.entries()) {
            const rejected = reviewProtocol(name,{ ...input, [step.id]:bad[i] })
            assert.equal(rejected.status,'fail')
            assert.equal(rejected.next, step.title)
            for (const unknown of ['', 'no data', good[i] + '\n' + bad[i], good[i] + '\x00', 'a'.repeat(8193)]) {
                const missing = reviewProtocol(name,{ ...input, [step.id]:unknown })
                assert.equal(missing.status,'unknown')
                assert.equal(missing.next, step.title)
            }
        }
    })
}

test('protocol review omits pasted text, accepts only defined names and avoids inferring unknown states', () => {
    assert.deepEqual(protocolNames, Object.keys(examples))
    const privateText = 'fixture-credential'
    assert.doesNotMatch(JSON.stringify(reviewProtocol('DNS', { 'dns-reply': 'status: NOERROR ' + privateText })), /fixture-credential/)
    assert.equal(reviewProtocol('OSPF', { 'ospf-state': '2WAY/DROTHER' }).steps[1].status, 'unknown')
    assert.equal(reviewProtocol('STP', { 'stp-role': 'alternate blocking' }).steps[1].status, 'unknown')
    assert.equal(reviewProtocol('DHCP', { 'dhcp-grant': 'No DHCPACK received' }).steps[1].status, 'unknown')
    for (const name of ['constructor', '__proto__','unknown']) {
        assert.deepEqual(protocolSteps(name), [])
        assert.equal(reviewProtocol(name, {}).status, 'unknown')
    }
})
