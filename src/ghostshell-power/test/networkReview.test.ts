import { test } from 'node:test'
import assert from 'node:assert/strict'
import { parseField } from '../src/operations/fieldParsers'
import { fieldPacks, offlineReport, comparePaths, fleetCoverage, fleetRoute, fleetTarget } from '../src/operations/fieldChecks'
import { explainPath, routeFacts } from '../src/operations/pathInvestigation'
import { maintenanceWindow, changeOutcome, precheckReview, runChange, ChangeEntry } from '../src/operations/changeRun'

// Synthetic redacted transcripts. These exercise specific display layouts, not device firmware.
const samples: Record<keyof typeof fieldPacks, string[][]> = {
    EOS: [
        ['Port Name Status Vlan Duplex Speed Type\nEt1 uplink connected trunk full 10G 10GBASE-SR', 'Et1', 'connected'],
        ['B E 192.0.2.0/24 [20/0] via 198.51.100.1, Ethernet1', '192.0.2.0/24', '198.51.100.1'],
        ['Port Neighbor Device ID Neighbor Port ID TTL\nEt1 switch-1 Ethernet2 120', 'Et1', 'switch-1'],
    ],
    'NX-OS': [
        ['Eth1/1 -- notconnect 10 auto auto 10Gbase-SR', 'Eth1/1', 'notconnect'],
        ['192.0.2.0/24, ubest/mbest: 1/0\n  *via 198.51.100.1, Eth1/1, [1/0], 1d', '192.0.2.0/24', '198.51.100.1'],
        ['switch-2 Eth1/1 120 BR Ethernet1/2', 'Eth1/1', 'switch-2'],
    ],
    FortiOS: [
        ['== [ port1 ]\n  mode: static\n  status: up\n  speed: 1000Mbps', 'port1', 'up'],
        ['Routing entry for 192.0.2.0/24\n  * 198.51.100.1, via port1', '192.0.2.0/24', '198.51.100.1'],
        ['192.0.2.5 4 02:00:00:00:00:05 port1', '192.0.2.5', '02:00:00:00:00:05'],
    ],
    'PAN-OS': [
        ['ethernet1/1 16 up(1000/full) 02:00:00:00:00:01', 'ethernet1/1', 'up(1000/full)'],
        ['192.0.2.0/24 198.51.100.1 10 A S ethernet1/1', '192.0.2.0/24', '198.51.100.1'],
        ['ethernet1/1 192.0.2.5 02:00:00:00:00:05 ethernet1/1 c 220', '192.0.2.5', '02:00:00:00:00:05'],
    ],
    Linux: [
        ['eth0 DOWN 02:00:00:00:00:05 <BROADCAST,MULTICAST>', 'eth0', 'DOWN'],
        ['192.0.2.5 via 198.51.100.1 dev eth0 src 198.51.100.20', '192.0.2.5', '198.51.100.1'],
        ['2001:db8::1 dev eth0 lladdr 02:00:00:00:00:05 STALE', '2001:db8::1', '02:00:00:00:00:05'],
    ],
    macOS: [
        ['en0: flags=8863<UP,BROADCAST,SMART,RUNNING,SIMPLEX,MULTICAST> mtu 1500\n\tether 02:00:00:00:00:05\n\tstatus: active', 'en0', 'active'],
        ['   route to: 192.0.2.5\ndestination: default\n       mask: default\n    gateway: 198.51.100.1\n  interface: en0', '192.0.2.5', '198.51.100.1'],
        ['? (192.0.2.5) at 2:0:0:0:0:5 on en0 ifscope [ethernet]', '192.0.2.5', '02:00:00:00:00:05'],
    ],
    Windows: [
        ['Ethernet 2  Virtual Adapter 12 Up 02-00-00-00-00-05 1 Gbps', 'Ethernet 2 Virtual Adapter', 'Up'],
        ['DestinationPrefix : 192.0.2.0/24\nNextHop : 198.51.100.1', '192.0.2.0/24', '198.51.100.1'],
        ['12 192.0.2.5 02-00-00-00-00-05 Reachable ActiveStore', '192.0.2.5', '02-00-00-00-00-05'],
    ],
}

for (const [platform, fixtures] of Object.entries(samples)) {
    test(platform + ' parses interface, route and neighbor fixtures without treating banner text as evidence', () => {
        for (const [i, check] of ['interfaces', 'route', 'peers'].entries()) {
            const [transcript, subject, value] = fixtures[i]
            const result = parseField(platform, check, 'Banner says connected\n' + transcript + '\nedge#')
            assert.deepEqual(result.map(r => [r.subject, r.value]), [[subject, value]])
            assert.deepEqual(parseField(platform, check, 'log: connection up, port down'), [])
            assert.deepEqual(parseField(platform, check, '\x1b[H' + transcript), [])
            assert.deepEqual(parseField(platform, check, transcript + ' '.repeat(65537)), [])
            assert.deepEqual(parseField('unknown', check, transcript), [])
        }
    })
}

test('macOS keeps missing link information, unknown routes and incomplete ARP distinct', () => {
    assert.deepEqual(parseField('macOS','interfaces','utun1: flags=8051<UP,POINTOPOINT,RUNNING,MULTICAST> mtu 1390'), [])
    assert.deepEqual(parseField('macOS','interfaces','en0: flags=8863<UP> mtu 1500\nstatus: inactive').map(r => r.value), ['inactive'])
    const output = 'route to: 192.0.2.1\ngateway: 198.51.100.1\nroute to: 192.0.2.2\ninterface: utun0'
    assert.deepEqual(parseField('macOS','route',output), [{ subject: '192.0.2.2', value: 'Gateway not reported', detail: 'utun0' }])
    assert.deepEqual(parseField('macOS','route','route to: 192.0.2.5\ngateway: 256.0.0.1\ninterface: en0'), [])
    assert.deepEqual(parseField('macOS','peers','? (192.0.2.2) at (incomplete) on en0 ifscope [ethernet]'),
        [{ subject: '192.0.2.2', value: 'INCOMPLETE', detail: 'en0' }])
})

const time = '2026-12-16T12:00:00Z'
const base = { time, destination: 'example.org', port: 443, status: 'observed', test: 'TCP', vantage: 'office', output: 'ok' }
const report = (rows: any[]) => offlineReport(JSON.stringify(rows))

test('offline evidence is endpoint scoped, bounded and whitelisted', () => {
    const [row] = report([{ ...base, elapsedMs: 12, peer: '192.0.2.5', source: '192.0.2.23', resource: 'untrusted', raw: 'ignore' }])
    assert.equal(row.elapsedMs, 12)
    assert.equal(row.peer, '192.0.2.5')
    assert.equal(row.resource, 'workstation')
    assert.equal('raw' in row, false)
    for (const change of [{ elapsedMs: -1 }, { peer: 'unknown' }, { source: '192.0.2.5\n' }, { time: '2026' }, { port: null }]) {
        assert.throws(() => report([{ ...base, ...change }]))
    }
    assert.throws(() => report([base, { ...base, port: 8443 }]), /same destination/)
    assert.throws(() => comparePaths([row, { ...row, destination: 'other.example.org' }]), /same destination/)
})

test('path comparison uses the newest check per location and skips missing fields and formatting differences', () => {
    const b = { ...base, vantage: 'vpn' }
    const rows = report([
        { ...b, time: '2026-12-15T12:00:00Z', peer: '192.0.2.1' },
        { ...base, peer: '192.0.2.2' }, { ...b, peer: '192.0.2.2' },
        { ...base, test: 'Route', output: 'IPAddress : 192.0.2.8\nInterfaceAlias : Ethernet 2\nNextHop : 192.0.2.1' },
        { ...b, test: 'Route', output: '192.0.2.2 via 192.0.2.1 dev eth0 src 192.0.2.8', interface: 'Ethernet 2' },
    ])
    assert.match(comparePaths(rows), /No difference/)
    assert.match(explainPath(rows, 'example.org').join(' '), /No address resolution evidence/)
    assert.deepEqual(routeFacts(rows[3].output), { source: '192.0.2.8', interface: 'Ethernet 2', nextHop: '192.0.2.1' })
    rows[4].nextHop = '192.0.2.9'
    assert.match(comparePaths(rows), /Route \/ nextHop/)
    rows.push(...report([{ ...base, test: 'Address resolution', output: '192.0.2.5' }, { ...b, test: 'Address resolution', output: '192.0.2.6' }]))
    assert.match(comparePaths(rows), /split DNS/)
    const mismatch = report([base, { ...base, test: 'TLS', status: 'unresolved', output: 'ERR_TLS_CERT_ALTNAME_INVALID' }])
    assert.match(explainPath(mismatch, 'example.org').join(' '), /Certificate name mismatch/)
})

test('fleet denominator includes missing and stale saved targets once, excluding retired and temporary records', () => {
    const saved = id => ({ id, type: 'ssh', name: id, options: { host: id }, inventory: { id, observed: time } })
    const record = id => ({ id, route: fleetRoute(saved(id)), observed: time, hops: [{ host: id, fingerprint: 'synthetic', handshake: time, exchangeState: 'post-quantum', trust: 'verified pin' }] })
    const retired = { ...saved('retired'), inventory: { id: 'retired', retired: true } }
    const stale = { ...saved('old'), inventory: { id: 'old', observed: '2020-01-01' } }
    const moved = { ...saved('moved'), options: { host: 'new' } }
    const changed = record('changed')
    changed.hops[0].trust = 'changed identity, accepted once'
    const profiles = [saved('a'), saved('a'), saved('missing'), saved('changed'), stale, moved, retired, { type: 'local', id: 'terminal' }]
    const rows = [record('a'), record('a'), record('retired'), record('temporary'), record('old'), record('moved'), changed]
    const result = fleetCoverage(profiles, rows, {}, Date.parse(time))
    assert.equal(result.current, 1)
    assert.equal(result.total, 5)
    assert.deepEqual(result.missing, ['missing'])
    assert.match(result.statuses.get(changed)!, /identity changed/)
    assert.match(result.statuses.get(rows[4])!, /stale/)
    assert.match(result.statuses.get(rows[5])!, /Endpoint/)
    const rerouted = { ...saved('a'), options: { host: 'a', jumpHost: 'new' } }
    assert.equal(fleetCoverage([rerouted], rows, {}, Date.parse(time)).current, 0)
    const expiring = record('a')
    Object.assign(expiring.hops[0], { certificateExpiry: '2026-12-18T00:00:00Z' })
    assert.match(fleetCoverage([saved('a')], [expiring], {}, Date.parse(time)).statuses.get(expiring)!, /expires within/)
})

test('change review blocks all writes when the second target changes after canary precheck', async () => {
    let stale = false
    const writes: string[] = []
    const targets = ['a', 'b'].map(id => ({ id, name: id, assertCurrent: () => { if (id === 'b' && stale) { throw new Error('changed') } },
        command: async (line: string) => { writes.push(line); return 'ok' } }))
    const entries: ChangeEntry[] = []
    await assert.rejects(runChange(targets, ['description test'], 'show status', 'ok', entries, async () => { stale = true; return true }), /changed/)
    assert.deepEqual(writes, ['show status'])
    assert.equal(changeOutcome('b', entries, true, false), 'Skipped')
    const diff = precheckReview([...entries, { ...entries[0], deviceId: 'b', output: 'ok · standby' }], 'show status')
    assert.match(diff, /First difference from canary/)
    const window = maintenanceWindow(time, '2026-12-16T12:30:00Z')
    window.check(Date.parse(time))
    assert.throws(() => window.check(Date.parse('2026-12-16T12:30:00Z')), /Outside/)
    assert.throws(() => maintenanceWindow('', time))
})

test('inventory IDs from different tenants do not overwrite one another or share fleet credit', () => {
    const saved = (tenant: string) => ({ id: 'edge', type: 'ssh', name: tenant, options: { host: 'edge' }, inventory: { id: '1', tenant, observed: time } })
    const a = saved('north'), b = saved('south')
    assert.notEqual(fleetTarget(a), fleetTarget(b))
    const row = { id: fleetTarget(a), route: fleetRoute(a), observed: time, hops: [
        { host: 'edge', fingerprint: 'synthetic', handshake: time, exchangeState: 'post-quantum', trust: 'verified pin' },
    ] }
    const result = fleetCoverage([a,b], [row], {}, Date.parse(time))
    assert.equal(result.total, 2)
    assert.equal(result.current, 1)
    assert.deepEqual(result.missing, ['south'])
})
