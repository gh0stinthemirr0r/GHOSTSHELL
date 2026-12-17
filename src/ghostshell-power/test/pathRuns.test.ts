import assert from 'node:assert/strict'
import { test } from 'node:test'
import { comparePaths, offlineReport } from '../src/operations/fieldChecks'
import { explainPath, latestChecks, pathMatrix, selectedPeers, investigate } from '../src/operations/pathInvestigation'

const host = 'portal.example'
const sample = (time: string, test: string, output: string, fields = {}) => ({
    time: '2026-12-16T' + time + ':00Z', test, status: 'observed', output,
    destination: host, port: 443, vantage: 'Branch A', ...fields,
})
const report = (...rows: unknown[]) => offlineReport(JSON.stringify(rows))
const first = [
    sample('09:00', 'Address resolution', '192.0.2.1'), sample('09:00', 'TCP', 'Connected'), sample('09:00', 'TLS', 'OK'),
]
const second = [sample('09:30', 'Address resolution', '192.0.2.2'), sample('09:30', 'TCP', 'Connected')]

test('latest path report never inherits a TLS result from an older import, even when imported out of order', () => {
    const older = report(...first), current = report(...second)
    for (const rows of [[...older,...current], [...current,...older]]) {
        assert.deepEqual(latestChecks(rows), current)
        const summary = explainPath(rows, host).join('\n')
        assert.match(summary, /09:30.*TCP connected.*TLS untested.*Previous TLS success at .*09:00/)
        assert.doesNotMatch(summary, /identity verification succeeded/)
        assert.match(comparePaths(rows), /No difference/)
    }
})

test('legacy rows saved in one array never imply verified TLS on another attempt', () => {
    const summary = explainPath(report(...first, ...second), host).join('\n')
    assert.match(summary, /uncorrelated/i)
    assert.doesNotMatch(summary, /identity verification succeeded/)
})

test('reports and security domains retain distinct attempts even when producer IDs collide', () => {
    const scope = { runId: 'x', attemptId: 'a', peer: '192.0.2.5', tenant: 'blue', vrf: 'A', ticket: 'INC-1' }
    const tls = sample('09:00', 'TLS', 'OK', { ...scope, sni: host })
    const tcp = sample('09:30', 'TCP', 'ok', scope)
    assert.notEqual(report(tls)[0].importId, report(tls)[0].importId)
    assert.doesNotMatch(explainPath([...report(tls),...report(tcp)], host).join('\n'), /identity verification succeeded/)
    for (const other of [{ tenant: 'red' }, { vrf: 'B' }, { ticket: 'INC-2' }, { peer: '192.0.2.2' }, { attemptId: 'b' }, { runId: 'z' }, { sni: 'other.example' }]) {
        const lines = explainPath(report({ ...tls, ...other }, tcp), host)
        assert.doesNotMatch(lines.join('\n'), /identity verification succeeded/, JSON.stringify(other))
    }
})

test('matrix preserves peer, SNI, source, route, address family, historical attempts and untested answers', () => {
    const ips = ['192.0.2.4', '192.0.2.5', '2001:db8::17', '2001:db8::18']
    const points = ips.slice(0,3).flatMap((peer,i) => {
        const fields = { runId: 'branch', attemptId: 'attempt-' + i, peer, round: 2 }
        return [
            sample('09:30', 'Route', 'dev tun0 src 192.0.2.7', fields),
            sample('09:30', 'TCP', 'ok', { ...fields, elapsedMs: 12 }),
            sample('09:30', 'TLS', i === 2 ? 'hostname mismatch' : 'ok', { ...fields, sni: host, status: i === 2 ? 'unresolved' : 'observed' }),
        ]
    })
    const rows = report(sample('09:15', 'TCP', 'ok', { runId: 'branch', attemptId: 'initial', peer: ips[0], round: 1 }),
        sample('09:30', 'Address resolution', ips.join('\n'), { runId: 'branch', round: 2 }), ...points)
    const all = pathMatrix(rows)
    assert.equal(all.length, 5)
    assert.equal(all[0].current, false)
    const active = all.filter(row => row.current)
    assert.deepEqual(active.map(r => r.tls), ['observed','observed','name mismatch','untested'])
    assert.deepEqual(active.map(r => r.family), ['IPv4','IPv4','IPv6','IPv6'])
    assert.equal(active[1].source, '192.0.2.7')
    assert.equal(active[1].interface, 'tun0')
    assert.equal(active[1].elapsedMs, 12)
    assert.equal(active[2].sni, host)
    assert.match(comparePaths(rows), /TLS \/ status/)
    const interpretation = explainPath(rows, host)
    assert.equal(interpretation.filter(line => line.includes('identity verification succeeded')).length, 2)
    assert.match(interpretation.join('\n'), /2001:db8::17.*Certificate name mismatch/)
    assert.match(interpretation.join('\n'), /No linked attempt for 2001:db8::18/)
})

test('IDs alone cannot correlate mismatching names, duplicate stages, or reversed TLS timing', () => {
    const fields = { runId: 'r', attemptId: 'a', peer: '192.0.2.3' }
    const tcp = sample('09:30', 'TCP', 'ok', fields)
    const tls = sample('09:31', 'TLS', 'ok', { ...fields, sni: host })
    for (const invalid of [
        [tcp, tls, tls],
        [tcp, { ...tls, sni: undefined }],
        [tcp, { ...tls, time: '2026-12-16T09:29:00Z' }],
        [tcp, tls, sample('09:30', 'Address resolution', '192.0.2.4', { runId: 'r' })],
    ]) {
        assert.ok(pathMatrix(report(...invalid)).every(row => row.correlation !== 'attempt'))
        assert.doesNotMatch(explainPath(report(...invalid), host).join('\n'), /identity verification succeeded/)
    }
})

test('portable reports are bounded, scoped to one service and stripped of supplied import identity', () => {
    const old = { version: 1, target: { host, port: 443 }, observations: first.map(row => ({ ...row, importId: 'untrusted' })) }
    const rows = offlineReport(JSON.stringify(old))
    assert.notEqual(rows[0].importId, 'untrusted')
    assert.ok(rows.every(row => row.importId === rows[0].importId))
    assert.throws(() => offlineReport(JSON.stringify({ ...old, target: { host, port: 8443 } })), /target/)
    assert.throws(() => offlineReport(JSON.stringify({ ...old, version: 7 })))
    assert.throws(() => report({ ...first[0], attemptId: 'missing-run' }))
    assert.throws(() => report({ ...first[0], runId: 'bad\nid' }))
    assert.throws(() => report({ ...first[0], round: 4 }))
    assert.throws(() => report({ ...first[0], tenant: [] }))
})

test('address selection limits one endpoint to four deduplicated peers and includes both families', () => {
    const ips = ['192.0.2.1','192.0.2.1','bad','192.0.2.2','192.0.2.3','192.0.2.4','192.0.2.5','fe80::1%eth0','2001:db8::4']
    assert.deepEqual(selectedPeers(ips, 'auto'), ['192.0.2.1'])
    assert.deepEqual(selectedPeers(ips, 'ipv6'), ['2001:db8::4'])
    assert.deepEqual(selectedPeers(ips, 'ipv4'), ['192.0.2.1','192.0.2.2','192.0.2.3','192.0.2.4'])
    assert.deepEqual(selectedPeers(ips, 'all'), ['192.0.2.1','192.0.2.2','192.0.2.3','2001:db8::4'])
    assert.deepEqual(selectedPeers([], 'all'), [])
})

test('repeat validation, cancellation and live guard prevent work outside the selected context', async () => {
    for (const repeat of [0,-1,1.5,4,NaN]) { await assert.rejects(investigate(host, 443, true, null, '', { repeat }), /rounds/) }
    await assert.rejects(investigate(host, 443, true, null, '', { peers: 'invalid' as any }), /selection/)
    await assert.rejects(investigate(host, 443, true, null, '', { signal: AbortSignal.abort() }), /cancelled/)
    await assert.rejects(investigate(host, 443, true, null, '', { guard: () => { throw new Error('fixture guard') } }), /fixture guard/)
})

test('two rounds keep distinct attempt IDs, VRF and original peer for simulated bastion checks', async () => {
    const commands: string[] = []
    const mock = { name: 'Test lab', command: async (line: string) => {
        commands.push(line)
        if (line.includes('getent')) { return '2001:db8::4 STREAM\n2001:db8::4 DGRAM\n192.0.2.5 STREAM' }
        return 'ok'
    } }
    // Literal loopback with an unmatched local address family avoids even a local TCP connect.
    const rows = await investigate('127.0.0.1', 443, true, mock, 'blue', { repeat: 2, peers: 'ipv6', tenant: 'Lab' })
    const attempts = pathMatrix(rows).filter(item => item.attemptId)
    assert.equal(attempts.length, 2)
    assert.equal(attempts[0].runId, attempts[1].runId)
    assert.notEqual(attempts[0].attemptId, attempts[1].attemptId)
    assert.equal(attempts[0].vrf, 'blue')
    assert.equal(attempts[0].tenant, 'Lab')
    assert.equal(attempts[0].peer, '2001:db8::4')
    assert.equal(attempts[0].current, false)
    assert.equal(attempts[1].current, true)
    assert.equal(commands.length, 8)
    assert.ok(commands.every(line => line.includes('blue') && !line.includes('192.0.2.5')))
    assert.equal(commands.filter(line => line.includes('-verify_ip 127.0.0.1 -connect [2001:db8::4]:443')).length, 2)
})
