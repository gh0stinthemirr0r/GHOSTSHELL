import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { formatDuration, outages, parseResolvConf, parseWindowsAdapters, pingStats, prefixLength, quality } from '../src/host/hostStats.ts'

const series = (rtts: (number|null)[], start = 0) => rtts.map((rtt, i) => ({ time: start + i * 1000, rtt }))

describe('host and network overview', () => {
    it('measures latency, jitter and loss', () => {
        const s = pingStats(series([10, 12, 11, null, 15]), 4000)
        assert.equal(s.sent, 5)
        assert.equal(s.received, 4)
        assert.equal(s.loss, 20)
        assert.equal(s.min, 10)
        assert.equal(s.max, 15)
        assert.equal(s.avg, 12)
        // |12-10| + |11-12| + |15-11| over 3 steps
        assert.equal(s.jitter, 7 / 3)
        assert.equal(s.last, 15)
        assert.equal(s.stableFor, 1, 'one second since the lost probe')
        assert.equal(pingStats([]).avg, null)
    })

    it('rates connection quality', () => {
        assert.equal(quality([]), 'none')
        assert.equal(quality(series(Array(60).fill(12))), 'good')
        assert.equal(quality(series([...Array(59).fill(12), null])), 'warn', 'one loss in 60 is under 5 %')
        assert.equal(quality(series([...Array(58).fill(12), null, 12])), 'warn')
        assert.equal(quality(series([...Array(57).fill(12), null, null, null])), 'bad')
        assert.equal(quality(series(Array(60).fill(0).map((_, i) => i % 2 ? 20 : 80))), 'warn', 'jitter')
        assert.equal(quality(series([...Array(54).fill(12), ...Array(6).fill(null), 12])), 'bad', '10 % loss')
    })

    it('finds outages', () => {
        const o = outages(series([10, null, null, null, 11, null, 12, null, null, null, null]))
        assert.deepEqual(o, [{ start: 1000, end: 4000, lost: 3 }, { start: 7000, end: null, lost: 4 }])
        assert.equal(formatDuration(42), '42s')
        assert.equal(formatDuration(3725), '1h 2m')
        assert.equal(formatDuration(90061), '1d 1h')
    })

    it('reads adapter details', () => {
        assert.equal(prefixLength('255.255.255.0'), 24)
        assert.equal(prefixLength('255.255.240.0'), 20)
        assert.equal(prefixLength('255.0.255.0'), null)
        const adapters = parseWindowsAdapters(JSON.stringify({
            configs: {
                Description: 'Intel(R) Ethernet', InterfaceIndex: 7, MACAddress: '00:11:22:33:44:55',
                IPAddress: ['192.168.1.20', 'fe80::1'], IPSubnet: ['255.255.255.0', '64'],
                DefaultIPGateway: ['192.168.1.1'], DNSServerSearchOrder: ['192.168.1.1', '9.9.9.9'],
                DNSDomain: 'lab.example', DNSDomainSuffixSearchOrder: ['lab.example', 'example'],
                DHCPEnabled: true, DHCPServer: '192.168.1.1',
            },
            adapters: [{ InterfaceIndex: 7, NetConnectionID: 'Ethernet', Speed: 1000000000 }],
        }))
        assert.deepEqual(adapters[0], {
            name: 'Ethernet', description: 'Intel(R) Ethernet', mac: '00:11:22:33:44:55',
            ipv4: [{ address: '192.168.1.20', prefix: 24 }], ipv6: ['fe80::1'],
            gateways: ['192.168.1.1'], dnsServers: ['192.168.1.1', '9.9.9.9'],
            dnsSuffix: 'lab.example', searchList: ['lab.example', 'example'],
            dhcp: true, dhcpServer: '192.168.1.1', speedMbps: 1000,
        })
        assert.deepEqual(parseWindowsAdapters('{"configs":[],"adapters":[]}'), [])
        assert.deepEqual(parseResolvConf('# x\nnameserver 1.1.1.1\nnameserver 9.9.9.9\nsearch lab.example corp\n'),
            { servers: ['1.1.1.1', '9.9.9.9'], search: ['lab.example', 'corp'] })
    })
})

describe('aggregated connection quality', () => {
    it('combines every target second by second', async () => {
        const { aggregate, aggregateQuality, bucketQuality } = await import('../src/host/hostStats.ts')
        const now = 10_999
        const quad9 = [{ time: 8_100, rtt: 10 }, { time: 9_100, rtt: null }, { time: 10_100, rtt: 12 }]
        const google = [{ time: 8_200, rtt: 20 }, { time: 9_200, rtt: null }, { time: 10_200, rtt: null }]
        const buckets = aggregate([quad9, google], 4, now)
        assert.deepEqual(buckets.map(b => [b.time, b.rtt, b.lost, b.total]), [
            [7000, null, 0, 0],
            [8000, 15, 0, 2],
            [9000, null, 2, 2],
            [10000, 12, 1, 2],
        ])
        assert.deepEqual(buckets.map(bucketQuality), ['none', 'good', 'bad', 'warn'])
        assert.equal(aggregateQuality(buckets), 'bad', '3 of 6 probes lost')
        const steady = aggregate([Array.from({ length: 60 }, (_, i) => ({ time: i * 1000 + 100, rtt: 10 }))], 60, 59_999)
        assert.equal(aggregateQuality(steady), 'good')
        assert.equal(aggregateQuality(aggregate([], 10, 0)), 'none')
    })

    it('groups longer slices, sums them up and draws the graph', async () => {
        const { aggregate, niceScale, qualityGraph, summarize } = await import('../src/host/hostStats.ts')
        // two targets, one probe a second each, for six seconds; 3 s and 4 s fail on one target, 5 s on both
        const a = [10, 12, null, 14, null, 10].map((rtt, i) => ({ time: i * 1000 + 50, rtt }))
        const b = [20, 22, 20, null, null, 30].map((rtt, i) => ({ time: i * 1000 + 70, rtt }))
        const slices = aggregate([a, b], 6, 5_999, 2)
        assert.deepEqual(slices.map(s => [s.time, s.rtt, s.lost, s.total]), [
            [0, 16, 0, 4],
            [2000, 17, 2, 4],
            [4000, 20, 2, 4],
        ])
        assert.deepEqual(summarize(slices), { total: 12, lost: 4, loss: 4 / 12 * 100, avg: (10 + 12 + 14 + 10 + 20 + 22 + 20 + 30) / 8 })
        assert.equal(summarize([]).avg, null)
        assert.deepEqual([0, 15, 20, 21, 140, 2000, 9999, NaN].map(niceScale), [20, 20, 20, 50, 200, 2000, 10000, 10000])

        const total = aggregate([[{ time: 1000, rtt: null }, { time: 1100, rtt: null }], [{ time: 0, rtt: 40 }]], 4, 3_999)
        const g = qualityGraph(total, 40, 10)
        assert.equal(g.max, 50)
        assert.equal(g.good, 'M0 2h10v8h-10z', '40 of 50 ms is 8 of 10 units tall')
        assert.equal(g.bad, 'M10 0h10v10h-10z', 'a second with no replies fills the height')
        assert.equal(g.warn, '')
        assert.equal(qualityGraph([{ time: 0, rtt: 0.3, lost: 0, total: 1 }], 2, 14).good, 'M0 12.5h2v1.5h-2z', 'a sliver for the fastest replies')
    })
})
