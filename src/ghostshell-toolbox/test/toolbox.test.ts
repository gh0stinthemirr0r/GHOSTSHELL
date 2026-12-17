import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { parseUnixSockets, probeCommand, socketInventory } from '../src/net/osNetwork.ts'
import {
    classifyService, daysUntil, isPrivateIPv4, magicPacket, parseMac, parseNetstat, parsePingLine, parsePorts, parseTargets,
    parseTasklist, parseTraceLine,
} from '../src/net/netUtils.ts'

describe('network toolkit (F-606)', () => {
    it('uses each system ping timeout unit and chooses the IPv6 binary', () => {
        assert.deepEqual(probeCommand('win32','ping','::1',3,2),{name:'ping',args:['-6','-n','3','-w','2000','::1']})
        assert.deepEqual(probeCommand('linux','ping','::1'),{name:'ping',args:['-n','-i','1','-W','1','-O','::1']})
        assert.deepEqual(probeCommand('darwin','ping','127.0.0.1').args,['-n','-i','1','-W','1000','127.0.0.1'])
        assert.deepEqual(probeCommand('darwin','ping','::1'),{name:'ping6',args:['-n','-i','1','::1']})
        assert.deepEqual(probeCommand('freebsd','ping','::1').args,['-n','-i','1','-W','1000','::1'])
        assert.deepEqual(probeCommand('openbsd','ping','::1'),{name:'ping6',args:['-n','-i','1','-w','1','::1']})
        assert.equal(probeCommand('linux','trace','::1').args[0],'-6')
        assert.equal(probeCommand('darwin','trace','::1').name,'traceroute6')
        assert.equal(probeCommand('win32','trace','::1').name,'tracert')
        assert.throws(() => probeCommand('linux','trace','-f'))
        assert.deepEqual(parseTraceLine('2  2001:db8::2  2.1 ms  *  4.0 ms'),{hop:2,rtts:[2.1,null,4],address:'2001:db8::2'})
        assert.deepEqual(parsePingLine('Request timeout for icmp_seq 3'),{rtt:null})
    })

    it('includes IPv4 and IPv6 sockets with explicit uncertainty for hidden process ownership', () => {
        assert.deepEqual(socketInventory('linux')[0].name,'ss')
        for (const platform of ['darwin','freebsd','openbsd'] as const) {
            assert.deepEqual(socketInventory(platform).map(c => c.args.at(-1)),['inet','inet6'])
            assert.deepEqual(parseUnixSockets(platform,'tcp6 0 0 ::1.22 ::1.41111 ESTABLISHED\nudp4 0 0 127.0.0.1.5353 *.*').map(c => [c.protocol,c.state,c.pid]),
                [['TCP','ESTABLISHED',null],['UDP','',null]])
        }
        const actual = parseUnixSockets('linux','tcp ESTAB 0 0 [::1]:443 [::1]:8181 users:(("https",pid=52,fd=7))\nudp UNCONN 0 0 0.0.0.0:68 0.0.0.0:*')
        assert.equal(actual[0].process,'https')
        assert.equal(actual[0].pid,52)
        assert.equal(actual[1].pid,null)
        assert.equal(actual[1].remote,'0.0.0.0:*')
    })
    it('expands targets and keeps limits', () => {
        assert.equal(parseTargets('192.168.1.0/24').hosts.length, 254)
        assert.equal(parseTargets('192.168.1.0/24').hosts[0], '192.168.1.1')
        assert.deepEqual(parseTargets('10.0.0.5-7, 10.0.0.9').hosts, ['10.0.0.5', '10.0.0.6', '10.0.0.7', '10.0.0.9'])
        assert.deepEqual(parseTargets('10.0.0.254-10.0.1.1').hosts, ['10.0.0.254', '10.0.0.255', '10.0.1.0', '10.0.1.1'])
        assert.deepEqual(parseTargets('10.0.0.8/31').hosts, ['10.0.0.8', '10.0.0.9'])
        assert.deepEqual(parseTargets('router.lan 10.1.1.1').hosts, ['router.lan', '10.1.1.1'])
        assert.match(parseTargets('10.0.0.0/8').error!, /limit is 4096/)
        assert.match(parseTargets('10.0.0.9-3').error!, /Not a valid range/)
        assert.match(parseTargets('bad_host!').error!, /Not an address/)
    })

    it('knows private ranges', () => {
        for (const ip of ['10.1.2.3', '172.16.0.1', '172.31.255.255', '192.168.0.10', '127.0.0.1', '169.254.1.1', '100.64.0.1']) {
            assert.ok(isPrivateIPv4(ip), ip)
        }
        for (const ip of ['8.8.8.8', '172.32.0.1', '192.169.0.1', '100.128.0.1', 'host.example']) {
            assert.ok(!isPrivateIPv4(ip), ip)
        }
    })

    it('parses ports and templates', () => {
        assert.deepEqual(parsePorts('22, 80 443,8000-8002'), [22, 80, 443, 8000, 8001, 8002])
        assert.ok(parsePorts('remote').includes(3389))
        assert.throws(() => parsePorts('1-2000'), /More than 1024/)
        assert.throws(() => parsePorts('70000'), /Not a valid/)
        assert.throws(() => parsePorts('ssh'), /Not a port/)
    })

    it('reads ping output in several forms', () => {
        assert.deepEqual(parsePingLine('Reply from 127.0.0.1: bytes=32 time<1ms TTL=128'), { rtt: 1 })
        assert.deepEqual(parsePingLine('Reply from 8.8.8.8: bytes=32 time=14ms TTL=117'), { rtt: 14 })
        assert.deepEqual(parsePingLine('64 bytes from 10.0.0.1: icmp_seq=1 ttl=64 time=0.412 ms'), { rtt: 0.412 })
        assert.deepEqual(parsePingLine('Antwort von 8.8.8.8: Bytes=32 Zeit=15ms TTL=117'), { rtt: 15 })
        assert.deepEqual(parsePingLine('Reply from ::1: time<1ms '), { rtt: 1 }, 'Windows IPv6 replies have no TTL')
        assert.deepEqual(parsePingLine('Réponse de fe80::1 : temps=3 ms'), { rtt: 3 })
        assert.equal(parsePingLine('    Minimum = 0ms, Maximum = 1ms, Average = 0ms'), null, 'summaries are not replies')
        assert.equal(parsePingLine('rtt min/avg/max/mdev = 0.045/0.045/0.045/0.000 ms'), null)
        assert.deepEqual(parsePingLine('Request timed out.'), { rtt: null })
        assert.equal(parsePingLine('Pinging 8.8.8.8 with 32 bytes of data:'), null)
    })

    it('reads tracert lines', () => {
        assert.deepEqual(parseTraceLine('  1    <1 ms    <1 ms    <1 ms  192.168.1.1'), { hop: 1, rtts: [1, 1, 1], address: '192.168.1.1' })
        assert.deepEqual(parseTraceLine('  2     *        *        *     Request timed out.'), { hop: 2, rtts: [null, null, null], address: null })
        assert.deepEqual(parseTraceLine('  5    12 ms    11 ms     *     10.10.0.1'), { hop: 5, rtts: [12, 11, null], address: '10.10.0.1' })
        assert.deepEqual(parseTraceLine(' 3  10.0.0.1  0.512 ms  0.488 ms  0.471 ms'), { hop: 3, rtts: [0.512, 0.488, 0.471], address: '10.0.0.1' })
        assert.equal(parseTraceLine('Tracing route to example.com [93.184.216.34]'), null)
    })

    it('reads netstat and tasklist', () => {
        const conns = parseNetstat([
            'Active Connections',
            '  Proto  Local Address          Foreign Address        State           PID',
            '  TCP    0.0.0.0:135            0.0.0.0:0              LISTENING       1234',
            '  TCP    10.0.0.5:50123         140.82.112.4:443       ESTABLISHED     5678',
            '  UDP    0.0.0.0:5353           *:*                                    999',
        ].join('\r\n'))
        assert.equal(conns.length, 3)
        assert.deepEqual(conns[1], { protocol: 'TCP', local: '10.0.0.5:50123', remote: '140.82.112.4:443', state: 'ESTABLISHED', pid: 5678 })
        assert.equal(conns[2].pid, 999)
        assert.equal(parseTasklist('"svchost.exe","1234","Services","0","12,000 K"').get(1234), 'svchost.exe')
    })

    it('classifies banners and builds Wake-on-LAN packets', () => {
        assert.equal(classifyService(22, 'SSH-2.0-OpenSSH_9.6p1 Ubuntu-3\r\n'), 'SSH · OpenSSH_9.6p1')
        assert.equal(classifyService(5900, 'RFB 003.008\n'), 'VNC · RFB 003.008')
        assert.equal(classifyService(3389, ''), 'RDP')
        const mac = parseMac('AA-BB-cc:dd.ee ff')!
        assert.equal(mac.toString('hex'), 'aabbccddeeff')
        const packet = magicPacket(mac)
        assert.equal(packet.length, 102)
        assert.equal(packet.subarray(0, 6).toString('hex'), 'ffffffffffff')
        assert.equal(packet.subarray(96).toString('hex'), 'aabbccddeeff')
        assert.equal(parseMac('xx'), null)
        assert.equal(daysUntil('2026-11-15T00:00:00Z', Date.parse('2026-11-05T00:00:00Z')), 10)
    })
})

describe('lab servers (F-607)', () => {
    it('parses and builds TFTP packets', async () => {
        const { parseRequest, dataPacket, ackPacket, errorPacket, oackPacket, negotiate, OP } = await import('../src/servers/tftpPackets.ts')
        const rrq = Buffer.concat([Buffer.from([0, 1]), Buffer.from(['configs/sw1.cfg', 'octet', 'blksize', '1428', 'tsize', '0', ''].join('\x00'), 'latin1')])
        assert.deepEqual(parseRequest(rrq), { opcode: 1, filename: 'configs/sw1.cfg', mode: 'octet', options: { blksize: '1428', tsize: '0' } })
        assert.equal(parseRequest(Buffer.from([0, 3, 0, 1])), null)
        assert.deepEqual([...dataPacket(65536 + 2, Buffer.from('ab'))], [0, OP.DATA, 0, 2, 97, 98])
        assert.deepEqual([...ackPacket(7)], [0, 4, 0, 7])
        assert.equal(errorPacket(1, 'File not found').subarray(4).toString('latin1'), 'File not found\0')
        assert.equal(oackPacket({ blksize: '1428' }).subarray(2).toString('latin1'), 'blksize\x001428\0')
        assert.deepEqual(negotiate({ blksize: '1428', tsize: '0' }, 4096), { blksize: 1428, timeoutMs: 1000, ack: { blksize: '1428', tsize: '4096' } })
        assert.deepEqual(negotiate({}, 10), { blksize: 512, timeoutMs: 1000, ack: null })
        assert.equal(negotiate({ blksize: '99999' }, null).blksize, 16384)
    })

    it('keeps requests inside the served folder', async () => {
        const { resolveInRoot } = await import('../src/servers/tftpPackets.ts')
        const path = await import('node:path')
        const root = path.resolve('served')
        assert.equal(resolveInRoot(root, 'a/b.bin'), path.join(root, 'a', 'b.bin'))
        assert.equal(resolveInRoot(root, '/firmware.bin'), path.join(root, 'firmware.bin'))
        assert.equal(resolveInRoot(root, '../secret'), null)
        assert.equal(resolveInRoot(root, 'a/../../x'), null)
        assert.equal(resolveInRoot(root, ''), null)
    })
})
