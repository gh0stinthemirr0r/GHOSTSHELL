import { test } from 'node:test'
import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import { reviewPackets } from '../src/operations/packetReview'

function udp (reverse = false, vlan = 0, body = 'private-fixture-text') {
    const payload = Buffer.from(body)
    const ethernet = Buffer.alloc(vlan ? 18 : 14)
    ethernet.writeUInt16BE(vlan ? 0x8100 : 0x0800, 12)
    if (vlan) { ethernet.writeUInt16BE(vlan,14); ethernet.writeUInt16BE(0x0800,16) }
    const packet = Buffer.alloc(28)
    packet[0] = 0x45
    packet[9] = 17
    packet.writeUInt16BE(packet.length + payload.length, 2)
    packet.set([192,0,2, reverse ? 2 : 1, 192,0,2, reverse ? 1 : 2],12)
    packet.writeUInt16BE(reverse ? 53 : 12345,20)
    packet.writeUInt16BE(reverse ? 12345 : 53,22)
    packet.writeUInt16BE(payload.length + 8,24)
    return Buffer.concat([ethernet, packet, payload])
}

function tcp6 () {
    const packet = Buffer.alloc(68)
    packet[0] = 0x60
    packet.writeUInt16BE(28,4)
    packet[6] = 0 // Hop-by-hop extension
    packet[40] = 6
    packet.set([0x20,1,0xd,0xb8],8)
    packet[23] = 1
    packet[39] = 1
    packet.writeUInt16BE(12345,48)
    packet.writeUInt16BE(443,50)
    packet[60] = 0x50
    return packet
}

function fixture (le = true) {
    const short = (value: number) => {
        const out = Buffer.alloc(2)
        if (le) { out.writeUInt16LE(value) } else { out.writeUInt16BE(value) }
        return out
    }
    const int = (value: number) => {
        const out = Buffer.alloc(4)
        if (le) { out.writeUInt32LE(value) } else { out.writeUInt32BE(value) }
        return out
    }
    const block = (type: number,...fields: Buffer[]) => {
        const data = Buffer.concat(fields)
        const pad = Buffer.alloc((4 - data.length % 4) % 4)
        const size = int(data.length + pad.length + 12)
        return Buffer.concat([int(type), size, data, pad, size])
    }
    const section = block(0x0a0d0d0a, int(0x1a2b3c4d),short(1),short(0), Buffer.alloc(8,255))
    const iface = (link = 1, ...options: Buffer[]) => block(1,short(link),short(0),int(65535),...options)
    const packet = (id: number, time: number, data: Buffer, original = data.length) =>
        block(6,int(id),int(0),int(time),int(data.length),int(original),data)
    const classic = (data: Buffer, nanos = false) => Buffer.concat([
        int(nanos ? 0xa1b23c4d : 0xa1b2c3d4),short(2),short(4),int(0),int(0),int(65535),int(1),
        int(3),int(nanos ? 123456789 : 123456),int(data.length),int(data.length),data,
    ])
    return { section, iface, packet, short, int, block, classic }
}

test('classic PCAP micro/nano files retain time and addresses without payload bytes', () => {
    for (const le of [true,false]) {
        for (const ns of [true,false]) {
            const input = fixture(le).classic(udp(),ns)
            const report = reviewPackets(input)
            assert.equal(report.sha256, createHash('sha256').update(input).digest('hex'))
            assert.equal(report.format, 'PCAP')
            assert.equal(report.first, '1970-01-01T00:00:03.123Z')
            assert.equal(report.flows[0].source, '192.0.2.1')
            assert.equal(report.flows[0].destinationPort, 53)
            assert.equal(report.flows[0].reverseSeen, false)
            assert.doesNotMatch(JSON.stringify(report), /private-fixture-text/)
        }
    }
})

test('PCAPNG clock resolution, signed offset and interface boundaries survive mixed-endian sections', () => {
    const f = fixture(), g = fixture(false)
    const label = Buffer.from('edge')
    const raw = Buffer.concat([
        f.section, f.iface(1,f.short(2),f.short(4),label,f.short(9),f.short(1),Buffer.from([0x8a,0,0,0]),f.short(14),f.short(8),Buffer.alloc(8,255),f.int(0)),
        f.packet(0,1536,udp()), f.iface(), f.packet(1,2000000,udp(true)),
        g.section, g.iface(101), g.packet(0,3000000,tcp6()),
    ])
    const report = reviewPackets(raw)
    assert.equal(report.format, 'PCAPNG')
    assert.equal(report.frames, 3)
    assert.equal(report.linkType, -1)
    assert.equal(report.first, null)
    assert.equal(report.last, null)
    assert.equal(report.interfaces.length,3)
    assert.match(report.interfaces[0].name, /edge/)
    assert.equal(report.interfaces[0].first, '1970-01-01T00:00:00.500Z')
    assert.equal(report.interfaces[1].first, '1970-01-01T00:00:02.000Z')
    assert.equal(report.interfaces[2].first, '1970-01-01T00:00:03.000Z')
    assert.equal(report.flows[2].source, '2001:db8::1')
    assert.equal(report.flows[2].destination, '::1')
    assert.equal(report.flows[2].protocol, 'TCP')
    assert.equal(report.flows[2].destinationPort,443)
    assert.ok(report.flows.every(flow => !flow.reverseSeen))
    assert.match(report.warnings.join(' '), /clocks/)
    assert.doesNotMatch(JSON.stringify(report), /private-fixture-text/)
})

test('reverse observation matches only within one interface and VLAN. Untimed packets never acquire an inferred time', () => {
    const f = fixture(), body = udp(false,12)
    const report = reviewPackets(Buffer.concat([
        f.section, f.iface(),
        f.packet(0,2000,udp(false,11)), f.packet(0,1000,udp(true,11)),
        f.block(3, f.int(body.length), body), f.block(0xa,Buffer.from('ignored')),
    ]))
    assert.deepEqual(report.flows.map(r => r.reverseSeen), [true,true,false])
    assert.equal(report.flows[2].first, null)
    assert.equal(report.flows[2].vlan, '12')
    assert.equal(report.first, '1970-01-01T00:00:00.001Z')
    assert.equal(report.last, '1970-01-01T00:00:00.002Z')
    assert.doesNotMatch(JSON.stringify(report), /ignored/)
    assert.match(report.warnings.join(' '), /Out-of-order/)
})

test('truncated frames, fragments and non-IP content preserve counts without invented endpoints', () => {
    const f = fixture(), body = udp()
    const fragment = Buffer.from(body)
    fragment[20] = 0x20
    const report = reviewPackets(Buffer.concat([
        f.section, f.iface(), f.packet(0,1,body.subarray(0,10),body.length),
        f.packet(0,2,fragment), f.packet(0,3,Buffer.alloc(100)), f.packet(0,4,body.subarray(0,42),body.length),
    ]))
    assert.equal(report.truncated, 2)
    assert.equal(report.unsupported, 3)
    assert.equal(report.flows.length, 1)
    assert.equal(report.flows[0].bytes,42)
    assert.equal(report.interfaces[0].truncated,2)
})

test('damaged containers, invalid lengths, unsupported options, missing interface IDs and excessive metadata are rejected', () => {
    const f = fixture()
    const badFooter = Buffer.from(f.section)
    badFooter[24] = 0
    for (const bytes of [
        Buffer.alloc(24), badFooter, f.section, f.classic(udp()).subarray(0,-1),
        Buffer.concat([f.section, f.iface(), f.packet(8,10,udp())]),
        Buffer.concat([f.section, f.iface(1,f.short(9),f.short(1))]),
        Buffer.concat([f.section, f.iface(), f.packet(0,10,udp(), 1)]),
        Buffer.concat([f.section, f.iface(), f.packet(0,1,udp()).subarray(0,-1)]),
        Buffer.concat([f.section,...Array.from({length:129}, () => f.iface())]),
    ]) { assert.throws(() => reviewPackets(bytes)) }
})
