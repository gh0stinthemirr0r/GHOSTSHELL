import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { cpuBetween, detectOs, formatRate, formatUptime, level, parseBsd, parseLinux, parseWindows, rate } from '../src/hud/probes.ts'

const linuxOutput = (cpuLine: string, rx: number, tx: number) => [
    '---stat', cpuLine,
    '---mem', 'MemTotal:        8000000 kB', 'MemAvailable:    2000000 kB', 'SwapTotal:       1000000 kB', 'SwapFree:         750000 kB',
    '---load', '0.42 0.30 0.25 1/345 9876',
    '---uptime', '1036800.55 2000000.00',
    '---disk', '/dev/sda1       41152736 25000000  14000000      64% /',
    '---net',
    '    lo: 1000 10 0 0 0 0 0 0 1000 10 0 0 0 0 0 0',
    `  eth0: ${rx} 100 0 0 0 0 0 0 ${tx} 90 0 0 0 0 0 0`,
    '---users', '3',
    '---top', ' 12.5 postgres',
].join('\n')

describe('remote monitoring HUD (F-601)', () => {
    it('detects the remote system', () => {
        assert.equal(detectOs('Linux\n'), 'linux')
        assert.equal(detectOs('Darwin'), 'bsd')
        assert.equal(detectOs('\r\nMicrosoft Windows [Version 10.0.20348.2700]\r\n'), 'windows')
        assert.equal(detectOs(''), null)
    })

    it('reads Linux /proc and computes CPU and network rates from two samples', () => {
        const first = parseLinux(linuxOutput('cpu  100 0 100 800 0 0 0 0 0 0', 1000000, 500000), undefined, 1000)
        assert.equal(first.cpu, null, 'the first sample has no CPU delta')
        assert.equal(first.mem, 75)
        assert.equal(first.swap, 25)
        assert.deepEqual(first.load, [0.42, 0.3, 0.25])
        assert.equal(first.uptime, 1036800)
        assert.equal(first.disk, 64)
        assert.equal(first.rxBytes, 1000000, 'loopback excluded')
        assert.equal(first.users, 3)
        assert.equal(first.top, 'postgres 12.5%')
        const second = parseLinux(linuxOutput('cpu  150 0 150 900 0 0 0 0 0 0', 1512000, 756000), first, 6000)
        assert.equal(second.cpu, 50)
        assert.equal(rate(first.rxBytes, first.time, second.rxBytes, second.time), 102400)
        assert.equal(formatRate(102400), '100 KB/s')
        assert.equal(cpuBetween(undefined, { busy: 1, total: 2 }), null)
    })

    it('reads macOS / BSD output', () => {
        const s = parseBsd([
            '---load', '{ 1.52 1.40 1.31 }',
            '---memsize', '17179869184',
            '---vmstat', 'Mach Virtual Memory Statistics: (page size of 16384 bytes)', 'Pages free:                               100000.', 'Pages inactive:                           200000.', 'Pages speculative:                         50000.',
            '---boot', '{ sec = 1700000000, usec = 0 } Tue Nov 14 22:13:20 2023',
            '---now', '1700086400',
            '---disk', '/dev/disk3s1s1  971350180 10000000 500000000     2%    /',
            '---users', '2',
            '---top', '  25.0 WindowServer',
        ].join('\n'))
        assert.deepEqual(s.load, [1.52, 1.4, 1.31])
        assert.equal(s.mem, 66.6)
        assert.equal(s.uptime, 86400)
        assert.equal(s.disk, 2)
        assert.equal(s.top, 'WindowServer 25.0%')
    })

    it('reads the Windows PowerShell probe', () => {
        const s = parseWindows(['---cpu', '17', '---mem', '16000000', '4000000', '---uptime', '7200', '---disk', '500000000000', '125000000000'].join('\r\n'))
        assert.equal(s.cpu, 17)
        assert.equal(s.mem, 75)
        assert.equal(s.uptime, 7200)
        assert.equal(s.disk, 75)
    })

    it('formats and colours values', () => {
        assert.equal(formatUptime(1036800), '12d 0h')
        assert.equal(formatUptime(3900), '1h 5m')
        assert.equal(formatUptime(null), '—')
        assert.equal(level(96, { warn: 80, crit: 95 }), 'crit')
        assert.equal(level(85, { warn: 80, crit: 95 }), 'warn')
        assert.equal(level(10, { warn: 80, crit: 95 }), 'ok')
        assert.equal(level(null, { warn: 80, crit: 95 }), 'none')
    })
})
