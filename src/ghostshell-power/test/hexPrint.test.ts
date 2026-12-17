import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { HexBuffer, asciiOf, dumpLines, hexOf, toCArray } from '../src/hex/hexDump.ts'
import { PassThroughParser, jobText, printPageHtml } from '../src/printing/passThrough.ts'

const bytes = (s: string) => Buffer.from(s, 'latin1')

describe('hex view (F-513)', () => {
    it('addresses traffic as rows and filters by direction', () => {
        const hex = new HexBuffer(1024)
        hex.add('in', bytes('A'.repeat(40)), 1)
        hex.add('out', bytes('ls\r'), 2)
        hex.add('in', bytes('B'.repeat(16)), 3)
        assert.equal(hex.rows, 3 + 1 + 1)
        assert.equal(hex.row(2)!.start, 32)
        assert.equal(hex.row(3)!.chunk.dir, 'out')
        assert.equal(hex.row(4)!.chunk.offset, 40, 'offsets count per direction')
        assert.equal(hex.row(5), null)
        hex.setFilter('in')
        assert.equal(hex.rows, 4)
        assert.equal(hex.row(3)!.chunk.data[0], 0x42)
        hex.setFilter('out')
        assert.equal(hex.rows, 1)
        assert.equal(asciiOf(hex.bytesOf(0, 0)), 'ls.')
    })

    it('keeps under its byte limit by dropping the oldest traffic', () => {
        const hex = new HexBuffer(100)
        for (let i = 0; i < 10; i++) {
            hex.add('in', Buffer.alloc(30, i))
        }
        assert.ok(hex.bytes <= 100)
        assert.equal(hex.droppedBytes, 210)
        assert.equal(hex.row(0)!.chunk.data[0], 7)
        // a ten-megabyte stream in 4 KB chunks stays bounded and fast
        const big = new HexBuffer(4 * 1024 * 1024)
        const chunk = Buffer.alloc(4096, 0x41)
        const started = performance.now()
        for (let i = 0; i < 2560; i++) {
            big.add(i % 2 ? 'in' : 'out', chunk)
        }
        assert.ok(performance.now() - started < 1000, 'keeps up with 10 MB')
        assert.equal(big.bytes, 4 * 1024 * 1024)
        assert.equal(big.rows, 1024 * 256)
    })

    it('copies as hex, C arrays and dumps', () => {
        const data = bytes('\x1b[31mhi\r\n')
        assert.equal(hexOf(data), '1b 5b 33 31 6d 68 69 0d 0a')
        assert.equal(asciiOf(data), '.[31mhi..')
        assert.equal(toCArray(bytes('\x00\xff')), 'unsigned char data[2] = {\n    0x00, 0xff\n};\n')
        assert.equal(dumpLines(bytes('0123456789abcdefXY'))[1], '00000010  58 59' + ' '.repeat(44) + '  XY')
        assert.equal(dumpLines(bytes('0123456789abcdef'))[0].slice(10, 58), '30 31 32 33 34 35 36 37  38 39 61 62 63 64 65 66')
    })
})

describe('pass-through printing (F-515)', () => {
    it('takes controller-mode data off the screen into a print job', () => {
        const p = new PassThroughParser()
        const r = p.feed(bytes('before\x1b[5i^XA^FDlabel^XZ\x1b[4iafter'))
        assert.equal(r.screen.toString(), 'beforeafter')
        assert.deepEqual(r.jobs.map(j => j.toString()), ['^XA^FDlabel^XZ'])
        assert.equal(p.mode, 'off')
    })

    it('handles sequences split across chunks', () => {
        const p = new PassThroughParser()
        const all = 'ab\x1b[5iPRINT\x1b[4icd\x1b[31mred'
        const screen: string[] = []
        const jobs: string[] = []
        for (const ch of all) {
            const r = p.feed(bytes(ch))
            screen.push(r.screen.toString('latin1'))
            jobs.push(...r.jobs.map(j => j.toString('latin1')))
        }
        assert.equal(screen.join(''), 'abcd\x1b[31mred')
        assert.deepEqual(jobs, ['PRINT'])
    })

    it('auto print copies lines while they still show, and flushes unfinished jobs', () => {
        const p = new PassThroughParser()
        const r = p.feed(bytes('x\x1b[?5iline 1\r\nline 2\r\n\x1b[?4iy'))
        assert.equal(r.screen.toString(), 'xline 1\r\nline 2\r\ny')
        assert.deepEqual(r.jobs.map(j => j.toString()), ['line 1\r\nline 2\r\n'])
        p.feed(bytes('\x1b[5iunfinished'))
        assert.deepEqual(p.flush().map(j => j.toString()), ['unfinished'])
        assert.equal(p.feed(bytes('stray\x1b[4i')).screen.toString(), 'stray\x1b[4i', 'a stray off sequence passes through')
    })

    it('caps job size and builds printable pages', () => {
        const p = new PassThroughParser(8)
        const r = p.feed(bytes('\x1b[5i0123456789ABCDEF\x1b[4i'))
        assert.equal(r.jobs[0].toString(), '01234567')
        assert.equal(jobText(bytes('\x1b[1mBold\x1b[0m\r\nnext\fpage 2')), 'Bold\nnext\n\fpage 2')
        const html = printPageHtml('a <b>\fpage 2', { title: 'T', fontFamily: 'Cascadia Mono', fontSize: 12, blackOnWhite: true })
        assert.match(html, /<pre>a &lt;b&gt;<\/pre><pre>page 2<\/pre>/)
        assert.match(html, /background: #fff; color: #000/)
    })
})

describe('scratchpad (F-513)', () => {
    it('picks the lines to send', async () => {
        const { linesToSend } = await import('../src/scratchpad/sendLines.ts')
        const text = 'conf t\ninterface Gi0/1\n shutdown\n\n'
        assert.deepEqual(linesToSend(text, 0, 0, 'all').lines, ['conf t', 'interface Gi0/1', ' shutdown'])
        assert.deepEqual(linesToSend(text, 9, 9, 'line'), { lines: ['interface Gi0/1'], nextCursor: 23 })
        assert.deepEqual(linesToSend(text, 23, 23, 'line'), { lines: [' shutdown'], nextCursor: 33 })
        assert.deepEqual(linesToSend(text, 7, 22, 'selection').lines, ['interface Gi0/1'])
        assert.deepEqual(linesToSend('last', 4, 4, 'line'), { lines: ['last'], nextCursor: 4 })
    })
})
