import assert from 'node:assert/strict'
import * as dgram from 'node:dgram'
import * as fs from 'node:fs'
import * as http from 'node:http'
import * as os from 'node:os'
import * as path from 'node:path'
import { describe, it, before, after } from 'node:test'
import { startHttpServer, startTftpServer } from '../src/servers/labServers.ts'
import { LabServersService } from '../src/servers/labServers.service.ts'

it('allows loopback, deduplicates remote consent and expires grants on stop', async () => {
    let prompts = 0
    let respond: (value: { response: number }) => void
    const platform = { showMessageBox: () => { prompts++; return new Promise(resolve => { respond = resolve }) } }
    const service = new LabServersService({ store: {} } as any, platform as any, {} as any, { run: fn => fn() } as any)
    const allow = (peer: string) => service['allow'](peer)
    assert.equal(await allow('127.0.0.1'), true)
    assert.equal(await allow('::ffff:127.0.0.2'), true)
    assert.equal(prompts, 0)
    const first = allow('192.0.2.1'), repeated = allow('192.0.2.1')
    assert.equal(prompts, 1)
    respond!({ response: 0 })
    assert.deepEqual(await Promise.all([first, repeated]), [true, true])
    assert.equal(await allow('192.0.2.1'), true)
    const stale = allow('192.0.2.2')
    await service.stop('http')
    respond!({ response: 0 })
    assert.equal(await stale, false)
    const afterStop = allow('192.0.2.1')
    respond!({ response: 1 })
    assert.equal(await afterStop, false)
    assert.equal(await allow('192.0.2.1'), false)
    assert.equal(prompts, 3)
})

const root = fs.mkdtempSync(path.join(os.tmpdir(), 'gs-lab-'))
const payload = Buffer.from(Array.from({ length: 3000 }, (_, i) => i % 251))
const log: string[] = []
const base = { root, bind: '127.0.0.1', port: 0, log: (l: string) => log.push(l), allow: async () => true }

before(() => {
    fs.mkdirSync(path.join(root, 'firmware'))
    fs.writeFileSync(path.join(root, 'firmware', 'image.bin'), payload)
    fs.writeFileSync(path.join(root, 'notes.txt'), 'hello lab')
})
after(() => fs.rmSync(root, { recursive: true, force: true }))

function get (port: number, p: string): Promise<{ status: number, body: string }> {
    return new Promise((resolve, reject) => {
        http.get({ host: '127.0.0.1', port, path: p }, res => {
            let body = ''
            res.on('data', d => { body += d })
            res.on('end', () => resolve({ status: res.statusCode ?? 0, body }))
        }).on('error', reject)
    })
}

function tftpGet (port: number, file: string, blksize: number): Promise<{ data: Buffer, oack: string }> {
    return new Promise((resolve, reject) => {
        const s = dgram.createSocket('udp4')
        const chunks: Buffer[] = []
        let oack = ''
        s.on('message', (msg, rinfo) => {
            const op = msg.readUInt16BE(0)
            const ack = (block: number) => {
                const a = Buffer.alloc(4)
                a.writeUInt16BE(4, 0)
                a.writeUInt16BE(block, 2)
                s.send(a, rinfo.port, rinfo.address)
            }
            if (op === 6) {
                oack = msg.subarray(2).toString('latin1')
                ack(0)
            } else if (op === 3) {
                const data = msg.subarray(4)
                chunks.push(data)
                ack(msg.readUInt16BE(2))
                if (data.length < blksize) {
                    s.close()
                    resolve({ data: Buffer.concat(chunks), oack })
                }
            } else if (op === 5) {
                s.close()
                reject(new Error(msg.subarray(4).toString('latin1').replace(/\0.*$/, '')))
            }
        })
        const rrq = Buffer.concat([Buffer.from([0, 1]), Buffer.from([file, 'octet', 'blksize', String(blksize), 'tsize', '0', ''].join('\x00'), 'latin1')])
        s.send(rrq, port, '127.0.0.1')
    })
}

function tftpPut (port: number, file: string, data: Buffer, repeatFinal = false, beforeFinal?: () => void): Promise<void> {
    return new Promise((resolve, reject) => {
        const s = dgram.createSocket('udp4')
        let block = 0
        s.on('message', (msg, rinfo) => {
            const op = msg.readUInt16BE(0)
            if (op === 5) {
                s.close()
                reject(new Error(msg.subarray(4).toString('latin1').replace(/\0.*$/, '')))
                return
            }
            if (op === 4 && msg.readUInt16BE(2) === block) {
                const chunk = data.subarray(block * 512, block * 512 + 512)
                if (block > 0 && (block - 1) * 512 + 512 > data.length) {
                    if (repeatFinal) {
                        repeatFinal = false
                        const repeated = Buffer.concat([Buffer.from([0, 3, block >> 8, block & 255]), data.subarray((block - 1) * 512)])
                        s.send(repeated, rinfo.port, rinfo.address)
                        return
                    }
                    s.close()
                    resolve()
                    return
                }
                block++
                if (chunk.length < 512) { beforeFinal?.() }
                const p = Buffer.concat([Buffer.from([0, 3, block >> 8, block & 255]), chunk])
                s.send(p, rinfo.port, rinfo.address)
            }
        })
        s.send(Buffer.concat([Buffer.from([0, 2]), Buffer.from([file, 'octet', ''].join('\x00'), 'latin1')]), port, '127.0.0.1')
    })
}

describe('lab servers over loopback (F-607)', () => {
    it('HTTP serves files, lists only when allowed and refuses to leave the folder', async () => {
        const quiet = await startHttpServer({ ...base, listing: false })
        try {
            assert.deepEqual(await get(quiet.port, '/notes.txt'), { status: 200, body: 'hello lab' })
            assert.equal((await get(quiet.port, '/')).status, 403)
            // dot segments are resolved inside the served folder, never above it
            assert.equal((await get(quiet.port, '/../../etc/passwd')).status, 404)
            assert.equal((await get(quiet.port, '/%2e%2e/%2e%2e/notes.txt')).status, 200)
            assert.equal((await get(quiet.port, '/firmware/..%2f..%2fx')).status, 403)
        } finally {
            await quiet.stop()
        }
        const listing = await startHttpServer({ ...base, listing: true })
        try {
            const page = await get(listing.port, '/')
            assert.equal(page.status, 200)
            assert.match(page.body, /firmware\//)
            assert.match(page.body, /notes\.txt/)
        } finally {
            await listing.stop()
        }
    })

    it('TFTP sends a file with negotiated block size', async () => {
        const server = await startTftpServer({ ...base, allowWrite: false })
        const { data, oack } = await tftpGet(server.port, 'firmware/image.bin', 1024)
        assert.equal(oack, 'blksize\x001024\x00tsize\x003000\x00')
        assert.ok(data.equals(payload))
        await assert.rejects(tftpGet(server.port, '../outside.bin', 512), /Access violation/)
        await assert.rejects(tftpGet(server.port, 'missing.bin', 512), /File not found/)
        await assert.rejects(tftpPut(server.port, 'upload.cfg', Buffer.from('x')), /Uploads are turned off/)
        await server.stop()
    })

    it('TFTP accepts uploads only when allowed', async () => {
        const server = await startTftpServer({ ...base, allowWrite: true })
        const config = Buffer.from('hostname sw1\n'.repeat(100))
        await tftpPut(server.port, 'backups/sw1.cfg', config, true)
        assert.ok(fs.readFileSync(path.join(root, 'backups', 'sw1.cfg')).equals(config))
        await server.stop()
        assert.equal(log.filter(l => l.includes('wrote backups')).length, 1)
    })

    it('confines linked directories, indexes and uploads to the open root', async () => {
        const outside = fs.mkdtempSync(path.join(os.tmpdir(), 'gs-outside-'))
        const alias = path.join(root, 'alias')
        const httpServer = await startHttpServer({ ...base, listing: true })
        const tftp = await startTftpServer({ ...base, allowWrite: true })
        try {
            fs.writeFileSync(path.join(outside, 'index.html'), 'external sentinel')
            fs.symlinkSync(outside, alias, 'junction')
            for (const name of ['/alias/', '/alias/index.html']) {
                const response = await get(httpServer.port, name)
                assert.notEqual(response.status, 200)
                assert.doesNotMatch(response.body, /external sentinel/)
            }
            await assert.rejects(tftpGet(tftp.port, 'alias/index.html', 512))
            await assert.rejects(tftpPut(tftp.port, 'alias/stolen.cfg', payload))
            assert.equal(fs.existsSync(path.join(outside, 'stolen.cfg')), false)
            // A regular file in the parent position makes persistence fail. No final ACK.
            await assert.rejects(tftpPut(tftp.port, 'notes.txt/child', payload), /persist/)
            const stageParent = path.join(root, 'changing')
            fs.mkdirSync(stageParent)
            await assert.rejects(tftpPut(tftp.port, 'changing/late.cfg', payload, false, () => {
                // Replace a previously legitimate ancestor after WRQ and several DATA ACKs.
                fs.rmdirSync(stageParent)
                fs.symlinkSync(outside, stageParent, 'junction')
            }))
            assert.equal(fs.existsSync(path.join(outside, 'late.cfg')), false)
            assert.notEqual((await get(httpServer.port, '/changing/')).status, 200)
            fs.unlinkSync(stageParent)
        } finally {
            await httpServer.stop()
            await tftp.stop()
            if (fs.existsSync(alias)) { fs.unlinkSync(alias) }
            fs.rmSync(outside, { recursive: true, force: true })
        }
    })
})
