import assert from 'node:assert/strict'
import * as net from 'node:net'
import { describe, it } from 'node:test'
import { RfbClient, buttonMask, keysymFor, vncAuthKey, vncAuthResponse } from '../src/sessions/rfb.ts'
import { containerCommand, parseContainerList, parsePodList, parseRdpAddress, parseVncAddress, rdpFile } from '../src/sessions/launch.ts'

/** A scripted VNC server on loopback; `serve` gets a reader for the client's bytes */
function fakeServer (serve: (socket: net.Socket, read: (n: number) => Promise<Buffer>) => Promise<void>): Promise<{ port: number, done: Promise<void>, close: () => void }> {
    return new Promise(resolve => {
        let finish: (e?: any) => void
        const done = new Promise<void>((ok, fail) => {
            finish = e => e ? fail(e) : ok()
        })
        const server = net.createServer(socket => {
            let buffered = Buffer.alloc(0)
            let want: { n: number, resolve: (b: Buffer) => void }|null = null
            const pump = () => {
                if (want && buffered.length >= want.n) {
                    const w = want
                    want = null
                    const out = buffered.subarray(0, w.n)
                    buffered = buffered.subarray(w.n)
                    w.resolve(out)
                }
            }
            socket.on('data', d => {
                buffered = Buffer.concat([buffered, d])
                pump()
            })
            const read = (n: number) => new Promise<Buffer>(r => {
                want = { n, resolve: r }
                pump()
            })
            serve(socket, read).then(() => finish(), e => finish(e))
        })
        server.listen(0, '127.0.0.1', () => {
            resolve({ port: (server.address() as net.AddressInfo).port, done, close: () => server.close() })
        })
    })
}

function serverInit (width: number, height: number, name: string): Buffer {
    const b = Buffer.alloc(24)
    b.writeUInt16BE(width, 0)
    b.writeUInt16BE(height, 2)
    // server's native format; the client replaces it with SetPixelFormat
    Buffer.from([32, 24, 0, 1, 0, 255, 0, 255, 0, 255, 16, 8, 0, 0, 0, 0]).copy(b, 4)
    b.writeUInt32BE(Buffer.byteLength(name), 20)
    return Buffer.concat([b, Buffer.from(name)])
}

function rectHeader (x: number, y: number, w: number, h: number, encoding: number): Buffer {
    const b = Buffer.alloc(12)
    b.writeUInt16BE(x, 0)
    b.writeUInt16BE(y, 2)
    b.writeUInt16BE(w, 4)
    b.writeUInt16BE(h, 6)
    b.writeInt32BE(encoding, 8)
    return b
}

const RED = [255, 0, 0, 0]
const GREEN = [0, 255, 0, 0]
const BLUE = [0, 0, 255, 0]
const WHITE = [255, 255, 255, 0]

/** A client-side framebuffer that applies the handler calls */
function framebuffer () {
    const fb = { width: 0, height: 0, name: '', pixels: new Uint8ClampedArray(0), frames: 0, bells: 0, clipboard: '' }
    const handlers = {
        resize: (w: number, h: number, name: string) => {
            fb.width = w
            fb.height = h
            fb.name = name
            fb.pixels = new Uint8ClampedArray(w * h * 4)
        },
        rect: (x: number, y: number, w: number, h: number, rgba: Uint8ClampedArray) => {
            for (let row = 0; row < h; row++) {
                fb.pixels.set(rgba.subarray(row * w * 4, (row + 1) * w * 4), ((y + row) * fb.width + x) * 4)
            }
        },
        copy: (sx: number, sy: number, x: number, y: number, w: number, h: number) => {
            const copy = new Uint8ClampedArray(fb.pixels)
            for (let row = 0; row < h; row++) {
                fb.pixels.set(copy.subarray(((sy + row) * fb.width + sx) * 4, ((sy + row) * fb.width + sx + w) * 4), ((y + row) * fb.width + x) * 4)
            }
        },
        frame: () => { fb.frames++ },
        bell: () => { fb.bells++ },
        clipboard: (text: string) => { fb.clipboard = text },
    }
    const at = (x: number, y: number) => [...fb.pixels.subarray((y * fb.width + x) * 4, (y * fb.width + x) * 4 + 3)]
    return { fb, handlers, at }
}

describe('VNC viewer (F-603)', () => {
    it('derives the VNC authentication key and response', () => {
        // the bit-mirrored form of the well-known d3des key {23,82,107,6,35,78,88,7}
        assert.equal(vncAuthKey('\x17\x52\x6b\x06\x23\x4e\x58\x07').toString('hex'), 'e84ad660c4721ae0')
        assert.equal(vncAuthKey('').toString('hex'), '0000000000000000')
        // DES test vector: key 0101010101010101, plaintext 0 → 8ca64de9c1b123a7
        assert.equal(vncAuthResponse('\x80'.repeat(8), Buffer.alloc(16)).toString('hex'), '8ca64de9c1b123a7'.repeat(2))
        // only the first 8 characters count
        assert.deepEqual(vncAuthResponse('secret-password', Buffer.alloc(16, 7)), vncAuthResponse('secret-p', Buffer.alloc(16, 7)))
    })

    it('connects over RFB 3.8 and decodes Raw, CopyRect, RRE and Hextile', async () => {
        const challenge = Buffer.from('0123456789abcdef')
        const received: Buffer[] = []
        const server = await fakeServer(async (socket, read) => {
            socket.write('RFB 003.008\n')
            assert.equal((await read(12)).toString(), 'RFB 003.008\n')
            socket.write(Buffer.from([2, 1, 2]))
            assert.equal((await read(1))[0], 1, 'the client picks None when offered')
            socket.write(Buffer.from([0, 0, 0, 0]))
            assert.equal((await read(1))[0], 1, 'shared')
            socket.write(serverInit(64, 48, 'lab-desktop'))
            const setPixelFormat = await read(20)
            assert.equal(setPixelFormat[0], 0)
            assert.deepEqual([...setPixelFormat.subarray(4, 8)], [32, 24, 0, 1])
            const setEncodings = await read(4)
            assert.equal(setEncodings[0], 2)
            const encodings = await read(setEncodings.readUInt16BE(2) * 4)
            assert.equal(encodings.readInt32BE(0), 1, 'CopyRect preferred')
            const request = await read(10)
            assert.equal(request[0], 3)
            assert.equal(request[1], 0, 'first request is a full update')

            const update: Buffer[] = [Buffer.from([0, 0, 0, 5])]
            // Raw 2×2 at 0,0
            update.push(rectHeader(0, 0, 2, 2, 0), Buffer.from([...RED, ...GREEN, ...BLUE, ...WHITE]))
            // CopyRect 0,0 → 10,10
            update.push(rectHeader(10, 10, 2, 2, 1), Buffer.from([0, 0, 0, 0]))
            // RRE 4×4 at 20,20: blue with a red 2×2 at 1,1
            const rre = Buffer.alloc(8 + 12)
            rre.writeUInt32BE(1, 0)
            Buffer.from(BLUE).copy(rre, 4)
            Buffer.from(RED).copy(rre, 8)
            rre.writeUInt16BE(1, 12)
            rre.writeUInt16BE(1, 14)
            rre.writeUInt16BE(2, 16)
            rre.writeUInt16BE(2, 18)
            update.push(rectHeader(20, 20, 4, 4, 2), rre)
            // Hextile 20×18 at 32,0 → tiles 16×16, 4×16, 16×2, 4×2
            const tiles: Buffer[] = []
            tiles.push(Buffer.from([2 | 4 | 8, ...GREEN, ...WHITE, 1, 0x00, 0x11]))
            tiles.push(Buffer.concat([Buffer.from([1]), Buffer.from(Array(4 * 16).fill(RED).flat())]))
            tiles.push(Buffer.from([2 | 8 | 16, ...BLUE, 1, ...RED, 0x21, 0x00]))
            tiles.push(Buffer.from([0]))
            update.push(rectHeader(32, 0, 20, 18, 5), ...tiles)
            // LastRect ends the update early
            update.push(rectHeader(0, 0, 0, 0, -224))
            socket.write(Buffer.concat(update))
            assert.equal((await read(10))[1], 1, 'then incremental requests')

            // bell, clipboard, then a resize
            const cut = Buffer.alloc(8)
            cut.writeUInt8(3, 0)
            cut.writeUInt32BE(5, 4)
            socket.write(Buffer.concat([Buffer.from([2]), cut, Buffer.from('héllo', 'latin1')]))
            socket.write(Buffer.concat([Buffer.from([0, 0, 0, 1]), rectHeader(0, 0, 80, 60, -223)]))
            const afterResize = await read(10)
            assert.equal(afterResize[1], 0, 'a full update after the desktop resizes')
            assert.equal(afterResize.readUInt16BE(6), 80)

            // input from the client
            received.push(await read(8), await read(6), await read(8 + 2))
            socket.end()
        })

        const { fb, handlers, at } = framebuffer()
        const socket = net.connect(server.port, '127.0.0.1')
        let client: RfbClient
        const resize = handlers.resize
        handlers.resize = (w, h, name) => {
            if (w === 80) {
                // the first update has been processed before the resize arrives
                assert.deepEqual(at(0, 0), [255, 0, 0])
                assert.deepEqual(at(1, 0), [0, 255, 0])
                assert.deepEqual(at(0, 1), [0, 0, 255])
            }
            resize(w, h, name)
        }
        const snapshot: number[][] = []
        const frame = handlers.frame
        let resizedFrame: () => void
        const resized = new Promise<void>(resolve => {
            resizedFrame = resolve
        })
        handlers.frame = () => {
            frame()
            if (fb.frames === 1) {
                snapshot.push(at(10, 10), at(11, 11), at(20, 20), at(21, 21), at(22, 22), at(23, 23),
                    at(32, 0), at(33, 1), at(34, 2), at(47, 15), at(48, 0), at(51, 15), at(32, 16), at(34, 16), at(34, 17), at(36, 16), at(48, 16), at(51, 17))
            }
            if (fb.width === 80) {
                // input is sent after this frame's update request
                resizedFrame()
            }
        }
        client = new RfbClient(socket, handlers, { password: async () => 'unused' })
        const running = client.run()
        await resized
        client.key(0xff0d, true)
        client.pointer(buttonMask(1), 5, 6)
        client.clipboard('ok')
        await running
        await server.done
        server.close()

        assert.equal(fb.name, 'lab-desktop')
        assert.equal(client.version, '3.8')
        assert.equal(client.security, 'None')
        assert.deepEqual(snapshot, [
            [255, 0, 0], [255, 255, 255], // CopyRect
            [0, 0, 255], [255, 0, 0], [255, 0, 0], [0, 0, 255], // RRE
            [255, 255, 255], [255, 255, 255], [0, 255, 0], [0, 255, 0], // hextile tile 1: green, white 2×2 subrect at 0,0
            [255, 0, 0], [255, 0, 0], // tile 2: raw red
            [0, 0, 255], [0, 0, 255], [255, 0, 0], [0, 0, 255], // tile 3: blue, coloured red 1×1 at 2,1 → (34,17)
            [0, 0, 255], [0, 0, 255], // tile 4: background carries over
        ])
        assert.equal(fb.bells, 1)
        assert.equal(fb.clipboard, 'héllo')
        assert.equal(fb.width, 80)
        const [key, pointer, cut] = received
        assert.deepEqual([...key], [4, 1, 0, 0, 0, 0, 0xff, 0x0d])
        assert.deepEqual([...pointer], [5, 1, 0, 5, 0, 6])
        assert.equal(cut[0], 6)
        assert.equal(cut.subarray(8).toString(), 'ok')
    })

    it('answers the VNC authentication challenge and reports failures', async () => {
        for (const [password, ok] of [['lab-pass', true], ['wrong', false]] as const) {
            const challenge = Buffer.from('fedcba9876543210')
            const server = await fakeServer(async (socket, read) => {
                socket.write('RFB 003.008\n')
                await read(12)
                socket.write(Buffer.from([1, 2]))
                assert.equal((await read(1))[0], 2)
                socket.write(challenge)
                const response = await read(16)
                if (response.equals(vncAuthResponse('lab-pass', challenge))) {
                    socket.write(Buffer.from([0, 0, 0, 0]))
                    await read(1)
                    socket.write(serverInit(8, 8, 'x'))
                    await read(20)
                    socket.end()
                } else {
                    const reason = Buffer.from('Authentication failure')
                    const head = Buffer.alloc(8)
                    head.writeUInt32BE(1, 0)
                    head.writeUInt32BE(reason.length, 4)
                    socket.end(Buffer.concat([head, reason]))
                }
            })
            const { handlers } = framebuffer()
            let asked = 0
            const client = new RfbClient(net.connect(server.port, '127.0.0.1'), handlers, { password: async () => (asked++, password) })
            const result = await client.run().then(() => 'closed', e => e.message)
            await server.done
            server.close()
            assert.equal(asked, 1)
            assert.equal(client.security, 'VNC authentication')
            if (ok) {
                assert.equal(result, 'closed', 'a session the server ends is not an error')
            } else {
                assert.equal(result, 'Authentication failed: Authentication failure')
            }
        }
    })

    it('speaks RFB 3.3 and explains unsupported security', async () => {
        const server = await fakeServer(async (socket, read) => {
            socket.write('RFB 003.003\n')
            assert.equal((await read(12)).toString(), 'RFB 003.003\n')
            socket.write(Buffer.from([0, 0, 0, 1]))
            assert.equal((await read(1))[0], 1, 'no security result for None in 3.3')
            socket.end(serverInit(4, 4, 'old'))
        })
        const { fb, handlers } = framebuffer()
        await new RfbClient(net.connect(server.port, '127.0.0.1'), handlers, { password: async () => null }).run().catch(() => null)
        await server.done
        server.close()
        assert.equal(fb.name, 'old')

        const tls = await fakeServer(async (socket, read) => {
            socket.write('RFB 003.008\n')
            await read(12)
            socket.write(Buffer.from([2, 19, 30]))
            socket.on('error', () => null)
        })
        const error = await new RfbClient(net.connect(tls.port, '127.0.0.1'), framebuffer().handlers, { password: async () => null }).run().catch(e => e.message)
        tls.close()
        assert.match(error, /VeNCrypt, Apple Remote Desktop/)
    })

    it('maps keys and mouse buttons', () => {
        assert.equal(keysymFor('a', 'KeyA'), 0x61)
        assert.equal(keysymFor('A', 'KeyA'), 0x41)
        assert.equal(keysymFor('é', 'Digit2'), 0xe9)
        assert.equal(keysymFor('€', 'KeyE'), 0x010020ac)
        assert.equal(keysymFor('Enter', 'Enter'), 0xff0d)
        assert.equal(keysymFor('Enter', 'NumpadEnter'), 0xff8d)
        assert.equal(keysymFor('Shift', 'ShiftLeft'), 0xffe1)
        assert.equal(keysymFor('Control', 'ControlRight'), 0xffe4)
        assert.equal(keysymFor('AltGraph', 'AltRight'), 0xfe03)
        assert.equal(keysymFor('F5', 'F5'), 0xffc2)
        assert.equal(keysymFor('5', 'Numpad5'), 0xffb5)
        assert.equal(keysymFor('Dead', 'BracketLeft'), null)
        assert.equal(keysymFor('Unidentified', ''), null)
        assert.equal(buttonMask(1), 1)
        assert.equal(buttonMask(2), 4, 'right')
        assert.equal(buttonMask(4), 2, 'middle')
    })

    it('parses VNC addresses', () => {
        assert.deepEqual(parseVncAddress('lab-box'), { host: 'lab-box', port: 5900 })
        assert.deepEqual(parseVncAddress('lab-box:1'), { host: 'lab-box', port: 5901 })
        assert.deepEqual(parseVncAddress('lab-box:5905'), { host: 'lab-box', port: 5905 })
        assert.deepEqual(parseVncAddress('lab-box::22'), { host: 'lab-box', port: 22 })
        assert.deepEqual(parseVncAddress('[fe80::1]:2'), { host: 'fe80::1', port: 5902 })
        assert.deepEqual(parseVncAddress('2001:db8::7'), { host: '2001:db8::7', port: 5900 })
        assert.equal(parseVncAddress('bad host'), null)
        assert.equal(parseVncAddress('h::70000'), null)
    })
})

describe('container and RDP sessions (F-611, F-603)', () => {
    it('lists containers and pods and builds their commands', () => {
        const list = parseContainerList('{"ID":"3f2a","Names":"web","Image":"nginx:1.27"}\nnot json\n{"Id":"9c","Names":["/db"],"Image":"postgres"}\n')
        assert.deepEqual(list, [{ id: '3f2a', name: 'web', image: 'nginx:1.27' }, { id: '9c', name: 'db', image: 'postgres' }])
        const pods = parsePodList(JSON.stringify({ items: [
            { metadata: { name: 'api-1', namespace: 'prod' }, status: { phase: 'Running' }, spec: { containers: [{ name: 'api' }, { name: 'sidecar' }] } },
            { metadata: { name: 'job-1', namespace: 'prod' }, status: { phase: 'Succeeded' }, spec: { containers: [{ name: 'job' }] } },
        ] }))
        assert.deepEqual(pods, [{ namespace: 'prod', name: 'api-1', containers: ['api', 'sidecar'] }])
        const base = { target: 'web', namespace: '', container: '', image: '' }
        assert.deepEqual(containerCommand({ ...base, engine: 'docker', action: 'logs' }), { command: 'docker', args: ['logs', '-f', '--tail', '200', 'web'] })
        const shell = containerCommand({ ...base, engine: 'podman', action: 'shell' })
        assert.deepEqual(shell.args.slice(0, 4), ['exec', '-it', 'web', 'sh'])
        const kube = containerCommand({ engine: 'kubectl', target: 'api-1', namespace: 'prod', container: 'sidecar', action: 'shell', image: '' })
        assert.deepEqual(kube.args.slice(0, 8), ['exec', '-it', '-n', 'prod', 'api-1', '-c', 'sidecar', '--'])
    })

    it('writes .rdp files', () => {
        const file = rdpFile({
            host: 'jump.example.com', port: 3390, user: 'ops', domain: 'LAB', fullscreen: false, width: 1280, height: 800,
            multimon: false, gateway: 'gw.example.com', admin: true, redirectClipboard: true, redirectDrives: false,
        })
        assert.match(file, /^full address:s:jump\.example\.com:3390\r\n/)
        assert.match(file, /\r\nusername:s:LAB\\ops\r\n/)
        assert.match(file, /\r\nadministrative session:i:1\r\n/)
        assert.match(file, /\r\ngatewayhostname:s:gw\.example\.com\r\n/)
        assert.doesNotMatch(file, /password/i)
        const injected = rdpFile({ host: 'a\r\nalternate shell:s:calc', port: 3389, user: '', domain: '', fullscreen: true, width: 0, height: 0,
            multimon: true, gateway: '', admin: false, redirectClipboard: false, redirectDrives: true })
        assert.doesNotMatch(injected, /\r\nalternate shell/, 'line breaks cannot add settings')
    })
})

describe('RDP addresses in the connection picker', () => {
    it('reads host, port, user and domain', () => {
        assert.deepEqual(parseRdpAddress('jumpbox'), { host: 'jumpbox', port: 3389, user: '', domain: '' })
        assert.deepEqual(parseRdpAddress('10.0.0.5:3390'), { host: '10.0.0.5', port: 3390, user: '', domain: '' })
        assert.deepEqual(parseRdpAddress('admin@srv01'), { host: 'srv01', port: 3389, user: 'admin', domain: '' })
        assert.deepEqual(parseRdpAddress('CORP\\jane@srv01.corp.example:3391'), { host: 'srv01.corp.example', port: 3391, user: 'jane', domain: 'CORP' })
        assert.deepEqual(parseRdpAddress('rdp://ops@[2001:db8::7]:3390'), { host: '2001:db8::7', port: 3390, user: 'ops', domain: '' })
        assert.deepEqual(parseRdpAddress(' host-with-spaces-around '), { host: 'host-with-spaces-around', port: 3389, user: '', domain: '' })
        for (const bad of ['', 'two words', 'host:0', 'host:70000', 'C:\\path', 'fe80::1']) {
            assert.equal(parseRdpAddress(bad), null, bad)
        }
    })
})
