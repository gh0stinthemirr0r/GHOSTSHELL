import * as dgram from 'dgram'
import { randomUUID } from 'crypto'
import * as http from 'http'
import * as path from 'path'
import { AddressInfo } from 'net'
import { Readable } from 'stream'
import { pipeline } from 'stream/promises'
import { ServedDirectory, ServedFile } from 'russh'
import { OP, ackPacket, dataPacket, errorPacket, negotiate, oackPacket, parseRequest, resolveInRoot } from './tftpPackets'

export interface RunningServer {
    kind: 'http' | 'tftp'
    address: string
    port: number
    root: string
    stop: () => Promise<void>
}

export interface ServerOptions {
    root: string
    bind: string
    port: number
    log: (line: string) => void
    /** asked once per new remote address (loopback is always allowed) */
    allow: (ip: string) => Promise<boolean>
}

const closedSockets = new WeakSet<dgram.Socket>()

function safeClose (socket: dgram.Socket): void {
    if (!closedSockets.has(socket)) {
        closedSockets.add(socket)
        try {
            socket.close()
        } catch {
            // already closed
        }
    }
}

function internalUpload (name: string): boolean {
    return name.split(/[\\/]/).some(part => part.toLowerCase().startsWith('.ghostshell-upload-'))
}

function isLoopback (ip: string): boolean {
    return ip === '::1' || ip.startsWith('127.') || ip === '::ffff:127.0.0.1'
}

const MIME: Record<string, string> = {
    '.html': 'text/html; charset=utf-8', '.htm': 'text/html; charset=utf-8', '.txt': 'text/plain; charset=utf-8', '.css': 'text/css',
    '.js': 'text/javascript', '.json': 'application/json', '.png': 'image/png', '.jpg': 'image/jpeg', '.jpeg': 'image/jpeg',
    '.gif': 'image/gif', '.svg': 'image/svg+xml', '.pdf': 'application/pdf', '.zip': 'application/zip', '.cfg': 'text/plain; charset=utf-8',
    '.conf': 'text/plain; charset=utf-8', '.log': 'text/plain; charset=utf-8', '.iso': 'application/octet-stream', '.bin': 'application/octet-stream',
}

function escapeHtml (s: string): string {
    return s.replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', '\'': '&#39;' })[c]!)
}

/** Read-only HTTP file server; directory listings only when enabled */
export async function startHttpServer (options: ServerOptions & { listing: boolean }): Promise<RunningServer> {
    const root = path.resolve(options.root)
    const directory = new ServedDirectory(root)
    const server = http.createServer(async (req, res) => {
        const ip = req.socket.remoteAddress ?? ''
        const finish = (status: number, body?: string) => {
            options.log(`${ip} ${req.method} ${req.url} ${status}`)
            if (body !== undefined) {
                res.writeHead(status, { 'Content-Type': 'text/plain; charset=utf-8' })
                res.end(body)
            }
        }
        if (!isLoopback(ip) && !await options.allow(ip)) {
            finish(403, 'Forbidden')
            return
        }
        if (req.method !== 'GET' && req.method !== 'HEAD') {
            finish(405, 'Read-only server')
            return
        }
        let urlPath = ''
        try {
            urlPath = decodeURIComponent(new URL(req.url ?? '/', 'http://x').pathname)
        } catch {
            finish(400, 'Bad request')
            return
        }
        const target = urlPath === '/' ? root : resolveInRoot(root, urlPath)
        if (!target || internalUpload(urlPath)) {
            finish(403, 'Forbidden')
            return
        }
        try {
            let name = path.relative(root, target) || '.'
            if (directory.isDirectory(name)) {
                const entries = directory.list(name).filter(entry => !internalUpload(entry.name))
                if (entries.some(entry => entry.name === 'index.html')) {
                    name = path.join(name, 'index.html')
                } else {
                    if (!options.listing) {
                        finish(403, 'Directory listing is off')
                        return
                    }
                    entries.sort((a, b) => Number(b.directory) - Number(a.directory) || a.name.localeCompare(b.name))
                    const base = urlPath.endsWith('/') ? urlPath : `${urlPath}/`
                    const items = entries.map(e => {
                        const name = e.name + (e.directory ? '/' : '')
                        return `<li><a href="${escapeHtml(encodeURI(base + name))}">${escapeHtml(name)}</a></li>`
                    }).join('')
                    res.writeHead(200, { 'Content-Type': MIME['.html'] })
                    res.end(`<!doctype html><meta charset="utf-8"><title>${escapeHtml(base)}</title><h1>${escapeHtml(base)}</h1><ul>${base !== '/' ? '<li><a href="../">../</a></li>' : ''}${items}</ul>`)
                    finish(200)
                    return
                }
            }
            const file = directory.openFile(name)
            try {
                res.writeHead(200, {
                    'Content-Type': MIME[path.extname(name).toLowerCase()] ?? 'application/octet-stream',
                    'Content-Length': file.size,
                })
                if (req.method === 'GET') {
                    await pipeline(Readable.from(readChunks(file)), res)
                } else {
                    res.end()
                }
                finish(200)
            } finally {
                file.close()
            }
        } catch (error) {
            if (res.headersSent) {
                res.destroy()
            } else if (error?.message === 'Access violation') {
                finish(403, 'Forbidden')
            } else {
                finish(404, 'Not found')
            }
        }
    })
    return new Promise((resolve, reject) => {
        server.once('error', e => { directory.close(); reject(e) })
        server.listen(options.port, options.bind, () => {
            const address = server.address() as AddressInfo
            options.log(`HTTP serving ${root} on ${address.address}:${address.port}`)
            resolve({
                kind: 'http',
                address: address.address,
                port: address.port,
                root,
                stop: () => new Promise(r => {
                    server.closeAllConnections()
                    server.close(() => { directory.close(); r() })
                }),
            })
        })
    })
}

async function * readChunks (file: ServedFile): AsyncGenerator<Buffer> {
    while (true) {
        const chunk = await file.readChunk(64 * 1024)
        if (!chunk.length) { return }
        yield Buffer.from(chunk)
    }
}

/** TFTP server (RFC 1350 + options); uploads only when allowed */
export async function startTftpServer (options: ServerOptions & { allowWrite: boolean, maxFileBytes?: number }): Promise<RunningServer> {
    const root = path.resolve(options.root)
    const directory = new ServedDirectory(root)
    const maxBytes = options.maxFileBytes ?? 1024 * 1024 * 1024
    const sockets = new Set<dgram.Socket>()
    let stopped = false
    const server = dgram.createSocket('udp4')

    /** a transfer gets its own socket (its TID); `send` resolves once the packet has left */
    const transfer = (rinfo: dgram.RemoteInfo, run: (socket: dgram.Socket, send: (p: Buffer) => Promise<void>) => void) => {
        const socket = dgram.createSocket('udp4')
        sockets.add(socket)
        socket.on('close', () => {
            closedSockets.add(socket)
            sockets.delete(socket)
        })
        socket.on('error', () => safeClose(socket))
        socket.bind(0, options.bind === '0.0.0.0' ? undefined : options.bind, () => {
            run(socket, p => new Promise(resolve => {
                if (closedSockets.has(socket)) {
                    resolve()
                    return
                }
                socket.send(p, rinfo.port, rinfo.address, () => resolve())
            }))
        })
    }

    /** send a packet and wait for the matching ACK, retrying */
    const exchange = (socket: dgram.Socket, rinfo: dgram.RemoteInfo, packet: Buffer, block: number, timeoutMs: number): Promise<void> =>
        new Promise((resolve, reject) => {
            let tries = 0
            let timer: ReturnType<typeof setTimeout>|null = null
            const listeners: [string, (...args: any[]) => void][] = []
            const cleanup = () => {
                if (timer) {
                    clearTimeout(timer)
                }
                for (const [event, listener] of listeners) {
                    socket.off(event, listener)
                }
            }
            const onMessage = (msg: Buffer, from: dgram.RemoteInfo) => {
                if (from.address !== rinfo.address || from.port !== rinfo.port || msg.length < 4) {
                    return
                }
                const op = msg.readUInt16BE(0)
                if (op === OP.ERROR) {
                    cleanup()
                    reject(new Error(msg.subarray(4).toString('latin1').replace(/\0.*$/, '') || 'error from client'))
                } else if (op === OP.ACK && msg.readUInt16BE(2) === (block & 0xffff)) {
                    cleanup()
                    resolve()
                }
            }
            const onClose = () => {
                cleanup()
                reject(new Error('server stopped'))
            }
            listeners.push(['message', onMessage], ['close', onClose])
            const send = () => {
                if (closedSockets.has(socket)) {
                    return
                }
                if (++tries > 5) {
                    cleanup()
                    reject(new Error('client stopped answering'))
                    return
                }
                socket.send(packet, rinfo.port, rinfo.address)
                timer = setTimeout(send, timeoutMs)
            }
            socket.on('message', onMessage)
            socket.once('close', onClose)
            send()
        })

    const handleRead = (rinfo: dgram.RemoteInfo, file: string, requested: Record<string, string>) => transfer(rinfo, async (socket, send) => {
        let handle: ServedFile|undefined
        try {
            handle = directory.openFile(path.relative(root, file))
            const n = negotiate(requested, handle.size)
            if (n.ack) {
                await exchange(socket, rinfo, oackPacket(n.ack), 0, n.timeoutMs)
            }
            let block = 1
            for (;; block++) {
                const chunk = Buffer.from(await handle.readChunk(n.blksize))
                await exchange(socket, rinfo, dataPacket(block, chunk), block, n.timeoutMs)
                if (chunk.length < n.blksize) {
                    break
                }
            }
            options.log(`${rinfo.address} read ${path.relative(root, file)} (${handle.size} bytes)`)
        } catch (e) {
            if (!closedSockets.has(socket)) {
                await send(errorPacket(e?.message === 'File not found' ? 1 : 2, e?.message === 'File not found' ? 'File not found' : 'Access violation'))
            }
            options.log(`${rinfo.address} read ${path.relative(root, file)} failed: ${e?.code ?? e?.message ?? e}`)
        } finally {
            handle?.close()
            safeClose(socket)
        }
    })

    const handleWrite = (rinfo: dgram.RemoteInfo, file: string, requested: Record<string, string>) => transfer(rinfo, (socket, send) => {
        const n = negotiate(requested, parseInt(requested.tsize, 10) || null)
        const chunks: Buffer[] = []
        let received = 0
        let expected = 1
        let writing = false
        let finished = false
        let idle: ReturnType<typeof setTimeout>|null = null
        socket.once('close', () => { if (idle) { clearTimeout(idle) } })
        const close = (log: string) => {
            if (idle) {
                clearTimeout(idle)
            }
            options.log(log)
            safeClose(socket)
        }
        const resetIdle = () => {
            if (idle) {
                clearTimeout(idle)
            }
            idle = setTimeout(() => close(`${rinfo.address} upload of ${path.relative(root, file)} timed out`), n.timeoutMs * 6)
        }
        socket.on('message', async (msg, from) => {
            if (from.address !== rinfo.address || from.port !== rinfo.port || msg.length < 4 || msg.readUInt16BE(0) !== OP.DATA) {
                return
            }
            const block = msg.readUInt16BE(2)
            if (writing) { return }
            if (finished || block !== (expected & 0xffff)) {
                if (expected > 1 && block === ((expected - 1) & 0xffff)) {
                    await send(ackPacket(block))
                }
                return
            }
            const data = msg.subarray(4)
            if (data.length > n.blksize) { return }
            received += data.length
            if (received > maxBytes) {
                await send(errorPacket(3, 'File too large'))
                close(`${rinfo.address} upload of ${path.relative(root, file)} refused: too large`)
                return
            }
            chunks.push(Buffer.from(data))
            if (data.length < n.blksize) {
                writing = true
                if (idle) { clearTimeout(idle) }
                try {
                    await directory.persist(path.relative(root, file), '.ghostshell-upload-' + randomUUID(), Buffer.concat(chunks))
                    finished = true
                    chunks.length = 0
                    options.log(`${rinfo.address} wrote ${path.relative(root, file)} (${received} bytes)`)
                } catch (e) {
                    await send(errorPacket(3, 'Could not persist upload'))
                    close(`${rinfo.address} upload failed: ${e?.message ?? e}`)
                    return
                }
                writing = false
            }
            expected++
            if (closedSockets.has(socket)) { return }
            if (finished) {
                // Dally so a client can recover a lost final ACK without rewriting the file.
                idle = setTimeout(() => safeClose(socket), n.timeoutMs * 2)
            } else {
                resetIdle()
            }
            await send(ackPacket(block))
        })
        resetIdle()
        send(n.ack ? oackPacket(n.ack) : ackPacket(0))
    })

    server.on('message', async (msg, rinfo) => {
        const request = parseRequest(msg)
        if (!request) {
            return
        }
        const allowed = isLoopback(rinfo.address) || await options.allow(rinfo.address)
        if (stopped) { return }
        if (!allowed) {
            server.send(errorPacket(2, 'Access violation'), rinfo.port, rinfo.address)
            options.log(`${rinfo.address} refused`)
            return
        }
        const file = resolveInRoot(root, request.filename)
        if (!file || internalUpload(request.filename)) {
            server.send(errorPacket(2, 'Access violation'), rinfo.port, rinfo.address)
            options.log(`${rinfo.address} ${request.filename}: outside the served folder`)
            return
        }
        if (request.opcode === OP.RRQ) {
            handleRead(rinfo, file, request.options)
        } else if (options.allowWrite) {
            handleWrite(rinfo, file, request.options)
        } else {
            server.send(errorPacket(2, 'Uploads are turned off'), rinfo.port, rinfo.address)
            options.log(`${rinfo.address} tried to upload ${request.filename}: uploads are off`)
        }
    })

    return new Promise((resolve, reject) => {
        server.once('error', e => { directory.close(); reject(e) })
        server.bind(options.port, options.bind, () => {
            const address = server.address()
            options.log(`TFTP serving ${root} on ${address.address}:${address.port}${options.allowWrite ? ' (uploads allowed)' : ''}`)
            resolve({
                kind: 'tftp',
                address: address.address,
                port: address.port,
                root,
                stop: async () => {
                    stopped = true
                    for (const s of sockets) {
                        safeClose(s)
                    }
                    await new Promise<void>(r => server.close(() => { directory.close(); r() }))
                },
            })
        })
    })
}
