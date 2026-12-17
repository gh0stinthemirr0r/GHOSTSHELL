/**
 * TFTP packets (RFC 1350) with option negotiation (RFC 2347: blksize RFC 2348, timeout and
 * tsize RFC 2349). Pure module, unit-tested.
 */
import * as path from 'path'

export const OP = { RRQ: 1, WRQ: 2, DATA: 3, ACK: 4, ERROR: 5, OACK: 6 } as const

export interface TftpRequest {
    opcode: 1 | 2
    filename: string
    mode: string
    options: Record<string, string>
}

export function parseRequest (msg: Buffer): TftpRequest|null {
    if (msg.length < 4) {
        return null
    }
    const opcode = msg.readUInt16BE(0)
    if (opcode !== OP.RRQ && opcode !== OP.WRQ) {
        return null
    }
    const fields = msg.subarray(2).toString('latin1').split('\0')
    if (fields.length < 3) {
        return null
    }
    const options: Record<string, string> = {}
    for (let i = 2; i + 1 < fields.length; i += 2) {
        if (fields[i]) {
            options[fields[i].toLowerCase()] = fields[i + 1]
        }
    }
    return { opcode: opcode as 1 | 2, filename: fields[0], mode: fields[1].toLowerCase(), options }
}

export function dataPacket (block: number, data: Buffer): Buffer {
    const head = Buffer.alloc(4)
    head.writeUInt16BE(OP.DATA, 0)
    head.writeUInt16BE(block & 0xffff, 2)
    return Buffer.concat([head, data])
}

export function ackPacket (block: number): Buffer {
    const p = Buffer.alloc(4)
    p.writeUInt16BE(OP.ACK, 0)
    p.writeUInt16BE(block & 0xffff, 2)
    return p
}

export function errorPacket (code: number, message: string): Buffer {
    const head = Buffer.alloc(4)
    head.writeUInt16BE(OP.ERROR, 0)
    head.writeUInt16BE(code, 2)
    return Buffer.concat([head, Buffer.from(message + '\0', 'latin1')])
}

export function oackPacket (options: Record<string, string>): Buffer {
    const head = Buffer.alloc(2)
    head.writeUInt16BE(OP.OACK, 0)
    return Buffer.concat([head, Buffer.from(Object.entries(options).map(([k, v]) => `${k}\0${v}\0`).join(''), 'latin1')])
}

export interface Negotiated {
    blksize: number
    timeoutMs: number
    /** options to acknowledge (OACK), or null when none were asked for */
    ack: Record<string, string>|null
}

/** Accept the options we support, within their RFC limits */
export function negotiate (requested: Record<string, string>, fileSize: number|null): Negotiated {
    const ack: Record<string, string> = {}
    let blksize = 512
    let timeoutMs = 1000
    const b = parseInt(requested.blksize, 10)
    if (Number.isInteger(b) && b >= 8) {
        blksize = Math.min(b, 65464, 8192 * 2)
        ack.blksize = String(blksize)
    }
    const t = parseInt(requested.timeout, 10)
    if (Number.isInteger(t) && t >= 1 && t <= 255) {
        timeoutMs = t * 1000
        ack.timeout = String(t)
    }
    if ('tsize' in requested) {
        ack.tsize = String(fileSize ?? (parseInt(requested.tsize, 10) || 0))
    }
    return { blksize, timeoutMs, ack: Object.keys(ack).length ? ack : null }
}

/** The file a request names, inside `root`; null when it would leave the folder */
export function resolveInRoot (root: string, requested: string): string|null {
    const cleaned = requested.replace(/\\/g, '/').replace(/^\/+/, '')
    if (!cleaned || cleaned.split('/').some(part => part === '..')) {
        return null
    }
    const full = path.resolve(root, cleaned)
    const base = path.resolve(root)
    const inside = process.platform === 'win32' ? full.toLowerCase().startsWith(base.toLowerCase() + path.sep) : full.startsWith(base + path.sep)
    return inside ? full : null
}
