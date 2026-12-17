import { createCipheriv } from 'crypto'

/**
 * A VNC (RFB 3.3 / 3.7 / 3.8) client for the embedded viewer (F-603): None and VNC
 * authentication; Raw, CopyRect, RRE and Hextile encodings; DesktopSize and LastRect.
 * The transport is any socket-like object (net.Socket in the app, a loopback socket in tests).
 */

export interface RfbSocket {
    on: (event: string, listener: (...args: any[]) => void) => unknown
    write: (data: Uint8Array) => unknown
    destroy: () => unknown
}

export interface RfbHandlers {
    /** The framebuffer size and desktop name (on connect and when the remote desktop resizes) */
    resize: (width: number, height: number, name: string) => void
    /** RGBA pixels for a rectangle */
    rect: (x: number, y: number, width: number, height: number, rgba: Uint8ClampedArray) => void
    copy: (srcX: number, srcY: number, x: number, y: number, width: number, height: number) => void
    /** All rectangles of one update have arrived */
    frame?: () => void
    bell?: () => void
    clipboard?: (text: string) => void
}

export interface RfbOptions {
    /** Asked when the server wants VNC authentication; null cancels */
    password: () => Promise<string|null>
    shared?: boolean
    encodings?: number[]
}

export const ENCODING = {
    raw: 0,
    copyRect: 1,
    rre: 2,
    hextile: 5,
    desktopSize: -223,
    lastRect: -224,
}

const SECURITY_NAMES: Partial<Record<number, string>> = {
    '1': 'None', '2': 'VNC authentication', '5': 'RA2', '6': 'RA2ne', '16': 'Tight', '17': 'Ultra', '18': 'TLS', '19': 'VeNCrypt',
    '20': 'GTK-VNC SASL', '21': 'MD5 hash', '22': 'Colin Dean xvp', '30': 'Apple Remote Desktop (Diffie-Hellman)', '113': 'MSLogonII',
}

export class RfbError extends Error { }

const CLOSED = 'The connection was closed'

/** Reverse the bit order of a byte, as VNC authentication does to the password */
function mirror (byte: number): number {
    let out = 0
    for (let i = 0; i < 8; i++) {
        out = out << 1 | byte >> i & 1
    }
    return out
}

function desCipher (key: Buffer) {
    try {
        return createCipheriv('des-ecb', key, null)
    } catch {
        // OpenSSL 3 keeps single DES in the legacy provider: three equal keys are single DES
        return createCipheriv('des-ede3', Buffer.concat([key, key, key]), null)
    }
}

function desBlock (key: Buffer, block: Uint8Array): Buffer {
    const cipher = desCipher(key)
    cipher.setAutoPadding(false)
    return Buffer.concat([cipher.update(block), cipher.final()])
}

/** The DES key VNC authentication derives from a password */
export function vncAuthKey (password: string): Buffer {
    const bytes = Buffer.from(password, 'latin1')
    const key = Buffer.alloc(8)
    for (let i = 0; i < 8; i++) {
        key[i] = mirror(i < bytes.length ? bytes[i] : 0)
    }
    return key
}

/**
 * VNC authentication: the 16-byte challenge DES-encrypted with the password (first 8 bytes,
 * bit-mirrored) as the key. This is weak by design, so the viewer warns about it.
 */
export function vncAuthResponse (password: string, challenge: Uint8Array): Buffer {
    const key = vncAuthKey(password)
    return Buffer.concat([desBlock(key, challenge.subarray(0, 8)), desBlock(key, challenge.subarray(8, 16))])
}

/** Byte stream with awaitable fixed-size reads */
export class ByteReader {
    private chunks: Buffer[] = []
    private length = 0
    private waiting: { n: number, resolve: (b: Buffer) => void, reject: (e: Error) => void }|null = null
    private error: Error|null = null

    push (data: Buffer): void {
        if (!data.length) {
            return
        }
        this.chunks.push(data)
        this.length += data.length
        if (this.waiting && this.length >= this.waiting.n) {
            const w = this.waiting
            this.waiting = null
            w.resolve(this.take(w.n))
        }
    }

    fail (error: Error): void {
        this.error ??= error
        if (this.waiting) {
            const w = this.waiting
            this.waiting = null
            w.reject(error)
        }
    }

    read (n: number): Promise<Buffer> {
        if (this.length >= n) {
            return Promise.resolve(this.take(n))
        }
        if (this.error) {
            return Promise.reject(this.error)
        }
        return new Promise((resolve, reject) => {
            this.waiting = { n, resolve, reject }
        })
    }

    private take (n: number): Buffer {
        if (n === 0) {
            return Buffer.alloc(0)
        }
        const first = this.chunks[0]
        if (first.length >= n) {
            this.length -= n
            if (first.length === n) {
                this.chunks.shift()
                return first
            }
            this.chunks[0] = first.subarray(n)
            return first.subarray(0, n)
        }
        const out = Buffer.allocUnsafe(n)
        let offset = 0
        while (offset < n) {
            const chunk = this.chunks[0]
            const k = Math.min(chunk.length, n - offset)
            chunk.copy(out, offset, 0, k)
            offset += k
            if (k === chunk.length) {
                this.chunks.shift()
            } else {
                this.chunks[0] = chunk.subarray(k)
            }
        }
        this.length -= n
        return out
    }
}

/** 32-bit little-endian pixels with red in the low byte: the wire bytes are R, G, B, X */
const PIXEL_FORMAT = Buffer.from([32, 24, 0, 1, 0, 255, 0, 255, 0, 255, 0, 8, 16, 0, 0, 0])

function toRgba (pixels: Buffer): Uint8ClampedArray {
    const out = new Uint8ClampedArray(pixels.length)
    out.set(pixels)
    for (let i = 3; i < out.length; i += 4) {
        out[i] = 255
    }
    return out
}

function fill (target: Uint8ClampedArray, stride: number, x: number, y: number, w: number, h: number, pixel: Uint8Array): void {
    const r = pixel[0]
    const g = pixel[1]
    const b = pixel[2]
    for (let row = y; row < y + h; row++) {
        let i = (row * stride + x) * 4
        for (let col = 0; col < w; col++) {
            target[i++] = r
            target[i++] = g
            target[i++] = b
            target[i++] = 255
        }
    }
}

export class RfbClient {
    width = 0
    height = 0
    name = ''
    version = ''
    security = ''
    private reader = new ByteReader()
    private closed = false
    private fullUpdate = true

    constructor (
        private socket: RfbSocket,
        private handlers: RfbHandlers,
        private options: RfbOptions,
    ) {
        socket.on('data', data => this.reader.push(data))
        socket.on('close', () => this.reader.fail(new RfbError(CLOSED)))
        socket.on('error', e => this.reader.fail(e))
    }

    /** Handshake, then process server messages; resolves when the session ends normally */
    async run (): Promise<void> {
        try {
            await this.handshake()
            this.send(Buffer.concat([Buffer.from([0, 0, 0, 0]), PIXEL_FORMAT]))
            const encodings = this.options.encodings ?? [ENCODING.copyRect, ENCODING.hextile, ENCODING.rre, ENCODING.raw, ENCODING.desktopSize, ENCODING.lastRect]
            const setEncodings = Buffer.alloc(4 + encodings.length * 4)
            setEncodings.writeUInt8(2, 0)
            setEncodings.writeUInt16BE(encodings.length, 2)
            encodings.forEach((e, i) => setEncodings.writeInt32BE(e, 4 + i * 4))
            this.send(setEncodings)
            this.requestUpdate(false)
            for (;;) {
                await this.message()
            }
        } catch (e) {
            // the server ending the session after the handshake is a normal end
            if (this.closed || this.width && e instanceof RfbError && e.message === CLOSED) {
                return
            }
            throw e
        } finally {
            this.closed = true
            this.socket.destroy()
        }
    }

    close (): void {
        this.closed = true
        this.socket.destroy()
        this.reader.fail(new RfbError('Disconnected'))
    }

    private send (data: Uint8Array): void {
        if (!this.closed) {
            this.socket.write(data)
        }
    }

    private async reason (): Promise<string> {
        const length = (await this.reader.read(4)).readUInt32BE(0)
        return (await this.reader.read(Math.min(length, 65536))).toString('utf-8')
    }

    private async handshake (): Promise<void> {
        const banner = (await this.reader.read(12)).toString('latin1')
        const m = /^RFB (\d{3})\.(\d{3})\n$/.exec(banner)
        if (!m) {
            throw new RfbError('This is not a VNC server')
        }
        const major = parseInt(m[1], 10)
        const minor = parseInt(m[2], 10)
        // 3.889 is Apple's 3.8
        const version = major > 3 || minor >= 8 ? 8 : minor >= 7 ? 7 : 3
        this.version = `3.${version}`
        this.send(Buffer.from(`RFB 003.00${version}\n`, 'latin1'))

        let type = 0
        if (version === 3) {
            type = (await this.reader.read(4)).readUInt32BE(0)
            if (type === 0) {
                throw new RfbError(`The server refused the connection: ${await this.reason()}`)
            }
        } else {
            const count = (await this.reader.read(1))[0]
            if (count === 0) {
                throw new RfbError(`The server refused the connection: ${await this.reason()}`)
            }
            const offered = [...await this.reader.read(count)]
            type = offered.includes(1) ? 1 : offered.includes(2) ? 2 : 0
            if (!type) {
                throw new RfbError(`The server only offers ${offered.map(t => SECURITY_NAMES[t] ?? `type ${t}`).join(', ')}, which this viewer does not support`)
            }
            this.send(Buffer.from([type]))
        }
        if (type !== 1 && type !== 2) {
            throw new RfbError(`Unsupported security type ${SECURITY_NAMES[type] ?? type}`)
        }
        this.security = SECURITY_NAMES[type] ?? String(type)
        if (type === 2) {
            const challenge = await this.reader.read(16)
            const password = await this.options.password()
            if (password === null) {
                throw new RfbError('Cancelled')
            }
            this.send(vncAuthResponse(password, challenge))
        }
        if (type === 2 || version === 8) {
            const result = (await this.reader.read(4)).readUInt32BE(0)
            if (result !== 0) {
                const why = version === 8 ? await this.reason().catch(() => '') : ''
                throw new RfbError(type === 2 ? `Authentication failed${why ? `: ${why}` : ''}` : `The server refused the connection${why ? `: ${why}` : ''}`)
            }
        }
        this.send(Buffer.from([this.options.shared === false ? 0 : 1]))
        const init = await this.reader.read(24)
        this.width = init.readUInt16BE(0)
        this.height = init.readUInt16BE(2)
        const nameLength = init.readUInt32BE(20)
        this.name = (await this.reader.read(Math.min(nameLength, 4096))).toString('utf-8')
        this.handlers.resize(this.width, this.height, this.name)
    }

    requestUpdate (incremental = true): void {
        const b = Buffer.alloc(10)
        b.writeUInt8(3, 0)
        b.writeUInt8(incremental && !this.fullUpdate ? 1 : 0, 1)
        b.writeUInt16BE(this.width, 6)
        b.writeUInt16BE(this.height, 8)
        this.fullUpdate = false
        this.send(b)
    }

    key (keysym: number, down: boolean): void {
        const b = Buffer.alloc(8)
        b.writeUInt8(4, 0)
        b.writeUInt8(down ? 1 : 0, 1)
        b.writeUInt32BE(keysym >>> 0, 4)
        this.send(b)
    }

    pointer (mask: number, x: number, y: number): void {
        const b = Buffer.alloc(6)
        b.writeUInt8(5, 0)
        b.writeUInt8(mask & 0xff, 1)
        b.writeUInt16BE(Math.max(0, Math.min(this.width - 1, Math.round(x))), 2)
        b.writeUInt16BE(Math.max(0, Math.min(this.height - 1, Math.round(y))), 4)
        this.send(b)
    }

    /** RFB clipboard text is Latin-1 */
    clipboard (text: string): void {
        const bytes = Buffer.from(text.replace(/\r\n/g, '\n').replace(/[^\x00-\xff]/g, '?'), 'latin1')
        const header = Buffer.alloc(8)
        header.writeUInt8(6, 0)
        header.writeUInt32BE(bytes.length, 4)
        this.send(Buffer.concat([header, bytes]))
    }

    private async message (): Promise<void> {
        const type = (await this.reader.read(1))[0]
        switch (type) {
            case 0:
                await this.framebufferUpdate()
                this.handlers.frame?.()
                this.requestUpdate()
                return
            case 1: {
                const head = await this.reader.read(5)
                await this.reader.read(head.readUInt16BE(3) * 6)
                return
            }
            case 2:
                this.handlers.bell?.()
                return
            case 3: {
                const head = await this.reader.read(7)
                const length = head.readUInt32BE(3)
                const text = (await this.reader.read(length)).toString('latin1')
                this.handlers.clipboard?.(text)
                return
            }
            default:
                throw new RfbError(`Unexpected message ${type} from the server`)
        }
    }

    private async framebufferUpdate (): Promise<void> {
        const count = (await this.reader.read(3)).readUInt16BE(1)
        for (let i = 0; i < count; i++) {
            const head = await this.reader.read(12)
            const x = head.readUInt16BE(0)
            const y = head.readUInt16BE(2)
            const w = head.readUInt16BE(4)
            const h = head.readUInt16BE(6)
            const encoding = head.readInt32BE(8)
            switch (encoding) {
                case ENCODING.raw:
                    if (w && h) {
                        this.handlers.rect(x, y, w, h, toRgba(await this.reader.read(w * h * 4)))
                    }
                    break
                case ENCODING.copyRect: {
                    const src = await this.reader.read(4)
                    this.handlers.copy(src.readUInt16BE(0), src.readUInt16BE(2), x, y, w, h)
                    break
                }
                case ENCODING.rre:
                    await this.rre(x, y, w, h)
                    break
                case ENCODING.hextile:
                    await this.hextile(x, y, w, h)
                    break
                case ENCODING.desktopSize:
                    this.width = w
                    this.height = h
                    this.fullUpdate = true
                    this.handlers.resize(w, h, this.name)
                    break
                case ENCODING.lastRect:
                    return
                default:
                    throw new RfbError(`The server used encoding ${encoding}, which was not requested`)
            }
        }
    }

    private async rre (x: number, y: number, w: number, h: number): Promise<void> {
        const head = await this.reader.read(8)
        const n = head.readUInt32BE(0)
        const out = new Uint8ClampedArray(w * h * 4)
        fill(out, w, 0, 0, w, h, head.subarray(4, 8))
        const subrects = await this.reader.read(n * 12)
        for (let i = 0; i < n; i++) {
            const o = i * 12
            const sx = subrects.readUInt16BE(o + 4)
            const sy = subrects.readUInt16BE(o + 6)
            const sw = Math.min(subrects.readUInt16BE(o + 8), w - sx)
            const sh = Math.min(subrects.readUInt16BE(o + 10), h - sy)
            if (sw > 0 && sh > 0) {
                fill(out, w, sx, sy, sw, sh, subrects.subarray(o, o + 4))
            }
        }
        if (w && h) {
            this.handlers.rect(x, y, w, h, out)
        }
    }

    private async hextile (x: number, y: number, w: number, h: number): Promise<void> {
        const out = new Uint8ClampedArray(w * h * 4)
        let background = Buffer.from([0, 0, 0, 255])
        let foreground = Buffer.from([255, 255, 255, 255])
        for (let ty = 0; ty < h; ty += 16) {
            const th = Math.min(16, h - ty)
            for (let tx = 0; tx < w; tx += 16) {
                const tw = Math.min(16, w - tx)
                const flags = (await this.reader.read(1))[0]
                if (flags & 1) {
                    const raw = await this.reader.read(tw * th * 4)
                    for (let row = 0; row < th; row++) {
                        const dst = ((ty + row) * w + tx) * 4
                        for (let col = 0; col < tw; col++) {
                            const s = (row * tw + col) * 4
                            out[dst + col * 4] = raw[s]
                            out[dst + col * 4 + 1] = raw[s + 1]
                            out[dst + col * 4 + 2] = raw[s + 2]
                            out[dst + col * 4 + 3] = 255
                        }
                    }
                    continue
                }
                if (flags & 2) {
                    background = await this.reader.read(4)
                }
                fill(out, w, tx, ty, tw, th, background)
                if (flags & 4) {
                    foreground = await this.reader.read(4)
                }
                if (flags & 8) {
                    const n = (await this.reader.read(1))[0]
                    const coloured = !!(flags & 16)
                    const size = coloured ? 6 : 2
                    const data = await this.reader.read(n * size)
                    for (let i = 0; i < n; i++) {
                        const o = i * size
                        const pixel = coloured ? data.subarray(o, o + 4) : foreground
                        const xy = data[o + size - 2]
                        const wh = data[o + size - 1]
                        const sx = xy >> 4
                        const sy = xy & 15
                        const sw = Math.min((wh >> 4) + 1, tw - sx)
                        const sh = Math.min((wh & 15) + 1, th - sy)
                        if (sw > 0 && sh > 0) {
                            fill(out, w, tx + sx, ty + sy, sw, sh, pixel)
                        }
                    }
                }
            }
        }
        if (w && h) {
            this.handlers.rect(x, y, w, h, out)
        }
    }
}

/** X11 keysyms for keys that are not characters */
const KEYSYMS: Record<string, number> = {
    Backspace: 0xff08, Tab: 0xff09, Enter: 0xff0d, Escape: 0xff1b, Delete: 0xffff,
    Home: 0xff50, ArrowLeft: 0xff51, ArrowUp: 0xff52, ArrowRight: 0xff53, ArrowDown: 0xff54,
    PageUp: 0xff55, PageDown: 0xff56, End: 0xff57, Insert: 0xff63,
    Pause: 0xff13, ScrollLock: 0xff14, PrintScreen: 0xff61, ContextMenu: 0xff67, NumLock: 0xff7f, CapsLock: 0xffe5,
    AltGraph: 0xfe03,
}

const CODE_KEYSYMS: Record<string, number> = {
    ShiftLeft: 0xffe1, ShiftRight: 0xffe2, ControlLeft: 0xffe3, ControlRight: 0xffe4,
    AltLeft: 0xffe9, AltRight: 0xffea, MetaLeft: 0xffeb, MetaRight: 0xffec, OSLeft: 0xffeb, OSRight: 0xffec,
    NumpadEnter: 0xff8d, NumpadAdd: 0xffab, NumpadSubtract: 0xffad, NumpadMultiply: 0xffaa, NumpadDivide: 0xffaf,
}

/** The keysym for a DOM keyboard event, or null for keys that send nothing (dead keys, IME) */
export function keysymFor (key: string, code: string): number|null {
    if (code in CODE_KEYSYMS && !(code === 'AltRight' && key === 'AltGraph')) {
        return CODE_KEYSYMS[code]
    }
    if (/^Numpad\d$/.test(code) && /^\d$/.test(key)) {
        return 0xffb0 + parseInt(key, 10)
    }
    if (code === 'NumpadDecimal' && key.length === 1) {
        return 0xffae
    }
    const f = /^F(\d{1,2})$/.exec(key)
    if (f && parseInt(f[1], 10) >= 1 && parseInt(f[1], 10) <= 24) {
        return 0xffbe + parseInt(f[1], 10) - 1
    }
    if (key in KEYSYMS) {
        return KEYSYMS[key]
    }
    const cp = key.codePointAt(0)
    if (cp !== undefined && [...key].length === 1) {
        return cp < 0x100 ? cp : 0x01000000 + cp
    }
    return null
}

/** DOM buttons (1 left, 2 right, 4 middle) to the RFB mask (1 left, 2 middle, 4 right) */
export function buttonMask (domButtons: number): number {
    return (domButtons & 1) | (domButtons & 4 ? 2 : 0) | (domButtons & 2 ? 4 : 0)
}

export const CTRL_ALT_DEL = [0xffe3, 0xffe9, 0xffff]
