import { createHash, createPublicKey, verify } from 'crypto'
import * as fs from 'fs'

const limit = 256 * 1024

export interface SessionExtension {
    name: string
    publisher: string
    expires: number
    digest: string
    code: string
}

/** A deployment pins the publisher key in administrator-controlled resources. */
export function verifySessionExtension (envelope: string, trustedKey: string, now = Date.now()): SessionExtension {
    if (Buffer.byteLength(envelope) > limit) { throw new Error('Extension exceeds 256 KiB') }
    const { payload, signature } = JSON.parse(envelope)
    const key = createPublicKey(trustedKey)
    if (typeof payload !== 'string' || typeof signature !== 'string' || key.asymmetricKeyType !== 'ed25519' ||
        !verify(null, Buffer.from('ghostshell-session-extension-v1\0' + payload), key, Buffer.from(signature, 'base64'))) {
        throw new Error('Invalid extension signature')
    }
    const document = JSON.parse(payload)
    const expires = Date.parse(document.expires)
    if (document.version !== 1 || typeof document.name !== 'string' || !/^[\w .-]{1,64}$/.test(document.name) ||
        document.capability !== 'session.output.read' || typeof document.code !== 'string' ||
        !(Date.parse(document.issued) <= now && now < expires)) {
        throw new Error('Extension invalid, expired or requesting unsupported permissions')
    }
    const fingerprint = createHash('sha256').update(key.export({ type: 'spki', format: 'der' })).digest('hex')
    return { name: document.name, publisher: fingerprint, expires, digest: createHash('sha256').update(payload).digest('hex'), code: document.code }
}

export function readSessionExtension (file: string, root: string): SessionExtension {
    const fd = fs.openSync(file, 'r')
    try {
        const stat = fs.fstatSync(fd)
        if (!stat.isFile() || !stat.size || stat.size > limit) { throw new Error('Invalid extension file') }
        const bytes = Buffer.alloc(stat.size)
        let offset = 0
        while (offset < bytes.length) {
            const n = fs.readSync(fd, bytes, offset, bytes.length - offset, null)
            if (!n) { throw new Error('Extension file changed while opening') }
            offset += n
        }
        return verifySessionExtension(bytes.toString('utf8'), fs.readFileSync(root, 'utf8'))
    } finally { fs.closeSync(fd) }
}
