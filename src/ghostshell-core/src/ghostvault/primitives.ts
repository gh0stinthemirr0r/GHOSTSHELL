/**
 * GhostVault symmetric primitives. Everything classical comes from the platform's
 * native crypto (BoringSSL in Electron, OpenSSL in Node): constant-time AES-256-GCM,
 * HKDF/HMAC with SHA-512, and the OS CSPRNG.
 */
import * as crypto from 'crypto'

export const KEY_BYTES = 32
export const NONCE_BYTES = 12
export const TAG_BYTES = 16

export class GhostVaultError extends Error {
    constructor (message: string) {
        super(message)
        this.name = 'GhostVaultError'
    }
}

/** Wrong key/passphrase, or the data was modified */
export class GhostVaultIntegrityError extends GhostVaultError {
    constructor (message = 'Authentication failed: wrong key or modified data') {
        super(message)
        this.name = 'GhostVaultIntegrityError'
    }
}

/** Malformed or out-of-range input */
export class GhostVaultFormatError extends GhostVaultError {
    constructor (message: string) {
        super(message)
        this.name = 'GhostVaultFormatError'
    }
}

/** An AES-256-GCM box: random 96-bit nonce, ciphertext with the 128-bit tag appended */
export interface SealedBox {
    nonce: string
    ciphertext: string
}

export function randomBytes (length: number): Buffer {
    return crypto.randomBytes(length)
}

export function utf8 (text: string): Buffer {
    return Buffer.from(text, 'utf-8')
}

export function b64 (data: Uint8Array): string {
    return Buffer.from(data.buffer, data.byteOffset, data.byteLength).toString('base64')
}

export function unb64 (text: unknown, what: string, expectedLength?: number): Buffer {
    if (typeof text !== 'string' || !/^[A-Za-z0-9+/]*={0,2}$/.test(text) || text.length % 4 !== 0) {
        throw new GhostVaultFormatError(`${what} is not valid base64`)
    }
    const data = Buffer.from(text, 'base64')
    if (expectedLength !== undefined && data.length !== expectedLength) {
        throw new GhostVaultFormatError(`${what} has the wrong length (${data.length}, expected ${expectedLength})`)
    }
    return data
}

/** Length-prefixed concatenation (32-bit big-endian lengths), for unambiguous transcripts */
export function lengthPrefixed (...parts: Uint8Array[]): Buffer {
    const chunks: Buffer[] = []
    for (const part of parts) {
        const length = Buffer.alloc(4)
        length.writeUInt32BE(part.length)
        chunks.push(length, Buffer.from(part.buffer, part.byteOffset, part.byteLength))
    }
    return Buffer.concat(chunks)
}

/** Deterministic JSON (object keys sorted, undefined dropped), used as authenticated data */
export function canonicalJson (value: unknown): string {
    if (Array.isArray(value)) {
        return '[' + value.map(canonicalJson).join(',') + ']'
    }
    if (value !== null && typeof value === 'object') {
        const record = value as Record<string, unknown>
        return '{' + Object.keys(record)
            .filter(k => record[k] !== undefined)
            .sort()
            .map(k => JSON.stringify(k) + ':' + canonicalJson(record[k]))
            .join(',') + '}'
    }
    if (typeof value === 'number' && !Number.isFinite(value)) {
        throw new GhostVaultFormatError('Non-finite number in authenticated data')
    }
    return JSON.stringify(value)
}

export function sha512 (...parts: Uint8Array[]): Buffer {
    const hash = crypto.createHash('sha512')
    for (const part of parts) {
        hash.update(part)
    }
    return hash.digest()
}

/** HKDF-SHA-512 (RFC 5869) */
export function hkdf (ikm: Uint8Array, salt: Uint8Array, info: string, length = KEY_BYTES): Buffer {
    return Buffer.from(crypto.hkdfSync('sha512', ikm, salt, utf8(info), length))
}

/** AES-256-GCM encryption with associated data */
export function seal (key: Uint8Array, plaintext: Uint8Array, aad: Uint8Array): SealedBox {
    if (key.length !== KEY_BYTES) {
        throw new GhostVaultError('AES-256-GCM needs a 256-bit key')
    }
    const nonce = randomBytes(NONCE_BYTES)
    const cipher = crypto.createCipheriv('aes-256-gcm', key, nonce, { authTagLength: TAG_BYTES })
    cipher.setAAD(aad)
    const ciphertext = Buffer.concat([cipher.update(plaintext), cipher.final(), cipher.getAuthTag()])
    return { nonce: b64(nonce), ciphertext: b64(ciphertext) }
}

/** AES-256-GCM decryption; throws GhostVaultIntegrityError when authentication fails */
export function open (key: Uint8Array, box: SealedBox, aad: Uint8Array): Buffer {
    if (key.length !== KEY_BYTES) {
        throw new GhostVaultError('AES-256-GCM needs a 256-bit key')
    }
    const nonce = unb64(box.nonce, 'nonce', NONCE_BYTES)
    const data = unb64(box.ciphertext, 'ciphertext')
    if (data.length < TAG_BYTES) {
        throw new GhostVaultFormatError('ciphertext is too short')
    }
    const decipher = crypto.createDecipheriv('aes-256-gcm', key, nonce, { authTagLength: TAG_BYTES })
    decipher.setAAD(aad)
    decipher.setAuthTag(data.subarray(data.length - TAG_BYTES))
    try {
        return Buffer.concat([decipher.update(data.subarray(0, data.length - TAG_BYTES)), decipher.final()])
    } catch {
        throw new GhostVaultIntegrityError()
    }
}

/** Best-effort zeroization of key material held in buffers */
export function wipe (...buffers: (Uint8Array | null | undefined)[]): void {
    for (const buffer of buffers) {
        buffer?.fill(0)
    }
}

export function timingSafeEqual (a: Uint8Array, b: Uint8Array): boolean {
    return a.length === b.length && crypto.timingSafeEqual(a, b)
}
