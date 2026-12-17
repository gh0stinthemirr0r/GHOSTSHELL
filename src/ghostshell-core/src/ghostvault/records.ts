/**
 * Line-oriented encrypted record files (session logs, GhostLine history).
 *
 *   line 1:  GHOSTVAULT-RECORDS v2 <canonical JSON header>
 *   line n:  base64( nonce || AES-256-GCM(record) || tag )
 *
 * Each record is authenticated together with the header and its index, so records cannot
 * be reordered, dropped from the middle, or moved to another file. A sealed end marker
 * reveals truncation.
 */
import { GhostVaultError, GhostVaultFormatError, NONCE_BYTES, TAG_BYTES, canonicalJson, lengthPrefixed, randomBytes, utf8 } from './primitives'
import * as crypto from 'crypto'

const MAGIC = 'GHOSTVAULT-RECORDS v2 '
const END = 'GHOSTVAULT-END'

export interface RecordFileHeader {
    kind: string
    fileId: string
    vaultId: string
    created: string
    [extra: string]: string
}

function recordAad (header: RecordFileHeader, index: number): Buffer {
    const position = Buffer.alloc(8)
    position.writeBigUInt64BE(BigInt(index))
    return lengthPrefixed(utf8('GHOSTVAULT v2 record'), utf8(canonicalJson(header)), position)
}

export function recordHeaderLine (header: RecordFileHeader): string {
    return MAGIC + canonicalJson(header)
}

export function parseRecordHeader (line: string): RecordFileHeader {
    if (!line.startsWith(MAGIC)) {
        throw new GhostVaultFormatError('Not a GhostVault record file')
    }
    const header = JSON.parse(line.slice(MAGIC.length))
    if (typeof header?.fileId !== 'string' || typeof header?.kind !== 'string') {
        throw new GhostVaultFormatError('Damaged record file header')
    }
    return header
}

export function sealRecord (key: Buffer, header: RecordFileHeader, index: number, data: Uint8Array): string {
    const nonce = randomBytes(NONCE_BYTES)
    const cipher = crypto.createCipheriv('aes-256-gcm', key, nonce, { authTagLength: TAG_BYTES })
    cipher.setAAD(recordAad(header, index))
    return Buffer.concat([nonce, cipher.update(data), cipher.final(), cipher.getAuthTag()]).toString('base64')
}

export function openRecord (key: Buffer, header: RecordFileHeader, index: number, line: string): Buffer {
    const data = Buffer.from(line, 'base64')
    if (data.length < NONCE_BYTES + TAG_BYTES) {
        throw new GhostVaultFormatError(`Record ${index} is damaged`)
    }
    const decipher = crypto.createDecipheriv('aes-256-gcm', key, data.subarray(0, NONCE_BYTES), { authTagLength: TAG_BYTES })
    decipher.setAAD(recordAad(header, index))
    decipher.setAuthTag(data.subarray(data.length - TAG_BYTES))
    try {
        return Buffer.concat([decipher.update(data.subarray(NONCE_BYTES, data.length - TAG_BYTES)), decipher.final()])
    } catch {
        throw new GhostVaultError(`Record ${index} failed authentication (wrong vault, or the file was modified)`)
    }
}

export function sealEndMarker (key: Buffer, header: RecordFileHeader, index: number): string {
    return sealRecord(key, header, index, utf8(END))
}

export interface OpenedRecords {
    header: RecordFileHeader
    records: Buffer[]
    complete: boolean
}

/** Decrypt a whole record file; `keyFor` derives the file key from the header */
export function openRecordFile (text: string, keyFor: (header: RecordFileHeader) => Buffer): OpenedRecords {
    const lines = text.split(/\r?\n/).filter(l => l.length)
    if (!lines.length) {
        throw new GhostVaultFormatError('Empty record file')
    }
    const header = parseRecordHeader(lines[0])
    const key = keyFor(header)
    const records: Buffer[] = []
    let complete = false
    try {
        for (let i = 1; i < lines.length; i++) {
            const record = openRecord(key, header, i - 1, lines[i])
            if (record.toString('utf-8') === END && i === lines.length - 1) {
                complete = true
                break
            }
            records.push(record)
        }
    } finally {
        key.fill(0)
    }
    return { header, records, complete }
}
