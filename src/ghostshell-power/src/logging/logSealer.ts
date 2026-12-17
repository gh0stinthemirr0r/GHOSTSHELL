import { GhostVault, VaultService } from 'ghostshell-core'
import { LogSealer } from './sessionLogger'

export const LOG_KIND = 'ghostshell-session-log'

/** A sealer for a new encrypted log; unlocks GhostVault if needed */
export async function createLogSealer (vault: VaultService, format: string): Promise<LogSealer> {
    const recording = await vault.createRecording(format)
    const start = performance.now()
    return {
        headerLine: GhostVault.recordHeaderLine(recording.header),
        seal: (index, data) => {
            const frame = Buffer.alloc(9 + data.length)
            frame.writeDoubleBE(Math.max(0, performance.now() - start), 1)
            frame.set(data, 9)
            try { return recording.seal(index, frame) } finally { frame.fill(0) }
        },
        end: index => recording.seal(index, Buffer.from([1])),
        dispose: recording.dispose,
    }
}

export interface DecryptedLog {
    data: Buffer
    format: string
    /** false when the log was not closed (GHOSTSHELL quit or crashed while logging) */
    complete: boolean
    created: string
    frames: { elapsed: number, bytes: number }[]|null
}

/**
 * Decrypt a .gslog file. Every record is authenticated with the header and its position,
 * so a modified, reordered or foreign record fails; a write cut short by a crash at the
 * very end is dropped and reported as an incomplete log.
 */
export async function decryptLog (vault: VaultService, text: string): Promise<DecryptedLog> {
    const lines = text.split(/\r?\n/).filter(l => l.length)
    const header = GhostVault.parseRecordHeader(lines[0] ?? '')
    if (header.kind !== LOG_KIND) {
        throw new Error('This is not a GHOSTSHELL session log')
    }
    const reader = await vault.readRecording(header)
    const records: Buffer[] = []
    try {
        if (header.framing && header.framing !== 'timed-v1') { throw new Error('Unsupported recording frame format') }
        const frames: DecryptedLog['frames'] = header.framing === 'timed-v1' ? [] : null
        let complete = false
        for (let i = 1; i < lines.length; i++) {
            // eslint-disable-next-line @typescript-eslint/init-declarations
            let record: Buffer
            try {
                record = reader.open(i - 1, lines[i])
            } catch (e) {
                if (i === lines.length - 1) {
                    break
                }
                throw e
            }
            if (frames) {
                if (record.length === 1 && record[0] === 1) {
                    if (i !== lines.length - 1) { throw new Error('Unexpected data after the recording closed') }
                    complete = true
                    break
                }
                if (record.length < 9 || record[0] !== 0) { throw new Error('Invalid recording frame') }
                const elapsed = record.readDoubleBE(1)
                if (!Number.isFinite(elapsed) || elapsed < (frames[frames.length - 1]?.elapsed ?? 0)) { throw new Error('Invalid recording timestamp') }
                record = record.subarray(9)
                frames.push({ elapsed, bytes: record.length })
            } else if (i === lines.length - 1 && record.toString('utf-8') === 'GHOSTVAULT-END') {
                complete = true
                break
            }
            records.push(record)
        }
        const data = Buffer.concat(records)
        return { data, format: header.format ?? 'plain', complete, created: header.created, frames }
    } finally {
        for (const record of records) { record.fill(0) }
        reader.dispose()
    }
}
