import * as fs from 'fs'
import * as os from 'os'
import * as path from 'path'
import { Subscription } from 'rxjs'
import { expandFileName, PlainLogFormatter } from './logFormat'

export interface LoggingSettings {
    autoStart: boolean
    directory: string
    fileName: string
    format: 'plain' | 'raw'
    timestamps: boolean
}

/**
 * Seals log data into GhostVault records (ghostshell-core ghostvault/records): one
 * AES-256-GCM record per flush, each bound to the file header and its position.
 */
export interface LogSealer {
    headerLine: string
    seal: (index: number, data: Buffer) => string
    end: (index: number) => string
    /** wipe the file key */
    dispose: () => void
}

export function defaultLogDirectory (): string {
    return path.join(os.homedir(), 'Documents', 'GHOSTSHELL', 'Logs')
}

/** `name.gslog` for an encrypted log; a free name when the file exists already */
export function encryptedLogPath (file: string, exists: (p: string) => boolean = fs.existsSync): string {
    const base = file.replace(/\.(log|txt|gslog)$/i, '')
    let candidate = `${base}.gslog`
    for (let n = 1; exists(candidate); n++) {
        candidate = `${base}_${n}.gslog`
    }
    return candidate
}

const FLUSH_MS = 1000
const FLUSH_BYTES = 64 * 1024

/**
 * Writes one terminal's output to a log file (F-506). Plain logs strip control
 * sequences and can timestamp lines; raw logs keep the exact byte stream. With a sealer
 * (security.encryptLogs), the log is a GhostVault record file (.gslog) instead: output
 * is buffered for up to a second, sealed, and a sealed end marker closes the file, so a
 * truncated or modified log is detected when it is decrypted.
 */
export class SessionLogger {
    generation = 0
    file: string | null = null
    bytes = 0
    private stream: fs.WriteStream | null = null
    private sub: Subscription | null = null
    private formatter: PlainLogFormatter | null = null
    private sealer: LogSealer | null = null
    private records = 0
    private buffered: Buffer[] = []
    private bufferedBytes = 0
    private flushTimer: ReturnType<typeof setTimeout> | null = null

    get active (): boolean {
        return !!this.stream
    }

    get encrypted (): boolean {
        return !!this.sealer
    }

    // eslint-disable-next-line @typescript-eslint/explicit-module-boundary-types
    start (session: any, settings: LoggingSettings, meta: { profile: string, host?: string }, sealer?: LogSealer): string {
        this.stop()
        this.generation++
        const dir = settings.directory.trim() || defaultLogDirectory()
        fs.mkdirSync(dir, { recursive: true })
        let file = path.join(dir, expandFileName(settings.fileName || '%profile%_%date%_%time%.log', { profile: meta.profile, host: meta.host }))
        if (sealer) {
            file = encryptedLogPath(file)
            this.stream = fs.createWriteStream(file, { flags: 'wx', mode: 0o600 })
            this.sealer = sealer
            this.records = 0
            this.stream.write(sealer.headerLine + '\n')
        } else {
            this.stream = fs.createWriteStream(file, { flags: 'a', mode: 0o600 })
        }
        this.stream.on('error', e => {
            console.warn('GHOSTSHELL session log:', e)
            this.stop()
        })
        this.file = file
        this.bytes = 0
        this.formatter = settings.format === 'raw' ? null : new PlainLogFormatter(settings.timestamps)
        if (settings.format !== 'raw') {
            this.write(`# GHOSTSHELL session log · ${meta.profile}${meta.host ? ` · ${meta.host}` : ''} · started ${new Date().toISOString()}\n`)
        }
        this.bind(session)
        return file
    }

    /** Follow a new session of the same tab (reconnect / restart) */
    // eslint-disable-next-line @typescript-eslint/explicit-module-boundary-types
    bind (session: any): void {
        this.sub?.unsubscribe()
        this.sub = null
        if (!session || !this.stream) {
            return
        }
        if (this.formatter) {
            this.sub = session.output$.subscribe((data: string) => this.write(this.formatter!.format(data)))
        } else {
            this.sub = session.binaryOutput$.subscribe((data: Buffer) => this.write(data))
        }
    }

    private write (data: string | Buffer): void {
        if (!this.stream || !data.length) {
            return
        }
        const bytes = typeof data === 'string' ? Buffer.from(data, 'utf-8') : data
        this.bytes += bytes.length
        if (!this.sealer) {
            this.stream.write(bytes)
            return
        }
        this.buffered.push(Buffer.from(bytes))
        this.bufferedBytes += bytes.length
        if (this.bufferedBytes >= FLUSH_BYTES) {
            this.flush()
        } else {
            this.flushTimer ??= setTimeout(() => this.flush(), FLUSH_MS)
        }
    }

    /** Seal what is buffered as one record */
    flush (): void {
        if (this.flushTimer) {
            clearTimeout(this.flushTimer)
            this.flushTimer = null
        }
        if (!this.stream || !this.sealer || !this.bufferedBytes) {
            return
        }
        const data = Buffer.concat(this.buffered)
        this.buffered = []
        this.bufferedBytes = 0
        this.stream.write(this.sealer.seal(this.records++, data) + '\n')
        data.fill(0)
    }

    stop (): void {
        this.sub?.unsubscribe()
        this.sub = null
        if (this.stream) {
            if (this.formatter) {
                this.write(`\n# log closed ${new Date().toISOString()}\n`)
            }
            if (this.sealer) {
                this.flush()
                this.stream.write(this.sealer.end(this.records++) + '\n')
            }
            this.stream.end()
        }
        this.sealer?.dispose()
        this.sealer = null
        this.stream = null
        this.formatter = null
    }
}
