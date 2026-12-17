import * as os from 'os'
import { Subject, Observable } from 'rxjs'
import { SessionMiddleware } from '../api/middleware'

const OSCPrefix = Buffer.from('\x1b]')
const OSCSuffixes = [Buffer.from('\x07'), Buffer.from('\x1b\\')]

/** Shell-integration command boundary (OSC 133 / FTCS), see F-701 */
export interface CommandMark {
    kind: 'prompt-start' | 'command-start' | 'command-executed' | 'command-finished'
    /** Exit code for `command-finished` when the shell reports it */
    exitCode?: number | null
    /** Command text for `command-executed`, when known (F-409-R03) */
    commandLine?: string
    /** Who reported the mark: the shell's own sequences or an app-side editor (GhostLine Overlay) */
    source?: 'shell' | 'app'
    timestamp: number
}

/** Progress report (OSC 9;4), see F-710 */
export interface ProgressReport {
    /** 0 = remove, 1 = normal, 2 = error, 3 = indeterminate, 4 = paused */
    state: number
    value: number
}

/** Desktop notification requested by a program (OSC 777 / OSC 9), see F-710 */
export interface NotificationRequest {
    title: string
    body: string
}

export class OSCProcessor extends SessionMiddleware {
    get cwdReported$ (): Observable<string> { return this.cwdReported }
    get copyRequested$ (): Observable<string> { return this.copyRequested }
    get commandMark$ (): Observable<CommandMark> { return this.commandMark }
    get progress$ (): Observable<ProgressReport> { return this.progress }
    get notification$ (): Observable<NotificationRequest> { return this.notification }

    private cwdReported = new Subject<string>()
    private buffer: Buffer | null = null
    private copyRequested = new Subject<string>()
    private commandMark = new Subject<CommandMark>()
    private progress = new Subject<ProgressReport>()
    private notification = new Subject<NotificationRequest>()

    /**
     * Report a mark known to the app rather than the shell, e.g. GhostLine Overlay knows the
     * exact command text and when it was submitted (F-409-R04).
     */
    reportCommandMark (mark: Omit<CommandMark, 'timestamp'|'source'> & { timestamp?: number }): void {
        this.commandMark.next({ ...mark, source: 'app', timestamp: mark.timestamp ?? Date.now() })
    }

    /**
     * Returns true when the sequence was consumed. OSC 133 marks are reported and also
     * passed through, so terminal-side consumers (GhostLine, command navigation) see
     * them at their exact buffer position; xterm ignores them otherwise.
     */
    private handleShellIntegration (oscCode: number, oscParams: string[]): boolean {
        if (oscCode === 133 || oscCode === 633) {
            // FTCS: A = prompt start, B = command start, C = executed, D[;exit] = finished
            const kind = {
                A: 'prompt-start',
                B: 'command-start',
                C: 'command-executed',
                D: 'command-finished',
            }[oscParams[0]] as CommandMark['kind'] | undefined
            if (!kind) {
                return oscCode === 633 // swallow other VS Code-style properties
            }
            const code = oscParams.length > 1 ? oscParams[1] : null
            const exitCode = kind === 'command-finished' && code !== null && /^-?\d+$/.test(code)
                ? parseInt(code)
                : null
            this.commandMark.next({ kind, exitCode, source: 'shell', timestamp: Date.now() })
            return false
        }
        if (oscCode === 7) {
            // file://host/path (POSIX shells)
            const uri = oscParams.join(';')
            try {
                const url = new URL(uri)
                if (url.protocol === 'file:') {
                    let p = decodeURIComponent(url.pathname)
                    if (process.platform === 'win32' && /^\/[a-zA-Z]:/.test(p)) {
                        p = p.substring(1)
                    }
                    this.cwdReported.next(p)
                }
            } catch { }
            return true
        }
        if (oscCode === 9) {
            if (oscParams[0] === '9' && oscParams.length > 1) {
                // ConEmu-style cwd report (used by the GhostLine cmd.exe prompt)
                this.cwdReported.next(oscParams.slice(1).join(';').replace(/^"|"$/g, ''))
                return true
            }
            if (oscParams[0] === '4') {
                this.progress.next({ state: parseInt(oscParams[1] ?? '0') || 0, value: parseInt(oscParams[2] ?? '0') || 0 })
                return true
            }
            if (oscParams.length && !/^\d+$/.test(oscParams[0])) {
                this.notification.next({ title: '', body: oscParams.join(';') })
                return true
            }
            return false
        }
        if (oscCode === 777 && oscParams[0] === 'notify') {
            this.notification.next({ title: oscParams[1] ?? '', body: oscParams.slice(2).join(';') })
            return true
        }
        return false
    }

    feedFromSession (data: Buffer): void {
        // Prepend any buffered data from previous chunks
        if (this.buffer) {
            data = Buffer.concat([this.buffer, data])
            this.buffer = null
        }

        let startIndex = 0
        const processedData: Buffer[] = []

        while (startIndex < data.length) {
            const prefixIndex = data.indexOf(OSCPrefix, startIndex)

            if (prefixIndex === -1) {
                // No more OSC sequences, pass remaining data
                if (startIndex < data.length) {
                    processedData.push(data.subarray(startIndex))
                }
                break
            }

            // Pass data before this OSC sequence
            if (prefixIndex > startIndex) {
                processedData.push(data.subarray(startIndex, prefixIndex))
            }

            // Look for suffix after the prefix
            const suffixSearchStart = prefixIndex + OSCPrefix.length
            let foundSuffix: [Buffer, number] | null = null

            for (const suffix of OSCSuffixes) {
                const suffixIndex = data.indexOf(suffix, suffixSearchStart)
                if (suffixIndex !== -1) {
                    if (!foundSuffix || suffixIndex < foundSuffix[1]) {
                        foundSuffix = [suffix, suffixIndex]
                    }
                }
            }

            if (!foundSuffix) {
                // No suffix found - buffer the rest and wait for next chunk
                this.buffer = data.subarray(prefixIndex)
                break
            }

            // Extract OSC string (between prefix and suffix)
            const oscString = data.subarray(suffixSearchStart, foundSuffix[1]).toString()
            const [oscCodeString, ...oscParams] = oscString.split(';')
            const oscCode = parseInt(oscCodeString)

            if (oscCode === 1337) {
                const paramString = oscParams.join(';')
                if (paramString.startsWith('CurrentDir=')) {
                    let reportedCWD = paramString.split('=', 2)[1]
                    if (reportedCWD.startsWith('~')) {
                        reportedCWD = os.homedir() + reportedCWD.substring(1)
                    }
                    this.cwdReported.next(reportedCWD)
                } else {
                    console.debug('Unsupported OSC 1337 parameter:', paramString)
                }
            } else if (oscCode === 52) {
                if (oscParams[0] === 'c' || oscParams[0] === '') {
                    const content = Buffer.from(oscParams[1], 'base64')
                    this.copyRequested.next(content.toString())
                }
            } else if (this.handleShellIntegration(oscCode, oscParams)) {
                // consumed: shell integration / progress / notification sequence
            } else {
                processedData.push(data.subarray(prefixIndex, foundSuffix[1] + foundSuffix[0].length))
            }

            // Move past this OSC sequence
            startIndex = foundSuffix[1] + foundSuffix[0].length
        }

        // Pass through all processed data
        if (processedData.length > 0) {
            super.feedFromSession(Buffer.concat(processedData))
        }
    }

    close (): void {
        this.cwdReported.complete()
        this.copyRequested.complete()
        this.commandMark.complete()
        this.progress.complete()
        this.notification.complete()
        super.close()
    }
}
