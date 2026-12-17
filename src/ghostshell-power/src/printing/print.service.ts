import * as fs from 'fs'
import * as os from 'os'
import * as path from 'path'
import { Injectable } from '@angular/core'
import { ConfigService, NotificationsService } from 'ghostshell-core'
import { BaseTerminalTabComponent, SessionMiddleware } from 'ghostshell-terminal'
import { PassThroughParser, jobText, printPageHtml } from './passThrough'

/** Takes pass-through print jobs out of the session output (F-515) */
export class PrintMiddleware extends SessionMiddleware {
    readonly parser = new PassThroughParser()

    constructor (private onJob: (job: Buffer) => void) {
        super()
    }

    feedFromSession (data: Buffer): void {
        const r = this.parser.feed(data)
        if (r.screen.length) {
            super.feedFromSession(r.screen)
        }
        r.jobs.forEach(job => this.onJob(job))
    }

    close (): void {
        this.parser.flush().forEach(job => this.onJob(job))
        super.close()
    }
}

/** Printing (F-515): terminal text to the system print dialog, and pass-through jobs to a printer, port or folder */
@Injectable({ providedIn: 'root' })
export class PrintService {
    constructor (
        private config: ConfigService,
        private notifications: NotificationsService,
    ) { }

    get settings (): any {
        return this.config.store.power?.printing ?? {}
    }

    /** Whether pass-through printing applies to a terminal's profile (off by default) */
    passThroughFor (terminal: BaseTerminalTabComponent<any>): boolean {
        const scope = this.settings.passThrough ?? 'off'
        return scope === 'all' || scope !== 'off' && (terminal.profile as any)?.group === scope
    }

    /** Opens the system print dialog for terminal text */
    printText (text: string, title: string): void {
        const frame = document.createElement('iframe')
        frame.style.cssText = 'position: fixed; width: 0; height: 0; border: 0; visibility: hidden'
        document.body.appendChild(frame)
        const terminal = this.config.store.terminal ?? {}
        const doc = frame.contentDocument!
        doc.open()
        doc.write(printPageHtml(text, {
            title,
            fontFamily: terminal.font ?? 'monospace',
            fontSize: Math.max(8, Math.min(14, Number(terminal.fontSize) || 11)),
            blackOnWhite: this.settings.blackOnWhite !== false,
        }))
        doc.close()
        setTimeout(() => {
            frame.contentWindow?.focus()
            frame.contentWindow?.print()
            setTimeout(() => frame.remove(), 1000)
        }, 50)
    }

    /** The text of a terminal's screen, scrollback or selection */
    terminalText (terminal: BaseTerminalTabComponent<any>, what: 'screen' | 'scrollback' | 'selection'): string {
        const xterm = (terminal.frontend as any)?.xterm
        if (!xterm) {
            return ''
        }
        if (what === 'selection') {
            return xterm.getSelection()
        }
        const b = xterm.buffer.active
        const from = what === 'screen' ? b.viewportY : 0
        const to = what === 'screen' ? b.viewportY + xterm.rows : b.length
        const lines: string[] = []
        for (let i = from; i < to; i++) {
            lines.push(b.getLine(i)?.translateToString(true) ?? '')
        }
        while (lines.length && !lines[lines.length - 1].trim()) {
            lines.pop()
        }
        return lines.join('\n')
    }

    print (terminal: BaseTerminalTabComponent<any>, what: 'screen' | 'scrollback' | 'selection'): void {
        const text = this.terminalText(terminal, what)
        if (!text.trim()) {
            this.notifications.notice(what === 'selection' ? 'Nothing is selected' : 'Nothing to print')
            return
        }
        this.printText(text, `${terminal.title} (${what})`)
    }

    get jobFolder (): string {
        return this.settings.folder || path.join(os.homedir(), 'Documents', 'GHOSTSHELL', 'print-jobs')
    }

    /** Where a pass-through job goes: the print dialog, a raw port or share, or a folder */
    async routeJob (job: Buffer, source: string): Promise<void> {
        const destination = this.settings.destination ?? 'printer'
        try {
            if (destination === 'port' && this.settings.port) {
                await fs.promises.writeFile(this.settings.port, job)
                this.notifications.info(`Sent a ${job.length}-byte print job from ${source} to ${this.settings.port}`)
            } else if (destination === 'folder') {
                await fs.promises.mkdir(this.jobFolder, { recursive: true })
                const stamp = new Date().toISOString().replace(/[:.]/g, '-')
                const file = path.join(this.jobFolder, `${stamp}.prn`)
                await fs.promises.writeFile(file, job, { mode: 0o600 })
                this.notifications.info(`Saved a print job from ${source}`, file)
            } else {
                this.printText(jobText(job), `Print job from ${source}`)
            }
        } catch (e) {
            this.notifications.error(`Could not print the job from ${source}`, String(e?.message ?? e))
        }
    }
}
