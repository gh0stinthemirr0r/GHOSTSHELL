import { paneStatus } from './paneStatus'
import { requireManagedAccess, connectionResource } from 'ghostshell-core'
import { Subscription } from 'rxjs'
import { ConfigService, NotificationsService, VaultService } from 'ghostshell-core'
import { BaseTerminalTabComponent } from 'ghostshell-terminal'
import { KeywordHighlighter } from './highlight/highlighter'
import { packRules } from './highlight/packs'
import { MarkMode } from './selection/markMode'
import { PromptMarks } from './marks/promptMarks'
import { LogSealer, SessionLogger } from './logging/sessionLogger'
import { createLogSealer } from './logging/logSealer'

const REMOTE_TYPES = new Set(['ssh', 'telnet', 'serial'])

/** Decode `\xNN`, `\r`, `\n`, `\t` escapes in user-entered sequences */
export function decodeSequence (text: string): string {
    return text.replace(/\\x([0-9a-f]{2})|\\([rnt0\\])/gi, (_, hex: string, ch: string) => {
        if (hex) {
            return String.fromCharCode(parseInt(hex, 16))
        }
        return { r: '\r', n: '\n', t: '\t', '0': '\0', '\\': '\\' }[ch]!
    })
}

/**
 * Session tools for one terminal: keyword highlighting (F-504), prompt marks (F-701),
 * session logging (F-506) and anti-idle (F-507).
 */
export class PaneTools {
    highlighter: KeywordHighlighter | null = null
    marks: PromptMarks | null = null
    markMode: MarkMode | null = null
    readonly logger = new SessionLogger()
    private subs: Subscription[] = []
    private lastActivity = Date.now()
    private idleTimer: any = null
    private statusTimer: any
    private strip: HTMLElement | null = null
    private recChip: HTMLElement | null = null

    constructor (
        public readonly terminal: BaseTerminalTabComponent<any>,
        private config: ConfigService,
        private notifications: NotificationsService,
        private vault: VaultService,
        private copyText: (text: string) => void = () => null,
        private paneState = () => ({ targets: 0, recall: '' }),
    ) { }

    private get settings (): any {
        return this.config.store.power ?? {}
    }

    attach (): void {
        const xterm = (this.terminal.frontend as any)?.xterm
        if (!xterm) {
            return
        }
        this.highlighter = new KeywordHighlighter(
            xterm,
            () => document.hasFocus() && this.terminal.hasFocus,
            (rule, line) => this.notifications.info(`${rule.name} in ${this.terminal.title}`, line.slice(0, 200)),
        )
        this.marks = new PromptMarks(xterm, () => this.settings.marks?.gutter !== false)
        this.markMode = new MarkMode(xterm, this.terminal.element.nativeElement, this.copyText, () => this.config.store.terminal?.wordSeparator ?? ' ')
        this.applySettings()
        this.statusTimer = setInterval(() => this.renderStatus(), 750)
        this.subs.push(this.config.changed$.subscribe(() => this.applySettings()))
        this.subs.push(this.vault.locked$.subscribe(() => {
            if (this.logging) { this.stopLogging() }
        }))
        this.subs.push(this.vault.identityChanged$.subscribe(() => {
            if (this.logger.encrypted) {
                this.stopLogging()
                this.notifications.notice('Encrypted recording closed after the vault identity changed')
            }
        }))
        this.subs.push(this.terminal.sessionChanged$.subscribe(session => {
            this.logger.bind(session)
            this.bindActivity()
        }))
        this.bindActivity()
        if (this.settings.logging?.autoStart) {
            setTimeout(() => this.startLogging(false), 0)
        }
        this.idleTimer = setInterval(() => this.antiIdleTick(), 5000)
    }

    private renderStatus (): void {
        const host = this.terminal.content?.nativeElement as HTMLElement | undefined
        if (!host?.parentElement || this.settings.statusStrip === false) {
            this.strip?.remove()
            this.strip = null
            return
        }
        const profile = this.terminal.profile
        const remote = REMOTE_TYPES.has(profile?.type ?? '')
        const buffer = remote && (this.terminal.frontend as any)?.xterm?.buffer?.active
        const state = paneStatus({
            ...this.paneState(), profile, open: !!this.terminal.session?.open,
            route: (this.terminal as any).routeSecurity,
            recording: this.logging, observing: !!host.querySelector('.gs-observer-indicator'),
            line: buffer ? buffer.getLine(buffer.baseY + buffer.cursorY)?.translateToString(true) ?? '' : '',
            vault: !this.vault.isEnabled() ? 'off' : this.vault.isOpen() ? 'open' : 'locked',
        })
        if (!this.strip) {
            this.strip = document.createElement('div')
            this.strip.className = 'gs-pane-status'
            this.strip.setAttribute('role', 'group')
            this.strip.tabIndex = 0
            this.strip.append(document.createElement('strong'), document.createElement('span'))
            host.after(this.strip)
        }
        if (this.strip.title === state.details) { return }
        this.strip.title = state.details
        this.strip.setAttribute('aria-label', state.details)
        this.strip.classList.toggle('gs-pane-risk', state.risk)
        this.strip.children[0].textContent = state.target
        this.strip.children[1].textContent = state.status
    }

    private rulesKey = ''

    private applySettings (): void {
        this.renderStatus()
        const highlight = this.settings.highlight ?? {}
        const group = (this.terminal.profile as any)?.group
        const key = JSON.stringify([highlight.enabled, highlight.rules, highlight.packs, group])
        if (key !== this.rulesKey) {
            this.rulesKey = key
            // the user's rules first: they win where a pack rule overlaps (F-612)
            this.highlighter?.setRules(highlight.enabled === false ? null : [...highlight.rules ?? [], ...packRules(highlight.packs, group)])
        }
    }

    private bindActivity (): void {
        const session: any = this.terminal.session
        if (session) {
            this.subs.push(session.binaryOutput$.subscribe(() => {
                this.lastActivity = Date.now()
            }))
        }
        const frontend: any = this.terminal.frontend
        if (frontend) {
            this.subs.push(frontend.input$.subscribe(() => {
                this.lastActivity = Date.now()
            }))
        }
    }

    // --------------------------------------------------------------- logging

    get logging (): boolean {
        return this.logger.active
    }

    async startLogging (announce = true): Promise<void> {
        try { requireManagedAccess('record', connectionResource(this.terminal.profile || {})) } catch (error) {
            this.notifications.error('Session logging denied', String(error))
            return
        }
        const profile: any = this.terminal.profile ?? {}
        const format = this.settings.logging?.format ?? 'plain'
        let sealer: LogSealer | null = null
        const epoch = this.vault.lockEpoch
        if (this.config.store.security?.encryptLogs !== false) {
            if (!this.vault.isEnabled()) {
                this.notifications.error('Recording paused', 'Enable GhostVault to start protected recording.')
                return
            }
            try {
                sealer = await createLogSealer(this.vault, format)
            } catch {
                this.notifications.error('Session log not started', 'Encrypted logging needs GhostVault to be unlocked')
                return
            }
        }
        try {
            if (epoch !== this.vault.lockEpoch || (sealer && !this.vault.isOpen())) { sealer?.dispose(); return }
            const file = this.logger.start(this.terminal.session, {
                autoStart: false,
                directory: this.settings.logging?.directory ?? '',
                fileName: this.settings.logging?.fileName ?? '%profile%_%date%_%time%.log',
                format,
                timestamps: this.settings.logging?.timestamps !== false,
            }, { profile: profile.name ?? this.terminal.title, host: profile.options?.host }, sealer ?? undefined)
            this.showRec(true)
            if (announce) {
                this.notifications.notice(sealer ? `Logging to ${file} (encrypted with GhostVault)` : `Logging to ${file}`)
            }
        } catch (e) {
            sealer?.dispose()
            this.notifications.error('Could not start session logging', String(e))
        }
    }

    stopLogging (): void {
        const file = this.logger.file
        this.logger.stop()
        this.showRec(false)
        if (file) {
            this.notifications.notice(`Log saved: ${file}`)
        }
    }

    toggleLogging (): void {
        if (this.logging) {
            this.stopLogging()
        } else {
            this.startLogging()
        }
    }

    private showRec (on: boolean): void {
        const host = this.terminal.content?.nativeElement as HTMLElement | undefined
        if (!host) {
            return
        }
        if (on && !this.recChip) {
            this.recChip = document.createElement('div')
            this.recChip.className = 'gs-rec-chip'
            this.recChip.textContent = 'REC'
            this.recChip.title = 'Session logging is on'
            host.appendChild(this.recChip)
        } else if (!on && this.recChip) {
            this.recChip.remove()
            this.recChip = null
        }
    }

    // -------------------------------------------------------------- anti-idle

    private antiIdleTick (): void {
        const s = this.settings.antiIdle ?? {}
        const profile: any = this.terminal.profile ?? {}
        const session: any = this.terminal.session
        if (!s.enabled || !session?.open || this.terminal.inputBlocked || !REMOTE_TYPES.has(profile.type)) {
            return
        }
        const seconds = Math.max(10, s.seconds ?? 300)
        if (Date.now() - this.lastActivity >= seconds * 1000) {
            this.lastActivity = Date.now()
            const sequence = decodeSequence(s.sequence ?? '')
            if (sequence) {
                session.write(Buffer.from(sequence, 'utf-8'))
            }
        }
    }

    // ----------------------------------------------------------------- export

    bufferText (): string {
        const xterm = (this.terminal.frontend as any)?.xterm
        if (!xterm) {
            return ''
        }
        const buf = xterm.buffer.active
        const lines: string[] = []
        for (let y = 0; y < buf.length; y++) {
            const line = buf.getLine(y)
            if (!line) {
                continue
            }
            const text = line.translateToString(true)
            if (line.isWrapped && lines.length) {
                lines[lines.length - 1] += text
            } else {
                lines.push(text)
            }
        }
        while (lines.length && !lines[lines.length - 1].trim()) {
            lines.pop()
        }
        return lines.join('\r\n') + '\r\n'
    }

    dispose (): void {
        clearInterval(this.statusTimer)
        this.strip?.remove()
        clearInterval(this.idleTimer)
        this.logger.stop()
        this.showRec(false)
        this.highlighter?.dispose()
        this.marks?.dispose()
        this.markMode?.dispose()
        for (const s of this.subs) {
            s.unsubscribe()
        }
    }
}
