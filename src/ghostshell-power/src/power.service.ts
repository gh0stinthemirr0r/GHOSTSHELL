import { SessionAccessLedger } from './sessionReview'
import { HistoryService } from 'ghostshell-ghostline'
import { Injectable } from '@angular/core'
import { AppService, BaseTabComponent, ConfigService, NotificationsService, PlatformService, SplitTabComponent, VaultService, connectionResource, requireManagedAccess } from 'ghostshell-core'
import { BaseTerminalTabComponent, findPasteHazard } from 'ghostshell-terminal'
import { assertReviewed, draftScope, freezeTargets, previewInput, writeReviewed } from './reviewTargets'
import { PaneTools } from './paneTools'
import { draftHistory } from './draftHistory'
import { setBottomBar } from './bottomInset'
import { decryptLog } from './logging/logSealer'

export type BroadcastTarget = 'pane' | 'tab' | 'all'

function terminalsIn (tab: BaseTabComponent | null): BaseTerminalTabComponent<any>[] {
    if (!tab) {
        return []
    }
    if (tab instanceof SplitTabComponent) {
        return tab.getAllTabs().filter((t): t is BaseTerminalTabComponent<any> => t instanceof BaseTerminalTabComponent)
    }
    return tab instanceof BaseTerminalTabComponent ? [tab] : []
}

/**
 * Registry of per-terminal session tools and the Command Window (F-502): one input
 * line that sends to the focused pane, every pane of the tab, or every terminal.
 */
@Injectable({ providedIn: 'root' })
export class PowerService {
    readonly accessLedger = new SessionAccessLedger()
    readonly panes = new Map<BaseTerminalTabComponent<any>, PaneTools>()
    private bar: HTMLElement | null = null
    private input: HTMLInputElement | null = null
    private targetSelect: HTMLSelectElement | null = null
    private countLabel: HTMLElement | null = null
    private query = ''
    private draftContext = ''
    private draftSession: unknown = null
    private draftTimer: any
    private historyIndex = -1
    private submitting = false
    private dismissHistory: (() => void)|null = null

    constructor (
        private history: HistoryService,
        private app: AppService,
        private config: ConfigService,
        private platform: PlatformService,
        private vault: VaultService,
        private notifications: NotificationsService,
    ) {
        vault.locked$.subscribe(() => this.accessLedger.clearLinks())
        history.reset$.subscribe(() => this.resetDraft())
        app.activeTabChange$.subscribe(() => this.updateCount())
    }

    /** The focused terminal pane, if any */
    get activeTerminal (): BaseTerminalTabComponent<any> | null {
        const tab = this.app.activeTab
        if (tab instanceof SplitTabComponent) {
            const focused = tab.getFocusedTab()
            return focused instanceof BaseTerminalTabComponent ? focused : terminalsIn(tab)[0] ?? null
        }
        return tab instanceof BaseTerminalTabComponent ? tab : null
    }

    get activeTools (): PaneTools | null {
        const terminal = this.activeTerminal
        return terminal ? this.panes.get(terminal) ?? null : null
    }

    paneState (terminal: BaseTerminalTabComponent<any>) {
        const selected = this.targetSelect?.value
        const targets = selected === 'tab' || selected === 'all' ? this.targets(selected) : []
        return {
            targets: targets.includes(terminal) ? targets.length : 0,
            recall: this.history.lastError ? 'Recall unavailable' : this.history.paused ?
                (this.config.store.ghostline?.history?.privateMode ? 'Private' : 'Recall paused') :
                this.history.isEncrypted ? 'Encrypted recall' : 'Memory recall',
        }
    }

    targets (target: BroadcastTarget): BaseTerminalTabComponent<any>[] {
        switch (target) {
            case 'pane': {
                const t = this.activeTerminal
                return t ? [t] : []
            }
            case 'tab':
                return terminalsIn(this.app.activeTab)
            case 'all':
                return this.app.tabs.flatMap(t => terminalsIn(t))
        }
    }

    async reviewTargets (targets: BaseTerminalTabComponent<any>[], text: string, scope: string, always = false) {
        const frozen = freezeTargets(targets)
        if (!frozen.length) { throw new Error('No terminal to send to') }
        for (const t of frozen) { requireManagedAccess('change', connectionResource(t.terminal.profile || {})) }
        const hazard = findPasteHazard(text)
        if (always || frozen.length > 1 || hazard) {
            const result = await this.platform.showMessageBox({
                type: 'warning',
                message: `Review ${scope} · ${frozen.length} terminal(s)`,
                detail: [frozen.map(t => t.name).join('\n'), hazard, previewInput(text)].filter(Boolean).join('\n\n'),
                buttons: ['Send to these terminals', 'Cancel'],
                defaultId: 1, cancelId: 1,
            })
            if (result.response !== 0) { return [] }
        }
        return frozen
    }

    async send (text: string, target: BroadcastTarget, run = true, alwaysReview = false): Promise<number> {
        const epoch = this.vault.lockEpoch
        const terminals = await this.reviewTargets(this.targets(target), text, target, alwaysReview)
        const current = this.targets(target)
        if (!terminals.length) { return 0 }
        if (epoch !== this.vault.lockEpoch || current.length !== terminals.length || terminals.some((t, i) => t.terminal !== current[i])) {
            throw new Error('Targets or vault state changed. Review again.')
        }
        for (const t of terminals) {
            assertReviewed(t)
            requireManagedAccess('change', connectionResource(t.terminal.profile || {}))
        }
        const outcomes: string[] = []
        for (const t of terminals) {
            try {
                requireManagedAccess('change', connectionResource(t.terminal.profile || {}))
                writeReviewed(t, run ? text + '\r' : text)
                outcomes.push(t.name + ' · submitted, device result unconfirmed')
            } catch (error) {
                outcomes.push(t.name + ' · failed: ' + String(error))
                outcomes.push(...terminals.slice(outcomes.length).map(x => x.name + ' · skipped'))
                throw new Error(outcomes.join('\n'))
            }
        }
        if (terminals.length > 1) { this.notifications.info('Broadcast results', outcomes.join('\n')) }
        return terminals.length
    }

    // ------------------------------------------------------------ command window

    get commandWindowOpen (): boolean {
        return !!this.bar
    }

    toggleCommandWindow (): void {
        if (this.bar) {
            this.closeCommandWindow()
        } else {
            this.openCommandWindow()
        }
    }

    openCommandWindow (): void {
        if (this.bar) {
            this.input?.focus()
            return
        }
        const bar = document.createElement('div')
        bar.className = 'gs-command-window'
        bar.innerHTML = `
            <span class="gs-cw-title">DRAFT</span>
            <select class="gs-cw-target" title="Where the command goes">
                <option value="pane">This pane</option>
                <option value="tab">All panes in tab</option>
                <option value="all">All terminals</option>
            </select>
            <span class="gs-cw-count"></span>
            <input class="gs-cw-input" spellcheck="false" placeholder="Up / Down recall · Ctrl+R search · Enter reviews targets">
            <button class="gs-cw-history" aria-expanded="false" title="Search history for this target (Ctrl+Shift+R)">History</button>
            <button class="gs-cw-send" title="Review command and targets (Enter)">REVIEW</button>
            <button class="gs-cw-close" title="Close (Ctrl+Shift+M)">✕</button>`
        document.body.appendChild(bar)
        document.body.classList.add('gs-command-window-open')
        setBottomBar('command-window', 44)
        this.bar = bar
        this.input = bar.querySelector('.gs-cw-input')
        this.targetSelect = bar.querySelector('.gs-cw-target')
        this.countLabel = bar.querySelector('.gs-cw-count')
        this.targetSelect!.value = 'pane'
        this.draftTimer = setInterval(() => this.updateCount(), 300)
        this.input!.addEventListener('input', () => { this.historyIndex = -1 })
        this.targetSelect!.addEventListener('change', () => {
            this.hideHistory()
            this.query = ''
            if (this.input) { this.input.value = '' }
            this.historyIndex = -1
            this.updateCount()
        })
        this.input!.addEventListener('keydown', e => this.onKey(e))
        bar.querySelector('.gs-cw-history')!.addEventListener('click', () => this.toggleHistory())
        bar.querySelector('.gs-cw-send')!.addEventListener('click', () => this.submit())
        bar.querySelector('.gs-cw-close')!.addEventListener('click', () => this.closeCommandWindow())
        this.updateCount()
        setTimeout(() => {
            window.dispatchEvent(new Event('resize'))
            this.input?.focus()
        })
    }

    closeCommandWindow (): void {
        clearInterval(this.draftTimer)
        this.resetDraft()
        this.bar?.remove()
        this.targetSelect = null
        this.countLabel = null
        this.bar = null
        this.input = null
        document.body.classList.remove('gs-command-window-open')
        setBottomBar('command-window', 0)
        setTimeout(() => {
            window.dispatchEvent(new Event('resize'))
            this.activeTerminal?.frontend?.focus()
        })
    }

    private canBrowse (): boolean {
        const terminal = this.activeTerminal
        const ssh = (terminal as any)?.sshSession
        const account = ssh ? ssh.authUsername : terminal?.profile?.options?.user
        return this.targetSelect?.value === 'pane' && !!terminal?.session?.open && !!terminal.profile?.id &&
            (terminal.profile.type !== 'ssh' || (typeof account === 'string' && !!account.trim() && !account.startsWith('$'))) &&
            !this.history.paused && !this.history.lastError
    }

    private hideHistory (): void {
        this.dismissHistory?.()
        this.dismissHistory = null
        this.bar?.querySelector('.gs-cw-history')?.setAttribute('aria-expanded', 'false')
    }

    private toggleHistory (): void {
        this.updateCount()
        if (this.dismissHistory) { this.hideHistory(); this.input?.focus(); return }
        if (!this.bar || !this.canBrowse()) { return }
        const terminal = this.activeTerminal!
        const scope = this.draftContext
        const session = terminal.session
        const profile = terminal.profile
        const inventory = profile?.inventory
        const account = (terminal as any).sshSession?.authUsername || profile?.options?.user
        const label = [profile?.name || profile?.options?.host || profile?.id, inventory?.platform || profile?.type,
            account, inventory?.tenant, inventory?.vrf].filter(Boolean).join(' · ')
        const current = () => this.canBrowse() && terminal === this.activeTerminal &&
            terminal.session === session && scope === this.draftContext && scope === draftScope(terminal)
        this.bar.querySelector('.gs-cw-history')!.setAttribute('aria-expanded', 'true')
        this.dismissHistory = draftHistory(this.bar, this.history, scope, label, current, command => {
            if (command !== null && current() && this.input) {
                this.historyIndex = -1
                this.query = ''
                this.input.value = command
            }
            this.hideHistory()
            this.updateCount()
            this.input?.focus()
        })
    }

    private resetDraft (): void {
        this.hideHistory()
        this.historyIndex = -1
        this.query = ''
        if (this.input) { this.input.value = '' }
        if (this.targetSelect) { this.targetSelect.value = 'pane' }
    }

    private updateCount (): void {
        const active = this.activeTerminal
        const context = active ? draftScope(active) : ''
        const session = active?.session?.open ? active.session : null
        if (context !== this.draftContext || session !== this.draftSession) {
            this.resetDraft()
            this.draftContext = context
            this.draftSession = session
        }
        if (this.countLabel && this.targetSelect) {
            const button = this.bar?.querySelector<HTMLButtonElement>('.gs-cw-history')
            const allowed = this.canBrowse()
            if (button) { button.disabled = !allowed }
            if (!allowed) { this.hideHistory() }
            const n = this.targets(this.targetSelect.value as BroadcastTarget).length
            this.countLabel.textContent = `${n} terminal${n === 1 ? '' : 's'}`
        }
    }

    /** App hotkeys are suppressed while an <input> has focus, so match our own toggle here */
    private isToggleHotkey (e: KeyboardEvent): boolean {
        if (['Control', 'Shift', 'Alt', 'Meta'].includes(e.key)) {
            return false
        }
        const pressed = [e.ctrlKey && 'Ctrl', e.altKey && 'Alt', e.shiftKey && 'Shift', e.key.length === 1 ? e.key.toUpperCase() : e.key]
            .filter(Boolean).join('-').toLowerCase()
        const bindings: (string | string[])[] = this.config.store.hotkeys?.['ghostshell-command-window'] ?? []
        return bindings.some(b => typeof b === 'string' && b.toLowerCase() === pressed)
    }

    private onKey (e: KeyboardEvent): void {
        // keep keystrokes away from document-level handlers (Home/End are terminal hotkeys)
        e.stopPropagation()
        this.updateCount()
        if (this.isToggleHotkey(e)) {
            e.preventDefault()
            this.closeCommandWindow()
            return
        }
        if (e.ctrlKey && e.shiftKey && e.key.toLowerCase() === 'r') {
            e.preventDefault()
            this.toggleHistory()
        } else if (e.key === 'Enter') {
            e.preventDefault()
            this.submit()
        } else if (e.key === 'Escape') {
            e.preventDefault()
            this.activeTerminal?.frontend?.focus()
        } else if (this.canBrowse()) {
            const scope = this.draftContext
            const input = this.input!
            if (e.shiftKey && e.key === 'Delete') {
                e.preventDefault()
                this.history.remove(input.value, scope)
                return
            }
            if (e.ctrlKey && e.key.toLowerCase() === 'p') {
                e.preventDefault()
                if (e.shiftKey) {
                    const choices = this.history.store.entries.filter(row => row.scope === scope && row.pinned).reverse()
                    if (!choices.length) { this.notifications.notice('No pinned commands for this target'); return }
                    const next = choices.findIndex(row => row.command === input.value) + 1
                    input.value = choices[next % choices.length].command
                    this.historyIndex = -1
                } else {
                    const saved = this.history.togglePin(input.value, scope)
                    this.notifications.notice(saved === null ? 'Recall a saved command first' : saved ? 'Pinned for this target' : 'Removed pin')
                }
                return
            }
            if (e.altKey && e.key === '.') {
                e.preventDefault()
                input.setRangeText(this.history.store.lastArgument(0, scope) ?? '', input.selectionStart!, input.selectionEnd!, 'end')
                return
            }
            const search = e.ctrlKey && e.key.toLowerCase() === 'r'
            if (search || e.key === 'ArrowUp' || e.key === 'ArrowDown') {
                e.preventDefault()
                if (this.historyIndex < 0) { this.query = input.value }
                const matches = search ? this.history.store.search(this.query, { scope }).map(r => r.entry.command) :
                    this.history.store.prefixMatches(this.query, scope)
                this.historyIndex = e.key === 'ArrowDown' ? Math.max(this.historyIndex - 1, -1) : Math.min(this.historyIndex + 1, matches.length - 1)
                input.value = matches[this.historyIndex] ?? this.query
            }
        }
    }

    private async submit (): Promise<void> {
        if (this.submitting) { return }
        if (this.dismissHistory) { this.hideHistory(); this.input?.focus(); return }
        this.updateCount()
        const scope = this.draftContext
        const text = this.input?.value ?? ''
        if (!text.trim()) { return }
        const target = (this.targetSelect?.value ?? 'pane') as BroadcastTarget
        this.submitting = true
        let n: number
        try {
            n = await this.send(text, target, true, true)
        } catch (error) {
            this.notifications.error('Broadcast stopped', String(error))
            return
        } finally {
            this.submitting = false
        }
        if (!n) { return }
        this.updateCount()
        if (target === 'pane' && n === 1 && scope === this.draftContext && this.canBrowse() && this.activeTerminal?.profile?.id) {
            this.history.record({ scope, command: text, profile: this.activeTerminal.profile.id, time: Date.now() })
        }
        this.resetDraft()
        if (this.input) {
            this.input.value = ''
        }
        this.updateCount()
        if (this.countLabel) {
            this.countLabel.textContent = `submitted to ${n} · results unconfirmed`
        }
    }

    // ----------------------------------------------------------------- export

    async exportBuffer (terminal: BaseTerminalTabComponent<any> | null = this.activeTerminal): Promise<void> {
        const tools = terminal ? this.panes.get(terminal) : null
        if (!tools) {
            return
        }
        requireManagedAccess('export', connectionResource(terminal!.profile || {}))
        const data = Buffer.from(tools.bufferText(), 'utf-8')
        const name = `${(terminal!.title || 'terminal').replace(/[<>:"/\\|?*]/g, '_')}.txt`
        const download = await this.platform.startDownload(name, 0o644, data.length)
        if (download) {
            await download.write(data)
            download.close()
        }
    }

    /** Decrypt an encrypted session log (.gslog) and save it as plain text where the user chooses */
    async decryptLogFile (): Promise<void> {
        requireManagedAccess('export', 'recording-review')
        const transfers = await this.platform.startUpload({ multiple: false })
        if (!transfers.length) {
            return
        }
        const source = transfers[0]
        try {
            const text = Buffer.from(await source.readAll()).toString('utf-8')
            const log = await decryptLog(this.vault, text)
            if (log.format.startsWith('ghostshell-incident')) {
                log.data.fill(0)
                throw new Error('Open encrypted cases in Network operations → Evidence')
            }
            if (log.format === 'evidence' && !log.complete) { throw new Error('Evidence file has no valid final record') }
            const name = source.getName().replace(/\.gslog$/i, '') + (log.format === 'evidence' ? '' : log.format === 'raw' ? '.raw.log' : '.log')
            const download = await this.platform.startDownload(name, 0o600, log.data.length)
            if (!download) {
                return
            }
            await download.write(log.data)
            download.close()
            this.notifications.notice(log.complete
                ? `Decrypted log saved as ${name}`
                : `Decrypted log saved as ${name}. The log was not closed properly (GHOSTSHELL quit while logging); everything up to the last sealed record is included.`)
        } catch (e) {
            this.notifications.error('Could not decrypt the log', e?.message ?? String(e))
        }
    }
}
