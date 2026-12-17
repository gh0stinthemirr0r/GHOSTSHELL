import { createHash } from 'crypto'
import { Subject, Subscription } from 'rxjs'
import { NgbModal } from '@ng-bootstrap/ng-bootstrap'
import {
    AppService, NotificationsService, PlatformService, ProfilesService, PromptModalComponent, SelectorService, SplitTabComponent, VaultService, requireManagedAccess,
} from 'ghostshell-core'
import { BaseTerminalTabComponent } from 'ghostshell-terminal'
import { PowerService } from '../power.service'
import { stripAnsi } from '../logging/logFormat'
import { Permission, ScriptManifest, hasPermission, promptPattern } from './manifest'
import { ScriptFiles } from './scriptFiles'
import { ScriptWorker } from './scriptWorker'
import { saveSealed } from '../operations/evidence'
import { freezeTargets, writeReviewed } from '../reviewTargets'

export interface ScriptRunContext {
    power: PowerService
    profiles: ProfilesService
    app: AppService
    vault: VaultService
    notifications: NotificationsService
    platform: PlatformService
    selector: SelectorService
    ngbModal: NgbModal
}

export interface LogLine {
    time: Date
    level: 'info' | 'warn' | 'error' | 'audit'
    text: string
}

type Pattern = { source: string, flags: string } | { text: string }

interface Handle {
    id: number
    name: string
    terminal: BaseTerminalTabComponent<any>
    session: BaseTerminalTabComponent<any>['session']
    inputEpoch: number
    buffer: string
    cursor: number
    waiters: Set<() => void>
    events: boolean
    subs: Subscription[]
}

const BUFFER_LIMIT = 1024 * 1024
const DEFAULT_TIMEOUT = 30000

function toRegExp (p: Pattern): RegExp {
    if ('text' in p) {
        return new RegExp(p.text.replace(/[.*+?^${}()|[\]\\]/g, '\\$&'))
    }
    return new RegExp(p.source, p.flags.replace(/[gy]/g, ''))
}

function describePattern (p: Pattern): string {
    return 'text' in p ? JSON.stringify(p.text) : `/${p.source}/${p.flags}`
}

/**
 * One run of a script (F-508): a Web Worker with the script, and the GHOSTSHELL side of the
 * `gs` API. Every call is checked against the script's declared permissions and recorded
 * in the run's log (secrets read from GhostVault are redacted).
 */
export class ScriptRun {
    readonly log: LogLine[] = []
    readonly started = new Date()
    state: 'running' | 'done' | 'failed' | 'stopped' = 'running'
    readonly changed$ = new Subject<void>()
    readonly finished: Promise<void>

    private worker: ScriptWorker
    private files: ScriptFiles
    private handles = new Map<number, Handle>()
    private nextHandle = 1
    private secrets: string[] = []
    private digest: string
    private cleanups = new Set<() => void>()
    private finish!: () => void

    constructor (
        public readonly file: string,
        public readonly manifest: ScriptManifest,
        body: string,
        params: Record<string, string>,
        private ctx: ScriptRunContext,
    ) {
        this.digest = createHash('sha256').update(body).digest('hex')
        this.files = new ScriptFiles(manifest.permissions)
        this.finished = new Promise(resolve => {
            this.finish = resolve
        })
        this.worker = new ScriptWorker(hasPermission(manifest.permissions, 'network'), message => this.onMessage(message))
        const lock = ctx.vault.locked$.subscribe(() => this.stop())
        const rotation = ctx.vault.identityChanged$.subscribe(() => this.stop())
        this.cleanups.add(() => { lock.unsubscribe(); rotation.unsubscribe() })
        this.addLog('info', `Started with permissions: ${manifest.permissions.join(', ')}`)
        this.worker.postMessage({ type: 'start', body, permissions: manifest.permissions, params })
    }

    get running (): boolean {
        return this.state === 'running'
    }

    stop (): void {
        if (this.running) {
            this.worker.terminate()
            this.addLog('warn', 'Stopped')
            this.end('stopped')
        }
    }

    private end (state: 'done' | 'failed' | 'stopped'): void {
        if (!this.running) {
            return
        }
        this.secrets.length = 0
        this.files.close()
        this.state = state
        for (const cleanup of this.cleanups) {
            cleanup()
        }
        for (const h of this.handles.values()) {
            for (const s of h.subs) {
                s.unsubscribe()
            }
        }
        this.worker.terminate()
        this.changed$.next()
        this.finish()
    }

    private redact (text: string): string {
        let out = text
        for (const secret of this.secrets) {
            if (secret) {
                out = out.split(secret).join('•••')
            }
        }
        return out
    }

    addLog (level: LogLine['level'], text: string): void {
        this.log.push({ time: new Date(), level, text: this.redact(text).slice(0, 4000) })
        if (this.log.length > 2000) {
            this.log.splice(0, this.log.length - 2000)
        }
        this.changed$.next()
    }

    private async onMessage (m: any): Promise<void> {
        switch (m?.type) {
            case 'log':
                this.addLog(m.level === 'error' ? 'error' : m.level === 'warn' ? 'warn' : 'info', String(m.text))
                break
            case 'done':
                this.addLog('info', m.value !== null ? `Finished: ${m.value}` : 'Finished')
                this.end('done')
                break
            case 'failed':
                this.addLog('error', String(m.message))
                this.end('failed')
                break
            case 'call': {
                const args: any[] = Array.isArray(m.args) ? m.args : []
                try {
                    const sensitive = ['session.send','session.capture','evidence.save','fs.write'].includes(m.method)
                    this.addLog('audit', sensitive ? String(m.method) : `${m.method}(${args.map(a => String(JSON.stringify(a)).slice(0, 160)).join(', ')})`)
                    const value = await this.dispatch(String(m.method), args)
                    if (this.running) {
                        this.worker.postMessage({ type: 'result', id: m.id, value })
                    }
                } catch (e) {
                    if (this.running) {
                        this.worker.postMessage({ type: 'error', id: m.id, message: e?.message ?? String(e) })
                    }
                }
                break
            }
        }
    }

    private require (permission: Permission): void {
        if (!hasPermission(this.manifest.permissions, permission)) {
            throw new Error(`This script has no "${permission}" permission (add it to // @permissions)`)
        }
    }

    private handle (id: number): Handle {
        const h = this.handles.get(id)
        if (!h) {
            throw new Error('Unknown session')
        }
        return h
    }

    private attach (terminal: BaseTerminalTabComponent<any>, name: string): { id: number, name: string } {
        for (const h of this.handles.values()) {
            if (h.terminal === terminal) {
                return { id: h.id, name: h.name }
            }
        }
        const h: Handle = { id: this.nextHandle++, name, terminal, session: terminal.session, inputEpoch: terminal.inputEpoch, buffer: '', cursor: 0, waiters: new Set(), events: false, subs: [] }
        // start from what is on screen, so the current prompt is known; waits only see new output
        const xterm = (terminal.frontend as any)?.xterm
        if (xterm) {
            const b = xterm.buffer.active
            const end = b.baseY + b.cursorY
            const lines: string[] = []
            for (let i = Math.max(0, end - 50); i <= end; i++) {
                lines.push(b.getLine(i)?.translateToString(true) ?? '')
            }
            h.buffer = lines.join('\n')
            h.cursor = h.buffer.length
        }
        let output: Subscription|null = null
        const bind = (session: any) => {
            output?.unsubscribe()
            if (!h.session && session) { h.session = session }
            output = session === h.session ? session?.output$.subscribe((data: string) => this.onOutput(h, data)) ?? null : null
        }
        bind(terminal.session)
        h.subs.push(terminal.sessionChanged$.subscribe(session => bind(session)))
        h.subs.push({ unsubscribe: () => output?.unsubscribe() } as Subscription)
        this.handles.set(h.id, h)
        return { id: h.id, name }
    }

    private onOutput (h: Handle, data: string): void {
        const text = stripAnsi(data)
        h.buffer += text
        if (h.buffer.length > BUFFER_LIMIT) {
            const cut = h.buffer.length - BUFFER_LIMIT
            h.buffer = h.buffer.slice(cut)
            h.cursor = Math.max(0, h.cursor - cut)
        }
        for (const waiter of [...h.waiters]) {
            waiter()
        }
        if (h.events && this.running) {
            this.worker.postMessage({ type: 'event', handle: h.id, text: this.redact(text) })
        }
    }

    private waitFor (h: Handle, patterns: Pattern[], timeoutMs: number): Promise<{ index: number, match: string, before: string }> {
        const regs = patterns.map(toRegExp)
        return new Promise((resolve, reject) => {
            let timer: ReturnType<typeof setTimeout>|null = null
            // check and cancel remove themselves; declared up front for cleanup
            const hooks: { check: () => boolean, cancel: () => void } = { check: () => false, cancel: () => undefined }
            const cleanup = () => {
                if (timer) {
                    clearTimeout(timer)
                }
                h.waiters.delete(hooks.check)
                this.cleanups.delete(hooks.cancel)
            }
            const cancel = () => {
                cleanup()
                reject(new Error('Stopped'))
            }
            hooks.cancel = cancel
            const check = () => {
                const text = h.buffer.slice(h.cursor)
                const found = regs.map((re, index) => ({ index, m: re.exec(text) }))
                    .filter((x): x is { index: number, m: RegExpExecArray } => x.m !== null)
                    .sort((a, b) => a.m.index - b.m.index)
                if (!found.length) {
                    return false
                }
                const { index, m } = found[0]
                const before = text.slice(0, m.index)
                h.cursor += m.index + m[0].length
                cleanup()
                resolve({ index, match: m[0], before })
                return true
            }
            hooks.check = check
            if (check()) {
                return
            }
            h.waiters.add(check)
            this.cleanups.add(cancel)
            timer = setTimeout(() => {
                cleanup()
                reject(new Error(`Timed out after ${timeoutMs} ms waiting for ${patterns.map(describePattern).join(' or ')}`))
            }, timeoutMs)
        })
    }

    private terminals (): BaseTerminalTabComponent<any>[] {
        return this.ctx.app.tabs.flatMap(t => (t instanceof SplitTabComponent ? t.getAllTabs() : [t])
            .filter((x): x is BaseTerminalTabComponent<any> => x instanceof BaseTerminalTabComponent))
    }

    private async findProfiles (query: any): Promise<any[]> {
        const name = String(query?.name ?? '').toLowerCase()
        const host = String(query?.host ?? '').toLowerCase()
        const type = String(query?.type ?? '').toLowerCase()
        const group = String(query?.group ?? '').toLowerCase()
        const words: string[] = Array.isArray(query?.tags) ? query.tags.map((t: any) => String(t).toLowerCase()) : []
        const groups = await this.ctx.profiles.getProfileGroups()
        const groupName = (id?: string) => groups.find(g => g.id === id)?.name?.toLowerCase() ?? ''
        return (await this.ctx.profiles.getProfiles())
            .filter(p => !p.isTemplate)
            .filter(p => !name || p.name.toLowerCase().includes(name))
            .filter(p => !host || String(p.options?.host ?? '').toLowerCase().includes(host))
            .filter(p => !type || p.type === type)
            .filter(p => !group || p.group === query.group || groupName(p.group).includes(group))
            .filter(p => words.every(w => `${p.name} ${groupName(p.group)} ${p.options?.host ?? ''}`.toLowerCase().includes(w)))
            .map(p => ({ id: p.id, name: p.name, type: p.type, host: p.options?.host ?? null, user: p.options?.user ?? null, group: groupName(p.group) || null }))
    }

    // one flat switch over the script API's methods
    // eslint-disable-next-line max-statements
    private async dispatch (method: string, args: any[]): Promise<any> {
        const ctx = this.ctx
        switch (method) {
            // ------------------------------------------------------------ sessions
            case 'sessions.list':
                this.require('sessions')
                return this.terminals().map(t => ({ title: t.title, profile: t.profile?.name ?? null, type: t.profile?.type ?? null, open: !!t.session?.open }))
            case 'sessions.find':
                this.require('sessions')
                return this.findProfiles(args[0])
            case 'sessions.open': {
                this.require('sessions')
                const ref = String(args[0] ?? '')
                const profiles = await ctx.profiles.getProfiles()
                const byName = profiles.filter(p => p.name === ref)
                const profile = profiles.find(p => p.id === ref) || (byName.length === 1 ? byName[0] : null)
                if (!profile) {
                    throw new Error(`Profile "${ref}" is missing or ambiguous. Use its ID.`)
                }
                const tab = await ctx.profiles.openNewTabForProfile(profile) as BaseTerminalTabComponent<any>|null
                if (!(tab instanceof BaseTerminalTabComponent)) {
                    throw new Error(`"${profile.name}" is not a terminal session`)
                }
                const result = this.attach(tab, profile.name)
                const started = Date.now()
                while (!tab.session?.open) {
                    if (Date.now() - started > (args[1]?.timeoutMs ?? DEFAULT_TIMEOUT)) {
                        throw new Error(`"${profile.name}" did not connect`)
                    }
                    await new Promise(resolve => setTimeout(resolve, 200))
                }
                return result
            }
            case 'sessions.attach': {
                this.require('sessions')
                const title = String(args[0] ?? '').toLowerCase()
                const matches = this.terminals().filter(t => t.title.toLowerCase().includes(title) || (t.profile?.name ?? '').toLowerCase().includes(title))
                if (matches.length !== 1) {
                    throw new Error(`Expected one matching session for "${args[0]}"; found ${matches.length}`)
                }
                const terminal = matches[0]
                return this.attach(terminal, terminal.profile?.name ?? terminal.title)
            }
            case 'sessions.active': {
                this.require('sessions')
                const terminal = ctx.power.activeTerminal
                return terminal ? this.attach(terminal, terminal.profile?.name ?? terminal.title) : null
            }
            case 'session.send': {
                this.require('sessions')
                const h = this.handle(args[0])
                await this.sendToHandle(h, String(args[1] ?? ''))
                return null
            }
            case 'session.waitFor': {
                this.require('sessions')
                const r = await this.waitFor(this.handle(args[0]), args[1], args[2]?.timeoutMs ?? DEFAULT_TIMEOUT)
                return { index: r.index, match: r.match }
            }
            case 'session.readUntil': {
                this.require('sessions')
                const r = await this.waitFor(this.handle(args[0]), [args[1]], args[2]?.timeoutMs ?? DEFAULT_TIMEOUT)
                return r.before + r.match
            }
            case 'session.readScreen': {
                this.require('sessions')
                const xterm = (this.handle(args[0]).terminal.frontend as any)?.xterm
                if (!xterm) {
                    return ''
                }
                const buffer = xterm.buffer.active
                const lines: string[] = []
                for (let i = buffer.viewportY; i < buffer.viewportY + xterm.rows; i++) {
                    lines.push(buffer.getLine(i)?.translateToString(true) ?? '')
                }
                return lines.join('\n').replace(/\s+$/, '')
            }
            case 'session.capture': {
                this.require('sessions')
                const h = this.handle(args[0])
                const command = String(args[1] ?? '')
                const options = args[2] ?? {}
                const screen = h.buffer.replace(/\r/g, '').split('\n').filter(l => l.trim())
                const lastLine = screen.pop() ?? ''
                // two-line prompts (╭─ path … / ╰─❯) repeat their first line before the next prompt
                const header = /^\s*[╭┌╔┏]/.test(screen[screen.length - 1] ?? '') || /^\s*[╰└╚┗]/.test(lastLine) ? (screen.pop() ?? '').trim() : ''
                if (!options.prompt && !lastLine.trim()) {
                    throw new Error('No prompt seen yet: pass { prompt: /…/ }')
                }
                const prompt: Pattern = options.prompt ?? promptPattern(lastLine)
                h.cursor = h.buffer.length
                await this.sendToHandle(h, command + '\r')
                const r = await this.waitFor(h, [prompt], options.timeoutMs ?? DEFAULT_TIMEOUT)
                let out = r.before.replace(/\r/g, '')
                const newline = out.indexOf('\n')
                if (newline >= 0 && out.slice(0, newline).includes(command.trim().slice(0, 40))) {
                    out = out.slice(newline + 1)
                }
                // text on the prompt's own line before the match belongs to the next prompt
                const lines = out.replace(/\n[^\n]*$/, '').split('\n')
                while (lines.length && (!lines[lines.length - 1].trim() || header && lines[lines.length - 1].trim() === header)) {
                    lines.pop()
                }
                return lines.join('\n')
            }
            case 'session.subscribe':
                this.require('sessions')
                this.handle(args[0]).events = true
                return null
            case 'session.close': {
                this.require('sessions')
                const h = this.handle(args[0])
                for (const s of h.subs) {
                    s.unsubscribe()
                }
                this.handles.delete(h.id)
                h.terminal.destroy()
                return null
            }
            // ---------------------------------------------------------------- tabs
            case 'tabs.list':
                this.require('tabs')
                return ctx.app.tabs.map((t, index) => ({ index, title: t.customTitle || t.title }))
            case 'tabs.focus': {
                this.require('tabs')
                const tab = ctx.app.tabs[Number(args[0])]
                if (!tab) {
                    throw new Error('No such tab')
                }
                ctx.app.selectTab(tab)
                return null
            }
            // ------------------------------------------------------------------ ui
            case 'ui.prompt': {
                const modal = ctx.ngbModal.open(PromptModalComponent)
                modal.componentInstance.prompt = `${this.manifest.name}: ${args[0]}`
                modal.componentInstance.value = args[1] ?? ''
                modal.componentInstance.password = !!args[2]?.secret
                const result = await modal.result.catch(() => null)
                const value = typeof result?.value === 'string' ? result.value : null
                if (value && args[2]?.secret) {
                    this.secrets.push(value)
                }
                return value
            }
            case 'ui.confirm':
                return (await ctx.platform.showMessageBox({
                    type: 'warning',
                    message: this.manifest.name,
                    detail: String(args[0]),
                    buttons: ['OK', 'Cancel'],
                    defaultId: 0,
                    cancelId: 1,
                })).response === 0
            case 'ui.notify': {
                const level = args[1]?.level
                const text = `${this.manifest.name}: ${args[0]}`
                if (level === 'error' || level === 'warning') {
                    ctx.notifications.error(text)
                } else {
                    ctx.notifications.notice(text)
                }
                return null
            }
            case 'ui.pick': {
                const options: string[] = Array.isArray(args[1]) ? args[1] : []
                return ctx.selector.show<string>(String(args[0]), options.map(o => ({ name: o, result: o }))).catch(() => null)
            }
            // --------------------------------------------------------------- vault
            case 'vault.get': {
                this.require('vault')
                const type = String(args[0])
                const key = args[1]
                const epoch = ctx.vault.lockEpoch
                const generation = ctx.vault.generation
                if (!ctx.vault.isOpen() || !key || Array.isArray(key) || typeof key !== 'object' ||
                    !Object.keys(key).length || !/^[a-zA-Z0-9_.:-]{1,80}$/.test(type) ||
                    Object.values(key).some(v => !['string', 'number', 'boolean'].includes(typeof v)) ||
                    JSON.stringify(key).length > 1024) {
                    throw new Error('Unlock GhostVault and request an exact secret reference.')
                }
                const target = ctx.power.activeTerminal
                const snapshot = target ? freezeTargets([target])[0] : null
                const check = () => {
                    if (!this.running || epoch !== ctx.vault.lockEpoch || generation !== ctx.vault.generation ||
                        target !== ctx.power.activeTerminal || (target && (snapshot?.session !== target.session ||
                        snapshot?.context !== freezeTargets([target])[0].context))) { throw new Error('Approval expired') }
                    requireManagedAccess('export', this.file)
                }
                check()
                const decision = await ctx.platform.showMessageBox({
                    type: 'warning', message: 'Allow this script to read one plaintext secret?',
                    detail: [this.manifest.name, this.manifest.description || 'No purpose specified', 'SHA-256 ' + this.digest,
                        snapshot?.name || 'No active terminal', type, JSON.stringify(key), 'The script can retain or disclose this value.'].join('\n').replace(/[\u202a-\u202e\u2066-\u2069]/g, '?'),
                    buttons: ['Allow once', 'Deny'], defaultId: 1, cancelId: 1,
                })
                if (decision.response !== 0) { throw new Error('Access to GhostVault was denied') }
                check()
                const secret = await ctx.vault.getSecret(type, key)
                check()
                if (secret?.value) {
                    this.secrets.push(secret.value)
                }
                return secret?.value ?? null
            }
            // ------------------------------------------------------------------ fs
            case 'evidence.save': {
                this.require('sessions')
                requireManagedAccess('export', this.file)
                const bytes = Buffer.from(String(args[1]), 'utf8')
                if (bytes.length > 5 * 1024 * 1024) { throw new Error('Evidence exceeds 5 MiB') }
                return saveSealed(ctx.platform, ctx.vault, String(args[0]), bytes)
            }
            case 'fs.read': {
                return this.files.read(String(args[0]))
            }
            case 'fs.write':
            case 'fs.append': {
                await this.files.write(String(args[0]), String(args[1] ?? ''), method === 'fs.append')
                return null
            }
            case 'fs.list': {
                return this.files.list(String(args[0]))
            }
        }
        throw new Error(`Unknown call ${method}`)
    }

    private async sendToHandle (h: Handle, text: string): Promise<void> {
        const [target] = freezeTargets([h.terminal])
        if (h.inputEpoch !== target.inputEpoch) { throw new Error('Reference mode changed. Review the script target again.') }
        if (!h.session?.open || h.session !== target.session) { throw new Error(`${h.name} disconnected or changed session`) }
        const reviewed = await this.ctx.power.reviewTargets([h.terminal], text, `script ${this.manifest.name}`)
        if (!this.running || !reviewed.length) { throw new Error('Script send cancelled') }
        writeReviewed(target, text)
        this.addLog('audit', target.name + ' · submitted, device result unconfirmed')
    }
}
