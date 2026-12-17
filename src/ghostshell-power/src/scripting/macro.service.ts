import * as fs from 'fs'
import * as path from 'path'
import { Injectable } from '@angular/core'
import { NgbModal } from '@ng-bootstrap/ng-bootstrap'
import { Subscription } from 'rxjs'
import { ConfigService, NotificationsService, PlatformService, PromptModalComponent } from 'ghostshell-core'
import { BaseTerminalTabComponent } from 'ghostshell-terminal'
import { PowerService } from '../power.service'
import { ButtonBarService } from '../buttons/buttonBar.service'
import { stripAnsi } from '../logging/logFormat'
import { Macro, MacroStep, RecordedLine, compressSteps, isPasswordPrompt, lastLine, macroToScript } from './macro'
import { ScriptingService } from './scripting.service'

interface Recording {
    terminal: BaseTerminalTabComponent<any>
    steps: MacroStep[]
    lines: RecordedLine[]
    last: number
    output: string
    line: string
    linePrompt: string
    secret: boolean
    subs: Subscription[]
    badge: HTMLElement
}

/**
 * Macro recorder (F-509): records what you type in the focused terminal, with timing, into a
 * macro (replayed keystroke by keystroke) and optionally a script (prompts become waitFor
 * steps). Passwords typed during recording are not stored: playback asks for them.
 */
@Injectable({ providedIn: 'root' })
export class MacroService {
    private recording: Recording|null = null

    constructor (
        private power: PowerService,
        private config: ConfigService,
        private notifications: NotificationsService,
        private platform: PlatformService,
        private ngbModal: NgbModal,
        private scripting: ScriptingService,
        buttons: ButtonBarService,
    ) {
        buttons.registerRunner('macro', name => this.playByName(name))
    }

    get isRecording (): boolean {
        return !!this.recording
    }

    get macros (): Macro[] {
        return this.config.store.power?.macros ?? []
    }

    start (): void {
        const terminal = this.power.activeTerminal
        if (!terminal || this.recording) {
            return
        }
        const badge = document.createElement('div')
        badge.className = 'gs-macro-rec'
        badge.textContent = '● REC MACRO'
        badge.title = 'Recording a macro: run "Macro: stop recording" from the command palette'
        document.body.appendChild(badge)
        const rec: Recording = {
            terminal, steps: [], lines: [], last: Date.now(), output: '', line: '', linePrompt: '', secret: false, subs: [], badge,
        }
        let outputSub: Subscription|null = null
        const bind = (session: any) => {
            outputSub?.unsubscribe()
            outputSub = session?.output$.subscribe((data: string) => {
                rec.output = (rec.output + stripAnsi(data)).slice(-2000)
            }) ?? null
        }
        bind(terminal.session)
        rec.subs.push(terminal.sessionChanged$.subscribe(bind))
        rec.subs.push({ unsubscribe: () => outputSub?.unsubscribe() } as Subscription)
        rec.subs.push(terminal.frontend!.input$.subscribe(data => this.onInput(rec, Buffer.isBuffer(data) ? data.toString('utf-8') : String(data))))
        rec.subs.push(terminal.destroyed$.subscribe(() => this.stop()))
        this.recording = rec
        this.notifications.notice('Recording a macro: type as usual, then run "Macro: stop recording"')
    }

    private onInput (rec: Recording, data: string): void {
        const now = Date.now()
        const delayMs = Math.min(now - rec.last, 5000)
        rec.last = now
        const prompt = lastLine(rec.output)
        if (rec.secret || !rec.line && isPasswordPrompt(prompt)) {
            // keep the keystrokes out of the macro until Enter
            const enter = data.indexOf('\r')
            if (!rec.secret) {
                rec.secret = true
                rec.linePrompt = prompt
            }
            if (enter >= 0) {
                rec.steps.push({ secret: rec.linePrompt.trim() || 'Password', delayMs })
                rec.steps.push({ data: '\r', delayMs: 0 })
                rec.lines.push({ prompt: rec.linePrompt, line: null, secret: true })
                rec.secret = false
                rec.line = ''
                const rest = data.slice(enter + 1)
                if (rest) {
                    this.onInput(rec, rest)
                }
            }
            return
        }
        rec.steps.push({ data, delayMs })
        for (const ch of data) {
            if (ch === '\r') {
                rec.lines.push({ prompt: rec.linePrompt || prompt, line: rec.line, secret: false })
                rec.line = ''
                rec.linePrompt = ''
            } else if (ch === '\x7f' || ch === '\b') {
                rec.line = rec.line.slice(0, -1)
            } else if (ch >= ' ') {
                if (!rec.line) {
                    rec.linePrompt = prompt
                }
                rec.line += ch
            }
        }
    }

    async stop (): Promise<void> {
        const rec = this.recording
        if (!rec) {
            return
        }
        this.recording = null
        rec.badge.remove()
        for (const s of rec.subs) {
            s.unsubscribe()
        }
        const steps = compressSteps(rec.steps)
        if (!steps.length) {
            this.notifications.notice('Nothing was recorded')
            return
        }
        const modal = this.ngbModal.open(PromptModalComponent)
        modal.componentInstance.prompt = 'Name for this macro'
        modal.componentInstance.value = `Macro ${this.macros.length + 1}`
        const name = (await modal.result.catch(() => null))?.value?.trim()
        if (!name) {
            return
        }
        this.config.store.power.macros = [...this.macros.filter(m => m.name !== name), { name, steps }]
        await this.config.save()
        if (rec.lines.length && (await this.platform.showMessageBox({
            type: 'warning',
            message: `Macro "${name}" saved`,
            detail: 'Also save it as a script? The script waits for each prompt before typing, so it copes with slow hosts.',
            buttons: ['Save as script too', 'Macro only'],
            defaultId: 0,
            cancelId: 1,
        })).response === 0) {
            await this.scripting.ensureFolder()
            const base = name.replace(/[^\w.-]+/g, '-').replace(/^-+|-+$/g, '').toLowerCase() || 'macro'
            let file = path.join(this.scripting.folder, `${base}.js`)
            for (let n = 2; fs.existsSync(file); n++) {
                file = path.join(this.scripting.folder, `${base}-${n}.js`)
            }
            await fs.promises.writeFile(file, macroToScript(name, rec.lines), 'utf-8')
            this.notifications.notice(`Script saved: ${path.basename(file)}`)
        }
    }

    async playByName (name: string): Promise<void> {
        const macro = this.macros.find(m => m.name === name)
        if (!macro) {
            throw new Error(`No macro named "${name}"`)
        }
        await this.play(macro)
    }

    /** Replay into the focused terminal, asking for any secrets first */
    async play (macro: Macro, speed = 1): Promise<void> {
        const terminal = this.power.activeTerminal
        if (!terminal) {
            throw new Error('Focus a terminal first')
        }
        const preview = macro.steps.map(s => s.secret !== undefined ? '[secret prompt]' : s.data || '').join('')
        const [target] = await this.power.reviewTargets([terminal], preview, `macro ${macro.name}`, true)
        if (!target) { return }
        const secrets = new Map<string, string>()
        for (const step of macro.steps) {
            if (step.secret !== undefined && !secrets.has(step.secret)) {
                const modal = this.ngbModal.open(PromptModalComponent)
                modal.componentInstance.prompt = `${macro.name}: ${step.secret}`
                modal.componentInstance.password = true
                const value = (await modal.result.catch(() => null))?.value
                if (typeof value !== 'string') {
                    return
                }
                secrets.set(step.secret, value)
            }
        }
        terminal.frontend?.focus()
        for (const step of macro.steps) {
            await new Promise(resolve => setTimeout(resolve, Math.min(step.delayMs / speed, 2000)))
            writeReviewed(target, step.secret !== undefined ? secrets.get(step.secret) ?? '' : step.data ?? '')
        }
    }
}
import { writeReviewed } from '../reviewTargets'
