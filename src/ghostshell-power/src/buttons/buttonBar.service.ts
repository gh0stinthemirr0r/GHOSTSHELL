import { Injectable } from '@angular/core'
import { NgbModal } from '@ng-bootstrap/ng-bootstrap'
import {
    AppService, ConfigService, HotkeysService, NotificationsService, PlatformService, ProfilesService, PromptModalComponent,
} from 'ghostshell-core'
import { BroadcastTarget, PowerService } from '../power.service'
import { setBottomBar } from '../bottomInset'
import { fillTemplate, parseSendSequence, previewSendSequence, templateVariables } from './sendSequence'
import { writeReviewed } from '../reviewTargets'

export type ButtonAction = 'send' | 'snippet' | 'script' | 'macro' | 'profile' | 'url'

export interface ButtonDefinition {
    label: string
    action: ButtonAction
    /** send: text in the escape grammar; snippet/script/macro: its name; profile: name or id; url: the URL */
    value: string
    /** send: where the text goes (default: the focused pane) */
    target?: BroadcastTarget
    color?: string
}

export interface ButtonBarDefinition {
    name: string
    /** profiles (names or ids) and profile folders (ids) this bar is shown for */
    profiles?: string[]
    groups?: string[]
    buttons: ButtonDefinition[]
}

/** A Command Manager entry (also the palette's snippets) */
export interface CommandEntry {
    name: string
    text: string
    run?: boolean
    folder?: string
    description?: string
}

const BAR_HEIGHT = 34

export function describeButton (button: ButtonDefinition): string {
    switch (button.action) {
        case 'send': return `Send ${previewSendSequence(button.value)}${button.target && button.target !== 'pane' ? ` to ${button.target === 'tab' ? 'all panes in the tab' : 'all terminals'}` : ''}`
        case 'snippet': return `Command: ${button.value}`
        case 'script': return `Script: ${button.value}`
        case 'macro': return `Macro: ${button.value}`
        case 'profile': return `Open ${button.value}`
        case 'url': return `Open ${button.value}`
    }
}

/**
 * Button bars and the Command Manager (F-503): a bar docked at the bottom of the window
 * with the buttons for the focused session (bars can be assigned to profiles and
 * folders), actions that send text with escapes, pauses and {variables}, run commands,
 * scripts or macros, or open sessions and URLs.
 */
@Injectable({ providedIn: 'root' })
export class ButtonBarService {
    private element: HTMLElement|null = null
    private renderedKey = ''
    private picked: string|null = null
    private runners: Partial<Record<'script' | 'macro', (name: string) => Promise<void>>> = {}

    constructor (
        private app: AppService,
        private config: ConfigService,
        private power: PowerService,
        private profiles: ProfilesService,
        private platform: PlatformService,
        private notifications: NotificationsService,
        private ngbModal: NgbModal,
        hotkeys: HotkeysService,
    ) {
        try {
            this.picked = window.localStorage.gsButtonBar ?? null
        } catch {
            this.picked = null
        }
        this.config.ready$.toPromise().then(() => {
            this.update()
            this.config.changed$.subscribe(() => this.update())
            this.app.activeTabChange$.subscribe(() => this.update())
            this.app.tabsChanged$.subscribe(() => this.update())
        })
        hotkeys.hotkey$.subscribe(hotkey => {
            if (hotkey === 'ghostshell-toggle-button-bar') {
                this.toggle()
            }
            const m = /^ghostshell-button-(\d+)$/.exec(hotkey)
            const button = m ? this.activeBar()?.buttons[parseInt(m[1], 10) - 1] : undefined
            if (button) {
                this.run(button)
            }
        })
    }

    get visible (): boolean {
        return !!this.config.store.power?.buttonBar?.visible
    }

    get bars (): ButtonBarDefinition[] {
        return this.config.store.power?.buttonBars ?? []
    }

    get commands (): CommandEntry[] {
        return this.config.store.power?.snippets ?? []
    }

    toggle (): void {
        this.config.store.power.buttonBar.visible = !this.visible
        this.config.save()
    }

    /** Let other services run scripts and macros for buttons */
    registerRunner (action: 'script' | 'macro', run: (name: string) => Promise<void>): void {
        this.runners[action] = run
    }

    /** The bar for the focused terminal: assigned to its profile or folder, else the one picked last, else the first */
    activeBar (): ButtonBarDefinition|null {
        const bars = this.bars
        if (!bars.length) {
            return null
        }
        const profile: any = this.power.activeTerminal?.profile
        if (profile) {
            const byProfile = bars.find(b => (b.profiles ?? []).some(p => p === profile.id || p === profile.name))
            if (byProfile) {
                return byProfile
            }
            const byGroup = profile.group ? bars.find(b => (b.groups ?? []).includes(profile.group)) : undefined
            if (byGroup) {
                return byGroup
            }
        }
        return bars.find(b => b.name === this.picked) ?? bars[0]
    }

    private update (): void {
        const bar = this.visible ? this.activeBar() : null
        if (!bar) {
            this.remove()
            return
        }
        const key = JSON.stringify([bar, this.bars.map(b => b.name)])
        if (this.element && key === this.renderedKey) {
            return
        }
        this.renderedKey = key
        this.render(bar)
    }

    private render (bar: ButtonBarDefinition): void {
        if (!this.element) {
            this.element = document.createElement('div')
            this.element.className = 'gs-button-bar'
            document.body.appendChild(this.element)
            setBottomBar('button-bar', BAR_HEIGHT)
        }
        const el = this.element
        el.replaceChildren()

        const select = document.createElement('select')
        select.className = 'gs-bb-select'
        select.title = 'Button bar'
        for (const b of this.bars) {
            const option = document.createElement('option')
            option.value = b.name
            option.textContent = b.name
            select.appendChild(option)
        }
        select.value = bar.name
        select.addEventListener('change', () => {
            this.picked = select.value
            try {
                window.localStorage.gsButtonBar = select.value
            } catch { }
            this.renderedKey = ''
            this.update()
        })
        el.appendChild(select)

        const buttons = document.createElement('div')
        buttons.className = 'gs-bb-buttons'
        bar.buttons.forEach((button, i) => {
            const b = document.createElement('button')
            b.className = 'gs-bb-button'
            b.textContent = button.label
            b.title = `${i < 10 ? `Button ${i + 1} · ` : ''}${describeButton(button)}`
            if (button.color) {
                b.style.setProperty('--gs-bb-color', button.color)
            }
            b.addEventListener('click', () => this.run(button, b))
            buttons.appendChild(b)
        })
        if (!bar.buttons.length) {
            const empty = document.createElement('span')
            empty.className = 'gs-bb-empty'
            empty.textContent = 'No buttons yet: add them in Settings → Session tools → Button bars'
            buttons.appendChild(empty)
        }
        el.appendChild(buttons)

        const edit = document.createElement('button')
        edit.className = 'gs-bb-tool'
        edit.title = 'Edit button bars'
        edit.textContent = '✎'
        edit.addEventListener('click', () => this.openSettings())
        const close = document.createElement('button')
        close.className = 'gs-bb-tool'
        close.title = 'Hide the button bar'
        close.textContent = '✕'
        close.addEventListener('click', () => this.toggle())
        el.append(edit, close)
    }

    private remove (): void {
        if (this.element) {
            this.element.remove()
            this.element = null
            this.renderedKey = ''
            setBottomBar('button-bar', 0)
        }
    }

    openSettings (): void {
        try {
            const { SettingsTabComponent } = window['ghostshellSettings']
            this.app.openNewTabRaw({ type: SettingsTabComponent, inputs: { activeTab: 'power' } })
        } catch {
            this.notifications.notice('Open Settings → Session tools to edit the button bars')
        }
    }

    // ----------------------------------------------------------------- running

    async run (button: ButtonDefinition, element?: HTMLElement): Promise<void> {
        element?.classList.add('running')
        try {
            switch (button.action) {
                case 'send':
                    await this.sendTemplate(button.value, button.target ?? 'pane')
                    break
                case 'snippet': {
                    const entry = this.commands.find(c => c.name === button.value)
                    if (!entry) {
                        throw new Error(`No command named "${button.value}" in the Command Manager`)
                    }
                    await this.runCommand(entry, button.target ?? 'pane')
                    break
                }
                case 'script':
                case 'macro': {
                    const runner = this.runners[button.action]
                    if (!runner) {
                        throw new Error(`${button.action === 'script' ? 'Scripts are' : 'Macros are'} not available`)
                    }
                    await runner(button.value)
                    break
                }
                case 'profile': {
                    const profile = (await this.profiles.getProfiles()).find(p => p.id === button.value || p.name === button.value)
                    if (!profile) {
                        throw new Error(`No profile named "${button.value}"`)
                    }
                    await this.profiles.launchProfile(profile)
                    break
                }
                case 'url':
                    this.platform.openExternal(button.value)
                    break
            }
        } catch (e) {
            this.notifications.error(`Button "${button.label}"`, e?.message ?? String(e))
        } finally {
            element?.classList.remove('running')
            if (button.action === 'send' || button.action === 'snippet') {
                this.power.activeTerminal?.frontend?.focus()
            }
        }
    }

    /** Run a Command Manager entry: {variables} are asked for, the text is sent literally */
    async runCommand (entry: CommandEntry, target: BroadcastTarget = 'pane'): Promise<void> {
        const text = await this.fillVariables(entry.text)
        if (text === null) {
            return
        }
        await this.power.send(text, target, !!entry.run)
    }

    /** Ask for each {variable} once, then send with the escape grammar (pauses included) */
    async sendTemplate (template: string, target: BroadcastTarget): Promise<boolean> {
        const filled = await this.fillVariables(template)
        if (filled === null) {
            return false
        }
        const chunks = parseSendSequence(filled)
        const text = chunks.map(chunk => 'text' in chunk ? chunk.text : '').join('')
        const terminals = await this.power.reviewTargets(this.power.targets(target), text, target)
        if (!terminals.length) { return false }
        for (const chunk of chunks) {
            if ('pauseMs' in chunk) {
                await new Promise(resolve => setTimeout(resolve, chunk.pauseMs))
            } else {
                for (const t of terminals) {
                    writeReviewed(t, chunk.text)
                }
            }
        }
        return true
    }

    private async fillVariables (template: string): Promise<string|null> {
        const values: Record<string, string> = {}
        for (const name of templateVariables(template)) {
            const modal = this.ngbModal.open(PromptModalComponent)
            modal.componentInstance.prompt = name
            modal.componentInstance.value = ''
            const result = await modal.result.catch(() => null)
            if (typeof result?.value !== 'string') {
                return null
            }
            values[name] = result.value
        }
        return fillTemplate(template, values)
    }
}
