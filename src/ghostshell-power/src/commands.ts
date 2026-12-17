import { Injectable } from '@angular/core'
import { NgbModal } from '@ng-bootstrap/ng-bootstrap'
import {
    AppService, BaseTabComponent, CommandProvider, Command, CommandContext, ConfigService, HotkeyProvider, HotkeyDescription,
    MenuItemOptions, NotificationsService, TabContextMenuItemProvider, TabsService,
} from 'ghostshell-core'
import { BaseTerminalTabComponent } from 'ghostshell-terminal'
import { PowerService } from './power.service'
import { SessionReviewTabComponent } from './components/sessionReviewTab.component'
import { OperationsTabComponent } from './operations/operationsTab.component'
import { contextualCommand } from './operations/contextProbe'
import { ButtonBarService, describeButton } from './buttons/buttonBar.service'
import { ImportSessionsModalComponent } from './importers/importSessionsModal.component'
import { ScriptingService } from './scripting/scripting.service'
import { MacroService } from './scripting/macro.service'
import { ScriptsTabComponent } from './scripting/scriptsTab.component'
import { TabSwitcherService } from './tabs/tabSwitcher.service'
import { ScratchpadTabComponent } from './scratchpad/scratchpadTab.component'
import { HexViewTabComponent } from './hex/hexViewTab.component'
import { PrintService } from './printing/print.service'

/** A Command Manager entry; {variables} in the text are asked for when it runs */
export interface Snippet {
    name: string
    text: string
    run?: boolean
    folder?: string
    description?: string
}

/** Command palette: snippets (F-703), logging, export, broadcast, prompt navigation */
@Injectable()
export class PowerCommandProvider extends CommandProvider {
    constructor (
        private power: PowerService,
        private config: ConfigService,
        private buttons: ButtonBarService,
        private ngbModal: NgbModal,
        private scripting: ScriptingService,
        private macros: MacroService,
        private app: AppService,
        private notifications: NotificationsService,
        private tabSwitcher: TabSwitcherService,
        private print: PrintService,
        private tabsService: TabsService,
    ) {
        super()
    }

    private async openHexView (): Promise<void> {
        const terminal = this.power.activeTools?.terminal
        if (!terminal) {
            this.notifications.notice('Open the hex view from a terminal')
            return
        }
        const split = this.app.getParentTab(terminal)
        if (split) {
            const hex = this.tabsService.create({ type: HexViewTabComponent, inputs: { terminal } })
            await split.addTab(hex, terminal, 'r')
        } else {
            this.app.openNewTabRaw({ type: HexViewTabComponent, inputs: { terminal } })
        }
    }

    async provide (_context: CommandContext): Promise<Command[]> {
        const commands: Command[] = [
            {
                id: 'ghostshell:session-access', label: 'Session access',
                sublabel: 'Review terminals, tunnels, recording, observers and credential expiry',
                run: async () => {
                    const existing = this.app.tabs.find(t => t instanceof SessionReviewTabComponent)
                    if (existing) { this.app.selectTab(existing) } else { this.app.openNewTabRaw({ type: SessionReviewTabComponent }) }
                },
            },
            {
                id: 'ghostshell:network-operations', label: 'Network operations',
                sublabel: 'Inventory, device state, verified changes and incident evidence',
                run: async () => {
                    const existing = this.app.tabs.find(t => t instanceof OperationsTabComponent)
                    if (existing) { this.app.selectTab(existing) } else { this.app.openNewTabRaw({ type: OperationsTabComponent }) }
                },
            },
            {
                id: 'ghostshell:command-window',
                label: this.power.commandWindowOpen ? 'Command window: close' : 'Command window: broadcast to terminals',
                run: async () => this.power.toggleCommandWindow(),
            },
            {
                id: 'ghostshell:toggle-logging',
                label: this.power.activeTools?.logging ? 'Session logging: stop for this terminal' : 'Session logging: start for this terminal',
                run: async () => this.power.activeTools?.toggleLogging(),
            },
            {
                id: 'ghostshell:scratchpad',
                label: 'Scratchpad',
                sublabel: 'Prepare commands and send them line by line',
                run: async () => {
                    const existing = this.app.tabs.find(t => t instanceof ScratchpadTabComponent)
                    if (existing) {
                        this.app.selectTab(existing)
                    } else {
                        this.app.openNewTabRaw({ type: ScratchpadTabComponent })
                    }
                },
            },
            {
                id: 'ghostshell:hex-view',
                label: 'Hex view of this terminal',
                sublabel: 'Bytes sent and received, beside the terminal',
                run: async () => this.openHexView(),
            },
            ...(['screen', 'scrollback', 'selection'] as const).map(what => ({
                id: `ghostshell:print-${what}`,
                label: `Print ${what}…`,
                run: async () => {
                    const terminal = this.power.activeTools?.terminal
                    if (terminal) {
                        this.print.print(terminal, what)
                    }
                },
            })),
            {
                id: 'ghostshell:mark-mode',
                label: 'Mark mode: select text with the keyboard',
                sublabel: 'Arrows or hjkl move, Shift or v selects, Enter copies',
                run: async () => this.power.activeTools?.markMode?.toggle(),
            },
            {
                id: 'ghostshell:tab-search',
                label: 'Search tabs…',
                sublabel: 'Every tab and split pane in this window',
                run: async () => this.tabSwitcher.search(),
            },
            {
                id: 'ghostshell:scripts',
                label: 'Scripts…',
                sublabel: 'Run, schedule and watch automation scripts',
                run: async () => {
                    const existing = this.app.tabs.find(t => t instanceof ScriptsTabComponent)
                    if (existing) {
                        this.app.selectTab(existing)
                    } else {
                        this.app.openNewTabRaw({ type: ScriptsTabComponent })
                    }
                },
            },
            ...(await this.scripting.list().catch(() => [])).map((script, i) => ({
                id: `ghostshell:script:${i}`,
                label: `Script: ${script.manifest.name}`,
                sublabel: script.manifest.description,
                run: async () => {
                    await this.scripting.run(script.file).catch(e => this.notifications.error('Script', String(e?.message ?? e)))
                },
            })),
            this.macros.isRecording
                ? { id: 'ghostshell:macro-stop', label: 'Macro: stop recording', run: async () => this.macros.stop() }
                : { id: 'ghostshell:macro-record', label: 'Macro: start recording', sublabel: 'Records what you type in this terminal', run: async () => this.macros.start() },
            ...this.macros.macros.map((macro, i) => ({
                id: `ghostshell:macro:${i}`,
                label: `Macro: ${macro.name}`,
                sublabel: `${macro.steps.length} steps`,
                run: async () => {
                    await this.macros.play(macro).catch(e => this.notifications.error('Macro', String(e?.message ?? e)))
                },
            })),
            {
                id: 'ghostshell:import-sessions',
                label: 'Import sessions…',
                sublabel: 'From SecureCRT, MobaXterm, PuTTY, WinSCP, Windows Terminal or CSV',
                run: async () => {
                    this.ngbModal.open(ImportSessionsModalComponent, { size: 'xl' }).result.catch(() => null)
                },
            },
            {
                id: 'ghostshell:toggle-button-bar',
                label: this.buttons.visible ? 'Button bar: hide' : 'Button bar: show',
                run: async () => this.buttons.toggle(),
            },
            ...(this.buttons.activeBar()?.buttons ?? []).map((button, i) => ({
                id: `ghostshell:button:${i}`,
                label: `Button: ${button.label}`,
                sublabel: describeButton(button),
                run: async () => this.buttons.run(button),
            })),
            {
                id: 'ghostshell:decrypt-log',
                label: 'Session logging: decrypt a log',
                sublabel: 'Open an encrypted .gslog file and save it as plain text',
                run: async () => this.power.decryptLogFile(),
            },
            {
                id: 'ghostshell:export-buffer',
                label: 'Export terminal buffer to a text file',
                run: async () => this.power.exportBuffer(),
            },
            {
                id: 'ghostshell:previous-prompt',
                label: 'Scroll to previous prompt',
                run: async () => { this.power.activeTools?.marks?.previous() },
            },
            {
                id: 'ghostshell:next-prompt',
                label: 'Scroll to next prompt',
                run: async () => { this.power.activeTools?.marks?.next() },
            },
            {
                id: 'ghostshell:toggle-highlighting',
                label: 'Keyword highlighting: toggle',
                run: async () => {
                    this.config.store.power.highlight.enabled = !this.config.store.power.highlight.enabled
                    this.config.save()
                },
            },
        ]
        const snippets: Snippet[] = this.config.store.power?.snippets ?? []
        snippets.forEach((snippet, i) => {
            commands.push({
                id: `ghostshell:snippet:${i}`,
                label: `Snippet: ${snippet.folder ? `${snippet.folder} / ` : ''}${snippet.name}`,
                sublabel: snippet.description ? snippet.description : snippet.text,
                run: async () => {
                    await this.buttons.runCommand(snippet)
                    this.power.activeTerminal?.frontend?.focus()
                },
            })
        })
        return commands
    }
}

/** @hidden */
@Injectable()
export class PowerHotkeyProvider extends HotkeyProvider {
    async provide (): Promise<HotkeyDescription[]> {
        return [
            { id: 'ghostshell-command-window', name: 'Toggle the broadcast command window' },
            { id: 'ghostshell-mark-mode', name: 'Mark mode: select text with the keyboard' },
            { id: 'ghostshell-tab-search', name: 'Search tabs and panes' },
            { id: 'ghostshell-toggle-logging', name: 'Start/stop session logging' },
            { id: 'ghostshell-previous-prompt', name: 'Scroll to previous prompt' },
            { id: 'ghostshell-next-prompt', name: 'Scroll to next prompt' },
            { id: 'ghostshell-toggle-button-bar', name: 'Show/hide the button bar' },
            ...Array.from({ length: 10 }, (_, i) => ({ id: `ghostshell-button-${i + 1}`, name: `Run button ${i + 1} of the button bar` })),
        ]
    }
}

/** Terminal context menu entries */
@Injectable()
export class PowerContextMenu extends TabContextMenuItemProvider {
    weight = 5

    constructor (private power: PowerService, private app: AppService) {
        super()
    }

    async getItems (tab: BaseTabComponent): Promise<MenuItemOptions[]> {
        if (!(tab instanceof BaseTerminalTabComponent)) {
            return []
        }
        const tools = this.power.panes.get(tab)
        if (!tools) {
            return []
        }
        return [
            ...(() => {
                const selection = tab.frontend?.getSelection().trim()
                if (!selection || selection.length > 128 || !/^[a-zA-Z0-9:/._%-]+$/.test(selection)) { return [] }
                const context = { lookup: selection, contextTenant: tab.profile?.inventory?.tenant || '', contextVrf: tab.profile?.inventory?.vrf || '',
                    contextAsset: tab.profile?.inventory?.id || tab.profile?.name || tab.title }
                const items = [{ label: 'Look up selection in device inventory', click: () => {
                    this.app.openNewTabRaw({ type: OperationsTabComponent, inputs: context })
                } }]
                if (['ssh','serial'].includes(tab.profile?.type) && contextualCommand(selection,'IOS XE')) {
                    const sourceSession = tab.session
                    items.push({ label: 'Inspect selection on this device…', click: () => {
                        this.app.openNewTabRaw({ type: OperationsTabComponent, inputs: { ...context, selected: tab, contextSession: sourceSession } })
                    } })
                }
                return items
            })(),
            {
                label: tools.logging ? 'Stop session logging' : 'Start session logging',
                click: () => tools.toggleLogging(),
            },
            {
                label: 'Review session access…',
                click: () => {
                    const existing = this.app.tabs.find(t => t instanceof SessionReviewTabComponent)
                    if (existing instanceof SessionReviewTabComponent) {
                        existing.preferred = tab
                        this.app.selectTab(existing)
                        void existing.refresh()
                    } else { this.app.openNewTabRaw({ type: SessionReviewTabComponent, inputs: { preferred: tab } }) }
                },
            },
            {
                label: 'Export buffer to text file…',
                click: () => this.power.exportBuffer(tab),
            },
        ]
    }
}
