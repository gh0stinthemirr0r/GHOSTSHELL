import { Component, HostBinding } from '@angular/core'
import { ConfigService, NotificationsService, PlatformService, ProfilesService } from 'ghostshell-core'
import { HighlightRule, validatePattern, DEFAULT_RULES } from '../highlight/rules'
import { HighlightPack, PACKS } from '../highlight/packs'
import { defaultLogDirectory } from '../logging/sessionLogger'
import { Snippet } from '../commands'
import { ButtonBarDefinition, ButtonDefinition } from '../buttons/buttonBar.service'

const clone = <T> (x: T): T => JSON.parse(JSON.stringify(x))

/** @hidden */
@Component({
    templateUrl: './powerSettingsTab.component.pug',
})
export class PowerSettingsTabComponent {
    @HostBinding('class.content-box') true

    colors = ['danger', 'warning', 'success', 'accent', 'info', 'muted']
    defaultLogDirectory = defaultLogDirectory()
    // working copies with stable identities for ngFor + ngModel
    rules: HighlightRule[]
    snippets: Snippet[]
    bars: ButtonBarDefinition[]
    groups: { id: string, name: string }[] = []
    commandFilter = ''
    newRule: HighlightRule = { name: '', pattern: '', flags: 'i', color: 'accent', enabled: true }
    newSnippet: Snippet = { name: '', text: '', run: true, folder: '' }
    ruleError: string | null = null

    actions = [
        { id: 'send', name: 'Send text' },
        { id: 'snippet', name: 'Run command' },
        { id: 'script', name: 'Run script' },
        { id: 'macro', name: 'Play macro' },
        { id: 'profile', name: 'Open profile' },
        { id: 'url', name: 'Open URL' },
    ]

    targets = [
        { id: 'pane', name: 'This pane' },
        { id: 'tab', name: 'All panes in the tab' },
        { id: 'all', name: 'All terminals' },
    ]

    constructor (
        public config: ConfigService,
        private platform: PlatformService,
        private notifications: NotificationsService,
        profiles: ProfilesService,
    ) {
        this.rules = (this.s.highlight.rules ?? []).map((r: HighlightRule) => ({ ...r }))
        this.snippets = (this.s.snippets ?? []).map((s: Snippet) => ({ ...s }))
        this.bars = clone(this.s.buttonBars ?? [])
        profiles.getProfileGroups().then(groups => {
            this.groups = groups.filter(g => g.editable && g.id !== 'ungrouped').map(g => ({ id: g.id, name: g.name }))
        }).catch(() => null)
    }

    get s (): any {
        return this.config.store.power
    }

    save (): void {
        this.config.save()
    }

    trackByIndex (index: number): number {
        return index
    }

    saveRules (): void {
        this.s.highlight.rules = this.rules.map(r => ({ ...r }))
        this.save()
    }

    ruleProblem (rule: HighlightRule): string | null {
        return validatePattern(rule.pattern, rule.flags)
    }

    addRule (): void {
        const problem = this.newRule.pattern ? validatePattern(this.newRule.pattern, this.newRule.flags) : 'Enter a pattern'
        if (problem !== null || !this.newRule.name.trim()) {
            this.ruleError = problem ?? 'Give the rule a name'
            return
        }
        this.ruleError = null
        this.rules.push({ ...this.newRule, name: this.newRule.name.trim() })
        this.newRule = { name: '', pattern: '', flags: 'i', color: 'accent', enabled: true }
        this.saveRules()
    }

    removeRule (index: number): void {
        this.rules.splice(index, 1)
        this.saveRules()
    }

    packs = PACKS

    packScope (pack: HighlightPack): string {
        return this.s.highlight.packs?.[pack.id] ?? ''
    }

    setPackScope (pack: HighlightPack, scope: string): void {
        const packs: Record<string, string> = Object.fromEntries(Object.entries<string>(this.s.highlight.packs ?? {}).filter(([id]) => id !== pack.id))
        if (scope) {
            packs[pack.id] = scope
        }
        this.s.highlight.packs = packs
        this.save()
    }

    /** Fork a pack: its rules become editable user rules and the pack itself is switched off */
    copyPack (pack: HighlightPack): void {
        const names = new Set(this.rules.map(r => r.name))
        for (const r of pack.rules) {
            const name = `${pack.name}: ${r.name}`
            if (!names.has(name)) {
                this.rules.push({ ...r, name, enabled: true })
            }
        }
        this.setPackScope(pack, '')
        this.saveRules()
        this.notifications.notice(`${pack.name} rules copied to your rules`)
    }

    resetRules (): void {
        this.rules = DEFAULT_RULES.map(r => ({ ...r }))
        this.saveRules()
    }

    saveSnippets (): void {
        this.s.snippets = this.snippets.map(s => ({ ...s }))
        this.save()
    }

    addSnippet (): void {
        if (!this.newSnippet.name.trim() || !this.newSnippet.text) {
            return
        }
        const folder = this.newSnippet.folder?.trim()
        this.snippets.push({ ...this.newSnippet, name: this.newSnippet.name.trim(), folder: folder ? folder : undefined })
        this.newSnippet = { name: '', text: '', run: true, folder: this.newSnippet.folder }
        this.saveSnippets()
    }

    removeSnippet (index: number): void {
        this.snippets.splice(index, 1)
        this.saveSnippets()
    }

    // -------------------------------------------------------------- button bars

    saveBars (): void {
        this.s.buttonBars = clone(this.bars)
        this.save()
    }

    addBar (): void {
        this.bars.push({ name: `Bar ${this.bars.length + 1}`, profiles: [], groups: [], buttons: [] })
        this.saveBars()
    }

    removeBar (index: number): void {
        this.bars.splice(index, 1)
        this.saveBars()
    }

    addButton (bar: ButtonBarDefinition): void {
        bar.buttons.push({ label: 'New', action: 'send', value: '\\r' })
        this.saveBars()
    }

    removeButton (bar: ButtonBarDefinition, index: number): void {
        bar.buttons.splice(index, 1)
        this.saveBars()
    }

    moveButton (bar: ButtonBarDefinition, index: number, delta: number): void {
        const target = index + delta
        if (target < 0 || target >= bar.buttons.length) {
            return
        }
        const [button] = bar.buttons.splice(index, 1)
        bar.buttons.splice(target, 0, button)
        this.saveBars()
    }

    hasGroup (bar: ButtonBarDefinition, id: string): boolean {
        return (bar.groups ?? []).includes(id)
    }

    toggleGroup (bar: ButtonBarDefinition, id: string): void {
        const groups = bar.groups ?? []
        bar.groups = groups.includes(id) ? groups.filter(g => g !== id) : [...groups, id]
        this.saveBars()
    }

    setProfiles (bar: ButtonBarDefinition, text: string): void {
        bar.profiles = text.split(',').map(x => x.trim()).filter(Boolean)
        this.saveBars()
    }

    valuePlaceholder (button: ButtonDefinition): string {
        return {
            send: 'show interface {name}\\r',
            snippet: 'Command Manager name',
            script: 'Script name',
            macro: 'Macro name',
            profile: 'Profile name',
            url: 'https://…',
        }[button.action]
    }

    matchesCommand (snippet: Snippet): boolean {
        const q = this.commandFilter.trim().toLowerCase()
        return !q || [snippet.name, snippet.text, snippet.folder, snippet.description].some(f => (f ?? '').toLowerCase().includes(q))
    }

    async exportLibrary (): Promise<void> {
        const data = Buffer.from(JSON.stringify({ format: 'ghostshell-commands', version: 1, buttonBars: this.bars, commands: this.snippets }, null, 2), 'utf-8')
        const download = await this.platform.startDownload('ghostshell-commands.json', 0o644, data.length)
        if (download) {
            await download.write(data)
            download.close()
        }
    }

    async importLibrary (): Promise<void> {
        const transfers = await this.platform.startUpload({ multiple: false })
        if (!transfers.length) {
            return
        }
        try {
            const data = JSON.parse(Buffer.from(await transfers[0].readAll()).toString('utf-8'))
            const bars: ButtonBarDefinition[] = Array.isArray(data?.buttonBars) ? data.buttonBars.filter((b: any) => typeof b?.name === 'string' && Array.isArray(b.buttons)) : []
            const commands: Snippet[] = Array.isArray(data?.commands) ? data.commands.filter((c: any) => typeof c?.name === 'string' && typeof c.text === 'string') : []
            for (const bar of bars) {
                this.bars = [...this.bars.filter(b => b.name !== bar.name), bar]
            }
            for (const command of commands) {
                this.snippets = [...this.snippets.filter(s => s.name !== command.name || (s.folder ?? '') !== (command.folder ?? '')), command]
            }
            this.saveBars()
            this.saveSnippets()
            this.notifications.notice(`Imported ${bars.length} bars and ${commands.length} commands`)
        } catch (e) {
            this.notifications.error('Could not import', e?.message ?? String(e))
        }
    }

    openLogDirectory (): void {
        this.platform.openPath(this.s.logging.directory || this.defaultLogDirectory)
    }
}
