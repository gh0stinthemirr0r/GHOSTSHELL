import { SEGMENTS, enabledSegments, segmentOrder, Segment } from '../engine/promptSegments'
import { Component, HostBinding, OnDestroy } from '@angular/core'
import { ConfigService, PlatformService } from 'ghostshell-core'
import { HistoryService } from '../services/history.service'
import { ExecutablesService } from '../services/executables.service'
import { GhostLineService } from '../services/ghostline.service'
import { isValidAliasName } from '../engine/aliases'
import { GhostLineDiagnostics } from '../overlay/ghostlineSession'

/** @hidden */
@Component({
    templateUrl: './ghostlineSettingsTab.component.pug',
})
export class GhostLineSettingsTabComponent implements OnDestroy {
    @HostBinding('class.content-box') true

    private previousPrompt: any
    previewWidth = 80
    get previewText (): string {
        const p = this.s.prompt
        const narrow = Number(this.previewWidth) <= 40
        const separator = p.separator === 'minimal' ? ' ' : p.separator === 'flat' || p.style === 'ascii' ? ' | ' : ' ▶ '
        const values = {
            shell: 'PS', path: narrow ? '~\\ops' : 'C:\\workspace\\network\\operations',
            git: narrow ? '' : 'main', kube: narrow ? '' : 'k8s lab/ops', venv: narrow ? '' : 'venv netops',
            duration: Number(this.previewWidth) >= 120 ? '2.8s' : '', failure: '',
        }
        return enabledSegments(p).map(k => values[k]).filter(Boolean).join(separator) +
            (p.layout === 'one' ? ' ' : '\n') + (p.style === 'ascii' ? '> ' : '❯ ') + 'git status'
    }

    get segments (): Segment[] { return segmentOrder(this.s.prompt.order) }
    dragged: Segment | null = null
    reorder (name: Segment | null, destination: number): void {
        const order = this.segments
        if (!name || destination < 0 || destination >= order.length) { return }
        order.splice(order.indexOf(name), 1)
        order.splice(destination, 0, name)
        this.dragged = null
        this.changePrompt('order', order.join(','))
    }

    get previewColor (): string {
        return ({ palm: '#b1ffde', sunset: '#ff86e2', ronin: '#fce262', mono: '#fff', ascii: '#fff' } as any)[this.s.prompt.style] || '#65deff'
    }

    changePrompt (field: string, value: string): void {
        this.previousPrompt = { ...this.s.prompt }
        if (field === 'reset') { Object.assign(this.s.prompt, { style: 'sunset', layout: 'two', separator: 'angled', order: SEGMENTS.join(','), kube: false, venv: false, gitStatus: true, duration: true }) }
        else { this.s.prompt[field] = value }
        this.save()
    }

    undoPrompt (): void {
        if (this.previousPrompt) { Object.assign(this.s.prompt, this.previousPrompt); this.previousPrompt = null; this.save() }
    }

    async exportPrompt (): Promise<void> {
        const { style, layout, separator } = this.s.prompt
        if (!['ronin','sunset','palm','mono','ascii'].includes(style) || !['one','two'].includes(layout) || !['flat','angled','minimal'].includes(separator)) { return }
        const bytes = Buffer.from(JSON.stringify({ version: 2, style, layout, separator, segments: enabledSegments(this.s.prompt) }, null, 2))
        const file = await this.platform.startDownload('ghostline-theme.json', 0o600, bytes.length)
        if (file) { try { await file.write(bytes) } finally { file.close() } }
    }

    newAliasName = ''
    newAliasValue = ''
    aliasError: string | null = null
    /** cached so change detection sees stable identities (no ngFor/ngModel churn) */
    aliasList: { name: string, value: string }[] = []
    sessions: (GhostLineDiagnostics & { title: string })[] = []
    ignorePatterns = ''
    private timer: any

    constructor (
        public config: ConfigService,
        public history: HistoryService,
        public executables: ExecutablesService,
        private registry: GhostLineService,
        private platform: PlatformService,
    ) {
        this.refreshScopes()
        this.refreshAliases()
        this.ignorePatterns = (this.s.history.ignorePatterns ?? []).join('\n')
        this.refreshSessions()
        // keep the diagnostics panel live
        this.timer = setInterval(() => this.refreshSessions(), 1000)
    }

    trackByName (_index: number, item: { name: string }): string {
        return item.name
    }

    trackByTitle (index: number, item: { title: string }): string {
        return `${index}:${item.title}`
    }

    private refreshAliases (): void {
        this.aliasList = Object.entries(this.s.aliases ?? {}).map(([name, value]) => ({ name, value: String(value) }))
    }

    private refreshSessions (): void {
        this.sessions = [...this.registry.sessions].map(s => ({ ...s.diagnostics(), title: s.title }))
    }

    ngOnDestroy (): void {
        this.scopeSubscription.unsubscribe()
        clearInterval(this.timer)
    }

    get s (): any {
        return this.config.store.ghostline
    }

    save (): void {
        this.config.save()
    }

    setAlias (name: string, value: string): void {
        this.s.aliases = { ...this.s.aliases, [name]: value }
        this.save()
        this.refreshAliases()
    }

    removeAlias (name: string): void {
        this.s.aliases = Object.fromEntries(Object.entries(this.s.aliases ?? {}).filter(([key]) => key !== name))
        this.save()
        this.refreshAliases()
    }

    addAlias (): void {
        const name = this.newAliasName.trim()
        if (!isValidAliasName(name)) {
            this.aliasError = 'Alias names cannot contain spaces or & | < > ( ) " ^ % ! ='
            return
        }
        if (!this.newAliasValue.trim()) {
            this.aliasError = 'Enter the command the alias expands to'
            return
        }
        this.aliasError = null
        this.setAlias(name, this.newAliasValue.trim())
        this.newAliasName = ''
        this.newAliasValue = ''
    }

    saveIgnorePatterns (): void {
        this.s.history.ignorePatterns = this.ignorePatterns.split('\n').map(x => x.trim()).filter(Boolean)
        this.save()
    }

    historyScope = ''
    historyPeriod = 0
    historyFilter = ''
    historyScopes: { id: string, label: string }[] = []
    private scopeSubscription = this.history.changed$.subscribe(() => this.refreshScopes())

    private refreshScopes (): void {
        const profiles = new Map<string,string>((this.config.store.profiles ?? []).map((p: any) => [p.id, p.name]))
        const labels = new Map<string,string>()
        for (const event of this.history.store.entries) {
            const id = event.scope
            if (!id || labels.has(id)) { continue }
            const profile = profiles.get(event.profile ?? '') || event.profile || 'Earlier session'
            labels.set(id, profile + (id.startsWith('[') ? ' · CMD' : ' · draft ' + id.slice(0, 8)))
        }
        this.historyScopes = [...labels].map(([id, label]) => ({ id, label }))
        if (this.history.paused || this.history.lastError) {
            this.historyFilter = ''
            this.historyScope = ''
        }
    }

    async clearHistory (): Promise<void> {
        if (this.history.paused || this.history.lastError) { return }
        const scope = this.historyScope
        const query = this.historyFilter.trim().toLowerCase()
        const since = this.historyPeriod ? Date.now() - this.historyPeriod * 3600000 : 0
        const ids = new Set(this.history.store.entries.filter(e =>
            (!scope || e.scope === scope) && e.time >= since && e.id && (!query || e.command.toLowerCase().includes(query))).map(e => e.id!))
        if (!ids.size) { return }
        const label = !scope ? 'All targets' : this.historyScopes.find(r => r.id === scope)?.label
        if (!label) { return }
        const result = await this.platform.showMessageBox({
            type: 'warning', message: 'Forget ' + ids.size + ' matching history events?',
            detail: label + ' · ' + (this.historyPeriod ? 'last ' + this.historyPeriod + ' hours' : 'all time') +
                (query ? ' · matching the text filter' : '') + '\nIncludes pinned events. Native shell history and earlier files are separate.',
            buttons: ['Forget events', 'Cancel'], defaultId: 1, cancelId: 1,
        })
        if (result.response === 0 && !this.history.paused) { this.history.forgetReviewed(ids); this.historyFilter = '' }
    }

    revealHistory (): void {
        if (this.history.filePath) {
            this.platform.showItemInFolder(this.history.filePath)
        }
    }

    reindex (): void {
        this.executables.refresh()
    }

}
