import { AfterViewInit, Component, ElementRef, HostBinding, HostListener, Input, ViewChild } from '@angular/core'
import { TranslateService } from '@ngx-translate/core'
import { NgbModal } from '@ng-bootstrap/ng-bootstrap'
import { CdkVirtualScrollViewport } from '@angular/cdk/scrolling'
import { interval } from 'rxjs'
import deepClone from 'clone-deep'

import { ConfigService } from '../services/config.service'
import { ProfilesService } from '../services/profiles.service'
import { AppService } from '../services/app.service'
import { TabsService } from '../services/tabs.service'
import { HotkeysService } from '../services/hotkeys.service'
import { CommandService } from '../services/commands.service'
import { NotificationsService } from '../services/notifications.service'
import { PlatformService } from '../api/platform'
import { MenuItemOptions } from '../api/menu'
import { ProfileProvider } from '../api/index'
import { PartialProfileGroup, ProfileGroup, PartialProfile, Profile } from '../index'
import { BaseTabComponent } from './baseTab.component'
import { SplitTabComponent } from './splitTab.component'
import { BaseComponent } from './base.component'
import { PromptModalComponent } from './promptModal.component'
import {
    Environment, TextPart, detectEnvironment, gridPlacement, highlightParts, matchesSession, queryTokens, rangeBetween,
} from '../sessionTree'

interface CollapsableProfileGroup extends ProfileGroup {
    collapsed: boolean
    children: PartialProfileGroup<CollapsableProfileGroup>[]
}

// eslint-disable-next-line @typescript-eslint/no-type-alias
type Group = PartialProfileGroup<CollapsableProfileGroup>
type SessionStatus = 'up' | 'busy' | 'down'

export interface SessionTreeRow {
    key: string
    kind: 'heading' | 'session' | 'group' | 'profile'
    depth: number
    label: string
    parts: TextPart[]
    detail: string
    group?: Group
    profile?: PartialProfile<Profile>
    tab?: BaseTabComponent
    owner?: SplitTabComponent
    status?: SessionStatus|null
    env?: Environment|null
    count?: number
}

interface SavedFilter {
    name: string
    query: string
    type: string
}

const ROW_HEIGHT = 28
const DRAG_TYPE = 'application/x-ghostshell-profiles'

/**
 * Session manager (F-501): a dockable, searchable tree of profiles and folders with
 * multi-select connect (tabs, tiled, one after another), drag-and-drop between folders,
 * live status lights, environment strips and an Open sessions view.
 * @hidden
 */
@Component({
    selector: 'profile-tree',
    styleUrls: ['./profileTree.component.scss'],
    templateUrl: './profileTree.component.pug',
})
export class ProfileTreeComponent extends BaseComponent implements AfterViewInit {
    /** Set by the "session-manager" hotkey when the panel was hidden */
    static focusRequested = false

    @Input() filter = ''
    typeFilter = ''
    rows: SessionTreeRow[] = []
    cursor = -1
    selection = new Set<string>()
    dropTarget: SessionTreeRow|null = null
    expanded = false
    activeCollapsed = false
    types: { id: string, name: string }[] = []

    @ViewChild('search') searchInput?: ElementRef<HTMLInputElement>
    @ViewChild(CdkVirtualScrollViewport) viewport?: CdkVirtualScrollViewport

    readonly rowHeight = ROW_HEIGHT
    panelMinWidth = 200
    panelMaxWidth = 600
    panelInternalWidth: number = parseInt(window.localStorage.profileTreeWidth ?? '300')
    panelStartWidth = this.panelInternalWidth
    panelIsResizing = false
    panelStartX = 0

    private rootGroups: Group[] = []
    private groupPaths = new Map<string, string>()
    private statuses = new Map<string, SessionStatus>()
    private anchor = -1
    private collapseTimer: ReturnType<typeof setTimeout>|null = null

    constructor (
        private app: AppService,
        private platform: PlatformService,
        private config: ConfigService,
        private profilesService: ProfilesService,
        private tabsService: TabsService,
        private hotkeys: HotkeysService,
        private commands: CommandService,
        private notifications: NotificationsService,
        private translate: TranslateService,
        private ngbModal: NgbModal,
        private element: ElementRef<HTMLElement>,
    ) {
        super()
    }

    get settings (): any {
        return this.config.store.sessionManager ?? {}
    }

    @HostBinding('class.dock-right') get dockRight (): boolean {
        return this.settings.dock === 'right'
    }

    @HostBinding('style.order') get order (): number {
        return this.dockRight ? 2 : 0
    }

    @HostBinding('class.auto-hide') get autoHide (): boolean {
        return !!this.settings.autoHide
    }

    @HostBinding('class.expanded') get isExpanded (): boolean {
        return this.expanded
    }

    async ngOnInit (): Promise<void> {
        this.types = this.profilesService.getProviders()
            .map(p => ({ id: p.id, name: p.name }))
            .sort((a, b) => a.name.localeCompare(b.name))
        await this.loadTreeItems()
        this.subscribeUntilDestroyed(this.config.changed$, () => this.loadTreeItems())
        this.subscribeUntilDestroyed(this.app.tabsChanged$, () => this.refreshSessions())
        this.subscribeUntilDestroyed(this.app.activeTabChange$, () => this.refreshSessions())
        this.subscribeUntilDestroyed(interval(2000), () => this.refreshSessions())
        this.subscribeUntilDestroyed(this.hotkeys.hotkey$, hotkey => {
            if (hotkey === 'session-manager') {
                this.focusSearch()
            }
        })
    }

    ngAfterViewInit (): void {
        if (ProfileTreeComponent.focusRequested) {
            ProfileTreeComponent.focusRequested = false
            setTimeout(() => this.focusSearch())
        }
    }

    // ------------------------------------------------------------------- data

    private async loadTreeItems (): Promise<void> {
        const collapsedState = JSON.parse(window.localStorage.profileGroupCollapsed ?? '{}')
        let groups = await this.profilesService.getProfileGroups({ includeNonUserGroup: true, includeProfiles: true })
        for (const group of groups) {
            if (group.profiles?.length) {
                group.profiles = group.profiles
                    .filter(x => !x.isTemplate)
                    .filter(x => x.id && !this.config.store.profileBlacklist.includes(x.id))
            }
        }
        if (!this.config.store.terminal.showBuiltinProfiles) {
            groups = groups.filter(g => g.id !== 'built-in')
        }
        groups.sort((a, b) => a.name.localeCompare(b.name))
        groups.sort((a, b) => (a.id === 'built-in' || !a.editable ? 1 : 0) - (b.id === 'built-in' || !b.editable ? 1 : 0))
        groups.sort((a, b) => (a.id === 'ungrouped' ? 0 : 1) - (b.id === 'ungrouped' ? 0 : 1))
        const collapsable: Group[] = groups.map(g => ({ ...g, collapsed: collapsedState[g.id] ?? false }))
        this.rootGroups = this.profilesService.buildGroupTree(collapsable) as Group[]
        this.groupPaths.clear()
        const walk = (list: Group[], prefix: string) => {
            for (const g of list) {
                const path = prefix ? `${prefix}/${g.name}` : g.name
                this.groupPaths.set(g.id, path)
                walk((g.children ?? []) as Group[], path)
            }
        }
        walk(this.rootGroups, '')
        this.rebuildRows()
    }

    /** Recompute the visible rows from the tree, the search and the type filter */
    rebuildRows (): void {
        const tokens = queryTokens(this.filter)
        const filtering = tokens.length > 0 || !!this.typeFilter
        const productionWords: string[] = this.config.store.fx?.productionPatterns ?? ['prod', 'production', 'prd']
        const rows: SessionTreeRow[] = []

        if (this.settings.showActiveSessions !== false && this.app.tabs.length && !filtering) {
            rows.push(this.headingRow('h:active', this.translate.instant('Open sessions')))
            if (!this.activeCollapsed) {
                for (const tab of this.app.tabs) {
                    const panes = tab instanceof SplitTabComponent ? tab.getAllTabs() : [tab]
                    if (panes.length === 1) {
                        rows.push(this.sessionRow(panes[0], tab instanceof SplitTabComponent ? tab : undefined, 1, tab.customTitle || tab.title))
                    } else {
                        rows.push(this.sessionRow(tab, undefined, 1, tab.customTitle || tab.title || this.translate.instant('Split tab')))
                        for (const pane of panes) {
                            rows.push(this.sessionRow(pane, tab as SplitTabComponent, 2, pane.customTitle || pane.title))
                        }
                    }
                }
            }
            rows.push(this.headingRow('h:profiles', this.translate.instant('Profiles')))
        }

        const ranks = this.lastUsedRanks()
        const sortProfiles = (list: PartialProfile<Profile>[]) => {
            const sorted = [...list].sort((a, b) => a.name.localeCompare(b.name))
            if (this.settings.sort === 'lastUsed') {
                sorted.sort((a, b) => (ranks.get(a.id ?? '') ?? Infinity) - (ranks.get(b.id ?? '') ?? Infinity))
            }
            return sorted
        }

        const visit = (group: Group, depth: number): SessionTreeRow[] => {
            const path = this.groupPaths.get(group.id) ?? group.name
            const profiles = sortProfiles((group.profiles ?? []).filter(p => {
                if (this.typeFilter && p.type !== this.typeFilter) {
                    return false
                }
                return matchesSession({
                    name: p.name,
                    host: p.options?.host,
                    user: p.options?.user,
                    description: (p as any).description,
                    groupPath: path,
                    type: p.type,
                }, tokens)
            }))
            const childRows = ((group.children ?? []) as Group[]).flatMap(child => visit(child, depth + 1))
            const count = profiles.length + childRows.filter(r => r.kind === 'profile').length
            if (filtering && !count) {
                return []
            }
            const out: SessionTreeRow[] = [{
                key: `g:${group.id}`,
                kind: 'group',
                depth,
                label: group.name || this.translate.instant('Ungrouped'),
                parts: highlightParts(group.name || this.translate.instant('Ungrouped'), tokens),
                detail: path,
                group,
                count,
            }]
            if (filtering || !group.collapsed) {
                for (const profile of profiles) {
                    const host = profile.options?.host
                    out.push({
                        key: this.profileKey(profile),
                        kind: 'profile',
                        depth: depth + 1,
                        label: profile.name,
                        parts: highlightParts(profile.name, tokens),
                        detail: [profile.options?.user && host ? `${profile.options.user}@${host}` : host, (profile as any).description]
                            .filter(Boolean).join(' · '),
                        profile,
                        status: profile.id ? this.statuses.get(profile.id) ?? null : null,
                        env: profile.environment || profile.inventory?.environment || detectEnvironment([profile.name, host, path], productionWords),
                    })
                }
                out.push(...childRows)
            }
            return out
        }

        for (const group of this.rootGroups) {
            rows.push(...visit(group, 0))
        }
        this.rows = rows
        this.cursor = Math.min(this.cursor, rows.length - 1)
    }

    private headingRow (key: string, label: string): SessionTreeRow {
        return { key, kind: 'heading', depth: 0, label, parts: [{ text: label, hit: false }], detail: '' }
    }

    private sessionRow (tab: BaseTabComponent, owner: SplitTabComponent|undefined, depth: number, label: string): SessionTreeRow {
        return {
            key: `s:${depth}:${this.tabId(tab)}`,
            kind: 'session',
            depth,
            label: label || this.translate.instant('Terminal'),
            parts: [{ text: label || this.translate.instant('Terminal'), hit: false }],
            detail: (tab as any).profile?.name ?? '',
            tab,
            owner,
            status: this.statusOf(tab),
        }
    }

    private tabIds = new WeakMap<BaseTabComponent, number>()
    private nextTabId = 1
    private tabId (tab: BaseTabComponent): number {
        let id = this.tabIds.get(tab)
        if (!id) {
            id = this.nextTabId++
            this.tabIds.set(tab, id)
        }
        return id
    }

    profileKey (profile: PartialProfile<Profile>): string {
        return `p:${profile.id ?? `${profile.group ?? ''}/${profile.name}`}`
    }

    private lastUsedRanks (): Map<string, number> {
        const ranks = new Map<string, number>()
        this.profilesService.getRecentProfiles().forEach((p, i) => {
            if (p.id && !ranks.has(p.id)) {
                ranks.set(p.id, i)
            }
        })
        return ranks
    }

    /** Status of a terminal tab, from its session (duck-typed: core does not know terminals) */
    private statusOf (tab: BaseTabComponent): SessionStatus|null {
        if (!('session' in tab)) {
            return null
        }
        const session = (tab as any).session
        if (session?.open) {
            return 'up'
        }
        return session ? 'busy' : 'down'
    }

    private sessionSignature = ''

    /** Profile status lights and the Open sessions list; rebuilds rows only when something changed */
    private refreshSessions (): void {
        const rank: Record<SessionStatus, number> = { up: 3, busy: 2, down: 1 }
        const statuses = new Map<string, SessionStatus>()
        const parts: string[] = []
        for (const tab of this.app.tabs) {
            const panes = tab instanceof SplitTabComponent ? tab.getAllTabs() : [tab]
            parts.push(`${this.tabId(tab)}:${tab.customTitle || tab.title}`)
            for (const pane of panes) {
                const status = this.statusOf(pane)
                parts.push(`${this.tabId(pane)}=${status}:${pane.customTitle || pane.title}`)
                const id: string|undefined = (pane as any).profile?.id
                if (id && status) {
                    const previous = statuses.get(id)
                    if (!previous || rank[status] > rank[previous]) {
                        statuses.set(id, status)
                    }
                }
            }
        }
        this.statuses = statuses
        const signature = parts.join('|')
        if (signature !== this.sessionSignature) {
            this.sessionSignature = signature
            this.rebuildRows()
        }
    }

    trackRow (_index: number, row: SessionTreeRow): string {
        return row.key
    }

    isCollapsed (row: SessionTreeRow): boolean {
        if (row.kind === 'heading') {
            return row.key === 'h:active' && this.activeCollapsed
        }
        return !!row.group?.collapsed && !this.filter.trim() && !this.typeFilter
    }

    iconOf (row: SessionTreeRow): string|undefined {
        if (row.kind === 'group') {
            return row.group?.icon ?? (row.group?.collapsed ? 'far fa-folder' : 'far fa-folder-open')
        }
        return row.profile?.icon ?? undefined
    }

    colorOf (row: SessionTreeRow): string|undefined {
        return (row.kind === 'group' ? row.group?.color : row.profile?.color) ?? undefined
    }

    // ------------------------------------------------------------- selection

    isSelected (row: SessionTreeRow): boolean {
        return row.kind === 'profile' && this.selection.has(row.key)
    }

    get selectedProfiles (): PartialProfile<Profile>[] {
        return this.rows.filter(r => r.kind === 'profile' && this.selection.has(r.key)).map(r => r.profile!)
    }

    onRowClick (row: SessionTreeRow, index: number, event: MouseEvent): void {
        event.preventDefault()
        this.cursor = index
        if (row.kind === 'heading') {
            if (row.key === 'h:active') {
                this.activeCollapsed = !this.activeCollapsed
                this.rebuildRows()
            }
            return
        }
        if (row.kind === 'group') {
            this.toggleGroupCollapse(row.group!)
            return
        }
        if (row.kind === 'session') {
            this.focusSession(row)
            return
        }
        if (event.shiftKey && this.anchor >= 0) {
            if (!event.ctrlKey && !event.metaKey) {
                this.selection.clear()
            }
            for (const i of rangeBetween(this.anchor, index)) {
                if (this.rows[i]?.kind === 'profile') {
                    this.selection.add(this.rows[i].key)
                }
            }
            return
        }
        if (event.ctrlKey || event.metaKey) {
            if (this.selection.has(row.key)) {
                this.selection.delete(row.key)
            } else {
                this.selection.add(row.key)
            }
        } else {
            this.selection.clear()
            this.selection.add(row.key)
        }
        this.anchor = index
    }

    onRowActivate (row: SessionTreeRow): void {
        if (row.kind === 'profile') {
            this.launchProfile(row.profile!)
        }
    }

    private focusSession (row: SessionTreeRow): void {
        if (!row.tab) {
            return
        }
        if (row.owner) {
            this.app.selectTab(row.owner)
            row.owner.focus(row.tab)
        } else {
            this.app.selectTab(row.tab)
        }
    }

    // ---------------------------------------------------------------- keyboard

    onTreeKey (event: KeyboardEvent): void {
        const row = this.rows[this.cursor] as SessionTreeRow|undefined
        const move = (to: number) => {
            this.cursor = Math.max(0, Math.min(this.rows.length - 1, to))
            if (!event.shiftKey) {
                this.anchor = this.cursor
            }
            this.revealCursor()
        }
        const page = Math.max(1, Math.floor((this.viewport?.getViewportSize() ?? 280) / ROW_HEIGHT) - 1)
        switch (event.key) {
            case 'ArrowDown': move(this.cursor + 1); break
            case 'ArrowUp': move(this.cursor - 1); break
            case 'PageDown': move(this.cursor + page); break
            case 'PageUp': move(this.cursor - page); break
            case 'Home': move(0); break
            case 'End': move(this.rows.length - 1); break
            case 'ArrowRight':
                if (row?.kind === 'group' && row.group!.collapsed) {
                    this.toggleGroupCollapse(row.group!)
                } else {
                    move(this.cursor + 1)
                }
                break
            case 'ArrowLeft':
                if (row?.kind === 'group' && !row.group!.collapsed) {
                    this.toggleGroupCollapse(row.group!)
                } else if (row) {
                    const parent = this.rows.slice(0, this.cursor).reverse().findIndex(r => r.depth < row.depth)
                    if (parent >= 0) {
                        move(this.cursor - 1 - parent)
                    }
                }
                break
            case ' ':
                if (row?.kind === 'profile') {
                    if (this.selection.has(row.key)) {
                        this.selection.delete(row.key)
                    } else {
                        this.selection.add(row.key)
                    }
                }
                break
            case 'Enter':
                if (this.selection.size > 1) {
                    this.connect(this.selectedProfiles, this.settings.sequentialConnect ? 'sequential' : 'tabs')
                } else if (row?.kind === 'profile') {
                    this.launchProfile(row.profile!)
                } else if (row?.kind === 'group') {
                    this.toggleGroupCollapse(row.group!)
                } else if (row?.kind === 'session') {
                    this.focusSession(row)
                }
                break
            case 'Delete':
                this.deleteProfiles(this.targetsFor(row))
                break
            case 'F2':
                if (row?.kind === 'profile') {
                    this.editProfile(row.profile!)
                }
                break
            case 'Escape':
                this.selection.clear()
                break
            default:
                if ((event.ctrlKey || event.metaKey) && event.key.toLowerCase() === 'a') {
                    for (const r of this.rows) {
                        if (r.kind === 'profile') {
                            this.selection.add(r.key)
                        }
                    }
                } else if (event.key === '/' || (event.ctrlKey || event.metaKey) && event.key.toLowerCase() === 'f') {
                    this.focusSearch()
                } else {
                    return
                }
        }
        if (event.shiftKey && ['ArrowDown', 'ArrowUp', 'PageDown', 'PageUp', 'Home', 'End'].includes(event.key) && this.anchor >= 0) {
            this.selection.clear()
            for (const i of rangeBetween(this.anchor, this.cursor)) {
                if (this.rows[i]?.kind === 'profile') {
                    this.selection.add(this.rows[i].key)
                }
            }
        }
        event.preventDefault()
        event.stopPropagation()
    }

    onSearchKey (event: KeyboardEvent): void {
        if (event.key === 'Escape') {
            this.filter = ''
            this.rebuildRows()
        } else if (event.key === 'ArrowDown' || event.key === 'Enter') {
            const first = this.rows.findIndex(r => r.kind === 'profile')
            if (first >= 0) {
                this.cursor = first
                this.anchor = first
                if (event.key === 'Enter') {
                    this.launchProfile(this.rows[first].profile!)
                } else {
                    this.viewport?.elementRef.nativeElement.focus()
                    this.revealCursor()
                }
            }
        } else {
            return
        }
        event.preventDefault()
        event.stopPropagation()
    }

    private revealCursor (): void {
        const viewport = this.viewport
        if (!viewport || this.cursor < 0) {
            return
        }
        const top = viewport.measureScrollOffset()
        const height = viewport.getViewportSize()
        const offset = this.cursor * ROW_HEIGHT
        if (offset < top) {
            viewport.scrollToOffset(offset)
        } else if (offset + ROW_HEIGHT > top + height) {
            viewport.scrollToOffset(offset + ROW_HEIGHT - height)
        }
    }

    focusSearch (): void {
        this.expanded = true
        setTimeout(() => {
            this.searchInput?.nativeElement.focus()
            this.searchInput?.nativeElement.select()
        })
    }

    // ----------------------------------------------------------------- actions

    async launchProfile<P extends Profile> (profile: PartialProfile<P>): Promise<any> {
        return this.profilesService.launchProfile(profile)
    }

    /**
     * Connect several profiles: in tabs, tiled into one tab (a grid), or one after
     * another (each waits for the previous session to open, to avoid authentication storms).
     */
    async connect (profiles: PartialProfile<Profile>[], mode: 'tabs' | 'tiled' | 'sequential'): Promise<void> {
        if (!profiles.length) {
            return
        }
        if (mode === 'tabs' || profiles.length === 1) {
            for (const profile of profiles) {
                await this.launchProfile(profile)
            }
            return
        }
        if (mode === 'sequential') {
            for (const profile of profiles) {
                const tab = await this.profilesService.openNewTabForProfile(profile)
                const state = { closed: false }
                const isClosed = () => state.closed
                tab?.destroyed$.subscribe(() => {
                    state.closed = true
                })
                const started = Date.now()
                while (tab && !isClosed() && Date.now() - started < 15000 && !(tab as any).session?.open) {
                    await new Promise(resolve => setTimeout(resolve, 250))
                }
            }
            return
        }
        const panes: BaseTabComponent[] = []
        for (const profile of profiles) {
            const params = await this.profilesService.newTabParametersForProfile(profile)
            if (params) {
                panes.push(this.tabsService.create(params))
            }
        }
        if (!panes.length) {
            return
        }
        const split = this.tabsService.create({ type: SplitTabComponent })
        // the split only finishes adding once its view exists, so show it first
        const first = split.addTab(panes[0], null, 'r')
        this.app.addTabRaw(split)
        this.app.selectTab(split)
        await first
        for (let i = 1; i < panes.length; i++) {
            const { relative, side } = gridPlacement(i, panes.length)
            await split.addTab(panes[i], panes[relative], side)
        }
    }

    private targetsFor (row: SessionTreeRow|undefined): PartialProfile<Profile>[] {
        if (row?.kind === 'profile' && !this.selection.has(row.key)) {
            return [row.profile!]
        }
        return this.selectedProfiles
    }

    private isEditable (profile: PartialProfile<Profile>): boolean {
        return !profile.isBuiltin && !profile.isTemplate && this.config.store.profiles.some(p => p.id === profile.id)
    }

    async duplicateProfiles (profiles: PartialProfile<Profile>[]): Promise<void> {
        for (const profile of profiles) {
            const copy = deepClone({ ...profile })
            delete copy.id
            delete copy.isBuiltin
            delete copy.isTemplate
            copy.name = `${profile.name} (copy)`
            await this.profilesService.newProfile(copy)
        }
        await this.config.save()
    }

    async moveProfiles (profiles: PartialProfile<Profile>[], groupId: string): Promise<void> {
        let moved = 0
        for (const profile of profiles) {
            const stored = this.config.store.profiles.find(p => p.id === profile.id)
            if (!stored || !this.isEditable(profile)) {
                continue
            }
            if (groupId === 'ungrouped') {
                delete stored.group
            } else {
                stored.group = groupId
            }
            moved++
        }
        if (moved) {
            await this.config.save()
        }
        if (moved < profiles.length) {
            this.notifications.notice(this.translate.instant('Built-in and imported profiles stay where they are'))
        }
    }

    async deleteProfiles (profiles: PartialProfile<Profile>[]): Promise<void> {
        const deletable = profiles.filter(p => this.isEditable(p))
        if (!deletable.length) {
            return
        }
        const names = deletable.slice(0, 5).map(p => p.name).join(', ') + (deletable.length > 5 ? '…' : '')
        if ((await this.platform.showMessageBox({
            type: 'warning',
            message: deletable.length === 1
                ? this.translate.instant('Delete "{name}"?', { name: deletable[0].name })
                : this.translate.instant('Delete {count} profiles?', { count: deletable.length }),
            detail: names,
            buttons: [this.translate.instant('Delete'), this.translate.instant('Keep')],
            defaultId: 1,
            cancelId: 1,
        })).response !== 0) {
            return
        }
        for (const profile of deletable) {
            await this.profilesService.deleteProfile(profile)
        }
        this.selection.clear()
        await this.config.save()
    }

    private editableGroups (): { id: string, path: string }[] {
        const out: { id: string, path: string }[] = [{ id: 'ungrouped', path: this.translate.instant('Ungrouped') }]
        const walk = (list: Group[]) => {
            for (const g of list) {
                if (g.editable && g.id !== 'ungrouped') {
                    out.push({ id: g.id, path: this.groupPaths.get(g.id) ?? g.name })
                }
                walk((g.children ?? []) as Group[])
            }
        }
        walk(this.rootGroups)
        return out
    }

    async onRowContextMenu (row: SessionTreeRow, index: number, event: MouseEvent): Promise<void> {
        event.preventDefault()
        this.cursor = index
        if (row.kind === 'group') {
            return this.groupContextMenu(row.group!, event)
        }
        if (row.kind === 'session') {
            const profile = (row.tab as any)?.profile as PartialProfile<Profile>|undefined
            const saveItems: MenuItemOptions[] = []
            if (this.isUnsavedSession(row)) {
                saveItems.push({ type: 'normal', label: this.translate.instant('Save connection…'), click: () => this.saveSession(row) })
            } else if (profile && this.profilesService.isSavedProfile(profile)) {
                saveItems.push({ type: 'normal', label: this.translate.instant('Edit connection…'), click: () => this.profilesService.editSavedProfile(profile) })
            }
            this.platform.popupContextMenu([
                { type: 'normal', label: this.translate.instant('Go to session'), click: () => this.focusSession(row) },
                ...saveItems,
                { type: 'normal', label: this.translate.instant('Close'), click: () => row.tab && (row.owner ? row.owner.removeTab(row.tab) : this.app.closeTab(row.tab, true)) },
            ], event)
            return
        }
        if (row.kind !== 'profile') {
            return
        }
        if (!this.selection.has(row.key)) {
            this.selection.clear()
            this.selection.add(row.key)
            this.anchor = index
        }
        const profiles = this.selectedProfiles
        const editable = profiles.filter(p => this.isEditable(p))
        const n = profiles.length
        const items: MenuItemOptions[] = [
            {
                type: 'normal',
                label: n > 1 ? this.translate.instant('Connect {count} in tabs', { count: n }) : this.translate.instant('Connect'),
                click: () => this.connect(profiles, 'tabs'),
            },
        ]
        if (n > 1) {
            items.push(
                { type: 'normal', label: this.translate.instant('Connect {count} tiled', { count: n }), click: () => this.connect(profiles, 'tiled') },
                { type: 'normal', label: this.translate.instant('Connect one after another'), click: () => this.connect(profiles, 'sequential') },
            )
        }
        items.push({ type: 'separator' })
        if (n === 1) {
            items.push({
                type: 'normal',
                label: this.translate.instant('Edit profile'),
                click: () => this.editProfile(profiles[0]),
                enabled: this.isEditable(profiles[0]),
            })
        }
        items.push({ type: 'normal', label: n > 1 ? this.translate.instant('Duplicate {count}', { count: n }) : this.translate.instant('Duplicate'), click: () => this.duplicateProfiles(profiles) })
        if (editable.length) {
            items.push({
                type: 'submenu',
                label: this.translate.instant('Move to folder'),
                submenu: this.editableGroups().map(g => ({
                    type: 'normal' as const,
                    label: g.path,
                    click: () => this.moveProfiles(editable, g.id),
                })),
            })
        }
        const host = profiles[0].options?.host
        if (n === 1 && host) {
            items.push({ type: 'normal', label: this.translate.instant('Copy host'), click: () => this.platform.setClipboard({ text: host }) })
        }
        // next to the one clicked: in its folder (saved connections only; built-in ones have none)
        const folder = n === 1 && this.isEditable(profiles[0]) ? profiles[0].group : undefined
        items.push(
            { type: 'separator' },
            { type: 'normal', label: this.translate.instant('New connection in this folder…'), click: () => this.newConnection(folder) },
        )
        if (editable.length) {
            items.push(
                { type: 'separator' },
                { type: 'normal', label: editable.length > 1 ? this.translate.instant('Delete {count}', { count: editable.length }) : this.translate.instant('Delete'), click: () => this.deleteProfiles(editable) },
            )
        }
        this.platform.popupContextMenu(items, event)
    }

    /** Right-click on the tree's empty space (a row's own menu comes first) */
    onTreeContextMenu (event: MouseEvent): void {
        if (event.defaultPrevented) {
            return
        }
        event.preventDefault()
        this.platform.popupContextMenu([
            { type: 'normal', label: this.translate.instant('New connection…'), click: () => this.newConnection() },
            { type: 'normal', label: this.translate.instant('New folder…'), click: () => this.newFolder() },
            { type: 'separator' },
            { type: 'normal', label: this.translate.instant('Import sessions…'), click: () => this.importSessions() },
        ], event)
    }

    async newFolder (): Promise<void> {
        const modal = this.ngbModal.open(PromptModalComponent)
        modal.componentInstance.prompt = this.translate.instant('Folder name')
        const name = ((await modal.result.catch(() => null))?.value ?? '').trim()
        if (!name) {
            return
        }
        await this.profilesService.newProfileGroup({ id: '', name })
        await this.config.save()
    }

    async groupContextMenu (group: Group, event: MouseEvent): Promise<void> {
        event.preventDefault()
        const all: PartialProfile<Profile>[] = []
        const collect = (g: Group) => {
            all.push(...g.profiles ?? [])
            for (const c of (g.children ?? []) as Group[]) {
                collect(c)
            }
        }
        collect(group)
        this.platform.popupContextMenu([
            {
                type: 'normal',
                label: this.translate.instant('New connection in this folder…'),
                click: () => this.newConnection(group.editable && group.id ? group.id : undefined),
            },
            { type: 'separator' },
            {
                type: 'normal',
                label: group.collapsed ? this.translate.instant('Expand group') : this.translate.instant('Collapse group'),
                click: () => this.toggleGroupCollapse(group),
            },
            { type: 'separator' },
            { type: 'normal', label: this.translate.instant('Connect all ({count}) in tabs', { count: all.length }), click: () => this.connect(all, 'tabs'), enabled: all.length > 0 },
            { type: 'normal', label: this.translate.instant('Connect all tiled'), click: () => this.connect(all, 'tiled'), enabled: all.length > 1 },
            { type: 'normal', label: this.translate.instant('Connect all one after another'), click: () => this.connect(all, 'sequential'), enabled: all.length > 1 },
            { type: 'separator' },
            {
                type: 'normal',
                label: this.translate.instant('Edit group'),
                click: () => this.editProfileGroup(group),
                enabled: group.editable,
            },
        ], event)
    }

    // ---------------------------------------------------------- drag and drop

    onDragStart (row: SessionTreeRow, event: DragEvent): void {
        if (row.kind !== 'profile' || !event.dataTransfer) {
            return
        }
        const keys = this.selection.has(row.key) ? [...this.selection] : [row.key]
        event.dataTransfer.setData(DRAG_TYPE, JSON.stringify(keys))
        event.dataTransfer.effectAllowed = 'move'
    }

    private canDropOn (row: SessionTreeRow): boolean {
        return row.kind === 'group' && (row.group!.editable === true || row.group!.id === 'ungrouped')
    }

    onDragOver (row: SessionTreeRow, event: DragEvent): void {
        if (this.canDropOn(row) && event.dataTransfer?.types.includes(DRAG_TYPE)) {
            event.preventDefault()
            event.dataTransfer.dropEffect = 'move'
            this.dropTarget = row
        }
    }

    onDragLeave (row: SessionTreeRow): void {
        if (this.dropTarget === row) {
            this.dropTarget = null
        }
    }

    async onDrop (row: SessionTreeRow, event: DragEvent): Promise<void> {
        this.dropTarget = null
        const data = event.dataTransfer?.getData(DRAG_TYPE)
        if (!data || !this.canDropOn(row)) {
            return
        }
        event.preventDefault()
        const keys = new Set<string>(JSON.parse(data))
        const profiles = this.rows.filter(r => r.kind === 'profile' && keys.has(r.key)).map(r => r.profile!)
        await this.moveProfiles(profiles, row.group!.id)
    }

    // ----------------------------------------------------- panel and settings

    get savedFilters (): SavedFilter[] {
        return this.settings.savedFilters ?? []
    }

    applySavedFilter (f: SavedFilter): void {
        this.filter = f.query
        this.typeFilter = f.type
        this.rebuildRows()
    }

    async saveCurrentFilter (): Promise<void> {
        if (!this.filter.trim() && !this.typeFilter) {
            return
        }
        const modal = this.ngbModal.open(PromptModalComponent)
        modal.componentInstance.prompt = this.translate.instant('Name for this filter')
        modal.componentInstance.value = this.filter.trim() || this.typeFilter
        const name = (await modal.result.catch(() => null))?.value?.trim()
        if (!name) {
            return
        }
        this.config.store.sessionManager.savedFilters = [
            ...this.savedFilters.filter(f => f.name !== name),
            { name, query: this.filter.trim(), type: this.typeFilter },
        ]
        await this.config.save()
    }

    async removeSavedFilter (f: SavedFilter, event: MouseEvent): Promise<void> {
        event.stopPropagation()
        this.config.store.sessionManager.savedFilters = this.savedFilters.filter(x => x.name !== f.name)
        await this.config.save()
    }

    toggleActiveSessions (): void {
        this.config.store.sessionManager.showActiveSessions = this.settings.showActiveSessions === false
        this.config.save()
    }

    toggleDock (): void {
        this.config.store.sessionManager.dock = this.dockRight ? 'left' : 'right'
        this.config.save()
    }

    toggleAutoHide (): void {
        this.config.store.sessionManager.autoHide = !this.autoHide
        this.expanded = false
        this.config.save()
    }

    collapseAll (): void {
        const state: Record<string, boolean> = {}
        const walk = (list: Group[]) => {
            for (const g of list) {
                g.collapsed = true
                state[g.id] = true
                walk((g.children ?? []) as Group[])
            }
        }
        walk(this.rootGroups)
        window.localStorage.profileGroupCollapsed = JSON.stringify(state)
        this.rebuildRows()
    }

    importSessions (): void {
        this.commands.run('ghostshell:import-sessions', {})
    }

    @HostListener('mouseenter')
    onMouseEnter (): void {
        if (this.collapseTimer) {
            clearTimeout(this.collapseTimer)
            this.collapseTimer = null
        }
        if (this.autoHide) {
            this.expanded = true
        }
    }

    @HostListener('mouseleave')
    onMouseLeave (): void {
        if (!this.autoHide || this.panelIsResizing) {
            return
        }
        this.collapseTimer = setTimeout(() => {
            if (!this.element.nativeElement.contains(document.activeElement)) {
                this.expanded = false
            }
        }, 400)
    }

    @HostListener('focusout')
    onFocusOut (): void {
        if (this.autoHide) {
            setTimeout(() => {
                if (!this.element.nativeElement.matches(':hover') && !this.element.nativeElement.contains(document.activeElement)) {
                    this.expanded = false
                }
            })
        }
    }

    // ---------------------------------------------------------------- editing

    /** New connection, saved into `group` when given; the tree reloads from the config */
    async newConnection (group?: string): Promise<void> {
        await this.profilesService.newConnection({ group })
    }

    /** An open session whose connection is not saved (a quick connect); built-in shells are not */
    isUnsavedSession (row: SessionTreeRow): boolean {
        const profile = (row.tab as any)?.profile as PartialProfile<Profile>|undefined
        return !!profile?.type && !profile.isBuiltin && !this.profilesService.isSavedProfile(profile)
            && !!this.profilesService.providerForProfile(profile)
    }

    async saveSession (row: SessionTreeRow): Promise<void> {
        const profile = (row.tab as any)?.profile as PartialProfile<Profile>|undefined
        if (profile) {
            await this.profilesService.saveSessionProfile(profile)
            this.rebuildRows()
        }
    }

    private async editProfile (profile: PartialProfile<Profile>): Promise<void> {
        const { EditProfileModalComponent } = window['ghostshellSettings']
        const modal = this.ngbModal.open(EditProfileModalComponent, { size: 'lg' })
        const provider = this.profilesService.providerForProfile(profile)
        if (!provider) {
            throw new Error('Cannot edit a profile without a provider')
        }
        modal.componentInstance.partialProfile = deepClone({ ...profile })
        modal.componentInstance.profileProvider = provider
        const result = await modal.result.catch(() => null)
        if (!result) {
            return
        }
        result.type = provider.id
        await this.profilesService.writeProfile(result)
        await this.config.save()
    }

    private async editProfileGroup (group: Group): Promise<void> {
        const { EditProfileGroupModalComponent } = window['ghostshellSettings']
        const modal = this.ngbModal.open(EditProfileGroupModalComponent, { size: 'lg' })
        modal.componentInstance.group = deepClone(group)
        modal.componentInstance.providers = this.profilesService.getProviders()
        const result: PartialProfileGroup<ProfileGroup & { group: Group, provider?: ProfileProvider<Profile> }> | null = await modal.result.catch(() => null)
        if (!result?.group) {
            return
        }
        if (result.provider) {
            return this.editProfileGroupDefaults(result.group, result.provider)
        }
        delete result.group.collapsed
        delete result.group.children
        await this.profilesService.writeProfileGroup(result.group)
        await this.config.save()
    }

    private async editProfileGroupDefaults (group: Group, provider: ProfileProvider<Profile>): Promise<void> {
        const { EditProfileModalComponent } = window['ghostshellSettings']
        const modal = this.ngbModal.open(EditProfileModalComponent, { size: 'lg' })
        const model = group.defaults?.[provider.id] ?? {}
        model.type = provider.id
        modal.componentInstance.profile = Object.assign({}, model)
        modal.componentInstance.profileProvider = provider
        modal.componentInstance.defaultsMode = 'group'
        const result = await modal.result.catch(() => null)
        if (result) {
            for (const k in model) {
                // eslint-disable-next-line @typescript-eslint/no-dynamic-delete
                delete model[k]
            }
            Object.assign(model, result)
            if (!group.defaults) {
                group.defaults = {}
            }
            group.defaults[provider.id] = model
        }
        return this.editProfileGroup(group)
    }

    // --------------------------------------------------------------- resizing

    startResize (event: MouseEvent): void {
        this.panelIsResizing = true
        this.panelStartX = event.clientX
        this.panelStartWidth = this.panelWidth
        event.preventDefault()
    }

    @HostListener('document:mousemove', ['$event'])
    onMouseMove (event: MouseEvent): void {
        if (!this.panelIsResizing) {
            return
        }
        const delta = (event.clientX - this.panelStartX) * (this.dockRight ? -1 : 1)
        this.panelWidth = Math.min(Math.max(this.panelMinWidth, this.panelStartWidth + delta), this.panelMaxWidth)
        window.localStorage.profileTreeWidth = this.panelWidth
    }

    @HostListener('document:mouseup')
    stopResize (): boolean {
        this.panelIsResizing = false
        return true
    }

    /** Auto-hide keeps a thin strip in the layout; the panel opens over the content */
    @HostBinding('style.width.px')
    get hostWidth (): number {
        return this.autoHide ? 8 : this.panelInternalWidth
    }

    get panelWidth (): number {
        return this.panelInternalWidth
    }

    set panelWidth (value: number) {
        this.panelInternalWidth = value
    }

    // ------------------------------------------------------------ collapsing

    toggleGroupCollapse (group: Group): void {
        group.collapsed = !group.collapsed
        const state = JSON.parse(window.localStorage.profileGroupCollapsed ?? '{}')
        state[group.id] = group.collapsed
        window.localStorage.profileGroupCollapsed = JSON.stringify(state)
        this.rebuildRows()
    }
}
