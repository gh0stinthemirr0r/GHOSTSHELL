import { Injectable } from '@angular/core'
import { BaseTerminalTabComponent } from '../api/baseTerminalTab.component'
import { Subscription } from 'rxjs'
import { ReferenceMode } from '../referenceMode'
import { SplitTabComponent, TranslateService, AppService, HotkeysService, PlatformService, NotificationsService, connectionResource, requireManagedAccess } from 'ghostshell-core'

type Terminal = BaseTerminalTabComponent<any>

function reviewedContext (tab: Terminal): string {
    const p = tab.profile
    const i = p?.inventory
    return JSON.stringify([p?.name, p?.environment, i?.id, i?.name, i?.tenant, i?.site, i?.vrf,
        i?.environment, i?.address, i?.bastion, i?.retired])
}

interface BroadcastTarget {
    tab: Terminal
    session: Terminal['session']
    name: string
    resource: string
    context: string
}

interface Broadcast {
    targets: BroadcastTarget[]
    resources: string[]
    scope: string|null
}

@Injectable({ providedIn: 'root' })
export class MultifocusService {
    readonly reference = new ReferenceMode(connectionResource)
    private inputSubscription: Subscription|null = null
    private currentTab: BaseTerminalTabComponent<any>|null = null
    private warningElement: HTMLElement
    private reviewing = false
    private reviewed: Broadcast|null = null

    constructor (
        private app: AppService,
        hotkeys: HotkeysService,
        translate: TranslateService,
        private platform: PlatformService,
        private notifications: NotificationsService,
    ) {
        this.warningElement = document.createElement('div')
        this.warningElement.className = 'broadcast-status-warning'
        this.warningElement.innerText = translate.instant('Broadcast mode. Click anywhere to cancel.')
        this.warningElement.style.display = 'none'
        document.body.appendChild(this.warningElement)

        hotkeys.hotkey$.subscribe(hotkey => {
            switch (hotkey) {
                case 'reference-pane': {
                    const active = this.app.activeTab
                    const pane = active instanceof SplitTabComponent ? active.getFocusedTab() : active
                    if (pane instanceof BaseTerminalTabComponent) { this.selectWriter(pane) }
                    break
                }
                case 'exit-reference-mode':
                    this.reference.exit()
                    break
                case 'focus-all-tabs':
                    this.focusAllTabs()
                    break
                case 'pane-focus-all':
                    this.focusAllPanes()
                    break
            }
        })
    }

    selectWriter (tab: Terminal): void {
        if (this.reference.select(tab)) {
            this.cancel()
        } else {
            this.notifications.error('Choose a connected terminal for input')
        }
    }

    async start (currentTab: BaseTerminalTabComponent<any>, tabs: BaseTerminalTabComponent<any>[]): Promise<void> {
        if (this.inputSubscription || this.reviewing || !currentTab.frontend) { return }
        if (this.reference.active) {
            this.notifications.error('Exit reference mode before enabling live broadcast')
            return
        }
        const epoch = this.reference.epoch
        const frozen = Array.from(new Set([currentTab, ...tabs])).map(tab => {
            const p = tab.profile
            const context = [p?.name || tab.title, p?.options?.host || p?.options?.port, p?.inventory?.tenant, p?.inventory?.vrf, p?.environment || p?.inventory?.environment || 'environment unknown']
            return { tab, session: tab.session, name: context.filter(Boolean).join(' · '),
                resource: connectionResource(p || {}), context: reviewedContext(tab) }
        })
        this.reviewing = true
        const broadcast: Broadcast = { targets: frozen, resources: frozen.map(t => t.resource), scope: null }
        try {
            for (const [index, target] of frozen.entries()) {
                const decision = requireManagedAccess('change', target.resource)
                const scope = decision.source === 'local' ? null : JSON.stringify([decision.actor, decision.tenant, decision.source])
                if (index && scope !== broadcast.scope) { throw new Error('Broadcast policy identity changed. Review the targets again.') }
                broadcast.scope = scope
            }
            const choice = await this.platform.showMessageBox({
                type: 'warning', message: `Enable live keystrokes to ${frozen.length} terminals?`,
                detail: frozen.map(t => t.name).join('\n') + '\n\nEach keystroke goes to these sessions immediately. Use the Command Window to review a complete command first.',
                buttons: ['Enable live broadcast', 'Cancel'], defaultId: 1, cancelId: 1,
            })
            if (choice.response !== 0 || !currentTab.hasFocus || epoch !== this.reference.epoch) { return }
            this.checkTargets(broadcast)
        } catch (error) {
            this.notifications.error('Broadcast unavailable', String(error))
            return
        } finally { this.reviewing = false }
        this.reviewed = broadcast
        this.warningElement.textContent = `LIVE BROADCAST · ${frozen.length} terminals · Click a terminal to stop`
        this.warningElement.title = frozen.map(t => t.name).join('\n')
        this.warningElement.style.display = 'block'
        document.querySelector('app-root')!['style'].border = '5px solid red'
        if (currentTab.parent instanceof SplitTabComponent) {
            const parent = currentTab.parent
            parent._allFocusMode = true
            parent.layout()
        }

        this.currentTab = currentTab
        this.inputSubscription = currentTab.frontend?.input$.subscribe(data => {
            if (!this.canDeliver(broadcast)) { return }
            for (const { tab } of frozen) { if (tab !== currentTab) { tab.sendInput(data) } }
        }) ?? null
    }

    private checkTargets (broadcast: Broadcast): void {
        if (this.reference.active) { throw new Error('Reference mode is active') }
        for (const t of broadcast.targets) {
            if (!t.session?.open || t.tab.session !== t.session || connectionResource(t.tab.profile || {}) !== t.resource ||
                reviewedContext(t.tab) !== t.context) {
                throw new Error('A reviewed session or profile changed. Review the targets again.')
            }
        }
        // The main process also checks for new enrollment on unmanaged installations.
        // No grant or negative enrollment result is cached between input events.
        const result = require('electron').ipcRenderer.sendSync('managed:check-broadcast', broadcast.resources, broadcast.scope)
        if (!result || result.error || result.scope !== broadcast.scope) {
            throw new Error(result?.error || 'Broadcast authorization unavailable')
        }
    }

    private canDeliver (broadcast: Broadcast): boolean {
        if (broadcast !== this.reviewed) { return false }
        try { this.checkTargets(broadcast); return true }
        catch (error) {
            this.cancel()
            this.notifications.error('Live broadcast stopped', String(error))
            return false
        }
    }

    focusedTerminals (current: Terminal): Terminal[] {
        const broadcast = this.reviewed
        if (!broadcast || current !== this.currentTab || !this.canDeliver(broadcast)) { return [current] }
        return broadcast.targets.map(t => t.tab)
    }

    async paste (current: Terminal): Promise<void> {
        const broadcast = this.reviewed
        if (!broadcast || current !== this.currentTab || !this.canDeliver(broadcast)) {
            await current.paste()
            return
        }
        const secondary = broadcast.targets.filter(t => t.tab !== current)
        // Let the primary paste normally. Hold every secondary write until all paste
        // prompts have returned and the same reviewed set is still authorized.
        const [, pending] = await Promise.all([
            current.paste(),
            Promise.all(secondary.map(t => t.tab.preparePaste())),
        ])
        if (!this.canDeliver(broadcast)) { return }
        for (const send of pending) { send?.() }
    }

    cancel (): void {
        this.warningElement.style.display = 'none'
        document.querySelector('app-root')!['style'].border = 'none'

        if (!this.inputSubscription) {
            return
        }
        this.inputSubscription.unsubscribe()
        this.inputSubscription = null
        if (this.currentTab?.parent instanceof SplitTabComponent) {
            this.currentTab.parent._allFocusMode = false
            this.currentTab.parent.layout()
        }
        this.currentTab = null
        this.reviewed = null
    }

    focusAllTabs (): void {
        let currentTab = this.app.activeTab
        if (currentTab && currentTab instanceof SplitTabComponent) {
            currentTab = currentTab.getFocusedTab()
        }
        if (!currentTab || !(currentTab instanceof BaseTerminalTabComponent)) {
            return
        }
        const tabs = this.app.tabs
            .map((t => {
                if (t instanceof BaseTerminalTabComponent) {
                    return [t]
                } else if (t instanceof SplitTabComponent) {
                    return t.getAllTabs()
                        .filter(x => x instanceof BaseTerminalTabComponent)
                } else {
                    return []
                }
            }) as (_) => BaseTerminalTabComponent<any>[])
            .flat()
        this.start(currentTab, tabs)

    }

    focusAllPanes (): void {
        const currentTab = this.app.activeTab
        if (!currentTab || !(currentTab instanceof SplitTabComponent)) {
            return
        }

        const pane = currentTab.getFocusedTab()
        if (!pane || !(pane instanceof BaseTerminalTabComponent)) {
            return
        }
        const tabs = currentTab.getAllTabs().filter(t => t instanceof BaseTerminalTabComponent)
        // eslint-disable-next-line @typescript-eslint/no-unnecessary-type-assertion
        this.start(pane, tabs as any)
    }
}
