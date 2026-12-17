import { Injectable } from '@angular/core'
import { AppService, BaseTabComponent, ConfigService, HotkeysService, SelectorOption, SelectorService, SplitTabComponent } from 'ghostshell-core'

const PREVIEW_LINES = 5
const MAX_SHOWN = 14

function escapeHtml (text: string): string {
    return text.replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', '\'': '&#39;' })[c]!)
}

/** The pane a tab shows: the focused pane of a split */
function paneOf (tab: BaseTabComponent): BaseTabComponent {
    return tab instanceof SplitTabComponent ? tab.getFocusedTab() ?? tab.getAllTabs()[0] ?? tab : tab
}

/** The last lines of a terminal pane's screen, as a text thumbnail */
export function previewLines (pane: unknown, count = PREVIEW_LINES): string[] {
    const buffer = (pane as any)?.frontend?.xterm?.buffer?.active
    if (!buffer) {
        return []
    }
    const out: string[] = []
    for (let row = buffer.length - 1; row >= 0 && out.length < count; row--) {
        const text = buffer.getLine(row)?.translateToString(true) ?? ''
        if (text.trim() || out.length) {
            out.unshift(text.slice(0, 80))
        }
    }
    return out
}

/**
 * Tab switcher (F-714): while Ctrl+Tab cycles tabs in most-recently-used order, an overlay
 * shows the recent tabs with a text thumbnail of each terminal; releasing the key closes it.
 * Tab search lists every tab and pane with fuzzy matching.
 */
@Injectable({ providedIn: 'root' })
export class TabSwitcherService {
    private overlay: HTMLElement|null = null

    constructor (
        private app: AppService,
        private config: ConfigService,
        private selector: SelectorService,
        hotkeys: HotkeysService,
    ) {
        hotkeys.hotkey$.subscribe(hotkey => {
            if (hotkey === 'next-mru-tab' || hotkey === 'previous-mru-tab') {
                // after AppService has stepped to the tab
                setTimeout(() => this.show())
            }
            if (hotkey === 'ghostshell-tab-search') {
                this.search()
            }
        })
        document.addEventListener('keyup', e => {
            if (['Control', 'Meta', 'Alt', 'Shift'].includes(e.key)) {
                this.hide()
            }
        }, true)
        window.addEventListener('blur', () => this.hide())
    }

    private get enabled (): boolean {
        return this.config.store.power?.tabSwitcher?.overlay !== false
    }

    show (): void {
        if (!this.enabled || this.app.mruTabs.length < 2) {
            return
        }
        const started = performance.now()
        if (!this.overlay) {
            this.overlay = document.createElement('div')
            this.overlay.className = 'gs-tab-switcher'
            this.overlay.setAttribute('role', 'listbox')
            this.overlay.setAttribute('aria-label', 'Recent tabs')
            document.body.appendChild(this.overlay)
        }
        const active = this.app.activeTab
        const items = this.app.mruTabs.slice(0, MAX_SHOWN).map(tab => {
            const pane: any = paneOf(tab)
            const session = pane.session
            const state = session ? session.open ? 'open' : 'closed' : 'none'
            const lines = previewLines(pane)
            const title = tab.customTitle || tab.title || 'Tab'
            return `<div class="gs-tab-switcher-item${tab === active ? ' active' : ''}" role="option" aria-selected="${tab === active}">
                <div class="gs-tab-switcher-title"><span class="gs-tab-switcher-state" data-state="${state}"></span>${tab.icon ? `<i class="${escapeHtml(tab.icon)}"></i>` : ''}<span>${escapeHtml(title)}</span></div>
                ${lines.length ? `<pre class="gs-tab-switcher-preview">${escapeHtml(lines.join('\n'))}</pre>` : '<div class="gs-tab-switcher-preview empty"></div>'}
            </div>`
        })
        this.overlay.innerHTML = items.join('')
        this.overlay.dataset.renderMs = (performance.now() - started).toFixed(1)
        this.overlay.querySelector('.active')?.scrollIntoView({ block: 'nearest' })
    }

    hide (): void {
        this.overlay?.remove()
        this.overlay = null
    }

    /** Every tab and split pane, searchable by title, profile and host */
    async search (): Promise<void> {
        const options: SelectorOption<void>[] = []
        for (const tab of this.app.tabs) {
            const panes = tab instanceof SplitTabComponent ? tab.getAllTabs() : [tab]
            for (const pane of panes) {
                const profile: any = (pane as any).profile
                const where = profile?.options?.host ? `${profile.options.user ? `${profile.options.user}@` : ''}${profile.options.host}` : ''
                options.push({
                    name: pane.customTitle || pane.title || 'Tab',
                    description: [panes.length > 1 ? `in ${tab.customTitle || tab.title}` : '', profile?.name !== pane.title ? profile?.name : '', where].filter(Boolean).join(' · '),
                    icon: pane.icon ?? undefined,
                    color: tab.color ?? undefined,
                    callback: () => {
                        this.app.selectTab(tab)
                        if (tab instanceof SplitTabComponent && pane !== tab) {
                            tab.focus(pane)
                        }
                    },
                })
            }
        }
        await this.selector.show('Tabs', options).catch(() => null)
    }
}
