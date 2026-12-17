import * as fs from 'fs'
import { Injectable } from '@angular/core'
import { MenuItemOptions, NotificationsService, TranslateService } from 'ghostshell-core'
import { BaseTerminalTabComponent, TerminalContextMenuItemProvider } from 'ghostshell-terminal'
import { TerminalTabComponent } from 'ghostshell-local'
import { ElectronService } from './services/electron.service'

/** @hidden */
@Injectable()
export class ExportTerminalContextMenu extends TerminalContextMenuItemProvider {
    weight = 0

    constructor (
        private electron: ElectronService,
        private notifications: NotificationsService,
        private translate: TranslateService,
    ) {
        super()
    }

    async getItems (tab: BaseTerminalTabComponent<any>): Promise<MenuItemOptions[]> {
        const items: MenuItemOptions[] = [
            {
                label: this.translate.instant('Export to file'),
                click: async () => {
                    const frontend = tab.frontend
                    if (!frontend) {
                        return
                    }
                    const result = await this.electron.dialog.showSaveDialog({
                        defaultPath: 'terminal.txt',
                    })
                    if (!result.filePath) {
                        return
                    }
                    frontend.selectAll()
                    const content = frontend.getSelection()
                    frontend.clearSelection()
                    await fs.promises.writeFile(result.filePath, content)
                    this.notifications.info(this.translate.instant('Saved to {path}', { path: result.filePath }))
                },
            },
        ]
        const session = tab instanceof TerminalTabComponent ? tab.session : null
        const id = session?.getID()
        if (id) {
            const invoke = (action: string) => this.electron.ipcRenderer.invoke('pty:observer', id, action)
            const actor = await invoke('status').catch(() => null)
            const update = async () => {
                const host = tab.content?.nativeElement as HTMLElement|undefined
                if (!host || tab.session !== session) { return }
                const previous = host.querySelector('.gs-observer-indicator')
                const state = await invoke('indicator').catch(() => null)
                if (!state?.actor || tab.session !== session) { previous?.remove(); return }
                const chip = (previous ?? document.createElement('button')) as HTMLButtonElement
                chip.className = 'gs-observer-indicator'
                chip.style.cssText = 'position:absolute;top:4px;right:53px;z-index:12;background:#fce262;color:#14111c;border:0;border-radius:5px;font:600 12px monospace;padding:5px 10px;max-width:65%;white-space:nowrap;overflow:hidden;text-overflow:ellipsis'
                chip.textContent = 'Revoke · ' + state.actor + ' · ' + Math.floor(state.seconds / 60) + ':' + String(state.seconds % 60).padStart(2, '0')
                chip.onclick = async () => { await invoke('revoke'); chip.remove() }
                if (!previous) { host.appendChild(chip) }
                setTimeout(() => { if (chip.isConnected) { update() } }, 1000)
            }
            items.push({
                label: actor ? `Revoke local observer · ${actor}` : 'Open a local read-only observer…',
                click: async () => {
                    try { await invoke(actor ? 'revoke' : 'invite'); await update() } catch (e) { this.notifications.error(String(e)) }
                },
            })
            if (!actor) {
                items.push({
                    label: 'Run signed output extension…',
                    click: async () => {
                        try { await invoke('extension'); await update() } catch (e) { this.notifications.error(String(e)) }
                    },
                })
            }
        }
        return items
    }
}
