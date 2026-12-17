import { Injectable } from '@angular/core'
import { CommandProvider, Command, CommandContext, ConfigService, NotificationsService } from 'ghostshell-core'
import { HistoryService } from './services/history.service'

/** Command palette entries for GhostLine */
@Injectable()
export class GhostLineCommandProvider extends CommandProvider {
    constructor (
        private config: ConfigService,
        private history: HistoryService,
        private notifications: NotificationsService,
    ) {
        super()
    }

    async provide (_context: CommandContext): Promise<Command[]> {
        const overlay = (this.config.store.ghostline?.mode ?? 'overlay') !== 'off'
        return [
            {
                id: 'ghostline:toggle-overlay',
                label: overlay ? 'GhostLine: turn off (stock cmd.exe input)' : 'GhostLine: turn on Overlay Mode',
                run: async () => {
                    this.config.store.ghostline.mode = overlay ? 'off' : 'overlay'
                    this.config.save()
                },
            },
            {
                id: 'ghostline:toggle-suggestions',
                label: 'GhostLine: toggle autosuggestions',
                run: async () => {
                    this.config.store.ghostline.autosuggest.enabled = !this.config.store.ghostline.autosuggest.enabled
                    this.config.save()
                },
            },
            {
                id: 'ghostline:clear-history',
                label: 'GhostLine: clear command history',
                run: async () => {
                    await this.history.clear()
                    this.notifications.notice('GhostLine history cleared')
                },
            },
        ]
    }
}
