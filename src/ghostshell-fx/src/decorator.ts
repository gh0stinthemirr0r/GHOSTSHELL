import { Injectable } from '@angular/core'
import { ConfigService, NotificationsService } from 'ghostshell-core'
import { TerminalDecorator, BaseTerminalTabComponent } from 'ghostshell-terminal'
import { FxService } from './fx.service'
import { PaneFx } from './paneFx'

/** Attaches a GhostFX controller to every terminal pane */
@Injectable()
export class GhostFxDecorator extends TerminalDecorator {
    private panes = new Map<BaseTerminalTabComponent<any>, PaneFx>()

    constructor (
        private fx: FxService,
        private config: ConfigService,
        private notifications: NotificationsService,
    ) {
        super()
    }

    attach (terminal: BaseTerminalTabComponent<any>): void {
        const pane = new PaneFx(terminal, this.fx, this.config, this.notifications)
        this.panes.set(terminal, pane)
        pane.attach()
    }

    detach (terminal: BaseTerminalTabComponent<any>): void {
        this.panes.get(terminal)?.dispose()
        this.panes.delete(terminal)
        super.detach(terminal)
    }
}
