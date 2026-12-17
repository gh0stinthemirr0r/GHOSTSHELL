import { Injectable } from '@angular/core'
import { ConfigService, NotificationsService, PlatformService, VaultService } from 'ghostshell-core'
import { TerminalDecorator, BaseTerminalTabComponent } from 'ghostshell-terminal'
import { PowerService } from './power.service'
import { PaneTools } from './paneTools'
import { PrintMiddleware, PrintService } from './printing/print.service'

/** Attaches session tools to every terminal */
@Injectable()
export class PowerDecorator extends TerminalDecorator {
    constructor (
        private power: PowerService,
        private config: ConfigService,
        private notifications: NotificationsService,
        private vault: VaultService,
        private platform: PlatformService,
        private print: PrintService,
    ) {
        super()
    }

    attach (terminal: BaseTerminalTabComponent<any>): void {
        const tools = new PaneTools(terminal, this.config, this.notifications, this.vault, text => this.platform.setClipboard({ text }), () => this.power.paneState(terminal))
        tools.attach()
        this.power.panes.set(terminal, tools)
        // pass-through printing (F-515): off unless enabled for this profile's folder or everywhere
        const bindPrint = (session: any) => {
            if (session?.middleware && this.print.passThroughFor(terminal)) {
                session.middleware.unshift(new PrintMiddleware(job => this.print.routeJob(job, terminal.title)))
            }
        }
        bindPrint(terminal.session)
        this.subscribeUntilDetached(terminal, terminal.sessionChanged$.subscribe(bindPrint))
    }

    detach (terminal: BaseTerminalTabComponent<any>): void {
        this.power.panes.get(terminal)?.dispose()
        this.power.panes.delete(terminal)
        super.detach(terminal)
    }
}
