import { Injectable } from '@angular/core'
import { ConfigService, PlatformService } from 'ghostshell-core'
import { TerminalDecorator, BaseTerminalTabComponent } from 'ghostshell-terminal'
import { GhostLineSession } from './overlay/ghostlineSession'
import { HistoryService } from './services/history.service'
import { ExecutablesService } from './services/executables.service'
import { GeneratorsService } from './services/generators.service'
import { GhostLineService } from './services/ghostline.service'

/**
 * Attach only to local terminals. Editing requires a matching CMD launch marker.
 */
@Injectable()
export class GhostLineDecorator extends TerminalDecorator {
    private sessions = new Map<BaseTerminalTabComponent<any>, GhostLineSession>()

    constructor (
        private config: ConfigService,
        private platform: PlatformService,
        private history: HistoryService,
        private executables: ExecutablesService,
        private generators: GeneratorsService,
        private registry: GhostLineService,
    ) {
        super()
        if (process.env.GHOSTSHELL_DEV) {
            // dev builds: inspect sessions from DevTools / the test driver
            (window as any).__ghostline = registry
        }
    }

    attach (terminal: BaseTerminalTabComponent<any>): void {
        if (process.platform !== 'win32' || terminal.profile?.type !== 'local') {
            return
        }
        const session = new GhostLineSession(terminal, this.config, this.platform, this.history, this.executables, this.generators)
        session.attach()
        this.sessions.set(terminal, session)
        this.registry.sessions.add(session)
    }

    detach (terminal: BaseTerminalTabComponent<any>): void {
        const session = this.sessions.get(terminal)
        if (session) {
            session.dispose()
            this.registry.sessions.delete(session)
            this.sessions.delete(terminal)
        }
        super.detach(terminal)
    }
}
