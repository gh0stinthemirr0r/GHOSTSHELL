import { Injectable, NgZone } from '@angular/core'
import { ConfigService } from 'ghostshell-core'
import { BaseTerminalTabComponent, TerminalDecorator } from 'ghostshell-terminal'
import { SSHTabComponent } from 'ghostshell-ssh'
import { SshHud } from './sshHud'

/** Attaches the remote monitoring HUD (F-601) to SSH terminals */
@Injectable()
export class HudDecorator extends TerminalDecorator {
    private huds = new Map<BaseTerminalTabComponent<any>, SshHud>()

    constructor (
        private config: ConfigService,
        private zone: NgZone,
    ) {
        super()
    }

    attach (terminal: BaseTerminalTabComponent<any>): void {
        if (!(terminal instanceof SSHTabComponent)) {
            return
        }
        const hud = new SshHud(terminal, this.config, this.zone)
        this.huds.set(terminal, hud)
        hud.attach()
    }

    detach (terminal: BaseTerminalTabComponent<any>): void {
        this.huds.get(terminal)?.detach()
        this.huds.delete(terminal)
        super.detach(terminal)
    }
}
