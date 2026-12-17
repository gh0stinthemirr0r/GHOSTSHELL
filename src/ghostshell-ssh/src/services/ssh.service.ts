import { Injectable } from '@angular/core'
import { ConfigService, HostAppService, Platform, PlatformService } from 'ghostshell-core'
import { SSHSession } from '../session/ssh'
import { externalTransferURI, needsException } from '../session/guards'

@Injectable({ providedIn: 'root' })
export class SSHService {
    private detectedWinSCPPath: string | null

    private constructor (
        private config: ConfigService,
        hostApp: HostAppService,
        private platform: PlatformService,
    ) {
        if (hostApp.platform === Platform.Windows) {
            this.detectedWinSCPPath = platform.getWinSCPPath()
        }
    }

    getWinSCPPath (): string|undefined {
        return this.detectedWinSCPPath ?? this.config.store.ssh.winSCPPath
    }

    async launchWinSCP (session: SSHSession): Promise<void> {
        const path = this.getWinSCPPath()
        if (!path || !session.open) { return }
        const global = this.config.store.ssh
        const p = session.profile.options
        if (session.managed || needsException(session.securityPolicy) || session.securityPolicy === 'quantum-strict' ||
            global.minimumPolicy || global.require256 || global.requirePQHost || global.requirePQUser || global.requirePQCA ||
            global.trustedHostCAs || global.revokedHostKeys || global.revokedUserKeys || p.hostCA || p.identitiesOnly ||
            p.requirePQHost || p.requirePQUser || p.requirePQCA || p.importReview?.length) {
            session.emitServiceMessage('This session requires built-in SFTP to preserve connection policy.')
            return
        }
        try {
            const uri = externalTransferURI(session.profile, session.authUsername ?? session.profile.options.user)
            const confirmation = await this.platform.showMessageBox({
                type: 'warning', message: 'Start a separate WinSCP connection?',
                detail: 'WinSCP verifies this host independently. GHOSTSHELL passes only the host, port and account. Use built-in SFTP to keep this session’s verified transport.',
                buttons: ['Cancel', 'Launch WinSCP'], defaultId: 0, cancelId: 0,
            })
            if (confirmation.response === 1 && session.open) { await this.platform.exec(path, [uri]) }
        } catch {
            session.emitServiceMessage('Cannot launch WinSCP for this route. Use the built-in SFTP panel.')
        }
    }
}
