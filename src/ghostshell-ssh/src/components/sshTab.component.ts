import * as russh from 'russh'
import { marker as _ } from '@biesbjerg/ngx-translate-extract-marker'
import colors from 'ansi-colors'
import { Component, Injector, HostListener } from '@angular/core'
import { NgbModal } from '@ng-bootstrap/ng-bootstrap'
import { connectionResource, requireManagedAccess, GetRecoveryTokenOptions, Platform, ProfilesService, RecoveryToken } from 'ghostshell-core'
import { BaseTerminalTabComponent, ConnectableTerminalTabComponent } from 'ghostshell-terminal'
import { snapshotRoute } from '../session/guards'
import { SSHService } from '../services/ssh.service'
import { KeyboardInteractivePrompt, SSHSession } from '../session/ssh'
import { SSHPortForwardingModalComponent } from './sshPortForwardingModal.component'
import { SSHProfile } from '../api'
import { SSHShellSession } from '../session/shell'
import { SSHMultiplexerService } from '../services/sshMultiplexer.service'
import { SSHPolicyFloor, proxyCommandWarning } from '../securityPolicy'
import { RouteSecurity, assessRoute, ConnectionBadge, KeyExchangeState, connectionBadge, connectionDetails, connectionSummary, connectionWarning } from '../connectionSecurity'
import { ConnectionSecurityHop, ConnectionSecurityModalComponent } from './connectionSecurityModal.component'

/** @hidden */
@Component({
    selector: 'ssh-tab',
    template: `${BaseTerminalTabComponent.template} ${require('./sshTab.component.pug')}`,
    styles: [
        ...BaseTerminalTabComponent.styles,
        require('./sshTab.component.scss'),
    ],
    animations: BaseTerminalTabComponent.animations,
})
export class SSHTabComponent extends ConnectableTerminalTabComponent<SSHProfile> {
    Platform = Platform
    sshSession: SSHSession|null = null
    session: SSHShellSession|null = null
    sftpPanelVisible = false
    sftpPath = '/'
    enableToolbar = true
    activeKIPrompt: KeyboardInteractivePrompt|null = null

    constructor (
        injector: Injector,
        public ssh: SSHService,
        private ngbModal: NgbModal,
        private profilesService: ProfilesService,
        private sshMultiplexer: SSHMultiplexerService,
    ) {
        super(injector)
        this.sessionChanged$.subscribe(() => {
            this.activeKIPrompt = null
        })
    }

    ngOnInit (): void {
        this.subscribeUntilDestroyed(this.hotkeys.hotkey$, hotkey => {
            if (!this.hasFocus) {
                return
            }
            switch (hotkey) {
                case 'home':
                    this.sendInput('\x1bOH' )
                    break
                case 'end':
                    this.sendInput('\x1bOF' )
                    break
                case 'restart-ssh-session':
                    this.reconnect()
                    break
                case 'launch-winscp':
                    if (this.sshSession) {
                        this.ssh.launchWinSCP(this.sshSession)
                    }
                    break
                case 'open-sftp':
                    this.openSFTP()
                    break
            }
        })

        super.ngOnInit()
    }

    /** `policyFloor`: for a jump host, the policy of the connection that goes through it */
    async setupOneSession (injector: Injector, profile: SSHProfile, multiplex = true, policyFloor: SSHPolicyFloor|null = null, resolved?: SSHProfile[]): Promise<SSHSession> {
        if (!resolved) {
            const profiles = profile.options.jumpHost ? await this.profilesService.getProfiles() : []
            resolved = snapshotRoute(profile, id => {
                const matches = profiles.filter(p => p.id === id)
                return matches.length === 1 ? this.profilesService.getConfigProxyForProfile<SSHProfile>(matches[0]) : undefined
            })
        }
        profile = resolved[0]
        const access = requireManagedAccess('connect', connectionResource(profile))
        const reuseKey = await this.sshMultiplexer.getMultiplexerKey(profile, policyFloor?.policy ?? null)
        let session = this.sshMultiplexer.getSession(reuseKey)
        if (access.source !== 'local' || !multiplex || !session || !profile.options.reuseSession) {
            session = new SSHSession(injector, profile, policyFloor)

            if (profile.options.jumpHost) {
                const jumpConnection = resolved[1]

                if (!jumpConnection) {
                    throw new Error(`${profile.options.host}: jump host "${profile.options.jumpHost}" not found in your config`)
                }

                // the jump host's connection carries this one's login and destination, so it
                // never uses a weaker policy than this connection
                const jumpSession = await this.setupOneSession(
                    this.injector,
                    jumpConnection,
                    multiplex,
                    session.policyFloorForJumpHost,
                    resolved.slice(1),
                ).catch(async error => {
                    await session?.destroy()
                    throw error
                })
                session.jumpSession = jumpSession

                jumpSession.ref()
                session.willDestroy$.subscribe(() => jumpSession.unref())
                jumpSession.willDestroy$.subscribe(() => {
                    void session?.destroy()
                })

                if (!(jumpSession.ssh instanceof russh.AuthenticatedSSHClient)) {
                    throw new Error('Jump session is not authenticated yet somehow')
                }

                try {
                    session.jumpChannel = await jumpSession.ssh.openTCPForwardChannel({
                        addressToConnectTo: profile.options.host,
                        portToConnectTo: profile.options.port ?? 22,
                        originatorAddress: '127.0.0.1',
                        originatorPort: 0,
                    })
                } catch (err) {
                    await session.destroy()
                    this.notifications.error(
                        this.translate.instant(_('Could not set up port forward on {host}'), { host: jumpConnection.name }),
                        err.toString(),
                    )
                    throw err
                }
            }
        }

        this.attachSessionHandler(session.serviceMessage$, msg => {
            msg = msg.replace(/\n/g, '\r\n      ')
            this.write(`\r${colors.black.bgWhite(' SSH ')} ${msg}\r\n`)
        })

        this.attachSessionHandler(session.willDestroy$, () => {
            this.activeKIPrompt = null
        })

        this.attachSessionHandler(session.keyboardInteractivePrompt$, prompt => {
            this.activeKIPrompt = prompt
            setTimeout(() => {
                this.frontend?.scrollToBottom()
            })
        })

        if (!session.open) {
            this.write('\r\n' + colors.black.bgWhite(' SSH ') + ` Connecting to ${session.profile.name}\r\n`)

            this.startSpinner(this.translate.instant(_('Connecting')))

            try {
                await session.start()
            } catch (error) {
                await session.destroy()
                throw error
            } finally {
                this.stopSpinner()
            }

            this.sshMultiplexer.addSession(reuseKey, session)
        } else if (session.security) {
            // the connection's own messages went to the tab that opened it
            const summary = connectionSummary(session.security)
            const warning = connectionWarning(session.security)
            this.write(`\r${colors.black.bgWhite(' SSH ')} Sharing the open connection to ${session.profile.options.host}: ${summary}\r\n`)
            if (warning) {
                this.write(`\r${colors.black.bgWhite(' SSH ')} ${colors.yellow(warning)}\r\n`)
            }
        }

        return session
    }

    /** This tab's connection, then each jump host it goes through */
    get connectionChain (): SSHSession[] {
        const chain: SSHSession[] = []
        for (let s = this.sshSession; s && !chain.includes(s); s = s.jumpSession) {
            chain.push(s)
        }
        return chain
    }

    get routeSecurity (): RouteSecurity|null {
        const chain = this.connectionChain
        if (!this.session?.open || !chain.length || chain.some(s => !s.open)) { return null }
        return assessRoute(chain.map(s => s.security), chain.some(s => !!s.profile.options.proxyCommand),
            chain[0].authUsername ?? '', chain[0].profile.options.host)
    }

    get keyExchangeState (): KeyExchangeState|null {
        switch (this.routeSecurity?.state) {
            case 'hybrid': case 'pq': return 'post-quantum'
            case 'classical': case 'mixed': return 'classical'
            case 'unknown': return 'unknown'
            default: return null
        }
    }

    get connectionBadge (): ConnectionBadge|null { return this.routeSecurity }

    get connectionTooltip (): string {
        return this.connectionChain
            .filter(s => s.security)
            .map((s, i) => `${i ? `Jump host ${s.profile.options.host}: ` : ''}${connectionSummary(s.security!)}`)
            .join('\n') + '\nClick for details'
    }

    /** Policy, negotiated algorithms and warnings for every hop of this tab's connection */
    showConnectionSecurity (): void {
        const hops: ConnectionSecurityHop[] = this.connectionChain.map((s, i) => {
            const lines = s.security ? connectionDetails(s.security) : ['Not connected']
            if (s.securityPolicy.endsWith('legacy')) {
                const p = s.profile.options
                lines.push('Exception ' + p.exceptionAlgorithms + ' · ' + p.exceptionOwner + ' · ' + p.exceptionTicket + ' · expires ' + p.exceptionUntil)
            }
            if (s.securityPolicySource) {
                lines.push(`The policy comes from ${s.securityPolicySource}, which connects through this host`)
            }
            const program = s.proxyCommandProgram
            if (program !== null) {
                lines.push(proxyCommandWarning(program, s.security?.policy ?? s.securityPolicy))
            }
            return {
                title: i ? `Through jump host ${s.profile.options.host}` : `${s.authUsername ?? s.profile.options.user}@${s.profile.options.host}:${s.profile.options.port ?? 22}`,
                badge: s.security ? connectionBadge(s.security) : null,
                lines,
            }
        })
        const modal = this.ngbModal.open(ConnectionSecurityModalComponent)
        modal.componentInstance.hops = hops
    }

    /** Close only this shell even when a jump host or the transport is shared. */
    async endReviewedShell (session: SSHShellSession): Promise<void> {
        if (this.session !== session || !session.open || !session.shell) { throw new Error('Shell changed') }
        this.isDisconnectedByHand = true
        try {
            await session.shell.close()
        } catch (err) {
            if (this.session === session && session.open) { this.isDisconnectedByHand = false }
            throw err
        }
        if (this.session === session && session.open) { await this.disconnect() }
    }

    protected onSessionDestroyed (): void {
        if (this.frontend) {
            // Session was closed abruptly
            this.write('\r\n' + colors.black.bgWhite(' SSH ') + ` ${this.sshSession?.profile.options.host}: session closed\r\n`)

            super.onSessionDestroyed()
        }
    }

    private async initializeSessionMaybeMultiplex (multiplex = true): Promise<void> {
        this.sshSession = await this.setupOneSession(this.injector, this.profile, multiplex)
        const session = new SSHShellSession(this.injector, this.sshSession, this.profile)

        this.setSession(session)
        this.attachSessionHandler(session.serviceMessage$, msg => {
            msg = msg.replace(/\n/g, '\r\n      ')
            this.write(`\r${colors.black.bgWhite(' SSH ')} ${msg}\r\n`)
            session.resize(this.size.columns, this.size.rows)
        })

        await session.start()

        this.session?.resize(this.size.columns, this.size.rows)
    }

    async initializeSession (): Promise<void> {
        await super.initializeSession()
        try {
            await this.initializeSessionMaybeMultiplex(true)
        } catch (e) {
            this.write(colors.black.bgRed(' X ') + ' ' + colors.red(e.message) + '\r\n')
        }
    }

    async getRecoveryToken (options?: GetRecoveryTokenOptions): Promise<RecoveryToken> {
        const token = await super.getRecoveryToken(options)
        if (this.profile.options.rememberCwd) {
            const cwd = await this.session?.getWorkingDirectory() ?? this.profile.options.cwd
            if (cwd) {
                token.profile = {
                    ...token.profile,
                    options: {
                        ...token.profile.options,
                        cwd,
                    },
                }
            }
        }
        return token
    }

    showPortForwarding (): void {
        const modal = this.ngbModal.open(SSHPortForwardingModalComponent).componentInstance as SSHPortForwardingModalComponent
        modal.session = this.sshSession!
    }

    async canClose (): Promise<boolean> {
        if (!this.session?.open) {
            return true
        }
        if (!(this.profile.options.warnOnClose ?? this.config.store.ssh.warnOnClose)) {
            return true
        }
        return (await this.platform.showMessageBox(
            {
                type: 'warning',
                message: this.translate.instant(_('Disconnect from {host}?'), this.profile.options),
                buttons: [
                    this.translate.instant(_('Disconnect')),
                    this.translate.instant(_('Do not close')),
                ],
                defaultId: 0,
                cancelId: 1,
            },
        )).response === 0
    }

    async openSFTP (): Promise<void> {
        this.sftpPath = await this.session?.getWorkingDirectory() ?? this.sftpPath
        setTimeout(() => {
            this.sftpPanelVisible = true
        }, 100)
    }

    @HostListener('click')
    onClick (): void {
        this.sftpPanelVisible = false
    }

    protected isSessionExplicitlyTerminated (): boolean {
        return super.isSessionExplicitlyTerminated() ||
        this.recentInputs.charCodeAt(this.recentInputs.length - 1) === 4 ||
        this.recentInputs.endsWith('exit\r')
    }
}
