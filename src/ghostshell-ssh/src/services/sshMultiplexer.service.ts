import { trustScope, needsException } from '../session/guards'
import { createHash } from 'crypto'
import { Injectable } from '@angular/core'
import { SSHProfile } from '../api'
import { ConfigService } from 'ghostshell-core'
import { SSHSession } from '../session/ssh'
import { defaultAlgorithms, supportedAlgorithms } from '../algorithms'
import { SSHSecurityPolicy, connectionReuseKey, effectiveAlgorithms, resolveSecurityPolicy } from '../securityPolicy'

@Injectable({ providedIn: 'root' })
export class SSHMultiplexerService {
    private sessions = new Map<string, SSHSession>()

    constructor (
        private config: ConfigService,
    ) { }

    addSession (key: string, session: SSHSession): void {
        if (session.managed || !session.security?.reported || session.profile.options.password != null) { return }
        if (session.security?.hostTrust?.includes('accepted once') || session.security?.hostTrust?.startsWith('approved exception')) { return }
        if (needsException(session.securityPolicy) || session.profile.options.importReview?.length || !session.profile.id || !session.profile.options.user ||
            session.profile.options.user.startsWith('$') || session.profile.ephemeral || session.profile.options.forwardedPorts.length ||
            session.profile.options.x11 || session.profile.options.agentForward || session.profile.options.jumpHost) { return }
        this.sessions.set(key, session)
        session.willDestroy$.subscribe(() => {
            if (this.sessions.get(key) === session) {
                this.sessions.delete(key)
            }
        })
    }

    /** An open connection a new tab for this profile can share; `floor` as for a jump host */
    getSession (key: string): SSHSession|null {
        const session = this.sessions.get(key)
        return session?.open && session.security?.reported ? session : null
    }

    /**
     * Connections are shared only between profiles that would open the same connection: the same
     * address, user and proxy, and the same policy and algorithm lists, so a profile never gets a
     * connection negotiated under a weaker policy than its own. A jump host's part of the key uses
     * the policy it would get through this connection.
     */
    async getMultiplexerKey (profile: SSHProfile, floor: SSHSecurityPolicy|null) {
        const policy = resolveSecurityPolicy(resolveSecurityPolicy(profile.options.securityPolicy, this.config.store.security?.sshPolicy, floor), null, this.config.store.ssh.minimumPolicy)
        // host key order follows the host's known key types, which the key ignores (connectionReuseKey)
        const algorithms = effectiveAlgorithms(profile.options.algorithms, policy, supportedAlgorithms, defaultAlgorithms)
        let key = `${profile.options.host}:${profile.options.port}:${profile.options.user}:${profile.options.proxyCommand}:${profile.options.socksProxyHost}:${profile.options.socksProxyPort}:${profile.options.httpProxyHost}:${profile.options.httpProxyPort}:${connectionReuseKey(policy, algorithms)}`
        const trust = this.config.store.ssh
        key += JSON.stringify([profile.environment, profile.inventory?.environment, profile.options.auth, profile.options.privateKeys, profile.options.agentForward, trust.verifyHostKeys, trust.trustedHostCAs, trust.revokedHostKeys, trust.revokedUserKeys, trust.rejectChangedHostKeys, trust.knownHosts])
        key += JSON.stringify([trustScope(profile), profile.options.identitiesOnly, profile.options.hostCA, profile.options.requirePQHost, profile.options.requirePQUser, profile.options.requirePQCA,
            trust.requirePQHost, trust.requirePQUser, trust.requirePQCA, trust.require256, profile.options.importReview, profile.options.forwardedPorts, profile.options.x11])
        // trustScope already includes the complete resolved jump chain. Connections
        // that use a jump are not retained, so never re-read the profile store here.
        return createHash('sha256').update(key).digest('hex')
    }
}
