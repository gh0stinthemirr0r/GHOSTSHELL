import * as fs from 'mz/fs'
import * as crypto from 'crypto'
import colors from 'ansi-colors'
import stripAnsi from 'strip-ansi'
import * as shellQuote from 'shell-quote'
import { marker as _ } from '@biesbjerg/ngx-translate-extract-marker'
import { Injector } from '@angular/core'
import { NgbModal } from '@ng-bootstrap/ng-bootstrap'
import { connectionResource, requireManagedAccess, PlatformService, VaultService, ConfigService, FileProvidersService, NotificationsService, PromptModalComponent, LogService, Logger, TranslateService, Platform, HostAppService } from 'ghostshell-core'
import { approvedAlgorithms, ensureHandshake, isPasswordChallenge, needsException, remoteMapping, stableAccount, trustScope, validTarget, verifiedX11Setup } from './guards'
import { Socket } from 'net'
import { Subject, Observable } from 'rxjs'
import { HostKeyPromptModalComponent } from '../components/hostKeyPromptModal.component'
import { PasswordStorageService } from '../services/passwordStorage.service'
import { SSHKnownHostsService } from '../services/sshKnownHosts.service'
import { SFTPSession } from './sftp'
import { SSHAlgorithmType, SSHProfile, AutoPrivateKeyLocator, PortForwardType } from '../api'
import { ForwardedPort } from './forwards'
import { X11Socket } from './x11'
import { defaultAlgorithms, supportedAlgorithms } from '../algorithms'
import { AlgorithmKind, SSHPolicyFloor, SSHSecurityPolicy, SSH_POLICY_NAMES, isPostQuantumHostKey, effectiveAlgorithms, explainNegotiationFailure, proxyCommandWarning, resolveSecurityPolicy } from '../securityPolicy'
import { ConnectionSecurity, NegotiatedAlgorithms, reportedNegotiation, verifiedHost, assessConnection, connectionSummary, connectionWarning, olderAlgorithmsInUse, readNegotiatedAlgorithms } from '../connectionSecurity'
import { requestShellPTY, SSHShellChannelOptions } from './shellChannel'
import * as russh from 'russh'
import { selectNextAuthMethod, updateAuthPlanAfterFailure } from './authMethodSelection'

const WINDOWS_OPENSSH_AGENT_PIPE = '\\\\.\\pipe\\openssh-ssh-agent'

export interface Prompt {
    prompt: string
    echo?: boolean
}

type AuthMethod = {
    type: 'none'|'prompt-password'|'hostbased'
} | {
    type: 'keyboard-interactive',
    savedPassword?: string
} | {
    type: 'saved-password',
    password: string
} | {
    type: 'publickey'
    name: string
    contents: Buffer
} | ({
    type: 'agent',
    publicKey?: russh.SshPublicKey
} & ({
    kind: 'unix-socket',
    path: string
} | {
    kind: 'named-pipe',
    path: string
} | {
    kind: 'pageant',
}))

function sshAuthTypeForMethod (m: AuthMethod): string {
    switch (m.type) {
        case 'none': return 'none'
        case 'hostbased': return 'hostbased'
        case 'prompt-password': return 'password'
        case 'saved-password': return 'password'
        case 'keyboard-interactive': return 'keyboard-interactive'
        case 'publickey': return 'publickey'
        case 'agent': return 'publickey'
    }
}

export class KeyboardInteractivePrompt {
    readonly responses: string[] = []
    rememberIndex: number|null = null

    private _resolve: (value: string[]) => void
    private _reject: (reason: any) => void
    readonly promise = new Promise<string[]>((resolve, reject) => {
        this._resolve = resolve
        this._reject = reject
    })

    constructor (
        public name: string,
        public instruction: string,
        public prompts: Prompt[],
        public mayRemember = false,
    ) {
        this.responses = new Array(this.prompts.length).fill('')
    }

    isAPasswordPrompt (index: number): boolean {
        return isPasswordChallenge(this.prompts[index].prompt, this.prompts[index].echo)
    }

    respond (): void {
        this._resolve(this.responses)
    }

    reject (): void {
        this._reject(new Error('Keyboard-interactive auth rejected'))
    }
}

export class SSHSession {
    shell?: russh.Channel
    ssh: russh.SSHClient|russh.AuthenticatedSSHClient
    sftp?: russh.SFTP
    forwardedPorts: ForwardedPort[] = []
    jumpChannel: russh.NewChannel|null = null
    /** The connection to the jump host this one goes through */
    jumpSession: SSHSession|null = null
    /** What the handshake negotiated and what that means, once connected */
    security: ConnectionSecurity|null = null
    /** The type of the host key the server presented */
    hostKeyType: string|null = null
    private hostTrust = 'not checked'
    private acceptedFingerprint: string|null = null
    private caSignature: string|null = null
    private certificateExpiry: string|null = null
    private get credentialsAllowed (): boolean {
        return stableAccount(this.profile, this.authUsername ?? undefined) && verifiedHost(this.security) &&
            !this.profile.options.proxyCommand && (!this.jumpSession || this.jumpSession.credentialsAllowed)
    }
    private managedConnection = false
    get managed (): boolean { return this.managedConnection }
    private agentGrants = new Set<number>()
    private x11Cookies = new Map<number, Buffer>()
    private closing = false
    private activeChannels = new Map<russh.Channel, () => boolean>()
    private clearCredentials (): void {
        for (const method of this.allAuthMethods) {
            if (method.type === 'publickey') { method.contents.fill(0) }
            if (method.type === 'keyboard-interactive') { method.savedPassword = undefined }
            if (method.type === 'saved-password') { method.password = '' }
        }
        this.activePrivateKey = null
        this.savedPassword = undefined
    }
    private userAuthentication: string|null = null
    savedPassword?: string
    get serviceMessage$ (): Observable<string> { return this.serviceMessage }
    get keyboardInteractivePrompt$ (): Observable<KeyboardInteractivePrompt> { return this.keyboardInteractivePrompt }
    get willDestroy$ (): Observable<void> { return this.willDestroy }

    activePrivateKey: russh.KeyPair|null = null
    authUsername: string|null = null

    open = false

    private logger: Logger
    private refCount = 0
    private grantExpires: string|null = null
    private credentialExpires: string|null = null

    get accessSummary () {
        return {
            references: this.refCount, agent: this.agentGrants.size, x11: this.x11Cookies.size,
            channels: this.activeChannels.size, grantExpires: this.grantExpires, credentialExpires: this.credentialExpires,
        }
    }
    private allAuthMethods: AuthMethod[] = []
    private serviceMessage = new Subject<string>()
    private keyboardInteractivePrompt = new Subject<KeyboardInteractivePrompt>()
    private willDestroy = new Subject<void>()

    private passwordStorage: PasswordStorageService
    private ngbModal: NgbModal
    private hostApp: HostAppService
    private notifications: NotificationsService
    private fileProviders: FileProvidersService
    private config: ConfigService
    private translate: TranslateService
    private knownHosts: SSHKnownHostsService
    private privateKeyImporters: AutoPrivateKeyLocator[]
    private previouslyDisconnected = false

    constructor (
        private injector: Injector,
        public profile: SSHProfile,
        /** For a jump host: the policy of the connection that goes through it */
        public policyFloor: SSHPolicyFloor|null = null,
    ) {
        this.logger = injector.get(LogService).create(`ssh-${profile.options.host}-${profile.options.port}`)

        this.passwordStorage = injector.get(PasswordStorageService)
        this.ngbModal = injector.get(NgbModal)
        this.hostApp = injector.get(HostAppService)
        this.notifications = injector.get(NotificationsService)
        this.fileProviders = injector.get(FileProvidersService)
        this.config = injector.get(ConfigService)
        this.translate = injector.get(TranslateService)
        this.knownHosts = injector.get(SSHKnownHostsService)
        this.privateKeyImporters = injector.get(AutoPrivateKeyLocator, [])

        const vault = injector.get(VaultService)
        const lock = vault.locked$?.subscribe(() => {
            this.clearCredentials()
            if (!this.open && this.ssh) { void this.destroy() }
        })
        this.willDestroy$.subscribe(() => {
            lock?.unsubscribe()
            this.clearCredentials()
            this.agentGrants.clear()
            for (const value of this.x11Cookies.values()) { value.fill(0) }
            this.x11Cookies.clear()
            for (const channel of this.activeChannels.keys()) { void channel.close().catch(() => {}) }
            this.activeChannels.clear()
            for (const port of this.forwardedPorts) {
                port.stopLocalListener()
            }
        })
    }

    private addPublicKeyAuthMethod (name: string, contents: Buffer) {
        this.allAuthMethods.push({
            type: 'publickey',
            name,
            contents,
        })
    }

    async init (): Promise<void> {
        this.allAuthMethods = [{ type: 'none' }]
        if (!this.profile.options.auth || this.profile.options.auth === 'agent') {
            const spec = await this.getAgentConnectionSpec()
            if (!spec) {
                // getAgentConnectionSpec() already emitted a detailed reason.
            } else {
                // If user configured specific private keys, try to load their corresponding
                // .pub files and use them first for agent-identity authentication
                if (this.profile.options.privateKeys.length) {
                    for (let pk of this.profile.options.privateKeys) {
                        pk = pk.replace('%h', this.profile.options.host)
                        pk = pk.replace('%r', this.profile.options.user)

                        // Try to load as public key file
                        let pubKeyPath = pk
                        if (!pk.endsWith('.pub') && !pk.startsWith('vault://')) {
                            pubKeyPath = pk + '.pub'
                        }

                        try {
                            const pubKeyContent = await this.fileProviders.retrieveFile(pubKeyPath)
                            let publicKey: russh.SshPublicKey
                            try { publicKey = russh.parsePublicKey(pubKeyContent.toString('utf-8')) } finally { pubKeyContent.fill(0) }
                            const until = publicKey.certificateExpiry?.()
                            if (until && Number(until) * 1000 <= Date.now()) {
                                this.emitServiceMessage('Skipping an expired agent certificate.')
                                continue
                            }
                            this.allAuthMethods.push({
                                type: 'agent',
                                ...spec,
                                publicKey,
                            } as AuthMethod)
                            this.emitServiceMessage(`Loaded public key for agent auth: ${pubKeyPath}`)
                        } catch (error) {
                            // Not a public key file or doesn't exist, skip
                            this.emitServiceMessage(
                                'Could not load the selected public key. ' +
                                `Agent-identity authentication will not be attempted for this key.`,
                            )
                        }
                    }
                }

                if (!this.profile.options.identitiesOnly && !this.requirePQUser && !this.revokedUserKeys.length) {
                    this.allAuthMethods.push({ type: 'agent', ...spec })
                }
            }
        }

        if (!this.profile.options.auth || this.profile.options.auth === 'publicKey') {
            if (this.profile.options.privateKeys.length) {
                for (let pk of this.profile.options.privateKeys) {
                    // eslint-disable-next-line @typescript-eslint/init-declarations
                    let contents: Buffer
                    pk = pk.replace('%h', this.profile.options.host)
                    pk = pk.replace('%r', this.profile.options.user)
                    try {
                        contents = await this.fileProviders.retrieveFile(pk)
                    } catch (error) {
                        this.emitServiceMessage(colors.bgYellow.yellow.black(' ! ') + ` Could not load private key ${pk}: ${error}`)
                        continue
                    }

                    // If the file parses as a public key, it was likely a .pub file
                    // mistakenly configured in the privateKeys list. In that case,
                    // skip it here and warn the user instead of treating it as a
                    // private key.
                    try {
                        russh.parsePublicKey(contents.toString('utf-8'))
                        contents.fill(0)
                        this.emitServiceMessage(
                            colors.bgYellow.yellow.black(' ! ') +
                            ` Expected a private key, but ${pk} appears to be a public key. Skipping it for private key authentication.`,
                        )
                        continue
                    } catch {
                        // Not a valid public key; treat the file contents as a private key below.
                    }

                    this.addPublicKeyAuthMethod(pk, contents)
                }
            } else if (!this.profile.options.identitiesOnly) {
                for (const importer of this.privateKeyImporters) {
                    for (const [name, contents] of await importer.getKeys()) {
                        this.addPublicKeyAuthMethod(name, contents)
                    }
                }
            }
        }
        if (!this.profile.options.auth || this.profile.options.auth === 'password') {
            if (this.credentialsAllowed && typeof this.profile.options.password === 'string') {
                this.allAuthMethods.push({ type: 'saved-password', password: this.profile.options.password })
            }
        }
        if (!this.profile.options.auth || this.profile.options.auth === 'keyboardInteractive') {
            if (this.credentialsAllowed && typeof this.profile.options.password === 'string') {
                this.allAuthMethods.push({ type: 'keyboard-interactive', savedPassword: this.profile.options.password })
            }
            this.allAuthMethods.push({ type: 'keyboard-interactive' })
        }
        if (!this.profile.options.auth || this.profile.options.auth === 'password') {
            this.allAuthMethods.push({ type: 'prompt-password' })
        }
        this.allAuthMethods.push({ type: 'hostbased' })
    }

    private async getAgentConnectionSpec (): Promise<russh.AgentConnectionSpec|null> {
        if (this.hostApp.platform === Platform.Windows) {
            if (this.config.store.ssh.agentType === 'auto') {
                let pipeExists = false
                try {
                    await fs.stat(WINDOWS_OPENSSH_AGENT_PIPE)
                    pipeExists = true
                } catch (e) {
                    if (e.code === 'EBUSY') {
                        pipeExists = true
                    }
                }

                if (pipeExists) {
                    return {
                        kind: 'named-pipe',
                        path: WINDOWS_OPENSSH_AGENT_PIPE,
                    }
                } else if (russh.isPageantRunning()) {
                    return {
                        kind: 'pageant',
                    }
                } else {
                    this.emitServiceMessage(colors.bgYellow.yellow.black(' ! ') + ` Agent auth selected, but no running Agent process is found`)
                }
            } else if (this.config.store.ssh.agentType === 'pageant') {
                return {
                    kind: 'pageant',
                }
            } else {
                return {
                    kind: 'named-pipe',
                    path: this.config.store.ssh.agentPath || WINDOWS_OPENSSH_AGENT_PIPE,
                }
            }
        } else {
            const configuredPath = (this.config.store.ssh.agentPath ?? '').trim()
            const envPath = (process.env.SSH_AUTH_SOCK ?? '').trim()
            const agentSocketPath = configuredPath || envPath

            if (!agentSocketPath) {
                this.emitServiceMessage(colors.bgYellow.yellow.black(' ! ') + ' Agent auth selected, but SSH_AUTH_SOCK is not set')
                return null
            }

            // Skip filesystem checks for abstract namespace sockets.
            if (!agentSocketPath.startsWith('@')) {
                try {
                    const stat = await fs.stat(agentSocketPath)
                    if (!stat.isSocket()) {
                        this.emitServiceMessage(colors.bgYellow.yellow.black(' ! ') + ` Agent socket path is not a Unix socket: ${agentSocketPath}`)
                        return null
                    }
                } catch (e) {
                    // eslint-disable-next-line @typescript-eslint/no-base-to-string
                    this.emitServiceMessage(colors.bgYellow.yellow.black(' ! ') + ` Could not access agent socket ${agentSocketPath}: ${e}`)
                    return null
                }
            }

            return {
                kind: 'unix-socket',
                path: agentSocketPath,
            }
        }
        return null
    }

    async openSFTP (): Promise<SFTPSession> {
        if (!(this.ssh instanceof russh.AuthenticatedSSHClient)) {
            throw new Error('Cannot open SFTP session before auth')
        }
        if (!this.sftp) {
            this.sftp = await this.ssh.activateSFTP(await this.ssh.openSessionChannel())
        }
        return new SFTPSession(this.sftp, this.injector)
    }

    /**
     * The profile's own security policy, else Settings → Security → SSH; for a jump host, at
     * least the policy of the connection that goes through it
     */
    get securityPolicy (): SSHSecurityPolicy {
        const floor = this.config.store.ssh.minimumPolicy
        const selected = resolveSecurityPolicy(this.profile.options.securityPolicy, this.config.store.security?.sshPolicy, this.policyFloor?.policy)
        return resolveSecurityPolicy(selected, null, floor)
    }

    private get revokedUserKeys (): string[] {
        return String(this.config.store.ssh.revokedUserKeys ?? '').split(/\s+/).filter(Boolean)
    }

    private get requirePQUser (): boolean {
        return !!(this.profile.options.requirePQUser || this.config.store.ssh.requirePQUser)
    }

    private get requirePQHost (): boolean {
        return !!(this.profile.options.requirePQHost || this.config.store.ssh.requirePQHost)
    }

    private get requirePQCA (): boolean {
        return !!(this.profile.options.requirePQCA || this.config.store.ssh.requirePQCA)
    }

    /** Which profile set the policy, when it is stricter than this profile's own */
    get securityPolicySource (): string|null {
        const own = resolveSecurityPolicy(this.profile.options.securityPolicy, this.config.store.security?.sshPolicy)
        return this.policyFloor && this.securityPolicy !== own ? this.policyFloor.source : null
    }

    /** The algorithm lists a connection for this profile offers now */
    get connectionAlgorithms (): Record<AlgorithmKind, string[]> {
        const knownTypes = this.config.store.ssh.verifyHostKeys && this.profile.options.host
            ? this.knownHosts.typesFor(this.profile.options.host.trim().toLowerCase(), this.profile.options.port ?? 22, trustScope(this.profile))
            : []
        const offer = effectiveAlgorithms(this.profile.options.algorithms, this.securityPolicy, supportedAlgorithms,
            defaultAlgorithms, knownTypes, approvedAlgorithms(this.profile, this.securityPolicy, supportedAlgorithms), this.config.store.ssh.require256)
        if (this.requirePQHost) { offer.serverHostKey = offer.serverHostKey.filter(isPostQuantumHostKey) }
        return offer
    }

    /** The program a proxy command runs, if the profile uses one */
    get proxyCommandProgram (): string|null {
        if (!this.profile.options.proxyCommand) {
            return null
        }
        const first = shellQuote.parse(this.profile.options.proxyCommand)[0]
        return typeof first === 'string' ? first : ''
    }

    /** The floor a jump host for this connection must keep */
    get policyFloorForJumpHost (): SSHPolicyFloor {
        return {
            policy: this.securityPolicy,
            source: this.securityPolicySource ?? `"${this.profile.name || this.profile.options.host}"`,
        }
    }

    async start (): Promise<void> {
        const access = requireManagedAccess('connect', connectionResource(this.profile))
        this.managedConnection = access.source !== 'local'
        this.grantExpires = access.expires
        this.credentialExpires = null
        this.acceptedFingerprint = null
        if (this.profile.options.proxyCommand) {
            if (this.securityPolicy === 'quantum-strict' || this.securityPolicy === 'restricted-legacy') {
                throw new Error('This policy requires explicit SSH jump profiles. External proxy commands cannot report the outer handshake.')
            }
            requireManagedAccess('script', 'ssh-proxy:' + trustScope(this.profile))
        }
        if (this.profile.options.importReview?.length) {
            const review = await this.injector.get(PlatformService).showMessageBox({
                type: 'warning', message: 'Review imported OpenSSH settings before connecting',
                detail: [this.profile.name, this.profile.options.host, ...this.profile.options.importReview].join('\n'),
                buttons: ['Cancel', 'Accept differences for this connection'], defaultId: 0, cancelId: 0,
            })
            if (review.response !== 1) { throw new Error('OpenSSH profile review cancelled') }
        }

        const policy = this.securityPolicy
        if (this.requirePQHost && this.hostCertificateAuthorities.length) { throw new Error('No supported host certificate forms satisfy the PQ host signature requirement in this build.') }
        if (this.requirePQCA && !this.hostCertificateAuthorities.length) { throw new Error('A trusted CA is required for the PQ CA signature policy.') }
        if (this.requirePQUser && access.brokered) { throw new Error('A brokered password cannot satisfy a PQ user signature requirement.') }
        if (needsException(policy)) {
            const p = this.profile.options
            if (this.managedConnection) { this.requireWeakGrant(policy) }
            if (policy === 'restricted-legacy' && (p.forwardedPorts.length || p.x11 || p.agentForward)) {
                throw new Error('Restricted legacy sessions prohibit forwarding.')
            }
        }
        const policySource = this.securityPolicySource
        const algorithms = this.connectionAlgorithms
        if (!algorithms[SSHAlgorithmType.KEX].length) {
            throw new Error(policy === 'quantum-strict'
                ? `The "${SSH_POLICY_NAMES[policy]}" policy needs post-quantum key exchange, and this SSH library implements none`
                : `No key exchange algorithm is allowed by the "${SSH_POLICY_NAMES[policy]}" policy and this profile`)
        }
        for (const [kind, list] of Object.entries(algorithms)) {
            if (!list.length) { throw new Error('No approved algorithms for ' + kind + '. Review this hop under Ciphers.') }
        }
        if (policySource) {
            this.emitServiceMessage(colors.black.bgBlue(' Jump host ') + ` ${this.profile.options.host} uses the "${SSH_POLICY_NAMES[policy]}" policy of ${policySource}, which connects through it`)
        }

        // eslint-disable-next-line @typescript-eslint/init-declarations
        let transport: russh.SshTransport
        if (this.profile.options.proxyCommand) {
            const name = this.proxyCommandProgram?.split(/[\\/]/).pop() ?? ''
            this.emitServiceMessage(colors.bgBlue.black(' Proxy command ') + ' ' + (/^[\w.-]{1,60}$/.test(name) ? name : 'External program') + ' · arguments hidden')

            // parse() yields operator objects for things like && or |, which newCommand
            // can't run - it spawns a single process, not a shell. Dropping them silently
            // would turn "a && b" into "a b", so refuse instead.
            const argv = shellQuote.parse(this.profile.options.proxyCommand)
            if (!argv.every((x): x is string => typeof x === 'string')) {
                throw new Error('Proxy command contains shell operators, which are not supported')
            }
            this.emitServiceMessage(colors.black.bgYellow(' ! ') + ' ' + colors.yellow(proxyCommandWarning(argv[0] ?? '', policy)))
            transport = await russh.SshTransport.newCommand(argv[0], argv.slice(1)).catch(() => { throw new Error('External proxy command failed') })
        } else if (this.jumpChannel) {
            transport = await russh.SshTransport.newSshChannel(this.jumpChannel.take())
            this.jumpChannel = null
        } else if (this.profile.options.socksProxyHost) {
            this.emitServiceMessage(colors.bgBlue.black(' Proxy ') + ` Using ${this.profile.options.socksProxyHost}:${this.profile.options.socksProxyPort}`)
            transport = await russh.SshTransport.newSocksProxy(
                this.profile.options.socksProxyHost,
                this.profile.options.socksProxyPort ?? 1080,
                this.profile.options.host,
                this.profile.options.port ?? 22,
            )
        } else if (this.profile.options.httpProxyHost) {
            this.emitServiceMessage(colors.bgBlue.black(' Proxy ') + ` Using ${this.profile.options.httpProxyHost}:${this.profile.options.httpProxyPort}`)
            transport = await russh.SshTransport.newHttpProxy(
                this.profile.options.httpProxyHost,
                this.profile.options.httpProxyPort ?? 8080,
                this.profile.options.host,
                this.profile.options.port ?? 22,
            )
        } else {
            const host = this.profile.options.host.trim()
            transport = await russh.SshTransport.newSocket(`${host.includes(':') && !host.startsWith('[') ? '[' + host + ']' : host}:${this.profile.options.port ?? 22}`)
        }

        try {
            this.ssh = await russh.SSHClient.connect(
                transport,
                async key => {
                    if (!await this.verifyHostKey(key)) {
                        return false
                    }
                    this.acceptedFingerprint = key.fingerprint()
                    this.caSignature = key.certificateSignature?.() ?? null
                    const expiry = key.certificateExpiry?.()
                    this.certificateExpiry = expiry ? Number(expiry) < 8640000000000 ? new Date(Number(expiry) * 1000).toISOString() : 'No expiry' : null
                    this.emitServiceMessage(`Host trust: ${this.hostTrust}`)
                    return true
                },
                {
                    authorizeChannel: (kind, host, port) => this.authorizeIncoming(kind, host, port),
                    preferred: {
                        ciphers: algorithms[SSHAlgorithmType.CIPHER],
                        kex: algorithms[SSHAlgorithmType.KEX],
                        mac: algorithms[SSHAlgorithmType.HMAC],
                        key: this.hostCertificateAuthorities.length
                            ? algorithms[SSHAlgorithmType.HOSTKEY].filter(name => /^(ssh-ed25519|ecdsa-sha2-nistp(256|384|521)|rsa-sha2-(256|512))$/.test(name)).map(name => name + '-cert-v01@openssh.com')
                            : algorithms[SSHAlgorithmType.HOSTKEY],
                        compression: algorithms[SSHAlgorithmType.COMPRESSION],
                    },
                    keepaliveIntervalSeconds: this.profile.options.keepaliveInterval ? Math.round(this.profile.options.keepaliveInterval / 1000) : undefined,
                    keepaliveCountMax: this.profile.options.keepaliveCountMax,
                    connectionTimeoutSeconds: this.profile.options.readyTimeout ? Math.round(this.profile.options.readyTimeout / 1000) : undefined,
                },
            )
        } catch (e) {
            // the tab prints the error; no service message, or it would show twice
            const explanation = explainNegotiationFailure(e, policy, policySource, supportedAlgorithms.kex, supportedAlgorithms)
            if (explanation) { throw new Error(this.profile.options.host + ' · ' + explanation) }
            if (this.profile.options.proxyCommand) { throw new Error('External proxy transport or SSH handshake failed. Review the proxy settings locally.') }
            throw e
        }

        // Consume every event, including exchanges that happen during authentication.
        // A later synchronous update wins over an earlier pending snapshot.
        let generation = 0
        const record = (negotiated: NegotiatedAlgorithms|null, rekey: boolean) => {
            if (this.closing || this.previouslyDisconnected) { throw new Error('SSH connection closed') }
            ensureHandshake(policy, negotiated, this.requirePQHost)
            if (this.securityPolicy !== policy) { throw new Error('SSH policy changed during the connection. Reconnect.') }
            if (needsException(policy)) {
                approvedAlgorithms(this.profile, policy, supportedAlgorithms)
                if (this.managedConnection) { this.requireWeakGrant(policy) }
            }
            const previous = this.security
            const security = assessConnection(policy, algorithms.kex, negotiated, this.hostKeyType)
            if (negotiated && !algorithms.kex.includes(negotiated.kex)) { throw new Error('SSH exchange fell outside the approved offer') }
            security.hostTrust = this.hostTrust
            security.fingerprint = this.acceptedFingerprint
            security.caSignature = this.caSignature
            security.certificateExpiry = this.certificateExpiry
            security.userAuthentication = this.userAuthentication
            security.rekeys = (previous?.rekeys ?? 0) + (rekey && previous ? 1 : 0)
            if (security.reported) { security.observedAt = new Date().toISOString() }
            this.security = security
            if (!previous || previous.hostTrust !== security.hostTrust || previous.fingerprint !== security.fingerprint ||
                JSON.stringify(previous.negotiated) !== JSON.stringify(negotiated)) { this.announceSecurity(security) }
        }
        const rekeys = this.ssh.negotiatedAlgorithms$?.subscribe({
            next: value => {
                generation++
                try { record(reportedNegotiation(value), true) } catch {
                    this.security = null
                    this.emitServiceMessage('Rekey failed current security requirements. Closing the session.')
                    void this.destroy()
                }
            },
            error: () => {
                generation++
                this.security = null
                void this.destroy()
            },
        })
        this.willDestroy$.subscribe(() => rekeys?.unsubscribe())
        const refresh = async () => {
            const before = generation
            const result = await readNegotiatedAlgorithms(this.ssh)
            if (before === generation) { record(result, false) }
            if (!this.security || this.closing) { throw new Error('SSH handshake invalidated') }
        }
        await refresh()
        if (needsException(policy)) {
            this.emitServiceMessage('Approved legacy algorithms ' + this.profile.options.exceptionAlgorithms + ' until ' + this.profile.options.exceptionUntil)
        }

        this.ssh.banner$.subscribe(banner => {
            if (!this.profile.options.skipBanner) {
                this.emitServiceMessage(banner)
            }
        })

        this.previouslyDisconnected = false
        this.ssh.disconnect$.subscribe(() => {
            if (!this.previouslyDisconnected) {
                this.previouslyDisconnected = true
                // Let service messages drain
                setTimeout(() => {
                    this.destroy()
                })
            }
        })

        // Authentication

        this.authUsername ??= this.profile.options.user
        if (!this.authUsername) {
            const modal = this.ngbModal.open(PromptModalComponent)
            modal.componentInstance.prompt = `Username for ${this.profile.options.host}`
            try {
                const result = await modal.result.catch(() => null)
                this.authUsername = result?.value ?? null
            } catch {
                throw new Error('Cannot resolve SSH account')
            }
        }

        if (this.authUsername?.startsWith('$')) {
            try {
                const result = process.env[this.authUsername.slice(1)]
                this.authUsername = result ?? this.authUsername
            } catch {
                throw new Error('Cannot resolve SSH account')
            }
        }

        if (!this.authUsername || (needsException(policy) && this.authUsername !== this.profile.options.user)) {
            throw new Error('A valid SSH account is required for this profile')
        }
        let authenticatedClient: russh.AuthenticatedSSHClient|null
        if (this.managedConnection && this.authUsername !== this.profile.options.user) {
            await this.ssh.disconnect()
            throw new Error('Managed SSH requires an explicitly granted username')
        }
        if (access.brokered) {
            if (!this.credentialsAllowed || !this.authUsername ||
                this.authUsername !== this.profile.options.user || this.ssh instanceof russh.AuthenticatedSSHClient) {
                await this.ssh.disconnect()
                throw new Error('Brokered authentication requires a verified peer and the explicitly granted SSH account')
            }
            try {
                const otp = await require('electron').ipcRenderer.invoke('managed:otp', connectionResource(this.profile))
                if (!this.credentialsAllowed || this.closing) { throw new Error('Brokered session invalidated') }
                const result = await this.ssh.authenticateWithPassword(this.authUsername, otp)
                if (!(result instanceof russh.AuthenticatedSSHClient)) { throw new Error('Brokered authentication rejected by peer') }
                authenticatedClient = result
                this.userAuthentication = 'organization OIDC and Vault one-time SSH password'
            } catch (e) {
                await this.ssh.disconnect()
                throw e
            }
        } else {
            await this.init()
            if (this.closing) { throw new Error('Credentials invalidated before sign-in') }
            authenticatedClient = await this.handleAuth()
        }
        if (authenticatedClient) {
            if (this.closing || this.previouslyDisconnected) {
                await authenticatedClient.disconnect()
                throw new Error('Authentication was interrupted')
            }
            const identity = authenticatedClient.authenticatedIdentity?.()
            if (identity && this.revokedUserKeys.includes(identity.split(' ')[1])) {
                await authenticatedClient.disconnect()
                throw new Error('User key revoked')
            }
            if (identity) {
                const source = this.userAuthentication
                this.userAuthentication += ' · ' + identity
                if (this.config.store.ssh.identityObservations && !this.profile.ephemeral && this.profile.id) {
                    const observations = this.config.store.ssh.identityObservations
                    const scope = trustScope(this.profile)
                    this.config.store.ssh.identityObservations = [
                        { scope, profile: this.profile.id, source, identity, time: new Date().toISOString() },
                        ...observations.filter(entry => entry.scope !== scope || entry.identity !== identity),
                    ].slice(0, 512)
                    this.config.save().catch(() => this.notifications.error('Could not save SSH identity metadata'))
                }
            }
            if (this.requirePQUser && !isPostQuantumHostKey(identity?.split(' ')[0] ?? '')) {
                await authenticatedClient.disconnect()
                throw new Error('This profile requires a verified PQ user signature.')
            }
            this.ssh = authenticatedClient
            await refresh()
        } else {
            await this.destroy()
            // eslint-disable-next-line @typescript-eslint/no-base-to-string
            throw new Error(this.requirePQUser
                ? 'No approved post-quantum identity was accepted. Check the account, selected key, certificate and signature support.'
                : this.profile.options.identitiesOnly
                    ? 'Selected identities were rejected or unavailable. Check the selected public key, its matching agent identity and the device account.'
                    : 'Authentication rejected. Check the account and enabled sign-in methods. Saved credentials were retained.')
        }

        // auth success

        if (this.savedPassword != null && this.credentialsAllowed) {
            await this.passwordStorage.savePassword(this.profile, this.savedPassword, this.authUsername ?? undefined)
                .catch(() => this.notifications.error('The connection succeeded but the password could not be saved.'))
        }
        this.clearCredentials()
        if (this.closing) { throw new Error('SSH session was invalidated') }

        this.open = true
        for (const fwConfig of this.profile.options.forwardedPorts) {
            const fw = Object.assign(new ForwardedPort(), fwConfig)
            this.addPortForward(fw).catch(e => {
                this.notifications.error(
                    this.translate.instant(_('Failed to forward port {fw}'), { fw: fw.toString() }),
                    e.toString(),
                )
            })
        }

        this.ssh.tcpChannelOpen$.subscribe(async event => {
            if (!(this.ssh instanceof russh.AuthenticatedSSHClient)) { return }
            const channel = await this.ssh.activateChannel(event.channel)
            const allowed = () => this.authorizeIncoming('tcp', event.targetAddress, event.targetPort)
            const forward = remoteMapping(this.forwardedPorts, event.targetAddress, event.targetPort)
            if (!forward || !this.trackChannel(channel, allowed)) { return }
            const socket = new Socket()
            this.setupSocketChannelEvents(channel, socket, 'Remote forward')
            socket.connect(forward.targetPort, forward.targetAddress)
        })

        this.ssh.x11ChannelOpen$.subscribe(async event => {
            if (!(this.ssh instanceof russh.AuthenticatedSSHClient)) { return }
            const channel = await this.ssh.activateChannel(event.channel)
            const allowed = () => this.authorizeIncoming('x11', '', 0)
            if (!this.trackChannel(channel, allowed)) { return }
            // Never connect to a display until a complete, authenticated setup arrives.
            const socket = new Socket()
            let pending = Buffer.alloc(0)
            let ready = false
            const timeout = setTimeout(() => { void channel.close() }, 10000)
            channel.closed$.subscribe(() => { clearTimeout(timeout); socket.destroy() })
            channel.data$.subscribe(data => {
                if (ready) { socket.write(data); return }
                try {
                    if (!allowed() || pending.length + data.length > 65536) { throw new Error('X11 setup denied') }
                    pending = Buffer.concat([pending, data])
                    const setup = verifiedX11Setup(pending, [...this.x11Cookies.values()])
                    if (!setup) { return }
                    pending.fill(0)
                    clearTimeout(timeout)
                    ready = true
                    const display = X11Socket.resolveDisplaySpec(this.config.store.ssh.x11Display || process.env.DISPLAY)
                    if ('host' in display && !['localhost', '127.0.0.1', '::1'].includes(display.host ?? '')) {
                        throw new Error('Only local X11 displays are permitted')
                    }
                    this.setupSocketChannelEvents(channel, socket, 'X11 forward', false)
                    socket.connect(display)
                    socket.write(setup)
                } catch {
                    clearTimeout(timeout)
                    socket.destroy()
                    void channel.close()
                }
            })
        })

        this.ssh.agentChannelOpen$.subscribe(async newChannel => {
            if (!(this.ssh instanceof russh.AuthenticatedSSHClient)) { return }
            const channel = await this.ssh.activateChannel(newChannel)
            const allowed = () => this.authorizeIncoming('agent', '', 0)
            if (!this.trackChannel(channel, allowed)) { return }
            try {
                const spec = await this.getAgentConnectionSpec()
                if (!spec || !allowed()) { await channel.close(); return }
                const agent = await russh.SSHAgentStream.connect(spec)
                if (!allowed()) { agent.close(); await channel.close(); return }
                channel.data$.subscribe(data => agent.write(data))
                agent.data$.subscribe(data => channel.write(data), () => channel.close(), () => channel.close())
                channel.closed$.subscribe(() => agent.close())
            } catch {
                await channel.close()
            }
        })
        const guard = setInterval(() => {
            for (const [channel, permitted] of this.activeChannels) {
                if (!permitted()) {
                    this.activeChannels.delete(channel)
                    void channel.close().catch(() => {})
                }
            }
            if (needsException(policy)) {
                try {
                    approvedAlgorithms(this.profile, policy, supportedAlgorithms)
                    if (this.managedConnection) { this.requireWeakGrant(policy) }
                } catch {
                    this.emitServiceMessage('Legacy exception expired or revoked. Disconnecting.')
                    void this.destroy()
                }
            }
        }, 5000)
        this.willDestroy$.subscribe(() => clearInterval(guard))
    }

    private requireWeakGrant (policy: SSHSecurityPolicy): void {
        const p = this.profile.options
        const exceptions = approvedAlgorithms(this.profile, policy, supportedAlgorithms)
        requireManagedAccess('weak-ssh', JSON.stringify([connectionResource(this.profile), p.exceptionScope, p.exceptionFingerprint, exceptions, p.exceptionUntil, p.exceptionOwner]), p.exceptionTicket)
    }

    private trackChannel (channel: russh.Channel, allowed: () => boolean): boolean {
        if (!allowed()) { void channel.close().catch(() => {}); return false }
        this.activeChannels.set(channel, allowed)
        channel.closed$.subscribe(() => this.activeChannels.delete(channel))
        return true
    }

    private allowedForward (fw: ForwardedPort, host?: string, port?: number): boolean {
        if (!this.open || this.closing || this.securityPolicy === 'restricted-legacy' || !this.forwardedPorts.includes(fw)) { return false }
        try {
            if (this.managedConnection) {
                const mapping = [connectionResource(this.profile), fw.type, fw.host, fw.port, fw.targetAddress, fw.targetPort]
                requireManagedAccess('forward', JSON.stringify(mapping))
                if (fw.type === PortForwardType.Dynamic) {
                    requireManagedAccess('forward', JSON.stringify([...mapping, host, port]))
                }
            }
            return true
        } catch { return false }
    }

    private authorizeIncoming (kind: string, host: string, port: number): boolean {
        if (!this.open || this.closing || !(this.ssh instanceof russh.AuthenticatedSSHClient) || this.securityPolicy === 'restricted-legacy') { return false }
        try {
            if (kind === 'tcp') {
                const fw = remoteMapping(this.forwardedPorts, host, port)
                return !!fw && this.allowedForward(fw as ForwardedPort)
            }
            if (kind === 'x11' && this.x11Cookies.size > 0 || kind === 'agent' && this.agentGrants.size > 0 && this.profile.options.agentForward) {
                if (this.managedConnection) { requireManagedAccess('forward', kind + ':' + connectionResource(this.profile)) }
                return true
            }
        } catch { return false }
        return false
    }

    /** The terminal line for what the handshake negotiated, with a warning when it is not post-quantum */
    private announceSecurity (security: ConnectionSecurity): void {
        const summary = connectionSummary(security)
        const warning = connectionWarning(security)
        if (security.state === 'post-quantum') {
            this.emitServiceMessage(colors.black.bgGreen(' PQ ') + ' ' + summary)
        } else if (security.state === 'classical') {
            this.emitServiceMessage(colors.black.bgYellow(' ! ') + ' ' + colors.yellow(summary))
            this.emitServiceMessage(colors.black.bgYellow(' ! ') + ' ' + colors.yellow(warning ?? ''))
        } else {
            this.emitServiceMessage(colors.black.bgWhite(' ? ') + ' ' + summary)
            this.emitServiceMessage(colors.black.bgWhite(' ? ') + ' ' + (warning ?? ''))
        }
        const older = olderAlgorithmsInUse(security)
        if (older.length) {
            this.emitServiceMessage(colors.black.bgYellow(' ! ') + ' ' + colors.yellow(`Older algorithms in use: ${older.join(', ')}`))
        }
    }

    private get hostCertificateAuthorities (): string[] {
        const global = String(this.config.store.ssh.trustedHostCAs ?? '').split(/\s+/).filter(Boolean)
        const local = String(this.profile.options.hostCA ?? '').split(/\s+/).filter(Boolean)
        if (!global.length) { return local }
        if (!local.length) { return global }
        const intersection = local.filter(root => global.includes(root))
        if (!intersection.length) { throw new Error('The profile CA is outside the required trust roots') }
        return intersection
    }

    private async verifyHostKey (key: russh.SshPublicKey): Promise<boolean> {
        this.hostKeyType = key.algorithm()
        this.emitServiceMessage('Host key fingerprint:')
        this.emitServiceMessage(colors.white.bgBlack(` ${key.algorithm()} `) + colors.bgBlackBright(' ' + key.fingerprint() + ' '))
        const revoked = String(this.config.store.ssh.revokedHostKeys ?? '').split(/\s+/).filter(Boolean)
        if (revoked.includes(key.fingerprint())) {
            this.emitServiceMessage('Rejected revoked host key')
            return false
        }
        if (needsException(this.securityPolicy)) {
            approvedAlgorithms(this.profile, this.securityPolicy, supportedAlgorithms)
            if (key.fingerprint() !== this.profile.options.exceptionFingerprint) { return false }
        }
        const authorities = this.hostCertificateAuthorities
        if (authorities.length || key.hostCertificate?.()) {
            if (this.requirePQCA && !isPostQuantumHostKey(key.certificateSignature?.() ?? '')) { return false }
            const valid = key.validateHostCertificate?.(this.profile.options.host.trim(), authorities, revoked) === true
            this.hostTrust = valid ? 'CA-validated' : 'certificate rejected'
            if (!valid) { this.emitServiceMessage('Host certificate did not satisfy the trust policy') }
            return valid
        }
        const strictPin = needsException(this.securityPolicy) || this.securityPolicy === 'quantum-strict' || this.managedConnection || this.config.store.ssh.rejectChangedHostKeys ||
            this.profile.environment === 'prod' || this.profile.inventory?.environment === 'prod'
        if (!this.config.store.ssh.verifyHostKeys && !strictPin) {
            this.hostTrust = 'unchecked (verification disabled)'
            return true
        }
        const selector = {
            host: this.profile.options.host.trim().toLowerCase(),
            port: this.profile.options.port ?? 22,
            type: key.algorithm(),
            scope: trustScope(this.profile),
        }

        const keyDigest = crypto.createHash('sha256').update(key.bytes()).digest('base64')

        const knownHost = this.profile.options.host ? this.knownHosts.getFor(selector) : null
        if (!knownHost || knownHost.digest !== keyDigest) {
            const changed = !!knownHost || !!this.knownHosts.typesFor(selector.host, selector.port, selector.scope).length
            if (this.acceptedFingerprint && key.fingerprint() === this.acceptedFingerprint && !changed && this.hostTrust === 'accepted once') {
                return true
            }
            if (this.managedConnection) {
                const scope = JSON.stringify([selector.scope, selector.host, selector.port, key.fingerprint()])
                try {
                    const decision = requireManagedAccess('host-key-exception', scope)
                    this.hostTrust = `approved exception from ${decision.source} until ${decision.expires}`
                    return true
                } catch { /* the original pin stays in force */ }
            }
            if (this.managedConnection || (changed && strictPin) || (this.acceptedFingerprint && key.fingerprint() !== this.acceptedFingerprint)) {
                this.emitServiceMessage('Rejected changed host identity')
                return false
            }
            const modal = this.ngbModal.open(HostKeyPromptModalComponent)
            modal.componentInstance.selector = selector
            modal.componentInstance.digest = keyDigest
            const decision = await modal.result.catch(() => false)
            if (decision !== 'accepted once' && decision !== 'accepted and pinned') { return false }
            this.hostTrust = changed ? 'changed identity, ' + decision : decision
            return true
        }
        this.hostTrust = 'verified pin'
        return true
    }

    emitServiceMessage (msg: string): void {
        this.serviceMessage.next(msg)
        this.logger.info(stripAnsi(msg))
    }

    emitKeyboardInteractivePrompt (prompt: KeyboardInteractivePrompt): void {
        this.logger.info('Keyboard-interactive authentication requested')
        this.serviceMessage.next(colors.bgBlackBright(' ') + ' Keyboard-interactive auth requested')
        if (prompt.instruction) {
            for (const line of prompt.instruction.split('\n')) {
                this.serviceMessage.next(line)
            }
        }
        this.keyboardInteractivePrompt.next(prompt)
    }

    async handleAuth (): Promise<russh.AuthenticatedSSHClient|null> {
        const subscription = this.ssh.disconnect$.subscribe(() => {
            // Auto auth and >=3 keys found
            if (!this.profile.options.auth && this.allAuthMethods.filter(x => x.type === 'publickey').length >= 3) {
                this.emitServiceMessage('The server has disconnected during authentication.')
                this.emitServiceMessage('This may happen if too many private key authentication attemps are made.')
                this.emitServiceMessage('You can set the specific private key for authentication in the profile settings.')
            }
        })
        try {
            return await this._handleAuth()
        } finally {
            subscription.unsubscribe()
        }
    }

    // eslint-disable-next-line max-statements
    private async _handleAuth (): Promise<russh.AuthenticatedSSHClient|null> {
        this.activePrivateKey = null

        if (!(this.ssh instanceof russh.SSHClient)) {
            throw new Error('Wrong state for auth handling')
        }

        if (!this.authUsername) {
            throw new Error('No username')
        }

        const noneResult = await this.ssh.authenticateNone(this.authUsername)
        if (noneResult instanceof russh.AuthenticatedSSHClient) {
            this.userAuthentication = 'none (server granted access without credentials)'
            return noneResult
        }

        let remainingMethods = this.allAuthMethods.filter(method => !this.requirePQUser ||
            method.type === 'publickey' || (method.type === 'agent' && !!method.publicKey && isPostQuantumHostKey(method.publicKey.algorithm())))
        let stored: Promise<string|null>|undefined
        const storedPassword = () => {
            if (!this.credentialsAllowed || this.requirePQUser) { return Promise.resolve(null) }
            return stored ??= this.passwordStorage.loadPassword(this.profile, this.authUsername ?? undefined)
        }
        let methodsLeft = noneResult.remainingMethods

        const updateAuthPlan = (failure: russh.AuthFailure) => {
            const plan = updateAuthPlanAfterFailure(
                remainingMethods,
                failure,
                sshAuthTypeForMethod,
                (authType): AuthMethod|null => !this.requirePQUser && authType === 'keyboard-interactive' ? { type: 'keyboard-interactive' } : null,
            )
            remainingMethods = plan.remainingMethods
            if (plan.allowedMethods.length) {
                methodsLeft = plan.allowedMethods
            }
        }

        while (true) {
            const method = selectNextAuthMethod(remainingMethods, methodsLeft, sshAuthTypeForMethod)

            if (this.closing || this.previouslyDisconnected || !method) {
                return null
            }

            remainingMethods = remainingMethods.filter(x => x !== method)

            if (method.type === 'saved-password') {
                this.emitServiceMessage(this.translate.instant('Using saved password'))
                const result = await this.ssh.authenticateWithPassword(this.authUsername, method.password)
                if (result instanceof russh.AuthenticatedSSHClient) {
                    this.userAuthentication = 'password'
                    return result
                }
                updateAuthPlan(result)
            }
            if (method.type === 'prompt-password') {
                const saved = await storedPassword()
                if (this.closing) { return null }
                if (this.credentialsAllowed && saved != null && saved !== this.profile.options.password) {
                    const result = await this.ssh.authenticateWithPassword(this.authUsername, saved)
                    if (result instanceof russh.AuthenticatedSSHClient) {
                        this.userAuthentication = 'password'
                        return result
                    }
                    updateAuthPlan(result)
                    if (methodsLeft.length && !methodsLeft.includes('password')) { continue }
                }
                const modal = this.ngbModal.open(PromptModalComponent)
                modal.componentInstance.prompt = `Password for ${this.authUsername}@${this.profile.options.host}`
                modal.componentInstance.password = true
                modal.componentInstance.showRememberCheckbox = this.credentialsAllowed

                try {
                    const promptResult = await modal.result.catch(() => null)
                    if (promptResult) {
                        if (this.closing) { return null }
                        const result = await this.ssh.authenticateWithPassword(this.authUsername, promptResult.value)
                        if (result instanceof russh.AuthenticatedSSHClient) {
                            if (promptResult.remember) { this.savedPassword = promptResult.value }
                            this.userAuthentication = 'password'
                            return result
                        }
                        updateAuthPlan(result)
                    } else {
                        continue
                    }
                } catch {
                    continue
                }
            }
            if (method.type === 'publickey') {
                try {
                    const key = await this.loadPrivateKey(method.name, method.contents)
                    this.emitServiceMessage(`Trying private key: ${method.name}`)
                    if (this.closing) { return null }
                    if (this.revokedUserKeys.includes(key.fingerprint) || (this.requirePQUser && !isPostQuantumHostKey(key.algorithm))) { continue }
                    const result = await this.ssh.authenticateWithKeyPair(this.authUsername, key, null)
                    if (result instanceof russh.AuthenticatedSSHClient) {
                        this.userAuthentication = 'public key (' + key.algorithm + ')'
                        return result
                    }
                    updateAuthPlan(result)
                } catch (e) {
                    this.emitServiceMessage(colors.bgYellow.yellow.black(' ! ') + ` Failed to load private key ${method.name}: ${e}`)
                    continue
                }
            }
            if (method.type === 'keyboard-interactive') {
                let remember: string|undefined
                let state: russh.AuthenticatedSSHClient|russh.KeyboardInteractiveAuthenticationState = await this.ssh.startKeyboardInteractiveAuthentication(this.authUsername)

                while (true) {
                    if (state.state === 'failure') {
                        updateAuthPlan(state)
                        break
                    }

                    const prompts = state.prompts()

                    let responses: string[] = []
                    // OpenSSH can send a k-i request without prompts
                    // just respond ok to it
                    if (prompts.length > 0) {
                        const prompt = new KeyboardInteractivePrompt(
                            state.name,
                            state.instructions,
                            state.prompts(),
                            this.credentialsAllowed,
                        )

                        if (method.savedPassword == null && prompt.prompts.some((_, i) => prompt.isAPasswordPrompt(i))) {
                            method.savedPassword = (await storedPassword()) ?? undefined
                            if (this.closing) { return null }
                        }
                        if (this.credentialsAllowed && method.savedPassword != null) {
                            // eslint-disable-next-line max-depth
                            for (let i = 0; i < prompt.prompts.length; i++) {
                                // eslint-disable-next-line max-depth
                                if (prompt.isAPasswordPrompt(i)) {
                                    prompt.responses[i] = method.savedPassword
                                }
                            }
                        }

                        this.emitKeyboardInteractivePrompt(prompt)

                        try {
                            // eslint-disable-next-line @typescript-eslint/await-thenable
                            responses = await prompt.promise
                            if (this.closing) { return null }
                            if (prompt.prompts.some((_, i) => prompt.isAPasswordPrompt(i))) { remember = undefined }
                            if (prompt.rememberIndex !== null && prompt.isAPasswordPrompt(prompt.rememberIndex)) {
                                remember = responses[prompt.rememberIndex]
                            }
                        } catch {
                            break // this loop
                        }
                    }

                    state = await this.ssh.continueKeyboardInteractiveAuthentication(responses)

                    if (state instanceof russh.AuthenticatedSSHClient) {
                        this.savedPassword = remember
                        this.userAuthentication = 'keyboard-interactive'
                        return state
                    }
                }
            }
            if (method.type === 'agent') {
                try {
                    if (this.revokedUserKeys.length && (!method.publicKey || this.revokedUserKeys.includes(method.publicKey.fingerprint()))) { continue }
                    const result = method.publicKey ? await this.ssh.authenticateWithAgentIdentity(this.authUsername, method, method.publicKey) : await this.ssh.authenticateWithAgent(this.authUsername, method)
                    if (result instanceof russh.AuthenticatedSSHClient) {
                        this.userAuthentication = 'SSH agent'
                        try {
                            const expiry = Number(method.publicKey?.certificateExpiry?.())
                            if (expiry > 0 && expiry < 8640000000000) {
                                this.credentialExpires = new Date(expiry * 1000).toISOString()
                            }
                        } catch { /* Optional metadata must never affect authentication. */ }
                        return result
                    }
                    updateAuthPlan(result)
                } catch (e) {
                    const identitySuffix = method.publicKey ? ` with identity ${method.publicKey.fingerprint()}` : ''
                    this.emitServiceMessage(colors.bgYellow.yellow.black(' ! ') + ` Failed to authenticate using agent${identitySuffix}: ${e}`)
                    continue
                }
            }
        }
        return null
    }

    async addPortForward (fw: ForwardedPort): Promise<void> {
        if (!this.open || this.closing || this.securityPolicy === 'restricted-legacy') { throw new Error('Port forwarding unavailable') }
        if (fw.type === PortForwardType.Dynamic && !['127.0.0.1', '::1'].includes(fw.host)) {
            throw new Error('Dynamic forwarding requires an explicit loopback listener')
        }
        if (fw.type !== PortForwardType.Dynamic && !validTarget(fw.targetAddress, fw.targetPort)) { throw new Error('Invalid forwarding destination') }
        if (!Number.isInteger(fw.port) || fw.port < 1 || fw.port > 65535) { throw new Error('Invalid forwarding port') }
        requireManagedAccess('forward', JSON.stringify([connectionResource(this.profile), fw.type, fw.host, fw.port, fw.targetAddress, fw.targetPort]))
        if (fw.type === PortForwardType.Local || fw.type === PortForwardType.Dynamic) {
            await fw.startLocalListener(async (accept, reject, sourceAddress, sourcePort, targetAddress, targetPort) => {
                const allowed = () => validTarget(targetAddress, targetPort) && this.allowedForward(fw, targetAddress, targetPort)
                if (!(this.ssh instanceof russh.AuthenticatedSSHClient) || !allowed()) { reject(); return }
                try {
                    const channel = await this.ssh.activateChannel(await this.ssh.openTCPForwardChannel({
                        addressToConnectTo: targetAddress, portToConnectTo: targetPort,
                        originatorAddress: sourceAddress ?? '127.0.0.1', originatorPort: sourcePort ?? 0,
                    }))
                    if (!this.trackChannel(channel, allowed)) { reject(); return }
                    this.setupSocketChannelEvents(channel, accept(), 'Local forward')
                } catch { reject() }
            }).then(() => {
                if (this.closing) { fw.stopLocalListener(); return }
                this.logger.info(`Forwarded ${fw}`)
                this.forwardedPorts.push(fw)
            }).catch(e => {
                this.logger.error(`Failed to forward port ${fw}: ${e}`)
                throw e
            })
        }
        if (fw.type === PortForwardType.Remote) {
            if (!(this.ssh instanceof russh.AuthenticatedSSHClient)) {
                throw new Error('Cannot add remote port forward before auth')
            }
            try {
                await this.ssh.forwardTCPPort(fw.host, fw.port)
            } catch (err) {
                // eslint-disable-next-line @typescript-eslint/no-base-to-string
                this.logger.error(`Remote rejected port forwarding for ${fw}: ${err}`)
                throw err
            }
            this.logger.info(`Forwarded ${fw}`)
            this.forwardedPorts.push(fw)
        }
    }

    async removePortForward (fw: ForwardedPort): Promise<void> {
        if (fw.type === PortForwardType.Local || fw.type === PortForwardType.Dynamic) {
            fw.stopLocalListener()
            this.forwardedPorts = this.forwardedPorts.filter(x => x !== fw)
        }
        if (fw.type === PortForwardType.Remote) {
            if (!(this.ssh instanceof russh.AuthenticatedSSHClient)) {
                throw new Error('Cannot remove remote port forward before auth')
            }
            this.forwardedPorts = this.forwardedPorts.filter(x => x !== fw)
            await this.ssh.stopForwardingTCPPort(fw.host, fw.port)
        }
        this.logger.info(`Stopped forwarding ${fw}`)
    }

    async destroy (): Promise<void> {
        if (this.closing) { return }
        this.closing = true
        this.open = false
        this.logger.info('Destroying')
        this.willDestroy.next()
        this.willDestroy.complete()
        this.serviceMessage.complete()
        await this.ssh?.disconnect().catch(() => {})
    }

    async openShellChannel (options: SSHShellChannelOptions): Promise<russh.Channel> {
        if (!(this.ssh instanceof russh.AuthenticatedSSHClient)) {
            throw new Error('Cannot open shell channel before auth')
        }
        const ch = await this.ssh.activateChannel(await this.ssh.openSessionChannel())
        await requestShellPTY(ch, options)
        if (this.securityPolicy === 'restricted-legacy' && (options.x11 || this.profile.options.agentForward)) {
            await ch.close()
            throw new Error('Restricted legacy sessions prohibit forwarding.')
        }
        ch.closed$.subscribe(() => {
            this.agentGrants.delete(ch.id)
            this.x11Cookies.get(ch.id)?.fill(0)
            this.x11Cookies.delete(ch.id)
        })
        if (options.x11) {
            requireManagedAccess('forward', 'x11:' + connectionResource(this.profile))
            const cookie = crypto.randomBytes(16)
            await ch.requestX11Forwarding({
                singleConnection: false,
                authProtocol: 'MIT-MAGIC-COOKIE-1',
                authCookie: cookie.toString('hex'),
                screenNumber: 0,
            })
            this.x11Cookies.set(ch.id, cookie)
        }
        if (this.profile.options.agentForward) {
            requireManagedAccess('forward', 'agent:' + connectionResource(this.profile))
            await ch.requestAgentForwarding()
            this.agentGrants.add(ch.id)
        }
        await ch.requestShell()
        return ch
    }

    private setupSocketChannelEvents (channel: russh.Channel, socket: Socket, logPrefix: string, bindData = true): void {
        // X11 uses its own authenticated reader.
        if (bindData) { channel.data$.subscribe({
            next: data => socket.write(data),
            error: err => {
                this.logger.error(`${logPrefix}: channel data error: ${err}`)
                socket.destroy()
            },
        }) }

        // Socket → Channel data flow with proper conversion
        socket.on('data', data => {
            try {
                channel.write(new Uint8Array(data.buffer, data.byteOffset, data.byteLength))
            } catch (err) {
                this.logger.error(`${logPrefix}: channel write error: ${err}`)
                socket.destroy(new Error(`${logPrefix}failed to write to channel: ${err}`))
            }
        })

        // Handle EOF from remote
        channel.eof$.subscribe(() => {
            this.logger.debug(`${logPrefix}: channel EOF received, ending socket`)
            socket.end()
        })

        // Handle channel close
        channel.closed$.subscribe(() => {
            this.logger.debug(`${logPrefix}: channel closed, destroying socket`)
            socket.destroy()
        })

        // Handle socket errors
        socket.on('error', err => {
            this.logger.error(`${logPrefix}: socket error: ${err}`)
            channel.close()
        })

        // Handle socket close
        socket.on('close', () => {
            this.logger.debug(`${logPrefix}: socket closed, closing channel`)
            channel.close()
        })

        // Handle EOF from local
        socket.on('end', () => {
            this.logger.debug(`${logPrefix}: socket end, sending EOF to channel`)
            channel.eof()
        })
    }

    async loadPrivateKey (name: string, privateKeyContents: Buffer): Promise<russh.KeyPair> {
        this.activePrivateKey = await this.loadPrivateKeyWithPassphraseMaybe(privateKeyContents.toString())
        return this.activePrivateKey
    }

    async loadPrivateKeyWithPassphraseMaybe (privateKey: string): Promise<russh.KeyPair> {
        const keyHash = crypto.createHash('sha512').update(JSON.stringify([trustScope(this.profile), this.authUsername, privateKey])).digest('hex')

        privateKey = privateKey.replaceAll('EC PRIVATE KEY', 'PRIVATE KEY')

        let rememberPassphrase = false
        let triedSavedPassphrase = false
        let passphrase: string|null = null
        while (true) {
            try {
                const key = await russh.KeyPair.parse(privateKey, passphrase ?? undefined)
                if (rememberPassphrase && passphrase && !this.closing && this.credentialsAllowed) {
                    await this.passwordStorage.savePrivateKeyPassword(keyHash, passphrase)
                        .catch(() => this.notifications.error('Could not save the key passphrase'))
                }
                return key
            } catch (e) {
                if (!triedSavedPassphrase && this.credentialsAllowed) {
                    passphrase = await this.passwordStorage.loadPrivateKeyPassword(keyHash)
                    triedSavedPassphrase = true
                    continue
                }
                if ([
                    'Error: Keys(KeyIsEncrypted)',
                    'Error: Keys(SshKey(Ppk(Encrypted)))',
                    'Error: Keys(SshKey(Ppk(IncorrectMac)))',
                    'Error: Keys(SshKey(Crypto))',
                ].includes(e.toString())) {

                    const modal = this.ngbModal.open(PromptModalComponent)
                    modal.componentInstance.prompt = 'Private key passphrase'
                    modal.componentInstance.password = true
                    modal.componentInstance.showRememberCheckbox = this.credentialsAllowed

                    const result = await modal.result.catch(() => {
                        throw new Error('Passphrase prompt cancelled')
                    })

                    passphrase = result?.value
                    rememberPassphrase = !!result.remember
                } else {
                    this.notifications.error('Could not read the private key', e.toString())
                    throw e
                }
            }
        }
    }

    ref (): void {
        this.refCount++
    }

    unref (): void {
        this.refCount--
        if (this.refCount === 0) {
            this.destroy()
        }
    }
}
