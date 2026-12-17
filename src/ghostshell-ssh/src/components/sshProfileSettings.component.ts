/* eslint-disable @typescript-eslint/explicit-module-boundary-types */
import { marker as _ } from '@biesbjerg/ngx-translate-extract-marker'
import { Component, ViewChild } from '@angular/core'
import { NgbModal } from '@ng-bootstrap/ng-bootstrap'
import { firstBy } from 'thenby'

import { KnownHost, SSHKnownHostsService } from '../services/sshKnownHosts.service'
import { approvedAlgorithms, exceptionScope, needsException, snapshotRoute, stableAccount, trustScope } from '../session/guards'
import { ConfigService, NotificationsService, FileProvidersService, Platform, PlatformService, HostAppService, PromptModalComponent, PartialProfile, ProfilesService, ProfileSettingsComponent, FullyDefined, ProxifiedConfig, TranslateService } from 'ghostshell-core'
import { LoginScriptsSettingsComponent } from 'ghostshell-terminal'
import { PasswordStorageService } from '../services/passwordStorage.service'
import { ForwardedPortConfig, SSHAlgorithmType, SSHProfile } from '../api'
import { defaultAlgorithms, supportedAlgorithms } from '../algorithms'
import { SSHProfilesService } from '../profiles'
import { isLegacyAlgorithm, effectiveAlgorithms, resolveSecurityPolicy, isHybridPostQuantumHostKey, isHybridPostQuantumKex, isPostQuantumHostKey, isPostQuantumKex, sortByStrength } from '../securityPolicy'

/** A checkbox in the Ciphers tab */
interface AlgorithmChoice {
    alg: string
    label: string
}

function kexChoice (alg: string): AlgorithmChoice {
    if (isHybridPostQuantumKex(alg)) {
        return { alg, label: `${alg} (post-quantum hybrid)` }
    }
    return { alg, label: isPostQuantumKex(alg) ? `${alg} (post-quantum only, no classical half; experimental)` : alg }
}

function hostKeyChoice (alg: string): AlgorithmChoice {
    if (isHybridPostQuantumHostKey(alg)) {
        return { alg, label: `${alg} (post-quantum hybrid signature)` }
    }
    return { alg, label: isPostQuantumHostKey(alg) ? `${alg} (post-quantum signature)` : alg }
}

/** @hidden */
@Component({
    templateUrl: './sshProfileSettings.component.pug',
})
export class SSHProfileSettingsComponent implements ProfileSettingsComponent<SSHProfile, SSHProfilesService> {
    Platform = Platform
    profile: ProxifiedConfig<FullyDefined<SSHProfile>>
    private checkedPassword: string|null = null

    private get scoped (): SSHProfile {
        const selected = { ...this.profile, options: { ...this.profile.options } }
        if (this.connectionMode !== 'proxyCommand') { selected.options.proxyCommand = null }
        if (this.connectionMode !== 'jumpHost') { selected.options.jumpHost = null }
        if (this.connectionMode !== 'socksProxy') { selected.options.socksProxyHost = null; selected.options.socksProxyPort = null }
        if (this.connectionMode !== 'httpProxy') { selected.options.httpProxyHost = null; selected.options.httpProxyPort = null }
        if (this.connectionMode === 'jumpHost' && !selected.options.jumpHost) { throw new Error('Choose a jump host first') }
        return snapshotRoute(selected, id => {
            const matches = this.jumpHosts?.filter(p => p.id === id)
            return matches?.length === 1 ? this.profilesService.getConfigProxyForProfile<SSHProfile>(matches[0]) : undefined
        })[0]
    }

    get hasSavedPassword (): boolean {
        try { return !!this.checkedPassword && this.checkedPassword === exceptionScope(this.scoped) } catch { return false }
    }

    get canStorePassword (): boolean {
        try { return stableAccount(this.scoped) } catch { return false }
    }

    connectionMode: 'direct'|'proxyCommand'|'jumpHost'|'socksProxy'|'httpProxy' = 'direct'

    supportedAlgorithms = supportedAlgorithms
    /** In the order the policies offer them, post-quantum ones first and marked */
    kexChoices = sortByStrength('kex', supportedAlgorithms.kex).map(kexChoice)
    hostKeyChoices = sortByStrength('serverHostKey', supportedAlgorithms.serverHostKey).map(hostKeyChoice)
    algorithms: Record<string, Record<string, boolean>> = {}
    jumpHosts: PartialProfile<SSHProfile>[]
    @ViewChild('loginScriptsSettings') loginScriptsSettings: LoginScriptsSettingsComponent|null

    constructor (
        private config: ConfigService,
        private notifications: NotificationsService,
        private knownHosts: SSHKnownHostsService,
        public hostApp: HostAppService,
        private profilesService: ProfilesService,
        private passwordStorage: PasswordStorageService,
        private ngbModal: NgbModal,
        private fileProviders: FileProvidersService,
        private platform: PlatformService,
        private translate: TranslateService,
    ) { }

    async ngOnInit () {
        this.jumpHosts = (await this.profilesService.getProfiles()).filter(x => x.type === 'ssh' && !x.isTemplate && x.id && x.id !== this.profile.id)
        this.jumpHosts.sort(firstBy(x => this.getJumpHostLabel(x)))

        for (const k of Object.values(SSHAlgorithmType)) {
            this.algorithms[k] = {}
            for (const alg of this.profile.options.algorithms[k]) {
                this.algorithms[k][alg] = true
            }
        }

        if (this.profile.options.proxyCommand) {
            this.connectionMode = 'proxyCommand'
        } else if (this.profile.options.jumpHost) {
            this.connectionMode = 'jumpHost'
        } else if (this.profile.options.socksProxyHost) {
            this.connectionMode = 'socksProxy'
        } else if (this.profile.options.httpProxyHost) {
            this.connectionMode = 'httpProxy'
        }

    }

    async checkPassword () {
        try {
            const profile = this.scoped
            this.checkedPassword = (await this.passwordStorage.loadPassword(profile)) == null ? null : exceptionScope(profile)
            if (!this.hasSavedPassword) { this.notifications.notice('No password stored for this profile, account and route.') }
        } catch { this.notifications.error('Could not check for a stored password') }
    }

    get selectedPolicy () {
        return resolveSecurityPolicy(this.profile.options.securityPolicy, this.config.store.security?.sshPolicy, this.config.store.ssh.minimumPolicy)
    }

    get legacy () { return needsException(this.selectedPolicy) }

    legacyChoices = Object.values(SSHAlgorithmType).flatMap(kind => supportedAlgorithms[kind].filter(name => isLegacyAlgorithm(kind, name))).join(', ')

    get preview () {
        const p = this.profile.options
        try {
            const lists = Object.fromEntries(Object.entries(this.algorithms).map(([k, map]) => [k, Object.keys(map).filter(n => map[n])]))
            const extras = approvedAlgorithms(this.scoped, this.selectedPolicy, supportedAlgorithms)
            const offer = effectiveAlgorithms(lists, this.selectedPolicy, supportedAlgorithms, defaultAlgorithms, [], extras, this.config.store.ssh.require256)
            if (p.requirePQHost || this.config.store.ssh.requirePQHost) { offer.serverHostKey = offer.serverHostKey.filter(isPostQuantumHostKey) }
            const rows = Object.entries(offer).map(([k, names]) => k + ' · ' + (names.join(', ') || 'BLOCKED · empty selection'))
            if (extras.length) {
                const before = effectiveAlgorithms(lists, 'compatible', supportedAlgorithms, defaultAlgorithms, [], [], this.config.store.ssh.require256)
                for (const kind of Object.values(SSHAlgorithmType)) {
                    const extra = offer[kind].filter(n => !before[kind].includes(n))
                    if (extra.length) { rows.unshift(kind + ' · adds ' + extra.join(', ')) }
                }
                const blocked = extras.filter(n => !Object.values(offer).flat().includes(n))
                if (blocked.length) { rows.unshift('Blocked by other requirements · ' + blocked.join(', ')) }
            }
            return rows.join('\n')
        } catch (e) { return String(e) }
    }

    get unscopedPins (): KnownHost[] {
        const p = this.profile.options
        return this.config.store.ssh.knownHosts.filter(k => !k.scope && k.host.toLowerCase() === p.host.trim().toLowerCase() && k.port === (p.port ?? 22))
    }

    get routeReady () {
        try { return !!this.scoped.id } catch { return false }
    }

    async enrollPin (pin: KnownHost) {
        const p = this.profile.options
        const scope = trustScope(this.scoped)
        const selector = { host: p.host.trim().toLowerCase(), port: p.port ?? 22, type: pin.type, scope }
        if (!this.profile.id || this.knownHosts.getFor(selector)) { this.notifications.error('Save this profile first. Existing scoped pins cannot be replaced here.'); return }
        const ok = await this.platform.showMessageBox({
            message: 'Independently verified this host key for ' + this.profile.name + '?',
            detail: [selector.host, selector.port, pin.type, 'SHA256:' + pin.digest.replace(/=+$/, ''), 'Scope ' + scope].join(' · '),
            buttons: ['Enroll verified pin', 'Cancel'], defaultId: 1, cancelId: 1, type: 'warning',
        })
        if (ok.response !== 0 || trustScope(this.scoped) !== scope) { return }
        try {
            await this.knownHosts.store(selector, pin.digest)
            this.notifications.notice('Host key enrolled. Previous unscoped entry retained.')
        } catch { this.notifications.error('Unable to save the pin') }
    }

    async bindException () {
        const p = this.profile.options
        if (!this.profile.id) { this.notifications.error('Save and reopen this profile first.'); return }
        const scope = exceptionScope(this.scoped)
        const ok = await this.platform.showMessageBox({
            message: 'Bind a legacy SSH exception to this hop?',
            detail: [this.profile.name, p.user + '@' + p.host + ':' + (p.port ?? 22), p.exceptionOwner, p.exceptionTicket, p.exceptionAlgorithms,
                p.exceptionFingerprint, p.exceptionUntil, 'Scope ' + scope, 'Verify the fingerprint independently. A site minimum or managed access policy may still block this exception.'].join('\n'),
            buttons: ['Bind exception', 'Cancel'], defaultId: 1, cancelId: 1, type: 'warning',
        })
        if (ok.response !== 0 || exceptionScope(this.scoped) !== scope) { return }
        p.exceptionScope = scope
        try { approvedAlgorithms(this.scoped, this.selectedPolicy, supportedAlgorithms) } catch (e) {
            p.exceptionScope = ''
            this.notifications.error(String(e))
        }
    }

    async migratePassword () {
        const account = this.profile.options.user
        const scope = trustScope(this.scoped)
        const ok = await this.platform.showMessageBox({
            message: 'Copy a password from older settings?',
            detail: 'Verify the previous account belongs to this customer and route. The previous entry will remain in storage.\n' +
                [this.profile.name, account + '@' + this.profile.options.host + ':' + (this.profile.options.port ?? 22), scope].join('\n'),
            buttons: ['Copy password', 'Cancel'], defaultId: 1, cancelId: 1, type: 'warning',
        })
        if (ok.response !== 0 || scope !== trustScope(this.scoped) || account !== this.profile.options.user) { return }
        try {
            const profile = this.scoped
            this.checkedPassword = await this.passwordStorage.migrateLegacyPassword(profile) ? exceptionScope(profile) : null
            if (!this.hasSavedPassword) { this.notifications.error('No matching old entry or an existing scoped password was found.') }
        } catch { this.notifications.error('Password migration was cancelled or failed') }
    }

    getJumpHostLabel (p: PartialProfile<SSHProfile>) {
        return p.group ? `${this.profilesService.resolveProfileGroupName(p.group)} / ${p.name}` : p.name
    }

    async setPassword () {
        const profile = this.scoped
        const modal = this.ngbModal.open(PromptModalComponent)
        modal.componentInstance.prompt = `Password for ${this.profile.options.user}@${this.profile.options.host}`
        modal.componentInstance.password = true
        try {
            const result = await modal.result.catch(() => null)
            // Allow saving a blank password (servers with PermitEmptyPasswords),
            // but guard against a malformed modal result carrying no string value.
            if (typeof result?.value !== 'string') {
                return
            }
            // An empty field is far more often an accidental OK than a deliberate
            // blank password, and a stored blank is then offered - and rejected -
            // on every connection, so make the intent explicit.
            if (result.value === '' && !await this.confirmBlankPassword()) {
                return
            }
            if (exceptionScope(profile) !== exceptionScope(this.scoped)) { throw new Error('Profile changed') }
            await this.passwordStorage.savePassword(profile, result.value)
            this.checkedPassword = exceptionScope(profile)
        } catch { this.notifications.error('Password save was cancelled or failed') }
    }

    private async confirmBlankPassword (): Promise<boolean> {
        return (await this.platform.showMessageBox({
            type: 'warning',
            message: this.translate.instant(_('Save an empty password?')),
            detail: this.translate.instant(_('This only works if the server permits empty passwords. GhostShell will offer it on every connection.')),
            buttons: [
                this.translate.instant(_('Save')),
                this.translate.instant(_('Cancel')),
            ],
            defaultId: 0,
            cancelId: 1,
        })).response === 0
    }

    async clearSavedPassword () {
        try {
            const profile = this.scoped
            if (this.checkedPassword !== exceptionScope(profile)) { return }
            await this.passwordStorage.deletePassword(profile)
            this.checkedPassword = null
        } catch { this.notifications.error('Password removal was cancelled or failed') }
    }

    async addPrivateKey () {
        const ref = await this.fileProviders.selectAndStoreFile(`private key for ${this.profile.name}`).catch(() => null)
        if (ref) {
            this.profile.options.privateKeys = [
                ...this.profile.options.privateKeys,
                ref,
            ]
        }
    }

    removePrivateKey (path: string) {
        this.profile.options.privateKeys = this.profile.options.privateKeys.filter(x => x !== path)
    }

    save () {
        for (const k of Object.values(SSHAlgorithmType)) {
            this.profile.options.algorithms[k] = Object.entries(this.algorithms[k])
                .filter(([, v]) => !!v)
                .map(([key]) => key)
            if(k !== SSHAlgorithmType.COMPRESSION) { this.profile.options.algorithms[k].sort() }
        }

        if (this.connectionMode !== 'jumpHost') {
            this.profile.options.jumpHost = null
        }
        if (this.connectionMode !== 'proxyCommand') {
            this.profile.options.proxyCommand = null
        }
        if (this.connectionMode !== 'socksProxy') {
            this.profile.options.socksProxyHost = null
            this.profile.options.socksProxyPort = null
        }
        if (this.connectionMode !== 'httpProxy') {
            this.profile.options.httpProxyHost = null
            this.profile.options.httpProxyPort = null
        }

        this.loginScriptsSettings?.save()
    }

    onForwardAdded (fw: ForwardedPortConfig) {
        this.profile.options.forwardedPorts.push(fw)
    }

    onForwardRemoved (fw: ForwardedPortConfig) {
        this.profile.options.forwardedPorts = this.profile.options.forwardedPorts.filter(x => x !== fw)
    }

    getConnectionDropdownTitle () {
        return {
            direct: 'Direct',
            proxyCommand: 'Proxy command',
            jumpHost: 'Jump host',
            socksProxy: 'SOCKS proxy',
            httpProxy: 'HTTP proxy',
        }[this.connectionMode]
    }
}
