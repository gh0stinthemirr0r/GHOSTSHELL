import * as russh from 'russh'
import { Component, HostBinding } from '@angular/core'
import { X11Socket } from '../session/x11'
import { snapshotRoute, trustScope } from '../session/guards'
import { SSHProfile } from '../api'
import { PlatformService, ConfigService, FileProvidersService, NotificationsService, ProfilesService, HostAppService, Platform } from 'ghostshell-core'
import { supportedAlgorithms } from '../algorithms'
import { isHybridPostQuantumKex, isPostQuantumHostKey, isPostQuantumKex, sortByStrength } from '../securityPolicy'
import { canReportNegotiatedAlgorithms } from '../connectionSecurity'

/** @hidden */
@Component({
    templateUrl: './sshSettingsTab.component.pug',
})
export class SSHSettingsTabComponent {
    Platform = Platform
    defaultX11Display: string

    /** What this build's SSH library implements, in the order connections offer it */
    hybridKex = sortByStrength('kex', supportedAlgorithms.kex.filter(isHybridPostQuantumKex))
    pureKex = sortByStrength('kex', supportedAlgorithms.kex.filter(alg => isPostQuantumKex(alg) && !isHybridPostQuantumKex(alg)))
    postQuantumHostKeys = sortByStrength('serverHostKey', supportedAlgorithms.serverHostKey.filter(isPostQuantumHostKey))
    reportsNegotiatedAlgorithms = canReportNegotiatedAlgorithms(russh.SSHClient)

    @HostBinding('class.content-box') true

    constructor (
        private platform: PlatformService,
        private fileProviders: FileProvidersService,
        private notifications: NotificationsService,
        private profiles: ProfilesService,
        public config: ConfigService,
        public hostApp: HostAppService,
    ) {
        const spec = X11Socket.resolveDisplaySpec()
        if ('path' in spec) {
            this.defaultX11Display = spec.path
        } else {
            this.defaultX11Display = `${spec.host}:${spec.port}`
        }
    }

    references: { name: string, source: string, profiles: string[], info?: string, fingerprint?: string, expires?: string }[] = []
    uses: { profile: string, identity: string, source?: string, time: string, fingerprint: string }[] = []
    composites: string[] = []

    async ngOnInit () {
        const profiles = (await this.profiles.getProfiles({ includeBuiltin: false })).filter(p => p.type === 'ssh')
            .map(p => this.profiles.getConfigProxyForProfile<SSHProfile>(p))
        const names = new Map<string, string>()
        const byId = new Map(profiles.map(p => [p.id, p]))
        for (const p of profiles) {
            try {
                const [snapshot] = snapshotRoute(p, id => byId.get(id))
                names.set(trustScope(snapshot), p.name)
            } catch { /* Unresolved or retired routes must not inherit an old label. */ }
        }
        const keys = new Map<string, Set<string>>()
        for (const profile of profiles) {
            for (let ref of profile.options.privateKeys) {
                ref = ref.replace('%h', profile.options.host).replace('%r', profile.options.user)
                const dependents = keys.get(ref) ?? new Set<string>()
                dependents.add(profile.name + ' · ' + (profile.options.auth ?? 'automatic'))
                keys.set(ref, dependents)
            }
        }
        this.references = [...keys].map(([name, dependents]) => ({ name, source: name.startsWith('vault://') ? 'GhostVault' : 'Filesystem', profiles: [...dependents] }))
        this.uses = this.config.store.ssh.identityObservations.map(o => ({ ...o, fingerprint: String(o.identity).split(' ')[1], profile: names.get(o.scope) || 'Previous profile or route' }))
        this.composites = this.config.store.ssh.knownHosts.filter(pin => pin.type === 'ssh-mldsa44-ed25519@openssh.com')
            .map(pin => [names.get(pin.scope) || 'Previous profile or route', pin.host + ':' + pin.port, 'SHA256:' + pin.digest.replace(/=+$/, '')].join(' · '))
    }

    async inspect (entry: { name: string, info?: string, fingerprint?: string, expires?: string }) {
        entry.fingerprint = undefined
        entry.expires = undefined
        let data: Buffer|undefined
        try {
            const path = entry.name.endsWith('.pub') || entry.name.startsWith('vault://') ? entry.name : entry.name + '.pub'
            data = await this.fileProviders.retrieveFile(path)
            const key = russh.parsePublicKey(data.toString('utf8'))
            const expiry = key.certificateExpiry?.()
            const date = Number(expiry) * 1000
            entry.fingerprint = key.fingerprint()
            const used = this.uses.filter(item => item.fingerprint === entry.fingerprint)
            const details = [key.algorithm(), key.fingerprint(), used.length ? 'Last use ' + used[0].time : 'No retained use']
            if (key.algorithm().endsWith('ed25519@openssh.com') && key.algorithm().includes('mldsa')) {
                details.push('Experimental composite. Enroll a replacement before retiring this key.')
            }
            if (expiry && date < Date.now() + 30 * 86400000) {
                entry.expires = date <= Date.now() ? 'Expired' : 'Expires within 30 days'
            }
            if (expiry) {
                details.push(date < 8640000000000000 ? 'Expires ' + new Date(date).toISOString() : 'No expiry',
                    'Principals ' + (key.certificatePrincipals?.()?.join(', ') || 'any'),
                    'CA signature ' + key.certificateSignature?.())
            }
            entry.info = details.join(' · ')
        } catch { entry.info = 'No readable public companion key. Check the .pub reference.' } finally { data?.fill(0) }
    }

    blocked (fingerprint: string): boolean {
        return String(this.config.store.ssh.revokedUserKeys).split(/\s+/).includes(fingerprint)
    }

    async block (fingerprint: string) {
        if (!/^SHA256:[A-Za-z0-9+/]{43}$/.test(fingerprint) || this.blocked(fingerprint)) { return }
        const affected = this.uses.filter(use => use.fingerprint === fingerprint).map(use => use.profile)
        const choice = await this.platform.showMessageBox({
            type: 'warning', message: 'Block this identity on this installation?',
            detail: [fingerprint, 'Reconnect active sessions. New sign-ins will require a different identity. This does not remove a key from a device.',
                ...affected].join('\n'), buttons: ['Cancel', 'Block user key'], defaultId: 0, cancelId: 0,
        })
        if (choice.response !== 1 || this.blocked(fingerprint)) { return }
        this.config.store.ssh.revokedUserKeys = [this.config.store.ssh.revokedUserKeys, fingerprint].filter(Boolean).join('\n')
        try { await this.config.save() } catch { this.notifications.error('The key is blocked in memory. Settings could not be saved.') }
    }

    async clearUses () {
        this.config.store.ssh.identityObservations = []
        try {
            await this.config.save()
            this.uses = []
        } catch { this.notifications.error('Could not clear identity metadata') }
    }
}
