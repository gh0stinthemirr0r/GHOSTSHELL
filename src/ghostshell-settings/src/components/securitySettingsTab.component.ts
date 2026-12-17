import { Component, HostBinding } from '@angular/core'
import { AppService, BaseTabComponent, ConfigService, NotificationsService, PlatformService, SplitTabComponent, VaultService } from 'ghostshell-core'

interface StatusRow {
    area: string
    protection: string
    state: string
    good: boolean
}

/** Node's TLS module in this window, or null where there is none (the web build) */
function nodeTls (): { DEFAULT_ECDH_CURVE: string, DEFAULT_MIN_VERSION: string }|null {
    try {
        return (process as any).getBuiltinModule?.('tls') ?? null
    } catch {
        return null
    }
}

const TLS_VERSIONS: Record<string, string> = {
    TLSv1: 'TLS 1.0+',
    'TLSv1.1': 'TLS 1.1+',
    'TLSv1.2': 'TLS 1.2+',
    'TLSv1.3': 'TLS 1.3 only',
}

/** @hidden */
@Component({
    templateUrl: './securitySettingsTab.component.pug',
})
export class SecuritySettingsTabComponent {
    @HostBinding('class.content-box') true

    sshPolicies = [
        { id: 'quantum-strict', name: 'Quantum-safe only', description: 'Require a verified hybrid exchange and modern authenticated encryption on every SSH hop. Signature requirements are separate under SSH.' },
        { id: 'quantum-preferred', name: 'Quantum-safe preferred', description: 'Offer supported hybrids first, with a modern classical fallback and a visible warning. AES-128-GCM is available unless SSH settings require 256-bit ciphers.' },
        { id: 'compatible', name: 'Modern compatible', description: 'Use modern algorithms selected in the profile. Deprecated algorithms require a separate per-hop exception.' },
    ]

    tlsPolicies = [
        { id: 'pq-strict', name: 'Quantum-safe only', description: 'TLS 1.3 with post-quantum key exchange only (every post-quantum group the TLS library accepts, X25519MLKEM768 first); servers without one are refused.' },
        { id: 'pq-hybrid', name: 'Quantum-safe preferred', description: 'The post-quantum groups offered first, classical X25519 / P-256 / P-384 / P-521 as fallback; TLS 1.2 and later.' },
        { id: 'compatible', name: 'Compatible', description: 'The TLS library\'s own defaults. Negotiated groups depend on the runtime and peer.' },
    ]

    constructor (
        public config: ConfigService,
        public vault: VaultService,
        private app: AppService,
        private platform: PlatformService,
        private notifications: NotificationsService,
    ) { }

    managed: any = null
    managedError = ''
    async refreshAudit (): Promise<void> {
        if (this.managed) { this.managed.audit = await require('electron').ipcRenderer.invoke('managed:flush-audit') }
    }
    async ngOnInit (): Promise<void> {
        if ((process as any).type === 'renderer') {
            try { this.managed = await require('electron').ipcRenderer.invoke('managed:summary') }
            catch (e) { this.managedError = String(e) }
        }
    }

    get s (): any {
        return this.config.store.security
    }

    save (): void {
        this.config.save()
    }

    get sshPolicy (): { name: string, description: string } {
        return this.sshPolicies.find(p => p.id === this.s.sshPolicy) ?? this.sshPolicies[1]
    }

    get tlsPolicy (): { name: string, description: string } {
        return this.tlsPolicies.find(p => p.id === this.s.tlsPolicy) ?? this.tlsPolicies[1]
    }

    /**
     * What the open SSH tabs negotiated, the weakest hop of each (an SSH tab's keyExchangeState:
     * post-quantum, classical, or unknown when the SSH library did not say)
     */
    private sshTabStates (): string[] {
        const tabs: BaseTabComponent[] = this.app.tabs.flatMap(tab => tab instanceof SplitTabComponent ? tab.getAllTabs() : [tab])
        return tabs
            .map(tab => (tab as { keyExchangeState?: unknown }).keyExchangeState)
            .filter((state): state is string => typeof state === 'string')
    }

    private sshTabsRow (): StatusRow {
        const states = this.sshTabStates()
        const count = (state: string) => states.filter(x => x === state).length
        const parts = [
            count('post-quantum') && `${count('post-quantum')} post-quantum`,
            count('classical') && `${count('classical')} classical`,
            count('unknown') && `${count('unknown')} not reported by the SSH library`,
        ].filter(Boolean)
        return {
            area: 'SSH tabs open now',
            protection: 'The key exchange each server chose, the weakest hop of each tab; details in the tab\'s Connection security',
            state: parts.length ? parts.join(' · ') : 'None connected',
            good: !count('classical') && !count('unknown'),
        }
    }

    /** Node's TLS defaults in this window as they are now, which is what the policy sets */
    private nodeTlsRow (): StatusRow {
        const row = { area: 'HTTPS through Node (plugin installation and TUF metadata)', protection: this.tlsPolicy.name }
        const tls = nodeTls()
        if (!tls) {
            return { ...row, state: 'Not used in this build', good: true }
        }
        const groups = tls.DEFAULT_ECDH_CURVE === 'auto' ? [] : tls.DEFAULT_ECDH_CURVE.split(':')
        const pq = groups.filter(group => /MLKEM/i.test(group))
        const version = TLS_VERSIONS[tls.DEFAULT_MIN_VERSION] ?? tls.DEFAULT_MIN_VERSION
        const policy = this.s.tlsPolicy === 'legacy' ? 'pq-hybrid' : this.s.tlsPolicy ?? 'pq-hybrid'
        if (!groups.length) {
            return { ...row, state: `Platform defaults · ${version}`, good: false }
        }
        const pqFirst = pq.length > 0 && groups[0] === pq[0]
        const inForce = pq.length === groups.length
            ? `Post-quantum only: ${pq.join(', ')} · ${version}`
            : pqFirst ? `Post-quantum first: ${pq.join(', ')}; classical fallback · ${version}` : `Classical: ${groups.join(', ')} · ${version}`
        // what each policy sets, so a policy that is not in force (yet) shows as such
        const matches = {
            'pq-strict': pq.length === groups.length && tls.DEFAULT_MIN_VERSION === 'TLSv1.3',
            'pq-hybrid': pqFirst && tls.DEFAULT_MIN_VERSION === 'TLSv1.2',
            compatible: false,
        }[policy] ?? false
        return { ...row, state: matches ? inForce : `Not in force: ${inForce}`, good: matches && pqFirst }
    }

    get status (): StatusRow[] {
        const vaultOn = this.vault.isEnabled()
        return [
            {
                area: 'Secrets (GhostVault)',
                protection: 'Argon2id → AES-256-GCM; post-quantum recovery/escrow/sharing (ML-KEM-1024 + P-384, ML-DSA-87 + P-384)',
                state: vaultOn ? this.vault.isOpen() ? 'Enabled · unlocked' : 'Enabled · locked' : 'Not set up',
                good: vaultOn,
            },
            {
                area: 'Configuration file',
                protection: 'Whole config.yaml inside GhostVault (AES-256-GCM)',
                state: this.config.store.encrypted ? 'Encrypted' : 'Plain text',
                good: !!this.config.store.encrypted,
            },
            {
                area: 'SSH policy',
                protection: `${this.sshPolicy.name} (effective requirements apply on each hop)`,
                state: {
                    'quantum-strict': 'Post-quantum key exchange required',
                    compatible: 'Per profile',
                    legacy: 'Older algorithms allowed',
                }[this.s.sshPolicy] ?? 'Post-quantum first, classical fallback',
                good: this.s.sshPolicy === 'quantum-strict' || this.s.sshPolicy === 'quantum-preferred' || !this.s.sshPolicy,
            },
            this.sshTabsRow(),
            this.nodeTlsRow(),
            {
                area: 'HTTPS through Chromium (settings sync, plugin search and Electron updater downloads)',
                protection: `${process.versions.chrome ? `Chromium ${process.versions.chrome}` : 'Chromium'} defaults, which GHOSTSHELL does not change`,
                state: 'Individual TLS handshakes unobserved',
                good: false,
            },
            {
                area: 'Telnet, raw sockets and VNC',
                protection: 'None (the protocols have no encryption)',
                state: this.s.warnPlaintextProtocols !== false ? 'Warned on connect' : 'No warning',
                good: false,
            },
            {
                area: 'Remote Desktop',
                protection: 'The system RDP client controls encryption and peer authentication',
                state: 'External connection, handshake unobserved',
                good: false,
            },
            {
                area: 'GhostLine history',
                protection: 'AES-256-GCM per record, key from the GhostVault keyring',
                state: this.s.encryptHistory && vaultOn ? this.vault.isOpen() ? 'Encrypted' : 'Locked · paused' : 'Memory only',
                good: this.s.encryptHistory && vaultOn,
            },
            {
                area: 'Session logs',
                protection: 'AES-256-GCM per record, key from the GhostVault keyring',
                state: this.s.encryptLogs ? vaultOn ? 'Encrypted' : 'Unavailable until vault setup' : 'Plain text',
                good: this.s.encryptLogs && vaultOn,
            },
            {
                area: 'Telemetry',
                protection: 'No analytics; crash reports only in builds with an operator DSN',
                state: 'Off',
                good: true,
            },
        ]
    }

    async toggleNeedsVault (key: 'encryptHistory' | 'encryptLogs', value: boolean): Promise<void> {
        if (value && !this.vault.isEnabled()) {
            this.s[key] = true
            await this.platform.showMessageBox({
                type: 'warning',
                message: 'Set up GhostVault first',
                detail: 'The encryption keys for history and logs live in GhostVault. Open Settings → Vault and set a master passphrase.',
                buttons: ['OK'],
                defaultId: 0,
            })
            return
        }
        this.s[key] = value
        this.save()
    }

    async toggleConfigEncrypted (): Promise<void> {
        if (!this.vault.isEnabled()) {
            this.notifications.notice('Set up GhostVault first (Settings → Vault)')
            return
        }
        this.config.store.encrypted = !this.config.store.encrypted
        try {
            await this.config.save()
        } catch (e) {
            this.config.store.encrypted = !this.config.store.encrypted
            throw e
        }
    }
}
