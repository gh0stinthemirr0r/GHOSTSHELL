import { Injectable } from '@angular/core'
import { ConfigService } from 'ghostshell-core'

export interface KnownHostSelector {
    host: string
    port: number
    type: string
    scope: string
}

export interface KnownHost extends KnownHostSelector {
    digest: string
}

@Injectable({ providedIn: 'root' })
export class SSHKnownHostsService {
    private writes = Promise.resolve()

    constructor (
        private config: ConfigService,
    ) { }

    getFor (selector: KnownHostSelector): KnownHost|null {
        return this.config.store.ssh.knownHosts.find(x => x.scope === selector.scope && x.host === selector.host && x.port === selector.port && x.type === selector.type) ?? null
    }

    /** The key types this host is already trusted with, so a connection can ask for those first */
    typesFor (host: string, port: number, scope: string): string[] {
        return [...new Set<string>(this.config.store.ssh.knownHosts
            .filter(x => x.scope === scope && x.host === host && x.port === port)
            .map(x => x.type))]
    }

    async store (selector: KnownHostSelector, digest: string, expected: string|null = null): Promise<void> {
        const pending = this.writes.then(async () => {
            const previous: KnownHost[] = this.config.store.ssh.knownHosts
            const existing = this.getFor(selector)
            if (existing?.digest === digest) { return }
            if ((existing?.digest ?? null) !== expected) { throw new Error('Pin changed during confirmation') }
            const next = [...previous.filter(item => item !== existing), { ...selector, digest }]
            this.config.store.ssh.knownHosts = next
            try { await this.config.save() } catch (error) {
                if (this.config.store.ssh.knownHosts === next) { this.config.store.ssh.knownHosts = previous }
                throw error
            }
        })
        this.writes = pending.catch(() => {})
        return pending
    }
}
