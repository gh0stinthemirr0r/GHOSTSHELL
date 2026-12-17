import { Injectable } from '@angular/core'
import { ConfigService } from './config.service'
import { VaultService } from './vault.service'
import { canonicalJson, utf8 } from '../ghostvault'
import { catalogLifetime, SignedTeamCatalog, TeamCatalogContent, TeamCatalogDocument, validateCatalog, verifyCatalog } from '../teamCatalog'
import { syncDigest } from '../syncDocument'

@Injectable({ providedIn: 'root' })
export class TeamCatalogService {
    constructor (private config: ConfigService, private vault: VaultService) {}

    private anchorKey (envelope: SignedTeamCatalog, pin: string): string {
        return syncDigest([pin, envelope.document.name])
    }

    verify (envelope: SignedTeamCatalog, pin: string): string {
        return verifyCatalog(envelope, pin, this.config.store.teamCatalog.anchors[this.anchorKey(envelope, pin)])
    }

    getCurrent (): TeamCatalogContent|null {
        const settings = this.config.store?.teamCatalog
        if (!settings?.cached || !settings.pin) { return null }
        try {
            this.verify(settings.cached, settings.pin)
            return settings.cached.document.content
        } catch { return null }
    }

    profiles () {
        const content = this.getCurrent()
        if (!content) { return [] }
        const settings = this.config.store.teamCatalog
        const scope = this.anchorKey(settings.cached, settings.pin)
        return content.profiles.map(p => ({
            id: 'gs-team:' + scope + ':' + p.id, name: p.name, type: 'ssh', isBuiltin: true,
            options: { host: p.host, port: p.port ?? 22, ...(p.user ? { user: p.user } : {}) },
        }))
    }

    async sign (name: string, revision: number, content: TeamCatalogContent): Promise<SignedTeamCatalog> {
        const now = Date.now()
        const document: TeamCatalogDocument = { format: 'ghostshell-team-catalog', version: 1, name, revision,
            issued: new Date(now).toISOString(), expires: new Date(now + catalogLifetime).toISOString(), content }
        validateCatalog(document)
        return { document, ...await this.vault.signTeamCatalog(utf8(canonicalJson(document))) }
    }

    async apply (envelope: SignedTeamCatalog, pin: string, expectedLocal: string, endpoint: string): Promise<void> {
        const digest = this.verify(envelope, pin)
        const local = JSON.parse(JSON.stringify(this.config.store.teamCatalog))
        if (syncDigest(local) !== expectedLocal) { throw new Error('Catalog enrollment changed during review') }
        const key = this.anchorKey(envelope, pin)
        const current = this.config.store.teamCatalog
        const before = { pin: current.pin, cached: current.cached, anchors: current.anchors, endpoint: current.endpoint }
        current.pin = pin
        current.endpoint = endpoint
        current.cached = envelope
        current.anchors = { ...current.anchors, [key]: { revision: envelope.document.revision, digest } }
        try { await this.config.save() } catch (error) {
            Object.assign(current, before)
            throw error
        }
    }
}
