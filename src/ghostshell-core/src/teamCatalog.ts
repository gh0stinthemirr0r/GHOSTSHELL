import { canonicalJson, fingerprint, hybridVerify, IdentityPublic, HybridSignature, lengthPrefixed, utf8 } from './ghostvault'
import { syncDigest } from './syncDocument'

export interface TeamCatalogContent {
    profiles: { id: string, name: string, host: string, port?: number, user?: string }[]
    runbooks: { name: string, text: string }[]
    probes: { name: string, networkOS: string, command: string }[]
    devices: { name: string, networkOS: string, probes: string[] }[]
}

export interface TeamCatalogDocument {
    format: 'ghostshell-team-catalog'
    version: 1
    name: string
    revision: number
    issued: string
    expires: string
    content: TeamCatalogContent
}

export interface SignedTeamCatalog {
    document: TeamCatalogDocument
    signer: IdentityPublic
    signature: HybridSignature
}

export const catalogLifetime = 7 * 24 * 60 * 60 * 1000
const allowed = (object: any, names: string[]) => object && typeof object === 'object' && !Array.isArray(object) &&
    Object.keys(object).every(key => names.includes(key))
const label = (value: unknown, max = 160) => typeof value === 'string' && !!value.trim() && value.length <= max && !/[\x00-\x1f\x7f]/.test(value)

/** Catalog SSH entries can describe a destination. They inherit the device's SSH policy. */
export function validateCatalog (doc: TeamCatalogDocument, now = Date.now()): void {
    if (!allowed(doc, ['format', 'version', 'name', 'revision', 'issued', 'expires', 'content']) ||
        doc.format !== 'ghostshell-team-catalog' || doc.version !== 1 || !label(doc.name) ||
        !Number.isSafeInteger(doc.revision) || doc.revision < 1) { throw new Error('Invalid catalog header') }
    const issued = Date.parse(doc.issued)
    const expires = Date.parse(doc.expires)
    if (!Number.isFinite(issued) || !Number.isFinite(expires) || issued > now || expires <= now || expires <= issued ||
        expires - issued > catalogLifetime) { throw new Error('Catalog is outside its signed seven-day validity window') }
    const content = doc.content
    const sections = ['profiles', 'runbooks', 'probes', 'devices'] as const
    if (!allowed(content, [...sections])) { throw new Error('Unexpected catalog section') }
    for (const section of sections) {
        const entries = content[section] as { name: string }[]
        if (!Array.isArray(entries) || entries.length > 10000 || entries.some(x => !label(x?.name)) ||
            new Set(entries.map(x => x.name)).size !== entries.length) { throw new Error('Invalid or duplicate ' + section) }
    }
    if (new Set(content.profiles.map(p => p.id)).size !== content.profiles.length || content.profiles.some(p =>
        !allowed(p, ['id', 'name', 'host', 'port', 'user']) || !label(p.id, 128) || !/^[a-zA-Z0-9_.-]+$/.test(p.id) ||
        !label(p.host, 253) || !/^[a-zA-Z0-9:.%_-]+$/.test(p.host) ||
        (p.port !== undefined && (!Number.isInteger(p.port) || p.port < 1 || p.port > 65535)) ||
        (p.user !== undefined && !label(p.user)))) { throw new Error('Invalid team SSH destination') }
    if (content.runbooks.some(r => !allowed(r, ['name', 'text']) || typeof r.text !== 'string' || !r.text.trim() || r.text.length > 200000)) {
        throw new Error('Invalid runbook')
    }
    if (content.probes.some(p => !allowed(p, ['name', 'networkOS', 'command']) || !label(p.networkOS) || !label(p.command, 1024))) {
        throw new Error('Invalid probe')
    }
    const probes = new Map(content.probes.map(p => [p.name, p.networkOS]))
    if (content.devices.some(d => !allowed(d, ['name', 'networkOS', 'probes']) || !label(d.networkOS) || !Array.isArray(d.probes) ||
        d.probes.some(p => !probes.has(p) || probes.get(p) !== d.networkOS))) { throw new Error('Invalid device pack or referenced probe') }
}

/** A separately enrolled fingerprint is required even on first use. Verify disk caches with the same path. */
export function verifyCatalog (envelope: SignedTeamCatalog, pin: string, anchor?: { revision: number, digest: string }, now = Date.now()): string {
    if (!pin || !envelope?.signer || fingerprint(envelope.signer) !== pin) { throw new Error('Catalog publisher differs from the enrolled fingerprint') }
    validateCatalog(envelope.document, now)
    const message = utf8(canonicalJson(envelope.document))
    const transcript = lengthPrefixed(utf8(canonicalJson(envelope.signer)), message)
    if (!hybridVerify(envelope.signer.sig, transcript, envelope.signature, 'team catalog v1')) { throw new Error('Invalid catalog signature') }
    const digest = syncDigest(envelope.document)
    const revision = envelope.document.revision
    if (anchor && (revision < anchor.revision || (revision === anchor.revision && digest !== anchor.digest))) {
        throw new Error('Stale or conflicting catalog revision')
    }
    return digest
}
