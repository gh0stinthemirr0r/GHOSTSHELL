import { createHash } from 'crypto'
import { canonicalJson } from './ghostvault/primitives'

export interface SyncRevision {
    kind: 'ghostshell-settings'
    version: 1
    endpoint: string
    configId: number
    revision: number
    previous: string|null
    settings: Record<string, any>
}

export interface SyncAnchor {
    revision: number
    digest: string
    local: string
}

export function syncDigest (data: unknown): string {
    return createHash('sha256').update(canonicalJson(data)).digest('hex')
}

/** Only the executable basename and a digest of the full value belong in a review. */
export function reviewLaunchChanges (oldOptions: any, newOptions: any): string[] {
    const summarize = (field: string, value: any): string => {
        if (value == null || value === '' || (Array.isArray(value) && !value.length)) { return 'none' }
        const tag = syncDigest(value).slice(0, 12)
        if (field === 'args' || field === 'homeDirArgs') {
            return (Array.isArray(value) ? value.length + ' arguments' : 'arguments') + ' hidden · ' + tag
        }
        const match = typeof value === 'string' && value.trim().match(/^(?:"([^"]+)"|'([^']+)'|(\S+))/)
        const name = match && (match[1] || match[2] || match[3]).split(/[\\/]/).pop()
        return (name && /^[a-z0-9_.-]{1,80}$/i.test(name) ? name : 'program') + ' · ' + tag
    }
    return ['command', 'proxyCommand', 'args', 'homeDirArgs'].filter(field =>
        canonicalJson(oldOptions?.[field]) !== canonicalJson(newOptions?.[field]),
    ).map(field => '    ' + field + '  ' + summarize(field, oldOptions?.[field]) + ' → ' + summarize(field, newOptions?.[field]))
}

const fields = new Set(['profiles', 'groups', 'hotkeys', 'appearance'])
// Credential values can be embedded in login responses or environment variables. Local
// policy overrides and group defaults also stay bound to this installation.
const localFields = /^(?:.*(?:password|passphrase|token|secret)|credentials|privateKeys?|env|scripts|securityPolicy|algorithms|defaults|restoreFromPTYID)$/i
const unsafeFields = new Set(['__proto__', 'constructor', 'prototype'])

function scrub (value: any, depth = 0): any {
    if (depth > 32) { throw new Error('Settings are too deeply nested') }
    if (Array.isArray(value)) { return value.map(item => scrub(item, depth + 1)) }
    if (!value || typeof value !== 'object') { return value }
    const clean = Object.create(null)
    for (const [key, child] of Object.entries(value)) {
        if (unsafeFields.has(key)) { throw new Error('Unsafe settings field') }
        if (!localFields.test(key)) { clean[key] = scrub(child, depth + 1) }
    }
    return clean
}

/** Read only explicitly portable fields. Device credentials, policy and provider grant state stay local. */
export function portableSettings (config: any, parts: { appearance: boolean, hotkeys: boolean }): Record<string, any> {
    const result: Record<string, any> = {}
    for (const field of fields) {
        if ((field === 'appearance' || field === 'hotkeys') && !parts[field]) { continue }
        if (config[field] !== undefined) { result[field] = scrub(config[field]) }
    }
    return result
}

/** Validate the decrypted revision before exposing any data to config providers. */
export function validateSyncRevision (input: SyncRevision, endpoint: string, configId: number): void {
    if (input?.kind !== 'ghostshell-settings' || input.version !== 1 || input.endpoint !== endpoint || input.configId !== configId ||
        !Number.isSafeInteger(input.revision) || input.revision < 1 ||
        (input.revision === 1 ? input.previous !== null : !/^[a-f0-9]{64}$/.test(input.previous ?? ''))) {
        throw new Error('Invalid settings revision or destination')
    }
    const settings = input.settings
    if (!settings || typeof settings !== 'object' || Array.isArray(settings) || Object.keys(settings).some(k => !fields.has(k))) {
        throw new Error('Unexpected settings in signed revision')
    }
    if (canonicalJson(scrub(settings)) !== canonicalJson(settings)) { throw new Error('Unexpected credential material in settings') }
    for (const field of ['appearance', 'hotkeys']) {
        if (settings[field] !== undefined && (!settings[field] || typeof settings[field] !== 'object' || Array.isArray(settings[field]))) {
            throw new Error('Invalid settings section')
        }
    }
    for (const field of ['profiles', 'groups']) {
        if (settings[field] === undefined) { continue }
        const list = settings[field]
        if (!Array.isArray(list) || list.length > 100000 || list.some(x =>
            !x || typeof x.id !== 'string' || !x.id || typeof x.name !== 'string' || (field === 'profiles' && typeof x.type !== 'string'))) {
            throw new Error('Invalid profile or group list')
        }
        if (new Set(list.map(x => x.id)).size !== list.length) { throw new Error('Duplicate settings IDs') }
    }
}

export function verifySyncProgress (anchor: SyncAnchor|undefined, revision: SyncRevision, digest: string): void {
    if (!anchor) { return }
    if (revision.revision < anchor.revision || (revision.revision === anchor.revision && digest !== anchor.digest) ||
        (revision.revision === anchor.revision + 1 && revision.previous !== anchor.digest)) {
        throw new Error('Stale or conflicting signed revision. Local settings were preserved.')
    }
}

/** Restore inline, device-local credentials only for an identical connection identity. */
export function mergePortableSettings (local: any, incoming: Record<string, any>, parts: { hotkeys: boolean, appearance: boolean }): any {
    const result = { ...local, ...portableSettings(incoming, parts) }
    if (Array.isArray(incoming.groups)) {
        const prior = new Map<string, any>((local.groups ?? []).map(g => [g.id, g]))
        for (const group of result.groups) {
            const original = prior.get(group.id)
            if (original?.defaults !== undefined) { group.defaults = original.defaults }
        }
    }
    if (!Array.isArray(incoming.profiles)) { return result }
    const restore = (current, replacement) => {
        if (!current || !replacement || typeof current !== 'object' || typeof replacement !== 'object' || Array.isArray(current) || Array.isArray(replacement)) { return }
        for (const key of Object.keys(current)) {
            if (localFields.test(key)) { replacement[key] = current[key] }
            else { restore(current[key], replacement[key]) }
        }
    }
    const existing = new Map<string, any>((local.profiles ?? []).map(p => [p.id, p]))
    for (const profile of result.profiles) {
        const old = existing.get(profile.id)
        const destination = ['host', 'port', 'user', 'username', 'jumpHost', 'proxyCommand', 'socksProxyHost', 'socksProxyPort',
            'httpProxyHost', 'httpProxyPort', 'command', 'args', 'cwd', 'homeDirArgs', 'runAsAdministrator', 'fsBase']
        const sameScope = ['id', 'tenant', 'vrf', 'bastion', 'environment'].every(key =>
            old?.inventory?.[key] === profile.inventory?.[key])
        if (old && sameScope && old.environment === profile.environment && old.type === profile.type && old.group === profile.group &&
            destination.every(k => canonicalJson(old.options?.[k]) === canonicalJson(profile.options?.[k]))) {
            restore(old, profile)
        }
        if (old?.type === profile.type && old.options && profile.options) {
            for (const field of ['securityPolicy', 'algorithms']) {
                if (old.options[field] !== undefined) { profile.options[field] = old.options[field] }
            }
        }
    }
    return result
}
