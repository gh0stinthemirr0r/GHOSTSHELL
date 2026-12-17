import * as fs from 'fs'
import * as path from 'path'
import { createHash, createPublicKey, verify } from 'crypto'
import { compatibilitySensitive } from '../../ghostshell-core/src/desktopCompatibility'
import { PLUGIN_BLACKLIST } from '../src/pluginBlacklist'

// An explicit registry prevents folders, npm metadata or inherited environment
// variables from declaring another built-in. Tested against scripts/vars.mjs.
export const BUILTINS = [
    'core', 'settings', 'terminal', 'community-color-schemes', 'ssh', 'serial', 'telnet',
    'local', 'electron', 'plugin-manager', 'linkifier', 'auto-sudo-password', 'themes',
    'fx', 'ghostline', 'power', 'toolbox',
].map(name => 'ghostshell-' + name)

const sha = (value: Buffer) => createHash('sha256').update(value).digest('hex')
const invalid = (reason: string): never => { throw new Error('Desktop plugins · ' + reason) }

export function requireDirectory (dir: string): void {
    const stat = fs.lstatSync(dir)
    if (!stat.isDirectory() || stat.isSymbolicLink()) { invalid('unexpected directory link') }
}

function read (file: string, limit = 512 * 1024): Buffer {
    const stat = fs.lstatSync(file)
    if (!stat.isFile() || stat.isSymbolicLink() || stat.size > limit || stat.size < 1 || stat.nlink > 1) {
        invalid('invalid file, link or size')
    }
    const bytes = fs.readFileSync(file)
    if (bytes.length !== stat.size) { invalid('file changed while reading') }
    return bytes
}

export interface BuiltinIntegrity { version: string, hashes: Record<string, [string, string]> }

export function verifyBuiltins (directory: string, version: string, expected?: BuiltinIntegrity): Map<string, { info: any, entry: string }> {
    requireDirectory(directory)
    if (expected && (expected.version !== version || !expected.hashes ||
        Object.keys(expected.hashes).length !== BUILTINS.length)) { invalid('invalid bundled inventory') }
    const result = new Map<string, { info: any, entry: string }>()
    for (const name of BUILTINS) {
        const root = path.join(directory, name)
        requireDirectory(root)
        requireDirectory(path.join(root, 'dist'))
        const metadata = read(path.join(root, 'package.json'))
        const info = JSON.parse(metadata.toString('utf8'))
        if (info.name !== name || info.main !== 'dist/index.js' || info.version !== version ||
            !Array.isArray(info.keywords) || !info.keywords.includes('ghostshell-builtin-plugin')) {
            invalid('unexpected built-in metadata for ' + name)
        }
        const entry = path.join(root, 'dist', 'index.js')
        if (expected) {
            const digests = expected.hashes[name]
            if (!Array.isArray(digests) || digests.length !== 2 || digests[0] !== sha(metadata) ||
                digests[1] !== sha(read(entry, 128 * 1024 * 1024))) { invalid('integrity mismatch for ' + name) }
        } else if (!fs.lstatSync(entry).isFile()) { invalid('invalid development entry for ' + name) }
        result.set(name, { info, entry })
    }
    return result
}

export interface ReviewedPlugin {
    packageName: string
    version: string
    sha256: string
    author: string
    description: string
    capabilities: string[]
}
export interface DesktopCatalog {
    schema: 1
    issued: string
    expires: string
    revision: number
    packages: ReviewedPlugin[]
}
export interface Activation {
    revision: number
    active: string[]
    previous: string[]|null
}
export interface PluginReport {
    restriction: string
    packages: ReviewedPlugin[]
    revision?: number
    expires?: string
    rollback?: string[]
    active: string[]
}

export function pluginName (name: string): string { return name.replace(/^(ghostshell|tabby|terminus)-/, '') }

export function validPluginName (name: unknown): name is string {
    return typeof name === 'string' && /^(?:ghostshell|tabby|terminus)-[a-z0-9][a-z0-9-]{0,79}$/.test(name) &&
        !PLUGIN_BLACKLIST.includes(name) && !BUILTINS.includes('ghostshell-' + pluginName(name)) &&
        !['web', 'constructor', 'prototype'].includes(pluginName(name))
}

export function validPluginVersion (version: unknown): version is string {
    return typeof version === 'string' && version.length <= 64 &&
        /^(?:0|[1-9]\d*)\.(?:0|[1-9]\d*)\.(?:0|[1-9]\d*)(?:-[0-9a-zA-Z-]+(?:\.[0-9a-zA-Z-]+)*)?$/.test(version)
}

function present (file: string): boolean {
    try { fs.lstatSync(file); return true } catch (e) { return e.code !== 'ENOENT' }
}

export async function authorizeCompatibility (needed: boolean, authorize: () => Promise<unknown>): Promise<boolean> {
    if (!needed) { return true }
    try { return (await authorize()) === true } catch { return false }
}

export function pluginRestriction (resources: string, config: any, enabled: boolean): string {
    if (['enterprise-root.pem', 'enterprise-min-revision', 'enterprise-policy.json'].some(name => present(path.join(resources, name)))) {
        return 'Managed installations use bundled desktop modules only.'
    }
    if (!enabled) { return 'Standalone compatibility mode is off.' }
    if (!config || typeof config !== 'object' || Array.isArray(config) || config.encrypted || config.vault || config.managed ||
        (config.profiles !== undefined && !Array.isArray(config.profiles))) {
        return 'Vault, managed, encrypted or unreadable configuration.'
    }
    if (config.profiles?.some(compatibilitySensitive)) {
        return 'Compatibility requires a standalone workspace with local profiles only.'
    }
    const queue = [config]
    const seen = new Set<object>()
    while (queue.length) {
        const item = queue.pop()
        if (!item || typeof item !== 'object' || seen.has(item)) { continue }
        // A fresh standalone workspace persists an empty teamCatalog mapping.
        // A configured catalog, or an unexpected data type, requires bundled mode.
        const catalog = item.teamCatalog
        const protectedCatalog = Object.prototype.hasOwnProperty.call(item, 'teamCatalog') &&
            (!catalog || typeof catalog !== 'object' || Array.isArray(catalog) || Object.keys(catalog).length > 0)
        if (seen.size > 10000 || item.runAsAdministrator || item.admin || item.privileged ||
            item.environment === 'prod' || item.managed || protectedCatalog) {
            return 'Privileged or managed workspace settings require bundled modules.'
        }
        seen.add(item)
        queue.push(...Object.values(item))
    }
    return ''
}

export function readCatalog (resources: string, now = Date.now()): DesktopCatalog {
    const dir = path.join(resources, 'desktop-plugins')
    requireDirectory(dir)
    const key = createPublicKey(read(path.join(resources, 'desktop-plugin-root.pem'), 8192))
    const minimum = Number(read(path.join(resources, 'desktop-plugin-min-revision'), 32).toString().trim())
    const { payload, signature } = JSON.parse(read(path.join(dir, 'catalog.json')).toString('utf8'))
    if (!Number.isSafeInteger(minimum) || minimum < 1 || key.asymmetricKeyType !== 'ed25519' ||
        typeof payload !== 'string' || typeof signature !== 'string' ||
        !verify(null, Buffer.from('ghostshell-desktop-catalog-v1\0' + payload), key, Buffer.from(signature, 'base64'))) {
        invalid('invalid administrator signature or revision floor')
    }
    const catalog: DesktopCatalog = JSON.parse(payload)
    if (catalog.schema !== 1 || !Number.isSafeInteger(catalog.revision) || catalog.revision < minimum ||
        !(Date.parse(catalog.issued) <= now && now < Date.parse(catalog.expires)) ||
        !Array.isArray(catalog.packages) || catalog.packages.length > 128) { invalid('catalog expired or out of scope') }
    const versions = new Set<string>()
    const hashes = new Set<string>()
    for (const pkg of catalog.packages) {
        const id = pkg.packageName + '@' + pkg.version
        if (!validPluginName(pkg.packageName) || !validPluginVersion(pkg.version) || versions.has(id) || hashes.has(pkg.sha256) ||
            typeof pkg.sha256 !== 'string' || !/^[0-9a-f]{64}$/.test(pkg.sha256) ||
            ![pkg.author, pkg.description].every(s => typeof s === 'string' && s.length > 0 && s.length <= 512 && !/[\x00-\x1f]/.test(s)) ||
            !Array.isArray(pkg.capabilities) || pkg.capabilities.length > 32 || !pkg.capabilities.includes('desktop.full') ||
            pkg.capabilities.some(c => typeof c !== 'string' || !/^[a-z][a-z.0-9-]{0,63}$/.test(c))) { invalid('unapproved catalog entry') }
        versions.add(id)
        hashes.add(pkg.sha256)
    }
    return catalog
}

export function verifiedEntry (resources: string, pkg: ReviewedPlugin): string {
    if (!/^[0-9a-f]{64}$/.test(pkg.sha256)) { invalid('invalid bundle id') }
    const dir = path.join(resources, 'desktop-plugins')
    requireDirectory(dir)
    const entry = path.join(dir, pkg.sha256 + '.cjs')
    if (sha(read(entry, 24 * 1024 * 1024)) !== pkg.sha256) { invalid('bundle digest mismatch') }
    return entry
}

export const activationFile = 'desktop-activation.json'

export function readActivation (root: string, catalog: DesktopCatalog): Activation {
    requireDirectory(root)
    const filename = path.join(root, activationFile)
    if (!present(filename)) { return { active: [], previous: null, revision: catalog.revision } }
    const value = JSON.parse(read(filename, 32768).toString('utf8'))
    const valid = (list: unknown) => Array.isArray(list) && list.length <= 32 &&
        list.every(hash => typeof hash === 'string' && /^[a-f0-9]{64}$/.test(hash)) && new Set(list).size === list.length
    if (!Number.isSafeInteger(value.revision) || value.revision > catalog.revision || value.revision < 1 ||
        !valid(value.active) || (value.previous !== null && !valid(value.previous))) { invalid('invalid activation state') }
    return { active: value.active, previous: value.previous, revision: value.revision }
}

export function selectedPlugins (catalog: DesktopCatalog, ids: string[]): ReviewedPlugin[] {
    const names = new Set<string>()
    return ids.map(id => {
        const pkg = catalog.packages.find(p => p.sha256 === id)
        if (!pkg || names.has(pluginName(pkg.packageName))) { return invalid('missing or ambiguous reviewed version') }
        names.add(pluginName(pkg.packageName))
        return pkg
    })
}

export function nextActivation (catalog: DesktopCatalog, state: Activation, change: { packageName: string, version?: string }|null): Activation {
    const current = selectedPlugins(catalog, state.active)
    if (change === null) {
        if (state.previous === null) { return invalid('no previous generation') }
        selectedPlugins(catalog, state.previous)
        return { active: state.previous, previous: state.active, revision: catalog.revision }
    }
    if (!validPluginName(change.packageName)) { invalid('invalid package name') }
    const retain = current.filter(p => p.packageName !== change.packageName)
    if (change.version === undefined) {
        if (retain.length === current.length) { invalid('module is not active') }
    } else {
        const requested = catalog.packages.find(p => p.packageName === change.packageName && p.version === change.version)
        if (!requested || !validPluginVersion(change.version)) { return invalid('no reviewed version') }
        retain.push(requested)
    }
    const ids = retain.map(p => p.sha256)
    if (ids.length > 32) { invalid('activation limit reached') }
    selectedPlugins(catalog, ids)
    return { active: ids, previous: state.active, revision: catalog.revision }
}
