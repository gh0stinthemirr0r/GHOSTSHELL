import { createHash, timingSafeEqual } from 'crypto'
import { isIP } from 'net'
import type { SSHProfile, ForwardedPortConfig } from '../api/interfaces'
import { isHybridPostQuantumKex, isLegacyAlgorithm, isNullAlgorithm, isPostQuantumHostKey } from '../securityPolicy'
import type { AlgorithmKind, SSHSecurityPolicy } from '../securityPolicy'
import type { NegotiatedAlgorithms } from '../connectionSecurity'

// Never accept a route digest from serialized profile data. Each resolved
// snapshot gets its route from the profiles actually used to open the hops.
const routeDigests = new WeakMap<SSHProfile, string>()
const volatileRoutes = new WeakSet<SSHProfile>()

export function stableAccount (profile: SSHProfile, account = profile.options.user): boolean {
    return !!profile.id && !profile.ephemeral && !profile.isTemplate && !profile.options.proxyCommand && !volatileRoutes.has(profile) &&
        !!account && !account.startsWith('$') && !!profile.options.host.trim() &&
        (!profile.options.jumpHost || routeDigests.has(profile))
}

/** Capture one route before any auth prompts. Snapshotting also keeps changes made
 * in another window from redirecting a credential loaded for the original peer. */
export function snapshotRoute (profile: SSHProfile, resolve: (id: string) => SSHProfile|undefined, purpose: 'connect'|'forget' = 'connect'): SSHProfile[] {
    const seen = new Set<string>()
    const route: SSHProfile[] = []
    let item: SSHProfile|undefined = profile
    while (item) {
        if (route.length >= 16 || (item.id && seen.has(item.id))) { throw new Error('Cyclic or excessive SSH jump chain') }
        if (item.id) { seen.add(item.id) }
        if (purpose === 'connect' && item.inventory?.retired) { throw new Error('This route contains a retired inventory asset') }
        const snapshot: SSHProfile = JSON.parse(JSON.stringify(item))
        const p = snapshot.options
        if ([p.jumpHost, p.proxyCommand, p.socksProxyHost, p.httpProxyHost].filter(Boolean).length > 1) {
            throw new Error('Ambiguous SSH route. Select one connection method for each hop.')
        }
        route.push(snapshot)
        if (!p.jumpHost) { break }
        item = resolve(p.jumpHost)
        if (!item || item.id !== p.jumpHost || item.type !== 'ssh') { throw new Error('Missing or invalid SSH jump profile') }
    }
    for (let i = route.length - 2; i >= 0; i--) {
        const jump = route[i + 1]
        if (!stableAccount(jump) || jump.options.proxyCommand) { volatileRoutes.add(route[i]) }
        routeDigests.set(route[i], createHash('sha256').update(JSON.stringify([trustScope(jump), jump.options.user])).digest('hex'))
    }
    return route
}

/** Scope pins, credential references and exceptions without persisting proxy arguments. */
export function trustScope (profile: SSHProfile): string {
    const p = profile.options
    const a = profile.inventory
    return createHash('sha256').update(JSON.stringify([
        'ssh-scope-v1', a?.id || profile.id || 'quick', a?.tenant, a?.vrf, a?.site,
        a?.environment, profile.environment, a?.bastion, p.host.trim().toLowerCase(), p.port ?? 22,
        p.jumpHost || null, p.proxyCommand || null, p.httpProxyHost || null, p.httpProxyPort || null,
        p.socksProxyHost || null, p.socksProxyPort || null,
        ...(a?.id ? [profile.id, a.address] : []),
        ...(p.jumpHost ? [routeDigests.get(profile) ?? 'unresolved'] : []),
    ])).digest('hex')
}

export function exceptionScope (profile: SSHProfile): string {
    const p = profile.options
    return createHash('sha256').update(JSON.stringify([trustScope(profile), p.user, p.securityPolicy,
        p.exceptionTicket, p.exceptionOwner, p.exceptionFingerprint, p.exceptionUntil, p.exceptionAlgorithms])).digest('hex')
}

export function needsException (mode: SSHSecurityPolicy): boolean {
    return mode === 'legacy' || mode === 'restricted-legacy'
}

export function approvedAlgorithms (profile: SSHProfile, policy: SSHSecurityPolicy, available: Record<AlgorithmKind, string[]>, now = Date.now()): string[] {
    if (!needsException(policy)) { return [] }
    const p = profile.options
    const names = [...new Set(String(p.exceptionAlgorithms || '').split(/[\s,]+/).filter(Boolean))]
    if (!profile.id || !p.exceptionTicket?.trim() || !p.exceptionOwner?.trim() || !p.user ||
        !/^SHA256:[A-Za-z0-9+/]{43}$/.test(p.exceptionFingerprint ?? '') ||
        p.exceptionScope !== exceptionScope(profile) || !/Z$/.test(p.exceptionUntil ?? '') || !(Date.parse(p.exceptionUntil ?? '') > now)) {
        throw new Error('This legacy exception is missing, expired or for a different profile. Review the account, fingerprint, ticket, owner and expiry under Ciphers.')
    }
    if (!names.length || (policy === 'legacy' && names.length !== 1)) {
        throw new Error('Select one legacy algorithm, or use Restricted legacy for several exceptions.')
    }
    for (const name of names) {
        if (!(Object.keys(available) as AlgorithmKind[]).some(kind => available[kind].includes(name) && !isNullAlgorithm(kind, name) && isLegacyAlgorithm(kind, name))) {
            throw new Error('Unsupported legacy exception. Choose only deprecated algorithms supported by this build.')
        }
    }
    return names
}

export function ensureHandshake (mode: SSHSecurityPolicy, facts: NegotiatedAlgorithms|null, requirePQHost: boolean): void {
    if (mode === 'quantum-strict' && (!facts || !isHybridPostQuantumKex(facts.kex))) {
        throw new Error('Verified hybrid key exchange required. The negotiated exchange is missing or outside the approved set.')
    }
    if (requirePQHost && (!facts || !isPostQuantumHostKey(facts.hostKey))) {
        throw new Error('This hop requires a reported post-quantum host signature.')
    }
}

export function validTarget (host: string, port: number): boolean {
    return Number.isInteger(port) && port > 0 && port <= 65535 && typeof host === 'string' &&
        (!!isIP(host) || (host.length <= 253 && host.split('.').every(label => /^[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?$/.test(label))))
}

export function remoteMapping (list: ForwardedPortConfig[], host: string, port: number): ForwardedPortConfig|undefined {
    return list.find(f => f.type === 'Remote' && f.host === host && f.port === port && validTarget(f.targetAddress, f.targetPort))
}

export function externalTransferURI (profile: SSHProfile, username: string): string {
    const p = profile.options
    if (!validTarget(p.host, p.port ?? 22) || !username || /[\x00-\x1f\x7f]/.test(username) || p.jumpHost || p.proxyCommand || p.socksProxyHost || p.httpProxyHost) {
        throw new Error('Use the built-in SFTP panel for this route.')
    }
    const host = isIP(p.host) === 6 ? '[' + p.host + ']' : p.host
    return 'sftp://' + encodeURIComponent(username) + '@' + host + ':' + (p.port ?? 22) + '/'
}

/** Accept one exact MIT-MAGIC-COOKIE-1 setup. Drop the remote cookie before local I/O. */
export function verifiedX11Setup (packet: Buffer, cookies: readonly Buffer[]): Buffer|null {
    if (packet.length < 12) { return null }
    if (packet[0] !== 0x6c && packet[0] !== 0x42) { throw new Error('Invalid X11 byte order') }
    const field = (offset: number) => packet[0] === 0x6c ? packet.readUInt16LE(offset) : packet.readUInt16BE(offset)
    if (field(2) !== 11 || field(6) !== 18 || field(8) !== 16) { throw new Error('Invalid X11 setup') }
    if (packet.length < 48) { return null }
    if (!packet.subarray(12, 30).equals(Buffer.from('MIT-MAGIC-COOKIE-1')) ||
        !cookies.some(cookie => cookie.length === 16 && timingSafeEqual(cookie, packet.subarray(32, 48)))) {
        throw new Error('X11 authentication failed')
    }
    const header = Buffer.from(packet.subarray(0, 12))
    header.fill(0, 6, 12)
    return Buffer.concat([header, packet.subarray(48)])
}

export function isPasswordChallenge (text: string, echo = false): boolean {
    return !echo && /^(?:[\w.@-]+'s )?password\s*[:?]?\s*$/i.test(text.trim())
}
