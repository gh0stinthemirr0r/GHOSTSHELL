/**
 * What a connection's handshake negotiated, as the SSH library reports it, and how GHOSTSHELL
 * describes it: in the terminal after connecting, in the tab toolbar, in the tab's
 * "Connection security" dialog and in Settings → Security.
 *
 * The offer describes policy. Only a reported exchange supplies negotiation evidence.
 */
import { SSHSecurityPolicy, SSH_POLICY_NAMES, isClassicalKex, isHybridPostQuantumKex, isLegacyAlgorithm, isHybridPostQuantumHostKey, isPostQuantumHostKey, isPostQuantumKex } from './securityPolicy'

/** One connection's algorithms, as the SSH binding reports them (client.negotiatedAlgorithms()) */
export interface NegotiatedAlgorithms {
    kex: string
    hostKey: string
    cipherClientToServer: string
    cipherServerToClient: string
    macClientToServer: string
    macServerToClient: string
    compressionClientToServer: string
    compressionServerToClient: string
}

const FIELDS: (keyof NegotiatedAlgorithms)[] = [
    'kex',
    'hostKey',
    'cipherClientToServer',
    'cipherServerToClient',
    'macClientToServer',
    'macServerToClient',
    'compressionClientToServer',
    'compressionServerToClient',
]

/**
 * The negotiated algorithms of a connected client, or null when the SSH library cannot say: a
 * binding without negotiatedAlgorithms(), a key exchange that has not finished, a failing call,
 * or an answer of another shape. Accepts a method that returns the value or a promise of it.
 */
export async function readNegotiatedAlgorithms (client: unknown): Promise<NegotiatedAlgorithms|null> {
    const method = (client as { negotiatedAlgorithms?: unknown }|null|undefined)?.negotiatedAlgorithms
    if (typeof method !== 'function') {
        return null
    }
    // a throw and a rejected promise both mean "cannot say"
    const value: unknown = await Promise.resolve().then(() => method.call(client)).catch(() => null)
    return reportedNegotiation(value)
}

/** Read the event directly so a later exchange cannot replace this report. */
export function reportedNegotiation (value: unknown): NegotiatedAlgorithms|null {
    if (!value || typeof value !== 'object') {
        return null
    }
    const reported = value as Record<string, unknown>
    if (typeof reported.kex !== 'string' || !reported.kex) {
        return null
    }
    const result = {} as NegotiatedAlgorithms
    for (const field of FIELDS) {
        const v = reported[field]
        result[field] = typeof v === 'string' ? v : ''
    }
    return result
}

/** Whether the client library can report negotiated algorithms at all */
export function canReportNegotiatedAlgorithms (clientClass: unknown): boolean {
    return typeof (clientClass as { prototype?: { negotiatedAlgorithms?: unknown } }|null)?.prototype?.negotiatedAlgorithms === 'function'
}

export type KeyExchangeState = 'post-quantum' | 'classical' | 'unknown'

export interface ConnectionSecurity {
    fingerprint?: string|null
    caSignature?: string|null
    certificateExpiry?: string|null
    rekeys?: number
    observedAt?: string
    hostTrust?: string
    userAuthentication?: string|null
    policy: SSHSecurityPolicy
    state: KeyExchangeState
    /** `state` comes from the library's report, not from what was offered */
    reported: boolean
    negotiated: NegotiatedAlgorithms|null
    /** The key type the server's host key check saw (known even when the library reports nothing) */
    hostKeyType: string|null
    offeredKex: string[]
    offeredPostQuantumKex: string[]
}

export function assessConnection (
    policy: SSHSecurityPolicy,
    offeredKex: string[],
    negotiated: NegotiatedAlgorithms|null,
    hostKeyType: string|null,
): ConnectionSecurity {
    const offeredPostQuantumKex = offeredKex.filter(isPostQuantumKex)
    let state: KeyExchangeState = 'unknown'
    if (negotiated) {
        state = isPostQuantumKex(negotiated.kex) ? 'post-quantum' : isClassicalKex(negotiated.kex) ? 'classical' : 'unknown'
    }
    return { policy, state, reported: !!negotiated, negotiated, hostKeyType, offeredKex, offeredPostQuantumKex }
}

function hostKeyOf (c: ConnectionSecurity): string|null {
    // an empty report counts as none
    const reported = c.negotiated?.hostKey
    return reported ? reported : c.hostKeyType
}

/** One line for the terminal and the toolbar tooltip */
export function connectionSummary (c: ConnectionSecurity): string {
    const hostKey = hostKeyOf(c)
    const tail = hostKey ? ` · host key ${hostKey}` : ''
    if (c.negotiated) {
        if (c.state === 'unknown') { return 'Unrecognized key exchange · ' + c.negotiated.kex + tail }
        return `${c.state === 'post-quantum' ? 'Post-quantum' : 'Classical'} key exchange: ${c.negotiated.kex}${tail}`
    }
    return `Key exchange not reported by this SSH library. Policy offered ${c.offeredKex.join(', ') || 'no methods'}${tail}`
}

/** Why a classical or unconfirmed connection matters and what to do; null for post-quantum ones */
export function connectionWarning (c: ConnectionSecurity): string|null {
    if (c.state === 'post-quantum') {
        return null
    }
    if (c.state === 'unknown') {
        return 'This hop has no current handshake evidence. Reconnect before relying on its security status.'
    }
    const risk = 'Not post-quantum: traffic recorded from this connection could be decrypted later by a quantum computer.'
    if (c.offeredPostQuantumKex.length) {
        const versions = c.offeredPostQuantumKex.some(alg => alg.startsWith('sntrup'))
            ? 'OpenSSH servers offer one by default from version 9.0 (sntrup761) and 9.9 (ML-KEM)'
            : 'OpenSSH servers offer one by default from version 9.9 (ML-KEM)'
        return `${risk} The session did not select any of the post-quantum methods GHOSTSHELL offered (${c.offeredPostQuantumKex.join(', ')}). ${versions}, unless the system's crypto policy removes it; other SSH servers and network equipment vary.`
    }
    return `${risk} The "${SSH_POLICY_NAMES[c.policy]}" policy of this profile offered no post-quantum method (profile → Ciphers).`
}

export interface ConnectionBadge {
    label: string
    /** Bootstrap colour of the badge */
    tone: 'success'|'warning'|'secondary'
}

export interface RouteSecurity extends ConnectionBadge {
    state: 'hybrid'|'pq'|'mixed'|'classical'|'unknown'
    hops: number
    verified: boolean
    account: string
    host: string
    fingerprint: string|null
    observedAt: string|null
}

export function verifiedHost (facts: ConnectionSecurity|null): boolean {
    return !!facts?.fingerprint && ['accepted and pinned', 'verified pin', 'CA-validated'].includes(facts.hostTrust ?? '')
}

/** The first entry is the destination. Incomplete evidence takes precedence over
 * a partial assessment. A known classical hop still gets an explicit warning. */
export function assessRoute (facts: (ConnectionSecurity|null)[], externalProxy: boolean, account: string, host: string): RouteSecurity {
    const verified = !externalProxy && facts.length > 0 && facts.every(verifiedHost)
    const incomplete = externalProxy || !facts.length || facts.some(f => !f?.reported || !f.negotiated || f.state === 'unknown')
    const classical = facts.some(f => f?.state === 'classical')
    const pq = facts.some(f => f?.state === 'post-quantum')
    const legacy = facts.some(f => f?.policy.endsWith('legacy'))
    const hybrid = facts.every(f => isHybridPostQuantumKex(f?.negotiated?.kex ?? ''))
    const state = incomplete ? 'unknown' : classical ? (pq ? 'mixed' : 'classical') : hybrid ? 'hybrid' : 'pq'
    let label = {
        hybrid: 'Hybrid KEX',
        pq: 'PQ KEX',
        mixed: 'Mixed route · classical KEX',
        classical: 'Classical key exchange',
        unknown: externalProxy ? 'External proxy · outer KEX unknown' : 'KEX unreported or unknown',
    }[state]
    if (incomplete && classical) { label += ' · classical hop' }
    if (legacy) { label += ' · legacy exception' }
    if (!verified && !externalProxy && facts.some(f => f && !verifiedHost(f))) { label += ' · verify host' }
    return {
        state, label, account, host, verified, hops: facts.length, fingerprint: facts[0]?.fingerprint ?? null,
        observedAt: incomplete ? null : facts[0]?.observedAt ?? null,
        tone: legacy || classical ? 'warning' : incomplete ? 'secondary' : verified ? 'success' : 'warning',
    }
}

export function connectionBadge (c: ConnectionSecurity): ConnectionBadge {
    switch (c.state) {
        case 'post-quantum': return { label: isHybridPostQuantumKex(c.negotiated?.kex ?? '') ? 'Hybrid KEX' : 'PQ KEX', tone: 'success' }
        case 'classical': return { label: 'Classical key exchange', tone: 'warning' }
        default: return { label: 'Key exchange not reported', tone: 'secondary' }
    }
}

/** Negotiated algorithms that only "Legacy" or a profile's own ticks allow (SHA-1, CBC, ssh-rsa, ...) */
export function olderAlgorithmsInUse (c: ConnectionSecurity): string[] {
    const n = c.negotiated
    if (!n) {
        return []
    }
    const used: [Parameters<typeof isLegacyAlgorithm>[0], string][] = [
        ['kex', n.kex],
        ['serverHostKey', n.hostKey],
        ['cipher', n.cipherClientToServer],
        ['cipher', n.cipherServerToClient],
        ['hmac', n.macClientToServer],
        ['hmac', n.macServerToClient],
    ]
    const aead = /gcm|poly1305/.test(n.cipherClientToServer) && /gcm|poly1305/.test(n.cipherServerToClient)
    return [...new Set(used
        // the MAC negotiated next to an AEAD cipher is never used
        .filter(([kind, alg]) => alg && !(kind === 'hmac' && aead) && isLegacyAlgorithm(kind, alg))
        .map(([, alg]) => alg))]
}

function eachWay (toServer: string, fromServer: string): string {
    return toServer === fromServer ? toServer || 'not reported' : `${toServer || '?'} to the server, ${fromServer || '?'} from it`
}

/** Every detail, one per line, for the Connection security dialog */
export function connectionDetails (c: ConnectionSecurity): string[] {
    const lines = [
        `Policy: ${SSH_POLICY_NAMES[c.policy]}`,
        `Last observed handshake: ${c.observedAt ?? 'unreported'}`,
        connectionSummary(c),
    ]
    if (c.negotiated?.hostKey === 'ssh-mldsa44-ed25519@openssh.com') { lines.push('Experimental composite host key. OpenSSH 10.6 requires a replacement key and independently verified fingerprint.') }
    const warning = connectionWarning(c)
    if (warning) {
        lines.push(warning)
    }
    const hostKey = hostKeyOf(c)
    if (hostKey) {
        lines.push(isPostQuantumHostKey(hostKey)
            ? `Server authentication: post-quantum ${isHybridPostQuantumHostKey(hostKey) ? 'hybrid ' : ''}signature (${hostKey})`
            : `Server authentication: classical signature (${hostKey})`)
    }
    if (c.fingerprint) { lines.push('Host fingerprint · ' + c.fingerprint) }
    if (c.caSignature) { lines.push('CA signature · ' + c.caSignature) }
    if (c.certificateExpiry) { lines.push('Certificate expiry · ' + c.certificateExpiry) }
    if (c.rekeys !== undefined) { lines.push('Rekeys observed · ' + c.rekeys) }
    lines.push(`Host trust: ${c.hostTrust ?? 'not reported'}`, `User authentication: ${c.userAuthentication ?? 'not reported'}`)
    if (c.negotiated) {
        const aead = (cipher: string) => /gcm|poly1305/.test(cipher)
        lines.push(`Cipher: ${eachWay(c.negotiated.cipherClientToServer, c.negotiated.cipherServerToClient)}`)
        // an AEAD cipher authenticates the data itself, and SSH ignores the MAC negotiated next to it
        lines.push(aead(c.negotiated.cipherClientToServer) && aead(c.negotiated.cipherServerToClient)
            ? 'MAC: part of the AEAD cipher'
            : `MAC: ${eachWay(c.negotiated.macClientToServer, c.negotiated.macServerToClient)}`)
        lines.push(`Compression: ${eachWay(c.negotiated.compressionClientToServer, c.negotiated.compressionServerToClient)}`)
        const older = olderAlgorithmsInUse(c)
        if (older.length) {
            lines.push(`Deprecated algorithms in use: ${older.join(', ')}`)
        }
    } else {
        lines.push('Cipher, MAC and compression: not reported by this SSH library')
    }
    lines.push(`Post-quantum methods offered: ${c.offeredPostQuantumKex.join(', ') || 'none'}`)
    return lines
}
