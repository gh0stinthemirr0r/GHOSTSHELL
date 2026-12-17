/**
 * GHOSTSHELL SSH security policy: which algorithms a connection offers, and in which order.
 *
 * Order matters: the server picks the first algorithm in the client's list that it also
 * supports. Profiles store their algorithm lists alphabetically (Tabby behaviour), which
 * put ML-KEM last and AES-128-CTR / HMAC-SHA1 first, so the order is always imposed here.
 *
 * Deprecated algorithms require explicit exceptions. No policy broadens every list.
 * Pure module (no native imports) so it can be unit-tested.
 */

/** Settings → Security → SSH, or a profile's own override */
export type SSHSecurityPolicy = 'quantum-strict' | 'quantum-preferred' | 'compatible' | 'legacy' | 'restricted-legacy'

export const SSH_SECURITY_POLICIES: SSHSecurityPolicy[] = ['quantum-strict', 'quantum-preferred', 'compatible', 'legacy', 'restricted-legacy']

export const SSH_POLICY_NAMES: Record<SSHSecurityPolicy, string> = {
    'quantum-strict': 'Quantum-safe only',
    'quantum-preferred': 'Quantum-safe preferred',
    compatible: 'Modern compatible',
    legacy: 'Legacy exception',
    'restricted-legacy': 'Restricted legacy',
}

/** Same values as SSHAlgorithmType */
export type AlgorithmKind = 'kex' | 'serverHostKey' | 'cipher' | 'hmac' | 'compression'

const KINDS: AlgorithmKind[] = ['kex', 'serverHostKey', 'cipher', 'hmac', 'compression']

/**
 * Post-quantum key exchange, most preferred first. The server runs the first method of this
 * list that it also supports, so the order decides which one a connection gets:
 *
 *  1. mlkem768x25519-sha256: ML-KEM-768 (FIPS 203, the parameter set NIST IR 8547 recommends as
 *     the default) with X25519, the most robust classical half. RFC 10042, OpenSSH's default since
 *     10.0 and the method nearly every post-quantum server shares, so the best tested one.
 *  2. mlkem1024nistp384-sha384: ML-KEM-1024 with ECDH P-384 (RFC 10042), the strongest hybrid and
 *     the CNSA 2.0 pairing (Bitvise, Rebex and libssh servers; not OpenSSH).
 *  3. mlkem768nistp256-sha256: ML-KEM-768 with P-256 (RFC 10042), for servers limited to NIST curves.
 *  4. sntrup761x25519-sha512, then the same method under its older name
 *     sntrup761x25519-sha512@openssh.com: Streamlined NTRU Prime with X25519 (RFC 9941), the only
 *     post-quantum method of OpenSSH 8.9 to 9.8 (Ubuntu 22.04 and 24.04, Debian 12). NTRU Prime is
 *     not a NIST standard, so it comes after every ML-KEM hybrid; servers older than OpenSSH 9.9
 *     know only the @openssh.com name.
 *  5. mlkem1024-sha384: ML-KEM-1024 alone (an IETF draft that the CNSA 2.0 SSH profile requires).
 *     It has no classical half and its implementation is experimental, so it comes after every
 *     hybrid and is offered by "Quantum-safe preferred" only when the profile ticks it.
 *
 * Only reviewed identifiers can satisfy policy, intersected with the active binding.
 */
const PQ_HYBRID_KEX = [
    'mlkem768x25519-sha256',
    'mlkem1024nistp384-sha384',
    'mlkem768nistp256-sha256',
    'sntrup761x25519-sha512',
    'sntrup761x25519-sha512@openssh.com',
]
const PQ_PURE_KEX = [
    'mlkem1024-sha384',
]
export const PQ_KEX = [...PQ_HYBRID_KEX, ...PQ_PURE_KEX]

const CLASSICAL_KEX = [
    'curve25519-sha256',
    'curve25519-sha256@libssh.org',
    'ecdh-sha2-nistp521',
    'ecdh-sha2-nistp384',
    'ecdh-sha2-nistp256',
    'diffie-hellman-group18-sha512',
    'diffie-hellman-group17-sha512',
    'diffie-hellman-group16-sha512',
    'diffie-hellman-group15-sha512',
    'diffie-hellman-group-exchange-sha256',
    'diffie-hellman-group14-sha256',
    'diffie-hellman-group14-sha1',
    'diffie-hellman-group-exchange-sha1',
    'diffie-hellman-group1-sha1',
]

/**
 * Host key types, most preferred first. Post-quantum composites come first: the ML-DSA-44 +
 * Ed25519 signature (draft-ietf-sshm-composite-sigs, enabled in OpenSSH 10.6) under its IETF
 * name, then under the experimental name OpenSSH 10.4 and 10.5 used. ML-DSA alone
 * (draft-sfluhrer-ssh-mldsa; the CNSA 2.0 SSH profile asks for ML-DSA-87) follows, strongest
 * first: post-quantum, but without a classical half to fall back on. A host already known
 * under some key type keeps that type first (see effectiveAlgorithms), so this order only
 * decides what a host seen for the first time presents.
 */
const PQ_HYBRID_HOST_KEYS = [
    'ssh-mldsa44-ed25519',
    'ssh-mldsa44-ed25519@openssh.com',
]
const PQ_PURE_HOST_KEYS = [
    'ssh-mldsa-87',
    'ssh-mldsa-65',
    'ssh-mldsa-44',
]
export const PQ_HOST_KEYS = [...PQ_HYBRID_HOST_KEYS, ...PQ_PURE_HOST_KEYS]

const CLASSICAL_HOST_KEYS = [
    'ssh-ed25519',
    'ecdsa-sha2-nistp521',
    'ecdsa-sha2-nistp384',
    'ecdsa-sha2-nistp256',
    'rsa-sha2-512',
    'rsa-sha2-256',
    'sk-ssh-ed25519@openssh.com',
    'sk-ecdsa-sha2-nistp256@openssh.com',
    'ssh-rsa',
    'ssh-dss',
]

/** Strongest first; post-quantum names not listed go right after the listed post-quantum ones */
const STRENGTH: Record<AlgorithmKind, string[]> = {
    kex: [...PQ_KEX, ...CLASSICAL_KEX],
    cipher: [
        'aes256-gcm@openssh.com',
        'chacha20-poly1305@openssh.com',
        'aes256-ctr',
        'aes128-gcm@openssh.com',
        'aes192-ctr',
        'aes128-ctr',
        'aes256-cbc',
        'aes192-cbc',
        'aes128-cbc',
        '3des-cbc',
    ],
    hmac: [
        'hmac-sha2-512-etm@openssh.com',
        'hmac-sha2-256-etm@openssh.com',
        'hmac-sha2-512',
        'hmac-sha2-256',
        'hmac-sha1-etm@openssh.com',
        'hmac-sha1',
    ],
    serverHostKey: [...PQ_HOST_KEYS, ...CLASSICAL_HOST_KEYS],
    compression: [],
}

/** Key exchange built on a post-quantum KEM (ML-KEM, NTRU Prime and their relatives) */
export function isPostQuantumKex (alg: string): boolean {
    return PQ_KEX.includes(alg)
}

/** A post-quantum key exchange that also runs a classical one, so it holds while either half does */
export function isHybridPostQuantumKex (alg: string): boolean {
    return PQ_HYBRID_KEX.includes(alg)
}

export function isClassicalKex (alg: string): boolean {
    return CLASSICAL_KEX.includes(alg)
}

/** Host key signatures with a post-quantum half (ML-DSA, SLH-DSA, FN-DSA) */
export function isPostQuantumHostKey (alg: string): boolean {
    return PQ_HOST_KEYS.includes(alg)
}

/**
 * A post-quantum host key that is a composite with a classical signature. Certificate types are
 * reported separately by the host identity validator.
 */
export function isHybridPostQuantumHostKey (alg: string): boolean {
    return PQ_HYBRID_HOST_KEYS.includes(alg)
}

const WEAK: Record<AlgorithmKind, (alg: string) => boolean> = {
    kex: alg => alg.endsWith('sha1'),
    cipher: alg => /cbc$|^3des|^arcfour/.test(alg),
    hmac: alg => /sha1|md5/.test(alg),
    // ssh-rsa is RSA with SHA-1 signatures; rsa-sha2-256/512 stay
    serverHostKey: alg => alg === 'ssh-rsa' || alg === 'ssh-dss',
    compression: () => false,
}

/** Older algorithms a server may need, removed by the quantum-safe policies */
export function isLegacyAlgorithm (kind: AlgorithmKind, alg: string): boolean {
    return WEAK[kind](alg)
}

/**
 * Algorithms that switch protection off. The SSH library reports a "none" and a "clear" cipher
 * and a "none" MAC; no policy, profile or import ever offers them. "none" compression only means
 * no compression, so it stays.
 */
const NULL_ALGORITHMS: Record<AlgorithmKind, string[]> = {
    kex: ['none'],
    serverHostKey: ['none'],
    cipher: ['none', 'clear'],
    hmac: ['none'],
    compression: [],
}

/** An algorithm that would leave the connection unencrypted or unauthenticated */
export function isNullAlgorithm (kind: AlgorithmKind, alg: string): boolean {
    return NULL_ALGORITHMS[kind].includes(alg)
}

const STRICT_CIPHERS = ['aes256-gcm@openssh.com', 'chacha20-poly1305@openssh.com']
const STRICT_MACS = ['hmac-sha2-512-etm@openssh.com', 'hmac-sha2-256-etm@openssh.com']

export function isSSHSecurityPolicy (value: unknown): value is SSHSecurityPolicy {
    return SSH_SECURITY_POLICIES.includes(value as SSHSecurityPolicy)
}

/** How much a policy guarantees, for "at least as strict as" comparisons */
const POLICY_RANK: Record<SSHSecurityPolicy, number> = {
    legacy: 0,
    'restricted-legacy': 0,
    compatible: 1,
    'quantum-preferred': 2,
    'quantum-strict': 3,
}

/** The stricter of two policies */
export function stricterPolicy (a: SSHSecurityPolicy, b: SSHSecurityPolicy|null|undefined): SSHSecurityPolicy {
    return b && POLICY_RANK[b] > POLICY_RANK[a] ? b : a
}

/**
 * The least a jump host's connection must use: the policy of the connection that goes through
 * it, so a chain is never weaker than its destination's profile asks for.
 */
export interface SSHPolicyFloor {
    policy: SSHSecurityPolicy
    /** The profile whose own policy this is, for messages */
    source: string
}

/**
 * The policy a connection uses: the profile's own, else Settings → Security → SSH, else
 * "Quantum-safe preferred"; raised to `floor` when it is weaker (a jump host carries the
 * policy of the connection that goes through it).
 */
export function resolveSecurityPolicy (own: unknown, global: unknown, floor?: SSHSecurityPolicy|null): SSHSecurityPolicy {
    const base = isSSHSecurityPolicy(own) ? own : isSSHSecurityPolicy(global) ? global : 'quantum-preferred'
    return stricterPolicy(base, floor)
}

function rank (kind: AlgorithmKind, alg: string): number {
    const order = STRENGTH[kind]
    const i = order.indexOf(alg)
    if (i >= 0) {
        return i
    }
    if (kind === 'kex' && isPostQuantumKex(alg)) {
        return (isHybridPostQuantumKex(alg) ? PQ_HYBRID_KEX.length : PQ_KEX.length) - 0.5
    }
    if (kind === 'serverHostKey' && isPostQuantumHostKey(alg)) {
        return (isHybridPostQuantumHostKey(alg) ? PQ_HYBRID_HOST_KEYS.length : PQ_HOST_KEYS.length) - 0.5
    }
    return order.length
}

/** Strongest first, post-quantum key exchange and host keys ahead of classical ones */
export function sortByStrength (kind: AlgorithmKind, list: string[]): string[] {
    // a stable sort, so algorithms of equal rank keep the order they came in
    return [...list].sort((a, b) => rank(kind, a) - rank(kind, b))
}

/**
 * The host key algorithms that present a key of a known type. The app records a host key under
 * the key's own type, and an RSA key is "ssh-rsa" whichever signature hash (rsa-sha2-512,
 * rsa-sha2-256 or ssh-rsa) the connection uses.
 */
function hostKeyAlgorithmsFor (knownType: string): string[] {
    return knownType === 'ssh-rsa' ? ['rsa-sha2-512', 'rsa-sha2-256', 'ssh-rsa'] : [knownType]
}

/** Host key types already known for the host first, so it is not asked about again; then by strength */
function orderHostKeys (list: string[], knownTypes: string[]): string[] {
    const known = new Set(knownTypes.flatMap(hostKeyAlgorithmsFor))
    const sorted = sortByStrength('serverHostKey', list)
    return [...sorted.filter(alg => known.has(alg)), ...sorted.filter(alg => !known.has(alg))]
}

/**
 * Strict selects only reviewed hybrid exchanges. Compatible keeps modern profile choices.
 * Legacy modes add only an approved exception to modern algorithms. All policies sort
 * strongest first, with the host's known key types ahead of the others (`knownHostKeyTypes`, the
 * types this host is already trusted with), and none of them a null cipher, MAC or key exchange,
 * even when the library or the profile lists one. The SSH library adds the client markers for
 * OpenSSH strict key exchange (the Terrapin fix, CVE-2023-48795) and RFC 8308 extension
 * negotiation itself.
 */
export function effectiveAlgorithms (
    configured: Partial<Record<AlgorithmKind, string[]>>,
    policy: SSHSecurityPolicy,
    supported: Record<AlgorithmKind, string[]>,
    defaults: Partial<Record<AlgorithmKind, string[]>> = {},
    knownHostKeyTypes: string[] = [],
    exceptions: string[] = [],
    require256 = false,
): Record<AlgorithmKind, string[]> {
    const result = {} as Record<AlgorithmKind, string[]>
    for (const kind of KINDS) {
        const allowed = supported[kind].filter(alg => !isNullAlgorithm(kind, alg))
        const usable = (list: string[]|undefined) => [...new Set(list ?? [])].filter(alg => allowed.includes(alg))
        const safe = (alg: string) => !WEAK[kind](alg) && (kind === 'compression' || STRENGTH[kind].includes(alg))
        let list = usable(configured[kind]).filter(safe)
        if (policy === 'quantum-strict' && kind === 'kex') {
            list = allowed.filter(isHybridPostQuantumKex)
        } else if (policy === 'quantum-strict' || policy === 'quantum-preferred') {
            const strict = kind === 'cipher' ? STRICT_CIPHERS : kind === 'hmac' ? STRICT_MACS : null
            if (kind === 'cipher') { list = list.filter(alg => !/^aes(128|192)-ctr$/.test(alg)) }
            if (strict && (policy === 'quantum-strict' || !list.length)) {
                list = usable(strict)
            } else if (!list.length) {
                list = usable(defaults[kind]).filter(safe)
            }
            if (kind === 'kex') { list = [...allowed.filter(isHybridPostQuantumKex), ...list] }
            if (kind === 'serverHostKey') { list = [...allowed.filter(isHybridPostQuantumHostKey), ...list] }
        } else if (policy === 'legacy' || policy === 'restricted-legacy') {
            const extra = usable(exceptions).filter(alg => WEAK[kind](alg) && STRENGTH[kind].includes(alg))
            if (policy === 'restricted-legacy' || exceptions.length === 1) { list.push(...extra) }
            if (!list.length) { list = usable(defaults[kind]).filter(safe) }
        }
        if (require256 && kind === 'cipher') { list = list.filter(alg => /^(aes256-|chacha20-)/.test(alg)) }
        if (kind === 'compression' && !list.length) { list = usable(['none']) }
        list = [...new Set(list)]
        result[kind] = kind === 'serverHostKey' ? orderHostKeys(list, knownHostKeyTypes) : sortByStrength(kind, list)
    }
    return result
}

/**
 * What a reused connection must match: the policy and every list it offers. Two profiles share a
 * connection only when a new connection for either would be made with exactly the same choices,
 * so a stricter profile never inherits a connection negotiated under a weaker policy.
 */
export function connectionReuseKey (policy: SSHSecurityPolicy, algorithms: Record<AlgorithmKind, string[]>): string {
    // host keys are sorted too: their order follows which types the host is known under,
    // which changes when a first key is accepted, and does not change what is acceptable
    return [policy, ...KINDS.map(kind => `${kind}=${[...algorithms[kind]].sort().join(',')}`)].join('|')
}

const KIND_NAMES: Record<string, string> = {
    Kex: 'key exchange algorithm',
    Key: 'host key type',
    Cipher: 'cipher',
    Mac: 'MAC',
    Compression: 'compression method',
}

/**
 * Explains a failed algorithm negotiation (russh reports
 * `NoCommonAlgo { kind: Kex, ours: [...], theirs: [...] }`), or returns null for other errors.
 * `policySource` names where a policy stricter than the profile's own came from (a jump host
 * carries the policy of the connection through it). `supportedKex` is what the SSH library
 * implements: a server offering none of it cannot be reached under any policy.
 */
export function explainNegotiationFailure (error: unknown, policy: SSHSecurityPolicy, policySource?: string|null, supportedKex?: string[], supported?: Record<AlgorithmKind, string[]>): string|null {
    const message = typeof (error as any)?.message === 'string' ? (error as any).message : String(error)
    const match = /NoCommonAlgo\s*\{\s*kind:\s*(\w+)[\s\S]*?theirs:\s*\[([^\]]*)\]/.exec(message)
    if (!match) {
        return null
    }
    const kind = match[1]
    const theirs = [...match[2].matchAll(/"([^"]+)"/g)]
        .map(m => m[1])
        .filter(alg => /^[a-zA-Z0-9@._+-]{1,120}$/.test(alg) && !alg.startsWith('ext-info-') && !alg.startsWith('kex-strict-')).slice(0, 48)
    const offered = theirs.length ? theirs.join(', ') : 'nothing usable'
    const where = policySource ? ` (required by ${policySource})` : ''
    // a server that offers only methods the SSH library lacks: changing the policy cannot help
    if (kind === 'Kex' && supportedKex && theirs.length && theirs.every(alg => !supportedKex.includes(alg))) {
        const pureOnly = theirs.includes('mlkem1024-sha384') ? ' (pure ML-KEM-1024, without a classical half, is still an IETF draft)' : ''
        return `The server offers only ${offered}, which this build of GHOSTSHELL does not implement${pureOnly}, so no security policy can connect to it. The server would also need to offer a method GHOSTSHELL has, such as mlkem768x25519-sha256 or mlkem1024nistp384-sha384.`
    }
    if (kind === 'Kex' && policy === 'quantum-strict') {
        return `The server offers no post-quantum key exchange method that GHOSTSHELL supports; it offers ${offered}. The "${SSH_POLICY_NAMES['quantum-strict']}" policy${where} refuses classical key exchange. OpenSSH has offered hybrid exchange by default since 9.0. Check the peer implementation and the approved policy for this hop.`
    }
    const what = KIND_NAMES[kind] ?? kind.toLowerCase()
    const ours = /ours:\s*\[([^\]]*)\]/.exec(message)?.[1]?.replaceAll('"', '') || 'no reported choices'
    const category = ({ Kex: 'kex', Cipher: 'cipher', Key: 'serverHostKey', Mac: 'hmac', Compression: 'compression' } as Record<string, AlgorithmKind>)[kind]
    const available = category && supported?.[category]
    const usable = available ? theirs.filter(name => available.includes(name) && !isNullAlgorithm(category, name)) : []
    const deprecated = usable.filter(name => isLegacyAlgorithm(category, name))
    const modern = usable.filter(name => !deprecated.includes(name) && STRENGTH[category].includes(name))
    const notes: string[] = []
    if (modern.length) {
        notes.push('Review modern choices excluded by this offer · ' + sortByStrength(category, modern).join(', ') + '. Check the site minimum and required signatures.')
    } else if (available && !usable.length) {
        notes.push('No usable peer algorithm in this build. Check firmware, SSH capabilities and certificate requirements.')
    } else if (deprecated.length) {
        notes.push('Deprecated peer choices · ' + sortByStrength(category, deprecated).join(', ') + '. Prefer a firmware update or modern peer configuration. Exceptions require the owner, ticket, independently verified host fingerprint and UTC expiry.')
    }
    if (kind === 'Key' && theirs.includes('ssh-rsa')) {
        notes.push('An RSA key can use rsa-sha2-256 or rsa-sha2-512. Ask the peer administrator about SHA-2 signature support before considering ssh-rsa with SHA-1.')
    }
    return `The server has no ${what} in common with the "${SSH_POLICY_NAMES[policy]}" policy${where}. Client offered ${ours}. Server offered ${offered}. Review this hop under Profile → Ciphers. Only explicitly approved, fingerprint-bound legacy exceptions can add deprecated algorithms. ${notes.join(' ')}`.trim()
}

/**
 * The warning for a connection carried by a proxy command (`program` is the command's first
 * word): GHOSTSHELL's policy covers this connection, but not the connection the proxy program
 * makes on its own.
 */
export function proxyCommandWarning (program: string, policy: SSHSecurityPolicy): string {
    const runsSSH = /(^|[\\/])ssh(\.exe)?$/i.test(program.trim())
    const hop = runsSSH
        ? 'This proxy command runs ssh, whose own connection to the bastion is outside GHOSTSHELL\'s security policy. Check that program’s negotiated exchange separately.'
        : 'The proxy command\'s own connection is outside GHOSTSHELL\'s security policy: whatever encryption that program uses is its own.'
    return `${hop} This connection still uses the "${SSH_POLICY_NAMES[policy]}" policy end to end inside it, but the bastion login and this connection's destination travel over that outer hop. To keep the policy on every hop, use a jump host (profile → Connection → Jump host, the ProxyJump equivalent) instead.`
}
