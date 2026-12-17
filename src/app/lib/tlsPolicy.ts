// The real module object: `import * as` would give a copy (esModuleInterop), and assigning the
// defaults on a copy would silently change nothing. getBuiltinModule also works where `require`
// does not (the ES-module unit tests).
// eslint-disable-next-line @typescript-eslint/no-require-imports, @typescript-eslint/no-var-requires
const tls = ((process as any).getBuiltinModule?.('tls') ?? require('tls')) as {
    DEFAULT_ECDH_CURVE: string
    DEFAULT_MIN_VERSION: string
    createSecureContext: (options: { ecdhCurve?: string, minVersion?: string }) => unknown
}

/** The runtime's own defaults, before any policy, so a policy can be re-applied or undone */
const PLATFORM_DEFAULTS = { ecdhCurve: tls.DEFAULT_ECDH_CURVE, minVersion: tls.DEFAULT_MIN_VERSION }

/**
 * Hybrid post-quantum TLS groups (RFC 10024), most preferred first: X25519MLKEM768 is what
 * browsers, Cloudflare and OpenSSL 3.5 use; SecP384r1MLKEM1024 is the stronger CNSA 2.0 pairing;
 * SecP256r1MLKEM768 serves servers limited to NIST curves. The same order as for SSH.
 */
export const PQ_HYBRID_GROUPS = ['X25519MLKEM768', 'SecP384r1MLKEM1024', 'SecP256r1MLKEM768']
/** ML-KEM-1024 alone: post-quantum but without a classical half, so after every hybrid */
export const PQ_PURE_GROUPS = ['MLKEM1024']
/** Classical groups kept as fallback, strongest-supported first after X25519 */
export const CLASSICAL_GROUPS = ['X25519', 'P-256', 'P-384', 'P-521']
// X25519Kyber768Draft00, which BoringSSL still accepts, is the pre-standard Kyber draft that
// browsers dropped for X25519MLKEM768; it is never offered.

const accepted = new Map<string, boolean>()

/** Whether this runtime's TLS library takes the option (BoringSSL in Electron, OpenSSL in Node) */
function supported (options: { ecdhCurve?: string, minVersion?: string }): boolean {
    const key = JSON.stringify(options)
    if (!accepted.has(key)) {
        try {
            tls.createSecureContext(options)
            accepted.set(key, true)
        } catch {
            accepted.set(key, false)
        }
    }
    return accepted.get(key)!
}

/** The post-quantum groups this runtime's TLS library accepts, in the order they are offered */
export function supportedPostQuantumGroups (): string[] {
    return [...PQ_HYBRID_GROUPS, ...PQ_PURE_GROUPS].filter(group => supported({ ecdhCurve: group }))
}

/** A TLS group that includes a post-quantum KEM */
export function isPostQuantumGroup (group: string): boolean {
    return /MLKEM|Kyber/i.test(group)
}

/**
 * Settings → Security → HTTPS, applied to TLS made through Node (plugin installs in the main
 * process, plugins' own HTTPS requests in the renderer). Runs in both processes at startup and
 * again whenever the setting is known or changes, which for an encrypted configuration is only
 * after GhostVault is unlocked; every call starts from the platform defaults. Returns a
 * description of what is in force, for the log.
 *
 *  - pq-strict: every post-quantum group the TLS library accepts and nothing else, TLS 1.3 only.
 *    Without any post-quantum group, Node TLS connections fail rather than fall back.
 *  - pq-hybrid: the post-quantum groups first, every classical group as fallback, TLS 1.2+
 *  - legacy: migrated to pq-hybrid without lowering the process TLS floor
 *  - compatible: platform defaults
 *
 * Chromium's network stack (plugin search, update checks) is not affected: it already
 * offers X25519MLKEM768 first by default and has no switch to refuse classical groups.
 */
export function applyTlsPolicy (policy: unknown): string {
    tls.DEFAULT_ECDH_CURVE = PLATFORM_DEFAULTS.ecdhCurve
    tls.DEFAULT_MIN_VERSION = PLATFORM_DEFAULTS.minVersion === 'TLSv1.3' ? 'TLSv1.3' : 'TLSv1.2'
    if (policy === 'compatible') {
        return 'platform defaults'
    }
    const pq = supportedPostQuantumGroups()
    if (policy === 'pq-strict') {
        tls.DEFAULT_MIN_VERSION = 'TLSv1.3'
        if (!pq.length) {
            // fail closed: a group the library rejects makes every Node TLS connection fail
            tls.DEFAULT_ECDH_CURVE = PQ_HYBRID_GROUPS[0]
            return `no post-quantum group is supported by this TLS library, so Node TLS connections fail (${PQ_HYBRID_GROUPS[0]} was refused)`
        }
        tls.DEFAULT_ECDH_CURVE = pq.join(':')
        return `${pq.join(', ')} only, TLS 1.3 only`
    }
    if (!pq.length) {
        return 'platform defaults (this TLS library supports no post-quantum group)'
    }
    const groups = [...pq, ...CLASSICAL_GROUPS.filter(group => supported({ ecdhCurve: group }))].join(':')
    tls.DEFAULT_ECDH_CURVE = groups
    return `${groups}, ${tls.DEFAULT_MIN_VERSION === 'TLSv1.3' ? 'TLS 1.3 only' : 'TLS 1.2 and later'}`
}
