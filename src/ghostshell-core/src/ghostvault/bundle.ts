/**
 * GhostVault bundles: secrets encrypted to one recipient identity and signed by the
 * sender, for backups and for moving secrets between GHOSTSHELL installations.
 *
 *   key       = hybrid KEM (ML-KEM-1024 + ECDH P-384) to the recipient
 *   payload   = AES-256-GCM(key, JSON content), header as authenticated data
 *   signature = ML-DSA-87 + ECDSA P-384 over the whole bundle, by the sender
 */
import { GhostVaultError, GhostVaultFormatError, SealedBox, canonicalJson, open, randomBytes, seal, utf8, wipe } from './primitives'
import { HybridKemCiphertext, HybridSignature, IdentityPublic, IdentitySecret, fingerprint, hybridDecapsulate, hybridEncapsulate, hybridSign, hybridVerify } from './pq'
import { GHOSTVAULT_SUITE } from './vaultFormat'

export interface GhostVaultBundle {
    format: 'ghostvault-bundle'
    version: 2
    suite: string
    id: string
    created: string
    note: string
    sender: IdentityPublic
    senderFingerprint: string
    recipientFingerprint: string
    kem: HybridKemCiphertext
    payload: SealedBox
    signature: HybridSignature
}

// eslint-disable-next-line @typescript-eslint/no-type-alias
type Unsigned = Omit<GhostVaultBundle, 'signature'>

function aad (bundle: Omit<Unsigned, 'payload'>): Buffer {
    return utf8('GHOSTVAULT v2 bundle\n' + canonicalJson(bundle))
}

function signedBytes (bundle: Unsigned): Buffer {
    return utf8(canonicalJson(bundle))
}

export function createBundle (
    sender: { publicKey: IdentityPublic, secretKey: IdentitySecret },
    recipient: IdentityPublic,
    content: unknown,
    note = '',
): GhostVaultBundle {
    const id = randomBytes(18).toString('base64url')
    const { ciphertext, key } = hybridEncapsulate(recipient.kem, `bundle ${id}`)
    const header = {
        format: 'ghostvault-bundle' as const,
        version: 2 as const,
        suite: GHOSTVAULT_SUITE,
        id,
        created: new Date().toISOString(),
        note,
        sender: sender.publicKey,
        senderFingerprint: fingerprint(sender.publicKey),
        recipientFingerprint: fingerprint(recipient),
        kem: ciphertext,
    }
    const plaintext = utf8(JSON.stringify(content))
    try {
        const unsigned: Unsigned = { ...header, payload: seal(key, plaintext, aad(header)) }
        return { ...unsigned, signature: hybridSign(sender.secretKey.sig, signedBytes(unsigned), 'bundle') }
    } finally {
        wipe(key, plaintext)
    }
}

export interface OpenedBundle<T> {
    content: T
    senderFingerprint: string
    note: string
    created: string
}

/** Describe destination keys for review while keeping the values private. */
export function describeBundleSecrets (existing: { type: string, key: object }[], incoming: { type: string, key: object, value: string }[]) {
    const identify = (item: { type: string, key: object }) => canonicalJson([item.type,
        item.type === 'file' && typeof item.key?.['id'] === 'string' ? { id: item.key['id'] } : item.key])
    const known = new Set(existing.map(identify))
    const seen = new Set<string>()
    return incoming.map((s, index) => {
        if (!s || typeof s.type !== 'string' || typeof s.value !== 'string' || !s.key || typeof s.key !== 'object' || Array.isArray(s.key)) {
            throw new Error('Invalid secret in bundle')
        }
        const id = identify(s)
        if (seen.has(id)) { throw new Error('Bundle contains duplicate destinations') }
        seen.add(id)
        return { index, label: s.type + ' ' + canonicalJson(s.key), conflict: known.has(id) }
    })
}

/**
 * Verify the sender's hybrid signature, then decrypt. The sender's fingerprint is
 * returned so the user can compare it with the one the sender sees.
 */
export function openBundle<T> (bundle: GhostVaultBundle, recipient: { publicKey: IdentityPublic, secretKey: IdentitySecret }): OpenedBundle<T> {
    // untrusted input: the declared literal types are not guaranteed
    const untrusted = bundle as unknown as Record<string, unknown>
    if (untrusted.format !== 'ghostvault-bundle' || untrusted.version !== 2) {
        throw new GhostVaultFormatError('Not a GhostVault bundle')
    }
    if (bundle.suite !== GHOSTVAULT_SUITE) {
        throw new GhostVaultFormatError(`Unsupported cipher suite ${String(bundle.suite)}`)
    }
    if (bundle.senderFingerprint !== fingerprint(bundle.sender)) {
        throw new GhostVaultError('The bundle sender does not match its fingerprint')
    }
    const { signature, ...unsigned } = bundle
    if (!hybridVerify(bundle.sender.sig, signedBytes(unsigned), signature, 'bundle')) {
        throw new GhostVaultError('The bundle signature is invalid: it was modified or not made by its sender')
    }
    if (bundle.recipientFingerprint !== fingerprint(recipient.publicKey)) {
        throw new GhostVaultError('This bundle was encrypted for a different GhostVault')
    }
    const key = hybridDecapsulate(recipient.secretKey.kem, bundle.kem, `bundle ${bundle.id}`)
    try {
        const { payload, ...header } = unsigned
        const plaintext = open(key, payload, aad(header))
        try {
            return { content: JSON.parse(plaintext.toString('utf-8')), senderFingerprint: bundle.senderFingerprint, note: bundle.note, created: bundle.created }
        } finally {
            wipe(plaintext)
        }
    } finally {
        wipe(key)
    }
}
