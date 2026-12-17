/**
 * GhostVault post-quantum hybrids.
 *
 * KEM:        ML-KEM-1024 (FIPS 203, NIST category 5) + ECDH P-384
 * Signatures: ML-DSA-87   (FIPS 204, NIST category 5) + ECDSA P-384 / SHA-384
 *
 * The lattice algorithms come from @noble/post-quantum; the elliptic-curve halves and all
 * hashing come from the platform's native crypto. A hybrid stays secure while either half
 * does: a future quantum computer breaking P-384 does not expose the key, and a flaw (or
 * timing leak) in the ML-KEM / ML-DSA implementation does not either. The combiner is
 * HKDF-SHA-512 over both shared secrets with the full transcript (ciphertexts, both public
 * keys, purpose) as salt.
 */
import * as crypto from 'crypto'
import { ml_kem1024 } from '@noble/post-quantum/ml-kem.js'
import { ml_dsa87 } from '@noble/post-quantum/ml-dsa.js'
import { b64, canonicalJson, hkdf, lengthPrefixed, randomBytes, sha512, unb64, utf8, wipe, GhostVaultFormatError } from './primitives'

const MLKEM_PUBLIC = 1568
const MLKEM_CIPHERTEXT = 1568
const MLKEM_SEED = 64
const MLDSA_PUBLIC = 2592
const MLDSA_SIGNATURE = 4627
const MLDSA_SEED = 32
const P384_SIGNATURE = 96

export interface HybridKemPublicKey {
    /** ML-KEM-1024 encapsulation key */
    mlkem1024: string
    /** P-384 public key, SPKI DER */
    p384: string
}

export interface HybridKemSecretKey {
    /** 64-byte ML-KEM-1024 seed (d || z) */
    mlkem1024Seed: string
    /** P-384 private key, PKCS#8 DER */
    p384: string
}

export interface HybridKemCiphertext {
    mlkem1024: string
    /** ephemeral P-384 public key, SPKI DER */
    p384Ephemeral: string
}

export interface HybridSignerPublicKey {
    mldsa87: string
    p384: string
}

export interface HybridSignerSecretKey {
    /** 32-byte ML-DSA-87 seed */
    mldsa87Seed: string
    p384: string
}

export interface HybridSignature {
    mldsa87: string
    /** IEEE P1363 (r || s) encoding */
    p384: string
}

/** A vault's public identity: where others encrypt to, and how its signatures verify */
export interface IdentityPublic {
    kem: HybridKemPublicKey
    sig: HybridSignerPublicKey
}

export interface IdentitySecret {
    kem: HybridKemSecretKey
    sig: HybridSignerSecretKey
}

function p384KeyPair (): { publicDer: Buffer, privateDer: Buffer } {
    const { publicKey, privateKey } = crypto.generateKeyPairSync('ec', {
        namedCurve: 'P-384',
        publicKeyEncoding: { type: 'spki', format: 'der' },
        privateKeyEncoding: { type: 'pkcs8', format: 'der' },
    })
    return { publicDer: publicKey, privateDer: privateKey }
}

function p384Public (spkiDer: Buffer): crypto.KeyObject {
    const key = crypto.createPublicKey({ key: spkiDer, format: 'der', type: 'spki' })
    if (key.asymmetricKeyType !== 'ec' || key.asymmetricKeyDetails?.namedCurve !== 'secp384r1') {
        throw new GhostVaultFormatError('Expected a P-384 public key')
    }
    return key
}

function p384Private (pkcs8Der: Buffer): crypto.KeyObject {
    const key = crypto.createPrivateKey({ key: pkcs8Der, format: 'der', type: 'pkcs8' })
    if (key.asymmetricKeyType !== 'ec' || key.asymmetricKeyDetails?.namedCurve !== 'secp384r1') {
        throw new GhostVaultFormatError('Expected a P-384 private key')
    }
    return key
}

function p384PublicOf (pkcs8Der: Buffer): Buffer {
    return crypto.createPublicKey(p384Private(pkcs8Der)).export({ type: 'spki', format: 'der' })
}

// ---------------------------------------------------------------------- KEM

export function generateHybridKem (): { publicKey: HybridKemPublicKey, secretKey: HybridKemSecretKey } {
    const seed = randomBytes(MLKEM_SEED)
    const { publicKey, secretKey } = ml_kem1024.keygen(seed)
    const ec = p384KeyPair()
    try {
        return {
            publicKey: { mlkem1024: b64(publicKey), p384: b64(ec.publicDer) },
            secretKey: { mlkem1024Seed: b64(seed), p384: b64(ec.privateDer) },
        }
    } finally { wipe(seed, secretKey, ec.privateDer) }
}

/** The public key belonging to a secret key (never trust a stored copy over this) */
export function hybridKemPublicOf (secret: HybridKemSecretKey): HybridKemPublicKey {
    const seed = unb64(secret.mlkem1024Seed, 'ML-KEM seed', MLKEM_SEED)
    const { publicKey, secretKey } = ml_kem1024.keygen(seed)
    const ec = unb64(secret.p384, 'P-384 key')
    try {
        return { mlkem1024: b64(publicKey), p384: b64(p384PublicOf(ec)) }
    } finally { wipe(seed, secretKey, ec) }
}

function combine (pqSecret: Uint8Array, ecSecret: Uint8Array, ciphertext: HybridKemCiphertext, recipient: HybridKemPublicKey, purpose: string): Buffer {
    const transcript = sha512(lengthPrefixed(
        utf8('GHOSTVAULT v2 hybrid KEM ML-KEM-1024 + ECDH P-384'),
        unb64(ciphertext.mlkem1024, 'ML-KEM ciphertext', MLKEM_CIPHERTEXT),
        unb64(ciphertext.p384Ephemeral, 'ephemeral P-384 key'),
        unb64(recipient.mlkem1024, 'ML-KEM public key', MLKEM_PUBLIC),
        unb64(recipient.p384, 'P-384 public key'),
        utf8(purpose),
    ))
    const ikm = Buffer.concat([pqSecret, ecSecret])
    try {
        return hkdf(ikm, transcript, `GHOSTVAULT v2 hybrid KEM key: ${purpose}`)
    } finally {
        wipe(ikm)
    }
}

/** Encapsulate a fresh 256-bit key to a recipient */
export function hybridEncapsulate (recipient: HybridKemPublicKey, purpose: string): { ciphertext: HybridKemCiphertext, key: Buffer } {
    const { cipherText, sharedSecret } = ml_kem1024.encapsulate(unb64(recipient.mlkem1024, 'ML-KEM public key', MLKEM_PUBLIC))
    const ephemeral = p384KeyPair()
    let ecSecret: Buffer|undefined
    try {
        ecSecret = crypto.diffieHellman({
            privateKey: p384Private(ephemeral.privateDer),
            publicKey: p384Public(unb64(recipient.p384, 'P-384 public key')),
        })
        const ciphertext = { mlkem1024: b64(cipherText), p384Ephemeral: b64(ephemeral.publicDer) }
        return { ciphertext, key: combine(sharedSecret, ecSecret, ciphertext, recipient, purpose) }
    } finally {
        wipe(sharedSecret, ecSecret, ephemeral.privateDer)
    }
}

/** Recover the encapsulated key. A wrong key or ciphertext yields an unrelated key (implicit rejection). */
export function hybridDecapsulate (secret: HybridKemSecretKey, ciphertext: HybridKemCiphertext, purpose: string): Buffer {
    const seed = unb64(secret.mlkem1024Seed, 'ML-KEM seed', MLKEM_SEED)
    const { secretKey, publicKey } = ml_kem1024.keygen(seed)
    let pqSecret: Uint8Array|undefined
    let ecSecret: Buffer|undefined
    let ecPrivate: Buffer|undefined
    try {
        pqSecret = ml_kem1024.decapsulate(unb64(ciphertext.mlkem1024, 'ML-KEM ciphertext', MLKEM_CIPHERTEXT), secretKey)
        if (!pqSecret) { throw new Error('ML-KEM decapsulation failed') }
        ecPrivate = unb64(secret.p384, 'P-384 key')
        ecSecret = crypto.diffieHellman({
            privateKey: p384Private(ecPrivate),
            publicKey: p384Public(unb64(ciphertext.p384Ephemeral, 'ephemeral P-384 key')),
        })
        const recipient = { mlkem1024: b64(publicKey), p384: b64(p384PublicOf(ecPrivate)) }
        return combine(pqSecret, ecSecret, ciphertext, recipient, purpose)
    } finally {
        wipe(pqSecret, ecSecret, secretKey, seed, ecPrivate)
    }
}

// --------------------------------------------------------------- signatures

export function generateHybridSigner (): { publicKey: HybridSignerPublicKey, secretKey: HybridSignerSecretKey } {
    const seed = randomBytes(MLDSA_SEED)
    const { publicKey, secretKey } = ml_dsa87.keygen(seed)
    const ec = p384KeyPair()
    try {
        return {
            publicKey: { mldsa87: b64(publicKey), p384: b64(ec.publicDer) },
            secretKey: { mldsa87Seed: b64(seed), p384: b64(ec.privateDer) },
        }
    } finally { wipe(seed, secretKey, ec.privateDer) }
}

function signedMessage (message: Uint8Array, purpose: string): Buffer {
    return sha512(lengthPrefixed(utf8('GHOSTVAULT v2 hybrid signature ML-DSA-87 + ECDSA P-384'), utf8(purpose), message))
}

export function hybridSign (secret: HybridSignerSecretKey, message: Uint8Array, purpose: string): HybridSignature {
    const digest = signedMessage(message, purpose)
    const seed = unb64(secret.mldsa87Seed, 'ML-DSA seed', MLDSA_SEED)
    const { secretKey } = ml_dsa87.keygen(seed)
    let ecPrivate: Buffer|undefined
    try {
        ecPrivate = unb64(secret.p384, 'P-384 key')
        const pq = ml_dsa87.sign(digest, secretKey)
        const ec = crypto.sign('sha384', digest, { key: p384Private(ecPrivate), dsaEncoding: 'ieee-p1363' })
        return { mldsa87: b64(pq), p384: b64(ec) }
    } finally {
        wipe(secretKey, seed, ecPrivate)
    }
}

/** Both signatures must verify */
export function hybridVerify (publicKey: HybridSignerPublicKey, message: Uint8Array, signature: HybridSignature, purpose: string): boolean {
    try {
        const digest = signedMessage(message, purpose)
        const pqOk = ml_dsa87.verify(
            unb64(signature.mldsa87, 'ML-DSA signature', MLDSA_SIGNATURE),
            digest,
            unb64(publicKey.mldsa87, 'ML-DSA public key', MLDSA_PUBLIC),
        )
        const ecOk = crypto.verify(
            'sha384',
            digest,
            { key: p384Public(unb64(publicKey.p384, 'P-384 public key')), dsaEncoding: 'ieee-p1363' },
            unb64(signature.p384, 'ECDSA signature', P384_SIGNATURE),
        )
        return pqOk && ecOk
    } catch {
        return false
    }
}

// ------------------------------------------------------------------ identity

export function generateIdentity (): { publicKey: IdentityPublic, secretKey: IdentitySecret } {
    const kem = generateHybridKem()
    const sig = generateHybridSigner()
    return {
        publicKey: { kem: kem.publicKey, sig: sig.publicKey },
        secretKey: { kem: kem.secretKey, sig: sig.secretKey },
    }
}

/** Short, human-comparable fingerprint of a public identity or KEM key */
export function fingerprint (publicKey: IdentityPublic | HybridKemPublicKey): string {
    const hex = sha512(utf8('GHOSTVAULT v2 fingerprint'), utf8(canonicalJson(publicKey))).subarray(0, 16).toString('hex').toUpperCase()
    return 'GV2-' + (hex.match(/.{4}/g) ?? []).join('-')
}

/** A shareable "GhostVault ID": the public identity as one string */
export function encodeIdentity (publicKey: IdentityPublic): string {
    return 'ghostvault-id:2:' + Buffer.from(canonicalJson(publicKey), 'utf-8').toString('base64url')
}

export function decodeIdentity (text: string): IdentityPublic {
    const match = /^ghostvault-id:2:([A-Za-z0-9_-]+)$/.exec(text.trim())
    if (!match) {
        throw new GhostVaultFormatError('Not a GhostVault ID')
    }
    // eslint-disable-next-line @typescript-eslint/init-declarations
    let value: IdentityPublic
    try {
        value = JSON.parse(Buffer.from(match[1], 'base64url').toString('utf-8'))
    } catch {
        throw new GhostVaultFormatError('The GhostVault ID is damaged')
    }
    unb64(value.kem.mlkem1024, 'ML-KEM public key', MLKEM_PUBLIC)
    p384Public(unb64(value.kem.p384, 'P-384 public key'))
    unb64(value.sig.mldsa87, 'ML-DSA public key', MLDSA_PUBLIC)
    p384Public(unb64(value.sig.p384, 'P-384 public key'))
    return value
}
