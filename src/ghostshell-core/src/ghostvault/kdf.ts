/**
 * Passphrase key derivation: Argon2id (RFC 9106), memory-hard, then HKDF-SHA-512 bound
 * to the vault. Parameters come from an untrusted file, so they are range-checked
 * before use (a hostile file must not be able to demand gigabytes or hours).
 */
import { argon2idAsync } from '@noble/hashes/argon2.js'
import { GhostVaultError, GhostVaultFormatError, b64, hkdf, randomBytes, unb64, utf8, wipe } from './primitives'

export interface KdfParams {
    alg: 'argon2id'
    /** Argon2 version 0x13 */
    version: 19
    memoryKiB: number
    passes: number
    lanes: number
    salt: string
}

export type KdfProfile = 'standard' | 'high'

/**
 * standard: RFC 9106 §4 second recommended option (64 MiB, 3 passes, 4 lanes)
 * high: 256 MiB, 3 passes, 4 lanes (several seconds per unlock in JavaScript)
 */
export const KDF_PROFILES: Record<KdfProfile, Pick<KdfParams, 'memoryKiB' | 'passes' | 'lanes'>> = {
    standard: { memoryKiB: 64 * 1024, passes: 3, lanes: 4 },
    high: { memoryKiB: 256 * 1024, passes: 3, lanes: 4 },
}

const LIMITS = {
    memoryKiB: [19 * 1024, 1024 * 1024],
    passes: [1, 10],
    lanes: [1, 16],
    saltBytes: [16, 64],
}

export function newKdfParams (profile: KdfProfile = 'standard'): KdfParams {
    return {
        alg: 'argon2id',
        version: 19,
        ...KDF_PROFILES[profile],
        salt: b64(randomBytes(32)),
    }
}

export function validateKdfParams (params: KdfParams): void {
    const inRange = (value: unknown, [min, max]: number[]) => typeof value === 'number' && Number.isInteger(value) && value >= min && value <= max
    // untrusted input: the declared literal types are not guaranteed
    const untrusted = params as unknown as Record<string, unknown>
    if (untrusted.alg !== 'argon2id' || untrusted.version !== 19) {
        throw new GhostVaultFormatError('Unsupported key derivation function')
    }
    if (!inRange(params.memoryKiB, LIMITS.memoryKiB) || !inRange(params.passes, LIMITS.passes) || !inRange(params.lanes, LIMITS.lanes)) {
        throw new GhostVaultFormatError('Key derivation parameters are out of the accepted range')
    }
    if (params.memoryKiB < 8 * params.lanes) {
        throw new GhostVaultFormatError('Key derivation memory is too small for its lanes')
    }
    const salt = unb64(params.salt, 'salt')
    if (salt.length < LIMITS.saltBytes[0] || salt.length > LIMITS.saltBytes[1]) {
        throw new GhostVaultFormatError('Key derivation salt has the wrong length')
    }
}

/**
 * Derive a 256-bit key from a passphrase. `context` binds the result to one vault and
 * key slot. Passphrases are Unicode-normalised (NFKC) so the same text typed on another
 * keyboard layout derives the same key.
 */
export async function derivePassphraseKey (
    passphrase: string,
    params: KdfParams,
    context: Uint8Array,
    onProgress?: (fraction: number) => void,
): Promise<Buffer> {
    validateKdfParams(params)
    const password = utf8(passphrase.normalize('NFKC'))
    if (!password.length) {
        throw new GhostVaultError('The passphrase is empty')
    }
    let raw: Uint8Array|undefined
    try {
        raw = await argon2idAsync(password, unb64(params.salt, 'salt'), {
            t: params.passes,
            m: params.memoryKiB,
            p: params.lanes,
            dkLen: 32,
            asyncTick: 16,
            onProgress,
        })
        if (!raw) { throw new GhostVaultError('Argon2id did not return key material') }
        return hkdf(raw, context, 'GHOSTVAULT v2 passphrase key')
    } finally {
        wipe(raw, password)
    }
}
