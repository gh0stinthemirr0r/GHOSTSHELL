import * as russh from 'russh'
import { SSHAlgorithmType } from './api'
import { PQ_HOST_KEYS, PQ_KEX, isNullAlgorithm, isHybridPostQuantumKex } from './securityPolicy'

// what the profile settings list and the policies choose from: no null cipher ("none", "clear"),
// MAC or key exchange, which russh reports alongside the real ones
export const supportedAlgorithms = {
    [SSHAlgorithmType.KEX]: russh.getSupportedKexAlgorithms().filter(x => !isNullAlgorithm('kex', x)),
    [SSHAlgorithmType.HOSTKEY]: russh.getSupportedKeyTypes().filter(x => !isNullAlgorithm('serverHostKey', x)),
    [SSHAlgorithmType.CIPHER]: russh.getSupportedCiphers().filter(x => !isNullAlgorithm('cipher', x)),
    [SSHAlgorithmType.HMAC]: russh.getSupportedMACs().filter(x => !isNullAlgorithm('hmac', x)),
    [SSHAlgorithmType.COMPRESSION]: russh.getSupportedCompressionAlgorithms().reverse(),
}

// Pure experimental KEX and deprecated algorithms are never selected by default.
export const defaultAlgorithms = {
    [SSHAlgorithmType.KEX]: [
        ...PQ_KEX.filter(isHybridPostQuantumKex),
        'curve25519-sha256',
        'curve25519-sha256@libssh.org',
        'diffie-hellman-group16-sha512',
        'diffie-hellman-group14-sha256',
        'ext-info-c',
        'ext-info-s',
        'kex-strict-c-v00@openssh.com',
        'kex-strict-s-v00@openssh.com',
    ],
    [SSHAlgorithmType.HOSTKEY]: [
        // A trusted host CA switches the selected subject algorithms to their certificate forms.
        ...PQ_HOST_KEYS,
        'ssh-ed25519',
        'ecdsa-sha2-nistp256',
        'ecdsa-sha2-nistp384',
        'ecdsa-sha2-nistp521',
        'rsa-sha2-256',
        'rsa-sha2-512',
    ],
    [SSHAlgorithmType.CIPHER]: [
        'chacha20-poly1305@openssh.com',
        'aes256-gcm@openssh.com',
        'aes128-gcm@openssh.com',
        'aes256-ctr',
        'aes192-ctr',
        'aes128-ctr',
    ],
    [SSHAlgorithmType.HMAC]: [
        'hmac-sha2-512-etm@openssh.com',
        'hmac-sha2-256-etm@openssh.com',
        'hmac-sha2-512',
        'hmac-sha2-256',
    ],
    [SSHAlgorithmType.COMPRESSION]: [
        'none',
    ],
}
