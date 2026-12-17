/**
 * GhostVault — GHOSTSHELL's secrets vault.
 *
 * Symmetric core: Argon2id → AES-256-GCM key wrapping, AES-256-GCM payload with an
 * authenticated header, HKDF-SHA-512 key separation. Quantum computers only halve the
 * effective strength of AES-256 (Grover), leaving 128-bit security.
 *
 * Public-key parts (recovery and escrow slots, shareable bundles) are hybrid post-quantum:
 * ML-KEM-1024 + ECDH P-384 and ML-DSA-87 + ECDSA P-384 (the CNSA 2.0 algorithms paired with
 * their classical predecessors).
 */
export * from './primitives'
export * from './kdf'
export * from './pq'
export * from './vaultFormat'
export * from './bundle'
export * from './records'
export * from './approval'
