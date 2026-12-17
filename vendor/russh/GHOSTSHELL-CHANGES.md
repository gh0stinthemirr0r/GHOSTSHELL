# GHOSTSHELL changes to russh 0.65.1

This directory is russh 0.65.1 as published on crates.io (Apache-2.0, see `README.md`), with
the changes below. Every other file is unchanged.

## Post-quantum key exchange

- `src/kex/hybrid_pq.rs` (new): one generic PQ/T hybrid exchange, used for
  - `sntrup761x25519-sha512` and `sntrup761x25519-sha512@openssh.com` (RFC 9941, OpenSSH's
    construction; Streamlined NTRU Prime from the RustCrypto `sntrup-kem` crate),
  - `mlkem768nistp256-sha256` and `mlkem1024nistp384-sha384` (RFC 10042; ML-KEM from
    `ml-kem`, the crate russh already uses for `mlkem768x25519-sha256`).

  C_INIT is the KEM public key followed by the classical public key, S_REPLY the ciphertext
  followed by the server's classical key, and K = HASH(K_PQ || K_CL) is encoded as a string in
  the exchange hash and in key derivation. Received values must be exactly one string with
  nothing after it, of exactly the right length; ML-KEM keys go through FIPS 203's
  encapsulation key check, NIST curve points must be on the curve and not the identity (SEC1
  compressed or uncompressed, as RFC 10042 allows), and an all-zero X25519 result is refused,
  as for `curve25519-sha256`. Its tests include RFC 9941's shared-secret vector, the sntrup761
  vectors of draft-josefsson-ntruprime-streamlined-00 (`src/kex/testdata/`), and, when
  `GHOSTSHELL_OPENSSL` names an OpenSSL 3.5 executable, ML-KEM-768 and ML-KEM-1024 checked
  against OpenSSL in both directions.
- `src/kex/mod.rs`: the four names, their registration, and `ALL_KEX_ALGORITHMS`.
- `src/negotiation.rs`: the default preference list offers them right after
  `mlkem768x25519-sha256`. The regression test for issue #733 used `sntrup761x25519-sha512`
  as a name russh does not know; it now uses an invented name, and a test checks that the
  `@openssh.com` name is negotiated.

`mlkem768x25519-sha256` keeps upstream's own implementation in `src/kex/hybrid_mlkem.rs`.

## Post-quantum host and user keys

The ML-DSA key types themselves live in the ssh-key fork (`../ssh-key`), where every
signature is made and checked, so the server's exchange signature, host key proofs and user
authentication all use them without further changes here.

- `src/keys/key.rs`: `all_key_types()`, the key type list including the ML-DSA types, which
  cannot be constants because their names are not built into ssh-key.
- `src/client/kex.rs` and `src/lib_inner.rs`: the server's host key must be of the type the
  exchange negotiated (every RSA key serves every RSA signature algorithm), as OpenSSH
  requires; otherwise the exchange fails with the new `Error::HostKeyTypeMismatch`. This keeps
  the reported host key algorithm truthful.

## Reporting what was negotiated

- `src/session.rs`: the encrypted session state keeps the latest negotiated `Names`.
- `src/client/mod.rs`, `src/server/session.rs`: `Session::negotiated_names()`.
- `src/negotiation.rs`: `Names::host_key_is_certificate()`.
- `src/compression.rs`: `Compression::name()`.
- `src/cipher/mod.rs`: `is_aead()`, for reporting that an AEAD cipher's MAC is not used.
- `src/server/session.rs`: `Session::initiate_rekey()`, so a test server can start a rekey.
- `src/client/encrypted.rs`, `src/server/encrypted.rs`, `src/client/mod.rs`,
  `src/server/session.rs`, `src/session.rs`: test fixtures set the new field.

## Housekeeping

- `Cargo.toml`: rewritten as a readable manifest with the same library dependencies, plus
  `sntrup-kem` (pinned, a release candidate), `ml-kem` 0.3.4 or later (side-channel fixes in
  0.3.3 and 0.3.4), `pageant` 0.2.5 or later (GHSA-662x-8wvj-2276) and ssh-key's `mldsa`
  feature. The examples, the benchmark and the tooling only they needed (clap, ratatui,
  criterion and others) are left out, as is `src/cipher/benchmark.rs`.
- `src/keys/mod.rs`: the `load_public_key` doc example is `no_run`: it reads a file that is
  not part of the published crate.
