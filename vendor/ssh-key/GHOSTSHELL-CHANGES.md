# GHOSTSHELL changes to ssh-key 0.7.0-rc.11

This directory is ssh-key 0.7.0-rc.11 as published on crates.io (Apache-2.0 OR MIT, see the
licence files), the version russh 0.65.1 pins, with the changes below. The workspace in
`vendor/Cargo.toml` patches crates.io's ssh-key with it, so every crate in the build gets it.

- `src/mldsa.rs` (new), behind the new `mldsa` feature: ML-DSA keys and signatures, from the
  RustCrypto `ml-dsa` crate (FIPS 204) and `ed25519-dalek`:
  - `ssh-mldsa44-ed25519` (draft-ietf-sshm-composite-sigs-00) and the same construction under
    the name OpenSSH 10.4 and 10.5 give it, `ssh-mldsa44-ed25519@openssh.com`: ML-DSA-44 and
    Ed25519 both sign M' = Prefix || Label || 0 || SHA512(M), with the label as ML-DSA's
    context, and both must verify;
  - `ssh-mldsa-44`, `ssh-mldsa-65`, `ssh-mldsa-87` (draft-sfluhrer-ssh-mldsa-08, and the CNSA
    2.0 SSH profile's host key): pure ML-DSA with an empty context.

  Private keys are stored as seeds, as OpenSSH stores them (the composite key is the ML-DSA
  seed followed by the Ed25519 seed); signing re-derives both public halves and refuses a file
  whose halves do not match. Signing is hedged, with fresh randomness from the operating
  system. Every length is checked, signatures must name the key's own algorithm, and Ed25519
  is verified strictly.
- `src/signature.rs`: the `Signer` and `Verifier` implementations hand these keys to
  `mldsa.rs`.
- `src/private.rs`: `PrivateKey::random` makes them.
- `src/algorithm/name.rs`: names without `@domain` are accepted for exactly
  `ssh-mldsa44-ed25519`, `ssh-mldsa-44`, `ssh-mldsa-65` and `ssh-mldsa-87`, the IETF names
  for these algorithms; their certificate form is `<name>-cert-v01@openssh.com`.
- `src/lib.rs`: the `mldsa` module.
- `Cargo.toml`: the `mldsa` feature (`ml-dsa` 0.1.2, `getrandom` 0.4) and its test target.
- `tests/mldsa.rs` and `tests/examples/openssh-10.5/`: a public key and an SSHSIG signature made by
  OpenSSH 10.5p1. Tests verify the signature against that public key. Signing and key
  round-trip tests use fresh, disposable keys generated in memory.

Seven upstream tests fail on Windows with or without these changes (checked against the
unmodified crate): four `certificate::unix_time` unit tests, `encode_openssh_aes256_ctr`,
`encode_openssh_aes256_gcm` and `round_trip_non_utf8_comment_openssh`.
