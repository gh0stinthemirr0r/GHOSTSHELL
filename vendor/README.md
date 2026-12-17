# GHOSTSHELL's SSH stack

The app's SSH sessions run on russh through a native Node binding. This folder holds the
sources of that binding and of the two libraries it is built on, the code to generate the local npm package,
and the checks that tie them to OpenSSH.

| Folder | What it is |
| --- | --- |
| `russh-napi/` | The binding (fork of Eugeny/russh-napi, the npm `russh` 0.1.38 source): Rust crate, TypeScript wrapper, `build.mjs` |
| `russh/` | russh 0.65.1 (crates.io) with post-quantum key exchange and negotiation reporting |
| `ssh-key/` | ssh-key 0.7.0-rc.11 (crates.io, the version russh pins) with ML-DSA host and user keys |
| `russh-npm/` | Generated locally and ignored by Git. The npm package `russh` 0.2.0-ghostshell.1 (win32-x64), made by `russh-napi/build.mjs` |
| `pq-testserver/` | A loopback-only SSH server on the fork, for the interop checks |
| `interop/` | The interop checks and their README |
| `Cargo.toml`, `Cargo.lock` | The Rust workspace; it patches crates.io's ssh-key with `ssh-key/` |

Each fork's `GHOSTSHELL-CHANGES.md` lists exactly what differs from upstream.

## First checkout

From `src/`, run `yarn install --frozen-lockfile --ignore-scripts` to make the TypeScript compiler available. Follow the [desktop bootstrap](../src/HACKING.md#first-build) to generate the native package and install the app.

### Optional upstream SSH key tests

The desktop build, Node tests and ML-DSA integration tests do not require private-key files. The full upstream ssh-key parser suite uses public test keys. Run `node restore-test-fixtures.mjs` from this directory before running that suite. It checks the published ssh-key 0.7.0-rc.11 archive against a pinned SHA-256 before unpacking its examples into an ignored directory. It requires Node 24 and tar. To use an existing Cargo download offline, pass its .crate file path as the first argument.

These inputs are publicly known. Never use them to authenticate, sign software or protect data. The OpenSSH 10.5 public verification vector is tracked separately. Signing tests generate fresh keys in memory.

## Using it in the app

`src/app/package.json` depends on `"russh": "file:../../vendor/russh-npm"`, so every install
copies this package; npm's `russh` binary is no longer used, and if `russh-npm` is missing the
install fails rather than falling back. The app imports it as before (`import * as russh from
'russh'`), and the interface it already uses is unchanged.

After rebuilding, install the new copy with `yarn install --force` in `src/app` (what
`scripts/install-deps.mjs` runs; yarn 1 copies a `file:` package again only when forced or when
its version changes), then run `scripts/build-native.mjs` as usual: an install also reruns the
native builds of other packages (fontmanager-redux and glasstron), with Node's headers.

## Building

From this folder, with the stable Rust toolchain (1.98 here) and MSVC:

```sh
node russh-napi/build.mjs           # release build of the package in russh-npm/
cargo build --release -p pq-testserver
cargo test -p russh --no-default-features --features ring,rsa,flate2
cargo test -p ssh-key --features mldsa,encryption,ed25519,p256,p384,p521,rsa,ppk,sha1 --test mldsa
```

Only `x86_64-pc-windows-msvc` is built. The package's loader still names every platform, so a
platform without a binary fails to load instead of using something else.

## What it supports, and how each part was checked

"OpenSSH" means Git for Windows' OpenSSH 10.5p1 connecting to `pq-testserver` on 127.0.0.1
until a command ran, with OpenSSH's own log and the server both naming the method; "binding"
means the built package doing the same through `SSHClient.connect()`, checking
`negotiatedAlgorithms()`. Any byte that differed in a key exchange would change the exchange
hash or the session keys and fail the connection, so a completed OpenSSH session shows the
encodings match OpenSSH's byte for byte.

Post-quantum key exchange (all hybrids):

| Method | Checked by |
| --- | --- |
| `mlkem768x25519-sha256` (RFC 10042; upstream russh code, ml-kem 0.3.4) | OpenSSH, including a rekey; binding, including a rekey |
| `sntrup761x25519-sha512` (RFC 9941) | OpenSSH, including a rekey; binding; RFC 9941's shared-secret vector; the sntrup761 vectors of draft-josefsson-ntruprime-streamlined-00 |
| `sntrup761x25519-sha512@openssh.com` (the name OpenSSH 8.5 to 9.8 use) | OpenSSH, including a rekey; binding |
| `mlkem768nistp256-sha256` (RFC 10042) | OpenSSH, including a rekey; binding; ML-KEM-768 against OpenSSL 3.5 |
| `mlkem1024nistp384-sha384` (RFC 10042) | binding only (OpenSSH 10.5 lacks it), including a rekey; ML-KEM-1024 against OpenSSL 3.5 both ways. Its code is the same as `mlkem768nistp256-sha256`'s, and its P-384 the same as `ecdh-sha2-nistp384`'s, both checked with OpenSSH |

Every classical method russh had is still offered: `curve25519-sha256` (and `@libssh.org`),
`ecdh-sha2-nistp256/384/521`, `diffie-hellman-group1/14-sha1`, `group14-sha256`,
`group16/18-sha512`, `group-exchange-sha1/sha256` (all checked with OpenSSH and the binding)
and `group15/17-sha512` (binding only; OpenSSH 10.5 has neither).

Host keys and user keys (ML-DSA):

| Type | Checked by |
| --- | --- |
| `ssh-mldsa44-ed25519@openssh.com` (OpenSSH 10.4 and 10.5) | OpenSSH verifying the server's exchange signatures with a host key made by its ssh-keygen and pinned in known_hosts; binding verifying them, with the algorithm, key and fingerprint matching ssh-keygen's; an OpenSSH-made user key signing in through OpenSSH, and through the binding; SSHSIG signatures made by ssh-keygen verified by the fork, and the fork's verified by `ssh-keygen -Y verify`; OpenSSL 3.5 deriving the keys from the seeds and verifying both halves |
| `ssh-mldsa44-ed25519` (draft-ietf-sshm-composite-sigs-00, OpenSSH 10.6) | binding (host and user key); OpenSSL 3.5. OpenSSH 10.6 was not available; the construction is the one OpenSSH 10.5 produces, which its fixtures in `ssh-key/tests/examples/openssh-10.5` pin |
| `ssh-mldsa-44`, `ssh-mldsa-65`, `ssh-mldsa-87` (draft-sfluhrer-ssh-mldsa-08; `-87` is the CNSA 2.0 profile's host key) | binding (host keys; `-87` also as a user key); OpenSSL 3.5. No other SSH implementation was available |

The binding's other paths were exercised through the same package: password, public key and
keyboard-interactive sign-in, SFTP against OpenSSH's sftp-server, direct-tcpip forwarding, a
jump host, and the same checks inside Electron 43.7.0's runtime (`ELECTRON_RUN_AS_NODE`). Not
exercised here: SOCKS, HTTP and command (ProxyCommand) transports, remote and X11 forwarding,
and agent sign-in, whose binding code is unchanged.

Not done, and why:

- Pure `mlkem1024-sha384` (draft-becker-cnsa2-ssh-profile-07, appendix A.1): the draft does not
  define the wire format unambiguously. A.1.2 puts `string K_PQ` in the exchange hash, while
  A.1.3 says "K_PQ is encoded as mpint"; the two give different hashes, so implementations
  following either reading cannot talk to each other. The draft also defines only
  SSH_MSG_KEX_KEM_INIT's number, not SSH_MSG_KEX_KEM_REPLY's (draft-harrison-sshm-mlkem-02,
  which it is based on, has the same two readings of K_PQ).
- `ssh-mldsa87-p384` (draft-ietf-sshm-composite-sigs-00): the draft gives the ML-DSA-87
  signature as 4896 bytes where FIPS 204's is 4627, and does not say which hash ECDSA uses
  over M'. With no implementation to test against, it could not be built with confidence.
- Certificates for ML-DSA keys, and ML-DSA keys held in an SSH agent, were not tested.
- The binding signing in to a real OpenSSH sshd with an ML-DSA user key was not tested (no
  sshd here); the same signing code is what OpenSSH verified as SSHSIG and as host key
  signatures.

## The JavaScript interface added

`SSHClient` and `AuthenticatedSSHClient` gain `negotiatedAlgorithms(): NegotiatedAlgorithms |
null` (null before the first exchange) and `negotiatedAlgorithms$`, which emits after every
completed exchange. `NegotiatedAlgorithms` is `{ kex, hostKey, cipherClientToServer,
cipherServerToClient, macClientToServer, macServerToClient, compressionClientToServer,
compressionServerToClient }`, all strings; the MACs are `<implicit>` for AEAD ciphers. The
first exchange completes before `connect()` resolves, so read the getter for it. Details are in
`russh-napi/GHOSTSHELL-CHANGES.md`.

`getSupportedKexAlgorithms()` and `getSupportedKeyTypes()` list every new name, and still list
every name the old binding did. A server whose host key is not of the negotiated type is now
refused with `HostKeyTypeMismatch { negotiated, presented }`. The error strings the app matches
read as before: `Keys(KeyIsEncrypted)` and `Keys(SshKey(Crypto))` were compared with the old
binding's, `NoCommonAlgo { kind, ours, theirs }` was checked, and the PuTTY key errors come from
the same ssh-key version (0.7.0-rc.11) the old binding used, whose PPK code the fork leaves alone.

## Sources

- russh-napi: `git clone https://github.com/Eugeny/russh-napi`, commit
  `4b226eaa3f12ca4f5435ee73a295f1c58e0a9ad1`.
- russh 0.65.1 and ssh-key 0.7.0-rc.11 from the local cargo cache (crates.io); new crates
  from crates.io: `sntrup-kem` 0.1.0-rc.0 (RustCrypto KEMs), `ml-dsa` 0.1.2 (RustCrypto
  signatures), and the napi crates at the versions the upstream lock file names.
- The algorithm definitions follow RFC 9941, RFC 10042, draft-ietf-sshm-composite-sigs-00,
  draft-sfluhrer-ssh-mldsa-08, draft-becker-cnsa2-ssh-profile-07 and
  draft-josefsson-ntruprime-streamlined-00 (its section 7 vectors are in
  `russh/src/kex/testdata/`).

`sntrup-kem` and `ssh-key` are release candidates, and none of `sntrup-kem`, `ml-kem` and
`ml-dsa` has had an independent audit (each says so in its README).

## Native targets and troubleshooting

The native builder selects the current MSVC Windows, macOS or glibc Linux host for x64 and arm64. Build with the matching host toolchain and exercise the resulting binary on that target before shipping it. The verified desktop candidate in this workspace is Windows x64. Engineers on other platforms can run the standalone Node diagnostic without a native SSH dependency. [Troubleshooting guide](../docs/ghostshell/TROUBLESHOOTING.md)
