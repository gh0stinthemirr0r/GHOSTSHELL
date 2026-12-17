# Interop checks

Three scripts check the vendored SSH stack against independent implementations. Each prints
one PASS or FAIL line per check, a summary, and exits non-zero if anything failed; give a file
name as the last argument to also write the results as JSON.

Everything runs on 127.0.0.1 with key material made fresh in a new folder under the system
temp directory, deleted afterwards. OpenSSH gets an empty config file (`-F`), its own known
hosts files and identity, `IdentityAgent=none` and `BatchMode=yes`, so the user's `~/.ssh` and
agent are never read or written; each script ends by checking that `~/.ssh` is unchanged.
The test server runs no shell and no commands: an exec request is answered with a report of
the negotiated algorithms. For the binding's SFTP check it hands the sftp subsystem to
OpenSSH's own `sftp-server`, started in an empty folder inside the temp folder, and it
forwards direct-tcpip channels only to the 127.0.0.1 ports the script lists.

## Prerequisites

- Git for Windows, for OpenSSH 10.5p1 and OpenSSL 3.5 in `C:/Program Files/Git/usr/bin` (set
  `GHOSTSHELL_OPENSSH_DIR` to use another folder). Windows' own OpenSSH 9.5 has no
  post-quantum methods and is not used.
- The test server and the binding, built (from `vendor/`):

  ```sh
  cargo build --release -p pq-testserver
  node russh-napi/build.mjs
  ```

- The app's dependencies installed (`src/app/node_modules`, for rxjs).

## The scripts

Run them from this folder.

`node openssh-interop.mjs` - OpenSSH 10.5 as the client, the fork as the server. For every key
exchange both support, OpenSSH connects with only that method and a pinned host key type
(`ssh-mldsa44-ed25519@openssh.com` made by OpenSSH's ssh-keygen, and `ssh-ed25519`), checks
the host key against a known_hosts file, signs in with a user key, and runs a command. Both
OpenSSH's `-v` log and the server's report must name the requested algorithms. It also covers
the ECDSA and RSA host keys, an OpenSSH-made ML-DSA user key, a server-initiated rekey with
each post-quantum method (OpenSSH must log two exchanges), ciphers, MACs and compression, an
unknown ML-DSA host key being refused, and SSHSIG signatures made by each side verified by the
other.

`node binding-interop.mjs [package dir]` - the binding as the client, through the same
`SSHClient.connect()` the app calls. For every key exchange it lists (including
`mlkem1024nistp384-sha384`, which OpenSSH 10.5 lacks) and every host key type (including the
IETF-named and pure ML-DSA types the fork makes), it checks the host key callback (algorithm,
base64 and fingerprint against ssh-keygen's), `negotiatedAlgorithms()` against the server's
report, that a rekey emits `negotiatedAlgorithms$` and updates the getter, and that ML-DSA
user keys sign in. It also exercises the other channels the app uses: keyboard-interactive
sign-in, SFTP (write, stat, read, mkdir, rename, list, remove against OpenSSH's sftp-server),
direct-tcpip forwarding to a loopback echo server, and a jump host (a second session, with
`mlkem1024nistp384-sha384`, over a forwarded channel). With `GHOSTSHELL_OLD_RUSSH` set to an unpacked npm `russh` 0.1.38, it also
checks that every export and algorithm name of the old binding is still there and that key
parsing errors read the same. The package dir defaults to `../russh-npm`; pass
`../../src/app/node_modules/russh` to test the copy the app installed. To run it inside
Electron's runtime instead of Node:

```sh
ELECTRON_RUN_AS_NODE=1 ../../src/node_modules/electron/dist/electron.exe binding-interop.mjs ../../src/app/node_modules/russh
```

`node openssl-crosscheck.mjs` - the fork's ML-DSA keys and signatures against OpenSSL 3.5's
FIPS 204 implementation: OpenSSL derives each public key from the stored seed, verifies the
fork's signatures (pure ML-DSA, and both halves of the composite), and signs messages the fork
must verify, and must refuse once the message changes or the Ed25519 half is broken.

The ML-KEM halves are checked against OpenSSL by a Rust test (from `vendor/`):

```sh
GHOSTSHELL_OPENSSL="C:/Program Files/Git/usr/bin/openssl.exe" cargo test -p russh --no-default-features --features ring,rsa,flate2 --lib hybrid_pq
```

## Notes

`node independent-server.mjs /path/to/sshd [binding-package-directory]` runs the client against a separate Win32-OpenSSH distribution on loopback. It generates a disposable pinned Ed25519 host key and checks ML-KEM-768/X25519, sntrup761/X25519 and classical X25519. The server disables password, keyboard-interactive and public-key authentication. This test measures transport negotiation. The November 13 Windows candidate passed all three with the JS and native components extracted from its packaged ASAR. [Microsoft Win32-OpenSSH release downloads](https://github.com/PowerShell/Win32-OpenSSH/releases)

`node host-certificates.mjs` exercises native host-certificate validation with fresh OpenSSH-generated certificates. The hidden desktop two-hop tests additionally exercise credential lookup and release on host identity failure. Separate loopback HA operator fixtures are in `operator-pilot.mjs`. They emulate device CLI output over SSH and record per-device writes during an interrupted or failed change. Physical router firmware and other native client builds need their own matrix entries.

- Debug builds of the test server and binding are too slow for diffie-hellman-group18-sha512
  (8192-bit) within the 30-second connection timeout; use release builds.
- `common.mjs` holds the shared helpers: temp folders, key generation, starting the server.
