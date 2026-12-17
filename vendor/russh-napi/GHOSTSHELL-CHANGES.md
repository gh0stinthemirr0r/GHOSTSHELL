# GHOSTSHELL changes to russh-napi

## December 16, 2026

Incoming forwarded TCP, X11 and SSH agent channels now require an affirmative
application callback before the native binding accepts a channel. An absent or
failed callback denies the request. The client exposes metadata for successfully
authenticated public keys and agent identities. Certificate inspection returns
signature algorithm, principals and expiry. RSA authentication defaults to SHA-2
when a peer omits the signature extension.

## Original changes

This directory is [Eugeny/russh-napi](https://github.com/Eugeny/russh-napi) at commit
`4b226eaa3f12ca4f5435ee73a295f1c58e0a9ad1` (12 Sep 2026), the source of npm `russh` 0.1.38
that Tabby and GHOSTSHELL 0.1.x ship (Apache-2.0, `LICENSE-2.0.txt`). Compiling its
`lib/*.ts` with TypeScript 4.9 reproduces the shipped `lib/*.js` up to two harmless
differences in emit order. The changes:

- `Cargo.toml`: builds on the vendored russh 0.65.1 fork (`../russh`) instead of crates.io's
  0.63.3, and on pageant 0.2.5. The `rust-toolchain.toml` pin (1.91.1) is dropped; the
  workspace's stable toolchain builds it. The lock file lives in the workspace
  (`../Cargo.lock`); napi stays at the same `3.0.0-alpha.24` the shipped binary uses.
- `src/lib.rs`:
  - `NegotiatedAlgorithms` and the `kex_done` handler: after every key exchange (the first,
    which russh runs only after the host key was accepted, and each rekey) the client stores
    what was negotiated and calls a new `kexDoneCallback`, the last argument of `connect`;
  - `SshClient.negotiatedAlgorithms()` returns the latest, or null before the first;
  - `supportedKeyTypes()` lists the ML-DSA types too.
- `lib/events.ts`, `lib/index.ts`: `negotiatedAlgorithms()` and `negotiatedAlgorithms$` on
  `SSHClient` and `AuthenticatedSSHClient`, and the `NegotiatedAlgorithms` type.
- `lib/sftp.ts`: `closed$` gets the type annotation TypeScript needs when rxjs is resolved
  from the app instead of a local node_modules; the declared type is the same.
- `lib/native.d.ts`: kept by hand (upstream generates it with the napi CLI at publish time),
  with the new declarations.
- `build.mjs`: replaced. It builds the win32-x64-msvc binary and compiles `lib/*.ts` with the
  app's own TypeScript and rxjs into the installable package in `../russh-npm`.
- `package.json`: version `0.2.0-ghostshell.1`; no runtime dependencies (upstream listed the
  napi CLI as one); `package-README.md` is the package's README.
- Left out: the CI workflow, `.cargo/config.toml` (a musl linker setting), `.bumpversion.cfg`,
  `yarn.lock` and `.npmignore`.

## The JavaScript interface added

```ts
interface NegotiatedAlgorithms {
    kex: string                        // e.g. 'sntrup761x25519-sha512'
    hostKey: string                    // e.g. 'ssh-mldsa44-ed25519@openssh.com', 'rsa-sha2-512'
    cipherClientToServer: string
    cipherServerToClient: string       // russh uses one cipher both ways
    macClientToServer: string          // '<implicit>' for AEAD ciphers, as OpenSSH prints it
    macServerToClient: string
    compressionClientToServer: string  // 'none', 'zlib' or 'zlib@openssh.com'
    compressionServerToClient: string
}

class SSHClient {                      // and the same two members on AuthenticatedSSHClient
    negotiatedAlgorithms(): NegotiatedAlgorithms | null   // null before the first exchange
    readonly negotiatedAlgorithms$: Observable<NegotiatedAlgorithms>
}
```

The first exchange completes before `SSHClient.connect()` resolves, so its algorithms are
read with `negotiatedAlgorithms()`; `negotiatedAlgorithms$` then emits after every rekey.
Both clients of one connection share the same state.
