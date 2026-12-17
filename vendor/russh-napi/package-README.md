# russh (GHOSTSHELL build)

N-API bindings for the client side of the [russh](https://github.com/warp-tech/russh) SSH library,
forked from [Eugeny/russh-napi](https://github.com/Eugeny/russh-napi) (the npm `russh` 0.1.38
that Tabby uses) and built from `vendor/` in the GHOSTSHELL source tree.

It keeps the upstream API and adds:

- russh 0.65.1, which fixes the October 2026 russh advisories;
- the post-quantum key exchanges `sntrup761x25519-sha512` (and `@openssh.com`),
  `mlkem768nistp256-sha256` and `mlkem1024nistp384-sha384`, next to `mlkem768x25519-sha256`;
- ML-DSA host and user keys: `ssh-mldsa44-ed25519@openssh.com` (OpenSSH 10.4 to 10.5),
  `ssh-mldsa44-ed25519` (OpenSSH 10.6, draft-ietf-sshm-composite-sigs) and
  `ssh-mldsa-44`, `ssh-mldsa-65`, `ssh-mldsa-87` (draft-sfluhrer-ssh-mldsa);
- `negotiatedAlgorithms()` and `negotiatedAlgorithms$` on `SSHClient` and
  `AuthenticatedSSHClient`, reporting what each key exchange negotiated.

Only the `win32-x64-msvc` binary is included. See `vendor/README.md` in GHOSTSHELL for how it is
built and tested.
