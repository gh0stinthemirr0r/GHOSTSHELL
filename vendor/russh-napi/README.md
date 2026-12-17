# N-API bindings for russh

This library contains neatly wrapped and typed native bindings for the client side of the [russh](https://github.com/warp-tech/russh) SSH protocol library.

Curently I'm only maintaining it as a dependency of [Tabby](https://github.com/eugeny/tabby) and not for general public use. However it is mostly stable, self-documented through type definitions and ready to use.

## GHOSTSHELL fork

This copy builds on the vendored russh fork and adds post-quantum key exchange, ML-DSA keys
and `negotiatedAlgorithms()`; `GHOSTSHELL-CHANGES.md` lists the changes and the interface.
Build the installable package with `node build.mjs` (release) or `node build.mjs --debug`; it
is written to `../russh-npm`, which the app depends on. `../README.md` covers the rest.
