<p align="center">
  <img src="docs/ghostshell/assets/ghostshell-icon-256.png" width="96" alt="">
</p>

# GHOSTSHELL

**A Windows terminal and SSH session manager for network and security engineers.** Compare a service from two networks, inspect the trust decisions on every SSH hop and save the observations under one incident ticket.

[Download v0.4.0-preview.2 for Windows x64](https://github.com/gh0stinthemirr0r/GHOSTSHELL/releases/tag/v0.4.0-preview.2) · [Troubleshooting guide](docs/ghostshell/TROUBLESHOOTING.md) · [Security](SECURITY.md) · [Changelog](CHANGELOG.md) · [Website](https://ghostshell.app/)

![GHOSTSHELL desktop with the network monitor and terminal sessions open](docs/images/network-monitor.webp)

## Install the Windows preview

| Download | When to use it |
| --- | --- |
| [Setup for Windows x64](https://github.com/gh0stinthemirr0r/GHOSTSHELL/releases/download/v0.4.0-preview.2/ghostshell-0.4.0-preview.2-setup-x64.exe) | Install GHOSTSHELL on a workstation. |
| [Portable ZIP for Windows x64](https://github.com/gh0stinthemirr0r/GHOSTSHELL/releases/download/v0.4.0-preview.2/ghostshell-0.4.0-preview.2-portable-x64.zip) | Extract the entire archive into a writable folder and launch `GhostShell.exe`. Keep the adjacent files together. |
| [SHA-256 checksums](https://github.com/gh0stinthemirr0r/GHOSTSHELL/releases/download/v0.4.0-preview.2/ghostshell-0.4.0-preview.2-SHA256SUMS.txt) | Verify the exact file you downloaded. |
| [CycloneDX SBOM](https://github.com/gh0stinthemirr0r/GHOSTSHELL/releases/download/v0.4.0-preview.2/ghostshell-0.4.0-preview.2-sbom.cdx.json) and [build provenance](https://github.com/gh0stinthemirr0r/GHOSTSHELL/releases/download/v0.4.0-preview.2/ghostshell-0.4.0-preview.2-candidate-provenance.json) | Review software components, source revision and build information. |

> [!IMPORTANT]
> This is an **unsigned prerelease**. Windows may show **Unknown publisher**. Follow your organization's installation policy. A matching checksum detects different bytes, but a checksum on the same release cannot authenticate the publisher. Updates are manual. This build omits optional Windows child-process detection. Back up your settings and vault recovery material before upgrading.

Download the checksum list into the same folder as your chosen package. Open PowerShell in that folder and run the following check. For the ZIP, change the first line to `$file = 'ghostshell-0.4.0-preview.2-portable-x64.zip'`.

```powershell
$file = 'ghostshell-0.4.0-preview.2-setup-x64.exe'
$list = Get-Content -LiteralPath 'ghostshell-0.4.0-preview.2-SHA256SUMS.txt'
$entry = @($list | Where-Object { ($_ -split '\s+', 2)[1] -eq $file })
if ($entry.Count -ne 1) { throw 'Missing or ambiguous checksum entry' }
$expected = ($entry[0] -split '\s+', 2)[0]
$actual = (Get-FileHash -Algorithm SHA256 -LiteralPath $file).Hash
if ($actual -ne $expected) { throw 'Checksum mismatch. Do not run this file.' }
"Verified SHA-256 for $file"
```

## First investigation

Suppose an internal HTTPS service works from a jump host but fails on a workstation. Use a service and systems you have permission to test.

1. Open **Network operations → Path**. Enter the service hostname and port, enable TLS for a direct HTTPS connection and run the workstation check.
2. Select an existing SSH session to a Linux bastion. Repeat the check there. Choose a VRF if the service belongs to a separate routing table.
3. Compare DNS answers first. If the addresses differ, investigate split DNS before drawing conclusions about firewall policy. For matching addresses, compare the TCP connection result, then the TLS handshake and certificate details.
4. Open **Analysis** to compare normalized routing, NAT or firewall exports with the observations. Missing information stays unresolved. A timeout alone cannot identify which device dropped the traffic.
5. In **Evidence**, save a checkpoint under your ticket and review the redacted handoff. Save drafts before locking the workspace. Locking clears unsaved investigation state.

![Network analysis workspace with example data](docs/images/analysis.png)

### Compare results without installing the desktop on both systems

Copy `resources/extras/ghostshell-diagnose.cjs` from the extracted Windows package to a system with Node.js 20 or newer. Replace the example hostname with the endpoint you are investigating. Run the first command at each location with a different output filename, then compare the two files on one machine.

```sh
node ghostshell-diagnose.cjs edge.example.net 443 --tls --json > site-a.json
node ghostshell-diagnose.cjs --compare site-a.json site-b.json
```

The comparison runs offline. Review the files for infrastructure details before sharing. The [field guide](docs/ghostshell/TROUBLESHOOTING.md) covers probe outcomes, local inventory and evidence handling.

## Work in the terminal

| Task | Where to start |
| --- | --- |
| Organize a fleet | Open the session manager with **Ctrl+Shift+O**. Group profiles by site, save filters and distinguish production from staging. |
| Connect to equipment | Use SSH and jump hosts, transfer files over SFTP or open a serial console. Telnet and raw sockets carry plaintext. |
| Check the active target | Inspect the session strip for route, negotiated key exchange, recording and input scope. Use **Ctrl+Shift+F8** to restrict typing to one pane in the current window. |
| Reuse a command | Open the composer with **Ctrl+Shift+M** or history with **Ctrl+Shift+R**. Selecting an entry fills a draft. Check the target and arguments before sending. |
| Work with local shells | Use GhostLine and supported shell integrations. In PowerShell, inspect integration with `Get-GhostLineSession` and restore PSReadLine bindings with `Restore-GhostLineKeys` when these helpers are loaded. |
| Investigate an incident | Use **Field** for protocol guides, **Analysis** for configuration and policy comparisons and **Evidence** for capture header metadata, checkpoints and handoffs. |
| Personalize a workspace | Combine NEON GRID palettes, terminal fonts, prompt styling, syntax highlighting, split panes and GhostFX effects. |

## Trust, secrets and SSH compatibility

- **Host verification** — Validate new or changed host fingerprints through an independent channel. Check jump hosts individually. A route change can require fresh verification and credentials.
- **Hybrid key exchange** — **Quantum-safe preferred** allows a classical fallback. **Quantum-safe only** requires a supported hybrid key exchange and can fail against older equipment. Inspect the algorithm actually negotiated on each hop. Host authentication and user authentication have separate algorithm choices.
- **Legacy devices** — Scope any compatibility exception to an approved device. Record why it is needed, review it periodically and remove it after upgrading the device.
- **GhostVault** — Set a unique master passphrase to use the Argon2id and AES-256-GCM vault. Whole-configuration encryption is a separate option under **Settings → Security**. Protect your recovery kit separately. A vault process per window holds long-lived keys. Selected secrets still reach the workbench when you use them.
- **History and exports** — Native shells, devices and recording tools can keep their own histories. Treat scripts, plugins, terminal transcripts, captures and case exports as sensitive.

Read the [security policy](SECURITY.md), [GhostVault design and limitations](docs/ghostshell/security/GHOSTVAULT.md), [managed access guide](docs/ghostshell/security/MANAGED-ACCESS.md) and [plugin trust model](docs/ghostshell/security/DESKTOP-PLUGINS.md). Use [private vulnerability reporting](https://github.com/gh0stinthemirr0r/GHOSTSHELL/security/advisories/new) for security issues.

## Build from source

This release targets **Windows x64**. Use Git, Node.js 24, Yarn Classic 1.x, Python 3, stable Rust with the MSVC toolchain, Visual Studio 2022 Build Tools with Desktop development with C++ and a Windows SDK. Start in Developer PowerShell for VS 2022. Stop if a step fails.

```powershell
git clone https://github.com/gh0stinthemirr0r/GHOSTSHELL.git
Set-Location GHOSTSHELL/src
yarn install --frozen-lockfile --ignore-scripts
node ../vendor/russh-napi/build.mjs
yarn install --frozen-lockfile --force
npm run build
npm run test:unit
yarn start
```

The first install provides the TypeScript dependencies used by the native SSH build. That build generates `vendor/russh-npm` from the vendored Rust sources. The second install loads the generated package and rebuilds native modules for Electron. Use a separate test profile for development.

| Directory | Contents |
| --- | --- |
| [src/app](src/app) | Electron main process, renderer and desktop tests |
| [src](src) | Terminal, SSH, settings, shell integrations, plugins and packaging scripts |
| [vendor](vendor) | Rust SSH binding, patched libraries, loopback test server and interoperability checks |
| [docs/ghostshell](docs/ghostshell) | User guides bundled with the desktop |

See the [developer guide](src/HACKING.md) for incremental builds and tests and [Contributing](CONTRIBUTING.md#optional-windows-packaging-check) for Windows packaging. The source tree includes other platform code. This preview ships only Windows x64 binaries. The optional web demo guest images are excluded.

## Feedback and licensing

Send [feature requests](https://ghostshell.app/board/) through the feedback portal. For reproducible bugs, [open an issue](https://github.com/gh0stinthemirr0r/GHOSTSHELL/issues/new/choose) using synthetic data. Read the [contribution guidelines](CONTRIBUTING.md) and [code of conduct](CODE_OF_CONDUCT.md) before posting.

GHOSTSHELL is a fork of [Tabby](https://github.com/Eugeny/tabby). Its desktop code is distributed under the [MIT license](LICENSE). The [third-party notices](NOTICE.md) identify upstream projects and additional licenses. The vendored libraries retain their respective licenses.
