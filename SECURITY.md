# Security policy

## Report a vulnerability privately

If a defect could expose credentials or incident evidence, bypass a trust decision, or execute commands without consent, keep the details private.

1. Open **Security → Report a vulnerability** on this project's GitHub repository. GitHub documents the [private reporting process](https://docs.github.com/en/code-security/how-tos/report-and-fix-vulnerabilities/report-privately).
2. If that option is unavailable, open a public issue asking only for a private security contact. A title such as “Request for a private reporting channel” is enough. Wait for a private channel before sharing technical details.
3. Include the affected version or commit, OS and architecture, installation method, relevant settings and the smallest reproducible example you can create with disposable data. Explain the expected behavior, what happened and who could be affected.

For a connection issue, identify the affected hop, whether the session was new or reused, and the trust prompt or policy in effect. For a vault or history issue, describe the lock state, the operation in progress and which data remained visible or accessible. For a distribution issue, include the filename, release URL and observed SHA-256 digest.

Never send passwords, private keys, recovery kits, session tokens, production vaults or raw incident files. Recreate examples using synthetic inputs. A redacted screenshot can still reveal hostnames, account names, terminal scrollback and ticket numbers. Review every attachment, even in a private report.

If credentials have already been exposed, revoke or rotate them at the issuing system and follow your incident response process. Locking a local vault cannot invalidate a remote credential.

## Release status

The current Windows x64 preview is unsigned and updates are manual. Windows may display **Unknown publisher**. Check your organization's installation policy before running a preview build. Use the exact version and filename from the download page or this repository's Releases tab.

Compare the downloaded file with the matching entry in the release's SHA-256 list. For example, in PowerShell, replace the path with the exact installer or ZIP you downloaded.

```powershell
Get-FileHash -Algorithm SHA256 -LiteralPath '.\your-downloaded-file.exe'
```

Stop if the values differ. Matching hashes detect changed bytes. A checksum and a binary obtained from the same source cannot independently establish who published them. A software bill of materials lists components, and preview provenance describes the build. Neither file substitutes for a trusted publisher signature.

## Safe use

- **Vault and history** — Set a strong, unique master passphrase. Review whole-configuration encryption separately in **Settings → Security**. Keep a recovery backup in a separate protected location and test recovery with disposable data. Save important case notes before locking. The operating system, native shells and remote devices may independently record commands.
- **SSH** — Verify new or changed host key fingerprints through a trusted, independent channel. Check each jump host and the destination. **Quantum-safe preferred** allows classical fallback. **Quantum-safe only** requires a supported hybrid key exchange. Check host and user authentication separately. Limit legacy exceptions to the approved device and remove them when no longer needed.
- **Sessions** — Confirm the target before broadcasting or applying changes. Review terminal output before enabling an observer, recording a session or sharing a handoff. Telnet and raw sockets do not provide transport encryption. Use SSH for sensitive sessions.
- **Plugins and scripts** — Treat third-party plugins, scripts, macros and external tools as code that may access workstation or session data. Check their source, scope and requested permissions.
- **Testing** — Use loopback services, synthetic captures and devices you are authorized to test. Keep live customer traffic and production credentials out of development builds.
