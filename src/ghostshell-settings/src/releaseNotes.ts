/**
 * GHOSTSHELL release notes, bundled with the app (F-904).
 * The upstream Tabby build fetched Tabby's GitHub releases; the fork ships its own notes.
 */
export interface BundledRelease {
    name: string
    version: string
    date: string
    markdown: string
}

export const RELEASE_NOTES: BundledRelease[] = [
    {
        name: 'GHOSTSHELL 0.4.0-preview.2 — GitHub preview',
        version: 'v0.4.0-preview.2',
        date: '2026-12-17',
        markdown: `### Windows x64
- Get the installer or portable ZIP from the public GitHub release. Compare its SHA-256 digest with the checksum file for this version.
- Open Help for the troubleshooting and security guides shipped with the app.
- The network investigation tools from preview.1 remain available. This build is unsigned and updates are manual. Back up settings and vault recovery material before upgrading.`,
    },
    {
        name: 'GHOSTSHELL 0.4.0-preview.1 — Network investigations',
        version: 'v0.4.0-preview.1',
        date: '2026-12-16',
        markdown: `Aaron Stovall · Windows x64

### Keep one incident together
- Open Network operations → Evidence. Start encrypted checkpoints by ticket. Reopen for review without reconnecting. Save notes before locking. Lock now clears incident drafts, snapshots and path results.
- Compare a single service by peer, address family and attempt. A past TLS result stays with its own attempt.
- Use Analysis to correlate normalized JSON or CSV exports for firewall rules, NAT, VPN leases, interface counters and routing. See observed neighbor links and compare configurations offline.
- Open protocol guides in Field. Review PCAP and PCAPNG header metadata in Evidence. Review the redacted handoff before saving a ticket summary or signed NDJSON.

### Work safely across panes
- Ctrl+Shift+F8 selects a single writable pane in the current window. Use Exit mode to end the restriction.
- Review access, active forwarding and recording before handing off a session.
- Change can require a versioned checklist before and after each device. Record an owner, measurements, evidence and signoff. Failed, unknown or expired checks stop the run.
- Open the command composer with Ctrl+Shift+M. Use History or Ctrl+Shift+R to filter by ticket and mark favorites. Selection only fills a draft. History for inventory profiles with a platform now uses a separate scope. Older entries in the previous scope do not appear.
- Devices can pin terminal selections. In Analysis, compare a flow with capture header intervals and mark intended configuration changes. Field includes macOS samples alongside Windows, Linux and network devices.

This Windows x64 preview is unsigned. Verify the file digest and keep a verified backup of your configuration and unlock method.`,
    },
    {
        name: 'GHOSTSHELL 0.3.0-preview.3 — Vault isolation and native shell controls',
        version: 'v0.3.0-preview.3',
        date: '2026-12-16',
        markdown: `Aaron Stovall · Windows x64

### A separate GhostVault process for each window
- Vault master keys, private identities and keyrings stay in the vault process. Selected secrets, per-file keys and passphrases still pass through the workbench.
- Screen lock and suspend always close vault sessions, even if automatic locking was previously disabled. Unlock again to resume.
- Sensitive changes and exports require confirmation for the specific operation. Save a recovery kit before its slot is activated.

### Desktop plugins
- Bundled plugins are checked against a build manifest. The live package browser has been retired. An administrator can prepare a separate, local-only setup for reviewed modules. Those modules still have desktop privileges.

### Native shell controls
- Choose native history bindings in GhostLine. Use native recall in supported shells without replacing Ctrl+R. Request session-only history in supported local shells. GhostLine draft retention is separate.
- Use Get-GhostLineSession in PowerShell to inspect the integration and Restore-GhostLineKeys to return control to PSReadLine.

This Windows preview is unsigned. Check the SHA-256 digest on the download page.`,
    },
    {
        name: 'GHOSTSHELL 0.3.0-preview.2 — Route trust and scoped recall',
        version: 'v0.3.0-preview.2',
        date: '2026-12-16',
        markdown: `Aaron Stovall · Windows x64

### Connections and vault
- The session strip shows target, route key exchange, recording, draft fan-out and privacy. Prompt mode is an inference.
- SSH pins and credentials follow the full jump route. Reverify saved hosts against an independent fingerprint and re-enter credentials when asked. Review key usage and certificate expiry before retiring an identity.
- History and logs use revocable vault operations. Competing configuration edits are checked across processes. Node HTTPS now requires at least TLS 1.2.

### Engineering workflow
- Pin a saved single-target draft with Ctrl+P and cycle pins with Ctrl+Shift+P. Review history deletion by target, time and matching text.
- Reorder PowerShell segments in Prompt studio. Optionally display environment labels for Kubernetes and Python.
- Compare imported observations and path evidence, review fleet coverage, and check maintenance and rollback details before a change.

This is an unsigned Windows preview. Compare SHA-256 before installing. Updates remain manual.
`,
    },
    {
        name: 'GHOSTSHELL 0.3.0-preview.1 — Private history and mixed-fleet SSH',
        version: 'v0.3.0-preview.1',
        date: '2026-12-16',
        markdown: `Aaron Stovall · Windows x64

### Session safety
- Review the identity of each SSH hop, its negotiated key exchange and any compatibility exceptions. Use the built-in SFTP panel to keep transfers on the authenticated session.
- Review the selected items and recipient before sharing secrets. Lock the vault to end protected history access.

### Engineering workflow
- Use scoped recall and customizable prompts in GhostLine. Review device commands before sending.
- Compare diagnostic observations in Network operations.

This unsigned preview uses manual updates. Verify the SHA-256 of your installer or portable ZIP before use.
`,
    },
    {
        name: 'GHOSTSHELL 0.2.1-preview.3 — Network troubleshooting and session safety',
        version: 'v0.2.1-preview.3',
        date: '2026-11-13',
        markdown: `
The Windows x64 preview includes the following changes since 0.2.0.

### Network troubleshooting
- In **Network operations → Path**, compare DNS, route, TCP and TLS observations from your workstation and a Linux SSH bastion. The portable diagnostic can also collect reports on separate workstations and compare their JSON files offline.
- Import a local device inventory, inspect supported IOS XE and Junos observations beside the original output, and attach device-side counters or firewall evidence to a case. Keep the tenant and VRF with the target when addresses overlap.

### Session safety and credentials
- Review the exact sessions before enabling live broadcast. A session replacement, a changed target or loss of a managed change grant stops forwarding to all secondary panes, including a paste awaiting confirmation. The primary terminal remains available.
- To send a saved SSH password, use the authenticated session's tab menu and confirm the destination. A remote password prompt cannot initiate a credential lookup.
- SSH connection details distinguish the key exchange, host signature and host trust at each hop. Recovery can preserve the pane layout and keep scrollback encrypted. Review verified vault bundles before selecting credentials to import.

### Windows packages
- The installer and portable ZIP are unsigned and include the Visual C++ runtime. Updates are manual. Windows may show **Unknown publisher**. Compare the downloaded package’s SHA-256 with its entry in the release checksum list.
- This build aligns the version shown in Settings, the built-in plugin manifests, bundled help and release notes with the download version.
`.trim(),
    },
    {
        name: 'GHOSTSHELL 0.2.0 — Post-quantum first',
        version: 'v0.2.0',
        date: '2026-11-12',
        markdown: `
**Post-quantum key exchange first on every connection GHOSTSHELL makes, and the app shows what each connection actually negotiated.** Classical algorithms stay as the fallback for older equipment.

### SSH
- Every post-quantum key exchange the SSH library implements is offered ahead of every classical one, in this order: \`mlkem768x25519-sha256\`, \`mlkem1024nistp384-sha384\`, \`mlkem768nistp256-sha256\`, \`sntrup761x25519-sha512\` and its older name \`sntrup761x25519-sha512@openssh.com\` (and the experimental pure \`mlkem1024-sha384\` last, once an SSH library build implements it; this one does not). ML-KEM-768 + X25519 comes first as NIST's default parameter set and the method nearly every post-quantum server offers; sntrup761 reaches OpenSSH 8.9 to 9.8 servers (Ubuntu 22.04 and 24.04, Debian 12), which have no ML-KEM.
- "Quantum-safe only" offers all of them and nothing classical. "Quantum-safe preferred", the default, adds every hybrid even to profiles saved before it existed and keeps the profile's classical methods as fallback; it offers the pure ML-KEM-1024 only when the profile ticks it. "Compatible" and "Legacy" offer post-quantum first and keep the classical methods too.
- New profiles have every post-quantum method ticked (and ecdsa-sha2-nistp384 host keys). The Ciphers tab lists key exchange and host keys in the order they are offered and marks the post-quantum ones.
- After the handshake, before any password prompt, the terminal shows what was negotiated, for example "Post-quantum key exchange: mlkem768x25519-sha256 · host key ssh-ed25519", or a clear warning when the key exchange is classical and why. The " PQ " tag appears only for a post-quantum key exchange. Older algorithms in use (SHA-1, CBC, ssh-rsa) are pointed out too.
- The SSH tab's toolbar shows a badge (post-quantum, classical key exchange, or not reported), and the tab menu has *Connection security…*: the policy, key exchange, host key, ciphers and MACs of every hop.
- Host keys: post-quantum ML-DSA-44 + Ed25519 keys are preferred for servers not yet trusted, and other host key types are offered strongest first rather than alphabetically. A server already trusted keeps its known key type first, so it is not asked about again; when a known server presents a key of a new type, the prompt says which type it was trusted with.
- A "Quantum-safe only" profile no longer shares a connection that another tab opened under a weaker policy: tabs share a connection only when both would use the same policy and algorithms.
- A jump host's connection uses at least the policy of the connection that goes through it, and says so.
- Proxy commands: the terminal, the profile settings and *Connection security…* say plainly that the proxy's own connection is outside the policy (Windows' built-in ssh.exe has no post-quantum key exchange) and suggest a jump host. Launching WinSCP says the same of WinSCP.
- Settings → SSH lists the post-quantum key exchange methods and host keys this build's SSH library implements, and whether it reports negotiated algorithms.
- Messages no longer tie post-quantum support to one OpenSSH version.

### SSH library
- GHOSTSHELL builds its own SSH binding, from \`vendor/\` in the source tree, on russh 0.65.1, the release line that fixes the October 2026 russh advisories.
- Key exchange: \`sntrup761x25519-sha512\` (and \`sntrup761x25519-sha512@openssh.com\`), \`mlkem768nistp256-sha256\` and \`mlkem1024nistp384-sha384\`, beside \`mlkem768x25519-sha256\`. The pure \`mlkem1024-sha384\` is not in this build, so it is not offered.
- Host keys: ML-DSA-44 + Ed25519 (\`ssh-mldsa44-ed25519\`, and \`ssh-mldsa44-ed25519@openssh.com\` as OpenSSH 10.4 and 10.5 named it) and ML-DSA alone (\`ssh-mldsa-87\`, \`-65\`, \`-44\`). Private keys of these types can be used to log in, like any other key file.
- It reports what each key exchange negotiated, which is what the SSH tab shows.
- Checked over 127.0.0.1: Git for Windows' OpenSSH 10.5 client completed sessions, including rekeys, against a test server built on this russh fork with every method OpenSSH 10.5 has (\`mlkem768x25519-sha256\`, both \`sntrup761x25519\` names, \`mlkem768nistp256-sha256\`, and \`ssh-mldsa44-ed25519@openssh.com\` host and user keys), and the binding completed sessions against the same server with every method, including \`mlkem1024nistp384-sha384\` and the ML-DSA types OpenSSH 10.5 lacks. GHOSTSHELL's own client has not yet been tested against an OpenSSH server.

### HTTPS through Node
- Every post-quantum group the TLS library accepts is offered first: X25519MLKEM768, then SecP384r1MLKEM1024 and SecP256r1MLKEM768, then ML-KEM-1024 alone. Electron 43's BoringSSL accepts X25519MLKEM768 and ML-KEM-1024 but not the two NIST-curve hybrids, so this build offers \`X25519MLKEM768:MLKEM1024\` ahead of X25519, P-256, P-384 and P-521. "Quantum-safe only" offers only the post-quantum groups, over TLS 1.3; with no post-quantum group available, Node TLS connections fail rather than fall back.
- The policy now applies with an encrypted configuration: once GhostVault is unlocked, and at startup the policy last applied, kept beside config.yaml in \`startup-settings.json\` (nothing secret). A change applies right away, from the next connection, in every window and in the main process, and a weaker policy restores the defaults instead of leaving a stricter one in place.

### Settings
- Settings → Application has an **About** section: Aaron Stovall and George Lopez · Mythos Systems · 2026, with a link to mythossystems.net.
- Settings → Security shows what it can actually know: the TLS groups and version in force, and what the open SSH tabs negotiated, instead of repeating the stored settings.

### Corrections
- The 0.1.0 notes and the security documentation said that only the master key is held while GhostVault is unlocked. The vault's identity secret keys and the history and logs keyring are held too, as JavaScript strings; locking drops them but cannot wipe them.
- They also said that after a passphrase change, an old copy of the vault file opens nothing written afterwards. A new passphrase replaces the master key, but the vault's identity and keyring are kept, so an old copy with the old passphrase still opens history, logs, bundles and escrow slots made later.

### Known limitations
- Host certificates are not checked as certificates (the bare key is).
- The SSH library is built for Windows x64 only.
- RDP, WinSCP, container tools and a proxy command's own connection use their own encryption, outside GHOSTSHELL's policies.
`,
    },
    {
        name: 'GHOSTSHELL 0.1.0 — First Light',
        version: 'v0.1.0',
        date: '2026-11-05',
        markdown: `
**First alpha of GHOSTSHELL**, a fork of Tabby 1.0.238 (MIT) built from the GHOSTSHELL documentation package.

### Platform
- Rebranded application, plugins (\`ghostshell-*\`), protocol (\`ghostshell://\`), CLI and configuration directory.
- Tabby community plugins keep working through a compatibility shim (\`tabby-*\` / \`terminus-*\`).
- Existing Tabby configuration is imported automatically on first run.
- Settings changes (theme packs, palettes) apply live to every open terminal.

### NEON GRID
- 61 theme packs. Neon first: Spectral, 8 cyberpunk (Neon Ronin, Acid Rain, Black ICE, Neon Bazaar, Chrome Alley, Zero Day, Holo Market, Gutter Glow), 7 synthwave (Chrome Sunset, Midnight Arcade, Night Drive, Laser Grid, Neon Coast, Turbo Dusk, Starlight Cruiser), 6 vaporwave (Palm Mall '95, Hologram Pool, Sunset Plaza, Pastel Daydream, Lo-fi Lagoon, Dial-up Dusk) and 3 retro phosphor terminals.
- Standard, business and accessible packs: Default Dark/Light, High Contrast Dark/Light, Slate, Graphite, Boardroom, Paper, Daylight Glitch.
- Editor classics with light variants that follow the system theme: Dracula, Nord, Solarized, Gruvbox, One Dark/One Light, Monokai, GitHub, Tokyo Night (and Storm/Day), Catppuccin (Mocha/Latte), Rosé Pine (and Moon/Dawn), Ayu, Night Owl, Cobalt2, Palenight, Kanagawa, Everforest, Tomorrow Night.
- Category filters and search in Settings → NEON GRID, a "Theme pack…" picker in the command palette, and a theme and effects choice on the welcome tab with a link to the full gallery. Calm packs drop the glow and set effects to Focus.
- A solid neon line outlines the window and slowly drifts through every pack's own colors, tuned to stand out on that theme's background (faster at Full and Overdrive, steady at Focus). The bar under the active tab drifts with it, in step. The racing lights stay available under Frame style.
- HUD tab bar and glowing controls; Focus / Subtle / Full / Overdrive intensity. Calm packs keep the terminal free of effects at Subtle.
- GhostFX: GPU bloom, scanlines, chromatic aberration, vignette, grain and cursor glow; ambient scenes behind the text; connect, disconnect, bell, long-command and production-host effects with photosensitivity limits.

### GhostLine
- \`CMD (GhostLine)\` replaces the bundled GPL Clink with a first-party, injection-free Overlay Mode editor for cmd.exe.
- Tab completion menu with descriptions: files, PATH executables, built-ins, environment variables, aliases, git/npm/yarn/docker/kubectl/winget/dotnet/cargo/pip/gh/wsl grammars, git branches and tags, npm scripts, SSH hosts.
- Fish-style autosuggestions, input syntax highlighting, shared persistent history with Ctrl+R search, readline editing (kill/yank, undo/redo, word motions, transpose, case), aliases, paste review.
- Neon two-line prompt following the active pack, git branch and command duration segments, OSC 133 marks and cwd tracking.
- PowerShell tabs get GhostShell's integration on top of PSReadLine: command marks with exit codes, the current folder, the neon prompt unless you have your own, and Tab completion for git, npm, docker, kubectl and more. It loads after your profile, which is not changed (Settings → GhostLine → PowerShell).

### Shells
- Every installed shell, found as Windows Terminal does: all PowerShell 7+ installs (Program Files, Store, scoop, dotnet tool, previews), Windows PowerShell, CMD, Git Bash, WSL distributions, Visual Studio developer prompts and PowerShell in every edition, MSYS2, Cygwin, Cmder, Nushell, Elvish and Xonsh.
- New tabs open "PowerShell", always the newest stable install; without PowerShell 7 they open Windows PowerShell. Change it under Settings → Terminal → Default shell.
- WSL distributions are read from the registry (wsl.exe is not run to list them); Docker and Rancher utility distributions are hidden.

### Session tools
- Session manager tree (Ctrl+Shift+O): folders, search, drag to move, dock left or right, auto-hide, saved filters, production/staging badges; connect many sessions as tabs, a tiled grid or in sequence.
- One clear way to save SSH, RDP, VNC, Telnet and serial connections: New connection from the sidebar (its + button, or a right-click anywhere in it), the toolbar, the start page, the connection picker or Settings, with Save and connect and new folders on the spot. Sessions opened by address can be saved from the sidebar or the tab menu, and an address typed in the picker can be saved directly.
- Import sessions from SecureCRT, MobaXterm, PuTTY, WinSCP, Windows Terminal and CSV, with a preview; passwords are never imported.
- Button bars per profile folder and a Command Manager; JavaScript scripts in a sandbox with declared permissions, schedules and an audit log; a macro recorder that skips passwords.
- Keyword highlighting and triggers, plus packs for Cisco IOS, Junos, Linux logs, web access logs and Kubernetes.
- Scratchpad that sends a line, a selection or everything at a set pace; a hex view of a session's bytes in both directions.
- Mark mode (Ctrl+Shift+K) to select text with the keyboard; Ctrl+Tab switches tabs in recent order with thumbnails; Ctrl+Shift+J searches tabs and panes.
- Print the screen, scrollback or selection; pass-through printing (media copy) to the print dialog, a raw port or a folder, off by default.
- Session logging (plain/raw, timestamps), broadcast command window (Ctrl+Shift+M), prompt markers with Alt+Shift+↑/↓, snippets, buffer export, anti-idle, paste safety.
- OSC 9;4 progress on the tab and OSC 9 / OSC 777 desktop notifications.

### Engineer's toolbox
- A minimal host status bar along the bottom of the window: hostname, IPv4 and one connection-quality graph over time for all ping targets together. Click it for a details popup with adapters, gateway, DNS, the per-target latency, jitter, loss, graphs and an outage log (also as a page in Network tools). Targets and the bar are set in Settings → Toolbox.
- Network tools: ping with sparklines, traceroute, DNS, TLS certificate and key-exchange inspection, port check, a scanner that asks for consent and limits its rate, connections with their processes, Wake-on-LAN.
- Lab HTTP and TFTP servers, bound to this computer by default, with a prompt before serving other machines and automatic stop.
- X server orchestration for SSH X11 forwarding (VcXsrv, Xming, X410).
- Remote monitoring HUD under SSH terminals: CPU, memory, disk, network, load and uptime over a separate SSH channel.
- Docker and Podman containers as sessions (shell and logs); Kubernetes pods when enabled.
- Embedded VNC viewer (password kept in GhostVault); RDP profiles open the system Remote Desktop client.

### GhostVault and security
- **GhostVault** replaces Tabby's vault: Argon2id (64 or 256 MiB) and AES-256-GCM with the whole header authenticated; the 256-bit master key is wiped on lock, screen lock and sleep (see the 0.2.0 corrections for what else stays in memory).
- Post-quantum recovery kits, escrow keys and shared bundles: ML-KEM-1024 + ECDH P-384 hybrid encryption, ML-DSA-87 + ECDSA P-384 hybrid signatures.
- The passphrase is asked for again before anything that changes who can open the vault; a new passphrase also means a new master key.
- Tabby vaults are upgraded on first unlock; secrets can be imported from, or exported to, Tabby's older format.
- Optional encryption for GhostLine history and session logs (\`.gslog\`, with a "decrypt a log" command); copied secrets are cleared from the clipboard.
- SSH security policy: ML-KEM-768 + X25519 key exchange required or offered first, AES-256-GCM first, Terrapin protection, per-profile override and a Legacy level for old equipment. HTTPS through Node offers X25519MLKEM768, with Legacy (TLS 1.0/1.1) available.
- Settings → Security shows what protects what, including the limits.

### Privacy
- No analytics, no crash reporting and no update checks unless an operator configures them.

### Known limitations
- GhostLine Deep Mode (in-process editor), the Lua scripting API and exact exit codes for cmd.exe are not in this build.
- RDP runs in the system client's own window; the VNC viewer has no TLS (VeNCrypt), ZRLE or Tight support.
- Tool tabs (network tools, servers, scratchpad, hex view, remote desktops) are not restored after a restart.
- Windows builds without the MSVC Spectre-mitigated libraries use node-pty prebuilds and skip child-process detection.
`,
    },
]
