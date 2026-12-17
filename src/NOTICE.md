# Notices

## Tabby

GHOSTSHELL is a fork of **Tabby** (formerly Terminus), version 1.0.238.
https://github.com/Eugeny/tabby — Copyright (c) 2017 Tabby Developers — MIT License.

The Tabby copyright and permission notice are retained in [LICENSE](LICENSE). This public snapshot starts from the GHOSTSHELL tree.
See the [upstream base](https://github.com/Eugeny/tabby/commit/54869e108aaa336fdd01bc4de5b160fd8feccf7b) for Tabby history. Tabby plugins are supported through a
compatibility shim (`tabby-*` / `terminus-*` module aliases).

## Components shipped with GHOSTSHELL

Third-party packages are listed with their licenses in each package's `package.json` and in
the `node_modules` license files distributed with the application. Notable components:

| Component | License |
|---|---|
| Electron | MIT |
| Angular | MIT |
| xterm.js and addons | MIT |
| node-pty | MIT |
| russh 0.65.1, vendored and extended (`../vendor/russh`; SSH) | Apache-2.0 |
| russh-napi, vendored and extended (`../vendor/russh-napi`; the Node binding, from Tabby's) | Apache-2.0 |
| ssh-key 0.7.0-rc.11, vendored and extended (`../vendor/ssh-key`; key formats) | Apache-2.0 OR MIT |
| sntrup-kem 0.1.0-rc.0 — Streamlined NTRU Prime (sntrup761) | MIT OR Apache-2.0 |
| ml-kem 0.3.4 and ml-dsa 0.1.2 (RustCrypto) — ML-KEM, ML-DSA in the SSH stack | Apache-2.0 OR MIT |
| @noble/post-quantum 0.7.1 — ML-KEM, ML-DSA (bundled in `ghostshell-core`; self-audited by its author, not independently audited) | MIT |
| @noble/hashes 2.4.0 — Argon2id (bundled in `ghostshell-core`) | MIT |

## Theme palettes

NEON GRID ports these color palettes (MIT licensed; the names identify the originals):
Dracula (Zeno Rocha), Nord (Arctic Ice Studio), Solarized (Ethan Schoonover), Gruvbox (Pavel Pertsev), One Dark and One Light (Atom), Monokai (Wimer Hazenberg; base16 palette by Chris Kempson), GitHub (Primer), Tokyo Night (enkia), Catppuccin, Rosé Pine, Ayu (dempfi), Night Owl (Sarah Drasner), Cobalt2 (Wes Bos), Material Palenight, Kanagawa (rebelot), Everforest (sainnhe), Tomorrow (Chris Kempson), and the default terminal colors of Visual Studio Code (Microsoft). All other packs are original to GHOSTSHELL.

## Design references (no code copied)

* **Windows Terminal** (MIT) — shell-integration conventions (OSC 133 marks, OSC 9;9 working
  directory, OSC 9;4 progress) and the pixel-shader uniform naming (Time, Scale, Resolution)
  used by GhostFX.
* **SecureCRT** and **MobaXterm** — proprietary products studied for feature parity only.
  GHOSTSHELL implements comparable features (keyword highlighting, session logging, command
  window, anti-idle, session manager, button bars, scripting, macro recorder, session import,
  network tools, lab servers, monitoring HUD, remote desktop sessions, pass-through printing)
  from functional descriptions; no code, text, layouts or assets were taken. The session
  importers read the documented or user-visible formats of those products' exports.
* **Protocols and formats** — the VNC viewer follows RFC 6143 (RFB), the TFTP server
  RFC 1350/2347/2348/2349, pass-through printing the ECMA-48 media-copy sequences; keyboard
  mapping uses the X11 keysym values. Highlighting packs are written from the output formats
  of the devices and tools they color.
* **Clink** (GPL-3.0) — behaviour reference for GhostLine. Clink is **not** bundled or linked,
  and GhostLine contains no Clink code.

## Fonts and artwork

The GHOSTSHELL icon set is original artwork for this project. Theme packs reference system
fonts (Bahnschrift, Segoe UI, Cascadia Mono, Consolas) by name. The terminal bundles SauceCodePro NF 2.030 as a fallback in SourceCodePro.ttf. See the [SIL Open Font License 1.1](../docs/ghostshell/licenses/SauceCodePro-NF.txt) for copyright and license terms.
