# Changelog

Release notes by Aaron Stovall. The [bundled notes](src/ghostshell-settings/src/releaseNotes.ts) contain additional details about earlier desktop previews.

## [0.4.0-preview.2](https://github.com/gh0stinthemirr0r/GHOSTSHELL/releases/tag/v0.4.0-preview.2) · 2026-12-17

- Published the first public GitHub snapshot with the desktop sources, Rust SSH binding and forks, developer setup, build instructions and reporting policy.
- Added a field guide index to the desktop Help documentation, with links to troubleshooting, vault, plugin and managed access guides.
- Restricted plugin packaging to runtime files and excluded dependency test fixtures and key files. Wait for each native rebuild to finish before moving to the next plugin.
- Added the bundled fallback font's license and clarified third-party attribution.
- Prepared unsigned Windows x64 setup and portable builds with a SHA-256 list, CycloneDX inventory and candidate build provenance. This preview requires manual updates and omits optional Windows child-process detection.

## 0.4.0-preview.1 · 2026-12-16

- Added encrypted incident checkpoints, comparison of individual service attempts and offline review by ticket.
- Added analysis of normalized firewall, NAT, VPN, interface and routing exports, configuration comparison and packet capture header review.
- Added a single writable pane mode and scoped command recall. Locking clears unsaved incident state.

## 0.3.0-preview.1 through 0.3.0-preview.3 · 2026-12-16

- Introduced route-aware SSH trust, scoped history and per-device compatibility controls.
- Moved vault key operations to a per-window process, closed vault sessions on screen lock and suspend and added confirmation for sensitive operations.
- Extended desktop plugin checks and native shell controls.

## 0.2.1-preview.3 · 2026-11-13

- Expanded network troubleshooting and session safety controls.

## 0.2.0 · 2026-11-12

- Added post-quantum-first negotiation and route security improvements.

## 0.1.0 · 2026-11-05

- Introduced the terminal workspace, session manager, GhostVault and network tooling.
