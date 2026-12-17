# Developing GHOSTSHELL

GHOSTSHELL is a desktop terminal based on Tabby 1.0.238. Electron hosts the application, Angular renders the UI and separate TypeScript packages supply the built-in plugins. Webpack builds the app and plugins. SSH also uses a native Rust binding.

See [Contributing](../CONTRIBUTING.md) for issue reports, disposable profile setup and pull requests. These instructions cover Windows x64. Build from a Git clone so the release tooling can read the current revision.

## First build

Use Developer PowerShell for Visual Studio 2022 with the C++ workload, MSVC v143, a Windows SDK, Python 3, Node.js 24, Yarn Classic 1.x and stable Rust for the MSVC host. Keep the checkout path short. Start at the repository root, and stop if a command fails.

```powershell
Set-Location src
yarn install --frozen-lockfile --ignore-scripts
node ../vendor/russh-napi/build.mjs
yarn install --frozen-lockfile --force
yarn run build
yarn run test:unit
```

The first install provides TypeScript and RxJS without running the app installation. The native build then generates `../vendor/russh-npm/` for the current host. The second install runs the postinstall scripts, including the app's local `russh` dependency, plugin dependencies, patches and Electron native rebuilds. The full build generates declarations before it bundles the app and the plugins.

Continue in `src/` for the remaining commands. [Start a disposable development profile](../CONTRIBUTING.md#run-with-a-disposable-profile) before launching Electron.

## Find the right package

| Change | Start here |
| --- | --- |
| Electron lifecycle, windows, IPC, desktop trust | `app/lib/`, `app/src/` |
| Tabs, services, configuration, GhostVault | `ghostshell-core/src/` |
| xterm.js, shell integration, paste handling | `ghostshell-terminal/src/` |
| Local PTYs, Windows shell detection, elevation | `ghostshell-local/`, `ghostshell-electron/`, `ghostshell-uac/` |
| SSH, serial and Telnet profiles | `ghostshell-ssh/`, `ghostshell-serial/`, `ghostshell-telnet/` |
| Network diagnostics and session tools | `ghostshell-toolbox/`, `ghostshell-power/src/operations/` |
| Prompt and command editing | `ghostshell-ghostline/src/` |
| NEON GRID themes and GhostFX rendering | `ghostshell-themes/`, `ghostshell-fx/` |
| Settings and in-app release notes | `ghostshell-settings/src/` |
| Build definitions, native stages and test launchers | `scripts/`, `electron-builder.yml` |

The [core exports](ghostshell-core/src/api/index.ts) define extension points for profiles, commands, toolbar buttons and tab recovery. The [plugin loader](app/src/plugins.ts) handles package loading. Keep authority checks at the process boundary, including checks on which window owns a session.

## Shorten the edit cycle

After a full build, rebuild just the changed bundles. The `app` argument builds the main and renderer entries.

```powershell
node scripts/build-modules.mjs ghostshell-ghostline ghostshell-terminal
node scripts/build-modules.mjs app
```

When exported types change, run `yarn run build:typings` first and rebuild consumers. Use `yarn run watch` in a separate window for continuous bundling. Restart the app after changing the Electron main process or native libraries.

### Native modules

- **Windows process detection** - The optional `@tabby-gang/windows-process-tree` module also needs the MSVC v143 Spectre-mitigated libraries. Without it, child-process detection is unavailable. Yarn reports MSB8040 for this optional dependency and continues. Verify that the overall install succeeds.
- **PTY support** — With MSVC v143 Spectre-mitigated libraries installed, the build can compile `node-pty` from source. Otherwise the Windows native build uses the package's N-API prebuilds. Review [build-native.mjs](scripts/build-native.mjs) when changing this path.
- **SSH binding** — The [Cargo workspace](../vendor/Cargo.toml) includes the local SSH and key-format forks, the Node binding and a loopback test server. After a native change, rerun `node ../vendor/russh-napi/build.mjs` and `yarn install --frozen-lockfile --force`. The second command refreshes the copy under `app/node_modules/russh/`. For local iteration, the binding script accepts `--debug`.
- **Elevation** — The UAC helper is a separate C++ executable. Follow the [Windows packaging check](../CONTRIBUTING.md#optional-windows-packaging-check) to build it before testing elevated launches.

## Test the boundary you changed

- **Fast unit checks** — The [test loader](scripts/test-hooks.mjs) transpiles TypeScript and provides a minimal stand-in for the core UI. A unit test of a service cannot confirm that the packaged renderer has the correct permissions.
- **SSH** — [Policy tests](ghostshell-ssh/test/securityPolicy.test.ts) check algorithm filtering. [Negotiation tests](ghostshell-ssh/test/kexNegotiation.test.ts) inspect offers on loopback. [Handshake tests](ghostshell-ssh/test/pqTestServer.test.ts) require the optional [test server build](../CONTRIBUTING.md#test-a-change). Review skips and confirm which runtime loaded the binding.
- **TLS** — Node and Electron use different TLS implementations. Run the policy test in both runtimes, resetting the environment before launching the GUI again.

```powershell
node --import ./scripts/test-register.mjs --test app/test/tlsPolicy.test.mjs
$previous = $env:ELECTRON_RUN_AS_NODE
try {
    $env:ELECTRON_RUN_AS_NODE = '1'
    & .\node_modules\electron\dist\electron.exe --import ./scripts/test-register.mjs --test app/test/tlsPolicy.test.mjs
} finally {
    $env:ELECTRON_RUN_AS_NODE = $previous
}
```

For desktop checks, install the driver's separate dependency in its own package. The following two drivers create disposable profiles. Close other development instances and use a lab account.

```powershell
npm ci --prefix scripts/driver
node scripts/driver/desktop-security.mjs
node scripts/driver/operations-acceptance.mjs
```

When tests touch the terminal, compare a successful attempt with a failure or interruption. Confirm that a disconnected session cannot receive queued input, that an unobserved result stays unknown and that stale evidence never appears under a new connection.

## Build a preview package

Use the [Windows packaging check](../CONTRIBUTING.md#optional-windows-packaging-check) for the helper, plugin staging and unsigned Windows package commands. The default output is `dist/unsigned-preview-<version>/`. Inspect the installer and portable ZIP together with their SHA-256 list, CycloneDX inventory and candidate provenance. Local preview builds do not publish anything. See the [security policy](../SECURITY.md) for verification limits.

For maintainers preparing a new version, update `VERSION`, run `npm run sync-versions` and add the new first entry in `ghostshell-settings/src/releaseNotes.ts`. The [version test](app/test/releaseVersion.test.mjs) compares the app manifest, package manifests and release notes with `VERSION`.
